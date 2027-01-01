#![forbid(unsafe_code)]

use self::{WitCodecError as E, WitValue as V};
use std::{collections::HashSet, fmt, mem, str};

pub const TWIT_V1_MAGIC: [u8; 5] = *b"TWIT\x01";
pub const DEFAULT_MAX_DEPTH: usize = 64;
pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const CALLBACK_MAX_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_ITEMS: usize = 65_536;
pub const CANONICAL_F32_QNAN_BITS: u32 = 0x7FC0_0000;
pub const CANONICAL_F64_QNAN_BITS: u64 = 0x7FF8_0000_0000_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WitResourceOwnership {
    Borrow,
    Own,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct WitResourceHandle {
    pub ownership: WitResourceOwnership,
    pub type_id: u32,
    pub rep_id: u32,
    pub generation: u64,
}

#[derive(Clone, Debug)]
pub enum WitValue {
    Unit,
    Bool(bool),
    S8(i8),
    S16(i16),
    S32(i32),
    S64(i64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    F32(f32),
    F64(f64),
    Char(char),
    String(String),
    Bytes(Vec<u8>),
    List(Vec<WitValue>),
    Tuple(Vec<WitValue>),
    Record(Vec<(String, WitValue)>),
    Map(Vec<(WitValue, WitValue)>),
    Variant {
        case: String,
        payload: Option<Box<WitValue>>,
    },
    Enum(String),
    Option(Option<Box<WitValue>>),
    Result(Result<Option<Box<WitValue>>, Option<Box<WitValue>>>),
    Flags(Vec<String>),
    ResourceHandle(WitResourceHandle),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WitCodecLimits {
    pub max_depth: usize,
    pub max_bytes: usize,
    pub max_items: usize,
    pub allow_resources: bool,
    pub allow_non_finite: bool,
}

impl Default for WitCodecLimits {
    fn default() -> Self {
        Self::persistent()
    }
}

impl WitCodecLimits {
    pub const fn persistent() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_bytes: DEFAULT_MAX_BYTES,
            max_items: DEFAULT_MAX_ITEMS,
            allow_resources: false,
            allow_non_finite: true,
        }
    }
    pub const fn live_callback() -> Self {
        Self {
            max_bytes: CALLBACK_MAX_BYTES,
            allow_resources: false,
            ..Self::persistent()
        }
    }
    pub const fn live_reflection() -> Self {
        Self {
            allow_resources: true,
            ..Self::persistent()
        }
    }
    pub const fn with_max_depth(self, max_depth: usize) -> Self {
        Self { max_depth, ..self }
    }
    pub const fn with_max_bytes(self, max_bytes: usize) -> Self {
        Self { max_bytes, ..self }
    }
    pub const fn with_max_items(self, max_items: usize) -> Self {
        Self { max_items, ..self }
    }
    pub const fn with_allow_resources(self, allow_resources: bool) -> Self {
        Self {
            allow_resources,
            ..self
        }
    }
    pub const fn with_allow_non_finite(self, allow_non_finite: bool) -> Self {
        Self {
            allow_non_finite,
            ..self
        }
    }
    fn enter(&self, depth: usize) -> Result<usize, E> {
        if depth >= self.max_depth {
            return Err(E::DepthLimitExceeded {
                max_depth: self.max_depth,
            });
        }
        Ok(depth + 1)
    }
    fn check(&self, seen: usize, count: usize) -> Result<(), E> {
        if count > self.max_items.saturating_sub(seen) {
            return Err(E::ItemLimitExceeded {
                max_items: self.max_items,
            });
        }
        Ok(())
    }
    fn float(&self, bits: u64, wide: bool, decoding: bool) -> Result<u64, E> {
        let (mask, inf, nan) = if wide {
            (
                0x7fff_ffff_ffff_ffff,
                0x7ff0_0000_0000_0000,
                CANONICAL_F64_QNAN_BITS,
            )
        } else {
            (0x7fff_ffff, 0x7f80_0000, u64::from(CANONICAL_F32_QNAN_BITS))
        };
        let magnitude = bits & mask;
        if magnitude >= inf && !self.allow_non_finite {
            return Err(E::NonFiniteFloat);
        }
        if magnitude > inf {
            if decoding && bits != nan {
                return Err(E::NonCanonicalNan);
            }
            return Ok(nan);
        }
        Ok(bits)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WitCodecError {
    BadMagic,
    UnsupportedVersion(u8),
    UnexpectedEof,
    TrailingData,
    UnknownTag(u8),
    InvalidPresence(u8),
    InvalidChar(u32),
    InvalidUtf8,
    InvalidIdentifier,
    NonCanonicalNan,
    NonFiniteFloat,
    DuplicateField(String),
    DuplicateMapKey,
    InvalidMapKey,
    InvalidFlags,
    ResourceForbidden,
    ResourceInvalid(u8),
    DepthLimitExceeded { max_depth: usize },
    ByteLimitExceeded { max_bytes: usize },
    ItemLimitExceeded { max_items: usize },
    CountOverflow,
}

impl WitCodecError {
    pub fn category(&self) -> &'static str {
        match self {
            E::BadMagic => "bad-magic",
            E::UnsupportedVersion(_) => "unsupported-version",
            E::UnexpectedEof => "unexpected-eof",
            E::TrailingData => "trailing-data",
            E::UnknownTag(_) => "unknown-tag",
            E::InvalidPresence(_) => "invalid-presence",
            E::InvalidChar(_) => "invalid-char",
            E::InvalidUtf8 => "invalid-utf8",
            E::InvalidIdentifier => "invalid-identifier",
            E::NonCanonicalNan => "noncanonical-nan",
            E::NonFiniteFloat => "non-finite",
            E::DuplicateField(_) => "duplicate-field",
            E::DuplicateMapKey => "duplicate-map-key",
            E::InvalidMapKey => "invalid-map-key",
            E::InvalidFlags => "invalid-flags",
            E::ResourceForbidden => "resource-forbidden",
            E::ResourceInvalid(_) => "resource-invalid",
            E::DepthLimitExceeded { .. } => "depth-limit",
            E::ByteLimitExceeded { .. } => "byte-limit",
            E::ItemLimitExceeded { .. } => "item-limit",
            E::CountOverflow => "integer-overflow",
        }
    }
}

impl fmt::Display for WitCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.category())
    }
}
impl std::error::Error for WitCodecError {}

impl Drop for WitValue {
    fn drop(&mut self) {
        fn detach(v: &mut V, stack: &mut Vec<V>) {
            match v {
                V::List(xs) | V::Tuple(xs) => stack.append(xs),
                V::Record(xs) => stack.extend(mem::take(xs).into_iter().map(|(_, v)| v)),
                V::Map(xs) => {
                    for (k, v) in mem::take(xs) {
                        stack.push(k);
                        stack.push(v);
                    }
                }
                V::Variant { payload, .. }
                | V::Option(payload)
                | V::Result(Ok(payload) | Err(payload)) => {
                    if let Some(child) = payload.take() {
                        stack.push(*child);
                    }
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        detach(self, &mut stack);
        while let Some(mut child) = stack.pop() {
            detach(&mut child, &mut stack);
        }
    }
}

impl PartialEq for WitValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            let equal = match (a, b) {
                (V::Unit, V::Unit) => true,
                (V::Bool(x), V::Bool(y)) => x == y,
                (V::S8(x), V::S8(y)) => x == y,
                (V::S16(x), V::S16(y)) => x == y,
                (V::S32(x), V::S32(y)) => x == y,
                (V::S64(x), V::S64(y)) => x == y,
                (V::U8(x), V::U8(y)) => x == y,
                (V::U16(x), V::U16(y)) => x == y,
                (V::U32(x), V::U32(y)) => x == y,
                (V::U64(x), V::U64(y)) => x == y,
                (V::F32(x), V::F32(y)) => x.to_bits() == y.to_bits(),
                (V::F64(x), V::F64(y)) => x.to_bits() == y.to_bits(),
                (V::Char(x), V::Char(y)) => x == y,
                (V::String(x), V::String(y)) | (V::Enum(x), V::Enum(y)) => x == y,
                (V::Bytes(x), V::Bytes(y)) => x == y,
                (V::Flags(x), V::Flags(y)) => x == y,
                (V::ResourceHandle(x), V::ResourceHandle(y)) => x == y,
                (V::List(x), V::List(y)) | (V::Tuple(x), V::Tuple(y)) => {
                    if x.len() != y.len() {
                        return false;
                    }
                    stack.extend(x.iter().zip(y));
                    true
                }
                (V::Record(x), V::Record(y)) => {
                    if x.len() != y.len() {
                        return false;
                    }
                    for ((n, v), (m, w)) in x.iter().zip(y) {
                        if n != m {
                            return false;
                        }
                        stack.push((v, w));
                    }
                    true
                }
                (V::Map(x), V::Map(y)) => {
                    if x.len() != y.len() {
                        return false;
                    }
                    for ((k, v), (l, w)) in x.iter().zip(y) {
                        stack.push((k, l));
                        stack.push((v, w));
                    }
                    true
                }
                (V::Variant { case: n, .. }, V::Variant { case: m, .. }) if n != m => false,
                (V::Variant { payload: x, .. }, V::Variant { payload: y, .. })
                | (V::Option(x), V::Option(y))
                | (V::Result(Ok(x)), V::Result(Ok(y)))
                | (V::Result(Err(x)), V::Result(Err(y))) => match (x, y) {
                    (Some(v), Some(w)) => {
                        stack.push((v.as_ref(), w.as_ref()));
                        true
                    }
                    (None, None) => true,
                    _ => false,
                },
                _ => false,
            };
            if !equal {
                return false;
            }
        }
        true
    }
}

fn identifier(s: &str) -> Result<(), E> {
    if s.is_empty() || s.contains('\0') {
        Err(E::InvalidIdentifier)
    } else {
        Ok(())
    }
}

#[derive(Eq, PartialEq, Hash)]
enum KeyPart {
    Number(i128, i32),
    Marker(u8, usize),
    Text(u8, String),
    Bytes(Vec<u8>),
}

// Every finite nonzero number has a unique odd significand times a power of two.
fn number(n: i128, exponent: i32) -> KeyPart {
    if n == 0 {
        return KeyPart::Number(0, 0);
    }
    let shift = n.trailing_zeros();
    KeyPart::Number(n >> shift, exponent + shift as i32)
}

fn float_key(x: f64) -> Result<KeyPart, E> {
    if x.is_nan() {
        return Err(E::InvalidMapKey);
    }
    let bits = x.to_bits();
    let sign = if bits >> 63 == 0 { 1 } else { -1 };
    if x.is_infinite() {
        return Ok(KeyPart::Number(sign, i32::MAX));
    }
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1_u64 << 52) - 1);
    let mantissa = if exp == 0 {
        fraction
    } else {
        fraction | (1_u64 << 52)
    };
    Ok(number(sign * i128::from(mantissa), exp.max(1) - 1075))
}

fn map_key(root: &V) -> Result<Vec<KeyPart>, E> {
    let mut stack = vec![root];
    let mut parts = Vec::new();
    while let Some(v) = stack.pop() {
        let part = match v {
            V::Unit => KeyPart::Marker(0, 0),
            V::Bool(x) => number(i128::from(*x), 0),
            V::S8(x) => number(i128::from(*x), 0),
            V::S16(x) => number(i128::from(*x), 0),
            V::S32(x) => number(i128::from(*x), 0),
            V::S64(x) => number(i128::from(*x), 0),
            V::U8(x) => number(i128::from(*x), 0),
            V::U16(x) => number(i128::from(*x), 0),
            V::U32(x) => number(i128::from(*x), 0),
            V::U64(x) => number(i128::from(*x), 0),
            V::F32(x) => float_key(f64::from(*x))?,
            V::F64(x) => float_key(*x)?,
            V::Char(c) => KeyPart::Text(0x0e, c.to_string()),
            V::String(s) => KeyPart::Text(0x0e, s.clone()),
            V::Bytes(b) => KeyPart::Bytes(b.clone()),
            V::Tuple(xs) => {
                stack.extend(xs.iter().rev());
                KeyPart::Marker(0x11, xs.len())
            }
            V::Variant { case, payload } => {
                if let Some(child) = payload {
                    stack.push(child);
                }
                KeyPart::Text(if payload.is_some() { 0x14 } else { 0x94 }, case.clone())
            }
            V::Enum(s) => KeyPart::Text(0x15, s.clone()),
            V::Option(p) | V::Result(Ok(p) | Err(p)) => {
                if let Some(child) = p {
                    stack.push(child);
                }
                let tag = match v {
                    V::Option(_) => 0x16,
                    V::Result(Ok(_)) => 0x18,
                    _ => 0x19,
                };
                KeyPart::Marker(tag, usize::from(p.is_some()))
            }
            _ => return Err(E::InvalidMapKey),
        };
        parts.push(part);
    }
    Ok(parts)
}

struct Writer {
    bytes: Vec<u8>,
    max: usize,
}

impl Writer {
    fn put(&mut self, data: &[u8]) -> Result<(), E> {
        if data.len() > self.max.saturating_sub(self.bytes.len()) {
            return Err(E::ByteLimitExceeded {
                max_bytes: self.max,
            });
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }
    fn count(&mut self, n: usize) -> Result<(), E> {
        self.put(
            &u32::try_from(n)
                .map_err(|_| E::CountOverflow)?
                .to_le_bytes(),
        )
    }
    fn blob(&mut self, b: &[u8]) -> Result<(), E> {
        self.count(b.len())?;
        self.put(b)
    }
    fn name(&mut self, s: &str) -> Result<(), E> {
        identifier(s)?;
        self.blob(s.as_bytes())
    }
}

pub fn encode_wit_value(
    value: &WitValue,
    limits: &WitCodecLimits,
) -> Result<Vec<u8>, WitCodecError> {
    enum Job<'a> {
        Node(&'a V, usize),
        Name(&'a str),
        Key(usize, &'a V),
    }
    let mut out = Writer {
        bytes: Vec::new(),
        max: limits.max_bytes,
    };
    out.put(&TWIT_V1_MAGIC)?;
    let mut stack = vec![Job::Node(value, 0)];
    let mut seen = 0;
    let mut keys = HashSet::new();
    macro_rules! scalar {
        ($tag:expr, $x:expr) => {{
            out.put(&[$tag])?;
            out.put(&$x.to_le_bytes())?;
        }};
    }
    while let Some(job) = stack.pop() {
        let (v, depth) = match job {
            Job::Node(v, d) => (v, d),
            Job::Name(s) => {
                out.name(s)?;
                continue;
            }
            Job::Key(id, k) => {
                if !keys.insert((id, map_key(k)?)) {
                    return Err(E::DuplicateMapKey);
                }
                continue;
            }
        };
        limits.check(seen, 1)?;
        seen += 1;
        match v {
            V::Unit => out.put(&[0])?,
            V::Bool(x) => out.put(&[1 + u8::from(*x)])?,
            V::S8(x) => scalar!(3, x),
            V::S16(x) => scalar!(4, x),
            V::S32(x) => scalar!(5, x),
            V::S64(x) => scalar!(6, x),
            V::U8(x) => scalar!(7, x),
            V::U16(x) => scalar!(8, x),
            V::U32(x) => scalar!(9, x),
            V::U64(x) => scalar!(10, x),
            V::F32(x) => scalar!(
                11,
                (limits.float(u64::from(x.to_bits()), false, false)? as u32)
            ),
            V::F64(x) => scalar!(12, limits.float(x.to_bits(), true, false)?),
            V::Char(c) => scalar!(13, u32::from(*c)),
            V::String(s) => {
                out.put(&[14])?;
                out.blob(s.as_bytes())?;
            }
            V::Bytes(b) => {
                out.put(&[15])?;
                out.blob(b)?;
            }
            V::List(xs) | V::Tuple(xs) => {
                let d = limits.enter(depth)?;
                limits.check(seen, xs.len())?;
                out.put(&[if matches!(v, V::List(_)) { 16 } else { 17 }])?;
                out.count(xs.len())?;
                stack.extend(xs.iter().rev().map(|x| Job::Node(x, d)));
            }
            V::Record(xs) => {
                let d = limits.enter(depth)?;
                limits.check(seen, xs.len())?;
                out.put(&[18])?;
                out.count(xs.len())?;
                let mut names = HashSet::new();
                for (name, _) in xs {
                    identifier(name)?;
                    if !names.insert(name) {
                        return Err(E::DuplicateField(name.clone()));
                    }
                }
                for (name, x) in xs.iter().rev() {
                    stack.push(Job::Node(x, d));
                    stack.push(Job::Name(name));
                }
            }
            V::Map(xs) => {
                let d = limits.enter(depth)?;
                limits.check(seen, xs.len().checked_mul(2).ok_or(E::CountOverflow)?)?;
                out.put(&[19])?;
                out.count(xs.len())?;
                for (k, x) in xs.iter().rev() {
                    stack.push(Job::Node(x, d));
                    stack.push(Job::Key(seen, k));
                    stack.push(Job::Node(k, d));
                }
            }
            V::Variant { case, payload } => {
                out.put(&[20])?;
                out.name(case)?;
                out.put(&[u8::from(payload.is_some())])?;
                if let Some(x) = payload {
                    stack.push(Job::Node(x, limits.enter(depth)?));
                }
            }
            V::Enum(s) => {
                out.put(&[21])?;
                out.name(s)?;
            }
            V::Option(None) => out.put(&[22])?,
            V::Option(Some(x)) => {
                out.put(&[23])?;
                stack.push(Job::Node(x, limits.enter(depth)?));
            }
            V::Result(r) => {
                let (tag, p) = match r {
                    Ok(p) => (24, p),
                    Err(p) => (25, p),
                };
                out.put(&[tag, u8::from(p.is_some())])?;
                if let Some(x) = p {
                    stack.push(Job::Node(x, limits.enter(depth)?));
                }
            }
            V::Flags(xs) => {
                limits.check(seen, xs.len())?;
                seen += xs.len();
                out.put(&[26])?;
                out.count(xs.len())?;
                let mut names = HashSet::new();
                for s in xs {
                    out.name(s)?;
                    if !names.insert(s) {
                        return Err(E::InvalidFlags);
                    }
                }
            }
            V::ResourceHandle(h) => {
                if !limits.allow_resources {
                    return Err(E::ResourceForbidden);
                }
                out.put(&[27, u8::from(h.ownership == WitResourceOwnership::Own)])?;
                out.put(&h.type_id.to_le_bytes())?;
                out.put(&h.rep_id.to_le_bytes())?;
                out.put(&h.generation.to_le_bytes())?;
            }
        }
    }
    Ok(out.bytes)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], E> {
        if n > self.0.len() {
            return Err(E::UnexpectedEof);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], E> {
        self.take(N)?.try_into().map_err(|_| E::UnexpectedEof)
    }
    fn byte(&mut self) -> Result<u8, E> {
        Ok(self.array::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32, E> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn count(&mut self) -> Result<usize, E> {
        usize::try_from(self.u32()?).map_err(|_| E::CountOverflow)
    }
    fn check_container_bytes(&self, count: usize, min_entry_bytes: usize) -> Result<(), E> {
        if count > self.0.len() / min_entry_bytes {
            return Err(E::UnexpectedEof);
        }
        Ok(())
    }
    fn blob(&mut self) -> Result<&'a [u8], E> {
        let n = self.count()?;
        self.take(n)
    }
    fn text(&mut self) -> Result<&'a str, E> {
        str::from_utf8(self.blob()?).map_err(|_| E::InvalidUtf8)
    }
    fn name(&mut self) -> Result<&'a str, E> {
        let s = self.text()?;
        identifier(s)?;
        Ok(s)
    }
    fn present(&mut self) -> Result<bool, E> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(E::InvalidPresence(b)),
        }
    }
}

pub fn decode_wit_value(bytes: &[u8], limits: &WitCodecLimits) -> Result<WitValue, WitCodecError> {
    if bytes.len() > limits.max_bytes {
        return Err(E::ByteLimitExceeded {
            max_bytes: limits.max_bytes,
        });
    }
    if bytes.len() < 5 {
        return Err(E::UnexpectedEof);
    }
    if &bytes[..4] != b"TWIT" {
        return Err(E::BadMagic);
    }
    if bytes[4] != 1 {
        return Err(E::UnsupportedVersion(bytes[4]));
    }

    enum Frame<'a> {
        Seq(u8, usize, Vec<V>),
        Record(usize, Vec<(String, V)>, HashSet<&'a str>, &'a str),
        Map(usize, Vec<(V, V)>, HashSet<Vec<KeyPart>>, Option<V>),
        Wrap(u8, &'a str),
    }
    let mut r = Reader(&bytes[5..]);
    let mut stack = Vec::new();
    let mut seen = 0;
    'read: loop {
        limits.check(seen, 1)?;
        seen += 1;
        let tag = r.byte()?;
        let mut value = match tag {
            0 => V::Unit,
            1 => V::Bool(false),
            2 => V::Bool(true),
            3 => V::S8(i8::from_le_bytes(r.array()?)),
            4 => V::S16(i16::from_le_bytes(r.array()?)),
            5 => V::S32(i32::from_le_bytes(r.array()?)),
            6 => V::S64(i64::from_le_bytes(r.array()?)),
            7 => V::U8(r.byte()?),
            8 => V::U16(u16::from_le_bytes(r.array()?)),
            9 => V::U32(r.u32()?),
            10 => V::U64(u64::from_le_bytes(r.array()?)),
            11 => V::F32(f32::from_bits(
                limits.float(u64::from(r.u32()?), false, true)? as u32,
            )),
            12 => V::F64(f64::from_bits(limits.float(
                u64::from_le_bytes(r.array()?),
                true,
                true,
            )?)),
            13 => {
                let c = r.u32()?;
                V::Char(char::from_u32(c).ok_or(E::InvalidChar(c))?)
            }
            14 => V::String(r.text()?.to_owned()),
            15 => V::Bytes(r.blob()?.to_vec()),
            16..=19 => {
                limits.enter(stack.len())?;
                let n = r.count()?;
                let children = if tag == 19 {
                    n.checked_mul(2).ok_or(E::CountOverflow)?
                } else {
                    n
                };
                limits.check(seen, children)?;
                let min_entry_bytes = match tag {
                    18 => 5,
                    19 => 2,
                    _ => 1,
                };
                r.check_container_bytes(n, min_entry_bytes)?;
                if n == 0 {
                    match tag {
                        16 => V::List(Vec::new()),
                        17 => V::Tuple(Vec::new()),
                        18 => V::Record(Vec::new()),
                        _ => V::Map(Vec::new()),
                    }
                } else {
                    let cap = n.min(1024);
                    stack.push(match tag {
                        16 | 17 => Frame::Seq(tag, n, Vec::with_capacity(cap)),
                        18 => {
                            let name = r.name()?;
                            Frame::Record(n, Vec::with_capacity(cap), HashSet::from([name]), name)
                        }
                        _ => Frame::Map(n, Vec::with_capacity(cap), HashSet::new(), None),
                    });
                    continue;
                }
            }
            20 | 23..=25 => {
                let case = if tag == 20 { r.name()? } else { "" };
                if tag == 23 || r.present()? {
                    limits.enter(stack.len())?;
                    stack.push(Frame::Wrap(tag, case));
                    continue;
                }
                match tag {
                    20 => V::Variant {
                        case: case.to_owned(),
                        payload: None,
                    },
                    24 => V::Result(Ok(None)),
                    _ => V::Result(Err(None)),
                }
            }
            21 => V::Enum(r.name()?.to_owned()),
            22 => V::Option(None),
            26 => {
                let n = r.count()?;
                limits.check(seen, n)?;
                r.check_container_bytes(n, 4)?;
                seen += n;
                let mut names = HashSet::new();
                let mut flags = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let name = r.name()?;
                    if !names.insert(name) {
                        return Err(E::InvalidFlags);
                    }
                    flags.push(name.to_owned());
                }
                V::Flags(flags)
            }
            27 => {
                if !limits.allow_resources {
                    return Err(E::ResourceForbidden);
                }
                let ownership = match r.byte()? {
                    0 => WitResourceOwnership::Borrow,
                    1 => WitResourceOwnership::Own,
                    b => return Err(E::ResourceInvalid(b)),
                };
                V::ResourceHandle(WitResourceHandle {
                    ownership,
                    type_id: r.u32()?,
                    rep_id: r.u32()?,
                    generation: u64::from_le_bytes(r.array()?),
                })
            }
            b => return Err(E::UnknownTag(b)),
        };
        loop {
            value = match stack.pop() {
                None => {
                    return if r.0.is_empty() {
                        Ok(value)
                    } else {
                        Err(E::TrailingData)
                    };
                }
                Some(Frame::Seq(tag, n, mut xs)) => {
                    xs.push(value);
                    if xs.len() < n {
                        stack.push(Frame::Seq(tag, n, xs));
                        continue 'read;
                    }
                    if tag == 16 { V::List(xs) } else { V::Tuple(xs) }
                }
                Some(Frame::Record(n, mut xs, mut names, name)) => {
                    xs.push((name.to_owned(), value));
                    if xs.len() < n {
                        let next = r.name()?;
                        if !names.insert(next) {
                            return Err(E::DuplicateField(next.to_owned()));
                        }
                        stack.push(Frame::Record(n, xs, names, next));
                        continue 'read;
                    }
                    V::Record(xs)
                }
                Some(Frame::Map(n, mut xs, mut keys, pending)) => {
                    if let Some(key) = pending {
                        xs.push((key, value));
                        if xs.len() < n {
                            stack.push(Frame::Map(n, xs, keys, None));
                            continue 'read;
                        }
                        V::Map(xs)
                    } else {
                        if !keys.insert(map_key(&value)?) {
                            return Err(E::DuplicateMapKey);
                        }
                        stack.push(Frame::Map(n, xs, keys, Some(value)));
                        continue 'read;
                    }
                }
                Some(Frame::Wrap(tag, case)) => {
                    let payload = Some(Box::new(value));
                    match tag {
                        20 => V::Variant {
                            case: case.to_owned(),
                            payload,
                        },
                        23 => V::Option(payload),
                        24 => V::Result(Ok(payload)),
                        _ => V::Result(Err(payload)),
                    }
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WitValue as V;
    use super::*;

    #[test]
    fn impossible_container_counts_fail_byte_preflight() {
        let limits = WitCodecLimits::default();
        for tag in [16, 17, 18, 19, 26] {
            for suffix in ["", "ffffffff"] {
                // Even a malformed first entry must lose to the byte preflight.
                let bytes = frame(&format!("{tag:02x}0a000000{suffix}"));
                assert!(matches!(
                    decode_wit_value(&bytes, &limits),
                    Err(E::UnexpectedEof)
                ));
            }
        }
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        chunks
            .iter()
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("ASCII hex");
                u8::from_str_radix(digits, 16).expect("valid hex pair")
            })
            .collect()
    }

    fn frame(body: &str) -> Vec<u8> {
        decode_hex(&format!("5457495401{body}"))
    }

    fn nested(depth: usize) -> V {
        (0..depth).fold(V::Unit, |value, _| V::List(vec![value]))
    }

    fn nested_wire(depth: usize) -> Vec<u8> {
        frame(&format!("{}00", "1001000000".repeat(depth)))
    }

    fn handle(ownership: WitResourceOwnership) -> V {
        V::ResourceHandle(WitResourceHandle {
            ownership,
            type_id: 1,
            rep_id: 2,
            generation: 3,
        })
    }

    fn check_wire(value: &V, bytes: &[u8], limits: &WitCodecLimits) {
        assert_eq!(encode_wit_value(value, limits).expect("encode"), bytes);
        assert_eq!(&decode_wit_value(bytes, limits).expect("decode"), value);
    }

    fn reject_decode(bytes: &[u8], limits: &WitCodecLimits, category: &str) {
        let err = decode_wit_value(bytes, limits).expect_err("invalid input accepted");
        assert_eq!(err.category(), category, "input length {}", bytes.len());
    }

    fn reject_both(value: &V, bytes: &[u8], limits: &WitCodecLimits, category: &str) {
        let err = encode_wit_value(value, limits).expect_err("invalid value accepted");
        assert_eq!(err.category(), category);
        reject_decode(bytes, limits, category);
    }

    #[test]
    fn golden_scalars() {
        let limits = WitCodecLimits::default().with_allow_non_finite(true);
        let check = |v: V, hex: &str| check_wire(&v, &frame(hex), &limits);
        check(V::Unit, "00");
        check(V::Bool(false), "01");
        check(V::Bool(true), "02");
        check(V::S8(i8::MIN), "0380");
        check(V::S8(i8::MAX), "037f");
        check(V::S16(i16::MIN), "040080");
        check(V::S16(i16::MAX), "04ff7f");
        check(V::S32(i32::MIN), "0500000080");
        check(V::S32(i32::MAX), "05ffffff7f");
        check(V::S64(i64::MIN), "060000000000000080");
        check(V::S64(i64::MAX), "06ffffffffffffff7f");
        check(V::U8(0), "0700");
        check(V::U8(u8::MAX), "07ff");
        check(V::U16(0), "080000");
        check(V::U16(u16::MAX), "08ffff");
        check(V::U32(0), "0900000000");
        check(V::U32(u32::MAX), "09ffffffff");
        check(V::U64(0), "0a0000000000000000");
        check(V::U64(1 << 63), "0a0000000000000080");
        check(V::U64(u64::MAX), "0affffffffffffffff");
        check(V::F32(-0.0), "0b00000080");
        check(V::F32(f32::INFINITY), "0b0000807f");
        check(V::F32(f32::NEG_INFINITY), "0b000080ff");
        check(
            V::F32(f32::from_bits(CANONICAL_F32_QNAN_BITS)),
            "0b0000c07f",
        );
        check(V::F64(-0.0), "0c0000000000000080");
        check(V::F64(f64::INFINITY), "0c000000000000f07f");
        check(V::F64(f64::NEG_INFINITY), "0c000000000000f0ff");
        check(
            V::F64(f64::from_bits(CANONICAL_F64_QNAN_BITS)),
            "0c000000000000f87f",
        );
        check(V::Char('A'), "0d41000000");
        check(V::Char('🚀'), "0d80f60100");
        check(V::String(String::new()), "0e00000000");
        check(V::String("café🦀".into()), "0e09000000636166c3a9f09fa680");
        check(V::Bytes(vec![]), "0f00000000");
        check(
            V::Bytes(vec![0, 255, 222, 173, 190, 239]),
            "0f0600000000ffdeadbeef",
        );
        assert_ne!(V::F32(-0.0), V::F32(0.0));
        assert_ne!(V::F64(-0.0), V::F64(0.0));
    }

    #[test]
    fn golden_composites_and_resources() {
        let limits = WitCodecLimits::default();
        let check = |v: V, hex: &str| check_wire(&v, &frame(hex), &limits);
        let some = |v| V::Option(Some(Box::new(v)));
        check(V::List(vec![]), "1000000000");
        check(
            V::List(vec![
                V::Unit,
                V::Bool(true),
                V::S8(-2),
                V::List(vec![V::String("x".into())]),
            ]),
            "1004000000000203fe10010000000e0100000078",
        );
        check(
            V::Tuple(vec![V::U16(513), V::Char('A'), V::Bool(false)]),
            "11030000000801020d4100000001",
        );
        check(
            V::Record(vec![
                ("id".into(), V::U32(0x0102_0304)),
                ("name".into(), V::String("Ada".into())),
            ]),
            "12020000000200000069640904030201040000006e616d650e03000000416461",
        );
        let point = V::Record(vec![("x".into(), V::S16(-2)), ("y".into(), V::S16(3))]);
        check(
            V::Record(vec![("p".into(), point), ("ok".into(), V::Bool(true))]),
            "120200000001000000701202000000010000007804feff0100000079040300020000006f6b02",
        );
        check(
            V::Map(vec![
                (V::String("b".into()), V::U8(2)),
                (V::String("a".into()), V::U8(1)),
            ]),
            "13020000000e010000006207020e01000000610701",
        );
        check(
            V::Map(vec![
                (V::S32(-1), V::String("x".into())),
                (V::S32(7), V::String("y".into())),
            ]),
            "130200000005ffffffff0e010000007805070000000e0100000079",
        );
        check(
            V::Variant {
                case: "idle".into(),
                payload: None,
            },
            "140400000069646c6500",
        );
        check(
            V::Variant {
                case: "data".into(),
                payload: Some(Box::new(V::U16(4660))),
            },
            "14040000006461746101083412",
        );
        check(V::Enum("green".into()), "1505000000677265656e");
        check(V::Option(None), "16");
        check(some(V::U8(42)), "17072a");
        check(some(V::Unit), "1700");
        check(some(V::Option(None)), "1716");
        check(some(some(V::U8(7))), "17170707");
        check(V::Result(Ok(None)), "1800");
        check(V::Result(Ok(Some(Box::new(V::S32(42))))), "1801052a000000");
        check(V::Result(Ok(Some(Box::new(V::Unit)))), "180100");
        check(V::Result(Err(None)), "1900");
        check(
            V::Result(Err(Some(Box::new(V::String("oops".into()))))),
            "19010e040000006f6f7073",
        );
        check(V::Flags(vec![]), "1a00000000");
        check(
            V::Flags(vec!["read".into(), "write".into()]),
            "1a020000000400000072656164050000007772697465",
        );
        check(
            V::List(vec![V::U16(1), V::U16(258), V::U16(65535)]),
            "100300000008010008020108ffff",
        );
        check_wire(&nested(64), &nested_wire(64), &limits);
        let live = WitCodecLimits::default().with_allow_resources(true);
        check_wire(
            &handle(WitResourceOwnership::Borrow),
            &frame("1b0001000000020000000300000000000000"),
            &live,
        );
        let own = V::ResourceHandle(WitResourceHandle {
            ownership: WitResourceOwnership::Own,
            type_id: 0x0102_0304,
            rep_id: 0x0506_0708,
            generation: 0x090a_0b0c_0d0e_0f10,
        });
        check_wire(&own, &frame("1b010403020108070605100f0e0d0c0b0a09"), &live);
    }

    #[test]
    fn golden_invalid_decode_vectors() {
        let limits = WitCodecLimits::default()
            .with_allow_resources(false)
            .with_allow_non_finite(true);
        let bad = |hex: &str, category: &str| reject_decode(&frame(hex), &limits, category);
        reject_decode(&[], &limits, "unexpected-eof");
        reject_decode(&decode_hex("585749540100"), &limits, "bad-magic");
        reject_decode(&decode_hex("545749540200"), &limits, "unsupported-version");
        reject_decode(&decode_hex("54574954"), &limits, "unexpected-eof");
        bad("06ffffffffffffff", "unexpected-eof");
        bad("0000", "trailing-data");
        bad("ff", "unknown-tag");
        bad("1c0300000008010008020108ffff", "unknown-tag");
        bad("140400000069646c6502", "invalid-presence");
        bad("1802", "invalid-presence");
        let live = WitCodecLimits::default().with_allow_resources(true);
        reject_decode(
            &frame("1b0201000000020000000300000000000000"),
            &live,
            "resource-invalid",
        );
        bad("0b0100807f", "noncanonical-nan");
        bad("0b0100c07f", "noncanonical-nan");
        bad("0c010000000000f07f", "noncanonical-nan");
        bad("0c010000000000f87f", "noncanonical-nan");
        let finite = WitCodecLimits::default().with_allow_non_finite(false);
        reject_both(
            &V::F64(f64::INFINITY),
            &frame("0c000000000000f07f"),
            &finite,
            "non-finite",
        );
        reject_decode(&frame("0c000000000000f87f"), &finite, "non-finite");
        bad("0d00d80000", "invalid-char");
        bad("0d00001100", "invalid-char");
        bad("0e01000000ff", "invalid-utf8");
        bad("120100000001000000ff00", "invalid-utf8");
        bad("1202000000010000007800010000007800", "duplicate-field");
        bad(
            "13020000000e0100000078000e010000007800",
            "duplicate-map-key",
        );
        bad("1a0200000001000000780100000078", "invalid-flags");
        bad("1b0001000000020000000300000000000000", "resource-forbidden");
        reject_decode(&nested_wire(65), &limits, "depth-limit");
        reject_decode(
            &frame("00"),
            &WitCodecLimits::default().with_max_bytes(5),
            "byte-limit",
        );
        reject_decode(
            &frame("13010000000200"),
            &WitCodecLimits::default().with_max_items(2),
            "item-limit",
        );
        bad("10ffffffff", "item-limit");
        bad("0fffffffff", "unexpected-eof");
    }

    #[test]
    fn exact_depth_byte_and_item_boundaries() {
        assert_eq!(DEFAULT_MAX_DEPTH, 64);
        assert_eq!(DEFAULT_MAX_BYTES, 4_194_304);
        assert_eq!(DEFAULT_MAX_ITEMS, 65_536);
        let limits = WitCodecLimits::default();
        check_wire(&nested(64), &nested_wire(64), &limits);
        reject_both(&nested(65), &nested_wire(65), &limits, "depth-limit");
        let bytes = WitCodecLimits::default().with_max_bytes(6);
        check_wire(&V::Unit, &frame("00"), &bytes);
        reject_both(&V::U8(1), &frame("0701"), &bytes, "byte-limit");
        let items = WitCodecLimits::default().with_max_items(3);
        check_wire(&V::List(vec![V::Unit; 2]), &frame("10020000000000"), &items);
        reject_both(
            &V::List(vec![V::Unit; 3]),
            &frame("1003000000000000"),
            &items,
            "item-limit",
        );
        let flags = V::Flags(vec!["a".into(), "b".into()]);
        let wire = frame("1a0200000001000000610100000062");
        check_wire(&flags, &wire, &items);
        reject_both(
            &flags,
            &wire,
            &WitCodecLimits::default().with_max_items(2),
            "item-limit",
        );
    }

    #[test]
    fn canonicalize_nan_payloads() {
        let limits = WitCodecLimits::default().with_allow_non_finite(true);
        for (value, hex) in [
            (V::F32(f32::from_bits(0x7fc0_0001)), "0b0000c07f"),
            (
                V::F64(f64::from_bits(0x7ff8_0000_0000_0001)),
                "0c000000000000f87f",
            ),
        ] {
            assert_eq!(
                encode_wit_value(&value, &limits).expect("encode NaN"),
                frame(hex)
            );
        }
    }

    fn check_keys(keys: Vec<V>, error: Option<&str>) {
        let limits = WitCodecLimits::default().with_allow_non_finite(true);
        let mut wire = frame("13");
        wire.extend_from_slice(&u32::try_from(keys.len()).expect("key count").to_le_bytes());
        for key in &keys {
            wire.extend_from_slice(&encode_wit_value(key, &limits).expect("scalar value")[5..]);
            wire.push(0);
        }
        let map = V::Map(keys.into_iter().map(|key| (key, V::Unit)).collect());
        match error {
            Some(category) => reject_both(&map, &wire, &limits, category),
            None => check_wire(&map, &wire, &limits),
        }
    }

    #[test]
    fn cross_language_map_keys() {
        let duplicate = Some("duplicate-map-key");
        check_keys(vec![V::S64(1), V::Bool(true)], duplicate);
        check_keys(vec![V::S64(1), V::U64(1)], duplicate);
        check_keys(vec![V::F64(-0.0), V::F64(0.0)], duplicate);
        check_keys(vec![V::F64(1.0), V::S64(1)], duplicate);
        let exact = 9_007_199_254_740_994.0;
        check_keys(
            vec![V::S64(9_007_199_254_740_994), V::F64(exact)],
            duplicate,
        );
        check_keys(
            vec![V::U64(9_007_199_254_740_994), V::F64(exact)],
            duplicate,
        );
        let adjacent = 9_007_199_254_740_992.0;
        check_keys(vec![V::S64(9_007_199_254_740_993), V::F64(adjacent)], None);
        check_keys(vec![V::U64(9_007_199_254_740_993), V::F64(adjacent)], None);
        check_keys(vec![V::Char('x'), V::String("x".into())], duplicate);
        check_keys(vec![V::F64(f64::NAN)], Some("invalid-map-key"));
        check_keys(vec![V::List(vec![])], Some("invalid-map-key"));
    }

    #[test]
    fn nul_is_allowed_only_in_ordinary_strings() {
        let limits = WitCodecLimits::default();
        let name = "a\0b";
        check_wire(&V::String(name.into()), &frame("0e03000000610062"), &limits);
        for (value, hex) in [
            (
                V::Record(vec![(name.into(), V::Unit)]),
                "12010000000300000061006200",
            ),
            (V::Flags(vec![name.into()]), "1a0100000003000000610062"),
            (V::Enum(name.into()), "1503000000610062"),
        ] {
            reject_both(&value, &frame(hex), &limits, "invalid-identifier");
        }
    }

    #[test]
    fn callback_and_persistent_limits() {
        assert_eq!(CALLBACK_MAX_BYTES, 1_048_576);
        let callback = WitCodecLimits::live_callback();
        let reflect = WitCodecLimits::live_reflection();
        let value = V::List(vec![handle(WitResourceOwnership::Borrow)]);
        let wire = frame("10010000001b0001000000020000000300000000000000");
        check_wire(&value, &wire, &reflect);
        reject_both(&value, &wire, &callback, "resource-forbidden");
        reject_both(
            &value,
            &wire,
            &WitCodecLimits::persistent(),
            "resource-forbidden",
        );
        for size in [CALLBACK_MAX_BYTES, CALLBACK_MAX_BYTES + 1] {
            let blob = V::Bytes(vec![0; size - 10]);
            let bytes = encode_wit_value(&blob, &WitCodecLimits::default()).expect("blob");
            assert_eq!(bytes.len(), size);
            if size == CALLBACK_MAX_BYTES {
                check_wire(&blob, &bytes, &callback);
            } else {
                reject_both(&blob, &bytes, &callback, "byte-limit");
            }
        }
    }

    #[test]
    fn all_reserved_tags_are_rejected() {
        let limits = WitCodecLimits::default();
        for tag in 0x1c..=0xff {
            reject_decode(&[b'T', b'W', b'I', b'T', 1, tag], &limits, "unknown-tag");
        }
    }

    #[test]
    fn deep_equality_encoding_and_drop_are_stack_safe() {
        let a = nested(2_000);
        let b = nested(2_000);
        assert!(a == b);
        let err = encode_wit_value(&a, &WitCodecLimits::default()).expect_err("depth exceeded");
        assert_eq!(err.category(), "depth-limit");
        drop(a);
        drop(b);
    }
}
