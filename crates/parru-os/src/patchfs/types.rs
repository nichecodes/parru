//! Core value types, patch operations, conflict records, and canonical encoding
//! for Parru's non-POSIX, non-FUSE byte-span patch filesystem.
//!
//! All types uphold the Pijul / `jneem/ojo` / `atomicdotdev` invariants:
//! - Uniform byte streams only (zero plaintext-vs-binary distinction).
//! - Exact byte-span vertices `(change_id, start_off, end_off)` (zero line unit).
//! - Structured graph conflicts (zero inline `<<<<<<<` conflict markers).

use crate::{AccessMode, BytePath, ErrorCode, Quota, VfsError};
use std::{
    error::Error,
    fmt,
    ops::{BitAnd, BitOr, BitOrAssign},
    path::PathBuf,
};

/// Sentinel `start_off` for a newly created node's zero-length root anchor vertex
/// (with `op_index = 0`). Real payload bytes in a change always start at `0`.
pub const ROOT_SENTINEL_OFF: u64 = u64::MAX - 1;

/// Sentinel `start_off` for a newly created node's zero-length end anchor vertex
/// (with `op_index = 0`).
pub const END_SENTINEL_OFF: u64 = u64::MAX;

/// Canonical binary magic header for serialized `ChangeRecord` blobs stored in
/// `fjall`'s `change_blobs` keyspace.
const CHANGE_BLOB_MAGIC: &[u8; 4] = b"TFS2";

/// Stable error categories aligned 1:1 with `parru:patchfs/channel.error-code`
/// in `wit/runtime/deps/parru-patchfs.wit`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchErrorCode {
    AccessDenied,
    AlreadyExists,
    Cancelled,
    Conflict,
    Corrupt,
    InvalidInput,
    InvalidRevision,
    IsDirectory,
    NotDirectory,
    NotEmpty,
    NotFound,
    Overflow,
    QuotaExceeded,
    ReadOnly,
    StaleHandle,
    Storage,
    Unsupported,
}

impl From<ErrorCode> for PatchErrorCode {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::AccessDenied => Self::AccessDenied,
            ErrorCode::AlreadyExists => Self::AlreadyExists,
            ErrorCode::Cancelled => Self::Cancelled,
            ErrorCode::Corrupt => Self::Corrupt,
            ErrorCode::DirectoryNotEmpty => Self::NotEmpty,
            ErrorCode::InvalidInput => Self::InvalidInput,
            ErrorCode::IsDirectory => Self::IsDirectory,
            ErrorCode::NotDirectory => Self::NotDirectory,
            ErrorCode::NotFound => Self::NotFound,
            ErrorCode::Overflow => Self::Overflow,
            ErrorCode::QuotaExceeded => Self::QuotaExceeded,
            ErrorCode::ReadOnly => Self::ReadOnly,
            ErrorCode::StaleHandle => Self::StaleHandle,
            ErrorCode::Storage => Self::Storage,
            ErrorCode::Unsupported => Self::Unsupported,
        }
    }
}

/// Typed patch-FS failure with retained diagnostic context and optional source error.
#[derive(Debug)]
pub struct PatchError {
    code: PatchErrorCode,
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl PatchError {
    pub fn new(code: PatchErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            source: None,
        }
    }

    pub fn with_source(
        code: PatchErrorCode,
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    pub const fn code(&self) -> PatchErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.message, self.code)
    }
}

impl Error for PatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|err| err as _)
    }
}

impl From<VfsError> for PatchError {
    fn from(error: VfsError) -> Self {
        let code = PatchErrorCode::from(error.code());
        let message = error.to_string();
        Self::with_source(code, message, error)
    }
}

pub type PatchResult<T> = std::result::Result<T, PatchError>;

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex_32(raw: &str, label: &str) -> PatchResult<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            format!(
                "{label} hex string must be 64 hex chars, got {}",
                trimmed.len()
            ),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2], label)?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1], label)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8, label: &str) -> PatchResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            format!("invalid hex character 0x{other:02x} in {label}"),
        )),
    }
}

/// 32-byte BLAKE3 cryptographic digest identifying an immutable patch change.
#[derive(Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChangeId([u8; 32]);

impl ChangeId {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> PatchResult<Self> {
        let arr: [u8; 32] = slice.try_into().map_err(|_| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                format!("change_id must be 32 bytes, got {}", slice.len()),
            )
        })?;
        Ok(Self(arr))
    }

    pub fn from_hex(hex: &str) -> PatchResult<Self> {
        Ok(Self(decode_hex_32(hex, "change_id")?))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl std::str::FromStr for ChangeId {
    type Err = PatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Debug for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChangeId({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte BLAKE3 content hash keying an immutable FastCDC chunk in `fjall`.
#[derive(Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChunkHash([u8; 32]);

impl ChunkHash {
    /// Sentinel hash used strictly by zero-length anchor vertices (`len == 0`).
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn compute(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> PatchResult<Self> {
        let arr: [u8; 32] = slice.try_into().map_err(|_| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                format!("chunk_hash must be 32 bytes, got {}", slice.len()),
            )
        })?;
        Ok(Self(arr))
    }

    pub fn from_hex(hex: &str) -> PatchResult<Self> {
        Ok(Self(decode_hex_32(hex, "chunk_hash")?))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl std::str::FromStr for ChunkHash {
    type Err = PatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Debug for ChunkHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChunkHash({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for ChunkHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte Merkle/Sanakirja-style cryptographic hash of a channel's live graph state.
#[derive(Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StateHash([u8; 32]);

impl StateHash {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(hex: &str) -> PatchResult<Self> {
        Ok(Self(decode_hex_32(hex, "state_hash")?))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl std::str::FromStr for StateHash {
    type Err = PatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Debug for StateHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StateHash({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for StateHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Monotonic channel identifier matching `channels.channel_id` (`UBIGINT`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChannelId(u64);

impl ChannelId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Capability-scoped open stream handle identifier enforced against
/// `Quota::max_open_handles` on [`crate::patchfs::PatchFsEngine`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PatchFsHandleId(u64);

impl PatchFsHandleId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PatchFsHandleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Primary key `(change_id, start_off)` anchoring a vertex in `vertices` and `edges`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VertexAnchor {
    pub change_id: ChangeId,
    pub start_off: u64,
}

impl VertexAnchor {
    pub const fn new(change_id: ChangeId, start_off: u64) -> Self {
        Self {
            change_id,
            start_off,
        }
    }

    /// Allocates a unique zero-length root sentinel anchor for `op_index` within `change_id`.
    pub fn node_root_for_op(change_id: ChangeId, op_index: u64) -> PatchResult<Self> {
        let delta = op_index.checked_mul(2).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "node root sentinel index overflow",
            )
        })?;
        let off = ROOT_SENTINEL_OFF.checked_sub(delta).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "node root sentinel offset underflow",
            )
        })?;
        Ok(Self::new(change_id, off))
    }

    /// Derives the paired zero-length end sentinel anchor for a node root anchor.
    pub fn paired_node_end(self) -> PatchResult<Self> {
        let end_off = self.start_off.checked_add(1).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "node end sentinel offset overflow",
            )
        })?;
        Ok(Self::new(self.change_id, end_off))
    }
}

/// Exact byte-span vertex `(change_id, start_off, end_off)` in the patch graph.
///
/// Always satisfies `end_off >= start_off` without line or UTF-8 assumptions.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VertexId {
    pub change_id: ChangeId,
    pub start_off: u64,
    pub end_off: u64,
}

impl VertexId {
    pub fn new(change_id: ChangeId, start_off: u64, end_off: u64) -> PatchResult<Self> {
        if end_off < start_off {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!("vertex end_off ({end_off}) < start_off ({start_off})"),
            ));
        }
        Ok(Self {
            change_id,
            start_off,
            end_off,
        })
    }

    pub const fn zero_len(anchor: VertexAnchor) -> Self {
        Self {
            change_id: anchor.change_id,
            start_off: anchor.start_off,
            end_off: anchor.start_off,
        }
    }

    pub const fn anchor(&self) -> VertexAnchor {
        VertexAnchor {
            change_id: self.change_id,
            start_off: self.start_off,
        }
    }

    pub const fn len(&self) -> u64 {
        self.end_off - self.start_off
    }

    pub const fn is_empty(&self) -> bool {
        self.end_off == self.start_off
    }

    pub const fn contains_strictly(&self, offset: u64) -> bool {
        offset > self.start_off && offset < self.end_off
    }
}

/// Sub-slice reference into an immutable `fjall` FastCDC payload chunk.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChunkSlice {
    pub chunk_hash: ChunkHash,
    pub chunk_off: u64,
    pub len: u64,
}

impl ChunkSlice {
    pub const fn empty() -> Self {
        Self {
            chunk_hash: ChunkHash::ZERO,
            chunk_off: 0,
            len: 0,
        }
    }

    pub const fn full(chunk_hash: ChunkHash, len: u64) -> Self {
        Self {
            chunk_hash,
            chunk_off: 0,
            len,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Splits this chunk slice at `local_off` (`0 < local_off < self.len`)
    /// without copying any payload bytes.
    pub fn split_at(&self, local_off: u64) -> PatchResult<(Self, Self)> {
        if local_off == 0 || local_off >= self.len {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "chunk slice split offset {local_off} out of strict interior (0..{})",
                    self.len
                ),
            ));
        }
        let right_off = self.chunk_off.checked_add(local_off).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "chunk_off overflow during split")
        })?;
        let left = Self {
            chunk_hash: self.chunk_hash,
            chunk_off: self.chunk_off,
            len: local_off,
        };
        let right = Self {
            chunk_hash: self.chunk_hash,
            chunk_off: right_off,
            len: self.len - local_off,
        };
        Ok((left, right))
    }
}

/// Full vertex metadata row matching DuckDB `vertices`
/// `(change_id, start_off, end_off, chunk_hash, chunk_off)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VertexRecord {
    pub id: VertexId,
    pub chunk: ChunkSlice,
}

impl VertexRecord {
    pub fn new(id: VertexId, chunk: ChunkSlice) -> PatchResult<Self> {
        if id.len() != chunk.len {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "vertex span length ({}) != chunk slice length ({})",
                    id.len(),
                    chunk.len
                ),
            ));
        }
        Ok(Self { id, chunk })
    }

    pub const fn zero_len_sentinel(anchor: VertexAnchor) -> Self {
        Self {
            id: VertexId::zero_len(anchor),
            chunk: ChunkSlice::empty(),
        }
    }

    /// Splits `[start_off, end_off)` at interior byte offset `split_off`
    /// (`start_off < split_off < end_off`) without copying any `fjall` bytes.
    pub fn split_at(&self, split_off: u64) -> PatchResult<(Self, Self)> {
        if !self.id.contains_strictly(split_off) {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "split_off ({split_off}) is not strictly inside [{}, {})",
                    self.id.start_off, self.id.end_off
                ),
            ));
        }
        let local_off = split_off - self.id.start_off;
        let (left_chunk, right_chunk) = self.chunk.split_at(local_off)?;
        let left_id = VertexId::new(self.id.change_id, self.id.start_off, split_off)?;
        let right_id = VertexId::new(self.id.change_id, split_off, self.id.end_off)?;
        Ok((
            Self {
                id: left_id,
                chunk: left_chunk,
            },
            Self {
                id: right_id,
                chunk: right_chunk,
            },
        ))
    }
}

/// Directed patch-edge bitmask matching `edges.edge_flag` in
/// `sql/patchfs_schema.sql` and `docs/architecture/parru-spec.md`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EdgeFlags(u8);

impl EdgeFlags {
    pub const EMPTY: Self = Self(0x00);
    pub const ALIVE: Self = Self(0x01);
    pub const DELETED: Self = Self(0x02);
    pub const FOLDER: Self = Self(0x04);
    pub const CONFLICT: Self = Self(0x08);
    pub const ZOMBIE: Self = Self(0x10);
    pub const ORDER_CYCLE: Self = Self(0x20);
    pub const BLOCK: Self = Self(0x40);

    /// Bitmask `(0x08 | 0x10 | 0x20 = 56)` matching SQL `(edge_flag & 56) <> 0`.
    pub const CONFLICT_MASK: Self = Self(0x08 | 0x10 | 0x20);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn is_conflict(self) -> bool {
        self.intersects(Self::CONFLICT_MASK)
    }
}

impl BitOr for EdgeFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for EdgeFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for EdgeFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Directed patch-graph edge matching a row in DuckDB `edges`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EdgeRecord {
    pub node_root: VertexAnchor,
    pub from: VertexAnchor,
    pub to: VertexAnchor,
    pub flags: EdgeFlags,
    pub introduced_by: ChangeId,
}

/// Non-POSIX node taxonomy matching `wit/runtime/deps/parru-patchfs.wit` (`node-kind`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum NodeKind {
    ByteStream = 1,
    Directory = 2,
}

impl NodeKind {
    pub fn from_u8(raw: u8) -> PatchResult<Self> {
        match raw {
            1 => Ok(Self::ByteStream),
            2 => Ok(Self::Directory),
            other => Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("unknown node_kind tag {other}"),
            )),
        }
    }
}

/// Metadata describing a branchable channel matching `channels` & `channel-info`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelInfo {
    pub id: ChannelId,
    pub token: String,
    pub name: String,
    pub access: AccessMode,
    pub head_state: StateHash,
    pub parent_channel: Option<ChannelId>,
    pub created_unix_ns: i64,
}

/// Point-in-time snapshot receipt matching `channel_snapshots` & `snapshot-info`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotInfo {
    pub snapshot_id: u64,
    pub snapshot_uuid: uuid::Uuid,
    pub channel_id: ChannelId,
    pub state_hash: StateHash,
    pub label: Option<String>,
    pub created_unix_ns: i64,
}

impl SnapshotInfo {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "snapshot_id": self.snapshot_id,
            "snapshot_uuid": self.snapshot_uuid.to_string(),
            "channel_id": self.channel_id.get(),
            "state_hash": self.state_hash.to_hex(),
            "label": self.label,
            "created_unix_ns": self.created_unix_ns,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

/// Immutable point-in-time path entry captured for CoW `restore_snapshot`.
///
/// Stores zero payload bytes — only canonical path, node kind, logical byte
/// length, and ordered [`ChunkSlice`] pointers into snapshot-pinned `fjall` chunks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotEntry {
    pub path: BytePath,
    pub kind: NodeKind,
    pub byte_length: u64,
    pub slices: Vec<ChunkSlice>,
}

/// Encodes an ordered slice of [`ChunkSlice`] pointers into canonical little-endian
/// binary form (exact 48 bytes per slice: `chunk_hash[32] || chunk_off[8] || len[8]`).
pub fn encode_chunk_slices(slices: &[ChunkSlice]) -> Vec<u8> {
    let mut out = Vec::with_capacity(slices.len().saturating_mul(48));
    for slice in slices {
        out.extend_from_slice(slice.chunk_hash.as_slice());
        out.extend_from_slice(&slice.chunk_off.to_le_bytes());
        out.extend_from_slice(&slice.len.to_le_bytes());
    }
    out
}

/// Decodes canonical binary [`ChunkSlice`] pointers previously encoded via
/// [`encode_chunk_slices`].
pub fn decode_chunk_slices(raw: &[u8]) -> PatchResult<Vec<ChunkSlice>> {
    let (chunks, remainder) = raw.as_chunks::<48>();
    if !remainder.is_empty() {
        return Err(PatchError::new(
            PatchErrorCode::Corrupt,
            format!(
                "snapshot slices blob length ({}) is not a multiple of 48 bytes",
                raw.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let chunk_hash = ChunkHash::try_from_slice(&chunk[0..32])?;
        let chunk_off =
            u64::from_le_bytes(chunk[32..40].try_into().map_err(|_| {
                PatchError::new(PatchErrorCode::Corrupt, "failed to decode chunk_off")
            })?);
        let len = u64::from_le_bytes(
            chunk[40..48]
                .try_into()
                .map_err(|_| PatchError::new(PatchErrorCode::Corrupt, "failed to decode len"))?,
        );
        out.push(ChunkSlice {
            chunk_hash,
            chunk_off,
            len,
        });
    }
    Ok(out)
}

/// Non-POSIX metadata for a byte stream or directory in `tree_index`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStat {
    pub path: BytePath,
    pub kind: NodeKind,
    pub byte_length: u64,
    pub root_vertex: VertexId,
    pub latest_change: ChangeId,
    pub modified_unix_ns: i64,
    pub has_conflicts: bool,
}

/// Directory listing entry aligned with `parru:patchfs/channel.tree-entry`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeEntry {
    /// Immediate component name bytes (no `/` or NUL).
    pub name: Vec<u8>,
    /// Full normalized channel-relative byte path.
    pub path: BytePath,
    pub stat: NodeStat,
}

/// Paginated directory listing result aligned with `parru:patchfs/channel.list-dir`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListDirPage {
    pub entries: Vec<TreeEntry>,
    /// Immediate component name cursor to pass to the next `list_dir` call when
    /// additional entries exist beyond this page.
    pub next_cursor: Option<Vec<u8>>,
}

/// Atomic byte-span splice request matching `parru:patchfs/channel.splice-op`.
///
/// Deletes `delete_len` bytes starting at `offset` and inserts `insert_bytes`
/// at `offset` with zero line or UTF-8 assumptions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByteSplice {
    pub offset: u64,
    pub delete_len: u64,
    pub insert_bytes: Vec<u8>,
}

impl ByteSplice {
    pub fn new(offset: u64, delete_len: u64, insert_bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            offset,
            delete_len,
            insert_bytes: insert_bytes.into(),
        }
    }

    pub fn insert(offset: u64, insert_bytes: impl Into<Vec<u8>>) -> Self {
        Self::new(offset, 0, insert_bytes)
    }

    pub fn delete(offset: u64, delete_len: u64) -> Self {
        Self::new(offset, delete_len, Vec::new())
    }
}

/// Graph-relative boundary anchor used so `PatchOp::Splice` commutes across
/// concurrent edits that shift logical byte offsets on sibling channels.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ContextAnchor {
    /// Logical start of the byte stream (anchored at `node_root`).
    NodeRoot(VertexAnchor),
    /// Logical end of the byte stream (anchored at the node's paired end sentinel).
    NodeEnd(VertexAnchor),
    /// Immediately after byte `end_off - 1` of change `change_id`.
    AfterSpanEnd { change_id: ChangeId, end_off: u64 },
    /// Immediately before byte `start_off` of change `change_id`.
    BeforeSpanStart { change_id: ChangeId, start_off: u64 },
}

/// Structured conflict taxonomy aligned 1:1 with `wit/runtime/deps/parru-patchfs.wit`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConflictKind {
    /// Concurrent non-commuting byte-span edits touching the same byte locus.
    ConcurrentEdit,
    /// Cyclic ordering edges introduced by concurrent insertions.
    OrderCycle,
    /// Zombie-byte conflict where one change edited/inserted into bytes deleted by another.
    ZombieResurrection,
    /// Concurrent directory/path topology mutations targeting the same path.
    TreeDivergence,
}

/// One competing branch/change side of a structured conflict record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConflictSide {
    pub change_id: ChangeId,
    /// Primary vertex span representing this competing side.
    pub vertex: VertexId,
    /// All contiguous vertices contributed by this competing side at the locus.
    pub vertices: Vec<VertexId>,
    /// Bounded raw leading bytes for inspection (never line-delimited).
    pub preview_bytes: Vec<u8>,
    /// Exact total byte length of this competing side.
    pub total_bytes: u64,
}

/// Structured conflict record exposed directly from the patch graph without
/// ever injecting inline `<<<<<<<` markers into byte-stream payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConflictRecord {
    pub conflict_id: u64,
    pub path: BytePath,
    pub node_root: VertexAnchor,
    pub kind: ConflictKind,
    /// Byte offset in the linearized view where the conflicting locus begins.
    pub byte_offset: u64,
    pub sides: Vec<ConflictSide>,
}

/// High-level resolution action passed to `PatchFsEngine::resolve_conflict`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConflictResolution {
    /// Keep the competing side introduced by `ChangeId` and tombstone losing side(s).
    KeepSide(ChangeId),
    /// Keep all competing alive sides in deterministic order and clear conflict flags.
    KeepBoth,
    /// Replace all competing sides at the conflict locus with explicit bytes.
    ReplaceWithBytes(Vec<u8>),
}

/// Graph-level resolution payload recorded inside `PatchOp::ResolveConflict`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConflictResolutionAction {
    KeepSide {
        winner: ChangeId,
        discard_spans: Vec<VertexId>,
        adopt_node_root: Option<VertexAnchor>,
        delete_path: bool,
    },
    KeepBoth,
    ReplaceWithVertices {
        discard_spans: Vec<VertexId>,
        left_context: ContextAnchor,
        right_context: ContextAnchor,
        replacement_vertices: Vec<VertexRecord>,
    },
}

/// Immutable graph-anchored patch operation recorded inside a `ChangeRecord`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatchOp {
    CreatePath {
        path: BytePath,
        kind: NodeKind,
        node_root: VertexAnchor,
        inserted_vertices: Vec<VertexRecord>,
    },
    Splice {
        path: BytePath,
        node_root: VertexAnchor,
        left_context: ContextAnchor,
        right_context: ContextAnchor,
        deleted_spans: Vec<VertexId>,
        inserted_vertices: Vec<VertexRecord>,
    },
    DeletePath {
        path: BytePath,
        node_root: VertexAnchor,
    },
    MovePath {
        from_path: BytePath,
        to_path: BytePath,
        node_root: VertexAnchor,
    },
    ResolveConflict {
        conflict_id: u64,
        path: BytePath,
        node_root: VertexAnchor,
        resolved_changes: Vec<ChangeId>,
        action: ConflictResolutionAction,
    },
}

/// Metadata supplied by callers when committing a change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeMetadata {
    pub author: String,
    pub run_id: String,
    pub commit_message: Option<String>,
    /// Canonical JSON object string stored into DuckDB 2.0 `metadata VARIANT`.
    pub metadata_json: Option<String>,
    pub timestamp_unix_ns: i64,
}

impl Default for ChangeMetadata {
    fn default() -> Self {
        Self {
            author: String::from("parru-host"),
            run_id: String::from("default"),
            commit_message: None,
            metadata_json: None,
            timestamp_unix_ns: 0,
        }
    }
}

/// Complete immutable patch change record persisted in `changes` and `change_blobs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeRecord {
    pub id: ChangeId,
    pub parent_deps: Vec<ChangeId>,
    pub timestamp_unix_ns: i64,
    pub author: String,
    pub run_id: String,
    pub commit_message: Option<String>,
    /// Optional canonical JSON provenance mapped to DuckDB 2.0 `VARIANT`.
    pub metadata_json: Option<String>,
    pub ops: Vec<PatchOp>,
}

/// Classification of a path difference between two channels.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ChannelDiffKind {
    Added,
    Deleted,
    Modified,
}

/// Cross-channel diff row aligned with `sql/patchfs_schema.sql` Template 3.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelDiffEntry {
    pub path: BytePath,
    pub kind: ChannelDiffKind,
    pub base_change: Option<ChangeId>,
    pub branch_change: Option<ChangeId>,
    pub base_bytes: Option<u64>,
    pub branch_bytes: Option<u64>,
}

/// Outcome returned by `PatchGraphStore::apply_change` and `PatchFsEngine::apply_change`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyOutcome {
    pub change_id: ChangeId,
    pub already_applied: bool,
    pub new_conflicts: Vec<ConflictRecord>,
    pub head_state: StateHash,
}

/// Immutable commit receipt aligned with `parru:patchfs/channel.patch-receipt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchReceipt {
    pub change_id: ChangeId,
    pub channel_state: StateHash,
    pub new_byte_length: u64,
    pub bytes_inserted: u64,
    pub bytes_deleted: u64,
}

/// Configuration for pure-Rust normalized FastCDC chunking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastCdcConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    pub normalization_level: u32,
}

impl Default for FastCdcConfig {
    /// Default bounds: 8 KiB min / 32 KiB avg / 128 KiB max (NC-2).
    fn default() -> Self {
        Self {
            min_size: 8 * 1024,
            avg_size: 32 * 1024,
            max_size: 128 * 1024,
            normalization_level: 2,
        }
    }
}

impl FastCdcConfig {
    /// Larger dataset preset matching `docs/architecture/parru-spec.md` §3.2
    /// (16 KiB min / 64 KiB avg / 256 KiB max, NC-2).
    pub const fn large_dataset() -> Self {
        Self {
            min_size: 16 * 1024,
            avg_size: 64 * 1024,
            max_size: 256 * 1024,
            normalization_level: 2,
        }
    }

    pub const fn new(min_size: usize, avg_size: usize, max_size: usize) -> Self {
        Self {
            min_size,
            avg_size,
            max_size,
            normalization_level: 2,
        }
    }

    pub fn validate(&self) -> PatchResult<()> {
        if self.min_size < 16 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "FastCDC min_size must be at least 16 bytes",
            ));
        }
        if self.min_size > self.avg_size || self.avg_size > self.max_size {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "FastCDC sizes must satisfy min ({}) <= avg ({}) <= max ({})",
                    self.min_size, self.avg_size, self.max_size
                ),
            ));
        }
        if self.normalization_level > 3 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "FastCDC normalization_level must be <= 3",
            ));
        }
        Ok(())
    }
}

/// Default per-workspace PatchFS logical byte quota (`1 GiB`).
pub const DEFAULT_MAX_WORKSPACE_BYTES: u64 = 1024 * 1024 * 1024;

/// High-level transaction/close-level durability mode for [`crate::patchfs::PatchFsEngine`].
///
/// Crash-durability contract (`D02-03` / `X1-07`):
/// - [`PatchFsDurability::Strict`] (default for all persistent workspaces):
///   Phase 1 (`fjall v4` `prepare_*`) commits chunks, canonical `ChangeRecord`,
///   and `KS_COORD_FENCE = PREPARED` with `DurabilityLevel::SyncAll` **before**
///   Phase 2 (`DuckDB`) publication begins; Phase 2 commits DuckDB and runs
///   `CHECKPOINT`; Phase 3 atomically persists complete `KS_OBJECT_HEADS`,
///   `KS_GRAGGLE_ADJ`, and `KS_COORD_FENCE = COMMITTED` with `SyncAll`.
///   Power-loss safe at every phase boundary; reopen reconciliation idempotently
///   reconstructs identical Phase-3 records or rolls back orphan prepares.
/// - [`PatchFsDurability::Ephemeral`] (opt-in strictly for throwaway offline
///   sandboxes): uses `DurabilityLevel::Buffer` and skips per-transaction
///   `fsync` and DuckDB `CHECKPOINT`. Does **not** guarantee power-loss
///   durability across OS crashes unless [`crate::patchfs::PatchFsEngine::sync_durable`]
///   is explicitly invoked.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PatchFsDurability {
    /// Strict durability (default): `fsync`s the `fjall v4` WAL
    /// (`DurabilityLevel::SyncAll`) on both Phase 1 prepare and Phase 3 commit
    /// and executes a DuckDB `CHECKPOINT` on every committing single operation
    /// (`upsert_path`, `splice_bytes`, `delete_path`, `move_path`,
    /// `create_directory`, `create_channel`, `fork_channel`, `create_snapshot`,
    /// `apply_change`, `unapply_change`, `resolve_conflict`) and once at the
    /// end of every atomic bulk batch (`upsert_batch`, `upsert_paths_batch`,
    /// `ensure_directories_batch`, `commit_batch`).
    #[default]
    Strict,
    /// Opt-in fast ephemeral mode strictly for throwaway offline sandboxes
    /// (one-shot `parru.run()`, fetch-only `dulwich`, offline PEP 517
    /// wheel builder): uses `fjall v4` `DurabilityLevel::Buffer` and skips
    /// per-transaction `fsync` and DuckDB `CHECKPOINT`.
    Ephemeral,
}

impl PatchFsDurability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Ephemeral => "ephemeral",
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Ephemeral => 1,
        }
    }

    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Ephemeral,
            _ => Self::Strict,
        }
    }
}

impl fmt::Display for PatchFsDurability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PatchFsDurability {
    type Err = PatchError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "ephemeral" => Ok(Self::Ephemeral),
            other => Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "unknown PatchFsDurability mode {other:?}; expected \"strict\" or \"ephemeral\""
                ),
            )),
        }
    }
}

/// Observed durability-barrier counters for [`crate::patchfs::PatchFsEngine`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PatchFsDurabilityStats {
    pub mode: PatchFsDurability,
    pub fjall_sync_all_commits: u64,
    pub fjall_buffer_commits: u64,
    pub duckdb_checkpoints: u64,
}

/// Single queued operation inside an atomic [`PatchFsBatch`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatchFsBatchOp {
    CreateDirectory {
        path: BytePath,
    },
    UpsertFile {
        path: BytePath,
        data: Vec<u8>,
    },
    DeletePath {
        path: BytePath,
    },
    MovePath {
        from_path: BytePath,
        to_path: BytePath,
    },
}

/// Builder for an atomic multi-operation PatchFS bulk batch committed in ONE
/// `ChangeRecord` (one FastCDC pass, one `fjall v4` 2PC commit, one DuckDB
/// transaction, and one durability barrier at batch end in `Strict` mode).
#[derive(Clone, Debug)]
pub struct PatchFsBatch {
    ops: Vec<PatchFsBatchOp>,
    ensure_parent_dirs: bool,
}

impl Default for PatchFsBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl PatchFsBatch {
    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            ensure_parent_dirs: true,
        }
    }

    pub fn with_ensure_parent_dirs(mut self, enabled: bool) -> Self {
        self.ensure_parent_dirs = enabled;
        self
    }

    pub fn ensure_parent_dirs(&self) -> bool {
        self.ensure_parent_dirs
    }

    pub fn create_directory(&mut self, path: BytePath) -> &mut Self {
        self.ops.push(PatchFsBatchOp::CreateDirectory { path });
        self
    }

    pub fn upsert_file(&mut self, path: BytePath, data: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(PatchFsBatchOp::UpsertFile {
            path,
            data: data.into(),
        });
        self
    }

    pub fn delete_path(&mut self, path: BytePath) -> &mut Self {
        self.ops.push(PatchFsBatchOp::DeletePath { path });
        self
    }

    pub fn move_path(&mut self, from_path: BytePath, to_path: BytePath) -> &mut Self {
        self.ops
            .push(PatchFsBatchOp::MovePath { from_path, to_path });
        self
    }

    pub fn push(&mut self, op: PatchFsBatchOp) -> &mut Self {
        self.ops.push(op);
        self
    }

    pub fn ops(&self) -> &[PatchFsBatchOp] {
        &self.ops
    }

    pub fn into_ops(self) -> Vec<PatchFsBatchOp> {
        self.ops
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Low-level durability policy for `fjall v4` 2PC fence commits.
///
/// Persistent workspaces created via [`PatchFsConfig::new`] default to
/// [`PatchFsDurability::Strict`] + [`DurabilityPolicy::StrictSyncAll`] so Phase 1
/// preparation is always durably `fsync`ed (`DurabilityLevel::SyncAll`) prior to
/// DuckDB publication (`D02-03` / `X1-07`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DurabilityPolicy {
    /// Ephemeral/buffered durability for throwaway sandboxes: Phase 1 and Phase 3
    /// use `DurabilityLevel::Buffer`; snapshot seals run `flush_all()` +
    /// `DurabilityLevel::SyncAll`. Not power-loss safe across OS crash without
    /// [`PatchFsDurability::Strict`].
    Tiered,
    /// Synchronized durability (default for persistent workspaces): every Phase 1
    /// prepare and Phase 3 commit forces `DurabilityLevel::SyncAll`.
    #[default]
    StrictSyncAll,
}

/// Receipt returned by algebraic `unapply_change`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnapplyOutcome {
    pub change_id: ChangeId,
    pub reverted_paths: Vec<BytePath>,
    pub head_state: StateHash,
    pub unapplied_patch_uuid: uuid::Uuid,
}

impl UnapplyOutcome {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "change_id": self.change_id.to_hex(),
            "reverted_paths": self
                .reverted_paths
                .iter()
                .map(format_canonical_byte_path)
                .collect::<Vec<_>>(),
            "head_state": self.head_state.to_hex(),
            "unapplied_patch_uuid": self.unapplied_patch_uuid.to_string(),
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

/// Audit-preserving receipt returned by non-destructive CoW `restore_snapshot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreSnapshotReport {
    pub channel: String,
    pub channel_id: ChannelId,
    pub target_snapshot_id: uuid::Uuid,
    pub target_snapshot_seq: u64,
    pub new_change_id: Option<ChangeId>,
    pub new_snapshot_id: uuid::Uuid,
    pub new_snapshot_seq: u64,
    pub include_inputs: bool,
    pub restored_paths: Vec<BytePath>,
    pub removed_paths: Vec<BytePath>,
    pub preserved_ro_paths: Vec<BytePath>,
    pub head_state: StateHash,
}

impl RestoreSnapshotReport {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "channel": self.channel,
            "channel_id": self.channel_id.get(),
            "target_snapshot_id": self.target_snapshot_id.to_string(),
            "target_snapshot_seq": self.target_snapshot_seq,
            "new_change_id": self.new_change_id.map(|c| c.to_hex()),
            "new_snapshot_id": self.new_snapshot_id.to_string(),
            "new_snapshot_seq": self.new_snapshot_seq,
            "include_inputs": self.include_inputs,
            "restored_paths": self
                .restored_paths
                .iter()
                .map(format_canonical_byte_path)
                .collect::<Vec<_>>(),
            "removed_paths": self
                .removed_paths
                .iter()
                .map(format_canonical_byte_path)
                .collect::<Vec<_>>(),
            "preserved_ro_paths": self
                .preserved_ro_paths
                .iter()
                .map(format_canonical_byte_path)
                .collect::<Vec<_>>(),
            "head_state": self.head_state.to_hex(),
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

/// Native `fjall v4` layout and WAL-recovery stats exposed by `PatchChunkStore`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FjallV4Stats {
    pub format_version: u8,
    pub unified_layout_ok: bool,
    pub wal_count: usize,
    pub disk_space_bytes: u64,
    pub write_buffer_bytes: u64,
    pub wal_replayed_count: usize,
}

/// Live DuckDB `2.0.1 LTS` schema invariant audit snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DuckDbSchemaAudit {
    pub triggers_count: i64,
    pub variant_columns_count: i64,
    pub change_blobs_table_absent: bool,
    pub uuidv7_columns_count: i64,
    pub all_uuids_v7_ok: bool,
    pub authority_rows_fjall: i64,
    pub authority_rows_duckdb: i64,
    pub authority_rows_dual: i64,
    pub unrecoverable_without_peer_count: i64,
}

/// Persistent configuration for `PatchChunkStore` and `PatchFsEngine`.
#[derive(Clone, Debug)]
pub struct PatchFsConfig {
    /// Trusted host-selected persistent directory. Guest paths are never joined to it.
    pub root: PathBuf,
    pub chunker: FastCdcConfig,
    pub max_chunks: u64,
    pub max_stored_chunk_bytes: u64,
    pub fjall_cache_bytes: u64,
    pub fjall_memtable_bytes: u64,
    pub fjall_worker_threads: usize,
    pub fjall_cached_files: usize,
    pub fjall_max_wal_bytes: u64,
    pub duckdb_reader_pool_size: usize,
    pub durability: DurabilityPolicy,
    pub durability_mode: PatchFsDurability,
    pub max_workspace_bytes: Option<u64>,
    pub quota: Quota,
}

impl PatchFsConfig {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            chunker: FastCdcConfig::default(),
            max_chunks: 1_000_000,
            max_stored_chunk_bytes: 4 * 1024 * 1024 * 1024,
            fjall_cache_bytes: 16 * 1024 * 1024,
            fjall_memtable_bytes: 8 * 1024 * 1024,
            fjall_worker_threads: 2,
            fjall_cached_files: 64,
            fjall_max_wal_bytes: 64 * 1024 * 1024,
            duckdb_reader_pool_size: 4,
            durability: DurabilityPolicy::StrictSyncAll,
            durability_mode: PatchFsDurability::Strict,
            max_workspace_bytes: Some(DEFAULT_MAX_WORKSPACE_BYTES),
            quota: Quota::default(),
        }
    }

    pub fn with_durability_mode(mut self, mode: PatchFsDurability) -> Self {
        self.durability_mode = mode;
        self.durability = match mode {
            PatchFsDurability::Strict => DurabilityPolicy::StrictSyncAll,
            PatchFsDurability::Ephemeral => DurabilityPolicy::Tiered,
        };
        self
    }

    pub fn with_max_workspace_bytes(mut self, max_workspace_bytes: Option<u64>) -> Self {
        self.max_workspace_bytes = max_workspace_bytes;
        self
    }

    pub fn validate(&self) -> PatchResult<()> {
        self.chunker.validate()?;
        if self.max_chunks == 0
            || self.max_stored_chunk_bytes == 0
            || self.fjall_cache_bytes == 0
            || self.fjall_memtable_bytes == 0
            || self.fjall_worker_threads == 0
            || self.fjall_cached_files == 0
            || self.fjall_max_wal_bytes == 0
            || self.duckdb_reader_pool_size == 0
        {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "PatchFsConfig bounds must all be non-zero",
            ));
        }
        if self.quota.max_path_bytes == 0
            || self.quota.max_path_depth == 0
            || self.quota.max_logical_file_size == 0
        {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "PatchFsConfig quota bounds must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Encodes a normalized `BytePath` into canonical `tree_index.path_bytes` form
/// (components separated by `/`; empty slice for channel root).
pub fn encode_byte_path(path: &BytePath) -> Vec<u8> {
    let parts = path.parts();
    if parts.is_empty() {
        return Vec::new();
    }
    let total_len: usize = parts.iter().map(Vec::len).sum::<usize>() + parts.len() - 1;
    let mut out = Vec::with_capacity(total_len);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

/// Formats a normalized `BytePath` as a leading-slash display path (`"/"` for
/// root, `"/work/a.txt"` for `["work", "a.txt"]`), lossily encoding any
/// non-UTF-8 bytes.
pub fn format_canonical_byte_path(path: &BytePath) -> String {
    let encoded = encode_byte_path(path);
    if encoded.is_empty() {
        String::from("/")
    } else {
        format!("/{}", String::from_utf8_lossy(&encoded))
    }
}

/// Decodes canonical `tree_index.path_bytes` back into a normalized `BytePath`.
pub fn decode_byte_path(bytes: &[u8]) -> PatchResult<BytePath> {
    if bytes.is_empty() {
        return Ok(BytePath::root());
    }
    let parts: Vec<Vec<u8>> = bytes.split(|&b| b == b'/').map(|s| s.to_vec()).collect();
    BytePath::from_components(parts).map_err(PatchError::from)
}

/// Rebases a descendant path `path` from `old_prefix` onto `new_prefix`.
pub fn rebase_byte_path(
    path: &BytePath,
    old_prefix: &BytePath,
    new_prefix: &BytePath,
) -> PatchResult<BytePath> {
    if !path_matches_prefix(path, old_prefix) {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "path does not match old_prefix for rebase",
        ));
    }
    let mut parts: Vec<Vec<u8>> = new_prefix.parts().to_vec();
    parts.extend_from_slice(&path.parts()[old_prefix.parts().len()..]);
    BytePath::from_components(parts).map_err(PatchError::from)
}

/// Returns the parent directory `BytePath` (or root for top-level / root paths).
pub fn parent_byte_path(path: &BytePath) -> BytePath {
    let parts = path.parts();
    if parts.len() <= 1 {
        return BytePath::root();
    }
    BytePath::from_components(parts[..parts.len() - 1].to_vec())
        .unwrap_or_else(|_| BytePath::root())
}

/// Component-wise prefix test (avoids false prefix hits such as `foo` matching `foo2`).
pub fn path_matches_prefix(path: &BytePath, prefix: &BytePath) -> bool {
    let p_parts = path.parts();
    let pre_parts = prefix.parts();
    p_parts.len() >= pre_parts.len() && p_parts[..pre_parts.len()] == pre_parts[..]
}

// -----------------------------------------------------------------------------
// Canonical Deterministic Binary Encoding & Content-Addressed ChangeId Hashing
// -----------------------------------------------------------------------------

impl ChangeRecord {
    /// Computes the deterministic 32-byte BLAKE3 `ChangeId` from the canonical
    /// pre-image (with `ChangeId::ZERO` substituted for the change's own ID) and
    /// stamps the resulting ID into `id`, newly created `node_root`s, and
    /// newly inserted vertices.
    pub fn build_content_addressed(
        parent_deps: Vec<ChangeId>,
        metadata: ChangeMetadata,
        mut ops: Vec<PatchOp>,
    ) -> Self {
        let mut sorted_deps = parent_deps;
        sorted_deps.sort();
        sorted_deps.dedup();

        let preimage = Self {
            id: ChangeId::ZERO,
            parent_deps: sorted_deps,
            timestamp_unix_ns: metadata.timestamp_unix_ns,
            author: metadata.author,
            run_id: metadata.run_id,
            commit_message: metadata.commit_message,
            metadata_json: metadata.metadata_json,
            ops: Vec::new(),
        };
        let mut buf = Vec::with_capacity(preimage.estimated_body_len(&ops));
        preimage.encode_body_with_ops(&ops, &mut buf);
        let id = ChangeId::from_bytes(*blake3::hash(&buf).as_bytes());

        // Stamp the computed ChangeId wherever self-placeholders (`ChangeId::ZERO`) appear.
        for op in &mut ops {
            stamp_op_change_id(op, id);
        }

        Self {
            id,
            parent_deps: preimage.parent_deps,
            timestamp_unix_ns: preimage.timestamp_unix_ns,
            author: preimage.author,
            run_id: preimage.run_id,
            commit_message: preimage.commit_message,
            metadata_json: preimage.metadata_json,
            ops,
        }
    }

    /// Serializes this `ChangeRecord` into a deterministic, self-delimited
    /// binary blob for `fjall`'s `change_blobs` keyspace.
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36 + self.estimated_body_len(&self.ops));
        out.extend_from_slice(CHANGE_BLOB_MAGIC);
        out.extend_from_slice(self.id.as_bytes());
        self.encode_body_with_ops(&self.ops, &mut out);
        out
    }

    fn estimated_body_len(&self, ops: &[PatchOp]) -> usize {
        let mut est = 64
            + self.parent_deps.len() * 32
            + self.author.len()
            + self.run_id.len()
            + self.commit_message.as_ref().map_or(0, String::len)
            + self.metadata_json.as_ref().map_or(0, String::len);
        for op in ops {
            est += match op {
                PatchOp::CreatePath {
                    inserted_vertices, ..
                } => 96 + inserted_vertices.len() * 96,
                PatchOp::Splice {
                    deleted_spans,
                    inserted_vertices,
                    ..
                } => 160 + deleted_spans.len() * 48 + inserted_vertices.len() * 96,
                PatchOp::DeletePath { .. } => 96,
                PatchOp::MovePath { .. } => 128,
                PatchOp::ResolveConflict {
                    resolved_changes,
                    action,
                    ..
                } => {
                    let action_est = match action {
                        ConflictResolutionAction::KeepSide { discard_spans, .. } => {
                            96 + discard_spans.len() * 48
                        }
                        ConflictResolutionAction::KeepBoth => 8,
                        ConflictResolutionAction::ReplaceWithVertices {
                            discard_spans,
                            replacement_vertices,
                            ..
                        } => 128 + discard_spans.len() * 48 + replacement_vertices.len() * 96,
                    };
                    96 + resolved_changes.len() * 32 + action_est
                }
            };
        }
        est
    }

    /// Decodes a canonical binary `ChangeRecord` blob produced by [`Self::encode_canonical`].
    pub fn decode_canonical(bytes: &[u8]) -> PatchResult<Self> {
        let mut r = BinReader::new(bytes);
        let magic = r.read_exact_array::<4>()?;
        if &magic != CHANGE_BLOB_MAGIC {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                "invalid ChangeRecord magic header",
            ));
        }
        let id = ChangeId::from_bytes(r.read_exact_array::<32>()?);
        let dep_count = r.read_u32_as_usize()?;
        let mut parent_deps = Vec::with_capacity(dep_count.min(1024));
        for _ in 0..dep_count {
            parent_deps.push(ChangeId::from_bytes(r.read_exact_array::<32>()?));
        }
        let timestamp_unix_ns = r.read_i64()?;
        let author = r.read_string()?;
        let run_id = r.read_string()?;
        let commit_message = r.read_opt_string()?;
        let metadata_json = r.read_opt_string()?;
        let op_count = r.read_u32_as_usize()?;
        let mut ops = Vec::with_capacity(op_count.min(1024));
        for _ in 0..op_count {
            ops.push(decode_patch_op(&mut r)?);
        }
        if !r.is_eof() {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                "trailing bytes after canonical ChangeRecord",
            ));
        }
        Ok(Self {
            id,
            parent_deps,
            timestamp_unix_ns,
            author,
            run_id,
            commit_message,
            metadata_json,
            ops,
        })
    }

    fn encode_body_with_ops(&self, ops: &[PatchOp], out: &mut Vec<u8>) {
        write_len_u32(self.parent_deps.len(), out);
        for dep in &self.parent_deps {
            out.extend_from_slice(dep.as_bytes());
        }
        out.extend_from_slice(&self.timestamp_unix_ns.to_le_bytes());
        write_str(&self.author, out);
        write_str(&self.run_id, out);
        write_opt_str(self.commit_message.as_deref(), out);
        write_opt_str(self.metadata_json.as_deref(), out);
        write_len_u32(ops.len(), out);
        for op in ops {
            encode_patch_op(op, out);
        }
    }
}

fn stamp_op_change_id(op: &mut PatchOp, id: ChangeId) {
    match op {
        PatchOp::CreatePath {
            node_root,
            inserted_vertices,
            ..
        } => {
            if node_root.change_id == ChangeId::ZERO {
                node_root.change_id = id;
            }
            for vertex in inserted_vertices {
                if vertex.id.change_id == ChangeId::ZERO {
                    vertex.id.change_id = id;
                }
            }
        }
        PatchOp::Splice {
            inserted_vertices, ..
        } => {
            for vertex in inserted_vertices {
                if vertex.id.change_id == ChangeId::ZERO {
                    vertex.id.change_id = id;
                }
            }
        }
        PatchOp::DeletePath { .. } | PatchOp::MovePath { .. } => {}
        PatchOp::ResolveConflict { action, .. } => {
            if let ConflictResolutionAction::ReplaceWithVertices {
                replacement_vertices,
                ..
            } = action
            {
                for vertex in replacement_vertices {
                    if vertex.id.change_id == ChangeId::ZERO {
                        vertex.id.change_id = id;
                    }
                }
            }
        }
    }
}

fn write_len_u32(len: usize, out: &mut Vec<u8>) {
    let val = u32::try_from(len).unwrap_or(u32::MAX);
    out.extend_from_slice(&val.to_le_bytes());
}

fn write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    write_len_u32(bytes.len(), out);
    out.extend_from_slice(bytes);
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    write_bytes(s.as_bytes(), out);
}

fn write_opt_str(s: Option<&str>, out: &mut Vec<u8>) {
    match s {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            write_str(v, out);
        }
    }
}

fn write_byte_path(path: &BytePath, out: &mut Vec<u8>) {
    let parts = path.parts();
    write_len_u32(parts.len(), out);
    for part in parts {
        write_bytes(part, out);
    }
}

fn write_vertex_anchor(anchor: VertexAnchor, out: &mut Vec<u8>) {
    out.extend_from_slice(anchor.change_id.as_bytes());
    out.extend_from_slice(&anchor.start_off.to_le_bytes());
}

fn write_vertex_id(id: VertexId, out: &mut Vec<u8>) {
    out.extend_from_slice(id.change_id.as_bytes());
    out.extend_from_slice(&id.start_off.to_le_bytes());
    out.extend_from_slice(&id.end_off.to_le_bytes());
}

fn write_vertex_record(rec: VertexRecord, out: &mut Vec<u8>) {
    write_vertex_id(rec.id, out);
    out.extend_from_slice(rec.chunk.chunk_hash.as_bytes());
    out.extend_from_slice(&rec.chunk.chunk_off.to_le_bytes());
    out.extend_from_slice(&rec.chunk.len.to_le_bytes());
}

fn write_context_anchor(ctx: ContextAnchor, out: &mut Vec<u8>) {
    match ctx {
        ContextAnchor::NodeRoot(anchor) => {
            out.push(1);
            write_vertex_anchor(anchor, out);
        }
        ContextAnchor::NodeEnd(anchor) => {
            out.push(2);
            write_vertex_anchor(anchor, out);
        }
        ContextAnchor::AfterSpanEnd { change_id, end_off } => {
            out.push(3);
            out.extend_from_slice(change_id.as_bytes());
            out.extend_from_slice(&end_off.to_le_bytes());
        }
        ContextAnchor::BeforeSpanStart {
            change_id,
            start_off,
        } => {
            out.push(4);
            out.extend_from_slice(change_id.as_bytes());
            out.extend_from_slice(&start_off.to_le_bytes());
        }
    }
}

fn encode_patch_op(op: &PatchOp, out: &mut Vec<u8>) {
    match op {
        PatchOp::CreatePath {
            path,
            kind,
            node_root,
            inserted_vertices,
        } => {
            out.push(1);
            write_byte_path(path, out);
            out.push(*kind as u8);
            write_vertex_anchor(*node_root, out);
            write_len_u32(inserted_vertices.len(), out);
            for v in inserted_vertices {
                write_vertex_record(*v, out);
            }
        }
        PatchOp::Splice {
            path,
            node_root,
            left_context,
            right_context,
            deleted_spans,
            inserted_vertices,
        } => {
            out.push(2);
            write_byte_path(path, out);
            write_vertex_anchor(*node_root, out);
            write_context_anchor(*left_context, out);
            write_context_anchor(*right_context, out);
            write_len_u32(deleted_spans.len(), out);
            for span in deleted_spans {
                write_vertex_id(*span, out);
            }
            write_len_u32(inserted_vertices.len(), out);
            for v in inserted_vertices {
                write_vertex_record(*v, out);
            }
        }
        PatchOp::DeletePath { path, node_root } => {
            out.push(3);
            write_byte_path(path, out);
            write_vertex_anchor(*node_root, out);
        }
        PatchOp::MovePath {
            from_path,
            to_path,
            node_root,
        } => {
            out.push(5);
            write_byte_path(from_path, out);
            write_byte_path(to_path, out);
            write_vertex_anchor(*node_root, out);
        }
        PatchOp::ResolveConflict {
            conflict_id,
            path,
            node_root,
            resolved_changes,
            action,
        } => {
            out.push(4);
            out.extend_from_slice(&conflict_id.to_le_bytes());
            write_byte_path(path, out);
            write_vertex_anchor(*node_root, out);
            write_len_u32(resolved_changes.len(), out);
            for cid in resolved_changes {
                out.extend_from_slice(cid.as_bytes());
            }
            match action {
                ConflictResolutionAction::KeepSide {
                    winner,
                    discard_spans,
                    adopt_node_root,
                    delete_path,
                } => {
                    out.push(1);
                    out.extend_from_slice(winner.as_bytes());
                    write_len_u32(discard_spans.len(), out);
                    for span in discard_spans {
                        write_vertex_id(*span, out);
                    }
                    match adopt_node_root {
                        None => out.push(0),
                        Some(anchor) => {
                            out.push(1);
                            write_vertex_anchor(*anchor, out);
                        }
                    }
                    out.push(u8::from(*delete_path));
                }
                ConflictResolutionAction::KeepBoth => {
                    out.push(2);
                }
                ConflictResolutionAction::ReplaceWithVertices {
                    discard_spans,
                    left_context,
                    right_context,
                    replacement_vertices,
                } => {
                    out.push(3);
                    write_len_u32(discard_spans.len(), out);
                    for span in discard_spans {
                        write_vertex_id(*span, out);
                    }
                    write_context_anchor(*left_context, out);
                    write_context_anchor(*right_context, out);
                    write_len_u32(replacement_vertices.len(), out);
                    for v in replacement_vertices {
                        write_vertex_record(*v, out);
                    }
                }
            }
        }
    }
}

struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> PatchResult<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Corrupt, "canonical blob offset overflow")
        })?;
        if end > self.bytes.len() {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                "unexpected EOF decoding canonical ChangeRecord",
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> PatchResult<u8> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_exact_array<const N: usize>(&mut self) -> PatchResult<[u8; N]> {
        let slice = self.read_slice(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    fn read_u32_as_usize(&mut self) -> PatchResult<usize> {
        let raw = u32::from_le_bytes(self.read_exact_array::<4>()?);
        usize::try_from(raw)
            .map_err(|_| PatchError::new(PatchErrorCode::Overflow, "u32 length overflows usize"))
    }

    fn read_u64(&mut self) -> PatchResult<u64> {
        Ok(u64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    fn read_i64(&mut self) -> PatchResult<i64> {
        Ok(i64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    fn read_vec(&mut self) -> PatchResult<Vec<u8>> {
        let len = self.read_u32_as_usize()?;
        Ok(self.read_slice(len)?.to_vec())
    }

    fn read_string(&mut self) -> PatchResult<String> {
        let raw = self.read_vec()?;
        String::from_utf8(raw).map_err(|_| {
            PatchError::new(
                PatchErrorCode::Corrupt,
                "invalid UTF-8 in canonical ChangeRecord string field",
            )
        })
    }

    fn read_opt_string(&mut self) -> PatchResult<Option<String>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_string()?)),
            other => Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("invalid optional string tag {other}"),
            )),
        }
    }

    fn read_byte_path(&mut self) -> PatchResult<BytePath> {
        let count = self.read_u32_as_usize()?;
        let mut parts = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            parts.push(self.read_vec()?);
        }
        BytePath::from_components(parts).map_err(PatchError::from)
    }

    fn read_vertex_anchor(&mut self) -> PatchResult<VertexAnchor> {
        let change_id = ChangeId::from_bytes(self.read_exact_array::<32>()?);
        let start_off = self.read_u64()?;
        Ok(VertexAnchor {
            change_id,
            start_off,
        })
    }

    fn read_vertex_id(&mut self) -> PatchResult<VertexId> {
        let change_id = ChangeId::from_bytes(self.read_exact_array::<32>()?);
        let start_off = self.read_u64()?;
        let end_off = self.read_u64()?;
        VertexId::new(change_id, start_off, end_off)
    }

    fn read_vertex_record(&mut self) -> PatchResult<VertexRecord> {
        let id = self.read_vertex_id()?;
        let chunk_hash = ChunkHash::from_bytes(self.read_exact_array::<32>()?);
        let chunk_off = self.read_u64()?;
        let len = self.read_u64()?;
        VertexRecord::new(
            id,
            ChunkSlice {
                chunk_hash,
                chunk_off,
                len,
            },
        )
    }

    fn read_context_anchor(&mut self) -> PatchResult<ContextAnchor> {
        match self.read_u8()? {
            1 => Ok(ContextAnchor::NodeRoot(self.read_vertex_anchor()?)),
            2 => Ok(ContextAnchor::NodeEnd(self.read_vertex_anchor()?)),
            3 => Ok(ContextAnchor::AfterSpanEnd {
                change_id: ChangeId::from_bytes(self.read_exact_array::<32>()?),
                end_off: self.read_u64()?,
            }),
            4 => Ok(ContextAnchor::BeforeSpanStart {
                change_id: ChangeId::from_bytes(self.read_exact_array::<32>()?),
                start_off: self.read_u64()?,
            }),
            other => Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("unknown ContextAnchor tag {other}"),
            )),
        }
    }
}

fn decode_patch_op(r: &mut BinReader<'_>) -> PatchResult<PatchOp> {
    match r.read_u8()? {
        1 => {
            let path = r.read_byte_path()?;
            let kind = NodeKind::from_u8(r.read_u8()?)?;
            let node_root = r.read_vertex_anchor()?;
            let count = r.read_u32_as_usize()?;
            let mut inserted_vertices = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                inserted_vertices.push(r.read_vertex_record()?);
            }
            Ok(PatchOp::CreatePath {
                path,
                kind,
                node_root,
                inserted_vertices,
            })
        }
        2 => {
            let path = r.read_byte_path()?;
            let node_root = r.read_vertex_anchor()?;
            let left_context = r.read_context_anchor()?;
            let right_context = r.read_context_anchor()?;
            let del_count = r.read_u32_as_usize()?;
            let mut deleted_spans = Vec::with_capacity(del_count.min(1024));
            for _ in 0..del_count {
                deleted_spans.push(r.read_vertex_id()?);
            }
            let ins_count = r.read_u32_as_usize()?;
            let mut inserted_vertices = Vec::with_capacity(ins_count.min(1024));
            for _ in 0..ins_count {
                inserted_vertices.push(r.read_vertex_record()?);
            }
            Ok(PatchOp::Splice {
                path,
                node_root,
                left_context,
                right_context,
                deleted_spans,
                inserted_vertices,
            })
        }
        3 => {
            let path = r.read_byte_path()?;
            let node_root = r.read_vertex_anchor()?;
            Ok(PatchOp::DeletePath { path, node_root })
        }
        5 => {
            let from_path = r.read_byte_path()?;
            let to_path = r.read_byte_path()?;
            let node_root = r.read_vertex_anchor()?;
            Ok(PatchOp::MovePath {
                from_path,
                to_path,
                node_root,
            })
        }
        4 => {
            let conflict_id = r.read_u64()?;
            let path = r.read_byte_path()?;
            let node_root = r.read_vertex_anchor()?;
            let count = r.read_u32_as_usize()?;
            let mut resolved_changes = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                resolved_changes.push(ChangeId::from_bytes(r.read_exact_array::<32>()?));
            }
            let action = match r.read_u8()? {
                1 => {
                    let winner = ChangeId::from_bytes(r.read_exact_array::<32>()?);
                    let d_count = r.read_u32_as_usize()?;
                    let mut discard_spans = Vec::with_capacity(d_count.min(1024));
                    for _ in 0..d_count {
                        discard_spans.push(r.read_vertex_id()?);
                    }
                    let adopt_node_root = match r.read_u8()? {
                        0 => None,
                        1 => Some(r.read_vertex_anchor()?),
                        other => {
                            return Err(PatchError::new(
                                PatchErrorCode::Corrupt,
                                format!("invalid adopt_node_root tag {other}"),
                            ));
                        }
                    };
                    let delete_path = match r.read_u8()? {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(PatchError::new(
                                PatchErrorCode::Corrupt,
                                format!("invalid delete_path bool {other}"),
                            ));
                        }
                    };
                    ConflictResolutionAction::KeepSide {
                        winner,
                        discard_spans,
                        adopt_node_root,
                        delete_path,
                    }
                }
                2 => ConflictResolutionAction::KeepBoth,
                3 => {
                    let d_count = r.read_u32_as_usize()?;
                    let mut discard_spans = Vec::with_capacity(d_count.min(1024));
                    for _ in 0..d_count {
                        discard_spans.push(r.read_vertex_id()?);
                    }
                    let left_context = r.read_context_anchor()?;
                    let right_context = r.read_context_anchor()?;
                    let v_count = r.read_u32_as_usize()?;
                    let mut replacement_vertices = Vec::with_capacity(v_count.min(1024));
                    for _ in 0..v_count {
                        replacement_vertices.push(r.read_vertex_record()?);
                    }
                    ConflictResolutionAction::ReplaceWithVertices {
                        discard_spans,
                        left_context,
                        right_context,
                        replacement_vertices,
                    }
                }
                other => {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!("unknown ConflictResolutionAction tag {other}"),
                    ));
                }
            };
            Ok(PatchOp::ResolveConflict {
                conflict_id,
                path,
                node_root,
                resolved_changes,
                action,
            })
        }
        other => Err(PatchError::new(
            PatchErrorCode::Corrupt,
            format!("unknown PatchOp tag {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn sentinel_offsets_disjoint_from_payload_and_multi_op_pairwise_distinct() {
        const {
            assert!(ROOT_SENTINEL_OFF == u64::MAX - 1);
            assert!(END_SENTINEL_OFF == u64::MAX);
            assert!(ROOT_SENTINEL_OFF < END_SENTINEL_OFF);
        }

        let cid = ChangeId::from_bytes([0x42; 32]);
        let mut seen = BTreeSet::new();
        for op_idx in [0u64, 1, 2, 3, 17, 1024, 1_000_000] {
            let root = VertexAnchor::node_root_for_op(cid, op_idx).expect("root sentinel");
            let end = root.paired_node_end().expect("end sentinel");
            assert!(root.start_off < end.start_off);
            assert_eq!(end.start_off, root.start_off + 1);
            // Strictly above any practical payload offset (< 1 << 48).
            assert!(root.start_off > (1u64 << 48));
            assert!(
                seen.insert(root.start_off),
                "duplicate root sentinel for op {op_idx}"
            );
            assert!(
                seen.insert(end.start_off),
                "duplicate end sentinel for op {op_idx}"
            );
        }

        // Overflow/underflow boundaries fail closed with Overflow.
        assert_eq!(
            VertexAnchor::node_root_for_op(cid, u64::MAX)
                .unwrap_err()
                .code(),
            PatchErrorCode::Overflow
        );
        assert_eq!(
            VertexAnchor::node_root_for_op(cid, 1u64 << 63)
                .unwrap_err()
                .code(),
            PatchErrorCode::Overflow
        );
        assert_eq!(
            VertexAnchor::new(cid, END_SENTINEL_OFF)
                .paired_node_end()
                .unwrap_err()
                .code(),
            PatchErrorCode::Overflow
        );
    }

    #[test]
    fn edge_flags_bitmask_algebra_and_sql_conflict_mask_56() {
        assert_eq!(EdgeFlags::CONFLICT_MASK.bits(), 56);
        assert_eq!(
            EdgeFlags::CONFLICT | EdgeFlags::ZOMBIE | EdgeFlags::ORDER_CYCLE,
            EdgeFlags::CONFLICT_MASK
        );

        // Verify ALL 256 possible u8 bit patterns against SQL `(edge_flag & 56) <> 0`.
        for bits in 0u8..=255u8 {
            let f = EdgeFlags::from_bits(bits);
            assert_eq!(f.is_conflict(), (bits & 56) != 0);
        }

        // Structural non-conflict flags combined never trigger is_conflict.
        let structural =
            EdgeFlags::ALIVE | EdgeFlags::DELETED | EdgeFlags::FOLDER | EdgeFlags::BLOCK;
        assert!(!structural.is_conflict());
        assert!(structural.contains(EdgeFlags::ALIVE));
        assert!(structural.contains(EdgeFlags::BLOCK));
        assert_eq!(
            structural.difference(EdgeFlags::DELETED),
            EdgeFlags::ALIVE | EdgeFlags::FOLDER | EdgeFlags::BLOCK
        );
        assert_eq!(structural & EdgeFlags::FOLDER, EdgeFlags::FOLDER);

        let mut acc = EdgeFlags::EMPTY;
        acc |= EdgeFlags::ALIVE;
        acc |= EdgeFlags::ZOMBIE;
        assert!(acc.is_conflict());
        assert!(acc.intersects(EdgeFlags::ZOMBIE));
    }

    #[test]
    fn vertex_record_split_at_preserves_exact_byte_materialization() {
        // Mirror ACL2 crdt_graph_confluence.lisp zero-copy split materialization invariance.
        let chunk_bytes: Vec<u8> = (0..256u16).map(|i| ((i * 37) ^ (i >> 3)) as u8).collect();
        let hash = ChunkHash::compute(&chunk_bytes);
        let cid = ChangeId::from_bytes([0x11; 32]);

        let chunk_off = 40u64;
        let start_off = 100u64;
        let len = 90u64;
        let orig = VertexRecord::new(
            VertexId::new(cid, start_off, start_off + len).unwrap(),
            ChunkSlice {
                chunk_hash: hash,
                chunk_off,
                len,
            },
        )
        .unwrap();

        let materialize = |v: &VertexRecord| -> &[u8] {
            let s = v.chunk.chunk_off as usize;
            let e = s + (v.chunk.len as usize);
            &chunk_bytes[s..e]
        };
        let orig_bytes = materialize(&orig);

        // Every strict interior offset splits losslessly with identical concatenated bytes.
        for split in (start_off + 1)..(start_off + len) {
            let (left, right) = orig.split_at(split).expect("interior split");
            assert_eq!(left.id.start_off, start_off);
            assert_eq!(left.id.end_off, split);
            assert_eq!(right.id.start_off, split);
            assert_eq!(right.id.end_off, start_off + len);
            assert_eq!(left.id.len() + right.id.len(), len);
            assert_eq!(left.chunk.chunk_hash, hash);
            assert_eq!(right.chunk.chunk_hash, hash);

            let mut combined = Vec::with_capacity(len as usize);
            combined.extend_from_slice(materialize(&left));
            combined.extend_from_slice(materialize(&right));
            assert_eq!(combined.as_slice(), orig_bytes);

            // Recursive second split on right side when length >= 2.
            if right.id.len() >= 2 {
                let mid2 = right.id.start_off + (right.id.len() / 2);
                let (rl, rr) = right.split_at(mid2).expect("recursive split");
                let mut tri = Vec::with_capacity(len as usize);
                tri.extend_from_slice(materialize(&left));
                tri.extend_from_slice(materialize(&rl));
                tri.extend_from_slice(materialize(&rr));
                assert_eq!(tri.as_slice(), orig_bytes);
            }
        }

        // Non-interior split offsets fail closed with InvalidInput.
        for bad in [
            0u64,
            start_off - 1,
            start_off,
            start_off + len,
            start_off + len + 1,
        ] {
            assert_eq!(
                orig.split_at(bad).unwrap_err().code(),
                PatchErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn vertex_id_record_and_chunk_slice_validation_and_overflow() {
        let cid = ChangeId::from_bytes([1; 32]);
        assert_eq!(
            VertexId::new(cid, 10, 9).unwrap_err().code(),
            PatchErrorCode::InvalidInput
        );
        let vid = VertexId::new(cid, 10, 20).unwrap();
        assert_eq!(vid.len(), 10);
        assert!(!vid.is_empty());
        assert!(vid.contains_strictly(11));
        assert!(!vid.contains_strictly(10));
        assert!(!vid.contains_strictly(20));

        // Length mismatch between VertexId and ChunkSlice rejected.
        assert_eq!(
            VertexRecord::new(vid, ChunkSlice::full(ChunkHash::ZERO, 9))
                .unwrap_err()
                .code(),
            PatchErrorCode::InvalidInput
        );

        // ChunkSlice split boundary & u64 overflow checks.
        let near_max = ChunkSlice {
            chunk_hash: ChunkHash::ZERO,
            chunk_off: u64::MAX - 5,
            len: 10,
        };
        assert_eq!(
            near_max.split_at(0).unwrap_err().code(),
            PatchErrorCode::InvalidInput
        );
        assert_eq!(
            near_max.split_at(10).unwrap_err().code(),
            PatchErrorCode::InvalidInput
        );
        assert_eq!(
            near_max.split_at(6).unwrap_err().code(),
            PatchErrorCode::Overflow
        );
        assert!(near_max.split_at(5).is_ok());
    }

    #[test]
    fn id_hash_types_try_from_slice_and_hex_formatting() {
        let raw = [0xABu8; 32];
        let cid = ChangeId::try_from_slice(&raw).unwrap();
        assert_eq!(cid.as_bytes(), &raw);
        assert_eq!(cid.to_hex(), "ab".repeat(32));
        assert_eq!(format!("{cid}"), "ab".repeat(32));

        let ch = ChunkHash::try_from_slice(&raw).unwrap();
        assert_eq!(ch.to_hex(), "ab".repeat(32));
        assert_eq!(
            ChunkHash::compute(b"abc"),
            ChunkHash::from_bytes(*blake3::hash(b"abc").as_bytes())
        );

        let sh = StateHash::from_bytes(raw);
        assert_eq!(sh.to_hex(), "ab".repeat(32));

        for bad_len in [0usize, 16, 31, 33, 64] {
            let slice = vec![0u8; bad_len];
            assert_eq!(
                ChangeId::try_from_slice(&slice).unwrap_err().code(),
                PatchErrorCode::InvalidInput
            );
            assert_eq!(
                ChunkHash::try_from_slice(&slice).unwrap_err().code(),
                PatchErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn change_record_canonical_roundtrip_all_patch_op_and_resolution_variants() {
        let bp = |s: &[u8]| BytePath::parse(s, 256, 16).unwrap();
        let dep_a = ChangeId::from_bytes([0x22; 32]);
        let dep_b = ChangeId::from_bytes([0x11; 32]);
        let root0 = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap();
        let end0 = root0.paired_node_end().unwrap();
        let slice = ChunkSlice::full(ChunkHash::compute(b"payload"), 7);
        let vrec = VertexRecord::new(VertexId::new(ChangeId::ZERO, 0, 7).unwrap(), slice).unwrap();

        let ops = vec![
            PatchOp::CreatePath {
                path: bp(b"dir/file.bin"),
                kind: NodeKind::ByteStream,
                node_root: root0,
                inserted_vertices: vec![vrec],
            },
            PatchOp::Splice {
                path: bp(b"dir/file.bin"),
                node_root: root0,
                left_context: ContextAnchor::AfterSpanEnd {
                    change_id: dep_b,
                    end_off: 4,
                },
                right_context: ContextAnchor::BeforeSpanStart {
                    change_id: dep_a,
                    start_off: 8,
                },
                deleted_spans: vec![VertexId::new(dep_b, 4, 8).unwrap()],
                inserted_vertices: vec![vrec],
            },
            PatchOp::MovePath {
                from_path: bp(b"dir/file.bin"),
                to_path: bp(b"dir/moved.bin"),
                node_root: root0,
            },
            PatchOp::DeletePath {
                path: bp(b"dir/moved.bin"),
                node_root: root0,
            },
            PatchOp::ResolveConflict {
                conflict_id: 7,
                path: bp(b"dir/file.bin"),
                node_root: root0,
                resolved_changes: vec![dep_a, dep_b],
                action: ConflictResolutionAction::KeepSide {
                    winner: dep_a,
                    discard_spans: vec![VertexId::new(dep_b, 0, 3).unwrap()],
                    adopt_node_root: Some(root0),
                    delete_path: false,
                },
            },
            PatchOp::ResolveConflict {
                conflict_id: 8,
                path: bp(b"dir/file.bin"),
                node_root: root0,
                resolved_changes: vec![dep_a],
                action: ConflictResolutionAction::KeepBoth,
            },
            PatchOp::ResolveConflict {
                conflict_id: 9,
                path: bp(b"dir/file.bin"),
                node_root: root0,
                resolved_changes: vec![dep_b],
                action: ConflictResolutionAction::ReplaceWithVertices {
                    discard_spans: vec![VertexId::new(dep_b, 0, 2).unwrap()],
                    left_context: ContextAnchor::NodeRoot(root0),
                    right_context: ContextAnchor::NodeEnd(end0),
                    replacement_vertices: vec![vrec],
                },
            },
        ];

        // Unsorted duplicate parent_deps must sort & deduplicate deterministically!
        let rec1 = ChangeRecord::build_content_addressed(
            vec![dep_a, dep_b, dep_a],
            ChangeMetadata {
                author: "alice".to_owned(),
                run_id: "r1".to_owned(),
                commit_message: Some("all ops".to_owned()),
                metadata_json: Some(r#"{"cell_id":"c1"}"#.to_owned()),
                timestamp_unix_ns: 123_456,
            },
            ops.clone(),
        );
        let rec2 = ChangeRecord::build_content_addressed(
            vec![dep_b, dep_a],
            ChangeMetadata {
                author: "alice".to_owned(),
                run_id: "r1".to_owned(),
                commit_message: Some("all ops".to_owned()),
                metadata_json: Some(r#"{"cell_id":"c1"}"#.to_owned()),
                timestamp_unix_ns: 123_456,
            },
            ops,
        );
        assert_eq!(rec1.id, rec2.id);
        assert_eq!(rec1.parent_deps, vec![dep_b, dep_a]);

        let bytes = rec1.encode_canonical();
        let decoded = ChangeRecord::decode_canonical(&bytes).expect("decode canonical");
        assert_eq!(decoded, rec1);
    }

    #[test]
    fn change_record_decode_rejects_corrupt_tags_and_invalid_utf8() {
        assert_eq!(NodeKind::from_u8(1).unwrap(), NodeKind::ByteStream);
        assert_eq!(NodeKind::from_u8(2).unwrap(), NodeKind::Directory);
        for bad in [0u8, 3, 255] {
            assert_eq!(
                NodeKind::from_u8(bad).unwrap_err().code(),
                PatchErrorCode::Corrupt
            );
        }

        // Build minimal valid ChangeRecord with 1 DeletePath op and corrupt individual tags.
        let rec = ChangeRecord::build_content_addressed(
            vec![],
            ChangeMetadata {
                author: "a".to_owned(),
                run_id: "r".to_owned(),
                commit_message: None,
                metadata_json: None,
                timestamp_unix_ns: 1,
            },
            vec![PatchOp::DeletePath {
                path: BytePath::parse(b"x", 16, 4).unwrap(),
                node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
            }],
        );
        let base = rec.encode_canonical();
        assert!(ChangeRecord::decode_canonical(&base).is_ok());

        // Corrupt author byte to invalid UTF-8 (offset: 4 magic + 32 id + 4 dep_cnt + 8 ts + 4 author_len = 52).
        let mut bad_utf8 = base.clone();
        bad_utf8[52] = 0xFF;
        assert_eq!(
            ChangeRecord::decode_canonical(&bad_utf8)
                .unwrap_err()
                .code(),
            PatchErrorCode::Corrupt
        );

        // Corrupt optional commit_message tag (offset: 52 + 1 author + 4 run_len + 1 run = 58).
        let mut bad_opt = base.clone();
        bad_opt[58] = 2;
        assert_eq!(
            ChangeRecord::decode_canonical(&bad_opt).unwrap_err().code(),
            PatchErrorCode::Corrupt
        );

        // Corrupt PatchOp tag (offset: 58 + 1 msg_none + 1 json_none + 4 op_cnt = 64).
        let mut bad_op = base;
        bad_op[64] = 99;
        assert_eq!(
            ChangeRecord::decode_canonical(&bad_op).unwrap_err().code(),
            PatchErrorCode::Corrupt
        );
    }

    #[test]
    fn patchfs_config_validation_rejects_every_zero_bound() {
        let base = PatchFsConfig::new("/tmp/parru-cfg-test");
        assert!(base.validate().is_ok());

        let mutations: Vec<fn(&mut PatchFsConfig)> = vec![
            |c| c.max_chunks = 0,
            |c| c.max_stored_chunk_bytes = 0,
            |c| c.fjall_cache_bytes = 0,
            |c| c.fjall_memtable_bytes = 0,
            |c| c.fjall_worker_threads = 0,
            |c| c.fjall_cached_files = 0,
            |c| c.fjall_max_wal_bytes = 0,
            |c| c.duckdb_reader_pool_size = 0,
            |c| c.quota.max_path_bytes = 0,
            |c| c.quota.max_path_depth = 0,
            |c| c.quota.max_logical_file_size = 0,
        ];
        for (i, mutate) in mutations.into_iter().enumerate() {
            let mut cfg = base.clone();
            mutate(&mut cfg);
            assert_eq!(
                cfg.validate().unwrap_err().code(),
                PatchErrorCode::InvalidInput,
                "mutation {i} should fail validation"
            );
        }
    }
}
