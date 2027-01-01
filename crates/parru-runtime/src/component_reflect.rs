//! Safe, dynamically typed Component Model reflection for Parru.
//!
//! Wasmtime descriptors and store-bound values remain private to this module.
//! Public values carry owned Rust data or shared, generation-checked handles.
//!
//! Resource ownership is linear even when a reflected handle is cloned.
//! Borrowed handles are valid only for their originating callback scope.
//! Error-context types are inspectable. We close incoming references on
//! rejection and keep value construction and inspection unavailable.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use wasmtime::{
    AsContextMut, Engine, StoreContextMut,
    component::{
        Component, ResourceAny, ResourceDynamic, ResourceType, Type, Val,
        types::{ComponentExtern, ComponentFunc, ComponentItem},
    },
};

pub use crate::wit_bindings::kernel::parru::host::callbacks::CallbackCode;
use crate::{EngineIsaPolicy, engine_config_with_policy};

pub const MAX_DEPTH: usize = 64;
pub const MAX_STREAM_CHUNK_BYTES: usize = 65_536;
pub const MAX_STREAM_CHUNK_ITEMS: usize = 64;
pub const STREAM_QUEUE_CAPACITY: usize = 8;
pub const MAX_ASYNC_RESOURCES: usize = 2_048;
pub const MAX_HOST_RESOURCES: usize = 1_024;
pub const MAX_ACTIVE_BORROWS: usize = 256;
pub const DEFAULT_REFLECT_FUEL: u64 = 50_000_000;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

impl CallbackCode {
    /// Parse only the code field of a callback failure, never its message.
    pub fn from_token(token: &str) -> Self {
        match token {
            "denied" => Self::Denied,
            "invalid" => Self::Invalid,
            "too-large" => Self::TooLarge,
            "cancelled" => Self::Cancelled,
            "busy" => Self::Busy,
            _ => Self::Failed,
        }
    }

    pub const fn token(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Invalid => "invalid",
            Self::TooLarge => "too-large",
            Self::Cancelled => "cancelled",
            Self::Busy => "busy",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentReflectError {
    message: String,
    callback_code: Option<CallbackCode>,
}

impl ComponentReflectError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            callback_code: None,
        }
    }

    pub fn with_callback_code(mut self, code: CallbackCode) -> Self {
        self.callback_code = Some(code);
        self
    }

    pub fn callback_code(&self) -> Option<CallbackCode> {
        self.callback_code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ComponentReflectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ComponentReflectError {}

impl From<wasmtime::Error> for ComponentReflectError {
    fn from(error: wasmtime::Error) -> Self {
        Self::new(format!("{error:#}"))
    }
}

impl From<std::io::Error> for ComponentReflectError {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

pub type ReflectResult<T> = Result<T, ComponentReflectError>;

fn error(message: impl Into<String>) -> ComponentReflectError {
    ComponentReflectError::new(message)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn check_depth(depth: usize) -> ReflectResult<()> {
    if depth > MAX_DEPTH {
        return Err(error("component value exceeds maximum nesting depth of 64"));
    }
    Ok(())
}

fn check_len(actual: usize, expected: usize) -> ReflectResult<()> {
    if actual != expected {
        return Err(error(format!(
            "expected {expected} items, received {actual}"
        )));
    }
    Ok(())
}

fn fresh_generation() -> ReflectResult<u64> {
    NEXT_GENERATION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| error("component store generation space exhausted"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReflectResourceType {
    pub name: String,
    pub type_id: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReflectValType {
    Bool,
    S8,
    U8,
    S16,
    U16,
    S32,
    U32,
    S64,
    U64,
    F32,
    F64,
    Char,
    String,
    List(Box<ReflectValType>),
    FixedLengthList {
        element: Box<ReflectValType>,
        len: u32,
    },
    Map {
        key: Box<ReflectValType>,
        value: Box<ReflectValType>,
    },
    Record(Vec<(String, ReflectValType)>),
    Tuple(Vec<ReflectValType>),
    Variant(Vec<(String, Option<ReflectValType>)>),
    Enum(Vec<String>),
    Option(Box<ReflectValType>),
    Result {
        ok: Option<Box<ReflectValType>>,
        err: Option<Box<ReflectValType>>,
    },
    Flags(Vec<String>),
    Own(ReflectResourceType),
    Borrow(ReflectResourceType),
    Stream(Option<Box<ReflectValType>>),
    Future(Option<Box<ReflectValType>>),
    ErrorContext,
}

pub const MAX_FIXED_LENGTH_LIST: u32 = 1_073_741_824;

impl ReflectValType {
    /// Validate structural descriptor invariants shared with `parru.component.ValType`
    /// (`P-P1-15`): bounded depth <= `MAX_DEPTH`, fixed-list length `1..=2^30`,
    /// nonempty enums/variants, unique non-empty names, valid map keys, and
    /// handle-free map values.
    pub fn validate(&self) -> ReflectResult<()> {
        fn check_unique_names<'a>(
            kind: &str,
            names: impl Iterator<Item = &'a str>,
            allow_empty_set: bool,
        ) -> ReflectResult<()> {
            let mut seen = BTreeSet::new();
            for name in names {
                if name.is_empty() || name.contains('\0') {
                    return Err(error(format!("invalid empty or NUL {kind} name")));
                }
                if !seen.insert(name) {
                    return Err(error(format!("duplicate {kind} name {name:?}")));
                }
            }
            if !allow_empty_set && seen.is_empty() {
                return Err(error(format!("{kind} must declare at least one entry")));
            }
            Ok(())
        }

        fn contains_handle(root: &ReflectValType) -> bool {
            let mut stack = vec![root];
            while let Some(ty) = stack.pop() {
                match ty {
                    ReflectValType::Own(_)
                    | ReflectValType::Borrow(_)
                    | ReflectValType::Stream(_)
                    | ReflectValType::Future(_)
                    | ReflectValType::ErrorContext => return true,
                    ReflectValType::List(inner)
                    | ReflectValType::FixedLengthList { element: inner, .. }
                    | ReflectValType::Option(inner) => stack.push(inner),
                    ReflectValType::Map { key, value } => {
                        stack.push(key);
                        stack.push(value);
                    }
                    ReflectValType::Record(fields) => {
                        stack.extend(fields.iter().map(|(_, t)| t));
                    }
                    ReflectValType::Tuple(items) => stack.extend(items.iter()),
                    ReflectValType::Variant(cases) => {
                        stack.extend(cases.iter().filter_map(|(_, t)| t.as_ref()));
                    }
                    ReflectValType::Result { ok, err } => {
                        if let Some(t) = ok {
                            stack.push(t);
                        }
                        if let Some(t) = err {
                            stack.push(t);
                        }
                    }
                    _ => {}
                }
            }
            false
        }

        let mut stack = vec![(self, 0usize)];
        while let Some((ty, depth)) = stack.pop() {
            check_depth(depth)?;
            let next = depth + 1;
            match ty {
                ReflectValType::List(inner) | ReflectValType::Option(inner) => {
                    stack.push((inner, next));
                }
                ReflectValType::FixedLengthList { element, len } => {
                    if *len == 0 || *len > MAX_FIXED_LENGTH_LIST {
                        return Err(error(format!(
                            "fixed-length list length must be in 1..={MAX_FIXED_LENGTH_LIST}"
                        )));
                    }
                    stack.push((element, next));
                }
                ReflectValType::Map { key, value } => {
                    if !matches!(
                        key.as_ref(),
                        ReflectValType::Bool
                            | ReflectValType::S8
                            | ReflectValType::U8
                            | ReflectValType::S16
                            | ReflectValType::U16
                            | ReflectValType::S32
                            | ReflectValType::U32
                            | ReflectValType::S64
                            | ReflectValType::U64
                            | ReflectValType::Char
                            | ReflectValType::String
                            | ReflectValType::Enum(_)
                    ) {
                        return Err(error("unsupported map key type"));
                    }
                    if contains_handle(value) {
                        return Err(error("map values cannot contain handles"));
                    }
                    stack.push((key, next));
                    stack.push((value, next));
                }
                ReflectValType::Record(fields) => {
                    check_unique_names(
                        "record field",
                        fields.iter().map(|(n, _)| n.as_str()),
                        true,
                    )?;
                    for (_, fty) in fields {
                        stack.push((fty, next));
                    }
                }
                ReflectValType::Tuple(items) => {
                    for item in items {
                        stack.push((item, next));
                    }
                }
                ReflectValType::Variant(cases) => {
                    check_unique_names(
                        "variant case",
                        cases.iter().map(|(n, _)| n.as_str()),
                        false,
                    )?;
                    for (_, payload) in cases {
                        if let Some(pty) = payload {
                            stack.push((pty, next));
                        }
                    }
                }
                ReflectValType::Enum(cases) => {
                    check_unique_names("enum case", cases.iter().map(String::as_str), false)?;
                }
                ReflectValType::Flags(names) => {
                    check_unique_names("flag", names.iter().map(String::as_str), true)?;
                }
                ReflectValType::Result { ok, err } => {
                    if let Some(t) = ok {
                        stack.push((t, next));
                    }
                    if let Some(t) = err {
                        stack.push((t, next));
                    }
                }
                ReflectValType::Stream(payload) | ReflectValType::Future(payload) => {
                    if let Some(t) = payload {
                        stack.push((t, next));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReflectFuncType {
    pub params: Vec<(String, ReflectValType)>,
    pub results: Vec<ReflectValType>,
    pub is_async: bool,
}

pub type ReflectExports = BTreeMap<String, ReflectExportItem>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReflectExportItem {
    Func(ReflectFuncType),
    Instance(ReflectExports),
    Component {
        imports: ReflectExports,
        exports: ReflectExports,
    },
    Type(ReflectValType),
    Resource(ReflectResourceType),
    CoreFunc,
    Module,
}

pub type ReflectComponentExport = ReflectExportItem;

#[derive(Default)]
struct ResourceTypeRegistry {
    entries: Vec<(ResourceType, ReflectResourceType)>,
}

impl ResourceTypeRegistry {
    fn next_id(&self) -> ReflectResult<u32> {
        u32::try_from(self.entries.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| error("resource type ID space exhausted"))
    }

    fn resolve(
        &mut self,
        ty: ResourceType,
        name: Option<&str>,
    ) -> ReflectResult<ReflectResourceType> {
        if let Some((_, entry)) = self.entries.iter().find(|(key, _)| *key == ty) {
            return Ok(entry.clone());
        }
        let type_id = self.next_id()?;
        let entry = ReflectResourceType {
            name: name.map_or_else(|| format!("resource-{type_id}"), str::to_owned),
            type_id,
        };
        self.entries.push((ty, entry.clone()));
        Ok(entry)
    }

    fn register_host(&mut self, name: &str) -> ReflectResult<ReflectResourceType> {
        let id = self.next_id()?;
        self.resolve(ResourceType::host_dynamic(id), Some(name))
    }
}

fn optional_type(
    ty: Option<Type>,
    registry: &mut ResourceTypeRegistry,
    depth: usize,
) -> ReflectResult<Option<Box<ReflectValType>>> {
    ty.map(|t| from_wasmtime_type(&t, registry, depth).map(Box::new))
        .transpose()
}

fn from_wasmtime_type(
    ty: &Type,
    registry: &mut ResourceTypeRegistry,
    depth: usize,
) -> ReflectResult<ReflectValType> {
    use ReflectValType as T;

    check_depth(depth)?;
    let next = depth + 1;

    Ok(match ty {
        Type::Bool => T::Bool,
        Type::S8 => T::S8,
        Type::U8 => T::U8,
        Type::S16 => T::S16,
        Type::U16 => T::U16,
        Type::S32 => T::S32,
        Type::U32 => T::U32,
        Type::S64 => T::S64,
        Type::U64 => T::U64,
        Type::Float32 => T::F32,
        Type::Float64 => T::F64,
        Type::Char => T::Char,
        Type::String => T::String,
        Type::List(t) => T::List(Box::new(from_wasmtime_type(&t.ty(), registry, next)?)),
        Type::FixedLengthList(t) => T::FixedLengthList {
            element: Box::new(from_wasmtime_type(&t.ty(), registry, next)?),
            len: t.len(),
        },
        Type::Map(t) => T::Map {
            key: Box::new(from_wasmtime_type(&t.key(), registry, next)?),
            value: Box::new(from_wasmtime_type(&t.value(), registry, next)?),
        },
        Type::Record(t) => T::Record(
            t.fields()
                .map(|f| {
                    Ok((
                        f.name.to_owned(),
                        from_wasmtime_type(&f.ty, registry, next)?,
                    ))
                })
                .collect::<ReflectResult<_>>()?,
        ),
        Type::Tuple(t) => T::Tuple(
            t.types()
                .map(|v| from_wasmtime_type(&v, registry, next))
                .collect::<ReflectResult<_>>()?,
        ),
        Type::Variant(t) => T::Variant(
            t.cases()
                .map(|c| {
                    let payload =
                        c.ty.map(|v| from_wasmtime_type(&v, registry, next))
                            .transpose()?;
                    Ok((c.name.to_owned(), payload))
                })
                .collect::<ReflectResult<_>>()?,
        ),
        Type::Enum(t) => T::Enum(t.names().map(str::to_owned).collect()),
        Type::Option(t) => T::Option(Box::new(from_wasmtime_type(&t.ty(), registry, next)?)),
        Type::Result(t) => T::Result {
            ok: optional_type(t.ok(), registry, next)?,
            err: optional_type(t.err(), registry, next)?,
        },
        Type::Flags(t) => T::Flags(t.names().map(str::to_owned).collect()),
        Type::Own(t) => T::Own(registry.resolve(*t, None)?),
        Type::Borrow(t) => T::Borrow(registry.resolve(*t, None)?),
        Type::Stream(t) => T::Stream(optional_type(t.ty(), registry, next)?),
        Type::Future(t) => T::Future(optional_type(t.ty(), registry, next)?),
        Type::ErrorContext => T::ErrorContext,
    })
}

impl ReflectFuncType {
    fn from_wasmtime(
        ty: &ComponentFunc,
        registry: &mut ResourceTypeRegistry,
    ) -> ReflectResult<Self> {
        Ok(Self {
            params: ty
                .params()
                .map(|(name, t)| Ok((name.to_owned(), from_wasmtime_type(&t, registry, 0)?)))
                .collect::<ReflectResult<_>>()?,
            results: ty
                .results()
                .map(|t| from_wasmtime_type(&t, registry, 0))
                .collect::<ReflectResult<_>>()?,
            is_async: ty.async_(),
        })
    }
}

fn extern_items<'a>(
    items: impl Iterator<Item = (&'a str, ComponentExtern<'a>)>,
) -> Vec<(String, ComponentItem)> {
    items
        .map(|(name, item)| (name.to_owned(), item.ty))
        .collect()
}

fn reflect_items(
    engine: &Engine,
    items: Vec<(String, ComponentItem)>,
    registry: &mut ResourceTypeRegistry,
    depth: usize,
) -> ReflectResult<ReflectExports> {
    check_depth(depth)?;
    for (name, item) in &items {
        if let ComponentItem::Resource(ty) = item {
            registry.resolve(*ty, Some(name))?;
        }
    }
    let mut result = BTreeMap::new();
    for (name, item) in items {
        let value = match item {
            ComponentItem::ComponentFunc(t) => {
                ReflectExportItem::Func(ReflectFuncType::from_wasmtime(&t, registry)?)
            }
            ComponentItem::ComponentInstance(t) => ReflectExportItem::Instance(reflect_items(
                engine,
                extern_items(t.exports(engine)),
                registry,
                depth + 1,
            )?),
            ComponentItem::Component(t) => ReflectExportItem::Component {
                imports: reflect_items(
                    engine,
                    extern_items(t.imports(engine)),
                    registry,
                    depth + 1,
                )?,
                exports: reflect_items(
                    engine,
                    extern_items(t.exports(engine)),
                    registry,
                    depth + 1,
                )?,
            },
            ComponentItem::Type(t) => ReflectExportItem::Type(from_wasmtime_type(&t, registry, 0)?),
            ComponentItem::Resource(t) => {
                ReflectExportItem::Resource(registry.resolve(t, Some(&name))?)
            }
            ComponentItem::CoreFunc(_) => ReflectExportItem::CoreFunc,
            ComponentItem::Module(_) => ReflectExportItem::Module,
        };
        result.insert(name, value);
    }
    Ok(result)
}

#[derive(Clone)]
pub struct ReflectComponent {
    component: Component,
    imports: Arc<ReflectExports>,
    exports: Arc<ReflectExports>,
}

impl ReflectComponent {
    pub fn from_bytes(bytes: &[u8], policy: EngineIsaPolicy) -> ReflectResult<Self> {
        let mut config = engine_config_with_policy(policy);
        config
            .wasm_component_model(true)
            .concurrency_support(true)
            .wasm_component_model_async(true)
            .wasm_component_model_more_async_builtins(true)
            .wasm_component_model_async_stackful(true)
            .wasm_component_model_memory64(true)
            .wasm_component_model_map(true)
            .wasm_component_model_fixed_length_lists(true)
            .wasm_component_model_error_context(true)
            .wasm_memory64(true)
            .wasm_gc(false)
            .wasm_component_model_gc(false)
            .wasm_relaxed_simd(false);

        let engine = Engine::new(&config)?;
        let component = Component::from_binary(&engine, bytes)?;
        let ty = component.component_type();
        let mut registry = ResourceTypeRegistry::default();
        let imports = reflect_items(&engine, extern_items(ty.imports(&engine)), &mut registry, 0)?;
        let exports = reflect_items(&engine, extern_items(ty.exports(&engine)), &mut registry, 0)?;
        Ok(Self {
            component,
            imports: Arc::new(imports),
            exports: Arc::new(exports),
        })
    }

    pub fn from_file(path: impl AsRef<Path>, policy: EngineIsaPolicy) -> ReflectResult<Self> {
        Self::from_bytes(&std::fs::read(path)?, policy)
    }

    pub fn imports(&self) -> &ReflectExports {
        &self.imports
    }

    pub fn exports(&self) -> &ReflectExports {
        &self.exports
    }
}

pub type ResourceDestructor = Arc<dyn Fn(u32) -> ReflectResult<()> + Send + Sync>;
type GuestRelease = Arc<dyn Fn(ResourceAny, bool) -> ReflectResult<()> + Send + Sync>;
type ImportName = (Option<String>, String);

fn import_name(interface: Option<&str>, name: &str) -> ImportName {
    (interface.map(str::to_owned), name.to_owned())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResourceOwner {
    Host,
    Guest,
}

struct HostResource {
    ty: ReflectResourceType,
    methods: BTreeSet<String>,
    destructor: Option<ResourceDestructor>,
}

fn public_method_name(method: &str) -> bool {
    method
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl HostResource {
    fn authorize_method(&self, method: &str) -> ReflectResult<()> {
        if !public_method_name(method)
            || (!self.methods.is_empty() && !self.methods.contains(method))
        {
            return Err(error(format!(
                "method {method:?} is not authorized on resource {}",
                self.ty.name
            ))
            .with_callback_code(CallbackCode::Denied));
        }
        Ok(())
    }
}

/// WIT encodes instance and static methods in the imported function name.
/// Free functions have no implicit receiver or associated method policy.
struct MethodImport {
    resource: ImportName,
    method: String,
    has_receiver: bool,
}

impl MethodImport {
    fn parse(interface: Option<&str>, name: &str) -> ReflectResult<Option<Arc<Self>>> {
        let (qualified, has_receiver) = if let Some(rest) = name.strip_prefix("[method]") {
            (rest, true)
        } else if let Some(rest) = name.strip_prefix("[static]") {
            (rest, false)
        } else {
            return Ok(None);
        };
        let (resource, method) = qualified
            .split_once('.')
            .filter(|(r, m)| !r.is_empty() && public_method_name(m))
            .ok_or_else(|| error(format!("invalid WIT resource method {name:?}")))?;
        Ok(Some(Arc::new(Self {
            resource: import_name(interface, resource),
            method: method.to_owned(),
            has_receiver,
        })))
    }

    fn authorize(&self, table: &ReflectResourceTable, args: &[ReflectVal]) -> ReflectResult<()> {
        if table.is_retired() {
            return Err(error("component instance is closed"));
        }
        let host = table
            .hosts
            .get(&self.resource)
            .ok_or_else(|| error(format!("unknown host resource {}", self.resource.1)))?;
        if !self.has_receiver {
            return host.authorize_method(&self.method);
        }
        let Some(ReflectVal::Resource(handle)) = args.first() else {
            return Err(error("WIT method requires a borrowed receiver"));
        };
        if handle.type_id() != host.ty.type_id || handle.owned() || handle.is_dropped() {
            return Err(error("WIT method receiver does not match its resource"));
        }
        // A borrow can refer to a slot currently owned by either side.
        table.authorize_resource(
            handle.type_id(),
            handle.rep(),
            handle.generation(),
            None,
            Some(&self.method),
        )
    }
}

#[derive(Default)]
struct ResourceSlots {
    next_rep: u32,
    live: BTreeMap<(u32, u32), ResourceOwner>,
}

/// One resource namespace per instantiated store.
/// Numeric representations are never recycled within a generation.
pub struct ReflectResourceTable {
    generation: u64,
    registry: Mutex<ResourceTypeRegistry>,
    hosts: BTreeMap<ImportName, HostResource>,
    slots: Mutex<ResourceSlots>,
    release_guest: GuestRelease,
    retired: AtomicBool,
    store_error: Mutex<Option<String>>,
}

struct StoreData {
    resources: Weak<ReflectResourceTable>,
    // A WIT import or dynamic poll may run on the worker fiber. Return to
    // the outer Accessor before invoking destructors for failed conversions.
    // If Wasmtime traps, the poisoned store is dropped and the host table
    // is retired without re-entering guest code.
    deferred_drops: Vec<ResourceAny>,
}

type Cx<'a> = StoreContextMut<'a, StoreData>;

fn resource_table(cx: &Cx<'_>) -> ReflectResult<Arc<ReflectResourceTable>> {
    cx.data()
        .resources
        .upgrade()
        .ok_or_else(|| error("component store is closed"))
}

impl ReflectResourceTable {
    fn new(release_guest: GuestRelease) -> ReflectResult<Self> {
        Ok(Self {
            generation: fresh_generation()?,
            registry: Mutex::new(ResourceTypeRegistry::default()),
            hosts: BTreeMap::new(),
            slots: Mutex::new(ResourceSlots::default()),
            release_guest,
            retired: AtomicBool::new(false),
            store_error: Mutex::new(None),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn record_store_error(&self, message: String) {
        let mut slot = lock_unpoisoned(&self.store_error);
        if slot.is_none() {
            *slot = Some(message);
        }
    }

    fn store_error(&self) -> Option<String> {
        lock_unpoisoned(&self.store_error).clone()
    }

    /// Atomically retire the resource table once, draining all remaining host
    /// resource slots and invoking destructors outside slot locks (`P1-01`).
    pub fn retire_all(&self) {
        if self.retired.swap(true, Ordering::AcqRel) {
            return;
        }
        let live = std::mem::take(&mut lock_unpoisoned(&self.slots).live);
        for ((id, rep), _) in live {
            if let Some(destructor) = self.host(id).and_then(|host| host.destructor.as_ref()) {
                let _ = destructor(rep);
            }
        }
    }

    fn register(
        &mut self,
        interface: Option<&str>,
        name: &str,
        methods: BTreeSet<String>,
        destructor: Option<ResourceDestructor>,
    ) -> ReflectResult<ReflectResourceType> {
        let key = import_name(interface, name);
        if self.hosts.contains_key(&key) {
            return Err(error(format!("duplicate host resource {name}")));
        }
        let ty = lock_unpoisoned(&self.registry).register_host(name)?;
        self.hosts.insert(
            key,
            HostResource {
                ty: ty.clone(),
                methods,
                destructor,
            },
        );
        Ok(ty)
    }

    fn host(&self, id: u32) -> Option<&HostResource> {
        self.hosts.values().find(|host| host.ty.type_id == id)
    }

    pub fn live_host_count(&self) -> usize {
        lock_unpoisoned(&self.slots).live.len()
    }

    /// Authorize a live `0x1B` or host-object resource reference against the
    /// generation-scoped authority table, verifying generation, live slot,
    /// ownership state, and optional public method allowlist (P0-07, P1-01).
    pub fn authorize_resource(
        &self,
        type_id: u32,
        rep: u32,
        generation: u64,
        expected_owned_by_host: Option<bool>,
        method: Option<&str>,
    ) -> ReflectResult<()> {
        if self.is_retired() {
            return Err(error("component instance is closed"));
        }
        if generation != self.generation {
            return Err(error("resource belongs to a different store generation"));
        }
        let host = self
            .host(type_id)
            .ok_or_else(|| error("unknown host resource type"))?;
        if let Some(method_name) = method {
            host.authorize_method(method_name)?;
        }
        let slots = lock_unpoisoned(&self.slots);
        let owner = slots
            .live
            .get(&(type_id, rep))
            .ok_or_else(|| error("unknown or dropped resource"))?;
        if let Some(expect_host) = expected_owned_by_host {
            let expected = if expect_host {
                ResourceOwner::Host
            } else {
                ResourceOwner::Guest
            };
            if *owner != expected {
                return Err(error("resource ownership state mismatch"));
            }
        }
        Ok(())
    }

    fn allocate_rep(&self) -> ReflectResult<u32> {
        let mut slots = lock_unpoisoned(&self.slots);
        slots.next_rep = slots
            .next_rep
            .checked_add(1)
            .ok_or_else(|| error("resource representation space exhausted"))?;
        Ok(slots.next_rep)
    }

    pub fn new_resource(
        self: &Arc<Self>,
        interface: Option<&str>,
        name: &str,
    ) -> ReflectResult<ReflectResourceHandle> {
        if self.is_retired() {
            return Err(error("component instance is closed"));
        }
        let host = self
            .hosts
            .get(&import_name(interface, name))
            .ok_or_else(|| error(format!("unknown host resource {name}")))?;
        let rep = {
            let mut slots = lock_unpoisoned(&self.slots);
            if self.is_retired() {
                return Err(error("component instance is closed"));
            }
            if slots.live.len() >= MAX_HOST_RESOURCES {
                return Err(error(format!(
                    "host resource table limit ({MAX_HOST_RESOURCES}) exceeded"
                )));
            }
            let next = slots
                .next_rep
                .checked_add(1)
                .ok_or_else(|| error("resource representation space exhausted"))?;
            slots.next_rep = next;
            slots
                .live
                .insert((host.ty.type_id, next), ResourceOwner::Host);
            next
        };
        Ok(ReflectResourceHandle::new(
            self.clone(),
            host.ty.clone(),
            rep,
            true,
            None,
        ))
    }

    fn transfer(
        &self,
        id: u32,
        rep: u32,
        from: ResourceOwner,
        to: ResourceOwner,
    ) -> ReflectResult<()> {
        let mut slots = lock_unpoisoned(&self.slots);
        let owner = slots
            .live
            .get_mut(&(id, rep))
            .ok_or_else(|| error("unknown or dropped resource"))?;
        if *owner != from {
            return Err(error("resource ownership has already been transferred"));
        }
        *owner = to;
        Ok(())
    }

    fn retire(&self, id: u32, rep: u32, owner: ResourceOwner) -> ReflectResult<()> {
        let host = self
            .host(id)
            .ok_or_else(|| error("unknown host resource type"))?;
        {
            let mut slots = lock_unpoisoned(&self.slots);
            if slots.live.get(&(id, rep)) != Some(&owner) {
                return Err(error("resource already dropped or owned elsewhere"));
            }
            slots.live.remove(&(id, rep));
        }
        if let Some(destructor) = &host.destructor {
            destructor(rep)?;
        }
        Ok(())
    }

    fn guest_destructor(&self, id: u32, rep: u32) -> ReflectResult<()> {
        self.retire(id, rep, ResourceOwner::Guest)
    }

    fn lift(
        self: &Arc<Self>,
        cx: &mut Cx<'_>,
        slot: &mut Val,
        expected: ResourceType,
        owned: bool,
        scope: &mut ResourceScope,
    ) -> ReflectResult<ReflectResourceHandle> {
        let Val::Resource(raw) = *slot else {
            return Err(error("expected a resource"));
        };
        if self.is_retired() {
            return Err(error("component instance is closed"));
        }
        if raw.ty() != expected || raw.owned() != owned {
            return Err(error("resource type or ownership mismatch"));
        }
        if !owned && scope.borrowed.len() >= MAX_ACTIVE_BORROWS {
            return Err(error(format!(
                "active borrowed resource limit ({MAX_ACTIVE_BORROWS}) exceeded"
            )));
        }
        let ty = lock_unpoisoned(&self.registry).resolve(expected, None)?;
        let (rep, guest) = if self.host(ty.type_id).is_some() {
            let dynamic = raw.try_into_resource_dynamic(cx.as_context_mut())?;
            // Wasmtime consumed the table entry. Even a later ownership
            // error must not schedule another drop for that same index.
            *slot = Val::Bool(false);
            let rep = dynamic.rep();
            if dynamic.ty() != ty.type_id {
                return Err(error("host resource identity mismatch"));
            }
            if owned {
                self.transfer(ty.type_id, rep, ResourceOwner::Guest, ResourceOwner::Host)?;
            } else if !lock_unpoisoned(&self.slots)
                .live
                .contains_key(&(ty.type_id, rep))
            {
                return Err(error("borrow of an expired host resource"));
            }
            (rep, None)
        } else {
            let rep = self.allocate_rep()?;
            *slot = Val::Bool(false);
            (rep, Some(raw))
        };
        let handle = ReflectResourceHandle::new(self.clone(), ty, rep, owned, guest);
        if !owned {
            scope.borrowed.push(handle.clone());
        }
        Ok(handle)
    }
}

impl Drop for ReflectResourceTable {
    fn drop(&mut self) {
        self.retire_all();
    }
}

struct ResourceLife {
    live: bool,
    lends: usize,
}

struct ResourceLease {
    table: Arc<ReflectResourceTable>,
    ty: ReflectResourceType,
    rep: u32,
    own: bool,
    guest: Option<ResourceAny>,
    life: Mutex<ResourceLife>,
}

impl ResourceLease {
    fn release(&self, wait: bool) -> ReflectResult<()> {
        {
            let mut life = lock_unpoisoned(&self.life);
            if !life.live {
                return Err(error("resource is already dropped or transferred"));
            }
            if life.lends != 0 {
                return Err(error("resource has active borrows"));
            }
            life.live = false;
        }
        if self.table.is_retired() {
            return Ok(());
        }
        if let Some(raw) = self.guest {
            return (self.table.release_guest)(raw, wait);
        }
        if self.own {
            self.table
                .retire(self.ty.type_id, self.rep, ResourceOwner::Host)?;
        }
        Ok(())
    }
}

impl Drop for ResourceLease {
    fn drop(&mut self) {
        let _ = self.release(false);
    }
}

#[derive(Clone)]
pub struct ReflectResourceHandle(Arc<ResourceLease>);

impl fmt::Debug for ReflectResourceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReflectResourceHandle")
            .field("type_name", &self.type_name())
            .field("type_id", &self.type_id())
            .field("rep", &self.rep())
            .field("generation", &self.generation())
            .field("owned", &self.owned())
            .field("dropped", &self.is_dropped())
            .finish()
    }
}

impl ReflectResourceHandle {
    fn new(
        table: Arc<ReflectResourceTable>,
        ty: ReflectResourceType,
        rep: u32,
        own: bool,
        guest: Option<ResourceAny>,
    ) -> Self {
        Self(Arc::new(ResourceLease {
            table,
            ty,
            rep,
            own,
            guest,
            life: Mutex::new(ResourceLife {
                live: true,
                lends: 0,
            }),
        }))
    }

    pub fn type_name(&self) -> &str {
        &self.0.ty.name
    }
    pub fn type_id(&self) -> u32 {
        self.0.ty.type_id
    }
    pub fn rep(&self) -> u32 {
        self.0.rep
    }
    pub fn generation(&self) -> u64 {
        self.0.table.generation
    }
    pub fn owned(&self) -> bool {
        self.0.own
    }
    pub fn is_dropped(&self) -> bool {
        self.0.table.is_retired() || !lock_unpoisoned(&self.0.life).live
    }

    pub fn drop_resource(&self) -> ReflectResult<()> {
        if !self.owned() {
            return Err(error("borrowed resources cannot be explicitly dropped"));
        }
        self.0.release(true)
    }

    fn lower(
        &self,
        cx: &mut Cx<'_>,
        expected: ResourceType,
        own: bool,
        scope: &mut ResourceScope,
    ) -> ReflectResult<ResourceAny> {
        let table = resource_table(cx)?;
        if self.generation() != table.generation || !Arc::ptr_eq(&self.0.table, &table) {
            return Err(error("resource belongs to a different store generation"));
        }
        let ty = lock_unpoisoned(&table.registry).resolve(expected, None)?;
        if self.type_id() != ty.type_id {
            return Err(error("resource type mismatch"));
        }
        if !own && scope.lent.len() >= MAX_ACTIVE_BORROWS {
            return Err(error(format!(
                "active lent borrow limit ({MAX_ACTIVE_BORROWS}) exceeded"
            )));
        }
        let mut life = lock_unpoisoned(&self.0.life);
        if !life.live {
            return Err(error("resource is dropped or transferred"));
        }
        if own && (!self.owned() || life.lends != 0) {
            return Err(error("cannot transfer a borrowed resource"));
        }
        let raw = if let Some(raw) = self.0.guest {
            raw
        } else {
            let dynamic = if own {
                ResourceDynamic::new_own(self.rep(), self.type_id())
            } else {
                ResourceDynamic::new_borrow(self.rep(), self.type_id())
            };
            dynamic.try_into_resource_any(cx.as_context_mut())?
        };
        if own {
            if self.0.guest.is_none() {
                table.transfer(
                    self.type_id(),
                    self.rep(),
                    ResourceOwner::Host,
                    ResourceOwner::Guest,
                )?;
                scope.lowered_host_owned.push(self.clone());
            }
            life.live = false;
            scope.lowered_linear.push(Val::Resource(raw));
        } else {
            life.lends = life
                .lends
                .checked_add(1)
                .ok_or_else(|| error("resource borrow count overflow"))?;
            scope.lent.push(self.clone());
        }
        Ok(raw)
    }
}

/// Strictly iterative, non-recursive cleanup of Wasmtime `Val` trees containing
/// owned/borrowed resources, streams, futures, or error-contexts on partial
/// conversion failure or call error (#265 P0-08 / §3.12, #281 R-P0-01/02 & R-P1-01).
///
/// Immediately releases borrows, streams, futures, and error-contexts inside the
/// active `StoreContextMut`, and returns any owned `ResourceAny` handles so the
/// caller can drop them asynchronously via `resource_drop_concurrent(accessor).await`
/// outside `Accessor::with(...)` on async-required stores.
fn cleanup_wasmtime_vals(cx: &mut Cx<'_>, vals: Vec<Val>) -> Vec<ResourceAny> {
    let mut owned_resources = Vec::new();
    let mut stack = vals;
    while let Some(val) = stack.pop() {
        match val {
            Val::List(items) | Val::FixedLengthList(items) | Val::Tuple(items) => {
                stack.extend(items);
            }
            Val::Record(fields) => {
                stack.extend(fields.into_iter().map(|(_, v)| v));
            }
            Val::Map(entries) => {
                for (k, v) in entries {
                    stack.push(k);
                    stack.push(v);
                }
            }
            Val::Variant(_, Some(inner)) | Val::Option(Some(inner)) => {
                stack.push(*inner);
            }
            Val::Result(Ok(Some(inner))) | Val::Result(Err(Some(inner))) => {
                stack.push(*inner);
            }
            Val::Resource(raw) => {
                if raw.owned() {
                    owned_resources.push(raw);
                } else {
                    let _ = raw.drop_borrow(cx.as_context_mut());
                }
            }
            Val::Stream(mut stream) => {
                let _ = stream.close(cx.as_context_mut());
            }
            Val::Future(mut future) => {
                let _ = future.close(cx.as_context_mut());
            }
            Val::ErrorContext(mut err_ctx) => {
                let _ = err_ctx.close(cx.as_context_mut());
            }
            _ => {}
        }
    }
    owned_resources
}

async fn drop_owned_resources_concurrent(
    accessor: &Accessor<StoreData>,
    resources: Vec<ResourceAny>,
) {
    for raw in resources {
        let _ = raw.resource_drop_concurrent(accessor).await;
    }
}

/// A scope must outlive the corresponding Wasm call or host callback.
/// `finish` releases guest borrow entries before canonical scope validation.
/// `lowered_linear` records every linear resource/stream/future lowered into a
/// compound value so partial nested conversion failures roll back completely (`R-P1-02`, `P1-02`).
#[derive(Default)]
struct ResourceScope {
    borrowed: Vec<ReflectResourceHandle>,
    lent: Vec<ReflectResourceHandle>,
    lowered_linear: Vec<Val>,
    lowered_host_owned: Vec<ReflectResourceHandle>,
}

impl ResourceScope {
    fn commit_lowered(&mut self) {
        self.lowered_linear.clear();
        self.lowered_host_owned.clear();
    }

    fn has_lowered_linear(&self) -> bool {
        !self.lowered_linear.is_empty()
    }

    fn rollback_lowered(&mut self, cx: &mut Cx<'_>) -> Vec<ResourceAny> {
        let linear = std::mem::take(&mut self.lowered_linear);
        let deferred = cleanup_wasmtime_vals(cx, linear);
        // Explicitly reconcile host resource ownership in the reflection table
        // so failed partial lowering never leaves a stale Guest-owned slot (`P1-02`).
        for handle in self.lowered_host_owned.drain(..) {
            if handle
                .0
                .table
                .transfer(
                    handle.type_id(),
                    handle.rep(),
                    ResourceOwner::Guest,
                    ResourceOwner::Host,
                )
                .is_ok()
            {
                lock_unpoisoned(&handle.0.life).live = true;
            }
        }
        deferred
    }

    fn finish(&mut self, cx: &mut Cx<'_>) -> ReflectResult<()> {
        self.release_lends();
        let mut first_error = None;
        for handle in self.borrowed.drain(..) {
            let mut life = lock_unpoisoned(&handle.0.life);
            life.live = false;
            drop(life);
            if let Some(raw) = handle.0.guest
                && let Err(err) = raw.drop_borrow(cx.as_context_mut())
            {
                first_error.get_or_insert_with(|| ComponentReflectError::from(err));
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn release_lends(&mut self) {
        for handle in self.lent.drain(..) {
            let mut life = lock_unpoisoned(&handle.0.life);
            life.lends -= 1;
        }
    }
}

impl Drop for ResourceScope {
    fn drop(&mut self) {
        self.release_lends();
        for handle in self.borrowed.drain(..) {
            let _ = handle.0.release(false);
        }
    }
}

#[derive(Clone, Debug)]
pub enum ReflectVal {
    /// Empty stream or future payload.
    Unit,
    Bool(bool),
    S8(i8),
    U8(u8),
    S16(i16),
    U16(u16),
    S32(i32),
    U32(u32),
    S64(i64),
    U64(u64),
    F32(f32),
    F64(f64),
    Char(char),
    String(String),
    Bytes(Vec<u8>),
    List(Vec<ReflectVal>),
    FixedLengthList(Vec<ReflectVal>),
    Map(Vec<(ReflectVal, ReflectVal)>),
    Record(Vec<(String, ReflectVal)>),
    Tuple(Vec<ReflectVal>),
    Variant(String, Option<Box<ReflectVal>>),
    Enum(String),
    Option(Option<Box<ReflectVal>>),
    Result(Result<Option<Box<ReflectVal>>, Option<Box<ReflectVal>>>),
    Flags(Vec<String>),
    Resource(ReflectResourceHandle),
    Stream(ReflectStreamHandle),
    Future(ReflectFutureHandle),
    ErrorContext(String),
}

fn check_flags<'a>(names: &[String], allowed: impl Iterator<Item = &'a str>) -> ReflectResult<()> {
    let allowed: BTreeSet<_> = allowed.collect();
    let mut seen = BTreeSet::new();
    for name in names {
        if !allowed.contains(name.as_str()) || !seen.insert(name) {
            return Err(error(format!("unknown or duplicate flag {name:?}")));
        }
    }
    Ok(())
}

fn variant_payload(
    ty: &wasmtime::component::types::Variant,
    case: &str,
) -> ReflectResult<Option<Type>> {
    ty.cases()
        .find(|candidate| candidate.name == case)
        .map(|candidate| candidate.ty)
        .ok_or_else(|| error(format!("unknown variant case {case:?}")))
}

fn convert_payload<A, B>(
    value: Option<&A>,
    ty: Option<Type>,
    convert: impl FnOnce(&A, &Type) -> ReflectResult<B>,
) -> ReflectResult<Option<Box<B>>> {
    match (value, ty) {
        (None, None) => Ok(None),
        (Some(value), Some(ty)) => convert(value, &ty).map(Box::new).map(Some),
        _ => Err(error("payload presence does not match the component type")),
    }
}

fn reflect_val_to_wasmtime(
    cx: &mut Cx<'_>,
    ty: &Type,
    value: &ReflectVal,
    scope: &mut ResourceScope,
    depth: usize,
) -> ReflectResult<Val> {
    use ReflectVal as V;

    check_depth(depth)?;
    let next = depth + 1;
    let mut lower = |v: &V, t: &Type| reflect_val_to_wasmtime(cx, t, v, scope, next);

    Ok(match (ty, value) {
        (Type::Bool, V::Bool(v)) => Val::Bool(*v),
        (Type::S8, V::S8(v)) => Val::S8(*v),
        (Type::U8, V::U8(v)) => Val::U8(*v),
        (Type::S16, V::S16(v)) => Val::S16(*v),
        (Type::U16, V::U16(v)) => Val::U16(*v),
        (Type::S32, V::S32(v)) => Val::S32(*v),
        (Type::U32, V::U32(v)) => Val::U32(*v),
        (Type::S64, V::S64(v)) => Val::S64(*v),
        (Type::U64, V::U64(v)) => Val::U64(*v),
        (Type::Float32, V::F32(v)) => Val::Float32(*v),
        (Type::Float64, V::F64(v)) => Val::Float64(*v),
        (Type::Char, V::Char(v)) => Val::Char(*v),
        (Type::String, V::String(v)) => Val::String(v.clone()),
        (Type::List(t), V::Bytes(bytes)) if t.ty() == Type::U8 => {
            check_depth(next)?;
            Val::List(bytes.iter().copied().map(Val::U8).collect())
        }
        (Type::List(t), V::List(values)) => {
            let element = t.ty();
            Val::List(
                values
                    .iter()
                    .map(|v| lower(v, &element))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::FixedLengthList(t), V::FixedLengthList(values)) => {
            check_len(values.len(), t.len() as usize)?;
            let element = t.ty();
            Val::FixedLengthList(
                values
                    .iter()
                    .map(|v| lower(v, &element))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Map(t), V::Map(entries)) => {
            let (key, value) = (t.key(), t.value());
            Val::Map(
                entries
                    .iter()
                    .map(|(k, v)| Ok((lower(k, &key)?, lower(v, &value)?)))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Record(t), V::Record(fields)) => {
            check_len(fields.len(), t.fields().len())?;
            Val::Record(
                fields
                    .iter()
                    .zip(t.fields())
                    .map(|((name, v), field)| {
                        if name != field.name {
                            return Err(error(format!(
                                "expected field {}, received {name}",
                                field.name
                            )));
                        }
                        Ok((name.clone(), lower(v, &field.ty)?))
                    })
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Tuple(t), V::Tuple(values)) => {
            check_len(values.len(), t.types().len())?;
            Val::Tuple(
                values
                    .iter()
                    .zip(t.types())
                    .map(|(v, ty)| lower(v, &ty))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Variant(t), V::Variant(case, payload)) => Val::Variant(
            case.clone(),
            convert_payload(payload.as_deref(), variant_payload(t, case)?, lower)?,
        ),
        (Type::Enum(t), V::Enum(name)) if t.names().any(|n| n == name) => Val::Enum(name.clone()),
        (Type::Option(t), V::Option(value)) => Val::Option(
            value
                .as_deref()
                .map(|v| lower(v, &t.ty()).map(Box::new))
                .transpose()?,
        ),
        (Type::Result(t), V::Result(Ok(v))) => {
            Val::Result(Ok(convert_payload(v.as_deref(), t.ok(), lower)?))
        }
        (Type::Result(t), V::Result(Err(v))) => {
            Val::Result(Err(convert_payload(v.as_deref(), t.err(), lower)?))
        }
        (Type::Flags(t), V::Flags(names)) => {
            check_flags(names, t.names())?;
            Val::Flags(names.clone())
        }
        (Type::Own(t), V::Resource(handle)) => Val::Resource(handle.lower(cx, *t, true, scope)?),
        (Type::Borrow(t), V::Resource(handle)) => {
            Val::Resource(handle.lower(cx, *t, false, scope)?)
        }
        (Type::Stream(t), V::Stream(handle)) => {
            let stream = handle.lower(cx, t)?;
            scope.lowered_linear.push(Val::Stream(stream.clone()));
            Val::Stream(stream)
        }
        (Type::Future(t), V::Future(handle)) => {
            let future = handle.lower(cx, t)?;
            scope.lowered_linear.push(Val::Future(future.clone()));
            Val::Future(future)
        }
        (Type::ErrorContext, _) => {
            return Err(error(
                "Wasmtime 53 cannot construct error-context values safely",
            ));
        }
        _ => return Err(error(format!("value does not match component type {ty:?}"))),
    })
}

fn wasmtime_to_reflect_val(
    cx: &mut Cx<'_>,
    ty: &Type,
    value: &mut Val,
    scope: &mut ResourceScope,
    depth: usize,
) -> ReflectResult<ReflectVal> {
    use ReflectVal as V;

    check_depth(depth)?;
    let next = depth + 1;
    let mut lift = |v: &mut Val, t: &Type| wasmtime_to_reflect_val(cx, t, v, scope, next);

    Ok(match (ty, value) {
        (Type::Bool, Val::Bool(v)) => V::Bool(*v),
        (Type::S8, Val::S8(v)) => V::S8(*v),
        (Type::U8, Val::U8(v)) => V::U8(*v),
        (Type::S16, Val::S16(v)) => V::S16(*v),
        (Type::U16, Val::U16(v)) => V::U16(*v),
        (Type::S32, Val::S32(v)) => V::S32(*v),
        (Type::U32, Val::U32(v)) => V::U32(*v),
        (Type::S64, Val::S64(v)) => V::S64(*v),
        (Type::U64, Val::U64(v)) => V::U64(*v),
        (Type::Float32, Val::Float32(v)) => V::F32(*v),
        (Type::Float64, Val::Float64(v)) => V::F64(*v),
        (Type::Char, Val::Char(v)) => V::Char(*v),
        (Type::String, Val::String(v)) => V::String(v.clone()),
        (Type::List(t), Val::List(values)) if t.ty() == Type::U8 => {
            check_depth(next)?;
            V::Bytes(
                values
                    .iter()
                    .map(|v| match v {
                        Val::U8(byte) => Ok(*byte),
                        _ => Err(error("non-byte element in list<u8>")),
                    })
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::List(t), Val::List(values)) => {
            let element = t.ty();
            V::List(
                values
                    .iter_mut()
                    .map(|v| lift(v, &element))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::FixedLengthList(t), Val::FixedLengthList(values)) => {
            check_len(values.len(), t.len() as usize)?;
            let element = t.ty();
            V::FixedLengthList(
                values
                    .iter_mut()
                    .map(|v| lift(v, &element))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Map(t), Val::Map(entries)) => {
            let (key, value) = (t.key(), t.value());
            V::Map(
                entries
                    .iter_mut()
                    .map(|(k, v)| Ok((lift(k, &key)?, lift(v, &value)?)))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Record(t), Val::Record(fields)) => {
            check_len(fields.len(), t.fields().len())?;
            V::Record(
                fields
                    .iter_mut()
                    .zip(t.fields())
                    .map(|((name, v), field)| {
                        if name != field.name {
                            return Err(error(format!("unexpected record field {name:?}")));
                        }
                        Ok((name.clone(), lift(v, &field.ty)?))
                    })
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Tuple(t), Val::Tuple(values)) => {
            check_len(values.len(), t.types().len())?;
            V::Tuple(
                values
                    .iter_mut()
                    .zip(t.types())
                    .map(|(v, ty)| lift(v, &ty))
                    .collect::<ReflectResult<_>>()?,
            )
        }
        (Type::Variant(t), Val::Variant(case, payload)) => {
            let expected = variant_payload(t, case)?;
            let lifted = match (payload.as_deref_mut(), expected) {
                (Some(v), Some(et)) => Some(Box::new(lift(v, &et)?)),
                (None, None) => None,
                _ => return Err(error("payload presence does not match component type")),
            };
            V::Variant(case.clone(), lifted)
        }
        (Type::Enum(t), Val::Enum(name)) if t.names().any(|n| n == name) => V::Enum(name.clone()),
        (Type::Option(t), Val::Option(value)) => V::Option(
            value
                .as_deref_mut()
                .map(|v| lift(v, &t.ty()).map(Box::new))
                .transpose()?,
        ),
        (Type::Result(t), Val::Result(Ok(v))) => {
            let lifted = match (v.as_deref_mut(), t.ok()) {
                (Some(val), Some(et)) => Some(Box::new(lift(val, &et)?)),
                (None, None) => None,
                _ => return Err(error("payload presence does not match component type")),
            };
            V::Result(Ok(lifted))
        }
        (Type::Result(t), Val::Result(Err(v))) => {
            let lifted = match (v.as_deref_mut(), t.err()) {
                (Some(val), Some(et)) => Some(Box::new(lift(val, &et)?)),
                (None, None) => None,
                _ => return Err(error("payload presence does not match component type")),
            };
            V::Result(Err(lifted))
        }
        (Type::Flags(t), Val::Flags(names)) => {
            check_flags(names, t.names())?;
            V::Flags(names.clone())
        }
        (Type::Own(t), slot @ Val::Resource(_)) => {
            V::Resource(resource_table(cx)?.lift(cx, slot, *t, true, scope)?)
        }
        (Type::Borrow(t), slot @ Val::Resource(_)) => {
            V::Resource(resource_table(cx)?.lift(cx, slot, *t, false, scope)?)
        }
        // Until the pipe is established the enclosing conversion still owns
        // the raw value. Leave it in place for rollback on any earlier error.
        (Type::Stream(t), slot @ Val::Stream(_)) => {
            let Val::Stream(raw) = slot else {
                unreachable!()
            };
            let stream = ReflectStreamHandle::lift(cx, t, raw.clone())?;
            *slot = Val::Bool(false);
            V::Stream(stream)
        }
        (Type::Future(t), slot @ Val::Future(_)) => {
            let Val::Future(raw) = slot else {
                unreachable!()
            };
            let future = ReflectFutureHandle::lift(cx, t, raw.clone())?;
            *slot = Val::Bool(false);
            V::Future(future)
        }
        (Type::ErrorContext, _) => {
            return Err(error(
                "Wasmtime 53 cannot inspect error-context values safely",
            ));
        }
        _ => {
            return Err(error(format!(
                "Wasmtime value does not match component type {ty:?}"
            )));
        }
    })
}

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{OnceLock, atomic::AtomicBool},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    runtime::{Handle, Runtime},
    sync::{mpsc, oneshot, watch},
};
use wasmtime::{
    Store,
    component::{
        Accessor, Destination, DynamicFutureConsumer, DynamicFutureProducer, DynamicItem,
        DynamicSource, DynamicStreamConsumer, DynamicStreamProducer, Func, FutureAny, Instance,
        Linker, Source, StreamAny, StreamConsumer, StreamProducer, StreamReader, StreamResult,
        types::{FutureType, StreamType},
    },
};

pub type ReflectBoxFuture<T> = Pin<Box<dyn Future<Output = ReflectResult<T>> + Send + 'static>>;

pub type ReflectHandler =
    Arc<dyn Fn(&[ReflectVal]) -> ReflectResult<Vec<ReflectVal>> + Send + Sync>;

pub type ReflectAsyncHandler =
    Arc<dyn Fn(Vec<ReflectVal>) -> ReflectBoxFuture<Vec<ReflectVal>> + Send + Sync>;

pub type TypedReflectHandler =
    Arc<dyn Fn(&ReflectFuncType, &[ReflectVal]) -> ReflectResult<Vec<ReflectVal>> + Send + Sync>;

pub type TypedReflectAsyncHandler = Arc<
    dyn Fn(ReflectFuncType, Vec<ReflectVal>) -> ReflectBoxFuture<Vec<ReflectVal>> + Send + Sync,
>;

pub type ReflectCompletion<T> = Box<dyn FnOnce(ReflectResult<T>) + Send + 'static>;

fn reflect_runtime() -> ReflectResult<&'static Runtime> {
    static RUNTIME: OnceLock<ReflectResult<Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(
                    std::thread::available_parallelism()
                        .map_or(2, usize::from)
                        .clamp(2, 16),
                )
                .thread_name("parru-component")
                .enable_all()
                .build()
                .map_err(ComponentReflectError::from)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Blocking entry point for detached Python calls.
///
/// Calling this from a Tokio worker would recursively drive a runtime.
pub fn reflect_block_on<T>(future: impl Future<Output = ReflectResult<T>>) -> ReflectResult<T> {
    if Handle::try_current().is_ok() {
        return Err(error(
            "blocking component operation inside an async runtime",
        ));
    }
    reflect_runtime()?.block_on(future)
}

/// Deliver the result of a backpressured operation to a foreign runtime.
/// Waiting for capacity uses no blocking thread. The completion may attach
/// an interpreter, so run it away from the store-driving workers.
pub fn notify_reflect_completion<T: Send + 'static>(
    pending: impl Future<Output = T> + Send + 'static,
    notify: impl FnOnce(T) + Send + 'static,
) -> ReflectResult<()> {
    reflect_runtime()?.spawn(async move {
        let result = pending.await;
        tokio::task::spawn_blocking(move || notify(result));
    });
    Ok(())
}

/// Schedule a foreign-language callback and await its completion without
/// blocking a Tokio worker. The returned guard lives until completion or
/// cancellation, allowing its destructor to cancel the foreign future.
pub async fn await_reflect_callback<T, G, F>(start: F) -> ReflectResult<T>
where
    T: Send + 'static,
    G: Send + 'static,
    F: FnOnce(ReflectCompletion<T>) -> ReflectResult<G> + Send + 'static,
{
    await_callback_with_timeout(Duration::from_millis(crate::DEFAULT_TURN_TIMEOUT_MS), start).await
}

async fn await_callback_with_timeout<T, G, F>(deadline: Duration, start: F) -> ReflectResult<T>
where
    T: Send + 'static,
    G: Send + 'static,
    F: FnOnce(ReflectCompletion<T>) -> ReflectResult<G> + Send + 'static,
{
    // The deadline includes waiting for a worker and attaching the interpreter.
    tokio::time::timeout(deadline, async move {
        let (tx, rx) = oneshot::channel();
        let _guard = reflect_runtime()?
            .spawn_blocking(move || {
                if tx.is_closed() {
                    return Err(error("host callback was cancelled")
                        .with_callback_code(CallbackCode::Cancelled));
                }
                start(Box::new(move |result| {
                    let _ = tx.send(result);
                }))
            })
            .await
            .map_err(|e| {
                error(format!("callback scheduling failed: {e}"))
                    .with_callback_code(CallbackCode::Busy)
            })??;
        rx.await.map_err(|_| {
            error("host callback was cancelled").with_callback_code(CallbackCode::Cancelled)
        })?
    })
    .await
    .map_err(|_| error("host callback timed out").with_callback_code(CallbackCode::Cancelled))?
}

fn lift_arguments(
    cx: &mut Cx<'_>,
    ty: &ComponentFunc,
    arguments: &[Val],
    scope: &mut ResourceScope,
    method: Option<&MethodImport>,
) -> ReflectResult<(ReflectFuncType, Vec<ReflectVal>)> {
    check_len(arguments.len(), ty.params().len())?;
    let table = resource_table(cx)?;
    let signature = ReflectFuncType::from_wasmtime(ty, &mut lock_unpoisoned(&table.registry))?;
    let mut owned_args = arguments.to_vec();
    let mut values = Vec::with_capacity(owned_args.len());
    for (v, (_, t)) in owned_args.iter_mut().zip(ty.params()) {
        match wasmtime_to_reflect_val(cx, &t, v, scope, 0) {
            Ok(val) => values.push(val),
            Err(err) => {
                let deferred = cleanup_wasmtime_vals(cx, owned_args);
                cx.data_mut().deferred_drops.extend(deferred);
                return Err(err);
            }
        }
    }
    if let Some(method) = method {
        method.authorize(&table, &values)?;
    }
    Ok((signature, values))
}

fn lower_results(
    cx: &mut Cx<'_>,
    ty: &ComponentFunc,
    values: &[ReflectVal],
    results: &mut [Val],
    scope: &mut ResourceScope,
) -> Result<(), (ComponentReflectError, Vec<ResourceAny>)> {
    if let Err(err) = check_len(values.len(), ty.results().len()) {
        return Err((err, Vec::new()));
    }
    if let Err(err) = check_len(results.len(), values.len()) {
        return Err((err, Vec::new()));
    }
    let mut lowered_count = 0usize;
    for ((slot, value), t) in results.iter_mut().zip(values).zip(ty.results()) {
        match reflect_val_to_wasmtime(cx, &t, value, scope, 0) {
            Ok(val) => {
                *slot = val;
                lowered_count += 1;
            }
            Err(err) => {
                for prev in &mut results[..lowered_count] {
                    *prev = Val::Bool(false);
                }
                let deferred = scope.rollback_lowered(cx);
                return Err((err, deferred));
            }
        }
    }
    scope.commit_lowered();
    Ok(())
}

fn finish_import(
    cx: &mut Cx<'_>,
    ty: &ComponentFunc,
    outcome: ReflectResult<Vec<ReflectVal>>,
    results: &mut [Val],
    scope: &mut ResourceScope,
) -> ReflectResult<()> {
    let lowered = outcome.and_then(|values| {
        lower_results(cx, ty, &values, results, scope).map_err(|(err, deferred)| {
            cx.data_mut().deferred_drops.extend(deferred);
            err
        })
    });
    scope.finish(cx).and(lowered)
}

#[derive(Clone)]
enum Definition {
    Sync(TypedReflectAsyncHandler),
    Async(TypedReflectAsyncHandler),
    Resource {
        methods: BTreeSet<String>,
        destructor: Option<ResourceDestructor>,
    },
}

#[derive(Clone, Default)]
pub struct ReflectLinker {
    definitions: BTreeMap<ImportName, Definition>,
    trap_unknown: bool,
}

impl ReflectLinker {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(
        &mut self,
        interface: Option<&str>,
        name: &str,
        definition: Definition,
    ) -> ReflectResult<()> {
        use std::collections::btree_map::Entry;
        if name.is_empty() || interface == Some("") {
            return Err(error("empty component import name"));
        }
        match self.definitions.entry(import_name(interface, name)) {
            Entry::Vacant(entry) => {
                entry.insert(definition);
                Ok(())
            }
            Entry::Occupied(_) => Err(error(format!("duplicate component import {name}"))),
        }
    }

    pub fn add_func(
        &mut self,
        interface: Option<&str>,
        name: &str,
        handler: ReflectHandler,
    ) -> ReflectResult<()> {
        self.add_typed_func(interface, name, Arc::new(move |_, args| handler(args)))
    }

    pub fn add_func_async(
        &mut self,
        interface: Option<&str>,
        name: &str,
        handler: ReflectAsyncHandler,
    ) -> ReflectResult<()> {
        self.add_typed_func_async(interface, name, Arc::new(move |_, args| handler(args)))
    }

    pub fn add_typed_func(
        &mut self,
        interface: Option<&str>,
        name: &str,
        handler: TypedReflectHandler,
    ) -> ReflectResult<()> {
        self.add_typed_func_blocking(
            interface,
            name,
            Arc::new(move |ty, args| Box::pin(std::future::ready(handler(&ty, &args)))),
        )
    }

    /// Register a plain WIT function whose host implementation can suspend.
    /// This blocks guest execution without blocking the runtime thread.
    pub fn add_typed_func_blocking(
        &mut self,
        interface: Option<&str>,
        name: &str,
        handler: TypedReflectAsyncHandler,
    ) -> ReflectResult<()> {
        self.insert(interface, name, Definition::Sync(handler))
    }

    pub fn add_typed_func_async(
        &mut self,
        interface: Option<&str>,
        name: &str,
        handler: TypedReflectAsyncHandler,
    ) -> ReflectResult<()> {
        self.insert(interface, name, Definition::Async(handler))
    }

    pub fn add_resource(
        &mut self,
        interface: Option<&str>,
        name: &str,
        destructor: Option<ResourceDestructor>,
    ) -> ReflectResult<()> {
        self.insert(
            interface,
            name,
            Definition::Resource {
                methods: BTreeSet::new(),
                destructor,
            },
        )
    }

    /// Register a host resource. Both synchronous and asynchronous WIT
    /// `[method]` and `[static]` imports check this allowlist before dispatch.
    pub fn add_resource_with_methods(
        &mut self,
        interface: Option<&str>,
        name: &str,
        methods: impl IntoIterator<Item = String>,
        destructor: Option<ResourceDestructor>,
    ) -> ReflectResult<()> {
        let mut allowlist = BTreeSet::new();
        for method in methods {
            if !public_method_name(&method) {
                return Err(error(format!(
                    "resource method {method:?} must be a non-empty public ASCII identifier"
                )));
            }
            if !allowlist.insert(method.clone()) {
                return Err(error(format!("duplicate resource method {method:?}")));
            }
        }
        if allowlist.is_empty() {
            return Err(error("resource method allowlist cannot be empty"));
        }
        self.insert(
            interface,
            name,
            Definition::Resource {
                methods: allowlist,
                destructor,
            },
        )
    }

    pub fn define_unknown_imports_as_traps(&mut self) {
        self.trap_unknown = true;
    }

    fn build_linker(
        &self,
        component: &ReflectComponent,
        table: &mut ReflectResourceTable,
    ) -> ReflectResult<Linker<StoreData>> {
        let mut linker = Linker::<StoreData>::new(component.component.engine());
        for ((interface, name), definition) in &self.definitions {
            let mut target = match interface {
                Some(interface) => linker.instance(interface)?,
                None => linker.root(),
            };
            match definition {
                Definition::Resource {
                    methods,
                    destructor,
                } => {
                    let ty = table.register(
                        interface.as_deref(),
                        name,
                        methods.clone(),
                        destructor.clone(),
                    )?;
                    let id = ty.type_id;
                    target.resource(name, ResourceType::host_dynamic(id), move |cx, rep| {
                        resource_table(&cx)?.guest_destructor(id, rep)?;
                        Ok(())
                    })?;
                }
                Definition::Sync(handler) => {
                    let handler = handler.clone();
                    let method = MethodImport::parse(interface.as_deref(), name)?;
                    target.func_new_async(name, move |mut cx, ty, args, results| {
                        let handler = handler.clone();
                        let method = method.clone();
                        Box::new(async move {
                            let mut scope = ResourceScope::default();
                            let outcome = match lift_arguments(
                                &mut cx,
                                &ty,
                                args,
                                &mut scope,
                                method.as_deref(),
                            ) {
                                Ok((signature, values)) => handler(signature, values).await,
                                Err(err) => Err(err),
                            };
                            finish_import(&mut cx, &ty, outcome, results, &mut scope)?;
                            Ok(())
                        })
                    })?;
                }
                Definition::Async(handler) => {
                    let handler = handler.clone();
                    let method = MethodImport::parse(interface.as_deref(), name)?;
                    target.func_new_concurrent(name, move |accessor, ty, args, results| {
                        let handler = handler.clone();
                        let method = method.clone();
                        Box::pin(async move {
                            let mut scope = ResourceScope::default();
                            let lifted = accessor.with(|mut access| {
                                lift_arguments(
                                    &mut access.as_context_mut(),
                                    &ty,
                                    args,
                                    &mut scope,
                                    method.as_deref(),
                                )
                            });
                            let outcome = match lifted {
                                Ok((signature, values)) => handler(signature, values).await,
                                Err(err) => Err(err),
                            };
                            accessor.with(|mut access| {
                                finish_import(
                                    &mut access.as_context_mut(),
                                    &ty,
                                    outcome,
                                    results,
                                    &mut scope,
                                )
                            })?;
                            Ok(())
                        })
                    })?;
                }
            }
        }
        if self.trap_unknown {
            linker.define_unknown_imports_as_traps(&component.component)?;
        }
        Ok(linker)
    }

    pub fn instantiate(&self, component: &ReflectComponent) -> ReflectResult<ReflectInstance> {
        reflect_block_on(self.instantiate_inner(component, false))
    }

    pub async fn instantiate_async(
        &self,
        component: &ReflectComponent,
    ) -> ReflectResult<ReflectInstance> {
        self.instantiate_inner(component, true).await
    }

    async fn instantiate_inner(
        &self,
        component: &ReflectComponent,
        asynchronous: bool,
    ) -> ReflectResult<ReflectInstance> {
        let runtime = reflect_runtime()?;
        let (tx, rx) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (stopped_tx, stopped) = watch::channel(false);
        let driver = Arc::new(StoreDriver {
            tx,
            busy: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            shutdown,
            stopped,
        });
        let release_driver = driver.clone();
        let mut table = ReflectResourceTable::new(Arc::new(move |raw, wait| {
            release_driver.release(raw, wait)
        }))?;
        let linker = self.build_linker(component, &mut table)?;
        let table = Arc::new(table);
        let engine = component.component.engine();
        let mut store = Store::new(
            engine,
            StoreData {
                resources: Arc::downgrade(&table),
                deferred_drops: Vec::new(),
            },
        );
        store.set_epoch_deadline(u64::MAX);
        store.set_fuel(DEFAULT_REFLECT_FUEL)?;
        store.set_component_async_resource_limit(MAX_ASYNC_RESOURCES)?;
        let needs_async = asynchronous
            || self.trap_unknown
            || self
                .definitions
                .values()
                // Plain WIT imports also use func_new_async so the host may suspend.
                .any(|d| matches!(d, Definition::Sync(_) | Definition::Async(_)));
        let instance = if needs_async {
            linker
                .instantiate_async(&mut store, &component.component)
                .await?
        } else {
            linker.instantiate(&mut store, &component.component)?
        };
        let reflected = ReflectInstance::inspect(component, &instance, &mut store, driver, table)?;
        runtime.spawn(run_store(store, rx, shutdown_rx, stopped_tx));
        Ok(reflected)
    }
}

type CallResult = ReflectResult<Vec<ReflectVal>>;
type Reply = oneshot::Sender<CallResult>;

enum StoreOperation {
    Call(Func, Vec<ReflectVal>),
    Release(ResourceAny),
}

struct StoreRequest {
    operation: StoreOperation,
    reply: Option<Reply>,
    permit: Option<CallPermit>,
}

struct CallPermit(Arc<AtomicBool>);

impl Drop for CallPermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Only one foreground call is admitted at a time. Resource finalizers may
/// enqueue cleanup without blocking the worker executing a host callback.
struct StoreDriver {
    tx: mpsc::UnboundedSender<StoreRequest>,
    busy: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    shutdown: watch::Sender<bool>,
    stopped: watch::Receiver<bool>,
}

impl StoreDriver {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.tx.is_closed()
    }

    fn request_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.shutdown.send_replace(true);
        }
    }

    fn close(&self, table: &ReflectResourceTable) {
        self.request_close();
        // Wait briefly for the store actor to exit and retire the resource table
        // cleanly; fall back to direct idempotent retirement if invoked from a
        // context that cannot block (`P1-01`, `P1-05`).
        if Handle::try_current().is_err() {
            let mut stopped = self.stopped.clone();
            if !*stopped.borrow() {
                let _ = reflect_block_on(async {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        stopped.wait_for(|done| *done),
                    )
                    .await;
                    Ok(())
                });
            }
        }
        table.retire_all();
    }

    fn reserve(&self) -> ReflectResult<CallPermit> {
        if self.is_closed() {
            return Err(error("component instance is closed"));
        }
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| error("component store is busy or was re-entered"))?;
        if self.is_closed() {
            self.busy.store(false, Ordering::Release);
            return Err(error("component instance is closed"));
        }
        Ok(CallPermit(self.busy.clone()))
    }

    fn submit(
        &self,
        operation: StoreOperation,
        permit: CallPermit,
    ) -> ReflectResult<oneshot::Receiver<CallResult>> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(StoreRequest {
                operation,
                reply: Some(tx),
                permit: Some(permit),
            })
            .map_err(|_| error("component store has terminated"))?;
        Ok(rx)
    }

    fn release(&self, raw: ResourceAny, wait: bool) -> ReflectResult<()> {
        if self.is_closed() {
            return Ok(());
        }
        if wait
            && Handle::try_current().is_err()
            && let Ok(permit) = self.reserve()
        {
            let rx = self.submit(StoreOperation::Release(raw), permit)?;
            return reflect_block_on(async move {
                rx.await
                    .map_err(|_| error("resource destruction was interrupted"))??;
                Ok(())
            });
        }
        let _ = self.tx.send(StoreRequest {
            operation: StoreOperation::Release(raw),
            reply: None,
            permit: None,
        });
        Ok(())
    }
}

async fn execute_call(
    accessor: &Accessor<StoreData>,
    func: Func,
    args: Vec<ReflectVal>,
) -> (CallResult, bool) {
    let mut scope = ResourceScope::default();
    let prepared = accessor.with(
        |mut access| -> Result<_, (ComponentReflectError, Vec<ResourceAny>, bool)> {
            let ty = func.ty(&access);
            if let Err(err) = check_len(args.len(), ty.params().len()) {
                return Err((err, Vec::new(), false));
            }
            let mut cx = access.as_context_mut();
            let mut params = Vec::with_capacity(args.len());
            for (v, (_, t)) in args.iter().zip(ty.params()) {
                match reflect_val_to_wasmtime(&mut cx, &t, v, &mut scope, 0) {
                    Ok(val) => params.push(val),
                    Err(err) => {
                        let had_linear = scope.has_lowered_linear();
                        let deferred = scope.rollback_lowered(&mut cx);
                        let _ = scope.finish(&mut cx);
                        return Err((err, deferred, had_linear));
                    }
                }
            }
            scope.commit_lowered();
            Ok((ty, params))
        },
    );
    let (ty, params) = match prepared {
        Ok(pair) => pair,
        Err((err, deferred, had_linear)) => {
            if !deferred.is_empty() {
                drop_owned_resources_concurrent(accessor, deferred).await;
            }
            // Only poison if linear ownership had already transitioned mid-lowering (`R-P1-02`).
            return (Err(err), had_linear);
        }
    };
    let mut results = vec![Val::Bool(false); ty.results().len()];
    let called = func.call_concurrent(accessor, &params, &mut results).await;
    let callback_drops =
        accessor.with(|mut access| std::mem::take(&mut access.data_mut().deferred_drops));
    drop_owned_resources_concurrent(accessor, callback_drops).await;
    let (output, deferred) = accessor.with(|mut access| -> (CallResult, Vec<ResourceAny>) {
        let mut cx = access.as_context_mut();
        if let Err(err) = called {
            let deferred = cleanup_wasmtime_vals(&mut cx, results);
            let _ = scope.finish(&mut cx);
            return (Err(ComponentReflectError::from(err)), deferred);
        }
        if let Err(err) = scope.finish(&mut cx) {
            let deferred = cleanup_wasmtime_vals(&mut cx, results);
            return (Err(err), deferred);
        }
        let mut output = Vec::with_capacity(results.len());
        let mut remaining = results.into_iter();
        for t in ty.results() {
            let Some(mut v) = remaining.next() else {
                let _ = scope.finish(&mut cx);
                return (Err(error("component result arity mismatch")), Vec::new());
            };
            match wasmtime_to_reflect_val(&mut cx, &t, &mut v, &mut scope, 0) {
                Ok(val) => output.push(val),
                Err(err) => {
                    let mut leftovers = vec![v];
                    leftovers.extend(remaining);
                    let deferred = cleanup_wasmtime_vals(&mut cx, leftovers);
                    let _ = scope.finish(&mut cx);
                    return (Err(err), deferred);
                }
            }
        }
        match scope.finish(&mut cx) {
            Ok(()) => (Ok(output), Vec::new()),
            Err(err) => (Err(err), Vec::new()),
        }
    });
    if !deferred.is_empty() {
        drop_owned_resources_concurrent(accessor, deferred).await;
    }
    let poisoned = output.is_err();
    (output, poisoned)
}

/// Keep the event loop alive between calls so that piped streams and futures
/// continue progressing after the exporting function has returned.
async fn run_store(
    mut store: Store<StoreData>,
    mut rx: mpsc::UnboundedReceiver<StoreRequest>,
    mut shutdown_rx: watch::Receiver<bool>,
    stopped_tx: watch::Sender<bool>,
) {
    // The table keeps a sender for deferred resource drops. If the receiving
    // task also owns the table, the final sender can never go away. Instances,
    // functions, resources and lifted readers own it for as long as needed.
    let resources = store.data().resources.clone();
    let mut pending: Option<Reply> = None;
    let mut abnormal_error: Option<String> = None;
    let outcome = {
        let run_fut = store.run_concurrent(async |accessor| {
            while let Some(request) = rx.recv().await {
                let StoreRequest {
                    operation,
                    reply,
                    permit,
                } = request;
                pending = reply;
                let (result, poisoned) = match operation {
                    StoreOperation::Call(func, args) => execute_call(accessor, func, args).await,
                    StoreOperation::Release(raw) => {
                        let released = if raw.owned() {
                            raw.resource_drop_concurrent(accessor).await
                        } else {
                            accessor.with(|access| raw.drop_borrow(access))
                        };
                        let res = released
                            .map(|()| Vec::new())
                            .map_err(ComponentReflectError::from);
                        let err = res.is_err();
                        (res, err)
                    }
                };
                if poisoned && let Err(ref err) = result {
                    abnormal_error = Some(err.to_string());
                }
                drop(permit);
                if let Some(reply) = pending.take() {
                    let _ = reply.send(result);
                }
                // Wasmtime traps and post-call conversion failures poison the store;
                // clean pre-call validation errors leave the store healthy.
                if poisoned {
                    break;
                }
            }
        });
        tokio::select! {
            biased;
            // A dropped sender is natural teardown. Drain queued resource
            // releases in that case. Only an explicit signal interrupts calls.
            Ok(_) = shutdown_rx.wait_for(|closed| *closed) => {
                Err(wasmtime::Error::msg("component instance closed"))
            }
            res = run_fut => res,
        }
    };
    let table = resources.upgrade();
    if let Some(table) = &table
        && let Some(msg) =
            abnormal_error.or_else(|| outcome.as_ref().err().map(|err| format!("{err:#}")))
    {
        table.record_store_error(msg);
    }
    if let Some(reply) = pending {
        let err = outcome.err().map_or_else(
            || error("component store stopped"),
            ComponentReflectError::from,
        );
        let _ = reply.send(Err(err));
    }
    drop(store);
    if let Some(table) = table {
        // User-defined destructors may block. Do not occupy a store worker.
        let _ = tokio::task::spawn_blocking(move || table.retire_all()).await;
    }
    stopped_tx.send_replace(true);
}

type ReflectedFunctions = BTreeMap<ImportName, (Func, ReflectFuncType)>;

#[derive(Clone)]
pub struct ReflectInstance {
    driver: Arc<StoreDriver>,
    resources: Arc<ReflectResourceTable>,
    exports: Arc<ReflectExports>,
    functions: Arc<ReflectedFunctions>,
}

impl ReflectInstance {
    fn inspect(
        component: &ReflectComponent,
        instance: &Instance,
        store: &mut Store<StoreData>,
        driver: Arc<StoreDriver>,
        resources: Arc<ReflectResourceTable>,
    ) -> ReflectResult<Self> {
        let mut registry = lock_unpoisoned(&resources.registry);
        let mut items = Vec::new();
        for name in component.exports().keys() {
            let (item, _) = instance
                .get_export(&mut *store, None, name)
                .ok_or_else(|| error(format!("missing component export {name}")))?;
            items.push((name.clone(), item));
        }
        let exports = reflect_items(component.component.engine(), items, &mut registry, 0)?;
        let mut functions = BTreeMap::new();
        let mut register = |interface: Option<&str>, name: &str| -> ReflectResult<()> {
            let parent = interface
                .map(|i| {
                    instance
                        .get_export_index(&mut *store, None, i)
                        .ok_or_else(|| error(format!("missing interface {i}")))
                })
                .transpose()?;
            let index = instance
                .get_export_index(&mut *store, parent.as_ref(), name)
                .ok_or_else(|| error(format!("missing function export {name}")))?;
            let func = instance
                .get_func(&mut *store, index)
                .ok_or_else(|| error(format!("export {name} is not a callable function")))?;
            let ty = ReflectFuncType::from_wasmtime(&func.ty(&*store), &mut registry)?;
            functions.insert(import_name(interface, name), (func, ty));
            Ok(())
        };
        for (name, item) in &exports {
            match item {
                ReflectExportItem::Func(_) => register(None, name)?,
                ReflectExportItem::Instance(children) => {
                    for (child, item) in children {
                        if matches!(item, ReflectExportItem::Func(_)) {
                            register(Some(name), child)?;
                        }
                    }
                }
                _ => {}
            }
        }
        drop(registry);
        Ok(Self {
            driver,
            resources,
            exports: Arc::new(exports),
            functions: Arc::new(functions),
        })
    }

    pub fn exports(&self) -> &ReflectExports {
        &self.exports
    }

    pub fn generation(&self) -> u64 {
        self.resources.generation()
    }

    pub fn is_closed(&self) -> bool {
        self.driver.is_closed() || self.resources.is_retired()
    }

    /// Signal shutdown without joining the actor or running destructors.
    /// Async callers can signal before waiting on a saturated worker pool.
    pub fn request_close(&self) {
        self.driver.request_close();
    }

    pub fn close(&self) {
        self.driver.close(&self.resources);
    }

    pub fn live_host_resource_count(&self) -> usize {
        self.resources.live_host_count()
    }

    pub fn new_resource(
        &self,
        interface: Option<&str>,
        name: &str,
    ) -> ReflectResult<ReflectResourceHandle> {
        if self.is_closed() {
            return Err(error("component instance is closed"));
        }
        self.resources.new_resource(interface, name)
    }

    pub fn authorize_resource(
        &self,
        type_id: u32,
        rep: u32,
        generation: u64,
        expected_owned_by_host: Option<bool>,
        method: Option<&str>,
    ) -> ReflectResult<()> {
        self.resources
            .authorize_resource(type_id, rep, generation, expected_owned_by_host, method)
    }

    pub fn get_func(&self, interface: Option<&str>, name: &str) -> ReflectResult<ReflectFunc> {
        let (func, ty) = self
            .functions
            .get(&import_name(interface, name))
            .ok_or_else(|| error(format!("unknown component function {name}")))?;
        Ok(ReflectFunc {
            instance: self.clone(),
            name: name.to_owned(),
            func: *func,
            ty: ty.clone(),
        })
    }
}

#[derive(Clone)]
pub struct ReflectFunc {
    instance: ReflectInstance,
    name: String,
    func: Func,
    ty: ReflectFuncType,
}

impl ReflectFunc {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn ty(&self) -> &ReflectFuncType {
        &self.ty
    }

    pub fn call(&self, args: impl Into<Vec<ReflectVal>>) -> CallResult {
        reflect_block_on(self.call_async(args.into()))
    }

    pub async fn call_async(&self, args: impl Into<Vec<ReflectVal>>) -> CallResult {
        let args = args.into();
        check_len(args.len(), self.ty.params.len())?;
        let driver = &self.instance.driver;
        let permit = driver.reserve()?;
        let rx = driver.submit(StoreOperation::Call(self.func, args), permit)?;
        rx.await
            .map_err(|_| error("component call was interrupted"))?
    }
}

enum Packet {
    Bytes(Bytes),
    Values(VecDeque<ReflectVal>),
}

struct Inbox {
    rx: mpsc::Receiver<Packet>,
    pending: Option<Packet>,
}

impl Inbox {
    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<Option<Packet>> {
        match self.pending.take() {
            Some(packet) => Poll::Ready(Some(packet)),
            None => self.rx.poll_recv(cx),
        }
    }

    fn split(&mut self, packet: Packet, limit: usize) -> Packet {
        match packet {
            Packet::Bytes(mut data) if data.len() > limit => {
                let head = data.split_to(limit);
                self.pending = Some(Packet::Bytes(data));
                Packet::Bytes(head)
            }
            Packet::Values(mut values) if values.len() > limit => {
                self.pending = Some(Packet::Values(values.split_off(limit)));
                Packet::Values(values)
            }
            other => other,
        }
    }
}

struct ReadEnd {
    payload: Option<ReflectValType>,
    owner: Option<Arc<ReflectResourceTable>>,
    inbox: Mutex<Option<Inbox>>,
    stop: watch::Sender<bool>,
    transferred: AtomicBool,
    terminal_error: OnceLock<Option<String>>,
}

impl fmt::Debug for ReadEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadEnd")
            .field("payload", &self.payload)
            .field("closed", &self.is_closed())
            .field("eof", &self.terminal_error.get().is_some())
            .finish()
    }
}

impl ReadEnd {
    fn channel(
        payload: Option<ReflectValType>,
        owner: Option<Arc<ReflectResourceTable>>,
        capacity: usize,
    ) -> (mpsc::Sender<Packet>, Arc<Self>) {
        let (tx, rx) = mpsc::channel(capacity);
        let (stop, _) = watch::channel(false);
        let end = Self {
            payload,
            owner,
            stop,
            transferred: AtomicBool::new(false),
            terminal_error: OnceLock::new(),
            inbox: Mutex::new(Some(Inbox { rx, pending: None })),
        };
        (tx, Arc::new(end))
    }

    fn take(&self, cx: &Cx<'_>, payload: Option<Type>) -> ReflectResult<Inbox> {
        let table = resource_table(cx)?;
        if self
            .owner
            .as_ref()
            .is_some_and(|owner| !Arc::ptr_eq(owner, &table))
        {
            return Err(error("transmit handle belongs to another store generation"));
        }
        let expected = reflect_payload(cx, payload)?;
        if expected != self.payload {
            return Err(error("stream or future payload type mismatch"));
        }
        let inbox = self
            .inbox
            .try_lock()
            .map_err(|_| error("reader is busy"))?
            .take()
            .ok_or_else(|| error("reader already closed or transferred"))?;
        self.transferred.store(true, Ordering::Release);
        Ok(inbox)
    }

    fn close(&self) {
        // The read owns the inbox while it waits and restores it under this
        // short lock. A close either discards the queue now or prevents that
        // handoff, even if it races with a timeout or a successful receive.
        let queued = {
            let mut slot = lock_unpoisoned(&self.inbox);
            self.stop.send_replace(true);
            slot.take()
        };
        drop(queued);
    }

    /// Producer EOF is still readable until this end closes or transfers.
    fn is_closed(&self) -> bool {
        *self.stop.borrow() || self.transferred.load(Ordering::Acquire)
    }

    fn terminal(&self) -> ReflectResult<Option<Packet>> {
        // Once the reader has observed EOF, a trap in an unrelated later
        // call must not change that outcome. Failures are sticky as well.
        let status = self
            .terminal_error
            .get_or_init(|| self.owner.as_ref().and_then(|o| o.store_error()));
        if let Some(msg) = status {
            return Err(error(msg.clone()));
        }
        Ok(None)
    }

    fn read(&self, limit: usize, timeout_ms: Option<u64>) -> ReflectResult<Option<Packet>> {
        if limit == 0 {
            return Err(error("read limit must be positive"));
        }
        let mut stop = self.stop.subscribe();
        let mut inbox = {
            let mut slot = lock_unpoisoned(&self.inbox);
            if self.is_closed() {
                return Err(error("reader closed or transferred"));
            }
            if self.terminal_error.get().is_some() {
                return self.terminal();
            }
            slot.take().ok_or_else(|| error("reader is busy"))?
        };
        let result = if let Some(packet) = inbox.pending.take() {
            Ok(Some(packet))
        } else {
            reflect_block_on(async {
                let receive = async {
                    tokio::select! {
                        biased;
                        _ = stop.changed() => None,
                        packet = inbox.rx.recv() => packet,
                    }
                };
                match timeout_ms {
                    Some(ms) => tokio::time::timeout(Duration::from_millis(ms), receive)
                        .await
                        .map_err(|_| error("future read timed out")),
                    None => Ok(receive.await),
                }
            })
        };
        let mut slot = lock_unpoisoned(&self.inbox);
        if self.is_closed() {
            return Ok(None);
        }
        match result {
            Ok(None) => self.terminal(),
            Ok(Some(packet)) => {
                let chunk = inbox.split(packet, limit);
                *slot = Some(inbox);
                Ok(Some(chunk))
            }
            Err(err) => {
                *slot = Some(inbox);
                Err(err)
            }
        }
    }
}

struct WriteEnd {
    tx: Mutex<Option<mpsc::Sender<Packet>>>,
    stop: watch::Sender<bool>,
}

impl WriteEnd {
    fn new(tx: mpsc::Sender<Packet>) -> Self {
        Self {
            tx: Mutex::new(Some(tx)),
            stop: watch::channel(false).0,
        }
    }

    fn close(&self) {
        self.stop.send_replace(true);
        lock_unpoisoned(&self.tx).take();
    }

    fn is_closed(&self) -> bool {
        lock_unpoisoned(&self.tx)
            .as_ref()
            .is_none_or(mpsc::Sender::is_closed)
    }

    fn send(&self, packet: Packet, once: bool) -> ReflectResult<()> {
        let mut stop = self.stop.subscribe();
        let tx = {
            let mut slot = lock_unpoisoned(&self.tx);
            if once { slot.take() } else { slot.clone() }
        }
        .ok_or_else(|| error("producer closed or already resolved"))?;
        if *stop.borrow() {
            return Err(error("producer closed"));
        }
        match tx.try_send(packet) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(error("reader closed")),
            Err(mpsc::error::TrySendError::Full(packet)) => reflect_block_on(async {
                tokio::select! {
                    biased;
                    _ = stop.changed() => Err(error("write cancelled")),
                    result = tx.send(packet) => result.map_err(|_| error("reader closed")),
                }
            }),
        }
    }
}

fn reflect_payload(cx: &Cx<'_>, payload: Option<Type>) -> ReflectResult<Option<ReflectValType>> {
    let table = resource_table(cx)?;
    let mut registry = lock_unpoisoned(&table.registry);
    payload
        .map(|ty| from_wasmtime_type(&ty, &mut registry, 0))
        .transpose()
}

#[derive(Clone, Debug)]
pub struct ReflectStreamReader(Arc<ReadEnd>);

pub type ReflectStreamHandle = ReflectStreamReader;

#[derive(Clone)]
pub struct ReflectStreamProducer {
    payload: Option<ReflectValType>,
    writer: Arc<WriteEnd>,
}

impl ReflectStreamProducer {
    pub fn pair(payload: Option<ReflectValType>) -> (Self, ReflectStreamReader) {
        let (tx, reader) = ReadEnd::channel(payload.clone(), None, STREAM_QUEUE_CAPACITY);
        (
            Self {
                payload,
                writer: Arc::new(WriteEnd::new(tx)),
            },
            ReflectStreamReader(reader),
        )
    }

    pub fn element_type(&self) -> Option<&ReflectValType> {
        self.payload.as_ref()
    }
    pub fn is_bytes(&self) -> bool {
        self.payload == Some(ReflectValType::U8)
    }
    pub fn is_closed(&self) -> bool {
        self.writer.is_closed()
    }
    pub fn close(&self) {
        self.writer.close();
    }

    pub fn write_bytes(&self, data: Vec<u8>) -> ReflectResult<()> {
        if !self.is_bytes() {
            return Err(error("write_bytes requires stream<u8>"));
        }
        let mut bytes = Bytes::from(data);
        while !bytes.is_empty() {
            let n = bytes.len().min(MAX_STREAM_CHUNK_BYTES);
            self.writer.send(Packet::Bytes(bytes.split_to(n)), false)?;
        }
        Ok(())
    }

    pub fn write(&self, items: Vec<ReflectVal>) -> ReflectResult<()> {
        if self.is_bytes() {
            let bytes = items
                .into_iter()
                .map(|item| match item {
                    ReflectVal::U8(v) => Ok(v),
                    _ => Err(error("expected u8 stream item")),
                })
                .collect::<ReflectResult<_>>()?;
            return self.write_bytes(bytes);
        }
        let mut items = items.into_iter();
        loop {
            let chunk: VecDeque<_> = items.by_ref().take(MAX_STREAM_CHUNK_ITEMS).collect();
            if chunk.is_empty() {
                return Ok(());
            }
            if chunk
                .iter()
                .any(|v| matches!(v, ReflectVal::Unit) != self.payload.is_none())
            {
                return Err(error("stream item payload presence mismatch"));
            }
            self.writer.send(Packet::Values(chunk), false)?;
        }
    }
}

impl ReflectStreamReader {
    pub fn element_type(&self) -> Option<&ReflectValType> {
        self.0.payload.as_ref()
    }
    pub fn is_bytes(&self) -> bool {
        self.0.payload == Some(ReflectValType::U8)
    }
    pub fn close(&self) {
        self.0.close();
    }
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    pub fn read(&self, max_items: usize) -> ReflectResult<Vec<ReflectVal>> {
        match self.0.read(max_items, None)? {
            None => Ok(Vec::new()),
            Some(Packet::Values(items)) => Ok(items.into()),
            Some(Packet::Bytes(bytes)) => Ok(bytes.into_iter().map(ReflectVal::U8).collect()),
        }
    }

    pub fn read_bytes(&self, max_bytes: usize) -> ReflectResult<Vec<u8>> {
        if !self.is_bytes() {
            return Err(error("read_bytes requires stream<u8>"));
        }
        match self.0.read(max_bytes, None)? {
            None => Ok(Vec::new()),
            Some(Packet::Bytes(bytes)) => Ok(bytes.into()),
            Some(Packet::Values(_)) => Err(error("invalid byte stream packet")),
        }
    }

    fn lower(&self, cx: &mut Cx<'_>, ty: &StreamType) -> ReflectResult<StreamAny> {
        let payload = ty.ty();
        let inbox = self.0.take(cx, payload.clone())?;
        let source = ChannelSource { inbox, payload };
        if self.is_bytes() {
            let reader = StreamReader::<u8>::new(cx.as_context_mut(), source)?;
            Ok(StreamAny::try_from_stream_reader(
                cx.as_context_mut(),
                reader,
            )?)
        } else {
            Ok(StreamAny::new_dynamic(
                cx.as_context_mut(),
                ty.clone(),
                source,
            )?)
        }
    }

    fn lift(cx: &mut Cx<'_>, ty: &StreamType, raw: StreamAny) -> ReflectResult<Self> {
        if raw.payload_type().is_some_and(|actual| actual != *ty) {
            return Err(error("stream descriptor mismatch"));
        }
        let payload = reflect_payload(cx, ty.ty())?;
        let bytes = payload == Some(ReflectValType::U8);
        let (tx, end) = ReadEnd::channel(payload, Some(resource_table(cx)?), STREAM_QUEUE_CAPACITY);
        let sink = ChannelSink::new(tx, ty.ty());
        if bytes {
            raw.try_into_stream_reader::<u8>()?
                .pipe(cx.as_context_mut(), sink)?;
        } else {
            raw.pipe_dynamic(cx.as_context_mut(), sink)?;
        }
        Ok(Self(end))
    }
}

#[derive(Clone, Debug)]
pub struct ReflectFutureReader(Arc<ReadEnd>);

pub type ReflectFutureHandle = ReflectFutureReader;

#[derive(Clone)]
pub struct ReflectFutureProducer {
    payload: Option<ReflectValType>,
    writer: Arc<WriteEnd>,
}

impl ReflectFutureProducer {
    pub fn pair(payload: Option<ReflectValType>) -> (Self, ReflectFutureReader) {
        let (tx, reader) = ReadEnd::channel(payload.clone(), None, 1);
        (
            Self {
                payload,
                writer: Arc::new(WriteEnd::new(tx)),
            },
            ReflectFutureReader(reader),
        )
    }

    pub fn payload_type(&self) -> Option<&ReflectValType> {
        self.payload.as_ref()
    }
    pub fn close(&self) {
        self.writer.close();
    }
    pub fn is_closed(&self) -> bool {
        self.writer.is_closed()
    }

    pub fn write(&self, value: ReflectVal) -> ReflectResult<()> {
        if matches!(value, ReflectVal::Unit) != self.payload.is_none() {
            return Err(error("future payload presence mismatch"));
        }
        self.writer
            .send(Packet::Values(VecDeque::from([value])), true)
    }
}

impl ReflectFutureReader {
    pub fn payload_type(&self) -> Option<&ReflectValType> {
        self.0.payload.as_ref()
    }
    pub fn cancel(&self) {
        self.0.close();
    }

    pub fn is_ready(&self) -> bool {
        self.0.inbox.try_lock().is_ok_and(|slot| {
            slot.as_ref()
                .is_some_and(|q| q.pending.is_some() || !q.rx.is_empty())
        })
    }

    pub fn read(&self, timeout_ms: Option<u64>) -> ReflectResult<ReflectVal> {
        let packet = self.0.read(1, timeout_ms)?;
        self.cancel();
        match packet {
            Some(Packet::Values(mut values)) => values
                .pop_front()
                .ok_or_else(|| error("empty future payload")),
            _ => Err(error("future cancelled or closed without a value")),
        }
    }

    fn lower(&self, cx: &mut Cx<'_>, ty: &FutureType) -> ReflectResult<FutureAny> {
        let payload = ty.ty();
        let inbox = self.0.take(cx, payload.clone())?;
        Ok(FutureAny::new_dynamic(
            cx.as_context_mut(),
            ty.clone(),
            ChannelSource { inbox, payload },
        )?)
    }

    fn lift(cx: &mut Cx<'_>, ty: &FutureType, raw: FutureAny) -> ReflectResult<Self> {
        if raw.payload_type().is_some_and(|actual| actual != *ty) {
            return Err(error("future descriptor mismatch"));
        }
        let payload = reflect_payload(cx, ty.ty())?;
        let (tx, end) = ReadEnd::channel(payload, Some(resource_table(cx)?), 1);
        raw.pipe_dynamic(cx.as_context_mut(), ChannelSink::new(tx, ty.ty()))?;
        Ok(Self(end))
    }
}

fn lower_item(
    cx: &mut Cx<'_>,
    payload: Option<&Type>,
    value: &ReflectVal,
) -> ReflectResult<DynamicItem> {
    match (payload, value) {
        (None, ReflectVal::Unit) => Ok(DynamicItem::Unit),
        (Some(ty), value) => {
            let mut scope = ResourceScope::default();
            let result = reflect_val_to_wasmtime(cx, ty, value, &mut scope, 0);
            let finished = scope.finish(cx);
            if result.is_err() || finished.is_err() {
                let deferred = scope.rollback_lowered(cx);
                cx.data_mut().deferred_drops.extend(deferred);
            } else {
                scope.commit_lowered();
            }
            finished?;
            Ok(DynamicItem::Value(result?))
        }
        _ => Err(error("unexpected dynamic payload")),
    }
}

fn lift_item(
    cx: &mut Cx<'_>,
    payload: Option<&Type>,
    item: DynamicItem,
) -> ReflectResult<ReflectVal> {
    match (payload, item) {
        (None, DynamicItem::Unit) => Ok(ReflectVal::Unit),
        (payload, DynamicItem::Value(mut value)) => {
            let mut scope = ResourceScope::default();
            let result = payload
                .ok_or_else(|| error("unexpected dynamic item"))
                .and_then(|ty| wasmtime_to_reflect_val(cx, ty, &mut value, &mut scope, 0));
            if result.is_err() {
                let deferred = cleanup_wasmtime_vals(cx, vec![value]);
                cx.data_mut().deferred_drops.extend(deferred);
            }
            scope.finish(cx)?;
            result
        }
        _ => Err(error("unexpected dynamic item")),
    }
}

struct ChannelSource {
    inbox: Inbox,
    payload: Option<Type>,
}

impl StreamProducer<StoreData> for ChannelSource {
    type Item = u8;
    type Buffer = Bytes;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: StoreContextMut<'a, StoreData>,
        mut dst: Destination<'a, u8, Bytes>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if finish {
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        if dst.remaining(cx.as_context_mut())? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        match ready!(self.inbox.poll_packet(task)) {
            None => Poll::Ready(Ok(StreamResult::Dropped)),
            Some(Packet::Bytes(data)) => {
                // Bytes implements Wasmtime's WriteBuffer<u8>. Ownership of
                // the existing allocation moves directly into the destination.
                dst.set_buffer(data);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Some(Packet::Values(_)) => Poll::Ready(Err(error("invalid byte packet").into())),
        }
    }
}

impl DynamicStreamProducer<StoreData> for ChannelSource {
    fn poll_produce(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: Cx<'_>,
        capacity: Option<usize>,
        output: &mut Vec<DynamicItem>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if finish {
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        let limit = capacity
            .unwrap_or(MAX_STREAM_CHUNK_ITEMS)
            .min(MAX_STREAM_CHUNK_ITEMS);
        if limit == 0 {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let Some(packet) = ready!(self.inbox.poll_packet(task)) else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        let Packet::Values(values) = self.inbox.split(packet, limit) else {
            return Poll::Ready(Err(error("unexpected dynamic stream bytes").into()));
        };
        for value in values {
            output.push(lower_item(&mut cx, self.payload.as_ref(), &value)?);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl DynamicFutureProducer<StoreData> for ChannelSource {
    fn poll_produce(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: Cx<'_>,
        finish: bool,
    ) -> Poll<wasmtime::Result<Option<DynamicItem>>> {
        if finish {
            return Poll::Ready(Ok(None));
        }
        let Some(Packet::Values(mut values)) = ready!(self.inbox.poll_packet(task)) else {
            return Poll::Ready(Err(error("future producer closed before resolution").into()));
        };
        let value = values
            .pop_front()
            .ok_or_else(|| error("missing future value"))?;
        Poll::Ready(Ok(Some(lower_item(
            &mut cx,
            self.payload.as_ref(),
            &value,
        )?)))
    }
}

type PacketPermit = mpsc::OwnedPermit<Packet>;
type ReservePacket = Pin<Box<dyn Future<Output = Option<PacketPermit>> + Send>>;

struct ChannelSink {
    tx: mpsc::Sender<Packet>,
    payload: Option<Type>,
    reserve: Option<ReservePacket>,
}

impl ChannelSink {
    fn new(tx: mpsc::Sender<Packet>, payload: Option<Type>) -> Self {
        Self {
            tx,
            payload,
            reserve: None,
        }
    }

    fn poll_reserve(&mut self, task: &mut Context<'_>) -> Poll<Option<PacketPermit>> {
        let tx = self.tx.clone();
        let reserve = self
            .reserve
            .get_or_insert_with(|| Box::pin(async move { tx.reserve_owned().await.ok() }));
        let result = ready!(reserve.as_mut().poll(task));
        self.reserve = None;
        Poll::Ready(result)
    }
}

impl StreamConsumer<StoreData> for ChannelSink {
    type Item = u8;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: Cx<'_>,
        mut source: Source<'_, u8>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if finish {
            self.reserve = None;
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        if source.remaining(cx.as_context_mut())? == 0 {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let Some(permit) = ready!(self.poll_reserve(task)) else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        // Guest linear memory cannot outlive this poll. Copy directly from
        // its borrowed slice into one owned channel buffer, without Val::U8.
        let mut direct = source.reborrow().as_direct(cx.as_context_mut());
        let data = direct.remaining()?;
        let n = data.len().min(MAX_STREAM_CHUNK_BYTES);
        let bytes = Bytes::copy_from_slice(&data[..n]);
        direct.mark_read(n);
        permit.send(Packet::Bytes(bytes));
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl DynamicStreamConsumer<StoreData> for ChannelSink {
    fn poll_consume(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: Cx<'_>,
        input: &mut DynamicSource,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if finish {
            self.reserve = None;
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let Some(permit) = ready!(self.poll_reserve(task)) else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        let mut values = VecDeque::new();
        for _ in 0..MAX_STREAM_CHUNK_ITEMS {
            let Some(item) = input.pop_front() else { break };
            values.push_back(lift_item(&mut cx, self.payload.as_ref(), item)?);
        }
        permit.send(Packet::Values(values));
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl DynamicFutureConsumer<StoreData> for ChannelSink {
    fn poll_consume(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        mut cx: Cx<'_>,
        item: &mut Option<DynamicItem>,
        finish: bool,
    ) -> Poll<wasmtime::Result<()>> {
        // After lifting, completion wins over cancellation (`R-P1-03`).
        if let Some(ready_item) = item.take() {
            self.reserve = None;
            let value = lift_item(&mut cx, self.payload.as_ref(), ready_item)?;
            let _ = self.tx.try_send(Packet::Values(VecDeque::from([value])));
            return Poll::Ready(Ok(()));
        }
        if finish {
            self.reserve = None;
            return Poll::Ready(Ok(()));
        }
        let _ = ready!(self.poll_reserve(task));
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ReflectVal as V;
    use ReflectValType as T;
    use std::sync::atomic::AtomicUsize;

    fn compile(wat_source: &str) -> ReflectComponent {
        let bytes = wat::parse_str(wat_source).expect("valid component WAT");
        ReflectComponent::from_bytes(&bytes, EngineIsaPolicy::core_strict())
            .expect("compile reflected component")
    }

    #[test]
    fn instantiate_with_only_a_sync_import_and_no_traps() {
        let component = compile(
            r#"(component
            (import "tick" (func $tick))
            (core func $tick (canon lower (func $tick)))
            (core module $m
                (import "" "tick" (func $tick))
                (start $tick))
            (core instance (instantiate $m
                (with "" (instance (export "tick" (func $tick))))))
        )"#,
        );
        let mut linker = ReflectLinker::new();
        assert!(!linker.trap_unknown);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        linker
            .add_func(
                None,
                "tick",
                Arc::new(move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![])
                }),
            )
            .unwrap();
        let _instance = linker.instantiate(&component).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn callback_codes_are_independent_of_messages_and_deadlines_cancel() {
        for token in [
            "denied",
            "invalid",
            "too-large",
            "cancelled",
            "busy",
            "failed",
        ] {
            let code = CallbackCode::from_token(token);
            assert_eq!(code.token(), token);
            let received =
                reflect_block_on(await_reflect_callback(move |done: ReflectCompletion<()>| {
                    done(Err(error("opaque failure").with_callback_code(code)));
                    Ok(())
                }));
            assert_eq!(received.unwrap_err().callback_code(), Some(code));
        }
        assert_eq!(error("denied").callback_code(), None);
        assert_eq!(CallbackCode::from_token("unknown"), CallbackCode::Failed);
        let abandoned = reflect_block_on(await_reflect_callback(|_: ReflectCompletion<()>| Ok(())));
        assert_eq!(
            abandoned.unwrap_err().callback_code(),
            Some(CallbackCode::Cancelled)
        );
        let pending = reflect_block_on(await_callback_with_timeout::<(), _, _>(
            Duration::from_millis(25),
            Ok,
        ));
        let expired = pending.unwrap_err();
        assert_eq!(expired.message(), "host callback timed out");
        assert_eq!(expired.callback_code(), Some(CallbackCode::Cancelled));
    }

    #[test]
    fn public_handles_are_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<ReflectComponent>();
        check::<ReflectLinker>();
        check::<ReflectInstance>();
        check::<ReflectFunc>();
        check::<ReflectVal>();
        check::<ReflectResourceHandle>();
        check::<ReflectStreamReader>();
        check::<ReflectStreamProducer>();
        check::<ReflectFutureReader>();
        check::<ReflectFutureProducer>();
    }

    #[test]
    fn reflect_component_value_types() {
        let component = compile(
            r#"
            (component
                (import "r" (type $r (sub resource)))
                (type $row0 (record (field "item-id" u64) (field "data" (list u8))))
                (export $row "row" (type $row0))
                (type $choice (variant (case "empty") (case "row" $row)))
                (export "choice" (type $choice))
                (type $color (enum "red" "blue"))
                (export "color" (type $color))
                (type $bits (flags "read" "write"))
                (export "bits" (type $bits))
                (type $maybe (option $row))
                (export "maybe" (type $maybe))
                (type $answer (result u32 (error string)))
                (export "answer" (type $answer))
                (type $pair (tuple bool s8 u8 s16 u16 s32 u32 s64 u64 float32 float64 char string))
                (export "scalars" (type $pair))
                (type $s (stream $row))
                (export "rows" (type $s))
                (type $f (future u32))
                (export "completion" (type $f))
            )
        "#,
        );
        let exports = component.exports();
        assert!(matches!(
            component.imports()["r"],
            ReflectExportItem::Resource(_)
        ));
        let ReflectExportItem::Type(T::Record(fields)) = &exports["row"] else {
            panic!("expected record");
        };
        assert_eq!(fields[0], ("item-id".to_owned(), T::U64));
        assert_eq!(fields[1].1, T::List(Box::new(T::U8)));
        assert!(matches!(
            exports["choice"],
            ReflectExportItem::Type(T::Variant(_))
        ));
        assert!(matches!(
            exports["color"],
            ReflectExportItem::Type(T::Enum(_))
        ));
        assert!(matches!(
            exports["bits"],
            ReflectExportItem::Type(T::Flags(_))
        ));
        assert!(matches!(
            exports["maybe"],
            ReflectExportItem::Type(T::Option(_))
        ));
        assert!(matches!(
            exports["answer"],
            ReflectExportItem::Type(T::Result { .. })
        ));
        assert!(matches!(
            exports["rows"],
            ReflectExportItem::Type(T::Stream(_))
        ));
        assert!(matches!(
            exports["completion"],
            ReflectExportItem::Type(T::Future(_))
        ));
        let ReflectExportItem::Type(T::Tuple(types)) = &exports["scalars"] else {
            panic!("expected tuple");
        };
        assert_eq!(types.len(), 13);
    }

    #[test]
    fn sync_and_concurrent_imports() {
        let component = compile(
            r#"
            (component
                (import "double" (func $double (param "n" u32) (result u32)))
                (import "inc" (func $inc async (param "n" u32) (result u32)))
                (core func $double (canon lower (func $double)))
                (core func $inc (canon lower (func $inc)))
                (core func $ret (canon task.return (result u32)))
                (core module $m
                    (import "" "double" (func $double (param i32) (result i32)))
                    (import "" "inc" (func $inc (param i32) (result i32)))
                    (import "" "ret" (func $ret (param i32)))
                    (memory (export "mem") i64 1)
                    (func (export "run") (param i32)
                        local.get 0 call $double call $inc call $ret))
                (core instance $i (instantiate $m (with "" (instance
                    (export "double" (func $double))
                    (export "inc" (func $inc))
                    (export "ret" (func $ret))))))
                (func (export "run") async (param "n" u32) (result u32)
                    (canon lift (core func $i "run") async (memory (core memory $i "mem"))))
            )
        "#,
        );
        let mut linker = ReflectLinker::new();
        linker
            .add_func(
                None,
                "double",
                Arc::new(|args| {
                    let [V::U32(n)] = args else {
                        return Err(error("expected u32"));
                    };
                    Ok(vec![V::U32(n * 2)])
                }),
            )
            .unwrap();
        linker
            .add_func_async(
                None,
                "inc",
                Arc::new(|args| {
                    Box::pin(async move {
                        tokio::task::yield_now().await;
                        let [V::U32(n)] = args.as_slice() else {
                            return Err(error("expected u32"));
                        };
                        Ok(vec![V::U32(n + 1)])
                    })
                }),
            )
            .unwrap();
        let instance = linker.instantiate(&component).unwrap();
        let run = instance.get_func(None, "run").unwrap();
        assert!(run.ty().is_async);
        assert!(matches!(
            run.call([V::U32(20)]).unwrap().as_slice(),
            [V::U32(41)]
        ));
        let result = reflect_block_on(run.call_async([V::U32(21)])).unwrap();
        assert!(matches!(result.as_slice(), [V::U32(43)]));
    }

    #[test]
    fn resource_ownership_generation_and_destructor() {
        let component = compile(
            r#"
            (component
                (import "r" (type $r (sub resource)))
                (core func $drop (canon resource.drop $r))
                (core module $m
                    (import "" "drop" (func $drop (param i32)))
                    (func (export "discard") (param i32) local.get 0 call $drop))
                (core instance $i (instantiate $m
                    (with "" (instance (export "drop" (func $drop))))))
                (func (export "borrow") (param "item" (borrow $r))
                    (canon lift (core func $i "discard")))
                (func (export "consume") (param "item" (own $r))
                    (canon lift (core func $i "discard")))
            )
        "#,
        );
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let mut linker = ReflectLinker::new();
        linker
            .add_resource(
                None,
                "r",
                Some(Arc::new(move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })),
            )
            .unwrap();
        let instance = linker.instantiate(&component).unwrap();
        let other = linker.instantiate(&component).unwrap();
        let handle = instance.new_resource(None, "r").unwrap();
        assert_ne!(handle.generation(), other.generation());
        assert!(
            other
                .get_func(None, "borrow")
                .unwrap()
                .call([V::Resource(handle.clone())])
                .is_err()
        );
        instance
            .get_func(None, "borrow")
            .unwrap()
            .call([V::Resource(handle.clone())])
            .unwrap();
        assert!(!handle.is_dropped());
        assert_eq!(count.load(Ordering::SeqCst), 0);
        let consume = instance.get_func(None, "consume").unwrap();
        consume.call([V::Resource(handle.clone())]).unwrap();
        assert!(handle.is_dropped());
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(handle.drop_resource().is_err());
        assert!(consume.call([V::Resource(handle)]).is_err());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    fn async_identity(payload: &str) -> ReflectFunc {
        let component = compile(&format!(
            r#"
            (component
                (type $row0 (record (field "n" u32)))
                (export $row "row" (type $row0))
                (type $t {payload})
                (core func $ret (canon task.return (result $t)))
                (core module $m
                    (import "" "ret" (func $ret (param i32)))
                    (memory (export "mem") i64 1)
                    (func (export "echo") (param i32) local.get 0 call $ret))
                (core instance $i (instantiate $m
                    (with "" (instance (export "ret" (func $ret))))))
                (func (export "echo") async (param "input" $t) (result $t)
                    (canon lift (core func $i "echo") async (memory (core memory $i "mem"))))
            )
        "#
        ));
        let linker = ReflectLinker::new();
        let instance = reflect_block_on(linker.instantiate_async(&component)).unwrap();
        instance.get_func(None, "echo").unwrap()
    }

    #[test]
    fn explicit_close_invalidates_clones_and_retires_resources_exactly_once() {
        let component = compile(r#"(component (import "db" (type (sub resource))))"#);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let mut linker = ReflectLinker::new();
        linker
            .add_resource(
                None,
                "db",
                Some(Arc::new(move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })),
            )
            .unwrap();
        let instance = linker.instantiate(&component).unwrap();
        let other = instance.clone();
        let handle = instance.new_resource(None, "db").unwrap();
        let alias = handle.clone();
        other.close();
        instance.close();
        assert!(instance.is_closed());
        assert!(other.new_resource(None, "db").is_err());
        assert_eq!(instance.live_host_resource_count(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(handle.is_dropped() && alias.is_dropped());
        drop((handle, alias, instance, other));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn partial_lowering_reconciles_transferred_host_ownership_on_failure() {
        let component = compile(
            r#"
            (component
                (import "r" (type $r (sub resource)))
                (core module $m
                    (func (export "consume") (param i32 i32) unreachable))
                (core instance $i (instantiate $m))
                (func (export "consume") (param "items" (tuple (own $r) u32))
                    (canon lift (core func $i "consume"))))
        "#,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let mut linker = ReflectLinker::new();
        linker
            .add_resource(
                None,
                "r",
                Some(Arc::new(move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })),
            )
            .unwrap();
        let instance = linker.instantiate(&component).unwrap();
        let handle = instance.new_resource(None, "r").unwrap();
        let f = instance.get_func(None, "consume").unwrap();
        let err = f
            .call([V::Tuple(vec![V::Resource(handle.clone()), V::Bool(false)])])
            .unwrap_err();
        assert_eq!(err.message(), "value does not match component type U32");
        instance.close();
        assert!(handle.is_dropped());
        assert_eq!(instance.live_host_resource_count(), 0);
        drop((handle, f, instance));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    struct ItemTestStore {
        table: Arc<ReflectResourceTable>,
        store: Store<StoreData>,
        ty: Type,
        stream: StreamType,
        future: FutureType,
    }

    fn item_test_store() -> ItemTestStore {
        // Use an instantiated type so the resource in this nested payload has
        // the same identity as the handles used by our stream and future paths.
        let component = compile(
            r#"
            (component
                (import "r" (type $r (sub resource)))
                (core module $m
                    (func (export "consume") (param i32 i32) unreachable)
                    (func (export "drain") (param i32 i32) unreachable))
                (core instance $i (instantiate $m))
                (func (export "consume") (param "items" (tuple (own $r) u32))
                    (canon lift (core func $i "consume")))
                (func (export "drain") (param "input" (stream u32)) (param "end" (future u32))
                    (canon lift (core func $i "drain"))))
        "#,
        );
        let mut linker = ReflectLinker::new();
        linker.add_resource(None, "r", None).unwrap();
        let mut table =
            ReflectResourceTable::new(Arc::new(|_, _| panic!("unexpected release"))).unwrap();
        let linker = linker.build_linker(&component, &mut table).unwrap();
        let table = Arc::new(table);
        let mut store = Store::new(
            component.component.engine(),
            StoreData {
                resources: Arc::downgrade(&table),
                deferred_drops: Vec::new(),
            },
        );
        store.set_epoch_deadline(u64::MAX);
        store.set_fuel(DEFAULT_REFLECT_FUEL).unwrap();
        store
            .set_component_async_resource_limit(MAX_ASYNC_RESOURCES)
            .unwrap();
        let instance = linker
            .instantiate(&mut store, &component.component)
            .unwrap();
        let func = instance.get_func(&mut store, "consume").unwrap();
        let (_, ty) = func.ty(&store).params().next().unwrap();
        let func = instance.get_func(&mut store, "drain").unwrap();
        let (_, Type::Stream(stream)) = func.ty(&store).params().next().unwrap() else {
            panic!("expected a stream")
        };
        let (_, Type::Future(future)) = func.ty(&store).params().nth(1).unwrap() else {
            panic!("expected a future")
        };
        ItemTestStore {
            table,
            store,
            ty,
            stream,
            future,
        }
    }

    #[test]
    fn failed_dynamic_items_return_every_unconsumed_resource_to_the_store() {
        let ItemTestStore {
            table,
            mut store,
            ty,
            ..
        } = item_test_store();
        let handle = table.new_resource(None, "r").unwrap();
        let mut cx = store.as_context_mut();

        // The first field has been lowered by the time the second one fails.
        let value = V::Tuple(vec![V::Resource(handle.clone()), V::Bool(false)]);
        assert!(lower_item(&mut cx, Some(&ty), &value).is_err());
        assert!(!handle.is_dropped());
        table
            .authorize_resource(
                handle.type_id(),
                handle.rep(),
                handle.generation(),
                Some(true),
                None,
            )
            .unwrap();
        assert_eq!(cx.data().deferred_drops.len(), 1, "lowering rollback");

        // The first field fails before the second field has been lifted.
        let raw = |cx: &mut Cx<'_>| {
            ResourceDynamic::new_own(handle.rep(), handle.type_id())
                .try_into_resource_any(cx.as_context_mut())
                .unwrap()
        };
        let item = DynamicItem::Value(Val::Tuple(vec![
            Val::Bool(false),
            Val::Resource(raw(&mut cx)),
        ]));
        assert!(lift_item(&mut cx, Some(&ty), item).is_err());
        assert_eq!(cx.data().deferred_drops.len(), 2, "unvisited lift field");

        let item = DynamicItem::Value(Val::Resource(raw(&mut cx)));
        assert!(lift_item(&mut cx, None, item).is_err());
        assert_eq!(cx.data().deferred_drops.len(), 3, "unexpected item");

        // The first lift consumes the Wasmtime slot before finding that the
        // host already owns this representation. Only the second field is
        // still a valid drop obligation.
        let item = DynamicItem::Value(Val::Tuple(vec![
            Val::Resource(raw(&mut cx)),
            Val::Resource(raw(&mut cx)),
        ]));
        let err = lift_item(&mut cx, Some(&ty), item).unwrap_err();
        assert!(err.message().contains("transferred"));
        assert_eq!(
            cx.data().deferred_drops.len(),
            4,
            "already consumed lift field"
        );

        let deferred = std::mem::take(&mut cx.data_mut().deferred_drops);
        reflect_block_on(async {
            store
                .run_concurrent(async |accessor| -> ReflectResult<()> {
                    for resource in deferred {
                        resource.resource_drop_concurrent(accessor).await?;
                    }
                    Ok(())
                })
                .await?
        })
        .unwrap();
        handle.drop_resource().unwrap();
        assert_eq!(table.live_host_count(), 0);
    }

    #[test]
    fn unsupported_error_context_is_closed_on_dynamic_item_rejection() {
        use wasmtime::component::ErrorContext;
        let component = compile(include_str!("../tests/fixtures/cm64_error_context.wat"));
        let mut store = Store::new(
            component.component.engine(),
            StoreData {
                resources: Weak::new(),
                deferred_drops: Vec::new(),
            },
        );
        store.set_epoch_deadline(u64::MAX);
        store.set_fuel(DEFAULT_REFLECT_FUEL).unwrap();
        let instance = Linker::new(component.component.engine())
            .instantiate(&mut store, &component.component)
            .unwrap();
        let make = instance.get_func(&mut store, "mk").unwrap();
        let drop_saved = instance.get_func(&mut store, "drop-saved").unwrap();
        let mut output = [Val::Bool(false)];
        reflect_block_on(async {
            make.call_async(&mut store, &[], &mut output).await?;
            drop_saved.call_async(&mut store, &[], &mut []).await?;
            Ok(())
        })
        .unwrap();
        let [value] = output;
        let mut alias = ErrorContext::from_val(&mut store, &value).unwrap();
        let err = lift_item(
            &mut store.as_context_mut(),
            Some(&Type::ErrorContext),
            DynamicItem::Value(value),
        )
        .unwrap_err();
        assert!(err.message().contains("cannot inspect error-context"));
        assert!(
            alias
                .close(&mut store)
                .unwrap_err()
                .to_string()
                .contains("closed error context")
        );
        store.assert_concurrent_state_empty();
    }

    #[test]
    fn conversion_borrow_and_lend_limits_recover_at_scope_exit() {
        let ItemTestStore {
            table, mut store, ..
        } = item_test_store();
        let handle = table.new_resource(None, "r").unwrap();
        let resource = ResourceType::host_dynamic(handle.type_id());
        let ty = Type::Borrow(resource);
        let mut cx = store.as_context_mut();
        for _ in 0..2 {
            let mut scope = ResourceScope::default();
            for _ in 0..MAX_ACTIVE_BORROWS {
                let raw = handle.lower(&mut cx, resource, false, &mut scope).unwrap();
                let lifted =
                    wasmtime_to_reflect_val(&mut cx, &ty, &mut Val::Resource(raw), &mut scope, 0)
                        .unwrap();
                let V::Resource(borrowed) = lifted else {
                    panic!("expected a borrow")
                };
                assert!(!borrowed.owned());
                assert_eq!(borrowed.rep(), handle.rep());
            }
            let err = handle
                .lower(&mut cx, resource, false, &mut scope)
                .unwrap_err();
            assert!(err.message().contains("active lent borrow limit (256)"));
            let raw = ResourceDynamic::new_borrow(handle.rep(), handle.type_id())
                .try_into_resource_any(cx.as_context_mut())
                .unwrap();
            let mut slot = Val::Resource(raw);
            let err = wasmtime_to_reflect_val(&mut cx, &ty, &mut slot, &mut scope, 0).unwrap_err();
            assert!(
                err.message()
                    .contains("active borrowed resource limit (256)")
            );
            assert!(matches!(slot, Val::Resource(_)));
            assert!(cleanup_wasmtime_vals(&mut cx, vec![slot]).is_empty());
            assert!(handle.drop_resource().is_err());
            let held = scope.borrowed[0].clone();
            assert!(!held.is_dropped());
            scope.finish(&mut cx).unwrap();
            assert!(held.is_dropped());
            assert!(!handle.is_dropped());
        }
        handle.drop_resource().unwrap();
        assert_eq!(table.live_host_count(), 0);
    }

    #[test]
    fn failed_payload_inspection_releases_transmit_state() {
        let ItemTestStore {
            table,
            mut store,
            stream,
            future,
            ..
        } = item_test_store();
        let (_producer, reader) = ReflectStreamProducer::pair(Some(T::U32));
        let raw = reader.lower(&mut store.as_context_mut(), &stream).unwrap();
        let (_resolver, reader) = ReflectFutureProducer::pair(Some(T::U32));
        let pending = reader.lower(&mut store.as_context_mut(), &future).unwrap();
        assert_eq!(store.concurrent_state_table_size(), 6);
        drop(table);
        let err = lift_item(
            &mut store.as_context_mut(),
            Some(&Type::Stream(stream)),
            DynamicItem::Value(Val::Stream(raw)),
        )
        .unwrap_err();
        assert_eq!(err.message(), "component store is closed");
        assert_eq!(store.concurrent_state_table_size(), 3);
        let err = lift_item(
            &mut store.as_context_mut(),
            Some(&Type::Future(future)),
            DynamicItem::Value(Val::Future(pending)),
        )
        .unwrap_err();
        assert_eq!(err.message(), "component store is closed");
        assert_eq!(store.concurrent_state_table_size(), 0);
        store.assert_concurrent_state_empty();
    }

    #[test]
    fn dynamic_stream_limit_is_atomic_and_reusable() {
        let ItemTestStore {
            table: _table,
            mut store,
            stream,
            ..
        } = item_test_store();
        let allocate = |store: &mut Store<StoreData>| {
            let (_producer, reader) = ReflectStreamProducer::pair(Some(T::U32));
            reader.lower(&mut store.as_context_mut(), &stream)
        };
        // Wasmtime allocates a state and both ends together.
        assert_eq!(MAX_ASYNC_RESOURCES, 2048);
        let mut live = (0..MAX_ASYNC_RESOURCES / 3)
            .map(|_| allocate(&mut store).unwrap())
            .collect::<Vec<_>>();
        for _ in 0..3 {
            assert!(allocate(&mut store).is_err());
            live.pop().unwrap().close(&mut store).unwrap();
            live.push(allocate(&mut store).unwrap());
        }
        for mut raw in live {
            raw.close(&mut store).unwrap();
        }
        store.assert_concurrent_state_empty();
    }

    #[test]
    fn last_lifted_reader_keeps_the_store_until_drop_then_the_actor_exits() {
        let echo = async_identity("(future u32)");
        let table = Arc::downgrade(&echo.instance.resources);
        let driver = Arc::downgrade(&echo.instance.driver);
        let mut stopped = echo.instance.driver.stopped.clone();
        let (producer, reader) = ReflectFutureProducer::pair(Some(T::U32));
        let result = echo.call([V::Future(reader)]).unwrap();
        drop(echo);
        let [V::Future(output)] = result.as_slice() else {
            panic!("expected a future");
        };
        producer.write(V::U32(83)).unwrap();
        assert!(matches!(output.read(Some(5000)).unwrap(), V::U32(83)));
        drop(result);
        reflect_block_on(async {
            let _stopped =
                tokio::time::timeout(Duration::from_secs(2), stopped.wait_for(|done| *done))
                    .await
                    .expect("orphaned store actor still running")
                    .expect("missing store stop acknowledgement");
            Ok(())
        })
        .unwrap();
        assert!(table.upgrade().is_none());
        assert!(driver.upgrade().is_none());
    }

    #[test]
    fn cm64_byte_stream_round_trip() {
        let echo = async_identity("(stream u8)");
        let (producer, reader) = ReflectStreamProducer::pair(Some(T::U8));
        producer.write_bytes(vec![0, 1, 127, 128, 255]).unwrap();
        producer.close();
        let result = echo.call([V::Stream(reader.clone())]).unwrap();
        assert!(reader.is_closed());
        let [V::Stream(output)] = result.as_slice() else {
            panic!("expected stream")
        };
        assert!(output.is_bytes());
        let mut bytes = Vec::new();
        loop {
            let chunk = output.read_bytes(2).unwrap();
            if chunk.is_empty() {
                break;
            }
            bytes.extend(chunk);
        }
        assert_eq!(bytes, [0, 1, 127, 128, 255]);
    }

    #[test]
    fn cm64_dynamic_record_stream_round_trip() {
        let echo = async_identity("(stream $row)");
        let row = T::Record(vec![("n".to_owned(), T::U32)]);
        let (producer, reader) = ReflectStreamProducer::pair(Some(row));
        producer
            .write(vec![V::Record(vec![("n".to_owned(), V::U32(37))])])
            .unwrap();
        producer.close();
        let result = echo.call([V::Stream(reader)]).unwrap();
        let [V::Stream(output)] = result.as_slice() else {
            panic!("expected stream")
        };
        let items = output.read(8).unwrap();
        let [V::Record(fields)] = items.as_slice() else {
            panic!("expected record")
        };
        assert!(matches!(fields[0].1, V::U32(37)));
        assert!(output.read(8).unwrap().is_empty());
    }

    #[test]
    fn cm64_dynamic_future_round_trip() {
        let echo = async_identity("(future u32)");
        let (producer, reader) = ReflectFutureProducer::pair(Some(T::U32));
        let result = echo.call([V::Future(reader)]).unwrap();
        let [V::Future(output)] = result.as_slice() else {
            panic!("expected future")
        };
        producer.write(V::U32(73)).unwrap();
        assert!(producer.write(V::U32(74)).is_err());
        assert!(matches!(output.read(Some(5_000)).unwrap(), V::U32(73)));
        assert!(output.read(Some(1)).is_err());
    }

    #[test]
    fn cancellation_and_depth_limits() {
        let (producer, reader) = ReflectFutureProducer::pair(Some(T::U32));
        assert!(reader.read(Some(1)).is_err());
        reader.cancel();
        assert!(producer.write(V::U32(1)).is_err());
        let (producer, reader) = ReflectStreamProducer::pair(Some(T::U8));
        reader.close();
        assert!(producer.write_bytes(vec![1]).is_err());
        assert!(check_depth(MAX_DEPTH).is_ok());
        assert!(check_depth(MAX_DEPTH + 1).is_err());
    }

    #[test]
    fn p0_07_08_09_authority_table_method_allowlist_and_table_cap() {
        let component = compile(
            r#"
            (component
                (import "db" (type $db (sub resource)))
                (core func $drop (canon resource.drop $db))
                (core module $m
                    (import "" "drop" (func $drop (param i32)))
                    (func (export "touch") (param i32) local.get 0 call $drop))
                (core instance $i (instantiate $m
                    (with "" (instance (export "drop" (func $drop))))))
                (func (export "touch") (param "item" (borrow $db))
                    (canon lift (core func $i "touch")))
            )
        "#,
        );
        let mut linker = ReflectLinker::new();
        assert!(
            linker
                .add_resource_with_methods(None, "bad", vec!["_private".to_owned()], None)
                .is_err()
        );
        linker
            .add_resource_with_methods(None, "db", vec!["query".to_owned()], None)
            .unwrap();
        let instance = linker.instantiate(&component).unwrap();
        let handle = instance.new_resource(None, "db").unwrap();
        // Authorized method and ownership pass.
        instance
            .authorize_resource(
                handle.type_id(),
                handle.rep(),
                handle.generation(),
                Some(true),
                Some("query"),
            )
            .unwrap();
        // Unauthorized method, private method, wrong generation, and wrong ownership fail closed.
        assert!(
            instance
                .authorize_resource(
                    handle.type_id(),
                    handle.rep(),
                    handle.generation(),
                    Some(true),
                    Some("drop_table"),
                )
                .is_err()
        );
        assert!(
            instance
                .authorize_resource(
                    handle.type_id(),
                    handle.rep(),
                    handle.generation(),
                    Some(true),
                    Some("_secret"),
                )
                .is_err()
        );
        assert!(
            instance
                .authorize_resource(
                    handle.type_id(),
                    handle.rep(),
                    handle.generation().wrapping_add(1),
                    Some(true),
                    Some("query"),
                )
                .is_err()
        );
        assert!(
            instance
                .authorize_resource(
                    handle.type_id(),
                    handle.rep(),
                    handle.generation(),
                    Some(false),
                    Some("query"),
                )
                .is_err()
        );
        // Pre-call validation error rolls back without poisoning the Store.
        let touch = instance.get_func(None, "touch").unwrap();
        assert!(touch.call([V::U32(99)]).is_err());
        touch.call([V::Resource(handle.clone())]).unwrap();
        handle.drop_resource().unwrap();
        assert!(
            instance
                .authorize_resource(
                    handle.type_id(),
                    handle.rep(),
                    handle.generation(),
                    Some(true),
                    Some("query"),
                )
                .is_err()
        );
        // P0-09 cap enforcement and capacity recovery on drop.
        let mut handles = Vec::with_capacity(MAX_HOST_RESOURCES);
        for _ in 0..MAX_HOST_RESOURCES {
            handles.push(instance.new_resource(None, "db").unwrap());
        }
        assert_eq!(instance.live_host_resource_count(), MAX_HOST_RESOURCES);
        assert!(instance.new_resource(None, "db").is_err());
        handles.pop().unwrap().drop_resource().unwrap();
        assert_eq!(instance.live_host_resource_count(), MAX_HOST_RESOURCES - 1);
        let recovered = instance.new_resource(None, "db").unwrap();
        recovered.drop_resource().unwrap();
        for h in handles {
            h.drop_resource().unwrap();
        }
        assert_eq!(instance.live_host_resource_count(), 0);
    }
}
