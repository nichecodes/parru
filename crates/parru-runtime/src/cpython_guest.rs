//! Live Wasmtime `53.0.0-dev` host bridge for Parru's freestanding
//! CPython `3.15.3` `wasm64` guest (`parru-cpython-guest.wasm`, `#![forbid(unsafe_code)]`).
//!
//! Strictly non-POSIX:
//! - Kernel Components use WASI P3 clocks and random plus scoped Parru imports.
//! - The two older sealed ABIs keep their private clock and PatchFS bindings.
//! - No POSIX WASI context is installed.
//! - EVERY guest file read/splice/truncate/fdatasync/stat/unlink/mkdir/rmdir/rename/listdir
//!   (including CPython's `io`, `importlib`, `pytest`, AND SQLite `3.55.0`'s `"parru-patchfs"`
//!   VFS — zero SQLite-specific write path!) executes directly against the real host
//!   `PatchFsEngine<DuckDbPatchGraph>` (`fjall v4` + `DuckDB 2.0.1 LTS`).
//! - stdout/stderr bytes pass through `Redactor` (`secretspec 0.22`) before returning.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use wasmtime::component::{Destination, StreamProducer, StreamResult};

use crate::net_http::{
    HostHttpBroker, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamTerminalCode,
    HttpStreamTerminalError,
};
use crate::wit_bindings::{
    frozen_v002,
    kernel::{
        KernelWorld, KernelWorldPre,
        exports::parru::repl::session,
        parru::{
            bundles::loader,
            host::callbacks,
            net::{grpc, http},
            patchfs::channel,
            runtime::io,
            secrets::vault,
        },
    },
};
use crate::wit_codec::{
    WitCodecError, WitCodecLimits, WitValue, decode_wit_value, encode_wit_value,
};
use base64::Engine as _;
use parru_l4os::{IpcError, IpcErrorCode};
use parru_os::patchfs::{
    ByteSplice, ChangeId, ChangeMetadata, ChannelId, DuckDbPatchGraph, NodeKind, PatchError,
    PatchErrorCode, PatchFsAclDescription, PatchFsAclRule, PatchFsEngine, PatchFsPathAcl,
    PathAccessMode, RestoreSnapshotReport, SnapshotInfo, UnapplyOutcome, encode_byte_path,
    rebase_byte_path,
};
use parru_os::{AccessMode as OsAccessMode, BytePath, CancellationToken};
use wasmtime::component::{
    Access, Accessor, Component, FutureReader, HasData, InstancePre, Linker, Resource,
    ResourceTable, StreamReader,
};
use wasmtime::{AsContextMut, Result as W};
use wasmtime::{Engine, ResourceLimiter, Store, StoreContextMut, UpdateDeadline};
use wasmtime_wasi::clocks::{WasiClocksCtx, WasiClocksCtxView, WasiClocksView};
use wasmtime_wasi::random::{WasiRandomCtx, WasiRandomView};

use crate::secrets::{RedactionStream, Redactor};
pub use crate::{
    DEFAULT_LINEAR_MEMORY_LIMIT_BYTES, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES, DEFAULT_TURN_TIMEOUT_MS,
};
use crate::{EngineIsaPolicy, WASM_PAGE_BYTES, engine_config_epoch_only, engine_config_with_fuel};

pub const DEFAULT_CPYTHON_TURN_FUEL: u64 = 200_000_000_000;
pub const DEFAULT_MAX_STORE_INSTANCES: usize = 1_024;
pub const DEFAULT_MAX_STORE_TABLES: usize = 64;
pub const DEFAULT_MAX_STORE_MEMORIES: usize = 16;
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 2_000_000;

/// Reserved `child-spawn` program name for Gate 2A bounded host-function callbacks.
///
/// Fail-closed by default (`ERR_EPERM` unless the host explicitly registers a
/// [`HostFunctionHandler`] on the session). Zero `.wasm` rebuild required.
pub const HOST_FUNCTION_RESERVED_EXE: &str = "__parru_host_fn__";

/// Maximum UTF-8 byte size for a single host-function request payload (`1 MiB`).
pub const MAX_HOST_FUNCTION_REQUEST_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 byte size for a single host-function response payload (`1 MiB`).
pub const MAX_HOST_FUNCTION_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum allowed ASCII byte length for a host-function callback name (`128 B`).
pub const MAX_HOST_FUNCTION_NAME_BYTES: usize = 128;

/// Bounded, capability-scoped Gate 2A host-function callback dispatcher:
/// `(function_name, request_payload_json) -> Result<response_payload_json, error_message>`.
pub type HostFunctionHandler = Arc<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>;

/// A unary call transports one complete TWIT frame in each direction.
pub type WitCallbackFuture =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'static>>;
pub type WitCallbackHandler =
    Arc<dyn Fn(String, Vec<u8>) -> WitCallbackFuture + Send + Sync + 'static>;

/// Send one complete TWIT frame per item. An error terminates the stream.
pub type WitStreamSender = mpsc::Sender<Result<Vec<u8>, String>>;
pub type WitStreamCallbackFuture =
    Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;
/// Finish sending before returning. Dropping the guest reader cancels the future.
pub type WitStreamCallbackHandler = Arc<
    dyn Fn(String, Vec<u8>, WitStreamSender) -> WitStreamCallbackFuture + Send + Sync + 'static,
>;

struct WitResourceFactory {
    id: u64,
    methods: HashSet<String>,
    handler: WitCallbackHandler,
    stream_methods: HashMap<String, WitStreamCallbackHandler>,
}

struct AcquiredHostObject {
    generation: u64,
    factory: Arc<WitResourceFactory>,
}

// call-method has a binary result in parru:host@0.3.0. Return an opaque
// single-use TWIT ticket and keep the actual arguments on the host until
// invoke-stream consumes it in the same turn on the same live object.
struct PendingResourceStream {
    object: u32,
    method: String,
    request: Vec<u8>,
}

struct StreamInvocation {
    object: Option<u32>,
    name: String,
    request: Vec<u8>,
    handler: WitStreamCallbackHandler,
}

/// Independent budgets for guest-acquired objects and native streaming calls.
/// Setting either to zero disables acquisitions of that kind. The stream count
/// bounds the number of queues of 16 individually bounded TWIT frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallbackLimits {
    pub max_host_objects: usize,
    pub max_callback_streams: usize,
}

impl Default for CallbackLimits {
    fn default() -> Self {
        Self {
            max_host_objects: crate::component_reflect::MAX_HOST_RESOURCES,
            max_callback_streams: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallbackUsage {
    pub limits: CallbackLimits,
    pub host_objects: usize,
    pub callback_streams: usize,
}

/// Grants survive Store replacement. Resource representations are never reused
/// within the session, including after an unregister/re-register cycle.
#[derive(Default)]
pub(crate) struct WitCallbackRegistry {
    limits: CallbackLimits,
    callbacks: HashMap<String, WitCallbackHandler>,
    streams: HashMap<String, WitStreamCallbackHandler>,
    turn_streams: Vec<Weak<CallbackStreamSlot>>,
    tickets: HashMap<Vec<u8>, PendingResourceStream>,
    factories: HashMap<String, Arc<WitResourceFactory>>,
    handles: HashMap<u32, AcquiredHostObject>,
    generation: u64,
    pub(crate) in_flight: usize,
    next_factory: u64,
    next_handle: u32,
}

impl WitCallbackRegistry {
    pub(crate) fn new(limits: CallbackLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    fn usage(&self) -> CallbackUsage {
        CallbackUsage {
            limits: self.limits,
            host_objects: self.handles.len(),
            callback_streams: self.tickets.len()
                + self
                    .turn_streams
                    .iter()
                    .filter(|s| s.strong_count() > 0)
                    .count(),
        }
    }

    pub(crate) fn set_wit_callback_handler(
        registry: &Mutex<Self>,
        names: Vec<String>,
        handler: Option<WitCallbackHandler>,
    ) -> Result<(), String> {
        let mut replacement = HashMap::new();
        if let Some(handler) = handler {
            for name in names {
                validate_host_function_name(&name)?;
                replacement.insert(name, handler.clone());
            }
        }
        // Drop user closures outside the registry lock.
        let old = std::mem::replace(&mut lock_unpoisoned(registry).callbacks, replacement);
        drop(old);
        Ok(())
    }

    pub(crate) fn set_wit_stream_callback_handler(
        registry: &Mutex<Self>,
        names: Vec<String>,
        handler: Option<WitStreamCallbackHandler>,
    ) -> Result<(), String> {
        let mut replacement = HashMap::new();
        if let Some(handler) = handler {
            for name in names {
                validate_host_function_name(&name)?;
                replacement.insert(name, handler.clone());
            }
        }
        // Drop user closures outside the registry lock.
        let mut reg = lock_unpoisoned(registry);
        for name in replacement.keys() {
            if let Some((resource, method)) = name.split_once('.')
                && reg
                    .factories
                    .get(resource)
                    .is_some_and(|f| f.stream_methods.contains_key(method))
            {
                return Err("busy: name already granted as a resource method".into());
            }
        }
        let old = std::mem::replace(&mut reg.streams, replacement);
        drop(reg);
        drop(old);
        Ok(())
    }

    pub(crate) fn register_host_resource(
        registry: &Mutex<Self>,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
    ) -> Result<(), String> {
        Self::register_resource(registry, name, methods, handler, HashMap::new())
    }

    fn register_resource(
        registry: &Mutex<Self>,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
        stream_methods: HashMap<String, WitStreamCallbackHandler>,
    ) -> Result<(), String> {
        validate_host_function_name(&name)?;
        if methods.is_empty() && stream_methods.is_empty() {
            return Err("invalid: resource requires an allowed method".into());
        }
        for method in &methods {
            validate_host_function_name(method)?;
        }
        let methods: HashSet<_> = methods.into_iter().collect();
        for method in stream_methods.keys() {
            validate_host_function_name(method)?;
            validate_host_function_name(&format!("{name}.{method}"))?;
            if name.contains('.') || method.contains('.') || methods.contains(method) {
                return Err("invalid: ambiguous streaming resource method".into());
            }
        }
        let mut reg = lock_unpoisoned(registry);
        if reg.factories.contains_key(&name) {
            return Err("busy: resource already registered".into());
        }
        if stream_methods
            .keys()
            .any(|method| reg.streams.contains_key(&format!("{name}.{method}")))
        {
            return Err("busy: resource method name already granted as a stream".into());
        }
        let id = reg
            .next_factory
            .checked_add(1)
            .ok_or("busy: factory IDs exhausted")?;
        reg.next_factory = id;
        reg.factories.insert(
            name,
            Arc::new(WitResourceFactory {
                id,
                methods,
                handler,
                stream_methods,
            }),
        );
        Ok(())
    }

    pub(crate) fn unregister_host_resource(
        registry: &Mutex<Self>,
        name: &str,
    ) -> Result<bool, String> {
        validate_host_function_name(name)?;
        let mut reg = lock_unpoisoned(registry);
        let Some(factory) = reg.factories.remove(name) else {
            return Ok(false);
        };
        reg.handles
            .retain(|_, entry| entry.factory.id != factory.id);
        let registry = &mut *reg;
        registry
            .tickets
            .retain(|_, t| registry.handles.contains_key(&t.object));
        drop(reg);
        Ok(true)
    }

    pub(crate) fn rebuild(&mut self) -> Result<(), String> {
        self.tickets.clear();
        self.handles.clear();
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("callback generation exhausted")?;
        Ok(())
    }

    fn acquire(&mut self, name: &str) -> Result<u32, callbacks::CallbackError> {
        let factory = self
            .factories
            .get(name)
            .ok_or_else(callback_denied)?
            .clone();
        if self.handles.len() >= self.limits.max_host_objects {
            return Err(callback_busy("host object limit reached"));
        }
        let id = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| callbacks::CallbackError {
                code: callbacks::CallbackCode::Busy,
                message: "host object IDs exhausted".into(),
            })?;
        self.next_handle = id;
        self.handles.insert(
            id,
            AcquiredHostObject {
                generation: self.generation,
                factory,
            },
        );
        Ok(id)
    }

    fn stream_handler(&self, object: Option<u32>, name: &str) -> Option<&WitStreamCallbackHandler> {
        match object {
            None => self.streams.get(name),
            Some(id) => self
                .handles
                .get(&id)
                .filter(|h| h.generation == self.generation)?
                .factory
                .stream_methods
                .get(name),
        }
    }

    fn reserve_stream(
        &mut self,
        object: u32,
        method: String,
        request: Vec<u8>,
        ticket: Vec<u8>,
    ) -> Result<Vec<u8>, callbacks::CallbackError> {
        self.stream_handler(Some(object), &method)
            .ok_or_else(callback_denied)?;
        if self.usage().callback_streams >= self.limits.max_callback_streams
            || self.tickets.contains_key(&ticket)
        {
            return Err(callback_busy("callback stream reservation unavailable"));
        }
        self.tickets.insert(
            ticket.clone(),
            PendingResourceStream {
                object,
                method,
                request,
            },
        );
        Ok(ticket)
    }

    fn take_stream(&mut self, name: String, request: Vec<u8>) -> Option<StreamInvocation> {
        if let Some(handler) = self.streams.get(&name) {
            return Some(StreamInvocation {
                object: None,
                name,
                request,
                handler: handler.clone(),
            });
        }
        let (resource, method) = name.split_once('.')?;
        if request.len() > 64 {
            return None;
        }
        let ticket = self.tickets.get(&request)?;
        let handle = self.handles.get(&ticket.object)?;
        if method != ticket.method || !Arc::ptr_eq(self.factories.get(resource)?, &handle.factory) {
            return None;
        }
        let handler = self.stream_handler(Some(ticket.object), method)?.clone();
        let ticket = self.tickets.remove(&request)?;
        Some(StreamInvocation {
            object: Some(ticket.object),
            name: ticket.method,
            request: ticket.request,
            handler,
        })
    }

    fn resolve(
        &self,
        object: Option<u32>,
        name: &str,
    ) -> Result<WitCallbackHandler, callbacks::CallbackError> {
        match object {
            None => self.callbacks.get(name).cloned(),
            Some(id) => self
                .handles
                .get(&id)
                .filter(|h| h.generation == self.generation && h.factory.methods.contains(name))
                .map(|h| h.factory.handler.clone()),
        }
        .ok_or_else(callback_denied)
    }
}

fn callback_denied() -> callbacks::CallbackError {
    callbacks::CallbackError {
        code: callbacks::CallbackCode::Denied,
        message: "callback or host object not granted".into(),
    }
}

fn callback_busy(message: &str) -> callbacks::CallbackError {
    callbacks::CallbackError {
        code: callbacks::CallbackCode::Busy,
        message: message.into(),
    }
}

fn callback_token(error: &str, sanitize: impl FnOnce(&str) -> String) -> callbacks::CallbackError {
    let (token, message) = error.split_once(':').unwrap_or((error, ""));
    let code = callbacks::CallbackCode::from_token(token.trim());
    let mut message = sanitize(message.trim());
    message.truncate(message.floor_char_boundary(4096));
    callbacks::CallbackError { code, message }
}

fn validate_callback_frame(bytes: &[u8]) -> Result<(), callbacks::CallbackError> {
    decode_wit_value(bytes, &WitCodecLimits::live_callback())
        .map(drop)
        .map_err(|err| {
            let code = match err {
                WitCodecError::ByteLimitExceeded { .. }
                | WitCodecError::ItemLimitExceeded { .. }
                | WitCodecError::DepthLimitExceeded { .. }
                | WitCodecError::CountOverflow => callbacks::CallbackCode::TooLarge,
                _ => callbacks::CallbackCode::Invalid,
            };
            callbacks::CallbackError {
                code,
                message: err.category().into(),
            }
        })
}

#[derive(Clone, Default)]
pub(crate) struct HostFunctionRegistry {
    pub handler: Option<HostFunctionHandler>,
    pub allowed_names: Option<BTreeSet<String>>,
}

impl HostFunctionRegistry {
    pub(crate) fn is_registered(&self) -> bool {
        self.handler.is_some()
    }

    pub(crate) fn function_names(&self) -> Vec<String> {
        match &self.allowed_names {
            Some(set) => set.iter().cloned().collect(),
            None => Vec::new(),
        }
    }

    pub(crate) fn set_handler(&mut self, handler: HostFunctionHandler) {
        self.handler = Some(handler);
    }

    pub(crate) fn set_handler_with_names(
        &mut self,
        handler: HostFunctionHandler,
        allowed_names: impl IntoIterator<Item = String>,
    ) -> Result<(), String> {
        let mut set = BTreeSet::new();
        for name in allowed_names {
            validate_host_function_name(&name)?;
            set.insert(name);
        }
        self.handler = Some(handler);
        self.allowed_names = Some(set);
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.handler = None;
        self.allowed_names = None;
    }

    pub(crate) fn resolve_handler(&self, name: &str) -> Result<HostFunctionHandler, i32> {
        if validate_host_function_name(name).is_err() {
            return Err(ERR_EINVAL);
        }
        let Some(handler) = self.handler.as_ref() else {
            return Err(ERR_EPERM);
        };
        if let Some(allowed) = &self.allowed_names
            && !allowed.contains(name)
        {
            return Err(ERR_EPERM);
        }
        Ok(Arc::clone(handler))
    }
}

pub(crate) fn validate_host_function_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_HOST_FUNCTION_NAME_BYTES {
        return Err(format!(
            "host function name length ({}) must be in 1..={MAX_HOST_FUNCTION_NAME_BYTES}",
            name.len()
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid host function name {name:?}: only ASCII [A-Za-z0-9_.-] permitted"
        ));
    }
    Ok(())
}

/// Default Gate 2A guest session [`PatchFsPathAcl`]:
/// - `/lib/**` → unconditional immutable `ReadOnly`
/// - `/inputs/**` → `ReadOnly`
/// - `/work/**` → `ReadWrite`
/// - `/tmp/**` → `ReadWrite` (Python `tempfile` & scratch compatibility)
/// - `/workspace/**` → `ReadWrite` (scientific workspace compatibility)
/// - Any other path → `ReadOnly` (writes rejected with `ERR_EROFS`)
///
/// Callers may override this per-session via `set_fs_acl(...)` (for example with
/// strict `PatchFsPathAcl::default_session()` or custom `Deny`/glob policies);
/// `/lib/**` ALWAYS remains unconditionally `ReadOnly`.
pub fn default_guest_fs_acl() -> PatchFsPathAcl {
    PatchFsPathAcl::default_session()
        .with_rule(
            PatchFsAclRule::glob("/tmp/**", PathAccessMode::ReadWrite)
                .expect("static /tmp/** rule is valid"),
        )
        .expect("static /tmp/** rule fits quota")
        .with_rule(
            PatchFsAclRule::glob("/workspace/**", PathAccessMode::ReadWrite)
                .expect("static /workspace/** rule is valid"),
        )
        .expect("static /workspace/** rule fits quota")
}

/// Validate and canonicalize a hyphenated or 32-hex UUID string to lowercase
/// RFC 9562 `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` form (zero external crate deps).
pub(crate) fn normalize_uuid_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_only: String = if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return Err(format!("invalid snapshot UUID {raw:?}"));
        }
        trimmed.chars().filter(|&c| c != '-').collect()
    } else if trimmed.len() == 32 {
        trimmed.to_owned()
    } else {
        return Err(format!("invalid snapshot UUID {raw:?}"));
    };
    if hex_only.len() != 32 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid snapshot UUID {raw:?}"));
    }
    let lower = hex_only.to_ascii_lowercase();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32]
    ))
}

/// Resource, watchdog, output, and PatchFS limit configuration included in
/// [`SessionPermissionsSummary`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPermissionsLimits {
    pub memory_limit_bytes: usize,
    pub backing_capacity_bytes: usize,
    pub turn_timeout_ms: Option<u64>,
    pub fuel_enabled: bool,
    pub turn_fuel: u64,
    pub max_output_bytes: usize,
    pub max_workspace_bytes: Option<u64>,
    pub allow_unsigned_guest_dlopen: bool,
}

impl SessionPermissionsLimits {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "memory_limit_bytes": self.memory_limit_bytes,
            "backing_capacity_bytes": self.backing_capacity_bytes,
            "turn_timeout_ms": self.turn_timeout_ms,
            "fuel_enabled": self.fuel_enabled,
            "turn_fuel": self.turn_fuel,
            "max_output_bytes": self.max_output_bytes,
            "max_workspace_bytes": self.max_workspace_bytes,
            "allow_unsigned_guest_dlopen": self.allow_unsigned_guest_dlopen,
        })
    }
}

/// Complete, value-free, JSON-serializable summary of ALL active capabilities
/// and limits on a Parru session (`describe_permissions()`).
///
/// Guaranteed to contain **ZERO secret values** and **ZERO raw sentinel tokens**.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPermissionsSummary {
    pub channel: String,
    pub durability_mode: String,
    pub filesystem: PatchFsAclDescription,
    pub http: crate::net_http::HttpPermissionsSummary,
    pub limits: SessionPermissionsLimits,
    pub host_functions: Vec<String>,
    pub host_function_handler_registered: bool,
}

impl SessionPermissionsSummary {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "channel": self.channel,
            "durability_mode": self.durability_mode,
            "filesystem": self.filesystem.to_json_value(),
            "http": serde_json::to_value(&self.http).unwrap_or_else(|_| serde_json::json!({})),
            "limits": self.limits.to_json_value(),
            "host_functions": self.host_functions,
            "host_function_handler_registered": self.host_function_handler_registered,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

pub(crate) fn disabled_http_permissions_summary() -> crate::net_http::HttpPermissionsSummary {
    crate::net_http::HttpPermissionsSummary {
        tls_mode: crate::net_tls::NetworkTlsPolicy::disabled()
            .tls_mode
            .as_str()
            .to_owned(),
        allow_http_plaintext: false,
        allow_loopback: false,
        allow_private_ips: false,
        max_redirects: 0,
        default_max_response_bytes: crate::net_http::DEFAULT_MAX_HTTP_RESPONSE_BYTES,
        legacy_allowed_hosts: Vec::new(),
        rules: Vec::new(),
        credential_providers: Vec::new(),
        approval_callback_registered: false,
        codex_plugin_enabled: false,
        audit_entry_count: 0,
        active_streams: 0,
    }
}

pub(crate) fn create_snapshot_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel: &str,
    label: Option<String>,
) -> Result<SnapshotInfo, String> {
    let mut pfs = lock_unpoisoned(patchfs);
    let ch = pfs
        .resolve_channel(channel)
        .map_err(|e| format!("resolve patchfs channel '{channel}': {e}"))?;
    pfs.create_snapshot(ch.id, label)
        .map_err(|e| format!("create patchfs snapshot on '{channel}': {e}"))
}

pub(crate) fn list_snapshots_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel: Option<&str>,
) -> Result<Vec<SnapshotInfo>, String> {
    let pfs = lock_unpoisoned(patchfs);
    let ch_id = match channel {
        Some(ch_name) => Some(
            pfs.resolve_channel(ch_name)
                .map_err(|e| format!("resolve patchfs channel '{ch_name}': {e}"))?
                .id,
        ),
        None => None,
    };
    pfs.list_snapshots(ch_id)
        .map_err(|e| format!("list patchfs snapshots: {e}"))
}

pub(crate) fn restore_snapshot_uuid_on_engine(
    pfs: &mut PatchFsEngine<DuckDbPatchGraph>,
    channel: &str,
    snapshot_uuid: &str,
    acl: Option<&PatchFsPathAcl>,
    include_inputs: bool,
) -> Result<RestoreSnapshotReport, PatchError> {
    let canonical = normalize_uuid_str(snapshot_uuid)
        .map_err(|msg| PatchError::new(PatchErrorCode::InvalidInput, msg))?;
    let snapshots = pfs.list_snapshots(None)?;
    let target = snapshots
        .into_iter()
        .find(|s| s.snapshot_uuid.to_string() == canonical)
        .ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("snapshot UUID {canonical} not found"),
            )
        })?;
    pfs.restore_snapshot(channel, target.snapshot_uuid, acl, include_inputs)
}

pub(crate) fn restore_snapshot_by_id_on_engine(
    pfs: &mut PatchFsEngine<DuckDbPatchGraph>,
    channel: &str,
    snapshot_id: u64,
    acl: Option<&PatchFsPathAcl>,
    include_inputs: bool,
) -> Result<RestoreSnapshotReport, PatchError> {
    let ch = pfs.resolve_channel(channel)?;
    let cancel = CancellationToken::default();
    pfs.restore_snapshot_by_id(
        ch.id,
        snapshot_id,
        acl,
        include_inputs,
        ChangeMetadata {
            author: String::from("parru-host"),
            run_id: String::from("restore-snapshot"),
            commit_message: Some(format!(
                "restore snapshot #{snapshot_id} (include_inputs={include_inputs})"
            )),
            metadata_json: None,
            timestamp_unix_ns: 0,
        },
        &cancel,
    )
}

pub(crate) fn apply_env_toml_to_http_broker(
    broker: &mut crate::net_http::HostHttpBroker,
    env_toml: &crate::uv_env::ParruEnvToml,
) -> Result<(), String> {
    let tls_policy = env_toml.build_http_tls_policy();
    let rules = env_toml.resolved_http_rules();
    broker
        .set_policy(tls_policy)
        .map_err(|e| format!("apply env_toml HTTP TLS policy: {}", e.message))?;
    if let Some(max_bytes) = env_toml.http_policy.max_response_bytes {
        broker
            .set_global_max_response_bytes(Some(max_bytes as u64))
            .map_err(|e| format!("apply env_toml max_response_bytes: {}", e.message))?;
    }
    if rules.is_empty() {
        broker.clear_rules();
    } else {
        broker
            .enable_rules(rules)
            .map_err(|e| format!("apply env_toml HTTP rules: {}", e.message))?;
    }
    Ok(())
}

/// Per-session resource, watchdog, output, and dynamic-linking limits for both
/// sealed Component ([`LiveCpythonGuest`]) and `dylink.0` ([`crate::dylink_guest::DynamicCpythonGuest`])
/// CPython guests.
///
/// All defaults are generous data-science limits and caller-overridable:
/// - `memory_limit_bytes`: `None` -> defaults to [`DEFAULT_LINEAR_MEMORY_LIMIT_BYTES`] (`512 MiB`)
///   and automatically raises to [`DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES`] (`2 GiB`)
///   when scientific bundles (`numpy`, `scipy`, `polars`, `pandas`, `pyarrow`, `blas_lapack`, etc.)
///   are linked or mounted. Passing `Some(bytes)` pins the ceiling and suppresses auto-promotion.
/// - `turn_timeout_ms`: `Some(DEFAULT_TURN_TIMEOUT_MS)` (`120_000 ms` = `120 s`); `None` or
///   `Some(0)` disables the automatic wall-clock watchdog.
/// - `max_output_bytes`: [`DEFAULT_MAX_OUTPUT_BYTES`] (`4 MiB`) combined stdout + stderr cap.
/// - `allow_unsigned_guest_dlopen`: `false` by default (`SEC-08`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestSessionLimits {
    pub memory_limit_bytes: Option<usize>,
    pub turn_timeout_ms: Option<u64>,
    pub max_output_bytes: usize,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub callback_limits: CallbackLimits,
    pub allow_unsigned_guest_dlopen: bool,
}

impl Default for GuestSessionLimits {
    fn default() -> Self {
        Self {
            memory_limit_bytes: None,
            turn_timeout_ms: Some(DEFAULT_TURN_TIMEOUT_MS),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_instances: DEFAULT_MAX_STORE_INSTANCES,
            callback_limits: CallbackLimits::default(),
            allow_unsigned_guest_dlopen: false,
        }
    }
}

impl GuestSessionLimits {
    pub fn with_memory_limit_bytes(mut self, bytes: usize) -> Self {
        self.memory_limit_bytes = Some(bytes);
        self
    }

    pub fn with_turn_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.turn_timeout_ms = timeout_ms.filter(|&ms| ms > 0);
        self
    }

    pub fn with_max_output_bytes(mut self, max_bytes: usize) -> Self {
        self.max_output_bytes = max_bytes;
        self
    }

    pub fn with_callback_limits(mut self, limits: CallbackLimits) -> Self {
        self.callback_limits = limits;
        self
    }

    pub fn with_allow_unsigned_guest_dlopen(mut self, allow: bool) -> Self {
        self.allow_unsigned_guest_dlopen = allow;
        self
    }

    pub(crate) fn normalized_timeout_ms(&self) -> u64 {
        self.turn_timeout_ms.unwrap_or(0)
    }
}

/// Returns `true` when `name` refers to a scientific / data-science native bundle
/// that warrants automatic promotion of the default `512 MiB` linear-memory ceiling
/// to `2 GiB` (`DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES`) unless explicitly pinned.
pub fn is_scientific_bundle_name(name: &str) -> bool {
    let norm = name.trim().replace('-', "_").to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "blas_lapack"
            | "openblas"
            | "numpy"
            | "scipy"
            | "pandas"
            | "polars"
            | "polars_runtime_32"
            | "polars_runtime_64"
            | "pyarrow"
            | "matplotlib"
            | "contourpy"
            | "kiwisolver"
            | "pillow"
            | "scikit_learn"
            | "sklearn"
            | "statsmodels"
            | "sympy"
            | "torch"
            | "jax"
            | "xgboost"
            | "lightgbm"
            | "h5py"
            | "numba"
            | "duckdb"
    ) || norm.starts_with("polars_")
}

/// Resolve an existing PatchFS channel by name or token, or create it (`ReadWrite`)
/// on the provided shared [`PatchFsEngine`].
pub fn resolve_or_create_channel(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_name: &str,
) -> Result<ChannelId, String> {
    let mut pfs = lock_unpoisoned(patchfs);
    let channels = pfs
        .list_channels()
        .map_err(|e| format!("list patchfs channels: {e}"))?;
    if let Some(found) = channels
        .into_iter()
        .find(|c| c.name == channel_name || c.token == channel_name)
    {
        return Ok(found.id);
    }
    pfs.create_channel(channel_name, OsAccessMode::ReadWrite)
        .map(|info| info.id)
        .map_err(|e| format!("create patchfs channel '{channel_name}': {e}"))
}

/// Shared dynamic per-session state backing Wasmtime's [`ResourceLimiter`].
#[derive(Debug)]
pub(crate) struct SessionMemoryLimiterState {
    memory_limit_bytes: AtomicUsize,
    memory_limit_explicit: AtomicBool,
    current_memory_bytes: AtomicUsize,
    peak_memory_bytes: AtomicUsize,
    max_table_elements: AtomicUsize,
    memory_denials: AtomicU64,
}

impl SessionMemoryLimiterState {
    pub(crate) fn from_limits(limits: &GuestSessionLimits) -> Result<Self, String> {
        let (effective, explicit) = match limits.memory_limit_bytes {
            Some(bytes) => {
                if bytes < WASM_PAGE_BYTES {
                    return Err(format!(
                        "memory_limit_bytes ({bytes}) must be at least one WebAssembly page ({WASM_PAGE_BYTES} bytes)"
                    ));
                }
                (bytes, true)
            }
            None => (DEFAULT_LINEAR_MEMORY_LIMIT_BYTES, false),
        };
        Ok(Self {
            memory_limit_bytes: AtomicUsize::new(effective),
            memory_limit_explicit: AtomicBool::new(explicit),
            current_memory_bytes: AtomicUsize::new(0),
            peak_memory_bytes: AtomicUsize::new(0),
            max_table_elements: AtomicUsize::new(limits.max_table_elements.max(1)),
            memory_denials: AtomicU64::new(0),
        })
    }

    pub(crate) fn default_state() -> Self {
        Self {
            memory_limit_bytes: AtomicUsize::new(DEFAULT_LINEAR_MEMORY_LIMIT_BYTES),
            memory_limit_explicit: AtomicBool::new(false),
            current_memory_bytes: AtomicUsize::new(0),
            peak_memory_bytes: AtomicUsize::new(0),
            max_table_elements: AtomicUsize::new(DEFAULT_MAX_TABLE_ELEMENTS),
            memory_denials: AtomicU64::new(0),
        }
    }

    pub(crate) fn child_snapshot(&self) -> Arc<Self> {
        Arc::new(Self {
            memory_limit_bytes: AtomicUsize::new(self.memory_limit_bytes()),
            memory_limit_explicit: AtomicBool::new(self.is_explicit()),
            current_memory_bytes: AtomicUsize::new(0),
            peak_memory_bytes: AtomicUsize::new(0),
            max_table_elements: AtomicUsize::new(self.max_table_elements()),
            memory_denials: AtomicU64::new(0),
        })
    }

    pub(crate) fn memory_limit_bytes(&self) -> usize {
        self.memory_limit_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn is_explicit(&self) -> bool {
        self.memory_limit_explicit.load(Ordering::SeqCst)
    }

    pub(crate) fn set_memory_limit_bytes(&self, limit_bytes: usize) -> Result<(), String> {
        if limit_bytes < WASM_PAGE_BYTES {
            return Err(format!(
                "memory_limit_bytes ({limit_bytes}) must be at least one WebAssembly page ({WASM_PAGE_BYTES} bytes)"
            ));
        }
        self.memory_limit_explicit.store(true, Ordering::SeqCst);
        self.memory_limit_bytes.store(limit_bytes, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn maybe_promote_scientific_memory_limit(&self) -> usize {
        if !self.memory_limit_explicit.load(Ordering::SeqCst) {
            let _ = self.memory_limit_bytes.fetch_max(
                DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES,
                Ordering::SeqCst,
            );
        }
        self.memory_limit_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn max_table_elements(&self) -> usize {
        self.max_table_elements.load(Ordering::SeqCst)
    }

    pub(crate) fn current_memory_bytes(&self) -> usize {
        self.current_memory_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn peak_memory_bytes(&self) -> usize {
        self.peak_memory_bytes.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn memory_denials(&self) -> u64 {
        self.memory_denials.load(Ordering::SeqCst)
    }

    pub(crate) fn record_current(&self, bytes: usize) {
        self.current_memory_bytes.store(bytes, Ordering::SeqCst);
        let _ = self.peak_memory_bytes.fetch_max(bytes, Ordering::SeqCst);
    }

    pub(crate) fn rollback_failed_growth(&self, prev_current: usize, prev_peak: usize) {
        self.current_memory_bytes
            .store(prev_current, Ordering::SeqCst);
        self.peak_memory_bytes.store(prev_peak, Ordering::SeqCst);
    }

    pub(crate) fn record_denial(&self) {
        self.memory_denials.fetch_add(1, Ordering::SeqCst);
    }
}

/// Real per-`Store` Wasmtime [`ResourceLimiter`] enforcing linear-memory,
/// table-element, instance, table, and memory ceilings.
#[derive(Debug)]
pub(crate) struct SessionResourceLimiter {
    shared: Arc<SessionMemoryLimiterState>,
    max_instances: usize,
    max_tables: usize,
    max_memories: usize,
    pending_growth: Option<(usize, usize)>,
}

impl SessionResourceLimiter {
    pub(crate) fn new(
        shared: Arc<SessionMemoryLimiterState>,
        max_instances: usize,
        max_tables: usize,
        max_memories: usize,
    ) -> Self {
        Self {
            shared,
            max_instances: max_instances.max(1),
            max_tables: max_tables.max(1),
            max_memories: max_memories.max(1),
            pending_growth: None,
        }
    }

    pub(crate) fn shared(&self) -> &Arc<SessionMemoryLimiterState> {
        &self.shared
    }
}

impl ResourceLimiter for SessionResourceLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let limit = self.shared.memory_limit_bytes();
        self.pending_growth = None;
        self.shared.record_current(current);
        let prev_peak = self.shared.peak_memory_bytes();
        if desired > limit {
            self.shared.record_denial();
            return Ok(false);
        }
        if let Some(max) = maximum
            && desired > max
        {
            self.shared.record_denial();
            return Ok(false);
        }
        self.pending_growth = Some((current, prev_peak));
        self.shared.record_current(desired);
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        if let Some((prev_current, prev_peak)) = self.pending_growth.take() {
            self.shared.rollback_failed_growth(prev_current, prev_peak);
            self.shared.record_denial();
        }
        Ok(())
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let limit = self.shared.max_table_elements();
        if desired > limit {
            return Ok(false);
        }
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        Ok(true)
    }

    fn instances(&self) -> usize {
        self.max_instances
    }

    fn tables(&self) -> usize {
        self.max_tables
    }

    fn memories(&self) -> usize {
        self.max_memories
    }
}

pub(crate) fn is_turn_deadline_expired(
    turn_deadline: &Mutex<Option<Instant>>,
    timed_out: &AtomicBool,
) -> bool {
    if timed_out.load(Ordering::SeqCst) {
        return true;
    }
    let expired = lock_unpoisoned(turn_deadline).is_some_and(|d| Instant::now() >= d);
    if expired {
        timed_out.store(true, Ordering::SeqCst);
    }
    expired
}

/// Attach a per-`Store` epoch deadline callback so cancelling or timing out Tenant A
/// on a shared `WarmEnginePool` NEVER traps or wipes concurrent Tenant B (`X2-05`).
pub(crate) fn install_epoch_deadline_callback<T: 'static>(
    store: &mut Store<T>,
    cancel_requested: Arc<AtomicBool>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
    timed_out: Arc<AtomicBool>,
) {
    install_child_epoch_deadline_callback(store, cancel_requested, None, turn_deadline, timed_out);
}

pub(crate) fn install_child_epoch_deadline_callback<T: 'static>(
    store: &mut Store<T>,
    cancel_requested: Arc<AtomicBool>,
    parent_cancel: Option<Arc<AtomicBool>>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
    timed_out: Arc<AtomicBool>,
) {
    store.epoch_deadline_callback(move |_state| {
        if parent_cancel
            .as_ref()
            .is_some_and(|parent| parent.load(Ordering::Acquire))
        {
            cancel_requested.store(true, Ordering::Release);
        }
        if cancel_requested.load(Ordering::SeqCst) {
            return Ok(UpdateDeadline::Interrupt);
        }
        if is_turn_deadline_expired(&turn_deadline, &timed_out) {
            return Ok(UpdateDeadline::Interrupt);
        }
        Ok(UpdateDeadline::Continue(1))
    });
}

enum WatchdogAction {
    Timeout {
        timed_out: Arc<AtomicBool>,
        turn_deadline: Arc<Mutex<Option<Instant>>>,
    },
    Interrupt {
        turns: Weak<TurnControl>,
        sequence: u64,
        cancel: Arc<AtomicBool>,
    },
}

struct WatchdogEntry {
    deadline: Instant,
    token_id: u64,
    armed: Arc<AtomicBool>,
    action: WatchdogAction,
    engine: Engine,
}

impl PartialEq for WatchdogEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.token_id == other.token_id
    }
}

impl Eq for WatchdogEntry {}

impl PartialOrd for WatchdogEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for WatchdogEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.token_id.cmp(&other.token_id))
    }
}

/// Single lightweight background wall-clock watchdog scheduler shared across
/// all warm sessions (zero thread-per-turn leaks; O(log N) arm/disarm).
pub(crate) struct TurnWatchdogScheduler {
    heap: Mutex<BinaryHeap<Reverse<WatchdogEntry>>>,
    cv: Condvar,
    next_id: AtomicU64,
}

impl TurnWatchdogScheduler {
    pub(crate) fn global() -> &'static Self {
        static GLOBAL: OnceLock<TurnWatchdogScheduler> = OnceLock::new();
        GLOBAL.get_or_init(|| TurnWatchdogScheduler {
            heap: Mutex::new(BinaryHeap::new()),
            cv: Condvar::new(),
            next_id: AtomicU64::new(1),
        })
    }

    fn ensure_worker_started(&'static self) -> bool {
        static STARTED: OnceLock<bool> = OnceLock::new();
        *STARTED.get_or_init(|| {
            std::thread::Builder::new()
                .name("parru-turn-watchdog".to_owned())
                .spawn(move || self.run_loop())
                .is_ok()
        })
    }

    fn run_loop(&'static self) {
        loop {
            let mut heap = lock_unpoisoned(&self.heap);
            while let Some(Reverse(top)) = heap.peek() {
                if !top.armed.load(Ordering::SeqCst) {
                    heap.pop();
                } else {
                    break;
                }
            }
            let Some(Reverse(earliest)) = heap.peek() else {
                heap = self
                    .cv
                    .wait(heap)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(heap);
                continue;
            };
            let now = Instant::now();
            if now >= earliest.deadline {
                if let Some(Reverse(entry)) = heap.pop() {
                    drop(heap);
                    if entry.armed.swap(false, Ordering::SeqCst) {
                        match entry.action {
                            WatchdogAction::Timeout {
                                timed_out,
                                turn_deadline,
                            } => {
                                // The guard can retire between dequeue and delivery.
                                // Synchronize with its drop before touching a later turn.
                                let current = lock_unpoisoned(&turn_deadline);
                                if *current != Some(entry.deadline) {
                                    continue;
                                }
                                timed_out.store(true, Ordering::SeqCst);
                                entry.engine.increment_epoch();
                            }
                            WatchdogAction::Interrupt {
                                turns,
                                sequence,
                                cancel,
                            } => {
                                if let Some(turns) = turns.upgrade() {
                                    turns.escalate_if_current(sequence, &cancel, &entry.engine);
                                }
                            }
                        }
                    }
                }
                continue;
            }
            let wait_dur = earliest.deadline.saturating_duration_since(now);
            let (next_heap, _) = self
                .cv
                .wait_timeout(heap, wait_dur)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(next_heap);
        }
    }

    pub(crate) fn arm(
        &'static self,
        engine: Engine,
        timeout_ms: u64,
        turn_deadline: Arc<Mutex<Option<Instant>>>,
        timed_out: Arc<AtomicBool>,
    ) -> WatchdogGuard {
        if timeout_ms == 0 {
            *lock_unpoisoned(&turn_deadline) = None;
            return WatchdogGuard {
                armed: None,
                turn_deadline,
            };
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        *lock_unpoisoned(&turn_deadline) = Some(deadline);
        let armed = self.schedule(
            engine,
            deadline,
            WatchdogAction::Timeout {
                timed_out,
                turn_deadline: Arc::clone(&turn_deadline),
            },
        );
        WatchdogGuard {
            armed: Some(armed),
            turn_deadline,
        }
    }

    fn schedule(
        &'static self,
        engine: Engine,
        deadline: Instant,
        action: WatchdogAction,
    ) -> Arc<AtomicBool> {
        if !self.ensure_worker_started() {
            // A failed watchdog must never silently remove a wall-clock limit.
            if let WatchdogAction::Timeout { timed_out, .. } = action {
                timed_out.store(true, Ordering::SeqCst);
                engine.increment_epoch();
            }
            return Arc::new(AtomicBool::new(false));
        }
        let armed = Arc::new(AtomicBool::new(true));
        let token_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = WatchdogEntry {
            deadline,
            token_id,
            armed: Arc::clone(&armed),
            action,
            engine,
        };
        {
            let mut heap = lock_unpoisoned(&self.heap);
            while let Some(Reverse(top)) = heap.peek() {
                if !top.armed.load(Ordering::Relaxed) {
                    heap.pop();
                } else {
                    break;
                }
            }
            if heap.len() >= 256 {
                let live: Vec<Reverse<WatchdogEntry>> = heap
                    .drain()
                    .filter(|Reverse(e)| e.armed.load(Ordering::Relaxed))
                    .collect();
                *heap = BinaryHeap::from(live);
            }
            let should_notify = heap
                .peek()
                .is_none_or(|Reverse(top)| deadline < top.deadline);
            heap.push(Reverse(entry));
            if should_notify {
                self.cv.notify_one();
            }
        }
        armed
    }
}

/// RAII guard disarming a per-turn watchdog entry and clearing `turn_deadline`.
pub(crate) struct WatchdogGuard {
    armed: Option<Arc<AtomicBool>>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
}

impl Drop for WatchdogGuard {
    fn drop(&mut self) {
        if let Some(armed) = &self.armed {
            armed.store(false, Ordering::SeqCst);
        }
        *lock_unpoisoned(&self.turn_deadline) = None;
    }
}

/// A cancellation acknowledges only the live turn whose ID was compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellCancellation {
    Signalled,
    AlreadyCancelling,
    StaleCell,
    NoActiveCell,
}

impl CellCancellation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signalled => "signalled",
            Self::AlreadyCancelling => "already_cancelling",
            Self::StaleCell => "stale_cell",
            Self::NoActiveCell => "no_active_cell",
        }
    }
    pub fn accepted(self) -> bool {
        matches!(self, Self::Signalled | Self::AlreadyCancelling)
    }
}

#[derive(Default)]
struct TurnState {
    id: Option<u64>,
    sequence: u64,
    signalled: bool,
    escalation: Option<Arc<AtomicBool>>,
}

/// Independent of the Store mutex. The active ID becomes visible only after
/// clearing the previous interrupt, and is withdrawn before Store recovery.
#[derive(Default)]
pub(crate) struct TurnControl {
    state: Mutex<TurnState>,
    checkpoints: AtomicBool,
    generation: AtomicU64,
    failed: AtomicBool,
}

impl TurnControl {
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn ensure_usable(&self) -> Result<(), String> {
        if self.failed.load(Ordering::Acquire) {
            Err("guest recovery failed; close and recreate the session".to_owned())
        } else {
            Ok(())
        }
    }

    pub(crate) fn recover(
        &self,
        replace: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        self.failed.store(true, Ordering::Release);
        replace().map_err(|e| format!("guest recovery failed: {e}"))?;
        self.generation.fetch_add(1, Ordering::Release);
        self.failed.store(false, Ordering::Release);
        Ok(())
    }

    pub(crate) fn begin<'a>(
        &'a self,
        id: u64,
        cancel: &AtomicBool,
        soft: &'a AtomicBool,
        timeout: &AtomicBool,
    ) -> EvalActiveGuard<'a> {
        let mut turn = lock_unpoisoned(&self.state);
        cancel.store(false, Ordering::SeqCst);
        soft.store(false, Ordering::SeqCst);
        timeout.store(false, Ordering::SeqCst);
        turn.sequence = turn.sequence.wrapping_add(1);
        turn.id = Some(id);
        turn.signalled = false;
        EvalActiveGuard {
            turns: self,
            soft,
            finished: false,
        }
    }

    pub(crate) fn current(&self) -> Option<u64> {
        lock_unpoisoned(&self.state).id
    }

    pub(crate) fn signal(
        &self,
        target: Option<u64>,
        cancel: &AtomicBool,
        engine: &Engine,
    ) -> CellCancellation {
        let mut turn = lock_unpoisoned(&self.state);
        let Some(id) = turn.id else {
            return CellCancellation::NoActiveCell;
        };
        if target.is_some_and(|target| id != target) {
            return CellCancellation::StaleCell;
        }
        Self::signal_locked(&mut turn, cancel, engine)
    }

    fn signal_locked(
        turn: &mut TurnState,
        cancel: &AtomicBool,
        engine: &Engine,
    ) -> CellCancellation {
        if turn.signalled {
            return CellCancellation::AlreadyCancelling;
        }
        turn.signalled = true;
        cancel.store(true, Ordering::SeqCst);
        engine.increment_epoch();
        CellCancellation::Signalled
    }

    /// Schedule at most one escalation per live turn. The independent resource
    /// watchdog stays armed, and an explicit hard cancel still takes precedence.
    pub(crate) fn interrupt(
        self: &Arc<Self>,
        target: u64,
        grace: Duration,
        soft: &AtomicBool,
        cancel: &Arc<AtomicBool>,
        engine: &Engine,
    ) -> CellCancellation {
        let mut turn = lock_unpoisoned(&self.state);
        let Some(id) = turn.id else {
            return CellCancellation::NoActiveCell;
        };
        if target != id {
            return CellCancellation::StaleCell;
        }
        if grace.is_zero()
            || !self.checkpoints.load(Ordering::Acquire)
            || !TurnWatchdogScheduler::global().ensure_worker_started()
        {
            return Self::signal_locked(&mut turn, cancel, engine);
        }
        if turn.signalled || turn.escalation.is_some() {
            return CellCancellation::AlreadyCancelling;
        }
        let deadline = Instant::now() + grace.min(Duration::from_secs(1));
        let action = WatchdogAction::Interrupt {
            turns: Arc::downgrade(self),
            sequence: turn.sequence,
            cancel: Arc::clone(cancel),
        };
        turn.escalation =
            Some(TurnWatchdogScheduler::global().schedule(engine.clone(), deadline, action));
        soft.store(true, Ordering::Release);
        CellCancellation::Signalled
    }

    fn escalate_if_current(&self, sequence: u64, cancel: &AtomicBool, engine: &Engine) {
        let mut turn = lock_unpoisoned(&self.state);
        if turn.sequence == sequence && turn.id.is_some() {
            Self::signal_locked(&mut turn, cancel, engine);
        }
    }

    pub(crate) fn soft_signal(&self, soft: &AtomicBool) -> Option<u64> {
        let turn = lock_unpoisoned(&self.state);
        turn.id?;
        soft.store(true, Ordering::SeqCst);
        Some(turn.sequence)
    }

    pub(crate) fn escalate(
        &self,
        sequence: u64,
        grace: Duration,
        cancel: &AtomicBool,
        engine: &Engine,
    ) {
        let start = Instant::now();
        loop {
            let mut turn = lock_unpoisoned(&self.state);
            if turn.id.is_none() || turn.sequence != sequence {
                return;
            }
            if start.elapsed() >= grace {
                Self::signal_locked(&mut turn, cancel, engine);
                return;
            }
            drop(turn);
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

pub(crate) struct EvalActiveGuard<'a> {
    turns: &'a TurnControl,
    soft: &'a AtomicBool,
    finished: bool,
}

impl EvalActiveGuard<'_> {
    fn end(&mut self) -> bool {
        let mut turn = lock_unpoisoned(&self.turns.state);
        turn.id = None;
        if let Some(armed) = turn.escalation.take() {
            armed.store(false, Ordering::Release);
        }
        self.soft.store(false, Ordering::Release);
        self.finished = true;
        turn.signalled
    }

    pub(crate) fn finish(mut self) -> bool {
        self.end()
    }
}

impl Drop for EvalActiveGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.end();
        }
    }
}

/// Updates Store fuel only when fuel metering is enabled on the Engine.
/// Epoch-only engines skip per-block fuel instrumentation entirely.
pub(crate) fn maybe_set_fuel<T>(store: &mut Store<T>, fuel: u64) -> Result<(), String> {
    if store.get_fuel().is_ok() {
        store
            .set_fuel(fuel)
            .map_err(|e| format!("refuel store: {e}"))?;
    }
    Ok(())
}

pub(crate) fn engine_has_fuel(engine: &Engine) -> bool {
    Store::new(engine, ()).get_fuel().is_ok()
}

pub(crate) const MAX_CHILD_SPAWN_DEPTH: u8 = 2;
const MAX_SLEEP_NS: u64 = 30_000_000_000;
const SLEEP_POLL_SLICE: Duration = Duration::from_millis(10);

/// Sleep up to `ns` nanoseconds (capped at `MAX_SLEEP_NS`) against a monotonic
/// elapsed-time budget so scheduler wake delays are charged to the requested sleep
/// instead of drifting cumulatively. Polls `should_stop` before each slice of at
/// most `SLEEP_POLL_SLICE` (10 ms).
fn sleep_ns_with<FStop, FElapsed, FSleep>(
    ns: u64,
    mut should_stop: FStop,
    mut elapsed: FElapsed,
    mut sleep: FSleep,
) where
    FStop: FnMut() -> bool,
    FElapsed: FnMut() -> Duration,
    FSleep: FnMut(Duration),
{
    let duration = Duration::from_nanos(ns.min(MAX_SLEEP_NS));
    if duration.is_zero() {
        return;
    }
    while !should_stop() {
        let remaining = duration.saturating_sub(elapsed());
        if remaining.is_zero() {
            break;
        }
        sleep(remaining.min(SLEEP_POLL_SLICE));
    }
}

fn sleep_ns_interruptible(ns: u64, should_stop: impl FnMut() -> bool) {
    if ns == 0 {
        return;
    }
    let start = Instant::now();
    sleep_ns_with(ns, should_stop, || start.elapsed(), std::thread::sleep);
}

const FS_WRONLY: u32 = 1;
const FS_RDWR: u32 = 2;
const FS_CREAT: u32 = 4;
const FS_TRUNC: u32 = 8;
const FS_EXCL: u32 = 16;
const FS_APPEND: u32 = 32;
const FS_WRITE_MUTATE_MASK: u32 = FS_WRONLY | FS_RDWR | FS_CREAT | FS_TRUNC | FS_APPEND;

// POSIX-compatible negative errno values returned to `guest/sysroot-w64/src/parru_l4_fs.c`.
pub(crate) const ERR_EIO: i32 = -5;
const ERR_ENOENT: i32 = -2;
const ERR_EBADF: i32 = -9;
pub(crate) const ERR_ENOMEM: i32 = -12;
const ERR_EEXIST: i32 = -17;
const ERR_ENOTDIR: i32 = -20;
const ERR_EISDIR: i32 = -21;
pub(crate) const ERR_EINVAL: i32 = -22;
const ERR_ENOTEMPTY: i32 = -39;
const ERR_ENOSPC: i32 = -28;
const ERR_EROFS: i32 = -30;
const ERR_EACCES: i32 = -13;
pub(crate) const ERR_EPERM: i32 = -1;

mod patchfs_bindings {
    wasmtime::component::bindgen!({
        inline: r#"
            package parru:patchfs@0.2.0;

            interface channel {
                resource fs-stat-info;
                record raw-stat {
                    status: s32,
                    is-dir: s32,
                    size-bytes: u64,
                    mtime-ns: s64,
                    has-conflicts: s32,
                    pad: s32,
                }
                record raw-dir-entry {
                    status: s32,
                    is-dir: s32,
                    name: string,
                }
                open: func(path: string, %flags: u32) -> s64;
                close: func(handle: s64) -> s32;
                read: func(handle: s64, offset: u64, max-len: u64) -> result<list<u8>, s32>;
                splice: func(handle: s64, offset: u64, delete-len: u64, data: list<u8>) -> s64;
                truncate: func(handle: s64, new-size: u64) -> s32;
                fdatasync: func(handle: s64) -> s32;
                stat-raw: func(path: string) -> raw-stat;
                fstat-raw: func(handle: s64) -> raw-stat;
                unlink: func(path: string) -> s32;
                mkdir: func(path: string) -> s32;
                rmdir: func(path: string) -> s32;
                rename: func(old-path: string, new-path: string) -> s32;
                listdir-count: func(path: string) -> s64;
                listdir-entry: func(path: string, index: s64) -> raw-dir-entry;
            }

            world patchfs-host {
                import channel;
            }
        "#,
    });
}

mod runtime_io_bindings {
    wasmtime::component::bindgen!({
        inline: r#"
            package parru:runtime@0.2.0;

            interface io {
                record child-wait-result {
                    status: s32,
                    exit-code: s32,
                    stdout: list<u8>,
                    stderr: list<u8>,
                }
                write-bytes: func(kind: s32, data: list<u8>) -> s64;
                read-stdin: func(max-len: u64) -> list<u8>;
                sleep-ns: func(ns: u64);
                child-spawn: func(argv-json: string, cwd: string, env-json: string, sys-path-json: string) -> s64;
                child-stdin-write: func(handle: s64, data: list<u8>) -> s64;
                child-stdin-close: func(handle: s64) -> s32;
                child-poll: func(handle: s64) -> s32;
                child-wait: func(handle: s64) -> child-wait-result;
            }

            world runtime-io-host {
                import io;
            }
        "#,
    });
}

mod repl_bindings {
    wasmtime::component::bindgen!({
        inline: r#"
            package parru:repl@0.2.0;

            interface session {
                record cpython-eval-response {
                    ok: s32,
                    pad: s32,
                    cell-id: u64,
                    execution-count: u64,
                    value: s64,
                    stdout: string,
                    stderr: string,
                    summary: string,
                }
                record cpython-telemetry {
                    uptime-ns: u64,
                    cells-executed: u64,
                    last-value: s64,
                    linear-memory-bytes: u64,
                    heap-allocated-bytes: u64,
                    heap-capacity-bytes: u64,
                }
                eval-native: func(cell-id: u64, code: string, filename: string) -> cpython-eval-response;
                cancel: func(cell-id: u64) -> u32;
                reset-state: func(clear-namespace: u32) -> u32;
                telemetry-native: func() -> cpython-telemetry;
            }

            world cpython-repl {
                export session;
            }
        "#,
    });
}

use patchfs_bindings::parru::patchfs::channel::{self as pfs_iface, RawDirEntry, RawStat};
use repl_bindings::CpythonRepl;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn normalize_guest_byte_path(raw: &str) -> Result<BytePath, i32> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = parts.pop();
            continue;
        }
        if seg.bytes().any(|b| b == 0) {
            return Err(ERR_EINVAL);
        }
        parts.push(seg.as_bytes().to_vec());
    }
    if parts.is_empty() {
        return Ok(BytePath::root());
    }
    BytePath::from_components(parts).map_err(|_| ERR_EINVAL)
}

fn map_patchfs_err(err: PatchError) -> i32 {
    match err.code() {
        PatchErrorCode::NotFound => ERR_ENOENT,
        PatchErrorCode::AlreadyExists => ERR_EEXIST,
        PatchErrorCode::IsDirectory => ERR_EISDIR,
        PatchErrorCode::NotDirectory => ERR_ENOTDIR,
        PatchErrorCode::NotEmpty => ERR_ENOTEMPTY,
        PatchErrorCode::ReadOnly => ERR_EROFS,
        PatchErrorCode::AccessDenied => ERR_EACCES,
        PatchErrorCode::QuotaExceeded => ERR_ENOSPC,
        PatchErrorCode::InvalidInput | PatchErrorCode::Overflow => ERR_EINVAL,
        _ => ERR_EIO,
    }
}

fn change_meta(msg: &'static str) -> ChangeMetadata {
    ChangeMetadata {
        author: String::from("cpython-guest"),
        run_id: String::from("cpython-3.15.3"),
        commit_message: Some(String::from(msg)),
        metadata_json: None,
        timestamp_unix_ns: 0,
    }
}

pub(crate) fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn zero_stat(status: i32) -> RawStat {
    RawStat {
        status,
        is_dir: 0,
        size_bytes: 0,
        mtime_ns: 0,
        has_conflicts: 0,
        pad: 0,
    }
}

pub(crate) type ChildWaitResult = runtime_io_bindings::parru::runtime::io::ChildWaitResult;

pub(crate) fn redact_utf8_with_extra(
    redactor: &Redactor,
    extra: Option<&Redactor>,
    bytes: &[u8],
) -> String {
    let first = redactor.redact_bytes(bytes);
    let final_bytes = match extra {
        Some(er) => er.redact_bytes(&first),
        None => first,
    };
    String::from_utf8_lossy(&final_bytes).into_owned()
}

#[cfg(test)]
pub(crate) fn redact_utf8(redactor: &Redactor, bytes: &[u8]) -> String {
    redact_utf8_with_extra(redactor, None, bytes)
}

struct ChildStdinState {
    buf: VecDeque<u8>,
    closed: bool,
}

pub(crate) struct ChildStdinPipe {
    mu: Mutex<ChildStdinState>,
    cv: Condvar,
}

impl ChildStdinPipe {
    pub(crate) fn new() -> Self {
        Self {
            mu: Mutex::new(ChildStdinState {
                buf: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn write(&self, data: &[u8]) -> i64 {
        let mut st = lock_unpoisoned(&self.mu);
        if st.closed {
            return i64::from(ERR_EIO);
        }
        st.buf.extend(data.iter().copied());
        self.cv.notify_all();
        i64::try_from(data.len()).unwrap_or(0)
    }

    fn close(&self) {
        let mut st = lock_unpoisoned(&self.mu);
        st.closed = true;
        self.cv.notify_all();
    }

    #[cfg(test)]
    fn read(&self, max_len: usize, cancel: &AtomicBool) -> Vec<u8> {
        self.read_with_deadline(max_len, cancel, None, None)
    }

    fn read_with_deadline(
        &self,
        max_len: usize,
        cancel: &AtomicBool,
        turn_deadline: Option<&Mutex<Option<Instant>>>,
        timed_out: Option<&AtomicBool>,
    ) -> Vec<u8> {
        if max_len == 0 {
            return Vec::new();
        }
        let mut st = lock_unpoisoned(&self.mu);
        while st.buf.is_empty() && !st.closed {
            if cancel.load(Ordering::SeqCst) {
                return Vec::new();
            }
            if let (Some(dl), Some(to)) = (turn_deadline, timed_out)
                && is_turn_deadline_expired(dl, to)
            {
                return Vec::new();
            }
            let (next, _) = self
                .cv
                .wait_timeout(st, Duration::from_millis(25))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next;
        }
        if st.buf.is_empty() {
            return Vec::new();
        }
        let take = max_len.min(st.buf.len());
        st.buf.drain(..take).collect()
    }
}

// A child owns its cancellation flag. In particular, Popen.kill must never
// set the shared flag that cancels the parent and its other children.
const CHILD_STOP_GRACE: Duration = Duration::from_secs(2);
const CHILD_WAIT_SLICE: Duration = Duration::from_millis(10);
const ERR_ETIMEDOUT: i32 = -110;

struct ChildActorEntry {
    stdin: Arc<ChildStdinPipe>,
    cancel: Arc<AtomicBool>,
    engine: Option<Engine>,
    stop: Option<(i32, Instant)>,
    mutates_fs: bool,
    receiver: std::sync::mpsc::Receiver<ChildWaitResult>,
    completed: Option<ChildWaitResult>,
}

fn child_error(status: i32, message: &[u8]) -> ChildWaitResult {
    ChildWaitResult {
        status,
        exit_code: 1,
        stdout: Vec::new(),
        stderr: message.to_vec(),
    }
}

impl ChildActorEntry {
    fn receive(&mut self, timeout: Duration) -> bool {
        if self.completed.is_none() {
            self.completed = match self.receiver.recv_timeout(timeout) {
                Ok(r) => Some(r),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    Some(child_error(ERR_EIO, b"child actor panicked"))
                }
            };
        }
        self.completed.is_some()
    }

    fn request_stop(&mut self, signal: i32) {
        if self.stop.is_some() || self.receive(Duration::ZERO) {
            return;
        }
        self.stop = Some((signal, Instant::now()));
        self.cancel.store(true, Ordering::Release);
        self.stdin.close();
        if let Some(engine) = &self.engine {
            // Each store's epoch callback checks its own flag. Siblings
            // observe an epoch tick but keep their current execution.
            engine.increment_epoch();
        }
    }

    fn expired(&self) -> bool {
        self.stop
            .is_some_and(|(_, at)| at.elapsed() >= CHILD_STOP_GRACE)
    }

    fn take_result(&mut self) -> ChildWaitResult {
        let mut result = self.completed.take().expect("actor result was received");
        if let Some((signal, _)) = self.stop {
            // An interrupted Wasm call may report a trap. The guest sees the
            // requested signal, never the host trap or a fabricated success.
            if result.status != 0 {
                result.stderr.clear();
            }
            result.status = 0;
            result.exit_code = -signal;
        }
        result
    }
}
struct OpenHandle {
    path: BytePath,
    flags: u32,
    is_devnull: bool,
    unlinked: Option<Vec<u8>>,
    dirty_buf: Option<Vec<u8>>,
    readonly_buf: Option<Arc<Vec<u8>>>,
    secret_key: Option<Vec<u8>>,
}

pub(crate) type ReadonlyZipCache = Arc<RwLock<HashMap<Vec<u8>, Arc<Vec<u8>>>>>;

const VIRTUAL_SYS_DIRS: &[&[u8]] = &[b"lib", b"lib/site-packages", b"work", b"tmp"];
const MAX_ZIP_MEMBER_CACHE: usize = 512;

pub(crate) fn is_immutable_lib_zip(key: &[u8]) -> bool {
    key.starts_with(b"lib/") && key.ends_with(b".zip")
}

fn is_virtual_dir(readonly_zip_cache: &ReadonlyZipCache, key: &[u8]) -> bool {
    if key.is_empty() || VIRTUAL_SYS_DIRS.contains(&key) {
        return true;
    }
    let cache = readonly_zip_cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache
        .keys()
        .any(|vk| vk.len() > key.len() + 1 && vk.starts_with(key) && vk[key.len()] == b'/')
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

enum ZipMemberLookup {
    File {
        size_bytes: u64,
        data: Option<Arc<Vec<u8>>>,
    },
}

fn zip_lookup_in_bytes(zip: &[u8], member: &str, extract: bool) -> Option<ZipMemberLookup> {
    if zip.len() < 22 || member.ends_with('/') {
        return None;
    }
    let search_start = zip.len().saturating_sub(65_557);
    let mut eocd = None;
    let mut i = zip.len() - 22;
    loop {
        if read_u32_le(zip, i) == Some(0x0605_4b50) {
            eocd = Some(i);
            break;
        }
        if i == search_start {
            break;
        }
        i -= 1;
    }
    let eocd_off = eocd?;
    let total_entries = usize::from(read_u16_le(zip, eocd_off + 10)?);
    let cd_off = usize::try_from(read_u32_le(zip, eocd_off + 16)?).ok()?;
    let mut pos = cd_off;
    for _ in 0..total_entries {
        if read_u32_le(zip, pos) != Some(0x0201_4b50) {
            break;
        }
        let method = read_u16_le(zip, pos + 10)?;
        let comp_size = usize::try_from(read_u32_le(zip, pos + 20)?).ok()?;
        let uncomp_size = u64::from(read_u32_le(zip, pos + 24)?);
        let name_len = usize::from(read_u16_le(zip, pos + 28)?);
        let extra_len = usize::from(read_u16_le(zip, pos + 30)?);
        let comment_len = usize::from(read_u16_le(zip, pos + 32)?);
        let lfh_off = usize::try_from(read_u32_le(zip, pos + 42)?).ok()?;
        let name_bytes = zip.get(pos + 46..pos + 46 + name_len)?;
        let name_str = std::str::from_utf8(name_bytes).unwrap_or("");
        pos = pos + 46 + name_len + extra_len + comment_len;
        if name_str == member && !name_str.ends_with('/') {
            if !extract {
                return Some(ZipMemberLookup::File {
                    size_bytes: uncomp_size,
                    data: None,
                });
            }
            if read_u32_le(zip, lfh_off) != Some(0x0403_4b50) {
                return None;
            }
            let lfh_name_len = usize::from(read_u16_le(zip, lfh_off + 26)?);
            let lfh_extra_len = usize::from(read_u16_le(zip, lfh_off + 28)?);
            let data_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
            let comp_slice = zip.get(data_start..data_start.checked_add(comp_size)?)?;
            let decoded = match method {
                0 => comp_slice.to_vec(),
                8 => {
                    use std::io::Read;
                    let mut dec = flate2::read::DeflateDecoder::new(comp_slice);
                    let mut out = Vec::with_capacity(usize::try_from(uncomp_size).unwrap_or(0));
                    dec.read_to_end(&mut out).ok()?;
                    out
                }
                _ => return None,
            };
            let size_bytes = u64::try_from(decoded.len()).unwrap_or(uncomp_size);
            return Some(ZipMemberLookup::File {
                size_bytes,
                data: Some(Arc::new(decoded)),
            });
        }
    }
    None
}

fn split_rom_zip_member(key: &[u8]) -> Option<(&[u8], &str)> {
    let key_str = std::str::from_utf8(key).ok()?;
    let idx = key_str.find(".zip/")?;
    let zip_key = &key[..idx + 4];
    if !is_immutable_lib_zip(zip_key) {
        return None;
    }
    let member = &key_str[idx + 5..];
    if member.is_empty() || member.ends_with('/') {
        return None;
    }
    let lower = member.to_ascii_lowercase();
    if lower.ends_with(".py")
        || lower.ends_with(".pyc")
        || lower.ends_with(".pyo")
        || lower.ends_with(".so")
        || lower.ends_with(".wasm")
    {
        return None;
    }
    Some((zip_key, member))
}

fn lookup_rom_zip_member(
    readonly_zip_cache: &ReadonlyZipCache,
    member_cache: &mut HashMap<Vec<u8>, Arc<Vec<u8>>>,
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    key: &[u8],
    extract: bool,
) -> Option<ZipMemberLookup> {
    let (zip_key, member) = split_rom_zip_member(key)?;
    if let Some(arc) = member_cache.get(key) {
        return Some(ZipMemberLookup::File {
            size_bytes: u64::try_from(arc.len()).unwrap_or(0),
            data: if extract { Some(Arc::clone(arc)) } else { None },
        });
    }
    let zip_arc = {
        let cached = readonly_zip_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(zip_key)
            .cloned();
        if let Some(z) = cached {
            z
        } else {
            let bp = normalize_guest_byte_path(std::str::from_utf8(zip_key).ok()?).ok()?;
            let cancel = CancellationToken::default();
            let pfs = lock_unpoisoned(patchfs);
            let bytes = pfs.read_bytes(channel_id, &bp, &cancel).ok()?;
            let arc = Arc::new(bytes);
            readonly_zip_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(zip_key.to_vec(), Arc::clone(&arc));
            arc
        }
    };
    let res = zip_lookup_in_bytes(&zip_arc, member, extract)?;
    if let ZipMemberLookup::File {
        data: Some(ref arc),
        ..
    } = res
    {
        if member_cache.len() >= MAX_ZIP_MEMBER_CACHE {
            member_cache.clear();
        }
        member_cache.insert(key.to_vec(), Arc::clone(arc));
    }
    Some(res)
}

fn ensure_virtual_parent_dirs(
    pfs: &mut PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    bp: &BytePath,
    readonly_zip_cache: &ReadonlyZipCache,
    cancel: &CancellationToken,
) -> Result<(), i32> {
    let comps: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
    if comps.len() <= 1 {
        return Ok(());
    }
    let parent_bp =
        BytePath::from_components(comps[..comps.len() - 1].to_vec()).map_err(|_| ERR_EINVAL)?;
    match pfs.stat_path(channel_id, &parent_bp) {
        Ok(st) if st.kind == NodeKind::Directory => Ok(()),
        Ok(_) => Err(ERR_ENOTDIR),
        Err(err) if err.code() == PatchErrorCode::NotFound => {
            let pkey = encode_byte_path(&parent_bp);
            if is_virtual_dir(readonly_zip_cache, &pkey) {
                ensure_parent_dirs(pfs, channel_id, bp, cancel).map_err(map_patchfs_err)
            } else {
                Err(ERR_ENOENT)
            }
        }
        Err(err) => Err(map_patchfs_err(err)),
    }
}

fn ensure_parent_dirs(
    pfs: &mut PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    bp: &BytePath,
    cancel: &CancellationToken,
) -> Result<(), PatchError> {
    let comps: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
    if comps.len() <= 1 {
        return Ok(());
    }
    for i in 1..comps.len() {
        let prefix = comps[..i].to_vec();
        let Ok(dir_bp) = BytePath::from_components(prefix) else {
            continue;
        };
        match pfs.create_directory(
            channel_id,
            &dir_bp,
            change_meta("host-mkdir-parent"),
            cancel,
        ) {
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.code(),
                    PatchErrorCode::AlreadyExists | PatchErrorCode::NotEmpty
                ) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(crate) fn is_allowed_python_exe(exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    matches!(base, "python" | "python3" | "python3.15") || exe == "/lib/python3.15"
}

pub(crate) fn build_child_bootstrap_code(
    argv_json: &str,
    cwd: &str,
    env_json: &str,
    sys_path_json: &str,
) -> String {
    let argv_lit = serde_json::to_string(argv_json).unwrap_or_else(|_| "\"[]\"".to_owned());
    let cwd_lit = serde_json::to_string(cwd).unwrap_or_else(|_| "\"/work\"".to_owned());
    let env_lit = serde_json::to_string(env_json).unwrap_or_else(|_| "\"{}\"".to_owned());
    let path_lit = serde_json::to_string(sys_path_json).unwrap_or_else(|_| "\"[]\"".to_owned());
    format!(
        "def _parru_child_main():\n\
         \x20   import json, os, runpy, sys\n\
         \x20   _argv = json.loads({argv_lit})\n\
         \x20   _cwd = {cwd_lit}\n\
         \x20   _env = json.loads({env_lit})\n\
         \x20   _sp = json.loads({path_lit})\n\
         \x20   if _cwd and os.path.isdir(_cwd):\n\
         \x20       os.chdir(_cwd)\n\
         \x20   os.environ.clear()\n\
         \x20   for _k, _v in _env.items():\n\
         \x20       os.environ[str(_k)] = str(_v)\n\
         \x20   for _p in reversed(_sp):\n\
         \x20       if _p and _p not in sys.path:\n\
         \x20           sys.path.insert(0, _p)\n\
         \x20   _pp = os.environ.get('PYTHONPATH', '')\n\
         \x20   if _pp:\n\
         \x20       for _p in reversed(_pp.split(os.pathsep)):\n\
         \x20           if _p:\n\
         \x20               if _p in sys.path:\n\
         \x20                   sys.path.remove(_p)\n\
         \x20               sys.path.insert(0, _p)\n\
         \x20   _args = _argv[1:]\n\
         \x20   _idx = 0\n\
         \x20   while _idx < len(_args):\n\
         \x20       _a = _args[_idx]\n\
         \x20       if _a == '--':\n\
         \x20           _idx += 1\n\
         \x20           break\n\
         \x20       if _a in ('-u', '-B', '-E', '-s', '-S', '-O', '-OO', '-I'):\n\
         \x20           _idx += 1\n\
         \x20       elif _a in ('-X', '-W'):\n\
         \x20           _idx += 2\n\
         \x20       elif _a.startswith(('-X', '-W')):\n\
         \x20           _idx += 1\n\
         \x20       else:\n\
         \x20           break\n\
         \x20   _args = _args[_idx:]\n\
         \x20   _rc = 0\n\
         \x20   try:\n\
         \x20       if len(_args) >= 2 and _args[0] == '-m':\n\
         \x20           _mod = _args[1]\n\
         \x20           sys.argv = [_mod, *_args[2:]]\n\
         \x20           runpy.run_module(_mod, run_name='__main__', alter_sys=True)\n\
         \x20       elif len(_args) >= 2 and _args[0] == '-c':\n\
         \x20           sys.argv = ['-c', *_args[2:]]\n\
         \x20           exec(compile(_args[1], '<string>', 'exec'), {{'__name__': '__main__'}}) # nosec\n\
         \x20       elif _args:\n\
         \x20           _script = _args[0]\n\
         \x20           sys.argv = list(_args)\n\
         \x20           runpy.run_path(_script, run_name='__main__')\n\
         \x20   except SystemExit as _e:\n\
         \x20       if _e.code is None:\n\
         \x20           _rc = 0\n\
         \x20       elif isinstance(_e.code, int):\n\
         \x20           _rc = int(_e.code)\n\
         \x20       else:\n\
         \x20           sys.stderr.write(str(_e.code) + '\\n')\n\
         \x20           _rc = 1\n\
         \x20   except BaseException:\n\
         \x20       import traceback\n\
         \x20       traceback.print_exc(file=sys.stderr)\n\
         \x20       _rc = 1\n\
         \x20   return _rc\n\
         _parru_child_main()\n"
    )
}

/// Strictly non-POSIX host state backing a live freestanding CPython `3.15.3` guest.
pub struct CpythonHostState {
    pub(crate) wit_callbacks: Arc<Mutex<WitCallbackRegistry>>,
    pub(crate) http_broker: Arc<Mutex<HostHttpBroker>>,
    pub(crate) active_turn_seq: Arc<AtomicU64>,
    pub(crate) http_policy_epoch: Arc<AtomicU64>,
    pub(crate) soft_interrupt_requested: Arc<AtomicBool>,
    pub table: ResourceTable,
    pub clocks: WasiClocksCtx,
    pub random: WasiRandomCtx,
    boot_instant: Instant,
    rng_state: u64,
    patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    fs_acl: Arc<RwLock<PatchFsPathAcl>>,
    fs_acl_generation: Arc<AtomicU64>,
    seen_acl_generation: u64,
    host_functions: Arc<RwLock<HostFunctionRegistry>>,
    handles: BTreeMap<i64, OpenHandle>,
    next_handle: i64,
    redactor: Arc<Redactor>,
    extra_redactor: crate::net_http::SharedExtraRedactor,
    stdout_redaction_stream: RedactionStream,
    stderr_redaction_stream: RedactionStream,
    extra_redactor_streams: Option<(Arc<Redactor>, RedactionStream, RedactionStream)>,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    stdout_cut: bool,
    stderr_cut: bool,
    output_started: bool,
    output_policy_changed: bool,
    max_output_bytes: Arc<AtomicUsize>,
    output_truncated: bool,
    last_output_truncated: Arc<AtomicBool>,
    dir_cache: BTreeMap<Vec<u8>, Vec<(String, bool)>>,
    engine: Option<Engine>,
    pre: Option<Arc<SealedPre>>,
    turn_fuel: Arc<AtomicU64>,
    cancel_requested: Arc<AtomicBool>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
    timed_out: Arc<AtomicBool>,
    resource_limiter: SessionResourceLimiter,
    stdin_pipe: Option<Arc<ChildStdinPipe>>,
    children: BTreeMap<i64, ChildActorEntry>,
    next_child: i64,
    spawn_depth: u8,
    boot_only_prewarm: Arc<AtomicBool>,
    readonly_zip_cache: ReadonlyZipCache,
    zip_member_cache: HashMap<Vec<u8>, Arc<Vec<u8>>>,
    secret_overlay: crate::parrud_pqc::secrets_overlay::PatchFsRoSecretOverlay,
}

impl Drop for CpythonHostState {
    fn drop(&mut self) {
        // Explicit turn/close boundaries report errors. Drop has no caller left.
        if let Err(errno) = self.flush_all_dirty() {
            eprintln!("parru: PatchFS flush failed during guest teardown (errno {errno})");
        }
        for child in self.children.values_mut() {
            child.request_stop(9);
        }
    }
}

impl CpythonHostState {
    pub(crate) fn attach_http_broker(&mut self, broker: Arc<Mutex<HostHttpBroker>>) {
        self.http_policy_epoch = lock_unpoisoned(&broker).policy_epoch();
        self.http_broker = broker;
    }

    /// Attach a per-session RAM-only RO `/secrets/**` overlay (never persisted
    /// to `fjall`, DuckDB, CoW snapshots, or workspace exports).
    pub fn set_secret_overlay(
        &mut self,
        overlay: crate::parrud_pqc::secrets_overlay::PatchFsRoSecretOverlay,
    ) {
        self.secret_overlay = overlay;
    }

    pub fn new(
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        _channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Self {
        let mut seed_bytes = [0u8; 8];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut seed_bytes);
        }
        let seed = u64::from_le_bytes(seed_bytes) ^ unix_now_ns() ^ 0x9E37_79B9_7F4A_7C15;
        let limiter_state = Arc::new(SessionMemoryLimiterState::default_state());
        let extra_redactor = Arc::new(RwLock::new(None));
        let http = HostHttpBroker::new(
            crate::net_tls::NetworkTlsPolicy::disabled(),
            redactor.clone(),
            extra_redactor.clone(),
        )
        .expect("disabled HTTP policy needs no TLS configuration");
        let stdout_redaction_stream = RedactionStream::new(Arc::clone(&redactor));
        let stderr_redaction_stream = RedactionStream::new(Arc::clone(&redactor));
        Self {
            wit_callbacks: Arc::default(),
            http_policy_epoch: http.policy_epoch(),
            http_broker: Arc::new(Mutex::new(http)),
            active_turn_seq: Arc::default(),
            soft_interrupt_requested: Arc::default(),
            table: ResourceTable::new(),
            clocks: WasiClocksCtx::default(),
            random: WasiRandomCtx::default(),
            boot_instant: Instant::now(),
            rng_state: if seed == 0 {
                0xD1B5_4A32_D192_ED03
            } else {
                seed
            },
            patchfs,
            channel_id,
            fs_acl: Arc::new(RwLock::new(default_guest_fs_acl())),
            fs_acl_generation: Arc::new(AtomicU64::new(0)),
            seen_acl_generation: 0,
            host_functions: Arc::new(RwLock::new(HostFunctionRegistry::default())),
            handles: BTreeMap::new(),
            next_handle: 1,
            redactor,
            extra_redactor,
            stdout_redaction_stream,
            stderr_redaction_stream,
            extra_redactor_streams: None,
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            stdout_cut: false,
            stderr_cut: false,
            output_started: false,
            output_policy_changed: false,
            max_output_bytes: Arc::new(AtomicUsize::new(DEFAULT_MAX_OUTPUT_BYTES)),
            output_truncated: false,
            last_output_truncated: Arc::new(AtomicBool::new(false)),
            dir_cache: BTreeMap::new(),
            engine: None,
            pre: None,
            turn_fuel: Arc::new(AtomicU64::new(DEFAULT_CPYTHON_TURN_FUEL)),
            cancel_requested: Arc::new(AtomicBool::new(false)),
            turn_deadline: Arc::new(Mutex::new(None)),
            timed_out: Arc::new(AtomicBool::new(false)),
            resource_limiter: SessionResourceLimiter::new(
                limiter_state,
                DEFAULT_MAX_STORE_INSTANCES,
                DEFAULT_MAX_STORE_TABLES,
                DEFAULT_MAX_STORE_MEMORIES,
            ),
            stdin_pipe: None,
            children: BTreeMap::new(),
            next_child: 1,
            spawn_depth: 0,
            boot_only_prewarm: Arc::new(AtomicBool::new(false)),
            readonly_zip_cache: Arc::new(RwLock::new(HashMap::new())),
            zip_member_cache: HashMap::new(),
            secret_overlay: crate::parrud_pqc::secrets_overlay::PatchFsRoSecretOverlay::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn with_runtime(
        mut self,
        engine: Engine,
        pre: Arc<SealedPre>,
        turn_fuel: Arc<AtomicU64>,
        cancel_requested: Arc<AtomicBool>,
        turn_deadline: Arc<Mutex<Option<Instant>>>,
        timed_out: Arc<AtomicBool>,
        max_output_bytes: Arc<AtomicUsize>,
        last_output_truncated: Arc<AtomicBool>,
        memory_limiter: Arc<SessionMemoryLimiterState>,
        max_instances: usize,
        stdin_pipe: Option<Arc<ChildStdinPipe>>,
        spawn_depth: u8,
        readonly_zip_cache: ReadonlyZipCache,
        extra_redactor: crate::net_http::SharedExtraRedactor,
        fs_acl: Arc<RwLock<PatchFsPathAcl>>,
        fs_acl_generation: Arc<AtomicU64>,
        host_functions: Arc<RwLock<HostFunctionRegistry>>,
    ) -> Self {
        self.engine = Some(engine);
        self.pre = Some(pre);
        self.turn_fuel = turn_fuel;
        self.cancel_requested = cancel_requested;
        self.turn_deadline = turn_deadline;
        self.timed_out = timed_out;
        self.max_output_bytes = max_output_bytes;
        self.last_output_truncated = last_output_truncated;
        self.resource_limiter = SessionResourceLimiter::new(
            memory_limiter,
            max_instances,
            DEFAULT_MAX_STORE_TABLES,
            DEFAULT_MAX_STORE_MEMORIES,
        );
        self.stdin_pipe = stdin_pipe;
        self.spawn_depth = spawn_depth;
        self.readonly_zip_cache = readonly_zip_cache;
        self.extra_redactor = extra_redactor;
        self.seen_acl_generation = fs_acl_generation.load(Ordering::SeqCst);
        self.fs_acl = fs_acl;
        self.fs_acl_generation = fs_acl_generation;
        self.host_functions = host_functions;
        self
    }

    pub(crate) fn set_runtime_controls(
        &mut self,
        turn_fuel: Arc<AtomicU64>,
        cancel_requested: Arc<AtomicBool>,
        readonly_zip_cache: ReadonlyZipCache,
    ) {
        self.turn_fuel = turn_fuel;
        self.cancel_requested = cancel_requested;
        self.readonly_zip_cache = readonly_zip_cache;
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_isolation_controls(
        &mut self,
        turn_deadline: Arc<Mutex<Option<Instant>>>,
        timed_out: Arc<AtomicBool>,
        max_output_bytes: Arc<AtomicUsize>,
        last_output_truncated: Arc<AtomicBool>,
        memory_limiter: Arc<SessionMemoryLimiterState>,
        max_instances: usize,
    ) {
        self.turn_deadline = turn_deadline;
        self.timed_out = timed_out;
        self.max_output_bytes = max_output_bytes;
        self.last_output_truncated = last_output_truncated;
        self.resource_limiter = SessionResourceLimiter::new(
            memory_limiter,
            max_instances,
            DEFAULT_MAX_STORE_TABLES,
            DEFAULT_MAX_STORE_MEMORIES,
        );
    }

    pub(crate) fn set_capability_controls(
        &mut self,
        fs_acl: Arc<RwLock<PatchFsPathAcl>>,
        fs_acl_generation: Arc<AtomicU64>,
        host_functions: Arc<RwLock<HostFunctionRegistry>>,
    ) {
        self.seen_acl_generation = fs_acl_generation.load(Ordering::SeqCst);
        self.fs_acl = fs_acl;
        self.fs_acl_generation = fs_acl_generation;
        self.host_functions = host_functions;
        self.dir_cache.clear();
    }

    pub fn fs_acl(&self) -> PatchFsPathAcl {
        self.fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn set_fs_acl(&mut self, acl: PatchFsPathAcl) {
        *self
            .fs_acl
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acl;
        let generation = self
            .fs_acl_generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        self.seen_acl_generation = generation;
        self.dir_cache.clear();
    }

    pub(crate) fn fs_acl_arc(&self) -> Arc<RwLock<PatchFsPathAcl>> {
        Arc::clone(&self.fs_acl)
    }

    pub(crate) fn fs_acl_generation_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.fs_acl_generation)
    }

    pub(crate) fn host_functions_arc(&self) -> Arc<RwLock<HostFunctionRegistry>> {
        Arc::clone(&self.host_functions)
    }

    pub fn clear_dir_cache(&mut self) {
        self.dir_cache.clear();
    }

    fn sync_dir_cache_for_acl(&mut self) {
        let generation = self.fs_acl_generation.load(Ordering::SeqCst);
        if generation != self.seen_acl_generation {
            self.dir_cache.clear();
            self.seen_acl_generation = generation;
        }
    }

    fn enforce_acl_read(&self, bp: &BytePath) -> Result<(), i32> {
        let acl = self
            .fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        acl.enforce_read(bp).map_err(map_patchfs_err)
    }

    fn enforce_acl_write(&self, bp: &BytePath) -> Result<(), i32> {
        let acl = self
            .fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        acl.enforce_write(bp).map_err(map_patchfs_err)
    }

    fn enforce_acl_move(&self, from: &BytePath, to: &BytePath) -> Result<(), i32> {
        let acl = self
            .fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        acl.enforce_move(from, to).map_err(map_patchfs_err)
    }

    pub(crate) fn resource_limiter_mut(&mut self) -> &mut SessionResourceLimiter {
        &mut self.resource_limiter
    }

    pub(crate) fn memory_limiter_state(&self) -> Arc<SessionMemoryLimiterState> {
        Arc::clone(self.resource_limiter.shared())
    }

    pub(crate) fn maybe_promote_scientific_memory_limit(&self) -> usize {
        self.resource_limiter
            .shared()
            .maybe_promote_scientific_memory_limit()
    }

    pub(crate) fn set_channel_id(&mut self, channel_id: ChannelId) -> Result<(), String> {
        self.sync_workspace()?;
        self.dir_cache.clear();
        self.channel_id = channel_id;
        Ok(())
    }

    pub(crate) fn set_extra_redactor(
        &mut self,
        extra_redactor: crate::net_http::SharedExtraRedactor,
    ) {
        self.extra_redactor = extra_redactor;
    }

    pub(crate) fn set_child_context(
        &mut self,
        stdin_pipe: Option<Arc<ChildStdinPipe>>,
        spawn_depth: u8,
    ) {
        self.stdin_pipe = stdin_pipe;
        self.spawn_depth = spawn_depth;
    }

    pub(crate) fn spawn_depth(&self) -> u8 {
        self.spawn_depth
    }

    pub(crate) fn turn_fuel_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.turn_fuel)
    }

    pub(crate) fn cancel_requested_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_requested)
    }

    pub(crate) fn turn_deadline_arc(&self) -> Arc<Mutex<Option<Instant>>> {
        Arc::clone(&self.turn_deadline)
    }

    pub(crate) fn timed_out_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.timed_out)
    }

    pub(crate) fn max_output_bytes_arc(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.max_output_bytes)
    }

    pub(crate) fn max_instances(&self) -> usize {
        self.resource_limiter.instances()
    }

    pub(crate) fn spawn_child_actor(
        &mut self,
        name: &'static str,
        stack_size: usize,
        mutates_fs: bool,
        engine: Option<Engine>,
        run: impl FnOnce(Arc<ChildStdinPipe>, Arc<AtomicBool>) -> ChildWaitResult + Send + 'static,
    ) -> i64 {
        if self.spawn_depth >= MAX_CHILD_SPAWN_DEPTH || self.is_cancelled() {
            return i64::from(ERR_EPERM);
        }
        let handle = self.next_child;
        let Some(next) = handle.checked_add(1) else {
            return i64::from(ERR_EIO);
        };
        let stdin = Arc::new(ChildStdinPipe::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let child_stdin = stdin.clone();
        let child_cancel = cancel.clone();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(stack_size)
            .spawn(move || {
                // Deliver after the closure releases its store and any nested
                // children. A panic disconnects the channel and wakes waiters.
                let result = run(child_stdin, child_cancel);
                let _ = sender.send(result);
            })
            .is_err()
        {
            return i64::from(ERR_EIO);
        }
        self.next_child = next;
        self.children.insert(
            handle,
            ChildActorEntry {
                stdin,
                cancel,
                engine,
                stop: None,
                mutates_fs,
                receiver,
                completed: None,
            },
        );
        handle
    }

    pub(crate) fn cancel_child(&mut self, handle: i64, signal: i32) -> i32 {
        let Some(entry) = self.children.get_mut(&handle) else {
            return ERR_EBADF;
        };
        if !matches!(signal, 9 | 15) {
            return ERR_EINVAL;
        }
        entry.request_stop(signal);
        0
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel_requested.load(Ordering::SeqCst)
            || is_turn_deadline_expired(&self.turn_deadline, &self.timed_out)
    }

    /// Wake for guest delivery without disarming the hard deadline.
    fn should_wake_sleep(&self) -> bool {
        self.is_cancelled() || self.soft_interrupt_requested.load(Ordering::Acquire)
    }

    /// Guest-visible interrupt check (`l4.check-interrupt`): returns `true` for normal
    /// cancellation/timeout OR during one-shot cold CPython interpreter pre-warming so
    /// `ensure_python_initialized()` finishes and returns before incrementing `g_cells_executed`.
    pub(crate) fn check_guest_interrupt(&self) -> bool {
        self.is_cancelled() || self.boot_only_prewarm.load(Ordering::SeqCst)
    }

    pub(crate) fn set_boot_only_prewarm(&self, flag: bool) {
        self.boot_only_prewarm.store(flag, Ordering::SeqCst);
    }

    pub(crate) fn is_boot_only_prewarm(&self) -> bool {
        self.boot_only_prewarm.load(Ordering::SeqCst)
    }

    pub(crate) fn set_cancelled(&self, flag: bool) {
        if !flag && self.boot_only_prewarm.swap(false, Ordering::SeqCst) {
            // CPython acknowledged its private prewarm. A racing host
            // cancellation belongs to the real turn and must remain pending.
            return;
        }
        self.cancel_requested.store(flag, Ordering::SeqCst);
    }

    pub(crate) fn next_random_u64(&mut self) -> u64 {
        // SplitMix64 seeded from OS /dev/urandom for guest hash-seed-xor.
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn monotonic_now_ns(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn complete_utf8_prefix(bytes: &[u8]) -> &[u8] {
        match std::str::from_utf8(bytes) {
            Err(e) if e.error_len().is_none() => &bytes[..e.valid_up_to()],
            _ => bytes,
        }
    }

    fn append_redacted_output(&mut self, is_stderr: bool, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let cap = self.max_output_bytes.load(Ordering::SeqCst);
        let used = self.stdout_buf.len().saturating_add(self.stderr_buf.len());
        if used >= cap {
            self.output_truncated = true;
            if is_stderr {
                self.stderr_cut = true;
            } else {
                self.stdout_cut = true;
            }
            return;
        }
        let remaining = cap - used;
        let take = chunk.len().min(remaining);
        if take < chunk.len() {
            self.output_truncated = true;
            if is_stderr {
                self.stderr_cut = true;
            } else {
                self.stdout_cut = true;
            }
        }
        if is_stderr {
            self.stderr_buf.extend_from_slice(&chunk[..take]);
        } else {
            self.stdout_buf.extend_from_slice(&chunk[..take]);
        }
    }

    fn sync_extra_redactor_streams(&mut self, extra: Option<Arc<Redactor>>) {
        match (&self.extra_redactor_streams, &extra) {
            (Some((cached, _, _)), Some(current)) if Arc::ptr_eq(cached, current) => return,
            (None, None) => return,
            _ => {}
        }
        if self.output_started {
            self.output_policy_changed = true;
        }
        if let Some((_, mut old_out, mut old_err)) = self.extra_redactor_streams.take() {
            let mut out_tail = Vec::new();
            let mut err_tail = Vec::new();
            old_out.end_region(&mut out_tail);
            old_err.end_region(&mut err_tail);
            self.append_redacted_output(false, &out_tail);
            self.append_redacted_output(true, &err_tail);
        }
        if let Some(current) = extra {
            let out_stream = RedactionStream::new(Arc::clone(&current));
            let err_stream = RedactionStream::new(Arc::clone(&current));
            self.extra_redactor_streams = Some((current, out_stream, err_stream));
        }
    }

    fn write_redacted_stream_chunk(&mut self, is_stderr: bool, data: &[u8]) {
        let mut primary_out = Vec::with_capacity(data.len());
        if is_stderr {
            self.stderr_redaction_stream
                .write_chunk(data, &mut primary_out);
        } else {
            self.stdout_redaction_stream
                .write_chunk(data, &mut primary_out);
        }
        let extra = self
            .extra_redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.sync_extra_redactor_streams(extra);
        self.output_started = true;
        let final_bytes =
            if let Some((_, out_stream, err_stream)) = self.extra_redactor_streams.as_mut() {
                let mut secondary_out = Vec::with_capacity(primary_out.len());
                if is_stderr {
                    err_stream.write_chunk(&primary_out, &mut secondary_out);
                } else {
                    out_stream.write_chunk(&primary_out, &mut secondary_out);
                }
                secondary_out
            } else {
                primary_out
            };
        self.append_redacted_output(is_stderr, &final_bytes);
    }

    pub(crate) fn reset_turn_output_state(&mut self) {
        let mut discard = Vec::new();
        self.stdout_redaction_stream.end_region(&mut discard);
        self.stderr_redaction_stream.end_region(&mut discard);
        if let Some((_, out_stream, err_stream)) = self.extra_redactor_streams.as_mut() {
            out_stream.end_region(&mut discard);
            err_stream.end_region(&mut discard);
        }
        self.stdout_buf.clear();
        self.stderr_buf.clear();
        self.stdout_cut = false;
        self.stderr_cut = false;
        self.output_started = false;
        self.output_policy_changed = false;
        self.output_truncated = false;
    }

    pub(crate) fn drain_redacted_with_truncated(&mut self) -> (String, String, bool) {
        let mut out_primary_tail = Vec::new();
        let mut err_primary_tail = Vec::new();
        self.stdout_redaction_stream
            .end_region(&mut out_primary_tail);
        self.stderr_redaction_stream
            .end_region(&mut err_primary_tail);

        let extra = self
            .extra_redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.sync_extra_redactor_streams(extra.clone());

        let (out_final_tail, err_final_tail) =
            if let Some((_, out_stream, err_stream)) = self.extra_redactor_streams.as_mut() {
                let mut out_tail = Vec::new();
                let mut err_tail = Vec::new();
                out_stream.write_chunk(&out_primary_tail, &mut out_tail);
                out_stream.end_region(&mut out_tail);
                err_stream.write_chunk(&err_primary_tail, &mut err_tail);
                err_stream.end_region(&mut err_tail);
                (out_tail, err_tail)
            } else {
                (out_primary_tail, err_primary_tail)
            };

        self.append_redacted_output(false, &out_final_tail);
        self.append_redacted_output(true, &err_final_tail);

        let out_raw = std::mem::take(&mut self.stdout_buf);
        let err_raw = std::mem::take(&mut self.stderr_buf);
        let stdout_cut = std::mem::replace(&mut self.stdout_cut, false);
        let stderr_cut = std::mem::replace(&mut self.stderr_cut, false);
        self.output_started = false;
        let policy_changed = std::mem::replace(&mut self.output_policy_changed, false);
        let mut truncated = std::mem::replace(&mut self.output_truncated, false);

        if policy_changed && (truncated || stdout_cut || stderr_cut) {
            // Fail closed if extra_redactor changed mid-turn after bytes were already
            // discarded by truncation and cannot be safely replayed across the boundary (F11).
            // When untruncated, 100% of prior bytes remain in out_raw/err_raw and are
            // completely scrubbed by the defense-in-depth redact_utf8_with_extra pass below.
            self.last_output_truncated.store(true, Ordering::SeqCst);
            return (String::new(), String::new(), true);
        }

        let out_prefix = if stdout_cut {
            Self::complete_utf8_prefix(&out_raw)
        } else {
            &out_raw
        };
        let err_prefix = if stderr_cut {
            Self::complete_utf8_prefix(&err_raw)
        } else {
            &err_raw
        };

        let out_redacted = redact_utf8_with_extra(&self.redactor, extra.as_deref(), out_prefix);
        let err_redacted = redact_utf8_with_extra(&self.redactor, extra.as_deref(), err_prefix);
        let cap = self.max_output_bytes.load(Ordering::SeqCst);
        let (out_slice, out_trunc) = cap_bytes_to_limit(out_redacted.as_bytes(), cap);
        truncated |= out_trunc;
        let out = String::from_utf8_lossy(out_slice).into_owned();
        let remaining_for_err = cap.saturating_sub(out.len());
        let (err_slice, err_trunc) = cap_bytes_to_limit(err_redacted.as_bytes(), remaining_for_err);
        truncated |= err_trunc;
        let err = String::from_utf8_lossy(err_slice).into_owned();

        self.last_output_truncated
            .store(truncated, Ordering::SeqCst);
        (out, err, truncated)
    }

    pub(crate) fn drain_redacted(&mut self) -> (String, String) {
        let (out, err, _truncated) = self.drain_redacted_with_truncated();
        (out, err)
    }

    fn is_readonly_rom_path(&self, key: &[u8]) -> bool {
        if crate::parrud_pqc::secrets_overlay::PatchFsRoSecretOverlay::is_protected_key(key) {
            return true;
        }
        if is_immutable_lib_zip(key) {
            return true;
        }
        if key.starts_with(b"lib/") && key.windows(5).any(|w| w == b".zip/") {
            return true;
        }
        let cache = self
            .readonly_zip_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.contains_key(key) {
            return true;
        }
        cache.keys().any(|rom_key| {
            key.len() > rom_key.len()
                && key.starts_with(rom_key.as_slice())
                && key[rom_key.len()] == b'/'
        })
    }

    fn is_parent_of_readonly_rom(&self, key: &[u8]) -> bool {
        if key == b"lib" || key == b"lib/site-packages" || key == b"secrets" {
            return true;
        }
        let cache = self
            .readonly_zip_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.keys().any(|rom_key| {
            rom_key.len() > key.len()
                && rom_key.starts_with(key)
                && (key.is_empty() || rom_key[key.len()] == b'/')
        })
    }

    fn is_channel_read_only(&self) -> bool {
        let pfs = lock_unpoisoned(&self.patchfs);
        pfs.get_channel(self.channel_id)
            .is_ok_and(|info| info.access == OsAccessMode::ReadOnly)
    }

    /// A dirty guest file is committed by one whole-file upsert. Check both
    /// limits before allocating or modifying it, even when the edit just fills
    /// a sparse gap. A rejected first edit must not dirty the loaded snapshot.
    fn edit_file(
        &mut self,
        handle: i64,
        devnull_len: usize,
        edit: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), i32>,
    ) -> Result<i64, i32> {
        let entry = self.handles.get(&handle).ok_or(ERR_EBADF)?;
        let writable = entry.flags & (FS_WRONLY | FS_RDWR) != 0;
        if entry.is_devnull {
            return if writable {
                i64::try_from(devnull_len).map_err(|_| ERR_ENOSPC)
            } else {
                Err(ERR_EBADF)
            };
        }
        self.enforce_acl_write(&entry.path)?;
        let key = encode_byte_path(&entry.path);
        if entry.readonly_buf.is_some()
            || entry.secret_key.is_some()
            || self.is_readonly_rom_path(&key)
        {
            return Err(ERR_EROFS);
        }
        let limit = {
            let engine = lock_unpoisoned(&self.patchfs);
            let channel = engine
                .get_channel(self.channel_id)
                .map_err(map_patchfs_err)?;
            if channel.access == OsAccessMode::ReadOnly {
                return Err(ERR_EROFS);
            }
            let quota = engine.quota();
            quota
                .max_write_bytes_per_operation
                .min(usize::try_from(quota.max_logical_file_size).unwrap_or(usize::MAX))
        };
        if !writable {
            return Err(ERR_EBADF);
        }
        let mut loaded = if entry.unlinked.is_none() && entry.dirty_buf.is_none() {
            let path = entry.path.clone();
            self.flush_path(&key)?;
            let engine = lock_unpoisoned(&self.patchfs);
            Some(
                engine
                    .read_bytes(self.channel_id, &path, &CancellationToken::default())
                    .map_err(map_patchfs_err)?,
            )
        } else {
            None
        };
        let entry = self.handles.get_mut(&handle).ok_or(ERR_EBADF)?;
        let buf = entry
            .unlinked
            .as_mut()
            .or(entry.dirty_buf.as_mut())
            .or(loaded.as_mut())
            .ok_or(ERR_EIO)?;
        edit(buf, limit)?;
        let size = i64::try_from(buf.len()).map_err(|_| ERR_ENOSPC)?;
        if loaded.is_some() {
            entry.dirty_buf = loaded;
        }
        Ok(size)
    }

    fn flush_handle(&mut self, handle: i64) -> Result<(), i32> {
        let Some((path, buf)) = self.handles.get_mut(&handle).and_then(|h| {
            if h.is_devnull || h.unlinked.is_some() {
                None
            } else {
                h.dirty_buf.take().map(|b| (h.path.clone(), b))
            }
        }) else {
            return Ok(());
        };
        if let Err(code) = self.enforce_acl_write(&path) {
            if let Some(h) = self.handles.get_mut(&handle) {
                h.dirty_buf = Some(buf);
            }
            return Err(code);
        }
        let cancel = CancellationToken::default();
        let mut pfs = lock_unpoisoned(&self.patchfs);
        if let Err(err) = pfs.upsert_path(
            self.channel_id,
            &path,
            &buf,
            change_meta("cpython-flush"),
            &cancel,
        ) {
            drop(pfs);
            if let Some(h) = self.handles.get_mut(&handle) {
                h.dirty_buf = Some(buf);
            }
            return Err(map_patchfs_err(err));
        }
        Ok(())
    }

    fn flush_path(&mut self, target_key: &[u8]) -> Result<(), i32> {
        let ids: Vec<i64> = self
            .handles
            .iter()
            .filter_map(|(id, h)| {
                if !h.is_devnull
                    && h.unlinked.is_none()
                    && h.dirty_buf.is_some()
                    && encode_byte_path(&h.path) == target_key
                {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        for id in ids {
            self.flush_handle(id)?;
        }
        Ok(())
    }

    pub(crate) fn sync_workspace(&mut self) -> Result<(), String> {
        self.flush_all_dirty()
            .map_err(|errno| format!("PatchFS flush failed (errno {errno})"))
    }

    pub(crate) fn flush_all_dirty(&mut self) -> Result<(), i32> {
        let ids: Vec<i64> = self
            .handles
            .iter()
            .filter_map(|(id, h)| {
                if !h.is_devnull && h.unlinked.is_none() && h.dirty_buf.is_some() {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        let mut result = Ok(());
        for id in ids {
            // Try all dirty handles while preserving the first error and the
            // failed handles' buffers for retry on the original channel.
            result = result.and(self.flush_handle(id));
        }
        result
    }
}

fn execute_patchfs_cli_with_acl(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: &PatchFsPathAcl,
    argv: &[String],
    cwd: &str,
    stdin: &[u8],
) -> crate::patchfs_cli::CliExecOutput {
    crate::patchfs_cli::execute_patchfs_cli_with_acl(
        patchfs,
        channel_id,
        Some(acl),
        argv,
        cwd,
        stdin,
    )
}

/// The Store may own the sealed state directly or embed it in DynHostState.
pub(crate) struct CpythonHostData;
impl HasData for CpythonHostData {
    type Data<'a> = &'a mut CpythonHostState;
}

impl WasiClocksView for crate::dylink_guest::DynHostState {
    fn clocks(&mut self) -> WasiClocksCtxView<'_> {
        self.host.clocks()
    }
}

impl WasiRandomView for crate::dylink_guest::DynHostState {
    fn random(&mut self) -> &mut WasiRandomCtx {
        self.host.random()
    }
}

pub(crate) fn add_kernel_shared_imports_to_linker<T>(
    linker: &mut Linker<T>,
    get_host: fn(&mut T) -> &mut CpythonHostState,
) -> W<()>
where
    T: Send + 'static + WasiClocksView + WasiRandomView + KernelChildHost,
{
    crate::component::add_wasi_p3_to_linker(linker)?;
    channel::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    io::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    http::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    grpc::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    callbacks::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    loader::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    vault::add_to_linker::<T, CpythonHostData>(linker, get_host)?;
    Ok(())
}

/// Captured before suspending a host call. An old worker must stay cancelled
/// even when the next turn clears the session's interrupt flags.
#[derive(Clone)]
struct WitTurn {
    id: u64,
    sequence: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    timeout: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl WitTurn {
    fn capture(host: &CpythonHostState) -> Self {
        Self {
            id: host.active_turn_seq.load(Ordering::Acquire),
            sequence: host.active_turn_seq.clone(),
            cancel: host.cancel_requested.clone(),
            timeout: host.timed_out.clone(),
            deadline: *lock_unpoisoned(&host.turn_deadline),
        }
    }

    fn expired(&self) -> bool {
        self.timeout.load(Ordering::Acquire) || self.deadline.is_some_and(|t| Instant::now() >= t)
    }

    fn cancelled(&self) -> bool {
        self.id != self.sequence.load(Ordering::Acquire)
            || self.cancel.load(Ordering::Acquire)
            || self.expired()
    }

    // Epoch interruption only runs while executing Wasm. Wake the driver even
    // if it is suspended on a host future that never produces a value.
    async fn interrupted(&self) {
        while !self.cancelled() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

struct CallbackCall {
    registry: Arc<Mutex<WitCallbackRegistry>>,
    turn: WitTurn,
    redactor: Arc<Redactor>,
    extra: crate::net_http::SharedExtraRedactor,
}

impl Drop for CallbackCall {
    fn drop(&mut self) {
        lock_unpoisoned(&self.registry).in_flight -= 1;
    }
}

impl CallbackCall {
    fn new(host: &CpythonHostState) -> Self {
        lock_unpoisoned(&host.wit_callbacks).in_flight += 1;
        Self {
            registry: host.wit_callbacks.clone(),
            turn: WitTurn::capture(host),
            redactor: host.redactor.clone(),
            extra: host.extra_redactor.clone(),
        }
    }

    fn handler_error(&self, err: &str) -> callbacks::CallbackError {
        callback_token(err, |message| {
            let extra = self
                .extra
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            redact_utf8_with_extra(&self.redactor, extra.as_deref(), message.as_bytes())
        })
    }

    async fn invoke(
        self,
        object: Option<u32>,
        name: String,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, callbacks::CallbackError> {
        let cancelled = || callbacks::CallbackError {
            code: callbacks::CallbackCode::Cancelled,
            message: "turn cancelled".into(),
        };
        if self.turn.cancelled() {
            return Err(cancelled());
        }
        let stream_object = object.filter(|_| {
            lock_unpoisoned(&self.registry)
                .stream_handler(object, &name)
                .is_some()
        });
        if let Some(id) = stream_object {
            validate_callback_frame(&request)?;
            let mut key = vec![0; 32];
            crate::net_http::fill_os_random(&mut key)
                .map_err(|_| callback_busy("stream ticket unavailable"))?;
            let ticket = encode_wit_value(&WitValue::Bytes(key), &WitCodecLimits::live_callback())
                .map_err(|_| callback_busy("stream ticket unavailable"))?;
            return lock_unpoisoned(&self.registry).reserve_stream(id, name, request, ticket);
        }
        let handler = lock_unpoisoned(&self.registry).resolve(object, &name)?;
        validate_callback_frame(&request)?;
        let reply = tokio::select! {
            result = handler(name.clone(), request) => result,
            () = self.turn.interrupted() => return Err(cancelled()),
        };
        if self.turn.cancelled() {
            return Err(cancelled());
        }
        let current = lock_unpoisoned(&self.registry).resolve(object, &name)?;
        if !Arc::ptr_eq(&current, &handler) {
            return Err(callback_denied());
        }
        let reply = reply.map_err(|err| self.handler_error(&err))?;
        validate_callback_frame(&reply)?;
        Ok(reply)
    }
}

type CallbackStatus = Result<(), callbacks::CallbackError>;

fn stream_cancelled() -> callbacks::CallbackError {
    callbacks::CallbackError {
        code: callbacks::CallbackCode::Cancelled,
        message: "callback stream cancelled".into(),
    }
}

// A guest may retain the reader in a global without ever polling it again.
// The turn guard must still be able to drop the foreign callback, its queue
// and the completion sender. A weak registration never extends their life.
type CallbackStreamSlot = Mutex<Option<CallbackStreamState>>;

struct CallbackStreamProducer<T> {
    get_host: fn(&mut T) -> &mut CpythonHostState,
    slot: Arc<CallbackStreamSlot>,
}

struct CallbackStreamState {
    object: Option<u32>,
    name: String,
    handler: WitStreamCallbackHandler,
    turn: WitTurn,
    interrupt: Pin<Box<dyn Future<Output = ()> + Send>>,
    job: Option<WitStreamCallbackFuture>,
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    error: Option<String>,
    done: Option<oneshot::Sender<CallbackStatus>>,
}

impl CallbackStreamState {
    fn end(&mut self, status: CallbackStatus) -> Poll<W<StreamResult>> {
        self.rx.close();
        self.job = None;
        if let Some(tx) = self.done.take() {
            let _ = tx.send(status);
        }
        Poll::Ready(Ok(StreamResult::Dropped))
    }

    fn check(&self, call: &CallbackCall) -> CallbackStatus {
        if self.turn.cancelled() {
            return Err(stream_cancelled());
        }
        if !lock_unpoisoned(&call.registry)
            .stream_handler(self.object, &self.name)
            .is_some_and(|h| Arc::ptr_eq(h, &self.handler))
        {
            return Err(callback_denied());
        }
        Ok(())
    }
}

impl<T: Send + 'static> StreamProducer<T> for CallbackStreamProducer<T> {
    type Item = Vec<u8>;
    type Buffer = Option<Vec<u8>>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, T>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<W<StreamResult>> {
        let producer = self.get_mut();
        let mut slot = lock_unpoisoned(&producer.slot);
        let Some(s) = slot.as_mut() else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        let Some(done) = s.done.as_mut() else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        if finish {
            let _ = s.end(Err(stream_cancelled()));
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        if done.poll_closed(cx).is_ready() || s.interrupt.as_mut().poll(cx).is_ready() {
            return s.end(Err(stream_cancelled()));
        }
        // Restrict re-entry while running user code, never between guest reads.
        let call = CallbackCall::new((producer.get_host)(store.data_mut()));
        if let Err(e) = s.check(&call) {
            return s.end(Err(e));
        }
        if let Some(job) = &mut s.job
            && let Poll::Ready(result) = job.as_mut().poll(cx)
        {
            s.job = None;
            s.error = result.err();
            s.rx.close();
        }
        if let Err(e) = s.check(&call) {
            return s.end(Err(e));
        }
        match s.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Err(e) = validate_callback_frame(&frame) {
                    return s.end(Err(e));
                }
                dst.set_buffer(Some(frame));
                if s.job.is_some() || !s.rx.is_empty() {
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
            }
            Poll::Ready(Some(Err(e))) => return s.end(Err(call.handler_error(&e))),
            Poll::Ready(None) if s.job.is_none() => {}
            _ => return Poll::Pending,
        }
        // A final item and EOF may share a read. Publish the completion only
        // after draining any frames queued before the handler returned.
        let status = s
            .error
            .take()
            .map_or(Ok(()), |e| Err(call.handler_error(&e)));
        s.end(status)
    }
}

impl callbacks::Host for CpythonHostState {
    fn acquire(
        &mut self,
        name: String,
    ) -> W<Result<Resource<callbacks::HostObject>, callbacks::CallbackError>> {
        Ok(lock_unpoisoned(&self.wit_callbacks)
            .acquire(&name)
            .map(Resource::new_own))
    }
}

impl callbacks::HostHostObject for CpythonHostState {
    fn drop(&mut self, object: Resource<callbacks::HostObject>) -> W<()> {
        let mut registry = lock_unpoisoned(&self.wit_callbacks);
        registry.handles.remove(&object.rep());
        registry.tickets.retain(|_, t| t.object != object.rep());
        Ok(())
    }
}

impl<T: Send + 'static> callbacks::HostHostObjectWithStore<T> for CpythonHostData {
    async fn call_method(
        accessor: &Accessor<T, Self>,
        object: Resource<callbacks::HostObject>,
        method: String,
        request: Vec<u8>,
    ) -> W<Result<Vec<u8>, callbacks::CallbackError>> {
        let call = accessor.with(|mut a| CallbackCall::new(a.get()));
        Ok(call.invoke(Some(object.rep()), method, request).await)
    }
}

impl<T: Send + 'static> callbacks::HostWithStore<T> for CpythonHostData {
    async fn invoke(
        accessor: &Accessor<T, Self>,
        name: String,
        request: Vec<u8>,
    ) -> W<Result<Vec<u8>, callbacks::CallbackError>> {
        let call = accessor.with(|mut a| CallbackCall::new(a.get()));
        Ok(call.invoke(None, name, request).await)
    }

    async fn invoke_stream(
        accessor: &Accessor<T, Self>,
        name: String,
        request: Vec<u8>,
    ) -> W<Result<callbacks::CallbackStream, callbacks::CallbackError>> {
        let call = accessor.with(|mut a| CallbackCall::new(a.get()));
        if call.turn.cancelled() {
            return Ok(Err(stream_cancelled()));
        }
        let Some(StreamInvocation {
            object,
            name,
            request,
            handler,
        }) = lock_unpoisoned(&call.registry).take_stream(name, request)
        else {
            return Ok(Err(callback_denied()));
        };
        if let Err(error) = validate_callback_frame(&request) {
            return Ok(Err(error));
        }
        let (tx, rx) = mpsc::channel(16);
        let (done, completion) = oneshot::channel::<CallbackStatus>();
        let turn = call.turn.clone();
        let state = CallbackStreamState {
            object,
            name: name.clone(),
            handler: handler.clone(),
            turn: turn.clone(),
            interrupt: Box::pin(async move { turn.interrupted().await }),
            job: Some(Box::pin(async move { handler(name, request, tx).await })),
            rx,
            error: None,
            done: Some(done),
        };
        let slot = Arc::new(Mutex::new(Some(state)));
        {
            let mut registry = lock_unpoisoned(&call.registry);
            registry.turn_streams.retain(|s| s.strong_count() != 0);
            if registry.tickets.len() + registry.turn_streams.len()
                >= registry.limits.max_callback_streams
            {
                return Ok(Err(callback_busy("callback stream limit reached")));
            }
            registry.turn_streams.push(Arc::downgrade(&slot));
        }
        let producer = CallbackStreamProducer {
            get_host: accessor.getter(),
            slot,
        };
        accessor.with(|mut access| {
            let mut items = StreamReader::new(access.as_context_mut(), producer)?;
            let result = async move {
                Ok::<_, wasmtime::Error>(
                    completion.await.unwrap_or_else(|_| Err(stream_cancelled())),
                )
            };
            match FutureReader::new(access.as_context_mut(), result) {
                Ok(completion) => Ok(Ok(callbacks::CallbackStream { items, completion })),
                Err(error) => {
                    items.close(access.as_context_mut())?;
                    Err(error)
                }
            }
        })
    }
}

fn net_error(code: http::NetErrorCode, message: &str) -> http::NetError {
    http::NetError {
        code,
        message: message.into(),
    }
}

fn map_terminal_error(error: HttpStreamTerminalError) -> http::NetError {
    use HttpStreamTerminalCode::*;
    use http::NetErrorCode as Code;
    let code = match error.code {
        PolicyDenied => Code::PolicyDenied,
        HostNotAllowed => Code::HostNotAllowed,
        InvalidInput => Code::InvalidInput,
        TlsHandshakeFailed => Code::TlsHandshakeFailed,
        Timeout => Code::Timeout,
        IoError => Code::IoError,
        ResponseTooLarge => Code::ResponseTooLarge,
        RedirectDenied => Code::RedirectDenied,
    };
    http::NetError {
        code,
        message: error.message,
    }
}

fn map_ipc_open_error(error: IpcError) -> http::NetError {
    use IpcErrorCode::*;
    use http::NetErrorCode as Code;
    // Transport diagnostics can contain host paths or request details.
    match error.code {
        AccessDenied | PolicyDenied => net_error(Code::PolicyDenied, "HTTP policy denied request"),
        InvalidInput | Unsupported => net_error(Code::InvalidInput, "invalid HTTP request"),
        BudgetExceeded => net_error(Code::Timeout, "HTTP time budget exceeded"),
        QuotaExceeded | OutOfMemory => net_error(Code::ResponseTooLarge, "HTTP limit exceeded"),
        StaleHandle | Cancelled => net_error(Code::IoError, "HTTP stream cancelled"),
        AlreadyExists | Conflict | IsDirectory | NotDirectory | NotEmpty | NotFound | ReadOnly
        | Internal => net_error(Code::IoError, "HTTP transport failed"),
    }
}

fn http_request(req: http::Request) -> Result<HttpStreamOpenRequest, http::NetError> {
    use http::{Method::*, NetErrorCode::InvalidInput};
    let method = match req.method {
        Get => "GET",
        Head => "HEAD",
        Post => "POST",
        Put => "PUT",
        Patch => "PATCH",
        Delete => "DELETE",
        Options => "OPTIONS",
    };
    let headers = req
        .headers
        .into_iter()
        .map(|h| {
            crate::net_tls::validate_http_header_name(&h.name).map_err(map_ipc_open_error)?;
            if !h.value.is_ascii() || crate::net_tls::contains_invalid_header_value_byte(&h.value) {
                return Err(net_error(InvalidInput, "invalid HTTP header value"));
            }
            let value = String::from_utf8(h.value)
                .map_err(|_| net_error(InvalidInput, "invalid HTTP header encoding"))?;
            Ok((h.name, value))
        })
        .collect::<Result<_, _>>()?;
    if req
        .body
        .as_ref()
        .is_some_and(|b| b.len() > crate::net_tls::MAX_HTTP_REQUEST_BODY_BYTES)
    {
        return Err(net_error(InvalidInput, "HTTP request body too large"));
    }
    Ok(HttpStreamOpenRequest {
        method: method.into(),
        url: req.url,
        headers,
        body_b64: req
            .body
            .map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
        timeout_ms: req.timeout_ms,
        max_response_bytes: Some(req.max_response_bytes),
    })
}

fn http_headers(headers: Vec<(String, String)>) -> Vec<http::Header> {
    headers
        .into_iter()
        .map(|(name, value)| http::Header {
            name,
            value: value.into_bytes(),
        })
        .collect()
}

#[derive(Clone)]
struct HttpCall {
    broker: Arc<Mutex<HostHttpBroker>>,
    turn: WitTurn,
    policy: Arc<AtomicU64>,
    epoch: u64,
}

/// Native HTTP bodies and callback producers are scoped to one evaluation,
/// including prewarm. Drop foreign callbacks outside both registry locks.
pub(crate) struct StreamTurnGuard<'a> {
    pub(crate) broker: &'a Mutex<HostHttpBroker>,
    pub(crate) callbacks: &'a Mutex<WitCallbackRegistry>,
    pub(crate) turn: u64,
}

impl Drop for StreamTurnGuard<'_> {
    fn drop(&mut self) {
        lock_unpoisoned(self.broker).cancel_turn_streams(self.turn);
        let streams = {
            let mut registry = lock_unpoisoned(self.callbacks);
            registry.tickets.clear();
            std::mem::take(&mut registry.turn_streams)
        };
        for slot in streams.into_iter().filter_map(|s| s.upgrade()) {
            let state = lock_unpoisoned(&slot).take();
            drop(state);
        }
    }
}

struct CloseHttpStream<'a> {
    broker: &'a Mutex<HostHttpBroker>,
    handle: Option<i64>,
}

impl CloseHttpStream<'_> {
    fn disarm(&mut self) {
        self.handle = None;
    }
}

impl Drop for CloseHttpStream<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            lock_unpoisoned(self.broker).close_stream(handle);
        }
    }
}

impl HttpCall {
    fn new(host: &CpythonHostState) -> Self {
        Self {
            broker: host.http_broker.clone(),
            turn: WitTurn::capture(host),
            policy: host.http_policy_epoch.clone(),
            epoch: host.http_policy_epoch.load(Ordering::Acquire),
        }
    }

    fn check(&self) -> Result<(), http::NetError> {
        use http::NetErrorCode::*;
        if self.epoch != self.policy.load(Ordering::Acquire) {
            Err(net_error(PolicyDenied, "HTTP policy revoked"))
        } else if self.turn.expired() {
            Err(net_error(Timeout, "HTTP turn timed out"))
        } else if self.turn.cancelled() {
            Err(net_error(IoError, "HTTP turn cancelled"))
        } else {
            Ok(())
        }
    }

    fn open(&self, req: &HttpStreamOpenRequest) -> Result<HttpStreamOpenResponse, http::NetError> {
        self.check()?;
        HostHttpBroker::open_stream_for_turn_with_mutex(
            &self.broker,
            req,
            crate::net_http::HttpOpenTurn {
                id: self.turn.id,
                epoch: Some(self.epoch),
                validity: Some(crate::net_http::HttpTurnValidity {
                    sequence: self.turn.sequence.clone(),
                    cancel: self.turn.cancel.clone(),
                    timeout: self.turn.timeout.clone(),
                    deadline: self.turn.deadline,
                    io: None,
                }),
            },
        )
        .map_err(map_ipc_open_error)
    }

    fn buffered(&self, req: HttpStreamOpenRequest) -> Result<http::Response, http::NetError> {
        let opened = self.open(&req)?;
        let _close = CloseHttpStream {
            broker: &self.broker,
            handle: Some(opened.handle),
        };
        let limit = req
            .max_response_bytes
            .unwrap_or(crate::net_http::DEFAULT_MAX_HTTP_RESPONSE_BYTES)
            .min(crate::net_http::HARD_MAX_HTTP_RESPONSE_BYTES);
        let quota = || {
            net_error(
                http::NetErrorCode::ResponseTooLarge,
                "HTTP response too large",
            )
        };
        let mut body = Vec::new();
        let mut eof = opened.eof;
        while !eof {
            let chunk = {
                let mut broker = lock_unpoisoned(&self.broker);
                self.check()?;
                broker
                    .read_stream_raw(
                        opened.handle,
                        crate::net_http::DEFAULT_READ_CHUNK_BYTES,
                        req.timeout_ms.unwrap_or(u64::MAX),
                    )
                    .map_err(map_ipc_open_error)?
            };
            // The final chunk can contain redactor output even at EOF.
            if chunk.data.len() as u64 > limit.saturating_sub(body.len() as u64) {
                return Err(quota());
            }
            body.try_reserve(chunk.data.len()).map_err(|_| quota())?;
            body.extend_from_slice(&chunk.data);
            eof = chunk.eof;
        }
        self.check()?;
        Ok(http::Response {
            status: opened.status,
            headers: http_headers(opened.headers),
            body,
            truncated: false,
        })
    }

    fn streaming(
        &self,
        req: HttpStreamOpenRequest,
    ) -> Result<(HttpStreamOpenResponse, crate::net_http::HttpBody), http::NetError> {
        let opened = self.open(&req)?;
        // Failed worker setup leaves the handle attached to the broker.
        let mut close = CloseHttpStream {
            broker: &self.broker,
            handle: Some(opened.handle),
        };
        let body =
            HostHttpBroker::detach_stream_for_turn(&self.broker, &opened, Some(self.turn.id))
                .map_err(map_ipc_open_error)?;
        close.disarm();
        self.check()?;
        Ok((opened, body))
    }
}

impl http::Host for CpythonHostState {
    fn policy_json(&mut self) -> W<String> {
        Ok(lock_unpoisoned(&self.http_broker).policy_json())
    }
}

impl<T: Send + 'static> http::HostWithStore<T> for CpythonHostData {
    async fn send(
        accessor: &Accessor<T, Self>,
        req: http::Request,
    ) -> W<Result<http::Response, http::NetError>> {
        let req = match http_request(req) {
            Ok(req) => req,
            Err(error) => return Ok(Err(error)),
        };
        let call = accessor.with(|mut a| HttpCall::new(a.get()));
        let worker = call.clone();
        let result = tokio::task::spawn_blocking(move || worker.buffered(req))
            .await
            .map_err(|_| wasmtime::Error::msg("HTTP worker failed"))?;
        Ok(call.check().and(result))
    }

    async fn open_stream(
        accessor: &Accessor<T, Self>,
        req: http::Request,
    ) -> W<Result<http::HttpStreamResponse, http::NetError>> {
        let req = match http_request(req) {
            Ok(req) => req,
            Err(error) => return Ok(Err(error)),
        };
        let call = accessor.with(|mut a| HttpCall::new(a.get()));
        let worker = call.clone();
        let result = tokio::task::spawn_blocking(move || worker.streaming(req))
            .await
            .map_err(|_| wasmtime::Error::msg("HTTP worker failed"))?;
        let (opened, body) = match result {
            Ok(opened) => opened,
            Err(error) => return Ok(Err(error)),
        };
        accessor.with(|mut access| {
            if let Err(error) = call.check() {
                return Ok(Err(error));
            }
            let readers = body
                .into_readers_with::<http::NetError>(access.as_context_mut(), map_terminal_error)?;
            if let Err(error) = call.check() {
                readers.close(access.as_context_mut())?;
                return Ok(Err(error));
            }
            let (body, trailers) = readers.into_parts();
            Ok(Ok(http::HttpStreamResponse {
                status: opened.status,
                reason: opened.reason,
                headers: http_headers(opened.headers),
                body,
                trailers,
            }))
        })
    }
}

impl WasiClocksView for CpythonHostState {
    fn clocks(&mut self) -> WasiClocksCtxView<'_> {
        WasiClocksCtxView {
            ctx: &mut self.clocks,
            table: &mut self.table,
        }
    }
}

impl WasiRandomView for CpythonHostState {
    fn random(&mut self) -> &mut WasiRandomCtx {
        &mut self.random
    }
}

// Compile-time safety check: POSIX WasiCtxView MUST NEVER be implemented here.
const _: Option<fn(&mut CpythonHostState) -> wasmtime_wasi::WasiCtxView<'_>> = None;

impl runtime_io_bindings::parru::runtime::io::Host for CpythonHostState {
    fn write_bytes(&mut self, kind: i32, data: Vec<u8>) -> i64 {
        let reported_len = i64::try_from(data.len()).unwrap_or(i64::MAX);
        if data.is_empty() {
            return 0;
        }
        self.write_redacted_stream_chunk(kind == 2, &data);
        reported_len
    }

    fn read_stdin(&mut self, max_len: u64) -> Vec<u8> {
        let Some(pipe) = self.stdin_pipe.as_ref() else {
            return Vec::new();
        };
        let cap = usize::try_from(max_len).unwrap_or(65536).min(1024 * 1024);
        pipe.read_with_deadline(
            cap,
            &self.cancel_requested,
            Some(&self.turn_deadline),
            Some(&self.timed_out),
        )
    }

    fn sleep_ns(&mut self, ns: u64) {
        // Charge scheduler delays to the requested sleep while polling for cancellation.
        // Requests above `MAX_SLEEP_NS` (30 s) remain capped per call.
        sleep_ns_interruptible(ns, || self.should_wake_sleep());
    }

    fn child_spawn(
        &mut self,
        argv_json: String,
        cwd: String,
        env_json: String,
        sys_path_json: String,
    ) -> i64 {
        if self.spawn_depth >= MAX_CHILD_SPAWN_DEPTH {
            return i64::from(ERR_EPERM);
        }
        let Ok(argv) = serde_json::from_str::<Vec<String>>(&argv_json) else {
            return i64::from(ERR_EINVAL);
        };
        let Some(exe) = argv.first() else {
            return i64::from(ERR_EINVAL);
        };

        // Gate 2A bounded, capability-scoped host-function callback dispatcher.
        // Fail-closed (`ERR_EPERM`) unless the host explicitly registered a handler
        // (and, when an allowlist is set, the target function name is allowlisted).
        if exe == HOST_FUNCTION_RESERVED_EXE {
            if argv.len() < 2 || argv.len() > 3 {
                return i64::from(ERR_EINVAL);
            }
            let fn_name = argv[1].clone();
            let inline_payload = argv.get(2).cloned();
            let handler = {
                let reg = self
                    .host_functions
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match reg.resolve_handler(&fn_name) {
                    Ok(h) => h,
                    Err(code) => return i64::from(code),
                }
            };
            let redactor = Arc::clone(&self.redactor);
            let extra_redactor = Arc::clone(&self.extra_redactor);
            let turn_deadline = Arc::clone(&self.turn_deadline);
            let timed_out = Arc::clone(&self.timed_out);
            return self.spawn_child_actor("parru-host-fn", 2 * 1024 * 1024, false, None, move |child_stdin, cancel| {
                    let scrub = |raw: &[u8]| -> Vec<u8> {
                        let extra = extra_redactor.read().ok().and_then(|g| g.clone());
                        let pass1 = redactor.redact_bytes(raw);
                        match &extra {
                            Some(er) => er.redact_bytes(&pass1),
                            None => pass1,
                        }
                    };
                    let payload_res: Result<String, String> = if let Some(inline) = inline_payload {
                        if inline.len() > MAX_HOST_FUNCTION_REQUEST_BYTES {
                            Err(format!(
                                "host function request payload ({} bytes) exceeds {MAX_HOST_FUNCTION_REQUEST_BYTES} byte cap",
                                inline.len()
                            ))
                        } else {
                            Ok(inline)
                        }
                    } else {
                        let mut buf = Vec::new();
                        let read_cap = MAX_HOST_FUNCTION_REQUEST_BYTES.saturating_add(1);
                        while buf.len() < read_cap {
                            let chunk = child_stdin.read_with_deadline(
                                (read_cap - buf.len()).min(65536),
                                &cancel,
                                Some(&turn_deadline),
                                Some(&timed_out),
                            );
                            if chunk.is_empty() {
                                break;
                            }
                            buf.extend_from_slice(&chunk);
                        }
                        if buf.len() > MAX_HOST_FUNCTION_REQUEST_BYTES {
                            Err(format!(
                                "host function request payload exceeds {MAX_HOST_FUNCTION_REQUEST_BYTES} byte cap"
                            ))
                        } else {
                            String::from_utf8(buf).map_err(|_| {
                                "host function request payload must be valid UTF-8".to_owned()
                            })
                        }
                    };
                    if cancel.load(Ordering::Acquire) || is_turn_deadline_expired(&turn_deadline, &timed_out) {
                        return child_error(ERR_EIO, b"callback cancelled");
                    }
                    match payload_res {
                        Err(msg) => runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                            status: 0,
                            exit_code: 1,
                            stdout: Vec::new(),
                            stderr: scrub(msg.as_bytes()),
                        },
                        Ok(payload) => {
                            let call_res = std::panic::catch_unwind(
                                std::panic::AssertUnwindSafe(|| (handler)(&fn_name, &payload)),
                            );
                            match call_res {
                                Ok(Ok(resp)) => {
                                    if resp.len() > MAX_HOST_FUNCTION_RESPONSE_BYTES {
                                        let msg = format!(
                                            "host function response payload ({} bytes) exceeds {MAX_HOST_FUNCTION_RESPONSE_BYTES} byte cap",
                                            resp.len()
                                        );
                                        runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                                            status: 0,
                                            exit_code: 1,
                                            stdout: Vec::new(),
                                            stderr: scrub(msg.as_bytes()),
                                        }
                                    } else {
                                        runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                                            status: 0,
                                            exit_code: 0,
                                            stdout: scrub(resp.as_bytes()),
                                            stderr: Vec::new(),
                                        }
                                    }
                                }
                                Ok(Err(err_msg)) => {
                                    let (bounded, _) = cap_bytes_to_limit(
                                        err_msg.as_bytes(),
                                        MAX_HOST_FUNCTION_RESPONSE_BYTES,
                                    );
                                    runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                                        status: 0,
                                        exit_code: 1,
                                        stdout: Vec::new(),
                                        stderr: scrub(bounded),
                                    }
                                }
                                Err(_) => {
                                    runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                                        status: 0,
                                        exit_code: 1,
                                        stdout: Vec::new(),
                                        stderr: b"host function callback panicked".to_vec(),
                                    }
                                }
                            }
                        }
                    }
                });
        }

        if is_allowed_python_exe(exe) {
            let (Some(engine), Some(pre)) = (self.engine.clone(), self.pre.clone()) else {
                return i64::from(ERR_EPERM);
            };
            if let Err(errno) = self.flush_all_dirty() {
                return i64::from(errno);
            }
            let patchfs = Arc::clone(&self.patchfs);
            let channel_id = self.channel_id;
            let redactor = Arc::clone(&self.redactor);
            let extra_redactor = Arc::clone(&self.extra_redactor);
            let fs_acl = Arc::clone(&self.fs_acl);
            let fs_acl_generation = Arc::clone(&self.fs_acl_generation);
            let host_functions = Arc::clone(&self.host_functions);
            let turn_fuel = Arc::clone(&self.turn_fuel);
            // Child cancellation is one-way. A parent epoch or timeout must still reach it.
            let parent_cancel = self.cancel_requested.clone();
            let turn_deadline = Arc::clone(&self.turn_deadline);
            let timed_out = Arc::clone(&self.timed_out);
            let max_output_bytes = Arc::clone(&self.max_output_bytes);
            let child_limiter = self.resource_limiter.shared().child_snapshot();
            let max_instances = self.resource_limiter.instances();
            let next_depth = self.spawn_depth.saturating_add(1);

            let child_zip_cache = Arc::clone(&self.readonly_zip_cache);
            let child_code =
                build_child_bootstrap_code(&argv_json, &cwd, &env_json, &sys_path_json);

            return self.spawn_child_actor(
                "parru-py-child",
                4 * 1024 * 1024,
                true,
                Some(engine.clone()),
                move |child_stdin, cancel| {
                    let mut result = runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                        status: 0,
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    };
                    if cancel.load(Ordering::SeqCst)
                        || is_turn_deadline_expired(&turn_deadline, &timed_out)
                    {
                        result.status = ERR_EIO;
                        result.stderr = b"child cancelled before start".to_vec();
                        return result;
                    }
                    let state = CpythonHostState::new(
                        Arc::clone(&patchfs),
                        channel_id,
                        "child",
                        Arc::clone(&redactor),
                    )
                    .with_runtime(
                        engine.clone(),
                        pre.clone(),
                        Arc::clone(&turn_fuel),
                        Arc::clone(&cancel),
                        Arc::clone(&turn_deadline),
                        Arc::clone(&timed_out),
                        Arc::clone(&max_output_bytes),
                        Arc::new(AtomicBool::new(false)),
                        child_limiter,
                        max_instances,
                        Some(child_stdin),
                        next_depth,
                        child_zip_cache,
                        Arc::clone(&extra_redactor),
                        fs_acl,
                        fs_acl_generation,
                        host_functions,
                    );
                    let mut store = Store::new(&engine, state);
                    store.limiter(|s| s.resource_limiter_mut());
                    install_child_epoch_deadline_callback(
                        &mut store,
                        Arc::clone(&cancel),
                        Some(parent_cancel),
                        Arc::clone(&turn_deadline),
                        Arc::clone(&timed_out),
                    );
                    store.set_epoch_deadline(1);
                    if maybe_set_fuel(&mut store, turn_fuel.load(Ordering::SeqCst)).is_err() {
                        result.status = ERR_EIO;
                        return result;
                    }
                    let Ok(rt) = component_runtime() else {
                        result.status = ERR_EIO;
                        return result;
                    };
                    let response = pre.instantiate(&mut store, &rt).and_then(|bindings| {
                        if matches!(bindings, SealedBindings::Kernel(_)) {
                            bindings
                                .initialize(&mut store, &rt)?
                                .map_err(|_| wasmtime::Error::msg("child initialization failed"))?;
                        }
                        bindings
                            .eval(&mut store, &rt, 1, child_code, "<child>".into())?
                            .map_err(|_| wasmtime::Error::msg("child evaluation failed"))
                    });
                    match response {
                        Ok(resp) => {
                            let extra = extra_redactor.read().ok().and_then(|g| g.clone());
                            let (h_out, h_err) = store.data_mut().drain_redacted();
                            let out_s = if h_out.is_empty() {
                                redact_utf8_with_extra(
                                    &redactor,
                                    extra.as_deref(),
                                    resp.stdout.as_bytes(),
                                )
                            } else {
                                h_out
                            };
                            let err_s = if h_err.is_empty() {
                                redact_utf8_with_extra(
                                    &redactor,
                                    extra.as_deref(),
                                    resp.stderr.as_bytes(),
                                )
                            } else {
                                h_err
                            };
                            result.status = 0;
                            result.exit_code = if resp.ok == 0 {
                                i32::try_from(resp.value).unwrap_or(0)
                            } else {
                                1
                            };
                            result.stdout = out_s.into_bytes();
                            result.stderr = err_s.into_bytes();
                            if resp.ok != 0 && result.stderr.is_empty() {
                                result.stderr = redact_utf8_with_extra(
                                    &redactor,
                                    extra.as_deref(),
                                    resp.summary.as_bytes(),
                                )
                                .into_bytes();
                            }
                        }
                        Err(err) => {
                            result.status = ERR_EIO;
                            result.exit_code = 1;
                            result.stderr = format!("child trap: {err:#}").into_bytes();
                        }
                    }
                    if let Err(errno) = store.data_mut().flush_all_dirty() {
                        result.status = errno;
                        result.exit_code = 1;
                        result.stderr = b"child PatchFS flush failed".to_vec();
                    }
                    result
                },
            );
        }

        if crate::patchfs_cli::is_allowed_patchfs_cli(exe) {
            if let Err(errno) = self.flush_all_dirty() {
                return i64::from(errno);
            }
            let mutates_fs = crate::patchfs_cli::is_mutating_command(exe);
            let patchfs = Arc::clone(&self.patchfs);
            let channel_id = self.channel_id;
            let acl_snapshot = self.fs_acl();
            let redactor = Arc::clone(&self.redactor);
            let extra_redactor = Arc::clone(&self.extra_redactor);
            let turn_deadline = Arc::clone(&self.turn_deadline);
            let timed_out = Arc::clone(&self.timed_out);
            return self.spawn_child_actor(
                "parru-pfs-cli",
                2 * 1024 * 1024,
                mutates_fs,
                None,
                move |child_stdin, cancel| {
                    let mut stdin_bytes = Vec::new();
                    let cap = crate::patchfs_cli::MAX_CLI_STDIN_BYTES;
                    while stdin_bytes.len() < cap {
                        let chunk = child_stdin.read_with_deadline(
                            (cap - stdin_bytes.len()).min(65536),
                            &cancel,
                            Some(&turn_deadline),
                            Some(&timed_out),
                        );
                        if chunk.is_empty() {
                            break;
                        }
                        stdin_bytes.extend_from_slice(&chunk);
                    }
                    if cancel.load(Ordering::Acquire)
                        || is_turn_deadline_expired(&turn_deadline, &timed_out)
                    {
                        return child_error(ERR_EIO, b"CLI child cancelled");
                    }
                    let exec = execute_patchfs_cli_with_acl(
                        &patchfs,
                        channel_id,
                        &acl_snapshot,
                        &argv,
                        &cwd,
                        &stdin_bytes,
                    );
                    let extra = extra_redactor.read().ok().and_then(|g| g.clone());
                    let out1 = redactor.redact_bytes(&exec.stdout);
                    let err1 = redactor.redact_bytes(&exec.stderr);
                    let stdout = match &extra {
                        Some(er) => er.redact_bytes(&out1),
                        None => out1,
                    };
                    let stderr = match &extra {
                        Some(er) => er.redact_bytes(&err1),
                        None => err1,
                    };
                    runtime_io_bindings::parru::runtime::io::ChildWaitResult {
                        status: 0,
                        exit_code: exec.exit_code,
                        stdout,
                        stderr,
                    }
                },
            );
        }

        i64::from(ERR_EPERM)
    }

    fn child_stdin_write(&mut self, handle: i64, data: Vec<u8>) -> i64 {
        let Some(entry) = self.children.get(&handle) else {
            return i64::from(ERR_EBADF);
        };
        entry.stdin.write(&data)
    }

    fn child_stdin_close(&mut self, handle: i64) -> i32 {
        let Some(entry) = self.children.get(&handle) else {
            return ERR_EBADF;
        };
        entry.stdin.close();
        0
    }

    fn child_poll(&mut self, handle: i64) -> i32 {
        let Some(entry) = self.children.get_mut(&handle) else {
            return ERR_EBADF;
        };
        if entry.receive(Duration::ZERO) {
            1
        } else if entry.expired() {
            ERR_ETIMEDOUT
        } else {
            0
        }
    }

    fn child_wait(
        &mut self,
        handle: i64,
    ) -> runtime_io_bindings::parru::runtime::io::ChildWaitResult {
        let Some(mut entry) = self.children.remove(&handle) else {
            return child_error(ERR_EBADF, b"unknown child handle");
        };
        entry.stdin.close();
        loop {
            if self.is_cancelled() {
                entry.request_stop(9);
            }
            if entry.receive(CHILD_WAIT_SLICE) {
                if entry.mutates_fs {
                    self.dir_cache.clear();
                }
                return entry.take_result();
            }
            if entry.expired() {
                // Do not claim the actor was reaped. Preserve its handle for
                // later collection without blocking the parent indefinitely.
                self.children.insert(handle, entry);
                return child_error(ERR_ETIMEDOUT, b"child cancellation timed out");
            }
        }
    }
}
impl pfs_iface::HostFsStatInfo for CpythonHostState {
    fn drop(&mut self, _rep: Resource<pfs_iface::FsStatInfo>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl pfs_iface::Host for CpythonHostState {
    fn open(&mut self, path: String, flags: u32) -> i64 {
        if flags & (FS_WRONLY | FS_RDWR) == (FS_WRONLY | FS_RDWR)
            || flags & !(FS_WRITE_MUTATE_MASK | FS_EXCL) != 0
        {
            return i64::from(ERR_EINVAL);
        }
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return i64::from(code),
        };
        let target_key = encode_byte_path(&bp);
        if target_key == b"dev/null" {
            let h = self.next_handle;
            self.next_handle = self.next_handle.saturating_add(1);
            self.handles.insert(
                h,
                OpenHandle {
                    path: bp,
                    flags,
                    is_devnull: true,
                    unlinked: None,
                    dirty_buf: None,
                    readonly_buf: None,
                    secret_key: None,
                },
            );
            return h;
        }
        let wants_mutate = (flags & FS_WRITE_MUTATE_MASK) != 0;
        if bp.is_root() {
            if let Err(code) = self.enforce_acl_read(&bp) {
                return i64::from(code);
            }
            return i64::from(ERR_EISDIR);
        }
        if wants_mutate {
            if let Err(code) = self.enforce_acl_write(&bp) {
                return i64::from(code);
            }
            if self.is_readonly_rom_path(&target_key) || self.is_channel_read_only() {
                return i64::from(ERR_EROFS);
            }
        } else if let Err(code) = self.enforce_acl_read(&bp) {
            return i64::from(code);
        }
        let is_readonly_zip = !wants_mutate && is_immutable_lib_zip(&target_key);
        if !wants_mutate {
            let cached = self
                .readonly_zip_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&target_key)
                .cloned();
            if let Some(arc) = cached {
                let h = self.next_handle;
                self.next_handle = self.next_handle.saturating_add(1);
                self.handles.insert(
                    h,
                    OpenHandle {
                        path: bp,
                        flags,
                        is_devnull: false,
                        unlinked: None,
                        dirty_buf: None,
                        readonly_buf: Some(arc),
                        secret_key: None,
                    },
                );
                return h;
            }
            if self.secret_overlay.read_ro_key(&target_key).is_some() {
                let h = self.next_handle;
                self.next_handle = self.next_handle.saturating_add(1);
                self.handles.insert(
                    h,
                    OpenHandle {
                        path: bp,
                        flags,
                        is_devnull: false,
                        unlinked: None,
                        dirty_buf: None,
                        readonly_buf: None,
                        secret_key: Some(target_key),
                    },
                );
                return h;
            }
        }
        if !wants_mutate
            && split_rom_zip_member(&target_key).is_some()
            && let Some(ZipMemberLookup::File {
                data: Some(arc), ..
            }) = lookup_rom_zip_member(
                &self.readonly_zip_cache,
                &mut self.zip_member_cache,
                &self.patchfs,
                self.channel_id,
                &target_key,
                true,
            )
        {
            let h = self.next_handle;
            self.next_handle = self.next_handle.saturating_add(1);
            self.handles.insert(
                h,
                OpenHandle {
                    path: bp,
                    flags,
                    is_devnull: false,
                    unlinked: None,
                    dirty_buf: None,
                    readonly_buf: Some(arc),
                    secret_key: None,
                },
            );
            return h;
        }
        if let Err(errno) = self.flush_path(&target_key) {
            return i64::from(errno);
        }
        let cancel = CancellationToken::default();
        let mut pfs = lock_unpoisoned(&self.patchfs);
        let mut loaded_ro_zip: Option<Arc<Vec<u8>>> = None;
        match pfs.stat_path(self.channel_id, &bp) {
            Ok(st) => {
                if st.kind == NodeKind::Directory {
                    return i64::from(ERR_EISDIR);
                }
                if (flags & FS_CREAT) != 0 && (flags & FS_EXCL) != 0 {
                    return i64::from(ERR_EEXIST);
                }
                if is_readonly_zip {
                    if let Ok(bytes) = pfs.read_bytes(self.channel_id, &bp, &cancel) {
                        let arc = Arc::new(bytes);
                        self.readonly_zip_cache
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(target_key.clone(), Arc::clone(&arc));
                        loaded_ro_zip = Some(arc);
                    }
                } else if (flags & FS_TRUNC) != 0
                    && st.byte_length > 0
                    && let Err(err) = pfs.splice_bytes(
                        self.channel_id,
                        &bp,
                        ByteSplice::new(0, st.byte_length, Vec::new()),
                        change_meta("cpython-open-trunc"),
                        &cancel,
                    )
                {
                    return i64::from(map_patchfs_err(err));
                }
            }
            Err(err) if err.code() == PatchErrorCode::NotFound => {
                if (flags & FS_CREAT) == 0 {
                    return i64::from(ERR_ENOENT);
                }
                if let Err(code) = ensure_virtual_parent_dirs(
                    &mut pfs,
                    self.channel_id,
                    &bp,
                    &self.readonly_zip_cache,
                    &cancel,
                ) {
                    return i64::from(code);
                }
                if let Err(err2) = pfs.upsert_path(
                    self.channel_id,
                    &bp,
                    &[],
                    change_meta("cpython-open-create"),
                    &cancel,
                ) {
                    return i64::from(map_patchfs_err(err2));
                }
            }
            Err(err) => return i64::from(map_patchfs_err(err)),
        }
        drop(pfs);
        self.dir_cache.clear();
        let h = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.handles.insert(
            h,
            OpenHandle {
                path: bp,
                flags,
                is_devnull: false,
                unlinked: None,
                dirty_buf: None,
                readonly_buf: loaded_ro_zip,
                secret_key: None,
            },
        );
        h
    }

    fn close(&mut self, handle: i64) -> i32 {
        let flush_res = self.flush_handle(handle);
        if self.handles.remove(&handle).is_some() {
            flush_res.err().unwrap_or(0)
        } else {
            ERR_EBADF
        }
    }

    fn read(&mut self, handle: i64, offset: u64, max_len: u64) -> Result<Vec<u8>, i32> {
        let entry = self.handles.get(&handle).ok_or(ERR_EBADF)?;
        if entry.flags & FS_WRONLY != 0 {
            return Err(ERR_EBADF);
        }
        if entry.is_devnull {
            return Ok(Vec::new());
        }
        self.enforce_acl_read(&entry.path)?;
        if let Some(secret_key) = entry.secret_key.as_deref() {
            let secret = self
                .secret_overlay
                .read_ro_key(secret_key)
                .ok_or(ERR_ENOENT)?;
            let buf = secret.as_slice();
            let start = usize::try_from(offset).unwrap_or(buf.len()).min(buf.len());
            let take = usize::try_from(max_len)
                .unwrap_or(buf.len())
                .min(buf.len() - start);
            return Ok(buf[start..start + take].to_vec());
        }
        if let Some(buf) = entry
            .readonly_buf
            .as_deref()
            .or(entry.dirty_buf.as_ref())
            .or(entry.unlinked.as_ref())
        {
            let start = usize::try_from(offset).unwrap_or(buf.len()).min(buf.len());
            let take = usize::try_from(max_len)
                .unwrap_or(buf.len())
                .min(buf.len() - start);
            return Ok(buf[start..start + take].to_vec());
        }
        let target_path = entry.path.clone();
        self.flush_path(&encode_byte_path(&target_path))?;
        let cancel = CancellationToken::default();
        let pfs = lock_unpoisoned(&self.patchfs);
        let st = pfs
            .stat_path(self.channel_id, &target_path)
            .map_err(map_patchfs_err)?;
        let take = st.byte_length.saturating_sub(offset).min(max_len);
        if take == 0 {
            return Ok(Vec::new());
        }
        pfs.read_range(self.channel_id, &target_path, offset, take, &cancel)
            .map_err(map_patchfs_err)
    }

    fn splice(&mut self, handle: i64, offset: u64, delete_len: u64, data: Vec<u8>) -> i64 {
        self.edit_file(handle, data.len(), |buf, limit| {
            let off = usize::try_from(offset).map_err(|_| ERR_ENOSPC)?;
            let remaining = buf.len().saturating_sub(off);
            let del = usize::try_from(delete_len)
                .unwrap_or(usize::MAX)
                .min(remaining);
            let size = off
                .checked_add(remaining - del)
                .and_then(|len| len.checked_add(data.len()))
                .filter(|len| *len <= limit)
                .ok_or(ERR_ENOSPC)?;
            buf.try_reserve(size.saturating_sub(buf.len()))
                .map_err(|_| ERR_ENOMEM)?;
            if off > buf.len() {
                buf.resize(off, 0);
                buf.extend_from_slice(&data);
            } else {
                buf.splice(off..off + del, data);
            }
            Ok(())
        })
        .unwrap_or_else(i64::from)
    }

    fn truncate(&mut self, handle: i64, new_size: u64) -> i32 {
        self.edit_file(handle, 0, |buf, limit| {
            let size = usize::try_from(new_size).map_err(|_| ERR_ENOSPC)?;
            if size > limit {
                return Err(ERR_ENOSPC);
            }
            buf.try_reserve(size.saturating_sub(buf.len()))
                .map_err(|_| ERR_ENOMEM)?;
            buf.resize(size, 0);
            Ok(())
        })
        .map_or_else(|code| code, |_| 0)
    }

    fn fdatasync(&mut self, handle: i64) -> i32 {
        let Some(entry) = self.handles.get(&handle) else {
            return ERR_EBADF;
        };
        if entry.is_devnull || entry.unlinked.is_some() {
            return 0;
        }
        match self.flush_handle(handle) {
            Ok(()) => 0,
            Err(code) => code,
        }
    }

    fn stat_raw(&mut self, path: String) -> RawStat {
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return zero_stat(code),
        };
        let key = encode_byte_path(&bp);
        if key == b"dev/null" {
            return zero_stat(0);
        }
        if let Err(code) = self.enforce_acl_read(&bp) {
            return zero_stat(code);
        }
        if bp.is_root() {
            return RawStat {
                status: 0,
                is_dir: 1,
                size_bytes: 0,
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        if let Some(buf) = self
            .readonly_zip_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned()
        {
            return RawStat {
                status: 0,
                is_dir: 0,
                size_bytes: u64::try_from(buf.len()).unwrap_or(0),
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        if key == b"secrets" && !self.secret_overlay.is_empty() {
            return RawStat {
                status: 0,
                is_dir: 1,
                size_bytes: 0,
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        if let Some(secret_bytes) = self.secret_overlay.read_ro_key(&key) {
            return RawStat {
                status: 0,
                is_dir: 0,
                size_bytes: u64::try_from(secret_bytes.len()).unwrap_or(0),
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        if split_rom_zip_member(&key).is_some()
            && let Some(found) = lookup_rom_zip_member(
                &self.readonly_zip_cache,
                &mut self.zip_member_cache,
                &self.patchfs,
                self.channel_id,
                &key,
                false,
            )
        {
            return match found {
                ZipMemberLookup::File { size_bytes, .. } => RawStat {
                    status: 0,
                    is_dir: 0,
                    size_bytes,
                    mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                    has_conflicts: 0,
                    pad: 0,
                },
            };
        }
        if let Err(errno) = self.flush_path(&key) {
            return zero_stat(errno);
        }
        let pfs = lock_unpoisoned(&self.patchfs);
        match pfs.stat_path(self.channel_id, &bp) {
            Ok(st) => RawStat {
                status: 0,
                is_dir: i32::from(st.kind == NodeKind::Directory),
                size_bytes: st.byte_length,
                mtime_ns: st.modified_unix_ns,
                has_conflicts: i32::from(st.has_conflicts),
                pad: 0,
            },
            Err(err) if err.code() == PatchErrorCode::NotFound => {
                if is_virtual_dir(&self.readonly_zip_cache, &key) {
                    RawStat {
                        status: 0,
                        is_dir: 1,
                        size_bytes: 0,
                        mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                        has_conflicts: 0,
                        pad: 0,
                    }
                } else {
                    zero_stat(ERR_ENOENT)
                }
            }
            Err(err) => zero_stat(map_patchfs_err(err)),
        }
    }

    fn fstat_raw(&mut self, handle: i64) -> RawStat {
        let Some(entry) = self.handles.get(&handle) else {
            return zero_stat(ERR_EBADF);
        };
        if entry.is_devnull {
            return zero_stat(0);
        }
        if let Err(code) = self.enforce_acl_read(&entry.path) {
            return zero_stat(code);
        }
        if let Some(secret_key) = entry.secret_key.as_deref() {
            return match self.secret_overlay.read_ro_key(secret_key) {
                Some(secret) => RawStat {
                    status: 0,
                    is_dir: 0,
                    size_bytes: u64::try_from(secret.len()).unwrap_or(0),
                    mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                    has_conflicts: 0,
                    pad: 0,
                },
                None => zero_stat(ERR_ENOENT),
            };
        }
        if let Some(buf) = entry.readonly_buf.as_deref() {
            return RawStat {
                status: 0,
                is_dir: 0,
                size_bytes: u64::try_from(buf.len()).unwrap_or(0),
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        if let Some(buf) = entry.dirty_buf.as_ref().or(entry.unlinked.as_ref()) {
            return RawStat {
                status: 0,
                is_dir: 0,
                size_bytes: u64::try_from(buf.len()).unwrap_or(0),
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        let bp = entry.path.clone();
        if bp.is_root() {
            return RawStat {
                status: 0,
                is_dir: 1,
                size_bytes: 0,
                mtime_ns: i64::try_from(unix_now_ns()).unwrap_or(0),
                has_conflicts: 0,
                pad: 0,
            };
        }
        let key = encode_byte_path(&bp);
        if let Err(errno) = self.flush_path(&key) {
            return zero_stat(errno);
        }
        let pfs = lock_unpoisoned(&self.patchfs);
        match pfs.stat_path(self.channel_id, &bp) {
            Ok(st) => RawStat {
                status: 0,
                is_dir: i32::from(st.kind == NodeKind::Directory),
                size_bytes: st.byte_length,
                mtime_ns: st.modified_unix_ns,
                has_conflicts: i32::from(st.has_conflicts),
                pad: 0,
            },
            Err(err) => zero_stat(map_patchfs_err(err)),
        }
    }

    fn unlink(&mut self, path: String) -> i32 {
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Err(code) = self.enforce_acl_write(&bp) {
            return code;
        }
        let target_key = encode_byte_path(&bp);
        if self.is_readonly_rom_path(&target_key) || self.is_channel_read_only() {
            return ERR_EROFS;
        }
        if let Err(errno) = self.flush_path(&target_key) {
            return errno;
        }
        let cancel = CancellationToken::default();
        let has_open = self.handles.values().any(|h| {
            !h.is_devnull && h.unlinked.is_none() && encode_byte_path(&h.path) == target_key
        });
        let snapshot = if has_open {
            let pfs = lock_unpoisoned(&self.patchfs);
            match pfs.read_bytes(self.channel_id, &bp, &cancel) {
                Ok(bytes) => Some(bytes),
                Err(e) => return map_patchfs_err(e),
            }
        } else {
            None
        };
        let mut pfs = lock_unpoisoned(&self.patchfs);
        match pfs.stat_path(self.channel_id, &bp) {
            Ok(st) if st.kind == NodeKind::Directory => return ERR_EISDIR,
            Ok(_) => {}
            Err(err) => return map_patchfs_err(err),
        }
        self.dir_cache.clear();
        let res = pfs.delete_path(self.channel_id, &bp, change_meta("cpython-unlink"), &cancel);
        drop(pfs);
        match res {
            Ok(_) => {
                if let Some(buf) = snapshot {
                    for h in self.handles.values_mut() {
                        if !h.is_devnull
                            && h.unlinked.is_none()
                            && encode_byte_path(&h.path) == target_key
                        {
                            h.dirty_buf = None;
                            h.unlinked = Some(buf.clone());
                        }
                    }
                }
                0
            }
            Err(err) => map_patchfs_err(err),
        }
    }

    fn mkdir(&mut self, path: String) -> i32 {
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Err(code) = self.enforce_acl_write(&bp) {
            return code;
        }
        let target_key = encode_byte_path(&bp);
        if self.is_readonly_rom_path(&target_key) || self.is_channel_read_only() {
            return ERR_EROFS;
        }
        let cancel = CancellationToken::default();
        let mut pfs = lock_unpoisoned(&self.patchfs);
        if let Err(code) = ensure_virtual_parent_dirs(
            &mut pfs,
            self.channel_id,
            &bp,
            &self.readonly_zip_cache,
            &cancel,
        ) {
            return code;
        }
        self.dir_cache.clear();
        match pfs.create_directory(self.channel_id, &bp, change_meta("cpython-mkdir"), &cancel) {
            Ok(_) => 0,
            Err(err) => map_patchfs_err(err),
        }
    }

    fn rmdir(&mut self, path: String) -> i32 {
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Err(code) = self.enforce_acl_write(&bp) {
            return code;
        }
        let target_key = encode_byte_path(&bp);
        if self.is_readonly_rom_path(&target_key)
            || self.is_parent_of_readonly_rom(&target_key)
            || self.is_channel_read_only()
        {
            return ERR_EROFS;
        }
        let cancel = CancellationToken::default();
        let mut pfs = lock_unpoisoned(&self.patchfs);
        match pfs.stat_path(self.channel_id, &bp) {
            Ok(st) if st.kind != NodeKind::Directory => return ERR_ENOTDIR,
            Ok(_) => {}
            Err(err) => return map_patchfs_err(err),
        }
        if let Ok(page) = pfs.list_dir(self.channel_id, &bp, None, 1, &cancel)
            && !page.entries.is_empty()
        {
            return ERR_ENOTEMPTY;
        }
        self.dir_cache.clear();
        match pfs.delete_path(self.channel_id, &bp, change_meta("cpython-rmdir"), &cancel) {
            Ok(_) => 0,
            Err(err) => map_patchfs_err(err),
        }
    }

    fn rename(&mut self, old_path: String, new_path: String) -> i32 {
        let o = match normalize_guest_byte_path(&old_path) {
            Ok(p) => p,
            Err(code) => return code,
        };
        let n = match normalize_guest_byte_path(&new_path) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Err(code) = self.enforce_acl_move(&o, &n) {
            return code;
        }
        let old_key = encode_byte_path(&o);
        let new_key = encode_byte_path(&n);
        if self.is_readonly_rom_path(&old_key)
            || self.is_readonly_rom_path(&new_key)
            || self.is_parent_of_readonly_rom(&old_key)
            || self.is_channel_read_only()
        {
            return ERR_EROFS;
        }
        if let Err(errno) = self.flush_path(&old_key) {
            return errno;
        }
        if let Err(errno) = self.flush_path(&new_key) {
            return errno;
        }
        let cancel = CancellationToken::default();
        if o == n {
            let pfs = lock_unpoisoned(&self.patchfs);
            return match pfs.stat_path(self.channel_id, &o) {
                Ok(_) => 0,
                Err(err) => map_patchfs_err(err),
            };
        }
        // POSIX os.replace / os.rename semantics: atomically replace existing ByteStream destination.
        let mut pfs = lock_unpoisoned(&self.patchfs);
        let src_kind = match pfs.stat_path(self.channel_id, &o) {
            Ok(st) => st.kind,
            Err(err) => return map_patchfs_err(err),
        };
        if src_kind == NodeKind::Directory {
            let acl = self
                .fs_acl
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Ok(descs) = pfs.list_paths(self.channel_id, Some(&o)) {
                for desc in descs {
                    if desc.path == o {
                        continue;
                    }
                    if let Err(err) = acl.enforce_write(&desc.path) {
                        return map_patchfs_err(err);
                    }
                    match rebase_byte_path(&desc.path, &o, &n) {
                        Ok(rebased) => {
                            if let Err(err) = acl.enforce_write(&rebased) {
                                return map_patchfs_err(err);
                            }
                        }
                        Err(err) => return map_patchfs_err(err),
                    }
                }
            }
        }
        if let Err(code) = ensure_virtual_parent_dirs(
            &mut pfs,
            self.channel_id,
            &n,
            &self.readonly_zip_cache,
            &cancel,
        ) {
            return code;
        }
        let dst_stat = pfs.stat_path(self.channel_id, &n).ok();
        let mut dst_snapshot: Option<Vec<u8>> = None;
        if let Some(ds) = dst_stat
            && src_kind == NodeKind::ByteStream
            && ds.kind == NodeKind::ByteStream
        {
            let has_open_dst = self.handles.values().any(|h| {
                !h.is_devnull && h.unlinked.is_none() && encode_byte_path(&h.path) == new_key
            });
            if has_open_dst {
                dst_snapshot = match pfs.read_bytes(self.channel_id, &n, &cancel) {
                    Ok(bytes) => Some(bytes),
                    Err(e) => return map_patchfs_err(e),
                };
            }
            if let Err(err) = pfs.delete_path(
                self.channel_id,
                &n,
                change_meta("cpython-rename-replace"),
                &cancel,
            ) {
                return map_patchfs_err(err);
            }
        }
        self.dir_cache.clear();
        let res = pfs.move_path(
            self.channel_id,
            &o,
            &n,
            change_meta("cpython-rename"),
            &cancel,
        );
        drop(pfs);
        match res {
            Ok(_) => {
                if let Some(buf) = dst_snapshot {
                    for h in self.handles.values_mut() {
                        if !h.is_devnull
                            && h.unlinked.is_none()
                            && encode_byte_path(&h.path) == new_key
                        {
                            h.dirty_buf = None;
                            h.unlinked = Some(buf.clone());
                        }
                    }
                }
                for h in self.handles.values_mut() {
                    if !h.is_devnull && h.unlinked.is_none() && encode_byte_path(&h.path) == old_key
                    {
                        h.path = n.clone();
                    }
                }
                0
            }
            Err(err) => map_patchfs_err(err),
        }
    }

    fn listdir_count(&mut self, path: String) -> i64 {
        self.sync_dir_cache_for_acl();
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => return i64::from(code),
        };
        if let Err(code) = self.enforce_acl_read(&bp) {
            return i64::from(code);
        }
        let key = encode_byte_path(&bp);
        let cancel = CancellationToken::default();
        let pfs = lock_unpoisoned(&self.patchfs);
        let mut entries: Vec<(String, bool)> =
            match pfs.list_dir(self.channel_id, &bp, None, 4096, &cancel) {
                Ok(pg) => pg
                    .entries
                    .into_iter()
                    .map(|e| {
                        (
                            String::from_utf8_lossy(&e.name).into_owned(),
                            e.stat.kind == NodeKind::Directory,
                        )
                    })
                    .collect(),
                Err(err)
                    if err.code() == PatchErrorCode::NotFound
                        && is_virtual_dir(&self.readonly_zip_cache, &key) =>
                {
                    Vec::new()
                }
                Err(err) => return i64::from(map_patchfs_err(err)),
            };
        drop(pfs);
        let mut added = false;
        let mut push_unique = |name: String, is_dir: bool| {
            if !entries.iter().any(|(n, _)| n == &name) {
                entries.push((name, is_dir));
                added = true;
            }
        };
        if key.is_empty() {
            for &vd in &["lib", "work", "tmp"] {
                push_unique(String::from(vd), true);
            }
        } else if key == b"lib" {
            push_unique(String::from("site-packages"), true);
        }
        if !key.is_empty() {
            let mut prefix = Vec::with_capacity(key.len() + 1);
            prefix.extend_from_slice(&key);
            prefix.push(b'/');
            let ro_cache = self
                .readonly_zip_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for vkey in ro_cache.keys() {
                if let Some(rest) = vkey.strip_prefix(prefix.as_slice())
                    && !rest.is_empty()
                {
                    if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                        push_unique(String::from_utf8_lossy(&rest[..slash]).into_owned(), true);
                    } else {
                        push_unique(String::from_utf8_lossy(rest).into_owned(), false);
                    }
                }
            }
        }
        // Redact any entries whose canonical child path is denied by `PatchFsPathAcl`.
        {
            let acl = self
                .fs_acl
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let parent_comps: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
            entries.retain(|(name, _)| {
                let mut child_comps = parent_comps.clone();
                child_comps.push(name.as_bytes().to_vec());
                BytePath::from_components(child_comps)
                    .is_ok_and(|child_bp| acl.is_readable(&child_bp))
            });
        }
        if added {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let count = i64::try_from(entries.len()).unwrap_or(i64::MAX);
        self.dir_cache.insert(key, entries);
        count
    }

    fn listdir_entry(&mut self, path: String, index: i64) -> RawDirEntry {
        self.sync_dir_cache_for_acl();
        let bp = match normalize_guest_byte_path(&path) {
            Ok(p) => p,
            Err(code) => {
                return RawDirEntry {
                    status: code,
                    is_dir: 0,
                    name: String::new(),
                };
            }
        };
        if let Err(code) = self.enforce_acl_read(&bp) {
            return RawDirEntry {
                status: code,
                is_dir: 0,
                name: String::new(),
            };
        }
        let key = encode_byte_path(&bp);
        if !self.dir_cache.contains_key(&key) {
            let cnt = self.listdir_count(path);
            if cnt < 0 {
                return RawDirEntry {
                    status: i32::try_from(cnt).unwrap_or(ERR_EIO),
                    is_dir: 0,
                    name: String::new(),
                };
            }
        }
        let Some(entries) = self.dir_cache.get(&key) else {
            return RawDirEntry {
                status: ERR_ENOENT,
                is_dir: 0,
                name: String::new(),
            };
        };
        let Ok(idx) = usize::try_from(index) else {
            return RawDirEntry {
                status: ERR_EINVAL,
                is_dir: 0,
                name: String::new(),
            };
        };
        match entries.get(idx) {
            Some((name, is_dir)) => RawDirEntry {
                status: 0,
                is_dir: i32::from(*is_dir),
                name: name.clone(),
            },
            None => RawDirEntry {
                status: ERR_ENOENT,
                is_dir: 0,
                name: String::new(),
            },
        }
    }
}

// Versioned raw records are nominally distinct. All raw operations go through
// the same ACL, ROM, dirty-buffer and output-budget paths as the core linker.
macro_rules! host_op {
    ($ops:ident, $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        fn $name(&mut self, $($arg: $ty),*) -> W<$ret> {
            Ok($ops::$name(self, $($arg),*))
        }
    };
}

macro_rules! patch_records {
    ($iface:ident) => {
        impl From<RawStat> for $iface::RawStat {
            fn from(s: RawStat) -> Self {
                Self {
                    status: s.status,
                    is_dir: s.is_dir,
                    size_bytes: s.size_bytes,
                    mtime_ns: s.mtime_ns,
                    has_conflicts: s.has_conflicts,
                    pad: s.pad,
                }
            }
        }
        impl From<RawDirEntry> for $iface::RawDirEntry {
            fn from(e: RawDirEntry) -> Self {
                Self {
                    status: e.status,
                    is_dir: e.is_dir,
                    name: e.name,
                }
            }
        }
    };
}
patch_records!(channel);
use frozen_v002::parru::patchfs::channel as frozen_channel;
patch_records!(frozen_channel);

impl frozen_channel::HostFsStatInfo for CpythonHostState {
    fn drop(&mut self, _: Resource<frozen_channel::FsStatInfo>) -> W<()> {
        Ok(())
    }
}

impl frozen_channel::Host for CpythonHostState {
    fn open(&mut self, path: String, flags: u32) -> i64 {
        patchfs_host_ops::open(self, path, flags)
    }
    fn close(&mut self, h: i64) -> i32 {
        patchfs_host_ops::close(self, h)
    }
    fn read(&mut self, h: i64, offset: u64, len: u64) -> Vec<u8> {
        // Only the authenticated frozen ABI has no error arm for reads.
        patchfs_host_ops::read(self, h, offset, len).unwrap_or_default()
    }
    fn splice(&mut self, h: i64, offset: u64, len: u64, data: Vec<u8>) -> i64 {
        patchfs_host_ops::splice(self, h, offset, len, data)
    }
    fn truncate(&mut self, h: i64, len: u64) -> i32 {
        patchfs_host_ops::truncate(self, h, len)
    }
    fn fdatasync(&mut self, h: i64) -> i32 {
        patchfs_host_ops::fdatasync(self, h)
    }
    fn stat_raw(&mut self, path: String) -> frozen_channel::RawStat {
        patchfs_host_ops::stat_raw(self, path).into()
    }
    fn fstat_raw(&mut self, h: i64) -> frozen_channel::RawStat {
        patchfs_host_ops::fstat_raw(self, h).into()
    }
    fn unlink(&mut self, path: String) -> i32 {
        patchfs_host_ops::unlink(self, path)
    }
    fn mkdir(&mut self, path: String) -> i32 {
        patchfs_host_ops::mkdir(self, path)
    }
    fn rmdir(&mut self, path: String) -> i32 {
        patchfs_host_ops::rmdir(self, path)
    }
    fn rename(&mut self, from: String, to: String) -> i32 {
        patchfs_host_ops::rename(self, from, to)
    }
    fn listdir_count(&mut self, path: String) -> i64 {
        patchfs_host_ops::listdir_count(self, path)
    }
    fn listdir_entry(&mut self, path: String, index: i64) -> frozen_channel::RawDirEntry {
        patchfs_host_ops::listdir_entry(self, path, index).into()
    }
}

impl channel::Host for CpythonHostState {
    host_op!(patchfs_host_ops, open(path: String, flags: u32) -> i64);
    host_op!(patchfs_host_ops, close(handle: i64) -> i32);
    host_op!(
        patchfs_host_ops,
        read(handle: i64, offset: u64, max_len: u64) -> Result<Vec<u8>, i32>
    );
    host_op!(
        patchfs_host_ops,
        splice(handle: i64, offset: u64, delete_len: u64, data: Vec<u8>) -> i64
    );
    host_op!(
        patchfs_host_ops,
        truncate(handle: i64, new_size: u64) -> i32
    );
    host_op!(patchfs_host_ops, fdatasync(handle: i64) -> i32);
    host_op!(patchfs_host_ops, unlink(path: String) -> i32);
    host_op!(patchfs_host_ops, mkdir(path: String) -> i32);
    host_op!(patchfs_host_ops, rmdir(path: String) -> i32);
    host_op!(
        patchfs_host_ops,
        rename(old_path: String, new_path: String) -> i32
    );
    host_op!(patchfs_host_ops, listdir_count(path: String) -> i64);
    fn stat_raw(&mut self, path: String) -> W<channel::RawStat> {
        Ok(patchfs_host_ops::stat_raw(self, path).into())
    }
    fn fstat_raw(&mut self, handle: i64) -> W<channel::RawStat> {
        Ok(patchfs_host_ops::fstat_raw(self, handle).into())
    }
    fn listdir_entry(&mut self, path: String, index: i64) -> W<channel::RawDirEntry> {
        Ok(patchfs_host_ops::listdir_entry(self, path, index).into())
    }
    fn open_default(&mut self) -> W<Result<Resource<channel::ChannelHandle>, channel::PatchError>> {
        Ok(Err(patch_resource_denied()))
    }
}

// The CPython session grants the scoped raw file API above. It does not grant
// independent channel tokens, branch authority or byte-handle capabilities.
fn patch_resource_denied() -> channel::PatchError {
    channel::PatchError {
        code: channel::ErrorCode::AccessDenied,
        message: "PatchFS resource not granted".into(),
    }
}

macro_rules! denied_patch_op {
    ($name:ident($($arg:ty),* $(,)?) -> $ret:ty) => {
        async fn $name(_: &Accessor<T, Self>, $(_: $arg),*) -> W<Result<$ret, channel::PatchError>> {
            Ok(Err(patch_resource_denied()))
        }
    };
}

type ChannelResource = Resource<channel::ChannelHandle>;
type ByteResource = Resource<channel::ByteHandle>;

impl<T: Send + 'static> channel::HostWithStore<T> for CpythonHostData {
    denied_patch_op!(open_by_token(String) -> ChannelResource);
}
impl channel::HostByteHandle for CpythonHostState {
    fn drop(&mut self, _: ByteResource) -> W<()> {
        Ok(())
    }
}
impl channel::HostChannelHandle for CpythonHostState {
    fn info(&mut self, _: ChannelResource) -> W<channel::ChannelInfo> {
        Err(wasmtime::Error::msg("invalid channel handle"))
    }
    fn drop(&mut self, _: ChannelResource) -> W<()> {
        Ok(())
    }
}

impl<T: Send + 'static> channel::HostChannelHandleWithStore<T> for CpythonHostData {
    denied_patch_op!(lookup(ChannelResource, Vec<u8>) -> channel::NodeStat);
    denied_patch_op!(
        list_dir(
            ChannelResource,
            Vec<u8>,
            Option<Vec<u8>>,
            u32,
        ) -> (Vec<channel::TreeEntry>, Option<Vec<u8>>)
    );
    denied_patch_op!(
        open_stream(ChannelResource, Vec<u8>, channel::AccessMode, bool, bool) -> ByteResource
    );
    denied_patch_op!(create_dir(ChannelResource, Vec<u8>, bool) -> channel::PatchReceipt);
    denied_patch_op!(remove_path(ChannelResource, Vec<u8>, bool) -> channel::PatchReceipt);
    denied_patch_op!(move_path(ChannelResource, Vec<u8>, Vec<u8>) -> channel::PatchReceipt);
    denied_patch_op!(read_range_at(ChannelResource, Vec<u8>, u64, u64) -> Vec<u8>);
    denied_patch_op!(
        splice_at(
            ChannelResource,
            Vec<u8>,
            Vec<channel::SpliceOp>,
            Option<String>,
        ) -> channel::PatchReceipt
    );
    denied_patch_op!(
        list_conflicts(ChannelResource, Option<Vec<u8>>) -> Vec<channel::ConflictHunk>
    );
    denied_patch_op!(branch(ChannelResource, String, channel::AccessMode) -> ChannelResource);
    denied_patch_op!(snapshot(ChannelResource, Option<String>) -> channel::SnapshotInfo);
}

impl<T: Send + 'static> channel::HostByteHandleWithStore<T> for CpythonHostData {
    denied_patch_op!(stat(ByteResource) -> channel::NodeStat);
    denied_patch_op!(read_range(ByteResource, u64, u64) -> Vec<u8>);
    denied_patch_op!(
        splice(ByteResource, Vec<channel::SpliceOp>, Option<String>) -> channel::PatchReceipt
    );
    denied_patch_op!(append(ByteResource, Vec<u8>, Option<String>) -> channel::PatchReceipt);
    denied_patch_op!(truncate(ByteResource, u64, Option<String>) -> channel::PatchReceipt);
    denied_patch_op!(list_conflicts(ByteResource) -> Vec<channel::ConflictHunk>);
    fn read_stream(
        mut host: Access<T, Self>,
        _: ByteResource,
        _: u64,
        _: Option<u64>,
    ) -> W<(
        StreamReader<u8>,
        FutureReader<Result<(), channel::PatchError>>,
    )> {
        let bytes = StreamReader::new(host.as_context_mut(), std::iter::empty())?;
        let status = FutureReader::new(host, async {
            Ok::<_, wasmtime::Error>(Err(patch_resource_denied()))
        })?;
        Ok((bytes, status))
    }
    fn write_stream(
        mut host: Access<T, Self>,
        _: ByteResource,
        _: u64,
        _: u64,
        mut data: StreamReader<u8>,
        _: Option<String>,
    ) -> W<FutureReader<Result<channel::PatchReceipt, channel::PatchError>>> {
        data.close(host.as_context_mut())?;
        FutureReader::new(host, async {
            Ok::<_, wasmtime::Error>(Err(patch_resource_denied()))
        })
    }
}

fn io_cancelled() -> io::IoError {
    io::IoError {
        code: io::IoErrorCode::Cancelled,
        message: "turn cancelled".into(),
    }
}

impl io::Host for CpythonHostState {
    host_op!(
        runtime_io_host_ops,
        write_bytes(kind: i32, data: Vec<u8>) -> i64
    );
    host_op!(runtime_io_host_ops, read_stdin(max_len: u64) -> Vec<u8>);
    host_op!(runtime_io_host_ops, sleep_ns(ns: u64) -> ());
    host_op!(
        runtime_io_host_ops,
        child_stdin_write(handle: i64, data: Vec<u8>) -> i64
    );
    host_op!(runtime_io_host_ops, child_stdin_close(handle: i64) -> i32);
    host_op!(runtime_io_host_ops, child_poll(handle: i64) -> i32);
    fn child_cancel(&mut self, handle: i64, signal: i32) -> W<i32> {
        Ok(self.cancel_child(handle, signal))
    }
    fn child_wait(&mut self, handle: i64) -> W<io::ChildWaitResult> {
        let r = runtime_io_host_ops::child_wait(self, handle);
        Ok(io::ChildWaitResult {
            status: r.status,
            exit_code: r.exit_code,
            stdout: r.stdout,
            stderr: r.stderr,
        })
    }
    fn check_interrupt(&mut self) -> W<bool> {
        Ok(self.check_guest_interrupt() || self.soft_interrupt_requested.load(Ordering::Acquire))
    }
    fn set_interrupt(&mut self, value: bool) -> W<()> {
        self.soft_interrupt_requested
            .store(value, Ordering::Release);
        Ok(())
    }
    fn budget(&mut self) -> W<io::BudgetStatus> {
        let written_bytes = (self.stdout_buf.len() + self.stderr_buf.len()) as u64;
        let limit_bytes = self.max_output_bytes.load(Ordering::Acquire) as u64;
        let redactions_applied = (self
            .stdout_redaction_stream
            .redactions()
            .saturating_add(self.stderr_redaction_stream.redactions()))
            as u64;
        Ok(io::BudgetStatus {
            written_bytes,
            limit_bytes,
            remaining_bytes: limit_bytes.saturating_sub(written_bytes),
            truncated: self.output_truncated,
            redactions_applied,
        })
    }
    fn write_chunk(&mut self, kind: io::StreamKind, data: Vec<u8>) -> W<Result<u64, io::IoError>> {
        if self.is_cancelled() {
            return Ok(Err(io_cancelled()));
        }
        let fd = match kind {
            io::StreamKind::Stdout => 1,
            io::StreamKind::Stderr => 2,
        };
        Ok(Ok(runtime_io_host_ops::write_bytes(self, fd, data) as u64))
    }
    fn emit_display(
        &mut self,
        items: Vec<io::MimeItem>,
        _: Option<String>,
    ) -> W<Result<(), io::IoError>> {
        let Some(text) = items.into_iter().find(|i| i.mime_type == "text/plain") else {
            return Ok(Err(io::IoError {
                code: io::IoErrorCode::InvalidInput,
                message: "display requires text/plain".into(),
            }));
        };
        Ok(io::Host::write_chunk(self, io::StreamKind::Stdout, text.data)?.map(drop))
    }
    fn emit_event(&mut self, event: io::StructuredEvent) -> W<Result<(), io::IoError>> {
        let data = format!("{}: {}\n", event.target, event.message).into_bytes();
        Ok(io::Host::write_chunk(self, io::StreamKind::Stderr, data)?.map(drop))
    }
}

struct OutputConsumer<T> {
    get_host: fn(&mut T) -> &mut CpythonHostState,
    kind: io::StreamKind,
    written: u64,
    done: Option<tokio::sync::oneshot::Sender<Result<u64, io::IoError>>>,
}

impl<T> Drop for OutputConsumer<T> {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(Ok(self.written));
        }
    }
}

impl<T: 'static> wasmtime::component::StreamConsumer<T> for OutputConsumer<T> {
    type Item = u8;
    fn poll_consume(
        mut self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        mut store: StoreContextMut<T>,
        mut source: wasmtime::component::Source<'_, u8>,
        _: bool,
    ) -> std::task::Poll<W<wasmtime::component::StreamResult>> {
        use wasmtime::component::StreamResult;
        let mut data = Vec::with_capacity(source.remaining(&mut store)?.min(65536));
        source.read(&mut store, &mut data)?;
        match io::Host::write_chunk((self.get_host)(store.data_mut()), self.kind, data)? {
            Ok(n) => {
                self.written = self.written.saturating_add(n);
                std::task::Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                if let Some(done) = self.done.take() {
                    let _ = done.send(Err(e));
                }
                std::task::Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

// Projecting a dynamic store to CpythonHostState alone loses its Component
// pre-instance, link receipts and loader controls. Spawn on the owning store.
pub(crate) trait KernelChildHost {
    fn spawn_kernel_child(&mut self, argv: String, cwd: String, env: String, path: String) -> i64;
}

impl KernelChildHost for CpythonHostState {
    fn spawn_kernel_child(&mut self, argv: String, cwd: String, env: String, path: String) -> i64 {
        runtime_io_host_ops::child_spawn(self, argv, cwd, env, path)
    }
}

impl<T: KernelChildHost + Send + 'static> io::HostWithStore<T> for CpythonHostData {
    fn child_spawn(
        mut host: Access<T, Self>,
        argv: String,
        cwd: String,
        env: String,
        sys_path: String,
    ) -> W<i64> {
        // Kernel Components dispatch exclusively through typed callbacks.
        if serde_json::from_str::<Vec<String>>(&argv).is_ok_and(|args| {
            args.first()
                .is_some_and(|s| s == HOST_FUNCTION_RESERVED_EXE)
        }) {
            return Ok(i64::from(ERR_EPERM));
        }
        Ok(host.data_mut().spawn_kernel_child(argv, cwd, env, sys_path))
    }

    fn open_output_stream(
        mut host: Access<T, Self>,
        kind: io::StreamKind,
        data: StreamReader<u8>,
    ) -> W<FutureReader<Result<u64, io::IoError>>> {
        let (done, result) = tokio::sync::oneshot::channel();
        let consumer = OutputConsumer {
            get_host: host.getter(),
            kind,
            written: 0,
            done: Some(done),
        };
        data.pipe(host.as_context_mut(), consumer)?;
        FutureReader::new(host, async move {
            Ok::<_, wasmtime::Error>(result.await.unwrap_or_else(|_| Err(io_cancelled())))
        })
    }
    async fn flush(accessor: &Accessor<T, Self>) -> W<Result<(), io::IoError>> {
        Ok(accessor.with(|mut a| {
            if a.get().is_cancelled() {
                Err(io_cancelled())
            } else {
                Ok(())
            }
        }))
    }
}

// A sealed session has no native gRPC, relocatable-image or vault grants.
// Keep those interfaces linkable without granting ambient access.
fn grpc_denied() -> grpc::RpcError {
    grpc::RpcError {
        code: 7,
        message: "gRPC not granted".into(),
    }
}

impl grpc::Host for CpythonHostState {
    fn policy_json(&mut self) -> W<String> {
        Ok(serde_json::json!({"mode":"disabled", "allows_host_broker":false, "allows_guest_grpc_core":false}).to_string())
    }
    fn authorize(&mut self, _: String, _: bool) -> W<Result<(), grpc::RpcError>> {
        Ok(Err(grpc_denied()))
    }
}

impl<T: Send + 'static> grpc::HostWithStore<T> for CpythonHostData {
    async fn open_stream(
        accessor: &Accessor<T, Self>,
        _: Vec<u8>,
        mut requests: StreamReader<Vec<u8>>,
    ) -> W<Result<grpc::RpcStream, grpc::RpcError>> {
        requests.close_with(accessor)?;
        Ok(Err(grpc_denied()))
    }
}

fn bundle_denied() -> loader::BundleError {
    loader::BundleError {
        code: loader::BundleErrorCode::NotAllowlisted,
        message: "bundle not admitted".into(),
    }
}
impl loader::Host for CpythonHostState {
    fn list_admitted(&mut self) -> W<Vec<loader::BundleDescriptor>> {
        Ok(Vec::new())
    }
    fn describe(&mut self, _: String) -> W<Result<loader::BundleDescriptor, loader::BundleError>> {
        Ok(Err(bundle_denied()))
    }
}
impl loader::HostBundleHandle for CpythonHostState {
    fn info(&mut self, _: Resource<loader::BundleHandle>) -> W<loader::LoadedBundleInfo> {
        Err(wasmtime::Error::msg("invalid bundle handle"))
    }
    fn lookup_symbol(
        &mut self,
        _: Resource<loader::BundleHandle>,
        _: String,
    ) -> W<Option<loader::SymbolExport>> {
        Ok(None)
    }
    fn drop(&mut self, _: Resource<loader::BundleHandle>) -> W<()> {
        Ok(())
    }
}
impl<T: Send + 'static> loader::HostWithStore<T> for CpythonHostData {
    async fn request_bundle(
        _: &Accessor<T, Self>,
        _: String,
        _: Option<String>,
    ) -> W<Result<Resource<loader::BundleHandle>, loader::BundleError>> {
        Ok(Err(bundle_denied()))
    }
}
impl<T: Send + 'static> loader::HostBundleHandleWithStore<T> for CpythonHostData {
    async fn read_relocatable_image(
        _: &Accessor<T, Self>,
        _: Resource<loader::BundleHandle>,
        _: u64,
        _: u64,
    ) -> W<Result<Vec<u8>, loader::BundleError>> {
        Ok(Err(bundle_denied()))
    }
}

fn secret_denied() -> vault::SecretError {
    vault::SecretError {
        code: vault::SecretErrorCode::PolicyDenied,
        message: "vault access not granted".into(),
    }
}

type SecretResource = Resource<vault::SecretHandle>;
type AuthRequest = Resource<vault::AuthenticatedHttpRequest>;

impl vault::Host for CpythonHostState {
    fn list_available(&mut self) -> W<Vec<vault::SecretMetadata>> {
        Ok(Vec::new())
    }
    fn acquire(&mut self, _: String) -> W<Result<SecretResource, vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
}
impl vault::HostSecretHandle for CpythonHostState {
    fn metadata(&mut self, _: SecretResource) -> W<vault::SecretMetadata> {
        Err(wasmtime::Error::msg("invalid secret handle"))
    }
    fn drop(&mut self, _: SecretResource) -> W<()> {
        Ok(())
    }
}
impl<T: Send + 'static> vault::HostSecretHandleWithStore<T> for CpythonHostData {
    async fn resolve_named_bytes_read_only(
        _: &Accessor<T, Self>,
        _: SecretResource,
    ) -> W<Result<Vec<u8>, vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
}
impl vault::HostAuthenticatedHttpRequest for CpythonHostState {
    fn new(&mut self, _: vault::HttpMethod, _: String) -> W<AuthRequest> {
        Err(wasmtime::Error::msg("vault access not granted"))
    }
    fn set_header(
        &mut self,
        _: AuthRequest,
        _: String,
        _: Vec<u8>,
    ) -> W<Result<(), vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
    fn inject_secret_header(
        &mut self,
        _: AuthRequest,
        _: String,
        _: SecretResource,
        _: vault::SecretInjectionFormat,
        _: Option<String>,
    ) -> W<Result<(), vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
    fn set_body(&mut self, _: AuthRequest, _: Vec<u8>) -> W<Result<(), vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
    fn set_timeout_ms(&mut self, _: AuthRequest, _: u64) -> W<()> {
        Err(wasmtime::Error::msg("invalid authenticated request"))
    }
    fn drop(&mut self, _: AuthRequest) -> W<()> {
        Ok(())
    }
}
impl<T: Send + 'static> vault::HostAuthenticatedHttpRequestWithStore<T> for CpythonHostData {
    async fn send(
        _: &Accessor<T, Self>,
        _: AuthRequest,
        _: u64,
    ) -> W<Result<vault::HttpResponse, vault::SecretError>> {
        Ok(Err(secret_denied()))
    }
}

/// Evaluation result returned by [`LiveCpythonGuest::eval_cell`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpythonEvalOutcome {
    pub cell_id: u64,
    pub execution_count: u64,
    pub ok: bool,
    pub value: i64,
    pub stdout: String,
    pub stderr: String,
    pub summary: String,
    /// `true` when combined stdout + stderr exceeded the session's `max_output_bytes` cap
    /// (`DEFAULT_MAX_OUTPUT_BYTES` = `4 MiB` by default) and trailing output was truncated.
    pub truncated: bool,
    /// Deterministic Wasm fuel consumed by this turn (`0` on epoch-only engines).
    pub fuel_consumed: u64,
}

/// Alias matching roadmap terminology for [`CpythonEvalOutcome`].
pub type CpythonEvalOutput = CpythonEvalOutcome;

/// Truthful live session telemetry snapshot returned by [`LiveCpythonGuest::telemetry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpythonTelemetry {
    pub uptime_ns: u64,
    pub cells_executed: u64,
    /// Increased after every successful hard Store replacement.
    pub store_generation: u64,
    pub last_value: i64,
    /// Live Wasm linear memory size in bytes (read directly from Wasmtime `memory.data_size(&store)`
    /// for dynamic guests or Wasmtime's `ResourceLimiter` tracker for Component guests).
    pub linear_memory_bytes: u64,
    /// Active per-session Wasmtime `ResourceLimiter` linear-memory ceiling in bytes.
    pub linear_memory_limit_bytes: u64,
    /// Peak Wasm linear memory size observed by the `ResourceLimiter` during this session.
    pub peak_linear_memory_bytes: u64,
    pub heap_allocated_bytes: u64,
    pub heap_capacity_bytes: u64,
    /// `true` if the most recent completed cell truncated combined stdout + stderr output.
    pub output_truncated: bool,
    /// Monotonic cumulative count of completed cells whose output exceeded `max_output_bytes`
    /// since session creation, including across namespace resets.
    pub truncated_cell_count: u64,
    /// `true` when deterministic Wasm fuel metering is enabled on this session's engine.
    pub fuel_enabled: bool,
    /// Cumulative Wasm fuel consumed across turns on this session (`0` on epoch-only engines).
    pub total_fuel_consumed: u64,
    /// Active per-turn automatic wall-clock timeout in milliseconds (`0` = disabled).
    pub turn_timeout_ms: u64,
}

/// Alias matching LIVE-02 telemetry terminology for [`CpythonTelemetry`].
pub type SessionTelemetry = CpythonTelemetry;

/// Alias matching Gate 2A terminology for [`CpythonTelemetry`].
pub type CpythonGuestTelemetry = CpythonTelemetry;

const FROZEN_SEALED_SHA256: &str =
    "1637273678b376fcd3a572ebad1a5ffdc9b045a2c17b02e4c724a188d4a080f4";

enum SealedPre {
    Kernel(KernelWorldPre<CpythonHostState>),
    Gate2a(repl_bindings::CpythonReplPre<CpythonHostState>),
    Frozen(frozen_v002::FrozenCpythonPre<CpythonHostState>),
}

fn is_kernel_component(component: &Component) -> bool {
    component
        .get_export_index(None, "parru:repl/session@0.3.0")
        .is_some()
}

impl SealedPre {
    // Already-linked instances are supplied by the trusted pre-instantiation
    // cache. Select by the export type, never retry a failed kernel as legacy.
    fn new(pre: &InstancePre<CpythonHostState>) -> W<Self> {
        use wasmtime::component::types::ComponentItem;
        if is_kernel_component(pre.component()) {
            return KernelWorldPre::new(pre.clone()).map(Self::Kernel);
        }
        let engine = pre.engine();
        let ty = pre.component().component_type();
        if let Some(ComponentItem::ComponentInstance(repl)) = ty
            .get_export(engine, "parru:repl/session@0.2.0")
            .map(|e| e.ty)
            && let Some(ComponentItem::ComponentFunc(eval)) =
                repl.get_export(engine, "eval-native").map(|e| e.ty)
            && eval.params().len() == 2
        {
            return frozen_v002::FrozenCpythonPre::new(pre.clone()).map(Self::Frozen);
        }
        repl_bindings::CpythonReplPre::new(pre.clone()).map(Self::Gate2a)
    }

    fn instantiate(
        &self,
        store: &mut Store<CpythonHostState>,
        rt: &tokio::runtime::Runtime,
    ) -> W<SealedBindings> {
        match self {
            Self::Kernel(pre) => rt
                .block_on(pre.instantiate_async(store))
                .map(SealedBindings::Kernel),
            Self::Gate2a(pre) => pre.instantiate(store).map(SealedBindings::Gate2a),
            Self::Frozen(pre) => pre.instantiate(store).map(SealedBindings::Frozen),
        }
    }
}

enum SealedBindings {
    Kernel(KernelWorld),
    Gate2a(CpythonRepl),
    Frozen(frozen_v002::FrozenCpython),
}

use repl_bindings::exports::parru::repl::session::{
    CpythonEvalResponse as NativeEval, CpythonTelemetry as NativeTelemetry,
};

// Preserve WIT failures as a separate result from a failed driver or a trap.
// Only the latter require replacing the Store.
type SessionCall<R> = W<Result<R, session::SessionError>>;

fn kernel_call<R>(
    rt: &tokio::runtime::Runtime,
    store: &mut Store<CpythonHostState>,
    call: impl AsyncFnOnce(&Accessor<CpythonHostState>) -> SessionCall<R>,
) -> SessionCall<R> {
    let turn = WitTurn::capture(store.data());
    rt.block_on(async {
        tokio::select! {
            result = store.run_concurrent(call) => result?,
            () = turn.interrupted() => {
                if turn.expired() { turn.timeout.store(true, Ordering::Release); }
                Err(wasmtime::Error::msg("CPython turn interrupted"))
            }
        }
    })
}

impl SealedBindings {
    fn initialize(
        &self,
        store: &mut Store<CpythonHostState>,
        rt: &tokio::runtime::Runtime,
    ) -> SessionCall<()> {
        match self {
            Self::Kernel(world) => kernel_call(rt, store, async |accessor| {
                world.parru_repl_session().call_init_session(accessor).await
            }),
            Self::Gate2a(world) => {
                let repl = world.parru_repl_session();
                repl.call_cancel(&mut *store, 0)?;
                repl.call_eval_native(store, 0, "", "<boot>")?;
                Ok(Ok(()))
            }
            Self::Frozen(world) => {
                let repl = world.parru_repl_session();
                repl.call_cancel(&mut *store, 0)?;
                repl.call_eval_native(store, 0, "")?;
                Ok(Ok(()))
            }
        }
    }

    fn eval(
        &self,
        store: &mut Store<CpythonHostState>,
        rt: &tokio::runtime::Runtime,
        cell_id: u64,
        code: String,
        filename: String,
    ) -> SessionCall<NativeEval> {
        match self {
            Self::Gate2a(world) => Ok(Ok(world
                .parru_repl_session()
                .call_eval_native(store, cell_id, &code, &filename)?)),
            Self::Frozen(world) => {
                let r = world
                    .parru_repl_session()
                    .call_eval_native(store, cell_id, &code)?;
                Ok(Ok(NativeEval {
                    ok: r.ok,
                    pad: r.pad,
                    cell_id: r.cell_id,
                    execution_count: r.execution_count,
                    value: r.value,
                    stdout: r.stdout,
                    stderr: r.stderr,
                    summary: r.summary,
                }))
            }
            Self::Kernel(world) => {
                let request = session::EvalRequest {
                    cell_id,
                    code,
                    filename: Some(filename),
                    channel_token: None,
                    store_history: true,
                    silent: false,
                };
                let result = kernel_call(rt, store, async |accessor| {
                    world
                        .parru_repl_session()
                        .call_eval_cell(accessor, request)
                        .await
                })?;
                Ok(result.map(|r| {
                    let summary = if !r.summary.is_empty() {
                        r.summary
                    } else if let Some(exception) = r.exception {
                        format!("{}: {}", exception.exception_type, exception.message)
                    } else {
                        r.result_repr.unwrap_or_default()
                    };
                    NativeEval {
                        ok: i32::from(!r.succeeded || r.cancelled),
                        pad: 0,
                        value: r.value,
                        cell_id: r.cell_id,
                        execution_count: r.execution_count,
                        stdout: r.stdout,
                        stderr: r.stderr,
                        summary,
                    }
                }))
            }
        }
    }

    fn reset(
        &self,
        store: &mut Store<CpythonHostState>,
        rt: &tokio::runtime::Runtime,
        clear_namespace: bool,
    ) -> SessionCall<u32> {
        match self {
            Self::Gate2a(world) => Ok(Ok(world
                .parru_repl_session()
                .call_reset_state(store, clear_namespace.into())?)),
            Self::Frozen(world) => Ok(Ok(world
                .parru_repl_session()
                .call_reset_state(store, clear_namespace.into())?)),
            Self::Kernel(world) => {
                let options = session::ResetOptions {
                    clear_namespace,
                    clear_history: false,
                    run_gc: false,
                    unload_dynamic_bundles: false,
                };
                Ok(kernel_call(rt, store, async |accessor| {
                    world
                        .parru_repl_session()
                        .call_reset_state(accessor, options)
                        .await
                })?
                .map(|()| 0))
            }
        }
    }

    fn telemetry(
        &self,
        store: &mut Store<CpythonHostState>,
        rt: &tokio::runtime::Runtime,
        last_value: i64,
    ) -> W<NativeTelemetry> {
        match self {
            Self::Gate2a(world) => world.parru_repl_session().call_telemetry_native(store),
            Self::Frozen(world) => {
                let t = world.parru_repl_session().call_telemetry_native(store)?;
                Ok(NativeTelemetry {
                    uptime_ns: t.uptime_ns,
                    cells_executed: t.cells_executed,
                    last_value: t.last_value,
                    linear_memory_bytes: t.linear_memory_bytes,
                    heap_allocated_bytes: t.heap_allocated_bytes,
                    heap_capacity_bytes: t.heap_capacity_bytes,
                })
            }
            Self::Kernel(world) => {
                let t = rt.block_on(world.parru_repl_session().call_telemetry(store))?;
                let heap = t.l4_arenas.iter().find(|a| a.name == "cpython");
                Ok(NativeTelemetry {
                    uptime_ns: t.warm_store_uptime_ns,
                    cells_executed: t.cells_executed,
                    last_value,
                    linear_memory_bytes: t.linear_memory_bytes,
                    heap_allocated_bytes: heap.map_or(0, |a| a.allocated_bytes),
                    heap_capacity_bytes: heap.map_or(0, |a| a.capacity_bytes),
                })
            }
        }
    }
}

/// Reusable Wasmtime `53.0.0-dev` engine & linker for freestanding CPython `3.15.3` guests.
pub struct CpythonGuestRuntime {
    engine: Engine,
    linker: Linker<CpythonHostState>,
}

impl CpythonGuestRuntime {
    pub fn new() -> Result<Self, String> {
        Self::new_with_policy(EngineIsaPolicy::core_strict())
    }

    pub fn new_with_policy(policy: EngineIsaPolicy) -> Result<Self, String> {
        Self::new_with_options(policy, false)
    }

    /// Create a freestanding CPython runtime with deterministic fuel metering enabled
    /// (`consume_fuel(true)`), allowing `set_turn_fuel(...)` to enforce per-turn step budgets.
    pub fn new_with_fuel(policy: EngineIsaPolicy) -> Result<Self, String> {
        Self::new_with_options(policy, true)
    }

    pub fn new_with_options(policy: EngineIsaPolicy, consume_fuel: bool) -> Result<Self, String> {
        let mut cfg = if consume_fuel {
            engine_config_with_fuel(policy)
        } else {
            engine_config_epoch_only(policy)
        };
        cfg.wasm_wide_arithmetic(true);
        cfg.wasm_component_model_async(true);
        cfg.wasm_component_model_more_async_builtins(true);
        let engine = Engine::new(&cfg).map_err(|e| format!("cpython engine init: {e}"))?;
        let linker = Self::build_linker(&engine)?;
        Ok(Self { engine, linker })
    }

    pub(crate) fn build_kernel_linker(engine: &Engine) -> Result<Linker<CpythonHostState>, String> {
        let mut linker = Linker::new(engine);
        add_kernel_shared_imports_to_linker(&mut linker, |host| host)
            .map_err(|e| format!("link kernel imports: {e:#}"))?;
        Ok(linker)
    }

    /// Gate 2A linker retained for callers caching checked-read Components.
    pub fn build_linker(engine: &Engine) -> Result<Linker<CpythonHostState>, String> {
        Self::build_legacy_linker(engine, false)
    }

    pub(crate) fn build_frozen_linker(engine: &Engine) -> Result<Linker<CpythonHostState>, String> {
        Self::build_legacy_linker(engine, true)
    }

    fn build_legacy_linker(
        engine: &Engine,
        frozen: bool,
    ) -> Result<Linker<CpythonHostState>, String> {
        let mut linker: Linker<CpythonHostState> = Linker::new(engine);

        linker
            .instance("wasi:clocks/monotonic-clock@0.3.3")
            .and_then(|mut inst| {
                inst.func_wrap(
                    "now",
                    |store: StoreContextMut<'_, CpythonHostState>, _: ()| {
                        Ok((store.data().monotonic_now_ns(),))
                    },
                )
            })
            .map_err(|e| format!("link wasi:clocks/monotonic-clock@0.3.3: {e}"))?;

        linker
            .instance("wasi:clocks/system-clock@0.3.3")
            .and_then(|mut inst| {
                inst.func_wrap(
                    "now-unix-ns",
                    |_store: StoreContextMut<'_, CpythonHostState>, _: ()| Ok((unix_now_ns(),)),
                )
            })
            .map_err(|e| format!("link wasi:clocks/system-clock@0.3.3: {e}"))?;

        linker
            .instance("wasi:random/random@0.3.3")
            .and_then(|mut inst| {
                inst.func_wrap(
                    "get-random-u64",
                    |mut store: StoreContextMut<'_, CpythonHostState>, _: ()| {
                        Ok((store.data_mut().next_random_u64(),))
                    },
                )
            })
            .map_err(|e| format!("link wasi:random/random@0.3.3: {e}"))?;

        if frozen {
            frozen_channel::add_to_linker::<_, CpythonHostData>(&mut linker, |s| s)
        } else {
            patchfs_bindings::PatchfsHost::add_to_linker::<_, CpythonHostData>(&mut linker, |s| s)
        }
        .map_err(|e| format!("link parru:patchfs/channel@0.2.0: {e}"))?;

        runtime_io_bindings::RuntimeIoHost::add_to_linker::<
            _,
            wasmtime::component::HasSelf<CpythonHostState>,
        >(&mut linker, |s| s)
        .map_err(|e| format!("link parru:runtime/io@0.2.0: {e}"))?;

        Ok(linker)
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn linker(&self) -> &Linker<CpythonHostState> {
        &self.linker
    }

    pub fn instantiate_bytes(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_bytes_with_limits(
            wasm_bytes,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            GuestSessionLimits::default(),
        )
    }

    pub fn instantiate_bytes_with_limits(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|e| format!("compile parru-cpython-guest.wasm: {e}"))?;
        let selected;
        let linker = if is_kernel_component(&component) {
            selected = Self::build_kernel_linker(&self.engine)?;
            &selected
        } else if crate::host::sha256_hex_bytes(wasm_bytes) == FROZEN_SEALED_SHA256 {
            selected = Self::build_frozen_linker(&self.engine)?;
            &selected
        } else {
            &self.linker
        };
        let pre = linker
            .instantiate_pre(&component)
            .map_err(|e| format!("link parru-cpython-guest.wasm: {e:#}"))?;
        Self::instantiate_from_pre_with_limits(
            &self.engine,
            &pre,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )
    }

    /// Instantiate a sealed Component CPython guest against an external shared
    /// [`PatchFsEngine`] by channel name (resolving or creating the channel without
    /// opening a second PatchFS instance; fixes `LIVE-04` split-brain).
    pub fn instantiate_bytes_with_shared_patchfs(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_name: &str,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let channel_id = resolve_or_create_channel(&patchfs, channel_name)?;
        self.instantiate_bytes_with_limits(
            wasm_bytes,
            patchfs,
            channel_id,
            channel_name.to_owned(),
            redactor,
            limits,
        )
    }

    pub fn instantiate_from_pre(
        engine: &Engine,
        pre: &wasmtime::component::InstancePre<CpythonHostState>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        Self::instantiate_from_pre_with_limits(
            engine,
            pre,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            GuestSessionLimits::default(),
        )
    }

    pub fn instantiate_from_pre_with_limits(
        engine: &Engine,
        pre: &wasmtime::component::InstancePre<CpythonHostState>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let pre = Arc::new(
            SealedPre::new(pre).map_err(|err| format!("bind CPython Component: {err:#}"))?,
        );
        let ch_name = channel_name.into();
        let fuel_enabled = engine_has_fuel(engine);
        let turn_fuel = Arc::new(AtomicU64::new(DEFAULT_CPYTHON_TURN_FUEL));
        let cancel_requested = Arc::new(AtomicBool::new(false));
        let soft_interrupt_requested = Arc::new(AtomicBool::new(false));
        let turn_timeout_ms = Arc::new(AtomicU64::new(limits.normalized_timeout_ms()));
        let turn_deadline = Arc::new(Mutex::new(None));
        let timed_out = Arc::new(AtomicBool::new(false));
        let max_output_bytes = Arc::new(AtomicUsize::new(limits.max_output_bytes));
        let last_output_truncated = Arc::new(AtomicBool::new(false));
        let truncated_cell_count = Arc::new(AtomicU64::new(0));
        let memory_limiter = Arc::new(SessionMemoryLimiterState::from_limits(&limits)?);
        let backing_capacity_bytes = Arc::new(AtomicUsize::new(
            parru_vm_alloc::MemoryBackingConfig::default().capacity_bytes,
        ));
        let readonly_zip_cache = Arc::new(RwLock::new(HashMap::new()));
        let extra_redactor: crate::net_http::SharedExtraRedactor = Arc::new(RwLock::new(None));
        let fs_acl = Arc::new(RwLock::new(default_guest_fs_acl()));
        let fs_acl_generation = Arc::new(AtomicU64::new(0));
        let host_functions = Arc::new(RwLock::new(HostFunctionRegistry::default()));
        let active_channel = Arc::new(RwLock::new((channel_id, ch_name.clone())));
        let http_broker = Arc::new(Mutex::new(
            HostHttpBroker::new(
                crate::net_tls::NetworkTlsPolicy::disabled(),
                redactor.clone(),
                extra_redactor.clone(),
            )
            .map_err(|e| e.message)?,
        ));
        let session = ComponentSession {
            http_broker,
            active_turn_seq: Arc::default(),
            wit_callbacks: Arc::new(Mutex::new(WitCallbackRegistry::new(limits.callback_limits))),
            patchfs,
            active_channel,
            channel_name: ch_name,
            engine: engine.clone(),
            pre,
            redactor,
            extra_redactor,
            fuel_enabled,
            turn_fuel,
            total_fuel_consumed: Arc::new(AtomicU64::new(0)),
            cancel_requested,
            soft_interrupt_requested,
            turn_timeout_ms,
            turn_deadline,
            timed_out,
            max_output_bytes,
            last_output_truncated,
            truncated_cell_count,
            memory_limiter,
            backing_capacity_bytes,
            max_instances: limits.max_instances,
            readonly_zip_cache,
            fs_acl,
            fs_acl_generation,
            host_functions,
            turns: Arc::default(),
        };
        let worker = ComponentWorker::start(session.clone())?;
        Ok(LiveCpythonGuest::Component(LiveComponentCpythonGuest {
            session,
            worker: Arc::new(worker),
            ephemeral_guard: Arc::new(Mutex::new(None)),
        }))
    }

    pub fn instantiate_file(
        &self,
        path: &Path,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        self.instantiate_bytes(&bytes, patchfs, channel_id, channel_name, redactor)
    }
}

pub(crate) mod patchfs_host_ops {
    use super::{CpythonHostState, RawDirEntry, RawStat, pfs_iface};
    use pfs_iface::Host;

    pub fn open(s: &mut CpythonHostState, path: String, flags: u32) -> i64 {
        Host::open(s, path, flags)
    }
    pub fn close(s: &mut CpythonHostState, handle: i64) -> i32 {
        Host::close(s, handle)
    }
    pub fn read(
        s: &mut CpythonHostState,
        handle: i64,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, i32> {
        Host::read(s, handle, offset, max_len)
    }
    pub fn splice(
        s: &mut CpythonHostState,
        handle: i64,
        offset: u64,
        delete_len: u64,
        data: Vec<u8>,
    ) -> i64 {
        Host::splice(s, handle, offset, delete_len, data)
    }
    pub fn truncate(s: &mut CpythonHostState, handle: i64, new_size: u64) -> i32 {
        Host::truncate(s, handle, new_size)
    }
    pub fn fdatasync(s: &mut CpythonHostState, handle: i64) -> i32 {
        Host::fdatasync(s, handle)
    }
    pub fn stat_raw(s: &mut CpythonHostState, path: String) -> RawStat {
        Host::stat_raw(s, path)
    }
    pub fn fstat_raw(s: &mut CpythonHostState, handle: i64) -> RawStat {
        Host::fstat_raw(s, handle)
    }
    pub fn unlink(s: &mut CpythonHostState, path: String) -> i32 {
        Host::unlink(s, path)
    }
    pub fn mkdir(s: &mut CpythonHostState, path: String) -> i32 {
        Host::mkdir(s, path)
    }
    pub fn rmdir(s: &mut CpythonHostState, path: String) -> i32 {
        Host::rmdir(s, path)
    }
    pub fn rename(s: &mut CpythonHostState, old_path: String, new_path: String) -> i32 {
        Host::rename(s, old_path, new_path)
    }
    pub fn listdir_count(s: &mut CpythonHostState, path: String) -> i64 {
        Host::listdir_count(s, path)
    }
    pub fn listdir_entry(s: &mut CpythonHostState, path: String, index: i64) -> RawDirEntry {
        Host::listdir_entry(s, path, index)
    }
}

pub(crate) mod runtime_io_host_ops {
    use super::{CpythonHostState, runtime_io_bindings};
    use runtime_io_bindings::parru::runtime::io::{ChildWaitResult, Host};

    pub fn write_bytes(s: &mut CpythonHostState, kind: i32, data: Vec<u8>) -> i64 {
        Host::write_bytes(s, kind, data)
    }
    pub fn read_stdin(s: &mut CpythonHostState, max_len: u64) -> Vec<u8> {
        Host::read_stdin(s, max_len)
    }
    pub fn sleep_ns(s: &mut CpythonHostState, ns: u64) {
        Host::sleep_ns(s, ns)
    }
    pub fn child_spawn(
        s: &mut CpythonHostState,
        argv_json: String,
        cwd: String,
        env_json: String,
        sys_path_json: String,
    ) -> i64 {
        Host::child_spawn(s, argv_json, cwd, env_json, sys_path_json)
    }
    pub fn child_stdin_write(s: &mut CpythonHostState, handle: i64, data: Vec<u8>) -> i64 {
        Host::child_stdin_write(s, handle, data)
    }
    pub fn child_stdin_close(s: &mut CpythonHostState, handle: i64) -> i32 {
        Host::child_stdin_close(s, handle)
    }
    pub fn child_poll(s: &mut CpythonHostState, handle: i64) -> i32 {
        Host::child_poll(s, handle)
    }
    pub fn child_wait(s: &mut CpythonHostState, handle: i64) -> ChildWaitResult {
        Host::child_wait(s, handle)
    }
}

pub(crate) fn write_workspace_file_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    path: &str,
    bytes: &[u8],
) -> Result<(), String> {
    let bp = normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
    let key = encode_byte_path(&bp);
    if is_immutable_lib_zip(&key) {
        readonly_zip_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    ensure_parent_dirs(&mut pfs, channel_id, &bp, &cancel)
        .map_err(|e| format!("patchfs mkdir parents for {path}: {e}"))?;
    pfs.upsert_path(
        channel_id,
        &bp,
        bytes,
        change_meta("host-stage-file"),
        &cancel,
    )
    .map(|_| ())
    .map_err(|e| format!("patchfs write {path}: {e}"))
}

pub(crate) fn write_workspace_files_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    entries: &[(&str, &[u8])],
) -> Result<usize, String> {
    if entries.is_empty() {
        return Ok(0);
    }
    let cancel = CancellationToken::default();
    let mut parsed_entries: Vec<(BytePath, &[u8])> = Vec::with_capacity(entries.len());
    for (path, bytes) in entries {
        let bp =
            normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
        let fkey = encode_byte_path(&bp);
        if is_immutable_lib_zip(&fkey) {
            readonly_zip_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&fkey);
        }
        parsed_entries.push((bp, *bytes));
    }
    let mut pfs = lock_unpoisoned(patchfs);
    pfs.upsert_batch(
        channel_id,
        &parsed_entries,
        change_meta("host-stage-batch"),
        &cancel,
    )
    .map_err(|e| format!("patchfs write batch: {e}"))?;
    Ok(entries.len())
}

pub(crate) fn append_workspace_file_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    path: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<usize, String> {
    let bp = normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
    let key = encode_byte_path(&bp);
    if is_immutable_lib_zip(&key) {
        readonly_zip_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    let stat = pfs
        .stat_path(channel_id, &bp)
        .map_err(|e| format!("patchfs read {path}: {e}"))?;
    if stat.kind != NodeKind::ByteStream {
        return Err(format!("patchfs append {path}: target is not a file"));
    }
    let new_len = stat
        .byte_length
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| format!("patchfs_write_b64 append exceeds {max_bytes} bytes"))?;
    if new_len > max_bytes as u64 {
        return Err(format!(
            "patchfs_write_b64 append exceeds {max_bytes} bytes"
        ));
    }
    if !bytes.is_empty() {
        pfs.splice_bytes(
            channel_id,
            &bp,
            parru_os::patchfs::ByteSplice::insert(stat.byte_length, bytes.to_vec()),
            change_meta("host-append-file"),
            &cancel,
        )
        .map_err(|e| format!("patchfs append {path}: {e}"))?;
    }
    usize::try_from(new_len)
        .map_err(|_| format!("patchfs_write_b64 append exceeds {max_bytes} bytes"))
}

pub(crate) fn read_workspace_file_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    path: &str,
) -> Result<Vec<u8>, String> {
    let bp = normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
    let cancel = CancellationToken::default();
    let pfs = lock_unpoisoned(patchfs);
    pfs.read_bytes(channel_id, &bp, &cancel)
        .map_err(|e| format!("patchfs read {path}: {e}"))
}

pub(crate) fn read_workspace_file_with_rom_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    path: &str,
) -> Result<Vec<u8>, String> {
    let bp = normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
    let key = encode_byte_path(&bp);
    if let Some(buf) = readonly_zip_cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned()
    {
        return Ok((*buf).clone());
    }
    let cancel = CancellationToken::default();
    let pfs = lock_unpoisoned(patchfs);
    pfs.read_bytes(channel_id, &bp, &cancel)
        .map_err(|e| format!("patchfs read {path}: {e}"))
}

pub(crate) fn mount_readonly_rom_file_shared(
    readonly_zip_cache: &ReadonlyZipCache,
    path: &str,
    bytes: Arc<Vec<u8>>,
) -> Result<(), String> {
    let bp = normalize_guest_byte_path(path).map_err(|c| format!("invalid path ({c}): {path}"))?;
    if bp.is_root() {
        return Err(format!("cannot mount ROM file at root path: {path}"));
    }
    let key = encode_byte_path(&bp);
    readonly_zip_cache
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, bytes);
    Ok(())
}

pub(crate) fn cap_bytes_to_limit(bytes: &[u8], limit: usize) -> (&[u8], bool) {
    if bytes.len() <= limit {
        (bytes, false)
    } else if let Ok(s) = std::str::from_utf8(bytes) {
        (&s.as_bytes()[..s.floor_char_boundary(limit)], true)
    } else {
        (&bytes[..limit], true)
    }
}

pub(crate) fn mount_stdlib_zip_arc_shared(
    _patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    _channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    zip_bytes: Arc<Vec<u8>>,
) -> Result<(), String> {
    mount_readonly_rom_file_shared(readonly_zip_cache, "/lib/python315.zip", zip_bytes)
}

pub(crate) fn mount_stdlib_zip_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    zip_bytes: &[u8],
) -> Result<(), String> {
    mount_stdlib_zip_arc_shared(
        patchfs,
        channel_id,
        readonly_zip_cache,
        Arc::new(zip_bytes.to_vec()),
    )
}

pub(crate) fn mount_scientific_site_zip_arc_shared(
    _patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    _channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    zip_bytes: Arc<Vec<u8>>,
) -> Result<(), String> {
    mount_readonly_rom_file_shared(
        readonly_zip_cache,
        "/lib/site-packages/parru-scientific-site.zip",
        zip_bytes,
    )
}

pub(crate) fn mount_scientific_site_zip_shared(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    readonly_zip_cache: &ReadonlyZipCache,
    zip_bytes: &[u8],
) -> Result<(), String> {
    mount_scientific_site_zip_arc_shared(
        patchfs,
        channel_id,
        readonly_zip_cache,
        Arc::new(zip_bytes.to_vec()),
    )
}

struct LiveCpythonInner {
    store: Store<CpythonHostState>,
    bindings: SealedBindings,
    py_warmed: bool,
    last_value: i64,
}

/// Component-model freestanding CPython `3.15.3` `wasm64` guest handle.
#[derive(Clone)]
pub struct LiveComponentCpythonGuest {
    session: ComponentSession,
    worker: Arc<ComponentWorker>,
    /// Drop the Store and PatchFS references before removing the directory.
    ephemeral_guard: Arc<Mutex<Option<Arc<crate::warm_pool::StandbyDirGuard>>>>,
}

pub type CpythonGuest = LiveComponentCpythonGuest;

#[derive(Clone)]
struct ComponentSession {
    http_broker: Arc<Mutex<HostHttpBroker>>,
    active_turn_seq: Arc<AtomicU64>,
    wit_callbacks: Arc<Mutex<WitCallbackRegistry>>,
    patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    active_channel: Arc<RwLock<(ChannelId, String)>>,
    channel_name: String,
    engine: Engine,
    pre: Arc<SealedPre>,
    redactor: Arc<Redactor>,
    extra_redactor: crate::net_http::SharedExtraRedactor,
    fuel_enabled: bool,
    turn_fuel: Arc<AtomicU64>,
    total_fuel_consumed: Arc<AtomicU64>,
    cancel_requested: Arc<AtomicBool>,
    soft_interrupt_requested: Arc<AtomicBool>,
    turn_timeout_ms: Arc<AtomicU64>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
    timed_out: Arc<AtomicBool>,
    max_output_bytes: Arc<AtomicUsize>,
    last_output_truncated: Arc<AtomicBool>,
    truncated_cell_count: Arc<AtomicU64>,
    memory_limiter: Arc<SessionMemoryLimiterState>,
    backing_capacity_bytes: Arc<AtomicUsize>,
    max_instances: usize,
    readonly_zip_cache: ReadonlyZipCache,
    fs_acl: Arc<RwLock<PatchFsPathAcl>>,
    fs_acl_generation: Arc<AtomicU64>,
    host_functions: Arc<RwLock<HostFunctionRegistry>>,
    turns: Arc<TurnControl>,
}

type StoreJob =
    Box<dyn FnOnce(&ComponentSession, &mut LiveCpythonInner, &tokio::runtime::Runtime) + Send>;

/// Only this thread owns the Store, including during recovery and teardown.
/// Synchronous callers can be on a Tokio runtime themselves.
struct ComponentWorker {
    gate: Mutex<()>,
    jobs: Option<std::sync::mpsc::SyncSender<StoreJob>>,
    thread: Option<JoinHandle<()>>,
}

pub(crate) fn component_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("create CPython runtime: {e}"))
}

impl ComponentWorker {
    fn start(session: ComponentSession) -> Result<Self, String> {
        let (jobs, queue) = std::sync::mpsc::sync_channel::<StoreJob>(1);
        let (ready, startup) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("parru-cpython".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let init = component_runtime().and_then(|rt| {
                    let inner = session.build_inner(&rt)?;
                    Ok((rt, inner))
                });
                let (rt, mut inner) = match init {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                let _ = ready.send(Ok(()));
                for job in queue {
                    job(&session, &mut inner, &rt);
                }
                lock_unpoisoned(&session.http_broker).cancel_all_streams("CPython session closed");
                drop(inner);
                rt.shutdown_background();
            })
            .map_err(|e| format!("start CPython worker: {e}"))?;
        startup
            .recv()
            .map_err(|_| "CPython worker failed during startup")??;
        Ok(Self {
            gate: Mutex::new(()),
            jobs: Some(jobs),
            thread: Some(thread),
        })
    }

    fn call<R: Send + 'static>(
        &self,
        run: impl FnOnce(
            &ComponentSession,
            &mut LiveCpythonInner,
            &tokio::runtime::Runtime,
        ) -> Result<R, String>
        + Send
        + 'static,
    ) -> Result<R, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.jobs
            .as_ref()
            .ok_or("CPython worker closed")?
            .send(Box::new(move |session, inner, rt| {
                let _ = tx.send(run(session, inner, rt));
            }))
            .map_err(|_| "CPython worker stopped")?;
        rx.recv()
            .map_err(|_| "CPython worker stopped during request")?
    }

    fn sync_workspace(&self) -> Result<(), String> {
        self.call(|_, inner, _| {
            let host = inner.store.data_mut();
            host.sync_workspace()?;
            host.clear_dir_cache();
            Ok(())
        })
    }
}

impl Drop for ComponentWorker {
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

impl LiveComponentCpythonGuest {
    pub fn supports_wit_callbacks(&self) -> bool {
        matches!(&*self.session.pre, SealedPre::Kernel(_))
    }

    pub fn is_frozen_v002_core(&self) -> bool {
        false
    }

    fn callback_registry(&self) -> Result<&Mutex<WitCallbackRegistry>, String> {
        if !self.supports_wit_callbacks() {
            return Err("denied: WIT callbacks require a kernel Component".into());
        }
        Ok(&self.session.wit_callbacks)
    }

    pub fn set_wit_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitCallbackHandler>,
    ) -> Result<(), String> {
        WitCallbackRegistry::set_wit_callback_handler(self.callback_registry()?, names, handler)
    }

    pub fn set_wit_stream_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitStreamCallbackHandler>,
    ) -> Result<(), String> {
        WitCallbackRegistry::set_wit_stream_callback_handler(
            self.callback_registry()?,
            names,
            handler,
        )
    }

    pub fn register_host_resource(
        &self,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
    ) -> Result<(), String> {
        WitCallbackRegistry::register_host_resource(
            self.callback_registry()?,
            name,
            methods,
            handler,
        )
    }

    pub fn unregister_host_resource(&self, name: &str) -> Result<bool, String> {
        WitCallbackRegistry::unregister_host_resource(self.callback_registry()?, name)
    }

    fn update_http_policy(
        &self,
        update: impl FnOnce(&mut HostHttpBroker) -> Result<(), IpcError>,
    ) -> Result<(), String> {
        update(&mut lock_unpoisoned(&self.session.http_broker)).map_err(|e| e.message)
    }

    pub fn set_tls_policy(&self, policy: crate::net_tls::NetworkTlsPolicy) -> Result<(), String> {
        if !self.supports_wit_callbacks()
            && policy.tls_mode != crate::net_tls::TlsStackMode::Disabled
        {
            return Err("legacy sealed Component has no HTTP imports".into());
        }
        self.update_http_policy(|b| b.set_policy(policy))
    }

    pub fn tls_policy_json(&self) -> String {
        lock_unpoisoned(&self.session.http_broker).policy_json()
    }

    pub fn set_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        if !self.supports_wit_callbacks() && !rules.is_empty() {
            return Err("legacy sealed Component has no HTTP imports".into());
        }
        self.update_http_policy(|b| b.set_rules(rules))
    }

    pub fn enable_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        if !self.supports_wit_callbacks() && !rules.is_empty() {
            return Err("legacy sealed Component has no HTTP imports".into());
        }
        self.update_http_policy(|b| b.enable_rules(rules))
    }

    pub fn clear_http_rules(&self) {
        lock_unpoisoned(&self.session.http_broker).clear_rules();
    }

    pub fn http_rules(&self) -> Vec<crate::net_http::HttpRule> {
        lock_unpoisoned(&self.session.http_broker).rules().to_vec()
    }

    pub fn set_http_approval_callback(&self, cb: crate::net_http::HttpApprovalCallback) {
        lock_unpoisoned(&self.session.http_broker).set_approval_callback(cb);
    }

    pub fn clear_http_approval_callback(&self) {
        lock_unpoisoned(&self.session.http_broker).clear_approval_callback();
    }

    pub fn http_audit_log(&self) -> Vec<crate::net_http::HttpEgressAuditEntry> {
        lock_unpoisoned(&self.session.http_broker)
            .audit_log()
            .to_vec()
    }

    pub fn http_audit_log_json(&self) -> String {
        lock_unpoisoned(&self.session.http_broker).audit_log_json()
    }

    pub fn clear_http_audit_log(&self) {
        lock_unpoisoned(&self.session.http_broker).clear_audit_log();
    }

    fn enter(&self) -> Result<std::sync::MutexGuard<'_, ()>, String> {
        if self
            .worker
            .thread
            .as_ref()
            .is_some_and(|t| t.thread().id() == std::thread::current().id())
            || lock_unpoisoned(&self.session.wit_callbacks).in_flight != 0
        {
            return Err("busy: cannot re-enter the originating CPython session".into());
        }
        let guard = lock_unpoisoned(&self.worker.gate);
        self.session.turns.ensure_usable()?;
        Ok(guard)
    }
}

impl ComponentSession {
    fn session_error(&self, error: session::SessionError) -> String {
        let extra = self
            .extra_redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let message =
            redact_utf8_with_extra(&self.redactor, extra.as_deref(), error.message.as_bytes());
        format!("{:?}: {message}", error.code)
    }

    fn finish_call<R>(
        &self,
        inner: &mut LiveCpythonInner,
        rt: &tokio::runtime::Runtime,
        result: SessionCall<R>,
    ) -> Result<R, String> {
        match result {
            Ok(result) => result.map_err(|error| self.session_error(error)),
            Err(trap) => {
                self.recover(inner, rt)?;
                Err(format!("CPython session call trapped: {trap:#}"))
            }
        }
    }

    fn record_truncation(&self, truncated: bool) {
        self.last_output_truncated
            .store(truncated, Ordering::SeqCst);
        if truncated {
            let _ = self
                .truncated_cell_count
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    Some(n.saturating_add(1))
                });
        }
    }

    fn build_inner(&self, rt: &tokio::runtime::Runtime) -> Result<LiveCpythonInner, String> {
        let (id, name) = self.current_channel_pair();
        let mut state =
            CpythonHostState::new(self.patchfs.clone(), id, name, self.redactor.clone())
                .with_runtime(
                    self.engine.clone(),
                    self.pre.clone(),
                    self.turn_fuel.clone(),
                    self.cancel_requested.clone(),
                    self.turn_deadline.clone(),
                    self.timed_out.clone(),
                    self.max_output_bytes.clone(),
                    self.last_output_truncated.clone(),
                    self.memory_limiter.clone(),
                    self.max_instances,
                    None,
                    0,
                    self.readonly_zip_cache.clone(),
                    self.extra_redactor.clone(),
                    self.fs_acl.clone(),
                    self.fs_acl_generation.clone(),
                    self.host_functions.clone(),
                );
        state.wit_callbacks = self.wit_callbacks.clone();
        state.attach_http_broker(self.http_broker.clone());
        state.active_turn_seq = self.active_turn_seq.clone();
        state.soft_interrupt_requested = self.soft_interrupt_requested.clone();
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| s.resource_limiter_mut());
        // Ignore unrelated Engine ticks during trusted instantiation.
        store.epoch_deadline_callback(|_| Ok(UpdateDeadline::Continue(1)));
        store.set_epoch_deadline(1);
        maybe_set_fuel(&mut store, DEFAULT_CPYTHON_TURN_FUEL)?;
        let bindings = self
            .pre
            .instantiate(&mut store, rt)
            .map_err(|e| format!("instantiate CPython Component: {e:#}"))?;
        install_epoch_deadline_callback(
            &mut store,
            self.cancel_requested.clone(),
            self.turn_deadline.clone(),
            self.timed_out.clone(),
        );
        store.set_epoch_deadline(1);
        maybe_set_fuel(&mut store, self.turn_fuel.load(Ordering::SeqCst))?;
        Ok(LiveCpythonInner {
            store,
            bindings,
            py_warmed: false,
            last_value: 0,
        })
    }

    fn advance_turn(&self) -> Result<u64, String> {
        self.active_turn_seq
            .try_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
            .map(|id| id + 1)
            .map_err(|_| "CPython turn IDs exhausted".into())
    }

    fn recover(
        &self,
        inner: &mut LiveCpythonInner,
        rt: &tokio::runtime::Runtime,
    ) -> Result<(), String> {
        self.turns.recover(|| {
            self.advance_turn()?;
            lock_unpoisoned(&self.wit_callbacks).rebuild()?;
            lock_unpoisoned(&self.http_broker).cancel_all_streams("CPython Store retired");
            inner.store.data_mut().sync_workspace()?;
            self.cancel_requested.store(false, Ordering::Release);
            self.soft_interrupt_requested
                .store(false, Ordering::Release);
            self.timed_out.store(false, Ordering::Release);
            *inner = self.build_inner(rt)?;
            Ok(())
        })
    }

    fn current_channel_id(&self) -> ChannelId {
        self.active_channel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    fn current_channel_pair(&self) -> (ChannelId, String) {
        self.active_channel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Thread-safe handle to a live warm freestanding CPython `3.15.3` `wasm64` guest
/// (either a sealed Component or an on-demand `dylink.0` dynamic core module).
#[derive(Clone)]
pub enum LiveCpythonGuest {
    Component(LiveComponentCpythonGuest),
    Dylink(crate::dylink_guest::DynamicCpythonGuest),
}

/// Alias matching roadmap terminology for [`LiveCpythonGuest`].
pub type CpythonGuestSession = LiveCpythonGuest;

/// Alias matching Gate 2A terminology for [`LiveCpythonGuest`].
pub type CpythonGuestInstance = LiveCpythonGuest;

impl LiveCpythonGuest {
    pub fn from_dylink(guest: crate::dylink_guest::DynamicCpythonGuest) -> Self {
        Self::Dylink(guest)
    }

    pub fn set_ephemeral_guard(&self, guard: crate::warm_pool::StandbyDirGuard) {
        match self {
            Self::Component(g) => {
                *lock_unpoisoned(&g.ephemeral_guard) = Some(Arc::new(guard));
            }
            Self::Dylink(g) => g.set_ephemeral_guard(guard),
        }
    }

    pub fn supports_wit_callbacks(&self) -> bool {
        match self {
            Self::Component(g) => g.supports_wit_callbacks(),
            Self::Dylink(g) => g.supports_wit_callbacks(),
        }
    }

    fn callback_registry(&self) -> Result<&Mutex<WitCallbackRegistry>, String> {
        match self {
            Self::Component(g) => g.callback_registry(),
            Self::Dylink(g) => g.callback_registry(),
        }
    }

    /// Does not acquire the Store lock. Safe to sample from a live callback.
    pub fn callback_usage(&self) -> Result<CallbackUsage, String> {
        Ok(lock_unpoisoned(self.callback_registry()?).usage())
    }

    /// Register a typed object with disjoint unary and streaming methods.
    pub fn register_host_resource_with_streams(
        &self,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
        streaming_methods: Vec<String>,
        stream_handler: WitStreamCallbackHandler,
    ) -> Result<(), String> {
        let streams = streaming_methods
            .into_iter()
            .map(|method| (method, stream_handler.clone()))
            .collect();
        WitCallbackRegistry::register_resource(
            self.callback_registry()?,
            name,
            methods,
            handler,
            streams,
        )
    }

    pub fn is_frozen_v002_core(&self) -> bool {
        match self {
            Self::Component(g) => g.is_frozen_v002_core(),
            Self::Dylink(g) => g.is_frozen_v002_core(),
        }
    }

    pub fn set_wit_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitCallbackHandler>,
    ) -> Result<(), String> {
        match self {
            Self::Component(g) => g.set_wit_callback_handler(names, handler),
            Self::Dylink(g) => g.set_wit_callback_handler(names, handler),
        }
    }

    pub fn set_wit_stream_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitStreamCallbackHandler>,
    ) -> Result<(), String> {
        match self {
            Self::Component(g) => g.set_wit_stream_callback_handler(names, handler),
            Self::Dylink(g) => g.set_wit_stream_callback_handler(names, handler),
        }
    }

    pub fn register_host_resource(
        &self,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
    ) -> Result<(), String> {
        match self {
            Self::Component(g) => g.register_host_resource(name, methods, handler),
            Self::Dylink(g) => g.register_host_resource(name, methods, handler),
        }
    }

    pub fn unregister_host_resource(&self, name: &str) -> Result<bool, String> {
        match self {
            Self::Component(g) => g.unregister_host_resource(name),
            Self::Dylink(g) => g.unregister_host_resource(name),
        }
    }

    pub fn supports_dynamic_linking(&self) -> bool {
        matches!(self, Self::Dylink(_))
    }

    pub fn backing_capacity_bytes(&self) -> usize {
        match self {
            Self::Component(g) => g.session.backing_capacity_bytes.load(Ordering::SeqCst),
            Self::Dylink(g) => g.backing_capacity_bytes(),
        }
    }

    pub(crate) fn set_backing_capacity_bytes(&self, capacity_bytes: usize) {
        match self {
            Self::Component(g) => g
                .session
                .backing_capacity_bytes
                .store(capacity_bytes, Ordering::SeqCst),
            Self::Dylink(g) => g.set_backing_capacity_bytes(capacity_bytes),
        }
    }

    /// Return the active per-session [`PatchFsPathAcl`] enforced on all guest FS ops.
    pub fn fs_acl(&self) -> PatchFsPathAcl {
        match self {
            Self::Component(g) => g
                .session
                .fs_acl
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            Self::Dylink(g) => g.fs_acl(),
        }
    }

    /// Replace the active per-session [`PatchFsPathAcl`] enforced on all guest FS ops.
    ///
    /// `/lib` and `/lib/**` remain unconditionally `ReadOnly` regardless of rules.
    pub fn set_fs_acl(&self, acl: PatchFsPathAcl) {
        match self {
            Self::Component(g) => {
                *g.session
                    .fs_acl
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = acl;
                g.session.fs_acl_generation.fetch_add(1, Ordering::SeqCst);
            }
            Self::Dylink(g) => g.set_fs_acl(acl),
        }
    }

    /// Create an immutable PatchFS snapshot on `channel` (defaults to the active channel).
    pub fn create_snapshot(
        &self,
        channel: Option<&str>,
        label: Option<String>,
    ) -> Result<SnapshotInfo, String> {
        match self {
            Self::Component(g) => {
                let _guard = g
                    .worker
                    .gate
                    .try_lock()
                    .map_err(|_| "cannot synchronize a busy CPython guest")?;
                g.worker.sync_workspace()?;
                let ch_name = channel
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| g.session.current_channel_pair().1);
                create_snapshot_shared(&g.session.patchfs, &ch_name, label)
            }
            Self::Dylink(g) => g.create_snapshot(channel, label),
        }
    }

    /// List recorded PatchFS snapshots (optionally scoped to `channel`).
    pub fn list_snapshots(&self, channel: Option<&str>) -> Result<Vec<SnapshotInfo>, String> {
        match self {
            Self::Component(g) => list_snapshots_shared(&g.session.patchfs, channel),
            Self::Dylink(g) => g.list_snapshots(channel),
        }
    }

    /// Non-destructive CoW snapshot restore by RFC 9562 `snapshot_uuid` string, preserving
    /// full DuckDB audit history and honoring the active [`PatchFsPathAcl`] when
    /// `include_inputs == false` (host-only `include_inputs == true` rolls back `/inputs/**` too).
    pub fn restore_snapshot(
        &self,
        channel: Option<&str>,
        snapshot_uuid: &str,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, String> {
        match self {
            Self::Component(g) => {
                let _guard = g.enter()?;
                g.worker.sync_workspace()?;
                let ch_name = channel
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| g.session.current_channel_pair().1);
                let acl = self.fs_acl();
                let mut pfs = lock_unpoisoned(&g.session.patchfs);
                let report = restore_snapshot_uuid_on_engine(
                    &mut pfs,
                    &ch_name,
                    snapshot_uuid,
                    Some(&acl),
                    include_inputs,
                )
                .map_err(|e| format!("restore_snapshot({snapshot_uuid}): {e}"))?;
                Ok(report)
            }
            Self::Dylink(g) => g.restore_snapshot(channel, snapshot_uuid, include_inputs),
        }
    }

    /// Non-destructive CoW snapshot restore by numeric `snapshot_id`.
    pub fn restore_snapshot_by_id(
        &self,
        channel: Option<&str>,
        snapshot_id: u64,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, String> {
        match self {
            Self::Component(g) => {
                let _guard = g.enter()?;
                g.worker.sync_workspace()?;
                let ch_name = channel
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| g.session.current_channel_pair().1);
                let acl = self.fs_acl();
                let mut pfs = lock_unpoisoned(&g.session.patchfs);
                let report = restore_snapshot_by_id_on_engine(
                    &mut pfs,
                    &ch_name,
                    snapshot_id,
                    Some(&acl),
                    include_inputs,
                )
                .map_err(|e| format!("restore_snapshot_by_id({snapshot_id}): {e}"))?;
                Ok(report)
            }
            Self::Dylink(g) => g.restore_snapshot_by_id(channel, snapshot_id, include_inputs),
        }
    }

    /// Algebraically unapply a recorded PatchFS [`ChangeId`] on `channel` (defaults to the
    /// active channel), preserving DuckDB audit history and enforcing the active [`PatchFsPathAcl`].
    pub fn unapply_change(
        &self,
        channel: Option<&str>,
        change_id: ChangeId,
    ) -> Result<UnapplyOutcome, String> {
        match self {
            Self::Component(g) => {
                let _guard = g.enter()?;
                g.worker.sync_workspace()?;
                let ch_name = channel
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| g.session.current_channel_pair().1);
                let acl = self.fs_acl();
                let mut pfs = lock_unpoisoned(&g.session.patchfs);
                let outcome = pfs
                    .unapply_change_on_channel_with_acl(&ch_name, change_id, &acl)
                    .map_err(|e| format!("unapply_change({}): {e}", change_id.to_hex()))?;
                Ok(outcome)
            }
            Self::Dylink(g) => g.unapply_change(channel, change_id),
        }
    }

    /// Convenience helper accepting a hex-encoded PatchFS `ChangeId`.
    pub fn unapply_change_hex(
        &self,
        channel: Option<&str>,
        change_id_hex: &str,
    ) -> Result<UnapplyOutcome, String> {
        let cid = ChangeId::from_hex(change_id_hex)
            .map_err(|e| format!("invalid change_id {change_id_hex:?}: {e}"))?;
        self.unapply_change(channel, cid)
    }

    /// Return the underlying shared `PatchFsEngine` `Arc` so host workspaces and
    /// kernels can share a single PatchFS instance without split-brain (`LIVE-04`).
    pub fn patchfs(&self) -> Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>> {
        match self {
            Self::Component(g) => Arc::clone(&g.session.patchfs),
            Self::Dylink(g) => g.patchfs(),
        }
    }

    /// Atomically rebind this live guest to another channel on the shared PatchFS
    /// engine (flushing dirty handles on the previous channel first).
    pub fn rebind_channel(
        &self,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
    ) -> Result<(), String> {
        let name = channel_name.into();
        match self {
            Self::Component(g) => {
                {
                    let pfs = lock_unpoisoned(&g.session.patchfs);
                    pfs.get_channel(channel_id)
                        .map_err(|e| format!("rebind channel '{name}': {e}"))?;
                }
                let _guard = g.enter()?;
                g.worker
                    .call(move |_, inner, _| inner.store.data_mut().set_channel_id(channel_id))?;
                *g.session
                    .active_channel
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (channel_id, name);
                Ok(())
            }
            Self::Dylink(g) => g.rebind_channel(channel_id, name),
        }
    }

    /// Look up an existing channel by name or token on the shared PatchFS engine
    /// and rebind this live guest to it.
    pub fn rebind_channel_by_name(&self, channel_name: &str) -> Result<ChannelId, String> {
        match self {
            Self::Component(g) => {
                let target = {
                    let pfs = lock_unpoisoned(&g.session.patchfs);
                    pfs.list_channels()
                        .map_err(|e| format!("list channels: {e}"))?
                        .into_iter()
                        .find(|c| c.name == channel_name || c.token == channel_name)
                        .ok_or_else(|| format!("unknown patchfs channel '{channel_name}'"))?
                };
                self.rebind_channel(target.id, target.name)?;
                Ok(target.id)
            }
            Self::Dylink(g) => g.rebind_channel_by_name(channel_name),
        }
    }

    pub fn active_channel_name(&self) -> String {
        match self {
            Self::Component(g) => g.session.current_channel_pair().1,
            Self::Dylink(g) => g.active_channel_name(),
        }
    }

    pub fn configure_dylink_bundles(
        &self,
        catalog: crate::dylink_guest::DylinkBundleCatalog,
        allowed_bundles: Option<std::collections::BTreeSet<String>>,
        auto_link: bool,
    ) -> Result<(), String> {
        match self {
            Self::Dylink(g) => {
                g.configure_dylink_bundles(catalog, allowed_bundles, auto_link);
                Ok(())
            }
            Self::Component(_) => Err(
                "sealed Component guest does not support dynamic linking; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    /// Update the active allowed bundle allowlist (and optionally `auto_link`) on a live session.
    pub fn update_allowed_bundles(
        &self,
        allowed_bundles: Option<std::collections::BTreeSet<String>>,
        auto_link: Option<bool>,
    ) -> Result<(), String> {
        match self {
            Self::Dylink(g) => {
                g.update_allowed_bundles(allowed_bundles, auto_link);
                Ok(())
            }
            Self::Component(_) => Err(
                "sealed Component guest does not support dynamic linking; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn allow_unsigned_guest_dlopen(&self) -> bool {
        match self {
            Self::Dylink(g) => g.allow_unsigned_guest_dlopen(),
            Self::Component(_) => false,
        }
    }

    pub fn set_allow_unsigned_guest_dlopen(&self, allow: bool) -> Result<(), String> {
        match self {
            Self::Dylink(g) => {
                g.set_allow_unsigned_guest_dlopen(allow);
                Ok(())
            }
            Self::Component(_) => Err(
                "sealed Component guest does not support dynamic linking; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn set_grpc_policy(
        &self,
        policy: crate::net_grpc::NetworkGrpcPolicy,
    ) -> Result<(), String> {
        match self {
            Self::Dylink(g) => g.set_grpc_policy(policy),
            Self::Component(_) => Err(
                "sealed Component guest does not support dual-stack gRPC; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn register_grpc_secret(&self, key: impl Into<String>, value: impl Into<String>) {
        if let Self::Dylink(g) = self {
            g.register_grpc_secret(key, value);
        }
    }

    pub fn register_grpc_loopback_handler(
        &self,
        authority: impl Into<String>,
        handler: crate::net_grpc::LoopbackGrpcHandler,
    ) {
        if let Self::Dylink(g) = self {
            g.register_grpc_loopback_handler(authority, handler);
        }
    }

    pub fn grpc_policy_json(&self) -> String {
        match self {
            Self::Dylink(g) => g.grpc_policy_json(),
            Self::Component(_) => crate::net_grpc::NetworkGrpcPolicy::disabled()
                .mode
                .as_str()
                .to_owned(),
        }
    }

    pub fn set_tls_policy(&self, policy: crate::net_tls::NetworkTlsPolicy) -> Result<(), String> {
        match self {
            Self::Dylink(g) => g.set_tls_policy(policy),
            Self::Component(g) => g.set_tls_policy(policy),
        }
    }

    pub fn tls_policy_json(&self) -> String {
        match self {
            Self::Dylink(g) => g.tls_policy_json(),
            Self::Component(g) => g.tls_policy_json(),
        }
    }

    pub fn set_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        match self {
            Self::Dylink(g) => g.set_http_rules(rules),
            Self::Component(g) => g.set_http_rules(rules),
        }
    }

    pub fn enable_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        match self {
            Self::Dylink(g) => g.enable_http_rules(rules),
            Self::Component(g) => g.enable_http_rules(rules),
        }
    }

    pub fn http_rules(&self) -> Vec<crate::net_http::HttpRule> {
        match self {
            Self::Dylink(g) => g.http_rules(),
            Self::Component(g) => g.http_rules(),
        }
    }

    pub fn clear_http_rules(&self) {
        match self {
            Self::Dylink(g) => g.clear_http_rules(),
            Self::Component(g) => g.clear_http_rules(),
        }
    }

    pub fn set_http_approval_callback(&self, cb: crate::net_http::HttpApprovalCallback) {
        match self {
            Self::Dylink(g) => g.set_http_approval_callback(cb),
            Self::Component(g) => g.set_http_approval_callback(cb),
        }
    }

    pub fn clear_http_approval_callback(&self) {
        match self {
            Self::Dylink(g) => g.clear_http_approval_callback(),
            Self::Component(g) => g.clear_http_approval_callback(),
        }
    }

    pub fn http_audit_log(&self) -> Vec<crate::net_http::HttpEgressAuditEntry> {
        match self {
            Self::Dylink(g) => g.http_audit_log(),
            Self::Component(g) => g.http_audit_log(),
        }
    }

    pub fn http_audit_log_json(&self) -> String {
        match self {
            Self::Dylink(g) => g.http_audit_log_json(),
            Self::Component(g) => g.http_audit_log_json(),
        }
    }

    pub fn clear_http_audit_log(&self) {
        match self {
            Self::Dylink(g) => g.clear_http_audit_log(),
            Self::Component(g) => g.clear_http_audit_log(),
        }
    }

    pub fn register_http_credential_provider(
        &self,
        provider: Arc<dyn crate::net_http::HttpCredentialProvider>,
    ) -> Result<(), String> {
        match self {
            Self::Dylink(g) => g.register_http_credential_provider(provider),
            Self::Component(g) if g.supports_wit_callbacks() => {
                lock_unpoisoned(&g.session.http_broker)
                    .register_credential_provider(provider)
                    .map_err(|e| e.message)
            }
            Self::Component(_) => Err("legacy sealed Component has no HTTP imports".into()),
        }
    }

    pub fn clear_http_credential_providers(&self) {
        match self {
            Self::Dylink(g) => g.clear_http_credential_providers(),
            Self::Component(g) => {
                lock_unpoisoned(&g.session.http_broker).clear_credential_providers()
            }
        }
    }

    /// Apply declarative `[http_policy]` and `[[http_rules]]` from `parru.toml` /
    /// `[tool.parru]` directly onto this live session's HTTP broker.
    pub fn apply_env_toml(&self, env_toml: &crate::uv_env::ParruEnvToml) -> Result<(), String> {
        match self {
            Self::Component(g) if g.supports_wit_callbacks() => {
                let mut broker = lock_unpoisoned(&g.session.http_broker);
                apply_env_toml_to_http_broker(&mut broker, env_toml)
            }
            Self::Dylink(g) => g.apply_env_toml(env_toml),
            Self::Component(_) => {
                if env_toml.resolved_http_rules().is_empty() {
                    Ok(())
                } else {
                    Err(
                        "sealed Component guest does not support host HTTP/TLS broker; use parru-cpython-dyn.wasm"
                            .to_owned(),
                    )
                }
            }
        }
    }

    /// Register a bounded Gate 2A host-function callback handler invoked via
    /// `child-spawn(["__parru_host_fn__", fn_name, ...])`.
    pub fn set_host_function_handler(&self, handler: HostFunctionHandler) {
        match self {
            Self::Component(g) => {
                g.session
                    .host_functions
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .set_handler(handler);
            }
            Self::Dylink(g) => g.set_host_function_handler(handler),
        }
    }

    /// Register a bounded, allowlist-scoped Gate 2A host-function callback handler
    /// with an explicit set of permitted function names (also reported in
    /// [`Self::describe_permissions`]).
    pub fn set_host_function_handler_with_names(
        &self,
        handler: HostFunctionHandler,
        allowed_names: impl IntoIterator<Item = String>,
    ) -> Result<(), String> {
        match self {
            Self::Component(g) => g
                .session
                .host_functions
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_handler_with_names(handler, allowed_names),
            Self::Dylink(g) => g.set_host_function_handler_with_names(handler, allowed_names),
        }
    }

    /// Clear any registered Gate 2A host-function callback handler (restoring
    /// default fail-closed `ERR_EPERM` behavior).
    pub fn clear_host_function_handler(&self) {
        match self {
            Self::Component(g) => {
                g.session
                    .host_functions
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
            Self::Dylink(g) => g.clear_host_function_handler(),
        }
    }

    /// Return the sorted list of explicitly allowlisted host-function callback names.
    pub fn host_function_names(&self) -> Vec<String> {
        match self {
            Self::Component(g) => g
                .session
                .host_functions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .function_names(),
            Self::Dylink(g) => g.host_function_names(),
        }
    }

    /// Return a complete, value-free structured summary of ALL active session
    /// permissions (FS ACL, HTTP rules/providers, limits, durability, host functions).
    pub fn describe_permissions(&self) -> SessionPermissionsSummary {
        match self {
            Self::Dylink(g) => g.describe_permissions(),
            Self::Component(g) => {
                let (durability_mode, max_workspace_bytes) = {
                    let pfs = lock_unpoisoned(&g.session.patchfs);
                    (
                        pfs.durability_mode().as_str().to_owned(),
                        pfs.max_workspace_bytes(),
                    )
                };
                let filesystem = g
                    .session
                    .fs_acl
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .describe_rules();
                let (host_functions, host_function_handler_registered) = {
                    let reg = g
                        .session
                        .host_functions
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (reg.function_names(), reg.is_registered())
                };
                SessionPermissionsSummary {
                    channel: g.session.current_channel_pair().1,
                    durability_mode,
                    filesystem,
                    http: if g.supports_wit_callbacks() {
                        lock_unpoisoned(&g.session.http_broker).describe_permissions()
                    } else {
                        disabled_http_permissions_summary()
                    },
                    limits: SessionPermissionsLimits {
                        memory_limit_bytes: g.session.memory_limiter.memory_limit_bytes(),
                        backing_capacity_bytes: g
                            .session
                            .backing_capacity_bytes
                            .load(Ordering::SeqCst),
                        turn_timeout_ms: self.turn_timeout_ms(),
                        fuel_enabled: g.session.fuel_enabled,
                        turn_fuel: g.session.turn_fuel.load(Ordering::SeqCst),
                        max_output_bytes: g.session.max_output_bytes.load(Ordering::SeqCst),
                        max_workspace_bytes,
                        allow_unsigned_guest_dlopen: false,
                    },
                    host_functions,
                    host_function_handler_registered,
                }
            }
        }
    }

    /// Serialize [`Self::describe_permissions`] as canonical JSON (zero secret values).
    pub fn describe_permissions_json(&self) -> String {
        self.describe_permissions().to_json_string()
    }

    pub fn configure_codex_auth(
        &self,
        config: crate::net_http::CodexAuthConfig,
    ) -> Result<crate::net_http::CodexAuthMountInfo, String> {
        match self {
            Self::Dylink(g) => g.configure_codex_auth(config),
            Self::Component(_) => Err(
                "sealed Component guest does not support Codex auth broker; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn disable_codex_auth(&self) {
        if let Self::Dylink(g) = self {
            g.disable_codex_auth();
        }
    }

    pub fn link_bundle(
        &self,
        bundle_spec: &str,
    ) -> Result<crate::dylink_guest::LinkedBundleReceipt, String> {
        match self {
            Self::Dylink(g) => g.link_bundle(bundle_spec),
            Self::Component(_) => Err(
                "sealed Component guest does not support dynamic linking; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn link_dylink_bytes(
        &self,
        name: &str,
        wasm_bytes: &[u8],
        extensions: &[(String, String)],
    ) -> Result<crate::dylink_guest::LinkedExtensionReceipt, String> {
        match self {
            Self::Dylink(g) => g.link_dylink_bytes(name, wasm_bytes, extensions),
            Self::Component(_) => Err(
                "sealed Component guest does not support dynamic linking; use parru-cpython-dyn.wasm"
                    .to_owned(),
            ),
        }
    }

    pub fn linked_bundles(&self) -> Vec<String> {
        match self {
            Self::Dylink(g) => g.linked_bundles(),
            Self::Component(_) => Vec::new(),
        }
    }

    pub fn available_bundles(&self) -> Vec<String> {
        match self {
            Self::Dylink(g) => g.available_bundles(),
            Self::Component(_) => Vec::new(),
        }
    }

    pub fn auto_link_enabled(&self) -> bool {
        match self {
            Self::Dylink(g) => g.auto_link_enabled(),
            Self::Component(_) => false,
        }
    }

    pub fn channel(&self) -> &str {
        match self {
            Self::Component(g) => &g.session.channel_name,
            Self::Dylink(g) => g.channel(),
        }
    }

    pub fn channel_id(&self) -> ChannelId {
        match self {
            Self::Component(g) => g.session.current_channel_id(),
            Self::Dylink(g) => g.channel_id(),
        }
    }

    pub fn fuel_enabled(&self) -> bool {
        match self {
            Self::Component(g) => g.session.fuel_enabled,
            Self::Dylink(g) => g.fuel_enabled(),
        }
    }

    pub fn turn_fuel(&self) -> u64 {
        match self {
            Self::Component(g) => g.session.turn_fuel.load(Ordering::SeqCst),
            Self::Dylink(g) => g.turn_fuel(),
        }
    }

    /// Set the per-turn Wasm instruction fuel budget.
    ///
    /// Fails loudly with `Err(...)` when the session's `Engine` / `WarmEnginePool`
    /// was created in epoch-only mode (`consume_fuel(false)`). Use
    /// `WarmEnginePool::new_with_fuel(...)`, `CpythonGuestRuntime::new_with_fuel(...)`,
    /// or `engine_config_with_fuel(...)` to opt into deterministic fuel metering.
    pub fn set_turn_fuel(&self, fuel: u64) -> Result<(), String> {
        match self {
            Self::Component(g) => {
                if !g.session.fuel_enabled {
                    return Err(
                        "set_turn_fuel requires a fuel-enabled Engine/WarmEnginePool \
                         (use WarmEnginePool::new_with_fuel or engine_config_with_fuel); \
                         current engine is epoch-only"
                            .to_owned(),
                    );
                }
                g.session.turn_fuel.store(fuel.max(1), Ordering::SeqCst);
                Ok(())
            }
            Self::Dylink(g) => g.set_turn_fuel(fuel),
        }
    }

    pub fn memory_limit_bytes(&self) -> usize {
        match self {
            Self::Component(g) => g.session.memory_limiter.memory_limit_bytes(),
            Self::Dylink(g) => g.memory_limit_bytes(),
        }
    }

    /// Explicitly pin this session's Wasmtime `ResourceLimiter` linear-memory ceiling
    /// (suppresses automatic `512 MiB -> 2 GiB` scientific bundle promotion).
    pub fn set_memory_limit_bytes(&self, limit_bytes: usize) -> Result<(), String> {
        match self {
            Self::Component(g) => g.session.memory_limiter.set_memory_limit_bytes(limit_bytes),
            Self::Dylink(g) => g.set_memory_limit_bytes(limit_bytes),
        }
    }

    pub fn turn_timeout_ms(&self) -> Option<u64> {
        match self {
            Self::Component(g) => {
                let ms = g.session.turn_timeout_ms.load(Ordering::SeqCst);
                if ms == 0 { None } else { Some(ms) }
            }
            Self::Dylink(g) => g.turn_timeout_ms(),
        }
    }

    /// Override the automatic per-turn wall-clock watchdog timeout (`None` or `Some(0)` disables).
    pub fn set_turn_timeout_ms(&self, timeout_ms: Option<u64>) {
        let val = timeout_ms.unwrap_or(0);
        match self {
            Self::Component(g) => g.session.turn_timeout_ms.store(val, Ordering::SeqCst),
            Self::Dylink(g) => g.set_turn_timeout_ms(timeout_ms),
        }
    }

    pub fn max_output_bytes(&self) -> usize {
        match self {
            Self::Component(g) => g.session.max_output_bytes.load(Ordering::SeqCst),
            Self::Dylink(g) => g.max_output_bytes(),
        }
    }

    /// Override the per-turn combined stdout + stderr output cap in bytes.
    pub fn set_max_output_bytes(&self, max_bytes: usize) {
        match self {
            Self::Component(g) => g
                .session
                .max_output_bytes
                .store(max_bytes, Ordering::SeqCst),
            Self::Dylink(g) => g.set_max_output_bytes(max_bytes),
        }
    }

    pub fn write_workspace_file(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Component(g) => write_workspace_file_shared(
                &g.session.patchfs,
                g.session.current_channel_id(),
                &g.session.readonly_zip_cache,
                path,
                bytes,
            ),
            Self::Dylink(g) => g.write_workspace_file(path, bytes),
        }
    }

    pub fn write_workspace_files(&self, entries: &[(&str, &[u8])]) -> Result<usize, String> {
        match self {
            Self::Component(g) => write_workspace_files_shared(
                &g.session.patchfs,
                g.session.current_channel_id(),
                &g.session.readonly_zip_cache,
                entries,
            ),
            Self::Dylink(g) => g.write_workspace_files(entries),
        }
    }

    pub fn append_workspace_file(
        &self,
        path: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<usize, String> {
        match self {
            Self::Component(g) => {
                let _guard = g.enter()?;
                g.worker.sync_workspace()?;
                let new_len = append_workspace_file_shared(
                    &g.session.patchfs,
                    g.session.current_channel_id(),
                    &g.session.readonly_zip_cache,
                    path,
                    bytes,
                    max_bytes,
                )?;
                Ok(new_len)
            }
            Self::Dylink(g) => g.append_workspace_file(path, bytes, max_bytes),
        }
    }

    pub fn read_workspace_file(&self, path: &str) -> Result<Vec<u8>, String> {
        match self {
            Self::Component(g) => {
                if let Ok(_guard) = g.worker.gate.try_lock() {
                    g.worker.sync_workspace()?;
                }
                read_workspace_file_with_rom_shared(
                    &g.session.patchfs,
                    g.session.current_channel_id(),
                    &g.session.readonly_zip_cache,
                    path,
                )
            }
            Self::Dylink(g) => g.read_workspace_file(path),
        }
    }

    /// Mount an arbitrary immutable read-only ROM file visible to the guest (guest
    /// write/unlink/rename/truncate attempts fail closed with `ERR_EROFS`).
    pub fn mount_readonly_rom_file(&self, path: &str, bytes: Arc<Vec<u8>>) -> Result<(), String> {
        match self {
            Self::Component(g) => {
                mount_readonly_rom_file_shared(&g.session.readonly_zip_cache, path, bytes)
            }
            Self::Dylink(g) => g.mount_readonly_rom_file(path, bytes),
        }
    }

    pub fn mount_stdlib_zip(&self, zip_bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Component(g) => mount_stdlib_zip_shared(
                &g.session.patchfs,
                g.session.current_channel_id(),
                &g.session.readonly_zip_cache,
                zip_bytes,
            ),
            Self::Dylink(g) => g.mount_stdlib_zip(zip_bytes),
        }
    }

    pub fn mount_stdlib_zip_arc(&self, zip_bytes: Arc<Vec<u8>>) -> Result<(), String> {
        match self {
            Self::Component(g) => mount_stdlib_zip_arc_shared(
                &g.session.patchfs,
                g.session.current_channel_id(),
                &g.session.readonly_zip_cache,
                zip_bytes,
            ),
            Self::Dylink(g) => g.mount_stdlib_zip_arc(zip_bytes),
        }
    }

    pub fn mount_scientific_site_zip(&self, zip_bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Component(g) => {
                g.session
                    .memory_limiter
                    .maybe_promote_scientific_memory_limit();
                mount_scientific_site_zip_shared(
                    &g.session.patchfs,
                    g.session.current_channel_id(),
                    &g.session.readonly_zip_cache,
                    zip_bytes,
                )
            }
            Self::Dylink(g) => g.mount_scientific_site_zip(zip_bytes),
        }
    }

    pub fn mount_scientific_site_zip_arc(&self, zip_bytes: Arc<Vec<u8>>) -> Result<(), String> {
        match self {
            Self::Component(g) => {
                g.session
                    .memory_limiter
                    .maybe_promote_scientific_memory_limit();
                mount_scientific_site_zip_arc_shared(
                    &g.session.patchfs,
                    g.session.current_channel_id(),
                    &g.session.readonly_zip_cache,
                    zip_bytes,
                )
            }
            Self::Dylink(g) => g.mount_scientific_site_zip_arc(zip_bytes),
        }
    }

    /// Returns `true` if this guest exports `PyErr_SetInterrupt` for cooperative soft interrupts.
    pub fn supports_soft_interrupt(&self) -> bool {
        match self {
            Self::Component(_) => false,
            Self::Dylink(g) => g.supports_soft_interrupt(),
        }
    }

    /// Request a cooperative soft `PyErr_SetInterrupt` without tearing down the Wasm `Store`.
    /// Returns `true` if the guest supports soft interrupts and the signal was queued.
    pub fn try_soft_interrupt(&self) -> bool {
        match self {
            Self::Component(_) => false,
            Self::Dylink(g) => g.try_soft_interrupt(),
        }
    }

    /// Immediately interrupt an in-flight `eval_cell` on THIS session only (without
    /// acquiring the guest mutex and without disturbing concurrent sessions sharing the
    /// same `WarmEnginePool` / `Engine`).
    ///
    /// Hard-cancel Store rebuild semantics: trapping an active Wasm turn rebuilds a fresh
    /// `Store` cleanly so subsequent cells execute reliably — all committed PatchFS files
    /// and previously linked dynamic bundles persist, while in-RAM Python globals reset.
    pub fn cancel_active(&self) {
        self.cancel_cell(None);
    }

    pub fn active_cell_id(&self) -> Option<u64> {
        match self {
            Self::Component(g) => g.session.turns.current(),
            Self::Dylink(g) => g.active_cell_id(),
        }
    }

    pub fn cancel_cell(&self, id: Option<u64>) -> CellCancellation {
        match self {
            Self::Component(g) => {
                let session = &g.session;
                let mut turn = lock_unpoisoned(&session.turns.state);
                let Some(active) = turn.id else {
                    return CellCancellation::NoActiveCell;
                };
                if id.is_some_and(|id| id != active) {
                    return CellCancellation::StaleCell;
                }
                // The evaluation worker owns stream cleanup. Signalling must
                // never wait for a broker lock held by a blocking request.
                TurnControl::signal_locked(&mut turn, &session.cancel_requested, &session.engine)
            }
            Self::Dylink(g) => g.cancel_cell(id),
        }
    }

    /// Interrupt a specific cell with a bounded grace period at guest checkpoints.
    /// Older guests and zero grace use immediate hard cancellation.
    pub fn interrupt_cell(&self, id: u64, grace: Duration) -> CellCancellation {
        match self {
            Self::Component(g) => {
                let s = &g.session;
                s.turns.interrupt(
                    id,
                    grace,
                    &s.soft_interrupt_requested,
                    &s.cancel_requested,
                    &s.engine,
                )
            }
            Self::Dylink(g) => g.interrupt_cell(id, grace),
        }
    }

    pub(crate) fn enable_interrupt_checkpoints(&self) {
        let turns = match self {
            Self::Component(g) => &g.session.turns,
            Self::Dylink(g) => &g.turns,
        };
        turns.checkpoints.store(true, Ordering::Release);
    }

    /// Attempt cooperative soft `PyErr_SetInterrupt` for up to `soft_grace` (preserving
    /// in-RAM Python globals if the guest unwinds via Python's interrupt check), then
    /// escalate to hard epoch interruption (`cancel_active`) if the cell is still running.
    ///
    /// On hard escalation, the Wasm `Store` is rebuilt cleanly (PatchFS files and linked
    /// bundles persist; in-RAM Python globals reset).
    pub fn cancel_active_with_soft_grace(&self, soft_grace: Duration) {
        match self {
            Self::Component(_) => self.cancel_active(),
            Self::Dylink(g) => g.cancel_active_with_soft_grace(soft_grace),
        }
    }

    pub fn store_generation(&self) -> u64 {
        match self {
            Self::Component(g) => g.session.turns.generation(),
            Self::Dylink(g) => g.store_generation(),
        }
    }

    pub fn eval_cell(&self, cell_id: u64, code: &str) -> Result<CpythonEvalOutcome, String> {
        self.eval_cell_named(cell_id, code, "<cell>")
    }

    pub fn eval_cell_named(
        &self,
        cell_id: u64,
        code: &str,
        filename: &str,
    ) -> Result<CpythonEvalOutcome, String> {
        if filename.contains('\0') {
            return Err("filename contains a NUL byte".into());
        }
        let g = match self {
            Self::Component(g) => g,
            Self::Dylink(g) => return g.eval_cell_named(cell_id, code, filename),
        };
        let _guard = g.enter()?;
        let code = code.to_owned();
        let filename = filename.to_owned();
        g.worker.call(move |session, inner, rt| {
            Self::eval_on_worker(session, inner, rt, cell_id, code, filename)
        })
    }

    fn eval_on_worker(
        g: &ComponentSession,
        guard: &mut LiveCpythonInner,
        rt: &tokio::runtime::Runtime,
        cell_id: u64,
        code: String,
        filename: String,
    ) -> Result<CpythonEvalOutcome, String> {
        let turn_id = g.advance_turn()?;
        let active = g.turns.begin(
            cell_id,
            &g.cancel_requested,
            &g.soft_interrupt_requested,
            &g.timed_out,
        );
        let stream_turn = StreamTurnGuard {
            broker: &g.http_broker,
            callbacks: &g.wit_callbacks,
            turn: turn_id,
        };
        let timeout_ms = g.turn_timeout_ms.load(Ordering::SeqCst);

        // One-time CPython interpreter pre-warm per fresh/rebuilt Store BEFORE arming
        // the caller's per-turn `turn_timeout_ms` and `turn_fuel` budgets (#125).
        if !guard.py_warmed {
            let boot_timeout = if timeout_ms == 0 {
                0
            } else {
                timeout_ms.max(crate::DEFAULT_TURN_TIMEOUT_MS)
            };
            let _boot_wd = TurnWatchdogScheduler::global().arm(
                g.engine.clone(),
                boot_timeout,
                Arc::clone(&g.turn_deadline),
                Arc::clone(&g.timed_out),
            );
            let warm_res = {
                let LiveCpythonInner {
                    store, bindings, ..
                } = &mut *guard;
                store.data_mut().reset_turn_output_state();
                // Check immediately. A cancellation may have arrived since begin().
                store.set_epoch_deadline(0);
                maybe_set_fuel(&mut *store, DEFAULT_CPYTHON_TURN_FUEL)?;
                bindings.initialize(store, rt)
            };
            drop(_boot_wd);
            guard.store.data_mut().reset_turn_output_state();
            match warm_res {
                Ok(Ok(())) => guard.py_warmed = true,
                Ok(Err(e)) => return Err(g.session_error(e)),
                Err(err) => {
                    let signalled = active.finish();
                    drop(stream_turn);
                    let cancelled = g.cancel_requested.swap(false, Ordering::SeqCst) || signalled;
                    g.recover(guard, rt)?;
                    if !cancelled {
                        return Err(format!("CPython prewarm trapped: {err:#}"));
                    }
                    g.last_output_truncated.store(false, Ordering::SeqCst);
                    return Ok(CpythonEvalOutcome {
                        cell_id,
                        execution_count: 0,
                        ok: false,
                        value: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                        summary: "KeyboardInterrupt: cell cancelled by epoch interrupt".to_owned(),
                        truncated: false,
                        fuel_consumed: 0,
                    });
                }
            }
            g.timed_out.store(false, Ordering::SeqCst);
        }

        let LiveCpythonInner {
            store,
            bindings,
            last_value,
            ..
        } = guard;
        store.data_mut().reset_turn_output_state();
        let _watchdog = TurnWatchdogScheduler::global().arm(
            g.engine.clone(),
            timeout_ms,
            Arc::clone(&g.turn_deadline),
            Arc::clone(&g.timed_out),
        );
        // Check immediately. A cancellation may have arrived since begin().
        store.set_epoch_deadline(0);
        let configured_fuel = g.turn_fuel.load(Ordering::SeqCst);
        maybe_set_fuel(&mut *store, configured_fuel)?;
        let response = bindings.eval(store, rt, cell_id, code, filename);
        let signalled = active.finish();
        drop(stream_turn);
        drop(_watchdog);
        let fuel_consumed = if g.fuel_enabled {
            configured_fuel.saturating_sub(store.get_fuel().unwrap_or(0))
        } else {
            0
        };
        g.total_fuel_consumed
            .fetch_add(fuel_consumed, Ordering::SeqCst);
        let cancelled = signalled || g.cancel_requested.load(Ordering::Acquire);
        let timed_out = g.timed_out.load(Ordering::Acquire);
        if response.is_err() || cancelled || timed_out {
            let trap = response.err();
            let out_of_fuel = trap
                .as_ref()
                .and_then(|e| e.downcast_ref::<wasmtime::Trap>())
                == Some(&wasmtime::Trap::OutOfFuel);
            let (stdout, stderr, truncated) = store.data_mut().drain_redacted_with_truncated();
            g.recover(guard, rt)?;
            let summary = if cancelled && !timed_out {
                "KeyboardInterrupt: cell cancelled by epoch interrupt".to_owned()
            } else if timed_out {
                format!("TimeoutError: cell exceeded wall-clock timeout ({timeout_ms} ms)")
            } else if out_of_fuel {
                format!("FuelExhausted: cell exceeded turn fuel budget ({configured_fuel})")
            } else {
                return Err(format!(
                    "call CPython evaluation: {:#}",
                    trap.expect("driver failed")
                ));
            };
            g.record_truncation(truncated);
            return Ok(CpythonEvalOutcome {
                cell_id,
                execution_count: 0,
                ok: false,
                value: 0,
                stdout,
                stderr,
                summary,
                truncated,
                fuel_consumed,
            });
        }
        let resp = response
            .expect("handled driver failure")
            .map_err(|e| g.session_error(e))?;
        if resp.ok == 0 {
            *last_value = resp.value;
        }
        g.soft_interrupt_requested.store(false, Ordering::SeqCst);
        store.data_mut().sync_workspace()?;
        let (host_out, host_err, mut truncated) = store.data_mut().drain_redacted_with_truncated();
        let redactor = Arc::clone(&store.data().redactor);
        let extra = g.extra_redactor.read().ok().and_then(|e| e.clone());
        let max_out = g.max_output_bytes.load(Ordering::SeqCst);
        let stdout = if host_out.is_empty() {
            let redacted =
                redact_utf8_with_extra(&redactor, extra.as_deref(), resp.stdout.as_bytes());
            let (slice, trunc) = cap_bytes_to_limit(redacted.as_bytes(), max_out);
            truncated |= trunc;
            String::from_utf8_lossy(slice).into_owned()
        } else {
            host_out
        };
        let remaining_for_err = max_out.saturating_sub(stdout.len());
        let stderr = if host_err.is_empty() {
            let redacted =
                redact_utf8_with_extra(&redactor, extra.as_deref(), resp.stderr.as_bytes());
            let (slice, trunc) = cap_bytes_to_limit(redacted.as_bytes(), remaining_for_err);
            truncated |= trunc;
            String::from_utf8_lossy(slice).into_owned()
        } else {
            host_err
        };
        g.record_truncation(truncated);
        let summary = redact_utf8_with_extra(&redactor, extra.as_deref(), resp.summary.as_bytes());
        Ok(CpythonEvalOutcome {
            cell_id: resp.cell_id,
            execution_count: resp.execution_count,
            ok: resp.ok == 0,
            value: resp.value,
            stdout,
            stderr,
            summary,
            truncated,
            fuel_consumed,
        })
    }

    pub fn cancel(&self, cell_id: u64) -> Result<u32, String> {
        let disposition = self.cancel_cell(Some(cell_id));
        if disposition == CellCancellation::NoActiveCell
            && let Self::Component(g) = self
            && g.supports_wit_callbacks()
            && let Ok(_guard) = g.worker.gate.try_lock()
        {
            // A busy Store is interrupted out of band. Synchronous WIT exports
            // must run on the owner outside run_concurrent.
            return g.worker.call(move |session, inner, rt| {
                session.turns.ensure_usable()?;
                let SealedBindings::Kernel(world) = &inner.bindings else {
                    return Ok(0);
                };
                maybe_set_fuel(&mut inner.store, 10_000_000)?;
                let result = rt.block_on(
                    world
                        .parru_repl_session()
                        .call_cancel(&mut inner.store, Some(cell_id)),
                );
                let reply = session.finish_call(inner, rt, result)?;
                Ok(u32::from(!matches!(
                    reply,
                    session::CancelDisposition::NoActiveCell
                )))
            });
        }
        Ok(u32::from(disposition.accepted()))
    }

    pub fn reset_state(&self, clear_namespace: bool) -> Result<u32, String> {
        let g = match self {
            Self::Component(g) => g,
            Self::Dylink(g) => return g.reset_state(clear_namespace),
        };
        let _guard = g.enter()?;
        g.worker.call(move |session, inner, rt| {
            maybe_set_fuel(&mut inner.store, 50_000_000)?;
            let result = inner.bindings.reset(&mut inner.store, rt, clear_namespace);
            let status = session.finish_call(inner, rt, result)?;
            if clear_namespace {
                inner.last_value = 0;
            }
            session.last_output_truncated.store(false, Ordering::SeqCst);
            Ok(status)
        })
    }

    pub fn telemetry(&self) -> Result<CpythonTelemetry, String> {
        let g = match self {
            Self::Component(g) => g,
            Self::Dylink(g) => return g.telemetry(),
        };
        let _guard = g.enter()?;
        g.worker.call(|g, inner, rt| {
            maybe_set_fuel(&mut inner.store, 10_000_000)?;
            let result = inner
                .bindings
                .telemetry(&mut inner.store, rt, inner.last_value);
            let t = g.finish_call(inner, rt, result.map(Ok))?;
            let limiter_mem = g.memory_limiter.current_memory_bytes() as u64;
            let linear_memory_bytes = if limiter_mem > 0 {
                limiter_mem
            } else {
                t.linear_memory_bytes
            };
            Ok(CpythonTelemetry {
                store_generation: g.turns.generation(),
                uptime_ns: t.uptime_ns,
                cells_executed: t.cells_executed,
                last_value: t.last_value,
                linear_memory_bytes,
                linear_memory_limit_bytes: g.memory_limiter.memory_limit_bytes() as u64,
                peak_linear_memory_bytes: (g.memory_limiter.peak_memory_bytes() as u64)
                    .max(linear_memory_bytes),
                heap_allocated_bytes: t.heap_allocated_bytes,
                heap_capacity_bytes: t.heap_capacity_bytes,
                output_truncated: g.last_output_truncated.load(Ordering::SeqCst),
                truncated_cell_count: g.truncated_cell_count.load(Ordering::SeqCst),
                fuel_enabled: g.fuel_enabled,
                total_fuel_consumed: g.total_fuel_consumed.load(Ordering::SeqCst),
                turn_timeout_ms: g.turn_timeout_ms.load(Ordering::SeqCst),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::thread;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use parru_os::AccessMode as OsAccessMode;
    use parru_os::patchfs::PatchFsConfig;

    use crate::engine_config_with_policy;
    use crate::secrets::{SecretPolicy, SecretPolicyEntry, SecretValue, SecretVault};

    fn open_temp_patchfs() -> (
        tempfile::TempDir,
        Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        ChannelId,
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut engine = PatchFsEngine::open_duckdb(PatchFsConfig::new(tmp.path().join("pfs")))
            .expect("open patchfs");
        let ch = engine
            .create_channel("main", OsAccessMode::ReadWrite)
            .expect("create channel");
        (tmp, Arc::new(Mutex::new(engine)), ch.id)
    }

    #[test]
    fn live_sealed_component_session() {
        // A staged kernel or frozen release can be exercised without replacing
        // the developer's current build or the warm-pool cache.
        let dir = std::env::var_os("PARRU_TEST_SEALED_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/wasm64-guest")
            });
        let path = dir.join("parru-cpython-guest.wasm");
        if !path.is_file() {
            if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") {
                panic!(
                    "PARRU_REQUIRE_LIVE_WASM=1 set, but required sealed guest is missing: {}",
                    path.display()
                );
            }
            return;
        }
        let (_tmp, pfs, channel) = open_temp_patchfs();
        let runtime = CpythonGuestRuntime::new().unwrap();
        let guest = runtime
            .instantiate_file(&path, pfs, channel, "main", Arc::new(Redactor::empty()))
            .unwrap();
        guest
            .mount_stdlib_zip(&std::fs::read(dir.join("parru-stdlib-3.15.3.zip")).unwrap())
            .unwrap();
        assert!(!guest.is_frozen_v002_core());
        let first = guest
            .eval_cell_named(1, "x = 40\nx + 2", "/work/example.py")
            .unwrap();
        assert!(first.ok, "{first:?}");
        assert_eq!(first.value, 42);
        let t = guest.telemetry().unwrap();
        assert_eq!(t.last_value, 42);
        assert_eq!(guest.cancel(1).unwrap(), 0);
        let echo: WitCallbackHandler = Arc::new(|_, data| {
            Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(data)
            })
        });
        let installed = guest.set_wit_callback_handler(vec!["echo".into()], Some(echo.clone()));
        if guest.supports_wit_callbacks() {
            installed.unwrap();
            guest
                .register_host_resource("counter".into(), vec!["read".into()], echo)
                .unwrap();
            let invocation = guest
                .eval_cell(
                    2,
                    r"import _parru_l4 as l4
data = b'TWIT\x01\x00'
assert l4.host_callback_invoke('echo', data) == data
obj = l4.host_object_acquire('counter')
assert l4.host_object_call_method(obj, 'read', data) == data
l4.host_object_close(obj)
x + 3",
                )
                .unwrap();
            assert!(invocation.ok, "{invocation:?}");
            assert_eq!(invocation.value, 43);
            assert!(guest.unregister_host_resource("counter").unwrap());
            guest.set_wit_callback_handler(vec![], None).unwrap();
        } else {
            assert!(installed.is_err());
        }
        assert_eq!(guest.reset_state(true).unwrap(), 0);
        let after = guest.eval_cell(3, "int('x' not in globals())").unwrap();
        assert!(after.ok, "{after:?}");
        assert_eq!(after.value, 1);
    }

    #[test]
    fn live_sealed_callback_streams_and_incremental_http() {
        let dir = std::env::var_os("PARRU_TEST_SEALED_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/wasm64-guest")
            });
        check_live_streams(&dir, "parru-cpython-guest.wasm", false);
    }

    #[test]
    fn live_dynamic_callback_streams_and_incremental_http() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/wasm64-guest");
        check_live_streams(&dir, "parru-cpython-dyn.wasm", true);
    }

    fn check_live_streams(dir: &Path, artifact: &str, dynamic: bool) {
        let wasm = dir.join(artifact);
        let zip = dir.join("parru-stdlib-3.15.3.zip");
        if !wasm.is_file() || !zip.is_file() {
            if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") {
                panic!(
                    "PARRU_REQUIRE_LIVE_WASM=1 requires {} and {}",
                    wasm.display(),
                    zip.display()
                );
            }
            return;
        }
        let (_tmp, pfs, channel) = open_temp_patchfs();
        let guest = crate::warm_pool::WarmEnginePool::new()
            .unwrap()
            .instantiate_cpython(
                &std::fs::read(wasm).unwrap(),
                pfs,
                channel,
                "main",
                Arc::new(Redactor::empty()),
            )
            .unwrap();
        assert_eq!(guest.supports_dynamic_linking(), dynamic);
        assert!(
            guest.supports_wit_callbacks(),
            "expected the 0.3.0 Component"
        );
        guest
            .mount_stdlib_zip(&std::fs::read(zip).unwrap())
            .unwrap();
        check_callback_streams(&guest);
        check_incremental_http(&guest);
        check_turn_scoped_http(&guest);
    }

    fn check_callback_streams(guest: &LiveCpythonGuest) {
        struct MarkDropped(Arc<AtomicBool>);
        impl Drop for MarkDropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let closed = Arc::new(AtomicBool::new(false));
        let flag = closed.clone();
        let handler: WitStreamCallbackHandler = Arc::new(move |name, data, tx| {
            let flag = flag.clone();
            Box::pin(async move {
                match name.as_str() {
                    "empty" => return Ok(()),
                    "probe" => {
                        if !flag.load(Ordering::SeqCst) {
                            return Err("failed: handler still running after close".into());
                        }
                        return Ok(());
                    }
                    "invalid" => {
                        tx.send(Ok(vec![0])).await.unwrap();
                        return Ok(());
                    }
                    _ => {}
                }
                let _mark = (name == "hold").then(|| MarkDropped(flag));
                tx.send(Ok(data.clone())).await.unwrap();
                match name.as_str() {
                    "hold" => return std::future::pending().await,
                    "fail" => return Err("busy: later".into()),
                    "long" => {
                        for _ in 0..32 {
                            tx.send(Ok(data.clone())).await.unwrap();
                        }
                    }
                    _ => {}
                }
                tx.send(Ok(b"TWIT\x01\x02".to_vec())).await.unwrap();
                Ok(())
            })
        });
        guest
            .set_wit_stream_callback_handler(
                ["empty", "many", "fail", "hold", "probe", "invalid", "long"]
                    .map(String::from)
                    .to_vec(),
                Some(handler),
            )
            .unwrap();
        let out = guest
            .eval_cell(
                1,
                r"
import _parru_l4 as l4
data = b'TWIT\x01\x00'
def start(n): return l4.host_callback_invoke_stream(n, data)
read = l4.host_callback_stream_read
close = l4.host_callback_stream_close
assert read(start('empty')) == (None, True)
for name, count in [('many', 1), ('long', 33)]:
    s = start(name)
    for _ in range(count):
        assert read(s) == (data, False)
    assert read(s) == (b'TWIT\x01\x02', True)
s = start('fail')
assert read(s) == (data, False)
try:
    read(s)
except RuntimeError as exc:
    assert exc.code == 'busy'
else:
    raise AssertionError('missing completion error')
try:
    read(start('invalid'))
except RuntimeError as exc:
    assert exc.code == 'invalid'
else:
    raise AssertionError('invalid frame delivered')
s = start('hold')
assert read(s) == (data, False)
close(s)
assert read(start('probe')) == (None, True)
previous = start('many')
1",
            )
            .unwrap();
        assert!(out.ok, "{out:?}");
        assert!(closed.load(Ordering::SeqCst));
        let stale = guest
            .eval_cell(
                2,
                r"
try:
    read(previous)
except InterruptedError as exc:
    assert exc.code == 'cancelled'
else:
    raise AssertionError('stream survived its turn')
1",
            )
            .unwrap();
        assert!(stale.ok, "{stale:?}");
        guest.set_wit_stream_callback_handler(vec![], None).unwrap();
    }

    fn check_incremental_http(guest: &LiveCpythonGuest) {
        let listener = crate::test_transport::Listener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        guest.set_tls_policy(loopback_http_policy(addr)).unwrap();
        let (release, gate) = std::sync::mpsc::channel();
        guest
            .set_wit_callback_handler(
                vec!["first_line".into()],
                Some(Arc::new(move |_, frame| {
                    let result = release.send(()).map_err(|e| e.to_string());
                    Box::pin(async move { result.map(|()| frame) })
                })),
            )
            .unwrap();
        let server = thread::spawn(move || {
            use std::io::BufRead;
            let (mut socket, _) = listener.accept().unwrap();
            for line in std::io::BufReader::new(&mut socket).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nc\r\ndata: first\n\r\n").unwrap();
            // A readinto that tries to fill the entire buffer deadlocks here.
            gate.recv_timeout(Duration::from_secs(5))
                .expect("guest stalled waiting for chunk two");
            socket
                .write_all(b"d\r\ndata: second\n\r\n0\r\n\r\n")
                .unwrap();
        });
        let out = guest
            .eval_cell(
                3,
                &format!(
                    r"
import _parru_l4 as l4, urllib.request
with urllib.request.urlopen('http://{addr}/events') as response:
    assert response.readline() == b'data: first\n'
    l4.host_callback_invoke('first_line', b'TWIT\x01\x00')
    assert response.readline() == b'data: second\n'
    assert response.readline() == b''
1"
                ),
            )
            .unwrap();
        assert!(out.ok, "{out:?}");
        server.join().unwrap();
        guest.set_wit_callback_handler(vec![], None).unwrap();
    }

    fn check_turn_scoped_http(guest: &LiveCpythonGuest) {
        for (cell, tail, success) in [(4, "1", true), (5, "raise ValueError('turn ended')", false)]
        {
            let (req, policy, server) =
                wit_http_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            guest.set_tls_policy(policy).unwrap();
            let out = guest
                .eval_cell(
                    cell,
                    &format!(
                        r"import _parru_l4 as l4, json, urllib.request
held = urllib.request.urlopen('{}')
assert json.loads(l4.http_policy_json())['active_streams'] == 1
{tail}",
                        req.url
                    ),
                )
                .unwrap();
            assert_eq!(out.ok, success, "{out:?}");
            if !success {
                assert!(
                    out.summary.contains("turn ended") || out.stderr.contains("turn ended"),
                    "{out:?}"
                );
            }
            server.join().unwrap();
            // The detached pump unregisters itself on its blocking thread.
            let until = Instant::now() + Duration::from_secs(2);
            while guest.describe_permissions().http.active_streams != 0 {
                assert!(Instant::now() < until, "retained global leaked a turn body");
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[tokio::test]
    async fn wit_callbacks_are_atomic_bounded_and_generation_scoped() {
        use callbacks::CallbackCode::*;
        let (_tmp, pfs, id) = open_temp_patchfs();
        let mut host = CpythonHostState::new(
            pfs,
            id,
            "main",
            Arc::new(Redactor::from_secrets(["secret-value"])),
        );
        let registry = host.wit_callbacks.clone();
        let echo: WitCallbackHandler = Arc::new(|name, data| {
            Box::pin(async move {
                tokio::task::yield_now().await;
                match name.as_str() {
                    "invalid" => Ok(vec![0]),
                    "error" => Err(format!("busy: secret-value: {}", "🍉".repeat(2048))),
                    _ => Ok(data),
                }
            })
        });
        let frame = b"TWIT\x01\x00".to_vec();
        WitCallbackRegistry::set_wit_callback_handler(
            &registry,
            vec!["old".into()],
            Some(echo.clone()),
        )
        .unwrap();
        assert!(
            WitCallbackRegistry::set_wit_callback_handler(
                &registry,
                vec!["bad name".into()],
                Some(echo.clone())
            )
            .is_err()
        );
        assert!(registry.lock().unwrap().resolve(None, "old").is_ok());
        WitCallbackRegistry::set_wit_callback_handler(
            &registry,
            vec!["echo".into(), "error".into(), "invalid".into()],
            Some(echo.clone()),
        )
        .unwrap();
        assert!(registry.lock().unwrap().resolve(None, "old").is_err());
        let invoke = |name: &str, data| CallbackCall::new(&host).invoke(None, name.into(), data);
        assert_eq!(invoke("echo", frame.clone()).await.unwrap(), frame);
        assert_eq!(
            invoke("invalid", frame.clone()).await.unwrap_err().code,
            Invalid
        );
        assert_eq!(invoke("echo", vec![]).await.unwrap_err().code, Invalid);
        assert_eq!(
            invoke("echo", vec![0; 1024 * 1024 + 1])
                .await
                .unwrap_err()
                .code,
            TooLarge
        );
        let e = invoke("error", frame.clone()).await.unwrap_err();
        assert_eq!(e.code, Busy);
        assert!(e.message.starts_with("[REDACTED]: "));
        assert!((4093..=4096).contains(&e.message.len()));
        WitCallbackRegistry::set_wit_callback_handler(&registry, vec!["bad name".into()], None)
            .unwrap();
        assert!(registry.lock().unwrap().callbacks.is_empty());

        WitCallbackRegistry::register_host_resource(
            &registry,
            "service".into(),
            vec!["read".into()],
            echo.clone(),
        )
        .unwrap();
        let object = callbacks::Host::acquire(&mut host, "service".into())
            .unwrap()
            .unwrap();
        let call =
            |id, name: &str| CallbackCall::new(&host).invoke(Some(id), name.into(), frame.clone());
        assert_eq!(call(object.rep(), "write").await.unwrap_err().code, Denied);
        assert_eq!(call(object.rep(), "read").await.unwrap(), frame);
        registry.lock().unwrap().rebuild().unwrap();
        assert_eq!(call(object.rep(), "read").await.unwrap_err().code, Denied);
        let next = registry.lock().unwrap().acquire("service").unwrap();
        assert_ne!(object.rep(), next);
        assert!(WitCallbackRegistry::unregister_host_resource(&registry, "service").unwrap());
        WitCallbackRegistry::register_host_resource(
            &registry,
            "service".into(),
            vec!["read".into()],
            echo,
        )
        .unwrap();
        assert_eq!(call(next, "read").await.unwrap_err().code, Denied);
        let fresh = callbacks::Host::acquire(&mut host, "service".into())
            .unwrap()
            .unwrap();
        callbacks::HostHostObject::drop(&mut host, fresh).unwrap();
        assert!(registry.lock().unwrap().handles.is_empty());
    }

    #[test]
    fn wit_callback_stream_reservations_have_one_owner_and_one_use() {
        let registry = Mutex::new(WitCallbackRegistry::new(CallbackLimits {
            max_host_objects: 2,
            max_callback_streams: 1,
        }));
        let stream: WitStreamCallbackHandler = Arc::new(|_, _, _| Box::pin(async { Ok(()) }));
        let unary: WitCallbackHandler = Arc::new(|_, data| Box::pin(async { Ok(data) }));
        let register = |name: &str| {
            WitCallbackRegistry::register_resource(
                &registry,
                name.into(),
                vec!["count".into()],
                unary.clone(),
                HashMap::from([("rows".into(), stream.clone())]),
            )
        };
        register("left").unwrap();
        register("right").unwrap();
        assert!(
            WitCallbackRegistry::set_wit_stream_callback_handler(
                &registry,
                vec!["left.rows".into()],
                Some(stream.clone())
            )
            .is_err()
        );
        let mut guard = registry.lock().unwrap();
        let object = guard.acquire("left").unwrap();
        let payload = b"TWIT\x01\x00".to_vec();
        let key = encode_wit_value(
            &WitValue::Bytes(vec![1; 32]),
            &WitCodecLimits::live_callback(),
        )
        .unwrap();
        let reserve = |g: &mut WitCallbackRegistry, rep| {
            g.reserve_stream(rep, "rows".into(), payload.clone(), key.clone())
        };
        let first = reserve(&mut guard, object).unwrap();
        assert_eq!(guard.usage().callback_streams, 1);
        assert!(
            guard
                .take_stream("right.rows".into(), first.clone())
                .is_none()
        );
        assert!(
            guard
                .take_stream("left.count".into(), first.clone())
                .is_none()
        );
        let selected = guard
            .take_stream("left.rows".into(), first.clone())
            .unwrap();
        assert_eq!(selected.object, Some(object));
        assert_eq!(selected.request, payload);
        assert!(Arc::ptr_eq(&selected.handler, &stream));
        assert!(guard.take_stream("left.rows".into(), first).is_none());
        let second = reserve(&mut guard, object).unwrap();
        guard.rebuild().unwrap();
        assert_eq!(guard.usage().callback_streams, 0);
        assert!(guard.take_stream("left.rows".into(), second).is_none());
        let replaced = guard.acquire("left").unwrap();
        let third = reserve(&mut guard, replaced).unwrap();
        drop(guard);
        assert!(WitCallbackRegistry::unregister_host_resource(&registry, "left").unwrap());
        register("left").unwrap();
        let mut guard = registry.lock().unwrap();
        assert_eq!(guard.usage().host_objects, 0);
        assert!(guard.take_stream("left.rows".into(), third).is_none());
    }

    #[test]
    fn wit_callback_tokens_and_revocation() {
        use callbacks::CallbackCode::*;
        for (token, code) in [
            ("denied", Denied),
            ("invalid", Invalid),
            ("too-large", TooLarge),
            ("cancelled", Cancelled),
            ("busy", Busy),
            ("failed", Failed),
            ("unknown", Failed),
        ] {
            let e = callback_token(&format!("{token}: hello: world"), str::to_owned);
            assert_eq!(e.code, code);
            assert_eq!(e.message, "hello: world");
        }
        let (_tmp, pfs, id) = open_temp_patchfs();
        let host = CpythonHostState::new(pfs, id, "main", Arc::new(Redactor::empty()));
        let registry = host.wit_callbacks.clone();
        let revoke: WitCallbackHandler = Arc::new(move |_, data| {
            let registry = registry.clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                WitCallbackRegistry::unregister_host_resource(&registry, "service")?;
                Ok(data)
            })
        });
        WitCallbackRegistry::register_host_resource(
            &host.wit_callbacks,
            "service".into(),
            vec!["read".into()],
            revoke,
        )
        .unwrap();
        let rep = host
            .wit_callbacks
            .lock()
            .unwrap()
            .acquire("service")
            .unwrap();
        let call =
            CallbackCall::new(&host).invoke(Some(rep), "read".into(), b"TWIT\x01\x00".to_vec());
        assert_eq!(
            component_runtime()
                .unwrap()
                .block_on(call)
                .unwrap_err()
                .code,
            Denied
        );
    }

    fn wit_request() -> http::Request {
        http::Request {
            method: http::Method::Post,
            url: "https://example.test/".into(),
            headers: Vec::new(),
            body: None,
            timeout_ms: Some(3000),
            max_response_bytes: 256,
        }
    }

    #[test]
    fn wit_http_preserves_body_presence_and_rejects_bad_headers() {
        let absent = http_request(wit_request()).unwrap();
        assert!(absent.body_b64.is_none());
        assert_eq!(absent.method, "POST");
        let mut req = wit_request();
        req.body = Some(vec![]);
        let empty = http_request(req).unwrap();
        assert_eq!(empty.body_b64.as_deref(), Some(""));
        assert_eq!(empty.timeout_ms, Some(3000));
        assert_eq!(empty.max_response_bytes, Some(256));
        for value in [vec![255], b"a\r\nb".to_vec(), vec![0], vec![127]] {
            let mut req = wit_request();
            req.headers.push(http::Header {
                name: "x-test".into(),
                value,
            });
            assert_eq!(
                http_request(req).unwrap_err().code,
                http::NetErrorCode::InvalidInput
            );
        }
    }

    fn loopback_http_policy(addr: std::net::SocketAddr) -> crate::net_tls::NetworkTlsPolicy {
        crate::net_tls::NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_loopback(true)
            .with_allow_http_plaintext(true)
            .allow_host(addr.to_string())
            .unwrap()
    }

    fn wit_http_fixture(
        wire: &'static [u8],
    ) -> (
        http::Request,
        crate::net_tls::NetworkTlsPolicy,
        JoinHandle<()>,
    ) {
        let listener = crate::test_transport::Listener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            use std::io::BufRead;
            let (mut socket, _) = listener.accept().unwrap();
            for line in std::io::BufReader::new(&mut socket).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            socket.write_all(wire).unwrap();
        });
        let policy = loopback_http_policy(addr);
        let mut req = wit_request();
        req.method = http::Method::Get;
        req.url = format!("http://{addr}/");
        (req, policy, server)
    }

    #[test]
    fn wit_http_queued_calls_follow_the_attached_broker_epoch() {
        let (_tmp, pfs, channel) = open_temp_patchfs();
        let mut host = CpythonHostState::new(pfs, channel, "main", Arc::new(Redactor::empty()));
        let broker = Arc::new(Mutex::new(
            HostHttpBroker::new(
                crate::net_tls::NetworkTlsPolicy::disabled(),
                Arc::new(Redactor::empty()),
                Arc::default(),
            )
            .unwrap(),
        ));
        host.attach_http_broker(broker.clone());
        let queued = HttpCall::new(&host);
        queued.check().unwrap();
        lock_unpoisoned(&broker).clear_rules();
        assert_eq!(
            queued.check().unwrap_err().code,
            http::NetErrorCode::PolicyDenied
        );
        HttpCall::new(&host).check().unwrap();
    }

    #[test]
    fn failed_http_detach_releases_attached_stream() {
        let (_tmp, pfs, channel) = open_temp_patchfs();
        let host = CpythonHostState::new(pfs, channel, "main", Arc::new(Redactor::empty()));
        let (req, policy, server) =
            wit_http_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        lock_unpoisoned(&host.http_broker)
            .set_policy(policy)
            .unwrap();
        // Outside Tokio, a nonempty open succeeds but worker setup must fail.
        let result = HttpCall::new(&host).streaming(http_request(req).unwrap());
        let error = result.err().expect("detached without Tokio");
        assert_eq!(error.code, http::NetErrorCode::IoError);
        let broker = lock_unpoisoned(&host.http_broker);
        assert_eq!(broker.audit_log().last().unwrap().status_code, Some(200));
        server.join().unwrap();
        assert_eq!(broker.describe_permissions().active_streams, 0);
    }

    #[tokio::test]
    async fn wit_http_send_drains_eof_and_rejects_partial_bodies() {
        let (_tmp, pfs, channel) = open_temp_patchfs();
        let host = CpythonHostState::new(pfs, channel, "main", Arc::new(Redactor::empty()));
        let runtime = CpythonGuestRuntime::new().unwrap();
        let mut linker = Linker::<crate::dylink_guest::DynHostState>::new(runtime.engine());
        add_kernel_shared_imports_to_linker(&mut linker, |s| &mut s.host).unwrap();
        let mut store = Store::new(runtime.engine(), host);
        let broker = store.data().http_broker.clone();
        for cap in [10, 5] {
            let (mut req, policy, server) = wit_http_fixture(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n");
            lock_unpoisoned(&broker).set_policy(policy).unwrap();
            req.max_response_bytes = cap;
            let result = store
                .run_concurrent(async |accessor| {
                    let host = accessor.with_getter::<CpythonHostData>(|s| s);
                    <CpythonHostData as http::HostWithStore<_>>::send(&host, req).await
                })
                .await
                .unwrap()
                .unwrap();
            server.join().unwrap();
            if cap == 10 {
                let response = result.unwrap();
                assert_eq!(response.body, b"helloworld");
                assert!(!response.truncated);
            } else {
                assert_eq!(
                    result.unwrap_err().code,
                    http::NetErrorCode::ResponseTooLarge
                );
            }
            assert_eq!(
                lock_unpoisoned(&broker)
                    .describe_permissions()
                    .active_streams,
                0
            );
        }
    }

    /// Build a minimal valid ZIP archive with both Stored (0) and Deflate (8) entries.
    fn build_test_zip(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, method) in entries {
            let lfh_offset = u32::try_from(out.len()).unwrap();
            let compressed: Vec<u8> = match method {
                0 => data.to_vec(),
                8 => {
                    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(data).unwrap();
                    enc.finish().unwrap()
                }
                _ => data.to_vec(),
            };
            let name_bytes = name.as_bytes();
            let comp_len = u32::try_from(compressed.len()).unwrap();
            let uncomp_len = u32::try_from(data.len()).unwrap();
            let name_len = u16::try_from(name_bytes.len()).unwrap();

            // Local file header (30 bytes + name + compressed data)
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (not checked by zip_lookup_in_bytes)
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);

            // Central directory header (46 bytes + name)
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // mod time
            central.extend_from_slice(&0u16.to_le_bytes()); // mod date
            central.extend_from_slice(&0u32.to_le_bytes()); // crc32
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&uncomp_len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&lfh_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);

        // End of Central Directory record (22 bytes)
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn normalize_guest_byte_path_collapses_dots_clamps_root_and_rejects_nul() {
        assert!(normalize_guest_byte_path("").unwrap().is_root());
        assert!(normalize_guest_byte_path("/").unwrap().is_root());
        assert!(normalize_guest_byte_path("///./.").unwrap().is_root());
        assert!(normalize_guest_byte_path("/a/b/../..").unwrap().is_root());
        assert!(normalize_guest_byte_path("../../..").unwrap().is_root());

        assert_eq!(
            encode_byte_path(&normalize_guest_byte_path("/work//sub/./file.py").unwrap()),
            b"work/sub/file.py"
        );
        assert_eq!(
            encode_byte_path(&normalize_guest_byte_path("/work/sub/../main.py").unwrap()),
            b"work/main.py"
        );
        assert_eq!(
            encode_byte_path(&normalize_guest_byte_path("/../../work/a.txt").unwrap()),
            b"work/a.txt"
        );
        assert_eq!(normalize_guest_byte_path("/work/a\0b"), Err(ERR_EINVAL));
    }

    #[test]
    fn map_patchfs_err_maps_all_errno_codes() {
        let cases = [
            (PatchErrorCode::NotFound, ERR_ENOENT),
            (PatchErrorCode::AlreadyExists, ERR_EEXIST),
            (PatchErrorCode::IsDirectory, ERR_EISDIR),
            (PatchErrorCode::NotDirectory, ERR_ENOTDIR),
            (PatchErrorCode::NotEmpty, ERR_ENOTEMPTY),
            (PatchErrorCode::ReadOnly, ERR_EROFS),
            (PatchErrorCode::AccessDenied, ERR_EACCES),
            (PatchErrorCode::QuotaExceeded, ERR_ENOSPC),
            (PatchErrorCode::InvalidInput, ERR_EINVAL),
            (PatchErrorCode::Overflow, ERR_EINVAL),
            (PatchErrorCode::Storage, ERR_EIO),
            (PatchErrorCode::Corrupt, ERR_EIO),
            (PatchErrorCode::Cancelled, ERR_EIO),
        ];
        for (code, expected) in cases {
            assert_eq!(map_patchfs_err(PatchError::new(code, "err")), expected);
        }
    }

    #[test]
    fn write_workspace_files_shared_uses_single_checkpoint_upsert_batch() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let ro_cache = Arc::new(RwLock::new(HashMap::new()));
        let before = lock_unpoisoned(&pfs).durability_stats().duckdb_checkpoints;
        let written = write_workspace_files_shared(
            &pfs,
            ch,
            &ro_cache,
            &[
                ("/work/a/one.txt", b"111"),
                ("/work/b/c/two.txt", b"222"),
                ("/work/a/three.txt", b"333"),
            ],
        )
        .unwrap();
        assert_eq!(written, 3);
        let after = lock_unpoisoned(&pfs).durability_stats().duckdb_checkpoints;
        assert_eq!(
            after - before,
            1,
            "write_workspace_files_shared must commit parent dirs + files in a single DuckDB CHECKPOINT"
        );
        assert_eq!(
            read_workspace_file_shared(&pfs, ch, "/work/b/c/two.txt").unwrap(),
            b"222"
        );
    }

    #[test]
    fn immutable_lib_zip_and_split_rom_zip_member_filtering() {
        assert!(is_immutable_lib_zip(b"lib/python315.zip"));
        assert!(is_immutable_lib_zip(b"lib/site-packages/sci.zip"));
        assert!(!is_immutable_lib_zip(b"work/archive.zip"));
        assert!(!is_immutable_lib_zip(b"lib/python315.tar"));

        assert_eq!(
            split_rom_zip_member(b"lib/python315.zip/pkg/data.json"),
            Some((b"lib/python315.zip".as_slice(), "pkg/data.json"))
        );
        // Non-lib zip, empty member, trailing slash, and Python/Wasm code extensions are excluded.
        for excluded in [
            b"work/a.zip/data.txt".as_slice(),
            b"lib/python315.zip/".as_slice(),
            b"lib/python315.zip/pkg/".as_slice(),
            b"lib/python315.zip/mod.py".as_slice(),
            b"lib/python315.zip/MOD.PY".as_slice(),
            b"lib/python315.zip/mod.pyc".as_slice(),
            b"lib/python315.zip/mod.pyo".as_slice(),
            b"lib/python315.zip/ext.so".as_slice(),
            b"lib/python315.zip/ext.WASM".as_slice(),
        ] {
            assert!(
                split_rom_zip_member(excluded).is_none(),
                "expected None for {}",
                String::from_utf8_lossy(excluded)
            );
        }
    }

    #[test]
    fn zip_lookup_in_bytes_handles_stored_deflate_stat_and_corrupt_inputs() {
        let zip = build_test_zip(&[
            ("data/plain.txt", b"stored-payload-123", 0),
            (
                "data/compressed.json",
                b"{\"repeated\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
                8,
            ),
            ("data/unsupported.bin", b"xyz", 99),
            ("data/subdir/", b"", 0),
        ]);

        // Stat-only lookup returns uncompressed size without extracting data.
        let Some(ZipMemberLookup::File { size_bytes, data }) =
            zip_lookup_in_bytes(&zip, "data/plain.txt", false)
        else {
            panic!("expected stored entry stat");
        };
        assert_eq!(size_bytes, 18);
        assert!(data.is_none());

        // Extract Stored entry.
        let Some(ZipMemberLookup::File { size_bytes, data }) =
            zip_lookup_in_bytes(&zip, "data/plain.txt", true)
        else {
            panic!("expected stored extract");
        };
        assert_eq!(size_bytes, 18);
        assert_eq!(data.unwrap().as_slice(), b"stored-payload-123");

        // Extract Deflate entry.
        let Some(ZipMemberLookup::File { size_bytes, data }) =
            zip_lookup_in_bytes(&zip, "data/compressed.json", true)
        else {
            panic!("expected deflate extract");
        };
        assert_eq!(
            data.unwrap().as_slice(),
            b"{\"repeated\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"
        );
        assert_eq!(size_bytes, 43);

        // Missing member, directory member, unsupported method, and truncated bytes return None.
        assert!(zip_lookup_in_bytes(&zip, "missing.txt", true).is_none());
        assert!(zip_lookup_in_bytes(&zip, "data/subdir/", true).is_none());
        assert!(zip_lookup_in_bytes(&zip, "data/unsupported.bin", true).is_none());
        assert!(zip_lookup_in_bytes(&[0u8; 10], "a", true).is_none());
        assert!(zip_lookup_in_bytes(&[0u8; 64], "a", true).is_none());
    }

    #[test]
    fn is_virtual_dir_recognizes_system_dirs_and_cached_zip_prefixes() {
        let cache: ReadonlyZipCache = Arc::new(RwLock::new(HashMap::new()));
        for sys in [
            b"".as_slice(),
            b"lib",
            b"lib/site-packages",
            b"work",
            b"tmp",
        ] {
            assert!(is_virtual_dir(&cache, sys));
        }
        assert!(!is_virtual_dir(&cache, b"lib/custom"));

        cache
            .write()
            .unwrap()
            .insert(b"lib/custom/pkg.zip".to_vec(), Arc::new(Vec::new()));
        assert!(is_virtual_dir(&cache, b"lib/custom"));
        // Partial prefix without '/' boundary must NOT match.
        assert!(!is_virtual_dir(&cache, b"lib/cus"));
    }

    #[test]
    fn allowed_python_exe_and_child_bootstrap_code_escaping() {
        for ok in [
            "python",
            "python3",
            "python3.15",
            "/usr/bin/python3",
            "/lib/python3.15",
        ] {
            assert!(is_allowed_python_exe(ok), "expected allowed: {ok}");
        }
        for bad in ["", "sh", "/bin/sh", "bash", "python2", "python3.14", "perl"] {
            assert!(!is_allowed_python_exe(bad), "expected rejected: {bad}");
        }

        let code = build_child_bootstrap_code(
            "[\"python3\",\"-c\",\"print('hi')\"]",
            "/work/a \"quoted\" dir",
            "{\"K\":\"v\\n1\"}",
            "[\"/work\"]",
        );
        assert!(code.contains("def _parru_child_main():"));
        assert!(code.contains("_parru_child_main()"));
        assert!(code.contains("runpy.run_module"));
        assert!(code.contains("runpy.run_path"));
        assert!(code.contains("quoted"));
    }

    #[test]
    fn redact_utf8_and_host_state_write_bytes_drain_redacted() {
        let secret = "sk-cpython-guest-secret-5555";
        let policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("TOK").unwrap())
            .unwrap();
        let mut resolved = BTreeMap::new();
        resolved.insert("TOK".to_owned(), SecretValue::from_utf8(secret));
        let vault = SecretVault::from_resolved_pairs("default", &policy, resolved, None).unwrap();
        let redactor = vault.redactor();

        let scrubbed = redact_utf8(&redactor, format!("val={secret}").as_bytes());
        assert!(!scrubbed.contains(secret));
        assert!(scrubbed.contains("[REDACTED]"));

        let (_tmp, pfs, ch) = open_temp_patchfs();
        let mut st = CpythonHostState::new(pfs, ch, "main", redactor);
        assert_eq!(
            runtime_io_host_ops::write_bytes(&mut st, 1, format!("out:{secret}").into_bytes()),
            i64::try_from(4 + secret.len()).unwrap()
        );
        assert_eq!(
            runtime_io_host_ops::write_bytes(&mut st, 2, format!("err:{secret}").into_bytes()),
            i64::try_from(4 + secret.len()).unwrap()
        );
        let (out, err) = st.drain_redacted();
        assert!(!out.contains(secret) && out.contains("out:[REDACTED]"));
        assert!(!err.contains(secret) && err.contains("err:[REDACTED]"));
        // Draining empties both buffers.
        assert_eq!(st.drain_redacted(), (String::new(), String::new()));
    }

    #[test]
    fn child_stdin_pipe_write_read_close_and_cancel_wakeup() {
        let pipe = Arc::new(ChildStdinPipe::new());
        let cancel = Arc::new(AtomicBool::new(false));
        assert_eq!(pipe.write(b"abcdef"), 6);
        assert!(pipe.read(0, &cancel).is_empty());
        assert_eq!(pipe.read(2, &cancel), b"ab");
        assert_eq!(pipe.read(10, &cancel), b"cdef");

        // Cancel unblocks a waiting reader on an open empty pipe.
        let p_clone = Arc::clone(&pipe);
        let c_clone = Arc::clone(&cancel);
        let reader = thread::spawn(move || p_clone.read(16, &c_clone));
        thread::sleep(Duration::from_millis(10));
        cancel.store(true, Ordering::SeqCst);
        assert!(reader.join().unwrap().is_empty());

        // Closing causes subsequent writes to fail with ERR_EIO and reads to return EOF.
        cancel.store(false, Ordering::SeqCst);
        pipe.close();
        assert_eq!(pipe.write(b"late"), i64::from(ERR_EIO));
        assert!(pipe.read(16, &cancel).is_empty());
    }

    #[test]
    fn maybe_set_fuel_respects_epoch_only_vs_fuel_enabled_engines() {
        let epoch_engine =
            Engine::new(&engine_config_epoch_only(EngineIsaPolicy::core_strict())).unwrap();
        let mut epoch_store = Store::new(&epoch_engine, ());
        assert!(epoch_store.get_fuel().is_err());
        maybe_set_fuel(&mut epoch_store, 999).expect("epoch-only maybe_set_fuel is no-op");

        let fuel_engine =
            Engine::new(&engine_config_with_policy(EngineIsaPolicy::core_strict())).unwrap();
        let mut fuel_store = Store::new(&fuel_engine, ());
        maybe_set_fuel(&mut fuel_store, 12_345).expect("fuel-enabled sets fuel");
        assert_eq!(fuel_store.get_fuel().unwrap(), 12_345);
    }

    #[test]
    fn host_state_rng_clock_and_cancelled_sleep_ns() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        let r1 = st.next_random_u64();
        let r2 = st.next_random_u64();
        let r3 = st.next_random_u64();
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);

        let t1 = st.monotonic_now_ns();
        let t2 = st.monotonic_now_ns();
        assert!(t2 >= t1);

        assert!(!st.is_cancelled());
        st.set_cancelled(true);
        assert!(st.is_cancelled());

        // Cancelled sleep_ns must exit immediately even for a multi-second request.
        let started = Instant::now();
        runtime_io_host_ops::sleep_ns(&mut st, 5_000_000_000);
        assert!(started.elapsed() < Duration::from_millis(200));

        // Reading stdin with no stdin_pipe returns empty immediately.
        assert!(runtime_io_host_ops::read_stdin(&mut st, 64).is_empty());
    }

    #[test]
    fn sleep_ns_with_deterministic_deadline_cap_oversleep_and_interrupt() {
        use std::cell::Cell;
        // nanoseconds requested, first wake in ms, stop after N wakes, slices in ms
        let simulate = |ns, wake, stop_after| {
            let elapsed = Cell::new(Duration::ZERO);
            let count = Cell::new(0usize);
            let mut slices = Vec::new();
            sleep_ns_with(
                ns,
                || count.get() == stop_after,
                || elapsed.get(),
                |slice| {
                    assert!(slice <= SLEEP_POLL_SLICE);
                    slices.push(slice.as_millis());
                    let actual = if count.get() == 0 {
                        Duration::from_millis(wake)
                    } else {
                        slice
                    };
                    elapsed.set(elapsed.get() + actual);
                    count.set(count.get() + 1);
                },
            );
            slices
        };
        assert!(simulate(0, 10, usize::MAX).is_empty());
        assert!(simulate(100_000_000, 10, 0).is_empty());
        assert_eq!(simulate(u64::MAX, 10, usize::MAX), vec![10; 3000]);
        assert_eq!(simulate(25_000_000, 10, usize::MAX), [10, 10, 5]);
        assert_eq!(simulate(18_000_000, 12, usize::MAX), [10, 6]);
        assert_eq!(simulate(11_000_000, 12, usize::MAX), [10]);
        assert_eq!(simulate(10_000_000, 7, usize::MAX), [10, 3]);
        assert_eq!(simulate(50_000_000, 10, 2), [10, 10]);
    }

    #[test]
    fn cooperative_escalation_is_bound_to_the_turn_even_for_a_reused_id() {
        let turns = Arc::new(TurnControl::default());
        turns.checkpoints.store(true, Ordering::Release);
        let engine =
            Engine::new(&engine_config_epoch_only(EngineIsaPolicy::core_strict())).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let soft = AtomicBool::new(false);
        let timeout = AtomicBool::new(false);
        let active = turns.begin(42, &cancel, &soft, &timeout);
        let request = |id| turns.interrupt(id, Duration::from_secs(1), &soft, &cancel, &engine);
        assert_eq!(request(43), CellCancellation::StaleCell);
        assert_eq!(request(42), CellCancellation::Signalled);
        assert_eq!(request(42), CellCancellation::AlreadyCancelling);
        let seq = lock_unpoisoned(&turns.state).sequence;
        assert!(!active.finish());
        assert!(!soft.load(Ordering::Acquire));
        assert_eq!(request(42), CellCancellation::NoActiveCell);
        let next = turns.begin(42, &cancel, &soft, &timeout);
        turns.escalate_if_current(seq, &cancel, &engine);
        assert!(!cancel.load(Ordering::Acquire));
        assert!(!next.finish());
    }

    #[test]
    fn host_state_sleep_ns_mid_sleep_cancel_and_deadline_wake() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Mid-sleep cancellation wakes a long sleep promptly via `should_wake_sleep`.
        let cancel_flag = st.cancel_requested_arc();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(35));
            cancel_flag.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        runtime_io_host_ops::sleep_ns(&mut st, 5_000_000_000);
        let elapsed = started.elapsed();
        releaser.join().expect("join cancel thread");
        assert!(
            elapsed < Duration::from_millis(500),
            "mid-sleep cancel took too long: {elapsed:?}"
        );

        // Mid-sleep wall-clock `turn_deadline` expiry also wakes sleep promptly.
        st.set_cancelled(false);
        *lock_unpoisoned(&st.turn_deadline) = Some(Instant::now() + Duration::from_millis(35));
        let started = Instant::now();
        runtime_io_host_ops::sleep_ns(&mut st, 5_000_000_000);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "mid-sleep deadline wake took too long: {elapsed:?}"
        );
        assert!(st.timed_out.load(Ordering::Acquire));
    }

    #[test]
    fn patchfs_buffered_mutations_respect_the_flush_quota_before_growing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = PatchFsConfig::new(tmp.path().join("pfs"));
        config.quota.max_write_bytes_per_operation = 8;
        config.quota.max_logical_file_size = 16;
        let mut engine = PatchFsEngine::open_duckdb(config).unwrap();
        let channel = engine
            .create_channel("main", OsAccessMode::ReadWrite)
            .unwrap();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(
            Arc::new(Mutex::new(engine)),
            channel.id,
            "main",
            vault.redactor(),
        );
        let path = "/work/quota";
        let fd = patchfs_host_ops::open(&mut st, path.into(), FS_CREAT | FS_RDWR);
        assert!(fd > 0);
        assert_eq!(
            patchfs_host_ops::splice(&mut st, fd, 0, 0, b"abcd".to_vec()),
            4
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, fd, 9), ERR_ENOSPC);
        assert_eq!(
            patchfs_host_ops::splice(&mut st, fd, 7, 0, vec![0; 2]),
            i64::from(ERR_ENOSPC)
        );
        assert_eq!(
            patchfs_host_ops::splice(&mut st, fd, 1, 0, vec![0; 5]),
            i64::from(ERR_ENOSPC)
        );
        assert_eq!(patchfs_host_ops::read(&mut st, fd, 0, 8).unwrap(), b"abcd");
        assert_eq!(patchfs_host_ops::splice(&mut st, fd, 7, 0, vec![1]), 8);
        assert_eq!(patchfs_host_ops::close(&mut st, fd), 0);
        let ro = patchfs_host_ops::open(&mut st, path.into(), 0);
        assert!(ro > 0);
        assert_eq!(patchfs_host_ops::truncate(&mut st, ro, 1), ERR_EBADF);
        assert_eq!(
            patchfs_host_ops::splice(&mut st, ro, 0, 1, vec![1]),
            i64::from(ERR_EBADF)
        );
        assert_eq!(
            patchfs_host_ops::read(&mut st, ro, 0, 8).unwrap(),
            b"abcd\0\0\0\x01"
        );
        assert_eq!(patchfs_host_ops::close(&mut st, ro), 0);
        let wo = patchfs_host_ops::open(&mut st, path.into(), FS_WRONLY);
        assert!(wo > 0);
        assert_eq!(patchfs_host_ops::read(&mut st, wo, 0, 4), Err(ERR_EBADF));
        assert_eq!(patchfs_host_ops::close(&mut st, wo), 0);
    }

    #[test]
    fn patchfs_host_ops_devnull_root_and_invalid_handles() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Root cannot be opened as a file; stat_raw("/") reports directory.
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/".to_owned(), 0),
            i64::from(ERR_EISDIR)
        );
        let root_st = patchfs_host_ops::stat_raw(&mut st, "/".to_owned());
        assert_eq!(root_st.status, 0);
        assert_eq!(root_st.is_dir, 1);

        // /dev/null lifecycle.
        let dn_st = patchfs_host_ops::stat_raw(&mut st, "/dev/null".to_owned());
        assert_eq!(dn_st.status, 0);
        let h = patchfs_host_ops::open(&mut st, "/dev/null".to_owned(), FS_RDWR);
        assert!(h > 0);
        assert_eq!(
            patchfs_host_ops::splice(&mut st, h, 0, 0, b"discard".to_vec()),
            7
        );
        assert!(
            patchfs_host_ops::read(&mut st, h, 0, 16)
                .unwrap()
                .is_empty()
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, h, 0), 0);
        assert_eq!(patchfs_host_ops::fdatasync(&mut st, h), 0);
        assert_eq!(patchfs_host_ops::fstat_raw(&mut st, h).status, 0);
        assert_eq!(patchfs_host_ops::close(&mut st, h), 0);
        assert_eq!(patchfs_host_ops::close(&mut st, h), ERR_EBADF);

        // Invalid handles fail cleanly.
        assert_eq!(
            patchfs_host_ops::splice(&mut st, 999, 0, 0, vec![1]),
            i64::from(ERR_EBADF)
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, 999, 0), ERR_EBADF);
        assert_eq!(patchfs_host_ops::fdatasync(&mut st, 999), ERR_EBADF);
        assert_eq!(patchfs_host_ops::fstat_raw(&mut st, 999).status, ERR_EBADF);
        assert_eq!(patchfs_host_ops::read(&mut st, 999, 0, 16), Err(ERR_EBADF));
    }

    #[test]
    fn gate2a_failed_flush_is_retryable_and_read_errors_are_not_eof() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(Arc::clone(&pfs), ch, "main", vault.redactor());
        let path = "/work/pending";
        let writer = patchfs_host_ops::open(&mut st, path.into(), FS_CREAT | FS_RDWR);
        let reader = patchfs_host_ops::open(&mut st, path.into(), 0);
        assert!(writer > 0 && reader > 0);
        assert_eq!(patchfs_host_ops::read(&mut st, reader, 0, 5), Ok(vec![]));
        assert_eq!(
            patchfs_host_ops::splice(&mut st, writer, 0, 0, b"hello".to_vec()),
            5
        );
        st.set_fs_acl(PatchFsPathAcl::read_only_all());
        assert_eq!(st.flush_all_dirty(), Err(ERR_EROFS));
        assert_eq!(
            patchfs_host_ops::read(&mut st, reader, 0, 5),
            Err(ERR_EROFS)
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, path.into()).status,
            ERR_EROFS
        );
        assert!(st.set_channel_id(ch).is_err());
        st.set_fs_acl(PatchFsPathAcl::default_session());
        st.sync_workspace().unwrap();
        assert_eq!(patchfs_host_ops::close(&mut st, writer), 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, writer, 0, 5),
            Err(ERR_EBADF)
        );
        assert_eq!(
            patchfs_host_ops::read(&mut st, reader, 0, 5).unwrap(),
            b"hello"
        );
        assert_eq!(patchfs_host_ops::read(&mut st, reader, 5, 1), Ok(vec![]));
        let bp = normalize_guest_byte_path(path).unwrap();
        lock_unpoisoned(&pfs)
            .delete_path(
                ch,
                &bp,
                change_meta("host delete"),
                &CancellationToken::default(),
            )
            .unwrap();
        assert_eq!(
            patchfs_host_ops::read(&mut st, reader, 0, 5),
            Err(ERR_ENOENT)
        );

        // Failed `close()` reports the errno to the guest and closes/discards the handle
        // (POSIX/WASI close semantics) so caught ENOSPC/EROFS does not leave a zombie
        // handle poisoning future turns or committing rejected bytes later.
        let writer2 = patchfs_host_ops::open(&mut st, "/work/aborted".into(), FS_CREAT | FS_RDWR);
        assert!(writer2 > 0);
        assert_eq!(
            patchfs_host_ops::splice(&mut st, writer2, 0, 0, b"rejected".to_vec()),
            8
        );
        st.set_fs_acl(PatchFsPathAcl::read_only_all());
        assert_eq!(patchfs_host_ops::close(&mut st, writer2), ERR_EROFS);
        assert_eq!(
            patchfs_host_ops::read(&mut st, writer2, 0, 8),
            Err(ERR_EBADF)
        );
        st.sync_workspace().unwrap();
        st.set_channel_id(ch).unwrap();
        st.set_fs_acl(PatchFsPathAcl::default_session());
        st.sync_workspace().unwrap();
        assert_eq!(
            lock_unpoisoned(&pfs)
                .read_bytes(
                    ch,
                    &normalize_guest_byte_path("/work/aborted").unwrap(),
                    &CancellationToken::default(),
                )
                .unwrap(),
            b""
        );
    }

    #[test]
    fn patchfs_host_ops_full_file_dir_unlink_rename_and_listdir_lifecycle() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Missing file without FS_CREAT -> ERR_ENOENT.
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/work/missing.txt".to_owned(), 0),
            i64::from(ERR_ENOENT)
        );
        assert_eq!(patchfs_host_ops::mkdir(&mut st, "/work".to_owned()), 0);
        assert_eq!(patchfs_host_ops::mkdir(&mut st, "/work/sub".to_owned()), 0);

        // Create file with FS_CREAT | FS_RDWR, write via splice, inspect dirty fstat, flush via fdatasync.
        let h1 = patchfs_host_ops::open(&mut st, "/work/sub/a.txt".to_owned(), FS_CREAT | FS_RDWR);
        assert!(h1 > 0);
        // FS_CREAT | FS_EXCL must fail with ERR_EEXIST.
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/work/sub/a.txt".to_owned(), FS_CREAT | FS_EXCL),
            i64::from(ERR_EEXIST)
        );
        assert_eq!(
            patchfs_host_ops::splice(&mut st, h1, 0, 0, b"hello world".to_vec()),
            11
        );
        assert_eq!(patchfs_host_ops::fstat_raw(&mut st, h1).size_bytes, 11);
        assert_eq!(patchfs_host_ops::fdatasync(&mut st, h1), 0);
        assert_eq!(patchfs_host_ops::read(&mut st, h1, 0, 5).unwrap(), b"hello");
        assert_eq!(
            patchfs_host_ops::read(&mut st, h1, 6, 10).unwrap(),
            b"world"
        );

        // Truncate down then zero-extend.
        assert_eq!(patchfs_host_ops::truncate(&mut st, h1, 5), 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, h1, 0, 10).unwrap(),
            b"hello"
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, h1, 7), 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, h1, 0, 10).unwrap(),
            b"hello\0\0"
        );

        // Rename while open updates handle path cleanly.
        assert_eq!(
            patchfs_host_ops::rename(
                &mut st,
                "/work/sub/a.txt".to_owned(),
                "/work/sub/b.txt".to_owned()
            ),
            0
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work/sub/a.txt".to_owned()).status,
            ERR_ENOENT
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work/sub/b.txt".to_owned()).size_bytes,
            7
        );

        // Unlink while open keeps unlinked snapshot readable on h1 until closed.
        assert_eq!(
            patchfs_host_ops::unlink(&mut st, "/work/sub/b.txt".to_owned()),
            0
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work/sub/b.txt".to_owned()).status,
            ERR_ENOENT
        );
        assert_eq!(patchfs_host_ops::read(&mut st, h1, 0, 5).unwrap(), b"hello");
        assert_eq!(patchfs_host_ops::close(&mut st, h1), 0);

        // Non-empty rmdir fails with ERR_ENOTEMPTY; empty rmdir succeeds.
        assert_eq!(
            patchfs_host_ops::rmdir(&mut st, "/work".to_owned()),
            ERR_ENOTEMPTY
        );
        assert_eq!(patchfs_host_ops::rmdir(&mut st, "/work/sub".to_owned()), 0);

        // Root listdir includes virtual dirs lib, tmp, work.
        let cnt = patchfs_host_ops::listdir_count(&mut st, "/".to_owned());
        assert!(cnt >= 3);
        let names: Vec<String> = (0..cnt)
            .map(|idx| patchfs_host_ops::listdir_entry(&mut st, "/".to_owned(), idx).name)
            .collect();
        assert!(names.contains(&"lib".to_owned()));
        assert!(names.contains(&"work".to_owned()));
        assert!(names.contains(&"tmp".to_owned()));
        assert_eq!(
            patchfs_host_ops::listdir_entry(&mut st, "/".to_owned(), -1).status,
            ERR_EINVAL
        );
        assert_eq!(
            patchfs_host_ops::listdir_entry(&mut st, "/".to_owned(), cnt + 5).status,
            ERR_ENOENT
        );
    }

    #[test]
    fn workspace_file_shared_and_rom_zip_mount_and_member_reads() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(Arc::clone(&pfs), ch, "main", vault.redactor());
        let ro_cache = Arc::clone(&st.readonly_zip_cache);

        // Empty batch returns Ok(0).
        assert_eq!(
            write_workspace_files_shared(&pfs, ch, &ro_cache, &[]).unwrap(),
            0
        );
        // Single and batch writes auto-create parent directories.
        write_workspace_file_shared(&pfs, ch, &ro_cache, "/work/pkg/a.py", b"x = 1").unwrap();
        assert_eq!(
            read_workspace_file_shared(&pfs, ch, "/work/pkg/a.py").unwrap(),
            b"x = 1"
        );
        assert_eq!(
            write_workspace_files_shared(
                &pfs,
                ch,
                &ro_cache,
                &[
                    ("/work/deep/one.txt", b"one"),
                    ("/work/deep/two.txt", b"two"),
                ],
            )
            .unwrap(),
            2
        );
        assert_eq!(
            read_workspace_file_shared(&pfs, ch, "/work/deep/two.txt").unwrap(),
            b"two"
        );

        // Mount ROM stdlib and scientific site zips, verify ROM cache read and zip member access.
        let stdlib_zip = build_test_zip(&[
            ("pkg/info.txt", b"zip-metadata-ok", 8),
            ("pkg/mod.py", b"x = 2", 0),
        ]);
        mount_stdlib_zip_shared(&pfs, ch, &ro_cache, &stdlib_zip).unwrap();
        mount_scientific_site_zip_shared(&pfs, ch, &ro_cache, b"sci-zip-bytes").unwrap();
        assert_eq!(
            read_workspace_file_with_rom_shared(&pfs, ch, &ro_cache, "/lib/python315.zip").unwrap(),
            stdlib_zip
        );
        assert_eq!(
            read_workspace_file_with_rom_shared(
                &pfs,
                ch,
                &ro_cache,
                "/lib/site-packages/parru-scientific-site.zip"
            )
            .unwrap(),
            b"sci-zip-bytes"
        );

        // Non-.py member inside mounted ROM zip can be stat'd and read directly via PatchFS host ops.
        let mstat =
            patchfs_host_ops::stat_raw(&mut st, "/lib/python315.zip/pkg/info.txt".to_owned());
        assert_eq!(mstat.status, 0);
        assert_eq!(mstat.size_bytes, 15);
        let mh = patchfs_host_ops::open(&mut st, "/lib/python315.zip/pkg/info.txt".to_owned(), 0);
        assert!(mh > 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, mh, 0, 64).unwrap(),
            b"zip-metadata-ok"
        );
        assert_eq!(patchfs_host_ops::close(&mut st, mh), 0);
    }

    #[test]
    fn child_stop_is_one_way_and_reaping_preserves_completion() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let mut st = CpythonHostState::new(pfs, ch, "main", Arc::new(Redactor::empty()));
        let make = |s: &mut CpythonHostState| {
            s.spawn_child_actor("child-test", 256 * 1024, false, None, |pipe, cancel| {
                let stdout = pipe.read(16, &cancel);
                ChildWaitResult {
                    status: 0,
                    exit_code: 7,
                    stdout,
                    stderr: Vec::new(),
                }
            })
        };
        let first = make(&mut st);
        let second = make(&mut st);
        assert!(first > 0 && second > first);
        assert_eq!(st.cancel_child(first, 0), ERR_EINVAL);
        assert_eq!(st.cancel_child(first, 15), 0);
        assert_eq!(st.cancel_child(first, 9), 0);
        assert!(!st.is_cancelled());
        let stopped = runtime_io_host_ops::child_wait(&mut st, first);
        assert_eq!((stopped.status, stopped.exit_code), (0, -15));
        assert_eq!(st.cancel_child(first, 9), ERR_EBADF);
        assert_eq!(runtime_io_host_ops::child_poll(&mut st, second), 0);
        assert_eq!(
            runtime_io_host_ops::child_stdin_write(&mut st, second, b"alive".to_vec()),
            5
        );
        assert!(
            st.children
                .get_mut(&second)
                .unwrap()
                .receive(Duration::from_secs(1))
        );
        assert_eq!(st.cancel_child(second, 9), 0);
        assert_eq!(runtime_io_host_ops::child_poll(&mut st, second), 1);
        let completed = runtime_io_host_ops::child_wait(&mut st, second);
        assert_eq!((completed.status, completed.exit_code), (0, 7));
        assert_eq!(completed.stdout, b"alive");
        assert!(st.children.is_empty());
    }

    #[test]
    fn child_stop_timeout_never_reports_an_unfinished_actor_as_reaped() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let mut st = CpythonHostState::new(pfs, ch, "main", Arc::new(Redactor::empty()));
        let (release, blocked) = std::sync::mpsc::channel();
        let h = st.spawn_child_actor("blocked-test", 256 * 1024, false, None, move |_, _| {
            let _ = blocked.recv_timeout(Duration::from_secs(5));
            child_error(ERR_EIO, b"interrupted")
        });
        assert_eq!(st.cancel_child(h, 9), 0);
        st.children.get_mut(&h).unwrap().stop = Some((9, Instant::now() - CHILD_STOP_GRACE));
        assert_eq!(runtime_io_host_ops::child_poll(&mut st, h), ERR_ETIMEDOUT);
        assert_eq!(
            runtime_io_host_ops::child_wait(&mut st, h).status,
            ERR_ETIMEDOUT
        );
        release.send(()).unwrap();
        assert!(
            st.children
                .get_mut(&h)
                .unwrap()
                .receive(Duration::from_secs(1))
        );
        let stopped = runtime_io_host_ops::child_wait(&mut st, h);
        assert_eq!((stopped.status, stopped.exit_code), (0, -9));
        assert!(stopped.stderr.is_empty());
        assert!(st.children.is_empty());
    }

    #[test]
    fn child_spawn_policy_denials_and_patchfs_cli_subprocess_redaction() {
        let secret = "sk-child-cli-secret-314159";
        let policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("S").unwrap())
            .unwrap();
        let mut resolved = BTreeMap::new();
        resolved.insert("S".to_owned(), SecretValue::from_utf8(secret));
        let vault = SecretVault::from_resolved_pairs("default", &policy, resolved, None).unwrap();

        let (_tmp, pfs, ch) = open_temp_patchfs();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Malformed argv JSON, empty argv, forbidden shell exe, and python without engine/pre all fail closed.
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                "not-json".to_owned(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EINVAL)
        );
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                "[]".to_owned(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EINVAL)
        );
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                "[\"/bin/sh\",\"-c\",\"id\"]".to_owned(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EPERM)
        );
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                "[\"python3\",\"-c\",\"print(1)\"]".to_owned(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EPERM)
        );

        // Invalid child handle operations return ERR_EBADF.
        assert_eq!(
            runtime_io_host_ops::child_stdin_write(&mut st, 42, b"x".to_vec()),
            i64::from(ERR_EBADF)
        );
        assert_eq!(
            runtime_io_host_ops::child_stdin_close(&mut st, 42),
            ERR_EBADF
        );
        assert_eq!(runtime_io_host_ops::child_poll(&mut st, 42), ERR_EBADF);
        assert_eq!(
            runtime_io_host_ops::child_wait(&mut st, 42).status,
            ERR_EBADF
        );

        // Spawn depth cap rejects spawning when at MAX_CHILD_SPAWN_DEPTH.
        st.spawn_depth = MAX_CHILD_SPAWN_DEPTH;
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                "[\"cat\"]".to_owned(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EPERM)
        );
        st.spawn_depth = 0;

        // Allowed PatchFS virtual CLI (`cat`) streams stdin and redacts secrets from stdout!
        let handle = runtime_io_host_ops::child_spawn(
            &mut st,
            "[\"cat\"]".to_owned(),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        assert!(handle > 0);
        let msg = format!("echo={secret}\n");
        assert_eq!(
            runtime_io_host_ops::child_stdin_write(&mut st, handle, msg.as_bytes().to_vec()),
            i64::try_from(msg.len()).unwrap()
        );
        assert_eq!(runtime_io_host_ops::child_stdin_close(&mut st, handle), 0);
        let res = runtime_io_host_ops::child_wait(&mut st, handle);
        assert_eq!(res.status, 0);
        assert_eq!(res.exit_code, 0);
        let stdout = String::from_utf8(res.stdout).unwrap();
        assert!(!stdout.contains(secret));
        assert!(stdout.contains("echo=[REDACTED]"));
    }

    #[test]
    fn mkdir_materializes_virtual_parent_and_rejects_missing_non_virtual_parent() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Virtual root dir `/work` should materialize automatically on mkdir("/work/.codex").
        assert_eq!(
            patchfs_host_ops::mkdir(&mut st, "/work/.codex".to_owned()),
            0
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work".to_owned()).is_dir,
            1
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work/.codex".to_owned()).is_dir,
            1
        );
        // Non-virtual missing parent inside writable `/work` must still fail closed with ERR_ENOENT.
        assert_eq!(
            patchfs_host_ops::mkdir(&mut st, "/work/no_such_dir/sub".to_owned()),
            ERR_ENOENT
        );
        // Path outside writable ACL roots fails closed with ERR_EROFS.
        assert_eq!(
            patchfs_host_ops::mkdir(&mut st, "/no_such_dir/sub".to_owned()),
            ERR_EROFS
        );
    }

    #[test]
    fn live_03_stdlib_rom_zip_and_readonly_channel_fail_closed_with_erofs() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(Arc::clone(&pfs), ch, "main", vault.redactor());
        let ro_cache = Arc::new(RwLock::new(HashMap::new()));
        st.set_runtime_controls(
            Arc::new(AtomicU64::new(DEFAULT_CPYTHON_TURN_FUEL)),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&ro_cache),
        );

        let stdlib_bytes = build_test_zip(&[("demo.py", b"VALUE = 123\n", 0)]);
        mount_stdlib_zip_shared(&pfs, ch, &ro_cache, &stdlib_bytes).unwrap();
        let sci_bytes = build_test_zip(&[("sci_mod.py", b"SCI = 1\n", 0)]);
        mount_scientific_site_zip_shared(&pfs, ch, &ro_cache, &sci_bytes).unwrap();
        mount_readonly_rom_file_shared(
            &ro_cache,
            "/etc/parru-rom.conf",
            Arc::new(b"RO=1".to_vec()),
        )
        .unwrap();

        // Read-only open works and preserves exact bytes.
        let ro_h = patchfs_host_ops::open(&mut st, "/lib/python315.zip".to_owned(), 0);
        assert!(ro_h > 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, ro_h, 0, stdlib_bytes.len() as u64).unwrap(),
            stdlib_bytes
        );
        // Raw splice & truncate on read-only ROM handle fail closed with ERR_EROFS!
        assert_eq!(
            patchfs_host_ops::splice(&mut st, ro_h, 0, 0, b"tamper".to_vec()),
            i64::from(ERR_EROFS)
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, ro_h, 0), ERR_EROFS);
        assert_eq!(patchfs_host_ops::close(&mut st, ro_h), 0);

        // Every write/mutate open flag on stdlib zip, sci zip, custom ROM, and zip member fails with ERR_EROFS!
        for path in [
            "/lib/python315.zip",
            "/lib/python315.zip/demo.py",
            "/lib/site-packages/parru-scientific-site.zip",
            "/etc/parru-rom.conf",
        ] {
            for flag in [FS_WRONLY, FS_RDWR, FS_CREAT, FS_TRUNC, FS_APPEND] {
                assert_eq!(
                    patchfs_host_ops::open(&mut st, path.to_owned(), flag),
                    i64::from(ERR_EROFS),
                    "expected ERR_EROFS for open({path:?}, flags={flag})"
                );
            }
            assert_eq!(
                patchfs_host_ops::unlink(&mut st, path.to_owned()),
                ERR_EROFS,
                "expected ERR_EROFS for unlink({path:?})"
            );
            assert_eq!(
                patchfs_host_ops::rename(&mut st, path.to_owned(), "/tmp/moved.zip".to_owned()),
                ERR_EROFS,
                "expected ERR_EROFS for rename src={path:?}"
            );
            assert_eq!(
                patchfs_host_ops::rename(&mut st, "/work/x.txt".to_owned(), path.to_owned()),
                ERR_EROFS,
                "expected ERR_EROFS for rename dst={path:?}"
            );
        }
        assert_eq!(
            patchfs_host_ops::mkdir(&mut st, "/lib/python315.zip/evil".to_owned()),
            ERR_EROFS
        );
        assert_eq!(
            patchfs_host_ops::rmdir(&mut st, "/lib".to_owned()),
            ERR_EROFS
        );
        assert_eq!(
            patchfs_host_ops::rename(&mut st, "/lib".to_owned(), "/tmp/lib".to_owned()),
            ERR_EROFS
        );

        // Mounted stdlib bytes remain 100% intact after every mutation attempt!
        let verify_h = patchfs_host_ops::open(&mut st, "/lib/python315.zip".to_owned(), 0);
        assert!(verify_h > 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, verify_h, 0, stdlib_bytes.len() as u64).unwrap(),
            stdlib_bytes
        );
        assert_eq!(patchfs_host_ops::close(&mut st, verify_h), 0);

        // ReadOnly forked PatchFS channel rejects writes/mutates with ERR_EROFS!
        write_workspace_file_shared(&pfs, ch, &ro_cache, "/work/seed.txt", b"seed").unwrap();
        let ro_ch = {
            let mut eng = lock_unpoisoned(&pfs);
            eng.fork_channel(ch, "ro-snap", OsAccessMode::ReadOnly)
                .unwrap()
                .id
        };
        st.set_channel_id(ro_ch).unwrap();
        let h_read = patchfs_host_ops::open(&mut st, "/work/seed.txt".to_owned(), 0);
        assert!(h_read > 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, h_read, 0, 16).unwrap(),
            b"seed"
        );
        assert_eq!(patchfs_host_ops::close(&mut st, h_read), 0);
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/work/seed.txt".to_owned(), FS_WRONLY),
            i64::from(ERR_EROFS)
        );
        assert_eq!(
            patchfs_host_ops::unlink(&mut st, "/work/seed.txt".to_owned()),
            ERR_EROFS
        );
    }

    #[test]
    fn live_05_stdout_stderr_preserves_gt_16kib_and_caps_at_4mib_with_truncated_flag() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // 1. > 16 KiB (64 KiB) must be completely preserved with truncated == false!
        let payload_64k = vec![b'A'; 64 * 1024];
        assert_eq!(
            runtime_io_host_ops::write_bytes(&mut st, 1, payload_64k.clone()),
            (64 * 1024) as i64
        );
        let (out_64k, err_64k, trunc_64k) = st.drain_redacted_with_truncated();
        assert_eq!(out_64k.len(), 64 * 1024);
        assert!(err_64k.is_empty());
        assert!(!trunc_64k);

        // 2. > 4 MiB default cap (5 MiB) caps combined stdout + stderr at 4 MiB and sets truncated = true.
        let chunk_1m = vec![b'B'; 1024 * 1024];
        for _ in 0..5 {
            assert_eq!(
                runtime_io_host_ops::write_bytes(&mut st, 1, chunk_1m.clone()),
                (1024 * 1024) as i64
            );
        }
        // Further stderr after cap is also cleanly drained & dropped without growing buffers.
        assert_eq!(
            runtime_io_host_ops::write_bytes(&mut st, 2, b"overflow-err".to_vec()),
            12
        );
        let (out_5m, err_5m, trunc_5m) = st.drain_redacted_with_truncated();
        assert_eq!(out_5m.len(), DEFAULT_MAX_OUTPUT_BYTES);
        assert!(err_5m.is_empty());
        assert!(trunc_5m);

        // 3. Caller-overridable combined stdout + stderr cap preserves exact prefix.
        st.max_output_bytes.store(10, Ordering::SeqCst);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"123456".to_vec());
        runtime_io_host_ops::write_bytes(&mut st, 2, b"abcdef".to_vec());
        let (o, e, t) = st.drain_redacted_with_truncated();
        assert_eq!(o, "123456");
        assert_eq!(e, "abcd");
        assert!(t);
    }

    #[test]
    fn gate2c_redaction_before_max_output_bytes_truncation_prevents_prefix_leak() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let secret = "PARRU_SUPER_SECRET_CAP_BOUNDARY_987654321";
        let policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("API_KEY").unwrap())
            .unwrap();
        let provider = crate::secrets::InMemorySecretProvider::new("default")
            .unwrap()
            .with_secret("API_KEY", secret.as_bytes().to_vec())
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // Cap lands right inside the secret: 10 bytes prefix + first 6 bytes of secret = 16!
        // Under the old raw-truncate-before-redact bug, "PARRU" leaked unredacted.
        st.max_output_bytes.store(16, Ordering::SeqCst);
        let payload = format!("0123456789{secret}TAIL");
        runtime_io_host_ops::write_bytes(&mut st, 1, payload.into_bytes());
        let (out, err, truncated) = st.drain_redacted_with_truncated();
        assert!(truncated, "output exceeding 16 bytes must set truncated");
        assert!(err.is_empty());
        assert!(out.len() <= 16, "redacted output must stay <= cap: {out:?}");
        assert!(
            !out.contains("PARRU") && !out.contains("SUPER") && !out.contains("9876"),
            "secret prefix leaked across max_output_bytes boundary: {out:?}"
        );
        assert!(
            out.starts_with("0123456789[REDAC"),
            "expected redacted placeholder prefix after 10-byte prefix, got {out:?}"
        );

        // Also verify cross-chunk split right at the cap boundary for extra_redactor!
        let extra_secret = "EXTRA_HTTP_BEARER_TOKEN_XYZ999";
        let extra = Arc::new(Redactor::from_secrets([extra_secret.as_bytes().to_vec()]));
        *st.extra_redactor.write().unwrap() = Some(extra);
        st.max_output_bytes.store(14, Ordering::SeqCst);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"ABCDEFGH".to_vec());
        runtime_io_host_ops::write_bytes(&mut st, 1, b"EXTRA_HTTP_".to_vec());
        runtime_io_host_ops::write_bytes(&mut st, 1, b"BEARER_TOKEN_XYZ999".to_vec());
        let (out2, _, trunc2) = st.drain_redacted_with_truncated();
        assert!(trunc2);
        assert!(out2.len() <= 14);
        assert!(
            !out2.contains("EXTRA") && !out2.contains("HTTP") && !out2.contains("XYZ"),
            "extra_redactor secret leaked across chunk+cap boundary: {out2:?}"
        );
        assert!(out2.starts_with("ABCDEFGH[RED"), "got {out2:?}");

        // F12: Multi-byte UTF-8 character split across chunks and cut by max_output_bytes
        // trims incomplete trailing UTF-8 sequence cleanly without replacement garbage.
        st.max_output_bytes.store(5, Ordering::SeqCst);
        let euro = "abc€xyz".as_bytes(); // "abc" (3) + "€" (3: 0xE2, 0x82, 0xAC) + "xyz"
        runtime_io_host_ops::write_bytes(&mut st, 1, euro[..4].to_vec());
        runtime_io_host_ops::write_bytes(&mut st, 1, euro[4..].to_vec());
        let (out_utf8, _, trunc_utf8) = st.drain_redacted_with_truncated();
        assert!(trunc_utf8);
        assert_eq!(out_utf8, "abc", "incomplete UTF-8 char must trim cleanly");

        // F11a: Untruncated mid-turn extra_redactor swap preserves output and redacts
        // new secrets cleanly via the complete untruncated buffer pass.
        st.max_output_bytes.store(64, Ordering::SeqCst);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"prefix NEW_SECRET_".to_vec());
        let swapped = Arc::new(Redactor::from_secrets([b"NEW_SECRET_555".to_vec()]));
        *st.extra_redactor.write().unwrap() = Some(swapped);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"555 suffix".to_vec());
        let (out_untrunc, _, trunc_untrunc) = st.drain_redacted_with_truncated();
        assert!(!trunc_untrunc);
        assert_eq!(out_untrunc, "prefix [REDACTED] suffix");

        // F11b: Mid-turn extra_redactor change AFTER output was already cut/truncated
        // fails closed so no discarded cap-boundary secret prefix can leak.
        st.max_output_bytes.store(8, Ordering::SeqCst);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"0123456789overflow".to_vec());
        let swapped2 = Arc::new(Redactor::from_secrets([b"ANOTHER_SECRET_999".to_vec()]));
        *st.extra_redactor.write().unwrap() = Some(swapped2);
        runtime_io_host_ops::write_bytes(&mut st, 1, b"after-swap".to_vec());
        let (out_swap, err_swap, trunc_swap) = st.drain_redacted_with_truncated();
        assert!(
            trunc_swap,
            "truncated mid-turn redactor swap must fail closed"
        );
        assert!(out_swap.is_empty());
        assert!(err_swap.is_empty());
    }

    #[test]
    fn gate2c_patchfs_ro_secret_overlay_serves_ro_and_rejects_mutation() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(Arc::clone(&pfs), ch, "main", vault.redactor());
        let overlay = crate::parrud_pqc::PatchFsRoSecretOverlay::new();
        let path = overlay
            .insert_ro(
                "api_key.txt",
                zeroize::Zeroizing::new(b"secret-val-123".to_vec()),
            )
            .unwrap();
        assert_eq!(path, "/secrets/api_key.txt");
        st.set_secret_overlay(overlay.clone());

        // Stat & RO read succeed from RAM overlay.
        let stat_dir = patchfs_host_ops::stat_raw(&mut st, "/secrets".to_owned());
        assert_eq!(stat_dir.status, 0);
        assert_eq!(stat_dir.is_dir, 1);
        let stat_file = patchfs_host_ops::stat_raw(&mut st, path.clone());
        assert_eq!(stat_file.status, 0);
        assert_eq!(stat_file.is_dir, 0);
        assert_eq!(stat_file.size_bytes, 14);

        let fd = patchfs_host_ops::open(&mut st, path.clone(), 0);
        assert!(fd > 0, "RO open on /secrets/** must succeed, got {fd}");
        let fstat_open = patchfs_host_ops::fstat_raw(&mut st, fd);
        assert_eq!(fstat_open.status, 0);
        assert_eq!(fstat_open.size_bytes, 14);
        let read_bytes = patchfs_host_ops::read(&mut st, fd, 0, 64).unwrap();
        assert_eq!(read_bytes, b"secret-val-123");

        // Mutations under /secrets/** MUST return ERR_EROFS!
        assert_eq!(
            patchfs_host_ops::open(&mut st, path.clone(), FS_WRONLY | FS_CREAT),
            i64::from(ERR_EROFS)
        );
        assert_eq!(patchfs_host_ops::unlink(&mut st, path.clone()), ERR_EROFS);
        assert_eq!(
            patchfs_host_ops::mkdir(&mut st, "/secrets/sub".to_owned()),
            ERR_EROFS
        );

        // F04: Clearing/zeroizing the overlay IMMEDIATELY revokes already-open FDs
        // (zero unzeroized secret copies retained inside OpenHandle)!
        overlay.clear_and_zeroize();
        assert_eq!(
            patchfs_host_ops::read(&mut st, fd, 0, 64),
            Err(ERR_ENOENT),
            "open secret FD must fail closed after overlay revocation"
        );
        assert_eq!(
            patchfs_host_ops::fstat_raw(&mut st, fd).status,
            ERR_ENOENT,
            "fstat on revoked secret FD must return ERR_ENOENT"
        );
        assert_eq!(patchfs_host_ops::close(&mut st, fd), 0);

        // PatchFsEngine itself contains ZERO persisted bytes for /secrets/api_key.txt!
        let bp = normalize_guest_byte_path(&path).unwrap();
        let cancel = CancellationToken::default();
        assert!(
            lock_unpoisoned(&pfs).read_bytes(ch, &bp, &cancel).is_err(),
            "RO secret overlay must never be written into PatchFsEngine/DuckDB"
        );
    }

    #[test]
    fn live_02_resource_limiter_enforces_512mib_default_2gib_sci_promotion_and_explicit_pin() {
        // 1. Default 512 MiB -> automatic promotion to 2 GiB when scientific bundle links.
        let default_state = Arc::new(
            SessionMemoryLimiterState::from_limits(&GuestSessionLimits::default()).unwrap(),
        );
        assert_eq!(
            default_state.memory_limit_bytes(),
            DEFAULT_LINEAR_MEMORY_LIMIT_BYTES
        );
        assert!(!default_state.is_explicit());
        assert_eq!(
            default_state.maybe_promote_scientific_memory_limit(),
            DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES
        );
        assert_eq!(
            default_state.memory_limit_bytes(),
            DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES
        );
        assert!(is_scientific_bundle_name("numpy"));
        assert!(is_scientific_bundle_name("SciPy"));
        assert!(is_scientific_bundle_name("polars-runtime-64"));
        assert!(is_scientific_bundle_name("pyarrow"));
        assert!(!is_scientific_bundle_name("orjson"));

        // 2. Explicit pin suppresses auto-promotion.
        let pinned_limits =
            GuestSessionLimits::default().with_memory_limit_bytes(192 * 1024 * 1024);
        let pinned_state =
            Arc::new(SessionMemoryLimiterState::from_limits(&pinned_limits).unwrap());
        assert!(pinned_state.is_explicit());
        assert_eq!(pinned_state.memory_limit_bytes(), 192 * 1024 * 1024);
        assert_eq!(
            pinned_state.maybe_promote_scientific_memory_limit(),
            192 * 1024 * 1024
        );

        // 3. Real Wasmtime Store::limiter enforces memory_growing limit dynamically!
        let engine =
            Engine::new(&engine_config_epoch_only(EngineIsaPolicy::core_strict())).unwrap();
        let wasm = wat::parse_str(
            r#"
            (module
              (memory (export "memory") i64 1)
              (func (export "grow") (param i64) (result i64)
                local.get 0
                memory.grow))
            "#,
        )
        .unwrap();
        let module = wasmtime::Module::new(&engine, &wasm).unwrap();
        let small_limits =
            GuestSessionLimits::default().with_memory_limit_bytes(3 * WASM_PAGE_BYTES);
        let limiter_state =
            Arc::new(SessionMemoryLimiterState::from_limits(&small_limits).unwrap());
        struct LimiterWrap(SessionResourceLimiter);
        let mut store = Store::new(
            &engine,
            LimiterWrap(SessionResourceLimiter::new(
                Arc::clone(&limiter_state),
                16,
                16,
                4,
            )),
        );
        store.limiter(|w| &mut w.0);
        store.set_epoch_deadline(1);
        let inst = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let grow = inst.get_typed_func::<i64, i64>(&mut store, "grow").unwrap();
        let mem = inst.get_memory(&mut store, "memory").unwrap();
        assert_eq!(mem.data_size(&store), WASM_PAGE_BYTES);
        assert_eq!(limiter_state.current_memory_bytes(), WASM_PAGE_BYTES);

        // Growing from 1 -> 3 pages succeeds (3 <= 3).
        assert_eq!(grow.call(&mut store, 2).unwrap(), 1);
        assert_eq!(mem.data_size(&store), 3 * WASM_PAGE_BYTES);
        assert_eq!(limiter_state.peak_memory_bytes(), 3 * WASM_PAGE_BYTES);

        // Growing from 3 -> 4 pages is DENIED by ResourceLimiter (returns -1, memory unchanged)!
        assert_eq!(grow.call(&mut store, 1).unwrap(), -1);
        assert_eq!(mem.data_size(&store), 3 * WASM_PAGE_BYTES);
        assert_eq!(limiter_state.memory_denials(), 1);

        // Dynamically raising limit to 5 pages lets growth succeed without rebuilding Store!
        limiter_state
            .set_memory_limit_bytes(5 * WASM_PAGE_BYTES)
            .unwrap();
        assert_eq!(grow.call(&mut store, 1).unwrap(), 3);
        assert_eq!(mem.data_size(&store), 4 * WASM_PAGE_BYTES);
    }

    #[test]
    fn live_01_epoch_deadline_callback_isolates_concurrent_stores_and_watchdog_stops_infinite_loop()
    {
        let engine =
            Engine::new(&engine_config_epoch_only(EngineIsaPolicy::core_strict())).unwrap();
        let wasm = wat::parse_str(
            r#"
            (module
              (memory i64 1)
              (func (export "spin_forever")
                (loop $l (br $l)))
              (func (export "sum_iters") (param $n i64) (result i64)
                (local $i i64)
                (local $acc i64)
                (loop $l
                  (local.set $acc (i64.add (local.get $acc) (local.get $i)))
                  (local.set $i (i64.add (local.get $i) (i64.const 1)))
                  (br_if $l (i64.lt_u (local.get $i) (local.get $n))))
                (local.get $acc)))
            "#,
        )
        .unwrap();
        let module = wasmtime::Module::new(&engine, &wasm).unwrap();

        // Part A: X2-05 — cancelling Tenant A on a shared Engine MUST NOT trap concurrent Tenant B!
        let cancel_a = Arc::new(AtomicBool::new(false));
        let deadline_a = Arc::new(Mutex::new(None));
        let timed_out_a = Arc::new(AtomicBool::new(false));

        let cancel_b = Arc::new(AtomicBool::new(false));
        let deadline_b = Arc::new(Mutex::new(None));
        let timed_out_b = Arc::new(AtomicBool::new(false));

        let eng_a = engine.clone();
        let mod_a = module.clone();
        let ca = Arc::clone(&cancel_a);
        let da = Arc::clone(&deadline_a);
        let ta = Arc::clone(&timed_out_a);
        let started_a = Arc::new(AtomicBool::new(false));
        let sa = Arc::clone(&started_a);
        let handle_a = thread::spawn(move || {
            let mut store = Store::new(&eng_a, ());
            install_epoch_deadline_callback(&mut store, ca, da, ta);
            store.set_epoch_deadline(1);
            let inst = wasmtime::Instance::new(&mut store, &mod_a, &[]).unwrap();
            let spin = inst
                .get_typed_func::<(), ()>(&mut store, "spin_forever")
                .unwrap();
            sa.store(true, Ordering::SeqCst);
            spin.call(&mut store, ())
        });

        let eng_b = engine.clone();
        let mod_b = module.clone();
        let cb = Arc::clone(&cancel_b);
        let db = Arc::clone(&deadline_b);
        let tb = Arc::clone(&timed_out_b);
        let handle_b = thread::spawn(move || {
            let mut store = Store::new(&eng_b, ());
            install_epoch_deadline_callback(&mut store, cb, db, tb);
            store.set_epoch_deadline(1);
            let inst = wasmtime::Instance::new(&mut store, &mod_b, &[]).unwrap();
            let sum = inst
                .get_typed_func::<i64, i64>(&mut store, "sum_iters")
                .unwrap();
            sum.call(&mut store, 50_000_000)
        });

        while !started_a.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(10));
        // Cancel ONLY Tenant A and fire multiple epoch increments while Tenant B runs.
        cancel_a.store(true, Ordering::SeqCst);
        for _ in 0..5 {
            engine.increment_epoch();
            thread::sleep(Duration::from_millis(2));
        }

        let res_a = handle_a.join().unwrap();
        assert!(res_a.is_err(), "Tenant A must trap on cancel");
        let res_b = handle_b
            .join()
            .unwrap()
            .expect("Tenant B must survive Tenant A cancel");
        let n: i64 = 50_000_000;
        assert_eq!(res_b, n * (n - 1) / 2);

        // Part B: Automatic TurnWatchdogScheduler stops an infinite loop in ~120ms!
        let cancel_w = Arc::new(AtomicBool::new(false));
        let deadline_w = Arc::new(Mutex::new(None));
        let timed_out_w = Arc::new(AtomicBool::new(false));
        let mut store_w = Store::new(&engine, ());
        install_epoch_deadline_callback(
            &mut store_w,
            Arc::clone(&cancel_w),
            Arc::clone(&deadline_w),
            Arc::clone(&timed_out_w),
        );
        store_w.set_epoch_deadline(1);
        let inst_w = wasmtime::Instance::new(&mut store_w, &module, &[]).unwrap();
        let spin_w = inst_w
            .get_typed_func::<(), ()>(&mut store_w, "spin_forever")
            .unwrap();
        let t0 = Instant::now();
        let _guard = TurnWatchdogScheduler::global().arm(
            engine.clone(),
            120,
            Arc::clone(&deadline_w),
            Arc::clone(&timed_out_w),
        );
        let trap = spin_w.call(&mut store_w, ());
        drop(_guard);
        let elapsed = t0.elapsed();
        assert!(trap.is_err(), "watchdog must interrupt infinite loop");
        assert!(timed_out_w.load(Ordering::SeqCst));
        assert!(
            elapsed < Duration::from_secs(2),
            "watchdog took too long: {elapsed:?}"
        );
    }

    #[test]
    fn gate2a_patchfs_path_acl_enforced_across_host_ops_and_patchfs_cli() {
        let (_tmp, pfs, ch) = open_temp_patchfs();
        let vault = SecretVault::empty("default").unwrap();
        let mut st = CpythonHostState::new(Arc::clone(&pfs), ch, "main", vault.redactor());
        let ro_cache = Arc::clone(&st.readonly_zip_cache);

        // Host-side staging bypasses guest ACL so host can populate /inputs/** and /work/**.
        write_workspace_file_shared(&pfs, ch, &ro_cache, "/inputs/data.csv", b"a,b\n1,2\n")
            .unwrap();
        write_workspace_file_shared(&pfs, ch, &ro_cache, "/work/public.txt", b"public-line\n")
            .unwrap();
        write_workspace_file_shared(
            &pfs,
            ch,
            &ro_cache,
            "/work/secret/top.txt",
            b"secret-line\n",
        )
        .unwrap();

        // 1. Default ACL: /inputs/** is readable, writes fail with ERR_EROFS (including via traversal).
        let h_in = patchfs_host_ops::open(&mut st, "/inputs/data.csv".to_owned(), 0);
        assert!(h_in > 0);
        assert_eq!(
            patchfs_host_ops::read(&mut st, h_in, 0, 32).unwrap(),
            b"a,b\n1,2\n"
        );
        assert_eq!(
            patchfs_host_ops::splice(&mut st, h_in, 0, 0, b"x".to_vec()),
            i64::from(ERR_EROFS)
        );
        assert_eq!(patchfs_host_ops::truncate(&mut st, h_in, 0), ERR_EROFS);
        assert_eq!(patchfs_host_ops::close(&mut st, h_in), 0);

        for bad in [
            "/inputs/data.csv",
            "/inputs/new.txt",
            "/work/../inputs/escape.txt",
            "/lib/evil.py",
            "/work/../../lib/evil.py",
        ] {
            assert_eq!(
                patchfs_host_ops::open(&mut st, bad.to_owned(), FS_CREAT | FS_WRONLY),
                i64::from(ERR_EROFS),
                "expected ERR_EROFS on {bad}"
            );
            assert_eq!(
                patchfs_host_ops::unlink(&mut st, bad.to_owned()),
                ERR_EROFS,
                "expected ERR_EROFS on unlink({bad})"
            );
            assert_eq!(
                patchfs_host_ops::mkdir(&mut st, format!("{bad}_dir")),
                ERR_EROFS
            );
        }
        assert_eq!(
            patchfs_host_ops::rename(
                &mut st,
                "/work/public.txt".to_owned(),
                "/inputs/sneaky.txt".to_owned(),
            ),
            ERR_EROFS
        );

        // 2. patchfs_cli subprocesses obey ACL: rm/touch/mv/cp/mkdir on /inputs/** fail closed!
        let run_cli = |st: &mut CpythonHostState, argv: &[&str]| {
            let h = runtime_io_host_ops::child_spawn(
                st,
                serde_json::to_string(argv).unwrap(),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            );
            assert!(h > 0);
            runtime_io_host_ops::child_stdin_close(st, h);
            runtime_io_host_ops::child_wait(st, h)
        };
        let rm_ro = run_cli(&mut st, &["rm", "/inputs/data.csv"]);
        assert_ne!(rm_ro.exit_code, 0);
        assert!(String::from_utf8_lossy(&rm_ro.stderr).contains("EROFS"));
        let touch_ro = run_cli(&mut st, &["touch", "/inputs/new.txt"]);
        assert_ne!(touch_ro.exit_code, 0);
        assert!(String::from_utf8_lossy(&touch_ro.stderr).contains("EROFS"));
        let mv_ro = run_cli(&mut st, &["mv", "/work/public.txt", "/inputs/moved.txt"]);
        assert_ne!(mv_ro.exit_code, 0);
        assert!(String::from_utf8_lossy(&mv_ro.stderr).contains("EROFS"));
        let cp_ok = run_cli(&mut st, &["cp", "/inputs/data.csv", "/work/copied.csv"]);
        assert_eq!(
            cp_ok.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&cp_ok.stderr)
        );

        // 3. Deny rule returns ERR_EACCES on open/stat/listdir and hides entries from listdir/ls/find/grep.
        let custom_acl = default_guest_fs_acl()
            .with_rule(PatchFsAclRule::glob("/work/secret/**", PathAccessMode::Deny).unwrap())
            .unwrap()
            .with_rule(PatchFsAclRule::glob("/lib/**", PathAccessMode::ReadWrite).unwrap())
            .unwrap();
        st.set_fs_acl(custom_acl);

        // Even with an explicit /lib/** -> ReadWrite rule, /lib/** stays unconditionally RO!
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/lib/attempt.py".to_owned(), FS_CREAT | FS_WRONLY),
            i64::from(ERR_EROFS)
        );
        // Denied paths return ERR_EACCES on open, stat, unlink, and listdir!
        assert_eq!(
            patchfs_host_ops::open(&mut st, "/work/secret/top.txt".to_owned(), 0),
            i64::from(ERR_EACCES)
        );
        assert_eq!(
            patchfs_host_ops::stat_raw(&mut st, "/work/secret/top.txt".to_owned()).status,
            ERR_EACCES
        );
        assert_eq!(
            patchfs_host_ops::unlink(&mut st, "/work/secret/top.txt".to_owned()),
            ERR_EACCES
        );
        assert_eq!(
            patchfs_host_ops::listdir_count(&mut st, "/work/secret".to_owned()),
            i64::from(ERR_EACCES)
        );
        // Parent listdir filters out `secret` completely!
        let cnt = patchfs_host_ops::listdir_count(&mut st, "/work".to_owned());
        assert!(cnt >= 1);
        let listed: Vec<String> = (0..cnt)
            .map(|i| patchfs_host_ops::listdir_entry(&mut st, "/work".to_owned(), i).name)
            .collect();
        assert!(listed.contains(&"public.txt".to_owned()));
        assert!(
            !listed.contains(&"secret".to_owned()),
            "secret leaked in listdir: {listed:?}"
        );

        // CLI cat/ls/find/grep must also enforce Deny!
        let cat_deny = run_cli(&mut st, &["cat", "/work/secret/top.txt"]);
        assert_ne!(cat_deny.exit_code, 0);
        assert!(String::from_utf8_lossy(&cat_deny.stderr).contains("EACCES"));

        let ls_work = run_cli(&mut st, &["ls", "/work"]);
        assert_eq!(ls_work.exit_code, 0);
        let ls_txt = String::from_utf8_lossy(&ls_work.stdout);
        assert!(ls_txt.contains("public.txt"));
        assert!(!ls_txt.contains("secret"), "ls leaked denied dir: {ls_txt}");

        let find_work = run_cli(&mut st, &["find", "/work"]);
        assert_eq!(find_work.exit_code, 0);
        let find_txt = String::from_utf8_lossy(&find_work.stdout);
        assert!(find_txt.contains("/work/public.txt"));
        assert!(
            !find_txt.contains("secret"),
            "find leaked denied path: {find_txt}"
        );

        let grep_work = run_cli(&mut st, &["grep", "-r", "line", "/work"]);
        assert_eq!(grep_work.exit_code, 0);
        let grep_txt = String::from_utf8_lossy(&grep_work.stdout);
        assert!(grep_txt.contains("public-line"));
        assert!(
            !grep_txt.contains("secret-line"),
            "grep leaked denied content: {grep_txt}"
        );
    }

    #[test]
    fn gate2a_host_function_dispatcher_bounds_allowlist_and_redaction() {
        let secret = "sk-hostfn-secret-99887766";
        let policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("S").unwrap())
            .unwrap();
        let mut resolved = BTreeMap::new();
        resolved.insert("S".to_owned(), SecretValue::from_utf8(secret));
        let vault = SecretVault::from_resolved_pairs("default", &policy, resolved, None).unwrap();

        let (_tmp, pfs, ch) = open_temp_patchfs();
        let mut st = CpythonHostState::new(pfs, ch, "main", vault.redactor());

        // 1. Default fail-closed: unregistered __parru_host_fn__ returns ERR_EPERM.
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"add\"]"),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EPERM)
        );

        // 2. Register allowlist-scoped handler.
        let secret_owned = secret.to_owned();
        let handler: HostFunctionHandler = Arc::new(move |name, payload| match name {
            "echo_secret" => Ok(format!("echo:{payload}:{secret_owned}")),
            "oversize" => Ok("X".repeat(MAX_HOST_FUNCTION_RESPONSE_BYTES + 16)),
            "boom" => panic!("intentional callback panic"),
            "fail" => Err(format!("err:{secret_owned}")),
            other => Err(format!("unknown:{other}")),
        });
        st.host_functions_arc()
            .write()
            .unwrap()
            .set_handler_with_names(
                handler,
                ["echo_secret", "oversize", "boom", "fail"]
                    .into_iter()
                    .map(ToOwned::to_owned),
            )
            .unwrap();

        // Unlisted function name fails closed with ERR_EPERM immediately.
        assert_eq!(
            runtime_io_host_ops::child_spawn(
                &mut st,
                format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"not_allowed\"]"),
                "/".to_owned(),
                "{}".to_owned(),
                "[]".to_owned(),
            ),
            i64::from(ERR_EPERM)
        );

        // Allowed call via stdin succeeds AND scrubs secrets from response!
        let h = runtime_io_host_ops::child_spawn(
            &mut st,
            format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"echo_secret\"]"),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        assert!(h > 0);
        runtime_io_host_ops::child_stdin_write(&mut st, h, b"{\"x\":42}".to_vec());
        runtime_io_host_ops::child_stdin_close(&mut st, h);
        let res = runtime_io_host_ops::child_wait(&mut st, h);
        assert_eq!(res.status, 0);
        assert_eq!(res.exit_code, 0);
        let out_s = String::from_utf8(res.stdout).unwrap();
        assert!(!out_s.contains(secret));
        assert!(out_s.contains("echo:{\"x\":42}:[REDACTED]"));

        // Oversized request (> 1 MiB) rejected cleanly with exit_code=1.
        let h_big_req = runtime_io_host_ops::child_spawn(
            &mut st,
            format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"echo_secret\"]"),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        runtime_io_host_ops::child_stdin_write(
            &mut st,
            h_big_req,
            vec![b'A'; MAX_HOST_FUNCTION_REQUEST_BYTES + 32],
        );
        runtime_io_host_ops::child_stdin_close(&mut st, h_big_req);
        let res_big_req = runtime_io_host_ops::child_wait(&mut st, h_big_req);
        assert_eq!(res_big_req.exit_code, 1);
        assert!(String::from_utf8_lossy(&res_big_req.stderr).contains("exceeds"));

        // Oversized response (> 1 MiB) rejected cleanly with exit_code=1.
        let h_big_resp = runtime_io_host_ops::child_spawn(
            &mut st,
            format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"oversize\",\"{{}}\"]"),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        let res_big_resp = runtime_io_host_ops::child_wait(&mut st, h_big_resp);
        assert_eq!(res_big_resp.exit_code, 1);
        assert!(String::from_utf8_lossy(&res_big_resp.stderr).contains("exceeds"));

        // Panicking handler is caught cleanly (zero runtime crash).
        let h_boom = runtime_io_host_ops::child_spawn(
            &mut st,
            format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"boom\",\"{{}}\"]"),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        let res_boom = runtime_io_host_ops::child_wait(&mut st, h_boom);
        assert_eq!(res_boom.exit_code, 1);
        assert!(String::from_utf8_lossy(&res_boom.stderr).contains("panicked"));

        // Error response also scrubs secrets!
        let h_fail = runtime_io_host_ops::child_spawn(
            &mut st,
            format!("[\"{HOST_FUNCTION_RESERVED_EXE}\",\"fail\",\"{{}}\"]"),
            "/".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
        );
        let res_fail = runtime_io_host_ops::child_wait(&mut st, h_fail);
        assert_eq!(res_fail.exit_code, 1);
        let err_s = String::from_utf8(res_fail.stderr).unwrap();
        assert!(!err_s.contains(secret));
        assert!(err_s.contains("err:[REDACTED]"));
    }
}
