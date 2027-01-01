//! Capability table, typed L4 IPC gatekeeper, and [`L4Kernel`] orchestration
//! aligned 1:1 with `wit/runtime/l4.wit` (`parru:l4@0.3.0`) and
//! `wit/runtime/deps/parru-repl.wit` (`parru:repl/session@0.3.0`).
//!
//! Security & isolation invariants:
//! - User-space holds ONLY opaque, MAC-authenticated [`CapHandle`] tokens
//!   (`PatchFsChannel`, `ByteStream`, `SecretRef`, `BundleModule`, `IoStream`)
//!   and NEVER sees raw host resource identifiers or ambient WASI handles.
//! - Every IPC call validates handle existence, owning [`CompartmentId`],
//!   monotonic generation, keyed HMAC-SHA256 authentication tag, expected
//!   [`CapKind`], per-handle rights (`ReadOnly` vs `ReadWrite`, secret
//!   `allow_read_only_bytes` / `allow_egress_injection` / host allowlist,
//!   dynamic Wasm64 bundle SHA-256 allowlist), and byte/handle quotas —
//!   rejecting revoked, forged, type-confused, or cross-compartment handles
//!   fail-closed.
//! - Zero POSIX/wasi-libc assumptions and zero external crate dependencies:
//!   clocks and CSPRNG entropy enter strictly through [`HostBackend`]
//!   (`wasi:clocks/*@0.3.3`, `wasi:random/*@0.3.3`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::fmt;

use crate::arena::{ArenaError, ArenaId, ArenaPool, ArenaPurpose, ArenaQuota, ArenaReclaimReport};
use crate::exchange::{ExchangeError, ExchangeHandle, ExchangeSlab, ExchangeSlabStats};
use crate::hash::FastHashMap;
use crate::pareto_policy::McsPolicyMode;
use crate::scheduler::{
    CoopScheduler, CoopStackStats, DEFAULT_QUANTUM_FUEL, InterruptDisposition, SchedulerConfig,
    SchedulerError, TaskId, TaskKind, TaskPriority, TaskState, WaitableId, WakeReason, YieldAdvice,
};
use crate::slab::{ClementsSlabPool, ClementsSlabStats};

const MAX_HEADER_NAME_LEN: usize = 128;
const MAX_BUNDLE_NAME_LEN: usize = 64;
const MAX_CHANNEL_TOKEN_LEN: usize = 256;
const SHA256_HEX_LEN: usize = 64;

/// Isolation compartment identifier inside the L4-OS microkernel.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CompartmentId(u32);

impl CompartmentId {
    /// Privileged L4-OS kernel compartment (owns host handles and kernel arenas).
    pub const KERNEL: Self = Self(0);

    /// Primary unprivileged user-space compartment (freestanding CPython 3.15 +
    /// dynamic Wasm64 library bundles).
    pub const USER_SPACE: Self = Self(1);

    /// Construct a custom isolated compartment identifier.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for CompartmentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::KERNEL => formatter.write_str("compartment-kernel"),
            Self::USER_SPACE => formatter.write_str("compartment-user"),
            other => write!(formatter, "compartment-{}", other.0),
        }
    }
}

/// Typed capability classes exposed across `parru:l4/os@0.3.0`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum CapKind {
    PatchFsChannel = 1,
    ByteStream = 2,
    SecretRef = 3,
    BundleModule = 4,
    IoStream = 5,
}

impl CapKind {
    const fn tag_byte(self) -> u8 {
        self as u8
    }
}

/// Opaque, MAC-authenticated capability token held by user-space compartments.
///
/// Carries zero raw host resource handles and cannot be forged by guessing
/// slot indices or reusing revoked generations.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CapHandle {
    slot: u32,
    generation: u32,
    tag: u64,
}

impl CapHandle {
    /// Construct a handle from raw fields (intended for serialization across
    /// the WIT boundary or adversarial forgery testing).
    pub const fn from_raw_parts(slot: u32, generation: u32, tag: u64) -> Self {
        Self {
            slot,
            generation,
            tag,
        }
    }

    /// Inspect raw numeric parts `(slot, generation, tag)`.
    pub const fn raw_parts(self) -> (u32, u32, u64) {
        (self.slot, self.generation, self.tag)
    }
}

impl fmt::Display for CapHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cap({}:g{}:{:016x})",
            self.slot, self.generation, self.tag
        )
    }
}

/// Access capability for an L4-mediated patch-FS channel or byte-stream handle,
/// matching `parru:l4/os.access-mode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

/// Non-POSIX node taxonomy matching `parru:l4/os.node-kind`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    ByteStream,
    Directory,
}

/// Patch-FS node metadata matching `parru:l4/os.fs-stat`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsStat {
    pub kind: NodeKind,
    pub byte_length: u64,
    pub latest_change: [u8; 32],
    pub modified_unix_nanos: i64,
    pub has_conflicts: bool,
}

/// Directory entry matching `parru:l4/os.fs-entry`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsEntry {
    pub name: Vec<u8>,
    pub path: Vec<u8>,
    pub stat: FsStat,
}

/// Exact byte-span splice operation matching `parru:l4/os.fs-splice-op`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsSpliceOp {
    pub offset: u64,
    pub delete_len: u64,
    pub insert_bytes: Vec<u8>,
}

/// Atomic patch-mutation receipt matching `parru:l4/os.fs-patch-receipt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsPatchReceipt {
    pub change: [u8; 32],
    pub new_byte_length: u64,
    pub bytes_inserted: u64,
    pub bytes_deleted: u64,
}

/// Structured conflict summary matching `parru:l4/os.fs-conflict-summary`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsConflictSummary {
    pub conflict_id: u64,
    pub path: Vec<u8>,
    pub byte_offset: u64,
    pub side_count: u32,
}

/// Logical output stream kind matching `parru:l4/os.output-kind`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OutputKind {
    Stdout,
    Stderr,
}

/// MIME-typed display payload matching `parru:l4/os.display-item`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayItem {
    pub mime_type: String,
    pub data: Vec<u8>,
}

/// Relocated symbol in the shared user-space Wasm64 indirect function table,
/// matching `parru:l4/os.bundle-symbol`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleSymbol {
    pub name: String,
    pub table_index: u64,
    pub signature_hash: u64,
}

/// Verified mapping descriptor for a dynamically loaded Wasm64 library bundle,
/// matching `parru:l4/os.bundle-mapping`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleMapping {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub base_memory_offset: u64,
    pub mapped_bytes: u64,
    pub table_base: u64,
    pub init_symbol: Option<String>,
    pub exports_python_module: Option<String>,
    pub symbols: Vec<BundleSymbol>,
}

/// Non-sensitive secret capability metadata matching `parru:l4/os.secret-info`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretInfo {
    pub name: String,
    pub profile: String,
    pub allow_egress_injection: bool,
    pub allow_read_only_bytes: bool,
    pub allowed_hosts: Vec<String>,
}

/// HTTP methods for L4-mediated authenticated egress matching
/// `parru:l4/os.egress-http-method`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressHttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

/// Secret header injection format matching `parru:l4/os.secret-header-format`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretHeaderFormat {
    Raw,
    BearerToken,
    BasicAuth,
}

/// Non-secret HTTP header key/value pair matching `parru:l4/os.egress-header`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressHeader {
    pub name: String,
    pub value: Vec<u8>,
}

/// Request arguments for `secret-cap.authenticated-http`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressRequest {
    pub method: EgressHttpMethod,
    pub url: String,
    pub header_name: String,
    pub format: SecretHeaderFormat,
    pub username: Option<String>,
    pub extra_headers: Vec<EgressHeader>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
    pub max_response_bytes: u64,
}

/// Bounded, host-redacted HTTP response matching `parru:l4/os.egress-response`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressResponse {
    pub status: u16,
    pub headers: Vec<EgressHeader>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

/// Typed L4 capability IPC error categories matching `parru:l4/os.ipc-error-code`
/// (zero POSIX `errno` leakage).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcErrorCode {
    AccessDenied,
    AlreadyExists,
    BudgetExceeded,
    Cancelled,
    Conflict,
    InvalidInput,
    IsDirectory,
    NotDirectory,
    NotEmpty,
    NotFound,
    OutOfMemory,
    PolicyDenied,
    QuotaExceeded,
    ReadOnly,
    StaleHandle,
    Unsupported,
    Internal,
}

/// Structured L4 capability IPC error matching `parru:l4/os.ipc-error`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message: String,
}

impl IpcError {
    pub fn new(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl StdError for IpcError {}

impl From<ArenaError> for IpcError {
    fn from(error: ArenaError) -> Self {
        let code = match error {
            ArenaError::InvalidLimit
            | ArenaError::InvalidAlignment { .. }
            | ArenaError::InvalidAllocation { .. } => IpcErrorCode::InvalidInput,
            ArenaError::UnknownArena(_) | ArenaError::ArenaDestroyed(_) => {
                IpcErrorCode::StaleHandle
            }
            ArenaError::QuotaExceeded { .. } | ArenaError::ArenaTableExhausted => {
                IpcErrorCode::QuotaExceeded
            }
            ArenaError::OutOfMemory { .. } => IpcErrorCode::OutOfMemory,
            ArenaError::LiveRustAllocations { .. } => IpcErrorCode::Conflict,
        };
        Self::new(code, error.to_string())
    }
}

impl From<SchedulerError> for IpcError {
    fn from(error: SchedulerError) -> Self {
        let code = match error {
            SchedulerError::InvalidConfig(_) | SchedulerError::InvalidBudget(_) => {
                IpcErrorCode::InvalidInput
            }
            SchedulerError::TaskLimitReached { .. } => IpcErrorCode::QuotaExceeded,
            SchedulerError::UnknownTask(_) => IpcErrorCode::NotFound,
            SchedulerError::NoRunningTask
            | SchedulerError::TaskAlreadyRunning(_)
            | SchedulerError::TaskNotActive { .. } => IpcErrorCode::Conflict,
            SchedulerError::FuelExhausted { .. } => IpcErrorCode::BudgetExceeded,
        };
        Self::new(code, error.to_string())
    }
}

// -----------------------------------------------------------------------------
// Warm REPL Session Types (1:1 with `wit/runtime/deps/parru-repl.wit`)
// -----------------------------------------------------------------------------

/// Input payload matching `parru:repl/session.eval-request`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvalRequest {
    pub cell_id: u64,
    pub code: String,
    pub filename: Option<String>,
    pub channel_token: Option<String>,
    pub store_history: bool,
    pub silent: bool,
}

/// MIME display entry matching `parru:repl/session.mime-bundle-entry`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MimeBundleEntry {
    pub mime_type: String,
    pub data: Vec<u8>,
}

/// Structured Python traceback frame matching `parru:repl/session.traceback-frame`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TracebackFrame {
    pub filename: String,
    pub line: u32,
    pub column: Option<u32>,
    pub function_name: String,
    pub source_line: Option<String>,
}

/// Structured Python exception matching `parru:repl/session.eval-exception`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvalException {
    pub exception_type: String,
    pub message: String,
    pub frames: Vec<TracebackFrame>,
    pub interrupted: bool,
}

/// Cell evaluation result matching `parru:repl/session.eval-response`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvalResponse {
    pub cell_id: u64,
    pub execution_count: u64,
    pub succeeded: bool,
    pub result_repr: Option<String>,
    pub display_bundle: Vec<MimeBundleEntry>,
    pub exception: Option<EvalException>,
    pub elapsed_ns: u64,
    pub cancelled: bool,
}

/// Completion category matching `parru:repl/session.completion-kind`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionKind {
    Module,
    ClassDef,
    Function,
    Variable,
    Attribute,
    Keyword,
    Path,
    Other,
}

/// Tab-completion candidate matching `parru:repl/session.completion-item`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletionItem {
    pub text: String,
    pub kind: CompletionKind,
    pub type_hint: Option<String>,
    pub signature: Option<String>,
}

/// Completion span and matches matching `parru:repl/session.completion-result`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletionResult {
    pub cursor_start: u32,
    pub cursor_end: u32,
    pub matches: Vec<CompletionItem>,
}

/// Introspection verbosity matching `parru:repl/session.inspect-detail`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectDetail {
    Brief,
    Verbose,
}

/// Live object introspection matching `parru:repl/session.inspect-result`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectResult {
    pub found: bool,
    pub name: String,
    pub type_name: Option<String>,
    pub signature: Option<String>,
    pub docstring: Option<String>,
    pub source: Option<String>,
    pub shape_summary: Option<String>,
    pub module_name: Option<String>,
}

/// Non-destructive cancellation outcome matching
/// `parru:repl/session.cancel-disposition`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelDisposition {
    Signalled,
    NoActiveCell,
    AlreadyCancelling,
}

/// Warm interpreter reset controls matching `parru:repl/session.reset-options`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetOptions {
    pub clear_namespace: bool,
    pub clear_history: bool,
    pub run_gc: bool,
    pub unload_dynamic_bundles: bool,
}

/// Per-arena telemetry entry matching `parru:repl/session.arena-stats`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArenaStats {
    pub name: String,
    pub allocated_bytes: u64,
    pub capacity_bytes: u64,
    pub peak_bytes: u64,
    pub live_allocations: u64,
}

/// Live warm-session telemetry matching `parru:repl/session.session-telemetry`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionTelemetry {
    pub warm_store_uptime_ns: u64,
    pub cells_executed: u64,
    pub active_coop_tasks: u32,
    pub linear_memory_bytes: u64,
    pub linear_memory_limit_bytes: u64,
    pub l4_arenas: Vec<ArenaStats>,
    pub loaded_bundles: Vec<String>,
    pub cpython_objects_tracked: u64,
}

/// Session-level protocol error codes matching
/// `parru:repl/session.session-error-code`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionErrorCode {
    Busy,
    InvalidInput,
    NotInitialized,
    Cancelled,
    MemoryExhausted,
    Internal,
}

/// Structured REPL session error matching `parru:repl/session.session-error`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionError {
    pub code: SessionErrorCode,
    pub message: String,
}

impl SessionError {
    pub fn new(code: SessionErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl StdError for SessionError {}

impl From<IpcError> for SessionError {
    fn from(error: IpcError) -> Self {
        let code = match error.code {
            IpcErrorCode::InvalidInput => SessionErrorCode::InvalidInput,
            IpcErrorCode::Cancelled => SessionErrorCode::Cancelled,
            IpcErrorCode::OutOfMemory => SessionErrorCode::MemoryExhausted,
            _ => SessionErrorCode::Internal,
        };
        Self::new(code, error.message)
    }
}

// -----------------------------------------------------------------------------
// Host-Side Resource Identifiers (NEVER exposed to user-space)
// -----------------------------------------------------------------------------

/// Host-side PatchFS channel handle retained exclusively inside the privileged
/// L4-OS capability table.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostChannelId(pub u64);

/// Host-side PatchFS byte-stream handle retained exclusively inside L4-OS.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostStreamId(pub u64);

/// Host-side opaque secret handle (`secretspec 0.22`) retained exclusively
/// inside L4-OS.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostSecretId(pub u64);

/// Host-side admitted Wasm64 bundle handle retained exclusively inside L4-OS.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostBundleId(pub u64);

/// Host WIT capability import contract (`world host-imports` in `wit/runtime/l4.wit`).
///
/// Consumed solely by [`L4Kernel`]; unprivileged user-space compartments never
/// receive a reference to [`HostBackend`].
pub trait HostBackend {
    // --- wasi:clocks/*@0.3.3 ---
    fn monotonic_now_ns(&self) -> u64;
    fn system_now_unix_ns(&self) -> i64;

    // --- wasi:random/*@0.3.3 ---
    fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError>;
    fn hash_seed(&mut self) -> (u64, u64);

    // --- parru:patchfs/channel@0.3.0 ---
    fn open_default_channel(&mut self) -> Result<(HostChannelId, AccessMode), IpcError>;
    fn open_channel_by_token(
        &mut self,
        token: &str,
    ) -> Result<(HostChannelId, AccessMode), IpcError>;
    fn close_channel(&mut self, _channel: HostChannelId) {}

    fn fs_lookup(&self, channel: HostChannelId, path: &[u8]) -> Result<FsStat, IpcError>;
    fn fs_list(
        &self,
        channel: HostChannelId,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError>;
    fn fs_open(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        mode: AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<HostStreamId, IpcError>;
    fn close_stream(&mut self, _stream: HostStreamId) {}
    fn fs_create_dir(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError>;
    fn fs_remove(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError>;
    fn fs_move(
        &mut self,
        channel: HostChannelId,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError>;
    fn fs_conflicts(
        &self,
        channel: HostChannelId,
        path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError>;

    fn stream_stat(&self, stream: HostStreamId) -> Result<FsStat, IpcError>;
    fn stream_read_range(
        &self,
        stream: HostStreamId,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError>;
    fn stream_splice(
        &mut self,
        stream: HostStreamId,
        ops: &[FsSpliceOp],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError>;
    fn stream_append(
        &mut self,
        stream: HostStreamId,
        data: &[u8],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError>;
    fn stream_truncate(
        &mut self,
        stream: HostStreamId,
        new_len: u64,
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError>;

    // --- parru:secrets/vault@0.3.0 ---
    fn list_secrets(&self) -> Vec<SecretInfo>;
    fn acquire_secret(&mut self, name: &str) -> Result<(HostSecretId, SecretInfo), IpcError>;
    fn release_secret(&mut self, _secret: HostSecretId) {}
    fn secret_authenticated_http(
        &mut self,
        secret: HostSecretId,
        request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError>;
    fn secret_resolve_read_only_bytes(&self, secret: HostSecretId) -> Result<Vec<u8>, IpcError>;

    // --- parru:bundles/loader@0.3.0 ---
    fn list_bundles(&self) -> Vec<String>;
    fn load_bundle(
        &mut self,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(HostBundleId, BundleMapping), IpcError>;
    fn unload_bundle(&mut self, _bundle: HostBundleId) {}

    // --- parru:runtime/io@0.3.0 ---
    fn io_write_chunk(&mut self, kind: OutputKind, data: &[u8]) -> Result<u64, IpcError>;
    fn io_emit_display(
        &mut self,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError>;
    fn io_flush(&mut self) -> Result<(), IpcError>;
}

// -----------------------------------------------------------------------------
// Validation Helpers (Path, SHA-256, HTTP Headers, Egress URLs)
// -----------------------------------------------------------------------------

/// Normalize and validate a non-POSIX relative byte path.
///
/// Supports arbitrary non-NUL binary path bytes separated by `/`, collapses `.`
/// and in-root `..`, and fails closed on NUL bytes, path-length/depth quota
/// violations, or `..` traversal escaping above the channel root.
pub fn validate_byte_path(
    raw: &[u8],
    max_path_bytes: usize,
    max_path_depth: usize,
) -> Result<Vec<u8>, IpcError> {
    validate_byte_path_cow(raw, max_path_bytes, max_path_depth).map(Cow::into_owned)
}

/// Zero-copy fast-path byte-path validation: returns `Cow::Borrowed(raw)` with
/// zero heap allocations when `raw` is already in canonical normalized form.
#[inline]
fn validate_byte_path_cow(
    raw: &[u8],
    max_path_bytes: usize,
    max_path_depth: usize,
) -> Result<Cow<'_, [u8]>, IpcError> {
    if raw.len() > max_path_bytes {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("path length {} exceeds limit {max_path_bytes}", raw.len()),
        ));
    }
    if raw.is_empty() {
        return Ok(Cow::Borrowed(raw));
    }

    // Single-pass scan checking for NUL and whether `raw` is already normalized
    // (no leading/trailing `/`, no `//`, no `.` or `..` segments, depth <= limit).
    let mut needs_normalization = raw[0] == b'/' || raw[raw.len() - 1] == b'/';
    let mut depth = 0usize;
    let mut seg_start = 0usize;
    let mut idx = 0usize;
    while idx <= raw.len() {
        let is_sep = idx == raw.len() || raw[idx] == b'/';
        if !is_sep {
            if raw[idx] == 0 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "byte-path must not contain NUL bytes",
                ));
            }
            idx += 1;
            continue;
        }
        let part = &raw[seg_start..idx];
        if part.is_empty() || part == b"." || part == b".." {
            needs_normalization = true;
        } else {
            depth += 1;
        }
        idx += 1;
        seg_start = idx;
    }

    if !needs_normalization {
        if depth > max_path_depth {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("path depth exceeds limit {max_path_depth}"),
            ));
        }
        return Ok(Cow::Borrowed(raw));
    }

    let mut components: Vec<&[u8]> = Vec::with_capacity(depth.min(max_path_depth + 1));
    for part in raw.split(|&byte| byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if components.pop().is_none() {
                return Err(IpcError::new(
                    IpcErrorCode::AccessDenied,
                    "parent traversal escapes rooted channel capability",
                ));
            }
            continue;
        }
        components.push(part);
        if components.len() > max_path_depth {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("path depth exceeds limit {max_path_depth}"),
            ));
        }
    }
    let mut normalized = Vec::with_capacity(raw.len());
    for (i, part) in components.iter().enumerate() {
        if i > 0 {
            normalized.push(b'/');
        }
        normalized.extend_from_slice(part);
    }
    Ok(Cow::Owned(normalized))
}

/// Validate a lowercase 64-character hex SHA-256 digest (`parru:l4/os.sha256-hex`).
pub fn validate_sha256_hex(digest: &str) -> Result<(), IpcError> {
    if digest.len() != SHA256_HEX_LEN
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "sha256 digest must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline]
fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

#[inline]
fn sha256_finalize_from_state(mut h: [u32; 8], tail: &[u8], total_bytes: u64) -> [u8; 32] {
    let (full_blocks, rem) = tail.as_chunks::<64>();
    for block in full_blocks {
        sha256_compress(&mut h, block);
    }

    let mut final_block = [0u8; 64];
    final_block[..rem.len()].copy_from_slice(rem);
    final_block[rem.len()] = 0x80;

    if rem.len() >= 56 {
        sha256_compress(&mut h, &final_block);
        final_block = [0u8; 64];
    }
    let bit_len = total_bytes.wrapping_mul(8);
    final_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut h, &final_block);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[inline]
fn precompute_hmac_states(key: &[u8]) -> ([u32; 8], [u32; 8]) {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut ipad_state = SHA256_IV;
    let mut opad_state = SHA256_IV;
    sha256_compress(&mut ipad_state, &ipad);
    sha256_compress(&mut opad_state, &opad);
    (ipad_state, opad_state)
}

#[inline]
fn ct_eq_u64(a: u64, b: u64) -> bool {
    std::hint::black_box(a ^ b) == 0
}

/// Compute a FIPS 180-4 SHA-256 digest over `data` using zero external crates
/// and zero heap allocations.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sha256_finalize_from_state(SHA256_IV, data, data.len() as u64)
}

/// Compute lowercase 64-character hex SHA-256 digest over `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// RFC 2104 HMAC-SHA256 used to authenticate unforgeable [`CapHandle`] tokens
/// (zero heap allocations).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let (ipad_state, opad_state) = precompute_hmac_states(key);
    let inner_hash = sha256_finalize_from_state(ipad_state, message, 64 + message.len() as u64);
    sha256_finalize_from_state(opad_state, &inner_hash, 64 + 32)
}

fn validate_bundle_name(name: &str) -> Result<(), IpcError> {
    if name.is_empty()
        || name.len() > MAX_BUNDLE_NAME_LEN
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("invalid bundle name {name:?}"),
        ));
    }
    Ok(())
}

fn validate_channel_token(token: &str) -> Result<(), IpcError> {
    if token.is_empty()
        || token.len() > MAX_CHANNEL_TOKEN_LEN
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'"' | b'\''))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "channel token is empty or contains forbidden characters",
        ));
    }
    Ok(())
}

fn validate_http_header_name(name: &str) -> Result<(), IpcError> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP header name is empty or too long",
        ));
    }
    let valid = name.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if !valid {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP header name contains non-token bytes",
        ));
    }
    Ok(())
}

fn contains_header_control_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

fn is_forbidden_egress_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("keep-alive")
}

/// Extract and normalize `host[:port]` from an `http://` or `https://` URL,
/// failing closed on embedded credentials, control characters, backslashes, or
/// malformed ports. Borrows zero-copy when the authority is already lowercase.
fn extract_egress_authority(url: &str) -> Result<Cow<'_, str>, IpcError> {
    if url.is_empty()
        || url
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\')
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "egress URL contains control, whitespace, or backslash characters",
        ));
    }
    let rest = if let Some(stripped) = url.strip_prefix("https://") {
        stripped
    } else if let Some(stripped) = url.strip_prefix("http://") {
        stripped
    } else {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "egress URL must use https:// or http:// scheme",
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "egress URL authority is empty or contains forbidden userinfo",
        ));
    }

    if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some(close_idx) = bracket_rest.find(']') else {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "unterminated IPv6 host in egress URL",
            ));
        };
        let ipv6 = &bracket_rest[..close_idx];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "invalid IPv6 host in egress URL",
            ));
        }
        let after = &bracket_rest[close_idx + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "invalid port delimiter after IPv6 host",
                ));
            };
            validate_port(port_str)?;
        }
        return Ok(normalize_ascii_lowercase(authority));
    }

    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "invalid hostname in egress URL",
        ));
    }
    if let Some(port_str) = port_opt {
        validate_port(port_str)?;
    }
    Ok(normalize_ascii_lowercase(authority))
}

#[inline]
fn normalize_ascii_lowercase(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

fn validate_port(port_str: &str) -> Result<u16, IpcError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "invalid numeric port in egress URL",
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "port out of range"))?;
    if port == 0 {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "port 0 is forbidden in egress URL",
        ));
    }
    Ok(port)
}

// -----------------------------------------------------------------------------
// Private Capability Table (Kernel-Only Backing Handles + MAC Verification)
// -----------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum CapBacking {
    PatchFsChannel {
        host_id: HostChannelId,
        mode: AccessMode,
    },
    ByteStream {
        host_id: HostStreamId,
        mode: AccessMode,
    },
    SecretRef {
        host_id: HostSecretId,
        info: SecretInfo,
        allowed_hosts_normalized: BTreeSet<String>,
    },
    BundleModule {
        host_id: HostBundleId,
        mapping: BundleMapping,
    },
    IoStream {
        kind: OutputKind,
    },
}

impl CapBacking {
    const fn kind(&self) -> CapKind {
        match self {
            Self::PatchFsChannel { .. } => CapKind::PatchFsChannel,
            Self::ByteStream { .. } => CapKind::ByteStream,
            Self::SecretRef { .. } => CapKind::SecretRef,
            Self::BundleModule { .. } => CapKind::BundleModule,
            Self::IoStream { .. } => CapKind::IoStream,
        }
    }
}

const ALL_CAP_KINDS: [CapKind; 5] = [
    CapKind::PatchFsChannel,
    CapKind::ByteStream,
    CapKind::SecretRef,
    CapKind::BundleModule,
    CapKind::IoStream,
];

struct CapSlot {
    owner: CompartmentId,
    generation: u32,
    tag: u64,
    kind: CapKind,
    backing: Option<CapBacking>,
    /// Intrusive per-compartment live-handle doubly-linked list (1-based slot; 0 = none).
    comp_prev: u32,
    comp_next: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct CompartmentList {
    head: u32,
    live: usize,
}

/// O(1) direct-indexed, generation-guarded, precomputed-HMAC capability table
/// with bounded slot recycling and O(K_live) per-compartment bulk revocation.
struct CapabilityTable {
    ipad_state: [u32; 8],
    opad_state: [u32; 8],
    max_handles_per_compartment: usize,
    slots: Vec<CapSlot>,
    free_slots: Vec<u32>,
    compartments: FastHashMap<CompartmentId, CompartmentList>,
}

impl Drop for CapabilityTable {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ipad_state.zeroize();
        self.opad_state.zeroize();
    }
}

impl CapabilityTable {
    fn new(mac_key: [u8; 32], max_handles_per_compartment: usize) -> Self {
        let (ipad_state, opad_state) = precompute_hmac_states(&mac_key);
        Self {
            ipad_state,
            opad_state,
            max_handles_per_compartment,
            slots: Vec::with_capacity(max_handles_per_compartment.min(64)),
            free_slots: Vec::new(),
            compartments: FastHashMap::default(),
        }
    }

    /// Compute truncated 64-bit RFC 2104 HMAC-SHA256 tag using precomputed
    /// `ipad_state`/`opad_state` (2 block compressions, zero heap allocations).
    #[inline]
    fn compute_tag(&self, slot: u32, generation: u32, owner: CompartmentId, kind: CapKind) -> u64 {
        let mut msg = [0u8; 13];
        msg[0..4].copy_from_slice(&slot.to_le_bytes());
        msg[4..8].copy_from_slice(&generation.to_le_bytes());
        msg[8..12].copy_from_slice(&owner.raw().to_le_bytes());
        msg[12] = kind.tag_byte();
        let inner = sha256_finalize_from_state(self.ipad_state, &msg, 64 + 13);
        let bytes = sha256_finalize_from_state(self.opad_state, &inner, 64 + 32);
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    }

    #[inline]
    fn live_count(&self, owner: CompartmentId) -> usize {
        self.compartments.get(&owner).map_or(0, |list| list.live)
    }

    #[inline]
    fn slot_index(slot: u32) -> Option<usize> {
        slot.checked_sub(1).map(|idx| idx as usize)
    }

    fn link_slot_to_compartment(&mut self, owner: CompartmentId, slot: u32) {
        let list = self.compartments.entry(owner).or_default();
        let old_head = list.head;
        list.head = slot;
        list.live += 1;

        let idx = (slot - 1) as usize;
        self.slots[idx].comp_prev = 0;
        self.slots[idx].comp_next = old_head;
        if let Some(old_idx) = Self::slot_index(old_head) {
            self.slots[old_idx].comp_prev = slot;
        }
    }

    fn unlink_slot_from_compartment(&mut self, owner: CompartmentId, slot: u32) {
        let idx = (slot - 1) as usize;
        let prev = self.slots[idx].comp_prev;
        let next = self.slots[idx].comp_next;
        self.slots[idx].comp_prev = 0;
        self.slots[idx].comp_next = 0;

        if let Some(prev_idx) = Self::slot_index(prev) {
            self.slots[prev_idx].comp_next = next;
        } else if let Some(list) = self.compartments.get_mut(&owner)
            && list.head == slot
        {
            list.head = next;
        }
        if let Some(next_idx) = Self::slot_index(next) {
            self.slots[next_idx].comp_prev = prev;
        }
        if let Some(list) = self.compartments.get_mut(&owner) {
            list.live = list.live.saturating_sub(1);
        }
    }

    fn mint(&mut self, owner: CompartmentId, backing: CapBacking) -> Result<CapHandle, IpcError> {
        let current_live = self.live_count(owner);
        if current_live >= self.max_handles_per_compartment {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "{owner} reached open capability handle limit ({})",
                    self.max_handles_per_compartment
                ),
            ));
        }

        let kind = backing.kind();
        let (slot, generation, tag) = if let Some(recycled_slot) = self.free_slots.pop() {
            let idx = (recycled_slot - 1) as usize;
            let next_gen = self.slots[idx].generation + 1;
            let tag = self.compute_tag(recycled_slot, next_gen, owner, kind);
            let entry = &mut self.slots[idx];
            entry.owner = owner;
            entry.generation = next_gen;
            entry.tag = tag;
            entry.kind = kind;
            entry.backing = Some(backing);
            entry.comp_prev = 0;
            entry.comp_next = 0;
            (recycled_slot, next_gen, tag)
        } else {
            let raw_slot = self.slots.len().checked_add(1).ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "capability slot space exhausted",
                )
            })?;
            let slot = u32::try_from(raw_slot).map_err(|_| {
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "capability slot space exhausted",
                )
            })?;
            let generation = 1u32;
            let tag = self.compute_tag(slot, generation, owner, kind);
            self.slots.push(CapSlot {
                owner,
                generation,
                tag,
                kind,
                backing: Some(backing),
                comp_prev: 0,
                comp_next: 0,
            });
            (slot, generation, tag)
        };

        self.link_slot_to_compartment(owner, slot);
        Ok(CapHandle {
            slot,
            generation,
            tag,
        })
    }

    #[inline]
    fn resolve(
        &self,
        caller: CompartmentId,
        handle: CapHandle,
        expected_kind: CapKind,
    ) -> Result<&CapBacking, IpcError> {
        let Some(entry) = Self::slot_index(handle.slot).and_then(|idx| self.slots.get(idx)) else {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "unknown or forged capability handle",
            ));
        };

        // O(1) hot path for live authenticated capability handles.
        if let Some(ref backing) = entry.backing {
            if entry.owner == caller
                && entry.generation == handle.generation
                && ct_eq_u64(entry.tag, handle.tag)
            {
                if entry.kind == expected_kind {
                    return Ok(backing);
                }
                return Err(IpcError::new(
                    IpcErrorCode::AccessDenied,
                    format!(
                        "capability type mismatch: expected {:?}, got {:?}",
                        expected_kind, entry.kind
                    ),
                ));
            }
            // Cold path: distinguish a genuinely revoked handle whose slot was
            // subsequently recycled at a newer generation from a forged token.
            if handle.generation > 0
                && handle.generation < entry.generation
                && ct_eq_u64(
                    handle.tag,
                    self.compute_tag(handle.slot, handle.generation, caller, expected_kind),
                )
            {
                return Err(IpcError::new(
                    IpcErrorCode::StaleHandle,
                    "capability handle has been revoked",
                ));
            }
            if entry.owner != caller {
                return Err(IpcError::new(
                    IpcErrorCode::AccessDenied,
                    "cross-compartment capability handle rejected",
                ));
            }
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "tampered or forged capability handle rejected",
            ));
        }

        // Revoked slot (`backing.is_none()`).
        if entry.owner == caller
            && entry.generation == handle.generation
            && ct_eq_u64(entry.tag, handle.tag)
        {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "capability handle has been revoked",
            ));
        }
        if handle.generation > 0
            && handle.generation < entry.generation
            && ct_eq_u64(
                handle.tag,
                self.compute_tag(handle.slot, handle.generation, caller, expected_kind),
            )
        {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "capability handle has been revoked",
            ));
        }
        if entry.owner != caller {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "cross-compartment capability handle rejected",
            ));
        }
        Err(IpcError::new(
            IpcErrorCode::AccessDenied,
            "forged capability handle rejected",
        ))
    }

    /// Perform full cryptographic HMAC-SHA256 recomputation and constant-time
    /// verification of `handle` in addition to O(1) capability slot validation.
    fn verify_mac(
        &self,
        caller: CompartmentId,
        handle: CapHandle,
        expected_kind: CapKind,
    ) -> Result<(), IpcError> {
        let _ = self.resolve(caller, handle, expected_kind)?;
        let expected_tag = self.compute_tag(handle.slot, handle.generation, caller, expected_kind);
        if !ct_eq_u64(expected_tag, handle.tag) {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "capability MAC verification failed",
            ));
        }
        Ok(())
    }

    fn revoke(&mut self, caller: CompartmentId, handle: CapHandle) -> Result<CapBacking, IpcError> {
        let Some(idx) = Self::slot_index(handle.slot).filter(|&i| i < self.slots.len()) else {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "unknown or forged capability handle",
            ));
        };
        let (owner, generation, tag, is_live) = {
            let entry = &self.slots[idx];
            (
                entry.owner,
                entry.generation,
                entry.tag,
                entry.backing.is_some(),
            )
        };

        if is_live
            && owner == caller
            && generation == handle.generation
            && ct_eq_u64(tag, handle.tag)
        {
            self.unlink_slot_from_compartment(caller, handle.slot);
            let entry = &mut self.slots[idx];
            let backing = entry.backing.take().ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::StaleHandle,
                    "capability handle was already revoked",
                )
            })?;
            // Permanently retire a slot only if its 32-bit generation reaches u32::MAX.
            if entry.generation < u32::MAX {
                self.free_slots.push(handle.slot);
            }
            return Ok(backing);
        }

        if !is_live
            && owner == caller
            && generation == handle.generation
            && ct_eq_u64(tag, handle.tag)
        {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "capability handle was already revoked",
            ));
        }
        if handle.generation > 0 && handle.generation < generation {
            let matches_prior_mac = ALL_CAP_KINDS.iter().any(|&kind| {
                ct_eq_u64(
                    handle.tag,
                    self.compute_tag(handle.slot, handle.generation, caller, kind),
                )
            });
            if matches_prior_mac {
                return Err(IpcError::new(
                    IpcErrorCode::StaleHandle,
                    "capability handle was already revoked",
                ));
            }
        }
        if owner != caller {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "cross-compartment capability revocation rejected",
            ));
        }
        Err(IpcError::new(
            IpcErrorCode::AccessDenied,
            "tampered or forged capability handle rejected",
        ))
    }

    /// O(K_live) bulk revocation traversing only handles owned by `owner`.
    fn revoke_all_for_compartment(&mut self, owner: CompartmentId) -> Vec<CapBacking> {
        let Some(list) = self.compartments.remove(&owner) else {
            return Vec::new();
        };
        let mut revoked = Vec::with_capacity(list.live);
        let mut curr = list.head;
        while let Some(idx) = Self::slot_index(curr) {
            let entry = &mut self.slots[idx];
            let next = entry.comp_next;
            entry.comp_prev = 0;
            entry.comp_next = 0;
            if let Some(backing) = entry.backing.take() {
                revoked.push(backing);
                if entry.generation < u32::MAX {
                    self.free_slots.push(curr);
                }
            }
            curr = next;
        }
        revoked
    }
}

// -----------------------------------------------------------------------------
// Kernel Configuration & Warm REPL Executor Trait
// -----------------------------------------------------------------------------

/// Policy and quota configuration for [`L4Kernel`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct L4KernelConfig {
    pub linear_memory_limit_bytes: u64,
    pub kernel_arena_bytes: u64,
    pub cpython_heap_bytes: u64,
    pub ipc_ring_bytes: u64,
    pub scratch_arena_bytes: u64,
    pub max_arenas: usize,
    pub max_open_handles_per_compartment: usize,
    pub max_path_bytes: usize,
    pub max_path_depth: usize,
    pub max_read_bytes_per_op: u64,
    pub max_write_bytes_per_op: u64,
    pub max_total_read_bytes: u64,
    pub max_total_write_bytes: u64,
    pub max_output_bytes: u64,
    pub max_random_bytes_per_call: u64,
    pub max_egress_response_bytes: u64,
    pub scheduler: SchedulerConfig,
    pub cell_quantum_fuel: u64,
    pub cell_total_fuel_limit: u64,
    /// Exact allowlist of permitted dynamic Wasm64 library bundles
    /// (`bundle_name -> lowercase 64-char hex SHA-256`).
    pub bundle_allowlist: BTreeMap<String, String>,
}

impl Default for L4KernelConfig {
    fn default() -> Self {
        Self {
            linear_memory_limit_bytes: 64 * 1024 * 1024,
            kernel_arena_bytes: 4 * 1024 * 1024,
            cpython_heap_bytes: 32 * 1024 * 1024,
            ipc_ring_bytes: 4 * 1024 * 1024,
            scratch_arena_bytes: 8 * 1024 * 1024,
            max_arenas: 32,
            max_open_handles_per_compartment: 64,
            max_path_bytes: 4096,
            max_path_depth: 64,
            max_read_bytes_per_op: 16 * 1024 * 1024,
            max_write_bytes_per_op: 16 * 1024 * 1024,
            max_total_read_bytes: 256 * 1024 * 1024,
            max_total_write_bytes: 256 * 1024 * 1024,
            max_output_bytes: 4 * 1024 * 1024,
            max_random_bytes_per_call: 65_536,
            max_egress_response_bytes: 4 * 1024 * 1024,
            scheduler: SchedulerConfig::default(),
            cell_quantum_fuel: DEFAULT_QUANTUM_FUEL,
            cell_total_fuel_limit: 1_000_000,
            bundle_allowlist: BTreeMap::new(),
        }
    }
}

impl L4KernelConfig {
    /// Register an allowlisted dynamic Wasm64 bundle with its exact pinned
    /// lowercase 64-character hex SHA-256 digest.
    pub fn allow_bundle(
        mut self,
        name: impl Into<String>,
        sha256: impl Into<String>,
    ) -> Result<Self, IpcError> {
        let name = name.into();
        let sha256 = sha256.into();
        validate_bundle_name(&name)?;
        validate_sha256_hex(&sha256)?;
        self.bundle_allowlist.insert(name, sha256);
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), IpcError> {
        if self.linear_memory_limit_bytes == 0
            || self.kernel_arena_bytes == 0
            || self.cpython_heap_bytes == 0
            || self.ipc_ring_bytes == 0
            || self.scratch_arena_bytes == 0
            || self.max_arenas < 4
            || self.max_open_handles_per_compartment == 0
            || self.max_path_bytes == 0
            || self.max_path_depth == 0
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "kernel arena and quota limits must be non-zero (max_arenas >= 4)",
            ));
        }
        let initial_sum = self
            .kernel_arena_bytes
            .checked_add(self.cpython_heap_bytes)
            .and_then(|v| v.checked_add(self.ipc_ring_bytes))
            .and_then(|v| v.checked_add(self.scratch_arena_bytes))
            .ok_or_else(|| {
                IpcError::new(IpcErrorCode::InvalidInput, "initial arena sizes overflow")
            })?;
        if initial_sum > self.linear_memory_limit_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "initial partitioned arenas exceed linear_memory_limit_bytes",
            ));
        }
        if self.cell_quantum_fuel == 0 || self.cell_total_fuel_limit < self.cell_quantum_fuel {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "invalid cell cooperative fuel limits",
            ));
        }
        for (name, sha) in &self.bundle_allowlist {
            validate_bundle_name(name)?;
            validate_sha256_hex(sha)?;
        }
        Ok(())
    }
}

/// Result returned by a user-space [`ReplExecutor`] for a single cell.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CellExecutionOutcome {
    pub succeeded: bool,
    pub result_repr: Option<String>,
    pub display_bundle: Vec<MimeBundleEntry>,
    pub exception: Option<EvalException>,
    pub cancelled: bool,
}

impl CellExecutionOutcome {
    pub fn ok(result_repr: Option<String>) -> Self {
        Self {
            succeeded: true,
            result_repr,
            display_bundle: Vec::new(),
            exception: None,
            cancelled: false,
        }
    }

    pub fn interrupted(message: impl Into<String>) -> Self {
        Self {
            succeeded: false,
            result_repr: None,
            display_bundle: Vec::new(),
            exception: Some(EvalException {
                exception_type: "KeyboardInterrupt".to_owned(),
                message: message.into(),
                frames: Vec::new(),
                interrupted: true,
            }),
            cancelled: true,
        }
    }

    pub fn exception(exception: EvalException) -> Self {
        let cancelled = exception.interrupted;
        Self {
            succeeded: false,
            result_repr: None,
            display_bundle: Vec::new(),
            exception: Some(exception),
            cancelled,
        }
    }
}

/// User-space compartment evaluator (`parru:l4/user-world@0.3.0`) plugged into
/// [`L4Kernel`].
///
/// Notice that `eval` receives ONLY `&mut UserSyscallGate<'_, H>`, never a
/// direct reference to [`HostBackend`].
pub trait ReplExecutor<H: HostBackend> {
    fn eval(
        &mut self,
        gate: &mut UserSyscallGate<'_, H>,
        request: &EvalRequest,
    ) -> Result<CellExecutionOutcome, SessionError>;

    fn complete(
        &self,
        code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, SessionError>;

    fn inspect(
        &self,
        expression: &str,
        detail: InspectDetail,
    ) -> Result<InspectResult, SessionError>;

    fn reset(&mut self, options: &ResetOptions) -> Result<(), SessionError>;

    fn tracked_objects(&self) -> u64;
}

/// Metadata for a currently executing warm REPL cell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveCellInfo {
    pub cell_id: u64,
    pub task_id: TaskId,
    pub start_monotonic_ns: u64,
    pub store_history: bool,
    pub silent: bool,
    pub cancelling: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct IoUsage {
    total_read_bytes: u64,
    total_write_bytes: u64,
    total_output_bytes: u64,
    output_budget_tripped: bool,
}

/// Privileged L4-like Rust OS microkernel orchestrating deterministic arena
/// partitioning, WASI `0.3.3` cooperative task scheduling, MAC-authenticated
/// capability IPC, and the warm `parru:repl/session@0.3.0` lifecycle.
pub struct L4Kernel<H: HostBackend> {
    host: H,
    config: L4KernelConfig,
    boot_monotonic_ns: u64,
    arenas: ArenaPool,
    arena_owners: FastHashMap<ArenaId, CompartmentId>,
    kernel_arena_id: ArenaId,
    cpython_arena_id: ArenaId,
    ipc_ring_arena_id: ArenaId,
    scratch_arena_id: ArenaId,
    scheduler: CoopScheduler,
    caps: CapabilityTable,
    user_space_channel: Option<CapHandle>,
    extra_active_channels: FastHashMap<CompartmentId, CapHandle>,
    loaded_bundles: BTreeMap<String, CapHandle>,
    io_usage: IoUsage,
    cells_executed: u64,
    last_cell_fuel_consumed: u64,
    active_cell: Option<ActiveCellInfo>,
    history: Vec<(u64, String, Option<String>)>,
    exchange_slab: ExchangeSlab,
    slab_pool: ClementsSlabPool,
}

impl<H: HostBackend> Drop for L4Kernel<H> {
    fn drop(&mut self) {
        self.exchange_slab.zeroize_all();
        self.slab_pool.zeroize_all();
        // A backend may own resources outside this kernel. Release streams
        // before their channels, even after slots have been recycled.
        let mut slots = std::mem::take(&mut self.caps.slots);
        for slot in &mut slots {
            if slot.kind != CapKind::PatchFsChannel
                && let Some(backing) = slot.backing.take()
            {
                self.release_host_backing(backing);
            }
        }
        for backing in slots.into_iter().filter_map(|slot| slot.backing) {
            self.release_host_backing(backing);
        }
    }
}

impl<H: HostBackend> L4Kernel<H> {
    /// Boot the privileged L4-OS microkernel over `host`, provisioning isolated
    /// kernel/user-space arenas and deriving the capability table's MAC key
    /// from `wasi:random/random@0.3.3`.
    pub fn boot(mut host: H, config: L4KernelConfig) -> Result<Self, IpcError> {
        config.validate()?;
        let boot_monotonic_ns = host.monotonic_now_ns();

        // Derive a 32-byte capability MAC key from WASI 0.3.3 CSPRNG + hash seed.
        let mut entropy = host.random_bytes(32)?;
        let (seed_hi, seed_lo) = host.hash_seed();
        let mut seed_material = Vec::with_capacity(24 + entropy.len() + 24);
        seed_material.extend_from_slice(b"parru-l4os-cap-mac-v1");
        seed_material.extend_from_slice(&entropy);
        seed_material.extend_from_slice(&seed_hi.to_le_bytes());
        seed_material.extend_from_slice(&seed_lo.to_le_bytes());
        seed_material.extend_from_slice(&boot_monotonic_ns.to_le_bytes());
        let mut mac_key = sha256_bytes(&seed_material);

        let mut arenas = ArenaPool::new(config.linear_memory_limit_bytes, config.max_arenas)?;
        let kernel_arena_id =
            arenas.create_arena(ArenaPurpose::Kernel, config.kernel_arena_bytes)?;
        let cpython_arena_id =
            arenas.create_arena(ArenaPurpose::CpythonHeap, config.cpython_heap_bytes)?;
        let ipc_ring_arena_id =
            arenas.create_arena(ArenaPurpose::IpcRing, config.ipc_ring_bytes)?;
        let scratch_arena_id =
            arenas.create_arena(ArenaPurpose::Scratch, config.scratch_arena_bytes)?;

        let mut arena_owners = FastHashMap::default();
        arena_owners.insert(kernel_arena_id, CompartmentId::KERNEL);
        arena_owners.insert(cpython_arena_id, CompartmentId::USER_SPACE);
        arena_owners.insert(ipc_ring_arena_id, CompartmentId::USER_SPACE);
        arena_owners.insert(scratch_arena_id, CompartmentId::USER_SPACE);

        let scheduler = CoopScheduler::new(config.scheduler)?;
        let exchange_seed = u64::from_le_bytes([
            mac_key[0], mac_key[1], mac_key[2], mac_key[3], mac_key[4], mac_key[5], mac_key[6],
            mac_key[7],
        ]) ^ seed_hi;
        let caps = CapabilityTable::new(mac_key, config.max_open_handles_per_compartment);
        {
            use zeroize::Zeroize;
            entropy.zeroize();
            seed_material.zeroize();
            mac_key.zeroize();
        }

        Ok(Self {
            host,
            config,
            boot_monotonic_ns,
            arenas,
            arena_owners,
            kernel_arena_id,
            cpython_arena_id,
            ipc_ring_arena_id,
            scratch_arena_id,
            scheduler,
            caps,
            user_space_channel: None,
            extra_active_channels: FastHashMap::default(),
            loaded_bundles: BTreeMap::new(),
            io_usage: IoUsage::default(),
            cells_executed: 0,
            last_cell_fuel_consumed: 0,
            active_cell: None,
            history: Vec::new(),
            exchange_slab: ExchangeSlab::new(exchange_seed),
            slab_pool: ClementsSlabPool::new(),
        })
    }

    /// Borrow the underlying host backend (privileged kernel/test inspection only).
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Mutably borrow the underlying host backend (privileged kernel/test control only).
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Borrow the cooperative scheduler for privileged inspection.
    pub fn scheduler(&self) -> &CoopScheduler {
        &self.scheduler
    }

    /// Mutably borrow the cooperative scheduler for privileged control.
    pub fn scheduler_mut(&mut self) -> &mut CoopScheduler {
        &mut self.scheduler
    }

    /// Borrow the deterministic arena pool.
    pub fn arenas(&self) -> &ArenaPool {
        &self.arenas
    }

    /// Pre-partitioned privileged kernel arena ID.
    pub const fn kernel_arena_id(&self) -> ArenaId {
        self.kernel_arena_id
    }

    /// Pre-partitioned CPython 3.15 heap arena ID.
    pub const fn cpython_arena_id(&self) -> ArenaId {
        self.cpython_arena_id
    }

    /// Pre-partitioned IPC transfer ring arena ID.
    pub const fn ipc_ring_arena_id(&self) -> ArenaId {
        self.ipc_ring_arena_id
    }

    /// Pre-partitioned per-cell scratch arena ID.
    pub const fn scratch_arena_id(&self) -> ArenaId {
        self.scratch_arena_id
    }

    /// Active REPL cell metadata, if a cell is currently executing.
    pub const fn active_cell(&self) -> Option<ActiveCellInfo> {
        self.active_cell
    }

    /// Cooperative scheduler fuel consumed by the most recently finished cell.
    pub const fn last_cell_fuel_consumed(&self) -> u64 {
        self.last_cell_fuel_consumed
    }

    /// Recorded cell history `(execution_count, code, result_repr)`.
    pub fn history(&self) -> &[(u64, String, Option<String>)] {
        &self.history
    }

    /// Live capability handle count held by `compartment`.
    #[inline]
    pub fn compartment_handle_count(&self, compartment: CompartmentId) -> usize {
        self.caps.live_count(compartment)
    }

    /// Perform full cryptographic HMAC-SHA256 verification and O(1) capability
    /// slot validation for `handle` owned by `compartment`.
    pub fn verify_capability_mac(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
        expected_kind: CapKind,
    ) -> Result<(), IpcError> {
        self.caps.verify_mac(compartment, handle, expected_kind)
    }

    #[inline]
    fn active_channel_for(&self, compartment: CompartmentId) -> Option<CapHandle> {
        if compartment == CompartmentId::USER_SPACE {
            self.user_space_channel
        } else {
            self.extra_active_channels.get(&compartment).copied()
        }
    }

    #[inline]
    fn set_active_channel(&mut self, compartment: CompartmentId, handle: CapHandle) {
        if compartment == CompartmentId::USER_SPACE {
            self.user_space_channel = Some(handle);
        } else {
            self.extra_active_channels.insert(compartment, handle);
        }
    }

    #[inline]
    fn take_active_channel(&mut self, compartment: CompartmentId) -> Option<CapHandle> {
        if compartment == CompartmentId::USER_SPACE {
            self.user_space_channel.take()
        } else {
            self.extra_active_channels.remove(&compartment)
        }
    }

    /// Construct a compartment-scoped [`UserSyscallGate`] enforcing that callers
    /// can only invoke `parru:l4/os@0.3.0` IPC on behalf of `compartment`.
    pub fn user_gate(&mut self, compartment: CompartmentId) -> UserSyscallGate<'_, H> {
        UserSyscallGate {
            kernel: self,
            compartment,
        }
    }

    // -------------------------------------------------------------------------
    // 1. Arena IPC (`parru:l4/os@0.3.0`)
    // -------------------------------------------------------------------------

    pub fn create_arena(
        &mut self,
        compartment: CompartmentId,
        purpose: ArenaPurpose,
        limit_bytes: u64,
    ) -> Result<ArenaId, IpcError> {
        if compartment != CompartmentId::KERNEL && !purpose.is_user_space() {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "unprivileged compartment cannot create a kernel arena",
            ));
        }
        let id = self.arenas.create_arena(purpose, limit_bytes)?;
        self.arena_owners.insert(id, compartment);
        Ok(id)
    }

    pub fn arena_alloc(
        &self,
        compartment: CompartmentId,
        arena: ArenaId,
        byte_len: u64,
        align: u64,
    ) -> Result<u64, IpcError> {
        self.verify_arena_access(compartment, arena)?;
        Ok(self.arenas.guest_alloc(arena, byte_len, align)?)
    }

    pub fn arena_dealloc(
        &self,
        compartment: CompartmentId,
        arena: ArenaId,
        ptr: u64,
        byte_len: u64,
        align: u64,
    ) -> Result<(), IpcError> {
        self.verify_arena_access(compartment, arena)?;
        Ok(self.arenas.guest_dealloc(arena, ptr, byte_len, align)?)
    }

    pub fn arena_stats(
        &self,
        compartment: CompartmentId,
        arena: ArenaId,
    ) -> Result<ArenaQuota, IpcError> {
        self.verify_arena_access(compartment, arena)?;
        Ok(self.arenas.arena_stats(arena)?)
    }

    pub fn list_arenas(&self, compartment: CompartmentId) -> Vec<ArenaQuota> {
        self.arenas
            .list_arenas()
            .into_iter()
            .filter(|quota| {
                compartment == CompartmentId::KERNEL
                    || self.arena_owners.get(&quota.arena) == Some(&compartment)
            })
            .collect()
    }

    pub fn reset_arena(
        &self,
        compartment: CompartmentId,
        arena: ArenaId,
    ) -> Result<ArenaReclaimReport, IpcError> {
        self.verify_arena_access(compartment, arena)?;
        Ok(self.arenas.reset_arena(arena)?)
    }

    pub fn destroy_arena(
        &mut self,
        compartment: CompartmentId,
        arena: ArenaId,
    ) -> Result<ArenaReclaimReport, IpcError> {
        self.verify_arena_access(compartment, arena)?;
        if arena == self.kernel_arena_id
            || arena == self.cpython_arena_id
            || arena == self.ipc_ring_arena_id
            || arena == self.scratch_arena_id
        {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "cannot destroy boot-provisioned core compartment arena",
            ));
        }
        let report = self.arenas.destroy_arena(arena)?;
        self.arena_owners.remove(&arena);
        Ok(report)
    }

    fn verify_arena_access(
        &self,
        compartment: CompartmentId,
        arena: ArenaId,
    ) -> Result<(), IpcError> {
        let Some(&owner) = self.arena_owners.get(&arena) else {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                format!("unknown or destroyed arena {arena}"),
            ));
        };
        if compartment != CompartmentId::KERNEL && owner != compartment {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                format!("{compartment} cannot access {arena} owned by {owner}"),
            ));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 2. Cooperative Task Scheduling IPC (`parru:l4/os@0.3.0`)
    // -------------------------------------------------------------------------

    pub fn current_task(&self) -> Option<TaskId> {
        self.scheduler.current_task()
    }

    pub fn yield_now(&mut self) -> Result<Option<TaskId>, IpcError> {
        let now_ns = self.host.monotonic_now_ns();
        Ok(self.scheduler.yield_current(now_ns)?)
    }

    pub fn park_on(
        &mut self,
        waitable: WaitableId,
        timeout_ns: Option<u64>,
    ) -> Result<Option<WakeReason>, IpcError> {
        let now_ns = self.host.monotonic_now_ns();
        Ok(self.scheduler.park_current(waitable, timeout_ns, now_ns)?)
    }

    pub fn park(&mut self, timeout_ns: Option<u64>) -> Result<Option<WakeReason>, IpcError> {
        let Some(current) = self.scheduler.current_task() else {
            return Err(SchedulerError::NoRunningTask.into());
        };
        self.park_on(WaitableId::for_task(current), timeout_ns)
    }

    pub fn wake(&mut self, task: TaskId) -> Result<bool, IpcError> {
        Ok(self.scheduler.wake_task(task)?)
    }

    pub fn check_interrupt(&self) -> bool {
        self.scheduler.check_interrupt()
    }

    pub fn set_interrupt(&mut self, interrupted: bool) -> Result<(), IpcError> {
        let Some(current) = self.scheduler.current_task() else {
            return Err(SchedulerError::NoRunningTask.into());
        };
        Ok(self.scheduler.set_interrupt(current, interrupted)?)
    }

    pub fn active_task_count(&self) -> u32 {
        self.scheduler.active_task_count()
    }

    // -------------------------------------------------------------------------
    // 3. Capability Management & Revocation
    // -------------------------------------------------------------------------

    /// Revoke a single capability handle owned by `compartment` and release its
    /// underlying host resource.
    pub fn revoke_handle(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<(), IpcError> {
        let backing = self.caps.revoke(compartment, handle)?;
        match &backing {
            CapBacking::PatchFsChannel { .. } => {
                if self.active_channel_for(compartment) == Some(handle) {
                    let _ = self.take_active_channel(compartment);
                }
            }
            CapBacking::BundleModule { mapping, .. } => {
                if self.loaded_bundles.get(&mapping.name) == Some(&handle) {
                    self.loaded_bundles.remove(&mapping.name);
                }
            }
            CapBacking::ByteStream { .. }
            | CapBacking::SecretRef { .. }
            | CapBacking::IoStream { .. } => {}
        }
        self.release_host_backing(backing);
        Ok(())
    }

    /// Revoke every capability handle owned by `compartment` (e.g., on
    /// compartment teardown or full reset).
    pub fn revoke_compartment_handles(&mut self, compartment: CompartmentId) -> usize {
        let revoked = self.caps.revoke_all_for_compartment(compartment);
        let count = revoked.len();
        let _ = self.take_active_channel(compartment);
        if compartment == CompartmentId::USER_SPACE {
            self.loaded_bundles.clear();
        }
        for backing in revoked {
            self.release_host_backing(backing);
        }
        count
    }

    fn release_host_backing(&mut self, backing: CapBacking) {
        match backing {
            CapBacking::PatchFsChannel { host_id, .. } => self.host.close_channel(host_id),
            CapBacking::ByteStream { host_id, .. } => self.host.close_stream(host_id),
            CapBacking::SecretRef { host_id, .. } => self.host.release_secret(host_id),
            CapBacking::BundleModule { host_id, .. } => self.host.unload_bundle(host_id),
            CapBacking::IoStream { .. } => {}
        }
    }

    // -------------------------------------------------------------------------
    // 4. Patch-FS Capability IPC (`PatchFsChannel`, `ByteStream`)
    // -------------------------------------------------------------------------

    /// Acquire and bind the host's default PatchFS channel for `compartment`.
    pub fn bind_default_channel(
        &mut self,
        compartment: CompartmentId,
    ) -> Result<CapHandle, IpcError> {
        let (host_id, mode) = self.host.open_default_channel()?;
        self.install_active_channel(compartment, host_id, mode)
    }

    /// Bind a host-authorized PatchFS channel by opaque token for `compartment`,
    /// matching `parru:l4/os.bind-channel`.
    pub fn bind_channel(
        &mut self,
        compartment: CompartmentId,
        token: &str,
    ) -> Result<CapHandle, IpcError> {
        validate_channel_token(token)?;
        let (host_id, mode) = self.host.open_channel_by_token(token)?;
        self.install_active_channel(compartment, host_id, mode)
    }

    fn install_active_channel(
        &mut self,
        compartment: CompartmentId,
        host_id: HostChannelId,
        mode: AccessMode,
    ) -> Result<CapHandle, IpcError> {
        let has_previous = self.active_channel_for(compartment).is_some();
        if !has_previous
            && self.caps.live_count(compartment) >= self.config.max_open_handles_per_compartment
        {
            self.host.close_channel(host_id);
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "{compartment} reached open capability handle limit ({})",
                    self.config.max_open_handles_per_compartment
                ),
            ));
        }
        if let Some(previous) = self.take_active_channel(compartment) {
            let _ = self.revoke_handle(compartment, previous);
        }
        match self
            .caps
            .mint(compartment, CapBacking::PatchFsChannel { host_id, mode })
        {
            Ok(handle) => {
                self.set_active_channel(compartment, handle);
                Ok(handle)
            }
            Err(error) => {
                self.host.close_channel(host_id);
                Err(error)
            }
        }
    }

    /// Open a PatchFS channel capability without replacing `active_channels`.
    pub fn open_channel_cap(
        &mut self,
        compartment: CompartmentId,
        token: &str,
    ) -> Result<CapHandle, IpcError> {
        validate_channel_token(token)?;
        let (host_id, mode) = self.host.open_channel_by_token(token)?;
        match self
            .caps
            .mint(compartment, CapBacking::PatchFsChannel { host_id, mode })
        {
            Ok(handle) => Ok(handle),
            Err(error) => {
                self.host.close_channel(host_id);
                Err(error)
            }
        }
    }

    #[inline]
    fn resolve_channel(
        &self,
        compartment: CompartmentId,
        channel_handle: Option<CapHandle>,
    ) -> Result<(HostChannelId, AccessMode), IpcError> {
        let handle = match channel_handle {
            Some(handle) => handle,
            None => self.active_channel_for(compartment).ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::NotFound,
                    "no patch-FS channel is bound for this compartment",
                )
            })?,
        };
        match self
            .caps
            .resolve(compartment, handle, CapKind::PatchFsChannel)?
        {
            CapBacking::PatchFsChannel { host_id, mode } => Ok((*host_id, *mode)),
            _ => Err(IpcError::new(
                IpcErrorCode::Internal,
                "capability table backing mismatch",
            )),
        }
    }

    pub fn fs_lookup(
        &self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path: &[u8],
    ) -> Result<FsStat, IpcError> {
        let (host_id, _) = self.resolve_channel(compartment, channel)?;
        let normalized =
            validate_byte_path_cow(path, self.config.max_path_bytes, self.config.max_path_depth)?;
        self.host.fs_lookup(host_id, &normalized)
    }

    pub fn fs_list(
        &self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        if limit == 0 {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "fs_list limit must be non-zero",
            ));
        }
        let (host_id, _) = self.resolve_channel(compartment, channel)?;
        let normalized =
            validate_byte_path_cow(path, self.config.max_path_bytes, self.config.max_path_depth)?;
        let normalized_cursor = match cursor {
            Some(raw) => Some(validate_byte_path_cow(
                raw,
                self.config.max_path_bytes,
                self.config.max_path_depth,
            )?),
            None => None,
        };
        self.host
            .fs_list(host_id, &normalized, normalized_cursor.as_deref(), limit)
    }

    pub fn fs_open(
        &mut self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path: &[u8],
        mode: AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<CapHandle, IpcError> {
        let (host_channel, channel_mode) = self.resolve_channel(compartment, channel)?;
        if channel_mode == AccessMode::ReadOnly && (mode == AccessMode::ReadWrite || create) {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot open writable or create byte-stream on read-only channel",
            ));
        }
        let normalized =
            validate_byte_path_cow(path, self.config.max_path_bytes, self.config.max_path_depth)?;
        if normalized.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::IsDirectory,
                "cannot open channel root as a byte-stream",
            ));
        }
        let host_stream = self
            .host
            .fs_open(host_channel, &normalized, mode, create, exclusive)?;
        match self.caps.mint(
            compartment,
            CapBacking::ByteStream {
                host_id: host_stream,
                mode,
            },
        ) {
            Ok(handle) => Ok(handle),
            Err(error) => {
                self.host.close_stream(host_stream);
                Err(error)
            }
        }
    }

    pub fn fs_create_dir(
        &mut self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (host_channel, channel_mode) = self.resolve_channel(compartment, channel)?;
        if channel_mode == AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot create directory on read-only channel",
            ));
        }
        let normalized =
            validate_byte_path_cow(path, self.config.max_path_bytes, self.config.max_path_depth)?;
        self.host
            .fs_create_dir(host_channel, &normalized, recursive)
    }

    pub fn fs_remove(
        &mut self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (host_channel, channel_mode) = self.resolve_channel(compartment, channel)?;
        if channel_mode == AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot remove path on read-only channel",
            ));
        }
        let normalized =
            validate_byte_path_cow(path, self.config.max_path_bytes, self.config.max_path_depth)?;
        if normalized.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::AccessDenied,
                "cannot remove channel root",
            ));
        }
        self.host.fs_remove(host_channel, &normalized, recursive)
    }

    pub fn fs_move(
        &mut self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        let (host_channel, channel_mode) = self.resolve_channel(compartment, channel)?;
        if channel_mode == AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot move path on read-only channel",
            ));
        }
        let from_norm = validate_byte_path_cow(
            from_path,
            self.config.max_path_bytes,
            self.config.max_path_depth,
        )?;
        let to_norm = validate_byte_path_cow(
            to_path,
            self.config.max_path_bytes,
            self.config.max_path_depth,
        )?;
        if from_norm.is_empty() || to_norm.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "cannot move to or from channel root",
            ));
        }
        self.host.fs_move(host_channel, &from_norm, &to_norm)
    }

    pub fn fs_conflicts(
        &self,
        compartment: CompartmentId,
        channel: Option<CapHandle>,
        path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        let (host_channel, _) = self.resolve_channel(compartment, channel)?;
        let normalized_prefix = match path_prefix {
            Some(raw) => Some(validate_byte_path_cow(
                raw,
                self.config.max_path_bytes,
                self.config.max_path_depth,
            )?),
            None => None,
        };
        self.host
            .fs_conflicts(host_channel, normalized_prefix.as_deref())
    }

    fn resolve_byte_stream(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
        require_write: bool,
    ) -> Result<HostStreamId, IpcError> {
        let (host_id, mode) = match self
            .caps
            .resolve(compartment, handle, CapKind::ByteStream)?
        {
            CapBacking::ByteStream { host_id, mode } => (*host_id, *mode),
            _ => {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "capability table backing mismatch",
                ));
            }
        };
        if require_write && mode != AccessMode::ReadWrite {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "write operation denied on read-only byte-stream handle",
            ));
        }
        Ok(host_id)
    }

    pub fn fs_stream_stat(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<FsStat, IpcError> {
        let host_id = self.resolve_byte_stream(compartment, handle, false)?;
        self.host.stream_stat(host_id)
    }

    pub fn fs_stream_read_range(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let host_id = self.resolve_byte_stream(compartment, handle, false)?;
        if max_len > self.config.max_read_bytes_per_op {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "read request {max_len} exceeds per-op limit {}",
                    self.config.max_read_bytes_per_op
                ),
            ));
        }
        if max_len > 0 && self.io_usage.total_read_bytes >= self.config.max_total_read_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "cumulative read byte quota exceeded",
            ));
        }
        // Bound host read to `remaining + 1` so near-quota callers cannot force
        // oversized host allocations while preserving exact QuotaExceeded semantics.
        let remaining = self
            .config
            .max_total_read_bytes
            .saturating_sub(self.io_usage.total_read_bytes);
        let bounded_max_len = max_len.min(remaining.saturating_add(1));
        let data = self
            .host
            .stream_read_range(host_id, offset, bounded_max_len)?;
        let bytes_read = data.len() as u64;
        let new_total = self
            .io_usage
            .total_read_bytes
            .checked_add(bytes_read)
            .ok_or_else(|| {
                IpcError::new(IpcErrorCode::QuotaExceeded, "total read quota overflow")
            })?;
        if new_total > self.config.max_total_read_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "cumulative read byte quota exceeded",
            ));
        }
        self.io_usage.total_read_bytes = new_total;
        Ok(data)
    }

    pub fn fs_stream_splice(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        ops: &[FsSpliceOp],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let host_id = self.resolve_byte_stream(compartment, handle, true)?;
        let total_insert = ops.iter().try_fold(0u64, |acc, op| {
            acc.checked_add(op.insert_bytes.len() as u64)
                .ok_or_else(|| {
                    IpcError::new(IpcErrorCode::QuotaExceeded, "splice byte sum overflow")
                })
        })?;
        self.check_write_quota(total_insert)?;
        let receipt = self.host.stream_splice(host_id, ops, commit_message)?;
        self.io_usage.total_write_bytes =
            self.io_usage.total_write_bytes.saturating_add(total_insert);
        Ok(receipt)
    }

    pub fn fs_stream_append(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        data: &[u8],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let host_id = self.resolve_byte_stream(compartment, handle, true)?;
        let len = data.len() as u64;
        self.check_write_quota(len)?;
        let receipt = self.host.stream_append(host_id, data, commit_message)?;
        self.io_usage.total_write_bytes = self.io_usage.total_write_bytes.saturating_add(len);
        Ok(receipt)
    }

    pub fn fs_stream_truncate(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        new_len: u64,
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let host_id = self.resolve_byte_stream(compartment, handle, true)?;
        let current_len = self.host.stream_stat(host_id)?.byte_length;
        let growth = new_len.saturating_sub(current_len);
        if growth > 0 {
            self.check_write_quota(growth)?;
        }
        let receipt = self
            .host
            .stream_truncate(host_id, new_len, commit_message)?;
        if growth > 0 {
            self.io_usage.total_write_bytes =
                self.io_usage.total_write_bytes.saturating_add(growth);
        }
        Ok(receipt)
    }

    fn check_write_quota(&self, bytes: u64) -> Result<(), IpcError> {
        if bytes > self.config.max_write_bytes_per_op {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "write request {bytes} exceeds per-op limit {}",
                    self.config.max_write_bytes_per_op
                ),
            ));
        }
        let new_total = self
            .io_usage
            .total_write_bytes
            .checked_add(bytes)
            .ok_or_else(|| {
                IpcError::new(IpcErrorCode::QuotaExceeded, "total write quota overflow")
            })?;
        if new_total > self.config.max_total_write_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "cumulative write byte quota exceeded",
            ));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 5. Output Stream Capability IPC (`IoStream` -> Host `RedactionStream`)
    // -------------------------------------------------------------------------

    pub fn open_output(
        &mut self,
        compartment: CompartmentId,
        kind: OutputKind,
    ) -> Result<CapHandle, IpcError> {
        self.caps.mint(compartment, CapBacking::IoStream { kind })
    }

    pub fn stream_write(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        data: &[u8],
    ) -> Result<u64, IpcError> {
        let kind = match self.caps.resolve(compartment, handle, CapKind::IoStream)? {
            CapBacking::IoStream { kind } => *kind,
            _ => {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "capability table backing mismatch",
                ));
            }
        };
        let len = data.len() as u64;
        self.reserve_output_budget(len)?;
        let result = self.host.io_write_chunk(kind, data);
        if let Err(ref error) = result
            && error.code == IpcErrorCode::BudgetExceeded
        {
            self.io_usage.output_budget_tripped = true;
        }
        result
    }

    pub fn stream_emit_display(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        let _ = self.caps.resolve(compartment, handle, CapKind::IoStream)?;
        let total_bytes = items.iter().try_fold(0u64, |acc, item| {
            acc.checked_add(item.data.len() as u64).ok_or_else(|| {
                IpcError::new(IpcErrorCode::BudgetExceeded, "display payload overflow")
            })
        })?;
        self.reserve_output_budget(total_bytes)?;
        let result = self.host.io_emit_display(items, transient_id);
        if let Err(ref error) = result
            && error.code == IpcErrorCode::BudgetExceeded
        {
            self.io_usage.output_budget_tripped = true;
        }
        result
    }

    pub fn stream_flush(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<(), IpcError> {
        let _ = self.caps.resolve(compartment, handle, CapKind::IoStream)?;
        self.host.io_flush()
    }

    /// Replenish per-turn output budget between warm session turns while
    /// keeping the budget strictly sticky within each individual turn.
    pub fn reset_turn_output_budget(&mut self, max_output_bytes: Option<u64>) {
        if let Some(limit) = max_output_bytes {
            self.config.max_output_bytes = limit;
        }
        self.io_usage.total_output_bytes = 0;
        self.io_usage.output_budget_tripped = false;
    }

    /// Whether the sticky per-turn output byte budget has been tripped during
    /// the current turn.
    pub fn output_budget_tripped(&self) -> bool {
        self.io_usage.output_budget_tripped
    }

    fn reserve_output_budget(&mut self, bytes: u64) -> Result<(), IpcError> {
        if self.io_usage.output_budget_tripped {
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                "sticky output byte budget already exceeded",
            ));
        }
        let Some(new_total) = self.io_usage.total_output_bytes.checked_add(bytes) else {
            self.io_usage.output_budget_tripped = true;
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                "output byte budget overflow",
            ));
        };
        if new_total > self.config.max_output_bytes {
            self.io_usage.output_budget_tripped = true;
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                format!(
                    "output byte budget exceeded ({new_total} > {})",
                    self.config.max_output_bytes
                ),
            ));
        }
        self.io_usage.total_output_bytes = new_total;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 6. Opaque Secret Capability IPC (`SecretRef` -> Host `secretspec 0.22`)
    // -------------------------------------------------------------------------

    pub fn list_secrets(&self) -> Vec<SecretInfo> {
        self.host.list_secrets()
    }

    pub fn acquire_secret(
        &mut self,
        compartment: CompartmentId,
        name: &str,
    ) -> Result<CapHandle, IpcError> {
        if name.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "secret name must not be empty",
            ));
        }
        let (host_id, info) = self.host.acquire_secret(name)?;
        let allowed_hosts_normalized = info
            .allowed_hosts
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        match self.caps.mint(
            compartment,
            CapBacking::SecretRef {
                host_id,
                info,
                allowed_hosts_normalized,
            },
        ) {
            Ok(handle) => Ok(handle),
            Err(error) => {
                self.host.release_secret(host_id);
                Err(error)
            }
        }
    }

    pub fn secret_metadata(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<SecretInfo, IpcError> {
        match self.caps.resolve(compartment, handle, CapKind::SecretRef)? {
            CapBacking::SecretRef { info, .. } => Ok(info.clone()),
            _ => Err(IpcError::new(
                IpcErrorCode::Internal,
                "capability table backing mismatch",
            )),
        }
    }

    /// Explicit policy-gated read-only bytes opt-in (DENIED BY DEFAULT).
    pub fn secret_resolve_read_only_bytes(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<Vec<u8>, IpcError> {
        let (host_id, info) = match self.caps.resolve(compartment, handle, CapKind::SecretRef)? {
            CapBacking::SecretRef { host_id, info, .. } => (*host_id, info),
            _ => {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "capability table backing mismatch",
                ));
            }
        };
        if !info.allow_read_only_bytes {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "read-only byte access is denied by policy for secret {:?}",
                    info.name
                ),
            ));
        }
        self.host.secret_resolve_read_only_bytes(host_id)
    }

    /// Host-mediated authenticated HTTP egress injecting secret strictly inside
    /// the Host (`secretspec 0.22`); zero plaintext secret bytes enter L4-OS or
    /// user-space.
    pub fn secret_authenticated_http(
        &mut self,
        compartment: CompartmentId,
        handle: CapHandle,
        request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        let host_id = {
            let (host_id, info, allowed_hosts) =
                match self.caps.resolve(compartment, handle, CapKind::SecretRef)? {
                    CapBacking::SecretRef {
                        host_id,
                        info,
                        allowed_hosts_normalized,
                    } => (*host_id, info, allowed_hosts_normalized),
                    _ => {
                        return Err(IpcError::new(
                            IpcErrorCode::Internal,
                            "capability table backing mismatch",
                        ));
                    }
                };

            if !info.allow_egress_injection {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "egress header injection denied by policy for secret {:?}",
                        info.name
                    ),
                ));
            }
            if request.max_response_bytes > self.config.max_egress_response_bytes {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!(
                        "max_response_bytes {} exceeds ceiling {}",
                        request.max_response_bytes, self.config.max_egress_response_bytes
                    ),
                ));
            }
            validate_http_header_name(&request.header_name)?;
            if is_forbidden_egress_header(&request.header_name) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "forbidden framing header {:?} for secret injection",
                        request.header_name
                    ),
                ));
            }
            if let Some(username) = &request.username
                && contains_header_control_bytes(username.as_bytes())
            {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "basic-auth username contains forbidden control bytes",
                ));
            }
            for header in &request.extra_headers {
                validate_http_header_name(&header.name)?;
                if header.name.eq_ignore_ascii_case(&request.header_name) {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!(
                            "extra HTTP header {:?} collides with secret-injected header",
                            header.name
                        ),
                    ));
                }
                if is_forbidden_egress_header(&header.name) {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!(
                            "forbidden framing header {:?} in extra_headers",
                            header.name
                        ),
                    ));
                }
                if contains_header_control_bytes(&header.value) {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "extra HTTP header value contains forbidden control bytes",
                    ));
                }
            }

            let authority = extract_egress_authority(&request.url)?;
            if !allowed_hosts.contains(authority.as_ref()) {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "egress host {authority:?} is not allowlisted for secret {:?}",
                        info.name
                    ),
                ));
            }
            host_id
        };

        self.host.secret_authenticated_http(host_id, request)
    }

    // -------------------------------------------------------------------------
    // 7. Dynamic Wasm64 Bundle Capability IPC (`BundleModule` + SHA-256 Allowlist)
    // -------------------------------------------------------------------------

    pub fn list_bundles(&self) -> Vec<String> {
        if self.config.bundle_allowlist.is_empty() {
            return Vec::new();
        }
        let host_bundles: BTreeSet<String> = self.host.list_bundles().into_iter().collect();
        self.config
            .bundle_allowlist
            .keys()
            .filter(|name| host_bundles.contains(*name))
            .cloned()
            .collect()
    }

    pub fn load_bundle(
        &mut self,
        compartment: CompartmentId,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<CapHandle, IpcError> {
        validate_bundle_name(name)?;
        if compartment == CompartmentId::USER_SPACE && self.loaded_bundles.contains_key(name) {
            return Err(IpcError::new(
                IpcErrorCode::AlreadyExists,
                format!("dynamic Wasm64 bundle {name:?} is already loaded"),
            ));
        }
        let Some(pinned_sha256) = self.config.bundle_allowlist.get(name) else {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("dynamic Wasm64 bundle {name:?} is not in the L4-OS SHA-256 allowlist"),
            ));
        };
        if let Some(expected) = expected_sha256 {
            validate_sha256_hex(expected)?;
            if expected != pinned_sha256 {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "requested sha256 does not match pinned allowlist digest for bundle {name:?}"
                    ),
                ));
            }
        }

        let (host_id, mapping) = self.host.load_bundle(name, Some(pinned_sha256.as_str()))?;
        // Defense-in-depth: never trust unverified digests even from host responses.
        if mapping.name != name || mapping.sha256 != *pinned_sha256 {
            self.host.unload_bundle(host_id);
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("bundle digest/name verification failed for {name:?}"),
            ));
        }
        if mapping.mapped_bytes > self.config.linear_memory_limit_bytes {
            self.host.unload_bundle(host_id);
            return Err(IpcError::new(
                IpcErrorCode::OutOfMemory,
                format!(
                    "bundle {name:?} mapped_bytes {} exceeds linear memory limit",
                    mapping.mapped_bytes
                ),
            ));
        }

        let handle = match self
            .caps
            .mint(compartment, CapBacking::BundleModule { host_id, mapping })
        {
            Ok(handle) => handle,
            Err(error) => {
                self.host.unload_bundle(host_id);
                return Err(error);
            }
        };
        if compartment == CompartmentId::USER_SPACE {
            self.loaded_bundles.insert(name.to_owned(), handle);
        }
        Ok(handle)
    }

    pub fn bundle_info(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
    ) -> Result<BundleMapping, IpcError> {
        match self
            .caps
            .resolve(compartment, handle, CapKind::BundleModule)?
        {
            CapBacking::BundleModule { mapping, .. } => Ok(mapping.clone()),
            _ => Err(IpcError::new(
                IpcErrorCode::Internal,
                "capability table backing mismatch",
            )),
        }
    }

    pub fn bundle_lookup_symbol(
        &self,
        compartment: CompartmentId,
        handle: CapHandle,
        symbol_name: &str,
    ) -> Result<Option<BundleSymbol>, IpcError> {
        match self
            .caps
            .resolve(compartment, handle, CapKind::BundleModule)?
        {
            CapBacking::BundleModule { mapping, .. } => Ok(mapping
                .symbols
                .iter()
                .find(|symbol| symbol.name == symbol_name)
                .cloned()),
            _ => Err(IpcError::new(
                IpcErrorCode::Internal,
                "capability table backing mismatch",
            )),
        }
    }

    // -------------------------------------------------------------------------
    // 8. Non-POSIX WASI 0.3.3 Clocks & Random Forwarding
    // -------------------------------------------------------------------------

    pub fn monotonic_now_ns(&self) -> u64 {
        self.host.monotonic_now_ns()
    }

    pub fn system_now_unix_ns(&self) -> i64 {
        self.host.system_now_unix_ns()
    }

    pub fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        if max_len > self.config.max_random_bytes_per_call {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "random_bytes length {max_len} exceeds per-call limit {}",
                    self.config.max_random_bytes_per_call
                ),
            ));
        }
        self.host.random_bytes(max_len)
    }

    pub fn hash_seed(&mut self) -> (u64, u64) {
        self.host.hash_seed()
    }

    // -------------------------------------------------------------------------
    // 9. Warm `parru:repl/session@0.3.0` Lifecycle Orchestration
    // -------------------------------------------------------------------------

    /// Begin a warm REPL cell evaluation by optionally rebinding its PatchFS
    /// channel and spawning + dispatching a cooperative `ReplCell` task.
    ///
    /// Pairs with [`Self::finish_cell`] for step-driven cooperative execution
    /// and interleaved [`Self::cancel`] testing.
    pub fn begin_cell(&mut self, request: &EvalRequest) -> Result<ActiveCellInfo, SessionError> {
        if let Some(active) = self.active_cell {
            return Err(SessionError::new(
                SessionErrorCode::Busy,
                format!("cell {} is already executing", active.cell_id),
            ));
        }
        // Synchronous evaluation executes immediately on return. Reject a busy
        // scheduler before rebinding the user's channel or allocating a task.
        if self.scheduler.current_task().is_some() {
            return Err(SessionError::new(
                SessionErrorCode::Busy,
                "another scheduler task is running",
            ));
        }
        if let Some(token) = &request.channel_token {
            self.bind_channel(CompartmentId::USER_SPACE, token)?;
        }

        let now_ns = self.host.monotonic_now_ns();
        let task_id = self
            .scheduler
            .spawn_task(
                format!("repl-cell-{}", request.cell_id),
                TaskKind::ReplCell {
                    cell_id: request.cell_id,
                },
                TaskPriority::High,
                self.config.cell_quantum_fuel,
                self.config.cell_total_fuel_limit,
            )
            .map_err(IpcError::from)?;

        if let Err(error) = self.scheduler.dispatch_task(task_id, now_ns) {
            let _ = self.scheduler.cancel_task(task_id);
            self.scheduler.reap_finished();
            return Err(IpcError::from(error).into());
        }

        let info = ActiveCellInfo {
            cell_id: request.cell_id,
            task_id,
            start_monotonic_ns: now_ns,
            store_history: request.store_history,
            silent: request.silent,
            cancelling: false,
        };
        self.last_cell_fuel_consumed = 0;
        self.active_cell = Some(info);
        Ok(info)
    }

    /// Complete or non-destructively cancel the active REPL cell, reclaiming
    /// per-cell scratch memory while keeping the warm session intact.
    pub fn finish_cell(
        &mut self,
        code: &str,
        mut outcome: CellExecutionOutcome,
    ) -> Result<EvalResponse, SessionError> {
        let Some(active) = self.active_cell.take() else {
            return Err(SessionError::new(
                SessionErrorCode::NotInitialized,
                "no active cell is running",
            ));
        };

        let task_cancelled = active.cancelling
            || outcome.cancelled
            || self
                .scheduler
                .is_interrupt_pending(active.task_id)
                .unwrap_or(false)
            || matches!(
                self.scheduler.task_state(active.task_id),
                Ok(TaskState::Cancelled)
            );

        if task_cancelled {
            let _ = self.scheduler.cancel_task(active.task_id);
            outcome.succeeded = false;
            outcome.cancelled = true;
            if outcome.exception.is_none() {
                outcome.exception = Some(EvalException {
                    exception_type: "KeyboardInterrupt".to_owned(),
                    message: "cell execution interrupted by host cancel".to_owned(),
                    frames: Vec::new(),
                    interrupted: true,
                });
            }
        } else if self.scheduler.current_task() == Some(active.task_id) {
            let _ = self.scheduler.complete_current();
        } else if let Ok(state) = self.scheduler.task_state(active.task_id)
            && state.is_active()
        {
            let _ = self.scheduler.complete_task(active.task_id);
        }

        // Capture real cooperative fuel consumed before reaping the finished task.
        self.last_cell_fuel_consumed = self
            .scheduler
            .task_fuel_consumed(active.task_id)
            .unwrap_or(0);

        // Reclaim finished scheduler entries & per-cell guest scratch arena without
        // disturbing warm interpreter heap or loaded dynamic bundles.
        let _ = self.scheduler.reap_finished();
        let _ = self.arenas.reset_arena(self.scratch_arena_id);

        self.cells_executed = self.cells_executed.saturating_add(1);
        let execution_count = self.cells_executed;
        let result_repr = if active.silent || !outcome.succeeded {
            None
        } else {
            outcome.result_repr
        };
        if active.store_history {
            self.history
                .push((execution_count, code.to_owned(), result_repr.clone()));
        }

        let elapsed_ns = self
            .host
            .monotonic_now_ns()
            .saturating_sub(active.start_monotonic_ns);

        Ok(EvalResponse {
            cell_id: active.cell_id,
            execution_count,
            succeeded: outcome.succeeded,
            result_repr,
            display_bundle: if active.silent {
                Vec::new()
            } else {
                outcome.display_bundle
            },
            exception: outcome.exception,
            elapsed_ns,
            cancelled: outcome.cancelled,
        })
    }

    /// Execute a full warm REPL cell synchronously over `executor` through a
    /// strict [`UserSyscallGate`] (`parru:repl/session.eval-cell`).
    pub fn eval_cell<E: ReplExecutor<H>>(
        &mut self,
        executor: &mut E,
        request: EvalRequest,
    ) -> Result<EvalResponse, SessionError> {
        let _active = self.begin_cell(&request)?;
        let outcome = {
            let mut gate = self.user_gate(CompartmentId::USER_SPACE);
            executor.eval(&mut gate, &request)
        };
        match outcome {
            Ok(cell_outcome) => self.finish_cell(&request.code, cell_outcome),
            Err(error) => {
                // Ensure the active cell task and per-cell scratch memory are
                // cleaned up on protocol error so the warm session never wedges.
                if let Some(active) = self.active_cell.take() {
                    self.last_cell_fuel_consumed = self
                        .scheduler
                        .task_fuel_consumed(active.task_id)
                        .unwrap_or(0);
                    let _ = self.scheduler.cancel_task(active.task_id);
                    let _ = self.scheduler.reap_finished();
                }
                let _ = self.arenas.reset_arena(self.scratch_arena_id);
                Err(error)
            }
        }
    }

    /// Compute live tab-completion candidates without mutating warm state
    /// (`parru:repl/session.complete`).
    pub fn complete<E: ReplExecutor<H>>(
        &self,
        executor: &E,
        code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, SessionError> {
        let offset = cursor_byte_offset as usize;
        if offset > code.len() || !code.is_char_boundary(offset) {
            return Err(SessionError::new(
                SessionErrorCode::InvalidInput,
                format!("cursor_byte_offset {offset} is out of bounds or not a UTF-8 boundary"),
            ));
        }
        executor.complete(code, cursor_byte_offset)
    }

    /// Introspect a live symbol or expression (`?` / `??`) in the warm
    /// namespace (`parru:repl/session.inspect`).
    pub fn inspect<E: ReplExecutor<H>>(
        &self,
        executor: &E,
        expression: &str,
        detail: InspectDetail,
    ) -> Result<InspectResult, SessionError> {
        let trimmed = expression.trim();
        if trimmed.is_empty() {
            return Err(SessionError::new(
                SessionErrorCode::InvalidInput,
                "inspect expression must not be empty",
            ));
        }
        executor.inspect(trimmed, detail)
    }

    /// Non-destructively interrupt the active REPL cell via the cooperative
    /// scheduler so user-space unwinds with `KeyboardInterrupt` WITHOUT tearing
    /// down the warm OS or interpreter state (`parru:repl/session.cancel`).
    pub fn cancel(&mut self, cell_id: Option<u64>) -> Result<CancelDisposition, SessionError> {
        let Some(active) = self.active_cell.as_mut() else {
            return Ok(CancelDisposition::NoActiveCell);
        };
        if let Some(requested_id) = cell_id
            && requested_id != active.cell_id
        {
            return Ok(CancelDisposition::NoActiveCell);
        }
        if active.cancelling {
            return Ok(CancelDisposition::AlreadyCancelling);
        }
        active.cancelling = true;
        let task_id = active.task_id;
        let disposition = self
            .scheduler
            .request_interrupt(task_id)
            .map_err(IpcError::from)?;
        match disposition {
            InterruptDisposition::Signalled => Ok(CancelDisposition::Signalled),
            InterruptDisposition::AlreadyPending => Ok(CancelDisposition::AlreadyCancelling),
            InterruptDisposition::AlreadyFinished => Ok(CancelDisposition::NoActiveCell),
        }
    }

    /// Reset interpreter namespace, history, GC, scratch arena, and/or dynamic
    /// bundles while keeping the warm L4-OS Store alive
    /// (`parru:repl/session.reset-state`).
    pub fn reset_state<E: ReplExecutor<H>>(
        &mut self,
        executor: &mut E,
        options: ResetOptions,
    ) -> Result<(), SessionError> {
        if let Some(active) = self.active_cell {
            return Err(SessionError::new(
                SessionErrorCode::Busy,
                format!(
                    "cannot reset warm state while cell {} is running",
                    active.cell_id
                ),
            ));
        }

        executor.reset(&options)?;

        if options.clear_history {
            self.history.clear();
        }
        if options.unload_dynamic_bundles {
            let handles: Vec<CapHandle> = self.loaded_bundles.values().copied().collect();
            self.loaded_bundles.clear();
            for handle in handles {
                let _ = self.revoke_handle(CompartmentId::USER_SPACE, handle);
            }
            let _ = self.exchange_slab.revoke_epoch();
            self.slab_pool.zeroize_all();
        }
        // Deterministically reclaim the per-cell scratch arena on reset.
        self.arenas
            .reset_arena(self.scratch_arena_id)
            .map_err(IpcError::from)?;
        Ok(())
    }

    /// Write and MAC-seal a payload into the zero-`unsafe` [`ExchangeSlab`].
    pub fn exchange_write_sealed(
        &mut self,
        payload: &[u8],
        type_tag: u64,
    ) -> Result<ExchangeHandle, ExchangeError> {
        self.exchange_slab.write_and_seal(payload, type_tag)
    }

    /// Verify handle epoch + MAC seal and borrow payload bytes from [`ExchangeSlab`].
    pub fn exchange_read_verified(
        &mut self,
        handle: ExchangeHandle,
    ) -> Result<&[u8], ExchangeError> {
        self.exchange_slab.verify_and_read(handle)
    }

    /// Release and zeroize an occupied slot in [`ExchangeSlab`].
    pub fn exchange_release(&mut self, handle: ExchangeHandle) -> Result<(), ExchangeError> {
        self.exchange_slab.release_slot(handle)
    }

    /// O(1) epoch revocation across [`ExchangeSlab`], invalidating every prior handle.
    pub fn exchange_revoke_epoch(&mut self) -> core::num::NonZeroU32 {
        self.exchange_slab.revoke_epoch()
    }

    /// Telemetry snapshot for [`ExchangeSlab`].
    pub fn exchange_stats(&self) -> ExchangeSlabStats {
        self.exchange_slab.stats()
    }

    /// Aggregate telemetry snapshot for the multi-class [`ClementsSlabPool`].
    pub fn slab_stats(&self) -> ClementsSlabStats {
        self.slab_pool.aggregate_stats()
    }

    /// Borrow the multi-class [`ClementsSlabPool`].
    pub fn slab_pool(&self) -> &ClementsSlabPool {
        &self.slab_pool
    }

    /// Return the active Pareto MCS scheduling policy mode.
    pub fn mcs_policy_mode(&self) -> McsPolicyMode {
        self.scheduler.mcs_policy_mode()
    }

    /// Select the active Pareto MCS scheduling policy mode.
    pub fn set_mcs_policy_mode(&mut self, mode: McsPolicyMode) {
        self.scheduler.set_mcs_policy_mode(mode);
    }

    /// Telemetry snapshot for the 16-stack canary-checked cooperative pool.
    pub fn coop_stack_stats(&self) -> CoopStackStats {
        self.scheduler.stack_pool_stats()
    }

    /// Snapshot live warm-session, arena, cooperative task, and bundle
    /// telemetry (`parru:repl/session.telemetry`).
    pub fn telemetry(&self, cpython_objects_tracked: u64) -> SessionTelemetry {
        let now_ns = self.host.monotonic_now_ns();
        let l4_arenas = self
            .arenas
            .list_arenas()
            .into_iter()
            .map(|quota| ArenaStats {
                name: format!("{}#{}", quota.purpose.as_str(), quota.arena.raw()),
                allocated_bytes: quota.allocated_bytes,
                capacity_bytes: quota.limit_bytes,
                peak_bytes: quota.peak_bytes,
                live_allocations: quota.live_allocations,
            })
            .collect();

        SessionTelemetry {
            warm_store_uptime_ns: now_ns.saturating_sub(self.boot_monotonic_ns),
            cells_executed: self.cells_executed,
            active_coop_tasks: self.scheduler.active_task_count(),
            linear_memory_bytes: self.arenas.total_allocated_bytes(),
            linear_memory_limit_bytes: self.arenas.total_limit_bytes(),
            l4_arenas,
            loaded_bundles: self.loaded_bundles.keys().cloned().collect(),
            cpython_objects_tracked,
        }
    }
}

/// Compartment-scoped IPC view implementing the `parru:l4/os@0.3.0` boundary
/// for an unprivileged user-space compartment.
///
/// Never exposes [`HostBackend`], kernel arenas, or sibling compartments'
/// capability handles.
pub struct UserSyscallGate<'a, H: HostBackend> {
    kernel: &'a mut L4Kernel<H>,
    compartment: CompartmentId,
}

impl<H: HostBackend> UserSyscallGate<'_, H> {
    pub const fn compartment(&self) -> CompartmentId {
        self.compartment
    }

    // --- Arenas ---
    pub fn create_arena(
        &mut self,
        purpose: ArenaPurpose,
        limit_bytes: u64,
    ) -> Result<ArenaId, IpcError> {
        self.kernel
            .create_arena(self.compartment, purpose, limit_bytes)
    }

    pub fn arena_alloc(&self, arena: ArenaId, byte_len: u64, align: u64) -> Result<u64, IpcError> {
        self.kernel
            .arena_alloc(self.compartment, arena, byte_len, align)
    }

    pub fn arena_dealloc(
        &self,
        arena: ArenaId,
        ptr: u64,
        byte_len: u64,
        align: u64,
    ) -> Result<(), IpcError> {
        self.kernel
            .arena_dealloc(self.compartment, arena, ptr, byte_len, align)
    }

    pub fn arena_stats(&self, arena: ArenaId) -> Result<ArenaQuota, IpcError> {
        self.kernel.arena_stats(self.compartment, arena)
    }

    pub fn list_arenas(&self) -> Vec<ArenaQuota> {
        self.kernel.list_arenas(self.compartment)
    }

    pub fn destroy_arena(&mut self, arena: ArenaId) -> Result<ArenaReclaimReport, IpcError> {
        self.kernel.destroy_arena(self.compartment, arena)
    }

    // --- Cooperative Scheduling ---
    pub fn current_task(&self) -> Option<TaskId> {
        self.kernel.current_task()
    }

    pub fn consume_fuel(&mut self, fuel: u64) -> Result<YieldAdvice, IpcError> {
        Ok(self.kernel.scheduler.consume_fuel(fuel)?)
    }

    pub fn yield_now(&mut self) -> Result<Option<TaskId>, IpcError> {
        self.kernel.yield_now()
    }

    pub fn park(&mut self, timeout_ns: Option<u64>) -> Result<Option<WakeReason>, IpcError> {
        self.kernel.park(timeout_ns)
    }

    pub fn park_on(
        &mut self,
        waitable: WaitableId,
        timeout_ns: Option<u64>,
    ) -> Result<Option<WakeReason>, IpcError> {
        self.kernel.park_on(waitable, timeout_ns)
    }

    pub fn wake(&mut self, task: TaskId) -> Result<bool, IpcError> {
        self.kernel.wake(task)
    }

    pub fn check_interrupt(&self) -> bool {
        self.kernel.check_interrupt()
    }

    pub fn active_task_count(&self) -> u32 {
        self.kernel.active_task_count()
    }

    // --- Patch-FS ---
    pub fn bind_channel(&mut self, token: &str) -> Result<CapHandle, IpcError> {
        self.kernel.bind_channel(self.compartment, token)
    }

    pub fn fs_lookup(&self, path: &[u8]) -> Result<FsStat, IpcError> {
        self.kernel.fs_lookup(self.compartment, None, path)
    }

    pub fn fs_list(
        &self,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        self.kernel
            .fs_list(self.compartment, None, path, cursor, limit)
    }

    pub fn fs_open(
        &mut self,
        path: &[u8],
        mode: AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<CapHandle, IpcError> {
        self.kernel
            .fs_open(self.compartment, None, path, mode, create, exclusive)
    }

    pub fn fs_create_dir(
        &mut self,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_create_dir(self.compartment, None, path, recursive)
    }

    pub fn fs_remove(&mut self, path: &[u8], recursive: bool) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_remove(self.compartment, None, path, recursive)
    }

    pub fn fs_move(
        &mut self,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_move(self.compartment, None, from_path, to_path)
    }

    pub fn fs_conflicts(
        &self,
        path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        self.kernel
            .fs_conflicts(self.compartment, None, path_prefix)
    }

    pub fn fs_stream_stat(&self, handle: CapHandle) -> Result<FsStat, IpcError> {
        self.kernel.fs_stream_stat(self.compartment, handle)
    }

    pub fn fs_stream_read_range(
        &mut self,
        handle: CapHandle,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        self.kernel
            .fs_stream_read_range(self.compartment, handle, offset, max_len)
    }

    pub fn fs_stream_splice(
        &mut self,
        handle: CapHandle,
        ops: &[FsSpliceOp],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_stream_splice(self.compartment, handle, ops, commit_message)
    }

    pub fn fs_stream_append(
        &mut self,
        handle: CapHandle,
        data: &[u8],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_stream_append(self.compartment, handle, data, commit_message)
    }

    pub fn fs_stream_truncate(
        &mut self,
        handle: CapHandle,
        new_len: u64,
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        self.kernel
            .fs_stream_truncate(self.compartment, handle, new_len, commit_message)
    }

    // --- Output Streams ---
    pub fn open_output(&mut self, kind: OutputKind) -> Result<CapHandle, IpcError> {
        self.kernel.open_output(self.compartment, kind)
    }

    pub fn stream_write(&mut self, handle: CapHandle, data: &[u8]) -> Result<u64, IpcError> {
        self.kernel.stream_write(self.compartment, handle, data)
    }

    pub fn stream_emit_display(
        &mut self,
        handle: CapHandle,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        self.kernel
            .stream_emit_display(self.compartment, handle, items, transient_id)
    }

    pub fn stream_flush(&mut self, handle: CapHandle) -> Result<(), IpcError> {
        self.kernel.stream_flush(self.compartment, handle)
    }

    // --- Secrets ---
    pub fn list_secrets(&self) -> Vec<SecretInfo> {
        self.kernel.list_secrets()
    }

    pub fn acquire_secret(&mut self, name: &str) -> Result<CapHandle, IpcError> {
        self.kernel.acquire_secret(self.compartment, name)
    }

    pub fn secret_metadata(&self, handle: CapHandle) -> Result<SecretInfo, IpcError> {
        self.kernel.secret_metadata(self.compartment, handle)
    }

    pub fn secret_authenticated_http(
        &mut self,
        handle: CapHandle,
        request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        self.kernel
            .secret_authenticated_http(self.compartment, handle, request)
    }

    pub fn secret_resolve_read_only_bytes(&self, handle: CapHandle) -> Result<Vec<u8>, IpcError> {
        self.kernel
            .secret_resolve_read_only_bytes(self.compartment, handle)
    }

    // --- Dynamic Wasm64 Bundles ---
    pub fn list_bundles(&self) -> Vec<String> {
        self.kernel.list_bundles()
    }

    pub fn load_bundle(
        &mut self,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<CapHandle, IpcError> {
        self.kernel
            .load_bundle(self.compartment, name, expected_sha256)
    }

    pub fn bundle_info(&self, handle: CapHandle) -> Result<BundleMapping, IpcError> {
        self.kernel.bundle_info(self.compartment, handle)
    }

    pub fn bundle_lookup_symbol(
        &self,
        handle: CapHandle,
        symbol_name: &str,
    ) -> Result<Option<BundleSymbol>, IpcError> {
        self.kernel
            .bundle_lookup_symbol(self.compartment, handle, symbol_name)
    }

    // --- Revocation, Clocks & Random ---
    pub fn revoke_handle(&mut self, handle: CapHandle) -> Result<(), IpcError> {
        self.kernel.revoke_handle(self.compartment, handle)
    }

    pub fn monotonic_now_ns(&self) -> u64 {
        self.kernel.monotonic_now_ns()
    }

    pub fn system_now_unix_ns(&self) -> i64 {
        self.kernel.system_now_unix_ns()
    }

    pub fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        self.kernel.random_bytes(max_len)
    }

    pub fn hash_seed(&mut self) -> (u64, u64) {
        self.kernel.hash_seed()
    }
}
