//! Transport-agnostic strictly-`2026-07-28+` stateless MCP core for `parrud`
//! (`#![forbid(unsafe_code)]`).
//!
//! One shared [`McpCore`] serves all three Gate 2C transports identically:
//! - Primary QUIC ALPN `"h3"` (`POST /mcp` Streamable HTTP)
//! - Thin stateless `parru mcp` (`PARRU_NO_DAEMON=1` in-process fallback)
//! - Strictly isolated experimental QUIC ALPN `"moqt"` (`draft-jennings-agentproto-mcp-over-moqt-01`)
//!
//! Pre-`2026-07-28` protocol negotiation, `initialize` / `notifications/initialized`,
//! `Mcp-Session-Id` stateful headers, legacy HTTP+SSE (`GET /sse`, `GET /mcp`, `DELETE /mcp`),
//! and deprecated Roots/Sampling/Logging methods are unconditionally rejected with
//! JSON-RPC error `-32022` (`UnsupportedProtocolVersion`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::parrud::actors::{CancelReceipt, SessionPsEntry};
use crate::parrud::lifecycle::{DaemonStatusSnapshot, KillRequest, KillResult};
use crate::parrud_pqc::secrets_overlay::SessionRedactor;
use crate::secrets::Redactor;

pub mod backend_impl;
pub mod catalog;
pub mod dispatch;
pub mod protocol;
pub mod tasks;

// ---------------------------------------------------------------------------
// Frozen Gate 2C Constants (mirrored 1:1 in ACL2 books & Python mcp_server.py)
// ---------------------------------------------------------------------------

pub const MCP_MIN_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MCP_SUPPORTED_VERSIONS: &[&str] = &["2026-07-28"];
pub const MCP_TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";

pub const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
pub const ERR_HEADER_MISMATCH: i64 = -32020;
pub const ERR_MISSING_REQUIRED_CAPABILITY: i64 = -32021;
pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL_ERROR: i64 = -32603;

pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

pub const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CODE_BYTES: usize = 256 * 1024;
pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LIST_LIMIT: usize = 1024;

pub const DEFAULT_TASK_TTL_MS: u64 = 300_000;
pub const MAX_TASK_TTL_MS: u64 = 3_600_000;
pub const DEFAULT_MAX_TASKS: usize = 256;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Core Transport-Agnostic Envelope & Response Types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct McpCoreOptions {
    pub server_version: String,
    pub allow_host_cython: bool,
    pub allow_host_venv_mutation: bool,
    pub default_task_ttl_ms: u64,
    pub max_tasks: usize,
}

impl Default for McpCoreOptions {
    fn default() -> Self {
        Self {
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            allow_host_cython: false,
            allow_host_venv_mutation: false,
            default_task_ttl_ms: DEFAULT_TASK_TTL_MS,
            max_tasks: DEFAULT_MAX_TASKS,
        }
    }
}

impl McpCoreOptions {
    /// Read explicit host-developer opt-in flags from environment (`PARRU_ALLOW_HOST_CYTHON`,
    /// `PARRU_ALLOW_HOST_VENV_MUTATION`), remaining strictly `false` by default (W01).
    pub fn from_env() -> Self {
        let parse_opt_in = |var: &str| {
            std::env::var(var).ok().is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
        };
        Self {
            allow_host_cython: parse_opt_in("PARRU_ALLOW_HOST_CYTHON"),
            allow_host_venv_mutation: parse_opt_in("PARRU_ALLOW_HOST_VENV_MUTATION"),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpTransportKind {
    H3StreamableHttp,
    StdioInProcess,
    Moqt,
}

#[derive(Clone, Debug, Default)]
pub struct McpTransportHeaders {
    pub protocol_version: Option<String>,
    pub mcp_method: Option<String>,
    pub mcp_name: Option<String>,
    pub legacy_session_id_present: bool,
    pub mcp_params: BTreeMap<String, String>,
    pub accepts_sse: bool,
}

#[derive(Clone, Debug)]
pub struct McpMeta {
    pub protocol_version: String,
    pub client_capabilities: Value,
    pub client_info: Option<Value>,
    pub log_level: Option<String>,
    pub progress_token: Option<Value>,
}

impl McpMeta {
    pub fn supports_tasks_extension(&self) -> bool {
        self.client_capabilities
            .get("extensions")
            .and_then(Value::as_object)
            .is_some_and(|exts| exts.contains_key(MCP_TASKS_EXTENSION_ID))
    }
}

#[derive(Clone, Debug)]
pub struct McpRequestEnvelope {
    pub transport: McpTransportKind,
    pub raw_body: Bytes,
    pub headers: McpTransportHeaders,
    /// Authenticated peer identity (mTLS leaf SHA-256 hex or `"stdio-local"`).
    pub principal_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObject>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    pub fn from_error_object(id: Value, err: JsonRpcErrorObject) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(err),
        }
    }
}

#[derive(Debug)]
pub enum McpStreamEvent {
    Notification(Value),
    Final(JsonRpcResponse),
}

#[derive(Debug)]
pub enum McpDispatchOutcome {
    Single {
        http_status: u16,
        response: JsonRpcResponse,
    },
    Stream {
        rx: mpsc::Receiver<McpStreamEvent>,
    },
    AcceptedNotification,
}

// ---------------------------------------------------------------------------
// Task Log & Status Event Sink (non-blocking bridge into MoQT broker)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskLogStreamKind {
    Stdout,
    Stderr,
}

/// Non-blocking sink bridging durable MCP task lifecycle & raw stdout/stderr
/// chunks to downstream observers (e.g., isolated experimental `moqt` tracks).
///
/// Implementations MUST pass every log byte through a stateful
/// `crate::secrets::RedactionStream` (calling `write_chunk` per chunk and
/// `end_region` ONLY on `on_log_eof`) and MUST NEVER block the caller.
pub trait TaskEventSink: Send + Sync + 'static {
    fn on_status_change(
        &self,
        task_id: &str,
        principal_id: &str,
        detailed_task_json: Value,
        redactor: Arc<Redactor>,
    );

    fn on_log_chunk(
        &self,
        task_id: &str,
        principal_id: &str,
        stream: TaskLogStreamKind,
        raw_bytes: &[u8],
        redactor: Arc<Redactor>,
    );

    fn on_log_eof(&self, task_id: &str, principal_id: &str);
}

#[derive(Clone)]
pub struct TaskLogSink {
    pub task_id: String,
    pub principal_id: String,
    pub redactor: Arc<Redactor>,
    pub sink: Arc<dyn TaskEventSink>,
}

impl TaskLogSink {
    pub fn emit_stdout(&self, raw_bytes: &[u8]) {
        if !raw_bytes.is_empty() {
            self.sink.on_log_chunk(
                &self.task_id,
                &self.principal_id,
                TaskLogStreamKind::Stdout,
                raw_bytes,
                Arc::clone(&self.redactor),
            );
        }
    }

    pub fn emit_stderr(&self, raw_bytes: &[u8]) {
        if !raw_bytes.is_empty() {
            self.sink.on_log_chunk(
                &self.task_id,
                &self.principal_id,
                TaskLogStreamKind::Stderr,
                raw_bytes,
                Arc::clone(&self.redactor),
            );
        }
    }

    pub fn finish(&self) {
        self.sink.on_log_eof(&self.task_id, &self.principal_id);
    }
}

// ---------------------------------------------------------------------------
// Backend Error & Typed Request/Receipt Models (Parity With mcp_server.py)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendErrorKind {
    InvalidInput,
    NotFound,
    PermissionDenied,
    Busy,
    CapacityExhausted,
    Cancelled,
    MemoryExhausted,
    Unsupported,
    Internal,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackendError {
    pub kind: BackendErrorKind,
    pub message: String,
}

impl BackendError {
    pub fn new(kind: BackendErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::InvalidInput, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::NotFound, msg)
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::PermissionDenied, msg)
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::Unsupported, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::Internal, msg)
    }

    pub fn code_str(&self) -> &'static str {
        match self.kind {
            BackendErrorKind::InvalidInput => "invalid_input",
            BackendErrorKind::NotFound => "not_found",
            BackendErrorKind::PermissionDenied => "permission_denied",
            BackendErrorKind::Busy => "busy",
            BackendErrorKind::CapacityExhausted => "capacity_exhausted",
            BackendErrorKind::Cancelled => "cancelled",
            BackendErrorKind::MemoryExhausted => "memory_exhausted",
            BackendErrorKind::Unsupported => "unsupported",
            BackendErrorKind::Internal => "internal",
        }
    }
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code_str(), self.message)
    }
}

impl std::error::Error for BackendError {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub session_id: Option<String>,
    pub kind: Option<String>,
    pub channel: String,
    pub allowed_bundles: Option<Vec<String>>,
    pub packages: Vec<String>,
    pub scientific: bool,
    pub allow_scientific_v128: bool,
    pub dynamic: Option<bool>,
    pub bundles: Vec<String>,
    pub auto_link_bundles: bool,
    pub env: Option<String>,
    pub redacted_values: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelReceipt {
    pub channel_id: u64,
    pub token: String,
    pub name: String,
    pub read_only: bool,
    pub head_state: String,
    pub parent_channel_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionReceipt {
    pub session_id: String,
    pub channel: ChannelReceipt,
    pub allowed_bundles: Vec<String>,
    pub loaded_bundles: Vec<String>,
    pub supports_dynamic_linking: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloseSessionReceipt {
    pub session_id: String,
    pub closed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvalCellRequest {
    pub session_id: String,
    pub code: String,
    pub cell_id: Option<u64>,
    pub store_history: bool,
    pub silent: bool,
    pub filename: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvalReceipt {
    pub session_id: String,
    pub cell_id: u64,
    pub execution_count: u64,
    pub succeeded: bool,
    pub result_repr: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub cancelled: bool,
    pub truncated: bool,
    pub store_generation: u64,
    pub interpreter_reset: bool,
    pub elapsed_ns: u64,
    pub exception_type: Option<String>,
    pub exception_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_required: Option<serde_json::Map<String, Value>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ResetSessionRequest {
    pub session_id: String,
    pub hard: bool,
    pub clear_history: bool,
    pub unload_dynamic_bundles: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryReceipt {
    pub session_id: String,
    pub channel: String,
    pub warm_store_uptime_ns: u64,
    pub cells_executed: u64,
    pub turns_cancelled: u64,
    pub output_truncated: bool,
    pub truncated_cell_count: u64,
    pub store_generation: u64,
    pub reset_count: u64,
    pub total_fuel_consumed: u64,
    pub total_output_bytes: u64,
    pub linear_memory_bytes: u64,
    pub linear_memory_limit_bytes: u64,
    pub allowed_bundles: Vec<String>,
    pub loaded_bundles: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkBundleReceipt {
    pub session_id: String,
    pub requested: String,
    pub variant: String,
    pub newly_linked: Vec<String>,
    pub all_linked: Vec<String>,
    pub extensions_registered: usize,
    pub site_zips_mounted: Vec<String>,
    pub isa_extensions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkDylinkBytesRequest {
    pub session_id: String,
    pub name: String,
    pub wasm_bytes: Vec<u8>,
    pub extensions: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListBundlesReceipt {
    pub session_id: String,
    pub available: Vec<String>,
    pub linked: Vec<String>,
    pub allowed: Vec<String>,
    pub supports_dynamic_linking: bool,
    pub auto_link_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallPackagesRequest {
    pub session_id: String,
    pub packages: Vec<String>,
    pub layout: String,
    pub offline: bool,
    pub precompile_pyc: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledDistReceipt {
    pub name: String,
    pub version: String,
    pub file_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallPackagesReceipt {
    pub session_id: String,
    pub packages: Vec<String>,
    pub distributions: Vec<InstalledDistReceipt>,
    pub layout: String,
    pub patchfs_paths: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub elapsed_ms: f64,
    pub bundle_zip_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvPlanRequest {
    pub session_id: String,
    pub env_name: String,
    pub packages: Vec<String>,
    pub bundles: Vec<String>,
    pub exclude: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvActivateRequest {
    pub session_id: String,
    pub env_name: String,
    pub packages: Vec<String>,
    pub bundles: Vec<String>,
    pub exclude: Vec<String>,
    pub link_now: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelBranchRequest {
    pub session_id: Option<String>,
    pub source_channel: String,
    pub new_name: String,
    pub read_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsListDirRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub dir_path: String,
    pub cursor: Option<String>,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStatReceipt {
    pub path: String,
    pub kind: String,
    pub byte_length: u64,
    pub latest_change: String,
    pub modified_unix_ns: i64,
    pub has_conflicts: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreeEntryReceipt {
    pub name: String,
    pub path: String,
    pub stat: NodeStatReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListDirReceipt {
    pub channel: String,
    pub dir_path: String,
    pub entries: Vec<TreeEntryReceipt>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsReadRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BytesReadReceipt {
    pub channel: String,
    pub path: String,
    pub byte_length: usize,
    pub content_base64: String,
    pub content_utf8: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsUpsertRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub path: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsDeleteRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsMoveRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub from_path: String,
    pub to_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MutationReceipt {
    pub channel: String,
    pub change_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsDiffRequest {
    pub session_id: Option<String>,
    pub base_channel: String,
    pub branch_channel: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffEntryReceipt {
    pub path: String,
    pub kind: String,
    pub base_change: Option<String>,
    pub branch_change: Option<String>,
    pub base_bytes: Option<u64>,
    pub branch_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchFsConflictsRequest {
    pub session_id: Option<String>,
    pub channel: String,
    pub path_prefix: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictSideReceipt {
    pub change_id: String,
    pub preview_base64: String,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictReceipt {
    pub conflict_id: u64,
    pub path: String,
    pub kind: String,
    pub byte_offset: u64,
    pub sides: Vec<ConflictSideReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotCreateRequest {
    pub session_id: String,
    pub channel: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotRestoreRequest {
    pub session_id: String,
    pub channel: Option<String>,
    pub snapshot_id: Value,
    pub include_inputs: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnapplyChangeRequest {
    pub session_id: String,
    pub channel: Option<String>,
    pub change_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompileCythonRequest {
    pub session_id: String,
    pub source: String,
    pub module_name: Option<String>,
    pub language: Option<String>,
    pub simd128: bool,
    pub load: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompileCythonReceipt {
    pub session_id: String,
    pub module_name: String,
    pub init_symbol: String,
    pub wasm_sha256: String,
    pub language: String,
    pub isa_extensions: Vec<String>,
    pub build_ms: f64,
    pub cache_hit: bool,
    pub loaded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VenvConfigureRequest {
    pub venv_name: String,
    pub prompt: Option<String>,
    pub clear: bool,
    pub allow_existing: bool,
    pub system_site_packages: bool,
    pub relocatable: bool,
}

// ---------------------------------------------------------------------------
// Frozen 32-Method Boxed-Future Service Trait (Decoupled From Lane 2 Actors)
// ---------------------------------------------------------------------------

pub trait McpServiceBackend: Send + Sync + 'static {
    fn server_capabilities_json(&self) -> BoxFuture<'_, Value>;
    fn daemon_status(&self) -> BoxFuture<'_, DaemonStatusSnapshot>;
    fn list_ps(&self) -> BoxFuture<'_, Vec<SessionPsEntry>>;
    fn kill_target(&self, req: KillRequest) -> BoxFuture<'_, Result<KillResult, BackendError>>;

    fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> BoxFuture<'_, Result<SessionReceipt, BackendError>>;
    fn close_session(
        &self,
        session_id: String,
        missing_ok: bool,
    ) -> BoxFuture<'_, Result<CloseSessionReceipt, BackendError>>;
    fn eval_cell(
        &self,
        req: EvalCellRequest,
        cancel: CancellationToken,
        log_sink: Option<TaskLogSink>,
    ) -> BoxFuture<'_, Result<EvalReceipt, BackendError>>;
    fn cancel_cell(
        &self,
        session_id: String,
        cell_id: Option<u64>,
    ) -> BoxFuture<'_, Result<CancelReceipt, BackendError>>;
    fn active_cell_id(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<Option<u64>, BackendError>>;
    fn reset_session(
        &self,
        req: ResetSessionRequest,
    ) -> BoxFuture<'_, Result<TelemetryReceipt, BackendError>>;
    fn session_telemetry(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<TelemetryReceipt, BackendError>>;
    fn describe_permissions(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn http_audit_log(&self, session_id: String)
    -> BoxFuture<'_, Result<Vec<Value>, BackendError>>;

    fn link_bundle(
        &self,
        session_id: String,
        bundle: String,
    ) -> BoxFuture<'_, Result<LinkBundleReceipt, BackendError>>;
    fn link_dylink_bytes(
        &self,
        req: LinkDylinkBytesRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn list_bundles(
        &self,
        session_id: Option<String>,
    ) -> BoxFuture<'_, Result<ListBundlesReceipt, BackendError>>;
    fn install_packages(
        &self,
        req: InstallPackagesRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<InstallPackagesReceipt, BackendError>>;
    fn env_list(&self, session_id: Option<String>) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn env_plan(&self, req: EnvPlanRequest) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn env_activate(&self, req: EnvActivateRequest) -> BoxFuture<'_, Result<Value, BackendError>>;

    fn channel_list(
        &self,
        session_id: Option<String>,
    ) -> BoxFuture<'_, Result<Vec<ChannelReceipt>, BackendError>>;
    fn channel_branch(
        &self,
        req: ChannelBranchRequest,
    ) -> BoxFuture<'_, Result<ChannelReceipt, BackendError>>;
    fn channel_switch(
        &self,
        session_id: String,
        channel: String,
    ) -> BoxFuture<'_, Result<ChannelReceipt, BackendError>>;
    fn patchfs_list_dir(
        &self,
        req: PatchFsListDirRequest,
    ) -> BoxFuture<'_, Result<ListDirReceipt, BackendError>>;
    fn patchfs_read_bytes(
        &self,
        req: PatchFsReadRequest,
    ) -> BoxFuture<'_, Result<BytesReadReceipt, BackendError>>;
    fn patchfs_upsert_bytes(
        &self,
        req: PatchFsUpsertRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>>;
    fn patchfs_delete(
        &self,
        req: PatchFsDeleteRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>>;
    fn patchfs_move_path(
        &self,
        req: PatchFsMoveRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>>;
    fn patchfs_diff(
        &self,
        req: PatchFsDiffRequest,
    ) -> BoxFuture<'_, Result<Vec<DiffEntryReceipt>, BackendError>>;
    fn patchfs_conflicts(
        &self,
        req: PatchFsConflictsRequest,
    ) -> BoxFuture<'_, Result<Vec<ConflictReceipt>, BackendError>>;
    fn patchfs_create_snapshot(
        &self,
        req: SnapshotCreateRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn patchfs_list_snapshots(
        &self,
        session_id: String,
        channel: Option<String>,
    ) -> BoxFuture<'_, Result<Vec<Value>, BackendError>>;
    fn patchfs_restore_snapshot(
        &self,
        req: SnapshotRestoreRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;
    fn patchfs_unapply_change(
        &self,
        req: UnapplyChangeRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;

    fn compile_cython(
        &self,
        req: CompileCythonRequest,
    ) -> BoxFuture<'_, Result<CompileCythonReceipt, BackendError>>;
    fn venv_configure(
        &self,
        req: VenvConfigureRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;

    /// Raw JSON-RPC delegation hook for legacy `parrud.rs` / `daemon.py` convenience
    /// methods (`patchfs_write`, `patchfs_write_b64`, `patchfs_write_batch`, `patchfs_read`,
    /// `list_sessions`, etc.) routed over `POST /v1/rpc`.
    fn dispatch_v1_rpc(
        &self,
        method: String,
        params: Value,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<Value, BackendError>>;

    fn session_redactor(&self, session_id: Option<&str>) -> SessionRedactor;
}

// ---------------------------------------------------------------------------
// McpCore Entry Point
// ---------------------------------------------------------------------------

pub struct McpCore {
    backend: Arc<dyn McpServiceBackend>,
    opts: McpCoreOptions,
    tasks: Arc<tasks::TaskManager>,
}

impl McpCore {
    pub fn new(backend: Arc<dyn McpServiceBackend>, opts: McpCoreOptions) -> Self {
        let tasks = Arc::new(tasks::TaskManager::new(
            opts.default_task_ttl_ms,
            opts.max_tasks,
            None,
        ));
        Self {
            backend,
            opts,
            tasks,
        }
    }

    pub fn with_task_event_sink(
        backend: Arc<dyn McpServiceBackend>,
        opts: McpCoreOptions,
        sink: Arc<dyn TaskEventSink>,
    ) -> Self {
        let tasks = Arc::new(tasks::TaskManager::new(
            opts.default_task_ttl_ms,
            opts.max_tasks,
            Some(sink),
        ));
        Self {
            backend,
            opts,
            tasks,
        }
    }

    pub fn set_task_event_sink(&self, sink: Arc<dyn TaskEventSink>) {
        self.tasks.set_event_sink(sink);
    }

    pub fn backend(&self) -> &Arc<dyn McpServiceBackend> {
        &self.backend
    }

    pub fn options(&self) -> &McpCoreOptions {
        &self.opts
    }

    pub fn tasks(&self) -> &Arc<tasks::TaskManager> {
        &self.tasks
    }

    /// Build the authoritative MoQT catalog JSON document (`draft-jennings` §4.1).
    pub fn catalog_document(&self) -> Value {
        catalog::build_moqt_catalog(&self.opts)
    }

    /// Transport-agnostic MCP `2026-07-28+` dispatch entry point.
    pub async fn dispatch(
        &self,
        envelope: McpRequestEnvelope,
        cancel: CancellationToken,
    ) -> McpDispatchOutcome {
        dispatch::dispatch_request(self, envelope, cancel).await
    }
}
