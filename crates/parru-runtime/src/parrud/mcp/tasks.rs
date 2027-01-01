//! Durable MCP `2026-07-28` Tasks (`io.modelcontextprotocol/tasks`) & MRTR
//! (`Multi Round-Trip Requests`) state machine.
//!
//! Hardened per Wave C3 defensive review (`C1`, `H1`, `H2`, `H3`, `M5`, `M6`, `M7`, `M8`):
//! - Fail-closed OS CSPRNG (`/dev/urandom`) `taskId` & per-launch HMAC key (zero weak fallback!)
//! - Atomic `max_tasks` admission lock (concurrent creators cannot exceed `max_tasks`)
//! - Strict principal binding (`is_task_owner` shared by both MCP & MoQT track ACLs!)
//! - Background TTL expiry timer + centralized cancel-on-remove (`M6`)
//! - `tokio::sync::watch` status notifications eliminating `tasks/result` lost-wakeup races (`M7`)
//! - Principal-, tool-, and single-use-nonce-bound MRTR `requestState` (`H2`) + atomic `update_task` (`H3`)
//! - Eval-only `cell_id`-scoped cancellation (`H1`)
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex as TokioMutex, RwLock, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, JsonRpcErrorObject, MAX_TASK_TTL_MS, McpServiceBackend,
    TaskEventSink, TaskLogSink,
};
use crate::secrets::Redactor;

const DEFAULT_POLL_INTERVAL_MS: u64 = 250;
const MAX_RESULT_WAIT_MS: u64 = 30_000;
const MRTR_STATE_TTL_SECS: u64 = 60;
const MAX_TRACKED_MRTR_NONCES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl McpTaskStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

pub struct McpTaskRecord {
    pub task_id: String,
    pub principal_id: String,
    pub session_id: Option<String>,
    pub cell_id: Option<u64>,
    pub is_eval_task: bool,
    pub tool_name: String,
    pub status: McpTaskStatus,
    pub status_message: Option<String>,
    pub created_at: String,
    pub last_updated_at: String,
    pub created_instant: Instant,
    pub ttl_ms: u64,
    pub poll_interval_ms: u64,
    pub input_requests: Option<Map<String, Value>>,
    pub issued_input_keys: BTreeSet<String>,
    pub result: Option<Value>,
    pub error: Option<JsonRpcErrorObject>,
    pub cancel_token: CancellationToken,
    pub input_tx: Option<mpsc::Sender<Map<String, Value>>>,
    pub status_tx: watch::Sender<McpTaskStatus>,
    pub redactor: Arc<Redactor>,
}

impl McpTaskRecord {
    pub fn is_expired(&self) -> bool {
        self.created_instant.elapsed() >= Duration::from_millis(self.ttl_ms)
    }

    pub fn remaining_ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms).saturating_sub(self.created_instant.elapsed())
    }

    /// Render the normative MCP `2026-07-28` `CreateTaskResult` (`resultType: "task"`
    /// + nested `task` object with `ttl`/`pollInterval` AND top-level `taskId` parity, `C4-10`).
    pub fn to_create_task_result(&self) -> Value {
        let mut task_obj = Map::new();
        self.write_base_fields(&mut task_obj);
        let mut obj = Map::new();
        obj.insert("resultType".to_owned(), json!("task"));
        obj.insert("task".to_owned(), Value::Object(task_obj));
        self.write_base_fields(&mut obj);
        Value::Object(obj)
    }

    /// Render the normative `DetailedTask` used by `tasks/get` (with `resultType: "complete"`)
    /// and `notifications/tasks` / MoQT task state tracks.
    pub fn to_detailed_task(&self, include_result_type: bool) -> Value {
        let mut obj = Map::new();
        if include_result_type {
            obj.insert("resultType".to_owned(), json!("complete"));
        }
        self.write_base_fields(&mut obj);
        match self.status {
            McpTaskStatus::Working => {}
            McpTaskStatus::InputRequired => {
                obj.insert(
                    "inputRequests".to_owned(),
                    Value::Object(self.input_requests.clone().unwrap_or_default()),
                );
            }
            McpTaskStatus::Completed => {
                if let Some(ref res) = self.result {
                    obj.insert("result".to_owned(), res.clone());
                }
            }
            McpTaskStatus::Failed => {
                if let Some(ref err) = self.error {
                    obj.insert("error".to_owned(), json!(err));
                }
            }
            McpTaskStatus::Cancelled => {}
        }
        Value::Object(obj)
    }

    /// Compact summary for `tasks/list` and `/v1/tasks` (never includes raw payloads).
    pub fn to_summary(&self) -> Value {
        let mut obj = Map::new();
        self.write_base_fields(&mut obj);
        obj.insert("toolName".to_owned(), json!(self.tool_name));
        if let Some(ref sid) = self.session_id {
            obj.insert("sessionId".to_owned(), json!(sid));
        }
        Value::Object(obj)
    }

    fn write_base_fields(&self, obj: &mut Map<String, Value>) {
        obj.insert("taskId".to_owned(), json!(self.task_id));
        obj.insert("status".to_owned(), json!(self.status.as_str()));
        if let Some(ref msg) = self.status_message {
            obj.insert("statusMessage".to_owned(), json!(msg));
        }
        obj.insert("createdAt".to_owned(), json!(self.created_at));
        obj.insert("lastUpdatedAt".to_owned(), json!(self.last_updated_at));
        // Canonical MCP 2026-07-28 (`mcp 2.4.1`) field names + Ms aliases (`C4-10`).
        obj.insert("ttl".to_owned(), json!(self.ttl_ms));
        obj.insert("pollInterval".to_owned(), json!(self.poll_interval_ms));
        obj.insert("ttlMs".to_owned(), json!(self.ttl_ms));
        obj.insert("pollIntervalMs".to_owned(), json!(self.poll_interval_ms));
    }
}

#[derive(Clone, Debug)]
pub struct TaskNotification {
    pub task_id: String,
    pub principal_id: String,
    pub payload: Value,
}

pub struct CreatedTaskHandle {
    pub task_id: String,
    pub create_result: Value,
    pub cancel_token: CancellationToken,
    pub log_sink: Option<TaskLogSink>,
    pub ttl: Duration,
}

pub struct TaskManager {
    tasks: Arc<DashMap<String, Arc<RwLock<McpTaskRecord>>>>,
    admit_lock: TokioMutex<()>,
    default_ttl_ms: u64,
    max_tasks: usize,
    event_sink: StdRwLock<Option<Arc<dyn TaskEventSink>>>,
    notif_tx: broadcast::Sender<TaskNotification>,
    mrtr_hmac_key: Zeroizing<[u8; 32]>,
    used_mrtr_nonces: DashMap<String, u64>,
}

impl TaskManager {
    pub fn new(
        default_ttl_ms: u64,
        max_tasks: usize,
        event_sink: Option<Arc<dyn TaskEventSink>>,
    ) -> Self {
        let (notif_tx, _) = broadcast::channel(256);
        let key = generate_os_random_32_bytes()
            .expect("OS CSPRNG (/dev/urandom) unavailable for TaskManager HMAC key");
        Self {
            tasks: Arc::new(DashMap::new()),
            admit_lock: TokioMutex::new(()),
            default_ttl_ms: default_ttl_ms.clamp(1_000, MAX_TASK_TTL_MS),
            max_tasks: max_tasks.max(1),
            event_sink: StdRwLock::new(event_sink),
            notif_tx,
            mrtr_hmac_key: key,
            used_mrtr_nonces: DashMap::new(),
        }
    }

    pub fn set_event_sink(&self, sink: Arc<dyn TaskEventSink>) {
        if let Ok(mut guard) = self.event_sink.write() {
            *guard = Some(sink);
        }
    }

    fn current_sink(&self) -> Option<Arc<dyn TaskEventSink>> {
        self.event_sink.read().ok().and_then(|g| g.clone())
    }

    pub fn active_count(&self) -> usize {
        self.tasks.len()
    }

    /// Authoritative principal-ownership check shared by both MCP `tasks/*` and MoQT
    /// task track authorization (`C1`).
    pub async fn is_task_owner(&self, task_id: &str, principal_id: &str) -> bool {
        let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) else {
            return false;
        };
        let guard = rec.read().await;
        if guard.is_expired() {
            drop(guard);
            self.cancel_and_remove_task(task_id).await;
            return false;
        }
        guard.principal_id == principal_id
    }

    /// Centralized expiry/removal guaranteeing the task's `cancel_token` and status
    /// watch channel are always signalled before removing (`M6`).
    async fn cancel_and_remove_task(&self, task_id: &str) {
        if let Some((_, rec)) = self.tasks.remove(task_id) {
            let mut guard = rec.write().await;
            guard.cancel_token.cancel();
            if !guard.status.is_terminal() {
                guard.status = McpTaskStatus::Cancelled;
                guard.status_message = Some("Task expired".to_owned());
                guard.input_requests = None;
                guard.input_tx = None;
                guard.last_updated_at = now_iso8601_utc();
                let _ = guard.status_tx.send(McpTaskStatus::Cancelled);
            }
        }
    }

    /// Remove expired tasks cleanly, cancelling every expired task before removal (`M6`).
    pub async fn reap_expired(&self) {
        let snapshot: Vec<(String, Arc<RwLock<McpTaskRecord>>)> = self
            .tasks
            .iter()
            .map(|e| (e.key().clone(), Arc::clone(e.value())))
            .collect();
        let mut expired = Vec::new();
        for (key, rec) in snapshot {
            let guard = rec.read().await;
            if guard.is_expired() {
                expired.push(key);
            }
        }
        for key in expired {
            self.cancel_and_remove_task(&key).await;
        }
    }

    /// Durably register a new task BEFORE returning `CreateTaskResult`.
    /// Serialized under `admit_lock` so concurrent creators can never exceed `max_tasks` (`M5`),
    /// and generates fail-closed OS CSPRNG `taskId` BEFORE any destructive eviction (`M8`).
    pub async fn create_task(
        &self,
        principal_id: String,
        session_id: Option<String>,
        tool_name: String,
        status_message: Option<String>,
        redactor: Arc<Redactor>,
    ) -> Result<CreatedTaskHandle, JsonRpcErrorObject> {
        // Generate fail-closed CSPRNG task_id BEFORE acquiring lock or evicting anything (M8).
        let mut task_id = mint_task_id().map_err(|msg| JsonRpcErrorObject {
            code: ERR_INTERNAL_ERROR,
            message: msg,
            data: None,
        })?;

        let _admit_guard = self.admit_lock.lock().await;
        self.reap_expired().await;

        // Collision-safe retry on astronomically unlikely collision.
        while self.tasks.contains_key(&task_id) {
            task_id = mint_task_id().map_err(|msg| JsonRpcErrorObject {
                code: ERR_INTERNAL_ERROR,
                message: msg,
                data: None,
            })?;
        }

        if self.tasks.len() >= self.max_tasks {
            let snapshot: Vec<(String, Arc<RwLock<McpTaskRecord>>)> = self
                .tasks
                .iter()
                .map(|e| (e.key().clone(), Arc::clone(e.value())))
                .collect();
            let mut oldest_terminal: Option<(String, Instant)> = None;
            for (k, rec) in snapshot {
                let guard = rec.read().await;
                if guard.status.is_terminal()
                    && oldest_terminal
                        .as_ref()
                        .is_none_or(|(_, t)| guard.created_instant < *t)
                {
                    oldest_terminal = Some((k, guard.created_instant));
                }
            }
            if let Some((evict_id, _)) = oldest_terminal {
                self.cancel_and_remove_task(&evict_id).await;
            } else {
                return Err(JsonRpcErrorObject {
                    code: ERR_INTERNAL_ERROR,
                    message: format!("task registry capacity exhausted (max {})", self.max_tasks),
                    data: None,
                });
            }
        }

        let now_rfc3339 = now_iso8601_utc();
        let cancel_token = CancellationToken::new();
        let (status_tx, _) = watch::channel(McpTaskStatus::Working);
        let is_eval_task = tool_name == "parru_eval_cell";
        let ttl = Duration::from_millis(self.default_ttl_ms);

        let record = McpTaskRecord {
            task_id: task_id.clone(),
            principal_id: principal_id.clone(),
            session_id,
            cell_id: None,
            is_eval_task,
            tool_name,
            status: McpTaskStatus::Working,
            status_message,
            created_at: now_rfc3339.clone(),
            last_updated_at: now_rfc3339,
            created_instant: Instant::now(),
            ttl_ms: self.default_ttl_ms,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            input_requests: None,
            issued_input_keys: BTreeSet::new(),
            result: None,
            error: None,
            cancel_token: cancel_token.clone(),
            input_tx: None,
            status_tx,
            redactor: Arc::clone(&redactor),
        };
        let create_result = record.to_create_task_result();
        let detailed_json = record.to_detailed_task(false);
        let rec_arc = Arc::new(RwLock::new(record));
        self.tasks.insert(task_id.clone(), Arc::clone(&rec_arc));
        drop(_admit_guard);

        // Background TTL expiry timer independent of subsequent client traffic (M6).
        let tasks_map = Arc::clone(&self.tasks);
        let exp_id = task_id.clone();
        let exp_cancel = cancel_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = exp_cancel.cancelled() => {}
                _ = tokio::time::sleep(ttl) => {
                    if let Some((_, rec)) = tasks_map.remove(&exp_id) {
                        let mut guard = rec.write().await;
                        guard.cancel_token.cancel();
                        if !guard.status.is_terminal() {
                            guard.status = McpTaskStatus::Cancelled;
                            guard.status_message = Some("Task TTL expired".to_owned());
                            guard.input_requests = None;
                            guard.input_tx = None;
                            guard.last_updated_at = now_iso8601_utc();
                            let _ = guard.status_tx.send(McpTaskStatus::Cancelled);
                        }
                    }
                }
            }
        });

        self.emit_status_event(
            &task_id,
            &principal_id,
            detailed_json,
            Arc::clone(&redactor),
        );

        let log_sink = self.current_sink().map(|sink| TaskLogSink {
            task_id: task_id.clone(),
            principal_id,
            redactor,
            sink,
        });

        Ok(CreatedTaskHandle {
            task_id,
            create_result,
            cancel_token,
            log_sink,
            ttl,
        })
    }

    pub async fn set_cell_id(&self, task_id: &str, cell_id: u64) {
        if let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) {
            let mut guard = rec.write().await;
            guard.cell_id = Some(cell_id);
        }
    }

    pub async fn get_task(
        &self,
        task_id: &str,
        principal_id: &str,
    ) -> Result<Value, JsonRpcErrorObject> {
        let rec = self.lookup_authorized(task_id, principal_id).await?;
        let guard = rec.read().await;
        if guard.is_expired() {
            drop(guard);
            self.cancel_and_remove_task(task_id).await;
            return Err(unknown_task_err(task_id));
        }
        Ok(guard.to_detailed_task(true))
    }

    /// Control-plane helper returning `DetailedTask` for local `GET /v1/tasks/{task_id}`.
    pub async fn inspect_task_control_plane(&self, task_id: &str) -> Option<Value> {
        let rec = self.tasks.get(task_id).map(|e| Arc::clone(e.value()))?;
        let guard = rec.read().await;
        if guard.is_expired() {
            drop(guard);
            self.cancel_and_remove_task(task_id).await;
            return None;
        }
        Some(guard.to_detailed_task(false))
    }

    pub async fn list_tasks_control_plane(&self) -> Vec<Value> {
        self.reap_expired().await;
        let handles: Vec<Arc<RwLock<McpTaskRecord>>> =
            self.tasks.iter().map(|e| Arc::clone(e.value())).collect();
        let mut out = Vec::with_capacity(handles.len());
        for rec in handles {
            let guard = rec.read().await;
            if !guard.is_expired() {
                out.push(guard.to_summary());
            }
        }
        out
    }

    /// Atomic `tasks/update` (`H3`): validates pending keys and delivers to the suspended
    /// worker BEFORE committing the `Working` state transition.
    pub async fn update_task(
        &self,
        task_id: &str,
        principal_id: &str,
        input_responses: Map<String, Value>,
    ) -> Result<Value, JsonRpcErrorObject> {
        let rec = self.lookup_authorized(task_id, principal_id).await?;
        let mut guard = rec.write().await;
        if guard.is_expired() {
            drop(guard);
            self.cancel_and_remove_task(task_id).await;
            return Err(unknown_task_err(task_id));
        }
        if guard.status != McpTaskStatus::InputRequired {
            return Err(JsonRpcErrorObject {
                code: ERR_INVALID_PARAMS,
                message: format!(
                    "Invalid params: task '{task_id}' is not awaiting input (status={})",
                    guard.status.as_str()
                ),
                data: Some(json!({ "taskId": task_id, "status": guard.status.as_str() })),
            });
        }
        let Some(ref pending) = guard.input_requests else {
            return Err(JsonRpcErrorObject {
                code: ERR_INTERNAL_ERROR,
                message: "task has no pending inputRequests".to_owned(),
                data: None,
            });
        };
        let mut matched = Map::new();
        for (k, v) in input_responses {
            if pending.contains_key(&k) {
                matched.insert(k, v);
            }
        }
        if matched.is_empty() {
            return Err(JsonRpcErrorObject {
                code: ERR_INVALID_PARAMS,
                message: "inputResponses did not match any pending inputRequests key".to_owned(),
                data: Some(json!({ "taskId": task_id })),
            });
        }
        let Some(tx) = guard.input_tx.as_ref() else {
            return Err(JsonRpcErrorObject {
                code: ERR_INTERNAL_ERROR,
                message: "task continuation channel unavailable".to_owned(),
                data: None,
            });
        };
        // Deliver BEFORE mutating task state so failed delivery never corrupts state!
        tx.try_send(matched.clone())
            .map_err(|_| JsonRpcErrorObject {
                code: ERR_INTERNAL_ERROR,
                message: "failed to deliver inputResponses to waiting task worker".to_owned(),
                data: None,
            })?;
        if let Some(ref mut pending_mut) = guard.input_requests {
            for k in matched.keys() {
                pending_mut.remove(k);
            }
            if pending_mut.is_empty() {
                guard.input_requests = None;
                guard.status = McpTaskStatus::Working;
                guard.status_message = Some("Resumed with client input".to_owned());
                guard.last_updated_at = now_iso8601_utc();
                let _ = guard.status_tx.send(McpTaskStatus::Working);
                let detailed = guard.to_detailed_task(false);
                let redactor = Arc::clone(&guard.redactor);
                drop(guard);
                self.emit_status_event(task_id, principal_id, detailed, redactor);
            }
        }
        Ok(json!({ "resultType": "complete" }))
    }

    pub async fn cancel_task(
        &self,
        task_id: &str,
        principal_id: Option<&str>,
        backend: &Arc<dyn McpServiceBackend>,
    ) -> Result<Value, JsonRpcErrorObject> {
        let rec = match principal_id {
            Some(p) => self.lookup_authorized(task_id, p).await?,
            None => self
                .tasks
                .get(task_id)
                .map(|e| Arc::clone(e.value()))
                .ok_or_else(|| unknown_task_err(task_id))?,
        };
        let (session_id, cell_id, is_eval, token, detailed_opt, owner_principal, redactor) = {
            let mut guard = rec.write().await;
            if guard.is_expired() {
                drop(guard);
                self.cancel_and_remove_task(task_id).await;
                return Err(unknown_task_err(task_id));
            }
            let token = guard.cancel_token.clone();
            let sid = guard.session_id.clone();
            let cid = guard.cell_id;
            let is_eval = guard.is_eval_task;
            let owner = guard.principal_id.clone();
            let redactor = Arc::clone(&guard.redactor);
            let detailed = if !guard.status.is_terminal() {
                guard.status = McpTaskStatus::Cancelled;
                guard.status_message = Some("Cancelled by tasks/cancel".to_owned());
                guard.input_requests = None;
                guard.input_tx = None;
                guard.last_updated_at = now_iso8601_utc();
                let _ = guard.status_tx.send(McpTaskStatus::Cancelled);
                Some(guard.to_detailed_task(false))
            } else {
                None
            };
            (sid, cid, is_eval, token, detailed, owner, redactor)
        };

        // H1/W12: Cancel the task's CancellationToken (which directly cancels the exact
        // turn via `dispatch_rpc_cancellable`). Only invoke `backend.cancel_cell` directly
        // when this is an eval task AND its originating `cell_id` is explicitly known!
        if let Some(detailed) = detailed_opt {
            token.cancel();
            if is_eval && let (Some(sid), Some(cid)) = (session_id, cell_id) {
                let _ = backend.cancel_cell(sid, Some(cid)).await;
            }
            self.emit_status_event(task_id, &owner_principal, detailed, redactor);
        }
        Ok(json!({ "resultType": "complete" }))
    }

    /// Reconciled `tasks/result` helper using `watch::Receiver` (zero lost-wakeup race, `M7`),
    /// bounded by both `wait_ms` and remaining task TTL.
    pub async fn task_result(
        &self,
        task_id: &str,
        principal_id: &str,
        wait_ms: u64,
    ) -> Result<Value, JsonRpcErrorObject> {
        let rec = self.lookup_authorized(task_id, principal_id).await?;
        let wait_cap = Duration::from_millis(wait_ms.min(MAX_RESULT_WAIT_MS));
        let (mut status_rx, remaining) = {
            let guard = rec.read().await;
            if guard.is_expired() {
                drop(guard);
                self.cancel_and_remove_task(task_id).await;
                return Err(unknown_task_err(task_id));
            }
            if guard.status.is_terminal() {
                return extract_terminal_result(&guard);
            }
            (guard.status_tx.subscribe(), guard.remaining_ttl())
        };

        let effective_wait = wait_cap.min(remaining);
        if !effective_wait.is_zero() {
            let _ = tokio::time::timeout(effective_wait, async {
                let _ = status_rx.wait_for(|s| s.is_terminal()).await;
            })
            .await;
        }

        let guard = rec.read().await;
        if guard.is_expired() {
            drop(guard);
            self.cancel_and_remove_task(task_id).await;
            return Err(unknown_task_err(task_id));
        }
        if guard.status.is_terminal() {
            extract_terminal_result(&guard)
        } else {
            Ok(guard.to_detailed_task(true))
        }
    }

    /// Reconciled `tasks/list`: cursor-paginated caller-scoped task summaries.
    pub async fn list_tasks(
        &self,
        principal_id: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Value {
        self.reap_expired().await;
        let cap = limit.clamp(1, 256);
        let handles: Vec<Arc<RwLock<McpTaskRecord>>> =
            self.tasks.iter().map(|e| Arc::clone(e.value())).collect();
        let mut matched: Vec<(String, Value)> = Vec::new();
        for rec in handles {
            let guard = rec.read().await;
            if !guard.is_expired() && guard.principal_id == principal_id {
                matched.push((guard.task_id.clone(), guard.to_summary()));
            }
        }
        matched.sort_by(|a, b| a.0.cmp(&b.0));
        let start = match cursor {
            Some(c) => matched.partition_point(|(id, _)| id.as_str() <= c),
            None => 0,
        };
        let slice = &matched[start..];
        let take_n = slice.len().min(cap);
        let next_cursor = if slice.len() > take_n {
            slice
                .get(take_n.saturating_sub(1))
                .map(|(id, _)| id.clone())
        } else {
            None
        };
        let tasks: Vec<Value> = slice[..take_n].iter().map(|(_, v)| v.clone()).collect();
        json!({
            "resultType": "complete",
            "tasks": tasks,
            "nextCursor": next_cursor
        })
    }

    pub async fn set_input_required(
        &self,
        task_id: &str,
        status_message: impl Into<String>,
        input_requests: Map<String, Value>,
        input_tx: mpsc::Sender<Map<String, Value>>,
    ) -> Result<(), String> {
        let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) else {
            return Err("unknown task".to_owned());
        };
        let (owner, detailed, redactor) = {
            let mut guard = rec.write().await;
            if guard.status.is_terminal() || guard.is_expired() {
                return Err("task already terminal or expired".to_owned());
            }
            for k in input_requests.keys() {
                if !guard.issued_input_keys.insert(k.clone()) {
                    return Err(format!(
                        "duplicate inputRequests key '{k}' in task lifetime"
                    ));
                }
            }
            guard.status = McpTaskStatus::InputRequired;
            guard.status_message = Some(status_message.into());
            guard.input_requests = Some(input_requests);
            guard.input_tx = Some(input_tx);
            guard.last_updated_at = now_iso8601_utc();
            let _ = guard.status_tx.send(McpTaskStatus::InputRequired);
            (
                guard.principal_id.clone(),
                guard.to_detailed_task(false),
                Arc::clone(&guard.redactor),
            )
        };
        self.emit_status_event(task_id, &owner, detailed, redactor);
        Ok(())
    }

    pub async fn complete_task(&self, task_id: &str, redacted_result: Value) {
        let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) else {
            return;
        };
        let event = {
            let mut guard = rec.write().await;
            if guard.status.is_terminal() {
                return;
            }
            guard.status = McpTaskStatus::Completed;
            guard.status_message = Some("Completed".to_owned());
            guard.result = Some(redacted_result);
            guard.input_requests = None;
            guard.input_tx = None;
            guard.last_updated_at = now_iso8601_utc();
            let _ = guard.status_tx.send(McpTaskStatus::Completed);
            (
                guard.principal_id.clone(),
                guard.to_detailed_task(false),
                Arc::clone(&guard.redactor),
            )
        };
        self.emit_status_event(task_id, &event.0, event.1, event.2);
    }

    pub async fn fail_task(&self, task_id: &str, redacted_error: JsonRpcErrorObject) {
        let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) else {
            return;
        };
        let event = {
            let mut guard = rec.write().await;
            if guard.status.is_terminal() {
                return;
            }
            guard.status = McpTaskStatus::Failed;
            guard.status_message = Some(redacted_error.message.clone());
            guard.error = Some(redacted_error);
            guard.input_requests = None;
            guard.input_tx = None;
            guard.last_updated_at = now_iso8601_utc();
            let _ = guard.status_tx.send(McpTaskStatus::Failed);
            (
                guard.principal_id.clone(),
                guard.to_detailed_task(false),
                Arc::clone(&guard.redactor),
            )
        };
        self.emit_status_event(task_id, &event.0, event.1, event.2);
    }

    pub fn subscribe_notifications(&self) -> broadcast::Receiver<TaskNotification> {
        self.notif_tx.subscribe()
    }

    /// Seal an opaque, principal- & tool-bound, single-use MRTR `requestState` token (`H2`).
    pub fn seal_request_state(
        &self,
        principal_id: &str,
        tool_name: &str,
        payload: &Value,
    ) -> Result<String, String> {
        let exp = unix_secs_now().saturating_add(MRTR_STATE_TTL_SECS);
        let nonce_bytes = generate_os_random_16_bytes()?;
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let wrapper = json!({
            "exp": exp,
            "pr": principal_id,
            "tl": tool_name,
            "n": nonce,
            "p": payload
        });
        let raw = serde_json::to_vec(&wrapper).map_err(|e| format!("encode mrtr state: {e}"))?;
        let sig = hmac_sha256(&self.mrtr_hmac_key, &raw);
        let mut combined = Vec::with_capacity(32 + raw.len());
        combined.extend_from_slice(&sig);
        combined.extend_from_slice(&raw);
        Ok(URL_SAFE_NO_PAD.encode(combined))
    }

    /// Verify and atomically consume a single-use MRTR `requestState` token (`H2`),
    /// enforcing HMAC-SHA256 authenticity, expiry, originating principal, and originating tool.
    pub fn open_request_state(
        &self,
        token: &str,
        expected_principal: &str,
        expected_tool: &str,
    ) -> Result<Value, String> {
        let bytes = URL_SAFE_NO_PAD
            .decode(token.as_bytes())
            .map_err(|_| "invalid requestState encoding".to_owned())?;
        if bytes.len() <= 32 {
            return Err("truncated requestState".to_owned());
        }
        let (sig, raw) = bytes.split_at(32);
        let expected = hmac_sha256(&self.mrtr_hmac_key, raw);
        if !constant_time_eq_32(sig, &expected) {
            return Err("invalid requestState signature".to_owned());
        }
        let wrapper: Value =
            serde_json::from_slice(raw).map_err(|_| "corrupt requestState payload".to_owned())?;
        let now = unix_secs_now();
        let exp = wrapper
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing requestState exp".to_owned())?;
        if now > exp {
            return Err("requestState expired".to_owned());
        }
        if wrapper.get("pr").and_then(Value::as_str) != Some(expected_principal) {
            return Err("requestState principal mismatch".to_owned());
        }
        if wrapper.get("tl").and_then(Value::as_str) != Some(expected_tool) {
            return Err("requestState tool mismatch".to_owned());
        }
        let nonce = wrapper
            .get("n")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing requestState nonce".to_owned())?;

        // Prune expired tracked nonces before single-use replay check.
        if self.used_mrtr_nonces.len() >= MAX_TRACKED_MRTR_NONCES {
            self.used_mrtr_nonces.retain(|_, v_exp| *v_exp >= now);
        }
        if self
            .used_mrtr_nonces
            .insert(nonce.to_owned(), exp)
            .is_some()
        {
            return Err("requestState already consumed (replay rejected)".to_owned());
        }
        wrapper
            .get("p")
            .cloned()
            .ok_or_else(|| "missing requestState payload".to_owned())
    }

    pub fn build_input_required_result(
        &self,
        principal_id: &str,
        tool_name: &str,
        input_requests: Map<String, Value>,
        state_payload: &Value,
    ) -> Result<Value, String> {
        let sealed = self.seal_request_state(principal_id, tool_name, state_payload)?;
        Ok(json!({
            "resultType": "input_required",
            "inputRequests": input_requests,
            "requestState": sealed
        }))
    }

    async fn lookup_authorized(
        &self,
        task_id: &str,
        principal_id: &str,
    ) -> Result<Arc<RwLock<McpTaskRecord>>, JsonRpcErrorObject> {
        let Some(rec) = self.tasks.get(task_id).map(|e| Arc::clone(e.value())) else {
            return Err(unknown_task_err(task_id));
        };
        let guard = rec.read().await;
        if guard.principal_id != principal_id {
            return Err(unknown_task_err(task_id));
        }
        drop(guard);
        Ok(rec)
    }

    fn emit_status_event(
        &self,
        task_id: &str,
        principal_id: &str,
        detailed_json: Value,
        redactor: Arc<Redactor>,
    ) {
        let _ = self.notif_tx.send(TaskNotification {
            task_id: task_id.to_owned(),
            principal_id: principal_id.to_owned(),
            payload: detailed_json.clone(),
        });
        if let Some(sink) = self.current_sink() {
            sink.on_status_change(task_id, principal_id, detailed_json, redactor);
        }
    }
}

fn mint_task_id() -> Result<String, String> {
    let uuid = Uuid::now_v7();
    let rand_bytes = generate_os_random_16_bytes()?;
    let mut hex = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("tsk_{}_{hex}", uuid.simple()))
}

fn unknown_task_err(task_id: &str) -> JsonRpcErrorObject {
    JsonRpcErrorObject {
        code: ERR_INVALID_PARAMS,
        message: format!("Invalid params: unknown or expired task '{task_id}'"),
        data: Some(json!({ "taskId": task_id })),
    }
}

fn extract_terminal_result(guard: &McpTaskRecord) -> Result<Value, JsonRpcErrorObject> {
    match guard.status {
        McpTaskStatus::Completed => Ok(guard
            .result
            .clone()
            .unwrap_or_else(|| json!({ "resultType": "complete" }))),
        McpTaskStatus::Failed => Err(guard.error.clone().unwrap_or(JsonRpcErrorObject {
            code: ERR_INTERNAL_ERROR,
            message: "task failed".to_owned(),
            data: None,
        })),
        McpTaskStatus::Cancelled => Err(JsonRpcErrorObject {
            code: ERR_INVALID_PARAMS,
            message: "task was cancelled".to_owned(),
            data: Some(json!({ "taskId": guard.task_id, "status": "cancelled" })),
        }),
        McpTaskStatus::Working | McpTaskStatus::InputRequired => Ok(guard.to_detailed_task(true)),
    }
}

fn generate_os_random_32_bytes() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut buf = Zeroizing::new([0u8; 32]);
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("OS CSPRNG (/dev/urandom) open failed: {e}"))?;
    f.read_exact(buf.as_mut())
        .map_err(|e| format!("OS CSPRNG (/dev/urandom) read failed: {e}"))?;
    Ok(buf)
}

fn generate_os_random_16_bytes() -> Result<[u8; 16], String> {
    let mut buf = [0u8; 16];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("OS CSPRNG (/dev/urandom) open failed: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("OS CSPRNG (/dev/urandom) read failed: {e}"))?;
    Ok(buf)
}

fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn constant_time_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Minimal zero-dependency RFC 3339 UTC formatter (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_iso8601_utc() -> String {
    let secs = unix_secs_now();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
