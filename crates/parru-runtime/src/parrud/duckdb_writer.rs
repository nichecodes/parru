//! Single dedicated async DuckDB audit writer actor (`#![forbid(unsafe_code)]`).
//!
//! Guarantees:
//! - Exactly ONE dedicated OS thread (`parrud-audit`) owns the daemon's
//!   `duckdb::Connection` (`<runtime_dir>/parrud_audit.duckdb` `0600` or
//!   `:memory:` for tests) — ZERO DuckDB write-lock contention across concurrent
//!   sessions and strict isolation from per-session PatchFS DuckDB files.
//! - Type-enforced mandatory [`RedactionStream`] scrubbing (`write_chunk` +
//!   `end_region`) BEFORE serialization/truncation (`ScrubbedEvent::from_raw`)
//!   AND defense-in-depth re-scrubbing immediately before SQL parameter binding.
//! - Bounded `mpsc` queue (`DEFAULT_AUDIT_QUEUE_CAPACITY = 4096`) with separate
//!   barrier channel so `flush()` / `shutdown()` are NEVER starved by a burst of
//!   records; 128-row batched transactions + `CHECKPOINT` on flush & shutdown.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use duckdb::{Connection, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::parrud_pqc::secrets_overlay::SessionRedactor;
use crate::secrets::{RedactionStream, Redactor};

/// Frozen ACL2-mirrored constant (`gate2c_rust_seam_contract.md` §2).
pub const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 4096;
pub const DEFAULT_AUDIT_BATCH_SIZE: usize = 128;
pub const MAX_AUDIT_PAYLOAD_BYTES: usize = 64 * 1024;

const AUDIT_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS parrud_audit_events (
    event_id       VARCHAR PRIMARY KEY,
    daemon_run_id  VARCHAR NOT NULL,
    occurred_ms    BIGINT NOT NULL,
    session_id     VARCHAR,
    task_id        VARCHAR,
    task_seq       UBIGINT,
    cell_id        UBIGINT,
    kind           VARCHAR NOT NULL,
    outcome        VARCHAR NOT NULL,
    generation     UBIGINT,
    payload_json   VARCHAR NOT NULL,
    redactions     UBIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS parrud_audit_session_idx
    ON parrud_audit_events (session_id, occurred_ms);
"#;

const INSERT_AUDIT_SQL: &str = r#"
INSERT OR IGNORE INTO parrud_audit_events (
    event_id,
    daemon_run_id,
    occurred_ms,
    session_id,
    task_id,
    task_seq,
    cell_id,
    kind,
    outcome,
    generation,
    payload_json,
    redactions
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    DaemonStart,
    DaemonShutdown,
    SessionCreate,
    SessionClose,
    SessionEvict,
    EvalStart,
    EvalComplete,
    EvalCancel,
    HttpEgress,
    PatchfsOp,
    McpCall,
}

impl AuditEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DaemonStart => "daemon_start",
            Self::DaemonShutdown => "daemon_shutdown",
            Self::SessionCreate => "session_create",
            Self::SessionClose => "session_close",
            Self::SessionEvict => "session_evict",
            Self::EvalStart => "eval_start",
            Self::EvalComplete => "eval_complete",
            Self::EvalCancel => "eval_cancel",
            Self::HttpEgress => "http_egress",
            Self::PatchfsOp => "patchfs_op",
            Self::McpCall => "mcp_call",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Ok,
    Error,
    Cancelled,
    Denied,
    Timeout,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditEventContext {
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub task_seq: Option<u64>,
    pub cell_id: Option<u64>,
    pub generation: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditError {
    Overloaded { capacity: usize },
    Closed,
    Database(String),
    Io(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overloaded { capacity } => {
                write!(f, "audit writer queue overloaded (capacity={capacity})")
            }
            Self::Closed => write!(f, "audit writer is closed"),
            Self::Database(msg) => write!(f, "audit duckdb error: {msg}"),
            Self::Io(msg) => write!(f, "audit writer I/O error: {msg}"),
        }
    }
}

impl std::error::Error for AuditError {}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditBarrierStats {
    pub committed_total: u64,
    pub batches_total: u64,
    pub redactions_total: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditMetricsSnapshot {
    pub queued: usize,
    pub capacity: usize,
    pub high_water: usize,
    pub committed: u64,
    pub batches: u64,
    pub redactions: u64,
    pub rejected: u64,
    pub failures: u64,
    pub healthy: bool,
}

fn unix_timestamp_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn scrub_bytes_with_redactor(input: &[u8], redactor: Arc<Redactor>) -> (String, u64) {
    let (text, redactions) = if redactor.is_empty() {
        (String::from_utf8_lossy(input).into_owned(), 0)
    } else {
        let mut stream = RedactionStream::new(redactor);
        let mut out = Vec::with_capacity(input.len());
        stream.write_chunk(input, &mut out);
        stream.end_region(&mut out);
        let redactions = u64::try_from(stream.redactions()).unwrap_or(u64::MAX);
        (String::from_utf8_lossy(&out).into_owned(), redactions)
    };
    if text.len() > MAX_AUDIT_PAYLOAD_BYTES {
        // P2-11: emit strictly valid JSON when a scrubbed payload exceeds 64 KiB.
        let bounded = serde_json::json!({
            "truncated": true,
            "original_bytes": text.len(),
        })
        .to_string();
        return (bounded, redactions);
    }
    (text, redactions)
}

fn scrub_opt_ident(value: Option<String>, redactor: Arc<Redactor>) -> (Option<String>, u64) {
    match value {
        Some(raw) if redactor.is_empty() => (Some(raw), 0),
        Some(raw) => {
            let mut stream = RedactionStream::new(redactor);
            let mut out = Vec::with_capacity(raw.len());
            stream.write_chunk(raw.as_bytes(), &mut out);
            stream.end_region(&mut out);
            let count = u64::try_from(stream.redactions()).unwrap_or(u64::MAX);
            (Some(String::from_utf8_lossy(&out).into_owned()), count)
        }
        None => (None, 0),
    }
}

/// Type-enforced redacted audit event. All fields are private so raw unredacted
/// strings cannot bypass [`ScrubbedEvent::from_raw`].
#[derive(Clone, Debug)]
pub struct ScrubbedEvent {
    event_id: String,
    occurred_ms: i64,
    session_id: Option<String>,
    task_id: Option<String>,
    task_seq: Option<u64>,
    cell_id: Option<u64>,
    kind: AuditEventKind,
    outcome: AuditOutcome,
    generation: Option<u64>,
    payload_json: String,
    redactions: u64,
}

impl ScrubbedEvent {
    /// Scrub raw JSON payload AND optional context identifiers (`session_id`,
    /// `task_id`) through [`RedactionStream`] (`write_chunk` + `end_region`)
    /// BEFORE capping length at [`MAX_AUDIT_PAYLOAD_BYTES`] (`H10`, `P2-11`).
    pub fn from_raw(
        kind: AuditEventKind,
        outcome: AuditOutcome,
        ctx: AuditEventContext,
        raw_payload: &serde_json::Value,
        redactor: &SessionRedactor,
    ) -> Self {
        let inner = redactor.inner();
        let serialized = serde_json::to_vec(raw_payload).unwrap_or_else(|_| b"{}".to_vec());
        let (payload_json, payload_red) =
            scrub_bytes_with_redactor(&serialized, Arc::clone(&inner));
        let (session_id, sid_red) = scrub_opt_ident(ctx.session_id, Arc::clone(&inner));
        let (task_id, tid_red) = scrub_opt_ident(ctx.task_id, inner);
        let redactions = payload_red.saturating_add(sid_red).saturating_add(tid_red);
        Self {
            event_id: uuid::Uuid::now_v7().to_string(),
            occurred_ms: unix_timestamp_ms(),
            session_id,
            task_id,
            task_seq: ctx.task_seq,
            cell_id: ctx.cell_id,
            kind,
            outcome,
            generation: ctx.generation,
            payload_json,
            redactions,
        }
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn redactions(&self) -> u64 {
        self.redactions
    }

    pub fn payload_json(&self) -> &str {
        &self.payload_json
    }
}

struct AuditMetrics {
    capacity: usize,
    queued: AtomicUsize,
    high_water: AtomicUsize,
    committed: AtomicU64,
    batches: AtomicU64,
    redactions: AtomicU64,
    rejected: AtomicU64,
    failures: AtomicU64,
    healthy: AtomicBool,
}

impl AuditMetrics {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            queued: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            committed: AtomicU64::new(0),
            batches: AtomicU64::new(0),
            redactions: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        }
    }

    fn note_enqueue(&self) {
        let now = self.queued.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let mut prev = self.high_water.load(Ordering::Acquire);
        while now > prev {
            match self.high_water.compare_exchange_weak(
                prev,
                now,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(cur) => prev = cur,
            }
        }
    }

    fn note_dequeue(&self, count: usize) {
        let _ = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(count))
            });
    }

    fn snapshot(&self) -> AuditMetricsSnapshot {
        AuditMetricsSnapshot {
            queued: self.queued.load(Ordering::Acquire),
            capacity: self.capacity,
            high_water: self.high_water.load(Ordering::Acquire),
            committed: self.committed.load(Ordering::Acquire),
            batches: self.batches.load(Ordering::Acquire),
            redactions: self.redactions.load(Ordering::Acquire),
            rejected: self.rejected.load(Ordering::Acquire),
            failures: self.failures.load(Ordering::Acquire),
            healthy: self.healthy.load(Ordering::Acquire),
        }
    }

    fn barrier_stats(&self) -> AuditBarrierStats {
        AuditBarrierStats {
            committed_total: self.committed.load(Ordering::Acquire),
            batches_total: self.batches.load(Ordering::Acquire),
            redactions_total: self.redactions.load(Ordering::Acquire),
        }
    }
}

struct QueuedRecord {
    event: ScrubbedEvent,
    redactor: Arc<Redactor>,
}

enum BarrierCommand {
    Flush(oneshot::Sender<Result<AuditBarrierStats, AuditError>>),
    Shutdown(oneshot::Sender<Result<AuditBarrierStats, AuditError>>),
}

enum WriterMessage {
    Record(QueuedRecord),
    #[allow(dead_code)]
    Barrier(BarrierCommand),
}

/// Async handle to the single dedicated DuckDB audit writer actor.
#[derive(Clone)]
pub struct AuditWriterHandle {
    record_tx: mpsc::Sender<WriterMessage>,
    barrier_tx: mpsc::UnboundedSender<BarrierCommand>,
    metrics: Arc<AuditMetrics>,
    accepting: Arc<AtomicBool>,
}

impl AuditWriterHandle {
    /// Non-blocking bounded enqueue of a pre-scrubbed audit record.
    pub fn try_record(
        &self,
        event: ScrubbedEvent,
        redactor: Arc<Redactor>,
    ) -> Result<(), AuditError> {
        if !self.accepting.load(Ordering::Acquire) {
            self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Closed);
        }
        if !self.metrics.healthy.load(Ordering::Acquire) {
            self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Database("audit writer is unhealthy".to_owned()));
        }
        // P2-12: reserve slot & record enqueue BEFORE publishing so writer
        // dequeue can never observe the record before `queued` is incremented.
        match self.record_tx.try_reserve() {
            Ok(permit) => {
                self.metrics.note_enqueue();
                permit.send(WriterMessage::Record(QueuedRecord { event, redactor }));
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
                Err(AuditError::Overloaded {
                    capacity: self.metrics.capacity,
                })
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
                Err(AuditError::Closed)
            }
        }
    }

    /// Commit all queued records present at barrier arrival and execute DuckDB
    /// `CHECKPOINT`. Never starved even if the bounded record queue is full.
    pub async fn flush(&self) -> Result<AuditBarrierStats, AuditError> {
        let (tx, rx) = oneshot::channel();
        // Push into barrier channel AND try waking the record receiver if idle.
        self.barrier_tx
            .send(BarrierCommand::Flush(tx))
            .map_err(|_| AuditError::Closed)?;
        let _ = self
            .record_tx
            .try_send(WriterMessage::Barrier(BarrierCommand::Flush(
                oneshot::channel().0,
            )));
        rx.await.map_err(|_| AuditError::Closed)?
    }

    /// Stop accepting new records, close the queue, drain 100% of accepted
    /// events, insert a final `daemon_shutdown` event, execute `CHECKPOINT`,
    /// and close DuckDB cleanly.
    pub async fn shutdown(&self) -> Result<AuditBarrierStats, AuditError> {
        self.accepting.store(false, Ordering::Release);
        let (tx, rx) = oneshot::channel();
        self.barrier_tx
            .send(BarrierCommand::Shutdown(tx))
            .map_err(|_| AuditError::Closed)?;
        let _ = self
            .record_tx
            .try_send(WriterMessage::Barrier(BarrierCommand::Shutdown(
                oneshot::channel().0,
            )));
        rx.await.map_err(|_| AuditError::Closed)?
    }

    pub fn metrics_snapshot(&self) -> AuditMetricsSnapshot {
        self.metrics.snapshot()
    }
}

pub struct DuckDbAuditWriter;

impl DuckDbAuditWriter {
    pub fn spawn(
        db_path: Option<PathBuf>,
        daemon_run_id: String,
        queue_capacity: usize,
    ) -> Result<(AuditWriterHandle, JoinHandle<()>), AuditError> {
        let cap = queue_capacity.max(1);
        let (record_tx, record_rx) = mpsc::channel::<WriterMessage>(cap);
        let (barrier_tx, barrier_rx) = mpsc::unbounded_channel::<BarrierCommand>();
        let metrics = Arc::new(AuditMetrics::new(cap));
        let accepting = Arc::new(AtomicBool::new(true));

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), AuditError>>(1);
        let metrics_bg = Arc::clone(&metrics);
        let accepting_bg = Arc::clone(&accepting);

        let handle = thread::Builder::new()
            .name("parrud-audit".to_owned())
            .spawn(move || {
                let conn = match open_audit_connection(db_path.as_deref()) {
                    Ok(c) => c,
                    Err(err) => {
                        metrics_bg.healthy.store(false, Ordering::Release);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                run_writer_loop(
                    conn,
                    daemon_run_id,
                    record_rx,
                    barrier_rx,
                    metrics_bg,
                    accepting_bg,
                );
            })
            .map_err(|e| AuditError::Io(format!("spawn parrud-audit thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok((
                AuditWriterHandle {
                    record_tx,
                    barrier_tx,
                    metrics,
                    accepting,
                },
                handle,
            )),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                Err(AuditError::Io(
                    "parrud-audit thread exited before startup ack".to_owned(),
                ))
            }
        }
    }
}

#[cfg(unix)]
fn reject_symlink_or_nonregular(path: &std::path::Path) -> Result<(), AuditError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AuditError::Io(format!(
                "refusing symlinked audit file {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(AuditError::Io(format!(
                "audit path is not a regular file: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn enforce_0600_fd(path: &std::path::Path) -> Result<(), AuditError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| AuditError::Io(format!("open {} for chmod: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| AuditError::Io(format!("fstat {}: {e}", path.display())))?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_file() || meta.uid() != euid {
        return Err(AuditError::Io(format!(
            "audit file {} failed owner/regular-file verification",
            path.display()
        )));
    }
    if (meta.permissions().mode() & 0o777) != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| AuditError::Io(format!("fchmod 0600 {}: {e}", path.display())))?;
    }
    Ok(())
}

fn open_audit_connection(db_path: Option<&std::path::Path>) -> Result<Connection, AuditError> {
    let conn = match db_path {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
                    match std::fs::symlink_metadata(parent) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(AuditError::Io(format!(
                                    "audit parent {} must be a real directory",
                                    parent.display()
                                )));
                            }
                            let euid = rustix::process::geteuid().as_raw();
                            if meta.uid() != euid {
                                return Err(AuditError::Io(format!(
                                    "audit parent {} owned by uid {} (expected {euid})",
                                    parent.display(),
                                    meta.uid()
                                )));
                            }
                            if (meta.permissions().mode() & 0o077) != 0 {
                                return Err(AuditError::Io(format!(
                                    "audit parent {} has group/other permissions ({:04o})",
                                    parent.display(),
                                    meta.permissions().mode() & 0o777
                                )));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            let mut builder = std::fs::DirBuilder::new();
                            builder.recursive(true).mode(0o700);
                            if let Err(err) = builder.create(parent)
                                && err.kind() != std::io::ErrorKind::AlreadyExists
                            {
                                return Err(AuditError::Io(format!("create audit parent: {err}")));
                            }
                        }
                        Err(e) => {
                            return Err(AuditError::Io(format!(
                                "lstat audit parent {}: {e}",
                                parent.display()
                            )));
                        }
                    }
                }
                #[cfg(not(unix))]
                if !parent.exists() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| AuditError::Io(format!("create audit parent: {e}")))?;
                }
            }
            let wal_path = PathBuf::from(format!("{}.wal", path.display()));
            #[cfg(unix)]
            {
                reject_symlink_or_nonregular(path)?;
                reject_symlink_or_nonregular(&wal_path)?;
            }
            let c = Connection::open(path)
                .map_err(|e| AuditError::Database(format!("open {}: {e}", path.display())))?;
            #[cfg(unix)]
            {
                enforce_0600_fd(path)?;
                enforce_0600_fd(&wal_path)?;
            }
            c
        }
        None => Connection::open_in_memory()
            .map_err(|e| AuditError::Database(format!("open in-memory duckdb: {e}")))?,
    };
    conn.execute_batch(AUDIT_SCHEMA_SQL)
        .map_err(|e| AuditError::Database(format!("init audit schema: {e}")))?;
    Ok(conn)
}

fn commit_batch(
    conn: &Connection,
    daemon_run_id: &str,
    batch: &mut Vec<QueuedRecord>,
    metrics: &AuditMetrics,
) -> Result<(), AuditError> {
    if batch.is_empty() {
        return Ok(());
    }
    let count = batch.len();
    let res = (|| -> Result<u64, AuditError> {
        conn.execute_batch("BEGIN TRANSACTION")
            .map_err(|e| AuditError::Database(format!("BEGIN TRANSACTION: {e}")))?;
        let mut batch_redactions = 0u64;
        if batch.len() >= 16 {
            let mut app = conn
                .appender("parrud_audit_events")
                .map_err(|e| AuditError::Database(format!("open audit appender: {e}")))?;
            for rec in batch.iter() {
                let (scrubbed_payload, extra_payload_red) = scrub_bytes_with_redactor(
                    rec.event.payload_json.as_bytes(),
                    Arc::clone(&rec.redactor),
                );
                let (scrubbed_sid, extra_sid_red) =
                    scrub_opt_ident(rec.event.session_id.clone(), Arc::clone(&rec.redactor));
                let (scrubbed_tid, extra_tid_red) =
                    scrub_opt_ident(rec.event.task_id.clone(), Arc::clone(&rec.redactor));
                let total_redactions = rec
                    .event
                    .redactions
                    .saturating_add(extra_payload_red)
                    .saturating_add(extra_sid_red)
                    .saturating_add(extra_tid_red);
                batch_redactions = batch_redactions.saturating_add(total_redactions);
                app.append_row(params![
                    rec.event.event_id,
                    daemon_run_id,
                    rec.event.occurred_ms,
                    scrubbed_sid,
                    scrubbed_tid,
                    rec.event.task_seq,
                    rec.event.cell_id,
                    rec.event.kind.as_str(),
                    rec.event.outcome.as_str(),
                    rec.event.generation,
                    scrubbed_payload,
                    total_redactions,
                ])
                .map_err(|e| AuditError::Database(format!("append audit row: {e}")))?;
            }
            app.flush()
                .map_err(|e| AuditError::Database(format!("flush audit appender: {e}")))?;
            drop(app);
        } else {
            let mut stmt = conn
                .prepare_cached(INSERT_AUDIT_SQL)
                .map_err(|e| AuditError::Database(format!("prepare insert: {e}")))?;
            for rec in batch.iter() {
                // Defense-in-depth re-scrub of payload AND context identifiers before SQL bind (`H10`).
                let (scrubbed_payload, extra_payload_red) = scrub_bytes_with_redactor(
                    rec.event.payload_json.as_bytes(),
                    Arc::clone(&rec.redactor),
                );
                let (scrubbed_sid, extra_sid_red) =
                    scrub_opt_ident(rec.event.session_id.clone(), Arc::clone(&rec.redactor));
                let (scrubbed_tid, extra_tid_red) =
                    scrub_opt_ident(rec.event.task_id.clone(), Arc::clone(&rec.redactor));
                let total_redactions = rec
                    .event
                    .redactions
                    .saturating_add(extra_payload_red)
                    .saturating_add(extra_sid_red)
                    .saturating_add(extra_tid_red);
                batch_redactions = batch_redactions.saturating_add(total_redactions);
                stmt.execute(params![
                    rec.event.event_id,
                    daemon_run_id,
                    rec.event.occurred_ms,
                    scrubbed_sid,
                    scrubbed_tid,
                    rec.event.task_seq,
                    rec.event.cell_id,
                    rec.event.kind.as_str(),
                    rec.event.outcome.as_str(),
                    rec.event.generation,
                    scrubbed_payload,
                    total_redactions,
                ])
                .map_err(|e| AuditError::Database(format!("insert audit row: {e}")))?;
            }
            drop(stmt);
        }
        conn.execute_batch("COMMIT")
            .map_err(|e| AuditError::Database(format!("COMMIT: {e}")))?;
        Ok(batch_redactions)
    })();

    batch.clear();
    metrics.note_dequeue(count);
    match res {
        Ok(batch_redactions) => {
            metrics
                .committed
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::AcqRel);
            metrics.batches.fetch_add(1, Ordering::AcqRel);
            metrics
                .redactions
                .fetch_add(batch_redactions, Ordering::AcqRel);
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            metrics.failures.fetch_add(1, Ordering::AcqRel);
            metrics.healthy.store(false, Ordering::Release);
            Err(err)
        }
    }
}

fn drain_bounded_records(
    record_rx: &mut mpsc::Receiver<WriterMessage>,
    max_records: usize,
    conn: &Connection,
    daemon_run_id: &str,
    batch: &mut Vec<QueuedRecord>,
    metrics: &AuditMetrics,
) -> Result<(), AuditError> {
    let mut remaining = max_records;
    loop {
        while batch.len() < DEFAULT_AUDIT_BATCH_SIZE && remaining > 0 {
            match record_rx.try_recv() {
                Ok(WriterMessage::Record(rec)) => {
                    batch.push(rec);
                    remaining -= 1;
                }
                Ok(WriterMessage::Barrier(_)) => {
                    remaining = remaining.saturating_sub(1);
                }
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                    remaining = 0;
                    break;
                }
            }
        }
        if batch.is_empty() {
            break;
        }
        commit_batch(conn, daemon_run_id, batch, metrics)?;
    }
    Ok(())
}

fn drain_closed_receiver(
    record_rx: &mut mpsc::Receiver<WriterMessage>,
    conn: &Connection,
    daemon_run_id: &str,
    batch: &mut Vec<QueuedRecord>,
    metrics: &AuditMetrics,
) -> Result<(), AuditError> {
    let mut first_err: Option<AuditError> = None;
    loop {
        while batch.len() < DEFAULT_AUDIT_BATCH_SIZE {
            match record_rx.blocking_recv() {
                Some(WriterMessage::Record(rec)) => batch.push(rec),
                Some(WriterMessage::Barrier(_)) => continue,
                None => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        if let Err(err) = commit_batch(conn, daemon_run_id, batch, metrics)
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn run_writer_loop(
    conn: Connection,
    daemon_run_id: String,
    mut record_rx: mpsc::Receiver<WriterMessage>,
    mut barrier_rx: mpsc::UnboundedReceiver<BarrierCommand>,
    metrics: Arc<AuditMetrics>,
    accepting: Arc<AtomicBool>,
) {
    let mut batch: Vec<QueuedRecord> = Vec::with_capacity(DEFAULT_AUDIT_BATCH_SIZE);
    let mut latched_error: Option<AuditError> = None;

    let process_barriers = |conn: &Connection,
                            record_rx: &mut mpsc::Receiver<WriterMessage>,
                            barrier_rx: &mut mpsc::UnboundedReceiver<BarrierCommand>,
                            batch: &mut Vec<QueuedRecord>,
                            latched_error: &mut Option<AuditError>|
     -> bool {
        while let Ok(cmd) = barrier_rx.try_recv() {
            match cmd {
                BarrierCommand::Flush(reply) => {
                    // P2-10: bound drain to queued snapshot so sustained bursts cannot starve flush.
                    let snapshot_len = record_rx.len();
                    let flush_res = drain_bounded_records(
                        record_rx,
                        snapshot_len,
                        conn,
                        &daemon_run_id,
                        batch,
                        &metrics,
                    )
                    .and_then(|()| {
                        conn.execute_batch("CHECKPOINT")
                            .map_err(|e| AuditError::Database(format!("CHECKPOINT: {e}")))
                    });
                    if let Err(err) = flush_res
                        && latched_error.is_none()
                    {
                        *latched_error = Some(err);
                    }
                    let res = match latched_error.clone() {
                        Some(err) => Err(err),
                        None => Ok(metrics.barrier_stats()),
                    };
                    let _ = reply.send(res);
                }
                BarrierCommand::Shutdown(reply) => {
                    // H8: close receiver before draining so any in-flight permit send is consumed.
                    accepting.store(false, Ordering::Release);
                    record_rx.close();
                    if let Err(err) =
                        drain_closed_receiver(record_rx, conn, &daemon_run_id, batch, &metrics)
                        && latched_error.is_none()
                    {
                        *latched_error = Some(err);
                    }
                    let empty_redactor = SessionRedactor::empty();
                    let final_event = ScrubbedEvent::from_raw(
                        AuditEventKind::DaemonShutdown,
                        AuditOutcome::Ok,
                        AuditEventContext::default(),
                        &serde_json::json!({"reason": "graceful_shutdown"}),
                        &empty_redactor,
                    );
                    batch.push(QueuedRecord {
                        event: final_event,
                        redactor: empty_redactor.inner(),
                    });
                    metrics.note_enqueue();
                    let final_res =
                        commit_batch(conn, &daemon_run_id, batch, &metrics).and_then(|()| {
                            conn.execute_batch("CHECKPOINT")
                                .map_err(|e| AuditError::Database(format!("CHECKPOINT: {e}")))
                        });
                    if let Err(err) = final_res
                        && latched_error.is_none()
                    {
                        *latched_error = Some(err);
                    }
                    let res = match latched_error.clone() {
                        Some(err) => Err(err),
                        None => Ok(metrics.barrier_stats()),
                    };
                    let _ = reply.send(res);
                    return true;
                }
            }
        }
        false
    };

    loop {
        if process_barriers(
            &conn,
            &mut record_rx,
            &mut barrier_rx,
            &mut batch,
            &mut latched_error,
        ) {
            break;
        }
        match record_rx.blocking_recv() {
            Some(WriterMessage::Record(rec)) => {
                batch.push(rec);
                while batch.len() < DEFAULT_AUDIT_BATCH_SIZE {
                    match record_rx.try_recv() {
                        Ok(WriterMessage::Record(r)) => batch.push(r),
                        Ok(WriterMessage::Barrier(_)) => break,
                        Err(_) => break,
                    }
                }
                if let Err(err) = commit_batch(&conn, &daemon_run_id, &mut batch, &metrics)
                    && latched_error.is_none()
                {
                    latched_error = Some(err);
                }
            }
            Some(WriterMessage::Barrier(_)) => {
                if process_barriers(
                    &conn,
                    &mut record_rx,
                    &mut barrier_rx,
                    &mut batch,
                    &mut latched_error,
                ) {
                    break;
                }
            }
            None => {
                let _ = drain_closed_receiver(
                    &mut record_rx,
                    &conn,
                    &daemon_run_id,
                    &mut batch,
                    &metrics,
                );
                let _ = conn.execute_batch("CHECKPOINT");
                break;
            }
        }
    }
    drop(conn);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::{SecretPolicy, SecretPolicyEntry, SecretValue, SecretVault};
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn concurrent_burst_64x1000_zero_loss_zero_lock_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("rt/parrud_audit.duckdb");
        let (handle, thread) =
            DuckDbAuditWriter::spawn(Some(db_path.clone()), "run-burst-test".to_owned(), 8192)
                .expect("spawn audit writer");
        let redactor = SessionRedactor::empty();

        let mut tasks = Vec::new();
        for producer in 0..64u64 {
            let h = handle.clone();
            let r = redactor.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                for seq in 0..1000u64 {
                    let ev = ScrubbedEvent::from_raw(
                        AuditEventKind::EvalComplete,
                        AuditOutcome::Ok,
                        AuditEventContext {
                            session_id: Some(format!("s-{producer}")),
                            task_id: Some(format!("t-{producer}-{seq}")),
                            task_seq: Some(seq),
                            cell_id: Some(seq + 1),
                            generation: Some(1),
                        },
                        &serde_json::json!({"producer": producer, "seq": seq}),
                        &r,
                    );
                    loop {
                        match h.try_record(ev.clone(), r.inner()) {
                            Ok(()) => break,
                            Err(AuditError::Overloaded { .. }) => {
                                std::thread::sleep(std::time::Duration::from_millis(1));
                            }
                            Err(e) => panic!("unexpected audit error: {e}"),
                        }
                    }
                }
            }));
        }
        for t in tasks {
            t.await.expect("producer join");
        }

        let flush_stats = handle.flush().await.expect("flush");
        assert_eq!(flush_stats.committed_total, 64_000);
        let shutdown_stats = handle.shutdown().await.expect("shutdown");
        assert_eq!(shutdown_stats.committed_total, 64_001); // +1 daemon_shutdown row
        thread.join().expect("join audit thread");

        let verify_conn = Connection::open(&db_path).expect("reopen audit db");
        let count: i64 = verify_conn
            .query_row(
                "SELECT COUNT(*) FROM parrud_audit_events WHERE kind = 'eval_complete'",
                [],
                |row| row.get(0),
            )
            .expect("count rows");
        assert_eq!(count, 64_000);
    }

    #[tokio::test]
    async fn redaction_scrubs_secrets_before_duckdb_and_wal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // P2-14: pre-existing insecure 0755 parent must be rejected fail-closed!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let insecure = tmp.path().join("insecure");
            std::fs::create_dir(&insecure).expect("mkdir insecure");
            std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 0755");
            assert!(
                DuckDbAuditWriter::spawn(
                    Some(insecure.join("audit.duckdb")),
                    "run-insecure".to_owned(),
                    16
                )
                .is_err(),
                "must reject audit DB inside group/other-readable directory"
            );
        }

        let db_path = tmp.path().join("rt/secret_audit.duckdb");
        let secret = "sk_parrud_audit_secret_998877665544";
        let policy = SecretPolicy::new("audit")
            .expect("policy")
            .add_entry(SecretPolicyEntry::new("AUDIT_TOK").expect("entry"))
            .expect("add entry");
        let mut pairs = BTreeMap::new();
        pairs.insert(
            "AUDIT_TOK".to_owned(),
            SecretValue::new(secret.as_bytes().to_vec()),
        );
        let vault = SecretVault::from_resolved_pairs("audit", &policy, pairs, None).expect("vault");
        let redactor = SessionRedactor::from_redactor(vault.redactor());

        let (handle, thread) =
            DuckDbAuditWriter::spawn(Some(db_path.clone()), "run-secret-test".to_owned(), 64)
                .expect("spawn audit writer");
        let ev = ScrubbedEvent::from_raw(
            AuditEventKind::EvalComplete,
            AuditOutcome::Ok,
            AuditEventContext {
                // H10: secret inside session_id and task_id MUST ALSO be scrubbed!
                session_id: Some(format!("sid-{secret}")),
                task_id: Some(format!("tsk-{secret}")),
                ..Default::default()
            },
            &serde_json::json!({"stdout": format!("leaked={secret}"), "err": secret}),
            &redactor,
        );
        assert!(!ev.payload_json().contains(secret));
        assert!(ev.payload_json().contains("[REDACTED]"));
        assert!(ev.redactions() >= 4);

        handle
            .try_record(ev, redactor.inner())
            .expect("enqueue scrubbed event");
        handle.flush().await.expect("flush");
        handle.shutdown().await.expect("shutdown");
        thread.join().expect("join");

        // Verify neither SQL rows (including session_id/task_id, H10) nor raw bytes on disk (.duckdb / .wal) contain the secret!
        let verify_conn = Connection::open(&db_path).expect("reopen db");
        let (stored_payload, stored_tid): (String, String) = verify_conn
            .query_row(
                "SELECT payload_json, task_id FROM parrud_audit_events WHERE session_id = 'sid-[REDACTED]'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("select redacted row");
        assert!(!stored_payload.contains(secret));
        assert!(stored_payload.contains("[REDACTED]"));
        assert_eq!(stored_tid, "tsk-[REDACTED]");
        drop(verify_conn);

        for entry in std::fs::read_dir(db_path.parent().unwrap()).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                let raw = std::fs::read(&path).expect("read raw file");
                assert!(
                    !raw.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "raw secret leaked into {}",
                    path.display()
                );
            }
        }
    }
}
