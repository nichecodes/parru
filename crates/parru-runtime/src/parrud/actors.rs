//! Lock-free concurrent actor runtime for `parrud` (`#![forbid(unsafe_code)]`).
//!
//! Closes `DAEMON-01` (`X2-12`) & `X2-11`:
//! - Eliminates legacy global `Mutex<DaemonState>` completely.
//! - Lock-free `DashMap<String, Arc<SessionHandle>>` registry + `max_sessions`
//!   semaphore + packed `AtomicU64` running-safe LRU eviction (`CapacityExhausted`
//!   when all slots have running/queued tasks; never evicts active work!).
//! - Dedicated bounded per-session actor task (`mpsc(8)`) exclusively owning
//!   `SessionResources` (`LiveCpythonGuest`/`LiveComposedGuest`,
//!   `SessionSecretLease`, `SessionRedactor`, `TempDir`), executing blocking
//!   guest/PatchFS work on a global bounded `blocking_permits` semaphore +
//!   `tokio::task::spawn_blocking` so Tokio async workers NEVER block.
//! - True out-of-band lock-free `SessionCancelHandle` (outside actor mailbox,
//!   zero global lock, zero `spawn_blocking` -> `<10 ms` control-path SLA)
//!   combining `TurnPhase` CAS + `tokio_util::sync::CancellationToken` +
//!   per-`Store` epoch interruption with exact [`CancelDisposition`] semantics.
//! - Lock-free [`TaskRegistry`] backing Lane 3's MCP `2026-07-28+` Tasks/MRTR
//!   and durable redacted `moqt` event tracks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use parru_os::AccessMode as OsAccessMode;
use parru_os::patchfs::{PatchFsConfig, PatchFsEngine};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::component::LiveComposedGuest;
use crate::cpython_guest::{CellCancellation, LiveCpythonGuest};
use crate::dylink_guest::DylinkBundleCatalog;
use crate::parrud::duckdb_writer::{
    AuditEventContext, AuditEventKind, AuditOutcome, AuditWriterHandle, ScrubbedEvent,
};
use crate::parrud::lifecycle::{
    DaemonStatusSnapshot, IdleTracker, KillRequest, KillResult, PARRU_BUILD_ID,
    SessionLifecycleGuard, TaskLifecycleGuard,
};
use crate::parrud_pqc::secrets_overlay::{
    PatchFsRoSecretOverlay, SessionRedactor, SessionSecretLease,
};
use crate::secrets::{SecretPolicy, SecretPolicyEntry, SecretValue, SecretVault};
use crate::uv_env::{ParruEnvToml, normalize_bundle_name, resolve_native_bundle_closure};
use crate::warm_pool::WarmEnginePool;
use crate::warm_session::SessionId;

/// Frozen ACL2-mirrored constants (`gate2c_rust_seam_contract.md` §2).
pub const DEFAULT_MAX_SESSIONS: usize = 32;
pub const DEFAULT_SESSION_MAILBOX_CAPACITY: usize = 8;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RETAINED_TASKS: usize = 4096;
pub const DEFAULT_TASK_TTL_SECS: u64 = 900;
const MAX_TASK_REPLAY_EVENTS: usize = 256;
const DEFAULT_CHANNEL: &str = "main";

/// Canonical Gate 2C cancellation disposition (`gate2c_rust_seam_contract.md` §4.1 & §7).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelDisposition {
    CancelledRunning,
    AlreadyCancelling,
    NoActiveEval,
    StaleCell,
    SessionNotFound,
}

impl CancelDisposition {
    pub fn accepted(self) -> bool {
        matches!(self, Self::CancelledRunning | Self::AlreadyCancelling)
    }

    pub fn status_code(self) -> u8 {
        u8::from(self.accepted())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CancelledRunning => "cancelled_running",
            Self::AlreadyCancelling => "already_cancelling",
            Self::NoActiveEval => "no_active_eval",
            Self::StaleCell => "stale_cell",
            Self::SessionNotFound => "session_not_found",
        }
    }

    pub fn from_cell_cancellation(c: CellCancellation) -> Self {
        match c {
            CellCancellation::Signalled => Self::CancelledRunning,
            CellCancellation::AlreadyCancelling => Self::AlreadyCancelling,
            CellCancellation::StaleCell => Self::StaleCell,
            CellCancellation::NoActiveCell => Self::NoActiveEval,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CancelReceipt {
    pub session_id: String,
    pub cell_id: Option<u64>,
    pub cancelled: bool,
    pub status: u8,
    pub disposition: CancelDisposition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaemonError {
    Unauthorized(String),
    SessionNotFound(String),
    SessionClosing(String),
    SessionQueueFull(String),
    CapacityExhausted { max_sessions: usize },
    InvalidInput(String),
    DaemonDraining,
    AuditOverloaded(String),
    Backend(String),
    Internal(String),
}

impl DaemonError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::SessionNotFound(_) => "session_not_found",
            Self::SessionClosing(_) => "session_closing",
            Self::SessionQueueFull(_) => "session_queue_full",
            Self::CapacityExhausted { .. } => "capacity_exhausted",
            Self::InvalidInput(_) => "invalid_input",
            Self::DaemonDraining => "daemon_draining",
            Self::AuditOverloaded(_) => "audit_overloaded",
            Self::Backend(_) => "backend_error",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::SessionNotFound(_) => 404,
            Self::InvalidInput(_) => 400,
            Self::SessionClosing(_) => 409,
            Self::SessionQueueFull(_) => 429,
            Self::CapacityExhausted { .. } | Self::DaemonDraining | Self::AuditOverloaded(_) => 503,
            Self::Backend(_) | Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(m) => write!(f, "unauthorized: {m}"),
            Self::SessionNotFound(sid) => write!(f, "unknown session_id {sid:?}"),
            Self::SessionClosing(sid) => write!(f, "session {sid:?} is closing"),
            Self::SessionQueueFull(sid) => write!(f, "session {sid:?} command mailbox is full"),
            Self::CapacityExhausted { max_sessions } => write!(
                f,
                "daemon capacity exhausted: all {max_sessions} session slots are running"
            ),
            Self::InvalidInput(m) => write!(f, "{m}"),
            Self::DaemonDraining => write!(f, "daemon is draining"),
            Self::AuditOverloaded(m) => write!(f, "audit writer overloaded: {m}"),
            Self::Backend(m) | Self::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for DaemonError {}

/// Immutable daemon-wide artifacts, pools, and policy shared lock-free across all actors.
pub struct DaemonSharedConfig {
    pub instance_id: String,
    pub pool: WarmEnginePool,
    pub scientific_simd128_pool: Option<WarmEnginePool>,
    pub cpython_bytes: Option<Arc<Vec<u8>>>,
    pub cpython_dyn_bytes: Option<Arc<Vec<u8>>>,
    pub dylink_catalog: DylinkBundleCatalog,
    pub env_toml: Option<Arc<ParruEnvToml>>,
    pub supply_bundles: Vec<String>,
    pub supply_packages: Vec<String>,
    pub cdn_configured: bool,
    pub scientific_bytes: Option<Arc<Vec<u8>>>,
    pub scientific_simd128_bytes: Option<Arc<Vec<u8>>>,
    pub scientific_site_bytes: Option<Arc<Vec<u8>>>,
    pub stdlib_bytes: Option<Arc<Vec<u8>>>,
    pub composed_bytes: Option<Arc<Vec<u8>>>,
    pub max_sessions: usize,
    pub session_mailbox_capacity: usize,
    pub max_concurrent_blocking: usize,
    pub shutdown: Arc<Notify>,
    pub runtime_addr: RwLock<DaemonTransportMeta>,
}

#[derive(Clone, Debug, Default)]
pub struct DaemonTransportMeta {
    pub addr: String,
    pub v6_addr: Option<String>,
    pub alpn: Vec<String>,
    pub pqc_kex_groups: Vec<String>,
    pub pqc_sig_alg: String,
}

impl DaemonSharedConfig {
    pub fn minimal_for_test(max_sessions: usize) -> Result<Self, String> {
        Ok(Self {
            instance_id: uuid::Uuid::now_v7().to_string(),
            pool: WarmEnginePool::new()?,
            scientific_simd128_pool: None,
            cpython_bytes: None,
            cpython_dyn_bytes: None,
            dylink_catalog: DylinkBundleCatalog::empty(),
            env_toml: None,
            supply_bundles: Vec::new(),
            supply_packages: Vec::new(),
            cdn_configured: false,
            scientific_bytes: None,
            scientific_simd128_bytes: None,
            scientific_site_bytes: None,
            stdlib_bytes: None,
            composed_bytes: None,
            max_sessions: max_sessions.max(1),
            session_mailbox_capacity: DEFAULT_SESSION_MAILBOX_CAPACITY,
            max_concurrent_blocking: std::thread::available_parallelism()
                .map(|n| n.get().max(2))
                .unwrap_or(4),
            shutdown: Arc::new(Notify::new()),
            runtime_addr: RwLock::new(DaemonTransportMeta::default()),
        })
    }
}

// ---------------------------------------------------------------------------
// Out-of-Band Lock-Free Cancellation (`SessionCancelHandle`)
// ---------------------------------------------------------------------------

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TurnPhase {
    Pending = 0,
    Armed = 1,
    Signalling = 2,
    CancelRequested = 3,
    Finishing = 4,
    Finished = 5,
}

#[derive(Clone)]
struct GuestCancelTarget(Arc<dyn Fn(Option<u64>) -> CellCancellation + Send + Sync>);

impl GuestCancelTarget {
    fn from_cpython(g: LiveCpythonGuest) -> Self {
        Self(Arc::new(move |cell_id| g.cancel_cell(cell_id)))
    }

    fn from_composed(g: LiveComposedGuest) -> Self {
        Self(Arc::new(move |cell_id| g.cancel_cell(cell_id)))
    }

    fn signal(&self, cell_id: Option<u64>) -> CellCancellation {
        (self.0)(cell_id)
    }
}

pub struct Turn {
    pub cell_id: NonZeroU64,
    pub task_id: Option<String>,
    phase: AtomicU8,
    pub io_token: CancellationToken,
    guest: GuestCancelTarget,
}

impl Turn {
    fn new(
        cell_id: NonZeroU64,
        task_id: Option<String>,
        io_token: CancellationToken,
        guest: GuestCancelTarget,
    ) -> Self {
        Self {
            cell_id,
            task_id,
            // H5: start Pending so any pre-guest-arm cancellation is observed
            // immediately before entering guest execution.
            phase: AtomicU8::new(TurnPhase::Pending as u8),
            io_token,
            guest,
        }
    }

    fn try_arm(&self) -> bool {
        self.phase
            .compare_exchange(
                TurnPhase::Pending as u8,
                TurnPhase::Armed as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn is_cancelled(&self) -> bool {
        let p = self.phase.load(Ordering::Acquire);
        p == TurnPhase::Signalling as u8
            || p == TurnPhase::CancelRequested as u8
            || self.io_token.is_cancelled()
    }

    fn cancel_turn(&self, requested_cell_id: Option<u64>) -> CancelDisposition {
        if requested_cell_id.is_some_and(|id| id != self.cell_id.get()) {
            return CancelDisposition::StaleCell;
        }
        loop {
            let cur = self.phase.load(Ordering::Acquire);
            if cur == TurnPhase::Pending as u8 || cur == TurnPhase::Armed as u8 {
                if self
                    .phase
                    .compare_exchange(
                        cur,
                        TurnPhase::Signalling as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    // Cancel host async I/O / HTTP approval waits FIRST, then
                    // interrupt the Wasmtime Store via its per-Store epoch flag.
                    self.io_token.cancel();
                    if cur == TurnPhase::Armed as u8 {
                        let _ = self.guest.signal(Some(self.cell_id.get()));
                    }
                    self.phase
                        .store(TurnPhase::CancelRequested as u8, Ordering::Release);
                    return CancelDisposition::CancelledRunning;
                }
            } else if cur == TurnPhase::Signalling as u8 || cur == TurnPhase::CancelRequested as u8
            {
                return CancelDisposition::AlreadyCancelling;
            } else {
                return CancelDisposition::NoActiveEval;
            }
        }
    }

    fn try_begin_finish(&self) -> bool {
        self.phase
            .compare_exchange(
                TurnPhase::Armed as u8,
                TurnPhase::Finishing as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
            || self
                .phase
                .compare_exchange(
                    TurnPhase::Pending as u8,
                    TurnPhase::Finishing as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    fn wait_signal_published(&self) {
        while self.phase.load(Ordering::Acquire) == TurnPhase::Signalling as u8 {
            std::hint::spin_loop();
        }
    }

    fn mark_finished(&self) {
        self.phase
            .store(TurnPhase::Finished as u8, Ordering::Release);
    }
}

/// Lock-free out-of-band cancellation handle stored directly inside [`SessionHandle`].
/// Never queues in the actor mailbox, never acquires a global mutex, and never enters `spawn_blocking`.
#[derive(Clone)]
pub struct SessionCancelHandle {
    current: Arc<RwLock<Option<Arc<Turn>>>>,
    closing: Arc<AtomicBool>,
    #[allow(dead_code)]
    guest: GuestCancelTarget,
}

impl SessionCancelHandle {
    fn new(guest: GuestCancelTarget) -> Self {
        Self {
            current: Arc::new(RwLock::new(None)),
            closing: Arc::new(AtomicBool::new(false)),
            guest,
        }
    }

    /// Out-of-band `<10 ms` cancellation targeting this session (and optional `cell_id`).
    pub fn cancel(&self, requested_cell_id: Option<u64>) -> CancelDisposition {
        let active_turn = {
            let guard = self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        // P2-6: route every actor-owned evaluation cancellation strictly through
        // its published `Turn` (never call `self.guest.signal(None)` outside CAS).
        match active_turn {
            Some(turn) => turn.cancel_turn(requested_cell_id),
            None => CancelDisposition::NoActiveEval,
        }
    }

    pub fn active_cell_id(&self) -> Option<u64> {
        let guard = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map(|t| t.cell_id.get())
    }

    fn publish_turn(&self, turn: Arc<Turn>) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(turn);
    }

    fn clear_turn(&self) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    fn mark_closing(&self) {
        self.closing.store(true, Ordering::Release);
        let _ = self.cancel(None);
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// Packed Atomic Activity Word for Race-Free Running-Safe LRU Eviction
// ---------------------------------------------------------------------------

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionActivityState {
    Idle = 0,
    Running = 1,
    Evicting = 2,
    Closing = 3,
}

const STATE_MASK: u64 = 0b11;
const COUNT_SHIFT: u32 = 2;
const COUNT_MASK: u64 = 0x3FFF; // 14 bits: up to 16,383 queued+running ops
const LRU_SHIFT: u32 = 16;

fn pack_activity(state: SessionActivityState, count: u16, lru: u64) -> u64 {
    (state as u64 & STATE_MASK)
        | ((u64::from(count) & COUNT_MASK) << COUNT_SHIFT)
        | (lru << LRU_SHIFT)
}

fn unpack_activity(word: u64) -> (SessionActivityState, u16, u64) {
    let state = match word & STATE_MASK {
        0 => SessionActivityState::Idle,
        1 => SessionActivityState::Running,
        2 => SessionActivityState::Evicting,
        _ => SessionActivityState::Closing,
    };
    let count = ((word >> COUNT_SHIFT) & COUNT_MASK) as u16;
    let lru = word >> LRU_SHIFT;
    (state, count, lru)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionPsEntry {
    pub session_id: String,
    pub kind: String,
    pub env: Option<String>,
    pub state: String,
    pub active_cell_id: Option<u64>,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub eval_count: u64,
    pub memory_bytes: u64,
    pub loaded_bundles: Vec<String>,
}

pub struct SessionHandle {
    pub id: String,
    pub kind: String,
    pub env: Option<String>,
    pub created_at: Instant,
    activity: AtomicU64,
    pub cancel: SessionCancelHandle,
    pub lifetime_token: CancellationToken,
    tx: mpsc::Sender<SessionCommand>,
    latest_memory_bytes: AtomicU64,
    loaded_bundles: RwLock<Vec<String>>,
    pub redactor: SessionRedactor,
    eval_count: AtomicU64,
    last_used_secs: AtomicU64,
    started_at_ref: Instant,
    lru_clock: Arc<AtomicU64>,
    actor_done: Arc<Notify>,
    actor_finished: Arc<AtomicBool>,
}

impl SessionHandle {
    fn try_admit_op(&self) -> Result<(), DaemonError> {
        loop {
            let cur = self.activity.load(Ordering::Acquire);
            let (state, count, lru) = unpack_activity(cur);
            match state {
                SessionActivityState::Idle | SessionActivityState::Running => {
                    let Some(next_count) = count.checked_add(1) else {
                        return Err(DaemonError::SessionQueueFull(self.id.clone()));
                    };
                    if u64::from(next_count) > COUNT_MASK {
                        return Err(DaemonError::SessionQueueFull(self.id.clone()));
                    }
                    let next = pack_activity(SessionActivityState::Running, next_count, lru);
                    if self
                        .activity
                        .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return Ok(());
                    }
                }
                SessionActivityState::Evicting | SessionActivityState::Closing => {
                    return Err(DaemonError::SessionClosing(self.id.clone()));
                }
            }
        }
    }

    fn finish_op(&self) {
        let now_secs = self.started_at_ref.elapsed().as_secs();
        self.last_used_secs.store(now_secs, Ordering::Release);
        loop {
            let cur = self.activity.load(Ordering::Acquire);
            let (state, count, lru) = unpack_activity(cur);
            let next_count = count.saturating_sub(1);
            let (next_state, next_lru) = match state {
                SessionActivityState::Running if next_count == 0 => {
                    let ord = self.lru_clock.fetch_add(1, Ordering::AcqRel) + 1;
                    (SessionActivityState::Idle, ord)
                }
                other => (other, lru),
            };
            let next = pack_activity(next_state, next_count, next_lru);
            if self
                .activity
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
    }

    fn try_claim_eviction(&self, observed_word: u64) -> bool {
        let (state, count, lru) = unpack_activity(observed_word);
        if state != SessionActivityState::Idle || count != 0 {
            return false;
        }
        let target = pack_activity(SessionActivityState::Evicting, 0, lru);
        self.activity
            .compare_exchange(observed_word, target, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn mark_closing(&self) {
        loop {
            let cur = self.activity.load(Ordering::Acquire);
            let (_, count, lru) = unpack_activity(cur);
            let next = pack_activity(SessionActivityState::Closing, count, lru);
            if self
                .activity
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        self.lifetime_token.cancel();
        self.cancel.mark_closing();
    }

    fn state_label(&self) -> &'static str {
        let (state, _, _) = unpack_activity(self.activity.load(Ordering::Acquire));
        match state {
            SessionActivityState::Idle => "idle",
            SessionActivityState::Running => "running",
            SessionActivityState::Evicting | SessionActivityState::Closing => "closing",
        }
    }

    pub fn ps_entry(&self) -> SessionPsEntry {
        let now_secs = self.started_at_ref.elapsed().as_secs();
        let last_used = self.last_used_secs.load(Ordering::Acquire);
        let (state, _, _) = unpack_activity(self.activity.load(Ordering::Acquire));
        let idle_secs = if state == SessionActivityState::Idle {
            now_secs.saturating_sub(last_used)
        } else {
            0
        };
        let bundles = self
            .loaded_bundles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        SessionPsEntry {
            session_id: self.id.clone(),
            kind: self.kind.clone(),
            env: self.env.clone(),
            state: self.state_label().to_owned(),
            active_cell_id: self.cancel.active_cell_id(),
            age_secs: self.created_at.elapsed().as_secs(),
            idle_secs,
            eval_count: self.eval_count.load(Ordering::Acquire),
            memory_bytes: self.latest_memory_bytes.load(Ordering::Acquire),
            loaded_bundles: bundles,
        }
    }

    async fn wait_actor_stopped(&self) {
        while !self.actor_finished.load(Ordering::Acquire) {
            let notified = self.actor_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.actor_finished.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
    }
}

struct SessionOpGuard {
    handle: Arc<SessionHandle>,
    _task_guard: TaskLifecycleGuard,
}

impl Drop for SessionOpGuard {
    fn drop(&mut self) {
        self.handle.finish_op();
    }
}

// ---------------------------------------------------------------------------
// Per-Session Actor Resources & Commands
// ---------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum SessionBackend {
    Cpython(LiveCpythonGuest),
    Composed(LiveComposedGuest),
}

struct OwnedSecretLease(SessionSecretLease);

impl OwnedSecretLease {
    fn new(lease: SessionSecretLease) -> Self {
        Self(lease)
    }

    fn close(&mut self) {
        self.0.close();
    }
}

impl Drop for OwnedSecretLease {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct SessionResources {
    backend: SessionBackend,
    secret_leases: OwnedSecretLease,
    redactor: SessionRedactor,
    _tempdir: tempfile::TempDir,
    last_cell_id: u64,
    history_count: u64,
    channel_name: String,
    active_env: Option<String>,
    allowed_bundles: Vec<String>,
    turns_cancelled: u64,
    reset_count: u64,
    total_output_bytes: u64,
}

enum SessionOp {
    Eval {
        cell_id: Option<u64>,
        code: String,
        filename: String,
        task_id: Option<String>,
        store_history: bool,
        silent: bool,
        request_cancel: Option<CancellationToken>,
    },
    InstallPackages {
        packages: Vec<String>,
        layout: String,
        offline: bool,
        precompile_pyc: bool,
        request_cancel: Option<CancellationToken>,
    },
    PatchfsWrite {
        path: String,
        data: Vec<u8>,
    },
    PatchfsWriteB64 {
        path: String,
        data: Vec<u8>,
        append: bool,
    },
    PatchfsWriteBatch {
        files: Vec<(String, Vec<u8>)>,
    },
    PatchfsRead {
        path: String,
    },
    PatchfsDelete {
        channel: Option<String>,
        path: String,
    },
    ChannelList,
    ChannelBranch {
        name: String,
        parent: Option<String>,
        read_only: bool,
    },
    ChannelSwitch {
        channel: String,
    },
    PatchfsListDir {
        channel: Option<String>,
        path: String,
        cursor: Option<String>,
        limit: u32,
    },
    PatchfsReadBytes {
        channel: Option<String>,
        path: String,
    },
    PatchfsUpsertBytes {
        channel: Option<String>,
        path: String,
        data: Vec<u8>,
        commit_message: Option<String>,
    },
    PatchfsMovePath {
        channel: Option<String>,
        from_path: String,
        to_path: String,
        commit_message: Option<String>,
    },
    PatchfsDiff {
        base_channel: String,
        branch_channel: String,
    },
    PatchfsConflicts {
        channel: Option<String>,
        path_prefix: Option<String>,
    },
    EnvActivate {
        env_name: String,
        auto_link: Option<bool>,
    },
    LinkBundle {
        bundle: String,
    },
    LinkDylinkBytes {
        name: String,
        wasm_bytes: Vec<u8>,
        extensions: Vec<(String, String)>,
    },
    ListBundles {
        variants: Vec<String>,
    },
    ResetSession {
        clear_namespace: bool,
        hard: bool,
        clear_history: bool,
        unload_dynamic_bundles: bool,
    },
    Telemetry,
    CreateSnapshot {
        channel: Option<String>,
        label: Option<String>,
    },
    ListSnapshots {
        channel: Option<String>,
    },
    RestoreSnapshot {
        channel: Option<String>,
        snapshot: Value,
        include_inputs: bool,
    },
    UnapplyChange {
        channel: Option<String>,
        change_id: String,
    },
    HttpAuditLog,
    DescribePermissions,
}

struct SessionCommand {
    op: SessionOp,
    reply: oneshot::Sender<Result<Value, DaemonError>>,
    _guard: Box<dyn std::any::Any + Send>,
}

// ---------------------------------------------------------------------------
// Lock-Free TaskRegistry (MCP 2026-07-28+ Tasks/MRTR + MoQT Event Sink)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Running,
    InputRequired,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RedactedTaskEvent {
    pub task_id: String,
    pub seq: u64,
    pub stream: String, // "stdout" | "stderr" | "status"
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskSnapshot {
    pub task_id: String,
    pub session_id: String,
    pub state: TaskState,
    pub cell_id: Option<u64>,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub age_secs: u64,
}

struct TaskView {
    state: TaskState,
    cell_id: Option<u64>,
    result: Option<Value>,
    error: Option<String>,
    replay: VecDeque<Arc<RedactedTaskEvent>>,
    next_seq: u64,
    terminal_at: Option<Instant>,
}

pub struct TaskHandle {
    pub id: String,
    pub session_id: String,
    pub created_at: Instant,
    view: RwLock<TaskView>,
    events: broadcast::Sender<Arc<RedactedTaskEvent>>,
    done: Notify,
    _retention_permit: OwnedSemaphorePermit,
}

impl TaskHandle {
    pub fn snapshot(&self) -> TaskSnapshot {
        let v = self
            .view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TaskSnapshot {
            task_id: self.id.clone(),
            session_id: self.session_id.clone(),
            state: v.state,
            cell_id: v.cell_id,
            result: v.result.clone(),
            error: v.error.clone(),
            age_secs: self.created_at.elapsed().as_secs(),
        }
    }

    pub fn subscribe(
        &self,
    ) -> (
        Vec<Arc<RedactedTaskEvent>>,
        broadcast::Receiver<Arc<RedactedTaskEvent>>,
    ) {
        let v = self
            .view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let backlog: Vec<Arc<RedactedTaskEvent>> = v.replay.iter().cloned().collect();
        let rx = self.events.subscribe();
        (backlog, rx)
    }

    pub fn publish_redacted(&self, stream: &str, raw_text: &str, redactor: &SessionRedactor) {
        let (scrubbed, _) = redactor.redact_str(raw_text);
        // P2-8: hold `view` write lock across sequence assignment, replay append,
        // AND broadcast send so subscribers never observe duplicates or reordering!
        let mut v = self
            .view
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        v.next_seq = v.next_seq.saturating_add(1);
        let ev = Arc::new(RedactedTaskEvent {
            task_id: self.id.clone(),
            seq: v.next_seq,
            stream: stream.to_owned(),
            text: scrubbed,
        });
        if v.replay.len() >= MAX_TASK_REPLAY_EVENTS {
            v.replay.pop_front();
        }
        v.replay.push_back(Arc::clone(&ev));
        let _ = self.events.send(ev);
    }

    pub fn finish(&self, state: TaskState, result: Option<Value>, error: Option<String>) {
        let mut v = self
            .view
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        v.state = state;
        v.result = result;
        v.error = error;
        v.terminal_at = Some(Instant::now());
        drop(v);
        self.done.notify_waiters();
    }

    pub async fn wait_terminal(&self) -> TaskSnapshot {
        loop {
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let snap = self.snapshot();
            if matches!(
                snap.state,
                TaskState::Completed | TaskState::Failed | TaskState::Cancelled
            ) {
                return snap;
            }
            notified.await;
        }
    }
}

pub struct TaskRegistry {
    tasks: DashMap<String, Arc<TaskHandle>>,
    retention_permits: Arc<Semaphore>,
    ttl: Duration,
}

impl TaskRegistry {
    pub fn new(ttl: Duration) -> Self {
        Self {
            tasks: DashMap::new(),
            retention_permits: Arc::new(Semaphore::new(MAX_RETAINED_TASKS)),
            ttl,
        }
    }

    pub fn create_task(
        &self,
        session_id: String,
        cell_id: Option<u64>,
    ) -> Result<Arc<TaskHandle>, DaemonError> {
        // P2-9: atomic semaphore reservation enforces MAX_RETAINED_TASKS under concurrency.
        let permit = match Arc::clone(&self.retention_permits).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.reap_expired();
                Arc::clone(&self.retention_permits)
                    .try_acquire_owned()
                    .map_err(|_| DaemonError::CapacityExhausted {
                        max_sessions: MAX_RETAINED_TASKS,
                    })?
            }
        };
        let id = format!("tsk_{}", uuid::Uuid::now_v7().simple());
        let (events, _) = broadcast::channel(MAX_TASK_REPLAY_EVENTS);
        let handle = Arc::new(TaskHandle {
            id: id.clone(),
            session_id,
            created_at: Instant::now(),
            view: RwLock::new(TaskView {
                state: TaskState::Queued,
                cell_id,
                result: None,
                error: None,
                replay: VecDeque::new(),
                next_seq: 0,
                terminal_at: None,
            }),
            events,
            done: Notify::new(),
            _retention_permit: permit,
        });
        self.tasks.insert(id, Arc::clone(&handle));
        Ok(handle)
    }

    pub fn get(&self, task_id: &str) -> Option<Arc<TaskHandle>> {
        self.tasks.get(task_id).map(|e| Arc::clone(e.value()))
    }

    pub fn list_snapshots(&self) -> Vec<TaskSnapshot> {
        let mut out: Vec<TaskSnapshot> = self
            .tasks
            .iter()
            .map(|entry| entry.value().snapshot())
            .collect();
        out.sort_by(|a, b| a.task_id.cmp(&b.task_id));
        out
    }

    pub fn reap_expired(&self) {
        let now = Instant::now();
        let expired: Vec<String> = self
            .tasks
            .iter()
            .filter_map(|entry| {
                let v = entry
                    .value()
                    .view
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                v.terminal_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= self.ttl)
                    .then(|| entry.key().clone())
            })
            .collect();
        for id in expired {
            self.tasks.remove(&id);
        }
    }
}

// ---------------------------------------------------------------------------
// Lock-Free SessionRegistry & Dedicated Per-Session Actor Execution
// ---------------------------------------------------------------------------

/// RAII tracker held by every in-flight session creation AND live session actor
/// until teardown finishes (`H3`), ensuring `close_all_and_drain()` never returns
/// while removed/evicted/creating actors are still tearing down or auditing.
struct SessionLifetimeTracker {
    count: Arc<AtomicUsize>,
    zero_notify: Arc<Notify>,
}

impl SessionLifetimeTracker {
    fn acquire(count: &Arc<AtomicUsize>, zero_notify: &Arc<Notify>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self {
            count: Arc::clone(count),
            zero_notify: Arc::clone(zero_notify),
        }
    }
}

impl Drop for SessionLifetimeTracker {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.zero_notify.notify_waiters();
        }
    }
}

/// Panic-safe drop guard ensuring actor exit removes any lingering registry entry
/// (`P2-3`) and always wakes `wait_actor_stopped()` waiters.
struct ActorExitGuard {
    sessions: Arc<DashMap<String, Arc<SessionHandle>>>,
    handle: Arc<SessionHandle>,
    actor_finished: Arc<AtomicBool>,
    actor_done: Arc<Notify>,
}

impl Drop for ActorExitGuard {
    fn drop(&mut self) {
        self.sessions
            .remove_if(&self.handle.id, |_, v| Arc::ptr_eq(v, &self.handle));
        self.actor_finished.store(true, Ordering::Release);
        self.actor_done.notify_waiters();
    }
}

pub struct SessionRegistry {
    sessions: Arc<DashMap<String, Arc<SessionHandle>>>,
    slots: Arc<Semaphore>,
    eviction_mutex: tokio::sync::Mutex<()>,
    blocking_permits: Arc<Semaphore>,
    cleanup_permits: Arc<Semaphore>,
    active_lifetimes: Arc<AtomicUsize>,
    lifetimes_zero: Arc<Notify>,
    draining: Arc<AtomicBool>,
    lru_clock: Arc<AtomicU64>,
    requests_served: AtomicU64,
    started_at: Instant,
    pub shared: Arc<DaemonSharedConfig>,
    pub idle: Arc<IdleTracker>,
    pub audit: AuditWriterHandle,
    pub tasks: Arc<TaskRegistry>,
}

impl SessionRegistry {
    pub fn new(
        shared: Arc<DaemonSharedConfig>,
        idle: Arc<IdleTracker>,
        audit: AuditWriterHandle,
    ) -> Arc<Self> {
        let max_sessions = shared.max_sessions.max(1);
        let max_blocking = shared.max_concurrent_blocking.max(2);
        Arc::new(Self {
            sessions: Arc::new(DashMap::new()),
            slots: Arc::new(Semaphore::new(max_sessions)),
            eviction_mutex: tokio::sync::Mutex::new(()),
            blocking_permits: Arc::new(Semaphore::new(max_blocking)),
            cleanup_permits: Arc::new(Semaphore::new(max_blocking.max(4))),
            active_lifetimes: Arc::new(AtomicUsize::new(0)),
            lifetimes_zero: Arc::new(Notify::new()),
            draining: Arc::new(AtomicBool::new(false)),
            lru_clock: Arc::new(AtomicU64::new(1)),
            requests_served: AtomicU64::new(0),
            started_at: Instant::now(),
            shared,
            idle,
            audit,
            tasks: Arc::new(TaskRegistry::new(Duration::from_secs(
                DEFAULT_TASK_TTL_SECS,
            ))),
        })
    }

    pub fn requests_served(&self) -> u64 {
        self.requests_served.load(Ordering::Acquire)
    }

    pub fn session_redactor(&self, session_id: Option<&str>) -> SessionRedactor {
        if let Some(sid) = session_id
            && let Some(entry) = self.sessions.get(sid)
        {
            return entry.value().redactor.clone();
        }
        SessionRedactor::empty()
    }

    /// Lock-free `<10 ms` out-of-band cancellation (never acquires global mutex,
    /// never enters actor mailbox, never touches `spawn_blocking`).
    pub fn cancel_session(&self, session_id: &str, cell_id: Option<u64>) -> CancelReceipt {
        self.idle.touch();
        let handle_opt = self.sessions.get(session_id).map(|e| Arc::clone(e.value()));
        let Some(handle) = handle_opt else {
            return CancelReceipt {
                session_id: session_id.to_owned(),
                cell_id,
                cancelled: false,
                status: 0,
                disposition: CancelDisposition::SessionNotFound,
            };
        };
        let disp = handle.cancel.cancel(cell_id);
        let redactor = handle.redactor.clone();
        let _ = self.audit.try_record(
            ScrubbedEvent::from_raw(
                AuditEventKind::EvalCancel,
                if disp.accepted() {
                    AuditOutcome::Cancelled
                } else {
                    AuditOutcome::Ok
                },
                AuditEventContext {
                    session_id: Some(session_id.to_owned()),
                    cell_id,
                    ..Default::default()
                },
                &json!({"disposition": disp.as_str()}),
                &redactor,
            ),
            redactor.inner(),
        );
        CancelReceipt {
            session_id: session_id.to_owned(),
            cell_id,
            cancelled: disp.accepted(),
            status: disp.status_code(),
            disposition: disp,
        }
    }

    /// Lock-free `GET /v1/ps` snapshot.
    pub fn ps_entries(&self) -> Vec<SessionPsEntry> {
        let mut entries: Vec<SessionPsEntry> =
            self.sessions.iter().map(|e| e.value().ps_entry()).collect();
        entries.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        entries
    }

    /// Lock-free `GET /v1/status` snapshot.
    pub fn status_snapshot(&self) -> DaemonStatusSnapshot {
        let life = self.idle.snapshot();
        let pool = self.shared.pool.stats();
        let meta = self
            .shared
            .runtime_addr
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        DaemonStatusSnapshot {
            state: life.phase.as_str().to_owned(),
            pid: std::process::id(),
            instance_id: self.shared.instance_id.clone(),
            build_id: PARRU_BUILD_ID.to_owned(),
            addr: meta.addr,
            v6_addr: meta.v6_addr,
            alpn: meta.alpn,
            pqc_kex_groups: meta.pqc_kex_groups,
            pqc_sig_alg: meta.pqc_sig_alg,
            uptime_secs: self.started_at.elapsed().as_secs(),
            requests_served: self.requests_served(),
            active_sessions: life.active_sessions,
            active_tasks: life.active_tasks,
            open_control_streams: life.open_control_streams,
            open_secret_leases: SessionSecretLease::open_lease_count(),
            idle_timeout_secs: self.idle.idle_timeout().as_secs(),
            idle_secs: life.idle_secs,
            max_sessions: self.shared.max_sessions,
            audit_writer: self.audit.metrics_snapshot(),
            pool: json!({
                "cache_hits": pool.cache_hits,
                "cache_misses": pool.cache_misses,
                "cached_components": pool.cached_components,
                "total_instantiations": pool.total_instantiations,
                "last_compile_us": pool.last_compile_us,
                "last_instantiate_us": pool.last_instantiate_us,
                "cwasm_deserialization_enabled": pool.cwasm_deserialization_enabled,
            }),
            moqt: None,
        }
    }

    /// Acquire a session slot or perform race-free running-safe LRU eviction of
    /// the oldest `Idle(0)` session. Never evicts a running or queued session!
    ///
    /// `H2`: Holds `eviction_mutex` across the initial slot attempt, victim
    /// termination, and permit reacquisition so another concurrent creator cannot
    /// steal the slot freed by this eviction.
    async fn acquire_slot_or_evict(&self) -> Result<OwnedSemaphorePermit, DaemonError> {
        let _evict_guard = self.eviction_mutex.lock().await;
        if let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() {
            return Ok(permit);
        }

        let victim = loop {
            let mut candidates: Vec<(u64, u64, Arc<SessionHandle>)> = self
                .sessions
                .iter()
                .filter_map(|e| {
                    let h = Arc::clone(e.value());
                    let word = h.activity.load(Ordering::Acquire);
                    let (state, count, lru) = unpack_activity(word);
                    (state == SessionActivityState::Idle && count == 0).then_some((lru, word, h))
                })
                .collect();
            candidates.sort_by_key(|(lru, _, _)| *lru);
            if candidates.is_empty() {
                return Err(DaemonError::CapacityExhausted {
                    max_sessions: self.shared.max_sessions,
                });
            }
            let mut claimed = None;
            for (_, word, cand) in candidates {
                if cand.try_claim_eviction(word) {
                    self.sessions
                        .remove_if(&cand.id, |_, v| Arc::ptr_eq(v, &cand));
                    claimed = Some(cand);
                    break;
                }
            }
            if let Some(v) = claimed {
                break v;
            }
        };

        victim.mark_closing();
        victim.wait_actor_stopped().await;
        let _ = self.audit.try_record(
            ScrubbedEvent::from_raw(
                AuditEventKind::SessionEvict,
                AuditOutcome::Ok,
                AuditEventContext {
                    session_id: Some(victim.id.clone()),
                    ..Default::default()
                },
                &json!({"reason": "lru_capacity"}),
                &victim.redactor,
            ),
            victim.redactor.inner(),
        );
        Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .map_err(|_| DaemonError::DaemonDraining)
    }

    pub async fn create_session(&self, params: &Value) -> Result<Value, DaemonError> {
        if self.draining.load(Ordering::Acquire) {
            return Err(DaemonError::DaemonDraining);
        }
        if let Some(req_sid) = params.get("session_id").and_then(Value::as_str) {
            let trimmed = req_sid.trim();
            if trimmed.is_empty() {
                return Err(DaemonError::InvalidInput(
                    "session_id must not be empty".to_owned(),
                ));
            }
            if self.sessions.contains_key(trimmed) {
                return Err(DaemonError::InvalidInput(format!(
                    "session_id {trimmed:?} already exists"
                )));
            }
        }
        // P2-2: Validate kind, requested backend availability, and environment
        // BEFORE evicting any healthy idle session!
        validate_create_session_request(&self.shared, params)?;

        let Some(session_life_guard) = self.idle.try_acquire_session() else {
            return Err(DaemonError::DaemonDraining);
        };
        let Some(task_guard) = self.idle.try_acquire_task() else {
            return Err(DaemonError::DaemonDraining);
        };
        // H3: Track in-flight session creation until actor teardown completes.
        let lifetime_tracker =
            SessionLifetimeTracker::acquire(&self.active_lifetimes, &self.lifetimes_zero);
        if self.draining.load(Ordering::Acquire) {
            return Err(DaemonError::DaemonDraining);
        }

        let slot_permit = self.acquire_slot_or_evict().await?;
        let blocking_permit = Arc::clone(&self.blocking_permits)
            .acquire_owned()
            .await
            .map_err(|_| DaemonError::DaemonDraining)?;

        let shared = Arc::clone(&self.shared);
        let params_owned = params.clone();

        // P2-1: Move slot, session, task, and lifetime guards INSIDE the
        // blocking builder so cancelling this future cannot release accounting
        // while construction is still running on the blocking pool.
        let (built, slot_permit, session_life_guard, _task_guard, lifetime_tracker) =
            tokio::task::spawn_blocking(move || {
                let _permit = blocking_permit;
                let res = build_session_blocking(&shared, &params_owned);
                (
                    res,
                    slot_permit,
                    session_life_guard,
                    task_guard,
                    lifetime_tracker,
                )
            })
            .await
            .map_err(|e| DaemonError::Internal(format!("create_session worker panicked: {e}")))?;
        let built = built?;

        let sid = built.session_id.clone();
        let redactor = built.resources.redactor.clone();
        let guest_cancel = match &built.resources.backend {
            SessionBackend::Cpython(g) => GuestCancelTarget::from_cpython(g.clone()),
            SessionBackend::Composed(g) => GuestCancelTarget::from_composed(g.clone()),
        };

        let (tx, rx) = mpsc::channel::<SessionCommand>(self.shared.session_mailbox_capacity.max(1));
        let lru_ord = self.lru_clock.fetch_add(1, Ordering::AcqRel) + 1;
        let actor_done = Arc::new(Notify::new());
        let actor_finished = Arc::new(AtomicBool::new(false));
        let handle = Arc::new(SessionHandle {
            id: sid.clone(),
            kind: built.kind.clone(),
            env: built.requested_env.clone(),
            created_at: Instant::now(),
            activity: AtomicU64::new(pack_activity(SessionActivityState::Idle, 0, lru_ord)),
            cancel: SessionCancelHandle::new(guest_cancel),
            lifetime_token: CancellationToken::new(),
            tx,
            latest_memory_bytes: AtomicU64::new(0),
            loaded_bundles: RwLock::new(built.linked_bundles.clone()),
            redactor: redactor.clone(),
            eval_count: AtomicU64::new(0),
            last_used_secs: AtomicU64::new(self.started_at.elapsed().as_secs()),
            started_at_ref: self.started_at,
            lru_clock: Arc::clone(&self.lru_clock),
            actor_done: Arc::clone(&actor_done),
            actor_finished: Arc::clone(&actor_finished),
        });

        // H1 + H3: Atomically claim `Entry::Vacant` and reject late publication
        // after shutdown drain begins; dispose resources on blocking cleanup pool.
        let publish_err = if self.draining.load(Ordering::Acquire) {
            Some(DaemonError::DaemonDraining)
        } else {
            match self.sessions.entry(sid.clone()) {
                Entry::Vacant(vacant) => {
                    vacant.insert(Arc::clone(&handle));
                    None
                }
                Entry::Occupied(_) => Some(DaemonError::InvalidInput(format!(
                    "session_id {sid:?} already exists"
                ))),
            }
        };
        if let Some(err) = publish_err {
            let mut resources = built.resources;
            let cleanup_permit = self.cleanup_permits.clone().acquire_owned().await.ok();
            let _ = tokio::task::spawn_blocking(move || {
                let _p = cleanup_permit;
                resources.secret_leases.close();
                drop(resources);
            })
            .await;
            drop(slot_permit);
            drop(session_life_guard);
            drop(lifetime_tracker);
            return Err(err);
        }

        let sessions_for_actor = Arc::clone(&self.sessions);
        let actor_handle = Arc::clone(&handle);
        let shared_for_actor = Arc::clone(&self.shared);
        let blocking_permits = Arc::clone(&self.blocking_permits);
        let cleanup_permits = Arc::clone(&self.cleanup_permits);
        let audit = self.audit.clone();
        tokio::spawn(async move {
            let _lifetime = lifetime_tracker;
            let _exit_guard = ActorExitGuard {
                sessions: sessions_for_actor,
                handle: Arc::clone(&actor_handle),
                actor_finished,
                actor_done,
            };
            run_session_actor(
                actor_handle,
                shared_for_actor,
                rx,
                built.resources,
                blocking_permits,
                cleanup_permits,
                audit,
                slot_permit,
                session_life_guard,
            )
            .await;
        });

        let _ = self.audit.try_record(
            ScrubbedEvent::from_raw(
                AuditEventKind::SessionCreate,
                AuditOutcome::Ok,
                AuditEventContext {
                    session_id: Some(sid.clone()),
                    ..Default::default()
                },
                &json!({"kind": built.kind, "env": built.requested_env}),
                &redactor,
            ),
            redactor.inner(),
        );

        Ok(built.receipt)
    }

    async fn send_session_op(&self, session_id: &str, op: SessionOp) -> Result<Value, DaemonError> {
        let Some(task_guard) = self.idle.try_acquire_task() else {
            return Err(DaemonError::DaemonDraining);
        };
        let handle = self
            .sessions
            .get(session_id)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| DaemonError::SessionNotFound(session_id.to_owned()))?;

        // P2-3: distinguish closed actor mailbox from full mailbox.
        let permit = match handle.tx.clone().try_reserve_owned() {
            Ok(p) => p,
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(DaemonError::SessionQueueFull(session_id.to_owned()));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(DaemonError::SessionClosing(session_id.to_owned()));
            }
        };
        handle.try_admit_op()?;
        let op_guard = SessionOpGuard {
            handle: Arc::clone(&handle),
            _task_guard: task_guard,
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        permit.send(SessionCommand {
            op,
            reply: reply_tx,
            _guard: Box::new(op_guard),
        });
        reply_rx
            .await
            .map_err(|_| DaemonError::SessionClosing(session_id.to_owned()))?
    }

    pub fn close_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            self.idle.touch();
            let removed = self.sessions.remove(session_id).map(|(_, h)| h);
            let Some(handle) = removed else {
                return false;
            };
            handle.mark_closing();
            handle.wait_actor_stopped().await;
            let _ = self.audit.try_record(
                ScrubbedEvent::from_raw(
                    AuditEventKind::SessionClose,
                    AuditOutcome::Ok,
                    AuditEventContext {
                        session_id: Some(session_id.to_owned()),
                        ..Default::default()
                    },
                    &json!({"closed": true}),
                    &handle.redactor,
                ),
                handle.redactor.inner(),
            );
            true
        })
    }

    /// Close all sessions AND wait until every in-flight creation, eviction,
    /// and concurrently removed actor finishes teardown (`H3`).
    pub fn close_all_and_drain(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = usize> + Send + '_>> {
        Box::pin(async move {
            self.draining.store(true, Ordering::Release);
            let mut total_closed = 0usize;
            loop {
                let keys: Vec<String> = self.sessions.iter().map(|e| e.key().clone()).collect();
                let mut handles = Vec::with_capacity(keys.len());
                for key in keys {
                    if let Some((_, handle)) = self.sessions.remove(&key) {
                        handle.mark_closing();
                        handles.push(handle);
                    }
                }
                total_closed += handles.len();
                for handle in handles {
                    handle.wait_actor_stopped().await;
                }
                if self.active_lifetimes.load(Ordering::Acquire) == 0 && self.sessions.is_empty() {
                    break;
                }
                let notified = self.lifetimes_zero.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_lifetimes.load(Ordering::Acquire) == 0 && self.sessions.is_empty() {
                    break;
                }
                if !self.sessions.is_empty() {
                    continue;
                }
                notified.await;
            }
            total_closed
        })
    }

    pub async fn kill(&self, req: KillRequest) -> Result<KillResult, DaemonError> {
        if req.daemon {
            self.idle.begin_explicit_drain();
            let closed = self.close_all_and_drain().await;
            self.shared.shutdown.notify_one();
            return Ok(KillResult {
                target: "daemon".to_owned(),
                result: "draining".to_owned(),
                closed_sessions: closed,
                // P2-21: report `forced: false` honestly because shutdown drained gracefully.
                forced: false,
            });
        }
        if req.all {
            let keys: Vec<String> = self.sessions.iter().map(|e| e.key().clone()).collect();
            let mut handles = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some((_, handle)) = self.sessions.remove(&key) {
                    handle.mark_closing();
                    handles.push(handle);
                }
            }
            let closed = handles.len();
            for handle in handles {
                handle.wait_actor_stopped().await;
            }
            return Ok(KillResult {
                target: "all".to_owned(),
                result: "closed".to_owned(),
                closed_sessions: closed,
                forced: false,
            });
        }
        let Some(sid) = req.session_id.as_deref() else {
            return Err(DaemonError::InvalidInput(
                "kill requires session_id, all=true, or daemon=true".to_owned(),
            ));
        };
        if !self.close_session(sid).await {
            return Err(DaemonError::SessionNotFound(sid.to_owned()));
        }
        Ok(KillResult {
            target: sid.to_owned(),
            result: "closed".to_owned(),
            closed_sessions: 1,
            forced: false,
        })
    }

    /// Cancellable RPC entrypoint wired directly by Lane 3 `McpServiceBackend::dispatch_v1_rpc`.
    ///
    /// `H6`: Passes `cancel` directly into `SessionOp::Eval` so cancelling an
    /// in-flight RPC interrupts that exact turn instead of abandoning it!
    pub async fn dispatch_rpc_cancellable(
        &self,
        method: &str,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value, DaemonError> {
        if cancel.is_cancelled() {
            return Err(DaemonError::InvalidInput("request cancelled".to_owned()));
        }
        let req_cancel = cancel.clone();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(DaemonError::InvalidInput("request cancelled".to_owned())),
            res = self.dispatch_rpc_inner(method, params, Some(req_cancel)) => res,
        }
    }

    /// Unified typed RPC dispatcher covering 100% of legacy `parrud.rs` + Gate 2A/2C + `mcp_server.py` RPCs.
    pub fn dispatch_rpc<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, DaemonError>> + Send + 'a>>
    {
        Box::pin(self.dispatch_rpc_inner(method, params, None))
    }

    async fn dispatch_rpc_inner(
        &self,
        method: &str,
        params: Value,
        request_cancel: Option<CancellationToken>,
    ) -> Result<Value, DaemonError> {
        self.requests_served.fetch_add(1, Ordering::AcqRel);
        self.idle.touch();

        match method {
            "ping" => {
                let pool = self.shared.pool.stats();
                let configured_envs: Vec<String> = self
                    .shared
                    .env_toml
                    .as_ref()
                    .map(|t| t.envs.keys().cloned().collect())
                    .unwrap_or_default();
                Ok(json!({
                    "pong": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "build_id": PARRU_BUILD_ID,
                    "instance_id": self.shared.instance_id,
                    "pid": std::process::id(),
                    "uptime_ms": u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "active_sessions": self.sessions.len(),
                    "requests_served": self.requests_served(),
                    "cpython_loaded": self.shared.cpython_bytes.is_some(),
                    "cpython_dyn_loaded": self.shared.cpython_dyn_bytes.is_some(),
                    "supports_dynamic_linking": self.shared.cpython_dyn_bytes.is_some(),
                    "dylink_bundles_available": self.shared.dylink_catalog.available_names(),
                    "dylink_variants_available": self.shared.dylink_catalog.available_variants(),
                    "supply_bundles": self.shared.supply_bundles,
                    "configured_envs": configured_envs,
                    "cdn_configured": self.shared.cdn_configured,
                    "env_toml_loaded": self.shared.env_toml.is_some(),
                    "scientific_loaded": self.shared.scientific_bytes.is_some(),
                    "scientific_simd128_loaded": self.shared.scientific_simd128_bytes.is_some(),
                    "allow_scientific_v128": self.shared.scientific_simd128_pool.is_some(),
                    "composed_loaded": self.shared.composed_bytes.is_some(),
                    "pool": {
                        "cache_hits": pool.cache_hits,
                        "cache_misses": pool.cache_misses,
                        "cached_components": pool.cached_components,
                        "total_instantiations": pool.total_instantiations,
                        "last_compile_us": pool.last_compile_us,
                        "last_instantiate_us": pool.last_instantiate_us,
                        "cwasm_deserialization_enabled": pool.cwasm_deserialization_enabled,
                    }
                }))
            }
            "list_envs" | "env_list" => {
                let active_env = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .and_then(|sid| self.sessions.get(sid).and_then(|h| h.value().env.clone()));
                let envs: Vec<Value> = self
                    .shared
                    .env_toml
                    .as_ref()
                    .map(|t| {
                        t.envs
                            .iter()
                            .map(|(name, spec)| {
                                json!({
                                    "name": name,
                                    "extends": spec.extends,
                                    "packages": spec.packages,
                                    "extras": spec.extras,
                                    "groups": spec.groups,
                                    "exclude": spec.exclude,
                                    "bundles": spec.bundles,
                                    "auto_link": spec.auto_link,
                                    "allow_scientific_v128": spec.allow_scientific_v128,
                                    "strict_isolation": spec.strict_isolation,
                                    "prompt": spec.prompt,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!({
                    "env_toml_loaded": self.shared.env_toml.is_some(),
                    "cdn_configured": self.shared.cdn_configured,
                    "supply_bundles": self.shared.supply_bundles,
                    "supply_packages": self.shared.supply_packages,
                    "active_env": active_env,
                    "envs": envs,
                }))
            }
            "env_plan" => {
                let env_name = params
                    .get("env_name")
                    .or_else(|| params.get("env"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing env_name".to_owned()))?;
                let Some(ref toml_cfg) = self.shared.env_toml else {
                    return Err(DaemonError::InvalidInput(
                        "daemon has no --env-toml loaded".to_owned(),
                    ));
                };
                let (bundles, auto_link, allow_v128) = resolve_env_bundle_scope(toml_cfg, env_name)
                    .map_err(DaemonError::InvalidInput)?;
                let available_set: BTreeSet<String> = self
                    .shared
                    .dylink_catalog
                    .available_names()
                    .into_iter()
                    .collect();
                let missing: Vec<String> = bundles
                    .iter()
                    .filter(|b| !available_set.contains(*b))
                    .cloned()
                    .collect();
                Ok(json!({
                    "env": env_name,
                    "bundles": bundles,
                    "missing_bundles": missing,
                    "auto_link": auto_link.unwrap_or(false),
                    "allow_scientific_v128": allow_v128.unwrap_or(false),
                    "supply_bundles": self.shared.supply_bundles,
                }))
            }
            "env_activate" => {
                let sid = require_str(&params, "session_id")?;
                let env_name = params
                    .get("env_name")
                    .or_else(|| params.get("env"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing env_name".to_owned()))?;
                let auto_link = params.get("auto_link").and_then(Value::as_bool);
                self.send_session_op(
                    sid,
                    SessionOp::EnvActivate {
                        env_name: env_name.to_owned(),
                        auto_link,
                    },
                )
                .await
            }
            "list_sessions" => {
                let mut ids: Vec<String> = self.sessions.iter().map(|e| e.key().clone()).collect();
                ids.sort();
                Ok(json!({ "sessions": ids }))
            }
            "create_session" => self.create_session(&params).await,
            "eval" => {
                let sid = require_str(&params, "session_id")?;
                let code = require_str(&params, "code")?;
                let cell_id =
                    match params.get("cell_id") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(v.as_u64().ok_or_else(|| {
                            DaemonError::InvalidInput("invalid cell_id".to_owned())
                        })?),
                    };
                let filename = params
                    .get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or("<cell>")
                    .to_owned();
                let store_history = params
                    .get("store_history")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let silent = params
                    .get("silent")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.send_session_op(
                    sid,
                    SessionOp::Eval {
                        cell_id,
                        code: code.to_owned(),
                        filename,
                        task_id: None,
                        store_history,
                        silent,
                        request_cancel,
                    },
                )
                .await
            }
            "cancel" => {
                let sid = require_str(&params, "session_id")?;
                let cell_id =
                    match params.get("cell_id") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(v.as_u64().ok_or_else(|| {
                            DaemonError::InvalidInput("invalid cell_id".to_owned())
                        })?),
                    };
                let receipt = self.cancel_session(sid, cell_id);
                if receipt.disposition == CancelDisposition::SessionNotFound {
                    return Err(DaemonError::SessionNotFound(sid.to_owned()));
                }
                Ok(serde_json::to_value(receipt).unwrap_or_default())
            }
            "active_cell_id" => {
                let sid = require_str(&params, "session_id")?;
                let handle = self
                    .sessions
                    .get(sid)
                    .map(|e| Arc::clone(e.value()))
                    .ok_or_else(|| DaemonError::SessionNotFound(sid.to_owned()))?;
                Ok(json!({ "cell_id": handle.cancel.active_cell_id() }))
            }
            "install_packages" => {
                let sid = require_str(&params, "session_id")?;
                let packages: Vec<String> = match params.get("packages") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                    Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
                    _ => {
                        return Err(DaemonError::InvalidInput(
                            "missing non-empty packages".to_owned(),
                        ));
                    }
                };
                if packages.is_empty() {
                    return Err(DaemonError::InvalidInput(
                        "packages must not be empty".to_owned(),
                    ));
                }
                let layout = params
                    .get("layout")
                    .and_then(Value::as_str)
                    .unwrap_or("zip")
                    .to_owned();
                if layout != "zip" && layout != "directory" {
                    return Err(DaemonError::InvalidInput(format!(
                        "invalid layout {layout:?} (expected 'zip' or 'directory')"
                    )));
                }
                let offline = params
                    .get("offline")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let precompile_pyc = params
                    .get("precompile_pyc")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                self.send_session_op(
                    sid,
                    SessionOp::InstallPackages {
                        packages,
                        layout,
                        offline,
                        precompile_pyc,
                        request_cancel,
                    },
                )
                .await
            }
            "channel_list" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(sid, SessionOp::ChannelList).await
            }
            "channel_branch" => {
                let sid = require_str(&params, "session_id")?;
                let name = params
                    .get("name")
                    .or_else(|| params.get("new_name"))
                    .or_else(|| params.get("new_channel"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing name".to_owned()))?;
                let parent = params
                    .get("parent")
                    .or_else(|| params.get("source_channel"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let read_only = params
                    .get("read_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.send_session_op(
                    sid,
                    SessionOp::ChannelBranch {
                        name: name.to_owned(),
                        parent,
                        read_only,
                    },
                )
                .await
            }
            "channel_switch" => {
                let sid = require_str(&params, "session_id")?;
                let channel = params
                    .get("channel")
                    .or_else(|| params.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing channel".to_owned()))?;
                self.send_session_op(
                    sid,
                    SessionOp::ChannelSwitch {
                        channel: channel.to_owned(),
                    },
                )
                .await
            }
            "patchfs_list_dir" => {
                let sid = require_str(&params, "session_id")?;
                let path = params
                    .get("dir_path")
                    .or_else(|| params.get("path"))
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_owned();
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let cursor = params
                    .get("cursor")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(256)
                    .clamp(1, 4096);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsListDir {
                        channel,
                        path,
                        cursor,
                        limit,
                    },
                )
                .await
            }
            "patchfs_read_bytes" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsReadBytes {
                        channel,
                        path: path.to_owned(),
                    },
                )
                .await
            }
            "patchfs_upsert_bytes" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let data = if let Some(b64) = params
                    .get("content_base64")
                    .or_else(|| params.get("content_b64"))
                    .or_else(|| params.get("data_b64"))
                    .and_then(Value::as_str)
                {
                    b64_decode(b64).map_err(DaemonError::InvalidInput)?
                } else if let Some(hx) = params.get("data_hex").and_then(Value::as_str) {
                    hex_decode(hx).map_err(DaemonError::InvalidInput)?
                } else if let Some(txt) = params
                    .get("content_utf8")
                    .or_else(|| params.get("content"))
                    .or_else(|| params.get("text"))
                    .and_then(Value::as_str)
                {
                    txt.as_bytes().to_vec()
                } else {
                    return Err(DaemonError::InvalidInput(
                        "missing content_base64/content_b64/data_b64/content_utf8/content"
                            .to_owned(),
                    ));
                };
                let commit_message = params
                    .get("commit_message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsUpsertBytes {
                        channel,
                        path: path.to_owned(),
                        data,
                        commit_message,
                    },
                )
                .await
            }
            "patchfs_move_path" => {
                let sid = require_str(&params, "session_id")?;
                let from_path = params
                    .get("from_path")
                    .or_else(|| params.get("src"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| DaemonError::InvalidInput("missing from_path".to_owned()))?;
                let to_path = params
                    .get("to_path")
                    .or_else(|| params.get("dst"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| DaemonError::InvalidInput("missing to_path".to_owned()))?;
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let commit_message = params
                    .get("commit_message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsMovePath {
                        channel,
                        from_path: from_path.to_owned(),
                        to_path: to_path.to_owned(),
                        commit_message,
                    },
                )
                .await
            }
            "patchfs_diff" => {
                let sid = require_str(&params, "session_id")?;
                let base_channel = params
                    .get("base_channel")
                    .or_else(|| params.get("base"))
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_CHANNEL)
                    .to_owned();
                let branch_channel = params
                    .get("branch_channel")
                    .or_else(|| params.get("branch"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| DaemonError::InvalidInput("missing branch_channel".to_owned()))?
                    .to_owned();
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsDiff {
                        base_channel,
                        branch_channel,
                    },
                )
                .await
            }
            "patchfs_conflicts" => {
                let sid = require_str(&params, "session_id")?;
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let path_prefix = params
                    .get("path_prefix")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsConflicts {
                        channel,
                        path_prefix,
                    },
                )
                .await
            }
            "patchfs_write" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                let data = if let Some(hx) = params
                    .get("data_hex")
                    .or_else(|| params.get("hex"))
                    .and_then(Value::as_str)
                {
                    hex_decode(hx).map_err(DaemonError::InvalidInput)?
                } else {
                    params
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec()
                };
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsWrite {
                        path: path.to_owned(),
                        data,
                    },
                )
                .await
            }
            "patchfs_write_b64" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                let b64 = require_str(&params, "data_b64")?;
                let append = params
                    .get("append")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let data = b64_decode(b64).map_err(DaemonError::InvalidInput)?;
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsWriteB64 {
                        path: path.to_owned(),
                        data,
                        append,
                    },
                )
                .await
            }
            "patchfs_write_batch" => {
                let sid = require_str(&params, "session_id")?;
                let items = params
                    .get("files")
                    .and_then(Value::as_array)
                    .ok_or_else(|| DaemonError::InvalidInput("missing files array".to_owned()))?;
                let mut files = Vec::with_capacity(items.len());
                for item in items {
                    let path = item.get("path").and_then(Value::as_str).ok_or_else(|| {
                        DaemonError::InvalidInput("file entry missing path".to_owned())
                    })?;
                    let data = if let Some(b64) = item.get("data_b64").and_then(Value::as_str) {
                        b64_decode(b64).map_err(DaemonError::InvalidInput)?
                    } else if let Some(hx) = item.get("data_hex").and_then(Value::as_str) {
                        hex_decode(hx).map_err(DaemonError::InvalidInput)?
                    } else {
                        return Err(DaemonError::InvalidInput(
                            "file entry missing data_b64/data_hex".to_owned(),
                        ));
                    };
                    files.push((path.to_owned(), data));
                }
                self.send_session_op(sid, SessionOp::PatchfsWriteBatch { files })
                    .await
            }
            "patchfs_read" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsRead {
                        path: path.to_owned(),
                    },
                )
                .await
            }
            "patchfs_delete" => {
                let sid = require_str(&params, "session_id")?;
                let path = require_str(&params, "path")?;
                let channel = params
                    .get("channel")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                self.send_session_op(
                    sid,
                    SessionOp::PatchfsDelete {
                        channel,
                        path: path.to_owned(),
                    },
                )
                .await
            }
            "link_bundle" => {
                let sid = require_str(&params, "session_id")?;
                let bundle = params
                    .get("bundle")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing bundle".to_owned()))?;
                self.send_session_op(
                    sid,
                    SessionOp::LinkBundle {
                        bundle: bundle.to_owned(),
                    },
                )
                .await
            }
            "link_dylink_bytes" => {
                let sid = require_str(&params, "session_id")?;
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing name".to_owned()))?;
                let wasm_b64 = params
                    .get("wasm_base64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing wasm_base64".to_owned()))?;
                let wasm_bytes = b64_decode(wasm_b64)
                    .map_err(|e| DaemonError::InvalidInput(format!("invalid wasm_base64: {e}")))?;
                let mut extensions = Vec::new();
                if let Some(arr) = params.get("extensions").and_then(Value::as_array) {
                    for item in arr {
                        let pair = item.as_array().ok_or_else(|| {
                            DaemonError::InvalidInput(
                                "extensions entries must be [module_name, init_symbol]".to_owned(),
                            )
                        })?;
                        if pair.len() != 2 {
                            return Err(DaemonError::InvalidInput(
                                "extensions entries must be [module_name, init_symbol]".to_owned(),
                            ));
                        }
                        let (Some(m), Some(sym)) = (pair[0].as_str(), pair[1].as_str()) else {
                            return Err(DaemonError::InvalidInput(
                                "extensions entries must be strings".to_owned(),
                            ));
                        };
                        extensions.push((m.to_owned(), sym.to_owned()));
                    }
                }
                self.send_session_op(
                    sid,
                    SessionOp::LinkDylinkBytes {
                        name: name.to_owned(),
                        wasm_bytes,
                        extensions,
                    },
                )
                .await
            }
            "list_bundles" => {
                let variants = self.shared.dylink_catalog.available_variants();
                if let Some(sid) = params.get("session_id").and_then(Value::as_str) {
                    self.send_session_op(sid, SessionOp::ListBundles { variants })
                        .await
                } else {
                    let available = self.shared.dylink_catalog.available_names();
                    Ok(json!({
                        "available": available,
                        "allowed": available,
                        "variants": variants,
                        "linked": [],
                        "loaded_bundles": [],
                        "supports_dynamic_linking": self.shared.cpython_dyn_bytes.is_some(),
                        "auto_link_enabled": false,
                    }))
                }
            }
            "reset_session" => {
                let sid = require_str(&params, "session_id")?;
                let hard = params.get("hard").and_then(Value::as_bool).unwrap_or(false);
                let clear_namespace = params
                    .get("clear_namespace")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let clear_history = params
                    .get("clear_history")
                    .and_then(Value::as_bool)
                    .unwrap_or(hard);
                let unload_dynamic_bundles = params
                    .get("unload_dynamic_bundles")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.send_session_op(
                    sid,
                    SessionOp::ResetSession {
                        clear_namespace: clear_namespace || hard,
                        hard,
                        clear_history,
                        unload_dynamic_bundles,
                    },
                )
                .await
            }
            "telemetry" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(sid, SessionOp::Telemetry).await
            }
            "patchfs.create_snapshot" | "patchfs_create_snapshot" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(
                    sid,
                    SessionOp::CreateSnapshot {
                        channel: params
                            .get("channel")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        label: params
                            .get("label")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    },
                )
                .await
            }
            "patchfs.list_snapshots" | "patchfs_list_snapshots" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(
                    sid,
                    SessionOp::ListSnapshots {
                        channel: params
                            .get("channel")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    },
                )
                .await
            }
            "patchfs.restore_snapshot" | "patchfs_restore_snapshot" => {
                let sid = require_str(&params, "session_id")?;
                let snapshot = params
                    .get("snapshot_uuid")
                    .or_else(|| params.get("snapshot_id"))
                    .cloned()
                    .ok_or_else(|| {
                        DaemonError::InvalidInput("missing snapshot_uuid or snapshot_id".to_owned())
                    })?;
                let include_inputs = params
                    .get("include_inputs")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.send_session_op(
                    sid,
                    SessionOp::RestoreSnapshot {
                        channel: params
                            .get("channel")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        snapshot,
                        include_inputs,
                    },
                )
                .await
            }
            "patchfs.unapply_change" | "patchfs_unapply_change" => {
                let sid = require_str(&params, "session_id")?;
                let change_id = params
                    .get("change_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::InvalidInput("missing change_id".to_owned()))?;
                self.send_session_op(
                    sid,
                    SessionOp::UnapplyChange {
                        channel: params
                            .get("channel")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        change_id: change_id.to_owned(),
                    },
                )
                .await
            }
            "http_audit_log" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(sid, SessionOp::HttpAuditLog).await
            }
            "describe_permissions" => {
                let sid = require_str(&params, "session_id")?;
                self.send_session_op(sid, SessionOp::DescribePermissions)
                    .await
            }
            "close_session" => {
                let sid = require_str(&params, "session_id")?;
                let closed = self.close_session(sid).await;
                Ok(json!({ "closed": closed }))
            }
            "shutdown" => {
                let _ = self
                    .kill(KillRequest {
                        daemon: true,
                        ..Default::default()
                    })
                    .await?;
                Ok(json!({ "shutting_down": true }))
            }
            other => Err(DaemonError::InvalidInput(format!(
                "unknown method {other:?}"
            ))),
        }
    }
}

fn require_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, DaemonError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| DaemonError::InvalidInput(format!("missing {key}")))
}

struct BuiltSession {
    session_id: String,
    kind: String,
    requested_env: Option<String>,
    linked_bundles: Vec<String>,
    resources: SessionResources,
    receipt: Value,
}

/// P2-2: Deterministically validate session kind, requested environment, and
/// backend Wasm availability BEFORE `acquire_slot_or_evict()` can evict a
/// healthy idle session.
fn validate_create_session_request(
    shared: &DaemonSharedConfig,
    params: &Value,
) -> Result<(), DaemonError> {
    let want_scientific = params
        .get("scientific")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut want_v128 = params
        .get("allow_scientific_v128")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explicit_dyn = params.get("dynamic").and_then(Value::as_bool);
    let startup_bundles_nonempty =
        params
            .get("bundles")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(|v| !v.trim().is_empty())
            });
    let mut auto_link_bundles = params
        .get("auto_link_bundles")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(env_name) = params
        .get("env")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let Some(ref toml_cfg) = shared.env_toml else {
            return Err(DaemonError::InvalidInput(format!(
                "environment {env_name:?} requested but daemon has no --env-toml loaded"
            )));
        };
        let (env_bundles, env_auto_link, env_v128) =
            resolve_env_bundle_scope(toml_cfg, env_name).map_err(DaemonError::InvalidInput)?;
        let available_set: BTreeSet<String> = shared
            .dylink_catalog
            .available_names()
            .into_iter()
            .collect();
        for b in &env_bundles {
            if !available_set.contains(b) {
                return Err(DaemonError::InvalidInput(format!(
                    "environment {env_name:?} requires bundle {b:?} which is not supplied by this daemon (available: {available_set:?})"
                )));
            }
        }
        if let Some(al) = env_auto_link {
            auto_link_bundles = al;
        }
        if env_v128 == Some(true) {
            want_v128 = true;
        }
    }

    let default_kind = if shared.cpython_bytes.is_some()
        || shared.cpython_dyn_bytes.is_some()
        || shared.scientific_bytes.is_some()
        || shared.scientific_simd128_bytes.is_some()
    {
        "cpython"
    } else {
        "composed"
    };
    let kind = params
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or(default_kind);
    match kind {
        "cpython" => {
            let use_dyn = match explicit_dyn {
                Some(v) => v,
                None => {
                    shared.cpython_dyn_bytes.is_some()
                        && (!want_scientific || startup_bundles_nonempty || auto_link_bundles)
                        && !(want_v128
                            && shared.scientific_simd128_bytes.is_some()
                            && !startup_bundles_nonempty
                            && !auto_link_bundles
                            && want_scientific)
                }
            };
            if want_v128 && shared.scientific_simd128_pool.is_none() {
                return Err(DaemonError::InvalidInput(
                    "scientific simd128 disabled by daemon policy (pass --allow-scientific-v128)"
                        .to_owned(),
                ));
            }
            if use_dyn {
                if shared.cpython_dyn_bytes.is_none() {
                    return Err(DaemonError::InvalidInput(
                        "dynamic cpython wasm not configured (pass --cpython-dyn-wasm)".to_owned(),
                    ));
                }
            } else if want_v128 {
                if shared.scientific_simd128_bytes.is_none() {
                    return Err(DaemonError::InvalidInput(
                        "scientific simd128 wasm not configured".to_owned(),
                    ));
                }
            } else if want_scientific {
                if shared.scientific_bytes.is_none() {
                    return Err(DaemonError::InvalidInput(
                        "scientific wasm not configured".to_owned(),
                    ));
                }
            } else if shared.cpython_bytes.is_none() && shared.cpython_dyn_bytes.is_none() {
                return Err(DaemonError::InvalidInput(
                    "cpython wasm not configured".to_owned(),
                ));
            }
            Ok(())
        }
        "composed" => {
            if shared.composed_bytes.is_none() {
                return Err(DaemonError::InvalidInput(
                    "composed wasm not configured".to_owned(),
                ));
            }
            Ok(())
        }
        other => Err(DaemonError::InvalidInput(format!(
            "unknown session kind {other:?}"
        ))),
    }
}

fn build_session_blocking(
    shared: &DaemonSharedConfig,
    params: &Value,
) -> Result<BuiltSession, DaemonError> {
    let want_scientific = params
        .get("scientific")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut want_v128 = params
        .get("allow_scientific_v128")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explicit_dyn = params.get("dynamic").and_then(Value::as_bool);
    let startup_bundles: Vec<String> = params
        .get("bundles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut auto_link_bundles = params
        .get("auto_link_bundles")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut allowed_bundles: Option<BTreeSet<String>> = params
        .get("allowed_bundles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(normalize_bundle_name)
                .collect()
        });
    let requested_env = params
        .get("env")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ref env_name) = requested_env {
        let Some(ref toml_cfg) = shared.env_toml else {
            return Err(DaemonError::InvalidInput(format!(
                "environment {env_name:?} requested but daemon has no --env-toml loaded"
            )));
        };
        let (env_bundles, env_auto_link, env_v128) =
            resolve_env_bundle_scope(toml_cfg, env_name).map_err(DaemonError::InvalidInput)?;
        let available_set: BTreeSet<String> = shared
            .dylink_catalog
            .available_names()
            .into_iter()
            .collect();
        for b in &env_bundles {
            if !available_set.contains(b) {
                return Err(DaemonError::InvalidInput(format!(
                    "environment {env_name:?} requires bundle {b:?} which is not supplied by this daemon (available: {available_set:?})"
                )));
            }
        }
        let env_set: BTreeSet<String> = env_bundles.into_iter().collect();
        allowed_bundles = Some(match allowed_bundles {
            Some(existing) => existing.intersection(&env_set).cloned().collect(),
            None => env_set,
        });
        if let Some(al) = env_auto_link {
            auto_link_bundles = al;
        }
        if env_v128 == Some(true) {
            want_v128 = true;
        }
    }

    let default_kind = if shared.cpython_bytes.is_some()
        || shared.cpython_dyn_bytes.is_some()
        || shared.scientific_bytes.is_some()
        || shared.scientific_simd128_bytes.is_some()
    {
        "cpython"
    } else {
        "composed"
    };
    let kind = params
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or(default_kind)
        .to_owned();

    let sid = params
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| SessionId::generate().as_str().to_owned());
    let channel_name = params
        .get("channel")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CHANNEL)
        .to_owned();
    let tmp = tempfile::tempdir().map_err(|e| DaemonError::Internal(format!("tempdir: {e}")))?;

    let raw_redactions: Vec<String> = params
        .get("redacted_values")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let base_redactor = if raw_redactions.is_empty() {
        SecretVault::empty("default")
            .map_err(|e| DaemonError::Internal(format!("secret vault: {e}")))?
            .redactor()
    } else {
        let mut policy = SecretPolicy::new("parrud")
            .map_err(|e| DaemonError::Internal(format!("secret policy: {e}")))?;
        let mut resolved = BTreeMap::new();
        for (idx, val) in raw_redactions.into_iter().enumerate() {
            let key = format!("DAEMON_SECRET_{idx}");
            let entry = SecretPolicyEntry::new(&key)
                .map_err(|e| DaemonError::Internal(format!("secret entry: {e}")))?;
            policy = policy
                .add_entry(entry)
                .map_err(|e| DaemonError::Internal(format!("add secret entry: {e}")))?;
            resolved.insert(key, SecretValue::new(val.into_bytes()));
        }
        SecretVault::from_resolved_pairs("parrud", &policy, resolved, None)
            .map_err(|e| DaemonError::Internal(format!("secret vault: {e}")))?
            .redactor()
    };
    let session_redactor = SessionRedactor::from_redactor(Arc::clone(&base_redactor));

    let mut resp_supports_dyn = false;
    let mut resp_linked: Vec<String> = Vec::new();
    let mut resp_available: Vec<String> = Vec::new();
    let mut channel_receipt = json!({
        "name": channel_name,
        "channel_id": 1,
        "access_mode": "read_write",
    });

    let backend = match kind.as_str() {
        "cpython" => {
            let use_dyn = match explicit_dyn {
                Some(v) => v,
                None => {
                    shared.cpython_dyn_bytes.is_some()
                        && (!want_scientific || !startup_bundles.is_empty() || auto_link_bundles)
                        && !(want_v128
                            && shared.scientific_simd128_bytes.is_some()
                            && startup_bundles.is_empty()
                            && !auto_link_bundles
                            && want_scientific)
                }
            };
            if want_v128 && shared.scientific_simd128_pool.is_none() {
                return Err(DaemonError::InvalidInput(
                    "scientific simd128 disabled by daemon policy (pass --allow-scientific-v128)"
                        .to_owned(),
                ));
            }
            let (wasm_bytes, use_simd_pool, mount_sci_site) = if use_dyn {
                let bytes = shared.cpython_dyn_bytes.as_ref().ok_or_else(|| {
                    DaemonError::InvalidInput(
                        "dynamic cpython wasm not configured (pass --cpython-dyn-wasm)".to_owned(),
                    )
                })?;
                (Arc::clone(bytes), want_v128, false)
            } else if want_v128 {
                let bytes = shared.scientific_simd128_bytes.as_ref().ok_or_else(|| {
                    DaemonError::InvalidInput("scientific simd128 wasm not configured".to_owned())
                })?;
                (Arc::clone(bytes), true, true)
            } else if want_scientific {
                let bytes = shared.scientific_bytes.as_ref().ok_or_else(|| {
                    DaemonError::InvalidInput("scientific wasm not configured".to_owned())
                })?;
                (Arc::clone(bytes), false, true)
            } else if let Some(bytes) = shared.cpython_bytes.as_ref() {
                (Arc::clone(bytes), false, false)
            } else if let Some(bytes) = shared.cpython_dyn_bytes.as_ref() {
                (Arc::clone(bytes), false, false)
            } else {
                return Err(DaemonError::InvalidInput(
                    "cpython wasm not configured".to_owned(),
                ));
            };

            let pfs_cfg = PatchFsConfig::new(tmp.path().join("patchfs"));
            let mut engine = PatchFsEngine::open_duckdb(pfs_cfg)
                .map_err(|e| DaemonError::Backend(format!("open patchfs: {e}")))?;
            let ch_info = engine
                .create_channel(&channel_name, OsAccessMode::ReadWrite)
                .map_err(|e| DaemonError::Backend(format!("create channel: {e}")))?;
            channel_receipt = json!({
                "name": ch_info.name,
                "channel_id": ch_info.id.get(),
                "access_mode": if ch_info.access == OsAccessMode::ReadOnly { "read_only" } else { "read_write" },
            });

            let selected_pool = if use_simd_pool {
                shared.scientific_simd128_pool.as_ref().ok_or_else(|| {
                    DaemonError::InvalidInput("scientific simd128 pool unavailable".to_owned())
                })?
            } else {
                &shared.pool
            };
            let guest = selected_pool
                .instantiate_cpython(
                    &wasm_bytes,
                    Arc::new(Mutex::new(engine)),
                    ch_info.id,
                    &channel_name,
                    base_redactor,
                )
                .map_err(DaemonError::Backend)?;
            if let Some(stdlib) = &shared.stdlib_bytes {
                guest
                    .mount_stdlib_zip(stdlib)
                    .map_err(|e| DaemonError::Backend(format!("mount stdlib: {e}")))?;
            }
            if mount_sci_site && let Some(sci_zip) = &shared.scientific_site_bytes {
                guest
                    .mount_scientific_site_zip(sci_zip)
                    .map_err(|e| DaemonError::Backend(format!("mount scientific site: {e}")))?;
            }
            if guest.supports_dynamic_linking() {
                guest
                    .configure_dylink_bundles(
                        shared.dylink_catalog.clone(),
                        allowed_bundles.clone(),
                        auto_link_bundles,
                    )
                    .map_err(DaemonError::Backend)?;
                if let Some(ref toml_cfg) = shared.env_toml {
                    guest
                        .apply_env_toml(toml_cfg)
                        .map_err(DaemonError::Backend)?;
                }
                for b in &startup_bundles {
                    guest.link_bundle(b).map_err(DaemonError::Backend)?;
                }
                resp_supports_dyn = true;
                resp_linked = guest.linked_bundles();
                resp_available = guest.available_bundles();
            }
            SessionBackend::Cpython(guest)
        }
        "composed" => {
            let wasm_bytes = shared.composed_bytes.as_ref().ok_or_else(|| {
                DaemonError::InvalidInput("composed wasm not configured".to_owned())
            })?;
            let g = shared
                .pool
                .instantiate_composed(wasm_bytes)
                .map_err(DaemonError::Backend)?;
            SessionBackend::Composed(g)
        }
        other => {
            return Err(DaemonError::InvalidInput(format!(
                "unknown session kind {other:?}"
            )));
        }
    };

    let resp_allowed: Vec<String> = allowed_bundles
        .as_ref()
        .map(|set| set.iter().cloned().collect())
        .unwrap_or_else(|| resp_available.clone());
    let receipt = json!({
        "session_id": sid,
        "kind": kind,
        "channel": channel_name,
        "channel_info": channel_receipt,
        "env": requested_env,
        "supports_dynamic_linking": resp_supports_dyn,
        "linked_bundles": resp_linked,
        "loaded_bundles": resp_linked,
        "available_bundles": resp_available,
        "allowed_bundles": resp_allowed,
        "auto_link_bundles": auto_link_bundles && resp_supports_dyn,
    });

    Ok(BuiltSession {
        session_id: sid,
        kind,
        requested_env: requested_env.clone(),
        linked_bundles: resp_linked,
        resources: SessionResources {
            backend,
            secret_leases: OwnedSecretLease::new(SessionSecretLease::new(
                PatchFsRoSecretOverlay::new(),
            )),
            redactor: session_redactor,
            _tempdir: tmp,
            last_cell_id: 0,
            history_count: 0,
            channel_name,
            active_env: requested_env,
            allowed_bundles: resp_allowed,
            turns_cancelled: 0,
            reset_count: 0,
            total_output_bytes: 0,
        },
        receipt,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_session_actor(
    handle: Arc<SessionHandle>,
    shared: Arc<DaemonSharedConfig>,
    mut rx: mpsc::Receiver<SessionCommand>,
    resources: SessionResources,
    blocking_permits: Arc<Semaphore>,
    cleanup_permits: Arc<Semaphore>,
    audit: AuditWriterHandle,
    _slot_permit: OwnedSemaphorePermit,
    _session_life_guard: SessionLifecycleGuard,
) {
    let mut resources_opt = Some(resources);
    loop {
        let cmd = tokio::select! {
            biased;
            () = handle.lifetime_token.cancelled() => break,
            maybe_cmd = rx.recv() => match maybe_cmd {
                Some(c) => c,
                None => break,
            }
        };
        let SessionCommand { op, reply, _guard } = cmd;
        if handle.cancel.is_closing() {
            drop(_guard);
            let _ = reply.send(Err(DaemonError::SessionClosing(handle.id.clone())));
            break;
        }
        // H6: Reject already-cancelled queued eval commands immediately before acquiring permits.
        if let SessionOp::Eval {
            request_cancel: Some(ref tok),
            ..
        } = op
            && tok.is_cancelled()
        {
            drop(_guard);
            let _ = reply.send(Err(DaemonError::InvalidInput(
                "request cancelled".to_owned(),
            )));
            continue;
        }
        let Some(res) = resources_opt.take() else {
            drop(_guard);
            let _ = reply.send(Err(DaemonError::SessionClosing(handle.id.clone())));
            break;
        };

        // H4: Race `blocking_permits.acquire_owned()` against `lifetime_token.cancelled()`
        // so closing a session waiting for a permit never hangs behind unrelated evals!
        let permit = tokio::select! {
            biased;
            () = handle.lifetime_token.cancelled() => {
                resources_opt = Some(res);
                drop(_guard);
                let _ = reply.send(Err(DaemonError::SessionClosing(handle.id.clone())));
                break;
            }
            acquired = Arc::clone(&blocking_permits).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => {
                    resources_opt = Some(res);
                    drop(_guard);
                    let _ = reply.send(Err(DaemonError::DaemonDraining));
                    break;
                }
            }
        };

        if handle.cancel.is_closing() {
            drop(permit);
            resources_opt = Some(res);
            drop(_guard);
            let _ = reply.send(Err(DaemonError::SessionClosing(handle.id.clone())));
            break;
        }

        // H6: For cancellable evals, wire a request-scoped watcher bound strictly
        // to the exact published `Turn` cell ID of THIS eval (never session-wide!).
        let (cell_tx, cell_rx, req_watcher_token) = if let SessionOp::Eval {
            request_cancel: Some(ref tok),
            ..
        } = op
        {
            let (tx, rx) = tokio::sync::watch::channel::<Option<u64>>(None);
            (Some(tx), Some(rx), Some(tok.clone()))
        } else {
            (None, None, None)
        };
        let cancel_watcher =
            if let (Some(mut rx_cell), Some(req_tok)) = (cell_rx, req_watcher_token) {
                let cancel_handle = handle.cancel.clone();
                Some(tokio::spawn(async move {
                    req_tok.cancelled().await;
                    let assigned = loop {
                        if let Some(id) = *rx_cell.borrow() {
                            break Some(id);
                        }
                        if rx_cell.changed().await.is_err() {
                            break None;
                        }
                    };
                    if let Some(cid) = assigned {
                        let _ = cancel_handle.cancel(Some(cid));
                    }
                }))
            } else {
                None
            };

        let handle_bg = Arc::clone(&handle);
        let shared_bg = Arc::clone(&shared);
        let audit_bg = audit.clone();
        let join_res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            execute_session_op_blocking(&handle_bg, &shared_bg, res, op, &audit_bg, cell_tx)
        })
        .await;

        if let Some(watcher) = cancel_watcher {
            watcher.abort();
        }

        match join_res {
            Ok((returned_res, outcome)) => {
                resources_opt = Some(returned_res);
                // P2-5: Complete activity accounting (`finish_op`) BEFORE delivering reply!
                drop(_guard);
                let _ = reply.send(outcome);
            }
            Err(join_err) => {
                drop(_guard);
                let _ = reply.send(Err(DaemonError::Internal(format!(
                    "session worker panicked: {join_err}"
                ))));
                break;
            }
        }
    }

    // Drain any remaining queued commands cleanly.
    while let Ok(cmd) = rx.try_recv() {
        let SessionCommand { reply, _guard, .. } = cmd;
        drop(_guard);
        let _ = reply.send(Err(DaemonError::SessionClosing(handle.id.clone())));
    }

    // Teardown on cleanup_permits so shutdown/eviction never deadlocks even
    // when all eval permits are saturated!
    if let Some(mut res) = resources_opt.take() {
        let cleanup_permit = cleanup_permits.acquire_owned().await.ok();
        let _ = tokio::task::spawn_blocking(move || {
            let _p = cleanup_permit;
            res.secret_leases.close();
            drop(res);
        })
        .await;
    }
}

fn resolve_target_channel(
    eng: &PatchFsEngine<parru_os::patchfs::DuckDbPatchGraph>,
    default_id: parru_os::patchfs::ChannelId,
    default_name: &str,
    requested: Option<&str>,
) -> Result<(parru_os::patchfs::ChannelId, String), DaemonError> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok((default_id, default_name.to_owned())),
        Some(name) => {
            let info = eng
                .resolve_channel(name)
                .map_err(|e| DaemonError::InvalidInput(format!("channel {name:?}: {e}")))?;
            Ok((info.id, info.name))
        }
    }
}

fn channel_info_json(info: &parru_os::patchfs::ChannelInfo) -> Value {
    json!({
        "name": info.name,
        "channel_id": info.id.get(),
        "access_mode": if info.access == OsAccessMode::ReadOnly { "read_only" } else { "read_write" },
        "parent_channel_id": info.parent_channel.map(parru_os::patchfs::ChannelId::get),
    })
}

fn execute_session_op_blocking(
    handle: &SessionHandle,
    shared: &DaemonSharedConfig,
    mut res: SessionResources,
    op: SessionOp,
    audit: &AuditWriterHandle,
    eval_cell_notify: Option<tokio::sync::watch::Sender<Option<u64>>>,
) -> (SessionResources, Result<Value, DaemonError>) {
    let outcome = match op {
        SessionOp::Eval {
            cell_id,
            code,
            filename,
            task_id,
            store_history,
            silent,
            request_cancel,
        } => {
            let eval_started = Instant::now();
            let assigned = match cell_id {
                None => match res.last_cell_id.checked_add(1) {
                    Some(id) => id,
                    None => {
                        return (
                            res,
                            Err(DaemonError::InvalidInput(
                                "cell ID space exhausted".to_owned(),
                            )),
                        );
                    }
                },
                Some(id) if id > res.last_cell_id => id,
                Some(_) => {
                    return (
                        res,
                        Err(DaemonError::InvalidInput(
                            "cell_id must be positive and increasing".to_owned(),
                        )),
                    );
                }
            };
            res.last_cell_id = assigned;
            let nz_cell = NonZeroU64::new(assigned).expect("assigned cell_id > 0");
            let guest_target = match &res.backend {
                SessionBackend::Cpython(g) => GuestCancelTarget::from_cpython(g.clone()),
                SessionBackend::Composed(g) => GuestCancelTarget::from_composed(g.clone()),
            };
            let turn_io_token = handle.lifetime_token.child_token();
            let turn = Arc::new(Turn::new(
                nz_cell,
                task_id.clone(),
                turn_io_token.clone(),
                guest_target,
            ));
            handle.cancel.publish_turn(Arc::clone(&turn));
            if let Some(tx) = eval_cell_notify {
                let _ = tx.send(Some(assigned));
            }
            if request_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                let _ = turn.cancel_turn(Some(assigned));
            }

            // H5: Transition Pending -> Armed strictly before guest entry. If
            // cancellation already won while Pending, skip invoking guest code!
            let store_gen_before = match &res.backend {
                SessionBackend::Cpython(g) => g.store_generation(),
                SessionBackend::Composed(_) => 0,
            };
            let eval_result = if handle.cancel.is_closing() {
                Err(DaemonError::SessionClosing(handle.id.clone()))
            } else if !turn.try_arm() || turn.is_cancelled() {
                Ok(json!({
                    "session_id": handle.id,
                    "channel": res.channel_name,
                    "cell_id": assigned,
                    "execution_count": res.history_count,
                    "ok": false,
                    "succeeded": false,
                    "cancelled": true,
                    "value": 0,
                    "result_repr": null,
                    "stdout": "",
                    "stderr": "KeyboardInterrupt: cell cancelled",
                    "summary": "cell cancelled",
                    "truncated": false,
                    "store_generation": store_gen_before,
                    "interpreter_reset": false,
                    "elapsed_ns": u64::try_from(eval_started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                    "exception_type": "KeyboardInterrupt",
                    "exception_message": "cell cancelled",
                }))
            } else {
                // H7: Bind Turn::io_token on this blocking worker thread so host
                // HTTP opens, approval waits, and redirects observe cancellation!
                crate::net_http::with_active_turn_io_token(turn_io_token, || match &res.backend {
                    SessionBackend::Cpython(g) => {
                        let before = g.store_generation();
                        match g.eval_cell_named(assigned, &code, &filename) {
                            Ok(out) => {
                                let elapsed_ns = u64::try_from(eval_started.elapsed().as_nanos())
                                    .unwrap_or(u64::MAX);
                                handle.eval_count.fetch_add(1, Ordering::AcqRel);
                                // C4-21: honor `store_history` & `silent` for execution_count.
                                if store_history && !silent {
                                    res.history_count = res.history_count.saturating_add(1);
                                }
                                let reported_exec_count = res.history_count;
                                res.total_output_bytes = res
                                    .total_output_bytes
                                    .saturating_add(out.stdout.len() as u64)
                                    .saturating_add(out.stderr.len() as u64);
                                if let Ok(tel) = g.telemetry() {
                                    handle
                                        .latest_memory_bytes
                                        .store(tel.linear_memory_bytes, Ordering::Release);
                                }
                                let stdout = if silent { String::new() } else { out.stdout };
                                let stderr = if silent { String::new() } else { out.stderr };
                                // C4-21: parse exact Python exception type/message from `out.summary`
                                // (matching `crates/parru-py/src/kernel.rs:1010-1027` 1:1).
                                let (exc_type, exc_msg, cancelled_in_guest) = if out.ok {
                                    (None, None, false)
                                } else {
                                    let (et, em) = match out.summary.split_once(": ") {
                                        Some((t, m)) => (t.to_owned(), m.to_owned()),
                                        None if out.summary.contains("KeyboardInterrupt")
                                            || out.summary.contains("cancelled") =>
                                        {
                                            ("KeyboardInterrupt".to_owned(), out.summary.clone())
                                        }
                                        None => (
                                            "RuntimeError".to_owned(),
                                            if !out.summary.is_empty() {
                                                out.summary.clone()
                                            } else {
                                                stderr.clone()
                                            },
                                        ),
                                    };
                                    let cxl = et == "KeyboardInterrupt"
                                        || out.summary.contains("cancelled");
                                    (Some(et), Some(em), cxl)
                                };
                                // C4-21: `out.summary` carries exact Python `repr(result)` on Ok
                                // (empty for `None`/statements), supporting strings, containers, None, & ints.
                                let result_repr: Option<String> = if out.ok && !silent {
                                    if !out.summary.is_empty() {
                                        Some(out.summary.clone())
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                Ok(json!({
                                    "session_id": handle.id,
                                    "channel": res.channel_name,
                                    "cell_id": out.cell_id,
                                    "execution_count": reported_exec_count,
                                    "ok": out.ok,
                                    "succeeded": out.ok,
                                    "cancelled": cancelled_in_guest,
                                    "value": out.value,
                                    "result_repr": result_repr,
                                    "stdout": stdout,
                                    "stderr": stderr,
                                    "summary": out.summary,
                                    "truncated": out.truncated,
                                    "fuel_consumed": out.fuel_consumed,
                                    "store_generation": g.store_generation(),
                                    "interpreter_reset": before != g.store_generation(),
                                    "elapsed_ns": elapsed_ns,
                                    "exception_type": exc_type,
                                    "exception_message": exc_msg,
                                }))
                            }
                            Err(e) => Err(DaemonError::Backend(e)),
                        }
                    }
                    SessionBackend::Composed(g) => match g.eval_cell_native(assigned, &code) {
                        Ok(Ok(out)) => {
                            let elapsed_ns = u64::try_from(eval_started.elapsed().as_nanos())
                                .unwrap_or(u64::MAX);
                            handle.eval_count.fetch_add(1, Ordering::AcqRel);
                            if store_history && !silent {
                                res.history_count = res.history_count.saturating_add(1);
                            }
                            Ok(json!({
                                "session_id": handle.id,
                                "channel": res.channel_name,
                                "cell_id": out.cell_id,
                                "execution_count": res.history_count,
                                "ok": true,
                                "succeeded": true,
                                "cancelled": false,
                                "value": out.value,
                                "result_repr": if silent { None } else { Some(out.value.to_string()) },
                                "stdout": "",
                                "stderr": "",
                                "summary": out.summary,
                                "truncated": false,
                                "store_generation": 0,
                                "interpreter_reset": false,
                                "elapsed_ns": elapsed_ns,
                                "exception_type": null,
                                "exception_message": null,
                            }))
                        }
                        Ok(Err(msg)) => {
                            let elapsed_ns = u64::try_from(eval_started.elapsed().as_nanos())
                                .unwrap_or(u64::MAX);
                            Ok(json!({
                                "session_id": handle.id,
                                "channel": res.channel_name,
                                "cell_id": assigned,
                                "execution_count": res.history_count,
                                "ok": false,
                                "succeeded": false,
                                "cancelled": false,
                                "value": 0,
                                "result_repr": null,
                                "stdout": "",
                                "stderr": msg,
                                "summary": msg,
                                "truncated": false,
                                "store_generation": 0,
                                "interpreter_reset": false,
                                "elapsed_ns": elapsed_ns,
                                "exception_type": "RuntimeError",
                                "exception_message": msg,
                            }))
                        }
                        Err(e) => Err(DaemonError::Backend(e)),
                    },
                })
            };

            // Linearize cancel vs completion before retiring turn snapshot!
            let won_finish = turn.try_begin_finish();
            if !won_finish {
                turn.wait_signal_published();
                res.turns_cancelled = res.turns_cancelled.saturating_add(1);
            }
            handle.cancel.clear_turn();
            turn.mark_finished();

            let store_gen_after = match &res.backend {
                SessionBackend::Cpython(g) => g.store_generation(),
                SessionBackend::Composed(_) => 0,
            };

            let final_outcome = if !won_finish {
                let elapsed_ns =
                    u64::try_from(eval_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                // Cancel won the race: ALWAYS normalize `ok: false`, `succeeded: false`,
                // `cancelled: true` — including composed/guest interruption errors (`B05`, `P2-7`).
                match eval_result {
                    Ok(mut v) if v.get("ok") == Some(&Value::Bool(false)) => {
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("cancelled".to_owned(), Value::Bool(true));
                            obj.insert("succeeded".to_owned(), Value::Bool(false));
                        }
                        Ok(v)
                    }
                    Err(DaemonError::SessionClosing(sid)) => Err(DaemonError::SessionClosing(sid)),
                    Ok(_) | Err(_) => Ok(json!({
                        "session_id": handle.id,
                        "channel": res.channel_name,
                        "cell_id": assigned,
                        "execution_count": res.history_count,
                        "ok": false,
                        "succeeded": false,
                        "cancelled": true,
                        "value": 0,
                        "result_repr": null,
                        "stdout": "",
                        "stderr": "KeyboardInterrupt: cell cancelled",
                        "summary": "cell cancelled",
                        "truncated": false,
                        "store_generation": store_gen_after,
                        "interpreter_reset": store_gen_after != store_gen_before,
                        "elapsed_ns": elapsed_ns,
                        "exception_type": "KeyboardInterrupt",
                        "exception_message": "cell cancelled",
                    })),
                }
            } else {
                eval_result
            };

            // P2-13: Record `Cancelled` on cancellation, `Error` on Python/composed
            // `ok: false` or backend errors, and `Ok` only when `ok == true`.
            let audit_outcome = if !won_finish {
                AuditOutcome::Cancelled
            } else {
                match &final_outcome {
                    Ok(v) if v.get("cancelled") == Some(&Value::Bool(true)) => {
                        AuditOutcome::Cancelled
                    }
                    Ok(v) if v.get("ok") == Some(&Value::Bool(false)) => AuditOutcome::Error,
                    Ok(_) => AuditOutcome::Ok,
                    Err(_) => AuditOutcome::Error,
                }
            };
            let audit_payload = match &final_outcome {
                Ok(v) => json!({
                    "ok": v.get("ok"),
                    "cancelled": v.get("cancelled"),
                    "truncated": v.get("truncated"),
                    "summary": v.get("summary"),
                }),
                Err(e) => json!({"error": e.to_string()}),
            };
            let _ = audit.try_record(
                ScrubbedEvent::from_raw(
                    AuditEventKind::EvalComplete,
                    audit_outcome,
                    AuditEventContext {
                        session_id: Some(handle.id.clone()),
                        task_id,
                        cell_id: Some(assigned),
                        ..Default::default()
                    },
                    &audit_payload,
                    &res.redactor,
                ),
                res.redactor.inner(),
            );
            final_outcome
        }
        SessionOp::InstallPackages {
            packages,
            layout,
            offline: _offline,
            precompile_pyc: _precompile_pyc,
            request_cancel,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let started = Instant::now();
                let mut distributions: Vec<Value> = Vec::new();
                let mut patchfs_paths: Vec<String> = Vec::new();
                let mut file_count = 0usize;
                let available: BTreeSet<String> = g.available_bundles().into_iter().collect();

                for raw_spec in &packages {
                    if request_cancel
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                    {
                        return (
                            res,
                            Err(DaemonError::InvalidInput(
                                "install_packages cancelled".to_owned(),
                            )),
                        );
                    }
                    let base = raw_spec
                        .split(['=', '<', '>', '!', '~', '[', ';', '@', ' '])
                        .next()
                        .unwrap_or(raw_spec)
                        .trim();
                    let norm = normalize_bundle_name(base);
                    if g.supports_dynamic_linking() && available.contains(&norm) {
                        match g.link_bundle(&norm) {
                            Ok(receipt) => {
                                let mut guard = handle
                                    .loaded_bundles
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                *guard = g.linked_bundles();
                                for zip_p in &receipt.site_zips_mounted {
                                    patchfs_paths.push(zip_p.clone());
                                }
                                let files_added = receipt.site_zips_mounted.len().max(1);
                                file_count += files_added;
                                distributions.push(json!({
                                    "name": norm,
                                    "version": "dylink",
                                    "file_count": files_added,
                                }));
                            }
                            Err(e) => return (res, Err(DaemonError::Backend(e))),
                        }
                    } else {
                        return (
                            res,
                            Err(DaemonError::InvalidInput(format!(
                                "install_packages: {raw_spec:?} is not an available daemon dylink bundle (available: {:?}); pure-Python wheel bootstrap runs via host uv_bootstrap",
                                available
                            ))),
                        );
                    }
                }
                Ok(json!({
                    "session_id": handle.id,
                    "packages": packages,
                    "distributions": distributions,
                    "layout": layout,
                    "patchfs_paths": patchfs_paths,
                    "file_count": file_count,
                    "total_bytes": 0,
                    "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0,
                    "bundle_zip_path": null,
                }))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "install_packages requires a cpython session".to_owned(),
            )),
        },
        SessionOp::ChannelList => match &res.backend {
            SessionBackend::Cpython(g) => {
                let pfs = g.patchfs();
                let eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                eng.list_channels()
                    .map(|chs| {
                        let list: Vec<Value> = chs.iter().map(channel_info_json).collect();
                        json!({ "channels": list, "active_channel": res.channel_name })
                    })
                    .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "channel_list requires a cpython session".to_owned(),
            )),
        },
        SessionOp::ChannelBranch {
            name,
            parent,
            read_only,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let pfs = g.patchfs();
                let mut eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (parent_id, _) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    parent.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                let access = if read_only {
                    OsAccessMode::ReadOnly
                } else {
                    OsAccessMode::ReadWrite
                };
                eng.fork_channel(parent_id, &name, access)
                    .map(|info| channel_info_json(&info))
                    .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "channel_branch requires a cpython session".to_owned(),
            )),
        },
        SessionOp::ChannelSwitch { channel } => match &res.backend {
            SessionBackend::Cpython(g) => match g.rebind_channel_by_name(&channel) {
                Ok(new_id) => {
                    res.channel_name = channel.clone();
                    let pfs = g.patchfs();
                    let eng = pfs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let info_val = eng
                        .get_channel(new_id)
                        .map(|i| channel_info_json(&i))
                        .unwrap_or_else(|_| {
                            json!({"name": channel, "channel_id": new_id.get(), "access_mode": "read_write"})
                        });
                    Ok(info_val)
                }
                Err(e) => Err(DaemonError::Backend(e)),
            },
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "channel_switch requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsListDir {
            channel,
            path,
            cursor,
            limit,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let clean = path.trim_start_matches('/');
                let bp = if clean.is_empty() {
                    parru_os::BytePath::root()
                } else {
                    match parru_os::patchfs::decode_byte_path(clean.as_bytes()) {
                        Ok(bp) => bp,
                        Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                    }
                };
                if !bp.is_root()
                    && let Err(e) = g.fs_acl().enforce_read(&bp)
                {
                    return (res, Err(DaemonError::InvalidInput(e.to_string())));
                }
                let pfs = g.patchfs();
                let eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                eng.list_dir(
                    ch_id,
                    &bp,
                    cursor.as_deref().map(str::as_bytes),
                    limit,
                    &parru_os::CancellationToken::default(),
                )
                .map(|page| {
                    let entries: Vec<Value> = page
                        .entries
                        .iter()
                        .map(|e| {
                            let canonical =
                                parru_os::patchfs::format_canonical_byte_path(&e.path);
                            let kind_str = format!("{:?}", e.stat.kind).to_ascii_lowercase();
                            json!({
                                "name": String::from_utf8_lossy(&e.name),
                                "path": canonical,
                                "kind": kind_str,
                                "size_bytes": e.stat.byte_length,
                                "stat": {
                                    "path": canonical,
                                    "kind": kind_str,
                                    "byte_length": e.stat.byte_length,
                                    "latest_change": e.stat.latest_change.to_hex(),
                                    "modified_unix_ns": e.stat.modified_unix_ns,
                                    "has_conflicts": e.stat.has_conflicts,
                                },
                            })
                        })
                        .collect();
                    json!({
                        "channel": ch_name,
                        "dir_path": path,
                        "path": path,
                        "entries": entries,
                        "next_cursor": page.next_cursor.map(|c| String::from_utf8_lossy(&c).into_owned()),
                    })
                })
                .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_list_dir requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsReadBytes { channel, path } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let clean = path.trim_start_matches('/');
                let bp = match parru_os::patchfs::decode_byte_path(clean.as_bytes()) {
                    Ok(bp) => bp,
                    Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                };
                if let Err(e) = g.fs_acl().enforce_read(&bp) {
                    return (res, Err(DaemonError::InvalidInput(e.to_string())));
                }
                let pfs = g.patchfs();
                let eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                eng.read_bytes(ch_id, &bp, &parru_os::CancellationToken::default())
                    .map(|bytes| {
                        use base64::Engine as _;
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                        let utf8 = String::from_utf8(bytes.clone()).ok();
                        json!({
                            "channel": ch_name,
                            "path": path,
                            "byte_length": bytes.len(),
                            "size_bytes": bytes.len(),
                            "content_base64": b64,
                            "content_b64": b64,
                            "content_utf8": utf8,
                            "data_hex": hex_encode(&bytes),
                        })
                    })
                    .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_read_bytes requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsUpsertBytes {
            channel,
            path,
            data,
            commit_message,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                if PatchFsRoSecretOverlay::is_protected_path(&path) {
                    return (
                        res,
                        Err(DaemonError::InvalidInput(format!(
                            "EROFS: cannot modify protected secret path {path:?}"
                        ))),
                    );
                }
                let clean = path.trim_start_matches('/');
                let bp = match parru_os::patchfs::decode_byte_path(clean.as_bytes()) {
                    Ok(bp) => bp,
                    Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                };
                if let Err(e) = g.fs_acl().enforce_write(&bp) {
                    return (res, Err(DaemonError::InvalidInput(e.to_string())));
                }
                let pfs = g.patchfs();
                let mut eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                let mut meta = parru_os::patchfs::ChangeMetadata::default();
                if let Some(msg) = commit_message {
                    meta.commit_message = Some(msg);
                }
                eng.upsert_path(
                    ch_id,
                    &bp,
                    &data,
                    meta,
                    &parru_os::CancellationToken::default(),
                )
                .map(|chg| {
                    json!({
                        "channel": ch_name,
                        "path": path,
                        "written_bytes": data.len(),
                        "change_id": chg.id.to_hex(),
                    })
                })
                .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_upsert_bytes requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsMovePath {
            channel,
            from_path,
            to_path,
            commit_message,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                if PatchFsRoSecretOverlay::is_protected_path(&from_path)
                    || PatchFsRoSecretOverlay::is_protected_path(&to_path)
                {
                    return (
                        res,
                        Err(DaemonError::InvalidInput(
                            "EROFS: cannot move protected /secrets/** path".to_owned(),
                        )),
                    );
                }
                let from_bp = match parru_os::patchfs::decode_byte_path(
                    from_path.trim_start_matches('/').as_bytes(),
                ) {
                    Ok(bp) => bp,
                    Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                };
                let to_bp = match parru_os::patchfs::decode_byte_path(
                    to_path.trim_start_matches('/').as_bytes(),
                ) {
                    Ok(bp) => bp,
                    Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                };
                if let Err(e) = g.fs_acl().enforce_move(&from_bp, &to_bp) {
                    return (res, Err(DaemonError::InvalidInput(e.to_string())));
                }
                let pfs = g.patchfs();
                let mut eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                let mut meta = parru_os::patchfs::ChangeMetadata::default();
                if let Some(msg) = commit_message {
                    meta.commit_message = Some(msg);
                }
                eng.move_path(
                    ch_id,
                    &from_bp,
                    &to_bp,
                    meta,
                    &parru_os::CancellationToken::default(),
                )
                .map(|chg| {
                    json!({
                        "channel": ch_name,
                        "from_path": from_path,
                        "to_path": to_path,
                        "change_id": chg.id.to_hex(),
                    })
                })
                .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_move_path requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsDiff {
            base_channel,
            branch_channel,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let pfs = g.patchfs();
                let eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let base_info = match eng.resolve_channel(&base_channel) {
                    Ok(i) => i,
                    Err(e) => {
                        return (
                            res,
                            Err(DaemonError::InvalidInput(format!(
                                "base channel {base_channel:?}: {e}"
                            ))),
                        );
                    }
                };
                let branch_info = match eng.resolve_channel(&branch_channel) {
                    Ok(i) => i,
                    Err(e) => {
                        return (
                            res,
                            Err(DaemonError::InvalidInput(format!(
                                "branch channel {branch_channel:?}: {e}"
                            ))),
                        );
                    }
                };
                eng.diff_channels(base_info.id, branch_info.id)
                    .map(|entries| {
                        let out: Vec<Value> = entries
                            .iter()
                            .map(|e| {
                                json!({
                                    "path": parru_os::patchfs::format_canonical_byte_path(&e.path),
                                    "kind": format!("{:?}", e.kind).to_ascii_lowercase(),
                                    "base_change": e.base_change.map(|c| c.to_hex()),
                                    "branch_change": e.branch_change.map(|c| c.to_hex()),
                                    "base_bytes": e.base_bytes,
                                    "branch_bytes": e.branch_bytes,
                                })
                            })
                            .collect();
                        json!({
                            "base_channel": base_channel,
                            "branch_channel": branch_channel,
                            "entries": out,
                        })
                    })
                    .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_diff requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsConflicts {
            channel,
            path_prefix,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let prefix_bp = match path_prefix.as_deref().map(|s| s.trim_start_matches('/')) {
                    None | Some("") => None,
                    Some(p) => match parru_os::patchfs::decode_byte_path(p.as_bytes()) {
                        Ok(bp) => Some(bp),
                        Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                    },
                };
                let pfs = g.patchfs();
                let eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                eng.list_conflicts(
                    ch_id,
                    prefix_bp.as_ref(),
                    &parru_os::CancellationToken::default(),
                )
                .map(|conflicts| {
                    use base64::Engine as _;
                    let out: Vec<Value> = conflicts
                        .iter()
                        .map(|c| {
                            let sides: Vec<Value> = c
                                .sides
                                .iter()
                                .map(|s| {
                                    json!({
                                        "change_id": s.change_id.to_hex(),
                                        "preview_base64": base64::engine::general_purpose::STANDARD
                                            .encode(&s.preview_bytes),
                                        "total_bytes": s.total_bytes,
                                    })
                                })
                                .collect();
                            json!({
                                "conflict_id": c.conflict_id,
                                "path": parru_os::patchfs::format_canonical_byte_path(&c.path),
                                "kind": format!("{:?}", c.kind).to_ascii_lowercase(),
                                "byte_offset": c.byte_offset,
                                "sides": sides,
                            })
                        })
                        .collect();
                    json!({ "channel": ch_name, "conflicts": out })
                })
                .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_conflicts requires a cpython session".to_owned(),
            )),
        },
        SessionOp::EnvActivate {
            env_name,
            auto_link,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let Some(ref toml_cfg) = shared.env_toml else {
                    return (
                        res,
                        Err(DaemonError::InvalidInput(
                            "daemon has no --env-toml loaded".to_owned(),
                        )),
                    );
                };
                let (bundles, env_auto_link, _) =
                    match resolve_env_bundle_scope(toml_cfg, &env_name) {
                        Ok(v) => v,
                        Err(e) => return (res, Err(DaemonError::InvalidInput(e))),
                    };
                let allowed_set: BTreeSet<String> = bundles.iter().cloned().collect();
                let eff_auto = auto_link.or(env_auto_link).unwrap_or(false);
                if g.supports_dynamic_linking() {
                    if let Err(e) = g.configure_dylink_bundles(
                        shared.dylink_catalog.clone(),
                        Some(allowed_set),
                        eff_auto,
                    ) {
                        return (res, Err(DaemonError::Backend(e)));
                    }
                    if let Err(e) = g.apply_env_toml(toml_cfg) {
                        return (res, Err(DaemonError::Backend(e)));
                    }
                }
                res.active_env = Some(env_name.clone());
                res.allowed_bundles = bundles.clone();
                Ok(json!({
                    "session_id": handle.id,
                    "env": env_name,
                    "allowed_bundles": bundles,
                    "auto_link_enabled": eff_auto && g.supports_dynamic_linking(),
                }))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "env_activate requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsWrite { path, data } => match &res.backend {
            SessionBackend::Cpython(g) => g
                .write_workspace_file(&path, &data)
                .map(|()| json!({ "written_bytes": data.len() }))
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_write requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsWriteB64 { path, data, append } => match &res.backend {
            SessionBackend::Cpython(g) => {
                if append {
                    const MAX_APPEND_BYTES: usize = 64 * 1024 * 1024;
                    g.append_workspace_file(&path, &data, MAX_APPEND_BYTES)
                        .map(|written_bytes| json!({ "written_bytes": written_bytes }))
                        .map_err(DaemonError::Backend)
                } else {
                    g.write_workspace_file(&path, &data)
                        .map(|()| json!({ "written_bytes": data.len() }))
                        .map_err(DaemonError::Backend)
                }
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_write_b64 requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsWriteBatch { files } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let total_bytes: usize = files.iter().map(|(_, b)| b.len()).sum();
                let borrowed: Vec<(&str, &[u8])> = files
                    .iter()
                    .map(|(p, b)| (p.as_str(), b.as_slice()))
                    .collect();
                g.write_workspace_files(&borrowed)
                    .map(|count| json!({ "file_count": count, "written_bytes": total_bytes }))
                    .map_err(DaemonError::Backend)
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_write_batch requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsRead { path } => match &res.backend {
            SessionBackend::Cpython(g) => g
                .read_workspace_file(&path)
                .map(|bytes| {
                    json!({
                        "size_bytes": bytes.len(),
                        "data_hex": hex_encode(&bytes),
                    })
                })
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_read requires a cpython session".to_owned(),
            )),
        },
        SessionOp::PatchfsDelete { channel, path } => match &res.backend {
            SessionBackend::Cpython(g) => {
                if PatchFsRoSecretOverlay::is_protected_path(&path) {
                    return (
                        res,
                        Err(DaemonError::InvalidInput(format!(
                            "EROFS: cannot delete protected secret path {path:?}"
                        ))),
                    );
                }
                let clean = path.trim_start_matches('/');
                let bp = match parru_os::patchfs::decode_byte_path(clean.as_bytes()) {
                    Ok(bp) => bp,
                    Err(e) => return (res, Err(DaemonError::InvalidInput(e.to_string()))),
                };
                if let Err(e) = g.fs_acl().enforce_write(&bp) {
                    return (res, Err(DaemonError::InvalidInput(e.to_string())));
                }
                let pfs = g.patchfs();
                let mut eng = pfs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (ch_id, ch_name) = match resolve_target_channel(
                    &eng,
                    g.channel_id(),
                    &res.channel_name,
                    channel.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(e) => return (res, Err(e)),
                };
                eng.delete_path(
                    ch_id,
                    &bp,
                    parru_os::patchfs::ChangeMetadata::default(),
                    &parru_os::CancellationToken::default(),
                )
                .map(|chg| {
                    json!({
                        "deleted": true,
                        "channel": ch_name,
                        "path": path,
                        "change_id": chg.id.to_hex(),
                    })
                })
                .map_err(|e| DaemonError::Backend(e.to_string()))
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs_delete requires a cpython session".to_owned(),
            )),
        },
        SessionOp::LinkBundle { bundle } => match &res.backend {
            SessionBackend::Cpython(g) => match g.link_bundle(&bundle) {
                Ok(receipt) => {
                    let mut guard = handle
                        .loaded_bundles
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = g.linked_bundles();
                    serde_json::to_value(receipt)
                        .map_err(|e| DaemonError::Internal(format!("serialize receipt: {e}")))
                }
                Err(e) => Err(DaemonError::Backend(e)),
            },
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "link_bundle requires a cpython dynamic session".to_owned(),
            )),
        },
        SessionOp::LinkDylinkBytes {
            name,
            wasm_bytes,
            extensions,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                match g.link_dylink_bytes(&name, &wasm_bytes, &extensions) {
                    Ok(receipt) => {
                        let mut guard = handle
                            .loaded_bundles
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *guard = g.linked_bundles();
                        serde_json::to_value(receipt)
                            .map_err(|e| DaemonError::Internal(format!("serialize receipt: {e}")))
                    }
                    Err(e) => Err(DaemonError::Backend(e)),
                }
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "link_dylink_bytes requires a cpython dynamic session".to_owned(),
            )),
        },
        SessionOp::ListBundles { variants } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let linked = g.linked_bundles();
                Ok(json!({
                    "session_id": handle.id,
                    "available": g.available_bundles(),
                    "allowed": res.allowed_bundles,
                    "variants": variants,
                    "linked": linked,
                    "loaded_bundles": linked,
                    "supports_dynamic_linking": g.supports_dynamic_linking(),
                    "auto_link_enabled": g.auto_link_enabled(),
                }))
            }
            SessionBackend::Composed(_) => Ok(json!({
                "session_id": handle.id,
                "available": [],
                "allowed": [],
                "variants": variants,
                "linked": [],
                "loaded_bundles": [],
                "supports_dynamic_linking": false,
                "auto_link_enabled": false,
            })),
        },
        SessionOp::ResetSession {
            clear_namespace,
            hard,
            clear_history,
            unload_dynamic_bundles,
        } => {
            let status = match &res.backend {
                SessionBackend::Cpython(g) => g.reset_state(
                    clear_namespace || hard || clear_history || unload_dynamic_bundles,
                ),
                SessionBackend::Composed(g) => g.reset_state(clear_namespace || hard),
            };
            match status {
                Ok(code) => {
                    res.reset_count = res.reset_count.saturating_add(1);
                    if let SessionBackend::Cpython(g) = &res.backend
                        && let Ok(t) = g.telemetry()
                    {
                        Ok(json!({
                            "status": code,
                            "session_id": handle.id,
                            "channel": res.channel_name,
                            "hard": hard,
                            "clear_history": clear_history,
                            "unload_dynamic_bundles": unload_dynamic_bundles,
                            "warm_store_uptime_ns": t.uptime_ns,
                            "uptime_ns": t.uptime_ns,
                            "cells_executed": t.cells_executed,
                            "turns_cancelled": res.turns_cancelled,
                            "output_truncated": t.output_truncated,
                            "truncated_cell_count": t.truncated_cell_count,
                            "store_generation": t.store_generation,
                            "reset_count": res.reset_count,
                            "total_fuel_consumed": 0,
                            "total_output_bytes": res.total_output_bytes,
                            "linear_memory_bytes": t.linear_memory_bytes,
                            "linear_memory_limit_bytes": t.linear_memory_limit_bytes,
                            "allowed_bundles": res.allowed_bundles,
                            "loaded_bundles": g.linked_bundles(),
                        }))
                    } else {
                        Ok(json!({
                            "status": code,
                            "session_id": handle.id,
                            "channel": res.channel_name,
                            "reset_count": res.reset_count,
                        }))
                    }
                }
                Err(e) => Err(DaemonError::Backend(e)),
            }
        }
        SessionOp::Telemetry => match &res.backend {
            SessionBackend::Cpython(g) => g
                .telemetry()
                .map(|t| {
                    handle
                        .latest_memory_bytes
                        .store(t.linear_memory_bytes, Ordering::Release);
                    json!({
                        "session_id": handle.id,
                        "channel": res.channel_name,
                        "warm_store_uptime_ns": t.uptime_ns,
                        "uptime_ns": t.uptime_ns,
                        "cells_executed": t.cells_executed,
                        "turns_cancelled": res.turns_cancelled,
                        "last_value": t.last_value,
                        "linear_memory_bytes": t.linear_memory_bytes,
                        "linear_memory_limit_bytes": t.linear_memory_limit_bytes,
                        "peak_linear_memory_bytes": t.peak_linear_memory_bytes,
                        "heap_allocated_bytes": t.heap_allocated_bytes,
                        "heap_capacity_bytes": t.heap_capacity_bytes,
                        "output_truncated": t.output_truncated,
                        "truncated_cell_count": t.truncated_cell_count,
                        "store_generation": t.store_generation,
                        "reset_count": res.reset_count,
                        "total_fuel_consumed": 0,
                        "total_output_bytes": res.total_output_bytes,
                        "allowed_bundles": res.allowed_bundles,
                        "loaded_bundles": g.linked_bundles(),
                    })
                })
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(g) => g
                .telemetry_native()
                .map(|t| {
                    handle
                        .latest_memory_bytes
                        .store(t.linear_memory_bytes, Ordering::Release);
                    json!({
                        "session_id": handle.id,
                        "channel": res.channel_name,
                        "warm_store_uptime_ns": t.uptime_ns,
                        "uptime_ns": t.uptime_ns,
                        "cells_executed": t.cells_executed,
                        "turns_cancelled": res.turns_cancelled,
                        "last_value": t.last_value,
                        "linear_memory_bytes": t.linear_memory_bytes,
                        "linear_memory_limit_bytes": 0,
                        "output_truncated": false,
                        "truncated_cell_count": 0,
                        "store_generation": 0,
                        "reset_count": res.reset_count,
                        "total_fuel_consumed": 0,
                        "total_output_bytes": res.total_output_bytes,
                        "allowed_bundles": [],
                        "loaded_bundles": [],
                        "arena_count": t.arenas.len(),
                    })
                })
                .map_err(DaemonError::Backend),
        },
        SessionOp::CreateSnapshot { channel, label } => match &res.backend {
            SessionBackend::Cpython(g) => g
                .create_snapshot(channel.as_deref(), label)
                .map(|snap| snap.to_json_value())
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs.create_snapshot requires a cpython session".to_owned(),
            )),
        },
        SessionOp::ListSnapshots { channel } => match &res.backend {
            SessionBackend::Cpython(g) => g
                .list_snapshots(channel.as_deref())
                .map(|snaps| {
                    json!({
                        "snapshots": snaps
                            .iter()
                            .map(parru_os::patchfs::SnapshotInfo::to_json_value)
                            .collect::<Vec<_>>(),
                    })
                })
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs.list_snapshots requires a cpython session".to_owned(),
            )),
        },
        SessionOp::RestoreSnapshot {
            channel,
            snapshot,
            include_inputs,
        } => match &res.backend {
            SessionBackend::Cpython(g) => {
                let restored = match &snapshot {
                    Value::String(id) if !id.trim().is_empty() => {
                        g.restore_snapshot(channel.as_deref(), id, include_inputs)
                    }
                    _ => match snapshot.as_u64() {
                        Some(seq) => {
                            g.restore_snapshot_by_id(channel.as_deref(), seq, include_inputs)
                        }
                        None => Err("invalid snapshot ID".to_owned()),
                    },
                };
                restored
                    .map(|report| report.to_json_value())
                    .map_err(DaemonError::Backend)
            }
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs.restore_snapshot requires a cpython session".to_owned(),
            )),
        },
        SessionOp::UnapplyChange { channel, change_id } => match &res.backend {
            SessionBackend::Cpython(g) => g
                .unapply_change_hex(channel.as_deref(), &change_id)
                .map(|outcome| outcome.to_json_value())
                .map_err(DaemonError::Backend),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "patchfs.unapply_change requires a cpython session".to_owned(),
            )),
        },
        SessionOp::HttpAuditLog => match &res.backend {
            SessionBackend::Cpython(g) => Ok(json!({ "entries": g.http_audit_log() })),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "http_audit_log requires a cpython session".to_owned(),
            )),
        },
        SessionOp::DescribePermissions => match &res.backend {
            SessionBackend::Cpython(g) => Ok(g.describe_permissions().to_json_value()),
            SessionBackend::Composed(_) => Err(DaemonError::InvalidInput(
                "describe_permissions requires a cpython session".to_owned(),
            )),
        },
    };
    (res, outcome)
}

// ---------------------------------------------------------------------------
// Preserved Utility Codecs & Env Bundle Scope Resolver
// ---------------------------------------------------------------------------

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex utf-8".to_owned())?;
        let val = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte {s:?}"))?;
        out.push(val);
    }
    Ok(out)
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_pad = false;
    for b in input.bytes() {
        if b == b'\r' || b == b'\n' || b == b' ' || b == b'\t' {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err("invalid base64: data after padding".to_owned());
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte: 0x{b:02x}")),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub type EnvBundleScope = (Vec<String>, Option<bool>, Option<bool>);

pub fn resolve_env_bundle_scope(
    toml_cfg: &ParruEnvToml,
    env_name: &str,
) -> Result<EnvBundleScope, String> {
    let mut visiting = BTreeSet::new();
    let mut chain = Vec::new();
    fn walk<'a>(
        envs: &'a BTreeMap<String, crate::uv_env::ParruEnvSection>,
        name: &str,
        visiting: &mut BTreeSet<String>,
        chain: &mut Vec<&'a crate::uv_env::ParruEnvSection>,
    ) -> Result<(), String> {
        if !visiting.insert(name.to_owned()) {
            return Err(format!("cyclic environment `extends` involving {name:?}"));
        }
        let spec = envs
            .get(name)
            .ok_or_else(|| format!("unknown environment {name:?}"))?;
        if let Some(parent) = &spec.extends {
            walk(envs, parent, visiting, chain)?;
        }
        visiting.remove(name);
        chain.push(spec);
        Ok(())
    }
    walk(&toml_cfg.envs, env_name, &mut visiting, &mut chain)?;
    let mut bundles = BTreeSet::new();
    let mut auto_link = None;
    let mut allow_v128 = None;
    for layer in chain {
        for b in &layer.bundles {
            bundles.insert(normalize_bundle_name(b));
        }
        if layer.auto_link.is_some() {
            auto_link = layer.auto_link;
        }
        if layer.allow_scientific_v128.is_some() {
            allow_v128 = layer.allow_scientific_v128;
        }
    }
    Ok((
        resolve_native_bundle_closure(&bundles),
        auto_link,
        allow_v128,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn packed_activity_cas_prevents_evict_vs_admit_race() {
        let word = pack_activity(SessionActivityState::Idle, 0, 42);
        let (st, cnt, lru) = unpack_activity(word);
        assert_eq!(st, SessionActivityState::Idle);
        assert_eq!(cnt, 0);
        assert_eq!(lru, 42);

        let atom = AtomicU64::new(word);
        // Simulate admit winning CAS Idle(0,42) -> Running(1,42).
        let running = pack_activity(SessionActivityState::Running, 1, 42);
        assert!(
            atom.compare_exchange(word, running, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        );
        // Competing eviction using observed idle word MUST fail!
        let evicting = pack_activity(SessionActivityState::Evicting, 0, 42);
        assert!(
            atom.compare_exchange(word, evicting, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        );
    }

    #[test]
    fn hex_and_b64_codecs_roundtrip() {
        let all: Vec<u8> = (0u8..=255).collect();
        assert_eq!(hex_decode(&hex_encode(&all)).unwrap(), all);
        assert!(hex_decode("abc").is_err());
        assert_eq!(b64_decode("YWJj").unwrap(), b"abc");
        assert!(b64_decode("YQ==AA").is_err());
    }

    #[test]
    fn resolve_env_bundle_scope_inheritance_and_cycle_rejection() {
        let raw = r#"
[envs.base]
bundles = ["numpy"]
auto-link = true
allow-scientific-v128 = false

[envs.child]
extends = "base"
bundles = ["scipy"]
allow-scientific-v128 = true

[envs.cyc_a]
extends = "cyc_b"

[envs.cyc_b]
extends = "cyc_a"
"#;
        let toml_cfg = ParruEnvToml::parse_str(raw, PathBuf::from("."), None).expect("parse toml");
        let (bundles, al, v128) = resolve_env_bundle_scope(&toml_cfg, "child").unwrap();
        assert!(bundles.contains(&"numpy".to_owned()));
        assert!(bundles.contains(&"scipy".to_owned()));
        assert_eq!(al, Some(true));
        assert_eq!(v128, Some(true));
        assert!(resolve_env_bundle_scope(&toml_cfg, "cyc_a").is_err());
    }
}
