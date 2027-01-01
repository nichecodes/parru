//! Phase 1 warm `Store` session registry scaffold.
//!
//! Parru makes long-lived warm Wasm64 `Store`s a first-class lifecycle mode
//! shared by both the host-side terminal IPython frontend and stateless
//! FastMCP (`>= 2026-07-28`) clients. This module manages:
//!
//! - Explicit host-managed [`SessionId`] handles and bounded registry capacity
//! - Bound patch-FS [`ChannelBinding`] tokens (including stateless revision
//!   verification and `%parru_channel` rebinding while idle)
//! - Per-turn [`RunLimits`] replenishment capped by each session's hard ceiling
//! - Non-destructive per-turn [`RunCancellation`] tokens + optional Wasmtime
//!   [`Engine`] epoch interruption (so host `Ctrl+C` interrupts an active cell
//!   without tearing down the warm `Store`)
//! - Explicit bundle allowlist tracking, reset semantics, drop-safe turn
//!   leases, and deterministic idle-session eviction.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
    fmt,
    fs::File,
    io::Read,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use wasmtime::Engine;

use crate::{RunCancellation, RunFailureKind, RunLimits, secrets::Redactor};

const MAX_SESSION_ID_LEN: usize = 128;
const MAX_CHANNEL_NAME_LEN: usize = 128;
const MAX_REVISION_TOKEN_LEN: usize = 128;
const MAX_BUNDLE_NAME_LEN: usize = 64;

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Explicit host-managed identifier addressing a live warm `Store` session.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct SessionId(String);

impl SessionId {
    /// Generate a fresh unique session identifier (`sess-<32 lowercase hex>`).
    pub fn generate() -> Self {
        let mut entropy = [0u8; 16];
        if let Ok(mut urandom) = File::open("/dev/urandom") {
            let _ = urandom.read_exact(&mut entropy);
        }
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);

        let mut hasher = Sha256::new();
        hasher.update(entropy);
        hasher.update(seq.to_le_bytes());
        hasher.update(pid.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        let digest = hasher.finalize();

        let mut token = String::with_capacity(5 + 32);
        token.push_str("sess-");
        for byte in &digest[..16] {
            let _ = fmt::Write::write_fmt(&mut token, format_args!("{byte:02x}"));
        }
        Self(token)
    }

    /// Validate an externally supplied explicit `session_id` token (e.g. from
    /// stateless FastMCP `>= 2026-07-28` or host IPython attach).
    pub fn parse(raw: &str) -> Result<Self, WarmSessionError> {
        if raw.is_empty()
            || raw.len() > MAX_SESSION_ID_LEN
            || !raw
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(WarmSessionError::InvalidSessionId);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for SessionId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Explicit patch-FS channel and optional revision binding attached to a warm
/// session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelBinding {
    pub channel_name: String,
    pub revision_token: Option<String>,
    pub read_only: bool,
}

impl ChannelBinding {
    pub fn writable(channel_name: impl Into<String>) -> Result<Self, WarmSessionError> {
        let binding = Self {
            channel_name: channel_name.into(),
            revision_token: None,
            read_only: false,
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn read_only(channel_name: impl Into<String>) -> Result<Self, WarmSessionError> {
        let binding = Self {
            channel_name: channel_name.into(),
            revision_token: None,
            read_only: true,
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn with_revision(
        mut self,
        revision_token: impl Into<String>,
    ) -> Result<Self, WarmSessionError> {
        self.revision_token = Some(revision_token.into());
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), WarmSessionError> {
        if self.channel_name.is_empty()
            || self.channel_name.len() > MAX_CHANNEL_NAME_LEN
            || self.channel_name.starts_with('/')
            || self.channel_name.ends_with('/')
            || self.channel_name.contains("..")
            || !self.channel_name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
            })
        {
            return Err(WarmSessionError::InvalidChannelBinding(
                "channel name must be 1..=128 safe ASCII path-segment characters without '..'",
            ));
        }
        if let Some(revision) = &self.revision_token
            && (revision.is_empty()
                || revision.len() > MAX_REVISION_TOKEN_LEN
                || !revision.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
                }))
        {
            return Err(WarmSessionError::InvalidChannelBinding(
                "revision token must be 1..=128 ASCII identifier characters",
            ));
        }
        Ok(())
    }
}

/// Host frontend / control-plane client owning or attaching to a warm session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionClientKind {
    HostTerminalIpython,
    StatelessFastMcp,
    PythonSdk,
}

/// Immutable policy configuration governing a warm session's lifetime.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    pub default_turn_limits: RunLimits,
    pub max_turn_limits: RunLimits,
    pub channel: ChannelBinding,
    pub allowed_bundles: BTreeSet<String>,
    pub idle_timeout: Duration,
    pub client: SessionClientKind,
}

impl SessionConfig {
    pub fn new(channel: ChannelBinding, client: SessionClientKind) -> Self {
        let default_turn_limits = RunLimits::default();
        let max_turn_limits = RunLimits {
            memory_bytes_total: default_turn_limits.memory_bytes_total.saturating_mul(2),
            wall_time: default_turn_limits.wall_time.saturating_mul(5),
            fuel: default_turn_limits.fuel.saturating_mul(5),
            output_bytes_total: default_turn_limits.output_bytes_total.saturating_mul(4),
            ..default_turn_limits.clone()
        };
        Self {
            default_turn_limits,
            max_turn_limits,
            channel,
            allowed_bundles: BTreeSet::new(),
            idle_timeout: Duration::from_secs(300),
            client,
        }
    }

    pub fn allow_bundle(mut self, bundle: impl Into<String>) -> Result<Self, WarmSessionError> {
        let bundle = bundle.into();
        validate_bundle_name(&bundle)?;
        self.allowed_bundles.insert(bundle);
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), WarmSessionError> {
        self.default_turn_limits
            .validate()
            .map_err(WarmSessionError::InvalidSessionConfig)?;
        self.max_turn_limits
            .validate()
            .map_err(WarmSessionError::InvalidSessionConfig)?;
        self.channel.validate()?;
        if self.idle_timeout.is_zero() {
            return Err(WarmSessionError::InvalidSessionConfig(
                "session idle timeout must be non-zero",
            ));
        }
        for bundle in &self.allowed_bundles {
            validate_bundle_name(bundle)?;
        }
        ensure_limits_within_ceiling(&self.default_turn_limits, &self.max_turn_limits).map_err(
            |_| {
                WarmSessionError::InvalidSessionConfig(
                    "default turn limits exceed session max_turn_limits ceiling",
                )
            },
        )?;
        Ok(())
    }
}

fn validate_bundle_name(name: &str) -> Result<(), WarmSessionError> {
    if name.is_empty()
        || name.len() > MAX_BUNDLE_NAME_LEN
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        return Err(WarmSessionError::InvalidBundleName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn ensure_limits_within_ceiling(
    requested: &RunLimits,
    ceiling: &RunLimits,
) -> Result<(), WarmSessionError> {
    requested
        .validate()
        .map_err(WarmSessionError::InvalidSessionConfig)?;
    if requested.memory_bytes_total > ceiling.memory_bytes_total {
        return Err(WarmSessionError::TurnLimitsExceedSessionCeiling(
            "memory_bytes_total exceeds session ceiling",
        ));
    }
    if requested.wall_time > ceiling.wall_time {
        return Err(WarmSessionError::TurnLimitsExceedSessionCeiling(
            "wall_time exceeds session ceiling",
        ));
    }
    if requested.fuel > ceiling.fuel {
        return Err(WarmSessionError::TurnLimitsExceedSessionCeiling(
            "fuel exceeds session ceiling",
        ));
    }
    if requested.output_bytes_total > ceiling.output_bytes_total {
        return Err(WarmSessionError::TurnLimitsExceedSessionCeiling(
            "output_bytes_total exceeds session ceiling",
        ));
    }
    if requested.max_instances > ceiling.max_instances
        || requested.max_memories > ceiling.max_memories
        || requested.max_tables > ceiling.max_tables
        || requested.max_table_elements > ceiling.max_table_elements
        || requested.max_host_resources > ceiling.max_host_resources
        || requested.max_component_async_resources > ceiling.max_component_async_resources
    {
        return Err(WarmSessionError::TurnLimitsExceedSessionCeiling(
            "store object or resource limits exceed session ceiling",
        ));
    }
    Ok(())
}

/// Lifecycle state of a registered warm session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    Idle,
    Running { turn_number: u64 },
    Closed,
}

/// Completion outcome reported when a [`TurnLease`] finishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnOutcome {
    /// Turn finished cleanly; warm `Store` remains alive and returns to `Idle`.
    Completed {
        fuel_consumed: u64,
        output_bytes: usize,
    },
    /// Active turn was interrupted via non-destructive cancellation (`Ctrl+C` /
    /// epoch / cooperative-task cancel); warm `Store` survives and returns to
    /// `Idle`.
    CancelledNonDestructive {
        fuel_consumed: u64,
        output_bytes: usize,
    },
    /// A hard isolation or resource ceiling tripped; warm `Store` is marked
    /// `Closed` and cannot accept further turns.
    HardLimitTripped {
        kind: RunFailureKind,
        fuel_consumed: u64,
        output_bytes: usize,
    },
}

/// Point-in-time telemetry and configuration snapshot of a warm session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionSnapshot {
    pub session_id: SessionId,
    pub state: SessionState,
    pub client: SessionClientKind,
    pub channel: ChannelBinding,
    pub allowed_bundles: BTreeSet<String>,
    pub loaded_bundles: BTreeSet<String>,
    pub turns_completed: u64,
    pub turns_cancelled: u64,
    pub turns_abandoned: u64,
    pub total_fuel_consumed: u64,
    pub total_output_bytes: usize,
    pub reset_count: u64,
    pub epoch_interrupts_sent: u64,
    pub last_hard_limit: Option<RunFailureKind>,
    pub idle_timeout: Duration,
    pub created_at: Instant,
    pub last_active_at: Instant,
}

/// Errors returned by [`WarmSessionRegistry`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WarmSessionError {
    InvalidRegistryCapacity,
    InvalidSessionId,
    InvalidChannelBinding(&'static str),
    InvalidBundleName {
        name: String,
    },
    InvalidSessionConfig(&'static str),
    TurnLimitsExceedSessionCeiling(&'static str),
    RegistryCapacityReached {
        max_sessions: usize,
    },
    DuplicateSessionId(SessionId),
    SessionNotFound(SessionId),
    SessionClosed(SessionId),
    SessionBusy {
        session_id: SessionId,
        active_turn: u64,
    },
    ChannelMismatch {
        expected: ChannelBinding,
        actual: ChannelBinding,
    },
    BundleNotAllowed {
        bundle: String,
    },
}

impl fmt::Display for WarmSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegistryCapacity => {
                formatter.write_str("warm session registry capacity must be non-zero")
            }
            Self::InvalidSessionId => {
                formatter.write_str("session_id is empty or contains invalid characters")
            }
            Self::InvalidChannelBinding(detail) => {
                write!(formatter, "invalid channel binding: {detail}")
            }
            Self::InvalidBundleName { name } => {
                write!(formatter, "invalid dynamic Wasm64 bundle name: {name:?}")
            }
            Self::InvalidSessionConfig(detail) => {
                write!(formatter, "invalid warm session configuration: {detail}")
            }
            Self::TurnLimitsExceedSessionCeiling(detail) => {
                write!(
                    formatter,
                    "per-turn limits exceed session ceiling: {detail}"
                )
            }
            Self::RegistryCapacityReached { max_sessions } => {
                write!(
                    formatter,
                    "warm session registry reached its limit of {max_sessions} active sessions"
                )
            }
            Self::DuplicateSessionId(id) => {
                write!(formatter, "warm session id already exists: {id}")
            }
            Self::SessionNotFound(id) => write!(formatter, "warm session not found: {id}"),
            Self::SessionClosed(id) => write!(formatter, "warm session is closed: {id}"),
            Self::SessionBusy {
                session_id,
                active_turn,
            } => write!(
                formatter,
                "warm session {session_id} is busy executing turn {active_turn}"
            ),
            Self::ChannelMismatch { expected, actual } => write!(
                formatter,
                "session channel mismatch: expected {:?} (rev {:?}), session is bound to {:?} (rev {:?})",
                expected.channel_name,
                expected.revision_token,
                actual.channel_name,
                actual.revision_token
            ),
            Self::BundleNotAllowed { bundle } => {
                write!(
                    formatter,
                    "dynamic Wasm64 bundle {bundle:?} is not permitted by session policy"
                )
            }
        }
    }
}

impl StdError for WarmSessionError {}

struct ActiveTurn {
    turn_number: u64,
    cancellation: RunCancellation,
}

struct SessionRecord {
    session_id: SessionId,
    generation: u64,
    config: SessionConfig,
    state: SessionState,
    channel: ChannelBinding,
    loaded_bundles: BTreeSet<String>,
    redactor: Arc<Redactor>,
    next_turn_number: u64,
    active_turn: Option<ActiveTurn>,
    turns_completed: u64,
    turns_cancelled: u64,
    turns_abandoned: u64,
    total_fuel_consumed: u64,
    total_output_bytes: usize,
    reset_count: u64,
    epoch_interrupts_sent: u64,
    last_hard_limit: Option<RunFailureKind>,
    created_at: Instant,
    last_active_at: Instant,
}

impl SessionRecord {
    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            session_id: self.session_id.clone(),
            state: self.state,
            client: self.config.client,
            channel: self.channel.clone(),
            allowed_bundles: self.config.allowed_bundles.clone(),
            loaded_bundles: self.loaded_bundles.clone(),
            turns_completed: self.turns_completed,
            turns_cancelled: self.turns_cancelled,
            turns_abandoned: self.turns_abandoned,
            total_fuel_consumed: self.total_fuel_consumed,
            total_output_bytes: self.total_output_bytes,
            reset_count: self.reset_count,
            epoch_interrupts_sent: self.epoch_interrupts_sent,
            last_hard_limit: self.last_hard_limit,
            idle_timeout: self.config.idle_timeout,
            created_at: self.created_at,
            last_active_at: self.last_active_at,
        }
    }
}

struct RegistryInner {
    max_sessions: usize,
    next_generation: u64,
    engine: Option<Engine>,
    sessions: BTreeMap<SessionId, SessionRecord>,
}

/// Exclusive per-turn execution lease for a registered warm `Store` session.
///
/// Dropping a [`TurnLease`] without calling [`TurnLease::complete`] safely
/// cancels the turn token and returns the session to `Idle` (incrementing
/// `turns_abandoned`) so a dropped async future cannot permanently wedge the
/// session.
pub struct TurnLease {
    session_id: SessionId,
    session_generation: u64,
    turn_number: u64,
    limits: RunLimits,
    channel: ChannelBinding,
    cancellation: RunCancellation,
    redactor: Arc<Redactor>,
    inner: Arc<Mutex<RegistryInner>>,
    completed: bool,
}

impl fmt::Debug for TurnLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TurnLease")
            .field("session_id", &self.session_id)
            .field("session_generation", &self.session_generation)
            .field("turn_number", &self.turn_number)
            .field("channel", &self.channel)
            .field("completed", &self.completed)
            .finish()
    }
}

impl TurnLease {
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn turn_number(&self) -> u64 {
        self.turn_number
    }

    pub fn limits(&self) -> &RunLimits {
        &self.limits
    }

    pub fn channel(&self) -> &ChannelBinding {
        &self.channel
    }

    pub fn cancellation(&self) -> RunCancellation {
        self.cancellation.clone()
    }

    pub fn redactor(&self) -> Arc<Redactor> {
        self.redactor.clone()
    }

    /// Record the turn outcome and transition the warm session back to `Idle`
    /// (for normal completion or non-destructive cancellation) or `Closed`
    /// (when a hard resource/isolation ceiling tripped).
    pub fn complete(mut self, outcome: TurnOutcome) -> Result<SessionSnapshot, WarmSessionError> {
        self.completed = true;
        let mut inner = lock(&self.inner);
        let record = inner
            .sessions
            .get_mut(&self.session_id)
            .ok_or_else(|| WarmSessionError::SessionNotFound(self.session_id.clone()))?;
        if record.generation != self.session_generation
            || !record
                .active_turn
                .as_ref()
                .is_some_and(|active| active.turn_number == self.turn_number)
        {
            return Err(WarmSessionError::SessionNotFound(self.session_id.clone()));
        }
        record.active_turn = None;
        record.last_active_at = Instant::now();

        match outcome {
            TurnOutcome::Completed {
                fuel_consumed,
                output_bytes,
            } => {
                record.turns_completed = record.turns_completed.saturating_add(1);
                record.total_fuel_consumed =
                    record.total_fuel_consumed.saturating_add(fuel_consumed);
                record.total_output_bytes = record.total_output_bytes.saturating_add(output_bytes);
                if record.state != SessionState::Closed {
                    record.state = SessionState::Idle;
                }
            }
            TurnOutcome::CancelledNonDestructive {
                fuel_consumed,
                output_bytes,
            } => {
                record.turns_cancelled = record.turns_cancelled.saturating_add(1);
                record.total_fuel_consumed =
                    record.total_fuel_consumed.saturating_add(fuel_consumed);
                record.total_output_bytes = record.total_output_bytes.saturating_add(output_bytes);
                if record.state != SessionState::Closed {
                    record.state = SessionState::Idle;
                }
            }
            TurnOutcome::HardLimitTripped {
                kind,
                fuel_consumed,
                output_bytes,
            } => {
                record.total_fuel_consumed =
                    record.total_fuel_consumed.saturating_add(fuel_consumed);
                record.total_output_bytes = record.total_output_bytes.saturating_add(output_bytes);
                record.last_hard_limit = Some(kind);
                record.state = SessionState::Closed;
            }
        }
        Ok(record.snapshot())
    }
}

impl Drop for TurnLease {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.cancellation.cancel();
        let mut inner = lock(&self.inner);
        if let Some(record) = inner.sessions.get_mut(&self.session_id)
            && record.generation == self.session_generation
            && record
                .active_turn
                .as_ref()
                .is_some_and(|active| active.turn_number == self.turn_number)
        {
            record.active_turn = None;
            record.turns_abandoned = record.turns_abandoned.saturating_add(1);
            record.last_active_at = Instant::now();
            if record.state != SessionState::Closed {
                record.state = SessionState::Idle;
            }
        }
    }
}

/// Thread-safe host registry managing warm Wasm64 `Store` sessions across
/// terminal IPython, Python SDK, and stateless FastMCP `>= 2026-07-28` calls.
#[derive(Clone)]
pub struct WarmSessionRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

impl fmt::Debug for WarmSessionRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = lock(&self.inner);
        formatter
            .debug_struct("WarmSessionRegistry")
            .field("max_sessions", &inner.max_sessions)
            .field("active_sessions", &inner.sessions.len())
            .field("has_engine", &inner.engine.is_some())
            .finish()
    }
}

impl WarmSessionRegistry {
    pub fn new(max_sessions: usize) -> Result<Self, WarmSessionError> {
        if max_sessions == 0 {
            return Err(WarmSessionError::InvalidRegistryCapacity);
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(RegistryInner {
                max_sessions,
                next_generation: 1,
                engine: None,
                sessions: BTreeMap::new(),
            })),
        })
    }

    /// Construct a registry wired to a Wasmtime [`Engine`] so
    /// [`Self::cancel_active_turn`] advances the engine epoch in addition to
    /// signalling the per-turn [`RunCancellation`] token.
    pub fn with_engine(max_sessions: usize, engine: Engine) -> Result<Self, WarmSessionError> {
        if max_sessions == 0 {
            return Err(WarmSessionError::InvalidRegistryCapacity);
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(RegistryInner {
                max_sessions,
                next_generation: 1,
                engine: Some(engine),
                sessions: BTreeMap::new(),
            })),
        })
    }

    pub fn create_session(
        &self,
        config: SessionConfig,
    ) -> Result<SessionSnapshot, WarmSessionError> {
        self.create_session_with_id(SessionId::generate(), config, Arc::new(Redactor::empty()))
    }

    pub fn create_session_with_id(
        &self,
        session_id: SessionId,
        config: SessionConfig,
        redactor: Arc<Redactor>,
    ) -> Result<SessionSnapshot, WarmSessionError> {
        config.validate()?;
        let mut inner = lock(&self.inner);
        if inner.sessions.contains_key(&session_id) {
            return Err(WarmSessionError::DuplicateSessionId(session_id));
        }
        if inner.sessions.len() >= inner.max_sessions {
            return Err(WarmSessionError::RegistryCapacityReached {
                max_sessions: inner.max_sessions,
            });
        }

        let now = Instant::now();
        let generation = inner.next_generation;
        inner.next_generation = inner.next_generation.wrapping_add(1).max(1);
        let channel = config.channel.clone();
        let record = SessionRecord {
            session_id: session_id.clone(),
            generation,
            config,
            state: SessionState::Idle,
            channel,
            loaded_bundles: BTreeSet::new(),
            redactor,
            next_turn_number: 1,
            active_turn: None,
            turns_completed: 0,
            turns_cancelled: 0,
            turns_abandoned: 0,
            total_fuel_consumed: 0,
            total_output_bytes: 0,
            reset_count: 0,
            epoch_interrupts_sent: 0,
            last_hard_limit: None,
            created_at: now,
            last_active_at: now,
        };
        let snapshot = record.snapshot();
        inner.sessions.insert(session_id, record);
        Ok(snapshot)
    }

    pub fn snapshot(&self, id: &SessionId) -> Result<SessionSnapshot, WarmSessionError> {
        let inner = lock(&self.inner);
        inner
            .sessions
            .get(id)
            .map(SessionRecord::snapshot)
            .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))
    }

    pub fn list_sessions(&self) -> Vec<SessionSnapshot> {
        let inner = lock(&self.inner);
        inner
            .sessions
            .values()
            .map(SessionRecord::snapshot)
            .collect()
    }

    /// Rebind an idle warm session to a different patch-FS channel or revision
    /// (backing host IPython `%parru_channel` or explicit FastMCP switches).
    pub fn rebind_channel(
        &self,
        id: &SessionId,
        channel: ChannelBinding,
    ) -> Result<SessionSnapshot, WarmSessionError> {
        channel.validate()?;
        let mut inner = lock(&self.inner);
        let record = inner
            .sessions
            .get_mut(id)
            .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
        match record.state {
            SessionState::Closed => return Err(WarmSessionError::SessionClosed(id.clone())),
            SessionState::Running { turn_number } => {
                return Err(WarmSessionError::SessionBusy {
                    session_id: id.clone(),
                    active_turn: turn_number,
                });
            }
            SessionState::Idle => {}
        }
        record.channel = channel;
        record.last_active_at = Instant::now();
        Ok(record.snapshot())
    }

    /// Record admission of a dynamic Wasm64 library bundle into the session
    /// after validating it against the session's bundle allowlist.
    pub fn attach_bundle(
        &self,
        id: &SessionId,
        bundle: &str,
    ) -> Result<SessionSnapshot, WarmSessionError> {
        validate_bundle_name(bundle)?;
        let mut inner = lock(&self.inner);
        let record = inner
            .sessions
            .get_mut(id)
            .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
        if record.state == SessionState::Closed {
            return Err(WarmSessionError::SessionClosed(id.clone()));
        }
        if !record.config.allowed_bundles.contains(bundle) {
            return Err(WarmSessionError::BundleNotAllowed {
                bundle: bundle.to_owned(),
            });
        }
        record.loaded_bundles.insert(bundle.to_owned());
        record.last_active_at = Instant::now();
        Ok(record.snapshot())
    }

    /// Acquire an exclusive [`TurnLease`] with replenished per-turn limits and
    /// a fresh non-destructive [`RunCancellation`] token.
    ///
    /// Stateless FastMCP `>= 2026-07-28` callers may pass `expected_channel`
    /// to verify channel/revision continuity atomically before execution.
    pub fn begin_turn(
        &self,
        id: &SessionId,
        turn_limits: Option<RunLimits>,
        expected_channel: Option<&ChannelBinding>,
    ) -> Result<TurnLease, WarmSessionError> {
        let mut inner = lock(&self.inner);
        let record = inner
            .sessions
            .get_mut(id)
            .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
        match record.state {
            SessionState::Closed => return Err(WarmSessionError::SessionClosed(id.clone())),
            SessionState::Running { turn_number } => {
                return Err(WarmSessionError::SessionBusy {
                    session_id: id.clone(),
                    active_turn: turn_number,
                });
            }
            SessionState::Idle => {}
        }
        if let Some(expected) = expected_channel
            && expected != &record.channel
        {
            return Err(WarmSessionError::ChannelMismatch {
                expected: expected.clone(),
                actual: record.channel.clone(),
            });
        }

        let effective_limits = match turn_limits {
            Some(requested) => {
                ensure_limits_within_ceiling(&requested, &record.config.max_turn_limits)?;
                requested
            }
            None => record.config.default_turn_limits.clone(),
        };

        let turn_number = record.next_turn_number;
        record.next_turn_number = record.next_turn_number.saturating_add(1);
        let cancellation = RunCancellation::default();
        record.active_turn = Some(ActiveTurn {
            turn_number,
            cancellation: cancellation.clone(),
        });
        record.state = SessionState::Running { turn_number };
        record.last_active_at = Instant::now();

        Ok(TurnLease {
            session_id: id.clone(),
            session_generation: record.generation,
            turn_number,
            limits: effective_limits,
            channel: record.channel.clone(),
            cancellation,
            redactor: record.redactor.clone(),
            inner: self.inner.clone(),
            completed: false,
        })
    }

    /// Signal non-destructive cancellation of the session's active turn
    /// (for example host `Ctrl+C` in terminal IPython).
    ///
    /// Returns `Ok(true)` if an active turn was signalled and `Ok(false)` if
    /// the session was idle. The warm session itself is NOT closed.
    pub fn cancel_active_turn(&self, id: &SessionId) -> Result<bool, WarmSessionError> {
        let (cancellation, engine) = {
            let mut inner = lock(&self.inner);
            let engine = inner.engine.clone();
            let record = inner
                .sessions
                .get_mut(id)
                .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
            if record.state == SessionState::Closed {
                return Err(WarmSessionError::SessionClosed(id.clone()));
            }
            let Some(active) = &record.active_turn else {
                return Ok(false);
            };
            if engine.is_some() {
                record.epoch_interrupts_sent = record.epoch_interrupts_sent.saturating_add(1);
            }
            (active.cancellation.clone(), engine)
        };

        cancellation.cancel();
        if let Some(engine) = engine {
            engine.increment_epoch();
        }
        Ok(true)
    }

    /// Reset an idle or closed warm session cleanly (`%parru_reset`), clearing
    /// loaded dynamic bundles and hard-limit status while keeping the session
    /// ID and channel binding intact.
    pub fn reset_session(&self, id: &SessionId) -> Result<SessionSnapshot, WarmSessionError> {
        let mut inner = lock(&self.inner);
        let record = inner
            .sessions
            .get_mut(id)
            .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
        if let SessionState::Running { turn_number } = record.state {
            return Err(WarmSessionError::SessionBusy {
                session_id: id.clone(),
                active_turn: turn_number,
            });
        }
        record.loaded_bundles.clear();
        record.last_hard_limit = None;
        record.state = SessionState::Idle;
        record.reset_count = record.reset_count.saturating_add(1);
        record.last_active_at = Instant::now();
        Ok(record.snapshot())
    }

    /// Close and remove a warm session from the registry, signalling any
    /// active turn token first so host supervisors drain cleanly.
    pub fn close_session(&self, id: &SessionId) -> Result<SessionSnapshot, WarmSessionError> {
        let (snapshot, active_cancel, engine) = {
            let mut inner = lock(&self.inner);
            let engine = inner.engine.clone();
            let mut record = inner
                .sessions
                .remove(id)
                .ok_or_else(|| WarmSessionError::SessionNotFound(id.clone()))?;
            let active_cancel = record.active_turn.take().map(|active| active.cancellation);
            record.state = SessionState::Closed;
            record.last_active_at = Instant::now();
            (record.snapshot(), active_cancel, engine)
        };
        if let Some(cancel) = active_cancel {
            cancel.cancel();
            if let Some(engine) = engine {
                engine.increment_epoch();
            }
        }
        Ok(snapshot)
    }

    /// Evict all non-running sessions whose idle time at `now` has reached or
    /// exceeded their configured `idle_timeout`. Running sessions are never
    /// evicted mid-turn.
    pub fn evict_idle_expired(&self, now: Instant) -> Vec<SessionId> {
        let mut inner = lock(&self.inner);
        let expired: Vec<SessionId> = inner
            .sessions
            .iter()
            .filter(|(_, record)| {
                !matches!(record.state, SessionState::Running { .. })
                    && now.saturating_duration_since(record.last_active_at)
                        >= record.config.idle_timeout
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            inner.sessions.remove(id);
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine_config, is_trap};
    use wasmtime::{Instance, Module, Store, Trap};

    fn test_config(client: SessionClientKind) -> SessionConfig {
        let channel = ChannelBinding::writable("main")
            .unwrap()
            .with_revision("rev-0001")
            .unwrap();
        SessionConfig::new(channel, client)
            .allow_bundle("numpy")
            .unwrap()
            .allow_bundle("polars")
            .unwrap()
    }

    #[test]
    fn registry_manages_warm_turns_channel_bindings_and_limit_ceilings() {
        let registry = WarmSessionRegistry::new(2).unwrap();
        let created = registry
            .create_session(test_config(SessionClientKind::StatelessFastMcp))
            .unwrap();
        assert_eq!(created.state, SessionState::Idle);
        assert_eq!(created.channel.channel_name, "main");
        assert_eq!(created.channel.revision_token.as_deref(), Some("rev-0001"));

        // Mismatched stateless channel token fails closed before starting a turn.
        let wrong_channel = ChannelBinding::writable("other").unwrap();
        assert!(matches!(
            registry.begin_turn(&created.session_id, None, Some(&wrong_channel)),
            Err(WarmSessionError::ChannelMismatch { .. })
        ));

        // Exceeding session ceiling is rejected.
        let oversized = RunLimits {
            fuel: RunLimits::default().fuel * 100,
            ..RunLimits::default()
        };
        assert!(matches!(
            registry.begin_turn(&created.session_id, Some(oversized), Some(&created.channel)),
            Err(WarmSessionError::TurnLimitsExceedSessionCeiling(_))
        ));

        // Turn 1 with replenished limits succeeds; concurrent second turn fails with SessionBusy.
        let replenished = RunLimits {
            fuel: RunLimits::default().fuel * 2,
            ..RunLimits::default()
        };
        let lease1 = registry
            .begin_turn(
                &created.session_id,
                Some(replenished.clone()),
                Some(&created.channel),
            )
            .unwrap();
        assert_eq!(lease1.turn_number(), 1);
        assert_eq!(lease1.limits().fuel, replenished.fuel);
        assert!(matches!(
            registry.begin_turn(&created.session_id, None, None),
            Err(WarmSessionError::SessionBusy { active_turn: 1, .. })
        ));
        assert!(matches!(
            registry.rebind_channel(
                &created.session_id,
                ChannelBinding::writable("dev").unwrap()
            ),
            Err(WarmSessionError::SessionBusy { active_turn: 1, .. })
        ));

        let after_turn1 = lease1
            .complete(TurnOutcome::Completed {
                fuel_consumed: 12_345,
                output_bytes: 64,
            })
            .unwrap();
        assert_eq!(after_turn1.state, SessionState::Idle);
        assert_eq!(after_turn1.turns_completed, 1);
        assert_eq!(after_turn1.total_fuel_consumed, 12_345);
        assert_eq!(after_turn1.total_output_bytes, 64);

        // Channel rebind and allowlisted bundle attach succeed while idle.
        let rebound = registry
            .rebind_channel(
                &created.session_id,
                ChannelBinding::writable("feature/analysis").unwrap(),
            )
            .unwrap();
        assert_eq!(rebound.channel.channel_name, "feature/analysis");

        let bundled = registry
            .attach_bundle(&created.session_id, "polars")
            .unwrap();
        assert!(bundled.loaded_bundles.contains("polars"));
        assert_eq!(
            registry.attach_bundle(&created.session_id, "scipy"),
            Err(WarmSessionError::BundleNotAllowed {
                bundle: "scipy".to_owned(),
            })
        );
    }

    #[test]
    fn non_destructive_cancellation_preserves_warm_session_while_hard_limit_closes_it() {
        let registry = WarmSessionRegistry::new(4).unwrap();
        let session = registry
            .create_session(test_config(SessionClientKind::HostTerminalIpython))
            .unwrap();

        // Cancelling an idle session is a safe no-op returning false.
        assert!(!registry.cancel_active_turn(&session.session_id).unwrap());

        // Turn 1: simulate Ctrl+C cancellation -> session survives and stays warm.
        let lease1 = registry
            .begin_turn(&session.session_id, None, None)
            .unwrap();
        let token1 = lease1.cancellation();
        assert!(!token1.is_cancelled());
        assert!(registry.cancel_active_turn(&session.session_id).unwrap());
        assert!(token1.is_cancelled());

        let after_cancel = lease1
            .complete(TurnOutcome::CancelledNonDestructive {
                fuel_consumed: 500,
                output_bytes: 12,
            })
            .unwrap();
        assert_eq!(after_cancel.state, SessionState::Idle);
        assert_eq!(after_cancel.turns_cancelled, 1);

        // Turn 2 gets a fresh uncancelled token on the same warm session.
        let lease2 = registry
            .begin_turn(&session.session_id, None, None)
            .unwrap();
        assert_eq!(lease2.turn_number(), 2);
        assert!(!lease2.cancellation().is_cancelled());
        let after_hard_limit = lease2
            .complete(TurnOutcome::HardLimitTripped {
                kind: RunFailureKind::MemoryLimitExceeded,
                fuel_consumed: 900,
                output_bytes: 0,
            })
            .unwrap();
        assert_eq!(after_hard_limit.state, SessionState::Closed);
        assert_eq!(
            after_hard_limit.last_hard_limit,
            Some(RunFailureKind::MemoryLimitExceeded)
        );
        assert!(matches!(
            registry.begin_turn(&session.session_id, None, None),
            Err(WarmSessionError::SessionClosed(_))
        ));

        // Explicit %parru_reset recovers a closed session cleanly.
        let reset = registry.reset_session(&session.session_id).unwrap();
        assert_eq!(reset.state, SessionState::Idle);
        assert_eq!(reset.reset_count, 1);
        assert!(reset.last_hard_limit.is_none());
        assert!(reset.loaded_bundles.is_empty());
    }

    #[test]
    fn dropped_turn_lease_releases_session_and_eviction_skips_running_sessions() {
        let registry = WarmSessionRegistry::new(2).unwrap();
        let mut config1 = test_config(SessionClientKind::StatelessFastMcp);
        config1.idle_timeout = Duration::from_secs(10);
        let mut config2 = test_config(SessionClientKind::HostTerminalIpython);
        config2.idle_timeout = Duration::from_secs(10);

        let s1 = registry.create_session(config1).unwrap();
        let s2 = registry.create_session(config2).unwrap();

        // Capacity is enforced.
        assert_eq!(
            registry
                .create_session(test_config(SessionClientKind::PythonSdk))
                .unwrap_err(),
            WarmSessionError::RegistryCapacityReached { max_sessions: 2 }
        );

        // Start a turn on s1 and drop the lease without calling complete().
        let abandoned_token = {
            let lease = registry.begin_turn(&s1.session_id, None, None).unwrap();
            lease.cancellation()
        };
        assert!(abandoned_token.is_cancelled());
        let s1_snap = registry.snapshot(&s1.session_id).unwrap();
        assert_eq!(s1_snap.state, SessionState::Idle);
        assert_eq!(s1_snap.turns_abandoned, 1);

        // Keep s2 running while advancing logical clock past idle_timeout:
        // only idle s1 is evicted; running s2 is protected.
        let lease2 = registry.begin_turn(&s2.session_id, None, None).unwrap();
        let future = Instant::now() + Duration::from_secs(60);
        let evicted = registry.evict_idle_expired(future);
        assert_eq!(evicted, vec![s1.session_id.clone()]);
        assert_eq!(registry.list_sessions().len(), 1);
        assert!(registry.snapshot(&s1.session_id).is_err());

        lease2
            .complete(TurnOutcome::Completed {
                fuel_consumed: 1,
                output_bytes: 0,
            })
            .unwrap();
        let closed = registry.close_session(&s2.session_id).unwrap();
        assert_eq!(closed.state, SessionState::Closed);
        assert!(registry.list_sessions().is_empty());
    }

    #[test]
    fn cancel_active_turn_interrupts_live_wasmtime_store_via_epoch_without_destroying_session() {
        let engine = Engine::new(&engine_config()).unwrap();
        let module = Module::new(
            &engine,
            wat::parse_str(
                "(module
                    (global $x (mut i64) (i64.const 0))
                    (func (export \"bump\") (result i64)
                        global.get $x
                        i64.const 1
                        i64.add
                        global.set $x
                        global.get $x)
                    (func (export \"spin\") (loop $l br $l)))",
            )
            .unwrap(),
        )
        .unwrap();

        let registry = WarmSessionRegistry::with_engine(2, engine.clone()).unwrap();
        let session = registry
            .create_session(test_config(SessionClientKind::HostTerminalIpython))
            .unwrap();

        let mut store = Store::new(&engine, ());
        store.set_fuel(u64::MAX).unwrap();
        store.epoch_deadline_trap();
        let instance = Instance::new(&mut store, &module, &[]).unwrap();
        let bump = instance
            .get_typed_func::<(), i64>(&mut store, "bump")
            .unwrap();
        let spin = instance
            .get_typed_func::<(), ()>(&mut store, "spin")
            .unwrap();

        // Turn 1 mutates warm Store state: $x becomes 1.
        let lease1 = registry
            .begin_turn(&session.session_id, None, None)
            .unwrap();
        store.set_epoch_deadline(1);
        assert_eq!(bump.call(&mut store, ()).unwrap(), 1);
        lease1
            .complete(TurnOutcome::Completed {
                fuel_consumed: 10,
                output_bytes: 0,
            })
            .unwrap();

        // Turn 2 enters an infinite loop and is cancelled from another thread via
        // `cancel_active_turn`, which triggers `engine.increment_epoch()`.
        let lease2 = registry
            .begin_turn(&session.session_id, None, None)
            .unwrap();
        store.set_epoch_deadline(1);
        let cancel_registry = registry.clone();
        let cancel_id = session.session_id.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            cancel_registry.cancel_active_turn(&cancel_id).unwrap()
        });
        let err = spin.call(&mut store, ()).unwrap_err();
        assert!(is_trap(&err, Trap::Interrupt));
        assert!(canceller.join().unwrap());
        let after_cancel = lease2
            .complete(TurnOutcome::CancelledNonDestructive {
                fuel_consumed: 100,
                output_bytes: 0,
            })
            .unwrap();
        assert_eq!(after_cancel.state, SessionState::Idle);
        assert_eq!(after_cancel.epoch_interrupts_sent, 1);

        // Turn 3 proves the warm Store survived cancellation with `$x` preserved!
        let lease3 = registry
            .begin_turn(&session.session_id, None, None)
            .unwrap();
        store.set_epoch_deadline(1);
        assert_eq!(bump.call(&mut store, ()).unwrap(), 2);
        let after_turn3 = lease3
            .complete(TurnOutcome::Completed {
                fuel_consumed: 10,
                output_bytes: 0,
            })
            .unwrap();
        assert_eq!(after_turn3.turns_completed, 2);
        assert_eq!(after_turn3.turns_cancelled, 1);
    }

    #[test]
    fn session_id_and_channel_validation_reject_unsafe_inputs() {
        assert!(SessionId::parse("").is_err());
        assert!(SessionId::parse("../escape").is_err());
        assert!(SessionId::parse("sess with spaces").is_err());
        assert!(SessionId::parse("sess-valid_123").is_ok());

        let generated = SessionId::generate();
        assert!(generated.as_str().starts_with("sess-"));
        assert_eq!(generated.as_str().len(), 37);

        assert!(ChannelBinding::writable("").is_err());
        assert!(ChannelBinding::writable("/leading").is_err());
        assert!(ChannelBinding::writable("trailing/").is_err());
        assert!(ChannelBinding::writable("a/../b").is_err());
        assert!(
            ChannelBinding::writable("main")
                .unwrap()
                .with_revision("bad rev!")
                .is_err()
        );
    }

    #[test]
    fn explicit_session_carries_redactor_and_closing_running_session_cancels_lease() {
        let registry = WarmSessionRegistry::new(2).unwrap();
        let id = SessionId::parse("mcp-session-01").unwrap();
        let redactor = Arc::new(Redactor::from_secrets([b"warm_secret_xyz".as_slice()]));
        let created = registry
            .create_session_with_id(
                id.clone(),
                test_config(SessionClientKind::StatelessFastMcp),
                redactor,
            )
            .unwrap();
        assert_eq!(created.session_id, id);

        let lease = registry.begin_turn(&id, None, None).unwrap();
        assert_eq!(
            lease.redactor().redact_bytes(b"val=warm_secret_xyz"),
            b"val=[REDACTED]"
        );
        let token = lease.cancellation();
        assert!(!token.is_cancelled());

        let closed = registry.close_session(&id).unwrap();
        assert_eq!(closed.state, SessionState::Closed);
        assert!(token.is_cancelled());
        assert_eq!(
            lease.complete(TurnOutcome::CancelledNonDestructive {
                fuel_consumed: 0,
                output_bytes: 0,
            }),
            Err(WarmSessionError::SessionNotFound(id))
        );
    }

    #[test]
    fn stale_turn_lease_cannot_clobber_recreated_session_with_same_id() {
        let registry = WarmSessionRegistry::new(2).unwrap();
        let id = SessionId::parse("mcp-reused-id").unwrap();

        // Case 1: stale `complete()` after close -> recreate same SessionId -> begin_turn.
        registry
            .create_session_with_id(
                id.clone(),
                test_config(SessionClientKind::StatelessFastMcp),
                Arc::new(Redactor::empty()),
            )
            .unwrap();
        let old_lease_complete = registry.begin_turn(&id, None, None).unwrap();
        assert_eq!(old_lease_complete.turn_number(), 1);
        registry.close_session(&id).unwrap();

        registry
            .create_session_with_id(
                id.clone(),
                test_config(SessionClientKind::StatelessFastMcp),
                Arc::new(Redactor::empty()),
            )
            .unwrap();
        let new_lease_1 = registry.begin_turn(&id, None, None).unwrap();
        assert_eq!(new_lease_1.turn_number(), 1);

        // Stale lease from the closed session must fail without touching the recreated session.
        assert_eq!(
            old_lease_complete.complete(TurnOutcome::HardLimitTripped {
                kind: RunFailureKind::MemoryLimitExceeded,
                fuel_consumed: 999,
                output_bytes: 512,
            }),
            Err(WarmSessionError::SessionNotFound(id.clone()))
        );
        let live_snap = registry.snapshot(&id).unwrap();
        assert_eq!(live_snap.state, SessionState::Running { turn_number: 1 });
        assert_eq!(live_snap.total_fuel_consumed, 0);
        assert_eq!(live_snap.total_output_bytes, 0);
        assert!(live_snap.last_hard_limit.is_none());
        assert!(!new_lease_1.cancellation().is_cancelled());
        assert!(matches!(
            registry.begin_turn(&id, None, None),
            Err(WarmSessionError::SessionBusy { active_turn: 1, .. })
        ));

        let done_1 = new_lease_1
            .complete(TurnOutcome::Completed {
                fuel_consumed: 42,
                output_bytes: 7,
            })
            .unwrap();
        assert_eq!(done_1.state, SessionState::Idle);
        assert_eq!(done_1.turns_completed, 1);

        // Case 2: stale `drop()` with exact matching `(SessionId, turn_number = 1)`
        // after close -> recreate same SessionId -> begin_turn.
        let id2 = SessionId::parse("mcp-reused-id-drop").unwrap();
        registry
            .create_session_with_id(
                id2.clone(),
                test_config(SessionClientKind::StatelessFastMcp),
                Arc::new(Redactor::empty()),
            )
            .unwrap();
        let old_lease_drop = registry.begin_turn(&id2, None, None).unwrap();
        assert_eq!(old_lease_drop.turn_number(), 1);
        registry.close_session(&id2).unwrap();

        registry
            .create_session_with_id(
                id2.clone(),
                test_config(SessionClientKind::StatelessFastMcp),
                Arc::new(Redactor::empty()),
            )
            .unwrap();
        let new_lease_2 = registry.begin_turn(&id2, None, None).unwrap();
        assert_eq!(new_lease_2.turn_number(), 1);
        drop(old_lease_drop);

        let live_snap_2 = registry.snapshot(&id2).unwrap();
        assert_eq!(live_snap_2.state, SessionState::Running { turn_number: 1 });
        assert_eq!(live_snap_2.turns_abandoned, 0);
        assert!(!new_lease_2.cancellation().is_cancelled());
        assert!(matches!(
            registry.begin_turn(&id2, None, None),
            Err(WarmSessionError::SessionBusy { active_turn: 1, .. })
        ));

        let done_2 = new_lease_2
            .complete(TurnOutcome::Completed {
                fuel_consumed: 11,
                output_bytes: 3,
            })
            .unwrap();
        assert_eq!(done_2.state, SessionState::Idle);
        assert_eq!(done_2.turns_completed, 1);
        assert_eq!(done_2.turns_abandoned, 0);
    }
}
