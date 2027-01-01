//! GIL-released PyO3 bindings over `parru_runtime::warm_session`.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use parru_runtime::{
    RunCancellation, RunFailureKind, RunLimits,
    secrets::Redactor,
    warm_session::{
        ChannelBinding, SessionClientKind, SessionConfig, SessionId, SessionSnapshot, SessionState,
        TurnLease, TurnOutcome, WarmSessionError as RustWarmSessionError, WarmSessionRegistry,
    },
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};

use crate::{WarmSessionError, extract_bytes_strict, lock_unpoisoned, secrets::PySecretVault};

fn map_session_err(err: RustWarmSessionError) -> PyErr {
    WarmSessionError::new_err(err.to_string())
}

fn parse_client_kind(raw: &str) -> PyResult<SessionClientKind> {
    match raw {
        "host_terminal_ipython" => Ok(SessionClientKind::HostTerminalIpython),
        "stateless_fastmcp" => Ok(SessionClientKind::StatelessFastMcp),
        "python_sdk" => Ok(SessionClientKind::PythonSdk),
        other => Err(PyValueError::new_err(format!(
            "unknown client kind {other:?}; expected 'host_terminal_ipython', 'stateless_fastmcp', or 'python_sdk'"
        ))),
    }
}

fn client_kind_str(kind: SessionClientKind) -> &'static str {
    match kind {
        SessionClientKind::HostTerminalIpython => "host_terminal_ipython",
        SessionClientKind::StatelessFastMcp => "stateless_fastmcp",
        SessionClientKind::PythonSdk => "python_sdk",
    }
}

fn parse_failure_kind(raw: &str) -> PyResult<RunFailureKind> {
    match raw {
        "invalid_limits" => Ok(RunFailureKind::InvalidLimits),
        "invalid_script" => Ok(RunFailureKind::InvalidScript),
        "memory_limit_exceeded" => Ok(RunFailureKind::MemoryLimitExceeded),
        "wall_time_exceeded" => Ok(RunFailureKind::WallTimeExceeded),
        "cancelled" => Ok(RunFailureKind::Cancelled),
        "fuel_exhausted" => Ok(RunFailureKind::FuelExhausted),
        "output_limit_exceeded" => Ok(RunFailureKind::OutputLimitExceeded),
        "component_resource_limit_exceeded" => Ok(RunFailureKind::ComponentResourceLimitExceeded),
        "guest_returned_failure" => Ok(RunFailureKind::GuestReturnedFailure),
        "runtime" => Ok(RunFailureKind::Runtime),
        other => Err(PyValueError::new_err(format!(
            "unknown hard-limit failure kind {other:?}"
        ))),
    }
}

fn failure_kind_str(kind: RunFailureKind) -> &'static str {
    match kind {
        RunFailureKind::InvalidLimits => "invalid_limits",
        RunFailureKind::InvalidScript => "invalid_script",
        RunFailureKind::MemoryLimitExceeded => "memory_limit_exceeded",
        RunFailureKind::WallTimeExceeded => "wall_time_exceeded",
        RunFailureKind::Cancelled => "cancelled",
        RunFailureKind::FuelExhausted => "fuel_exhausted",
        RunFailureKind::OutputLimitExceeded => "output_limit_exceeded",
        RunFailureKind::ComponentResourceLimitExceeded => "component_resource_limit_exceeded",
        RunFailureKind::GuestReturnedFailure => "guest_returned_failure",
        RunFailureKind::Runtime => "runtime",
    }
}

fn parse_positive_duration(secs: f64, field: &str) -> PyResult<Duration> {
    if !secs.is_finite() || secs <= 0.0 {
        return Err(PyValueError::new_err(format!(
            "{field} must be positive and finite"
        )));
    }
    Duration::try_from_secs_f64(secs).map_err(|_| {
        PyValueError::new_err(format!("{field} is out of representable duration range"))
    })
}

fn build_channel_binding(
    channel_name: String,
    revision_token: Option<String>,
    read_only: bool,
) -> Result<ChannelBinding, RustWarmSessionError> {
    let binding = if read_only {
        ChannelBinding::read_only(channel_name)?
    } else {
        ChannelBinding::writable(channel_name)?
    };
    match revision_token {
        Some(rev) => binding.with_revision(rev),
        None => Ok(binding),
    }
}

/// Point-in-time telemetry and configuration snapshot of a warm session.
#[pyclass(name = "PySessionSnapshot", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PySessionSnapshot {
    #[pyo3(get)]
    pub session_id: String,
    #[pyo3(get)]
    pub state: String,
    #[pyo3(get)]
    pub active_turn: Option<u64>,
    #[pyo3(get)]
    pub client: String,
    #[pyo3(get)]
    pub channel_name: String,
    #[pyo3(get)]
    pub revision_token: Option<String>,
    #[pyo3(get)]
    pub channel_read_only: bool,
    #[pyo3(get)]
    pub allowed_bundles: Vec<String>,
    #[pyo3(get)]
    pub loaded_bundles: Vec<String>,
    #[pyo3(get)]
    pub turns_completed: u64,
    #[pyo3(get)]
    pub turns_cancelled: u64,
    #[pyo3(get)]
    pub turns_abandoned: u64,
    #[pyo3(get)]
    pub total_fuel_consumed: u64,
    #[pyo3(get)]
    pub total_output_bytes: usize,
    #[pyo3(get)]
    pub reset_count: u64,
    #[pyo3(get)]
    pub epoch_interrupts_sent: u64,
    #[pyo3(get)]
    pub last_hard_limit: Option<String>,
    #[pyo3(get)]
    pub idle_timeout_secs: f64,
    #[pyo3(get)]
    pub uptime_ns: u64,
}

impl From<SessionSnapshot> for PySessionSnapshot {
    fn from(snap: SessionSnapshot) -> Self {
        let (state, active_turn) = match snap.state {
            SessionState::Idle => ("idle".to_owned(), None),
            SessionState::Running { turn_number } => ("running".to_owned(), Some(turn_number)),
            SessionState::Closed => ("closed".to_owned(), None),
        };
        let uptime_ns = u64::try_from(snap.created_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Self {
            session_id: snap.session_id.as_str().to_owned(),
            state,
            active_turn,
            client: client_kind_str(snap.client).to_owned(),
            channel_name: snap.channel.channel_name,
            revision_token: snap.channel.revision_token,
            channel_read_only: snap.channel.read_only,
            allowed_bundles: snap.allowed_bundles.into_iter().collect(),
            loaded_bundles: snap.loaded_bundles.into_iter().collect(),
            turns_completed: snap.turns_completed,
            turns_cancelled: snap.turns_cancelled,
            turns_abandoned: snap.turns_abandoned,
            total_fuel_consumed: snap.total_fuel_consumed,
            total_output_bytes: snap.total_output_bytes,
            reset_count: snap.reset_count,
            epoch_interrupts_sent: snap.epoch_interrupts_sent,
            last_hard_limit: snap.last_hard_limit.map(|k| failure_kind_str(k).to_owned()),
            idle_timeout_secs: snap.idle_timeout.as_secs_f64(),
            uptime_ns,
        }
    }
}

#[pymethods]
impl PySessionSnapshot {
    fn __repr__(&self) -> String {
        format!(
            "SessionSnapshot(session_id={:?}, state={:?}, channel={:?}, turns_completed={}, turns_cancelled={})",
            self.session_id,
            self.state,
            self.channel_name,
            self.turns_completed,
            self.turns_cancelled,
        )
    }
}

/// Exclusive per-turn execution lease for a warm session.
///
/// Dropping or exiting a `with` block without calling `complete*()` safely
/// abandons the turn and returns the warm session to `idle`.
#[pyclass(name = "PyTurnLease", frozen)]
pub struct PyTurnLease {
    #[pyo3(get)]
    pub session_id: String,
    #[pyo3(get)]
    pub turn_number: u64,
    #[pyo3(get)]
    pub channel_name: String,
    #[pyo3(get)]
    pub revision_token: Option<String>,
    #[pyo3(get)]
    pub channel_read_only: bool,
    cancellation: RunCancellation,
    redactor: Arc<Redactor>,
    lease: Mutex<Option<TurnLease>>,
}

impl PyTurnLease {
    fn new(lease: TurnLease) -> Self {
        let session_id = lease.session_id().as_str().to_owned();
        let turn_number = lease.turn_number();
        let channel = lease.channel().clone();
        let cancellation = lease.cancellation();
        let redactor = lease.redactor();
        Self {
            session_id,
            turn_number,
            channel_name: channel.channel_name,
            revision_token: channel.revision_token,
            channel_read_only: channel.read_only,
            cancellation,
            redactor,
            lease: Mutex::new(Some(lease)),
        }
    }

    fn finish_with(&self, py: Python<'_>, outcome: TurnOutcome) -> PyResult<PySessionSnapshot> {
        let lease_slot = &self.lease;
        let snap = py
            .detach(|| {
                let lease = lock_unpoisoned(lease_slot).take().ok_or(
                    RustWarmSessionError::InvalidSessionConfig(
                        "turn lease has already been completed or abandoned",
                    ),
                )?;
                lease.complete(outcome)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }
}

#[pymethods]
impl PyTurnLease {
    /// True once non-destructive cancellation has been signalled for this turn.
    #[getter]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// True once this turn lease has been completed or explicitly abandoned.
    #[getter]
    pub fn is_completed(&self) -> bool {
        lock_unpoisoned(&self.lease).is_none()
    }

    /// Redact bytes using the session's bound host [`Redactor`].
    pub fn redact_bytes<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw = extract_bytes_strict(data, "data")?;
        let redactor = &self.redactor;
        let redacted = py.detach(|| redactor.redact_bytes(raw.as_bytes()));
        Ok(PyBytes::new(py, &redacted))
    }

    /// Complete the turn normally, returning the warm session to `idle`.
    #[pyo3(signature = (fuel_consumed=0, output_bytes=0))]
    pub fn complete(
        &self,
        py: Python<'_>,
        fuel_consumed: u64,
        output_bytes: usize,
    ) -> PyResult<PySessionSnapshot> {
        self.finish_with(
            py,
            TurnOutcome::Completed {
                fuel_consumed,
                output_bytes,
            },
        )
    }

    /// Complete the turn after non-destructive `Ctrl+C` cancellation; warm session stays `idle`.
    #[pyo3(signature = (fuel_consumed=0, output_bytes=0))]
    pub fn complete_cancelled(
        &self,
        py: Python<'_>,
        fuel_consumed: u64,
        output_bytes: usize,
    ) -> PyResult<PySessionSnapshot> {
        self.finish_with(
            py,
            TurnOutcome::CancelledNonDestructive {
                fuel_consumed,
                output_bytes,
            },
        )
    }

    /// Record a hard isolation or resource ceiling breach, transitioning the session to `closed`.
    #[pyo3(signature = (kind, fuel_consumed=0, output_bytes=0))]
    pub fn complete_hard_limit(
        &self,
        py: Python<'_>,
        kind: String,
        fuel_consumed: u64,
        output_bytes: usize,
    ) -> PyResult<PySessionSnapshot> {
        let parsed = parse_failure_kind(&kind)?;
        self.finish_with(
            py,
            TurnOutcome::HardLimitTripped {
                kind: parsed,
                fuel_consumed,
                output_bytes,
            },
        )
    }

    /// Explicitly drop an unfinished turn lease without waiting for Python GC.
    pub fn abandon(&self, py: Python<'_>) -> bool {
        let lease_slot = &self.lease;
        py.detach(|| lock_unpoisoned(lease_slot).take().is_some())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> bool {
        let _ = self.abandon(py);
        false
    }

    fn __repr__(&self) -> String {
        format!(
            "TurnLease(session_id={:?}, turn_number={}, completed={})",
            self.session_id,
            self.turn_number,
            self.is_completed(),
        )
    }
}

/// Thread-safe, GIL-released host registry for long-lived warm `Store` sessions.
#[pyclass(name = "PyWarmSessionRegistry", frozen)]
pub struct PyWarmSessionRegistry {
    registry: WarmSessionRegistry,
}

#[pymethods]
impl PyWarmSessionRegistry {
    #[new]
    #[pyo3(signature = (max_sessions=64))]
    pub fn new(max_sessions: usize) -> PyResult<Self> {
        let registry = WarmSessionRegistry::new(max_sessions).map_err(map_session_err)?;
        Ok(Self { registry })
    }

    /// Create and register a new warm session, optionally with an explicit `session_id` and `vault`.
    #[pyo3(signature = (
        channel_name="main".to_owned(),
        revision_token=None,
        read_only=false,
        client="host_terminal_ipython".to_owned(),
        allowed_bundles=None,
        idle_timeout_secs=300.0,
        session_id=None,
        vault=None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn create_session(
        &self,
        py: Python<'_>,
        channel_name: String,
        revision_token: Option<String>,
        read_only: bool,
        client: String,
        allowed_bundles: Option<Vec<String>>,
        idle_timeout_secs: f64,
        session_id: Option<String>,
        vault: Option<&PySecretVault>,
    ) -> PyResult<PySessionSnapshot> {
        let client_kind = parse_client_kind(&client)?;
        let idle_timeout = parse_positive_duration(idle_timeout_secs, "idle_timeout_secs")?;
        let redactor = vault
            .map(PySecretVault::redactor)
            .unwrap_or_else(|| Arc::new(Redactor::empty()));
        let registry = &self.registry;

        let snap = py
            .detach(|| {
                let channel = build_channel_binding(channel_name, revision_token, read_only)?;
                let mut config = SessionConfig::new(channel, client_kind);
                config.idle_timeout = idle_timeout;
                if let Some(bundles) = allowed_bundles {
                    for bundle in bundles {
                        config = config.allow_bundle(bundle)?;
                    }
                }
                let sid = match session_id {
                    Some(raw) => SessionId::parse(&raw)?,
                    None => SessionId::generate(),
                };
                registry.create_session_with_id(sid, config, redactor)
            })
            .map_err(map_session_err)?;

        Ok(PySessionSnapshot::from(snap))
    }

    /// Fetch a point-in-time telemetry snapshot for `session_id`.
    pub fn snapshot(&self, py: Python<'_>, session_id: String) -> PyResult<PySessionSnapshot> {
        let registry = &self.registry;
        let snap = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                registry.snapshot(&sid)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }

    /// List snapshots of all active registered sessions.
    pub fn list_sessions(&self, py: Python<'_>) -> Vec<PySessionSnapshot> {
        let registry = &self.registry;
        py.detach(|| registry.list_sessions())
            .into_iter()
            .map(PySessionSnapshot::from)
            .collect()
    }

    /// Rebind an idle warm session to a different patch-FS channel or revision token.
    #[pyo3(signature = (session_id, channel_name, revision_token=None, read_only=false))]
    pub fn rebind_channel(
        &self,
        py: Python<'_>,
        session_id: String,
        channel_name: String,
        revision_token: Option<String>,
        read_only: bool,
    ) -> PyResult<PySessionSnapshot> {
        let registry = &self.registry;
        let snap = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                let binding = build_channel_binding(channel_name, revision_token, read_only)?;
                registry.rebind_channel(&sid, binding)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }

    /// Admit an allowlisted dynamic Wasm64 library bundle into `session_id`.
    pub fn attach_bundle(
        &self,
        py: Python<'_>,
        session_id: String,
        bundle: String,
    ) -> PyResult<PySessionSnapshot> {
        let registry = &self.registry;
        let snap = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                registry.attach_bundle(&sid, &bundle)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }

    /// Acquire an exclusive [`PyTurnLease`] for `session_id` with optional per-turn limits and channel verification.
    #[pyo3(signature = (
        session_id,
        expected_channel_name=None,
        expected_revision_token=None,
        expected_read_only=false,
        fuel_limit=None,
        wall_time_secs=None,
        output_bytes_limit=None,
        memory_bytes_limit=None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn begin_turn(
        &self,
        py: Python<'_>,
        session_id: String,
        expected_channel_name: Option<String>,
        expected_revision_token: Option<String>,
        expected_read_only: bool,
        fuel_limit: Option<u64>,
        wall_time_secs: Option<f64>,
        output_bytes_limit: Option<usize>,
        memory_bytes_limit: Option<usize>,
    ) -> PyResult<PyTurnLease> {
        let has_custom_limits = fuel_limit.is_some()
            || wall_time_secs.is_some()
            || output_bytes_limit.is_some()
            || memory_bytes_limit.is_some();
        let custom_limits = if has_custom_limits {
            let mut limits = RunLimits::default();
            if let Some(fuel) = fuel_limit {
                limits.fuel = fuel;
            }
            if let Some(secs) = wall_time_secs {
                limits.wall_time = parse_positive_duration(secs, "wall_time_secs")?;
            }
            if let Some(out) = output_bytes_limit {
                limits.output_bytes_total = out;
            }
            if let Some(mem) = memory_bytes_limit {
                limits.memory_bytes_total = mem;
            }
            Some(limits)
        } else {
            None
        };

        let registry = &self.registry;
        let lease = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                let expected_binding = match expected_channel_name {
                    Some(name) => Some(build_channel_binding(
                        name,
                        expected_revision_token,
                        expected_read_only,
                    )?),
                    None => None,
                };
                registry.begin_turn(&sid, custom_limits, expected_binding.as_ref())
            })
            .map_err(map_session_err)?;
        Ok(PyTurnLease::new(lease))
    }

    /// Signal non-destructive cancellation for the active turn of `session_id`.
    ///
    /// Returns `True` if an active turn was signalled, `False` if idle.
    pub fn cancel_active_turn(&self, py: Python<'_>, session_id: String) -> PyResult<bool> {
        let registry = &self.registry;
        py.detach(|| {
            let sid = SessionId::parse(&session_id)?;
            registry.cancel_active_turn(&sid)
        })
        .map_err(map_session_err)
    }

    /// Reset an idle or closed warm session cleanly while keeping `session_id` and channel binding.
    pub fn reset_session(&self, py: Python<'_>, session_id: String) -> PyResult<PySessionSnapshot> {
        let registry = &self.registry;
        let snap = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                registry.reset_session(&sid)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }

    /// Close and remove `session_id` from the registry, signalling any active turn first.
    pub fn close_session(&self, py: Python<'_>, session_id: String) -> PyResult<PySessionSnapshot> {
        let registry = &self.registry;
        let snap = py
            .detach(|| {
                let sid = SessionId::parse(&session_id)?;
                registry.close_session(&sid)
            })
            .map_err(map_session_err)?;
        Ok(PySessionSnapshot::from(snap))
    }

    /// Evict all idle/closed sessions whose idle timeout has expired at the current wall instant.
    pub fn evict_idle_expired(&self, py: Python<'_>) -> Vec<String> {
        let registry = &self.registry;
        py.detach(|| registry.evict_idle_expired(Instant::now()))
            .into_iter()
            .map(|sid| sid.as_str().to_owned())
            .collect()
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        let registry = &self.registry;
        let count = py.detach(|| registry.list_sessions().len());
        format!("WarmSessionRegistry(active_sessions={count})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyDict;

    #[test]
    fn parse_and_format_client_kind_roundtrip_and_rejection() {
        Python::initialize();
        for (s, expected) in [
            (
                "host_terminal_ipython",
                SessionClientKind::HostTerminalIpython,
            ),
            ("stateless_fastmcp", SessionClientKind::StatelessFastMcp),
            ("python_sdk", SessionClientKind::PythonSdk),
        ] {
            let parsed = parse_client_kind(s).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(client_kind_str(parsed), s);
        }
        assert!(parse_client_kind("jupyter_legacy").is_err());
    }

    #[test]
    fn parse_and_format_failure_kind_all_ten_variants_and_rejection() {
        Python::initialize();
        for (s, expected) in [
            ("invalid_limits", RunFailureKind::InvalidLimits),
            ("invalid_script", RunFailureKind::InvalidScript),
            ("memory_limit_exceeded", RunFailureKind::MemoryLimitExceeded),
            ("wall_time_exceeded", RunFailureKind::WallTimeExceeded),
            ("cancelled", RunFailureKind::Cancelled),
            ("fuel_exhausted", RunFailureKind::FuelExhausted),
            ("output_limit_exceeded", RunFailureKind::OutputLimitExceeded),
            (
                "component_resource_limit_exceeded",
                RunFailureKind::ComponentResourceLimitExceeded,
            ),
            (
                "guest_returned_failure",
                RunFailureKind::GuestReturnedFailure,
            ),
            ("runtime", RunFailureKind::Runtime),
        ] {
            let parsed = parse_failure_kind(s).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(failure_kind_str(parsed), s);
        }
        assert!(parse_failure_kind("unknown_kind").is_err());
    }

    #[test]
    fn parse_positive_duration_accepts_positive_and_rejects_invalid() {
        Python::initialize();
        assert_eq!(
            parse_positive_duration(0.25, "t").unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(
            parse_positive_duration(300.0, "t").unwrap(),
            Duration::from_secs(300)
        );
        for bad in [
            0.0,
            -0.0,
            -1.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
        ] {
            assert!(
                parse_positive_duration(bad, "t").is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn build_channel_binding_writable_readonly_revision_and_validation() {
        let rw = build_channel_binding("main".to_owned(), Some("rev-1".to_owned()), false).unwrap();
        assert_eq!(rw.channel_name, "main");
        assert_eq!(rw.revision_token.as_deref(), Some("rev-1"));
        assert!(!rw.read_only);

        let ro = build_channel_binding("snap".to_owned(), None, true).unwrap();
        assert!(ro.read_only);
        assert!(ro.revision_token.is_none());

        assert!(build_channel_binding("".to_owned(), None, false).is_err());
        assert!(build_channel_binding("main".to_owned(), Some("".to_owned()), false).is_err());
    }

    #[test]
    fn py_warm_session_registry_limits_channel_mismatch_redact_and_eviction() {
        Python::initialize();
        Python::attach(|py| {
            let secrets = PyDict::new(py);
            secrets.set_item("TOK", "secret-val-xyz").unwrap();
            let vault = PySecretVault::from_entries(py, "dev".to_owned(), &secrets, None).unwrap();

            let reg = PyWarmSessionRegistry::new(4).unwrap();
            assert!(reg.__repr__(py).contains("active_sessions=0"));

            let snap = reg
                .create_session(
                    py,
                    "main".to_owned(),
                    Some("rev-1".to_owned()),
                    false,
                    "python_sdk".to_owned(),
                    None,
                    0.005, // 5ms idle timeout so eviction test runs fast
                    Some("ws-evict-1".to_owned()),
                    Some(&vault),
                )
                .unwrap();
            assert!(snap.__repr__().contains("ws-evict-1"));

            // Invalid wall_time_secs fails closed with PyValueError.
            assert!(
                reg.begin_turn(
                    py,
                    "ws-evict-1".to_owned(),
                    None,
                    None,
                    false,
                    Some(10_000),
                    Some(-1.0),
                    None,
                    None,
                )
                .is_err()
            );

            // Channel mismatch fails closed with WarmSessionError.
            assert!(
                reg.begin_turn(
                    py,
                    "ws-evict-1".to_owned(),
                    Some("other-channel".to_owned()),
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                )
                .is_err()
            );

            // Custom limits succeed and lease.redact_bytes redacts using bound vault!
            let lease = reg
                .begin_turn(
                    py,
                    "ws-evict-1".to_owned(),
                    Some("main".to_owned()),
                    Some("rev-1".to_owned()),
                    false,
                    Some(50_000),
                    Some(5.0),
                    Some(8192),
                    Some(16 * 1024 * 1024),
                )
                .unwrap();
            assert!(!lease.is_completed());
            assert!(lease.__repr__().contains("ws-evict-1"));
            let raw = PyBytes::new(py, b"leaked=secret-val-xyz!").into_any();
            assert_eq!(
                lease.redact_bytes(py, &raw).unwrap().as_bytes(),
                b"leaked=[REDACTED]!"
            );
            let done = lease.complete(py, 123, 22).unwrap();
            assert_eq!(done.turns_completed, 1);
            assert_eq!(done.total_fuel_consumed, 123);
            assert_eq!(done.total_output_bytes, 22);
            assert!(lease.is_completed());
            // cancel_active_turn on idle returns Ok(false).
            assert!(!reg.cancel_active_turn(py, "ws-evict-1".to_owned()).unwrap());

            // After sleeping past 5ms idle timeout, evict_idle_expired removes the session.
            std::thread::sleep(Duration::from_millis(15));
            let evicted = reg.evict_idle_expired(py);
            assert_eq!(evicted, vec!["ws-evict-1".to_owned()]);
            assert!(reg.list_sessions(py).is_empty());
        });
    }
}
