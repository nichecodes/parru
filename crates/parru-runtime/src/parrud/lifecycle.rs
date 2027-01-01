//! `parrud` lifecycle management: strict `600 s` 3-counter idle exit (`D04-15`),
//! safe two-lock `flock` (`File::try_lock()`), `0700` runtime dir hardening,
//! scrubbed-environment auto-spawn, deterministic `build_id` auto-restart, and
//! platform daemon boundary (`#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::parrud::duckdb_writer::AuditMetricsSnapshot;
pub use crate::parrud_pqc::keys::PARRU_BUILD_ID;
#[cfg(not(target_os = "macos"))]
use crate::parrud_pqc::keys::PARRU_LINUX_INMEM_KEY_FD_ENV;
use crate::parrud_pqc::keys::{DaemonDiscovery, read_discovery_0600};

/// Frozen ACL2-mirrored constant (`gate2c_rust_seam_contract.md` §2).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
pub const DAEMON_LOCK_FILE: &str = "parrud.lock";
pub const SPAWN_LOCK_FILE: &str = "parrud.spawn.lock";
pub const DAEMON_JSON_FILE: &str = "daemon.json";
pub const DAEMON_LOG_FILE: &str = "parrud.log";
pub const DAEMON_AUDIT_DB_FILE: &str = "parrud_audit.duckdb";
pub const PARRU_DAEMON_DETACH_ENV: &str = "PARRU_DAEMON_DETACH";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonPhase {
    Running,
    Draining,
    Stopped,
}

impl DaemonPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Draining => "draining",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LifecycleState {
    pub phase: DaemonPhase,
    pub active_sessions: usize,
    pub active_tasks: usize,
    /// Authenticated active `h3` application control/bridge/SSE streams ONLY;
    /// NEVER raw QUIC/QPACK transport streams and NEVER experimental `moqt`.
    pub open_control_streams: usize,
    pub last_activity: tokio::time::Instant,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LifecycleSnapshot {
    pub phase: DaemonPhase,
    pub active_sessions: usize,
    pub active_tasks: usize,
    pub open_control_streams: usize,
    pub idle_secs: u64,
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Exact 3-counter idle-exit supervisor (`D04-15`).
///
/// Automatic idle exit fires ONLY when:
/// `phase == Running && !idle_timeout.is_zero() && active_sessions == 0 && active_tasks == 0 && open_control_streams == 0 && now - last_activity >= idle_timeout`.
pub struct IdleTracker {
    idle_timeout: Duration,
    state: Mutex<LifecycleState>,
    notify: Notify,
}

pub struct SessionLifecycleGuard {
    tracker: Arc<IdleTracker>,
}

impl Drop for SessionLifecycleGuard {
    fn drop(&mut self) {
        let mut s = lock_unpoisoned(&self.tracker.state);
        s.active_sessions = s.active_sessions.saturating_sub(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.tracker.notify.notify_waiters();
    }
}

pub struct TaskLifecycleGuard {
    tracker: Arc<IdleTracker>,
}

impl Drop for TaskLifecycleGuard {
    fn drop(&mut self) {
        let mut s = lock_unpoisoned(&self.tracker.state);
        s.active_tasks = s.active_tasks.saturating_sub(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.tracker.notify.notify_waiters();
    }
}

pub struct ControlStreamGuard {
    tracker: Arc<IdleTracker>,
}

impl Drop for ControlStreamGuard {
    fn drop(&mut self) {
        let mut s = lock_unpoisoned(&self.tracker.state);
        s.open_control_streams = s.open_control_streams.saturating_sub(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.tracker.notify.notify_waiters();
    }
}

impl IdleTracker {
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            state: Mutex::new(LifecycleState {
                phase: DaemonPhase::Running,
                active_sessions: 0,
                active_tasks: 0,
                open_control_streams: 0,
                last_activity: tokio::time::Instant::now(),
            }),
            notify: Notify::new(),
        }
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn try_acquire_session(self: &Arc<Self>) -> Option<SessionLifecycleGuard> {
        let mut s = lock_unpoisoned(&self.state);
        if s.phase != DaemonPhase::Running {
            return None;
        }
        s.active_sessions = s.active_sessions.saturating_add(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.notify.notify_waiters();
        Some(SessionLifecycleGuard {
            tracker: Arc::clone(self),
        })
    }

    pub fn try_acquire_task(self: &Arc<Self>) -> Option<TaskLifecycleGuard> {
        let mut s = lock_unpoisoned(&self.state);
        if s.phase != DaemonPhase::Running {
            return None;
        }
        s.active_tasks = s.active_tasks.saturating_add(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.notify.notify_waiters();
        Some(TaskLifecycleGuard {
            tracker: Arc::clone(self),
        })
    }

    pub fn try_acquire_control_stream(self: &Arc<Self>) -> Option<ControlStreamGuard> {
        let mut s = lock_unpoisoned(&self.state);
        if s.phase != DaemonPhase::Running {
            return None;
        }
        s.open_control_streams = s.open_control_streams.saturating_add(1);
        s.last_activity = tokio::time::Instant::now();
        drop(s);
        self.notify.notify_waiters();
        Some(ControlStreamGuard {
            tracker: Arc::clone(self),
        })
    }

    pub fn touch(&self) {
        let mut s = lock_unpoisoned(&self.state);
        if s.phase == DaemonPhase::Running {
            s.last_activity = tokio::time::Instant::now();
            drop(s);
            self.notify.notify_waiters();
        }
    }

    pub fn snapshot(&self) -> LifecycleSnapshot {
        let s = lock_unpoisoned(&self.state);
        let idle_secs =
            if s.active_sessions == 0 && s.active_tasks == 0 && s.open_control_streams == 0 {
                tokio::time::Instant::now()
                    .saturating_duration_since(s.last_activity)
                    .as_secs()
            } else {
                0
            };
        LifecycleSnapshot {
            phase: s.phase,
            active_sessions: s.active_sessions,
            active_tasks: s.active_tasks,
            open_control_streams: s.open_control_streams,
            idle_secs,
        }
    }

    /// Wait until either explicit drain begins OR all 3 counters stay at `0` for
    /// at least `idle_timeout`, atomically flipping `Running -> Draining`.
    /// When `idle_timeout.is_zero()`, automatic idle exit is disabled and this
    /// waits until [`Self::begin_explicit_drain`].
    pub async fn wait_until_idle_and_begin_drain(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let sleep_until_opt = {
                let mut s = lock_unpoisoned(&self.state);
                if s.phase != DaemonPhase::Running {
                    return;
                }
                if self.idle_timeout.is_zero()
                    || s.active_sessions != 0
                    || s.active_tasks != 0
                    || s.open_control_streams != 0
                {
                    None
                } else {
                    let now = tokio::time::Instant::now();
                    let elapsed = now.saturating_duration_since(s.last_activity);
                    if elapsed >= self.idle_timeout {
                        s.phase = DaemonPhase::Draining;
                        return;
                    }
                    s.last_activity.checked_add(self.idle_timeout)
                }
            };

            if let Some(deadline) = sleep_until_opt {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {}
                    () = &mut notified => {}
                }
            } else {
                notified.await;
            }
        }
    }

    pub fn begin_explicit_drain(&self) {
        let mut s = lock_unpoisoned(&self.state);
        if s.phase == DaemonPhase::Running {
            s.phase = DaemonPhase::Draining;
        }
        drop(s);
        self.notify.notify_waiters();
    }

    pub fn mark_stopped(&self) {
        let mut s = lock_unpoisoned(&self.state);
        s.phase = DaemonPhase::Stopped;
        drop(s);
        self.notify.notify_waiters();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    Usage(String),
    AlreadyRunning(PathBuf),
    NotFound(PathBuf),
    Security(String),
    Timeout(String),
    Unsupported(String),
    Io(String),
}

impl LifecycleError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) => "usage_error",
            Self::AlreadyRunning(_) => "daemon_already_running",
            Self::NotFound(_) => "daemon_not_running",
            Self::Security(_) => "insecure_runtime_dir",
            Self::Timeout(_) => "lifecycle_timeout",
            Self::Unsupported(_) => "unsupported_platform",
            Self::Io(_) => "lifecycle_io_error",
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::AlreadyRunning(_) | Self::NotFound(_) => 3,
            Self::Security(_) => 5,
            Self::Timeout(_) => 6,
            Self::Unsupported(_) => 7,
            Self::Io(_) => 1,
        }
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::AlreadyRunning(p) => {
                write!(f, "parrud lock already held at {}", p.display())
            }
            Self::NotFound(p) => write!(f, "runtime directory not found: {}", p.display()),
            Self::Security(msg) => write!(f, "security check failed: {msg}"),
            Self::Timeout(msg) => write!(f, "timeout: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for LifecycleError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaemonMode {
    Daemon,
    InProcess,
}

/// Platform daemon precedence matrix (`lane2_actors_duckdb_lifecycle.md` §6.5):
/// - Explicit `--daemon` / `--no-daemon` always beat `PARRU_NO_DAEMON`.
/// - Conflicting flags or invalid non-empty `PARRU_NO_DAEMON` fail closed with usage error.
/// - Default when unset: `Daemon` on Apple Silicon macOS, `InProcess` on Linux.
pub fn resolve_daemon_mode(
    cli_daemon: bool,
    cli_no_daemon: bool,
    env_no_daemon: Option<&str>,
    is_macos: bool,
) -> Result<DaemonMode, LifecycleError> {
    if cli_daemon && cli_no_daemon {
        return Err(LifecycleError::Usage(
            "cannot combine --daemon and --no-daemon".to_owned(),
        ));
    }
    if cli_no_daemon {
        return Ok(DaemonMode::InProcess);
    }
    if cli_daemon {
        return Ok(DaemonMode::Daemon);
    }
    if let Some(raw) = env_no_daemon {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return match trimmed {
                "1" => Ok(DaemonMode::InProcess),
                "0" => Ok(DaemonMode::Daemon),
                other => Err(LifecycleError::Usage(format!(
                    "invalid PARRU_NO_DAEMON={other:?} (expected '0' or '1')"
                ))),
            };
        }
    }
    if is_macos {
        Ok(DaemonMode::Daemon)
    } else {
        Ok(DaemonMode::InProcess)
    }
}

fn validate_absolute_clean_path(path: &Path, label: &str) -> Result<(), LifecycleError> {
    if path.as_os_str().is_empty() {
        return Err(LifecycleError::Usage(format!("{label} must not be empty")));
    }
    if !path.is_absolute() {
        return Err(LifecycleError::Usage(format!(
            "{label} must be an absolute path: {}",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(LifecycleError::Security(format!(
                "{label} must not contain '..': {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_secure_dir_unix(path: &Path) -> Result<(), LifecycleError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = fs::symlink_metadata(path)
        .map_err(|e| LifecycleError::Io(format!("lstat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(LifecycleError::Security(format!(
            "refusing symlinked runtime dir {}",
            path.display()
        )));
    }
    if !meta.is_dir() {
        return Err(LifecycleError::Security(format!(
            "runtime dir is not a directory: {}",
            path.display()
        )));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(LifecycleError::Security(format!(
            "runtime dir {} owned by uid {} (expected {euid})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(LifecycleError::Security(format!(
            "insecure permissions {:04o} on {} (expected 0700)",
            mode,
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn open_secure_lock_file(path: &Path) -> Result<File, LifecycleError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(LifecycleError::Security(format!(
                "refusing symlinked lock file {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(LifecycleError::Security(format!(
                "lock path is not a regular file: {}",
                path.display()
            )));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .mode(0o600)
        .open(path)
        .map_err(|e| LifecycleError::Io(format!("open lock {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| LifecycleError::Io(format!("fstat lock {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(LifecycleError::Security(format!(
            "opened lock descriptor is not a regular file: {}",
            path.display()
        )));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(LifecycleError::Security(format!(
            "lock file {} owned by uid {} (expected {euid})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(LifecycleError::Security(format!(
            "insecure lock file mode {:04o} on {}",
            mode,
            path.display()
        )));
    }
    Ok(file)
}

/// Hardened `0700` runtime directory + safe Rust `1.102` `File::try_lock()` /
/// `File::lock()` two-lock lifecycle coordination (zero `unsafe`).
#[derive(Clone, Debug)]
pub struct DaemonRuntimeDir {
    root: PathBuf,
}

impl DaemonRuntimeDir {
    pub fn resolve_default(cli_override: Option<&Path>) -> Result<PathBuf, LifecycleError> {
        if let Some(dir) = cli_override {
            validate_absolute_clean_path(dir, "--runtime-dir")?;
            return Ok(dir.to_path_buf());
        }
        if let Some(env_val) = std::env::var_os("PARRU_RUNTIME_DIR")
            && !env_val.is_empty()
        {
            let p = PathBuf::from(env_val);
            validate_absolute_clean_path(&p, "PARRU_RUNTIME_DIR")?;
            return Ok(p);
        }
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| LifecycleError::Usage("HOME is unset".to_owned()))?;
            let path = home.join("Library").join("Caches").join("parru");
            validate_absolute_clean_path(&path, "macOS default runtime dir")?;
            Ok(path)
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
                let xdg_path = PathBuf::from(xdg);
                if validate_absolute_clean_path(&xdg_path, "XDG_RUNTIME_DIR").is_ok()
                    && verify_secure_dir_unix(&xdg_path).is_ok()
                {
                    return Ok(xdg_path.join("parru"));
                }
            }
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| LifecycleError::Usage("HOME is unset".to_owned()))?;
            let path = home.join(".cache").join("parru");
            validate_absolute_clean_path(&path, "Linux default runtime dir")?;
            Ok(path)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err(LifecycleError::Unsupported(
                "parrud is supported on macOS and Linux only".to_owned(),
            ))
        }
    }

    /// Open an existing runtime directory strictly read-only (`status`/`ps`/`kill`
    /// MUST never create a missing directory).
    pub fn open_existing_secure(path: &Path) -> Result<Self, LifecycleError> {
        validate_absolute_clean_path(path, "runtime dir")?;
        if fs::symlink_metadata(path).is_err() {
            return Err(LifecycleError::NotFound(path.to_path_buf()));
        }
        #[cfg(unix)]
        verify_secure_dir_unix(path)?;
        Ok(Self {
            root: path.to_path_buf(),
        })
    }

    /// Create (with `0700`) or verify an existing `0700` owner-only runtime dir.
    /// Safe under concurrent cold starts (`AlreadyExists` verified via `lstat`);
    /// never silently `chmod`s an existing insecure directory (`P2-15`).
    pub fn open_or_create_secure(path: &Path) -> Result<Self, LifecycleError> {
        validate_absolute_clean_path(path, "runtime dir")?;
        match fs::symlink_metadata(path) {
            Ok(_) => {
                #[cfg(unix)]
                verify_secure_dir_unix(path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent).map_err(|e| {
                        LifecycleError::Io(format!("create parent {}: {e}", parent.display()))
                    })?;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    if let Err(e) = builder.create(path)
                        && e.kind() != std::io::ErrorKind::AlreadyExists
                    {
                        return Err(LifecycleError::Io(format!(
                            "create runtime dir {}: {e}",
                            path.display()
                        )));
                    }
                    verify_secure_dir_unix(path)?;
                }
                #[cfg(not(unix))]
                if let Err(e) = fs::create_dir(path)
                    && e.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(LifecycleError::Io(format!(
                        "create runtime dir {}: {e}",
                        path.display()
                    )));
                }
            }
            Err(err) => {
                return Err(LifecycleError::Io(format!(
                    "lstat {}: {err}",
                    path.display()
                )));
            }
        }
        Ok(Self {
            root: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn daemon_lock_path(&self) -> PathBuf {
        self.root.join(DAEMON_LOCK_FILE)
    }

    pub fn spawn_lock_path(&self) -> PathBuf {
        self.root.join(SPAWN_LOCK_FILE)
    }

    pub fn daemon_json_path(&self) -> PathBuf {
        self.root.join(DAEMON_JSON_FILE)
    }

    pub fn audit_db_path(&self) -> PathBuf {
        self.root.join(DAEMON_AUDIT_DB_FILE)
    }

    pub fn log_path(&self) -> PathBuf {
        self.root.join(DAEMON_LOG_FILE)
    }

    pub fn tmp_dir_path(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Acquire exclusive non-blocking `parrud.lock` owned by the live daemon
    /// for its entire lifetime (safe Rust `1.102` `File::try_lock()`).
    pub fn try_acquire_daemon_lock(&self) -> Result<File, LifecycleError> {
        let lock_path = self.daemon_lock_path();
        #[cfg(unix)]
        let file = open_secure_lock_file(&lock_path)?;
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| LifecycleError::Io(format!("open lock: {e}")))?;

        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(LifecycleError::AlreadyRunning(lock_path)),
            Err(TryLockError::Error(e)) => Err(LifecycleError::Io(format!(
                "flock {}: {e}",
                lock_path.display()
            ))),
        }
    }

    /// Acquire exclusive blocking `parrud.spawn.lock` serializing auto-spawn
    /// and `build_id` restarts across concurrent CLI clients.
    pub fn acquire_spawn_lock(&self) -> Result<File, LifecycleError> {
        let lock_path = self.spawn_lock_path();
        #[cfg(unix)]
        let file = open_secure_lock_file(&lock_path)?;
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| LifecycleError::Io(format!("open spawn lock: {e}")))?;

        file.lock()
            .map_err(|e| LifecycleError::Io(format!("flock {}: {e}", lock_path.display())))?;
        Ok(file)
    }

    /// Remove `daemon.json` ONLY if its `instance_id` matches `expected_instance_id`,
    /// preventing a dying daemon from unlinking a successor's discovery file.
    pub fn remove_discovery_if_instance_matches(
        &self,
        expected_instance_id: &str,
    ) -> Result<bool, LifecycleError> {
        let path = self.daemon_json_path();
        if fs::symlink_metadata(&path).is_err() {
            return Ok(false);
        }
        let disc = read_discovery_0600(&path)
            .map_err(|e| LifecycleError::Security(format!("read discovery before unlink: {e}")))?;
        if disc.instance_id != expected_instance_id {
            return Ok(false);
        }
        fs::remove_file(&path)
            .map_err(|e| LifecycleError::Io(format!("unlink {}: {e}", path.display())))?;
        Ok(true)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    pub state: String,
    pub pid: u32,
    pub instance_id: String,
    pub build_id: String,
    pub addr: String,
    pub v6_addr: Option<String>,
    pub alpn: Vec<String>,
    pub pqc_kex_groups: Vec<String>,
    pub pqc_sig_alg: String,
    pub uptime_secs: u64,
    pub requests_served: u64,
    pub active_sessions: usize,
    pub active_tasks: usize,
    pub open_control_streams: usize,
    pub open_secret_leases: usize,
    pub idle_timeout_secs: u64,
    pub idle_secs: u64,
    pub max_sessions: usize,
    pub audit_writer: AuditMetricsSnapshot,
    pub pool: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moqt: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KillRequest {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub daemon: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KillResult {
    pub target: String,
    pub result: String,
    pub closed_sessions: usize,
    pub forced: bool,
}

/// Construct the strict minimal allowlisted environment passed to auto-spawned
/// `parrud` after `Command::env_clear()`.
///
/// NEVER inherits `SECRETSPEC_*`, `secretspec run` vars, `*_TOKEN`, `*_KEY`,
/// `*_SECRET`, `*_PASSWORD`, `OPENAI_*`, `ANTHROPIC_*`, `AWS_*`, `GITHUB_*`,
/// temp lease paths, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `LD_LIBRARY_PATH`,
/// `DYLD_LIBRARY_PATH`, `PYTHONPATH`, or `VIRTUAL_ENV`.
pub fn build_scrubbed_spawn_env(
    runtime_dir: &Path,
    parrud_exe: &Path,
    linux_inmem_key_fd: Option<i32>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && Path::new(&home).is_absolute()
    {
        env.insert("HOME".to_owned(), home);
    }
    env.insert(
        "TMPDIR".to_owned(),
        runtime_dir.join("tmp").to_string_lossy().into_owned(),
    );
    env.insert("LANG".to_owned(), "C".to_owned());
    env.insert("LC_ALL".to_owned(), "C".to_owned());
    env.insert(PARRU_DAEMON_DETACH_ENV.to_owned(), "1".to_owned());

    #[cfg(target_os = "macos")]
    {
        // Explicit non-inherited binary path so `file-lease` embedded helper runs
        // without Rust 2024 unsafe `std::env::set_var` (Lane 1 #348 #5).
        env.insert(
            "SECRETSPEC_BIN".to_owned(),
            parrud_exe.to_string_lossy().into_owned(),
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = parrud_exe;
        if let Some(fd) = linux_inmem_key_fd
            && fd >= 3
        {
            env.insert(PARRU_LINUX_INMEM_KEY_FD_ENV.to_owned(), fd.to_string());
        }
    }
    #[cfg(target_os = "macos")]
    let _ = linux_inmem_key_fd;

    env
}

/// Launch `parrud` with a scrubbed environment (`Command::env_clear()`),
/// `0700` private `TMPDIR`, null stdin/stdout, and `0600` non-symlink `parrud.log`.
pub fn spawn_scrubbed(
    parrud_exe: &Path,
    runtime_dir: &Path,
    extra_args: &[String],
    linux_inmem_key_fd: Option<i32>,
) -> Result<Child, LifecycleError> {
    let dir = DaemonRuntimeDir::open_or_create_secure(runtime_dir)?;
    let private_tmp = dir.tmp_dir_path();
    let _ = DaemonRuntimeDir::open_or_create_secure(&private_tmp)?;

    let env_map = build_scrubbed_spawn_env(dir.path(), parrud_exe, linux_inmem_key_fd);

    let log_path = dir.log_path();
    #[cfg(unix)]
    let stderr_stdio = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .mode(0o600)
            .open(&log_path)
            .map_err(|e| LifecycleError::Io(format!("open log {}: {e}", log_path.display())))?;
        let meta = log_file
            .metadata()
            .map_err(|e| LifecycleError::Io(format!("fstat log {}: {e}", log_path.display())))?;
        let euid = rustix::process::geteuid().as_raw();
        if !meta.is_file() || meta.uid() != euid {
            return Err(LifecycleError::Security(format!(
                "log file {} failed regular-file/owner check",
                log_path.display()
            )));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            log_file
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    LifecycleError::Security(format!(
                        "tighten insecure log file {}: {e}",
                        log_path.display()
                    ))
                })?;
        }
        Stdio::from(log_file)
    };
    #[cfg(not(unix))]
    let stderr_stdio = Stdio::null();

    let mut cmd = Command::new(parrud_exe);
    cmd.env_clear()
        .envs(&env_map)
        .current_dir(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path())
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_stdio);

    cmd.spawn()
        .map_err(|e| LifecycleError::Io(format!("spawn {}: {e}", parrud_exe.display())))
}

/// Resolve the `parrud` binary next to `current_exe()` or inside `target/{release,debug}`.
pub fn resolve_parrud_binary(explicit: Option<&Path>) -> Result<PathBuf, LifecycleError> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(LifecycleError::NotFound(p.to_path_buf()));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join("parrud");
        if sibling.is_file() {
            return Ok(sibling);
        }
        for anc in exe.ancestors().skip(1).take(5) {
            for rel in ["target/release/parrud", "target/debug/parrud"] {
                let cand = anc.join(rel);
                if cand.is_file() {
                    return Ok(cand);
                }
            }
        }
    }
    Err(LifecycleError::NotFound(PathBuf::from("parrud")))
}

/// Two-lock auto-spawn & `PARRU_BUILD_ID` auto-restart orchestration.
///
/// Transport-agnostic via `probe_build_id` and `request_shutdown` callbacks so
/// Wave C2 unit tests and Wave C3 PQC QUIC `h3` clients share the exact lock
/// protocol without circular dependencies.
#[allow(clippy::too_many_arguments)]
pub fn ensure_daemon_running_with_hooks<FProbe, FKill>(
    runtime_dir: &Path,
    parrud_exe: &Path,
    extra_args: &[String],
    expected_build_id: &str,
    shutdown_wait: Duration,
    startup_wait: Duration,
    mut probe_build_id: FProbe,
    mut request_shutdown: FKill,
) -> Result<DaemonDiscovery, LifecycleError>
where
    FProbe: FnMut(&DaemonDiscovery) -> Option<String>,
    FKill: FnMut(&DaemonDiscovery) -> Result<(), String>,
{
    let dir = DaemonRuntimeDir::open_or_create_secure(runtime_dir)?;
    let disc_path = dir.daemon_json_path();

    // Fast path without acquiring spawn lock if matching live daemon already responds.
    if let Ok(disc) = read_discovery_0600(&disc_path)
        && probe_build_id(&disc).as_deref() == Some(expected_build_id)
    {
        return Ok(disc);
    }

    // Serialize cold spawns and build_id restarts across concurrent CLI clients.
    let _spawn_lock = dir.acquire_spawn_lock()?;

    // Double-check after acquiring spawn lock.
    if let Ok(disc) = read_discovery_0600(&disc_path)
        && let Some(live_build) = probe_build_id(&disc)
    {
        if live_build == expected_build_id {
            return Ok(disc);
        }
        // Build mismatch: request graceful shutdown (draining DuckDB cleanly) and
        // wait for exclusive `parrud.lock` release before spawning successor.
        let _ = request_shutdown(&disc);
        let stop_deadline = Instant::now() + shutdown_wait;
        let probe_lock = loop {
            match dir.try_acquire_daemon_lock() {
                Ok(lock) => break lock,
                Err(LifecycleError::AlreadyRunning(_)) if Instant::now() < stop_deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(LifecycleError::AlreadyRunning(_)) => {
                    return Err(LifecycleError::Timeout(
                        "timed out waiting for mismatched parrud to exit".to_owned(),
                    ));
                }
                Err(other) => return Err(other),
            }
        };
        let _ = dir.remove_discovery_if_instance_matches(&disc.instance_id);
        drop(probe_lock);
    } else {
        // P2-17: Explicitly match `try_acquire_daemon_lock()`: if another live
        // daemon still holds `parrud.lock`, reprobe until deadline instead of
        // spawning a competing daemon; propagate security/IO errors!
        let reprobe_deadline = Instant::now() + startup_wait;
        loop {
            match dir.try_acquire_daemon_lock() {
                Ok(probe_lock) => {
                    let _ = fs::remove_file(&disc_path);
                    drop(probe_lock);
                    break;
                }
                Err(LifecycleError::AlreadyRunning(_)) => {
                    if let Ok(disc) = read_discovery_0600(&disc_path)
                        && probe_build_id(&disc).as_deref() == Some(expected_build_id)
                    {
                        return Ok(disc);
                    }
                    if Instant::now() >= reprobe_deadline {
                        return Err(LifecycleError::Timeout(
                            "timed out waiting for live parrud holding lock to become ready"
                                .to_owned(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(other) => return Err(other),
            }
        }
    }

    let mut child = spawn_scrubbed(parrud_exe, dir.path(), extra_args, None)?;
    let start_deadline = Instant::now() + startup_wait;
    while Instant::now() < start_deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(LifecycleError::Io(format!(
                "parrud exited early during startup with status {status}"
            )));
        }
        if let Ok(disc) = read_discovery_0600(&disc_path)
            && probe_build_id(&disc).as_deref() == Some(expected_build_id)
        {
            return Ok(disc);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(LifecycleError::Timeout(format!(
        "timed out waiting for parrud readiness in {}",
        dir.path().display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn strict_600s_idle_exit_requires_all_three_counters_zero() {
        let tracker = Arc::new(IdleTracker::new(Duration::from_secs(
            DEFAULT_IDLE_TIMEOUT_SECS,
        )));

        // 1. active_sessions > 0 prevents exit past 600s.
        let s_guard = tracker.try_acquire_session().expect("session guard");
        let t_idle = Arc::clone(&tracker);
        let waiter = tokio::spawn(async move { t_idle.wait_until_idle_and_begin_drain().await });
        tokio::time::advance(Duration::from_secs(605)).await;
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "must not exit with active session");

        // 2. active_tasks > 0 prevents exit past another 600s after session drops.
        let t_guard = tracker.try_acquire_task().expect("task guard");
        drop(s_guard);
        tokio::time::advance(Duration::from_secs(605)).await;
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "must not exit with active task");

        // 3. open_control_streams > 0 prevents exit past another 600s after task drops.
        let c_guard = tracker
            .try_acquire_control_stream()
            .expect("control stream guard");
        drop(t_guard);
        tokio::time::advance(Duration::from_secs(605)).await;
        tokio::task::yield_now().await;
        assert!(
            !waiter.is_finished(),
            "must not exit with open control stream"
        );

        // 4. Once all 3 hit 0, stay alive at 599.999s, then exit at 600s!
        drop(c_guard);
        tokio::time::advance(Duration::from_millis(599_999)).await;
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "must not exit at 599.999s");

        tokio::time::advance(Duration::from_millis(2)).await;
        waiter.await.expect("waiter completed at 600s");
        assert_eq!(tracker.snapshot().phase, DaemonPhase::Draining);
        assert!(
            tracker.try_acquire_session().is_none(),
            "admission must close once draining"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_zero_disables_automatic_exit() {
        let tracker = Arc::new(IdleTracker::new(Duration::ZERO));
        let t_idle = Arc::clone(&tracker);
        let waiter = tokio::spawn(async move { t_idle.wait_until_idle_and_begin_drain().await });
        tokio::time::advance(Duration::from_secs(86_400)).await;
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "zero idle timeout must disable exit");
        tracker.begin_explicit_drain();
        waiter.await.expect("explicit drain wakes waiter");
    }

    #[test]
    fn runtime_dir_permissions_symlinks_and_flock_exclusion() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let secure = tmp.path().join("rt");
        let dir = DaemonRuntimeDir::open_or_create_secure(&secure).expect("create 0700 dir");

        // Exclusive flock blocks second holder with AlreadyRunning.
        let lock1 = dir.try_acquire_daemon_lock().expect("lock 1");
        assert!(matches!(
            dir.try_acquire_daemon_lock(),
            Err(LifecycleError::AlreadyRunning(_))
        ));
        drop(lock1);
        let _lock2 = dir.try_acquire_daemon_lock().expect("lock 2 after release");

        // Insecure existing 0755 dir fails closed without chmod.
        let bad = tmp.path().join("bad_mode");
        fs::create_dir(&bad).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
            assert!(matches!(
                DaemonRuntimeDir::open_or_create_secure(&bad),
                Err(LifecycleError::Security(_))
            ));
            let sym = tmp.path().join("sym");
            std::os::unix::fs::symlink(&secure, &sym).expect("symlink");
            assert!(matches!(
                DaemonRuntimeDir::open_or_create_secure(&sym),
                Err(LifecycleError::Security(_))
            ));
        }

        // open_existing_secure must NEVER create missing dir.
        let missing = tmp.path().join("does_not_exist");
        assert!(matches!(
            DaemonRuntimeDir::open_existing_secure(&missing),
            Err(LifecycleError::NotFound(_))
        ));
        assert!(!missing.exists());
    }

    #[test]
    fn daemon_mode_platform_precedence_matrix() {
        // Default: macOS -> Daemon, Linux -> InProcess.
        assert_eq!(
            resolve_daemon_mode(false, false, None, true).unwrap(),
            DaemonMode::Daemon
        );
        assert_eq!(
            resolve_daemon_mode(false, false, None, false).unwrap(),
            DaemonMode::InProcess
        );
        // Env overrides default.
        assert_eq!(
            resolve_daemon_mode(false, false, Some("1"), true).unwrap(),
            DaemonMode::InProcess
        );
        assert_eq!(
            resolve_daemon_mode(false, false, Some("0"), false).unwrap(),
            DaemonMode::Daemon
        );
        // CLI flags override env.
        assert_eq!(
            resolve_daemon_mode(true, false, Some("1"), false).unwrap(),
            DaemonMode::Daemon
        );
        assert_eq!(
            resolve_daemon_mode(false, true, Some("0"), true).unwrap(),
            DaemonMode::InProcess
        );
        // Conflicts and invalid values fail closed.
        assert!(resolve_daemon_mode(true, true, None, false).is_err());
        assert!(resolve_daemon_mode(false, false, Some("yes"), false).is_err());
    }

    #[test]
    fn scrubbed_spawn_env_excludes_all_secrets_and_loader_overrides() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = build_scrubbed_spawn_env(tmp.path(), Path::new("/usr/local/bin/parrud"), None);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("C"));
        assert_eq!(
            env.get(PARRU_DAEMON_DETACH_ENV).map(String::as_str),
            Some("1")
        );
        for forbidden in [
            "SECRETSPEC_PROFILE",
            "SECRETSPEC_PROVIDER",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "PYTHONPATH",
            "VIRTUAL_ENV",
        ] {
            assert!(
                !env.contains_key(forbidden),
                "forbidden var {forbidden} must not appear in scrubbed env"
            );
        }
    }
}
