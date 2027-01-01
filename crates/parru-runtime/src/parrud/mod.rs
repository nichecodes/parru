//! Zero-UDS Dual-Stack Loopback PQC QUIC (`h3` + isolated `moqt`), Lock-Free
//! Actor, and Dedicated Async DuckDB Audit Writer `parrud` runtime
//! (`#![forbid(unsafe_code)]`).

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::Notify;

pub use crate::parrud_pqc::{keys, pqc_tls, quic, secrets_overlay};

pub mod actors;
pub mod client;
pub mod duckdb_writer;
pub mod h3;
pub mod lifecycle;
pub mod mcp;
pub mod mcp_stdio_bridge;
pub mod moqt;

pub use actors::{
    CancelDisposition, CancelReceipt, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_MAILBOX_CAPACITY,
    DaemonError, DaemonSharedConfig, DaemonTransportMeta, MAX_FRAME_BYTES, SessionCancelHandle,
    SessionHandle, SessionPsEntry, SessionRegistry, TaskRegistry,
};
pub use client::{
    ClientFacadeError, EmbeddedInMemoryParrud, EmbeddedParrudConfig, McpHttpReply,
    MoqtReceivedObject, NegativeProbeOutcome, ParrudClientHandle, RawH3Reply,
};
pub use duckdb_writer::{
    AuditBarrierStats, AuditError, AuditEventContext, AuditEventKind, AuditMetricsSnapshot,
    AuditOutcome, AuditWriterHandle, DEFAULT_AUDIT_QUEUE_CAPACITY, DuckDbAuditWriter,
    ScrubbedEvent,
};
pub use h3::{H3Config, H3Server, ParrudH3Client};
pub use lifecycle::{
    ControlStreamGuard, DEFAULT_IDLE_TIMEOUT_SECS, DaemonMode, DaemonPhase, DaemonRuntimeDir,
    DaemonStatusSnapshot, IdleTracker, KillRequest, KillResult, LifecycleError, LifecycleSnapshot,
    LifecycleState, PARRU_BUILD_ID, SessionLifecycleGuard, TaskLifecycleGuard,
    build_scrubbed_spawn_env, ensure_daemon_running_with_hooks, resolve_daemon_mode,
    resolve_parrud_binary, spawn_scrubbed,
};
pub use mcp::{McpCore, McpCoreOptions, McpServiceBackend};
pub use mcp_stdio_bridge::{StdioBridgeOptions, run_stdio_bridge, run_stdio_bridge_io};
pub use moqt::{MoqtLimits, MoqtMetricsSnapshot, MoqtSupervisor, ParrudMoqtClient};

use crate::EngineIsaPolicy;
use crate::artifact_cdn::{ArtifactRegistry, ArtifactRegistryConfig, CdnMirror};
use crate::dylink_guest::DylinkBundleCatalog;
use crate::uv_env::{
    ParruEnvToml, normalize_bundle_name, plan_runtime_supply, resolve_native_bundle_closure,
};
use crate::warm_pool::WarmEnginePool;
use pqc_tls::{AlpnProtocol, PqcKexGroup, PqcSigAlg};
use quic::{ParrudQuicListener, QuicServerOptions};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DaemonExit {
    Success = 0,
    Failure = 1,
    Usage = 2,
    Unavailable = 3,
    SessionNotFound = 4,
    Denied = 5,
    Timeout = 6,
    Unsupported = 7,
}

pub type DaemonFailure = (DaemonExit, String);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyProviderMode {
    FileLease,
    InMemory,
}

#[derive(Clone, Debug)]
pub struct ParrudConfig {
    pub runtime_dir: Option<PathBuf>,
    pub max_sessions: usize,
    pub key_provider: KeyProviderMode,
    pub sig_alg: PqcSigAlg,
    pub bind_v6: bool,
    /// `None` uses `<runtime_dir>/parrud_audit.duckdb`; `Some(":memory:")` uses in-memory DuckDB.
    pub audit_db: Option<PathBuf>,
    /// `Duration::ZERO` disables automatic idle exit; default `600 s`.
    pub idle_timeout: Duration,
    pub cpython_wasm: Option<PathBuf>,
    pub cpython_dyn_wasm: Option<PathBuf>,
    pub dylink_manifest: Option<PathBuf>,
    pub env_toml: Option<PathBuf>,
    pub cdn_index: Option<String>,
    pub cdn_cache_dir: Option<PathBuf>,
    pub supply_bundles: Option<Vec<String>>,
    pub cdn_offline: bool,
    pub cdn_allow_http: bool,
    pub scientific_wasm: Option<PathBuf>,
    pub scientific_simd128_wasm: Option<PathBuf>,
    pub scientific_site_zip: Option<PathBuf>,
    pub allow_scientific_v128: bool,
    pub stdlib_zip: Option<PathBuf>,
    pub composed_wasm: Option<PathBuf>,
}

impl Default for ParrudConfig {
    fn default() -> Self {
        Self {
            runtime_dir: None,
            max_sessions: DEFAULT_MAX_SESSIONS,
            key_provider: if cfg!(target_os = "macos") {
                KeyProviderMode::FileLease
            } else {
                KeyProviderMode::InMemory
            },
            sig_alg: PqcSigAlg::MlDsa65,
            bind_v6: false,
            audit_db: None,
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            cpython_wasm: None,
            cpython_dyn_wasm: None,
            dylink_manifest: None,
            env_toml: None,
            cdn_index: None,
            cdn_cache_dir: None,
            supply_bundles: None,
            cdn_offline: false,
            cdn_allow_http: false,
            scientific_wasm: None,
            scientific_simd128_wasm: None,
            scientific_site_zip: None,
            allow_scientific_v128: false,
            stdlib_zip: None,
            composed_wasm: None,
        }
    }
}

impl ParrudConfig {
    pub fn with_runtime_dir(runtime_dir: PathBuf) -> Self {
        Self {
            runtime_dir: Some(runtime_dir),
            ..Self::default()
        }
    }
}

pub struct DaemonCore {
    pub shared: Arc<DaemonSharedConfig>,
    pub idle: Arc<IdleTracker>,
    pub registry: Arc<SessionRegistry>,
    pub audit: AuditWriterHandle,
}

impl DaemonCore {
    pub fn request_shutdown(&self) {
        self.idle.begin_explicit_drain();
        self.shared.shutdown.notify_one();
    }

    async fn accept_loop(&self, listener: &ParrudQuicListener) -> Result<(), DaemonFailure> {
        let cancel_token = tokio_util::sync::CancellationToken::new();
        let backend: Arc<dyn McpServiceBackend> = self.registry.clone();
        let mcp = Arc::new(McpCore::new(
            Arc::clone(&backend),
            McpCoreOptions::from_env(),
        ));
        let moqt = Arc::new(MoqtSupervisor::new(
            Arc::clone(&mcp),
            MoqtLimits::default(),
            cancel_token.clone(),
        ));
        let h3_server = Arc::new(H3Server::new(
            mcp,
            backend,
            Arc::clone(&self.idle),
            Some(Arc::clone(&moqt)),
            H3Config::default(),
            cancel_token.clone(),
        ));

        let idle = self.idle.wait_until_idle_and_begin_drain();
        let shutdown = self.shared.shutdown.notified();
        tokio::pin!(idle, shutdown);

        loop {
            tokio::select! {
                biased;
                () = cancel_token.cancelled() => break,
                () = &mut shutdown => {
                    cancel_token.cancel();
                    break;
                }
                () = &mut idle => {
                    cancel_token.cancel();
                    break;
                }
                accepted = listener.accept() => {
                    let Some(accepted) = accepted else {
                        cancel_token.cancel();
                        break;
                    };
                    match accepted.evidence.alpn {
                        AlpnProtocol::H3 => {
                            let srv = Arc::clone(&h3_server);
                            tokio::spawn(async move {
                                srv.serve_connection(accepted).await;
                            });
                        }
                        AlpnProtocol::Moqt => {
                            // Strictly isolated supervisor: NEVER acquires IdleTracker::open_control_streams!
                            moqt.spawn_connection(accepted);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn load_shared_config(
    config: &ParrudConfig,
    instance_id: String,
) -> Result<DaemonSharedConfig, DaemonFailure> {
    let isa_policy = if config.allow_scientific_v128 {
        EngineIsaPolicy::scientific_bundle_opt_in()
    } else {
        EngineIsaPolicy::core_strict()
    };
    let env_toml = match &config.env_toml {
        Some(p) => Some(Arc::new(
            ParruEnvToml::load_from_path(p).map_err(|e| (DaemonExit::Failure, e))?,
        )),
        None => None,
    };

    let mut supply_packages: Vec<String> = Vec::new();
    let mut supply_variant = "scalar".to_owned();
    let mut supply_bundles_opt: Option<BTreeSet<String>> = None;
    if let Some(ref t) = env_toml {
        let plan = plan_runtime_supply(t, isa_policy).map_err(|e| (DaemonExit::Failure, e))?;
        supply_packages = plan.package_names;
        supply_variant = plan.variant;
        if !plan.bundles.is_empty() {
            supply_bundles_opt = Some(plan.bundles.into_iter().collect());
        }
    }
    if let Some(ref explicit) = config.supply_bundles {
        let raw_set: BTreeSet<String> = explicit
            .iter()
            .map(|b| normalize_bundle_name(b))
            .filter(|s| !s.is_empty())
            .collect();
        supply_bundles_opt = Some(
            resolve_native_bundle_closure(&raw_set)
                .into_iter()
                .collect(),
        );
    }

    let mut mirrors: Vec<CdnMirror> = Vec::new();
    if let Some(ref spec) = config.cdn_index {
        mirrors.push(CdnMirror::from_index_spec(spec).map_err(|e| (DaemonExit::Failure, e))?);
    }
    if let Some(ref t) = env_toml {
        mirrors.extend(t.cdn.mirrors.iter().cloned());
    }
    let cdn_registry = if !mirrors.is_empty() {
        let cache_dir = config
            .cdn_cache_dir
            .clone()
            .or_else(|| env_toml.as_ref().and_then(|t| t.cdn.cache_dir.clone()))
            .unwrap_or_else(ArtifactRegistryConfig::default_cache_dir);
        let release_tag = env_toml.as_ref().and_then(|t| t.cdn.release.clone());
        let offline = config.cdn_offline || env_toml.as_ref().is_some_and(|t| t.cdn.offline);
        let allow_http_plaintext = config.cdn_allow_http
            || env_toml
                .as_ref()
                .is_some_and(|t| t.cdn.allow_http_plaintext);
        Some(ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors,
            cache_dir,
            release_tag,
            offline,
            allow_http_plaintext,
            connect_timeout_ms: 10_000,
            read_timeout_ms: 60_000,
        }))
    } else {
        None
    };
    let cdn_configured = cdn_registry.is_some();

    let fetched_core = if let Some(ref reg) = cdn_registry
        && ((config.cpython_dyn_wasm.is_none() && config.cpython_wasm.is_none())
            || config.stdlib_zip.is_none())
    {
        Some(reg.fetch_core().map_err(|e| (DaemonExit::Failure, e))?)
    } else {
        None
    };

    let read_opt = |p: &Option<PathBuf>| -> Result<Option<Arc<Vec<u8>>>, DaemonFailure> {
        match p {
            Some(path) => fs::read(path)
                .map(|b| Some(Arc::new(b)))
                .map_err(|e| (DaemonExit::Failure, format!("read {}: {e}", path.display()))),
            None => Ok(None),
        }
    };

    let cpython_bytes = read_opt(&config.cpython_wasm)?;
    let cpython_dyn_bytes = match read_opt(&config.cpython_dyn_wasm)? {
        Some(b) => Some(b),
        None => match &fetched_core {
            Some(core) => Some(Arc::new(fs::read(&core.cpython_dyn_wasm.path).map_err(
                |e| {
                    (
                        DaemonExit::Failure,
                        format!("read {}: {e}", core.cpython_dyn_wasm.path.display()),
                    )
                },
            )?)),
            None => None,
        },
    };
    let dylink_catalog = match &config.dylink_manifest {
        Some(p) => {
            let cat =
                DylinkBundleCatalog::load_from_file(p).map_err(|e| (DaemonExit::Failure, e))?;
            if let Some(ref subset) = supply_bundles_opt {
                cat.subset(subset)
            } else {
                cat
            }
        }
        None => {
            if let Some(ref reg) = cdn_registry
                && let Some(ref subset) = supply_bundles_opt
                && !subset.is_empty()
            {
                let (cat, _, _) = reg
                    .materialize_dylink_catalog(Some(subset), &supply_variant, isa_policy)
                    .map_err(|e| (DaemonExit::Failure, e))?;
                cat
            } else {
                DylinkBundleCatalog::empty()
            }
        }
    };
    let supply_bundles: Vec<String> = match &supply_bundles_opt {
        Some(set) => set.iter().cloned().collect(),
        None => dylink_catalog.available_names(),
    };
    let scientific_bytes = read_opt(&config.scientific_wasm)?;
    let scientific_simd128_bytes = read_opt(&config.scientific_simd128_wasm)?;
    let scientific_site_bytes = read_opt(&config.scientific_site_zip)?;
    let stdlib_bytes = match read_opt(&config.stdlib_zip)? {
        Some(b) => Some(b),
        None => match &fetched_core {
            Some(core) => Some(Arc::new(fs::read(&core.stdlib_zip.path).map_err(|e| {
                (
                    DaemonExit::Failure,
                    format!("read {}: {e}", core.stdlib_zip.path.display()),
                )
            })?)),
            None => None,
        },
    };
    let composed_bytes = read_opt(&config.composed_wasm)?;

    let pool = WarmEnginePool::new().map_err(|e| (DaemonExit::Failure, e))?;
    let scientific_simd128_pool = if config.allow_scientific_v128 {
        Some(
            WarmEnginePool::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
                .map_err(|e| (DaemonExit::Failure, e))?,
        )
    } else {
        None
    };

    Ok(DaemonSharedConfig {
        instance_id,
        pool,
        scientific_simd128_pool,
        cpython_bytes,
        cpython_dyn_bytes,
        dylink_catalog,
        env_toml,
        supply_bundles,
        supply_packages,
        cdn_configured,
        scientific_bytes,
        scientific_simd128_bytes,
        scientific_site_bytes,
        stdlib_bytes,
        composed_bytes,
        max_sessions: config.max_sessions.max(1),
        session_mailbox_capacity: DEFAULT_SESSION_MAILBOX_CAPACITY,
        max_concurrent_blocking: std::thread::available_parallelism()
            .map(|n| n.get().max(2))
            .unwrap_or(4),
        shutdown: Arc::new(Notify::new()),
        runtime_addr: RwLock::new(DaemonTransportMeta::default()),
    })
}

fn quic_options(config: &ParrudConfig) -> QuicServerOptions {
    QuicServerOptions {
        bind_v4: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        bind_v6: config
            .bind_v6
            .then_some(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))),
        sig_alg: config.sig_alg,
        kex_groups: vec![PqcKexGroup::X25519MlKem768, PqcKexGroup::Secp384r1MlKem1024],
        max_idle_timeout: Duration::from_secs(60),
    }
}

#[cfg(not(target_os = "macos"))]
fn inherited_key_fd() -> Result<Option<i32>, DaemonFailure> {
    let Some(raw) = std::env::var_os(keys::PARRU_LINUX_INMEM_KEY_FD_ENV) else {
        return Ok(None);
    };
    raw.to_str()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .map(Some)
        .ok_or_else(|| {
            (
                DaemonExit::Usage,
                "invalid PARRU_LINUX_INMEM_KEY_FD".to_owned(),
            )
        })
}

pub async fn run_server(config: ParrudConfig) -> Result<(), String> {
    run_server_with_status(config).await.map_err(|(_, msg)| msg)
}

fn lifecycle_err_to_daemon(err: LifecycleError) -> DaemonFailure {
    let exit = match err.exit_code() {
        2 => DaemonExit::Usage,
        3 => DaemonExit::Unavailable,
        4 => DaemonExit::SessionNotFound,
        5 => DaemonExit::Denied,
        6 => DaemonExit::Timeout,
        7 => DaemonExit::Unsupported,
        _ => DaemonExit::Failure,
    };
    (exit, err.to_string())
}

pub async fn run_server_with_status(config: ParrudConfig) -> Result<(), DaemonFailure> {
    if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&config.max_sessions) {
        return Err((DaemonExit::Usage, "invalid --max-sessions".to_owned()));
    }
    #[cfg(not(target_os = "macos"))]
    if config.key_provider == KeyProviderMode::FileLease {
        return Err((
            DaemonExit::Unsupported,
            "--key-provider file-lease is supported on macOS only".to_owned(),
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let key_fd = inherited_key_fd()?;

    let rt_path = DaemonRuntimeDir::resolve_default(config.runtime_dir.as_deref())
        .map_err(lifecycle_err_to_daemon)?;
    let dir = DaemonRuntimeDir::open_or_create_secure(&rt_path).map_err(lifecycle_err_to_daemon)?;

    // 1. Hold exclusive `parrud.lock` for entire daemon lifetime.
    let daemon_lock = dir
        .try_acquire_daemon_lock()
        .map_err(lifecycle_err_to_daemon)?;

    let instance_id = uuid::Uuid::now_v7().to_string();

    // 2. Load shared config BEFORE spawning the audit thread so startup config
    //    errors never detach the audit writer or consume idle budget (`P2-18`).
    let shared = Arc::new(load_shared_config(&config, instance_id.clone())?);

    let db_path = match config.audit_db.as_deref() {
        Some(p) if p == Path::new(":memory:") => None,
        Some(p) => Some(p.to_path_buf()),
        None => Some(dir.audit_db_path()),
    };

    // 3. Start dedicated single-writer async DuckDB audit actor.
    let (audit, audit_thread) =
        DuckDbAuditWriter::spawn(db_path, instance_id.clone(), DEFAULT_AUDIT_QUEUE_CAPACITY)
            .map_err(|e| (DaemonExit::Failure, e.to_string()))?;

    let empty_redactor = secrets_overlay::SessionRedactor::empty();
    let _ = audit.try_record(
        ScrubbedEvent::from_raw(
            AuditEventKind::DaemonStart,
            AuditOutcome::Ok,
            AuditEventContext::default(),
            &serde_json::json!({"build_id": PARRU_BUILD_ID, "pid": std::process::id()}),
            &empty_redactor,
        ),
        empty_redactor.inner(),
    );

    // 4. Initialize IdleTracker (post config load) and lock-free SessionRegistry.
    let idle = Arc::new(IdleTracker::new(config.idle_timeout));
    let registry = SessionRegistry::new(Arc::clone(&shared), Arc::clone(&idle), audit.clone());
    let core = DaemonCore {
        shared: Arc::clone(&shared),
        idle: Arc::clone(&idle),
        registry,
        audit: audit.clone(),
    };

    let options = quic_options(&config);
    let mut published_key = None;
    let mut listener = None;
    let mut discovery_published = false;

    let served: Result<(), DaemonFailure> = async {
        // 5. Bind dual-stack loopback PQC QUIC listener with platform key provider.
        let mem_provider = keys::InMemoryEphemeralKeyProvider::new();
        #[cfg(target_os = "macos")]
        let macos_provider = if config.key_provider == KeyProviderMode::FileLease {
            Some(
                keys::MacOsRamDiskFileLeaseProvider::for_current_exe()
                    .map_err(|e| (DaemonExit::Denied, e.to_string()))?,
            )
        } else {
            None
        };

        let provider: &dyn keys::KeyMaterialProvider = match config.key_provider {
            KeyProviderMode::InMemory => &mem_provider,
            #[cfg(target_os = "macos")]
            KeyProviderMode::FileLease => macos_provider.as_ref().expect("macos provider"),
            #[cfg(not(target_os = "macos"))]
            KeyProviderMode::FileLease => {
                return Err((
                    DaemonExit::Unsupported,
                    "file-lease requires macOS".to_owned(),
                ));
            }
        };

        let (bound, discovery, key) =
            ParrudQuicListener::bind_loopback(&options, provider, instance_id.clone())
                .map_err(|e| (DaemonExit::Denied, e.to_string()))?;

        {
            let mut meta = shared
                .runtime_addr
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            meta.addr = discovery.addr.clone();
            meta.v6_addr = discovery.v6_addr.clone();
            meta.alpn = discovery.alpn.clone();
            meta.pqc_kex_groups = discovery.pqc_kex_groups.clone();
            meta.pqc_sig_alg = discovery.pqc_sig_alg.clone();
        }

        published_key = Some(key);
        let bound_ref = listener.insert(bound);

        // On Linux subprocess test harness, deliver ephemeral identity over inherited pipe FD (0 disk keys).
        #[cfg(not(target_os = "macos"))]
        if let Some(fd) = key_fd
            && let Some(identity) = mem_provider.current_identity()
        {
            tokio::task::spawn_blocking(move || {
                keys::write_identity_to_inherited_fd(fd, &identity)
            })
            .await
            .map_err(|e| (DaemonExit::Failure, e.to_string()))?
            .map_err(|e| (DaemonExit::Denied, e.to_string()))?;
        }

        // 6. Atomically publish strictly non-secret `0600` daemon.json.
        keys::write_discovery_atomic_0600(dir.path(), &discovery)
            .map_err(|e| (DaemonExit::Denied, e.to_string()))?;
        discovery_published = true;

        // 7. Reset idle baseline right before serving (`P2-18`).
        core.idle.touch();
        core.accept_loop(bound_ref).await
    }
    .await;

    // 7. Ordered shutdown: stop accept -> cancel & drain sessions -> drain DuckDB -> drop key lease -> unlink daemon.json -> release parrud.lock LAST.
    idle.begin_explicit_drain();
    if let Some(bound) = listener.take() {
        bound.close(0, b"daemon draining");
    }
    let _ = core.registry.close_all_and_drain().await;
    drop(core);

    let audit_res = audit
        .shutdown()
        .await
        .map(|_| ())
        .map_err(|e| (DaemonExit::Failure, e.to_string()));
    drop(audit);

    let join_res = tokio::task::spawn_blocking(move || audit_thread.join())
        .await
        .map_err(|e| (DaemonExit::Failure, e.to_string()))
        .and_then(|r| {
            r.map_err(|_| {
                (
                    DaemonExit::Failure,
                    "parrud-audit thread panicked".to_owned(),
                )
            })
        });

    idle.mark_stopped();
    drop(published_key);

    let remove_res = if discovery_published {
        dir.remove_discovery_if_instance_matches(&instance_id)
            .map(|_| ())
            .map_err(|e| (DaemonExit::Denied, e.to_string()))
    } else {
        Ok(())
    };

    drop(daemon_lock);

    served.and(audit_res).and(join_res).and(remove_res)
}
