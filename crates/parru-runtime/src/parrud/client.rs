//! Opaque, `#![forbid(unsafe_code)]` Rust client & embedded-daemon facades for
//! `crates/parru-py/src/daemon_client.rs` (Lane 4) and Rust integration tests.
//!
//! Encapsulates all `quinn`, `rustls`, `h3`, `moqt`, `aws-lc-rs`, and `tokio`
//! details inside `parru-runtime` so `crates/parru-py/Cargo.toml` carries ZERO
//! direct network/TLS/async-runtime dependencies and can safely invoke every method
//! under `py.detach(...)` + `abi3-py315` + `gil_used = false`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::Value;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use crate::parrud::h3::{McpHttpReply, RawH3Reply};
pub use crate::parrud::moqt::MoqtReceivedObject;

use crate::parrud::actors::SessionRegistry;
use crate::parrud::duckdb_writer::{DEFAULT_AUDIT_QUEUE_CAPACITY, DuckDbAuditWriter};
use crate::parrud::h3::{H3ClientError, H3Config, H3Server, ParrudH3Client};
use crate::parrud::lifecycle::{DaemonRuntimeDir, DaemonStatusSnapshot, IdleTracker, KillRequest};
use crate::parrud::mcp::{McpCore, McpCoreOptions, McpServiceBackend};
use crate::parrud::moqt::{MoqtClientError, MoqtLimits, MoqtSupervisor, ParrudMoqtClient};
use crate::parrud_pqc::keys::{
    ClientKeyLoader, DaemonDiscovery, EphemeralClientIdentity, InMemoryEphemeralKeyProvider,
    PublishedClientKey, read_discovery_0600, write_discovery_atomic_0600,
};
use crate::parrud_pqc::pqc_tls::{AlpnProtocol, PqcHandshakeEvidence, PqcKexGroup, PqcSigAlg};
use crate::parrud_pqc::quic::{
    NegativeHandshakeProbeMode, ParrudQuicListener, QuicServerOptions, probe_negative_handshake,
};

#[derive(Debug)]
pub enum ClientFacadeError {
    Timeout(String),
    InvalidInput(String),
    Auth(String),
    Transport(String),
    Protocol(String),
    Remote(String),
}

impl fmt::Display for ClientFacadeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(m) => write!(f, "timeout: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid_input: {m}"),
            Self::Auth(m) => write!(f, "auth: {m}"),
            Self::Transport(m) => write!(f, "transport: {m}"),
            Self::Protocol(m) => write!(f, "protocol: {m}"),
            Self::Remote(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ClientFacadeError {}

impl From<H3ClientError> for ClientFacadeError {
    fn from(e: H3ClientError) -> Self {
        match e {
            H3ClientError::Timeout(m) => Self::Timeout(m),
            H3ClientError::Protocol(m) => Self::Protocol(m),
            H3ClientError::Transport(m) => Self::Transport(m),
            H3ClientError::RemoteError { code, message } => {
                Self::Remote(format!("{code}: {message}"))
            }
        }
    }
}

impl From<MoqtClientError> for ClientFacadeError {
    fn from(e: MoqtClientError) -> Self {
        match e {
            MoqtClientError::Timeout(m) => Self::Timeout(m),
            MoqtClientError::Protocol(m) | MoqtClientError::HashMismatch(m) => Self::Protocol(m),
            MoqtClientError::Transport(m) => Self::Transport(m),
        }
    }
}

/// Owned Tokio runtime dropped via `shutdown_background()` so dropping a client or
/// embedded server inside another Tokio context never triggers a blocking-drop panic.
struct SafeOwnedRuntime(Option<Runtime>);

impl SafeOwnedRuntime {
    fn new(name: &str, worker_threads: usize) -> Result<Self, ClientFacadeError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads.max(1))
            .thread_name(name)
            .enable_all()
            .build()
            .map_err(|e| ClientFacadeError::Transport(format!("build tokio runtime: {e}")))?;
        Ok(Self(Some(rt)))
    }

    fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.0
            .as_ref()
            .expect("owned runtime present until Drop")
            .block_on(fut)
    }

    fn handle(&self) -> tokio::runtime::Handle {
        self.0
            .as_ref()
            .expect("owned runtime present until Drop")
            .handle()
            .clone()
    }
}

impl Drop for SafeOwnedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

#[derive(Clone, Debug)]
pub struct NegativeProbeOutcome {
    pub rejected: bool,
    pub error: String,
}

// ---------------------------------------------------------------------------
// ParrudClientHandle (Opaque Sync Facade Over Primary h3 + Isolated moqt)
// ---------------------------------------------------------------------------

pub struct ParrudClientHandle {
    rt: SafeOwnedRuntime,
    discovery: DaemonDiscovery,
    identity: EphemeralClientIdentity,
    connect_timeout: Duration,
    primary_alpn: AlpnProtocol,
    h3_init_lock: StdMutex<()>,
    moqt_init_lock: StdMutex<()>,
    h3_client: StdMutex<Option<Arc<ParrudH3Client>>>,
    moqt_client: StdMutex<Option<Arc<ParrudMoqtClient>>>,
    closed: AtomicBool,
}

impl ParrudClientHandle {
    #[allow(unused_variables)]
    pub fn connect_from_discovery(
        daemon_json: &Path,
        alpn: AlpnProtocol,
        timeout: Duration,
        expected_server_cert_sha256: Option<&str>,
    ) -> Result<Self, ClientFacadeError> {
        let discovery = read_discovery_0600(daemon_json)
            .map_err(|e| ClientFacadeError::Auth(format!("read daemon.json: {e}")))?;
        verify_expected_pin(&discovery, expected_server_cert_sha256)?;
        #[cfg(target_os = "macos")]
        {
            let loader = crate::parrud_pqc::keys::MacOsFileLeaseClientLoader;
            let identity = loader
                .load_client_identity(&discovery)
                .map_err(|e| ClientFacadeError::Auth(format!("load macOS file-lease key: {e}")))?;
            Self::connect_with_loaded_identity(discovery, identity, alpn, timeout)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(ClientFacadeError::Auth(
                "connect_from_discovery on Linux requires connect_with_ephemeral_identity or EmbeddedInMemoryParrud::connect_client (zero disk keys)".to_owned(),
            ))
        }
    }

    pub fn connect_with_ephemeral_identity(
        daemon_json: &Path,
        identity_envelope_bytes: &[u8],
        alpn: AlpnProtocol,
        timeout: Duration,
        expected_server_cert_sha256: Option<&str>,
    ) -> Result<Self, ClientFacadeError> {
        let discovery = read_discovery_0600(daemon_json)
            .map_err(|e| ClientFacadeError::Auth(format!("read daemon.json: {e}")))?;
        verify_expected_pin(&discovery, expected_server_cert_sha256)?;
        let identity = EphemeralClientIdentity::from_envelope_bytes(identity_envelope_bytes)
            .map_err(|e| ClientFacadeError::Auth(format!("decode ephemeral identity: {e}")))?;
        Self::connect_with_loaded_identity(discovery, identity, alpn, timeout)
    }

    pub fn connect_with_loaded_identity(
        discovery: DaemonDiscovery,
        identity: EphemeralClientIdentity,
        alpn: AlpnProtocol,
        timeout: Duration,
    ) -> Result<Self, ClientFacadeError> {
        let rt = SafeOwnedRuntime::new("parru-client", 2)?;
        let (h3_opt, moqt_opt) = match alpn {
            AlpnProtocol::H3 => {
                let c = rt.block_on(ParrudH3Client::connect_with_identity(
                    &discovery, &identity, timeout,
                ))?;
                (Some(Arc::new(c)), None)
            }
            AlpnProtocol::Moqt => {
                let c = rt.block_on(ParrudMoqtClient::connect_with_identity(
                    &discovery, &identity, timeout,
                ))?;
                (None, Some(Arc::new(c)))
            }
        };
        Ok(Self {
            rt,
            discovery,
            identity,
            connect_timeout: timeout,
            primary_alpn: alpn,
            h3_init_lock: StdMutex::new(()),
            moqt_init_lock: StdMutex::new(()),
            h3_client: StdMutex::new(h3_opt),
            moqt_client: StdMutex::new(moqt_opt),
            closed: AtomicBool::new(false),
        })
    }

    fn ensure_open(&self) -> Result<(), ClientFacadeError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ClientFacadeError::Transport(
                "ParrudClientHandle is closed".to_owned(),
            ));
        }
        Ok(())
    }

    fn ensure_h3(&self) -> Result<Arc<ParrudH3Client>, ClientFacadeError> {
        self.ensure_open()?;
        if let Some(existing) = self
            .h3_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }
        // C4-14: Serialize lazy connection initialization per ALPN!
        let _init_guard = self.h3_init_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.ensure_open()?;
        if let Some(existing) = self
            .h3_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }
        let client = Arc::new(self.rt.block_on(ParrudH3Client::connect_with_identity(
            &self.discovery,
            &self.identity,
            self.connect_timeout,
        ))?);
        let mut guard = self.h3_client.lock().unwrap_or_else(|p| p.into_inner());
        if self.closed.load(Ordering::Acquire) {
            client.close();
            return Err(ClientFacadeError::Transport(
                "ParrudClientHandle is closed".to_owned(),
            ));
        }
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }

    fn ensure_moqt(&self) -> Result<Arc<ParrudMoqtClient>, ClientFacadeError> {
        self.ensure_open()?;
        if let Some(existing) = self
            .moqt_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }
        // C4-14: Serialize lazy MoQT connection initialization so concurrent callers share one session!
        let _init_guard = self
            .moqt_init_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.ensure_open()?;
        if let Some(existing) = self
            .moqt_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }
        let client = Arc::new(self.rt.block_on(ParrudMoqtClient::connect_with_identity(
            &self.discovery,
            &self.identity,
            self.connect_timeout,
        ))?);
        let mut guard = self.moqt_client.lock().unwrap_or_else(|p| p.into_inner());
        if self.closed.load(Ordering::Acquire) {
            client.close();
            return Err(ClientFacadeError::Transport(
                "ParrudClientHandle is closed".to_owned(),
            ));
        }
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }

    pub fn discovery(&self) -> &DaemonDiscovery {
        &self.discovery
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn handshake_evidence(
        &self,
        alpn: Option<AlpnProtocol>,
    ) -> Result<PqcHandshakeEvidence, ClientFacadeError> {
        match alpn.unwrap_or(self.primary_alpn) {
            AlpnProtocol::H3 => Ok(self.ensure_h3()?.handshake_evidence().clone()),
            AlpnProtocol::Moqt => Ok(self.ensure_moqt()?.handshake_evidence().clone()),
        }
    }

    pub fn mcp_call(
        &self,
        request_json: &Value,
        protocol_version: Option<&str>,
        extra_headers: &[(String, String)],
    ) -> Result<McpHttpReply, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self
            .rt
            .block_on(h3.mcp_call(request_json, protocol_version, extra_headers))?)
    }

    pub fn raw_h3_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<RawH3Reply, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self
            .rt
            .block_on(h3.raw_request(method, path, headers, body))?)
    }

    pub fn ping(&self) -> Result<Value, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.ping())?)
    }

    pub fn status(&self) -> Result<DaemonStatusSnapshot, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.status())?)
    }

    pub fn ps(&self) -> Result<Value, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.ps())?)
    }

    pub fn kill(&self, req: KillRequest) -> Result<Value, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.kill(req))?)
    }

    pub fn cancel(
        &self,
        session_id: &str,
        cell_id: Option<u64>,
        task_id: Option<&str>,
    ) -> Result<Value, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.cancel(session_id, cell_id, task_id))?)
    }

    pub fn rpc(&self, method: &str, params: Value) -> Result<Value, ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        Ok(self.rt.block_on(h3.rpc(method, params))?)
    }

    pub fn shutdown(&self) -> Result<(), ClientFacadeError> {
        let h3 = self.ensure_h3()?;
        self.rt.block_on(h3.shutdown())?;
        self.close();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Experimental ALPN "moqt" Client Methods (Isolated From h3)
    // -----------------------------------------------------------------------

    pub fn moqt_handshake_evidence(&self) -> Result<PqcHandshakeEvidence, ClientFacadeError> {
        Ok(self.ensure_moqt()?.handshake_evidence().clone())
    }

    pub fn subscribe_track(
        &self,
        namespace: &[String],
        track_name: &str,
        fill_latest: bool,
    ) -> Result<u64, ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self
            .rt
            .block_on(moqt.subscribe_track(namespace, track_name, fill_latest))?)
    }

    pub fn unsubscribe_track(&self, subscription_id: u64) -> Result<(), ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self.rt.block_on(moqt.unsubscribe_track(subscription_id))?)
    }

    pub fn read_track_object(
        &self,
        subscription_id: u64,
        timeout: Duration,
    ) -> Result<Option<MoqtReceivedObject>, ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self
            .rt
            .block_on(moqt.read_track_object(subscription_id, timeout))?)
    }

    pub fn fetch_track_latest(
        &self,
        namespace: &[String],
        track_name: &str,
    ) -> Result<Vec<MoqtReceivedObject>, ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self
            .rt
            .block_on(moqt.fetch_track_latest(namespace, track_name))?)
    }

    pub fn discover_skills(
        &self,
        skill_name: Option<&str>,
        include_instructions: bool,
    ) -> Result<Value, ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self
            .rt
            .block_on(moqt.discover_skills(skill_name, include_instructions))?)
    }

    pub fn mcp_call_moqt(
        &self,
        request_json: &Value,
        timeout: Duration,
    ) -> Result<Value, ClientFacadeError> {
        let moqt = self.ensure_moqt()?;
        Ok(self
            .rt
            .block_on(moqt.mcp_call_moqt(request_json, timeout))?)
    }

    pub fn send_raw_moqt_bytes(&self, payload: &[u8]) -> Result<Value, ClientFacadeError> {
        // Use a dedicated throwaway ALPN "moqt" connection for malformed-byte tests so
        // the caller's healthy session is cleanly isolated if the server closes the bad conn!
        let probe_conn = self.rt.block_on(ParrudMoqtClient::connect_with_identity(
            &self.discovery,
            &self.identity,
            self.connect_timeout,
        ))?;
        let res = self.rt.block_on(probe_conn.send_raw_moqt_bytes(payload))?;
        probe_conn.close();
        Ok(res)
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(h3) = self
            .h3_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            h3.close();
        }
        if let Some(moqt) = self
            .moqt_client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            moqt.close();
        }
    }
}

impl Drop for ParrudClientHandle {
    fn drop(&mut self) {
        self.close();
    }
}

fn verify_expected_pin(
    discovery: &DaemonDiscovery,
    expected: Option<&str>,
) -> Result<(), ClientFacadeError> {
    if let Some(pin) = expected
        && !discovery.server_cert_sha256.eq_ignore_ascii_case(pin)
    {
        return Err(ClientFacadeError::Auth(format!(
            "server_cert_sha256 pin mismatch: expected {pin}, got {}",
            discovery.server_cert_sha256
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// EmbeddedInMemoryParrud (Live Dual-Stack Loopback PQC QUIC Harness — 0 Disk Keys!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct EmbeddedParrudConfig {
    pub runtime_dir: PathBuf,
    pub cpython_wasm: Option<PathBuf>,
    pub cpython_dyn_wasm: Option<PathBuf>,
    pub dylink_manifest: Option<PathBuf>,
    pub stdlib_zip: Option<PathBuf>,
    pub composed_wasm: Option<PathBuf>,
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
    pub idle_timeout_secs: u64,
    pub bind_v6: bool,
    pub sig_alg: PqcSigAlg,
}

pub struct EmbeddedInMemoryParrud {
    rt: SafeOwnedRuntime,
    runtime_dir: PathBuf,
    daemon_json_path: PathBuf,
    discovery: DaemonDiscovery,
    key_provider: Arc<InMemoryEphemeralKeyProvider>,
    _published_key: PublishedClientKey,
    shutdown: CancellationToken,
    idle: Arc<IdleTracker>,
    accept_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    audit_handle: crate::parrud::duckdb_writer::AuditWriterHandle,
    audit_thread: StdMutex<Option<std::thread::JoinHandle<()>>>,
    stopped: AtomicBool,
}

impl EmbeddedInMemoryParrud {
    pub fn start(cfg: EmbeddedParrudConfig) -> Result<Self, ClientFacadeError> {
        let rt = SafeOwnedRuntime::new("parrud-embedded", 4)?;
        let secure_dir = DaemonRuntimeDir::open_or_create_secure(&cfg.runtime_dir)
            .map_err(|e| ClientFacadeError::Transport(format!("secure runtime dir: {e}")))?;

        let instance_id = Uuid::now_v7().to_string();
        let key_provider = Arc::new(InMemoryEphemeralKeyProvider::new());
        let quic_opts = QuicServerOptions {
            bind_v4: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            bind_v6: if cfg.bind_v6 {
                Some(std::net::SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)))
            } else {
                None
            },
            sig_alg: cfg.sig_alg,
            kex_groups: vec![PqcKexGroup::X25519MlKem768, PqcKexGroup::Secp384r1MlKem1024],
            max_idle_timeout: Duration::from_secs(60),
        };

        let (listener, discovery, published_key) = rt
            .block_on(async {
                ParrudQuicListener::bind_loopback(
                    &quic_opts,
                    key_provider.as_ref(),
                    instance_id.clone(),
                )
            })
            .map_err(|e| ClientFacadeError::Transport(format!("bind PQC QUIC listener: {e}")))?;

        let daemon_json_path = write_discovery_atomic_0600(secure_dir.path(), &discovery)
            .map_err(|e| ClientFacadeError::Transport(format!("write daemon.json: {e}")))?;

        let idle = Arc::new(IdleTracker::new(Duration::from_secs(cfg.idle_timeout_secs)));
        let (audit_handle, audit_thread) =
            DuckDbAuditWriter::spawn(None, instance_id.clone(), DEFAULT_AUDIT_QUEUE_CAPACITY)
                .map_err(|e| ClientFacadeError::Transport(format!("spawn audit writer: {e}")))?;

        let parrud_cfg = crate::parrud::ParrudConfig {
            runtime_dir: Some(cfg.runtime_dir.clone()),
            key_provider: crate::parrud::KeyProviderMode::InMemory,
            sig_alg: cfg.sig_alg,
            bind_v6: cfg.bind_v6,
            audit_db: Some(PathBuf::from(":memory:")),
            idle_timeout: Duration::from_secs(cfg.idle_timeout_secs),
            cpython_wasm: cfg.cpython_wasm.clone(),
            cpython_dyn_wasm: cfg.cpython_dyn_wasm.clone(),
            dylink_manifest: cfg.dylink_manifest.clone(),
            env_toml: cfg.env_toml.clone(),
            cdn_index: cfg.cdn_index.clone(),
            cdn_cache_dir: cfg.cdn_cache_dir.clone(),
            supply_bundles: cfg.supply_bundles.clone(),
            cdn_offline: cfg.cdn_offline,
            cdn_allow_http: cfg.cdn_allow_http,
            scientific_wasm: cfg.scientific_wasm.clone(),
            scientific_simd128_wasm: cfg.scientific_simd128_wasm.clone(),
            scientific_site_zip: cfg.scientific_site_zip.clone(),
            allow_scientific_v128: cfg.allow_scientific_v128,
            stdlib_zip: cfg.stdlib_zip.clone(),
            composed_wasm: cfg.composed_wasm.clone(),
            ..crate::parrud::ParrudConfig::default()
        };
        let shared = Arc::new(
            crate::parrud::load_shared_config(&parrud_cfg, instance_id).map_err(|(_, msg)| {
                ClientFacadeError::Transport(format!("init daemon config: {msg}"))
            })?,
        );
        // R05: Populate shared.runtime_addr from discovery so /v1/status reports real endpoints & PQC metadata!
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
        let registry = SessionRegistry::new(shared, Arc::clone(&idle), audit_handle.clone());
        let backend: Arc<dyn McpServiceBackend> = registry.clone();

        let shutdown = CancellationToken::new();
        let mcp = Arc::new(McpCore::new(
            Arc::clone(&backend),
            McpCoreOptions::from_env(),
        ));
        // MoqtSupervisor::new automatically wires MoqtTaskEventSink onto `mcp`!
        let moqt = Arc::new(MoqtSupervisor::new(
            Arc::clone(&mcp),
            MoqtLimits::default(),
            shutdown.clone(),
        ));
        let h3_server = Arc::new(H3Server::new(
            mcp,
            backend,
            Arc::clone(&idle),
            Some(Arc::clone(&moqt)),
            H3Config::default(),
            shutdown.clone(),
        ));

        // Spawn dual-ALPN accept loop (`h3` primary + isolated `moqt`) and retain JoinHandle (H12).
        let handle = rt.handle();
        let accept_shutdown = shutdown.clone();
        let reg_for_drain = Arc::clone(&registry);
        let disc_dir = secure_dir;
        let inst_for_unlink = discovery.instance_id.clone();
        let accept_task = handle.spawn(async move {
            let mut h3_tasks = tokio::task::JoinSet::new();
            loop {
                while h3_tasks.try_join_next().is_some() {}
                tokio::select! {
                    _ = accept_shutdown.cancelled() => break,
                    maybe_conn = listener.accept() => {
                        let Some(accepted) = maybe_conn else { break };
                        match accepted.evidence.alpn {
                            AlpnProtocol::H3 => {
                                let srv = Arc::clone(&h3_server);
                                h3_tasks.spawn(async move {
                                    srv.serve_connection(accepted).await;
                                });
                            }
                            AlpnProtocol::Moqt => {
                                moqt.spawn_connection(accepted);
                            }
                        }
                    }
                }
            }
            listener.close(0, b"embedded_shutdown");
            h3_tasks.abort_all();
            while h3_tasks.join_next().await.is_some() {}
            reg_for_drain.close_all_and_drain().await;
            let _ = disc_dir.remove_discovery_if_instance_matches(&inst_for_unlink);
        });

        Ok(Self {
            rt,
            runtime_dir: cfg.runtime_dir,
            daemon_json_path,
            discovery,
            key_provider,
            _published_key: published_key,
            shutdown,
            idle,
            accept_task: StdMutex::new(Some(accept_task)),
            audit_handle,
            audit_thread: StdMutex::new(Some(audit_thread)),
            stopped: AtomicBool::new(false),
        })
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn daemon_json_path(&self) -> &Path {
        &self.daemon_json_path
    }

    pub fn discovery(&self) -> &DaemonDiscovery {
        &self.discovery
    }

    pub fn connect_client(
        &self,
        alpn: AlpnProtocol,
        timeout: Duration,
    ) -> Result<ParrudClientHandle, ClientFacadeError> {
        let identity = self
            .key_provider
            .load_client_identity(&self.discovery)
            .map_err(|e| ClientFacadeError::Auth(format!("load in-memory identity: {e}")))?;
        ParrudClientHandle::connect_with_loaded_identity(
            self.discovery.clone(),
            identity,
            alpn,
            timeout,
        )
    }

    pub async fn connect_h3_async(
        &self,
        timeout: Duration,
    ) -> Result<Arc<ParrudH3Client>, ClientFacadeError> {
        let identity = self
            .key_provider
            .load_client_identity(&self.discovery)
            .map_err(|e| ClientFacadeError::Auth(format!("load in-memory identity: {e}")))?;
        let client =
            ParrudH3Client::connect_with_identity(&self.discovery, &identity, timeout).await?;
        Ok(Arc::new(client))
    }

    pub fn probe_negative_handshake(
        &self,
        mode: NegativeHandshakeProbeMode,
    ) -> Result<NegativeProbeOutcome, ClientFacadeError> {
        let valid_id = self.key_provider.load_client_identity(&self.discovery).ok();
        let res = self.rt.block_on(probe_negative_handshake(
            &self.discovery,
            valid_id.as_ref(),
            mode,
        ));
        match res {
            Ok(()) => Ok(NegativeProbeOutcome {
                rejected: true,
                error: "rejected_as_expected".to_owned(),
            }),
            Err(unexpected_accept) => Ok(NegativeProbeOutcome {
                rejected: false,
                error: unexpected_accept,
            }),
        }
    }

    /// Strict ordered shutdown (`H12`):
    /// 1. Cancel accept loop + close listener + drain H3 workers + drain session registry + unlink discovery.
    /// 2. Flush & shut down DuckDB audit writer.
    /// 3. Join audit thread cleanly.
    pub fn shutdown(&self) -> Result<(), ClientFacadeError> {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.idle.begin_explicit_drain();
        self.shutdown.cancel();

        let accept_opt = self
            .accept_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let audit_thread_opt = self
            .audit_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();

        if tokio::runtime::Handle::try_current().is_ok() {
            // H12: Never call nested `block_on()` if invoked from inside another Tokio runtime;
            // schedule ordered async teardown on our own runtime instead.
            let audit = self.audit_handle.clone();
            self.rt.handle().spawn(async move {
                if let Some(t) = accept_opt {
                    let _ = tokio::time::timeout(Duration::from_secs(10), t).await;
                }
                let _ = audit.shutdown().await;
                if let Some(join) = audit_thread_opt {
                    let _ = tokio::task::spawn_blocking(move || join.join()).await;
                }
            });
            return Ok(());
        }

        if let Some(t) = accept_opt {
            let _ = self
                .rt
                .block_on(async { tokio::time::timeout(Duration::from_secs(10), t).await });
        }
        let _ = self.rt.block_on(self.audit_handle.shutdown());
        if let Some(join) = audit_thread_opt {
            let _ = join.join();
        }
        Ok(())
    }
}

impl Drop for EmbeddedInMemoryParrud {
    /// C4-08: Strictly non-blocking Drop — NEVER invokes `block_on()` or thread `.join()`
    /// on the caller's thread (safe under both Python GC / GIL and active Tokio runtimes!).
    /// Callers needing synchronous ordered teardown call `shutdown()` explicitly.
    fn drop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.idle.begin_explicit_drain();
        self.shutdown.cancel();
        let accept_opt = self
            .accept_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let audit_thread_opt = self
            .audit_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let audit = self.audit_handle.clone();
        if let Some(rt) = self.rt.0.take() {
            let _ = std::thread::Builder::new()
                .name("parrud-drop-cleanup".to_owned())
                .spawn(move || {
                    if let Some(t) = accept_opt {
                        let _ = rt.block_on(async {
                            tokio::time::timeout(Duration::from_secs(5), t).await
                        });
                    }
                    let _ = rt.block_on(audit.shutdown());
                    rt.shutdown_background();
                    if let Some(join) = audit_thread_opt {
                        let _ = join.join();
                    }
                });
        }
    }
}
