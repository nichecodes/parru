//! Zero-UDS dual-stack loopback `quinn` QUIC transport with mandatory PQC hybrid
//! KEX, ephemeral ML-DSA-65/87 mTLS, release-build [`PqcHandshakeEvidence`], and
//! adversarial negative handshake probes (`#![forbid(unsafe_code)]`).

use std::any::Any;
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use quinn::crypto::{
    ClientConfig as QuinnCryptoClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys,
    PacketKey, ServerConfig as QuinnCryptoServerConfig, Session as QuinnCryptoSession,
    UnsupportedVersion,
    rustls::{HandshakeData as QuinnRustlsHandshakeData, QuicClientConfig, QuicServerConfig},
};
use quinn::{
    ClientConfig as QuinnClientConfig, ConnectError, Connection, ConnectionId, Endpoint,
    EndpointConfig, IdleTimeout, ServerConfig as QuinnServerConfig, Side, TransportConfig, VarInt,
};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;
use rcgen::{CertificateParams, KeyPair as RcgenKeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};

use crate::parrud_pqc::keys::{
    ClientKeyLoader, DAEMON_DISCOVERY_VERSION, DaemonDiscovery, EphemeralClientIdentity,
    KeyHygieneError, KeyMaterialProvider, PARRU_BUILD_ID, PublishedClientKey,
};
use crate::parrud_pqc::pqc_tls::{
    ALPN_H3, ALPN_MOQT, AlpnProtocol, CapturedHandshakeEvidence, EphemeralMtlsBundle,
    EvidenceCaptureGuard, PqcHandshakeEvidence, PqcKexGroup, PqcSigAlg, PqcTlsError,
    SharedHandshakeCapture, build_pqc_client_tls_config, build_pqc_server_tls_config,
    inspect_pqc_cert_der,
};

/// Errors produced by `parrud` PQC QUIC transport setup, binding, or connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuicTransportError {
    NonLoopbackBindDenied(SocketAddr),
    Tls(PqcTlsError),
    KeyHygiene(KeyHygieneError),
    BindFailed(String),
    ConnectFailed(String),
    HandshakeRejected(String),
    EvidenceInvalid(String),
    Timeout(String),
}

impl fmt::Display for QuicTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBindDenied(addr) => {
                write!(
                    f,
                    "refusing non-loopback QUIC address {addr} (strictly 127.0.0.0/8 or ::1 only)"
                )
            }
            Self::Tls(e) => write!(f, "{e}"),
            Self::KeyHygiene(e) => write!(f, "{e}"),
            Self::BindFailed(m) => write!(f, "QUIC loopback bind failed: {m}"),
            Self::ConnectFailed(m) => write!(f, "QUIC loopback connect failed: {m}"),
            Self::HandshakeRejected(m) => write!(f, "PQC mTLS QUIC handshake rejected: {m}"),
            Self::EvidenceInvalid(m) => write!(f, "PQC handshake evidence validation failed: {m}"),
            Self::Timeout(m) => write!(f, "QUIC handshake timed out: {m}"),
        }
    }
}

impl StdError for QuicTransportError {}

impl From<PqcTlsError> for QuicTransportError {
    fn from(e: PqcTlsError) -> Self {
        Self::Tls(e)
    }
}

impl From<KeyHygieneError> for QuicTransportError {
    fn from(e: KeyHygieneError) -> Self {
        Self::KeyHygiene(e)
    }
}

/// Fail-closed loopback-only validator rejecting `0.0.0.0`, `[::]`, RFC 1918,
/// link-local, public IPs, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
pub fn validate_loopback_bind(addr: SocketAddr) -> Result<(), QuicTransportError> {
    if !addr.ip().is_loopback() {
        return Err(QuicTransportError::NonLoopbackBindDenied(addr));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Release-build EvidenceQuic{Server,Client}Config & EvidenceSession wrappers
// ---------------------------------------------------------------------------

struct PqcQuicHandshakeData {
    protocol: Option<Vec<u8>>,
    captured: CapturedHandshakeEvidence,
}

struct EvidenceSession {
    inner: Box<dyn QuinnCryptoSession>,
    capture: SharedHandshakeCapture,
}

impl QuinnCryptoSession for EvidenceSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let base = self.inner.handshake_data()?;
        let protocol = base
            .downcast::<QuinnRustlsHandshakeData>()
            .ok()
            .and_then(|hd| hd.protocol);
        let captured = self
            .capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Some(Box::new(PqcQuicHandshakeData { protocol, captured }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        // 0-RTT is unconditionally disabled on parrud PQC mTLS connections.
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let _guard = EvidenceCaptureGuard::enter(Arc::clone(&self.capture));
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let _guard = EvidenceCaptureGuard::enter(Arc::clone(&self.capture));
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

struct EvidenceQuicServerConfig {
    inner: Arc<QuicServerConfig>,
}

impl QuinnCryptoServerConfig for EvidenceQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn QuinnCryptoSession> {
        let capture: SharedHandshakeCapture =
            Arc::new(Mutex::new(CapturedHandshakeEvidence::default()));
        let _guard = EvidenceCaptureGuard::enter(Arc::clone(&capture));
        let inner = self.inner.clone().start_session(version, params);
        Box::new(EvidenceSession { inner, capture })
    }
}

struct EvidenceQuicClientConfig {
    inner: Arc<QuicClientConfig>,
}

impl QuinnCryptoClientConfig for EvidenceQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn QuinnCryptoSession>, ConnectError> {
        let capture: SharedHandshakeCapture =
            Arc::new(Mutex::new(CapturedHandshakeEvidence::default()));
        let _guard = EvidenceCaptureGuard::enter(Arc::clone(&capture));
        let inner = self
            .inner
            .clone()
            .start_session(version, server_name, params)?;
        Ok(Box::new(EvidenceSession { inner, capture }))
    }
}

fn build_transport_config(
    max_idle_timeout: Duration,
) -> Result<Arc<TransportConfig>, QuicTransportError> {
    let mut transport = TransportConfig::default();
    let idle = IdleTimeout::try_from(max_idle_timeout)
        .map_err(|e| QuicTransportError::BindFailed(format!("invalid idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(256));
    transport.max_concurrent_uni_streams(VarInt::from_u32(256));
    Ok(Arc::new(transport))
}

/// Extract and fail-closed verify authentic [`PqcHandshakeEvidence`] from a
/// completed `quinn::Connection`.
pub(crate) fn extract_and_verify_pqc_evidence(
    conn: &Connection,
    local_addr: SocketAddr,
) -> Result<PqcHandshakeEvidence, QuicTransportError> {
    let hd_any = conn
        .handshake_data()
        .ok_or_else(|| QuicTransportError::EvidenceInvalid("missing QUIC handshake_data".into()))?;
    let hd = hd_any.downcast::<PqcQuicHandshakeData>().map_err(|_| {
        QuicTransportError::EvidenceInvalid("unexpected handshake_data concrete type".into())
    })?;

    let raw_alpn = hd
        .protocol
        .as_deref()
        .ok_or_else(|| QuicTransportError::EvidenceInvalid("missing negotiated ALPN".into()))?;
    let alpn = AlpnProtocol::from_bytes(raw_alpn).ok_or_else(|| {
        QuicTransportError::EvidenceInvalid(format!(
            "unsupported ALPN {:?}",
            String::from_utf8_lossy(raw_alpn)
        ))
    })?;

    let kex_group = hd.captured.kex_group.ok_or_else(|| {
        QuicTransportError::EvidenceInvalid("missing negotiated hybrid PQ KEX group".into())
    })?;
    let handshake_sig_scheme = hd.captured.handshake_sig_scheme.ok_or_else(|| {
        QuicTransportError::EvidenceInvalid(
            "missing verified ML-DSA TLS 1.3 CertificateVerify signature scheme".into(),
        )
    })?;
    let peer_cert_sig_alg = hd.captured.peer_cert_sig_alg.ok_or_else(|| {
        QuicTransportError::EvidenceInvalid("missing verified peer cert signature algorithm".into())
    })?;
    let peer_cert_spki_oid = hd.captured.peer_cert_spki_oid.ok_or_else(|| {
        QuicTransportError::EvidenceInvalid("missing verified peer cert SPKI OID".into())
    })?;
    let peer_cert_sha256 = hd.captured.peer_cert_sha256.ok_or_else(|| {
        QuicTransportError::EvidenceInvalid("missing verified peer cert SHA-256".into())
    })?;

    // Cross-check live `conn.peer_identity()` leaf certificate matches captured SHA-256 & ML-DSA OID.
    let peer_id_any = conn
        .peer_identity()
        .ok_or_else(|| QuicTransportError::EvidenceInvalid("missing QUIC peer_identity".into()))?;
    let peer_chain = peer_id_any
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| {
            QuicTransportError::EvidenceInvalid("unexpected peer_identity concrete type".into())
        })?;
    let leaf = peer_chain.first().ok_or_else(|| {
        QuicTransportError::EvidenceInvalid("empty peer certificate chain".into())
    })?;
    let leaf_info = inspect_pqc_cert_der(leaf.as_ref())?;
    if leaf_info.sha256_hex != peer_cert_sha256
        || leaf_info.spki_oid != peer_cert_spki_oid
        || leaf_info.cert_sig_alg != peer_cert_sig_alg
    {
        return Err(QuicTransportError::EvidenceInvalid(
            "peer_identity certificate digest/OID mismatch against verified handshake capture"
                .into(),
        ));
    }

    Ok(PqcHandshakeEvidence {
        alpn,
        kex_group,
        peer_cert_sig_alg,
        peer_cert_spki_oid,
        peer_cert_sha256,
        handshake_sig_scheme,
        tls_version: "TLS1.3".to_owned(),
        local_addr,
        peer_addr: conn.remote_address(),
    })
}

/// Configuration for [`ParrudQuicListener::bind_loopback`].
#[derive(Clone, Debug)]
pub struct QuicServerOptions {
    pub bind_v4: SocketAddr,
    pub bind_v6: Option<SocketAddr>,
    pub sig_alg: PqcSigAlg,
    pub kex_groups: Vec<PqcKexGroup>,
    pub max_idle_timeout: Duration,
}

impl Default for QuicServerOptions {
    fn default() -> Self {
        Self {
            bind_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            bind_v6: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)),
            sig_alg: PqcSigAlg::MlDsa65,
            kex_groups: vec![PqcKexGroup::X25519MlKem768, PqcKexGroup::Secp384r1MlKem1024],
            max_idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Accepted incoming QUIC connection paired with verified [`PqcHandshakeEvidence`].
pub struct AcceptedQuicConnection {
    pub conn: Connection,
    pub evidence: PqcHandshakeEvidence,
}

/// Initiated outgoing QUIC connection paired with verified [`PqcHandshakeEvidence`].
pub struct ConnectedQuicClient {
    pub conn: Connection,
    pub evidence: PqcHandshakeEvidence,
}

/// Single logical dual-stack loopback PQC QUIC server multiplexing IPv4
/// (`127.0.0.1:0`) and optional IPv6 (`[::1]:0`) over one shared `ServerConfig`.
pub struct ParrudQuicListener {
    v4: Endpoint,
    v6: Option<Endpoint>,
    v4_addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    server_cert_sha256: String,
}

impl fmt::Debug for ParrudQuicListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParrudQuicListener")
            .field("v4_addr", &self.v4_addr)
            .field("v6_addr", &self.v6_addr)
            .field("server_cert_sha256", &self.server_cert_sha256)
            .finish()
    }
}

impl ParrudQuicListener {
    /// Mint ephemeral ML-DSA-65/87 mTLS keys, publish client identity via
    /// `key_provider` (failing closed on macOS if RAM disk unavailable), bind
    /// strictly loopback QUIC sockets, and return `(listener, discovery, published_key)`.
    pub fn bind_loopback(
        opts: &QuicServerOptions,
        key_provider: &dyn KeyMaterialProvider,
        instance_id: String,
    ) -> Result<(Self, DaemonDiscovery, PublishedClientKey), QuicTransportError> {
        validate_loopback_bind(opts.bind_v4)?;
        if !opts.bind_v4.is_ipv4() {
            return Err(QuicTransportError::NonLoopbackBindDenied(opts.bind_v4));
        }
        if let Some(v6) = opts.bind_v6 {
            validate_loopback_bind(v6)?;
            if !v6.is_ipv6() {
                return Err(QuicTransportError::NonLoopbackBindDenied(v6));
            }
        }

        let bundle = EphemeralMtlsBundle::mint(opts.sig_alg)?;
        let published_key = key_provider.publish_client_identity(&bundle.client_identity)?;

        let tls_server = build_pqc_server_tls_config(&bundle, &opts.kex_groups)?;
        let quic_tls = QuicServerConfig::try_from(tls_server)
            .map_err(|e| QuicTransportError::BindFailed(format!("QuicServerConfig: {e}")))?;
        let evidence_crypto = Arc::new(EvidenceQuicServerConfig {
            inner: Arc::new(quic_tls),
        });
        let mut server_cfg = QuinnServerConfig::with_crypto(evidence_crypto);
        server_cfg.transport_config(build_transport_config(opts.max_idle_timeout)?);

        let v4 = Endpoint::server(server_cfg.clone(), opts.bind_v4)
            .map_err(|e| QuicTransportError::BindFailed(format!("bind {}: {e}", opts.bind_v4)))?;
        let v4_addr = v4
            .local_addr()
            .map_err(|e| QuicTransportError::BindFailed(format!("v4 local_addr: {e}")))?;
        validate_loopback_bind(v4_addr)?;

        let (v6, v6_addr) = if let Some(bind_v6) = opts.bind_v6 {
            match bind_v6_loopback_endpoint(server_cfg, bind_v6) {
                Ok((ep, addr)) => (Some(ep), Some(addr)),
                Err(err) if bind_v6.port() == 0 => {
                    // Containers or hosts with IPv6 disabled degrade cleanly to IPv4 loopback.
                    let _ = err;
                    (None, None)
                }
                Err(err) => return Err(err),
            }
        } else {
            (None, None)
        };

        let started_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let discovery = DaemonDiscovery {
            version: DAEMON_DISCOVERY_VERSION,
            pid: std::process::id(),
            instance_id,
            started_at_unix_ms,
            build_id: PARRU_BUILD_ID.to_owned(),
            addr: v4_addr.to_string(),
            v6_addr: v6_addr.map(|a| a.to_string()),
            port: v4_addr.port(),
            v6_port: v6_addr.map(|a| a.port()),
            server_cert_sha256: bundle.server_cert_sha256.clone(),
            client_key_lease_path: published_key.lease_path().map(ToOwned::to_owned),
            alpn: vec![
                String::from_utf8_lossy(ALPN_H3).into_owned(),
                String::from_utf8_lossy(ALPN_MOQT).into_owned(),
            ],
            pqc_kex_groups: opts
                .kex_groups
                .iter()
                .map(|g| g.as_str().to_owned())
                .collect(),
            pqc_sig_alg: opts.sig_alg.as_str().to_owned(),
        };

        let listener = Self {
            v4,
            v6,
            v4_addr,
            v6_addr,
            server_cert_sha256: bundle.server_cert_sha256,
        };
        Ok((listener, discovery, published_key))
    }

    pub fn local_v4_addr(&self) -> SocketAddr {
        self.v4_addr
    }

    pub fn local_v6_addr(&self) -> Option<SocketAddr> {
        self.v6_addr
    }

    pub fn server_cert_sha256(&self) -> &str {
        &self.server_cert_sha256
    }

    /// Accept the next incoming dual-stack loopback connection whose PQC hybrid
    /// KEX, ephemeral ML-DSA-65/87 client mTLS, and ALPN (`h3`|`moqt`) handshakes
    /// all succeed and verify cleanly.
    pub async fn accept(&self) -> Option<AcceptedQuicConnection> {
        loop {
            let (incoming, local_addr) = match &self.v6 {
                Some(v6_ep) => {
                    tokio::select! {
                        inc = self.v4.accept() => (inc?, self.v4_addr),
                        inc = v6_ep.accept() => (inc?, self.v6_addr?),
                    }
                }
                None => (self.v4.accept().await?, self.v4_addr),
            };
            let Ok(conn) = incoming.await else {
                // Failed TLS/mTLS/KEX/ALPN handshake — continue accepting valid clients.
                continue;
            };
            match extract_and_verify_pqc_evidence(&conn, local_addr) {
                Ok(evidence) => return Some(AcceptedQuicConnection { conn, evidence }),
                Err(_) => {
                    conn.close(VarInt::from_u32(0x2c01), b"pqc-evidence-invalid");
                }
            }
        }
    }

    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.v4.close(VarInt::from_u32(error_code), reason);
        if let Some(v6) = &self.v6 {
            v6.close(VarInt::from_u32(error_code), reason);
        }
    }
}

fn bind_v6_loopback_endpoint(
    server_cfg: QuinnServerConfig,
    bind_v6: SocketAddr,
) -> Result<(Endpoint, SocketAddr), QuicTransportError> {
    validate_loopback_bind(bind_v6)?;
    let std_sock = UdpSocket::bind(bind_v6)
        .map_err(|e| QuicTransportError::BindFailed(format!("bind {bind_v6}: {e}")))?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| QuicTransportError::BindFailed("no active tokio runtime".into()))?;
    let ep = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        std_sock,
        runtime,
    )
    .map_err(|e| QuicTransportError::BindFailed(format!("quinn v6 endpoint: {e}")))?;
    let addr = ep
        .local_addr()
        .map_err(|e| QuicTransportError::BindFailed(format!("v6 local_addr: {e}")))?;
    validate_loopback_bind(addr)?;
    Ok((ep, addr))
}

/// PQC QUIC loopback client connector enforcing exact `server_cert_sha256` pin,
/// hybrid PQ KEX (`X25519MLKEM768` / `SECP384R1MLKEM1024`), ephemeral ML-DSA
/// client auth, and verified [`PqcHandshakeEvidence`].
pub struct ParrudQuicConnector;

/// Ergonomic alias matching Lane 1/3 design docs.
pub type ParrudQuicClient = ParrudQuicConnector;

impl ParrudQuicConnector {
    /// Connect to `discovery` loading ephemeral client mTLS identity via `loader`.
    pub async fn connect(
        discovery: &DaemonDiscovery,
        loader: &dyn ClientKeyLoader,
        alpn: AlpnProtocol,
        connect_timeout: Duration,
    ) -> Result<ConnectedQuicClient, QuicTransportError> {
        let identity = loader.load_client_identity(discovery)?;
        Self::connect_with_identity(discovery, &identity, alpn, connect_timeout).await
    }

    /// Connect to `discovery` using an explicit in-memory [`EphemeralClientIdentity`].
    pub async fn connect_with_identity(
        discovery: &DaemonDiscovery,
        identity: &EphemeralClientIdentity,
        alpn: AlpnProtocol,
        connect_timeout: Duration,
    ) -> Result<ConnectedQuicClient, QuicTransportError> {
        let target: SocketAddr = discovery.addr.parse().map_err(|e| {
            QuicTransportError::ConnectFailed(format!(
                "parse discovery addr {:?}: {e}",
                discovery.addr
            ))
        })?;
        let kex_groups = parse_discovery_kex_groups(&discovery.pqc_kex_groups)?;
        Self::connect_addr_with_options(
            target,
            &discovery.server_cert_sha256,
            identity,
            alpn,
            &kex_groups,
            connect_timeout,
        )
        .await
    }

    /// Connect explicitly to a loopback `SocketAddr` (IPv4 or IPv6 `[::1]`) with
    /// caller-selected hybrid PQ KEX group preference list.
    pub async fn connect_addr_with_options(
        target: SocketAddr,
        expected_server_cert_sha256: &str,
        identity: &EphemeralClientIdentity,
        alpn: AlpnProtocol,
        kex_groups: &[PqcKexGroup],
        connect_timeout: Duration,
    ) -> Result<ConnectedQuicClient, QuicTransportError> {
        validate_loopback_bind(target)?;

        let tls_client =
            build_pqc_client_tls_config(expected_server_cert_sha256, identity, alpn, kex_groups)?;
        let quic_tls = QuicClientConfig::try_from(tls_client)
            .map_err(|e| QuicTransportError::ConnectFailed(format!("QuicClientConfig: {e}")))?;
        let evidence_crypto = Arc::new(EvidenceQuicClientConfig {
            inner: Arc::new(quic_tls),
        });
        let mut client_cfg = QuinnClientConfig::new(evidence_crypto);
        client_cfg.transport_config(build_transport_config(Duration::from_secs(60))?);

        let local_bind = match target {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        };
        let mut endpoint = Endpoint::client(local_bind).map_err(|e| {
            QuicTransportError::ConnectFailed(format!("client bind {local_bind}: {e}"))
        })?;
        endpoint.set_default_client_config(client_cfg);
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| QuicTransportError::ConnectFailed(format!("client local_addr: {e}")))?;

        let server_name = match target {
            SocketAddr::V4(_) => "127.0.0.1",
            SocketAddr::V6(_) => "::1",
        };
        let connecting = endpoint
            .connect(target, server_name)
            .map_err(|e| QuicTransportError::ConnectFailed(format!("connect {target}: {e}")))?;
        let conn = tokio::time::timeout(connect_timeout, connecting)
            .await
            .map_err(|_| QuicTransportError::Timeout(format!("connect {target} timed out")))?
            .map_err(|e| QuicTransportError::HandshakeRejected(format!("{e}")))?;

        let evidence = match extract_and_verify_pqc_evidence(&conn, local_addr) {
            Ok(ev) => ev,
            Err(err) => {
                conn.close(VarInt::from_u32(0x2c02), b"client-pqc-evidence-invalid");
                return Err(err);
            }
        };

        Ok(ConnectedQuicClient { conn, evidence })
    }
}

fn parse_discovery_kex_groups(raw: &[String]) -> Result<Vec<PqcKexGroup>, QuicTransportError> {
    if raw.is_empty() {
        return Err(PqcTlsError::InvalidPolicy("empty discovery PQC KEX group list".into()).into());
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        out.push(PqcKexGroup::parse(entry)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Adversarial Negative Handshake Probes (G2C-B04 .. G2C-B10)
// ---------------------------------------------------------------------------

/// Adversarial downgrade / spoofing probe modes for live CI verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeHandshakeProbeMode {
    ClassicalKexOnly,
    WrongServerCertPin,
    AnonymousClient,
    ClassicalEcdsaClient,
    MlDsa44Client,
    UnsupportedAlpn,
}

#[derive(Debug)]
struct AcceptAnyServerForNegativeProbe;

impl ServerCertVerifier for AcceptAnyServerForNegativeProbe {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Extract RFC 9001 TLS CRYPTO_ERROR alert code (`0x0100 | tls_alert_u8`) from a
/// typed `quinn::ConnectionError` (either local `TransportError` or peer `ConnectionClosed`).
fn extract_tls_crypto_alert(err: &quinn::ConnectionError) -> Option<u8> {
    let raw_code: u64 = match err {
        quinn::ConnectionError::TransportError(te) => u64::from(te.code),
        quinn::ConnectionError::ConnectionClosed(close) => u64::from(close.error_code),
        _ => return None,
    };
    if (0x0100..=0x01ff).contains(&raw_code) {
        Some((raw_code & 0xff) as u8)
    } else {
        None
    }
}

/// Verify that a negative handshake probe failed specifically due to the expected
/// TLS 1.3 CRYPTO_ERROR alert category (rejecting timeouts, application closes,
/// resets, or unrelated transport failures as inconclusive!).
fn classify_negative_probe_rejection(
    mode: NegativeHandshakeProbeMode,
    err: &quinn::ConnectionError,
) -> Result<(), String> {
    let Some(alert) = extract_tls_crypto_alert(err) else {
        return Err(format!(
            "negative probe {mode:?} did not fail with a typed QUIC TLS CRYPTO_ERROR (got: {err})"
        ));
    };
    // RFC 8446 AlertDescription codes:
    // 40=handshake_failure, 42=bad_certificate, 43=unsupported_certificate,
    // 46=certificate_unknown, 47=illegal_parameter, 48=unknown_ca,
    // 50=decode_error, 51=decrypt_error, 71=insufficient_security,
    // 116=certificate_required, 120=no_application_protocol.
    let expected = match mode {
        NegativeHandshakeProbeMode::ClassicalKexOnly => {
            matches!(alert, 40 | 47 | 50 | 71)
        }
        NegativeHandshakeProbeMode::WrongServerCertPin => {
            matches!(alert, 42 | 46 | 48)
        }
        NegativeHandshakeProbeMode::AnonymousClient => {
            matches!(alert, 40 | 42 | 116)
        }
        NegativeHandshakeProbeMode::ClassicalEcdsaClient
        | NegativeHandshakeProbeMode::MlDsa44Client => {
            matches!(alert, 40 | 42 | 43 | 46 | 47 | 48 | 51 | 116)
        }
        NegativeHandshakeProbeMode::UnsupportedAlpn => {
            matches!(alert, 40 | 120)
        }
    };
    if expected {
        Ok(())
    } else {
        Err(format!(
            "negative probe {mode:?} failed with unexpected TLS alert {alert} ({err})"
        ))
    }
}

/// Probe a live `parrud` QUIC listener with an intentionally invalid/downgraded
/// TLS client. Returns `Ok(())` ONLY when the connection is rejected with a typed
/// mode-appropriate QUIC TLS `CRYPTO_ERROR` alert; returns `Err(...)` if accepted
/// or if an unrelated transport/timeout error occurred.
pub async fn probe_negative_handshake(
    discovery: &DaemonDiscovery,
    valid_identity: Option<&EphemeralClientIdentity>,
    mode: NegativeHandshakeProbeMode,
) -> Result<(), String> {
    use zeroize::Zeroize;

    let target: SocketAddr = discovery
        .addr
        .parse()
        .map_err(|e| format!("invalid discovery addr {:?}: {e}", discovery.addr))?;
    validate_loopback_bind(target).map_err(|e| e.to_string())?;

    let rustls_cfg: Arc<RustlsClientConfig> = match mode {
        NegativeHandshakeProbeMode::WrongServerCertPin => {
            let id = valid_identity
                .ok_or_else(|| "WrongServerCertPin probe requires valid_identity".to_owned())?;
            let mut flipped = discovery.server_cert_sha256.clone();
            let replacement = if flipped.starts_with('0') { "1" } else { "0" };
            flipped.replace_range(0..1, replacement);
            build_pqc_client_tls_config(
                &flipped,
                id,
                AlpnProtocol::H3,
                &[PqcKexGroup::X25519MlKem768, PqcKexGroup::Secp384r1MlKem1024],
            )
            .map_err(|e| e.to_string())?
        }
        NegativeHandshakeProbeMode::ClassicalKexOnly => {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::SECP384R1,
            ];
            let builder = RustlsClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerForNegativeProbe));
            let mut cfg = if let Some(id) = valid_identity {
                let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    id.client_key_pkcs8_der.as_slice().to_vec(),
                ));
                builder
                    .with_client_auth_cert(
                        vec![id.client_cert_der.clone(), id.ca_cert_der.clone()],
                        key,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                builder.with_no_client_auth()
            };
            cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
            cfg.resumption = rustls::client::Resumption::disabled();
            Arc::new(cfg)
        }
        NegativeHandshakeProbeMode::AnonymousClient => {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::SECP384R1MLKEM1024,
            ];
            let mut cfg = RustlsClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerForNegativeProbe))
                .with_no_client_auth();
            cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
            cfg.resumption = rustls::client::Resumption::disabled();
            Arc::new(cfg)
        }
        NegativeHandshakeProbeMode::ClassicalEcdsaClient => {
            let mut kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .map_err(|e| format!("ecdsa keygen: {e}"))?;
            let cert = CertificateParams::new(vec!["parru-client.local".to_owned()])
                .map_err(|e| e.to_string())?
                .self_signed(&kp)
                .map_err(|e| e.to_string())?;
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
            kp.zeroize();
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            let mut cfg = RustlsClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerForNegativeProbe))
                .with_client_auth_cert(vec![cert.der().clone()], key)
                .map_err(|e| e.to_string())?;
            cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
            cfg.resumption = rustls::client::Resumption::disabled();
            Arc::new(cfg)
        }
        NegativeHandshakeProbeMode::MlDsa44Client => {
            let mut kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ML_DSA_44)
                .map_err(|e| format!("ml-dsa-44 keygen: {e}"))?;
            let cert = CertificateParams::new(vec!["parru-client.local".to_owned()])
                .map_err(|e| e.to_string())?
                .self_signed(&kp)
                .map_err(|e| e.to_string())?;
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
            kp.zeroize();
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            let mut cfg = RustlsClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerForNegativeProbe))
                .with_client_auth_cert(vec![cert.der().clone()], key)
                .map_err(|e| e.to_string())?;
            cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
            cfg.resumption = rustls::client::Resumption::disabled();
            Arc::new(cfg)
        }
        NegativeHandshakeProbeMode::UnsupportedAlpn => {
            let id = valid_identity
                .ok_or_else(|| "UnsupportedAlpn probe requires valid_identity".to_owned())?;
            let mut cfg = (*build_pqc_client_tls_config(
                &discovery.server_cert_sha256,
                id,
                AlpnProtocol::H3,
                &[PqcKexGroup::X25519MlKem768],
            )
            .map_err(|e| e.to_string())?)
            .clone();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        }
    };

    let quic_tls = QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| format!("negative probe QuicClientConfig: {e}"))?;
    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_tls));
    client_cfg.transport_config(
        build_transport_config(Duration::from_secs(5)).map_err(|e| e.to_string())?,
    );

    let local_bind = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    let mut ep = Endpoint::client(local_bind).map_err(|e| format!("probe client bind: {e}"))?;
    ep.set_default_client_config(client_cfg);
    let server_name = match target {
        SocketAddr::V4(_) => "127.0.0.1",
        SocketAddr::V6(_) => "::1",
    };
    let connecting = ep
        .connect(target, server_name)
        .map_err(|e| format!("probe connect init: {e}"))?;

    // In QUIC TLS 1.3 mTLS, the client finishes Flight 2 before the server validates
    // the client's Certificate/CertificateVerify and sends CRYPTO_ERROR. Verify BOTH
    // initial connect AND server-side typed CRYPTO_ERROR closure!
    let conn = match tokio::time::timeout(Duration::from_secs(3), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => return classify_negative_probe_rejection(mode, &err),
        Err(_timeout) => {
            return Err(format!(
                "negative probe {mode:?} timed out without explicit TLS rejection"
            ));
        }
    };

    // Wait up to 2s for server CRYPTO_ERROR closure (expected for AnonymousClient,
    // ClassicalEcdsaClient, MlDsa44Client after Flight 2).
    let closed_err = tokio::time::timeout(Duration::from_secs(2), async {
        match conn.open_bi().await {
            Ok((mut send, mut recv)) => {
                let _ = send.write_all(b"probe").await;
                let _ = send.finish();
                if recv.read_to_end(64).await.is_ok() {
                    return Err(format!(
                        "SECURITY FAILURE: server unexpectedly accepted negative probe {mode:?} and served stream!"
                    ));
                }
                Ok(conn.closed().await)
            }
            Err(err) => Ok(err),
        }
    })
    .await;

    match closed_err {
        Ok(Ok(err)) => classify_negative_probe_rejection(mode, &err),
        Ok(Err(accepted_msg)) => Err(accepted_msg),
        Err(_) => match conn.close_reason() {
            Some(err) => classify_negative_probe_rejection(mode, &err),
            None => Err(format!(
                "negative probe {mode:?} stayed open without typed TLS CRYPTO_ERROR rejection"
            )),
        },
    }
}
