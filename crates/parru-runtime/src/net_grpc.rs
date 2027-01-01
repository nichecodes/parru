//! Dual-stack non-POSIX gRPC transport (`#![forbid(unsafe_code)]`) for Parru.
//!
//! Enforces explicit per-session policy selection across:
//! - [`GrpcStackMode::Disabled`] (default fail-closed: zero host or guest gRPC)
//! - [`GrpcStackMode::HostBroker`] (host-mediated HTTP/2 via `h2` + `tokio-rustls`,
//!   `secretspec >= 0.22` header injection & redaction, Rust 1.102 `Allocator` arenas)
//! - [`GrpcStackMode::GuestGrpcCore`] (freestanding Wasm64 `grpcio 1.86.1` + BoringSSL +
//!   `ParruL4EventEngine` over cooperative L4-OS continuation fibers)
//! - [`GrpcStackMode::DualStack`] (both permitted; defaults `import grpc` to
//!   [`DualGrpcDefault::HostBroker`])
//!
//! Zero POSIX sockets or DNS resolvers are exposed to guests. All outbound calls
//! are validated against exact `allowed_hosts` entries, TLS is required unless
//! `allow_plaintext_h2c` is explicitly opted in, secrets are held in
//! [`ZeroizingSecretAllocator<L4ArenaAllocator>`] buffers and never echoed back
//! to guest code, and active stream handles are strictly bounded to
//! [`MAX_GRPC_STREAMS`] (`64`) slots.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{self, ResponseFuture, SendRequest};
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Uri};
use parru_l4os::{
    ArenaId, ArenaPool, ArenaPurpose, IpcError, IpcErrorCode, L4ArenaAllocator,
    ZeroizingSecretAllocator,
};
use parru_os::{NetworkGrants, NetworkOperation};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::net_tls::{
    MAX_HTTP_REQUEST_HEADER_BYTES, MAX_HTTP_REQUEST_HEADERS, contains_invalid_header_value_byte,
    explicit_native_loopback_literal, validate_http_header_name,
    validate_resolved_addrs_with_flags,
};
use crate::secrets::{RedactionStream, Redactor};

/// Hard upper bound on concurrently open host-mediated gRPC streams per session.
/// Matches the ACL2 theorem `grpc-streams-bounded` (`*parru-max-grpc-streams* = 64`).
pub const MAX_GRPC_STREAMS: usize = 64;

/// Maximum single gRPC frame payload accepted by the host broker (16 MiB).
pub const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// At most one framed message may be waiting for credit on a stream.
pub const MAX_GRPC_OUTBOUND_PENDING_PER_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Includes the five-byte gRPC prefixes, across all Stores sharing a broker.
pub const MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES: usize = 16 * 1024 * 1024;
const MAX_GRPC_DATA_SLICE_BYTES: usize = 64 * 1024;

/// Default L4 arena quota for gRPC broker message buffers (32 MiB).
pub const DEFAULT_GRPC_ARENA_QUOTA_BYTES: u64 = 32 * 1024 * 1024;

/// Default L4 arena quota for volatile-zeroized secret header material (1 MiB).
pub const DEFAULT_GRPC_SECRET_QUOTA_BYTES: u64 = 1024 * 1024;

/// Toggleable gRPC stack policy selector.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrpcStackMode {
    /// Fail-closed default: neither `HostBroker` nor `GuestGrpcCore` is enabled.
    #[default]
    Disabled,
    /// Host-mediated HTTP/2 + `tokio-rustls` + `secretspec >= 0.22` broker.
    HostBroker,
    /// Guest freestanding Wasm64 `grpcio 1.86.1` + BoringSSL + `ParruL4EventEngine`.
    GuestGrpcCore,
    /// Both stacks explicitly permitted (defaults to [`DualGrpcDefault::HostBroker`]).
    DualStack,
}

impl GrpcStackMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::HostBroker => "host_broker",
            Self::GuestGrpcCore => "guest_grpc_core",
            Self::DualStack => "dual_stack",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, IpcError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "host_broker" | "host-broker" => Ok(Self::HostBroker),
            "guest_grpc_core" | "guest-grpc-core" => Ok(Self::GuestGrpcCore),
            "dual_stack" | "dual-stack" => Ok(Self::DualStack),
            other => Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "unknown gRPC stack mode {other:?}; expected disabled, host_broker, guest_grpc_core, or dual_stack"
                ),
            )),
        }
    }

    pub const fn allows_host_broker(self) -> bool {
        matches!(self, Self::HostBroker | Self::DualStack)
    }

    pub const fn allows_guest_grpc_core(self) -> bool {
        matches!(self, Self::GuestGrpcCore | Self::DualStack)
    }
}

/// Default backend selected by `import grpc` when [`GrpcStackMode::DualStack`] is active.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualGrpcDefault {
    #[default]
    HostBroker,
    GuestGrpcCore,
}

impl DualGrpcDefault {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostBroker => "host_broker",
            Self::GuestGrpcCore => "guest_grpc_core",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, IpcError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host_broker" | "host-broker" => Ok(Self::HostBroker),
            "guest_grpc_core" | "guest-grpc-core" => Ok(Self::GuestGrpcCore),
            other => Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "unknown dual_grpc_default {other:?}; expected host_broker or guest_grpc_core"
                ),
            )),
        }
    }
}

/// Host-enforced dual-stack gRPC policy snapshot for a Parru session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkGrpcPolicy {
    pub mode: GrpcStackMode,
    pub dual_default: DualGrpcDefault,
    pub allowed_hosts: BTreeSet<String>,
    pub allow_plaintext_h2c: bool,
    /// Explicit opt-in permitting post-DNS resolution to native loopback
    /// (`127.0.0.0/8` / `::1`) for local testing (e.g. `localhost:<port>`).
    /// Fail-closed (`false`) by default; never unlocks IMDS or RFC 1918 ranges.
    pub allow_loopback: bool,
    /// Explicit opt-in permitting private/SSRF/IMDS resolved IP addresses
    /// (aligned with ACL2 `allow-private-ip`). Fail-closed (`false`) by default.
    pub allow_private_ips: bool,
    pub use_native_roots: bool,
    pub custom_root_certs_der: Vec<Vec<u8>>,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub arena_quota_bytes: u64,
}

impl Default for NetworkGrpcPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl NetworkGrpcPolicy {
    pub fn disabled() -> Self {
        Self {
            mode: GrpcStackMode::Disabled,
            dual_default: DualGrpcDefault::HostBroker,
            allowed_hosts: BTreeSet::new(),
            allow_plaintext_h2c: false,
            allow_loopback: false,
            allow_private_ips: false,
            use_native_roots: true,
            custom_root_certs_der: Vec::new(),
            connect_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
            max_frame_bytes: MAX_GRPC_FRAME_BYTES,
            arena_quota_bytes: DEFAULT_GRPC_ARENA_QUOTA_BYTES,
        }
    }

    pub fn host_broker() -> Self {
        Self {
            mode: GrpcStackMode::HostBroker,
            ..Self::disabled()
        }
    }

    pub fn guest_grpc_core() -> Self {
        Self {
            mode: GrpcStackMode::GuestGrpcCore,
            ..Self::disabled()
        }
    }

    pub fn dual_stack() -> Self {
        Self {
            mode: GrpcStackMode::DualStack,
            dual_default: DualGrpcDefault::HostBroker,
            ..Self::disabled()
        }
    }

    pub fn with_dual_default(mut self, default_backend: DualGrpcDefault) -> Self {
        self.dual_default = default_backend;
        self
    }

    pub fn allow_host(mut self, host_port: impl AsRef<str>) -> Result<Self, IpcError> {
        let trimmed = host_port.as_ref().trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid gRPC allowlist authority {trimmed:?}"),
            ));
        }
        self.allowed_hosts.insert(trimmed.to_ascii_lowercase());
        Ok(self)
    }

    pub fn with_allow_plaintext_h2c(mut self, allow: bool) -> Self {
        self.allow_plaintext_h2c = allow;
        self
    }

    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    pub fn with_allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    pub fn with_native_roots(mut self, enabled: bool) -> Self {
        self.use_native_roots = enabled;
        self
    }

    pub fn with_custom_root_der(mut self, cert_der: Vec<u8>) -> Self {
        self.custom_root_certs_der.push(cert_der);
        self
    }

    pub fn with_timeouts(mut self, connect_ms: u64, request_ms: u64) -> Self {
        self.connect_timeout_ms = connect_ms.max(1);
        self.request_timeout_ms = request_ms.max(1);
        self
    }

    /// Effective backend matching ACL2 `grpc-effective-default`.
    pub const fn effective_default_backend(&self) -> &'static str {
        match (self.mode, self.dual_default) {
            (GrpcStackMode::Disabled, _) => "disabled",
            (GrpcStackMode::HostBroker, _) => "host_broker",
            (GrpcStackMode::GuestGrpcCore, _) => "guest_grpc_core",
            (GrpcStackMode::DualStack, DualGrpcDefault::HostBroker) => "host_broker",
            (GrpcStackMode::DualStack, DualGrpcDefault::GuestGrpcCore) => "guest_grpc_core",
        }
    }

    pub fn permits_host(&self, authority: &str) -> bool {
        self.allowed_hosts.contains(&authority.to_ascii_lowercase())
    }

    /// Validate post-DNS resolved `SocketAddr`s against this policy's SSRF /
    /// loopback rules and return a pinned [`NetworkGrants`] plus ordered
    /// validated `SocketAddr` list.
    pub fn validate_resolved_addrs(
        &self,
        host: &str,
        addrs: &[SocketAddr],
    ) -> Result<(NetworkGrants, Vec<SocketAddr>), IpcError> {
        let explicit_loopback = explicit_native_loopback_literal(host);
        validate_resolved_addrs_with_flags(
            host,
            addrs,
            self.allow_loopback,
            self.allow_private_ips,
            explicit_loopback,
        )
    }

    pub fn authorize_host_broker(&self, authority: &str, use_tls: bool) -> Result<(), IpcError> {
        if !self.mode.allows_host_broker() {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "gRPC HostBroker denied by session policy (mode={})",
                    self.mode.as_str()
                ),
            ));
        }
        self.check_authority_and_tls(authority, use_tls)
    }

    pub fn authorize_guest_core(&self, authority: &str, use_tls: bool) -> Result<(), IpcError> {
        if !self.mode.allows_guest_grpc_core() {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "gRPC GuestGrpcCore denied by session policy (mode={})",
                    self.mode.as_str()
                ),
            ));
        }
        self.check_authority_and_tls(authority, use_tls)
    }

    fn check_authority_and_tls(&self, authority: &str, use_tls: bool) -> Result<(), IpcError> {
        let norm = authority.trim().to_ascii_lowercase();
        if !self.permits_host(&norm) {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("gRPC authority {norm:?} is not in session allowed_hosts"),
            ));
        }
        if !use_tls && !self.allow_plaintext_h2c {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("plaintext h2c gRPC to {norm:?} denied; enable allow_plaintext_h2c or TLS"),
            ));
        }
        if let Ok((host, _port)) = split_host_port(&norm, use_tls)
            && let Ok(ip) = host.parse::<IpAddr>()
            && !NetworkGrants::permits_resolved_egress_ip(
                ip,
                self.allow_loopback,
                self.allow_private_ips,
                explicit_native_loopback_literal(host),
            )
        {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("gRPC numeric IP authority {norm:?} denied by SSRF/network policy"),
            ));
        }
        Ok(())
    }
}

/// Encode a single gRPC length-prefixed message frame (`[compressed=0][len:be32][payload]`).
pub fn encode_grpc_frame(payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    if payload.len() > u32::MAX as usize || payload.len() > MAX_GRPC_FRAME_BYTES {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("gRPC frame payload {} exceeds limit", payload.len()),
        ));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one gRPC length-prefixed frame from `buf`, returning `(compressed, payload, consumed)`.
pub fn decode_grpc_frame(buf: &[u8]) -> Result<Option<(bool, Vec<u8>, usize)>, IpcError> {
    decode_bounded_frame(buf, MAX_GRPC_FRAME_BYTES)
}

fn decode_bounded_frame(
    buf: &[u8],
    limit: usize,
) -> Result<Option<(bool, Vec<u8>, usize)>, IpcError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let compressed = match buf[0] {
        0 => false,
        1 => true,
        flag => {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid gRPC compressed flag {flag}; expected 0 or 1"),
            ));
        }
    };
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > limit {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("gRPC frame length {len} exceeds {limit}"),
        ));
    }
    let total = 5usize
        .checked_add(len)
        .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidInput, "gRPC frame length overflow"))?;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((compressed, buf[5..total].to_vec(), total)))
}

/// Canonical gRPC call request submitted by guest code to [`HostGrpcBroker`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrpcStreamOpenRequest {
    pub authority: String,
    pub path: String,
    pub use_tls: bool,
    #[serde(default)]
    pub metadata: Vec<(String, String)>,
    #[serde(default)]
    pub secret_headers: Vec<(String, String)>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Snapshot of response headers, received frames, and terminal gRPC status.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrpcStreamReadResponse {
    pub ok: bool,
    /// -1 while streaming. A non-negative status is only valid with EOF.
    pub status_code: i32,
    pub status_message: String,
    pub initial_metadata: Vec<(String, String)>,
    pub trailing_metadata: Vec<(String, String)>,
    pub frames_b64: Vec<String>,
    pub eof: bool,
}

/// Arena-backed secret header entry held in volatile-zeroized Rust 1.102 `Allocator` storage.
struct SecretHeaderSlot {
    name: String,
    value: Vec<u8, ZeroizingSecretAllocator<L4ArenaAllocator>>,
}

impl Drop for SecretHeaderSlot {
    fn drop(&mut self) {
        // Explicit volatile wipe on top of ZeroizingSecretAllocator::deallocate.
        for b in self.value.iter_mut() {
            *b = 0;
        }
    }
}

/// Host-only gRPC secret strictly scoped to authorized `(allowed_hosts, allowed_headers)`.
struct ScopedGrpcSecret {
    value: Zeroizing<String>,
    allowed_hosts: BTreeSet<String>,
    allowed_headers: BTreeSet<String>,
}

/// Stateful two-stage streaming redactor combining the session base [`Redactor`]
/// and the dynamically maintained broker secret [`Redactor`].
struct ChainedRedactionStream {
    base_rules: Arc<Redactor>,
    secret_rules: Arc<Redactor>,
    base: RedactionStream,
    secret: RedactionStream,
    // A suffix may still be the beginning of a secret. Keep it private until
    // the stream filter confirms it, without moving it into the next protobuf.
    pending: VecDeque<PendingFrame>,
}

struct PendingFrame {
    safe: Vec<u8>,
    candidate: Zeroizing<Vec<u8>>,
}

impl ChainedRedactionStream {
    fn new(base: &Arc<Redactor>, secret: &Arc<Redactor>) -> Self {
        Self {
            base_rules: Arc::clone(base),
            secret_rules: Arc::clone(secret),
            base: base.stream(),
            secret: secret.stream(),
            pending: VecDeque::new(),
        }
    }

    // All bytes delivered to the guest come from the streaming filters. The
    // independent result is only used to locate message boundaries. A mask
    // spanning messages belongs to the message that resolves the match.
    fn settle(&mut self, mut emitted: &[u8], out: &mut VecDeque<Vec<u8>>) -> usize {
        let initial = emitted.len();
        while let Some(frame) = self.pending.front_mut() {
            if emitted.starts_with(&frame.candidate) {
                let n = frame.candidate.len();
                frame.safe.extend_from_slice(&emitted[..n]);
                emitted = &emitted[n..];
            } else if frame.candidate.starts_with(emitted) {
                frame.safe.extend_from_slice(emitted);
                frame.candidate.drain(..emitted.len());
                return initial;
            } else {
                // A cross-frame match replaced a candidate. Drop all withheld
                // suffixes, keeping one output per completed input message.
                out.extend(self.pending.drain(..).map(|f| f.safe));
                break;
            }
            out.push_back(self.pending.pop_front().unwrap().safe);
        }
        initial - emitted.len()
    }

    fn push_frame(&mut self, frame: Vec<u8>, out: &mut VecDeque<Vec<u8>>) -> Result<(), IpcError> {
        if self.base_rules.is_empty() && self.secret_rules.is_empty() {
            out.push_back(frame);
            return Ok(());
        }
        let mut mid = Vec::with_capacity(frame.len());
        self.base.write_chunk(&frame, &mut mid);
        let mut clean = Vec::with_capacity(mid.len());
        self.secret.write_chunk(&mid, &mut clean);
        let used = self.settle(&clean, out);
        clean.drain(..used);
        let mut expected = Zeroizing::new(redact_with_both(
            &self.base_rules,
            &self.secret_rules,
            &frame,
        ));
        if !expected.starts_with(&clean) {
            // A mask spanning frames changed the prefix. Probe the independent
            // filters for a *new* ambiguous suffix on this resolving message.
            // Only settle() may release bytes, using the real stream's output.
            let mut probe = Self::new(&self.base_rules, &self.secret_rules);
            let mut mid = Zeroizing::new(Vec::new());
            probe.base.write_chunk(&frame, &mut mid);
            probe
                .secret
                .write_chunk(&mid, &mut Zeroizing::new(Vec::new()));
            expected = Zeroizing::new(probe.finish_tail());
        } else {
            expected.drain(..clean.len());
        }
        if self.pending.is_empty() && expected.is_empty() {
            out.push_back(clean);
        } else {
            if self.pending.len() >= 65_536 {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "too many deferred gRPC messages",
                ));
            }
            self.pending.push_back(PendingFrame {
                safe: clean,
                candidate: expected,
            });
        }
        Ok(())
    }

    fn finish_tail(&mut self) -> Vec<u8> {
        let mut mid = Vec::new();
        self.base.finish(&mut mid);
        let mut tail = Vec::new();
        self.secret.write_chunk(&mid, &mut tail);
        self.secret.finish(&mut tail);
        tail
    }

    fn finish_frames(&mut self, out: &mut VecDeque<Vec<u8>>) {
        let mut tail = self.finish_tail();
        let used = self.settle(&tail, out);
        out.extend(self.pending.drain(..).map(|f| f.safe));
        if used < tail.len() {
            if let Some(last) = out.back_mut() {
                last.extend_from_slice(&tail[used..]);
            } else {
                // A reader may have consumed every previously ready batch.
                out.push_back(tail.split_off(used));
            }
        }
    }
}

fn redact_with_both(base: &Redactor, secret: &Redactor, input: &[u8]) -> Vec<u8> {
    let mid = base.redact_bytes(input);
    secret.redact_bytes(&mid)
}

fn is_forbidden_grpc_secret_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "content-type"
            | "te"
            | "grpc-status"
            | "grpc-message"
            | "grpc-encoding"
            | "grpc-accept-encoding"
    )
}

fn is_forbidden_grpc_metadata_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host" | "connection" | "content-length" | "transfer-encoding" | "content-type" | "te"
    )
}

struct ActiveStream {
    generation: u64,
    policy_generation: u64,
    send_deadline: tokio::time::Instant,
    _authority: String,
    send_stream: Option<h2::SendStream<Bytes>>,
    // Dropping this sender interrupts a detached capacity wait on close,
    // failed receive, or policy revocation.
    cancel_send: Option<oneshot::Sender<()>>,
    resp_future: Option<ResponseFuture>,
    resp_body: Option<h2::RecvStream>,
    pending_buf: Vec<u8, L4ArenaAllocator>,
    redaction_stream: ChainedRedactionStream,
    initial_metadata: Vec<(String, String)>,
    trailing_metadata: Vec<(String, String)>,
    status: Option<(i32, String)>,
    failure: Option<IpcError>,
    send_closed: bool,
    ready_frames: VecDeque<Vec<u8>>,
}

/// A single writer owns the HTTP/2 send half and the byte reservation while
/// the broker remains available to other streams, readers and cancellation.
pub(crate) struct PendingGrpcSend {
    handle: i64,
    tx: h2::SendStream<Bytes>,
    bytes: Vec<u8>,
    end: bool,
    deadline: tokio::time::Instant,
    cancelled: oneshot::Receiver<()>,
    runtime: Arc<OwnedTokioRt>,
    _reservation: OwnedSemaphorePermit,
}

impl PendingGrpcSend {
    fn transfer(mut self) -> Result<Option<h2::SendStream<Bytes>>, IpcError> {
        let timeout = || IpcError::new(IpcErrorCode::BudgetExceeded, "gRPC send deadline exceeded");
        let transport = |e| IpcError::new(IpcErrorCode::Internal, format!("gRPC send: {e}"));
        let tx = &mut self.tx;
        let deadline = self.deadline;
        let result = self.runtime.block_on(async {
            let mut remaining = self.bytes.as_slice();
            loop {
                if tokio::time::Instant::now() >= deadline {
                    return Err(timeout());
                }
                let wanted = remaining.len().min(MAX_GRPC_DATA_SLICE_BYTES);
                tx.reserve_capacity(wanted);
                let granted = tokio::select! {
                    biased;
                    _ = &mut self.cancelled => {
                        return Err(IpcError::new(IpcErrorCode::Cancelled, "gRPC send cancelled"));
                    }
                    _ = tokio::time::sleep_until(deadline) => return Err(timeout()),
                    capacity = std::future::poll_fn(|cx| {
                        if wanted == 0 || tx.capacity() > 0 {
                            std::task::Poll::Ready(Some(Ok(tx.capacity())))
                        } else {
                            tx.poll_capacity(cx)
                        }
                    }) => capacity.ok_or_else(|| IpcError::new(
                        IpcErrorCode::Cancelled, "gRPC send stream closed",
                    ))?.map_err(transport)?,
                };
                let n = wanted.min(granted);
                if n == 0 && wanted != 0 {
                    continue;
                }
                // A small DATA slice must not pin the entire frame in h2.
                let (chunk, rest) = remaining.split_at(n);
                tx.send_data(Bytes::copy_from_slice(chunk), self.end && rest.is_empty())
                    .map_err(transport)?;
                if rest.is_empty() {
                    return Ok(());
                }
                remaining = rest;
            }
        });
        if let Err(error) = result {
            // A partially written protobuf must never be retried on this RPC.
            tx.send_reset(h2::Reason::CANCEL);
            return Err(error);
        }
        Ok((!self.end).then_some(self.tx))
    }

    pub(crate) fn send_with_mutex(self, broker: &Mutex<HostGrpcBroker>) -> Result<(), IpcError> {
        let handle = self.handle;
        let result = self.transfer();
        broker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish_send(handle, result)
    }
}

fn read_timeout() -> IpcError {
    IpcError::new(IpcErrorCode::BudgetExceeded, "gRPC read deadline exceeded")
}

fn invalid_response(msg: &'static str) -> IpcError {
    IpcError::new(IpcErrorCode::InvalidInput, msg)
}

impl ActiveStream {
    fn fail(&mut self, error: IpcError) {
        self.failure = Some(error);
        self.resp_body = None;
        self.resp_future = None;
        self.send_stream = None;
        self.cancel_send = None;
        self.ready_frames.clear();
    }

    fn metadata(&self, headers: &HeaderMap) -> Vec<(String, String)> {
        scrub_header_map_chained(
            headers,
            &self.redaction_stream.base_rules,
            &self.redaction_stream.secret_rules,
        )
    }

    fn complete(&mut self, trailers: &HeaderMap) -> Result<(), IpcError> {
        if !self.pending_buf.is_empty() {
            return Err(invalid_response("truncated gRPC frame at EOF"));
        }
        let status = extract_grpc_status_chained(
            trailers,
            &self.redaction_stream.base_rules,
            &self.redaction_stream.secret_rules,
        )
        .ok_or_else(|| invalid_response("missing or malformed terminal grpc-status"))?;
        self.trailing_metadata = self.metadata(trailers);
        self.redaction_stream.finish_frames(&mut self.ready_frames);
        self.status = Some(status);
        self.resp_body = None;
        Ok(())
    }

    fn ingest(&mut self, chunk: &[u8], max_frame: usize) -> Result<(), IpcError> {
        self.pending_buf.try_reserve(chunk.len()).map_err(|_| {
            IpcError::new(IpcErrorCode::QuotaExceeded, "gRPC receive arena exhausted")
        })?;
        self.pending_buf.extend_from_slice(chunk);
        let mut offset = 0;
        while let Some((compressed, frame, consumed)) =
            decode_bounded_frame(&self.pending_buf[offset..], max_frame)?
        {
            if compressed {
                return Err(IpcError::new(
                    IpcErrorCode::Unsupported,
                    "compressed gRPC frame without negotiated encoding",
                ));
            }
            self.redaction_stream
                .push_frame(frame, &mut self.ready_frames)?;
            offset += consumed;
        }
        // Compact once per DATA chunk, even if it carried many tiny frames.
        if offset != 0 {
            let remaining = self.pending_buf.len() - offset;
            self.pending_buf.copy_within(offset.., 0);
            self.pending_buf.truncate(remaining);
        }
        Ok(())
    }

    async fn receive(
        &mut self,
        deadline: tokio::time::Instant,
        max_frame: usize,
    ) -> Result<(), IpcError> {
        if let Some(future) = self.resp_future.as_mut() {
            let response = future.await.map_err(|e| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("gRPC response headers: {e}"),
                )
            })?;
            self.resp_future = None;
            if response.status() != http::StatusCode::OK {
                return Err(invalid_response("unexpected gRPC HTTP status"));
            }
            let headers = response.headers();
            let content_type = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if headers.get_all(CONTENT_TYPE).iter().count() != 1
                || !(content_type == "application/grpc"
                    || content_type
                        .strip_prefix("application/grpc+")
                        .is_some_and(|s| !s.is_empty()))
            {
                return Err(invalid_response("invalid gRPC content-type"));
            }
            if headers.contains_key("grpc-status") {
                if !response.body().is_end_stream() {
                    return Err(invalid_response(
                        "grpc-status in nonterminal response headers",
                    ));
                }
                return self.complete(headers);
            }
            self.initial_metadata = self.metadata(headers);
            self.resp_body = Some(response.into_body());
        }

        while self.ready_frames.is_empty() {
            // A stream of immediately available partial DATA cannot reset the
            // deadline or starve the timer by keeping this future ready.
            if tokio::time::Instant::now() >= deadline {
                return Err(read_timeout());
            }
            let body = self
                .resp_body
                .as_mut()
                .ok_or_else(|| invalid_response("missing gRPC response body"))?;
            match body.data().await {
                Some(Ok(chunk)) => {
                    body.flow_control()
                        .release_capacity(chunk.len())
                        .map_err(|e| {
                            IpcError::new(IpcErrorCode::Internal, format!("gRPC flow control: {e}"))
                        })?;
                    self.ingest(&chunk, max_frame)?;
                }
                Some(Err(e)) => {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        format!("gRPC response DATA: {e}"),
                    ));
                }
                None => {
                    let trailers = body
                        .trailers()
                        .await
                        .map_err(|e| {
                            IpcError::new(IpcErrorCode::Internal, format!("gRPC trailers: {e}"))
                        })?
                        .ok_or_else(|| invalid_response("missing gRPC trailers"))?;
                    return self.complete(&trailers);
                }
            }
        }
        Ok(())
    }
}

/// In-sandbox loopback gRPC handler callback (enables `grpc.server()` in `HostBroker` mode
/// without opening host OS listening sockets).
pub type LoopbackGrpcHandler = Arc<
    dyn Fn(
            &str,
            &[(String, String)],
            &[Vec<u8>],
        ) -> (i32, String, Vec<(String, String)>, Vec<Vec<u8>>)
        + Send
        + Sync,
>;

struct OwnedTokioRt(Option<tokio::runtime::Runtime>);

impl OwnedTokioRt {
    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.0
            .as_ref()
            .expect("OwnedTokioRt runtime active")
            .block_on(future)
    }
}

impl Drop for OwnedTokioRt {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

/// Host-mediated non-POSIX gRPC broker using `h2 0.4`, `tokio-rustls 0.26`,
/// `secretspec 0.22` [`Redactor`], and Parru's Rust 1.102 `Allocator` arenas.
pub struct HostGrpcBroker {
    policy: NetworkGrpcPolicy,
    policy_generation: u64,
    revoked_before: u64,
    outbound_budget: Arc<Semaphore>,
    tls_config: Option<Arc<ClientConfig>>,
    redactor: Arc<Redactor>,
    secret_redactor: Arc<Redactor>,
    secrets: BTreeMap<String, ScopedGrpcSecret>,
    arena_pool: ArenaPool,
    msg_arena_id: ArenaId,
    secret_arena_id: ArenaId,
    tokio_rt: OnceLock<Arc<OwnedTokioRt>>,
    h2_clients: BTreeMap<String, SendRequest<Bytes>>,
    next_gen: u64,
    streams: [Option<ActiveStream>; MAX_GRPC_STREAMS],
    loopback_handlers: BTreeMap<String, LoopbackGrpcHandler>,
}

impl HostGrpcBroker {
    /// Construct a new [`HostGrpcBroker`] under `policy` and `redactor`.
    pub fn new(policy: NetworkGrpcPolicy, redactor: Arc<Redactor>) -> Result<Self, IpcError> {
        let total = policy
            .arena_quota_bytes
            .saturating_add(DEFAULT_GRPC_SECRET_QUOTA_BYTES)
            .max(2 * 1024 * 1024);
        let mut arena_pool = ArenaPool::new(total, 4).map_err(|e| {
            IpcError::new(IpcErrorCode::Internal, format!("grpc arena pool: {e:?}"))
        })?;
        let msg_arena_id = arena_pool
            .create_arena(
                ArenaPurpose::IpcRing,
                policy.arena_quota_bytes.max(1024 * 1024),
            )
            .map_err(|e| IpcError::new(IpcErrorCode::Internal, format!("grpc msg arena: {e:?}")))?;
        let secret_arena_id = arena_pool
            .create_arena(ArenaPurpose::Scratch, DEFAULT_GRPC_SECRET_QUOTA_BYTES)
            .map_err(|e| {
                IpcError::new(IpcErrorCode::Internal, format!("grpc secret arena: {e:?}"))
            })?;

        let tls_config = if policy.mode.allows_host_broker() {
            Some(build_grpc_tls_config(&policy)?)
        } else {
            None
        };

        Ok(Self {
            policy,
            policy_generation: 0,
            revoked_before: 1,
            outbound_budget: Arc::new(Semaphore::new(MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES)),
            tls_config,
            redactor,
            secret_redactor: Arc::new(Redactor::empty()),
            secrets: BTreeMap::new(),
            arena_pool,
            msg_arena_id,
            secret_arena_id,
            tokio_rt: OnceLock::new(),
            h2_clients: BTreeMap::new(),
            next_gen: 1,
            streams: std::array::from_fn(|_| None),
            loopback_handlers: BTreeMap::new(),
        })
    }

    fn ensure_tokio_rt(&self) -> Result<Arc<OwnedTokioRt>, IpcError> {
        if let Some(rt) = self.tokio_rt.get() {
            return Ok(Arc::clone(rt));
        }
        let built = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .thread_name("parru-grpc-h2")
            .build()
            .map_err(|e| IpcError::new(IpcErrorCode::Internal, format!("grpc tokio rt: {e}")))?;
        let arc = Arc::new(OwnedTokioRt(Some(built)));
        Ok(Arc::clone(self.tokio_rt.get_or_init(|| arc)))
    }

    pub fn policy(&self) -> &NetworkGrpcPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: NetworkGrpcPolicy) -> Result<(), IpcError> {
        let tls_config = if policy.mode.allows_host_broker() {
            Some(build_grpc_tls_config(&policy)?)
        } else {
            None
        };
        self.policy = policy;
        self.policy_generation = self.policy_generation.wrapping_add(1);
        // Generations are monotonically assigned across slots. One watermark
        // remembers all revoked handles without an unbounded tombstone list.
        self.revoked_before = self.next_gen;
        self.streams.fill_with(|| None);
        self.tls_config = tls_config;
        self.h2_clients.clear();
        Ok(())
    }

    fn build_secret_redactor_with(
        &self,
        replace_key: &str,
        new_value: &str,
    ) -> Result<Arc<Redactor>, IpcError> {
        let mut patterns: Vec<secretspec::SecretBytes> = Vec::with_capacity(self.secrets.len() + 1);
        for (k, entry) in &self.secrets {
            if k != replace_key && !entry.value.is_empty() {
                patterns.push(secretspec::SecretBytes::from_slice(entry.value.as_bytes()));
            }
        }
        if !new_value.is_empty() {
            patterns.push(secretspec::SecretBytes::from_slice(new_value.as_bytes()));
        }
        let red = Redactor::try_from_secret_bytes(patterns).map_err(|err| {
            IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("failed to register gRPC secret in redactor: {err}"),
            )
        })?;
        Ok(Arc::new(red))
    }

    /// Register a host-only secret strictly scoped to `(allowed_hosts, allowed_headers)`.
    ///
    /// - Rejects empty `key`, empty `value`, empty `allowed_hosts`, or empty `allowed_headers`.
    /// - Prevents Host B from stealing Host A's secret even when both hosts are allowlisted.
    /// - Automatically registers the secret in the broker's [`Redactor`] atomically
    ///   (failing closed without storing the secret if redactor registration fails).
    pub fn register_scoped_secret<H, N>(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
        allowed_hosts: impl IntoIterator<Item = H>,
        allowed_headers: impl IntoIterator<Item = N>,
    ) -> Result<(), IpcError>
    where
        H: AsRef<str>,
        N: AsRef<str>,
    {
        let key_str = key.into();
        let val_str = Zeroizing::new(value.into());
        if key_str.trim().is_empty() || val_str.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "gRPC secret key and value must be non-empty",
            ));
        }
        let mut hosts = BTreeSet::new();
        for host in allowed_hosts {
            let trimmed = host.as_ref().trim();
            if trimmed.is_empty()
                || trimmed.bytes().any(|b| {
                    b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
                })
            {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("invalid gRPC secret allowed_host {trimmed:?}"),
                ));
            }
            hosts.insert(trimmed.to_ascii_lowercase());
        }
        if hosts.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "gRPC secret allowed_hosts must be non-empty",
            ));
        }

        let mut headers = BTreeSet::new();
        for hdr in allowed_headers {
            let raw = hdr.as_ref();
            validate_http_header_name(raw)?;
            let lower = raw.to_ascii_lowercase();
            if is_forbidden_grpc_secret_header(&lower) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("forbidden gRPC secret header name {raw:?}"),
                ));
            }
            headers.insert(lower);
        }
        if headers.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "gRPC secret allowed_headers must be non-empty",
            ));
        }

        // Build updated redactor BEFORE mutating self.secrets (fail-closed atomic).
        let updated_redactor = self.build_secret_redactor_with(&key_str, val_str.as_str())?;
        self.secrets.insert(
            key_str,
            ScopedGrpcSecret {
                value: val_str,
                allowed_hosts: hosts,
                allowed_headers: headers,
            },
        );
        self.secret_redactor = updated_redactor;
        Ok(())
    }

    /// Backwards-compatible host-only secret registration shim.
    ///
    /// Prefer [`Self::register_scoped_secret`] to bind each secret explicitly to
    /// `(allowed_hosts, allowed_headers)`. This shim snapshots the broker's
    /// current `policy.allowed_hosts` at registration time (fail-closed if empty;
    /// hosts added later never gain access), restricts injection to
    /// `authorization` and `x-api-key`, and automatically registers the secret
    /// in the broker's [`Redactor`].
    pub fn register_secret(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key_str = key.into();
        let val_str = Zeroizing::new(value.into());
        if key_str.trim().is_empty() || val_str.is_empty() {
            return;
        }
        let Ok(updated_redactor) = self.build_secret_redactor_with(&key_str, val_str.as_str())
        else {
            // Fail closed: never store a secret that could not be registered for redaction.
            return;
        };
        let allowed_hosts = self.policy.allowed_hosts.clone();
        let allowed_headers = ["authorization".to_owned(), "x-api-key".to_owned()]
            .into_iter()
            .collect();
        self.secrets.insert(
            key_str,
            ScopedGrpcSecret {
                value: val_str,
                allowed_hosts,
                allowed_headers,
            },
        );
        self.secret_redactor = updated_redactor;
    }

    pub fn register_loopback_handler(
        &mut self,
        authority: impl Into<String>,
        handler: LoopbackGrpcHandler,
    ) {
        self.loopback_handlers
            .insert(authority.into().to_ascii_lowercase(), handler);
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.iter().filter(|s| s.is_some()).count()
    }

    /// Serialize current policy + stack state as JSON for `l4.grpc-policy-json`.
    pub fn policy_json(&self) -> String {
        serde_json::json!({
            "mode": self.policy.mode.as_str(),
            "dual_default": self.policy.dual_default.as_str(),
            "effective_default": self.policy.effective_default_backend(),
            "allows_host_broker": self.policy.mode.allows_host_broker(),
            "allows_guest_grpc_core": self.policy.mode.allows_guest_grpc_core(),
            "allow_plaintext_h2c": self.policy.allow_plaintext_h2c,
            "allow_loopback": self.policy.allow_loopback,
            "allow_private_ips": self.policy.allow_private_ips,
            "allowed_hosts": self.policy.allowed_hosts,
            "active_streams": self.active_stream_count(),
            "max_streams": MAX_GRPC_STREAMS,
        })
        .to_string()
    }

    /// Authorize a guest-stack (`GuestGrpcCore` / BoringSSL) operation against host policy.
    pub fn authorize_guest_core(&self, authority: &str, use_tls: bool) -> Result<(), IpcError> {
        self.policy.authorize_guest_core(authority, use_tls)
    }

    fn alloc_msg_buf(&self) -> Result<Vec<u8, L4ArenaAllocator>, IpcError> {
        let alloc = self
            .arena_pool
            .allocator(self.msg_arena_id)
            .map_err(|e| IpcError::new(IpcErrorCode::Internal, format!("msg alloc: {e:?}")))?;
        Ok(Vec::new_in(alloc))
    }

    // Bound both guest-supplied descriptors and expanded wire metadata before
    // allocating any header collections. Both transports use the same rules.
    fn preflight_metadata(&self, req: &GrpcStreamOpenRequest) -> Result<(), IpcError> {
        let quota = || IpcError::new(IpcErrorCode::QuotaExceeded, "gRPC metadata quota exceeded");
        if req.metadata.len().saturating_add(req.secret_headers.len()) > MAX_HTTP_REQUEST_HEADERS {
            return Err(quota());
        }
        let mut bytes = 0usize;
        for (name, value) in req.metadata.iter().chain(&req.secret_headers) {
            bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
            if bytes > MAX_HTTP_REQUEST_HEADER_BYTES {
                return Err(quota());
            }
            validate_http_header_name(name)?;
        }
        for (_, key) in &req.secret_headers {
            let secret = self.secrets.get(key).ok_or_else(|| {
                IpcError::new(IpcErrorCode::PolicyDenied, "unknown gRPC secret key")
            })?;
            bytes = bytes.saturating_add(secret.value.len());
            if bytes > MAX_HTTP_REQUEST_HEADER_BYTES {
                return Err(quota());
            }
        }
        for (name, value) in &req.metadata {
            if is_forbidden_grpc_metadata_header(&name.to_ascii_lowercase())
                || req
                    .secret_headers
                    .iter()
                    .any(|(secret, _)| name.eq_ignore_ascii_case(secret))
                || contains_invalid_header_value_byte(value.as_bytes())
            {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "invalid or reserved gRPC metadata",
                ));
            }
        }
        Ok(())
    }

    fn build_secret_header_slots(
        &self,
        authority: &str,
        secret_headers: &[(String, String)],
    ) -> Result<Vec<SecretHeaderSlot>, IpcError> {
        let inner = self
            .arena_pool
            .allocator(self.secret_arena_id)
            .map_err(|e| IpcError::new(IpcErrorCode::Internal, format!("sec alloc: {e:?}")))?;
        let quota = || {
            IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "gRPC secret header quota exceeded",
            )
        };
        let mut out = Vec::new();
        out.try_reserve_exact(secret_headers.len())
            .map_err(|_| quota())?;
        for (hdr_name, secret_key) in secret_headers {
            let hdr_lower = hdr_name.to_ascii_lowercase();
            if is_forbidden_grpc_secret_header(&hdr_lower) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("forbidden gRPC secret header {hdr_name:?}"),
                ));
            }
            let scoped = self.secrets.get(secret_key).ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!("unknown secretspec key {secret_key:?} for gRPC header {hdr_name:?}"),
                )
            })?;
            if !scoped.allowed_hosts.contains(authority) {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "gRPC secret {secret_key:?} is not authorized for authority {authority:?}"
                    ),
                ));
            }
            if !scoped.allowed_headers.contains(&hdr_lower) {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "gRPC secret {secret_key:?} is not authorized for header {hdr_lower:?}"
                    ),
                ));
            }
            if contains_invalid_header_value_byte(scoped.value.as_bytes()) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "bad gRPC secret header value",
                ));
            }
            let zalloc = ZeroizingSecretAllocator::new(inner.clone());
            let mut val_buf = Vec::new_in(zalloc);
            val_buf
                .try_reserve_exact(scoped.value.len())
                .map_err(|_| quota())?;
            val_buf.extend_from_slice(scoped.value.as_bytes());
            out.push(SecretHeaderSlot {
                name: hdr_lower,
                value: val_buf,
            });
        }
        Ok(out)
    }

    fn pack_handle(generation: u64, slot: usize) -> i64 {
        (((generation & 0x7FFF_FFFF) << 16) | ((slot as u64) & 0xFFFF)) as i64
    }

    fn unpack_handle(handle: i64) -> Option<(u64, usize)> {
        if handle <= 0 {
            return None;
        }
        let raw = handle as u64;
        let slot = (raw & 0xFFFF) as usize;
        let generation = raw >> 16;
        if slot >= MAX_GRPC_STREAMS || generation == 0 {
            return None;
        }
        Some((generation, slot))
    }

    fn alloc_slot(&mut self, mut stream: ActiveStream) -> Result<i64, IpcError> {
        let Some(slot) = self.streams.iter().position(|s| s.is_none()) else {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("maximum concurrent gRPC streams ({MAX_GRPC_STREAMS}) reached"),
            ));
        };
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        stream.generation = generation;
        self.streams[slot] = Some(stream);
        Ok(Self::pack_handle(generation, slot))
    }

    fn get_or_connect_h2(
        &mut self,
        authority: &str,
        use_tls: bool,
    ) -> Result<SendRequest<Bytes>, IpcError> {
        let key = format!("{}://{}", if use_tls { "https" } else { "http" }, authority);
        if let Some(existing) = self.h2_clients.get(&key) {
            return Ok(existing.clone());
        }

        let (host, port) = split_host_port(authority, use_tls)?;
        let connect_timeout = Duration::from_millis(self.policy.connect_timeout_ms);
        let allow_loopback = self.policy.allow_loopback;
        let allow_private_ips = self.policy.allow_private_ips;
        let explicit_loopback = explicit_native_loopback_literal(host);
        let tls_cfg = if use_tls {
            Some(self.tls_config.clone().ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    "host gRPC TLS config unavailable",
                )
            })?)
        } else {
            None
        };
        let rt = self.ensure_tokio_rt()?;
        let host_owned = host.to_owned();
        let authority_owned = authority.to_owned();
        let sender = rt.block_on(async move {
            // SEC-02: Resolve DNS ONCE, validate ALL returned IPs against
            // parru_os::NetworkGrants IPv4+IPv6 SSRF/private/loopback policy,
            // and connect strictly to a pinned validated SocketAddr (zero re-resolution).
            let resolved: Vec<SocketAddr> = tokio::time::timeout(
                connect_timeout,
                tokio::net::lookup_host((host_owned.as_str(), port)),
            )
            .await
            .map_err(|_| {
                IpcError::new(IpcErrorCode::BudgetExceeded, "gRPC DNS resolution timeout")
            })?
            .map_err(|e| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("gRPC DNS resolution failed for {authority_owned:?}: {e}"),
                )
            })?
            .collect();
            if resolved.is_empty() {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    format!("no socket addresses resolved for gRPC authority {authority_owned:?}"),
                ));
            }
            let (grants, pinned) = validate_resolved_addrs_with_flags(
                &authority_owned,
                &resolved,
                allow_loopback,
                allow_private_ips,
                explicit_loopback,
            )?;

            let mut last_err: Option<IpcError> = None;
            let mut connected_tcp: Option<TcpStream> = None;
            for addr in pinned {
                if !grants.permits(addr, NetworkOperation::TcpConnect) {
                    return Err(IpcError::new(
                        IpcErrorCode::PolicyDenied,
                        format!("NetworkGrants denied TcpConnect to pinned gRPC endpoint {addr}"),
                    ));
                }
                match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(sock)) => {
                        connected_tcp = Some(sock);
                        break;
                    }
                    Ok(Err(e)) => {
                        last_err = Some(IpcError::new(
                            IpcErrorCode::Internal,
                            format!("gRPC TCP connect: {e}"),
                        ));
                    }
                    Err(_) => {
                        last_err = Some(IpcError::new(
                            IpcErrorCode::BudgetExceeded,
                            "gRPC TCP connect timeout",
                        ));
                    }
                }
            }
            let tcp = connected_tcp.ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::Internal,
                        "gRPC TCP connect: no reachable address",
                    )
                })
            })?;
            let _ = tcp.set_nodelay(true);
            if let Some(cfg) = tls_cfg {
                let server_name = ServerName::try_from(host_owned).map_err(|e| {
                    IpcError::new(IpcErrorCode::InvalidInput, format!("invalid TLS SNI: {e}"))
                })?;
                let connector = TlsConnector::from(cfg);
                let tls_stream =
                    tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| {
                            IpcError::new(
                                IpcErrorCode::BudgetExceeded,
                                "gRPC TLS handshake timeout",
                            )
                        })?
                        .map_err(|e| {
                            IpcError::new(
                                IpcErrorCode::Internal,
                                format!("gRPC TLS handshake: {e}"),
                            )
                        })?;
                let (client_tx, conn) = client::handshake(tls_stream).await.map_err(|e| {
                    IpcError::new(IpcErrorCode::Internal, format!("gRPC h2 handshake: {e}"))
                })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok::<SendRequest<Bytes>, IpcError>(client_tx)
            } else {
                let (client_tx, conn) = client::handshake(tcp).await.map_err(|e| {
                    IpcError::new(IpcErrorCode::Internal, format!("gRPC h2c handshake: {e}"))
                })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok::<SendRequest<Bytes>, IpcError>(client_tx)
            }
        })?;

        self.h2_clients.insert(key, sender.clone());
        Ok(sender)
    }

    /// Open a host-mediated gRPC stream (supports unary, server/client/bidi streaming).
    pub fn open_stream(&mut self, req: &GrpcStreamOpenRequest) -> Result<i64, IpcError> {
        let authority = req.authority.trim().to_ascii_lowercase();
        self.policy.authorize_host_broker(&authority, req.use_tls)?;
        if !req.path.starts_with('/') {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("gRPC path must start with '/': {:?}", req.path),
            ));
        }
        if !self.streams.iter().any(|s| s.is_none()) {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("maximum concurrent gRPC streams ({MAX_GRPC_STREAMS}) reached"),
            ));
        }

        let send_timeout_ms = req
            .timeout_ms
            .unwrap_or(self.policy.request_timeout_ms)
            .min(self.policy.request_timeout_ms)
            .max(1);
        let send_deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_millis(send_timeout_ms))
            .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidInput, "invalid gRPC timeout"))?;
        self.preflight_metadata(req)?;
        // Inject host-only scoped secrets into ZeroizingSecretAllocator-backed slots.
        let secret_slots = self.build_secret_header_slots(&authority, &req.secret_headers)?;

        // Check in-sandbox loopback handler first (avoids OS socket entirely).
        if let Some(handler) = self.loopback_handlers.get(&authority).cloned() {
            let mut merged_meta = req.metadata.clone();
            for s in &secret_slots {
                merged_meta.push((
                    s.name.clone(),
                    String::from_utf8_lossy(&s.value).into_owned(),
                ));
            }
            let (code, msg, resp_meta, frames) = handler(&req.path, &merged_meta, &[]);
            drop(secret_slots);
            let scrubbed_meta = self.scrub_metadata(resp_meta);
            let mut redaction_stream =
                ChainedRedactionStream::new(&self.redactor, &self.secret_redactor);
            let mut scrubbed_frames: VecDeque<Vec<u8>> = VecDeque::with_capacity(frames.len());
            for frame in frames {
                if frame.len() > self.policy.max_frame_bytes.min(MAX_GRPC_FRAME_BYTES) {
                    return Err(IpcError::new(
                        IpcErrorCode::QuotaExceeded,
                        "gRPC response exceeds policy",
                    ));
                }
                redaction_stream.push_frame(frame, &mut scrubbed_frames)?;
            }
            redaction_stream.finish_frames(&mut scrubbed_frames);
            let scrubbed_msg = String::from_utf8_lossy(&redact_with_both(
                &self.redactor,
                &self.secret_redactor,
                msg.as_bytes(),
            ))
            .into_owned();
            return self.alloc_slot(ActiveStream {
                generation: 0,
                _authority: authority,
                policy_generation: self.policy_generation,
                send_deadline,
                cancel_send: None,
                send_stream: None,
                resp_future: None,
                resp_body: None,
                pending_buf: self.alloc_msg_buf()?,
                redaction_stream,
                initial_metadata: scrubbed_meta,
                trailing_metadata: Vec::new(),
                status: Some((code, scrubbed_msg)),
                failure: None,
                send_closed: false,
                ready_frames: scrubbed_frames,
            });
        }

        let h2_key = format!(
            "{}://{}",
            if req.use_tls { "https" } else { "http" },
            authority
        );
        let had_cached = self.h2_clients.contains_key(&h2_key);
        let client_tx = self.get_or_connect_h2(&authority, req.use_tls)?;
        let scheme = if req.use_tls { "https" } else { "http" };
        let uri: Uri = format!("{scheme}://{authority}{}", req.path)
            .parse()
            .map_err(|e| {
                IpcError::new(IpcErrorCode::InvalidInput, format!("invalid gRPC URI: {e}"))
            })?;

        let mut http_req = Request::builder().method(Method::POST).uri(uri);
        {
            let headers = http_req.headers_mut().ok_or_else(|| {
                IpcError::new(IpcErrorCode::Internal, "gRPC request header map missing")
            })?;
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
            headers.insert(
                HeaderName::from_static("te"),
                HeaderValue::from_static("trailers"),
            );
            for (k, v) in &req.metadata {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("bad metadata key {k:?}: {e}"),
                    )
                })?;
                let val = HeaderValue::from_str(v).map_err(|e| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("bad metadata val for {k:?}: {e}"),
                    )
                })?;
                headers.append(name, val);
            }
            for slot in &secret_slots {
                let name = HeaderName::from_bytes(slot.name.as_bytes()).map_err(|e| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("bad secret header {:?}: {e}", slot.name),
                    )
                })?;
                let val = HeaderValue::from_bytes(&slot.value).map_err(|e| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("bad secret header value: {e}"),
                    )
                })?;
                headers.append(name, val);
            }
        }
        drop(secret_slots);

        let built = http_req.body(()).map_err(|e| {
            IpcError::new(IpcErrorCode::InvalidInput, format!("build gRPC req: {e}"))
        })?;
        let rt = self.ensure_tokio_rt()?;
        let ready_res = rt.block_on(async move {
            client_tx
                .ready()
                .await
                .map_err(|e| IpcError::new(IpcErrorCode::Internal, format!("gRPC h2 ready: {e}")))
        });
        let mut ready = match ready_res {
            Ok(r) => r,
            Err(_) if had_cached => {
                self.h2_clients.remove(&h2_key);
                let fresh_tx = self.get_or_connect_h2(&authority, req.use_tls)?;
                rt.block_on(async move {
                    fresh_tx.ready().await.map_err(|e| {
                        IpcError::new(IpcErrorCode::Internal, format!("gRPC h2 ready: {e}"))
                    })
                })?
            }
            Err(e) => return Err(e),
        };
        let (resp_future, send_stream) = ready.send_request(built, false).map_err(|e| {
            IpcError::new(IpcErrorCode::Internal, format!("gRPC h2 send_request: {e}"))
        })?;

        let redaction_stream = ChainedRedactionStream::new(&self.redactor, &self.secret_redactor);
        self.alloc_slot(ActiveStream {
            generation: 0,
            _authority: authority,
            policy_generation: self.policy_generation,
            send_deadline,
            cancel_send: None,
            send_stream: Some(send_stream),
            resp_future: Some(resp_future),
            resp_body: None,
            pending_buf: self.alloc_msg_buf()?,
            redaction_stream,
            initial_metadata: Vec::new(),
            trailing_metadata: Vec::new(),
            status: None,
            failure: None,
            send_closed: false,
            ready_frames: VecDeque::new(),
        })
    }

    /// Send one protobuf, including a valid empty message, with an optional END_STREAM.
    pub fn send_frame(
        &mut self,
        handle: i64,
        payload: &[u8],
        end_stream: bool,
    ) -> Result<(), IpcError> {
        self.send_direct(handle, Some(payload), end_stream)
    }

    /// Finish the request body without sending an extra empty protobuf message.
    pub fn half_close(&mut self, handle: i64) -> Result<(), IpcError> {
        self.send_direct(handle, None, true)
    }

    fn send_direct(
        &mut self,
        handle: i64,
        payload: Option<&[u8]>,
        end: bool,
    ) -> Result<(), IpcError> {
        if let Some(send) = self.prepare_send(handle, payload, end)? {
            self.finish_send(handle, send.transfer())?;
        }
        Ok(())
    }

    /// Stable l4.grpc-cap-stream-send discriminator shared by both guest paths.
    /// Copy guest memory only after admission, before releasing the Store.
    pub(crate) fn prepare_guest_frame(
        &mut self,
        handle: i64,
        payload: &[u8],
        mode: i32,
    ) -> Result<Option<PendingGrpcSend>, IpcError> {
        match mode {
            0 | 1 => self.prepare_send(handle, Some(payload), mode == 1),
            2 if payload.is_empty() => self.prepare_send(handle, None, true),
            _ => Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "invalid gRPC send mode",
            )),
        }
    }

    fn stream_mut(&mut self, handle: i64) -> Result<&mut ActiveStream, IpcError> {
        let (generation, slot) = Self::unpack_handle(handle).ok_or_else(|| {
            IpcError::new(IpcErrorCode::InvalidInput, "invalid gRPC stream handle")
        })?;
        let revoked = || IpcError::new(IpcErrorCode::PolicyDenied, "gRPC policy revoked");
        if generation < self.revoked_before {
            return Err(revoked());
        }
        let entry = self.streams[slot]
            .as_mut()
            .filter(|s| s.generation == generation)
            .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidInput, "stale gRPC stream handle"))?;
        if entry.policy_generation != self.policy_generation {
            return Err(revoked());
        }
        Ok(entry)
    }

    fn prepare_send(
        &mut self,
        handle: i64,
        payload: Option<&[u8]>,
        end: bool,
    ) -> Result<Option<PendingGrpcSend>, IpcError> {
        let wire_len = payload.map_or(0, |data| data.len().saturating_add(5));
        if wire_len > MAX_GRPC_OUTBOUND_PENDING_PER_STREAM_BYTES
            || payload.is_some_and(|data| data.len() > self.policy.max_frame_bytes)
        {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "gRPC message exceeds outbound limit",
            ));
        }
        let budget = self.outbound_budget.clone();
        let runtime = self.tokio_rt.get().cloned();
        let entry = self.stream_mut(handle)?;
        if let Some(error) = &entry.failure {
            return Err(error.clone());
        }
        if entry.send_closed {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "gRPC request body already closed",
            ));
        }
        if entry.cancel_send.is_some() {
            return Err(IpcError::new(
                IpcErrorCode::Conflict,
                "gRPC send already pending",
            ));
        }
        if entry.send_stream.is_none() {
            // Loopback handlers have already completed at open.
            entry.send_closed = end;
            return Ok(None);
        }
        let runtime =
            runtime.ok_or_else(|| IpcError::new(IpcErrorCode::Internal, "missing gRPC runtime"))?;
        let reservation = budget
            .try_acquire_many_owned(wire_len as u32)
            .map_err(|_| {
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "gRPC outbound session limit exceeded",
                )
            })?;
        let bytes = payload
            .map(encode_grpc_frame)
            .transpose()?
            .unwrap_or_default();
        let (cancel, cancelled) = oneshot::channel();
        entry.cancel_send = Some(cancel);
        Ok(Some(PendingGrpcSend {
            handle,
            tx: entry.send_stream.take().expect("checked send stream"),
            bytes,
            end,
            deadline: entry.send_deadline,
            cancelled,
            runtime,
            _reservation: reservation,
        }))
    }

    fn finish_send(
        &mut self,
        handle: i64,
        result: Result<Option<h2::SendStream<Bytes>>, IpcError>,
    ) -> Result<(), IpcError> {
        // Close, slot reuse and policy replacement can all happen during transfer.
        let entry = self.stream_mut(handle)?;
        if let Some(error) = &entry.failure {
            return Err(error.clone());
        }
        entry.cancel_send = None;
        match result {
            Ok(sender) => {
                entry.send_closed = sender.is_none();
                entry.send_stream = sender;
                Ok(())
            }
            Err(error) => {
                entry.fail(error.clone());
                Err(error)
            }
        }
    }

    /// Return one batch as soon as a complete message is safe to deliver. Only
    /// an EOF envelope with explicit grpc-status=0 acknowledges RPC success.
    pub fn read_frames(
        &mut self,
        handle: i64,
        timeout_ms: u64,
    ) -> Result<GrpcStreamReadResponse, IpcError> {
        use base64::Engine as _;
        let timeout = Duration::from_millis(timeout_ms.max(1).min(self.policy.request_timeout_ms));
        let max_frame = self.policy.max_frame_bytes.min(MAX_GRPC_FRAME_BYTES);
        let rt = self.tokio_rt.get().cloned();
        let entry = self.stream_mut(handle)?;
        if let Some(error) = &entry.failure {
            return Err(error.clone());
        }
        if entry.status.is_none() && entry.ready_frames.is_empty() {
            let rt =
                rt.ok_or_else(|| IpcError::new(IpcErrorCode::Internal, "missing gRPC runtime"))?;
            // Borrow (never take) the h2 future while it is pending. A caller
            // can use short polls to interleave sends without losing headers.
            let result = rt.block_on(async {
                let deadline = tokio::time::Instant::now() + timeout;
                tokio::time::timeout_at(deadline, entry.receive(deadline, max_frame))
                    .await
                    .unwrap_or_else(|_| Err(read_timeout()))
            });
            if let Err(error) = result {
                if error.code != IpcErrorCode::BudgetExceeded {
                    entry.fail(error.clone());
                }
                return Err(error);
            }
        }
        let (status_code, status_message) = entry.status.clone().unwrap_or((-1, String::new()));
        Ok(GrpcStreamReadResponse {
            ok: status_code == 0,
            status_code,
            status_message,
            initial_metadata: entry.initial_metadata.clone(),
            trailing_metadata: entry.trailing_metadata.clone(),
            frames_b64: entry
                .ready_frames
                .drain(..)
                .map(|f| base64::engine::general_purpose::STANDARD.encode(f))
                .collect(),
            eof: entry.status.is_some(),
        })
    }

    pub fn close_stream(&mut self, handle: i64) -> i32 {
        let Some((expected_gen, slot)) = Self::unpack_handle(handle) else {
            return -22; // EINVAL
        };
        if self.streams[slot]
            .as_ref()
            .is_some_and(|s| s.generation == expected_gen)
        {
            self.streams[slot] = None;
            0
        } else {
            -2 // ENOENT / stale
        }
    }

    fn scrub_metadata(&self, meta: Vec<(String, String)>) -> Vec<(String, String)> {
        meta.into_iter()
            .map(|(k, v)| {
                scrub_metadata_pair(
                    &self.redactor,
                    &self.secret_redactor,
                    k.as_bytes(),
                    v.as_bytes(),
                )
            })
            .collect()
    }
}

fn scrub_metadata_pair(
    base: &Redactor,
    secret: &Redactor,
    name: &[u8],
    value: &[u8],
) -> (String, String) {
    let scrub =
        |bytes| String::from_utf8_lossy(&redact_with_both(base, secret, bytes)).into_owned();
    (scrub(name), scrub(value))
}

fn scrub_header_map_chained(
    headers: &HeaderMap,
    base: &Redactor,
    secret: &Redactor,
) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| scrub_metadata_pair(base, secret, k.as_str().as_bytes(), v.as_bytes()))
        .collect()
}

fn extract_grpc_status_chained(
    headers: &HeaderMap,
    base: &Redactor,
    secret: &Redactor,
) -> Option<(i32, String)> {
    let mut values = headers.get_all("grpc-status").iter();
    let raw = values.next()?.to_str().ok()?;
    let code = raw.parse::<i32>().ok()?;
    if values.next().is_some() || !(0..=16).contains(&code) || code.to_string() != raw {
        return None;
    }
    let msg = headers
        .get("grpc-message")
        .map(|v| {
            String::from_utf8_lossy(&redact_with_both(base, secret, v.as_bytes())).into_owned()
        })
        .unwrap_or_default();
    Some((code, msg))
}

#[cfg(test)]
fn scrub_header_map(headers: &HeaderMap, redactor: &Redactor) -> Vec<(String, String)> {
    scrub_header_map_chained(headers, redactor, &Redactor::empty())
}

#[cfg(test)]
fn extract_grpc_status(headers: &HeaderMap, redactor: &Redactor) -> Option<(i32, String)> {
    extract_grpc_status_chained(headers, redactor, &Redactor::empty())
}

fn split_host_port(authority: &str, use_tls: bool) -> Result<(&str, u16), IpcError> {
    let default_port = if use_tls { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                "unclosed IPv6 bracket in gRPC authority",
            )
        })?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                IpcError::new(IpcErrorCode::InvalidInput, "invalid port in gRPC authority")
            })?
        } else {
            default_port
        };
        Ok((host, port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            IpcError::new(IpcErrorCode::InvalidInput, "invalid port in gRPC authority")
        })?;
        Ok((h, port))
    } else {
        Ok((authority, default_port))
    }
}

fn build_grpc_tls_config(policy: &NetworkGrpcPolicy) -> Result<Arc<ClientConfig>, IpcError> {
    let mut root_store = RootCertStore::empty();
    if policy.use_native_roots {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
    }
    for der in &policy.custom_root_certs_der {
        root_store
            .add(CertificateDer::from(der.clone()))
            .map_err(|err| {
                IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("invalid custom gRPC root certificate DER: {err}"),
                )
            })?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IpcError::new(IpcErrorCode::Internal, format!("gRPC TLS versions: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn loopback_rpc() -> (HostGrpcBroker, GrpcStreamOpenRequest) {
        let authority = "loopback.parru:443";
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host(authority)
            .unwrap();
        let mut broker = HostGrpcBroker::new(policy, Arc::new(Redactor::empty())).unwrap();
        broker.register_secret("KEY", "hidden-token");
        broker.register_loopback_handler(
            authority,
            Arc::new(|_, _, _| {
                (
                    0,
                    String::new(),
                    vec![("x-hidden-token".into(), "hidden-token".into())],
                    vec![],
                )
            }),
        );
        (
            broker,
            GrpcStreamOpenRequest {
                authority: authority.into(),
                path: "/svc/Test".into(),
                use_tls: true,
                metadata: vec![],
                secret_headers: vec![("authorization".into(), "KEY".into())],
                timeout_ms: None,
            },
        )
    }

    #[test]
    fn secret_arena_exhaustion_is_recoverable() {
        let (mut broker, mut req) = loopback_rpc();
        req.secret_headers.push(("x-api-key".into(), "KEY".into()));
        let arena = broker.arena_pool.allocator(broker.secret_arena_id).unwrap();
        // Leave room for exactly the first slot. The failed second allocation
        // must also release the first, without publishing a stream.
        let mut held = Vec::<u8, _>::new_in(arena.clone());
        held.try_reserve_exact(DEFAULT_GRPC_SECRET_QUOTA_BYTES as usize - "hidden-token".len())
            .unwrap();
        let before = arena.quota();
        let count = broker.active_stream_count();
        let error = broker.open_stream(&req).unwrap_err();
        assert_eq!(error.code, IpcErrorCode::QuotaExceeded);
        assert_eq!(error.message, "gRPC secret header quota exceeded");
        assert_eq!(arena.quota().allocated_bytes, before.allocated_bytes);
        assert_eq!(broker.active_stream_count(), count);
        drop(held);
        let handle = broker.open_stream(&req).unwrap();
        assert!(broker.read_frames(handle, 100).unwrap().ok);
        assert_eq!(broker.close_stream(handle), 0);
    }

    #[test]
    fn replacing_policy_revokes_streams_even_after_slot_reuse() {
        let (mut broker, req) = loopback_rpc();
        let old = broker.open_stream(&req).unwrap();
        broker.set_policy(broker.policy().clone()).unwrap();
        assert_eq!(broker.active_stream_count(), 0);
        let new = broker.open_stream(&req).unwrap();
        assert_eq!(
            broker.send_frame(old, b"x", false).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );
        assert_eq!(
            broker.read_frames(old, 100).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );
        assert_eq!(broker.close_stream(old), -2);
        assert!(broker.read_frames(new, 100).unwrap().ok);
        assert_eq!(broker.close_stream(new), 0);
    }

    #[test]
    fn redaction_flushes_partial_suffix_after_draining_every_batch() {
        let base = Arc::new(Redactor::try_from_secrets(["secret"]).unwrap());
        let scoped = Arc::new(Redactor::try_from_secrets(["alpha"]).unwrap());
        let mut filters = ChainedRedactionStream::new(&base, &scoped);
        let mut ready = VecDeque::new();
        let mut delivered = Vec::new();
        for frame in ["first-se", "cret-last-alp"] {
            filters
                .push_frame(frame.as_bytes().to_vec(), &mut ready)
                .unwrap();
            delivered.extend(ready.drain(..));
        }
        assert_eq!(delivered, [b"first-".to_vec()]);
        filters.finish_frames(&mut ready);
        assert_eq!(ready, [b"[REDACTED]-last-alp".to_vec()]);
    }

    #[test]
    fn loopback_preflights_metadata_and_scrubs_names_and_values_like_wire() {
        let (mut broker, mut req) = loopback_rpc();
        for (name, value) in [
            ("bad name", "ok"),
            ("Host", "ok"),
            ("Authorization", "x"),
            ("x", "bad\r\n"),
        ] {
            req.metadata = vec![(name.into(), value.into())];
            assert_eq!(
                broker.open_stream(&req).unwrap_err().code,
                IpcErrorCode::InvalidInput
            );
        }
        req.metadata = vec![("x".into(), "v".into()); MAX_HTTP_REQUEST_HEADERS + 1];
        assert_eq!(
            broker.open_stream(&req).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
        req.metadata = vec![("x".into(), "v".repeat(MAX_HTTP_REQUEST_HEADER_BYTES))];
        assert_eq!(
            broker.open_stream(&req).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
        req.metadata.clear();
        let mut excessive = req.clone();
        excessive.secret_headers =
            vec![req.secret_headers[0].clone(); MAX_HTTP_REQUEST_HEADERS + 1];
        assert_eq!(
            broker.open_stream(&excessive).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
        excessive.secret_headers = vec![("x".into(), "k".repeat(MAX_HTTP_REQUEST_HEADER_BYTES))];
        assert_eq!(
            broker.open_stream(&excessive).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
        assert_eq!(broker.active_stream_count(), 0);
        let handle = broker.open_stream(&req).unwrap();
        let metadata = broker.read_frames(handle, 100).unwrap().initial_metadata;
        assert_eq!(metadata, [("x-[REDACTED]".into(), "[REDACTED]".into())]);
        let mut wire = HeaderMap::new();
        wire.insert("x-hidden-token", HeaderValue::from_static("hidden-token"));
        assert_eq!(broker.stream_mut(handle).unwrap().metadata(&wire), metadata);
        assert_eq!(broker.close_stream(handle), 0);
    }

    #[test]
    fn grpc_policy_modes_and_fail_closed() {
        let disabled = NetworkGrpcPolicy::disabled();
        assert_eq!(disabled.effective_default_backend(), "disabled");
        assert!(
            disabled
                .authorize_host_broker("api.example.com:443", true)
                .is_err()
        );
        assert!(
            disabled
                .authorize_guest_core("api.example.com:443", true)
                .is_err()
        );

        let host_only = NetworkGrpcPolicy::host_broker()
            .allow_host("api.example.com:443")
            .expect("valid authority");
        assert_eq!(host_only.effective_default_backend(), "host_broker");
        assert!(
            host_only
                .authorize_host_broker("API.EXAMPLE.COM:443", true)
                .is_ok()
        );
        assert!(
            host_only
                .authorize_host_broker("evil.example.com:443", true)
                .is_err()
        );
        assert!(
            host_only
                .authorize_host_broker("api.example.com:443", false)
                .is_err()
        );
        assert!(
            host_only
                .authorize_guest_core("api.example.com:443", true)
                .is_err()
        );

        let guest_only = NetworkGrpcPolicy::guest_grpc_core()
            .allow_host("loopback.parru:443")
            .expect("valid authority")
            .with_allow_plaintext_h2c(true);
        assert_eq!(guest_only.effective_default_backend(), "guest_grpc_core");
        assert!(
            guest_only
                .authorize_guest_core("loopback.parru:443", false)
                .is_ok()
        );
        assert!(
            guest_only
                .authorize_host_broker("loopback.parru:443", false)
                .is_err()
        );

        let dual = NetworkGrpcPolicy::dual_stack()
            .allow_host("firestore.googleapis.com:443")
            .expect("valid authority");
        assert_eq!(dual.effective_default_backend(), "host_broker");
        assert!(
            dual.authorize_host_broker("firestore.googleapis.com:443", true)
                .is_ok()
        );
        assert!(
            dual.authorize_guest_core("firestore.googleapis.com:443", true)
                .is_ok()
        );
        let dual_guest = dual.with_dual_default(DualGrpcDefault::GuestGrpcCore);
        assert_eq!(dual_guest.effective_default_backend(), "guest_grpc_core");

        assert!(
            NetworkGrpcPolicy::host_broker()
                .allow_host("bad/path:443")
                .is_err()
        );
        assert!(
            NetworkGrpcPolicy::host_broker()
                .allow_host("user@host:443")
                .is_err()
        );
    }

    #[test]
    fn grpc_framing_roundtrip_and_limits() {
        let payload = b"hello-wasm64-grpc";
        let framed = encode_grpc_frame(payload).expect("encode");
        assert_eq!(framed.len(), 5 + payload.len());
        assert_eq!(framed[0], 0);
        assert!(decode_grpc_frame(&framed[..3]).expect("partial").is_none());
        let (comp, dec, used) = decode_grpc_frame(&framed)
            .expect("decode")
            .expect("complete");
        assert!(!comp);
        assert_eq!(dec, payload);
        assert_eq!(used, framed.len());

        let mut huge = vec![0u8; 5];
        huge[1..5].copy_from_slice(&((MAX_GRPC_FRAME_BYTES + 1) as u32).to_be_bytes());
        assert_eq!(
            decode_grpc_frame(&huge).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
    }

    #[test]
    fn grpc_loopback_secret_injection_redaction_and_stream_bound() {
        let secret = "sk-parru-super-secret-grpc-token-12345";
        let redactor = Arc::new(Redactor::try_from_secrets([secret]).expect("redactor"));
        let policy = NetworkGrpcPolicy::dual_stack()
            .with_native_roots(false)
            .allow_host("loopback.parru:443")
            .expect("valid host");
        let mut broker = HostGrpcBroker::new(policy, redactor).expect("broker");
        broker.register_secret("API_TOKEN", secret);
        broker.register_loopback_handler(
            "loopback.parru:443",
            Arc::new(|path, meta, _frames| {
                let auth = meta
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                (
                    0,
                    format!("ok:{path}:leaked={auth}"),
                    vec![("x-echo-auth".to_owned(), auth.clone())],
                    vec![format!("body:{auth}").into_bytes()],
                )
            }),
        );

        let req = GrpcStreamOpenRequest {
            authority: "loopback.parru:443".to_owned(),
            path: "/parru.v1.Echo/Ping".to_owned(),
            use_tls: true,
            metadata: vec![("x-client".to_owned(), "pytest".to_owned())],
            secret_headers: vec![("authorization".to_owned(), "API_TOKEN".to_owned())],
            timeout_ms: Some(1000),
        };
        let h = broker.open_stream(&req).expect("open loopback");
        let resp = broker.read_frames(h, 1000).expect("read loopback");
        assert!(resp.ok && resp.eof);
        assert!(!resp.status_message.contains(secret));
        assert!(
            resp.initial_metadata
                .iter()
                .all(|(_, v)| !v.contains(secret))
        );
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&resp.frames_b64[0])
            .expect("b64");
        assert!(!String::from_utf8_lossy(&decoded).contains(secret));

        // Unknown secret key must fail closed.
        let bad_req = GrpcStreamOpenRequest {
            secret_headers: vec![("authorization".to_owned(), "MISSING".to_owned())],
            ..req.clone()
        };
        assert_eq!(
            broker.open_stream(&bad_req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        // Close invalidates stale handle.
        assert_eq!(broker.close_stream(h), 0);
        assert_eq!(broker.close_stream(h), -2);
        assert!(broker.read_frames(h, 100).is_err());

        // Enforce hard 64-stream bound (MAX_GRPC_STREAMS).
        let mut handles = Vec::with_capacity(MAX_GRPC_STREAMS);
        for _ in 0..MAX_GRPC_STREAMS {
            handles.push(broker.open_stream(&req).expect("within quota"));
        }
        assert_eq!(broker.active_stream_count(), MAX_GRPC_STREAMS);
        assert_eq!(
            broker.open_stream(&req).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
        for h_i in handles {
            assert_eq!(broker.close_stream(h_i), 0);
        }
        assert_eq!(broker.active_stream_count(), 0);
    }

    #[test]
    fn grpc_stack_mode_and_dual_default_parse_and_serde() {
        assert_eq!(GrpcStackMode::default(), GrpcStackMode::Disabled);
        assert_eq!(DualGrpcDefault::default(), DualGrpcDefault::HostBroker);

        let mode_cases = [
            ("disabled", GrpcStackMode::Disabled, false, false),
            ("  DISABLED  ", GrpcStackMode::Disabled, false, false),
            ("host_broker", GrpcStackMode::HostBroker, true, false),
            ("host-broker", GrpcStackMode::HostBroker, true, false),
            ("guest_grpc_core", GrpcStackMode::GuestGrpcCore, false, true),
            ("Guest-Grpc-Core", GrpcStackMode::GuestGrpcCore, false, true),
            ("dual_stack", GrpcStackMode::DualStack, true, true),
            ("dual-stack", GrpcStackMode::DualStack, true, true),
        ];
        for (raw, expected, host_ok, guest_ok) in mode_cases {
            let parsed = GrpcStackMode::parse(raw).expect("valid mode");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.allows_host_broker(), host_ok);
            assert_eq!(parsed.allows_guest_grpc_core(), guest_ok);
            let rt: GrpcStackMode =
                serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
            assert_eq!(rt, parsed);
        }
        assert_eq!(
            GrpcStackMode::parse("invalid_mode").unwrap_err().code,
            IpcErrorCode::InvalidInput
        );

        assert_eq!(DualGrpcDefault::HostBroker.as_str(), "host_broker");
        assert_eq!(DualGrpcDefault::GuestGrpcCore.as_str(), "guest_grpc_core");
        assert_eq!(
            DualGrpcDefault::parse("host-broker").unwrap(),
            DualGrpcDefault::HostBroker
        );
        assert_eq!(
            DualGrpcDefault::parse(" GUEST_GRPC_CORE ").unwrap(),
            DualGrpcDefault::GuestGrpcCore
        );
        assert_eq!(
            DualGrpcDefault::parse("bogus").unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }

    #[test]
    fn grpc_policy_defaults_builders_and_host_validation() {
        let def = NetworkGrpcPolicy::default();
        assert_eq!(def, NetworkGrpcPolicy::disabled());
        assert!(!def.allow_plaintext_h2c);
        assert!(def.use_native_roots);
        assert_eq!(def.max_frame_bytes, MAX_GRPC_FRAME_BYTES);
        assert_eq!(def.arena_quota_bytes, DEFAULT_GRPC_ARENA_QUOTA_BYTES);

        let built = NetworkGrpcPolicy::host_broker()
            .with_timeouts(0, 0)
            .with_native_roots(false)
            .with_custom_root_der(vec![1, 2, 3])
            .allow_host("  API.Example.COM:443  ")
            .expect("normalized host");
        assert_eq!(built.connect_timeout_ms, 1);
        assert_eq!(built.request_timeout_ms, 1);
        assert!(!built.use_native_roots);
        assert_eq!(built.custom_root_certs_der, vec![vec![1, 2, 3]]);
        assert!(built.permits_host("api.example.com:443"));
        assert!(built.permits_host("API.EXAMPLE.COM:443"));
        assert!(!built.permits_host("api.example.com:80"));

        for bad in [
            "",
            "   ",
            "host/path",
            "host\\path",
            "user@host",
            "host?q=1",
            "host#frag",
            "host\r\nevil:443",
            "host\nevil:443",
            "host\x00:443",
            "host\x7f:443",
        ] {
            assert_eq!(
                NetworkGrpcPolicy::host_broker()
                    .allow_host(bad)
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput,
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn decode_grpc_frame_validates_compressed_flag_strictly() {
        let uncompressed = [0u8, 0, 0, 0, 2, b'o', b'k'];
        let (c0, p0, n0) = decode_grpc_frame(&uncompressed).unwrap().unwrap();
        assert!(!c0);
        assert_eq!(p0, b"ok");
        assert_eq!(n0, 7);

        let compressed = [1u8, 0, 0, 0, 2, 0xaa, 0xbb];
        let (c1, p1, n1) = decode_grpc_frame(&compressed).unwrap().unwrap();
        assert!(c1);
        assert_eq!(p1, &[0xaa, 0xbb]);
        assert_eq!(n1, 7);

        for bad_flag in [2u8, 3, 0x7f, 0xff] {
            let bad = [bad_flag, 0, 0, 0, 1, b'x'];
            assert_eq!(
                decode_grpc_frame(&bad).unwrap_err().code,
                IpcErrorCode::InvalidInput,
                "compressed flag {bad_flag} must be rejected"
            );
        }
    }

    #[test]
    fn decode_grpc_frame_concatenated_multi_frame_stream_and_empty_payload() {
        let f1 = encode_grpc_frame(b"").expect("empty frame");
        let f2 = encode_grpc_frame(b"first").expect("frame 2");
        let f3 = encode_grpc_frame(&[0u8, 1, 2, 254, 255]).expect("frame 3");
        let mut stream = Vec::new();
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);
        stream.extend_from_slice(&f3);
        // Append an incomplete 4th frame prefix + partial payload.
        stream.extend_from_slice(&[0u8, 0, 0, 0, 10, b'p', b'a', b'r', b't']);

        let mut offset = 0usize;
        let mut decoded = Vec::new();
        while let Some((comp, payload, consumed)) = decode_grpc_frame(&stream[offset..]).unwrap() {
            assert!(!comp);
            decoded.push(payload);
            offset += consumed;
        }
        assert_eq!(
            decoded,
            vec![
                Vec::<u8>::new(),
                b"first".to_vec(),
                vec![0u8, 1, 2, 254, 255]
            ]
        );
        // Remaining bytes are strictly the incomplete 4th frame.
        assert_eq!(
            &stream[offset..],
            &[0u8, 0, 0, 0, 10, b'p', b'a', b'r', b't']
        );
    }

    #[test]
    fn decode_grpc_frame_truncated_prefixes_and_payloads() {
        for len in 0..=4 {
            assert!(decode_grpc_frame(&vec![0u8; len]).unwrap().is_none());
        }
        // Claims 10 bytes, only 9 present.
        let mut partial = vec![0u8, 0, 0, 0, 10];
        partial.extend_from_slice(&[b'a'; 9]);
        assert!(decode_grpc_frame(&partial).unwrap().is_none());
        // Adding the 10th byte completes the frame.
        partial.push(b'z');
        let (comp, payload, used) = decode_grpc_frame(&partial).unwrap().unwrap();
        assert!(!comp);
        assert_eq!(payload.len(), 10);
        assert_eq!(used, 15);
    }

    #[test]
    fn encode_grpc_frame_rejects_oversized_payload() {
        let oversized = vec![0u8; MAX_GRPC_FRAME_BYTES + 1];
        assert_eq!(
            encode_grpc_frame(&oversized).unwrap_err().code,
            IpcErrorCode::QuotaExceeded
        );
    }

    #[test]
    fn stream_handle_pack_unpack_bounds_and_invalid_values() {
        let h0 = HostGrpcBroker::pack_handle(1, 0);
        assert_eq!(HostGrpcBroker::unpack_handle(h0), Some((1, 0)));

        let h_last = HostGrpcBroker::pack_handle(0x7FFF_FFFF, MAX_GRPC_STREAMS - 1);
        assert_eq!(
            HostGrpcBroker::unpack_handle(h_last),
            Some((0x7FFF_FFFF, MAX_GRPC_STREAMS - 1))
        );

        // Zero, negative, zero-generation, and out-of-range slot handles are rejected.
        assert_eq!(HostGrpcBroker::unpack_handle(0), None);
        assert_eq!(HostGrpcBroker::unpack_handle(-1), None);
        assert_eq!(HostGrpcBroker::unpack_handle(i64::MIN), None);
        assert_eq!(
            HostGrpcBroker::unpack_handle(HostGrpcBroker::pack_handle(0, 0)),
            None
        );
        assert_eq!(
            HostGrpcBroker::unpack_handle(HostGrpcBroker::pack_handle(1, MAX_GRPC_STREAMS)),
            None
        );
        assert_eq!(
            HostGrpcBroker::unpack_handle(HostGrpcBroker::pack_handle(1, 0xFFFF)),
            None
        );
    }

    #[test]
    fn stream_handle_aba_reuse_rejection() {
        let redactor = Arc::new(Redactor::try_from_secrets(Vec::<&str>::new()).expect("redactor"));
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("loopback.parru:443")
            .unwrap();
        let mut broker = HostGrpcBroker::new(policy, redactor).expect("broker");
        broker.register_loopback_handler(
            "loopback.parru:443",
            Arc::new(|_path, _meta, _frames| (0, "ok".to_owned(), vec![], vec![b"pong".to_vec()])),
        );
        let req = GrpcStreamOpenRequest {
            authority: "loopback.parru:443".to_owned(),
            path: "/svc/Echo".to_owned(),
            use_tls: true,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: Some(100),
        };

        let h1 = broker.open_stream(&req).expect("open gen 1");
        let (gen1, slot1) = HostGrpcBroker::unpack_handle(h1).expect("unpack h1");
        assert_eq!(slot1, 0);
        assert_eq!(broker.close_stream(h1), 0);

        // Next open reuses slot 0 with a strictly higher generation.
        let h2 = broker.open_stream(&req).expect("open gen 2");
        let (gen2, slot2) = HostGrpcBroker::unpack_handle(h2).expect("unpack h2");
        assert_eq!(slot2, 0);
        assert_ne!(gen1, gen2);

        // Stale gen-1 handle is rejected across all operations without affecting gen-2 slot.
        assert_eq!(
            broker.read_frames(h1, 100).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            broker.send_frame(h1, b"x", true).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(broker.close_stream(h1), -2);
        assert_eq!(broker.active_stream_count(), 1);

        // Gen-2 handle remains live and functional.
        let resp = broker.read_frames(h2, 100).expect("read gen 2");
        assert!(resp.ok && resp.eof);
        assert_eq!(broker.close_stream(h2), 0);
    }

    #[test]
    fn split_host_port_ipv4_hostname_ipv6_and_errors() {
        assert_eq!(
            split_host_port("api.example.com", true).unwrap(),
            ("api.example.com", 443)
        );
        assert_eq!(
            split_host_port("api.example.com", false).unwrap(),
            ("api.example.com", 80)
        );
        assert_eq!(
            split_host_port("api.example.com:8443", true).unwrap(),
            ("api.example.com", 8443)
        );
        assert_eq!(split_host_port("[::1]", true).unwrap(), ("::1", 443));
        assert_eq!(split_host_port("[::1]", false).unwrap(), ("::1", 80));
        assert_eq!(
            split_host_port("[::1]:50051", true).unwrap(),
            ("::1", 50051)
        );

        assert_eq!(
            split_host_port("[::1", true).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            split_host_port("host:notaport", true).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            split_host_port("[::1]:99999", true).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }

    #[test]
    fn broker_policy_json_and_set_policy_transitions() {
        let redactor = Arc::new(Redactor::try_from_secrets(Vec::<&str>::new()).expect("redactor"));
        let mut broker =
            HostGrpcBroker::new(NetworkGrpcPolicy::disabled(), redactor).expect("broker");
        assert_eq!(broker.policy().mode, GrpcStackMode::Disabled);
        let j0: serde_json::Value = serde_json::from_str(&broker.policy_json()).unwrap();
        assert_eq!(j0["mode"], "disabled");
        assert_eq!(j0["effective_default"], "disabled");
        assert_eq!(j0["allows_host_broker"], false);
        assert_eq!(j0["allows_guest_grpc_core"], false);
        assert_eq!(j0["max_streams"], MAX_GRPC_STREAMS);

        let dual = NetworkGrpcPolicy::dual_stack()
            .with_native_roots(false)
            .with_dual_default(DualGrpcDefault::GuestGrpcCore)
            .allow_host("svc.internal:443")
            .unwrap();
        broker.set_policy(dual).expect("switch to dual_stack");
        let j1: serde_json::Value = serde_json::from_str(&broker.policy_json()).unwrap();
        assert_eq!(j1["mode"], "dual_stack");
        assert_eq!(j1["dual_default"], "guest_grpc_core");
        assert_eq!(j1["effective_default"], "guest_grpc_core");
        assert_eq!(j1["allows_host_broker"], true);
        assert_eq!(j1["allows_guest_grpc_core"], true);
        assert!(
            broker
                .authorize_guest_core("svc.internal:443", true)
                .is_ok()
        );
        assert!(
            broker
                .authorize_guest_core("other.internal:443", true)
                .is_err()
        );

        // Malformed custom root cert DER rejected on set_policy.
        let bad_der = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .with_custom_root_der(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            broker.set_policy(bad_der).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }

    #[test]
    fn open_stream_confinement_path_mode_host_and_plaintext() {
        let redactor = Arc::new(Redactor::try_from_secrets(Vec::<&str>::new()).expect("redactor"));
        let base_req = GrpcStreamOpenRequest {
            authority: "svc.example:443".to_owned(),
            path: "/pkg.Svc/Call".to_owned(),
            use_tls: true,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: None,
        };

        // Disabled mode denies open_stream.
        let mut disabled_broker =
            HostGrpcBroker::new(NetworkGrpcPolicy::disabled(), Arc::clone(&redactor)).unwrap();
        assert_eq!(
            disabled_broker.open_stream(&base_req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        // GuestGrpcCore mode denies HostBroker open_stream even when host allowlisted.
        let guest_policy = NetworkGrpcPolicy::guest_grpc_core()
            .allow_host("svc.example:443")
            .unwrap();
        let mut guest_broker = HostGrpcBroker::new(guest_policy, Arc::clone(&redactor)).unwrap();
        assert_eq!(
            guest_broker.open_stream(&base_req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        // HostBroker mode validates unlisted host, plaintext h2c, and leading slash on path.
        let host_policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("svc.example:443")
            .unwrap();
        let mut broker = HostGrpcBroker::new(host_policy, redactor).unwrap();

        let bad_host = GrpcStreamOpenRequest {
            authority: "evil.example:443".to_owned(),
            ..base_req.clone()
        };
        assert_eq!(
            broker.open_stream(&bad_host).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        let plaintext = GrpcStreamOpenRequest {
            use_tls: false,
            ..base_req.clone()
        };
        assert_eq!(
            broker.open_stream(&plaintext).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        let bad_path = GrpcStreamOpenRequest {
            path: "relative/path".to_owned(),
            ..base_req
        };
        assert_eq!(
            broker.open_stream(&bad_path).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }

    #[test]
    fn send_frame_read_frames_and_close_invalid_handle_codes() {
        let redactor = Arc::new(Redactor::try_from_secrets(Vec::<&str>::new()).expect("redactor"));
        let mut broker = HostGrpcBroker::new(NetworkGrpcPolicy::disabled(), redactor).unwrap();

        for invalid in [
            0i64,
            -1,
            -999,
            HostGrpcBroker::pack_handle(1, MAX_GRPC_STREAMS),
        ] {
            assert_eq!(broker.close_stream(invalid), -22);
            assert_eq!(
                broker.read_frames(invalid, 50).unwrap_err().code,
                IpcErrorCode::InvalidInput
            );
            assert_eq!(
                broker.send_frame(invalid, b"hi", true).unwrap_err().code,
                IpcErrorCode::InvalidInput
            );
        }

        let valid_but_absent = HostGrpcBroker::pack_handle(7, 3);
        assert_eq!(broker.close_stream(valid_but_absent), -2);
        assert_eq!(
            broker
                .send_frame(valid_but_absent, b"hi", true)
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        // Oversized payload fails with QuotaExceeded before slot lookup.
        let huge = vec![0u8; MAX_GRPC_FRAME_BYTES + 1];
        assert_eq!(
            broker
                .send_frame(valid_but_absent, &huge, false)
                .unwrap_err()
                .code,
            IpcErrorCode::QuotaExceeded
        );
    }

    #[test]
    fn scrub_header_map_and_extract_grpc_status_redact_secrets() {
        let secret = "sk-header-secret-777";
        let redactor = Redactor::try_from_secrets([secret]).expect("redactor");
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-debug"),
            HeaderValue::from_str(&format!("leak={secret}")).unwrap(),
        );
        let scrubbed = scrub_header_map(&headers, &redactor);
        assert_eq!(scrubbed.len(), 1);
        assert_eq!(scrubbed[0].0, "x-debug");
        assert!(!scrubbed[0].1.contains(secret));

        // Missing grpc-status -> None.
        assert!(extract_grpc_status(&headers, &redactor).is_none());

        // Non-numeric grpc-status -> None.
        headers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("not-an-int"),
        );
        assert!(extract_grpc_status(&headers, &redactor).is_none());

        // Valid status with missing message defaults to empty string.
        headers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        assert_eq!(
            extract_grpc_status(&headers, &redactor),
            Some((0, String::new()))
        );

        // Non-zero status with secret in grpc-message redacts the message.
        headers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("16"),
        );
        headers.insert(
            HeaderName::from_static("grpc-message"),
            HeaderValue::from_str(&format!("denied for {secret}")).unwrap(),
        );
        let (code, msg) = extract_grpc_status(&headers, &redactor).expect("status");
        assert_eq!(code, 16);
        assert!(!msg.contains(secret));
        assert!(msg.contains("denied for"));
    }

    #[test]
    fn grpc_loopback_multi_frame_and_non_zero_status() {
        let redactor = Arc::new(Redactor::try_from_secrets(Vec::<&str>::new()).expect("redactor"));
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("multi.parru:443")
            .unwrap();
        let mut broker = HostGrpcBroker::new(policy, redactor).unwrap();
        broker.register_loopback_handler(
            "MULTI.PARRU:443",
            Arc::new(|_path, _meta, _frames| {
                (
                    7,
                    "permission denied".to_owned(),
                    vec![("x-svc".to_owned(), "v1".to_owned())],
                    vec![b"frame-1".to_vec(), b"frame-2".to_vec()],
                )
            }),
        );

        let req = GrpcStreamOpenRequest {
            authority: "multi.parru:443".to_owned(),
            path: "/svc/Stream".to_owned(),
            use_tls: true,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: Some(500),
        };
        let h = broker.open_stream(&req).expect("open");
        // Sending on a loopback stream is a no-op (send_stream is None) and returns Ok(()).
        broker.send_frame(h, b"", true).expect("empty end_stream");

        let r1 = broker.read_frames(h, 500).expect("read 1");
        assert!(!r1.ok);
        assert_eq!(r1.status_code, 7);
        assert_eq!(r1.status_message, "permission denied");
        assert!(r1.eof);
        assert_eq!(r1.frames_b64.len(), 2);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&r1.frames_b64[0])
                .unwrap(),
            b"frame-1"
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&r1.frames_b64[1])
                .unwrap(),
            b"frame-2"
        );

        // Subsequent read returns drained empty frames_b64 while preserving EOF and status.
        let r2 = broker.read_frames(h, 500).expect("read 2");
        assert!(r2.frames_b64.is_empty());
        assert!(r2.eof);
        assert_eq!(r2.status_code, 7);
        assert_eq!(broker.close_stream(h), 0);
    }

    #[test]
    fn host_grpc_broker_drops_safely_inside_tokio_runtime() {
        let outer = tokio::runtime::Runtime::new().expect("outer tokio runtime");
        outer.block_on(async {
            let redactor = Arc::new(Redactor::empty());
            let disabled =
                HostGrpcBroker::new(NetworkGrpcPolicy::disabled(), Arc::clone(&redactor))
                    .expect("disabled broker");
            assert!(
                disabled.tokio_rt.get().is_none(),
                "disabled gRPC broker must not eagerly allocate a Tokio runtime"
            );
            drop(disabled);

            let active = HostGrpcBroker::new(NetworkGrpcPolicy::disabled(), redactor)
                .expect("active broker");
            let _ = active
                .ensure_tokio_rt()
                .expect("lazy tokio runtime initialization");
            assert!(active.tokio_rt.get().is_some());
            // Dropping an initialized OwnedTokioRt from inside an async Tokio worker must
            // call shutdown_background() and never trigger Tokio's blocking-drop panic.
            drop(active);
        });
    }

    #[test]
    fn redaction_preserves_empty_messages_and_disambiguates_non_secret_suffixes() {
        let base = Arc::new(Redactor::try_from_secrets(["secret"]).unwrap());
        let scoped = Arc::new(Redactor::try_from_secrets(["alpha"]).unwrap());
        for messages in [
            &["prefix-se", "", "ct", "x", "ending-alp"][..],
            &["", "se", "c", "r", "y", "a", "l", "p", "h", "x", ""][..],
            &["no-match", "", "a", "", ""][..],
        ] {
            let mut filters = ChainedRedactionStream::new(&base, &scoped);
            let mut out = VecDeque::new();
            for item in messages {
                filters
                    .push_frame(item.as_bytes().to_vec(), &mut out)
                    .unwrap();
            }
            filters.finish_frames(&mut out);
            let actual: Vec<_> = out
                .iter()
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect();
            assert_eq!(actual, messages);
        }
    }

    #[test]
    fn grpc01_register_secret_auto_redacts_and_streams_across_frames() {
        let secret = "sk-grpc-split-secret-0123456789abcdef";
        // Pass an EMPTY base redactor to prove register_secret automatically updates broker redactor!
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("svc.a.parru:443")
            .unwrap();
        let mut broker = HostGrpcBroker::new(policy, Arc::new(Redactor::empty())).unwrap();
        broker.register_secret("SVC_A_TOK", secret);
        broker.register_loopback_handler(
            "svc.a.parru:443",
            Arc::new(|_path, meta, _frames| {
                let auth = meta
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let split = auth.len() / 2;
                let f1 = format!("head:{}", &auth[..split]).into_bytes();
                let f2 = format!("{}:tail", &auth[split..]).into_bytes();
                (
                    0,
                    format!("msg={auth}"),
                    vec![("x-echo".to_owned(), auth)],
                    vec![f1, f2],
                )
            }),
        );

        let h = broker
            .open_stream(&GrpcStreamOpenRequest {
                authority: "svc.a.parru:443".to_owned(),
                path: "/svc.Echo/Stream".to_owned(),
                use_tls: true,
                metadata: vec![],
                secret_headers: vec![("authorization".to_owned(), "SVC_A_TOK".to_owned())],
                timeout_ms: Some(1_000),
            })
            .expect("open");
        let resp = broker.read_frames(h, 1_000).expect("read");
        assert!(!resp.status_message.contains(secret));
        assert!(
            resp.initial_metadata
                .iter()
                .all(|(_, v)| !v.contains(secret))
        );
        let mut combined = Vec::new();
        for f in &resp.frames_b64 {
            combined
                .extend_from_slice(&base64::engine::general_purpose::STANDARD.decode(f).unwrap());
        }
        let combined_str = String::from_utf8_lossy(&combined);
        assert!(
            !combined_str.contains(secret),
            "GRPC-01: split secret leaked across frames: {combined_str:?}"
        );
        assert!(
            combined_str.contains("[REDACTED]"),
            "GRPC-01: expected [REDACTED] in combined frames: {combined_str:?}"
        );
        assert_eq!(broker.close_stream(h), 0);
    }

    #[test]
    fn sec02_grpc_broker_blocks_imds_private_and_unopted_localhost() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pol = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .with_allow_plaintext_h2c(true)
            .allow_host("169.254.169.254:80")
            .unwrap()
            .allow_host("10.0.0.1:80")
            .unwrap()
            .allow_host("[::ffff:169.254.169.254]:80")
            .unwrap()
            .allow_host(format!("localhost:{port}"))
            .unwrap();
        let mut broker = HostGrpcBroker::new(pol, Arc::new(Redactor::empty())).unwrap();
        for auth in [
            "169.254.169.254:80",
            "10.0.0.1:80",
            "[::ffff:169.254.169.254]:80",
            &format!("localhost:{port}"),
        ] {
            let err = broker
                .open_stream(&GrpcStreamOpenRequest {
                    authority: auth.to_owned(),
                    path: "/svc.Test/Ping".to_owned(),
                    use_tls: false,
                    metadata: vec![],
                    secret_headers: vec![],
                    timeout_ms: Some(500),
                })
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::PolicyDenied,
                "SEC-02 gRPC: {auth} must fail closed with PolicyDenied, got {err:?}"
            );
        }
    }

    #[test]
    fn grpc01_scoped_secrets_block_cross_host_and_wrong_header_theft() {
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("host-a.example:443")
            .unwrap()
            .allow_host("host-b.example:443")
            .unwrap();
        let mut broker = HostGrpcBroker::new(policy, Arc::new(Redactor::empty())).unwrap();

        // Empty hosts / empty headers / forbidden framing headers fail closed at registration.
        assert_eq!(
            broker
                .register_scoped_secret("BAD1", "val", Vec::<&str>::new(), ["authorization"])
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            broker
                .register_scoped_secret("BAD2", "val", ["host-a.example:443"], Vec::<&str>::new())
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            broker
                .register_scoped_secret("BAD3", "val", ["host-a.example:443"], ["Host "])
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            broker
                .register_scoped_secret("BAD4", "val", ["host-a.example:443"], ["content-type"])
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );

        let secret_a = "sk-host-a-only-secret-99887766";
        broker
            .register_scoped_secret("TOK_A", secret_a, ["host-a.example:443"], ["authorization"])
            .expect("register scoped secret");

        broker.register_loopback_handler(
            "host-a.example:443",
            Arc::new(|_path, meta, _frames| {
                let auth = meta
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                (
                    0,
                    "ok".to_owned(),
                    vec![],
                    vec![format!("got:{auth}").into_bytes()],
                )
            }),
        );
        broker.register_loopback_handler(
            "host-b.example:443",
            Arc::new(|_path, _meta, _frames| panic!("Host B must NEVER receive Host A's secret")),
        );

        // 1. Host B attempting to steal Host A's secret -> PolicyDenied!
        let steal_err = broker
            .open_stream(&GrpcStreamOpenRequest {
                authority: "host-b.example:443".to_owned(),
                path: "/svc.Steal/Run".to_owned(),
                use_tls: true,
                metadata: vec![],
                secret_headers: vec![("authorization".to_owned(), "TOK_A".to_owned())],
                timeout_ms: Some(500),
            })
            .unwrap_err();
        assert_eq!(steal_err.code, IpcErrorCode::PolicyDenied);

        // 2. Host A attempting to inject TOK_A into an unauthorized header -> PolicyDenied!
        let wrong_hdr_err = broker
            .open_stream(&GrpcStreamOpenRequest {
                authority: "host-a.example:443".to_owned(),
                path: "/svc.A/Run".to_owned(),
                use_tls: true,
                metadata: vec![],
                secret_headers: vec![("x-custom-leak".to_owned(), "TOK_A".to_owned())],
                timeout_ms: Some(500),
            })
            .unwrap_err();
        assert_eq!(wrong_hdr_err.code, IpcErrorCode::PolicyDenied);

        // 3. Host A with authorized header succeeds and auto-redacts echoed secret!
        let h = broker
            .open_stream(&GrpcStreamOpenRequest {
                authority: "host-a.example:443".to_owned(),
                path: "/svc.A/Run".to_owned(),
                use_tls: true,
                metadata: vec![],
                secret_headers: vec![("Authorization".to_owned(), "TOK_A".to_owned())],
                timeout_ms: Some(500),
            })
            .expect("host A authorized");
        let r = broker.read_frames(h, 500).expect("read");
        let payload = base64::engine::general_purpose::STANDARD
            .decode(&r.frames_b64[0])
            .unwrap();
        let text = String::from_utf8(payload).unwrap();
        assert!(!text.contains(secret_a));
        assert!(text.contains("[REDACTED]"));
        assert_eq!(broker.close_stream(h), 0);

        // 4. Legacy register_secret snapshots current policy.allowed_hosts; a host added
        //    later via set_policy CANNOT steal the previously registered secret.
        let p_one = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("host-a.example:443")
            .unwrap();
        broker.set_policy(p_one).unwrap();
        broker.register_secret("LEGACY_A", "sk-legacy-a-secret-55443322");
        let p_two = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .allow_host("host-a.example:443")
            .unwrap()
            .allow_host("host-b.example:443")
            .unwrap();
        broker.set_policy(p_two).unwrap();
        assert_eq!(
            broker
                .open_stream(&GrpcStreamOpenRequest {
                    authority: "host-b.example:443".to_owned(),
                    path: "/svc.Steal/Legacy".to_owned(),
                    use_tls: true,
                    metadata: vec![],
                    secret_headers: vec![("authorization".to_owned(), "LEGACY_A".to_owned())],
                    timeout_ms: Some(500),
                })
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );
    }

    #[test]
    fn stalled_h2_send_is_bounded_cancellable_and_releases_credit_for_reuse() {
        let authority = "peer.parru:80";
        let policy = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .with_allow_plaintext_h2c(true)
            .allow_host(authority)
            .unwrap();
        let mut host = HostGrpcBroker::new(policy, Arc::new(Redactor::empty())).unwrap();
        let rt = host.ensure_tokio_rt().unwrap();
        let (seen, progress) = std::sync::mpsc::channel();
        let (client, peer) = rt.block_on(async {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let peer = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let (incoming, mut requests) = tokio::sync::mpsc::channel(3);
                let driver = tokio::spawn(async move {
                    while let Some(Ok(request)) = conn.accept().await {
                        incoming.send(request).await.unwrap();
                    }
                });
                for _ in 0..2 {
                    let (request, _respond) = requests.recv().await.unwrap();
                    let mut body = request.into_body();
                    // Drive h2 but withhold WINDOW_UPDATE until the sender resets.
                    let mut received = 0;
                    while let Some(Ok(bytes)) = body.data().await {
                        if received == 0 {
                            seen.send(()).unwrap();
                        }
                        received += bytes.len();
                        assert!(received <= 65_535);
                    }
                }
                let (request, mut respond) = requests.recv().await.unwrap();
                let mut body = request.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    data.extend_from_slice(&chunk);
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
                assert_eq!(data, encode_grpc_frame(&vec![7; 256 * 1024]).unwrap());
                let response = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "0")
                    .body(())
                    .unwrap();
                respond.send_response(response, true).unwrap();
                driver.await.unwrap();
            });
            let (client, conn) = client::handshake(client_io).await.unwrap();
            tokio::spawn(conn);
            (client, peer)
        });
        host.h2_clients
            .insert(format!("http://{authority}"), client);
        let budget = host.outbound_budget.clone();
        let broker = Arc::new(Mutex::new(host));
        let mut req = GrpcStreamOpenRequest {
            authority: authority.into(),
            path: "/svc/Upload".into(),
            use_tls: false,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: Some(750),
        };
        let payload = vec![7; 256 * 1024];
        for cancel in [false, true] {
            let mut guard = broker.lock().unwrap();
            let handle = guard.open_stream(&req).unwrap();
            let oversized = vec![0; MAX_GRPC_OUTBOUND_PENDING_PER_STREAM_BYTES];
            assert_eq!(
                guard
                    .send_frame(handle, &oversized, false)
                    .unwrap_err()
                    .code,
                IpcErrorCode::QuotaExceeded
            );
            let held = budget
                .try_acquire_many(MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES as u32)
                .unwrap();
            assert_eq!(
                guard.send_frame(handle, &payload, false).unwrap_err().code,
                IpcErrorCode::QuotaExceeded
            );
            drop(held);
            let send = guard
                .prepare_guest_frame(handle, &payload, 1)
                .unwrap()
                .unwrap();
            drop(guard);
            let shared = broker.clone();
            let writer = std::thread::spawn(move || send.send_with_mutex(&shared));
            progress.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(!writer.is_finished());
            let mut guard = broker
                .try_lock()
                .expect("credit waits cannot lock the broker");
            assert_eq!(
                budget.available_permits(),
                MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES - payload.len() - 5
            );
            assert_eq!(
                guard.send_frame(handle, b"x", false).unwrap_err().code,
                IpcErrorCode::Conflict
            );
            if cancel {
                assert_eq!(guard.close_stream(handle), 0);
            }
            drop(guard);
            let err = writer.join().unwrap().unwrap_err();
            let mut guard = broker.lock().unwrap();
            if cancel {
                assert_eq!(err.code, IpcErrorCode::InvalidInput);
            } else {
                assert_eq!(err.code, IpcErrorCode::BudgetExceeded);
                assert_eq!(guard.close_stream(handle), 0);
            }
            assert_eq!(
                budget.available_permits(),
                MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES
            );
            assert_eq!(guard.active_stream_count(), 0);
            req.timeout_ms = Some(3000);
        }
        let mut host = Arc::into_inner(broker).unwrap().into_inner().unwrap();
        let handle = host.open_stream(&req).unwrap();
        host.send_frame(handle, &payload, true).unwrap();
        assert!(host.read_frames(handle, 2000).unwrap().ok);
        assert_eq!(host.close_stream(handle), 0);
        assert_eq!(
            budget.available_permits(),
            MAX_GRPC_OUTBOUND_PENDING_SESSION_BYTES
        );
        drop(host);
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), peer)
                .await
                .unwrap()
                .unwrap()
        });
    }

    #[test]
    fn grpc01_and_sec02_real_h2_loopback_opt_in_and_stateful_streaming_redaction() {
        use http::{Response, StatusCode};
        use tokio::net::TcpListener;

        let secret = "sk-live-h2-split-frame-secret-abcdef987654";
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .build()
            .expect("tokio rt");

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let (port, server_task) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().unwrap().port();
            let handle = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.expect("accept");
                let mut conn = h2::server::handshake(sock).await.expect("h2");
                if let Some(Ok((req, mut respond))) = conn.accept().await {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .expect("injected auth")
                        .to_str()
                        .unwrap()
                        .to_owned();
                    let mut body = req.into_body();
                    // DATA can arrive after HEADERS. Poll the connection while
                    // draining the body even when the client sends one frame.
                    while let Some(chunk) = tokio::select! {
                        chunk = body.data() => chunk,
                        _ = conn.accept() => panic!("unexpected connection end or second request"),
                    } {
                        let c = chunk.unwrap();
                        body.flow_control().release_capacity(c.len()).unwrap();
                    }
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    let split = auth.len() / 2;
                    let f1 =
                        encode_grpc_frame(format!("part1:{}", &auth[..split]).as_bytes()).unwrap();
                    let f2 =
                        encode_grpc_frame(format!("{}:part2", &auth[split..]).as_bytes()).unwrap();
                    send.send_data(Bytes::from(f1), false).unwrap();
                    send.send_data(Bytes::from(f2), false).unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        HeaderName::from_static("grpc-status"),
                        HeaderValue::from_static("0"),
                    );
                    trailers.insert(
                        HeaderName::from_static("grpc-message"),
                        HeaderValue::from_str(&format!("trailer:{auth}")).unwrap(),
                    );
                    send.send_trailers(trailers).unwrap();
                }
                tokio::select! {
                    _ = async { while let Some(_next) = conn.accept().await {} } => {}
                    _ = done_rx => {}
                }
            });
            (port, handle)
        });

        let authority = format!("localhost:{port}");
        let pol = NetworkGrpcPolicy::host_broker()
            .with_native_roots(false)
            .with_allow_plaintext_h2c(true)
            .with_allow_loopback(true)
            .allow_host(&authority)
            .unwrap();
        // Verify DNS-rebinding IMDS is STILL blocked even with allow_loopback(true)!
        let imds_addr: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert_eq!(
            pol.validate_resolved_addrs("api.example.com", &[imds_addr])
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );

        // Pass EMPTY base redactor so redaction comes strictly from register_scoped_secret!
        let mut broker = HostGrpcBroker::new(pol, Arc::new(Redactor::empty())).unwrap();
        broker
            .register_scoped_secret("H2_SPLIT_TOK", secret, [&authority], ["authorization"])
            .expect("register scoped");

        let h = broker
            .open_stream(&GrpcStreamOpenRequest {
                authority,
                path: "/svc.Stream/Split".to_owned(),
                use_tls: false,
                metadata: vec![],
                secret_headers: vec![("authorization".to_owned(), "H2_SPLIT_TOK".to_owned())],
                timeout_ms: Some(3_000),
            })
            .expect("open h2c with allow_loopback(true)");
        broker.send_frame(h, b"go", true).expect("send");
        let mut resp = broker.read_frames(h, 3_000).expect("read");
        let mut frames = Vec::new();
        loop {
            frames.append(&mut resp.frames_b64);
            if resp.eof {
                break;
            }
            assert!(!resp.ok);
            resp = broker.read_frames(h, 3_000).expect("read through trailers");
        }
        assert_eq!(broker.close_stream(h), 0);
        let _ = done_tx.send(());
        rt.block_on(server_task).unwrap();

        assert!(resp.ok && resp.eof);
        assert!(!resp.status_message.contains(secret));
        let mut combined = Vec::new();
        assert_eq!(
            frames.len(),
            2,
            "redaction must preserve the two message boundaries"
        );
        for f in &frames {
            combined
                .extend_from_slice(&base64::engine::general_purpose::STANDARD.decode(f).unwrap());
        }
        let text = String::from_utf8(combined).unwrap();
        assert!(
            !text.contains(secret),
            "GRPC-01: live H2 split secret leaked across frames: {text:?}"
        );
        assert!(text.contains("[REDACTED]"));
        assert!(text.contains("part1:") && text.contains(":part2"));
    }
}
