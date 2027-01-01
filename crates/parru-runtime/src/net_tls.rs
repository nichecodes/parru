//! Toggleable host-mediated `rustls` TLS transport (`parru:net@0.3.0`) for
//! Parru (`#![forbid(unsafe_code)]`).
//!
//! Enforces explicit session policy selection across:
//! - [`TlsStackMode::Disabled`] (default fail-closed: zero outbound connections)
//! - [`TlsStackMode::HostRustls`] (host-mediated TLS 1.3/1.2 via `rustls` + `ring`)
//! - [`TlsStackMode::GuestOpenSsl`] (toggleable freestanding C OpenSSL 4.x Wasm64 bundle)
//! - [`TlsStackMode::DualStack`] (both host `rustls` and guest OpenSSL 4.x permitted)
//!
//! Every outbound request through [`RustlsEgressTransport`] is synchronous over
//! `std::net::TcpStream` + `rustls::StreamOwned` so it works safely from both
//! sync host code and inside existing Tokio runtimes without nested `block_on`.
//! Redirects are rejected fail-closed (`max_redirects = 0` by default) to prevent
//! cross-host SSRF, and response bytes are strictly bounded before scrubbing by
//! `secretspec 0.22` `RedactionStream` in `RuntimeHostBackend`.

#[cfg(test)]
use crate::test_transport::Stream as TcpStream;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(not(test))]
use std::net::TcpStream;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use parru_l4os::{EgressHeader, EgressHttpMethod, IpcError, IpcErrorCode};
use parru_os::{ErrorCode as OsErrorCode, NetworkGrants, NetworkOperation};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use crate::host::{EgressTransport, PreparedEgressRequest, RawEgressResponse};

/// Maximum single HTTP status/header/chunk-size line length (64 KiB).
pub const MAX_HTTP_LINE_BYTES: usize = 64 * 1024;
/// Maximum combined HTTP response header block bytes across status + headers (256 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 256 * 1024;
/// Maximum number of HTTP response header lines per response block.
pub const MAX_HTTP_HEADER_COUNT: usize = 512;
/// Maximum consecutive HTTP `1xx` interim responses skipped before failing closed.
pub const MAX_HTTP_INTERIM_RESPONSES: usize = 8;
/// Maximum HTTP header name length per RFC 9110.
pub const MAX_HTTP_HEADER_NAME_LEN: usize = 256;
/// Maximum number of HTTP request headers accepted per outbound request.
pub const MAX_HTTP_REQUEST_HEADERS: usize = 256;
/// Maximum combined HTTP request header bytes accepted per outbound request (128 KiB).
pub const MAX_HTTP_REQUEST_HEADER_BYTES: usize = 128 * 1024;
/// Maximum decoded HTTP request body size accepted by host HTTP/TLS brokers (16 MiB).
pub const MAX_HTTP_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Toggleable TLS stack selector matching `parru:net/tls-policy@0.3.0`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TlsStackMode {
    /// Fail-closed default: neither host `rustls` nor guest OpenSSL is enabled.
    #[default]
    Disabled,
    /// Host-mediated `rustls` TLS 1.3/1.2 (`parru:net@0.3.0` + `secretspec >= 0.22.0`).
    HostRustls,
    /// Guest freestanding C OpenSSL 4.x Wasm64 bundle (Phase E).
    GuestOpenSsl,
    /// Both host `rustls` and guest OpenSSL 4.x explicitly permitted.
    DualStack,
}

impl TlsStackMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::HostRustls => "host_rustls",
            Self::GuestOpenSsl => "guest_openssl",
            Self::DualStack => "dual_stack",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, IpcError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "host_rustls" | "host-rustls" => Ok(Self::HostRustls),
            "guest_openssl" | "guest-openssl" => Ok(Self::GuestOpenSsl),
            "dual_stack" | "dual-stack" => Ok(Self::DualStack),
            other => Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "unknown TLS stack mode {other:?}; expected disabled, host_rustls, guest_openssl, or dual_stack"
                ),
            )),
        }
    }

    pub const fn allows_host_rustls(self) -> bool {
        matches!(self, Self::HostRustls | Self::DualStack)
    }

    pub const fn allows_guest_openssl(self) -> bool {
        matches!(self, Self::GuestOpenSsl | Self::DualStack)
    }
}

/// Host-enforced TLS and egress policy snapshot for a Parru session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkTlsPolicy {
    pub tls_mode: TlsStackMode,
    pub allowed_hosts: BTreeSet<String>,
    pub allow_http_plaintext: bool,
    /// Explicit opt-in permitting post-DNS resolution to native loopback
    /// (`127.0.0.0/8` / `::1`) for local testing (e.g., `localhost:<port>`).
    /// Fail-closed (`false`) by default; never unlocks IMDS or RFC 1918 ranges.
    pub allow_loopback: bool,
    /// Explicit opt-in permitting RFC 1918 / CGNAT / link-local / ULA / IMDS
    /// resolved IP addresses (aligned with ACL2 `allow-private-ip`). Fail-closed
    /// (`false`) by default.
    pub allow_private_ips: bool,
    pub use_native_roots: bool,
    pub custom_root_certs_der: Vec<Vec<u8>>,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_redirects: u8,
}

impl Default for NetworkTlsPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl NetworkTlsPolicy {
    pub fn disabled() -> Self {
        Self {
            tls_mode: TlsStackMode::Disabled,
            allowed_hosts: BTreeSet::new(),
            allow_http_plaintext: false,
            allow_loopback: false,
            allow_private_ips: false,
            use_native_roots: true,
            custom_root_certs_der: Vec::new(),
            connect_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
            max_redirects: 0,
        }
    }

    pub fn host_rustls() -> Self {
        Self {
            tls_mode: TlsStackMode::HostRustls,
            ..Self::disabled()
        }
    }

    pub fn guest_openssl() -> Self {
        Self {
            tls_mode: TlsStackMode::GuestOpenSsl,
            ..Self::disabled()
        }
    }

    pub fn dual_stack() -> Self {
        Self {
            tls_mode: TlsStackMode::DualStack,
            ..Self::disabled()
        }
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
                format!("invalid TLS allowlist host {trimmed:?}"),
            ));
        }
        self.allowed_hosts.insert(trimmed.to_ascii_lowercase());
        Ok(self)
    }

    pub fn with_allow_http_plaintext(mut self, allow: bool) -> Self {
        self.allow_http_plaintext = allow;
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

    pub const fn allows_host_rustls(&self) -> bool {
        self.tls_mode.allows_host_rustls()
    }

    pub const fn allows_guest_openssl(&self) -> bool {
        self.tls_mode.allows_guest_openssl()
    }

    pub fn is_guest_openssl_bundle(bundle_name: &str) -> bool {
        let lower = bundle_name.trim().to_ascii_lowercase();
        lower.starts_with("openssl") || matches!(lower.as_str(), "ssl" | "_ssl" | "_hashlib")
    }

    pub fn ensure_bundle_allowed(&self, bundle_name: &str) -> Result<(), IpcError> {
        if Self::is_guest_openssl_bundle(bundle_name) && !self.allows_guest_openssl() {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "guest OpenSSL bundle {bundle_name:?} denied by TLS policy (mode={}; requires guest_openssl or dual_stack)",
                    self.tls_mode.as_str()
                ),
            ));
        }
        Ok(())
    }

    pub fn permits_host(&self, normalized_authority: &str) -> bool {
        self.allowed_hosts
            .contains(&normalized_authority.to_ascii_lowercase())
    }

    /// Validate a list of post-DNS resolved `SocketAddr`s against this policy's
    /// SSRF/private/loopback rules and return a pinned [`NetworkGrants`] plus
    /// the ordered validated `SocketAddr` list.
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
}

/// Host-side synchronous `rustls` HTTPS/HTTP [`EgressTransport`].
pub struct RustlsEgressTransport {
    policy: NetworkTlsPolicy,
    client_config: Option<Arc<ClientConfig>>,
}

impl RustlsEgressTransport {
    /// Construct a new [`RustlsEgressTransport`] under `policy`, validating custom
    /// root certificates up front when host `rustls` is enabled.
    pub fn new(policy: NetworkTlsPolicy) -> Result<Self, IpcError> {
        let client_config = if policy.allows_host_rustls() {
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
                            format!("invalid custom root certificate DER: {err}"),
                        )
                    })?;
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| {
                    IpcError::new(
                        IpcErrorCode::Internal,
                        format!("rustls protocol configuration failed: {err}"),
                    )
                })?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Some(Arc::new(config))
        } else {
            None
        };
        Ok(Self {
            policy,
            client_config,
        })
    }

    pub fn policy(&self) -> &NetworkTlsPolicy {
        &self.policy
    }
}

/// Return `Some(ip)` ONLY when `host` itself parses strictly as a native IPv4
/// (`127.0.0.0/8`) or native IPv6 (`::1`) loopback literal — never for DNS
/// hostnames (e.g. `localhost`), octal/decimal aliases, or IPv4-mapped `::ffff:127.x`.
pub(crate) fn explicit_native_loopback_literal(host: &str) -> Option<IpAddr> {
    let ip = host.parse::<IpAddr>().ok()?;
    if NetworkGrants::is_native_loopback_ip(ip) {
        Some(ip)
    } else {
        None
    }
}

pub(crate) fn validate_resolved_addrs_with_flags(
    authority_label: &str,
    addrs: &[SocketAddr],
    allow_loopback: bool,
    allow_private_ips: bool,
    explicit_loopback: Option<IpAddr>,
) -> Result<(NetworkGrants, Vec<SocketAddr>), IpcError> {
    NetworkGrants::for_resolved_egress(addrs, allow_loopback, allow_private_ips, explicit_loopback)
        .map_err(|err| {
            let code = match err.code() {
                OsErrorCode::AccessDenied => IpcErrorCode::PolicyDenied,
                OsErrorCode::InvalidInput => IpcErrorCode::InvalidInput,
                _ => IpcErrorCode::Internal,
            };
            IpcError::new(
                code,
                format!("SSRF/egress policy denied {authority_label:?}: {err}"),
            )
        })
}

/// Resolve DNS ONCE, enforce `parru_os::NetworkGrants` IPv4+IPv6 SSRF/private/loopback
/// policy, pin the validated `SocketAddr`s in `NetworkGrants`, and connect strictly to
/// a pinned `SocketAddr` without ever re-resolving DNS.
pub(crate) fn resolve_and_connect_pinned(
    host: &str,
    port: u16,
    authority: &str,
    timeout: Duration,
    allow_loopback: bool,
    allow_private_ips: bool,
    explicit_loopback: Option<IpAddr>,
) -> Result<TcpStream, IpcError> {
    let resolved: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("DNS resolution failed for {authority:?}: {err}"),
            )
        })?
        .collect();
    if resolved.is_empty() {
        return Err(IpcError::new(
            IpcErrorCode::Internal,
            format!("no socket addresses resolved for {authority:?}"),
        ));
    }
    let (grants, pinned) = validate_resolved_addrs_with_flags(
        authority,
        &resolved,
        allow_loopback,
        allow_private_ips,
        explicit_loopback,
    )?;

    let mut last_err = None;
    for addr in pinned {
        if !grants.permits(addr, NetworkOperation::TcpConnect) {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("NetworkGrants denied TcpConnect to pinned endpoint {addr}"),
            ));
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => return Ok(sock),
            Err(err) => last_err = Some(err),
        }
    }
    Err(IpcError::new(
        IpcErrorCode::Internal,
        format!(
            "TCP connect to {authority:?} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".to_owned())
        ),
    ))
}

/// RFC 9110 Section 5.6.2 `tchar` token byte check.
pub(crate) const fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Strictly validate an HTTP header field name as a non-empty RFC 9110 `token`
/// (`1*tchar`), rejecting whitespace (`"Host "`, `"Transfer-Encoding "`), CTLs,
/// colons, and non-ASCII bytes.
pub(crate) fn validate_http_header_name(name: &str) -> Result<(), IpcError> {
    if name.is_empty()
        || name.len() > MAX_HTTP_HEADER_NAME_LEN
        || !name.bytes().all(is_rfc9110_tchar)
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("invalid RFC 9110 HTTP header name {name:?}"),
        ));
    }
    Ok(())
}

/// Reject forbidden CTL bytes in HTTP header values (allows HTAB `0x09`, rejects
/// `0x00..=0x08`, `0x0A..=0x1F` including `\r`/`\n`, and `0x7F`).
pub(crate) fn contains_invalid_header_value_byte(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly validate and normalize an HTTP request path (without query or fragment).
///
/// Rejects:
/// - Missing leading `'/'`, CTLs, whitespace, or backslashes (`\`).
/// - Duplicate slashes (`//`).
/// - Percent-encoded dot/slash/backslash/NUL (`%2e`/`%2E`, `%2f`/`%2F`, `%5c`/`%5C`, `%00`).
/// - Dot segments (`.` and `..`, including `;param`-suffixed `.;` / `..;`).
pub(crate) fn validate_and_normalize_http_path(path: &str) -> Result<String, IpcError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP path is empty, lacks leading '/', or contains control/whitespace/backslash bytes",
        ));
    }
    if path.contains("//") {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP path contains forbidden '//' empty segment",
        ));
    }
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if matches!(decoded, b'.' | b'/' | b'\\' | 0) {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "HTTP path contains forbidden percent-encoded traversal character",
                    ));
                }
            }
            i += 3;
            continue;
        }
        i += 1;
    }

    if path == "/" {
        return Ok("/".to_owned());
    }
    let trailing_slash = path.ends_with('/');
    let inner = &path[1..];
    let raw_segments: Vec<&str> = inner.split('/').collect();
    let seg_count = raw_segments.len();
    let mut normalized: Vec<&str> = Vec::with_capacity(seg_count);
    for (idx, seg) in raw_segments.into_iter().enumerate() {
        if seg.is_empty() {
            if trailing_slash && idx + 1 == seg_count {
                continue;
            }
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP path contains forbidden empty segment",
            ));
        }
        let seg_stem = seg.split(';').next().unwrap_or(seg);
        if seg == "." || seg == ".." || seg_stem == "." || seg_stem == ".." {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP path contains forbidden dot-segment ('.' or '..')",
            ));
        }
        normalized.push(seg);
    }

    let mut out = String::with_capacity(path.len());
    for seg in &normalized {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash || out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Read a single LF-terminated line from `reader` without ever allocating or
/// buffering more than `max_bytes` bytes (preventing unbounded `BufRead::read_line`
/// host memory DoS).
pub(crate) fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, IpcError> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP line read failed: {err}"),
                ));
            }
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(IpcError::new(IpcErrorCode::Internal, "truncated HTTP line"));
        }
        if let Some(nl_pos) = memchr::memchr(b'\n', available) {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!("HTTP line exceeded maximum length ({max_bytes} bytes)"),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("HTTP line exceeded maximum length ({max_bytes} bytes)"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
    String::from_utf8(buf).map(Some).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("HTTP line is not valid UTF-8: {err}"),
        )
    })
}

fn parse_url_parts(url: &str) -> Result<(bool, String, String, u16, String), IpcError> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "URL contains control, whitespace, or backslash characters",
        ));
    }
    let (is_tls, rest, default_port) = if let Some(s) = url.strip_prefix("https://") {
        (true, s, 443u16)
    } else if let Some(s) = url.strip_prefix("http://") {
        (false, s, 80u16)
    } else {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "URL must use https:// or http:// scheme",
        ));
    };
    let rest_no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority_clean, path_and_query) = match rest_no_frag.find(['/', '?']) {
        Some(idx) if rest_no_frag.as_bytes()[idx] == b'/' => {
            (&rest_no_frag[..idx], rest_no_frag[idx..].to_owned())
        }
        Some(idx) => (&rest_no_frag[..idx], format!("/{}", &rest_no_frag[idx..])),
        None => (rest_no_frag, "/".to_owned()),
    };
    if authority_clean.is_empty() || authority_clean.contains('@') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "invalid or userinfo-bearing URL authority",
        ));
    }
    let normalized_authority = authority_clean.to_ascii_lowercase();
    let (host, port) = if let Some(b_rest) = normalized_authority.strip_prefix('[') {
        let Some(end) = b_rest.find(']') else {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "unterminated IPv6 literal in URL",
            ));
        };
        let ipv6 = b_rest[..end].to_owned();
        let after = &b_rest[end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                IpcError::new(IpcErrorCode::InvalidInput, "invalid numeric port in URL")
            })?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "malformed IPv6 authority in URL",
            ));
        };
        (ipv6, port)
    } else {
        match normalized_authority.rsplit_once(':') {
            Some((h, p_str)) => {
                let port = p_str.parse::<u16>().map_err(|_| {
                    IpcError::new(IpcErrorCode::InvalidInput, "invalid numeric port in URL")
                })?;
                (h.to_owned(), port)
            }
            None => (normalized_authority.clone(), default_port),
        }
    };
    let (raw_path, query_opt) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query.as_str(), None),
    };
    let norm_path = validate_and_normalize_http_path(raw_path)?;
    let request_target = match query_opt {
        Some(q) => format!("{norm_path}?{q}"),
        None => norm_path,
    };
    Ok((is_tls, normalized_authority, host, port, request_target))
}

fn http_method_str(method: EgressHttpMethod) -> &'static str {
    match method {
        EgressHttpMethod::Get => "GET",
        EgressHttpMethod::Head => "HEAD",
        EgressHttpMethod::Post => "POST",
        EgressHttpMethod::Put => "PUT",
        EgressHttpMethod::Patch => "PATCH",
        EgressHttpMethod::Delete => "DELETE",
        EgressHttpMethod::Options => "OPTIONS",
    }
}

fn write_http_request<W: Write>(
    writer: &mut W,
    request: &PreparedEgressRequest,
    authority: &str,
    request_target: &str,
) -> Result<(), IpcError> {
    if contains_invalid_header_value_byte(authority.as_bytes())
        || contains_invalid_header_value_byte(request_target.as_bytes())
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP request line or Host header contains control bytes",
        ));
    }
    validate_http_header_name(request.injected_header.name())?;
    if contains_invalid_header_value_byte(request.injected_header.value_bytes()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "injected header contains control bytes",
        ));
    }
    if request.extra_headers.len() > MAX_HTTP_REQUEST_HEADERS {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("HTTP request header count exceeded max ({MAX_HTTP_REQUEST_HEADERS})"),
        ));
    }
    if let Some(body) = &request.body
        && body.len() > MAX_HTTP_REQUEST_BODY_BYTES
    {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("HTTP request body exceeded max ({MAX_HTTP_REQUEST_BODY_BYTES} bytes)"),
        ));
    }

    let mut head = Zeroizing::new(Vec::with_capacity(256));
    let _ = write!(
        &mut *head,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        http_method_str(request.method),
        request_target,
        authority
    );
    head.extend_from_slice(request.injected_header.name().as_bytes());
    head.extend_from_slice(b": ");
    head.extend_from_slice(request.injected_header.value_bytes());
    head.extend_from_slice(b"\r\n");

    let mut total_hdr_bytes = head.len();
    for h in &request.extra_headers {
        validate_http_header_name(&h.name)?;
        if contains_invalid_header_value_byte(&h.value) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "extra HTTP header contains control bytes",
            ));
        }
        total_hdr_bytes = total_hdr_bytes
            .saturating_add(h.name.len())
            .saturating_add(h.value.len())
            .saturating_add(4);
        if total_hdr_bytes > MAX_HTTP_REQUEST_HEADER_BYTES {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "HTTP request headers exceeded maximum size ({MAX_HTTP_REQUEST_HEADER_BYTES} bytes)"
                ),
            ));
        }
        head.extend_from_slice(h.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(&h.value);
        head.extend_from_slice(b"\r\n");
    }
    if let Some(body) = &request.body {
        let _ = write!(&mut *head, "Content-Length: {}\r\n", body.len());
    }
    head.extend_from_slice(b"\r\n");

    writer.write_all(&head).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("HTTP request write failed: {err}"),
        )
    })?;
    drop(head);
    if let Some(body) = &request.body
        && !body.is_empty()
    {
        writer.write_all(body).map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("HTTP request body write failed: {err}"),
            )
        })?;
    }
    writer.flush().map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("HTTP request flush failed: {err}"),
        )
    })?;
    Ok(())
}

fn read_http_response<R: Read>(
    stream: R,
    method: EgressHttpMethod,
    max_response_bytes: u64,
    max_redirects: u8,
) -> Result<RawEgressResponse, IpcError> {
    let mut reader = BufReader::new(stream);
    // Use the same bounded decoder as the streaming broker. In particular, a
    // short read cannot be used as a successful end of a framed response.
    let (status, _, headers, mut framing) = crate::net_http::read_response_head(&mut reader)?;
    let headers = headers
        .into_iter()
        .map(|(name, value)| EgressHeader {
            name,
            value: value.into_bytes(),
        })
        .collect();

    if max_redirects == 0 && matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            format!("HTTP redirect status {status} denied by policy (max_redirects=0)"),
        ));
    }

    let mut body = Vec::new();
    if method != EgressHttpMethod::Head && !matches!(status, 101 | 204 | 304) {
        // Preserve the overflow sentinel used by RuntimeHostBackend for quota errors.
        let limit = usize::try_from(max_response_bytes)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut buf = Zeroizing::new([0; 8192]);
        while body.len() < limit {
            let want = buf.len().min(limit - body.len());
            let (n, eof) =
                crate::net_http::read_one_chunk(&mut reader, &mut framing, &mut buf[..want])?;
            body.extend_from_slice(&buf[..n]);
            if eof {
                break;
            }
        }
    }

    Ok(RawEgressResponse {
        status,
        headers,
        body,
    })
}

impl EgressTransport for RustlsEgressTransport {
    fn execute(&self, request: &PreparedEgressRequest) -> Result<RawEgressResponse, IpcError> {
        if !self.policy.allows_host_rustls() {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "host rustls TLS transport disabled by policy (mode={})",
                    self.policy.tls_mode.as_str()
                ),
            ));
        }
        let (is_tls, normalized_authority, host, port, request_target) =
            parse_url_parts(&request.url)?;
        if !is_tls && !self.policy.allow_http_plaintext {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "plaintext http:// egress denied by host TLS policy",
            ));
        }
        if !self.policy.permits_host(&normalized_authority) {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("egress authority {normalized_authority:?} is not in host TLS allowlist"),
            ));
        }

        let connect_timeout = Duration::from_millis(self.policy.connect_timeout_ms);
        let io_timeout = Duration::from_millis(
            request
                .timeout_ms
                .unwrap_or(self.policy.request_timeout_ms)
                .min(self.policy.request_timeout_ms)
                .max(1),
        );
        let explicit_loopback = explicit_native_loopback_literal(&host);
        let tcp = resolve_and_connect_pinned(
            &host,
            port,
            &normalized_authority,
            connect_timeout,
            self.policy.allow_loopback,
            self.policy.allow_private_ips,
            explicit_loopback,
        )?;
        let _ = tcp.set_read_timeout(Some(io_timeout));
        let _ = tcp.set_write_timeout(Some(io_timeout));

        if !is_tls {
            let mut plain = tcp;
            write_http_request(&mut plain, request, &normalized_authority, &request_target)?;
            return read_http_response(
                plain,
                request.method,
                request.max_response_bytes,
                self.policy.max_redirects,
            );
        }

        let Some(client_config) = &self.client_config else {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "rustls ClientConfig unavailable",
            ));
        };
        let server_name = ServerName::try_from(host.clone()).map_err(|err| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid TLS SNI server name {host:?}: {err}"),
            )
        })?;
        let conn =
            ClientConnection::new(Arc::clone(client_config), server_name).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("rustls ClientConnection init failed: {err}"),
                )
            })?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        write_http_request(
            &mut tls_stream,
            request,
            &normalized_authority,
            &request_target,
        )?;
        read_http_response(
            tls_stream,
            request.method,
            request.max_response_bytes,
            self.policy.max_redirects,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_transport::Listener as TcpListener;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ServerConfig, ServerConnection};

    use crate::host::HostAuthHeader;
    use crate::secrets::{RedactionStream, Redactor, SecretValue};

    fn sample_request(method: EgressHttpMethod, url: &str) -> PreparedEgressRequest {
        PreparedEgressRequest {
            method,
            url: url.to_owned(),
            authority: String::new(),
            injected_header: HostAuthHeader::Basic {
                name: "Authorization".to_owned(),
                value: SecretValue::from_utf8("Bearer test-token"),
            },
            extra_headers: Vec::new(),
            body: None,
            timeout_ms: Some(2_000),
            max_response_bytes: 4096,
        }
    }

    #[test]
    fn tls_stack_mode_all_four_modes_and_parse() {
        assert_eq!(TlsStackMode::default(), TlsStackMode::Disabled);
        let cases = [
            ("disabled", TlsStackMode::Disabled, "disabled", false, false),
            (
                "  DISABLED ",
                TlsStackMode::Disabled,
                "disabled",
                false,
                false,
            ),
            (
                "host_rustls",
                TlsStackMode::HostRustls,
                "host_rustls",
                true,
                false,
            ),
            (
                "host-rustls",
                TlsStackMode::HostRustls,
                "host_rustls",
                true,
                false,
            ),
            (
                "guest_openssl",
                TlsStackMode::GuestOpenSsl,
                "guest_openssl",
                false,
                true,
            ),
            (
                "Guest-OpenSSL",
                TlsStackMode::GuestOpenSsl,
                "guest_openssl",
                false,
                true,
            ),
            (
                "dual_stack",
                TlsStackMode::DualStack,
                "dual_stack",
                true,
                true,
            ),
            (
                "dual-stack",
                TlsStackMode::DualStack,
                "dual_stack",
                true,
                true,
            ),
        ];
        for (raw, mode, canonical, host_ok, guest_ok) in cases {
            let parsed = TlsStackMode::parse(raw).expect("valid tls mode");
            assert_eq!(parsed, mode);
            assert_eq!(parsed.as_str(), canonical);
            assert_eq!(parsed.allows_host_rustls(), host_ok);
            assert_eq!(parsed.allows_guest_openssl(), guest_ok);
        }
        assert_eq!(
            TlsStackMode::parse("openssl_only").unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }

    #[test]
    fn network_tls_policy_defaults_and_builders() {
        let def = NetworkTlsPolicy::default();
        assert_eq!(def, NetworkTlsPolicy::disabled());
        assert_eq!(def.tls_mode, TlsStackMode::Disabled);
        assert!(def.allowed_hosts.is_empty());
        assert!(!def.allow_http_plaintext);
        assert!(def.use_native_roots);
        assert!(def.custom_root_certs_der.is_empty());
        assert_eq!(def.connect_timeout_ms, 10_000);
        assert_eq!(def.request_timeout_ms, 30_000);
        assert_eq!(def.max_redirects, 0);

        let custom = NetworkTlsPolicy::dual_stack()
            .with_allow_http_plaintext(true)
            .with_native_roots(false)
            .with_custom_root_der(vec![1, 2, 3])
            .with_timeouts(0, 0);
        assert!(custom.allows_host_rustls());
        assert!(custom.allows_guest_openssl());
        assert!(custom.allow_http_plaintext);
        assert!(!custom.use_native_roots);
        assert_eq!(custom.custom_root_certs_der, vec![vec![1, 2, 3]]);
        assert_eq!(custom.connect_timeout_ms, 1);
        assert_eq!(custom.request_timeout_ms, 1);
        assert_eq!(custom.max_redirects, 0);
    }

    #[test]
    fn allow_host_validation_and_exact_matching() {
        let policy = NetworkTlsPolicy::host_rustls()
            .allow_host("  API.Example.COM:443  ")
            .expect("valid host")
            .allow_host("[2001:db8::1]:8443")
            .expect("valid ipv6 host");
        assert!(policy.permits_host("api.example.com:443"));
        assert!(policy.permits_host("API.EXAMPLE.COM:443"));
        assert!(policy.permits_host("[2001:db8::1]:8443"));
        // Exact authority match: different port or subdomain must not match.
        assert!(!policy.permits_host("api.example.com"));
        assert!(!policy.permits_host("sub.api.example.com:443"));
        assert!(!policy.permits_host("api.example.com:8443"));

        for bad in [
            "",
            "   ",
            "host/path",
            "host\\path",
            "user@host",
            "host?a=1",
            "host#frag",
            "host name",
            "host\r\nevil:443",
            "host\nevil:443",
            "host\0",
            "host\x7f",
        ] {
            assert_eq!(
                NetworkTlsPolicy::host_rustls()
                    .allow_host(bad)
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput,
                "invalid host {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn guest_openssl_bundle_gating_across_modes() {
        let openssl_bundles = [
            "openssl",
            "openssl410",
            " OpenSSL-W64 ",
            "ssl",
            "_ssl",
            "_hashlib",
        ];
        let other_bundles = ["numpy", "scipy", "sqlite355", "zlib14"];

        for policy in [
            NetworkTlsPolicy::disabled(),
            NetworkTlsPolicy::host_rustls(),
        ] {
            for b in openssl_bundles {
                assert!(NetworkTlsPolicy::is_guest_openssl_bundle(b));
                assert_eq!(
                    policy.ensure_bundle_allowed(b).unwrap_err().code,
                    IpcErrorCode::PolicyDenied
                );
            }
            for b in other_bundles {
                assert!(!NetworkTlsPolicy::is_guest_openssl_bundle(b));
                assert!(policy.ensure_bundle_allowed(b).is_ok());
            }
        }

        for policy in [
            NetworkTlsPolicy::guest_openssl(),
            NetworkTlsPolicy::dual_stack(),
        ] {
            for b in openssl_bundles.into_iter().chain(other_bundles) {
                assert!(policy.ensure_bundle_allowed(b).is_ok());
            }
        }
    }

    #[test]
    fn transport_new_validates_custom_root_der() {
        // Disabled and GuestOpenSsl skip ClientConfig construction.
        let disabled_tx = RustlsEgressTransport::new(NetworkTlsPolicy::disabled()).unwrap();
        assert_eq!(disabled_tx.policy().tls_mode, TlsStackMode::Disabled);
        assert!(disabled_tx.client_config.is_none());

        let guest_tx = RustlsEgressTransport::new(
            NetworkTlsPolicy::guest_openssl().with_custom_root_der(vec![0xff]),
        )
        .unwrap();
        assert!(guest_tx.client_config.is_none());

        // HostRustls & DualStack reject corrupt DER and accept valid rcgen DER.
        let bad_der = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_custom_root_der(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            RustlsEgressTransport::new(bad_der).err().unwrap().code,
            IpcErrorCode::InvalidInput
        );

        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let good = NetworkTlsPolicy::dual_stack()
            .with_native_roots(false)
            .with_custom_root_der(cert.cert.der().to_vec());
        let tx = RustlsEgressTransport::new(good).expect("valid custom root DER");
        assert!(tx.client_config.is_some());
    }

    #[test]
    fn parse_url_parts_ipv4_hostname_and_ipv6() {
        assert_eq!(
            parse_url_parts("https://API.Example.COM/v1/items?a=1#frag").unwrap(),
            (
                true,
                "api.example.com".to_owned(),
                "api.example.com".to_owned(),
                443,
                "/v1/items?a=1".to_owned()
            )
        );
        assert_eq!(
            parse_url_parts("http://example.com?only=query#ign").unwrap(),
            (
                false,
                "example.com".to_owned(),
                "example.com".to_owned(),
                80,
                "/?only=query".to_owned()
            )
        );
        assert_eq!(
            parse_url_parts("https://example.com:8443#top").unwrap(),
            (
                true,
                "example.com:8443".to_owned(),
                "example.com".to_owned(),
                8443,
                "/".to_owned()
            )
        );
        assert_eq!(
            parse_url_parts("https://[::1]/health").unwrap(),
            (
                true,
                "[::1]".to_owned(),
                "::1".to_owned(),
                443,
                "/health".to_owned()
            )
        );
        assert_eq!(
            parse_url_parts("http://[2001:DB8::1]:8080/api").unwrap(),
            (
                false,
                "[2001:db8::1]:8080".to_owned(),
                "2001:db8::1".to_owned(),
                8080,
                "/api".to_owned()
            )
        );
    }

    #[test]
    fn parse_url_parts_rejects_malformed_userinfo_schemes_and_ctl() {
        for bad in [
            "",
            "ftp://example.com/a",
            "file:///etc/passwd",
            "https:///missing-host",
            "https://user:pass@example.com/a",
            "https://[::1/missing-bracket",
            "https://[::1]junk/a",
            "https://[::1]:notaport/a",
            "https://example.com:abc/a",
            "https://example.com:99999/a",
            "https://example.com/a HTTP/1.1\r\nX-Injected: yes",
            "https://example.com/a\nX-Injected: yes",
            "https://example.com/a\x00b",
            "https://example.com\\evil",
        ] {
            assert_eq!(
                parse_url_parts(bad).unwrap_err().code,
                IpcErrorCode::InvalidInput,
                "expected URL rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn write_http_request_formats_all_methods_headers_and_body() {
        let methods = [
            (EgressHttpMethod::Get, "GET"),
            (EgressHttpMethod::Head, "HEAD"),
            (EgressHttpMethod::Post, "POST"),
            (EgressHttpMethod::Put, "PUT"),
            (EgressHttpMethod::Patch, "PATCH"),
            (EgressHttpMethod::Delete, "DELETE"),
            (EgressHttpMethod::Options, "OPTIONS"),
        ];
        for (method, expected) in methods {
            let mut req = sample_request(method, "https://api.example.com/test");
            req.extra_headers.push(EgressHeader {
                name: "X-Custom".to_owned(),
                value: b"val".to_vec(),
            });
            if method == EgressHttpMethod::Post {
                req.body = Some(b"hello-body".to_vec());
            }
            let mut wire = Vec::new();
            write_http_request(&mut wire, &req, "api.example.com", "/test").expect("write");
            let text = String::from_utf8(wire).unwrap();
            assert!(text.starts_with(&format!("{expected} /test HTTP/1.1\r\n")));
            assert!(text.contains("Host: api.example.com\r\n"));
            assert!(text.contains("Connection: close\r\n"));
            assert!(text.contains("Authorization: Bearer test-token\r\n"));
            assert!(text.contains("X-Custom: val\r\n"));
            if method == EgressHttpMethod::Post {
                assert!(text.contains("Content-Length: 10\r\n\r\nhello-body"));
            } else {
                assert!(!text.contains("Content-Length:"));
                assert!(text.ends_with("\r\n\r\n"));
            }
        }
    }

    #[test]
    fn write_http_request_rejects_crlf_and_nul_header_injection() {
        // 1. Injected header name CRLF / NUL
        for bad_name in ["Auth\r\nX-Evil: 1", "Auth\nEvil", "Auth\0"] {
            let mut req = sample_request(EgressHttpMethod::Get, "https://a.test/");
            req.injected_header = HostAuthHeader::Basic {
                name: bad_name.to_owned(),
                value: SecretValue::from_utf8("ok"),
            };
            let mut wire = Vec::new();
            assert_eq!(
                write_http_request(&mut wire, &req, "a.test", "/")
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput
            );
            assert!(wire.is_empty());
        }

        // 2. Injected header value CRLF / NUL
        for bad_val in ["tok\r\nEvil: 1", "tok\nEvil", "tok\0x"] {
            let mut req = sample_request(EgressHttpMethod::Get, "https://a.test/");
            req.injected_header = HostAuthHeader::Basic {
                name: "Authorization".to_owned(),
                value: SecretValue::from_utf8(bad_val),
            };
            let mut wire = Vec::new();
            assert_eq!(
                write_http_request(&mut wire, &req, "a.test", "/")
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput
            );
            assert!(wire.is_empty());
        }

        // 3. Extra header name/value CRLF / NUL
        for (name, val) in [
            ("X-Bad\r\n", b"ok".as_slice()),
            ("X-Ok", b"bad\r\nInjected: 1".as_slice()),
            ("X-Ok", b"bad\0nul".as_slice()),
        ] {
            let mut req = sample_request(EgressHttpMethod::Get, "https://a.test/");
            req.extra_headers.push(EgressHeader {
                name: name.to_owned(),
                value: val.to_vec(),
            });
            let mut wire = Vec::new();
            assert_eq!(
                write_http_request(&mut wire, &req, "a.test", "/")
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput
            );
            assert!(wire.is_empty());
        }

        // 4. Request target or authority with CRLF
        let req = sample_request(EgressHttpMethod::Get, "https://a.test/");
        let mut wire = Vec::new();
        assert_eq!(
            write_http_request(&mut wire, &req, "a.test\r\nX-H: 1", "/")
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            write_http_request(&mut wire, &req, "a.test", "/path\r\nX-H: 1")
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert!(wire.is_empty());
    }

    #[test]
    fn gate2a_incomplete_http_frames_never_succeed() {
        let fixed = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest";
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nte\r\n2\r\nst\r\n0\r\nX-Trailer: yes\r\n\r\n";
        for frame in [fixed.as_slice(), chunked.as_slice()] {
            for cut in 0..frame.len() {
                assert!(
                    read_http_response(&frame[..cut], EgressHttpMethod::Get, 4, 0).is_err(),
                    "accepted incomplete response at {cut}/{}",
                    frame.len()
                );
            }
            let complete = read_http_response(frame, EgressHttpMethod::Get, 4, 0).unwrap();
            assert_eq!(complete.body, b"test");
            let overflow = read_http_response(frame, EgressHttpMethod::Get, 2, 0).unwrap();
            assert_eq!(overflow.body, b"tes");
        }
        for framing in [
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
            "Content-Length: +2",
            "Content-Length: 1\r\nContent-Length: 2",
            "Transfer-Encoding: not-chunked",
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\n2\r\nok\r\n0\r\n\r\n");
            assert!(read_http_response(raw.as_bytes(), EgressHttpMethod::Get, 8, 0).is_err());
        }
    }

    #[test]
    fn read_http_response_content_length_and_bounded_eof() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello worldEXTRA";
        let resp = read_http_response(Cursor::new(&raw[..]), EgressHttpMethod::Get, 64, 0)
            .expect("parse response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
        assert_eq!(resp.headers.len(), 2);

        // Content-Length exceeding max_response_bytes is bounded to max_len + 1.
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789abcdefghij";
        let bounded = read_http_response(Cursor::new(&big[..]), EgressHttpMethod::Get, 5, 0)
            .expect("bounded cl");
        assert_eq!(bounded.body, b"012345");

        // No Content-Length reads until EOF bounded to max_len + 1.
        let eof_raw = b"HTTP/1.1 200 OK\r\nX-Mode: eof\r\n\r\nabcdefghij";
        let eof_resp = read_http_response(Cursor::new(&eof_raw[..]), EgressHttpMethod::Get, 4, 0)
            .expect("bounded eof");
        assert_eq!(eof_resp.body, b"abcde");
    }

    #[test]
    fn read_http_response_chunked_encoding_and_limits() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = read_http_response(Cursor::new(&chunked[..]), EgressHttpMethod::Get, 64, 0)
            .expect("chunked parse");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");

        // Bounds chunked body to max_response_bytes + 1.
        let bounded = read_http_response(Cursor::new(&chunked[..]), EgressHttpMethod::Get, 4, 0)
            .expect("chunked bounded");
        assert_eq!(bounded.body, b"hello");

        // Invalid hex chunk header returns Internal error.
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nabc\r\n";
        assert_eq!(
            read_http_response(Cursor::new(&bad[..]), EgressHttpMethod::Get, 64, 0)
                .unwrap_err()
                .code,
            IpcErrorCode::Internal
        );
    }

    #[test]
    fn read_http_response_head_204_304_empty_body() {
        let with_body = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let head = read_http_response(Cursor::new(&with_body[..]), EgressHttpMethod::Head, 64, 0)
            .expect("HEAD");
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());

        for status_code in [204u16, 304u16] {
            let raw = format!("HTTP/1.1 {status_code} Empty\r\nContent-Length: 5\r\n\r\nhello");
            let resp =
                read_http_response(Cursor::new(raw.as_bytes()), EgressHttpMethod::Get, 64, 0)
                    .expect("no-body status");
            assert_eq!(resp.status, status_code);
            assert!(resp.body.is_empty());
        }
    }

    #[test]
    fn read_http_response_rejects_redirects_when_max_redirects_zero_and_malformed() {
        for status in [301u16, 302, 303, 307, 308] {
            let raw = format!(
                "HTTP/1.1 {status} Redirect\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\n\r\n"
            );
            assert_eq!(
                read_http_response(Cursor::new(raw.as_bytes()), EgressHttpMethod::Get, 64, 0)
                    .unwrap_err()
                    .code,
                IpcErrorCode::PolicyDenied,
                "redirect {status} must be denied when max_redirects=0"
            );
            let allowed =
                read_http_response(Cursor::new(raw.as_bytes()), EgressHttpMethod::Get, 64, 1)
                    .expect("redirect allowed when max_redirects > 0");
            assert_eq!(allowed.status, status);
        }

        // Empty and malformed status lines return Internal.
        assert_eq!(
            read_http_response(Cursor::new(b"".as_slice()), EgressHttpMethod::Get, 64, 0)
                .unwrap_err()
                .code,
            IpcErrorCode::Internal
        );
        assert_eq!(
            read_http_response(
                Cursor::new(b"NOT_HTTP\r\n\r\n".as_slice()),
                EgressHttpMethod::Get,
                64,
                0
            )
            .unwrap_err()
            .code,
            IpcErrorCode::Internal
        );
    }

    #[test]
    fn execute_denies_disabled_and_guest_openssl_modes() {
        let req = sample_request(EgressHttpMethod::Get, "https://api.example.com:443/v1");

        let disabled_tx = RustlsEgressTransport::new(NetworkTlsPolicy::disabled()).unwrap();
        assert_eq!(
            disabled_tx.execute(&req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        let guest_policy = NetworkTlsPolicy::guest_openssl()
            .allow_host("api.example.com:443")
            .unwrap();
        let guest_tx = RustlsEgressTransport::new(guest_policy).unwrap();
        assert_eq!(
            guest_tx.execute(&req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );
    }

    #[test]
    fn execute_denies_plaintext_http_without_opt_in() {
        for base in [
            NetworkTlsPolicy::host_rustls(),
            NetworkTlsPolicy::dual_stack(),
        ] {
            let policy = base
                .with_native_roots(false)
                .allow_host("127.0.0.1:8080")
                .unwrap();
            let tx = RustlsEgressTransport::new(policy).unwrap();
            let req = sample_request(EgressHttpMethod::Get, "http://127.0.0.1:8080/plain");
            let err = tx.execute(&req).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::PolicyDenied);
            assert!(err.message.contains("plaintext"));
        }
    }

    #[test]
    fn execute_denies_unlisted_and_ssrf_targets_fail_closed() {
        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host("api.public.example:443")
            .unwrap();
        let tx = RustlsEgressTransport::new(policy).unwrap();

        let ssrf_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254:80/latest/meta-data/",
            "https://169.254.169.254/computeMetadata/v1/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://127.0.0.1:8080/admin",
            "https://127.0.0.1:443/admin",
            "http://10.0.0.1/internal",
            "http://172.16.0.1/internal",
            "http://192.168.1.1/router",
            "http://[::1]:8080/loopback",
            "https://[fe80::1]:443/link-local",
            "https://[fd00::1]:443/ula",
            "https://evil.example.com:443/steal",
        ];
        for url in ssrf_urls {
            let req = sample_request(EgressHttpMethod::Get, url);
            assert_eq!(
                tx.execute(&req).unwrap_err().code,
                IpcErrorCode::PolicyDenied,
                "unlisted/SSRF target {url} must be denied fail-closed"
            );
        }
    }

    fn read_full_http_request<R: Read>(stream: &mut R) -> String {
        let mut reader = BufReader::new(stream);
        let mut raw = Vec::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
            raw.extend_from_slice(line.as_bytes());
            if line == "\r\n" || line == "\n" {
                break;
            }
        }
        if content_len > 0 {
            let mut body = vec![0u8; content_len];
            let _ = reader.read_exact(&mut body);
            raw.extend_from_slice(&body);
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[test]
    fn execute_loopback_plaintext_http_roundtrip_and_redirect_denial() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            // Request 1: 200 OK echoing method & body length.
            let (mut s1, _) = listener.accept().unwrap();
            let req_text = read_full_http_request(&mut s1);
            assert!(req_text.starts_with("POST /submit HTTP/1.1\r\n"));
            assert!(req_text.contains("Authorization: Bearer test-token\r\n"));
            assert!(req_text.ends_with("payload=42"));
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nX-Reply: ok\r\n\r\nsuccess";
            s1.write_all(resp).unwrap();
            s1.flush().unwrap();

            // Request 2: 302 redirect (must be denied by max_redirects=0).
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_full_http_request(&mut s2);
            let redir = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n";
            s2.write_all(redir).unwrap();
            s2.flush().unwrap();
        });

        let authority = format!("127.0.0.1:{port}");
        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host(&authority)
            .unwrap();
        let tx = RustlsEgressTransport::new(policy).unwrap();

        let mut req1 = sample_request(
            EgressHttpMethod::Post,
            &format!("http://{authority}/submit"),
        );
        req1.body = Some(b"payload=42".to_vec());
        let resp1 = tx.execute(&req1).expect("plaintext POST");
        assert_eq!(resp1.status, 200);
        assert_eq!(resp1.body, b"success");

        let req2 = sample_request(EgressHttpMethod::Get, &format!("http://{authority}/redir"));
        assert_eq!(
            tx.execute(&req2).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );
        server.join().unwrap();
    }

    #[test]
    fn execute_loopback_rustls_tls_custom_root_and_untrusted_rejection() {
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let scfg = Arc::clone(&server_cfg);
        let server = thread::spawn(move || {
            // Connections 1 & 2: trusted HostRustls and DualStack clients.
            for _ in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                let conn = ServerConnection::new(Arc::clone(&scfg)).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let req_text = read_full_http_request(&mut tls);
                assert!(req_text.starts_with("GET /tls HTTP/1.1\r\n"));
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntls-ok");
                let _ = tls.flush();
            }
            // Connection 3: untrusted client closes during handshake.
            if let Ok((tcp, _)) = listener.accept() {
                let conn = ServerConnection::new(scfg).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 64];
                let _ = tls.read(&mut buf);
            }
        });

        let authority = format!("127.0.0.1:{port}");
        let url = format!("https://{authority}/tls");

        // 1. HostRustls with custom root DER succeeds.
        let p_host = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_custom_root_der(cert_der.to_vec())
            .allow_host(&authority)
            .unwrap();
        let tx_host = RustlsEgressTransport::new(p_host).unwrap();
        let r_host = tx_host
            .execute(&sample_request(EgressHttpMethod::Get, &url))
            .expect("host_rustls TLS roundtrip");
        assert_eq!(r_host.status, 200);
        assert_eq!(r_host.body, b"tls-ok");

        // 2. DualStack with custom root DER succeeds.
        let p_dual = NetworkTlsPolicy::dual_stack()
            .with_native_roots(false)
            .with_custom_root_der(cert_der.to_vec())
            .allow_host(&authority)
            .unwrap();
        let tx_dual = RustlsEgressTransport::new(p_dual).unwrap();
        let r_dual = tx_dual
            .execute(&sample_request(EgressHttpMethod::Get, &url))
            .expect("dual_stack TLS roundtrip");
        assert_eq!(r_dual.status, 200);
        assert_eq!(r_dual.body, b"tls-ok");

        // 3. Untrusted client (empty root store) MUST fail TLS verification.
        let p_untrusted = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .allow_host(&authority)
            .unwrap();
        let tx_untrusted = RustlsEgressTransport::new(p_untrusted).unwrap();
        assert_eq!(
            tx_untrusted
                .execute(&sample_request(EgressHttpMethod::Get, &url))
                .unwrap_err()
                .code,
            IpcErrorCode::Internal
        );

        server.join().unwrap();
    }

    #[test]
    fn secret_header_never_sent_to_unallowlisted_host_and_response_streaming_redaction() {
        let secret = "sk-net-tls-unit-secret-99887766";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let authority = format!("127.0.0.1:{port}");
        let saw_unallowlisted = Arc::new(AtomicBool::new(false));
        let saw_clone = Arc::clone(&saw_unallowlisted);

        // First: policy allows ONLY a different host -> must fail closed BEFORE connecting.
        let deny_policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host("different.example:80")
            .unwrap();
        let deny_tx = RustlsEgressTransport::new(deny_policy).unwrap();
        let mut req = sample_request(EgressHttpMethod::Get, &format!("http://{authority}/echo"));
        req.injected_header = HostAuthHeader::Basic {
            name: "Authorization".to_owned(),
            value: SecretValue::from_utf8(format!("Bearer {secret}")),
        };
        assert_eq!(
            deny_tx.execute(&req).unwrap_err().code,
            IpcErrorCode::PolicyDenied
        );

        // Verify listener has no pending connection (non-blocking check).
        listener.set_nonblocking(true).unwrap();
        if listener.accept().is_ok() {
            saw_clone.store(true, Ordering::SeqCst);
        }
        assert!(
            !saw_unallowlisted.load(Ordering::SeqCst),
            "unallowlisted host must never receive TCP connection or secret header"
        );

        // Second: allow the loopback authority; server echoes secret in header + chunked body;
        // verify chunk-boundary RedactionStream scrubs every byte of the secret.
        listener.set_nonblocking(false).unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let wire = read_full_http_request(&mut s);
            assert!(wire.contains(secret));
            let body = format!("prefix-{secret}-suffix");
            let chunk = format!("{:x}\r\n{}\r\n0\r\n\r\n", body.len(), body);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Leaked: {secret}\r\n\r\n{chunk}"
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
        });

        let allow_policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host(&authority)
            .unwrap();
        let allow_tx = RustlsEgressTransport::new(allow_policy).unwrap();
        let raw_resp = allow_tx.execute(&req).expect("allowed loopback request");
        server.join().unwrap();

        let redactor = Arc::new(Redactor::try_from_secrets([secret]).expect("redactor"));
        // Stream body in 3-byte chunks across RedactionStream to test split-secret boundary scrubbing!
        let mut stream = RedactionStream::new(Arc::clone(&redactor));
        let mut scrubbed_body = Vec::new();
        for piece in raw_resp.body.chunks(3) {
            stream.write_chunk(piece, &mut scrubbed_body);
        }
        stream.finish(&mut scrubbed_body);
        let body_str = String::from_utf8(scrubbed_body).unwrap();
        assert!(!body_str.contains(secret));
        assert!(body_str.contains("prefix-"));
        assert!(body_str.contains("-suffix"));

        let leaked_hdr = raw_resp
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("x-leaked"))
            .expect("echo header");
        let scrubbed_hdr = String::from_utf8(redactor.redact_bytes(&leaked_hdr.value)).unwrap();
        assert!(!scrubbed_hdr.contains(secret));
    }

    #[test]
    fn sec02_and_sec06_net_tls_blocks_imds_and_handles_1xx_and_bounded_lines() {
        // SEC-02: Even if 169.254.169.254 / 10.0.0.1 / ::ffff:169.254.169.254 / localhost
        // are in allowed_hosts without allow_private_ips / allow_loopback, execute must deny!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pol = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host("169.254.169.254:80")
            .unwrap()
            .allow_host("10.0.0.1:80")
            .unwrap()
            .allow_host("[::ffff:169.254.169.254]:80")
            .unwrap()
            .allow_host(format!("localhost:{port}"))
            .unwrap();
        let tx = RustlsEgressTransport::new(pol).unwrap();
        for url in [
            "http://169.254.169.254:80/latest/meta-data/",
            "http://10.0.0.1:80/internal",
            "http://[::ffff:169.254.169.254]:80/latest/meta-data/",
            &format!("http://localhost:{port}/loop"),
        ] {
            let err = tx
                .execute(&sample_request(EgressHttpMethod::Get, url))
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::PolicyDenied,
                "SEC-02 net_tls: {url} must fail closed with PolicyDenied"
            );
        }

        // SEC-06: Skip 100 Continue + 103 Early Hints before 200 OK
        let raw_1xx = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
        let resp = read_http_response(Cursor::new(&raw_1xx[..]), EgressHttpMethod::Get, 64, 0)
            .expect("1xx skip");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"done");

        // SEC-06: Reject >64 KiB header line
        let mut huge_hdr = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        huge_hdr.extend(std::iter::repeat_n(b'A', 70 * 1024));
        huge_hdr.extend_from_slice(b"\r\n\r\n");
        let err =
            read_http_response(Cursor::new(huge_hdr), EgressHttpMethod::Get, 64, 0).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::QuotaExceeded);

        // SEC-06: Reject >MAX_HTTP_INTERIM_RESPONSES consecutive 1xx blocks
        let mut too_many_1xx = Vec::new();
        for _ in 0..=MAX_HTTP_INTERIM_RESPONSES {
            too_many_1xx.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        too_many_1xx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assert_eq!(
            read_http_response(Cursor::new(too_many_1xx), EgressHttpMethod::Get, 64, 0)
                .unwrap_err()
                .code,
            IpcErrorCode::QuotaExceeded
        );

        // SEC-03: write_http_request rejects RFC 9110 invalid header names ("Host ", "Transfer-Encoding ")
        for bad_name in ["Host ", "Transfer-Encoding ", "X Bad", "X\tBad", ""] {
            let mut req = sample_request(EgressHttpMethod::Get, "https://a.test/");
            req.extra_headers.push(EgressHeader {
                name: bad_name.to_owned(),
                value: b"val".to_vec(),
            });
            let mut wire = Vec::new();
            assert_eq!(
                write_http_request(&mut wire, &req, "a.test", "/")
                    .unwrap_err()
                    .code,
                IpcErrorCode::InvalidInput,
                "SEC-03 net_tls: invalid header name {bad_name:?} must be rejected"
            );
        }
    }

    #[test]
    fn sec02_net_tls_allow_loopback_opt_in_and_pinned_addrs() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_full_http_request(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = s.flush();
        });

        // With explicit allow_loopback(true), localhost:<port> works, while IMDS/private STILL blocked.
        let pol = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .with_allow_loopback(true)
            .allow_host(format!("localhost:{port}"))
            .unwrap()
            .allow_host("169.254.169.254:80")
            .unwrap();
        let tx = RustlsEgressTransport::new(pol.clone()).unwrap();

        assert_eq!(
            tx.execute(&sample_request(
                EgressHttpMethod::Get,
                "http://169.254.169.254:80/latest/meta-data/"
            ))
            .unwrap_err()
            .code,
            IpcErrorCode::PolicyDenied
        );
        // DNS-rebinding simulation via validate_resolved_addrs:
        let rebind_addrs: Vec<SocketAddr> = vec!["169.254.169.254:443".parse().unwrap()];
        assert_eq!(
            pol.validate_resolved_addrs("api.example.com", &rebind_addrs)
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );
        let mapped_loop: Vec<SocketAddr> = vec!["[::ffff:127.0.0.1]:443".parse().unwrap()];
        assert_eq!(
            pol.validate_resolved_addrs("localhost", &mapped_loop)
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );

        // Native localhost works when allow_loopback=true
        let resp = tx
            .execute(&sample_request(
                EgressHttpMethod::Get,
                &format!("http://localhost:{port}/ok"),
            ))
            .expect("localhost allowed with with_allow_loopback(true)");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        srv.join().unwrap();
    }
}
