//! Capability-brokered streaming HTTP/1.1 + `rustls` transport, declarative
//! per-route [`HttpRule`] policy engine, generic `secretspec >= 0.22` credential
//! brokering, and Codex OAuth capability-sentinel plugin (`#![forbid(unsafe_code)]`).
//!
//! Zero POSIX sockets or DNS resolvers are exposed to guest code. Every outbound
//! HTTP/HTTPS request from guest Python (`urllib.request`, `httpx2`, `httpx`,
//! `openai`, `llm`) flows through [`HostHttpBroker`], which enforces:
//! - Fail-closed [`NetworkTlsPolicy`] and declarative per-route [`HttpRule`]
//!   policies (`hosts`, dot-segment normalized `path_prefixes`, `methods`,
//!   `inject_headers`, `max_response_bytes`, `approval: Auto | Prompt`).
//! - Strict security ordering (re-verified on every redirect hop):
//!   1. URL, method, and RFC 9110 header validation (`SEC-01`, `SEC-03`, `SEC-06`).
//!   2. Declarative [`HttpRule`] matching and global sentinel anti-exfiltration check.
//!   3. Post-DNS IPv4 + IPv6 (`to_ipv4_mapped()`) SSRF/IMDS/private/loopback check
//!      and resolved-IP pinning (`SEC-02`).
//!   4. Interactive [`HttpApprovalMode::Prompt`] approval callback (fail-closed if unset).
//!   5. Host-only credential resolution via [`HttpCredentialProvider`]
//!      (`secretspec >= 0.22`, zeroized memory, or [`CodexOAuthCredentialProvider`]),
//!      header substitution/injection inside `Zeroizing<Vec<u8>>`, and automatic
//!      registration into [`Redactor`] / [`RedactionStream`] + [`SharedExtraRedactor`].
//!   6. Streaming response cap enforcement, chunk-boundary-safe redaction, and
//!      structured non-secret egress audit logging (`broker.audit_log()`).

#[cfg(test)]
use crate::test_transport::Stream as TcpStream;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(not(test))]
use std::net::TcpStream;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use parru_l4os::{IpcError, IpcErrorCode};
use parru_os::{NetworkGrants, NetworkOperation};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::net_tls::{
    MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_COUNT, MAX_HTTP_INTERIM_RESPONSES, MAX_HTTP_LINE_BYTES,
    MAX_HTTP_REQUEST_BODY_BYTES, MAX_HTTP_REQUEST_HEADER_BYTES, MAX_HTTP_REQUEST_HEADERS,
    NetworkTlsPolicy, TlsStackMode, contains_invalid_header_value_byte,
    explicit_native_loopback_literal, read_line_bounded, resolve_and_connect_pinned,
    validate_and_normalize_http_path, validate_http_header_name,
    validate_resolved_addrs_with_flags,
};
use crate::secrets::{
    RedactionStream, Redactor, SecretProvider, SecretSpecProvider, SecretVault,
    ValidatedSecretSession,
};

#[path = "net_http_body.rs"]
mod body;
use body::DetachedStreamControl;
pub use body::{
    HttpBody, HttpBodyReaders, HttpBodyStreamProducer, HttpStreamTerminalCode,
    HttpStreamTerminalError, MAX_GLOBAL_HTTP_STREAM_WORKERS, MAX_STREAM_PUBLISH_CHUNK_BYTES,
};

/// Hard upper bound on concurrently open host-mediated HTTP streams per session.
pub const MAX_HTTP_STREAMS: usize = 64;

/// Maximum number of structured egress audit log entries retained per broker.
pub const MAX_HTTP_AUDIT_LOG_ENTRIES: usize = 4_096;

/// Default maximum HTTP response payload accepted per stream (32 MiB).
/// Note: `GET /backend-api/codex/models` returns ~900 KiB.
pub const DEFAULT_MAX_HTTP_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

/// Absolute hard ceiling on HTTP response bytes per stream (64 MiB).
pub const HARD_MAX_HTTP_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Default chunk size read per `read_stream` call (64 KiB).
pub const DEFAULT_READ_CHUNK_BYTES: usize = 65_536;

/// Maximum combined bytes across HTTP chunked trailer headers (64 KiB).
const MAX_HTTP_TRAILER_BYTES: usize = 64 * 1024;

/// Maximum number of HTTP chunked trailer header lines.
const MAX_HTTP_TRAILER_LINES: usize = 128;

/// Default host refresh skew (seconds before JWT `exp`).
pub const CODEX_REFRESH_SKEW_SECS: u64 = 30;

/// Default upstream OpenAI Codex endpoints.
pub const DEFAULT_CODEX_AUTHORITY: &str = "chatgpt.com";
pub const DEFAULT_CODEX_PATH_PREFIX: &str = "/backend-api/codex/";
pub const DEFAULT_CODEX_REFRESH_URL: &str = "https://auth.openai.com/oauth/token";
pub const DEFAULT_CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Shared dynamic secondary redactor updated whenever host credentials load,
/// resolve, or refresh (shared with stdout/stderr redaction pipelines).
pub type SharedExtraRedactor = Arc<RwLock<Option<Arc<Redactor>>>>;

/// Lightweight turn-validity token rechecked under the broker lock before open,
/// after interactive approval returns, and before every redirect hop.
#[derive(Clone)]
pub(crate) struct HttpTurnValidity {
    pub(crate) sequence: Arc<AtomicU64>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) timeout: Arc<AtomicBool>,
    pub(crate) deadline: Option<Instant>,
    pub(crate) io: Option<tokio_util::sync::CancellationToken>,
}

impl HttpTurnValidity {
    pub(crate) fn check(&self, turn_id: u64) -> Result<(), IpcError> {
        if self.timeout.load(Ordering::Acquire)
            || self.deadline.is_some_and(|t| Instant::now() >= t)
        {
            Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                "HTTP turn timed out",
            ))
        } else if turn_id != self.sequence.load(Ordering::Acquire)
            || self.cancel.load(Ordering::Acquire)
            || self
                .io
                .as_ref()
                .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            Err(IpcError::new(
                IpcErrorCode::Cancelled,
                "HTTP turn cancelled",
            ))
        } else {
            Ok(())
        }
    }
}

std::thread_local! {
    static ACTIVE_TURN_IO_TOKEN: std::cell::RefCell<Option<tokio_util::sync::CancellationToken>> =
        const { std::cell::RefCell::new(None) };
}

struct ActiveTurnIoTokenGuard {
    prev: Option<tokio_util::sync::CancellationToken>,
}

impl Drop for ActiveTurnIoTokenGuard {
    fn drop(&mut self) {
        ACTIVE_TURN_IO_TOKEN.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

/// Bind an active daemon turn's [`tokio_util::sync::CancellationToken`] to the
/// current blocking worker thread so host HTTP opens, approval waits, and
/// redirect hops immediately observe out-of-band cancellation (`H7`).
pub(crate) fn with_active_turn_io_token<R>(
    token: tokio_util::sync::CancellationToken,
    f: impl FnOnce() -> R,
) -> R {
    let prev = ACTIVE_TURN_IO_TOKEN.with(|slot| slot.borrow_mut().replace(token));
    let _guard = ActiveTurnIoTokenGuard { prev };
    f()
}

pub(crate) fn current_turn_io_token() -> Option<tokio_util::sync::CancellationToken> {
    ACTIVE_TURN_IO_TOKEN.with(|slot| slot.borrow().clone())
}

/// A turn ID, optionally pinned to the policy and turn-validity state seen before
/// a worker was queued or suspended in interactive approval.
pub struct HttpOpenTurn {
    pub(crate) id: u64,
    pub(crate) epoch: Option<u64>,
    pub(crate) validity: Option<HttpTurnValidity>,
}

impl From<u64> for HttpOpenTurn {
    fn from(id: u64) -> Self {
        Self {
            id,
            epoch: None,
            validity: None,
        }
    }
}

/// Guest -> host JSON request for `l4.http-cap-stream-open`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpStreamOpenRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_b64: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// Host -> guest JSON response for `l4.http-cap-stream-open`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpStreamOpenResponse {
    pub handle: i64,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub eof: bool,
}

/// Host -> guest JSON response for `l4.http-cap-stream-read`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpStreamReadResponse {
    pub data_b64: String,
    pub eof: bool,
}

/// Interactive approval requirement attached to a declarative [`HttpRule`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpApprovalMode {
    /// Allow matched requests automatically without invoking an approval callback.
    #[default]
    Auto,
    /// Require an explicit [`HttpApprovalDecision::Allow`] from the broker's
    /// registered [`HttpApprovalCallback`] (fails closed if no callback is set).
    Prompt,
}

impl HttpApprovalMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Prompt => "prompt",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, IpcError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "prompt" => Ok(Self::Prompt),
            other => Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("unknown HTTP approval mode {other:?}; expected \"auto\" or \"prompt\""),
            )),
        }
    }
}

fn default_http_path_prefixes() -> Vec<String> {
    vec!["/".to_owned()]
}

fn default_header_value_template() -> String {
    "{secret}".to_owned()
}

fn is_forbidden_injected_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("accept-encoding")
}

fn is_valid_http_method(method_upper: &str) -> bool {
    matches!(
        method_upper,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    )
}

fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Detect non-canonical numeric / obfuscated IPv4 host representations such as
/// octal (`0177.0.0.1`), hex (`0x7f.0.0.1`, `0x7f000001`), integer (`2130706433`),
/// or shorthand (`127.1`, `127.0.1`).
fn is_obfuscated_ip_host(host_lower: &str) -> bool {
    if host_lower.parse::<Ipv4Addr>().is_ok() || host_lower.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.is_empty() || labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    let is_numeric_or_hex_label = |label: &str| -> bool {
        if label.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        if let Some(hex) = label.strip_prefix("0x") {
            return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        false
    };
    labels.iter().all(|l| is_numeric_or_hex_label(l))
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostPattern {
    ExactHost {
        host: String,
        port: Option<u16>,
    },
    ExactIpv6 {
        addr: Ipv6Addr,
        port: Option<u16>,
    },
    SubdomainWildcard {
        /// Leading dot followed by validated multi-label domain (e.g. `".example.com"`).
        suffix_with_dot: String,
        port: Option<u16>,
    },
}

impl HostPattern {
    fn parse(raw: &str) -> Result<(Self, String), IpcError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid HTTP rule host pattern {raw:?}"),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();

        // Bracketed IPv6 literal: `[::1]` or `[::1]:8443`
        if let Some(rest) = lower.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("unterminated IPv6 host pattern {raw:?}"),
                ));
            };
            let ipv6_str = &rest[..end];
            let addr = ipv6_str.parse::<Ipv6Addr>().map_err(|_| {
                IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("invalid IPv6 literal in HTTP rule host {raw:?}"),
                )
            })?;
            let after = &rest[end + 1..];
            let port = if let Some(p_str) = after.strip_prefix(':') {
                let p = p_str.parse::<u16>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("invalid port in HTTP rule host {raw:?}"),
                    )
                })?;
                if p == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("port 0 is forbidden in HTTP rule host {raw:?}"),
                    ));
                }
                Some(p)
            } else if after.is_empty() {
                None
            } else {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("malformed IPv6 host pattern {raw:?}"),
                ));
            };
            let canonical = match port {
                Some(p) => format!("[{addr}]:{p}"),
                None => format!("[{addr}]"),
            };
            return Ok((Self::ExactIpv6 { addr, port }, canonical));
        }

        // Split optional `:port` (reject bare multiple colons without IPv6 brackets).
        let (host_part, port) = match lower.rsplit_once(':') {
            Some((h, p_str)) => {
                if h.contains(':') {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("unbracketed IPv6 or extra colon in HTTP rule host {raw:?}"),
                    ));
                }
                let p = p_str.parse::<u16>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("invalid port in HTTP rule host {raw:?}"),
                    )
                })?;
                if p == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("port 0 is forbidden in HTTP rule host {raw:?}"),
                    ));
                }
                (h, Some(p))
            }
            None => (lower.as_str(), None),
        };

        if host_part.is_empty() || host_part.len() > 253 {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("empty or oversized host in HTTP rule {raw:?}"),
            ));
        }

        // Wildcard subdomain pattern: strictly `*.multi.label` (never bare `*` or `*.tld` or IP).
        if let Some(base) = host_part.strip_prefix("*.") {
            if base.contains('*')
                || base.starts_with('.')
                || base.ends_with('.')
                || base.parse::<IpAddr>().is_ok()
                || is_obfuscated_ip_host(base)
            {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("invalid wildcard host pattern {raw:?}"),
                ));
            }
            let labels: Vec<&str> = base.split('.').collect();
            if labels.len() < 2 || !labels.iter().all(|l| is_valid_dns_label(l)) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "wildcard host pattern {raw:?} must specify at least a two-label domain (e.g. \"*.example.com\")"
                    ),
                ));
            }
            // Reject all-numeric last label (blocks `*.127.0.0.1`, `*.169.254`, etc.).
            if labels
                .last()
                .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("wildcard host pattern {raw:?} cannot use numeric TLD/IP suffix"),
                ));
            }
            let canonical = match port {
                Some(p) => format!("*.{base}:{p}"),
                None => format!("*.{base}"),
            };
            return Ok((
                Self::SubdomainWildcard {
                    suffix_with_dot: format!(".{base}"),
                    port,
                },
                canonical,
            ));
        }

        // Reject any other wildcard placement (`*`, `a.*.com`, `api.*`, etc.).
        if host_part.contains('*') {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "unsupported wildcard host pattern {raw:?}; only strict \"*.example.com\" subdomain patterns are allowed"
                ),
            ));
        }

        // Exact canonical IPv4 literal
        if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
            let host_str = ipv4.to_string();
            let canonical = match port {
                Some(p) => format!("{host_str}:{p}"),
                None => host_str.clone(),
            };
            return Ok((
                Self::ExactHost {
                    host: host_str,
                    port,
                },
                canonical,
            ));
        }

        // Reject obfuscated IPv4 tricks (`0177.0.0.1`, `127.1`, `2130706433`, `0x7f000001`).
        if is_obfuscated_ip_host(host_part) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("non-canonical/obfuscated IP literal denied in HTTP rule host {raw:?}"),
            ));
        }

        // Exact DNS hostname (reject trailing/leading dot or empty labels).
        if host_part.starts_with('.') || host_part.ends_with('.') {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("HTTP rule host {raw:?} must not start or end with '.'"),
            ));
        }
        let labels: Vec<&str> = host_part.split('.').collect();
        if labels.is_empty() || !labels.iter().all(|l| is_valid_dns_label(l)) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid DNS hostname in HTTP rule host {raw:?}"),
            ));
        }
        let canonical = match port {
            Some(p) => format!("{host_part}:{p}"),
            None => host_part.to_owned(),
        };
        Ok((
            Self::ExactHost {
                host: host_part.to_owned(),
                port,
            },
            canonical,
        ))
    }

    fn matches(&self, req_host: &str, req_port: u16, is_tls: bool) -> bool {
        let default_port = if is_tls { 443u16 } else { 80u16 };
        let req_host_lower = req_host.to_ascii_lowercase();
        match self {
            Self::ExactHost { host, port } => {
                let port_ok = match port {
                    Some(p) => req_port == *p,
                    None => req_port == default_port,
                };
                port_ok && req_host_lower == *host
            }
            Self::ExactIpv6 { addr, port } => {
                let port_ok = match port {
                    Some(p) => req_port == *p,
                    None => req_port == default_port,
                };
                port_ok && req_host_lower.parse::<Ipv6Addr>().ok() == Some(*addr)
            }
            Self::SubdomainWildcard {
                suffix_with_dot,
                port,
            } => {
                let port_ok = match port {
                    Some(p) => req_port == *p,
                    None => req_port == default_port,
                };
                if !port_ok {
                    return false;
                }
                let Some(sub_part) = req_host_lower.strip_suffix(suffix_with_dot.as_str()) else {
                    return false;
                };
                if sub_part.is_empty() || sub_part.starts_with('.') || sub_part.ends_with('.') {
                    return false;
                }
                sub_part.split('.').all(is_valid_dns_label)
            }
        }
    }
}

fn path_matches_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix == "/" {
        norm_path.starts_with('/')
    } else if norm_prefix.ends_with('/') {
        norm_path.starts_with(norm_prefix)
    } else {
        norm_path == norm_prefix
            || norm_path
                .strip_prefix(norm_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn render_template_single_pass(
    template: &str,
    secret: &str,
) -> Result<Zeroizing<String>, IpcError> {
    if contains_invalid_header_value_byte(template.as_bytes())
        || contains_invalid_header_value_byte(secret.as_bytes())
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP header template or resolved secret contains forbidden control bytes",
        ));
    }
    let mut out = Zeroizing::new(String::with_capacity(template.len() + secret.len()));
    let bytes = template.as_bytes();
    let mut i = 0usize;
    let mut replaced = false;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{secret}}") {
            out.push_str(secret);
            i += "{{secret}}".len();
            replaced = true;
        } else if bytes[i..].starts_with(b"{secret}") {
            out.push_str(secret);
            i += "{secret}".len();
            replaced = true;
        } else {
            let ch = template[i..].chars().next().ok_or_else(|| {
                IpcError::new(IpcErrorCode::Internal, "invalid UTF-8 boundary in template")
            })?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    if !replaced {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP header value_template must contain \"{secret}\" or \"{{secret}}\"",
        ));
    }
    if contains_invalid_header_value_byte(out.as_bytes()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "rendered HTTP header value contains forbidden control bytes",
        ));
    }
    Ok(out)
}

fn substitute_placeholder_header_value(
    guest_val: &str,
    placeholder: &str,
    template: &str,
    secret: &str,
) -> Result<Zeroizing<String>, IpcError> {
    let rendered = render_template_single_pass(template, secret)?;
    let templated_placeholder = render_template_single_pass(template, placeholder)?;
    if guest_val == placeholder || guest_val == templated_placeholder.as_str() {
        return Ok(rendered);
    }
    let mut out = Zeroizing::new(String::with_capacity(guest_val.len() + rendered.len()));
    let mut rest = guest_val;
    while let Some(pos) = rest.find(placeholder) {
        out.push_str(&rest[..pos]);
        out.push_str(rendered.as_str());
        rest = &rest[pos + placeholder.len()..];
    }
    out.push_str(rest);
    if contains_invalid_header_value_byte(out.as_bytes()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "substituted HTTP header value contains forbidden control bytes",
        ));
    }
    Ok(out)
}

/// Declarative per-header secret substitution or host-side injection binding
/// attached to an [`HttpRule`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpHeaderSecretRule {
    /// RFC 9110 HTTP header field name (e.g. `"Authorization"`, `"X-API-Key"`).
    #[serde(alias = "header", alias = "header-name")]
    pub header_name: String,
    /// Optional opaque guest sentinel placeholder.
    /// - `Some(sentinel)`: swaps `sentinel` strictly inside this header on matching
    ///   routes and rejects `sentinel` anywhere else (URL, body, other headers, or
    ///   non-matching routes).
    /// - `None`: directly injects/overwrites `header_name` on the host wire buffer.
    #[serde(default)]
    pub placeholder: Option<String>,
    /// Secret reference identifier resolved strictly on the host via registered
    /// [`HttpCredentialProvider`]s (e.g. `"OPENAI_API_KEY"`, `"secretspec:API_KEY"`,
    /// `"memory:TOKEN"`, `"codex_oauth:access_token"`).
    #[serde(alias = "secret-ref")]
    pub secret_ref: String,
    /// Single-pass value template containing `{secret}` (or `{{secret}}`), e.g.
    /// `"Bearer {secret}"` or `"{secret}"`.
    #[serde(
        default = "default_header_value_template",
        alias = "template",
        alias = "value-template"
    )]
    pub value_template: String,
}

impl HttpHeaderSecretRule {
    /// Construct a direct host-side header injection rule (`placeholder: None`).
    pub fn direct(
        header_name: impl Into<String>,
        secret_ref: impl Into<String>,
        value_template: impl Into<String>,
    ) -> Self {
        Self {
            header_name: header_name.into(),
            placeholder: None,
            secret_ref: secret_ref.into(),
            value_template: value_template.into(),
        }
    }

    /// Construct a header-scoped placeholder sentinel substitution rule.
    pub fn placeholder(
        header_name: impl Into<String>,
        placeholder: impl Into<String>,
        secret_ref: impl Into<String>,
        value_template: impl Into<String>,
    ) -> Self {
        Self {
            header_name: header_name.into(),
            placeholder: Some(placeholder.into()),
            secret_ref: secret_ref.into(),
            value_template: value_template.into(),
        }
    }

    pub fn validate(&self) -> Result<(), IpcError> {
        validate_http_header_name(&self.header_name)?;
        if is_forbidden_injected_header(&self.header_name) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "HTTP header {:?} is a framing/host header and cannot be secret-injected",
                    self.header_name
                ),
            ));
        }
        if self.secret_ref.is_empty()
            || self.secret_ref.trim() != self.secret_ref
            || self.secret_ref.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid HTTP rule secret_ref {:?}", self.secret_ref),
            ));
        }
        if !self.value_template.contains("{secret}") && !self.value_template.contains("{{secret}}")
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "HTTP header value_template for {:?} must contain \"{{secret}}\" or \"{{{{secret}}}}\"",
                    self.header_name
                ),
            ));
        }
        if contains_invalid_header_value_byte(self.value_template.as_bytes()) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "HTTP header value_template for {:?} contains forbidden control bytes",
                    self.header_name
                ),
            ));
        }
        if let Some(p) = &self.placeholder
            && (p.trim().is_empty() || contains_invalid_header_value_byte(p.as_bytes()))
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "HTTP header placeholder for {:?} must be non-empty without control bytes",
                    self.header_name
                ),
            ));
        }
        Ok(())
    }

    /// Return non-secret metadata summary for permission introspection.
    pub fn summary(&self) -> HttpHeaderSecretSummary {
        HttpHeaderSecretSummary {
            header_name: self.header_name.clone(),
            secret_ref: self.secret_ref.clone(),
            has_placeholder: self.placeholder.is_some(),
        }
    }
}

/// Declarative per-route HTTP egress and credential brokering policy rule.
///
/// Field ordering keeps `inject_headers` last so TOML serialization
/// (`toml::to_string`) emits valid array-of-tables syntax cleanly.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRule {
    /// Optional human-readable rule identifier reported in audit logs and
    /// approval prompts.
    #[serde(default)]
    pub name: Option<String>,
    /// Allowed host (or `host:port`, `[ipv6]:port`, or strict `*.example.com`
    /// subdomain) patterns. Bare `*` and IP-obfuscation tricks are rejected.
    pub hosts: Vec<String>,
    /// Allowed normalized path prefixes (validated via Gate 0 `SEC-01`
    /// dot-segment/traversal checks). Defaults to `["/"]` when omitted.
    #[serde(default = "default_http_path_prefixes", alias = "path-prefixes")]
    pub path_prefixes: Vec<String>,
    /// Allowed HTTP methods (ASCII uppercase, e.g. `["GET", "POST"]`). Default
    /// deny for any method not listed.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Optional per-route streaming response byte cap enforced on top of the
    /// broker's global ceiling.
    #[serde(default, alias = "max-response-bytes")]
    pub max_response_bytes: Option<usize>,
    /// Whether matched requests run automatically (`Auto`) or require an
    /// interactive approval callback (`Prompt`).
    #[serde(default)]
    pub approval: HttpApprovalMode,
    /// Per-header secret substitution or host-side injection rules.
    #[serde(default, alias = "inject-headers")]
    pub inject_headers: Vec<HttpHeaderSecretRule>,
}

impl HttpRule {
    /// Validate this rule without mutating it.
    pub fn validate(&self) -> Result<(), IpcError> {
        let _ = self.normalized()?;
        Ok(())
    }

    /// Validate and return a canonical normalized copy of this rule:
    /// - Hosts lowercased and validated against wildcard / IP-bypass attacks.
    /// - Path prefixes validated and normalized via Gate 0 `SEC-01`.
    /// - Methods uppercased and validated against supported HTTP methods.
    /// - Header injection rules validated via Gate 0 `SEC-03` RFC 9110 checks.
    pub fn normalized(&self) -> Result<Self, IpcError> {
        let norm_name = match &self.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() || t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        format!("invalid HTTP rule name {n:?}"),
                    ));
                }
                Some(t.to_owned())
            }
            None => None,
        };

        if self.hosts.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP rule must specify at least one host",
            ));
        }
        let mut norm_hosts = Vec::with_capacity(self.hosts.len());
        for raw_host in &self.hosts {
            let (_, canonical) = HostPattern::parse(raw_host)?;
            if !norm_hosts.contains(&canonical) {
                norm_hosts.push(canonical);
            }
        }

        if self.path_prefixes.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP rule must specify at least one path_prefix",
            ));
        }
        let mut norm_prefixes = Vec::with_capacity(self.path_prefixes.len());
        for raw_prefix in &self.path_prefixes {
            if raw_prefix.contains('?') || raw_prefix.contains('#') {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "HTTP rule path_prefix {raw_prefix:?} must not contain query '?' or fragment '#'"
                    ),
                ));
            }
            let norm = validate_and_normalize_http_path(raw_prefix)?;
            if !norm_prefixes.contains(&norm) {
                norm_prefixes.push(norm);
            }
        }

        if self.methods.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP rule must specify at least one allowed HTTP method",
            ));
        }
        let mut norm_methods = Vec::with_capacity(self.methods.len());
        for raw_method in &self.methods {
            let m = raw_method.trim().to_ascii_uppercase();
            if !is_valid_http_method(&m) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("unsupported HTTP method {raw_method:?} in HTTP rule"),
                ));
            }
            if !norm_methods.contains(&m) {
                norm_methods.push(m);
            }
        }

        if let Some(cap) = self.max_response_bytes {
            if cap == 0 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "HTTP rule max_response_bytes must be >= 1",
                ));
            }
            if (cap as u64) > HARD_MAX_HTTP_RESPONSE_BYTES {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "HTTP rule max_response_bytes ({cap}) exceeds hard ceiling ({HARD_MAX_HTTP_RESPONSE_BYTES})"
                    ),
                ));
            }
        }

        let mut seen_headers = BTreeSet::new();
        for hdr in &self.inject_headers {
            hdr.validate()?;
            let lower = hdr.header_name.to_ascii_lowercase();
            if !seen_headers.insert(lower) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "duplicate inject_headers entry for header {:?} in HTTP rule",
                        hdr.header_name
                    ),
                ));
            }
        }

        Ok(Self {
            name: norm_name,
            hosts: norm_hosts,
            path_prefixes: norm_prefixes,
            methods: norm_methods,
            max_response_bytes: self.max_response_bytes,
            approval: self.approval,
            inject_headers: self.inject_headers.clone(),
        })
    }

    /// Check whether `(host, port, is_tls)` matches any host pattern in this rule.
    pub fn matches_host(&self, host: &str, port: u16, is_tls: bool) -> bool {
        self.hosts.iter().any(|h| {
            HostPattern::parse(h)
                .map(|(pat, _)| pat.matches(host, port, is_tls))
                .unwrap_or(false)
        })
    }

    /// Check whether a validated normalized path matches any `path_prefixes` in this rule.
    pub fn matches_path(&self, normalized_path: &str) -> bool {
        let Ok(norm_req_path) = validate_and_normalize_http_path(normalized_path) else {
            return false;
        };
        self.path_prefixes.iter().any(|p| {
            validate_and_normalize_http_path(p)
                .map(|np| path_matches_prefix(&norm_req_path, &np))
                .unwrap_or(false)
        })
    }

    /// Check whether an HTTP method matches this rule (case-insensitive).
    pub fn matches_method(&self, method: &str) -> bool {
        let upper = method.trim().to_ascii_uppercase();
        self.methods.iter().any(|m| m.eq_ignore_ascii_case(&upper))
    }

    /// Check whether an entire request `(host, port, is_tls, normalized_path, method)`
    /// matches this rule.
    pub fn matches_request(
        &self,
        host: &str,
        port: u16,
        is_tls: bool,
        normalized_path: &str,
        method: &str,
    ) -> bool {
        self.matches_host(host, port, is_tls)
            && self.matches_path(normalized_path)
            && self.matches_method(method)
    }

    /// Return a value-free permission summary for `broker.describe_permissions()`.
    pub fn permission_summary(&self) -> HttpRulePermissionSummary {
        HttpRulePermissionSummary {
            name: self.name.clone(),
            hosts: self.hosts.clone(),
            path_prefixes: self.path_prefixes.clone(),
            methods: self.methods.clone(),
            inject_headers: self
                .inject_headers
                .iter()
                .map(HttpHeaderSecretRule::summary)
                .collect(),
            max_response_bytes: self.max_response_bytes,
            approval: self.approval,
        }
    }
}

/// Internal compiled representation of an [`HttpRule`] with pre-parsed host patterns.
#[derive(Clone, Debug)]
struct CompiledHttpRule {
    rule: HttpRule,
    host_patterns: Vec<HostPattern>,
    require_tls: bool,
}

impl CompiledHttpRule {
    fn compile(rule: HttpRule, require_tls: bool) -> Result<Self, IpcError> {
        let norm = rule.normalized()?;
        let mut host_patterns = Vec::with_capacity(norm.hosts.len());
        for h in &norm.hosts {
            let (pat, _) = HostPattern::parse(h)?;
            host_patterns.push(pat);
        }
        Ok(Self {
            rule: norm,
            host_patterns,
            require_tls,
        })
    }

    fn matches_host(&self, host: &str, port: u16, is_tls: bool) -> bool {
        if self.require_tls && !is_tls {
            return false;
        }
        self.host_patterns
            .iter()
            .any(|pat| pat.matches(host, port, is_tls))
    }

    fn matches_path(&self, norm_path: &str) -> bool {
        self.rule
            .path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(norm_path, prefix))
    }

    fn matches_method(&self, method_upper: &str) -> bool {
        self.rule.methods.iter().any(|m| m == method_upper)
    }

    fn matches(
        &self,
        host: &str,
        port: u16,
        is_tls: bool,
        norm_path: &str,
        method_upper: &str,
    ) -> bool {
        self.matches_host(host, port, is_tls)
            && self.matches_path(norm_path)
            && self.matches_method(method_upper)
    }
}

/// Non-secret request descriptor passed to [`HttpApprovalCallback`] when a
/// matched [`HttpRule`] has [`HttpApprovalMode::Prompt`].
///
/// Constructed strictly AFTER URL/header validation, rule matching, and
/// post-DNS SSRF/IP pinning, and strictly BEFORE credential resolution or TCP
/// connection. NEVER contains resolved secret values.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HttpApprovalRequest {
    pub method: String,
    pub url_without_secrets: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub resolved_ip: IpAddr,
    pub rule_name: Option<String>,
    pub injected_header_names: Vec<String>,
}

/// Interactive decision returned by [`HttpApprovalCallback`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpApprovalDecision {
    Allow,
    Deny,
    DenyWithReason(String),
}

impl HttpApprovalDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn deny_reason(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::Deny => Some("denied by interactive approval callback"),
            Self::DenyWithReason(r) => Some(r.as_str()),
        }
    }
}

/// Callback invoked for every outbound HTTP request (and redirect hop) matching
/// a rule with [`HttpApprovalMode::Prompt`].
pub type HttpApprovalCallback =
    Arc<dyn Fn(&HttpApprovalRequest) -> HttpApprovalDecision + Send + Sync>;

/// Structured non-secret egress audit record produced by [`HostHttpBroker`].
///
/// Security invariant: `injected_headers` records ONLY header names — NEVER
/// resolved secret values, placeholders, or raw header values.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HttpEgressAuditEntry {
    pub timestamp_ms: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub resolved_ip: Option<IpAddr>,
    pub rule_name: Option<String>,
    pub approval: Option<HttpApprovalMode>,
    pub allowed: bool,
    pub deny_reason: Option<String>,
    pub status_code: Option<u16>,
    pub request_bytes: usize,
    pub response_bytes: u64,
    pub injected_headers: Vec<String>,
}

/// Value-free summary of an [`HttpHeaderSecretRule`] for permission introspection.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HttpHeaderSecretSummary {
    pub header_name: String,
    pub secret_ref: String,
    pub has_placeholder: bool,
}

/// Value-free summary of an active [`HttpRule`] for permission introspection.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HttpRulePermissionSummary {
    pub name: Option<String>,
    pub hosts: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub methods: Vec<String>,
    pub inject_headers: Vec<HttpHeaderSecretSummary>,
    pub max_response_bytes: Option<usize>,
    pub approval: HttpApprovalMode,
}

/// JSON-serializable summary of all active HTTP egress permissions on a
/// [`HostHttpBroker`]. Guaranteed to contain ZERO secret values and ZERO raw
/// sentinel placeholders.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HttpPermissionsSummary {
    pub tls_mode: String,
    pub allow_http_plaintext: bool,
    pub allow_loopback: bool,
    pub allow_private_ips: bool,
    pub max_redirects: u8,
    pub default_max_response_bytes: u64,
    pub legacy_allowed_hosts: Vec<String>,
    pub rules: Vec<HttpRulePermissionSummary>,
    pub credential_providers: Vec<String>,
    pub approval_callback_registered: bool,
    pub codex_plugin_enabled: bool,
    pub audit_entry_count: usize,
    pub active_streams: usize,
}

/// Host-side credential-provider plugin trait for [`HostHttpBroker`].
///
/// Built-in implementations:
/// - [`SecretSpecCredentialProvider`] (`secretspec >= 0.22` / [`ValidatedSecretSession`])
/// - [`StaticMemoryCredentialProvider`] (zeroized in-memory secret bindings)
/// - [`CodexOAuthCredentialProvider`] (host-refreshed ChatGPT Codex OAuth plugin)
pub trait HttpCredentialProvider: Send + Sync {
    /// Short non-secret provider kind identifier (e.g. `"secretspec"`, `"memory"`,
    /// `"codex_oauth"`).
    fn provider_kind(&self) -> &'static str;

    /// Non-secret membership check used when dispatching unprefixed `secret_ref`s
    /// across multiple registered providers. Defaults to `true`.
    fn supports_ref(&self, _secret_ref: &str) -> bool {
        true
    }

    /// Resolve `secret_ref` strictly on the host into a [`Zeroizing<String>`].
    ///
    /// Implementations MUST NEVER leak secret values in error messages or `Debug`.
    fn resolve_secret(&self, secret_ref: &str) -> Result<Zeroizing<String>, IpcError>;

    /// Optional extra secrets (e.g. rotated refresh/ID tokens) to register in
    /// the broker's [`Redactor`] / [`RedactionStream`] alongside resolved values.
    fn extra_redaction_secrets(&self) -> Vec<secretspec::SecretBytes> {
        Vec::new()
    }
}

enum SecretSpecBackend {
    ValidatedSession {
        vault: Arc<SecretVault>,
        /// Retains the validated session (including any ephemeral file leases)
        /// for the lifetime of this provider.
        _session: Mutex<Arc<ValidatedSecretSession>>,
    },
    Vault(Arc<SecretVault>),
    Provider(Arc<SecretSpecProvider>),
}

/// [`HttpCredentialProvider`] backed by Parru's real `secretspec >= 0.22`
/// [`ValidatedSecretSession`], [`SecretVault`], or [`SecretSpecProvider`].
pub struct SecretSpecCredentialProvider {
    backend: SecretSpecBackend,
}

impl fmt::Debug for SecretSpecCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSpecCredentialProvider")
            .field("provider_kind", &self.provider_kind())
            .field("secret_names", &self.secret_names())
            .finish()
    }
}

impl SecretSpecCredentialProvider {
    /// Wrap a validated `secretspec >= 0.22` [`ValidatedSecretSession`].
    pub fn from_validated_session(session: Arc<ValidatedSecretSession>) -> Self {
        let vault = session.vault_arc();
        Self {
            backend: SecretSpecBackend::ValidatedSession {
                vault,
                _session: Mutex::new(session),
            },
        }
    }

    /// Wrap an already-constructed host [`SecretVault`].
    pub fn from_secret_vault(vault: Arc<SecretVault>) -> Self {
        Self {
            backend: SecretSpecBackend::Vault(vault),
        }
    }

    /// Wrap a live [`SecretSpecProvider`] (`secretspec >= 0.22`) for on-demand
    /// host-side read-only secret resolution.
    pub fn from_secretspec_provider(provider: Arc<SecretSpecProvider>) -> Self {
        Self {
            backend: SecretSpecBackend::Provider(provider),
        }
    }

    /// Return all non-secret declared/bound secret names known to this provider.
    pub fn secret_names(&self) -> Vec<String> {
        match &self.backend {
            SecretSpecBackend::ValidatedSession { vault, .. } | SecretSpecBackend::Vault(vault) => {
                vault.handles().into_iter().map(|d| d.name).collect()
            }
            SecretSpecBackend::Provider(provider) => provider
                .list_names()
                .unwrap_or_else(|_| provider.declared_names().to_vec()),
        }
    }

    fn strip_prefix(secret_ref: &str) -> &str {
        secret_ref.strip_prefix("secretspec:").unwrap_or(secret_ref)
    }
}

impl HttpCredentialProvider for SecretSpecCredentialProvider {
    fn provider_kind(&self) -> &'static str {
        "secretspec"
    }

    fn supports_ref(&self, secret_ref: &str) -> bool {
        let name = Self::strip_prefix(secret_ref);
        match &self.backend {
            SecretSpecBackend::ValidatedSession { vault, .. } | SecretSpecBackend::Vault(vault) => {
                vault.handle_for_name(name).is_some()
            }
            SecretSpecBackend::Provider(provider) => {
                provider.declared_names().iter().any(|n| n == name)
            }
        }
    }

    fn resolve_secret(&self, secret_ref: &str) -> Result<Zeroizing<String>, IpcError> {
        let name = Self::strip_prefix(secret_ref);
        let secret_val = match &self.backend {
            SecretSpecBackend::ValidatedSession { vault, .. } | SecretSpecBackend::Vault(vault) => {
                let Some(handle) = vault.handle_for_name(name) else {
                    return Err(IpcError::new(
                        IpcErrorCode::NotFound,
                        format!("secretspec secret {name:?} is not bound in session vault"),
                    ));
                };
                // Host-only template expansion preserves least-privilege
                // `allow_guest_read_only_bytes = false` while resolving strictly on host.
                vault
                    .render_template("{{secret}}", &[("secret", handle)])
                    .map_err(|err| {
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            format!("failed to resolve secretspec secret {name:?}: {err}"),
                        )
                    })?
            }
            SecretSpecBackend::Provider(provider) => provider
                .resolve_secret(name)
                .map_err(|err| {
                    IpcError::new(
                        IpcErrorCode::PolicyDenied,
                        format!("secretspec provider failed resolving {name:?}: {err}"),
                    )
                })?
                .ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::NotFound,
                        format!("secretspec secret {name:?} is not available"),
                    )
                })?,
        };
        let as_str = std::str::from_utf8(secret_val.expose_bytes()).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("secretspec secret {name:?} is not valid UTF-8 for HTTP header injection"),
            )
        })?;
        Ok(Zeroizing::new(as_str.to_owned()))
    }
}

/// Zeroized in-memory [`HttpCredentialProvider`] for tests and programmatic
/// host embedders.
///
/// All secret values live strictly inside [`Zeroizing<String>`] and are never
/// emitted by [`fmt::Debug`].
#[derive(Default)]
pub struct StaticMemoryCredentialProvider {
    secrets: RwLock<BTreeMap<String, Zeroizing<String>>>,
}

impl fmt::Debug for StaticMemoryCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticMemoryCredentialProvider")
            .field("provider_kind", &self.provider_kind())
            .field("secret_refs", &self.keys())
            .finish()
    }
}

impl StaticMemoryCredentialProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.into(), Zeroizing::new(v.into()));
        }
        Self {
            secrets: RwLock::new(map),
        }
    }

    pub fn with_secret(self, secret_ref: impl Into<String>, value: impl Into<String>) -> Self {
        self.insert(secret_ref, value);
        self
    }

    pub fn insert(&self, secret_ref: impl Into<String>, value: impl Into<String>) {
        let mut guard = self
            .secrets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(secret_ref.into(), Zeroizing::new(value.into()));
    }

    pub fn remove(&self, secret_ref: &str) -> bool {
        let mut guard = self
            .secrets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(secret_ref).is_some()
    }

    pub fn keys(&self) -> Vec<String> {
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.keys().cloned().collect()
    }

    fn strip_prefix(secret_ref: &str) -> &str {
        secret_ref.strip_prefix("memory:").unwrap_or(secret_ref)
    }
}

impl HttpCredentialProvider for StaticMemoryCredentialProvider {
    fn provider_kind(&self) -> &'static str {
        "memory"
    }

    fn supports_ref(&self, secret_ref: &str) -> bool {
        let key = Self::strip_prefix(secret_ref);
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains_key(key)
    }

    fn extra_redaction_secrets(&self) -> Vec<secretspec::SecretBytes> {
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .map(|value| secretspec::SecretBytes::from_slice(value.as_bytes()))
            .collect()
    }

    fn resolve_secret(&self, secret_ref: &str) -> Result<Zeroizing<String>, IpcError> {
        let key = Self::strip_prefix(secret_ref);
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(key).cloned().ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::NotFound,
                format!("memory credential {key:?} not found"),
            )
        })
    }
}

/// Configuration for host-side Codex ChatGPT OAuth capability substitution.
#[derive(Clone, Debug)]
pub struct CodexAuthConfig {
    pub host_auth_path: PathBuf,
    pub allowed_authority: String,
    pub allowed_path_prefix: String,
    pub refresh_url: String,
    pub client_id: String,
    pub sentinel_token: String,
    pub sentinel_account_id: String,
    /// Optional override root certificates for testing against loopback TLS servers.
    pub custom_root_certs_der: Vec<Vec<u8>>,
    pub use_native_roots: bool,
    pub refresh_timeout_ms: u64,
}

impl CodexAuthConfig {
    /// Fallible constructor that generates cryptographically random sentinel
    /// tokens from the OS CSPRNG (`getrandom`) and fails closed on RNG error.
    pub fn try_from_host_auth_path(host_auth_path: impl Into<PathBuf>) -> Result<Self, IpcError> {
        let rand_hex = try_random_hex(16)?;
        let acct_hex = try_random_hex(8)?;
        let header_b64 = B64_URL.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_b64 = B64_URL.encode(br#"{"exp":4102444800,"iss":"parru-codex-broker"}"#);
        Ok(Self {
            host_auth_path: host_auth_path.into(),
            allowed_authority: DEFAULT_CODEX_AUTHORITY.to_owned(),
            allowed_path_prefix: DEFAULT_CODEX_PATH_PREFIX.to_owned(),
            refresh_url: DEFAULT_CODEX_REFRESH_URL.to_owned(),
            client_id: DEFAULT_CODEX_CLIENT_ID.to_owned(),
            sentinel_token: format!("{header_b64}.{payload_b64}.parru_codex_cap_{rand_hex}"),
            sentinel_account_id: format!("parru-codex-acct-{acct_hex}"),
            custom_root_certs_der: Vec::new(),
            use_native_roots: true,
            refresh_timeout_ms: 30_000,
        })
    }

    /// Construct from a host `auth.json` path, failing closed if the OS CSPRNG
    /// is unavailable (never falling back to predictable PRNGs).
    pub fn from_host_auth_path(host_auth_path: impl Into<PathBuf>) -> Self {
        Self::try_from_host_auth_path(host_auth_path)
            .expect("OS CSPRNG unavailable for Codex auth sentinel generation")
    }

    pub fn default_home() -> Result<Self, IpcError> {
        let home = std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".codex")))
            .ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "cannot locate ~/.codex/auth.json (neither CODEX_HOME nor HOME is set)",
                )
            })?;
        Self::try_from_host_auth_path(home.join("auth.json"))
    }
}

/// Non-secret metadata returned when Codex auth capability substitution is enabled.
///
/// Contains ONLY the synthetic sentinel `auth.json` payload — never real token bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodexAuthMountInfo {
    pub sentinel_auth_json: String,
    pub allowed_authority: String,
    pub allowed_path_prefix: String,
    pub host_auth_mode: String,
}

/// Recursively zeroize every string stored inside a `serde_json::Value` tree.
fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
            map.clear();
        }
        _ => {}
    }
}

/// Safe (`#![forbid(unsafe_code)]`) wrapper around `serde_json::Value` whose
/// `Zeroize` implementation scrubs all nested JSON strings before release and
/// whose `Debug` output never reveals contents.
#[derive(Clone)]
struct ZeroizingJsonValue(serde_json::Value);

impl Zeroize for ZeroizingJsonValue {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

impl fmt::Debug for ZeroizingJsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingJsonValue([REDACTED])")
    }
}

struct CodexTokens {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    id_token: Option<Zeroizing<String>>,
    account_id: Option<Zeroizing<String>>,
}

impl fmt::Debug for CodexTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexTokens")
            .field("access_token", &"[REDACTED]")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_id_token", &self.id_token.is_some())
            .field("has_account_id", &self.account_id.is_some())
            .finish()
    }
}

struct CodexAuthBroker {
    config: CodexAuthConfig,
    tokens: CodexTokens,
    /// Scrubbed template of host `auth.json` (token strings stripped and all
    /// remaining strings zeroized on drop).
    raw_json: Zeroizing<ZeroizingJsonValue>,
    redactor: Arc<Redactor>,
    refresh_client_config: Arc<ClientConfig>,
}

impl fmt::Debug for CodexAuthBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexAuthBroker")
            .field("allowed_authority", &self.config.allowed_authority)
            .field("allowed_path_prefix", &self.config.allowed_path_prefix)
            .field("tokens", &self.tokens)
            .field("raw_json", &"[REDACTED]")
            .finish()
    }
}

fn parse_codex_auth_file(
    path: &Path,
) -> Result<(CodexTokens, Zeroizing<ZeroizingJsonValue>), IpcError> {
    let raw_bytes = Zeroizing::new(std::fs::read(path).map_err(|err| {
        IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("failed to read Codex auth file {}: {err}", path.display()),
        )
    })?);
    let mut raw_json = Zeroizing::new(ZeroizingJsonValue(
        serde_json::from_slice(&raw_bytes).map_err(|err| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("failed to parse Codex auth JSON: {err}"),
            )
        })?,
    ));
    let auth_mode = raw_json
        .0
        .get("auth_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if auth_mode != "chatgpt" {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("expected Codex auth_mode 'chatgpt', got {auth_mode:?}"),
        ));
    }
    let tokens_obj = raw_json
        .0
        .get_mut("tokens")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                "Codex auth.json missing 'tokens' object",
            )
        })?;
    let access_token = tokens_obj
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()))
        .ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                "Codex auth.json missing non-empty tokens.access_token",
            )
        })?;
    let refresh_token = tokens_obj
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));
    let id_token = tokens_obj
        .get("id_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));
    let account_id = tokens_obj
        .get("account_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));

    // Immediately scrub plaintext secret token strings out of `raw_json` so
    // secrets live ONLY inside `CodexTokens` (`Zeroizing<String>`) at rest.
    for key in ["access_token", "refresh_token", "id_token", "account_id"] {
        if let Some(mut v) = tokens_obj.remove(key) {
            zeroize_json_value(&mut v);
        }
    }

    let tokens = CodexTokens {
        access_token,
        refresh_token,
        id_token,
        account_id,
    };
    Ok((tokens, raw_json))
}

impl CodexAuthBroker {
    fn load(config: CodexAuthConfig) -> Result<Self, IpcError> {
        let authority = normalize_authority_str(&config.allowed_authority)?;
        let normalized_prefix = validate_and_normalize_http_path(&config.allowed_path_prefix)?;
        let (tokens, raw_json) = parse_codex_auth_file(&config.host_auth_path)?;
        let redactor = build_codex_redactor(&tokens)?;
        let refresh_client_config =
            build_rustls_client_config(config.use_native_roots, &config.custom_root_certs_der)?;
        let mut cfg = config;
        cfg.allowed_authority = authority;
        cfg.allowed_path_prefix = normalized_prefix;
        Ok(Self {
            config: cfg,
            tokens,
            raw_json,
            redactor,
            refresh_client_config,
        })
    }

    fn mount_info(&self) -> CodexAuthMountInfo {
        let mut sentinel_tokens = serde_json::Map::new();
        sentinel_tokens.insert(
            "access_token".to_owned(),
            serde_json::Value::String(self.config.sentinel_token.clone()),
        );
        if self.tokens.account_id.is_some() {
            sentinel_tokens.insert(
                "account_id".to_owned(),
                serde_json::Value::String(self.config.sentinel_account_id.clone()),
            );
        }
        let sentinel_doc = serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": sentinel_tokens,
        });
        CodexAuthMountInfo {
            sentinel_auth_json: serde_json::to_string_pretty(&sentinel_doc).unwrap_or_default(),
            allowed_authority: self.config.allowed_authority.clone(),
            allowed_path_prefix: self.config.allowed_path_prefix.clone(),
            host_auth_mode: "chatgpt".to_owned(),
        }
    }

    #[cfg(test)]
    fn is_authorized_target(
        &self,
        is_tls: bool,
        authority: &str,
        default_port_stripped: &str,
        request_target: &str,
    ) -> bool {
        if !is_tls {
            return false;
        }
        let allowed = &self.config.allowed_authority;
        let host_ok = authority == allowed || default_port_stripped == allowed;
        if !host_ok {
            return false;
        }
        if request_target.is_empty()
            || request_target
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
        {
            return false;
        }
        let raw_path = request_target.split('?').next().unwrap_or("");
        let Ok(norm_path) = validate_and_normalize_http_path(raw_path) else {
            return false;
        };
        let prefix = &self.config.allowed_path_prefix;
        if prefix == "/" {
            norm_path.starts_with('/')
        } else if prefix.ends_with('/') {
            norm_path.starts_with(prefix.as_str())
        } else {
            norm_path == *prefix
                || norm_path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }

    fn redaction_secret_bytes(&self) -> Vec<secretspec::SecretBytes> {
        codex_tokens_to_secret_bytes(&self.tokens)
    }

    fn ensure_fresh(
        &mut self,
        extra_redactor: Option<&SharedExtraRedactor>,
        allow_loopback: bool,
        allow_private_ips: bool,
    ) -> Result<(), IpcError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Some(exp) = jwt_exp_secs(&self.tokens.access_token)
            && now_secs.saturating_add(CODEX_REFRESH_SKEW_SECS) < exp
        {
            return Ok(());
        }
        let Some(refresh_tok) = self.tokens.refresh_token.clone() else {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "Codex access token expired and no refresh token is available; run `codex login`",
            ));
        };
        self.refresh_on_host(
            &refresh_tok,
            extra_redactor,
            allow_loopback,
            allow_private_ips,
        )
    }

    fn refresh_on_host(
        &mut self,
        refresh_token: &Zeroizing<String>,
        extra_redactor: Option<&SharedExtraRedactor>,
        allow_loopback: bool,
        allow_private_ips: bool,
    ) -> Result<(), IpcError> {
        // Hold an exclusive advisory lock on a sibling `.lock` file across the
        // refresh check, OAuth exchange, and atomic temp-file rename so
        // concurrent sessions cannot race on rotating refresh tokens.
        let _lock_guard = acquire_auth_refresh_lock(&self.config.host_auth_path)?;

        // Re-check on-disk auth.json under the lock: another process/session may
        // have already refreshed and persisted a fresh token while we waited.
        if let Ok((disk_tokens, disk_json)) = parse_codex_auth_file(&self.config.host_auth_path) {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if let Some(exp) = jwt_exp_secs(&disk_tokens.access_token)
                && now_secs.saturating_add(CODEX_REFRESH_SKEW_SECS) < exp
            {
                let new_red = build_codex_redactor(&disk_tokens)?;
                self.tokens = disk_tokens;
                self.raw_json = disk_json;
                self.redactor = new_red;
                if let Some(slot) = extra_redactor {
                    update_extra_redactor(slot, Some(Arc::clone(&self.redactor)));
                }
                return Ok(());
            }
        }

        let (is_tls, norm_auth, host, port, req_target) = parse_http_url(&self.config.refresh_url)?;
        if !is_tls {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "Codex token refresh URL must use https://",
            ));
        }
        let body_doc = Zeroizing::new(ZeroizingJsonValue(serde_json::json!({
            "client_id": self.config.client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token.as_str(),
        })));
        let body = Zeroizing::new(body_doc.0.to_string().into_bytes());
        drop(body_doc);

        let io_timeout = Duration::from_millis(self.config.refresh_timeout_ms.max(1));
        let explicit_loopback = explicit_native_loopback_literal(&host);
        let tcp = resolve_and_connect_pinned(
            &host,
            port,
            &norm_auth,
            io_timeout,
            allow_loopback,
            allow_private_ips,
            explicit_loopback,
        )?;
        let _ = tcp.set_read_timeout(Some(io_timeout));
        let _ = tcp.set_write_timeout(Some(io_timeout));
        let server_name = ServerName::try_from(host.clone()).map_err(|err| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                format!("invalid refresh TLS SNI host {host:?}: {err}"),
            )
        })?;
        let conn = ClientConnection::new(Arc::clone(&self.refresh_client_config), server_name)
            .map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("refresh TLS init failed: {err}"),
                )
            })?;
        let mut tls = StreamOwned::new(conn, tcp);
        let mut head = Zeroizing::new(Vec::with_capacity(256));
        let _ = write!(
            &mut *head,
            "POST {req_target} HTTP/1.1\r\nHost: {norm_auth}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        tls.write_all(&head).map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("refresh HTTP write failed: {err}"),
            )
        })?;
        drop(head);
        tls.write_all(&body).map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("refresh body write failed: {err}"),
            )
        })?;
        drop(body);
        tls.flush().map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("refresh flush failed: {err}"),
            )
        })?;
        let mut reader = BufReader::new(HttpIoStream::Tls(Box::new(tls)));
        let (status, _reason, _headers, framing) = read_response_head(&mut reader)?;
        let mut resp_bytes = Zeroizing::new(Vec::new());
        read_all_framing(&mut reader, framing, 1024 * 1024, &mut resp_bytes)?;
        if !(200..300).contains(&status) {
            let err_doc = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                .ok()
                .map(|v| Zeroizing::new(ZeroizingJsonValue(v)));
            let err_code = err_doc
                .as_ref()
                .and_then(|v| v.0.get("error").and_then(|e| e.as_str()).map(str::to_owned));
            let msg = match err_code.as_deref() {
                Some(code) => {
                    format!("Codex token refresh failed (HTTP {status}, error={code})")
                }
                None => format!("Codex token refresh failed (HTTP {status})"),
            };
            return Err(IpcError::new(IpcErrorCode::PolicyDenied, msg));
        }
        let parsed = Zeroizing::new(ZeroizingJsonValue(
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("Codex token refresh returned invalid JSON: {err}"),
                )
            })?,
        ));
        if let Some(new_at) = parsed
            .0
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            self.tokens.access_token = Zeroizing::new(new_at.to_owned());
        }
        if let Some(new_id) = parsed
            .0
            .get("id_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            self.tokens.id_token = Some(Zeroizing::new(new_id.to_owned()));
        }
        if let Some(new_rt) = parsed
            .0
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            self.tokens.refresh_token = Some(Zeroizing::new(new_rt.to_owned()));
        }
        drop(parsed);

        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.raw_json.0["last_refresh"] = serde_json::Value::String(format_unix_rfc3339(secs));

        // Update redactor BEFORE persisting so new tokens are scrubbed immediately.
        self.redactor = build_codex_redactor(&self.tokens)?;
        if let Some(slot) = extra_redactor {
            update_extra_redactor(slot, Some(Arc::clone(&self.redactor)));
        }

        // Reconstruct transient persist JSON inside a ZeroizingJsonValue so every
        // token string is zeroized immediately after serialization.
        let mut persist_doc = Zeroizing::new((*self.raw_json).clone());
        {
            let Some(tokens_map) = persist_doc
                .0
                .get_mut("tokens")
                .and_then(|v| v.as_object_mut())
            else {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "Codex auth.json missing tokens object during refresh",
                ));
            };
            tokens_map.insert(
                "access_token".to_owned(),
                serde_json::Value::String(self.tokens.access_token.as_str().to_owned()),
            );
            if let Some(rt) = &self.tokens.refresh_token {
                tokens_map.insert(
                    "refresh_token".to_owned(),
                    serde_json::Value::String(rt.as_str().to_owned()),
                );
            }
            if let Some(id) = &self.tokens.id_token {
                tokens_map.insert(
                    "id_token".to_owned(),
                    serde_json::Value::String(id.as_str().to_owned()),
                );
            }
            if let Some(acct) = &self.tokens.account_id {
                tokens_map.insert(
                    "account_id".to_owned(),
                    serde_json::Value::String(acct.as_str().to_owned()),
                );
            }
        }
        let serialized =
            Zeroizing::new(serde_json::to_vec_pretty(&persist_doc.0).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("failed to serialize refreshed Codex auth.json: {err}"),
                )
            })?);
        drop(persist_doc);

        // Atomic host-side persist using a randomized `create_new(true)` + `0o600`
        // temp file in the same directory, fsynced before rename.
        atomic_replace_private_file(&self.config.host_auth_path, &serialized)?;
        Ok(())
    }
}

/// [`HttpCredentialProvider`] plugin wrapping host-side ChatGPT Codex OAuth
/// token loading, atomic (`0o600`) host refresh, and capability-sentinel rules.
///
/// Secret reference keys:
/// - `"codex_oauth:access_token"` (alias `"codex:access_token"` / `"access_token"`)
/// - `"codex_oauth:account_id"` (alias `"codex:account_id"` / `"account_id"`)
pub struct CodexOAuthCredentialProvider {
    inner: Mutex<CodexAuthBroker>,
    allow_loopback: AtomicBool,
    allow_private_ips: AtomicBool,
}

impl fmt::Debug for CodexOAuthCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("CodexOAuthCredentialProvider")
            .field("provider_kind", &self.provider_kind())
            .field("broker", &*guard)
            .finish()
    }
}

impl CodexOAuthCredentialProvider {
    /// Load host `~/.codex/auth.json` according to `config`, scrubbing raw JSON
    /// and holding tokens strictly inside [`Zeroizing<String>`].
    pub fn load(config: CodexAuthConfig) -> Result<Self, IpcError> {
        let broker = CodexAuthBroker::load(config)?;
        Ok(Self {
            inner: Mutex::new(broker),
            allow_loopback: AtomicBool::new(false),
            allow_private_ips: AtomicBool::new(false),
        })
    }

    /// Configure the loopback/private-IP flags used during host-side OAuth
    /// token refresh requests (aligned with [`NetworkTlsPolicy`]).
    pub fn set_refresh_network_policy(&self, allow_loopback: bool, allow_private_ips: bool) {
        self.allow_loopback.store(allow_loopback, Ordering::SeqCst);
        self.allow_private_ips
            .store(allow_private_ips, Ordering::SeqCst);
    }

    /// Return the non-secret sentinel `auth.json` mount info for the guest.
    pub fn mount_info(&self) -> CodexAuthMountInfo {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.mount_info()
    }

    /// Return the normalized allowed authority (e.g. `"chatgpt.com"`).
    pub fn allowed_authority(&self) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.allowed_authority.clone()
    }

    /// Return the normalized allowed path prefix (e.g. `"/backend-api/codex/"`).
    pub fn allowed_path_prefix(&self) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.allowed_path_prefix.clone()
    }

    fn custom_root_certs_der(&self) -> Vec<Vec<u8>> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.custom_root_certs_der.clone()
    }

    /// Build the declarative [`HttpRule`] corresponding to this Codex OAuth plugin.
    pub fn to_http_rule(&self) -> Result<HttpRule, IpcError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rule = HttpRule {
            name: Some("codex_oauth".to_owned()),
            hosts: vec![guard.config.allowed_authority.clone()],
            path_prefixes: vec![guard.config.allowed_path_prefix.clone()],
            methods: vec![
                "GET".to_owned(),
                "HEAD".to_owned(),
                "POST".to_owned(),
                "PUT".to_owned(),
                "PATCH".to_owned(),
                "DELETE".to_owned(),
                "OPTIONS".to_owned(),
            ],
            max_response_bytes: None,
            approval: HttpApprovalMode::Auto,
            inject_headers: vec![
                HttpHeaderSecretRule::placeholder(
                    "Authorization",
                    guard.config.sentinel_token.clone(),
                    "codex_oauth:access_token",
                    "{secret}",
                ),
                HttpHeaderSecretRule::placeholder(
                    "ChatGPT-Account-ID",
                    guard.config.sentinel_account_id.clone(),
                    "codex_oauth:account_id",
                    "{secret}",
                ),
            ],
        };
        rule.normalized()
    }

    fn strip_prefix(secret_ref: &str) -> &str {
        secret_ref
            .strip_prefix("codex_oauth:")
            .or_else(|| secret_ref.strip_prefix("codex:"))
            .unwrap_or(secret_ref)
    }
}

impl HttpCredentialProvider for CodexOAuthCredentialProvider {
    fn provider_kind(&self) -> &'static str {
        "codex_oauth"
    }

    fn supports_ref(&self, secret_ref: &str) -> bool {
        matches!(
            Self::strip_prefix(secret_ref),
            "access_token" | "account_id"
        )
    }

    fn resolve_secret(&self, secret_ref: &str) -> Result<Zeroizing<String>, IpcError> {
        let key = Self::strip_prefix(secret_ref);
        let allow_loopback = self.allow_loopback.load(Ordering::SeqCst);
        let allow_private_ips = self.allow_private_ips.load(Ordering::SeqCst);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match key {
            "access_token" => {
                guard.ensure_fresh(None, allow_loopback, allow_private_ips)?;
                Ok(guard.tokens.access_token.clone())
            }
            "account_id" => guard.tokens.account_id.clone().ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    "codex account sentinel used but host auth.json has no account_id",
                )
            }),
            other => Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown codex_oauth secret_ref {other:?}"),
            )),
        }
    }

    fn extra_redaction_secrets(&self) -> Vec<secretspec::SecretBytes> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.redaction_secret_bytes()
    }
}

fn update_extra_redactor(slot: &SharedExtraRedactor, redactor: Option<Arc<Redactor>>) {
    let mut guard = slot
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = redactor;
}

struct AuthRefreshLock {
    _file: std::fs::File,
}

fn acquire_auth_refresh_lock(auth_path: &Path) -> Result<AuthRefreshLock, IpcError> {
    let parent = auth_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = auth_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("auth.json");
    let lock_path = parent.join(format!(".{file_name}.lock"));
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!(
                "failed to open Codex refresh lock {}: {err}",
                lock_path.display()
            ),
        )
    })?;
    file.lock().map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!(
                "failed to acquire Codex refresh lock {}: {err}",
                lock_path.display()
            ),
        )
    })?;
    Ok(AuthRefreshLock { _file: file })
}

fn write_private_new_file(path: &Path, data: &[u8]) -> Result<(), IpcError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!(
                "failed to create private temp file {}: {err}",
                path.display()
            ),
        )
    })?;
    if let Err(err) = f.write_all(data) {
        let _ = std::fs::remove_file(path);
        return Err(IpcError::new(
            IpcErrorCode::Internal,
            format!(
                "failed to write private temp file {}: {err}",
                path.display()
            ),
        ));
    }
    if let Err(err) = f.sync_all() {
        let _ = std::fs::remove_file(path);
        return Err(IpcError::new(
            IpcErrorCode::Internal,
            format!(
                "failed to fsync private temp file {}: {err}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn atomic_replace_private_file(target_path: &Path, data: &[u8]) -> Result<(), IpcError> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("auth.json");
    let suffix = try_random_hex(16)?;
    let tmp_path = parent.join(format!(".{stem}.{suffix}.tmp"));
    write_private_new_file(&tmp_path, data)?;
    std::fs::rename(&tmp_path, target_path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        IpcError::new(
            IpcErrorCode::Internal,
            format!("failed to replace Codex auth.json atomically: {err}"),
        )
    })?;
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn codex_tokens_to_secret_bytes(tokens: &CodexTokens) -> Vec<secretspec::SecretBytes> {
    let mut secrets: Vec<secretspec::SecretBytes> = Vec::with_capacity(4);
    if tokens.access_token.len() >= 8 {
        secrets.push(secretspec::SecretBytes::from_slice(
            tokens.access_token.as_bytes(),
        ));
    }
    if let Some(rt) = &tokens.refresh_token
        && rt.len() >= 8
    {
        secrets.push(secretspec::SecretBytes::from_slice(rt.as_bytes()));
    }
    if let Some(id) = &tokens.id_token
        && id.len() >= 8
    {
        secrets.push(secretspec::SecretBytes::from_slice(id.as_bytes()));
    }
    if let Some(acct) = &tokens.account_id
        && acct.len() >= 8
    {
        secrets.push(secretspec::SecretBytes::from_slice(acct.as_bytes()));
    }
    secrets
}

fn build_codex_redactor(tokens: &CodexTokens) -> Result<Arc<Redactor>, IpcError> {
    let secrets = codex_tokens_to_secret_bytes(tokens);
    let red = Redactor::try_from_secret_bytes(secrets).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("failed to build Codex secret redactor: {err}"),
        )
    })?;
    Ok(Arc::new(red))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
    }
    s
}

/// Fill `buf` strictly from the OS CSPRNG (`getrandom` via `ring::rand::SystemRandom`),
/// failing closed on error with zero predictable fallback.
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<(), IpcError> {
    if buf.is_empty() {
        return Ok(());
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.secure_random.fill(buf).map_err(|_| {
        IpcError::new(
            IpcErrorCode::Internal,
            "OS CSPRNG (getrandom) failed; refusing predictable fallback",
        )
    })
}

fn try_random_hex(num_bytes: usize) -> Result<String, IpcError> {
    let mut buf = Zeroizing::new(vec![0u8; num_bytes]);
    fill_os_random(&mut buf)?;
    Ok(encode_hex_lower(&buf))
}

#[cfg(test)]
fn try_random_hex_from_reader(reader: &mut dyn Read, num_bytes: usize) -> Result<String, IpcError> {
    let mut buf = Zeroizing::new(vec![0u8; num_bytes]);
    reader.read_exact(&mut buf).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("OS RNG read failed (refusing predictable fallback): {err}"),
        )
    })?;
    Ok(encode_hex_lower(&buf))
}

fn jwt_exp_secs(token: &str) -> Option<u64> {
    let seg = token.split('.').nth(1)?;
    let decoded = Zeroizing::new(B64_URL.decode(seg).ok()?);
    let val = Zeroizing::new(ZeroizingJsonValue(serde_json::from_slice(&decoded).ok()?));
    val.0.get("exp").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
    })
}

fn format_unix_rfc3339(secs: u64) -> String {
    // Civil date conversion (Howard Hinnant algorithm) — zero external deps.
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}+00:00")
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn normalize_authority_str(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("invalid HTTP authority {raw:?}"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[derive(Clone, Debug)]
struct ParsedHttpUrl {
    is_tls: bool,
    normalized_authority: String,
    stripped_authority: String,
    host: String,
    port: u16,
    norm_path: String,
    request_target: String,
}

impl ParsedHttpUrl {
    fn scheme(&self) -> &'static str {
        if self.is_tls { "https" } else { "http" }
    }

    fn canonical_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme(),
            self.stripped_authority,
            self.request_target
        )
    }
}

fn parse_http_url_detailed(url: &str) -> Result<ParsedHttpUrl, IpcError> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "URL contains control, whitespace, or backslash characters",
        ));
    }
    let (is_tls, rest, default_port) =
        if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
            (true, &url[8..], 443u16)
        } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
            (false, &url[7..], 80u16)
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
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "invalid IPv6 literal in URL",
            ));
        }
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
        let (h, port) = match normalized_authority.rsplit_once(':') {
            Some((h, p_str)) => {
                if h.contains(':') {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "unbracketed IPv6 or malformed port in URL",
                    ));
                }
                let port = p_str.parse::<u16>().map_err(|_| {
                    IpcError::new(IpcErrorCode::InvalidInput, "invalid numeric port in URL")
                })?;
                (h.to_owned(), port)
            }
            None => (normalized_authority.clone(), default_port),
        };
        if h.is_empty() || h.starts_with('.') || h.ends_with('.') || h.contains("..") {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "empty or malformed host in URL",
            ));
        }
        if is_obfuscated_ip_host(&h) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "non-canonical or obfuscated numeric IP host denied in URL",
            ));
        }
        (h, port)
    };
    if port == 0 {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "port 0 is forbidden in URL",
        ));
    }
    let (raw_path, query_opt) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query.as_str(), None),
    };
    let norm_path = validate_and_normalize_http_path(raw_path)?;
    let request_target = match query_opt {
        Some(q) => format!("{norm_path}?{q}"),
        None => norm_path.clone(),
    };
    let stripped_authority = strip_default_port(&normalized_authority, is_tls);
    Ok(ParsedHttpUrl {
        is_tls,
        normalized_authority,
        stripped_authority,
        host,
        port,
        norm_path,
        request_target,
    })
}

fn parse_http_url(url: &str) -> Result<(bool, String, String, u16, String), IpcError> {
    let parsed = parse_http_url_detailed(url)?;
    Ok((
        parsed.is_tls,
        parsed.normalized_authority,
        parsed.host,
        parsed.port,
        parsed.request_target,
    ))
}

fn resolve_redirect_url(current: &ParsedHttpUrl, location: &str) -> Result<String, IpcError> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "HTTP redirect Location header is empty or contains invalid characters",
        ));
    }
    let resolved = if (loc.len() >= 8 && loc[..8].eq_ignore_ascii_case("https://"))
        || (loc.len() >= 7 && loc[..7].eq_ignore_ascii_case("http://"))
    {
        loc.to_owned()
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("{}://{rest}", current.scheme())
    } else if loc.starts_with('/') {
        format!(
            "{}://{}{}",
            current.scheme(),
            current.stripped_authority,
            loc
        )
    } else {
        // Reject other schemes (`file:`, `gopher:`, `ftp:`, etc.) before relative resolution.
        let prefix = loc.split(['/', '?', '#']).next().unwrap_or("");
        if prefix.contains(':') {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "HTTP redirect Location uses unsupported URL scheme",
            ));
        }
        let base_dir = match current.norm_path.rfind('/') {
            Some(idx) => &current.norm_path[..=idx],
            None => "/",
        };
        format!(
            "{}://{}{}{}",
            current.scheme(),
            current.stripped_authority,
            base_dir,
            loc
        )
    };
    // Enforce no HTTPS -> HTTP downgrade on redirects (fail closed).
    let parsed_next = parse_http_url_detailed(&resolved)?;
    if current.is_tls && !parsed_next.is_tls {
        return Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            "HTTP redirect downgrade from https:// to http:// denied by policy",
        ));
    }
    Ok(resolved)
}

/// Step 3 helper: resolve DNS ONCE, enforce Gate 0 `SEC-02` IPv4+IPv6
/// (`to_ipv4_mapped()`) SSRF/IMDS/private/loopback policy, and return pinned
/// [`NetworkGrants`] + validated `SocketAddr`s WITHOUT opening a TCP socket yet.
fn resolve_and_pin_addrs(
    host: &str,
    port: u16,
    authority: &str,
    allow_loopback: bool,
    allow_private_ips: bool,
) -> Result<(NetworkGrants, Vec<SocketAddr>), IpcError> {
    let explicit_loopback = explicit_native_loopback_literal(host);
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
    validate_resolved_addrs_with_flags(
        authority,
        &resolved,
        allow_loopback,
        allow_private_ips,
        explicit_loopback,
    )
}

/// Connect strictly to already-pinned validated `SocketAddr`s without ever
/// re-resolving DNS, returning both the connected `TcpStream` and connected `IpAddr`.
fn connect_pinned_addrs(
    authority: &str,
    grants: &NetworkGrants,
    pinned: &[SocketAddr],
    timeout: Duration,
) -> Result<(TcpStream, IpAddr), IpcError> {
    let mut last_err = None;
    for &addr in pinned {
        if !grants.permits(addr, NetworkOperation::TcpConnect) {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!("NetworkGrants denied TcpConnect to pinned endpoint {addr}"),
            ));
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => return Ok((sock, addr.ip())),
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

fn strip_default_port(authority: &str, is_tls: bool) -> String {
    let suffix = if is_tls { ":443" } else { ":80" };
    authority
        .strip_suffix(suffix)
        .unwrap_or(authority)
        .to_owned()
}

fn decode_bounded_base64_body(b64: &str, max_bytes: usize) -> Result<Vec<u8>, IpcError> {
    let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4);
    if b64.len() > max_b64_len {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("HTTP request body exceeds maximum size ({max_bytes} bytes)"),
        ));
    }
    if b64.len() % 4 == 0 && !b64.is_empty() {
        let pad = b64
            .as_bytes()
            .iter()
            .rev()
            .take(2)
            .take_while(|&&b| b == b'=')
            .count();
        let exact_est = (b64.len() / 4).saturating_mul(3).saturating_sub(pad);
        if exact_est > max_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!("HTTP request body exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
    }
    let decoded = B64_STD.decode(b64).map_err(|err| {
        IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("invalid base64 HTTP request body: {err}"),
        )
    })?;
    if decoded.len() > max_bytes {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            format!("HTTP request body exceeds maximum size ({max_bytes} bytes)"),
        ));
    }
    Ok(decoded)
}

fn build_rustls_client_config(
    use_native_roots: bool,
    custom_roots_der: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, IpcError> {
    let mut root_store = RootCertStore::empty();
    if use_native_roots {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
    }
    for der in custom_roots_der {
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
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            IpcError::new(
                IpcErrorCode::Internal,
                format!("rustls protocol configuration failed: {err}"),
            )
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // Force HTTP/1.1 ALPN so chunked SSE endpoints (e.g., Cloudflare / chatgpt.com)
    // negotiate HTTP/1.1 framing cleanly.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

enum HttpIoStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for HttpIoStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpIoStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum BodyFraming {
    Empty,
    ContentLength {
        remaining: u64,
    },
    Chunked {
        remaining_in_chunk: u64,
        saw_zero: bool,
    },
    UntilEof,
}

pub(crate) type HttpResponseHead = (u16, String, Vec<(String, String)>, BodyFraming);

pub(crate) fn read_response_head<R: BufRead>(reader: &mut R) -> Result<HttpResponseHead, IpcError> {
    let mut total_header_bytes = 0usize;
    let mut interim_count = 0usize;

    let (status, reason, headers, content_length, is_chunked) = loop {
        let Some(status_line) = read_line_bounded(reader, MAX_HTTP_LINE_BYTES)? else {
            return Err(IpcError::new(
                IpcErrorCode::Internal,
                "empty HTTP response from peer",
            ));
        };
        total_header_bytes = total_header_bytes.saturating_add(status_line.len());
        if total_header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "HTTP response headers exceeded maximum size ({MAX_HTTP_HEADER_BYTES} bytes)"
                ),
            ));
        }
        let trimmed_status = status_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed_status.splitn(3, ' ');
        let http_ver = parts.next().unwrap_or("");
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&code| (100..=599).contains(&code) && http_ver.starts_with("HTTP/1."))
            .ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("malformed HTTP status line: {trimmed_status:?}"),
                )
            })?;
        let reason = parts.next().unwrap_or("").trim().to_owned();

        let mut headers = Vec::new();
        let mut content_length: Option<u64> = None;
        let mut is_chunked = false;
        let mut header_count = 0usize;
        loop {
            let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES)?.ok_or_else(|| {
                IpcError::new(IpcErrorCode::Internal, "truncated HTTP response headers")
            })?;
            total_header_bytes = total_header_bytes.saturating_add(line.len());
            if total_header_bytes > MAX_HTTP_HEADER_BYTES {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!(
                        "HTTP response headers exceeded maximum size ({MAX_HTTP_HEADER_BYTES} bytes)"
                    ),
                ));
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_HTTP_HEADER_COUNT {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!("HTTP response header count exceeded max ({MAX_HTTP_HEADER_COUNT})"),
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let Some((name, val)) = trimmed.split_once(':') else {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "malformed HTTP response header",
                ));
            };
            if validate_http_header_name(name).is_err()
                || contains_invalid_header_value_byte(val.as_bytes())
            {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "invalid HTTP response header",
                ));
            }
            let name = name.to_owned();
            let val = val.trim_matches([' ', '\t']).to_owned();
            if name.eq_ignore_ascii_case("content-length") {
                if !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "invalid Content-Length",
                    ));
                }
                let parsed = val.parse::<u64>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::Internal,
                        format!("malformed Content-Length header: {val:?}"),
                    )
                })?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "conflicting duplicate Content-Length headers",
                    ));
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "unsupported Transfer-Encoding",
                    ));
                }
                is_chunked = true;
                // Strip Transfer-Encoding because HostHttpBroker dechunks incrementally.
                continue;
            }
            headers.push((name, val));
        }

        // Skip HTTP 1xx interim responses (100 Continue, 102 Processing, 103 Early Hints, etc.)
        // except 101 Switching Protocols, up to a strict cap.
        if (100..200).contains(&status) && status != 101 {
            interim_count += 1;
            if interim_count > MAX_HTTP_INTERIM_RESPONSES {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!(
                        "too many HTTP 1xx interim responses (max={MAX_HTTP_INTERIM_RESPONSES})"
                    ),
                ));
            }
            continue;
        }
        break (status, reason, headers, content_length, is_chunked);
    };

    let framing = if is_chunked {
        if content_length.is_some() {
            return Err(IpcError::new(
                IpcErrorCode::Internal,
                "ambiguous HTTP response framing",
            ));
        }
        BodyFraming::Chunked {
            remaining_in_chunk: 0,
            saw_zero: false,
        }
    } else if let Some(cl) = content_length {
        if cl == 0 {
            BodyFraming::Empty
        } else {
            BodyFraming::ContentLength { remaining: cl }
        }
    } else {
        BodyFraming::UntilEof
    };

    Ok((status, reason, headers, framing))
}

fn read_all_framing<R: BufRead>(
    reader: &mut R,
    mut framing: BodyFraming,
    max_bytes: u64,
    out: &mut Vec<u8>,
) -> Result<(), IpcError> {
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let (n, eof) = read_one_chunk(reader, &mut framing, &mut *buf)?;
        if out.len() as u64 + n as u64 > max_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "HTTP response body exceeded configured max_response_bytes",
            ));
        }
        out.extend_from_slice(&buf[..n]);
        if eof {
            return Ok(());
        }
    }
}

/// Read at most one streaming chunk without waiting for subsequent chunked frames.
pub(crate) fn read_one_chunk<R: BufRead>(
    reader: &mut R,
    framing: &mut BodyFraming,
    buf: &mut [u8],
) -> Result<(usize, bool), IpcError> {
    match framing {
        BodyFraming::Empty => Ok((0, true)),
        BodyFraming::ContentLength { remaining } => {
            if *remaining == 0 {
                return Ok((0, true));
            }
            let want = buf
                .len()
                .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
            let n = reader.read(&mut buf[..want]).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP response body read failed: {err}"),
                )
            })?;
            if n == 0 {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    format!(
                        "truncated HTTP response body (unexpected EOF with {remaining} bytes remaining)"
                    ),
                ));
            }
            *remaining -= n as u64;
            Ok((n, *remaining == 0))
        }
        BodyFraming::Chunked {
            remaining_in_chunk,
            saw_zero,
        } => {
            if *saw_zero {
                return Ok((0, true));
            }
            while *remaining_in_chunk == 0 {
                let Some(size_line) = read_line_bounded(reader, MAX_HTTP_LINE_BYTES)? else {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "truncated chunked HTTP response (unexpected EOF reading chunk size)",
                    ));
                };
                let hex = size_line.trim().split(';').next().unwrap_or("").trim();
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "invalid HTTP chunk size",
                    ));
                }
                let chunk_len = u64::from_str_radix(hex, 16).map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::Internal,
                        format!("invalid HTTP chunk size header: {hex:?}"),
                    )
                })?;
                if chunk_len == 0 {
                    // Consume optional trailer headers up to strict line/byte caps.
                    let mut trailer_bytes = 0usize;
                    let mut trailer_lines = 0usize;
                    loop {
                        let trailer =
                            read_line_bounded(reader, MAX_HTTP_LINE_BYTES)?.ok_or_else(|| {
                                IpcError::new(
                                    IpcErrorCode::Internal,
                                    "truncated HTTP chunk trailers",
                                )
                            })?;
                        trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                        if trailer_bytes > MAX_HTTP_TRAILER_BYTES {
                            return Err(IpcError::new(
                                IpcErrorCode::QuotaExceeded,
                                format!(
                                    "HTTP chunked trailers exceeded max size ({MAX_HTTP_TRAILER_BYTES} bytes)"
                                ),
                            ));
                        }
                        if trailer == "\r\n" || trailer == "\n" {
                            break;
                        }
                        trailer_lines += 1;
                        if trailer_lines > MAX_HTTP_TRAILER_LINES {
                            return Err(IpcError::new(
                                IpcErrorCode::QuotaExceeded,
                                format!(
                                    "HTTP chunked trailer count exceeded max ({MAX_HTTP_TRAILER_LINES})"
                                ),
                            ));
                        }
                    }
                    *saw_zero = true;
                    return Ok((0, true));
                }
                *remaining_in_chunk = chunk_len;
            }
            let want = buf
                .len()
                .min(usize::try_from(*remaining_in_chunk).unwrap_or(usize::MAX));
            let n = reader.read(&mut buf[..want]).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP chunk payload read failed: {err}"),
                )
            })?;
            if n == 0 {
                return Err(IpcError::new(
                    IpcErrorCode::Internal,
                    "truncated chunked HTTP response (unexpected EOF in chunk payload)",
                ));
            }
            *remaining_in_chunk -= n as u64;
            if *remaining_in_chunk == 0 {
                // Consume bounded trailing CRLF (or LF) terminating this chunk.
                if !matches!(
                    read_line_bounded(reader, 16)?.as_deref(),
                    Some("\r\n" | "\n")
                ) {
                    return Err(IpcError::new(
                        IpcErrorCode::Internal,
                        "malformed HTTP chunk terminator",
                    ));
                }
            }
            Ok((n, false))
        }
        BodyFraming::UntilEof => {
            let n = reader.read(buf).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP response body read failed: {err}"),
                )
            })?;
            if n == 0 {
                Ok((0, true))
            } else {
                Ok((n, false))
            }
        }
    }
}

struct ActiveHttpStream {
    reader: BufReader<HttpIoStream>,
    framing: BodyFraming,
    base_stream: RedactionStream,
    extra_stream: Option<RedactionStream>,
    total_read: u64,
    max_response_bytes: u64,
    audit_id: u64,
    timeout: Duration,
    opened_epoch: u64,
    turn_id: Option<u64>,
    redacted_bytes: u64,
}

impl ActiveHttpStream {
    fn scrub_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) {
        if let Some(extra) = &mut self.extra_stream {
            let mut mid = Vec::with_capacity(input.len());
            self.base_stream.write_chunk(input, &mut mid);
            extra.write_chunk(&mid, out);
        } else {
            self.base_stream.write_chunk(input, out);
        }
    }

    fn scrub_finish(&mut self, out: &mut Vec<u8>) {
        if let Some(extra) = &mut self.extra_stream {
            let mut mid = Vec::new();
            self.base_stream.finish(&mut mid);
            extra.write_chunk(&mid, out);
            extra.finish(out);
        } else {
            self.base_stream.finish(out);
        }
    }
}

#[derive(Clone, Debug)]
struct PlannedHeaderAction {
    header_name: String,
    secret_ref: String,
    value_template: String,
    placeholder: Option<String>,
}

/// Host-mediated streaming HTTP/1.1 + `rustls` broker with declarative per-route
/// [`HttpRule`] policies, generic [`HttpCredentialProvider`] plugins
/// (`secretspec >= 0.22`, zeroized memory, and [`CodexOAuthCredentialProvider`]),
/// interactive [`HttpApprovalCallback`] support, automatic [`RedactionStream`]
/// secret registration, structured egress audit logging, and permission
/// introspection.
pub struct HostHttpBroker {
    policy: NetworkTlsPolicy,
    client_config: Option<Arc<ClientConfig>>,
    base_redactor: Arc<Redactor>,
    extra_redactor: SharedExtraRedactor,
    compiled_rules: Vec<CompiledHttpRule>,
    rules_view: Vec<HttpRule>,
    credential_providers: Vec<Arc<dyn HttpCredentialProvider>>,
    codex_provider: Option<Arc<CodexOAuthCredentialProvider>>,
    codex_rule: Option<CompiledHttpRule>,
    approval_callback: Option<HttpApprovalCallback>,
    global_max_response_bytes: Option<u64>,
    rule_redaction_secrets: Vec<secretspec::SecretBytes>,
    audit_log: Vec<HttpEgressAuditEntry>,
    audit_ids: Vec<u64>,
    next_audit_id: u64,
    pre_codex_policy: Option<NetworkTlsPolicy>,
    pre_codex_client_config: Option<Option<Arc<ClientConfig>>>,
    pre_rules_policy: Option<NetworkTlsPolicy>,
    pre_rules_client_config: Option<Option<Arc<ClientConfig>>>,
    streams: BTreeMap<i64, ActiveHttpStream>,
    detached_streams: BTreeMap<i64, DetachedStreamControl>,
    terminated_streams: BTreeMap<i64, IpcError>,
    terminated_order: std::collections::VecDeque<i64>,
    // Cloned into each attached Component host so calls queued before a
    // policy change cannot finish under a later grant, even across Stores.
    policy_epoch: Arc<AtomicU64>,
    revoked_before: i64,
    next_handle: i64,
}

impl fmt::Debug for HostHttpBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostHttpBroker")
            .field("tls_mode", &self.policy.tls_mode.as_str())
            .field("allowed_hosts", &self.policy.allowed_hosts)
            .field("allow_loopback", &self.policy.allow_loopback)
            .field("allow_private_ips", &self.policy.allow_private_ips)
            .field("rule_count", &self.rules_view.len())
            .field("codex_auth_enabled", &self.codex_provider.is_some())
            .field(
                "approval_callback_registered",
                &self.approval_callback.is_some(),
            )
            .field("audit_entry_count", &self.audit_log.len())
            .field("active_streams", &self.active_count())
            .finish()
    }
}

fn build_combined_extra_redactor(
    codex_provider: Option<&Arc<CodexOAuthCredentialProvider>>,
    rule_secrets: &[secretspec::SecretBytes],
) -> Result<Option<Arc<Redactor>>, IpcError> {
    let mut combined: Vec<secretspec::SecretBytes> = Vec::new();
    if let Some(codex) = codex_provider {
        combined.extend(codex.extra_redaction_secrets());
    }
    combined.extend(rule_secrets.iter().cloned());
    if combined.is_empty() {
        return Ok(None);
    }
    let red = Redactor::try_from_secret_bytes(combined).map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("failed to build broker secret redactor: {err}"),
        )
    })?;
    Ok(Some(Arc::new(red)))
}

const MAX_TERMINATED_STREAM_TOMBSTONES: usize = 1024;

impl HostHttpBroker {
    pub fn new(
        policy: NetworkTlsPolicy,
        base_redactor: Arc<Redactor>,
        extra_redactor: SharedExtraRedactor,
    ) -> Result<Self, IpcError> {
        let client_config = if policy.allows_host_rustls() {
            Some(build_rustls_client_config(
                policy.use_native_roots,
                &policy.custom_root_certs_der,
            )?)
        } else {
            None
        };
        Ok(Self {
            policy,
            client_config,
            base_redactor,
            extra_redactor,
            compiled_rules: Vec::new(),
            rules_view: Vec::new(),
            credential_providers: Vec::new(),
            codex_provider: None,
            codex_rule: None,
            approval_callback: None,
            global_max_response_bytes: None,
            rule_redaction_secrets: Vec::new(),
            audit_log: Vec::new(),
            audit_ids: Vec::new(),
            next_audit_id: 1,
            pre_codex_policy: None,
            pre_codex_client_config: None,
            pre_rules_policy: None,
            pre_rules_client_config: None,
            streams: BTreeMap::new(),
            detached_streams: BTreeMap::new(),
            terminated_streams: BTreeMap::new(),
            terminated_order: std::collections::VecDeque::new(),
            policy_epoch: Arc::default(),
            revoked_before: 1,
            next_handle: 1,
        })
    }

    pub(crate) fn policy_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.policy_epoch)
    }

    fn active_count(&self) -> usize {
        self.streams.len() + self.detached_streams.len()
    }

    fn record_terminated_stream(&mut self, handle: i64, err: IpcError) {
        if self.terminated_streams.insert(handle, err).is_some() {
            return;
        }
        self.terminated_order.push_back(handle);
        if self.terminated_order.len() > MAX_TERMINATED_STREAM_TOMBSTONES
            && let Some(oldest) = self.terminated_order.pop_front()
        {
            self.terminated_streams.remove(&oldest);
        }
    }

    pub fn policy(&self) -> &NetworkTlsPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: NetworkTlsPolicy) -> Result<(), IpcError> {
        let client_config = if policy.allows_host_rustls() {
            Some(build_rustls_client_config(
                policy.use_native_roots,
                &policy.custom_root_certs_der,
            )?)
        } else {
            None
        };
        self.revoke_active_streams("HTTP policy revoked");
        if let Some(codex) = &self.codex_provider {
            codex.set_refresh_network_policy(policy.allow_loopback, policy.allow_private_ips);
        }
        self.policy = policy;
        self.client_config = client_config;
        self.pre_codex_policy = None;
        self.pre_codex_client_config = None;
        self.pre_rules_policy = None;
        self.pre_rules_client_config = None;
        Ok(())
    }

    /// Configure an optional global streaming response byte ceiling enforced
    /// on top of per-request and per-rule caps.
    pub fn set_global_max_response_bytes(
        &mut self,
        max_bytes: Option<u64>,
    ) -> Result<(), IpcError> {
        if let Some(cap) = max_bytes {
            if cap == 0 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "global max_response_bytes must be >= 1",
                ));
            }
            if cap > HARD_MAX_HTTP_RESPONSE_BYTES {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "global max_response_bytes ({cap}) exceeds hard ceiling ({HARD_MAX_HTTP_RESPONSE_BYTES})"
                    ),
                ));
            }
        }
        self.global_max_response_bytes = max_bytes;
        Ok(())
    }

    /// Validate and append a single declarative [`HttpRule`].
    ///
    /// Does not modify [`NetworkTlsPolicy::tls_mode`]; see [`Self::enable_rules`]
    /// for atomic `Disabled -> HostRustls` upgrade.
    pub fn add_rule(&mut self, rule: HttpRule) -> Result<(), IpcError> {
        let compiled = CompiledHttpRule::compile(rule, false)?;
        self.revoke_active_streams("HTTP policy revoked");
        self.rules_view.push(compiled.rule.clone());
        self.compiled_rules.push(compiled);
        Ok(())
    }

    /// Atomically validate and replace all declarative [`HttpRule`]s without
    /// altering [`NetworkTlsPolicy::tls_mode`]. Leaves existing rules untouched
    /// on any validation error.
    pub fn set_rules(&mut self, rules: Vec<HttpRule>) -> Result<(), IpcError> {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut normalized = Vec::with_capacity(rules.len());
        for rule in rules {
            let c = CompiledHttpRule::compile(rule, false)?;
            normalized.push(c.rule.clone());
            compiled.push(c);
        }
        self.revoke_active_streams("HTTP policy revoked");
        self.compiled_rules = compiled;
        self.rules_view = normalized;
        Ok(())
    }

    /// Atomically validate and install declarative [`HttpRule`]s AND upgrade
    /// [`TlsStackMode::Disabled`] -> [`TlsStackMode::HostRustls`] (or
    /// [`TlsStackMode::GuestOpenSsl`] -> [`TlsStackMode::DualStack`]) when
    /// `rules` is non-empty.
    ///
    /// Leaves `self` completely untouched on any validation or TLS init error.
    pub fn enable_rules(&mut self, rules: Vec<HttpRule>) -> Result<(), IpcError> {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut normalized = Vec::with_capacity(rules.len());
        for rule in rules {
            let c = CompiledHttpRule::compile(rule, false)?;
            normalized.push(c.rule.clone());
            compiled.push(c);
        }
        if compiled.is_empty() {
            self.clear_rules();
            return Ok(());
        }
        let mut upgraded = self.policy.clone();
        upgraded.tls_mode = match upgraded.tls_mode {
            TlsStackMode::Disabled => TlsStackMode::HostRustls,
            TlsStackMode::GuestOpenSsl => TlsStackMode::DualStack,
            other => other,
        };
        let new_client_config = if self.client_config.is_some()
            && upgraded.use_native_roots == self.policy.use_native_roots
            && upgraded.custom_root_certs_der == self.policy.custom_root_certs_der
        {
            self.client_config.clone()
        } else {
            Some(build_rustls_client_config(
                upgraded.use_native_roots,
                &upgraded.custom_root_certs_der,
            )?)
        };
        self.revoke_active_streams("HTTP policy revoked");
        if self.pre_rules_policy.is_none() {
            self.pre_rules_policy = Some(self.policy.clone());
            self.pre_rules_client_config = Some(self.client_config.clone());
        }
        self.policy = upgraded;
        self.client_config = new_client_config;
        self.compiled_rules = compiled;
        self.rules_view = normalized;
        Ok(())
    }

    /// Remove all declarative [`HttpRule`]s and restore any pre-rules
    /// [`NetworkTlsPolicy`] snapshotted by [`Self::enable_rules`] (unless Codex
    /// auth is still enabled).
    pub fn clear_rules(&mut self) {
        self.revoke_active_streams("HTTP policy revoked");
        self.compiled_rules.clear();
        self.rules_view.clear();
        if self.codex_provider.is_none()
            && let Some(prev) = self.pre_rules_policy.take()
        {
            self.policy = prev;
            self.client_config = self.pre_rules_client_config.take().unwrap_or(None);
        } else {
            self.pre_rules_policy = None;
            self.pre_rules_client_config = None;
        }
    }

    /// Return the normalized active declarative [`HttpRule`]s (excluding the
    /// implicit Codex OAuth plugin rule; see [`Self::describe_permissions`] for
    /// the unified permission view).
    pub fn rules(&self) -> &[HttpRule] {
        &self.rules_view
    }

    /// Register a host-side [`HttpCredentialProvider`] plugin (such as
    /// [`SecretSpecCredentialProvider`], [`StaticMemoryCredentialProvider`], or
    /// [`CodexOAuthCredentialProvider`]).
    /// Register already-held values for redaction before the first callback.
    /// No lookup or resolution of a credential occurs during registration.
    pub fn register_credential_provider(
        &mut self,
        provider: Arc<dyn HttpCredentialProvider>,
    ) -> Result<(), IpcError> {
        let patterns = provider.extra_redaction_secrets();
        if !patterns.is_empty() {
            self.register_redaction_secrets(&[], patterns)?;
        }
        self.credential_providers.push(provider);
        Ok(())
    }

    /// Remove all explicitly registered [`HttpCredentialProvider`] plugins.
    pub fn clear_credential_providers(&mut self) {
        self.credential_providers.clear();
    }

    /// Register an interactive approval callback invoked for matched rules
    /// whose `approval` is [`HttpApprovalMode::Prompt`].
    pub fn set_approval_callback(&mut self, callback: HttpApprovalCallback) {
        self.approval_callback = Some(callback);
    }

    /// Clear the registered interactive approval callback (causing any
    /// [`HttpApprovalMode::Prompt`] rule to fail closed).
    pub fn clear_approval_callback(&mut self) {
        self.approval_callback = None;
    }

    /// Return the structured non-secret egress audit log recorded by this broker.
    pub fn audit_log(&self) -> &[HttpEgressAuditEntry] {
        &self.audit_log
    }

    /// Return the structured egress audit log serialized as JSON.
    pub fn audit_log_json(&self) -> String {
        serde_json::to_string(&self.audit_log).unwrap_or_else(|_| "[]".to_owned())
    }

    /// Clear retained egress audit log entries.
    pub fn clear_audit_log(&mut self) {
        self.audit_log.clear();
        self.audit_ids.clear();
    }

    /// Return a clone of the shared dynamic [`SharedExtraRedactor`] slot so
    /// session stdout/stderr pipelines automatically redact every broker-resolved secret.
    pub fn extra_redactor(&self) -> SharedExtraRedactor {
        Arc::clone(&self.extra_redactor)
    }

    /// Return the current compiled dynamic [`Redactor`], if any broker secrets
    /// have been registered.
    pub fn current_extra_redactor(&self) -> Option<Arc<Redactor>> {
        self.extra_redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Return a clean JSON-serializable permission summary listing all active
    /// [`HttpRule`]s (including the Codex OAuth plugin rule if enabled),
    /// credential provider kinds, approval callback status, and audit count,
    /// with ZERO secret values and ZERO raw sentinel tokens.
    pub fn describe_permissions(&self) -> HttpPermissionsSummary {
        let mut rules: Vec<HttpRulePermissionSummary> = self
            .rules_view
            .iter()
            .map(HttpRule::permission_summary)
            .collect();
        if let Some(codex_rule) = &self.codex_rule {
            rules.push(codex_rule.rule.permission_summary());
        }
        let mut credential_providers: Vec<String> = self
            .credential_providers
            .iter()
            .map(|p| p.provider_kind().to_owned())
            .collect();
        if self.codex_provider.is_some() && !credential_providers.iter().any(|k| k == "codex_oauth")
        {
            credential_providers.push("codex_oauth".to_owned());
        }
        HttpPermissionsSummary {
            tls_mode: self.policy.tls_mode.as_str().to_owned(),
            allow_http_plaintext: self.policy.allow_http_plaintext,
            allow_loopback: self.policy.allow_loopback,
            allow_private_ips: self.policy.allow_private_ips,
            max_redirects: self.policy.max_redirects,
            default_max_response_bytes: self
                .global_max_response_bytes
                .unwrap_or(DEFAULT_MAX_HTTP_RESPONSE_BYTES),
            legacy_allowed_hosts: self.policy.allowed_hosts.iter().cloned().collect(),
            rules,
            credential_providers,
            approval_callback_registered: self.approval_callback.is_some(),
            codex_plugin_enabled: self.codex_provider.is_some(),
            audit_entry_count: self.audit_log.len(),
            active_streams: self.active_count(),
        }
    }

    /// Serialize [`Self::describe_permissions`] to JSON.
    pub fn describe_permissions_json(&self) -> String {
        serde_json::to_string(&self.describe_permissions()).unwrap_or_else(|_| "{}".to_owned())
    }

    pub fn policy_json(&self) -> String {
        let hosts: Vec<&str> = self
            .policy
            .allowed_hosts
            .iter()
            .map(String::as_str)
            .collect();
        let codex_auth_authority = self.codex_provider.as_ref().map(|c| c.allowed_authority());
        let codex_path_prefix = self
            .codex_provider
            .as_ref()
            .map(|c| c.allowed_path_prefix());
        serde_json::json!({
            "mode": self.policy.tls_mode.as_str(),
            "allows_host_rustls": self.policy.allows_host_rustls(),
            "allows_guest_openssl": self.policy.allows_guest_openssl(),
            "allow_http_plaintext": self.policy.allow_http_plaintext,
            "allow_loopback": self.policy.allow_loopback,
            "allow_private_ips": self.policy.allow_private_ips,
            "allowed_hosts": hosts,
            "max_redirects": self.policy.max_redirects,
            "connect_timeout_ms": self.policy.connect_timeout_ms,
            "request_timeout_ms": self.policy.request_timeout_ms,
            "codex_auth_enabled": self.codex_provider.is_some(),
            "codex_allowed_authority": codex_auth_authority,
            "codex_allowed_path_prefix": codex_path_prefix,
            "http_rules_count": self.rules_view.len(),
            "audit_entry_count": self.audit_log.len(),
            "active_streams": self.active_count(),
        })
        .to_string()
    }

    /// Atomically enable Codex OAuth brokering via [`CodexOAuthCredentialProvider`]
    /// AND upgrade the broker's [`NetworkTlsPolicy`] to allow the Codex authority.
    ///
    /// If loading `auth.json` or building the TLS configuration fails, `self`
    /// is left completely unchanged (zero partial policy mutations). Calling
    /// [`Self::disable_codex_auth`] atomically revokes Codex auth, updates the
    /// secondary redactor, and restores the exact pre-Codex [`NetworkTlsPolicy`].
    pub fn enable_codex_auth(
        &mut self,
        config: CodexAuthConfig,
    ) -> Result<CodexAuthMountInfo, IpcError> {
        let provider = Arc::new(CodexOAuthCredentialProvider::load(config)?);
        let codex_rule = CompiledHttpRule::compile(provider.to_http_rule()?, true)?;
        let baseline = self
            .pre_codex_policy
            .clone()
            .unwrap_or_else(|| self.policy.clone());
        let mut upgraded = baseline;
        upgraded.tls_mode = match upgraded.tls_mode {
            TlsStackMode::Disabled => TlsStackMode::HostRustls,
            TlsStackMode::GuestOpenSsl => TlsStackMode::DualStack,
            other => other,
        };
        upgraded = upgraded.allow_host(provider.allowed_authority())?;
        for der in provider.custom_root_certs_der() {
            if !upgraded.custom_root_certs_der.contains(&der) {
                upgraded = upgraded.with_custom_root_der(der);
            }
        }
        let new_client_config =
            build_rustls_client_config(upgraded.use_native_roots, &upgraded.custom_root_certs_der)?;
        provider.set_refresh_network_policy(upgraded.allow_loopback, upgraded.allow_private_ips);
        let combined_red =
            build_combined_extra_redactor(Some(&provider), &self.rule_redaction_secrets)?;
        let info = provider.mount_info();

        // Infallible atomic commit: update redactor, snapshot prior policy, swap in new state.
        self.revoke_active_streams("HTTP policy revoked");
        update_extra_redactor(&self.extra_redactor, combined_red);
        if self.pre_codex_policy.is_none() {
            self.pre_codex_policy = Some(self.policy.clone());
            self.pre_codex_client_config = Some(self.client_config.clone());
        }
        self.policy = upgraded;
        self.client_config = Some(new_client_config);
        self.codex_provider = Some(provider);
        self.codex_rule = Some(codex_rule);
        Ok(info)
    }

    /// Atomically configure Codex OAuth brokering without altering the caller's
    /// existing [`NetworkTlsPolicy`]. Leaves `self` untouched on any error.
    pub fn configure_codex_auth(
        &mut self,
        config: CodexAuthConfig,
    ) -> Result<CodexAuthMountInfo, IpcError> {
        let provider = Arc::new(CodexOAuthCredentialProvider::load(config)?);
        let codex_rule = CompiledHttpRule::compile(provider.to_http_rule()?, true)?;
        provider
            .set_refresh_network_policy(self.policy.allow_loopback, self.policy.allow_private_ips);
        let combined_red =
            build_combined_extra_redactor(Some(&provider), &self.rule_redaction_secrets)?;
        let info = provider.mount_info();
        update_extra_redactor(&self.extra_redactor, combined_red);
        self.codex_provider = Some(provider);
        self.codex_rule = Some(codex_rule);
        Ok(info)
    }

    /// Atomically disable Codex OAuth brokering, zeroize in-memory tokens,
    /// rebuild/clear the secondary redactor, and restore any pre-Codex
    /// [`NetworkTlsPolicy`] snapshotted by [`Self::enable_codex_auth`].
    pub fn disable_codex_auth(&mut self) {
        self.codex_provider = None;
        self.codex_rule = None;
        self.revoke_active_streams("HTTP policy revoked");
        let combined_red = build_combined_extra_redactor(None, &self.rule_redaction_secrets)
            .ok()
            .flatten();
        update_extra_redactor(&self.extra_redactor, combined_red);
        if let Some(prev_policy) = self.pre_codex_policy.take() {
            self.policy = prev_policy;
            self.client_config = self.pre_codex_client_config.take().unwrap_or(None);
        } else {
            self.pre_codex_client_config = None;
        }
    }

    fn scrub_str_with_redactors(&self, s: &str, extra_red: Option<&Arc<Redactor>>) -> String {
        let b = self.base_redactor.redact_bytes(s.as_bytes());
        let b = if let Some(er) = extra_red {
            er.redact_bytes(&b)
        } else {
            b
        };
        String::from_utf8_lossy(&b).into_owned()
    }

    fn scrub_str_current(&self, s: &str) -> String {
        let extra = self.current_extra_redactor();
        self.scrub_str_with_redactors(s, extra.as_ref())
    }

    fn record_audit(&mut self, mut entry: HttpEgressAuditEntry) -> u64 {
        let extra = self.current_extra_redactor();
        entry.path = self.scrub_str_with_redactors(&entry.path, extra.as_ref());
        if let Some(reason) = &entry.deny_reason {
            entry.deny_reason = Some(self.scrub_str_with_redactors(reason, extra.as_ref()));
        }
        if self.audit_log.len() >= MAX_HTTP_AUDIT_LOG_ENTRIES {
            let drop_n = MAX_HTTP_AUDIT_LOG_ENTRIES / 4;
            self.audit_log.drain(..drop_n);
            self.audit_ids.drain(..drop_n);
        }
        let id = self.next_audit_id;
        self.next_audit_id = self.next_audit_id.saturating_add(1);
        self.audit_log.push(entry);
        self.audit_ids.push(id);
        id
    }

    fn update_audit_stream_progress(
        &mut self,
        audit_id: u64,
        response_bytes: u64,
        deny_reason: Option<String>,
    ) {
        if let Some(pos) = self.audit_ids.iter().rposition(|&id| id == audit_id) {
            self.audit_log[pos].response_bytes = response_bytes;
            if let Some(reason) = deny_reason {
                let extra = self.current_extra_redactor();
                let scrubbed = self.scrub_str_with_redactors(&reason, extra.as_ref());
                self.audit_log[pos].deny_reason = Some(scrubbed);
            }
        }
    }

    fn register_redaction_secrets(
        &mut self,
        newly_resolved: &[Zeroizing<String>],
        extra_provider_secrets: Vec<secretspec::SecretBytes>,
    ) -> Result<(), IpcError> {
        let mut candidate = self.rule_redaction_secrets.clone();
        let mut push_unique = |bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            if !candidate
                .iter()
                .any(|existing| existing.expose_secret() == bytes)
            {
                candidate.push(secretspec::SecretBytes::from_slice(bytes));
            }
        };
        for secret in newly_resolved {
            push_unique(secret.as_bytes());
        }
        for sb in &extra_provider_secrets {
            push_unique(sb.expose_secret());
        }
        let combined_red = build_combined_extra_redactor(self.codex_provider.as_ref(), &candidate)?;
        // Atomic commit: update internal list and shared session redactor together.
        self.rule_redaction_secrets = candidate;
        update_extra_redactor(&self.extra_redactor, combined_red);
        Ok(())
    }

    fn resolve_credential(
        &self,
        secret_ref: &str,
    ) -> Result<(Zeroizing<String>, Vec<secretspec::SecretBytes>), IpcError> {
        if let Some((prefix, _)) = secret_ref.split_once(':') {
            let norm_prefix = if prefix == "codex" {
                "codex_oauth"
            } else {
                prefix
            };
            if norm_prefix == "codex_oauth"
                && let Some(codex) = &self.codex_provider
            {
                let secret = codex.resolve_secret(secret_ref)?;
                return Ok((secret, codex.extra_redaction_secrets()));
            }
            let mut matched_kind = false;
            for provider in &self.credential_providers {
                if provider.provider_kind() == norm_prefix {
                    matched_kind = true;
                    match provider.resolve_secret(secret_ref) {
                        Ok(secret) => return Ok((secret, provider.extra_redaction_secrets())),
                        Err(err) if err.code == IpcErrorCode::NotFound => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            if matched_kind {
                return Err(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "credential secret_ref {secret_ref:?} not found in provider {norm_prefix:?}"
                    ),
                ));
            }
        }

        for provider in &self.credential_providers {
            if !provider.supports_ref(secret_ref) {
                continue;
            }
            match provider.resolve_secret(secret_ref) {
                Ok(secret) => return Ok((secret, provider.extra_redaction_secrets())),
                Err(err) if err.code == IpcErrorCode::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        if let Some(codex) = &self.codex_provider
            && codex.supports_ref(secret_ref)
        {
            let secret = codex.resolve_secret(secret_ref)?;
            return Ok((secret, codex.extra_redaction_secrets()));
        }
        Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            format!(
                "credential secret_ref {secret_ref:?} could not be resolved by any registered provider"
            ),
        ))
    }

    fn collect_all_registered_sentinels(&self) -> Vec<String> {
        let mut sentinels = Vec::new();
        for compiled in self.compiled_rules.iter().chain(self.codex_rule.iter()) {
            for hdr in &compiled.rule.inject_headers {
                if let Some(p) = &hdr.placeholder
                    && !sentinels.contains(p)
                {
                    sentinels.push(p.clone());
                }
            }
        }
        sentinels
    }

    #[allow(clippy::too_many_arguments)]
    fn deny_and_audit(
        &mut self,
        method: &str,
        parsed: Option<&ParsedHttpUrl>,
        resolved_ip: Option<IpAddr>,
        rule_name: Option<String>,
        approval: Option<HttpApprovalMode>,
        status_code: Option<u16>,
        request_bytes: usize,
        injected_headers: Vec<String>,
        mut err: IpcError,
    ) -> IpcError {
        err.message = self.scrub_str_current(&err.message);
        self.record_audit(HttpEgressAuditEntry {
            timestamp_ms: now_unix_ms(),
            method: method.to_owned(),
            host: parsed.map(|p| p.host.clone()).unwrap_or_default(),
            port: parsed.map(|p| p.port).unwrap_or(0),
            path: parsed.map(|p| p.norm_path.clone()).unwrap_or_default(),
            resolved_ip,
            rule_name,
            approval,
            allowed: false,
            deny_reason: Some(err.message.clone()),
            status_code,
            request_bytes,
            response_bytes: 0,
            injected_headers,
        });
        err
    }

    pub fn open_stream(
        &mut self,
        req: &HttpStreamOpenRequest,
    ) -> Result<HttpStreamOpenResponse, IpcError> {
        Self::open_stream_inner(self, req, None, |broker, cb, prompt| (broker, cb(prompt)))
    }

    /// Drop the shared broker lock for each interactive prompt, including
    /// redirects. Attach turn ownership under the same lock as publication.
    pub fn open_stream_for_turn_with_mutex(
        broker: &Mutex<Self>,
        req: &HttpStreamOpenRequest,
        turn: impl Into<HttpOpenTurn>,
    ) -> Result<HttpStreamOpenResponse, IpcError> {
        let mut turn = turn.into();
        if let Some(ref mut validity) = turn.validity
            && validity.io.is_none()
        {
            validity.io = current_turn_io_token();
        }
        let lock = || {
            broker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let guard = lock();
        if turn
            .epoch
            .is_some_and(|epoch| guard.policy_epoch.load(Ordering::Acquire) != epoch)
        {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "HTTP policy revoked",
            ));
        }
        if let Some(validity) = &turn.validity {
            validity.check(turn.id)?;
        }
        Self::open_stream_inner(guard, req, Some(&turn), |guard, cb, prompt| {
            drop(guard);
            let decision = cb(prompt);
            (lock(), decision)
        })
    }

    // Both direct and mutex-backed opens follow exactly the same verification
    // sequence. The prompt consumes the guard and returns the renewed borrow.
    fn open_stream_inner<G: std::ops::DerefMut<Target = Self>>(
        mut guard: G,
        req: &HttpStreamOpenRequest,
        turn: Option<&HttpOpenTurn>,
        approve: impl Fn(G, &HttpApprovalCallback, &HttpApprovalRequest) -> (G, HttpApprovalDecision),
    ) -> Result<HttpStreamOpenResponse, IpcError> {
        let turn_id = turn.map(|t| t.id);
        let mut broker = &mut *guard;
        let best_effort_method = req.method.trim().to_ascii_uppercase();
        let best_effort_url = parse_http_url_detailed(&req.url).ok();

        if !broker.policy.allows_host_rustls() {
            return Err(broker.deny_and_audit(
                &best_effort_method,
                best_effort_url.as_ref(),
                None,
                None,
                None,
                None,
                0,
                Vec::new(),
                IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!(
                        "host rustls HTTP/TLS transport disabled by policy (mode={})",
                        broker.policy.tls_mode.as_str()
                    ),
                ),
            ));
        }
        if broker.active_count() >= MAX_HTTP_STREAMS {
            return Err(broker.deny_and_audit(
                &best_effort_method,
                best_effort_url.as_ref(),
                None,
                None,
                None,
                None,
                0,
                Vec::new(),
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!("HTTP stream limit exceeded (max={MAX_HTTP_STREAMS})"),
                ),
            ));
        }

        // Step 1 (initial): Validate HTTP method, headers (SEC-03 & SEC-06), and
        // bounded request body up front before DNS, approval, or secret resolution.
        if !is_valid_http_method(&best_effort_method) {
            return Err(broker.deny_and_audit(
                &best_effort_method,
                best_effort_url.as_ref(),
                None,
                None,
                None,
                None,
                0,
                Vec::new(),
                IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!("unsupported HTTP method {best_effort_method:?}"),
                ),
            ));
        }
        if req.headers.len() > MAX_HTTP_REQUEST_HEADERS {
            return Err(broker.deny_and_audit(
                &best_effort_method,
                best_effort_url.as_ref(),
                None,
                None,
                None,
                None,
                0,
                Vec::new(),
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!("HTTP request header count exceeded max ({MAX_HTTP_REQUEST_HEADERS})"),
                ),
            ));
        }
        let mut req_header_bytes = 0usize;
        for (name, val) in &req.headers {
            if let Err(err) = validate_http_header_name(name) {
                return Err(broker.deny_and_audit(
                    &best_effort_method,
                    best_effort_url.as_ref(),
                    None,
                    None,
                    None,
                    None,
                    0,
                    Vec::new(),
                    err,
                ));
            }
            if contains_invalid_header_value_byte(val.as_bytes()) {
                return Err(broker.deny_and_audit(
                    &best_effort_method,
                    best_effort_url.as_ref(),
                    None,
                    None,
                    None,
                    None,
                    0,
                    Vec::new(),
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "HTTP header value contains forbidden control bytes",
                    ),
                ));
            }
            req_header_bytes = req_header_bytes
                .saturating_add(name.len())
                .saturating_add(val.len())
                .saturating_add(4);
            if req_header_bytes > MAX_HTTP_REQUEST_HEADER_BYTES {
                return Err(broker.deny_and_audit(
                    &best_effort_method,
                    best_effort_url.as_ref(),
                    None,
                    None,
                    None,
                    None,
                    0,
                    Vec::new(),
                    IpcError::new(
                        IpcErrorCode::QuotaExceeded,
                        format!(
                            "HTTP request headers exceeded maximum size ({MAX_HTTP_REQUEST_HEADER_BYTES} bytes)"
                        ),
                    ),
                ));
            }
        }
        let mut cur_body: Vec<u8> = match &req.body_b64 {
            Some(b64) if !b64.is_empty() => {
                match decode_bounded_base64_body(b64, MAX_HTTP_REQUEST_BODY_BYTES) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &best_effort_method,
                            best_effort_url.as_ref(),
                            None,
                            None,
                            None,
                            None,
                            0,
                            Vec::new(),
                            err,
                        ));
                    }
                }
            }
            _ => Vec::new(),
        };

        let mut cur_method = best_effort_method;
        let mut cur_url = req.url.clone();
        let mut cur_headers = req.headers.clone();

        let connect_timeout = Duration::from_millis(broker.policy.connect_timeout_ms.max(1));
        let io_timeout = Duration::from_millis(
            req.timeout_ms
                .unwrap_or(broker.policy.request_timeout_ms)
                .min(broker.policy.request_timeout_ms)
                .max(1),
        );

        let all_sentinels = broker.collect_all_registered_sentinels();

        for hop in 0..=broker.policy.max_redirects {
            let req_bytes = cur_body.len();

            // === Step 1: Parse & validate URL (dot-segments, scheme, port) ===
            let parsed = match parse_http_url_detailed(&cur_url) {
                Ok(p) => p,
                Err(err) => {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        None,
                        None,
                        None,
                        None,
                        None,
                        req_bytes,
                        Vec::new(),
                        err,
                    ));
                }
            };
            if let Some(open_turn) = turn
                && let Some(validity) = &open_turn.validity
                && let Err(err) = validity.check(open_turn.id)
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    None,
                    None,
                    None,
                    None,
                    req_bytes,
                    Vec::new(),
                    err,
                ));
            }
            if !parsed.is_tls && !broker.policy.allow_http_plaintext {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    None,
                    None,
                    None,
                    None,
                    req_bytes,
                    Vec::new(),
                    IpcError::new(
                        IpcErrorCode::PolicyDenied,
                        "plaintext http:// egress denied by host TLS policy",
                    ),
                ));
            }
            if contains_invalid_header_value_byte(parsed.stripped_authority.as_bytes())
                || contains_invalid_header_value_byte(parsed.request_target.as_bytes())
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    None,
                    None,
                    None,
                    None,
                    req_bytes,
                    Vec::new(),
                    IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "HTTP request line or Host header contains control bytes",
                    ),
                ));
            }

            // === Step 2: Declarative HttpRule matching & global sentinel anti-exfiltration ===
            let matched_rule: Option<CompiledHttpRule> = if !broker.compiled_rules.is_empty() {
                let found = broker
                    .compiled_rules
                    .iter()
                    .chain(broker.codex_rule.iter())
                    .find(|r| {
                        r.matches(
                            &parsed.host,
                            parsed.port,
                            parsed.is_tls,
                            &parsed.norm_path,
                            &cur_method,
                        )
                    })
                    .cloned();
                if found.is_none() {
                    let host_matched = broker
                        .compiled_rules
                        .iter()
                        .chain(broker.codex_rule.iter())
                        .any(|r| r.matches_host(&parsed.host, parsed.port, parsed.is_tls));
                    let host_path_matched = broker
                        .compiled_rules
                        .iter()
                        .chain(broker.codex_rule.iter())
                        .any(|r| {
                            r.matches_host(&parsed.host, parsed.port, parsed.is_tls)
                                && r.matches_path(&parsed.norm_path)
                        });
                    let reason = if host_path_matched {
                        format!(
                            "HTTP method {:?} denied by declarative HttpRule for {}{}",
                            cur_method, parsed.stripped_authority, parsed.norm_path
                        )
                    } else if host_matched {
                        format!(
                            "HTTP path {:?} denied by declarative HttpRule for {}",
                            parsed.norm_path, parsed.stripped_authority
                        )
                    } else {
                        format!(
                            "egress authority {:?} denied: no matching HttpRule",
                            parsed.stripped_authority
                        )
                    };
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        None,
                        None,
                        None,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(IpcErrorCode::PolicyDenied, reason),
                    ));
                }
                found
            } else {
                // Legacy NetworkTlsPolicy allowlist mode (preserves 100% backward compatibility).
                if !broker.policy.permits_host(&parsed.normalized_authority)
                    && !broker.policy.permits_host(&parsed.stripped_authority)
                {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        None,
                        None,
                        None,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            format!(
                                "egress authority {:?} is not in host TLS allowlist",
                                parsed.stripped_authority
                            ),
                        ),
                    ));
                }
                broker
                    .codex_rule
                    .iter()
                    .find(|r| {
                        r.matches(
                            &parsed.host,
                            parsed.port,
                            parsed.is_tls,
                            &parsed.norm_path,
                            &cur_method,
                        )
                    })
                    .cloned()
            };

            let matched_rule_name = matched_rule.as_ref().and_then(|r| r.rule.name.clone());
            let matched_approval = matched_rule.as_ref().map(|r| r.rule.approval);

            // Global SEC-03 anti-exfiltration check: no registered sentinel may
            // appear in URL, body, header name, wrong header, or unauthorized target.
            for sentinel in &all_sentinels {
                if cur_url.contains(sentinel.as_str())
                    || contains_subslice(&cur_body, sentinel.as_bytes())
                {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        None,
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            "capability sentinel denied outside authorized HTTP headers",
                        ),
                    ));
                }
                for (hdr_name, hdr_val) in &cur_headers {
                    if hdr_name.contains(sentinel.as_str()) {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            None,
                            matched_rule_name,
                            matched_approval,
                            None,
                            req_bytes,
                            Vec::new(),
                            IpcError::new(
                                IpcErrorCode::PolicyDenied,
                                "capability sentinel denied in HTTP header name",
                            ),
                        ));
                    }
                    if hdr_val.contains(sentinel.as_str()) {
                        let authorized = matched_rule.as_ref().is_some_and(|mr| {
                            mr.rule.inject_headers.iter().any(|h| {
                                h.header_name.eq_ignore_ascii_case(hdr_name)
                                    && h.placeholder.as_deref() == Some(sentinel.as_str())
                            })
                        });
                        if !authorized {
                            return Err(broker.deny_and_audit(
                                &cur_method,
                                Some(&parsed),
                                None,
                                matched_rule_name,
                                matched_approval,
                                None,
                                req_bytes,
                                Vec::new(),
                                IpcError::new(
                                    IpcErrorCode::PolicyDenied,
                                    format!(
                                        "capability sentinel denied for header {:?} on target {}{}",
                                        hdr_name, parsed.stripped_authority, parsed.norm_path
                                    ),
                                ),
                            ));
                        }
                    }
                }
            }

            // Plan header substitutions / direct injections WITHOUT resolving any secrets yet!
            let mut planned_actions: Vec<PlannedHeaderAction> = Vec::new();
            if let Some(mr) = &matched_rule {
                for hdr_rule in &mr.rule.inject_headers {
                    if let Some(ph) = &hdr_rule.placeholder {
                        let matching_guest_headers: Vec<&(String, String)> = cur_headers
                            .iter()
                            .filter(|(k, _)| k.eq_ignore_ascii_case(&hdr_rule.header_name))
                            .collect();
                        if matching_guest_headers.len() > 1 {
                            return Err(broker.deny_and_audit(
                                &cur_method,
                                Some(&parsed),
                                None,
                                matched_rule_name,
                                matched_approval,
                                None,
                                req_bytes,
                                Vec::new(),
                                IpcError::new(
                                    IpcErrorCode::PolicyDenied,
                                    format!(
                                        "duplicate HTTP header {:?} denied for secret-bound header",
                                        hdr_rule.header_name
                                    ),
                                ),
                            ));
                        }
                        if matching_guest_headers
                            .first()
                            .is_some_and(|(_, v)| v.contains(ph.as_str()))
                        {
                            planned_actions.push(PlannedHeaderAction {
                                header_name: hdr_rule.header_name.clone(),
                                secret_ref: hdr_rule.secret_ref.clone(),
                                value_template: hdr_rule.value_template.clone(),
                                placeholder: Some(ph.clone()),
                            });
                        }
                    } else {
                        planned_actions.push(PlannedHeaderAction {
                            header_name: hdr_rule.header_name.clone(),
                            secret_ref: hdr_rule.secret_ref.clone(),
                            value_template: hdr_rule.value_template.clone(),
                            placeholder: None,
                        });
                    }
                }
            }
            let injected_header_names: Vec<String> = planned_actions
                .iter()
                .map(|a| a.header_name.clone())
                .collect();

            // === Step 3: Post-DNS IPv4 + IPv6 (`to_ipv4_mapped()`) SSRF/IMDS check + IP pinning ===
            let (grants, pinned_addrs) = match resolve_and_pin_addrs(
                &parsed.host,
                parsed.port,
                &parsed.stripped_authority,
                broker.policy.allow_loopback,
                broker.policy.allow_private_ips,
            ) {
                Ok(res) => res,
                Err(err) => {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        None,
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        err,
                    ));
                }
            };
            let primary_ip = pinned_addrs[0].ip();

            // === Step 4: Interactive Approval Callback (Prompt rules fail closed without callback) ===
            if matched_approval == Some(HttpApprovalMode::Prompt) {
                let Some(cb) = broker.approval_callback.clone() else {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            "HTTP rule requires interactive approval (approval=prompt), but no approval callback is registered",
                        ),
                    ));
                };
                let approval_req = HttpApprovalRequest {
                    method: cur_method.clone(),
                    url_without_secrets: broker.scrub_str_current(&parsed.canonical_url()),
                    host: parsed.host.clone(),
                    port: parsed.port,
                    path: parsed.norm_path.clone(),
                    resolved_ip: primary_ip,
                    rule_name: matched_rule_name.clone(),
                    injected_header_names: injected_header_names.clone(),
                };
                let epoch = broker.policy_epoch.load(Ordering::Acquire);
                let decision;
                (guard, decision) = approve(guard, &cb, &approval_req);
                broker = &mut *guard;
                // A prompt can re-enter this broker or outlive a cancelled/expired
                // turn. Revalidate turn liveness and original policy before proceeding.
                if let Some(open_turn) = turn
                    && let Some(validity) = &open_turn.validity
                    && let Err(err) = validity.check(open_turn.id)
                {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        err,
                    ));
                }
                let changed = broker.policy_epoch.load(Ordering::Acquire) != epoch
                    || !broker
                        .approval_callback
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &cb));
                if changed || broker.active_count() >= MAX_HTTP_STREAMS {
                    let error = if changed {
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            "HTTP policy changed during approval",
                        )
                    } else {
                        IpcError::new(IpcErrorCode::QuotaExceeded, "HTTP stream limit exceeded")
                    };
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        error,
                    ));
                }
                if !decision.is_allowed() {
                    let reason = decision
                        .deny_reason()
                        .unwrap_or("denied by interactive approval callback")
                        .to_owned();
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(IpcErrorCode::PolicyDenied, reason),
                    ));
                }
            }

            // === Step 5: ONLY AFTER Steps 1-4 succeed, resolve secrets, auto-register in
            //     Redactor/RedactionStream, and serialize into a Zeroizing wire buffer ===
            let mut resolved_secrets: Vec<Zeroizing<String>> =
                Vec::with_capacity(planned_actions.len());
            let mut extra_provider_secrets: Vec<secretspec::SecretBytes> = Vec::new();
            let mut direct_injections: Vec<(String, Zeroizing<String>)> = Vec::new();
            let mut placeholder_substitutions: BTreeMap<String, Zeroizing<String>> =
                BTreeMap::new();

            for action in &planned_actions {
                let (secret, provider_extras) = match broker.resolve_credential(&action.secret_ref)
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            Some(primary_ip),
                            matched_rule_name,
                            matched_approval,
                            None,
                            req_bytes,
                            Vec::new(),
                            err,
                        ));
                    }
                };
                if contains_invalid_header_value_byte(secret.as_bytes()) {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        Vec::new(),
                        IpcError::new(
                            IpcErrorCode::Internal,
                            "resolved credential contains forbidden HTTP header control bytes",
                        ),
                    ));
                }
                extra_provider_secrets.extend(provider_extras);
                if let Some(ph) = &action.placeholder {
                    let guest_val = cur_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&action.header_name))
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    let rendered = match substitute_placeholder_header_value(
                        guest_val,
                        ph,
                        &action.value_template,
                        secret.as_str(),
                    ) {
                        Ok(val) => val,
                        Err(err) => {
                            return Err(broker.deny_and_audit(
                                &cur_method,
                                Some(&parsed),
                                Some(primary_ip),
                                matched_rule_name,
                                matched_approval,
                                None,
                                req_bytes,
                                Vec::new(),
                                err,
                            ));
                        }
                    };
                    placeholder_substitutions
                        .insert(action.header_name.to_ascii_lowercase(), rendered);
                } else {
                    let rendered = match render_template_single_pass(
                        &action.value_template,
                        secret.as_str(),
                    ) {
                        Ok(val) => val,
                        Err(err) => {
                            return Err(broker.deny_and_audit(
                                &cur_method,
                                Some(&parsed),
                                Some(primary_ip),
                                matched_rule_name,
                                matched_approval,
                                None,
                                req_bytes,
                                Vec::new(),
                                err,
                            ));
                        }
                    };
                    direct_injections.push((action.header_name.clone(), rendered));
                }
                resolved_secrets.push(secret);
            }

            // Register EVERY resolved secret into the broker + shared session
            // redactor BEFORE opening the wire connection or reading any bytes.
            if (!resolved_secrets.is_empty() || !extra_provider_secrets.is_empty())
                && let Err(err) =
                    broker.register_redaction_secrets(&resolved_secrets, extra_provider_secrets)
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(primary_ip),
                    matched_rule_name,
                    matched_approval,
                    None,
                    req_bytes,
                    Vec::new(),
                    err,
                ));
            }
            drop(resolved_secrets);

            // Connect strictly to the pinned validated IP addresses from Step 3 (ZERO DNS re-resolution!).
            let (tcp, connected_ip) = match connect_pinned_addrs(
                &parsed.stripped_authority,
                &grants,
                &pinned_addrs,
                connect_timeout,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(primary_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        injected_header_names,
                        err,
                    ));
                }
            };
            let _ = tcp.set_read_timeout(Some(io_timeout));
            let _ = tcp.set_write_timeout(Some(io_timeout));

            let mut stream = if parsed.is_tls {
                let Some(client_config) = &broker.client_config else {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(connected_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        injected_header_names,
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            "rustls ClientConfig unavailable",
                        ),
                    ));
                };
                let server_name = match ServerName::try_from(parsed.host.clone()) {
                    Ok(sn) => sn,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            Some(connected_ip),
                            matched_rule_name,
                            matched_approval,
                            None,
                            req_bytes,
                            injected_header_names,
                            IpcError::new(
                                IpcErrorCode::InvalidInput,
                                format!("invalid TLS SNI server name {:?}: {err}", parsed.host),
                            ),
                        ));
                    }
                };
                let conn = match ClientConnection::new(Arc::clone(client_config), server_name) {
                    Ok(c) => c,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            Some(connected_ip),
                            matched_rule_name,
                            matched_approval,
                            None,
                            req_bytes,
                            injected_header_names,
                            IpcError::new(
                                IpcErrorCode::Internal,
                                format!("rustls ClientConnection init failed: {err}"),
                            ),
                        ));
                    }
                };
                HttpIoStream::Tls(Box::new(StreamOwned::new(conn, tcp)))
            } else {
                HttpIoStream::Plain(tcp)
            };

            // Serialize request strictly inside a Zeroizing buffer so substituted
            // secrets are scrubbed from host memory immediately after wire write.
            let mut head = Zeroizing::new(Vec::with_capacity(512));
            let _ = write!(
                &mut *head,
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
                cur_method, parsed.request_target, parsed.stripped_authority
            );
            let direct_header_names_lower: BTreeSet<String> = direct_injections
                .iter()
                .map(|(k, _)| k.to_ascii_lowercase())
                .collect();
            for (name, val) in &cur_headers {
                if is_forbidden_injected_header(name) {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if direct_header_names_lower.contains(&lower) {
                    // Strip guest-supplied header when host performs direct injection.
                    continue;
                }
                head.extend_from_slice(name.as_bytes());
                head.extend_from_slice(b": ");
                if let Some(sub) = placeholder_substitutions.get(&lower) {
                    head.extend_from_slice(sub.as_bytes());
                } else {
                    head.extend_from_slice(val.as_bytes());
                }
                head.extend_from_slice(b"\r\n");
            }
            for (name, val) in &direct_injections {
                head.extend_from_slice(name.as_bytes());
                head.extend_from_slice(b": ");
                head.extend_from_slice(val.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            drop(placeholder_substitutions);
            drop(direct_injections);

            if !cur_body.is_empty() || matches!(cur_method.as_str(), "POST" | "PUT" | "PATCH") {
                let _ = write!(&mut *head, "Content-Length: {}\r\n", cur_body.len());
            }
            head.extend_from_slice(b"\r\n");

            let write_res = stream.write_all(&head).map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP request header write failed: {err}"),
                )
            });
            drop(head);
            if let Err(err) = write_res {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(connected_ip),
                    matched_rule_name,
                    matched_approval,
                    None,
                    req_bytes,
                    injected_header_names,
                    err,
                ));
            }
            if !cur_body.is_empty()
                && let Err(err) = stream.write_all(&cur_body).map_err(|err| {
                    IpcError::new(
                        IpcErrorCode::Internal,
                        format!("HTTP request body write failed: {err}"),
                    )
                })
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(connected_ip),
                    matched_rule_name,
                    matched_approval,
                    None,
                    req_bytes,
                    injected_header_names,
                    err,
                ));
            }
            if let Err(err) = stream.flush().map_err(|err| {
                IpcError::new(
                    IpcErrorCode::Internal,
                    format!("HTTP request flush failed: {err}"),
                )
            }) {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(connected_ip),
                    matched_rule_name,
                    matched_approval,
                    None,
                    req_bytes,
                    injected_header_names,
                    err,
                ));
            }

            let mut reader = BufReader::new(stream);
            let (status, reason, raw_headers, mut framing) = match read_response_head(&mut reader) {
                Ok(res) => res,
                Err(err) => {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(connected_ip),
                        matched_rule_name,
                        matched_approval,
                        None,
                        req_bytes,
                        injected_header_names,
                        err,
                    ));
                }
            };

            // Handle HTTP redirects with full Steps 1-5 re-verification on every hop!
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop >= broker.policy.max_redirects {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(connected_ip),
                        matched_rule_name,
                        matched_approval,
                        Some(status),
                        req_bytes,
                        injected_header_names,
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            format!(
                                "HTTP redirect status {status} denied by policy (max_redirects={})",
                                broker.policy.max_redirects
                            ),
                        ),
                    ));
                }
                let Some(location) = raw_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.clone())
                else {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(connected_ip),
                        matched_rule_name,
                        matched_approval,
                        Some(status),
                        req_bytes,
                        injected_header_names,
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            format!("HTTP redirect status {status} missing Location header"),
                        ),
                    ));
                };
                // Record the completed redirect hop before advancing.
                broker.record_audit(HttpEgressAuditEntry {
                    timestamp_ms: now_unix_ms(),
                    method: cur_method.clone(),
                    host: parsed.host.clone(),
                    port: parsed.port,
                    path: parsed.norm_path.clone(),
                    resolved_ip: Some(connected_ip),
                    rule_name: matched_rule_name.clone(),
                    approval: matched_approval,
                    allowed: true,
                    deny_reason: None,
                    status_code: Some(status),
                    request_bytes: req_bytes,
                    response_bytes: 0,
                    injected_headers: injected_header_names.clone(),
                });
                let next_url = match resolve_redirect_url(&parsed, &location) {
                    Ok(u) => u,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            Some(connected_ip),
                            matched_rule_name,
                            matched_approval,
                            Some(status),
                            req_bytes,
                            Vec::new(),
                            err,
                        ));
                    }
                };
                let next_parsed = match parse_http_url_detailed(&next_url) {
                    Ok(p) => p,
                    Err(err) => {
                        return Err(broker.deny_and_audit(
                            &cur_method,
                            Some(&parsed),
                            Some(connected_ip),
                            matched_rule_name,
                            matched_approval,
                            Some(status),
                            req_bytes,
                            Vec::new(),
                            err,
                        ));
                    }
                };
                let cross_origin = next_parsed.is_tls != parsed.is_tls
                    || next_parsed.stripped_authority != parsed.stripped_authority;
                if cross_origin {
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("proxy-authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                            && !injected_header_names
                                .iter()
                                .any(|inj| inj.eq_ignore_ascii_case(k))
                    });
                }
                if status == 303 || ((status == 301 || status == 302) && cur_method == "POST") {
                    cur_method = "GET".to_owned();
                    cur_body.clear();
                    cur_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
                }
                drop(reader);
                cur_url = next_url;
                continue;
            }

            // === Step 6: Enforce streaming response cap, redact via RedactionStream,
            //     and record structured egress audit entry ===
            if cur_method == "HEAD" || matches!(status, 101 | 204 | 304) {
                framing = BodyFraming::Empty;
            }

            let extra_red = broker.current_extra_redactor();
            let redaction_active = !broker.base_redactor.is_empty()
                || extra_red.is_some()
                || !injected_header_names.is_empty();
            if redaction_active && !matches!(framing, BodyFraming::Empty) {
                let has_compressed_encoding = raw_headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("content-encoding")
                        && v.split(',').any(|tok| {
                            let t = tok.trim();
                            !t.is_empty() && !t.eq_ignore_ascii_case("identity")
                        })
                });
                if has_compressed_encoding {
                    return Err(broker.deny_and_audit(
                        &cur_method,
                        Some(&parsed),
                        Some(connected_ip),
                        matched_rule_name,
                        matched_approval,
                        Some(status),
                        req_bytes,
                        injected_header_names,
                        IpcError::new(
                            IpcErrorCode::PolicyDenied,
                            "compressed HTTP response Content-Encoding denied while secret redaction is active",
                        ),
                    ));
                }
            }

            let mut max_response_bytes = req
                .max_response_bytes
                .unwrap_or(DEFAULT_MAX_HTTP_RESPONSE_BYTES)
                .clamp(1, HARD_MAX_HTTP_RESPONSE_BYTES);
            if let Some(global_cap) = broker.global_max_response_bytes {
                max_response_bytes = max_response_bytes.min(global_cap.max(1));
            }
            if let Some(rule_cap) = matched_rule
                .as_ref()
                .and_then(|mr| mr.rule.max_response_bytes)
            {
                max_response_bytes = max_response_bytes.min((rule_cap as u64).max(1));
            }

            if let BodyFraming::ContentLength { remaining } = framing
                && remaining > max_response_bytes
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(connected_ip),
                    matched_rule_name,
                    matched_approval,
                    Some(status),
                    req_bytes,
                    injected_header_names,
                    IpcError::new(
                        IpcErrorCode::QuotaExceeded,
                        format!(
                            "HTTP response Content-Length ({remaining}) exceeded max_response_bytes ({max_response_bytes})"
                        ),
                    ),
                ));
            }

            let headers: Vec<(String, String)> = raw_headers
                .into_iter()
                .map(|(k, v)| {
                    (
                        broker.scrub_str_with_redactors(&k, extra_red.as_ref()),
                        broker.scrub_str_with_redactors(&v, extra_red.as_ref()),
                    )
                })
                .collect();
            let reason = broker.scrub_str_with_redactors(&reason, extra_red.as_ref());

            if let Some(open_turn) = turn
                && let Some(validity) = &open_turn.validity
                && let Err(err) = validity.check(open_turn.id)
            {
                return Err(broker.deny_and_audit(
                    &cur_method,
                    Some(&parsed),
                    Some(connected_ip),
                    matched_rule_name,
                    matched_approval,
                    Some(status),
                    req_bytes,
                    injected_header_names,
                    err,
                ));
            }

            let audit_id = broker.record_audit(HttpEgressAuditEntry {
                timestamp_ms: now_unix_ms(),
                method: cur_method,
                host: parsed.host,
                port: parsed.port,
                path: parsed.norm_path,
                resolved_ip: Some(connected_ip),
                rule_name: matched_rule_name,
                approval: matched_approval,
                allowed: true,
                deny_reason: None,
                status_code: Some(status),
                request_bytes: req_bytes,
                response_bytes: 0,
                injected_headers: injected_header_names,
            });

            let eof = matches!(framing, BodyFraming::Empty);
            let handle = broker.next_handle;
            broker.next_handle = broker.next_handle.saturating_add(1);
            if !eof {
                broker.streams.insert(
                    handle,
                    ActiveHttpStream {
                        reader,
                        framing,
                        base_stream: broker.base_redactor.stream(),
                        extra_stream: extra_red.map(|r| r.stream()),
                        total_read: 0,
                        max_response_bytes,
                        audit_id,
                        timeout: io_timeout,
                        opened_epoch: broker.policy_epoch.load(Ordering::Acquire),
                        turn_id,
                        redacted_bytes: 0,
                    },
                );
            }

            return Ok(HttpStreamOpenResponse {
                handle,
                status,
                reason,
                headers,
                eof,
            });
        }

        Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            format!(
                "HTTP redirect limit exceeded (max_redirects={})",
                broker.policy.max_redirects
            ),
        ))
    }

    pub fn read_stream_raw(
        &mut self,
        handle: i64,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<HttpRawReadChunk, IpcError> {
        let Some(active) = self.streams.get_mut(&handle) else {
            if let Some(err) = self.terminated_streams.get(&handle) {
                return Err(err.clone());
            }
            return Ok(HttpRawReadChunk::end());
        };
        let timeout = Duration::from_millis(timeout_ms.min(self.policy.request_timeout_ms).max(1));
        let mut result = active.read_raw(max_bytes, timeout, None);
        let (id, total) = (active.audit_id, active.total_read);
        if !matches!(&result, Ok(chunk) if !chunk.eof) {
            self.streams.remove(&handle);
        }
        if let Err(err) = &mut result {
            err.message =
                self.scrub_str_with_redactors(&err.message, self.current_extra_redactor().as_ref());
            self.record_terminated_stream(handle, err.clone());
        }
        let reason = result.as_ref().err().map(|e| e.message.clone());
        self.update_audit_stream_progress(id, total, reason);
        result
    }

    pub fn read_stream(
        &mut self,
        handle: i64,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<HttpStreamReadResponse, IpcError> {
        let chunk = self.read_stream_raw(handle, max_bytes, timeout_ms)?;
        Ok(HttpStreamReadResponse {
            data_b64: if chunk.data.is_empty() {
                String::new()
            } else {
                B64_STD.encode(chunk.data)
            },
            eof: chunk.eof,
        })
    }

    /// Call on the blocking open path after releasing the open_stream guard.
    /// Pass the host's open result. Ownership moves from handle to body.
    pub fn detach_stream(
        broker: &Arc<Mutex<Self>>,
        opened: &HttpStreamOpenResponse,
    ) -> Result<HttpBody, IpcError> {
        Self::detach_stream_for_turn(broker, opened, None)
    }

    pub fn detach_stream_for_turn(
        broker: &Arc<Mutex<Self>>,
        opened: &HttpStreamOpenResponse,
        turn_id: Option<u64>,
    ) -> Result<HttpBody, IpcError> {
        body::detach(broker, opened, turn_id)
    }

    pub fn close_stream(&mut self, handle: i64) -> i32 {
        if self.terminated_streams.remove(&handle).is_some() {
            self.terminated_order.retain(|&id| id != handle);
        }
        -i32::from(self.streams.remove(&handle).is_none())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRawReadChunk {
    pub data: Vec<u8>,
    pub eof: bool,
}

impl HttpRawReadChunk {
    fn end() -> Self {
        Self {
            data: Vec::new(),
            eof: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_transport::Listener as TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ServerConfig, ServerConnection};

    pub(super) fn make_extra() -> SharedExtraRedactor {
        Arc::new(RwLock::new(None))
    }

    fn make_tls_server_cert(alt_name: &str) -> (Vec<u8>, Arc<ServerConfig>) {
        let cert = generate_simple_self_signed(vec![alt_name.to_owned()]).expect("cert");
        let der = cert.cert.der().to_vec();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der.clone())], key_der)
            .expect("server cfg");
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        (der, Arc::new(cfg))
    }

    pub(super) fn read_raw_http_head<R: Read>(stream: &mut R) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            stream.read_exact(&mut b).expect("complete request head");
            assert!(buf.len() < 1024 * 1024);
            buf.push(b[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8(buf).expect("fixture HTTP headers");
        let len = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
        assert!(len <= MAX_HTTP_REQUEST_BODY_BYTES);
        let mut body = Zeroizing::new(vec![0; len]);
        stream.read_exact(&mut body).expect("complete request body");
        head
    }

    #[test]
    fn disabled_mode_and_allowlist_and_redirect_fail_closed() {
        let mut broker = HostHttpBroker::new(
            NetworkTlsPolicy::disabled(),
            Arc::new(Redactor::empty()),
            make_extra(),
        )
        .expect("broker");
        let err = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: "https://chatgpt.com/backend-api/codex/models".to_owned(),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(1_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PolicyDenied);

        // Allowlisted mismatch
        let pol = NetworkTlsPolicy::host_rustls()
            .allow_host("chatgpt.com")
            .expect("host");
        broker.set_policy(pol).expect("set");
        let err2 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: "https://evil.example/".to_owned(),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(1_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err2.code, IpcErrorCode::PolicyDenied);

        // Redirect denied when max_redirects == 0
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let _ = read_raw_http_head(&mut s);
            let _ = s.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
            );
        });
        let p_plain = NetworkTlsPolicy::host_rustls()
            .with_allow_http_plaintext(true)
            .allow_host(format!("127.0.0.1:{}", addr.port()))
            .expect("host");
        broker.set_policy(p_plain).expect("set");
        let err3 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{}/redir", addr.port()),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err3.code, IpcErrorCode::PolicyDenied);
        let _ = srv.join();
    }

    #[test]
    fn tls_chunked_sse_streams_incrementally_and_redacts_across_chunks() {
        let (cert_der, srv_cfg) = make_tls_server_cert("localhost");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel::<()>();
        let (flushed, ready) = mpsc::channel::<()>();

        let secret = "sk-parru-split-secret-0123456789abcdef";
        let part1 = format!("data: hello {}", &secret[..16]);
        let part2 = format!("{} world\n\n", &secret[16..]);
        let srv = thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(srv_cfg).expect("srv conn");
            let mut tls = StreamOwned::new(conn, sock);
            let req = read_raw_http_head(&mut tls);
            assert!(req.contains("POST /backend-api/codex/responses HTTP/1.1"));
            assert!(req.to_ascii_lowercase().contains("content-length: 2\r\n"));
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .expect("hdr");
            write!(tls, "{:x}\r\n{}\r\n", part1.len(), part1).expect("c1");
            tls.flush().expect("flush1");
            // Wait until client reads chunk 1 BEFORE emitting chunk 2!
            rx.recv_timeout(Duration::from_secs(5))
                .expect("client must read chunk 1 incrementally");
            write!(tls, "{:x}\r\n{}\r\n0\r\n\r\n", part2.len(), part2).expect("c2");
            tls.flush().expect("flush2");
            tls.conn.send_close_notify();
            tls.flush().expect("flush TLS close_notify");
            tls.sock
                .shutdown(std::net::Shutdown::Write)
                .expect("half close");
            flushed.send(()).unwrap();
            rx.recv_timeout(Duration::from_secs(5))
                .expect("client parsed terminal chunk");
        });

        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_loopback(true)
            .with_custom_root_der(cert_der)
            .allow_host(format!("localhost:{port}"))
            .expect("host");
        let redactor = Arc::new(Redactor::from_secrets([secret]));
        let mut broker = HostHttpBroker::new(policy, redactor, make_extra()).expect("broker");
        let open = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "POST".to_owned(),
                url: format!("https://localhost:{port}/backend-api/codex/responses"),
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body_b64: Some(B64_STD.encode(b"{}")),
                timeout_ms: Some(5_000),
                max_response_bytes: None,
            })
            .expect("open");
        assert_eq!(open.status, 200);
        assert!(!open.eof);
        assert!(
            !open
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        );

        let r1 = broker.read_stream(open.handle, 4096, 5_000).expect("read1");
        assert!(!r1.eof);
        let mut combined = B64_STD.decode(&r1.data_b64).expect("b64");
        tx.send(()).expect("release chunk 2");
        ready
            .recv_timeout(Duration::from_secs(5))
            .expect("TLS flushed");

        loop {
            let rn = broker.read_stream(open.handle, 4096, 5_000).expect("readn");
            if !rn.data_b64.is_empty() {
                combined.extend_from_slice(&B64_STD.decode(&rn.data_b64).expect("b64"));
            }
            if rn.eof {
                break;
            }
        }
        tx.send(()).expect("release server after EOF");
        let text = String::from_utf8(combined).expect("utf8");
        assert!(
            !text.contains(secret),
            "secret leaked across chunk boundary"
        );
        assert!(text.contains("[REDACTED]"));
        assert!(text.contains("hello ") && text.contains(" world"));
        srv.join().expect("srv join");
    }

    #[test]
    fn truncated_content_length_and_chunked_bodies_return_errors() {
        // 1. Truncated Content-Length
        let l1 = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p1 = l1.local_addr().expect("addr").port();
        let s1 = thread::spawn(move || {
            let (mut s, _) = l1.accept().expect("accept");
            let _ = read_raw_http_head(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort");
        });
        let pol1 = NetworkTlsPolicy::host_rustls()
            .with_allow_http_plaintext(true)
            .allow_host(format!("127.0.0.1:{p1}"))
            .expect("host");
        let mut b =
            HostHttpBroker::new(pol1, Arc::new(Redactor::empty()), make_extra()).expect("broker");
        let o1 = b
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{p1}/x"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .expect("open1");
        let _ = b.read_stream(o1.handle, 64, 2_000).expect("partial");
        assert!(b.read_stream(o1.handle, 64, 2_000).is_err());
        let _ = s1.join();

        // 2. Truncated chunked body (no 0\r\n\r\n)
        let l2 = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p2 = l2.local_addr().expect("addr").port();
        let s2 = thread::spawn(move || {
            let (mut s, _) = l2.accept().expect("accept");
            let _ = read_raw_http_head(&mut s);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
        });
        let pol2 = NetworkTlsPolicy::host_rustls()
            .with_allow_http_plaintext(true)
            .allow_host(format!("127.0.0.1:{p2}"))
            .expect("host");
        b.set_policy(pol2).expect("set2");
        let o2 = b
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{p2}/y"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .expect("open2");
        let _ = b.read_stream(o2.handle, 64, 2_000).expect("chunk1");
        assert!(b.read_stream(o2.handle, 64, 2_000).is_err());
        let _ = s2.join();
    }

    #[test]
    fn codex_auth_broker_substitutes_only_authorized_target_and_refreshes_atomically() {
        let dir = tempfile::tempdir().expect("tmp");
        let auth_file = dir.path().join("auth.json");
        let (cert_der, srv_cfg) = make_tls_server_cert("localhost");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let old_payload = B64_URL.encode(br#"{"exp":1000}"#);
        let old_token = format!("hdr.{old_payload}.old_secret_sig_12345");
        let new_payload = B64_URL.encode(br#"{"exp":4102444800}"#);
        let new_token = format!("hdr.{new_payload}.new_secret_sig_67890");
        let real_acct = "acct-real-999988887777";
        let initial_doc = serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": old_token,
                "refresh_token": "rt-real-secret-abcdef123456",
                "account_id": real_acct,
            }
        });
        std::fs::write(&auth_file, serde_json::to_vec_pretty(&initial_doc).unwrap())
            .expect("write");

        let new_tok_srv = new_token.clone();
        let srv_cfg_clone = Arc::clone(&srv_cfg);
        let srv = thread::spawn(move || {
            // Request 1: refresh POST
            let (sock1, _) = listener.accept().expect("accept1");
            let mut tls1 = StreamOwned::new(
                ServerConnection::new(Arc::clone(&srv_cfg_clone)).unwrap(),
                sock1,
            );
            let req1 = read_raw_http_head(&mut tls1);
            assert!(req1.starts_with("POST /oauth/token HTTP/1.1"));
            let resp_body = serde_json::json!({
                "access_token": new_tok_srv,
                "refresh_token": "rt-rotated-secret-9876543210",
            })
            .to_string();
            write!(
                tls1,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            )
            .unwrap();
            tls1.flush().unwrap();

            // Request 2: authorized /backend-api/codex/models
            let (sock2, _) = listener.accept().expect("accept2");
            let mut tls2 = StreamOwned::new(ServerConnection::new(srv_cfg_clone).unwrap(), sock2);
            let req2 = read_raw_http_head(&mut tls2);
            assert!(req2.contains(&format!("Authorization: Bearer {new_tok_srv}")));
            assert!(req2.contains(&format!("ChatGPT-Account-ID: {real_acct}")));
            let echo = format!(r#"{{"ok":true,"echo":"{new_tok_srv}"}}"#);
            write!(
                tls2,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                echo.len(),
                echo
            )
            .unwrap();
            tls2.flush().unwrap();
        });

        let mut cfg = CodexAuthConfig::from_host_auth_path(&auth_file);
        cfg.allowed_authority = format!("localhost:{port}");
        cfg.refresh_url = format!("https://localhost:{port}/oauth/token");
        cfg.use_native_roots = false;
        cfg.custom_root_certs_der = vec![cert_der.clone()];

        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_custom_root_der(cert_der)
            .with_allow_http_plaintext(true)
            .with_allow_loopback(true)
            .allow_host(format!("localhost:{port}"))
            .expect("h1")
            .allow_host("other.test")
            .expect("h2");
        // Plant a decoy fixed `auth.json.tmp` file to prove SEC-07 refresh uses a
        // randomized `create_new(true)` temp filename and never touches `auth.json.tmp`.
        let decoy_tmp = auth_file.with_extension("json.tmp");
        std::fs::write(&decoy_tmp, b"decoy-untouched").expect("write decoy");

        let extra = make_extra();
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), extra).expect("broker");
        let mount = broker.configure_codex_auth(cfg.clone()).expect("mount");
        assert!(!mount.sentinel_auth_json.contains(&old_token));
        assert!(!mount.sentinel_auth_json.contains(real_acct));
        assert!(mount.sentinel_auth_json.contains(&cfg.sentinel_token));

        // Wrong path must fail closed!
        let err_path = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("https://localhost:{port}/not-codex/secret"),
                headers: vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {}", cfg.sentinel_token),
                )],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_path.code, IpcErrorCode::PolicyDenied);

        // Wrong host must fail closed!
        let err_host = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: "https://other.test/backend-api/codex/models".to_owned(),
                headers: vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {}", cfg.sentinel_token),
                )],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_host.code, IpcErrorCode::PolicyDenied);

        // Authorized target triggers host refresh, substitutes real token, and redacts echo!
        let ok = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("https://localhost:{port}/backend-api/codex/models"),
                headers: vec![
                    (
                        "Authorization".to_owned(),
                        format!("Bearer {}", cfg.sentinel_token),
                    ),
                    (
                        "ChatGPT-Account-ID".to_owned(),
                        cfg.sentinel_account_id.clone(),
                    ),
                ],
                body_b64: None,
                timeout_ms: Some(5_000),
                max_response_bytes: None,
            })
            .expect("authorized open");
        assert_eq!(ok.status, 200);
        let r = broker.read_stream(ok.handle, 4096, 5_000).expect("read");
        let body = String::from_utf8(B64_STD.decode(&r.data_b64).unwrap()).unwrap();
        assert!(!body.contains(&new_token));
        assert!(body.contains("[REDACTED]"));

        // Verify auth.json on host was updated atomically with 0o600 mode and decoy was untouched.
        assert_eq!(std::fs::read(&decoy_tmp).unwrap(), b"decoy-untouched");
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&auth_file).unwrap()).unwrap();
        assert_eq!(
            saved["tokens"]["access_token"].as_str(),
            Some(new_token.as_str())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auth_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        srv.join().expect("srv");
    }

    #[test]
    fn sec01_path_traversal_and_encoded_dot_segments_rejected() {
        let dir = tempfile::tempdir().expect("tmp");
        let auth_file = dir.path().join("auth.json");
        let payload = B64_URL.encode(br#"{"exp":4102444800}"#);
        let tok = format!("hdr.{payload}.sig_sec01_test");
        std::fs::write(
            &auth_file,
            serde_json::to_vec(&serde_json::json!({
                "auth_mode": "chatgpt",
                "tokens": { "access_token": tok, "account_id": "acct-sec01" }
            }))
            .unwrap(),
        )
        .unwrap();
        let cfg = CodexAuthConfig::from_host_auth_path(&auth_file);
        let broker = CodexAuthBroker::load(cfg).expect("load");

        assert!(broker.is_authorized_target(
            true,
            "chatgpt.com",
            "chatgpt.com",
            "/backend-api/codex/responses"
        ));

        let malicious_paths = [
            "/backend-api/codex/../../backend-api/me",
            "/backend-api/codex/..",
            "/backend-api/codex/.",
            "/backend-api/codex/./models",
            "/backend-api/codex//models",
            "/backend-api/codex/%2e%2e/me",
            "/backend-api/codex/%2E%2E/me",
            "/backend-api/codex/%2e/models",
            "/backend-api/codex/..%2f..%2fme",
            "/backend-api/codex/%2F..%2Fme",
            "/backend-api/codex/%5c..%5cme",
            "/backend-api/codex/%5C..%5Cme",
            "/backend-api/codex/\\..\\me",
        ];
        for path in malicious_paths {
            assert!(
                !broker.is_authorized_target(true, "chatgpt.com", "chatgpt.com", path),
                "SEC-01: CodexAuthBroker::is_authorized_target must reject {path:?}"
            );
            let url = format!("https://chatgpt.com{path}");
            assert_eq!(
                parse_http_url(&url).unwrap_err().code,
                IpcErrorCode::InvalidInput,
                "SEC-01: parse_http_url must reject {url:?}"
            );
        }
    }

    #[test]
    fn sec02_http_broker_blocks_imds_private_and_unopted_localhost() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host("169.254.169.254:80")
            .unwrap()
            .allow_host("10.0.0.1:80")
            .unwrap()
            .allow_host("[::ffff:169.254.169.254]:80")
            .unwrap()
            .allow_host("[fd00:ec2::254]:80")
            .unwrap()
            .allow_host(format!("localhost:{port}"))
            .unwrap();
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();

        for url in [
            "http://169.254.169.254:80/latest/meta-data/",
            "http://10.0.0.1:80/internal",
            "http://[::ffff:169.254.169.254]:80/latest/meta-data/",
            "http://[fd00:ec2::254]:80/latest/meta-data/",
            &format!("http://localhost:{port}/loop"),
        ] {
            let err = broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: url.to_owned(),
                    headers: vec![],
                    body_b64: None,
                    timeout_ms: Some(500),
                    max_response_bytes: None,
                })
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::PolicyDenied,
                "SEC-02: {url} must fail closed with PolicyDenied, got {err:?}"
            );
        }
    }

    #[test]
    fn sec03_header_name_smuggling_and_arbitrary_header_sentinel_rejected() {
        let dir = tempfile::tempdir().expect("tmp");
        let auth_file = dir.path().join("auth.json");
        let payload = B64_URL.encode(br#"{"exp":4102444800}"#);
        let tok = format!("hdr.{payload}.sig_sec03_test");
        std::fs::write(
            &auth_file,
            serde_json::to_vec(&serde_json::json!({
                "auth_mode": "chatgpt",
                "tokens": { "access_token": tok, "account_id": "acct-sec03-9999" }
            }))
            .unwrap(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let mut cfg = CodexAuthConfig::from_host_auth_path(&auth_file);
        cfg.allowed_authority = format!("127.0.0.1:{port}");
        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host(format!("127.0.0.1:{port}"))
            .unwrap();
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        let _ = broker.configure_codex_auth(cfg.clone()).unwrap();

        // 1. RFC 9110 invalid header names ("Host ", "Transfer-Encoding ", whitespace, CTLs)
        for bad_hdr in [
            "Host ",
            " Host",
            "Transfer-Encoding ",
            "Content-Length\t",
            "X Bad",
            "X:Bad",
            "",
            "X\x0bBad",
            "X\x7fBad",
        ] {
            let err = broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: format!("http://127.0.0.1:{port}/backend-api/codex/models"),
                    headers: vec![(bad_hdr.to_owned(), "evil".to_owned())],
                    body_b64: None,
                    timeout_ms: Some(500),
                    max_response_bytes: None,
                })
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::InvalidInput,
                "SEC-03: invalid header name {bad_hdr:?} must be rejected with InvalidInput"
            );
        }

        // 2. Sentinel in arbitrary non-auth header must be PolicyDenied!
        for (hdr, val) in [
            ("X-Custom-Leak", format!("Bearer {}", cfg.sentinel_token)),
            ("User-Agent", cfg.sentinel_token.clone()),
            ("X-Acct-Leak", cfg.sentinel_account_id.clone()),
            ("Authorization", cfg.sentinel_account_id.clone()),
            ("ChatGPT-Account-ID", cfg.sentinel_token.clone()),
        ] {
            let err = broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: format!("https://127.0.0.1:{port}/backend-api/codex/models"),
                    headers: vec![(hdr.to_owned(), val)],
                    body_b64: None,
                    timeout_ms: Some(500),
                    max_response_bytes: None,
                })
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::PolicyDenied,
                "SEC-03: sentinel in {hdr:?} must be PolicyDenied"
            );
        }
    }

    #[test]
    fn sec06_http_1xx_skip_and_bounded_lines_and_request_body_cap() {
        // 1. HTTP 100 Continue + 103 Early Hints before 200 OK via real loopback TCP
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // Conn 1: 100 Continue + 103 Early Hints -> 200 OK
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_raw_http_head(&mut s1);
            let _ = s1.write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.js>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            );
            let _ = s1.flush();

            // Conn 2: oversized (>64 KiB) single header line
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_raw_http_head(&mut s2);
            let _ = s2.write_all(b"HTTP/1.1 200 OK\r\nX-Huge: ");
            let chunk = vec![b'A'; 70 * 1024];
            let _ = s2.write_all(&chunk);
            let _ = s2.write_all(b"\r\n\r\n");
            let _ = s2.flush();
        });

        let pol = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true)
            .allow_host(format!("127.0.0.1:{port}"))
            .unwrap();
        let mut broker =
            HostHttpBroker::new(pol, Arc::new(Redactor::empty()), make_extra()).unwrap();

        let open = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/upload"),
                headers: vec![("Expect".to_owned(), "100-continue".to_owned())],
                body_b64: Some(B64_STD.encode(b"data")),
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .expect("1xx followed by 200 must succeed");
        assert_eq!(open.status, 200, "SEC-06: must skip 100/103 and parse 200");
        assert!(!open.eof);
        let r = broker.read_stream(open.handle, 1024, 2_000).unwrap();
        assert_eq!(B64_STD.decode(&r.data_b64).unwrap(), b"hello");

        let huge_err = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/huge-line"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(
            huge_err.code,
            IpcErrorCode::QuotaExceeded,
            "SEC-06: >64 KiB header line must fail with QuotaExceeded"
        );
        let _ = srv.join();

        // 2. Oversized request body (>16 MiB) must fail closed before unbounded decode
        let huge_b64 = "AAAA".repeat((16 * 1024 * 1024 / 3) + 10);
        let body_err = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/big-body"),
                headers: vec![],
                body_b64: Some(huge_b64),
                timeout_ms: Some(1_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(
            body_err.code,
            IpcErrorCode::QuotaExceeded,
            "SEC-06: >16 MiB request body must fail with QuotaExceeded"
        );
    }

    #[test]
    fn sec07_zeroizing_rng_randomized_temp_and_atomic_enable_disable() {
        // 1. ZeroizingJsonValue wipes nested strings and never leaks via Debug.
        let mut zval = ZeroizingJsonValue(serde_json::json!({
            "tokens": { "access_token": "secret-tok-xyz", "refresh_token": "rt-secret" },
            "extra": ["nested-secret"]
        }));
        let dbg_val = format!("{zval:?}");
        assert!(!dbg_val.contains("secret-tok-xyz"));
        assert!(!dbg_val.contains("rt-secret"));
        zval.zeroize();
        assert_eq!(zval.0, serde_json::json!({}));

        // 2. OS RNG fails closed on empty/short/error reader (no zeros, no xorshift fallback).
        let mut empty_reader = std::io::Cursor::new(Vec::<u8>::new());
        assert_eq!(
            try_random_hex_from_reader(&mut empty_reader, 16)
                .unwrap_err()
                .code,
            IpcErrorCode::Internal
        );
        let mut short_reader = std::io::Cursor::new(vec![1u8, 2, 3]);
        assert_eq!(
            try_random_hex_from_reader(&mut short_reader, 16)
                .unwrap_err()
                .code,
            IpcErrorCode::Internal
        );
        let h1 = try_random_hex(16).expect("OS CSPRNG");
        let h2 = try_random_hex(16).expect("OS CSPRNG");
        assert_eq!(h1.len(), 32);
        assert_ne!(h1, h2);

        // 3. CodexAuthBroker scrubs tokens out of raw_json and hides secrets in Debug.
        let dir = tempfile::tempdir().expect("tmp");
        let auth_file = dir.path().join("auth.json");
        let payload = B64_URL.encode(br#"{"exp":4102444800}"#);
        let tok = format!("hdr.{payload}.sec07_super_secret_token");
        let rt = "rt-sec07-secret-refresh-token";
        let acct = "acct-sec07-real-987654321";
        std::fs::write(
            &auth_file,
            serde_json::to_vec(&serde_json::json!({
                "auth_mode": "chatgpt",
                "tokens": {
                    "access_token": tok,
                    "refresh_token": rt,
                    "account_id": acct,
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = CodexAuthBroker::load(CodexAuthConfig::from_host_auth_path(&auth_file))
            .expect("load codex");
        let dbg_broker = format!("{loaded:?}");
        assert!(!dbg_broker.contains(&tok));
        assert!(!dbg_broker.contains(rt));
        assert!(!dbg_broker.contains(acct));
        // Tokens must not remain in raw_json at rest.
        assert!(loaded.raw_json.0["tokens"].get("access_token").is_none());
        assert!(loaded.raw_json.0["tokens"].get("refresh_token").is_none());
        drop(loaded);

        // 4. Atomic enable_codex_auth / disable_codex_auth:
        //    a) Failing enable_codex_auth leaves disabled policy and extra_redactor untouched!
        let extra = make_extra();
        let mut broker = HostHttpBroker::new(
            NetworkTlsPolicy::disabled(),
            Arc::new(Redactor::empty()),
            Arc::clone(&extra),
        )
        .unwrap();
        let bad_cfg = CodexAuthConfig::from_host_auth_path(dir.path().join("nonexistent.json"));
        assert!(broker.enable_codex_auth(bad_cfg).is_err());
        assert_eq!(broker.policy().tls_mode, TlsStackMode::Disabled);
        assert!(broker.policy().allowed_hosts.is_empty());
        assert!(extra.read().unwrap().is_none());

        //    b) Successful enable_codex_auth upgrades policy & sets extra_redactor,
        //       and disable_codex_auth atomically revokes chatgpt.com and restores Disabled!
        let mut good_cfg = CodexAuthConfig::from_host_auth_path(&auth_file);
        good_cfg.use_native_roots = false;
        let _mount = broker.enable_codex_auth(good_cfg).expect("enable atomic");
        assert_eq!(broker.policy().tls_mode, TlsStackMode::HostRustls);
        assert!(broker.policy().permits_host("chatgpt.com"));
        assert!(extra.read().unwrap().is_some());

        broker.disable_codex_auth();
        assert_eq!(broker.policy().tls_mode, TlsStackMode::Disabled);
        assert!(!broker.policy().permits_host("chatgpt.com"));
        assert!(broker.policy().allowed_hosts.is_empty());
        assert!(extra.read().unwrap().is_none());

        // 5. write_private_new_file rejects pre-existing target (create_new(true)) and sets 0600.
        let existing = dir.path().join("already-exists.tmp");
        std::fs::write(&existing, b"original").unwrap();
        assert!(write_private_new_file(&existing, b"overwrite").is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"original");
    }

    struct SpyCredentialProvider {
        inner: StaticMemoryCredentialProvider,
        resolve_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl HttpCredentialProvider for SpyCredentialProvider {
        fn provider_kind(&self) -> &'static str {
            "spy"
        }

        fn supports_ref(&self, secret_ref: &str) -> bool {
            let key = secret_ref.strip_prefix("spy:").unwrap_or(secret_ref);
            self.inner.supports_ref(key)
        }

        fn resolve_secret(&self, secret_ref: &str) -> Result<Zeroizing<String>, IpcError> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            let key = secret_ref.strip_prefix("spy:").unwrap_or(secret_ref);
            self.inner.resolve_secret(key)
        }
    }

    fn read_all_stream(broker: &mut HostHttpBroker, handle: i64) -> Result<Vec<u8>, IpcError> {
        let mut combined = Vec::new();
        loop {
            let chunk = broker.read_stream(handle, 4096, 5_000)?;
            if !chunk.data_b64.is_empty() {
                combined.extend_from_slice(&B64_STD.decode(&chunk.data_b64).expect("b64"));
            }
            if chunk.eof {
                break;
            }
        }
        Ok(combined)
    }

    #[test]
    fn gate2a_http_rule_matching_and_denial_and_wildcards() {
        // 1. Validate safe wildcard & reject unsafe patterns / IP-bypass tricks.
        let wildcard_rule = HttpRule {
            name: Some("subdomains".to_owned()),
            hosts: vec!["*.EXAMPLE.COM".to_owned(), "api.exact.test:8443".to_owned()],
            path_prefixes: vec!["/v1/chat".to_owned()],
            methods: vec!["get".to_owned()],
            max_response_bytes: Some(1024),
            approval: HttpApprovalMode::Auto,
            inject_headers: vec![],
        }
        .normalized()
        .expect("valid wildcard rule");
        assert_eq!(
            wildcard_rule.hosts,
            vec!["*.example.com", "api.exact.test:8443"]
        );
        assert_eq!(wildcard_rule.methods, vec!["GET"]);
        assert!(wildcard_rule.matches_request("sub.example.com", 443, true, "/v1/chat", "GET"));
        assert!(wildcard_rule.matches_request(
            "a.b.example.com",
            443,
            true,
            "/v1/chat/completions",
            "GET"
        ));
        assert!(!wildcard_rule.matches_request("example.com", 443, true, "/v1/chat", "GET"));
        assert!(!wildcard_rule.matches_request("notexample.com", 443, true, "/v1/chat", "GET"));
        assert!(!wildcard_rule.matches_request("sub.example.com", 8443, true, "/v1/chat", "GET"));
        assert!(wildcard_rule.matches_request("api.exact.test", 8443, true, "/v1/chat", "GET"));
        assert!(!wildcard_rule.matches_request("api.exact.test", 443, true, "/v1/chat", "GET"));
        // Segment boundary check: /v1/chat_evil must NOT match /v1/chat!
        assert!(!wildcard_rule.matches_request(
            "sub.example.com",
            443,
            true,
            "/v1/chat_evil",
            "GET"
        ));
        // Method denial: DELETE must NOT match GET-only rule!
        assert!(!wildcard_rule.matches_request("sub.example.com", 443, true, "/v1/chat", "DELETE"));

        for bad_host in [
            "*",
            "*:443",
            "*.",
            "*.com",
            "*.127.0.0.1",
            "*.[::1]",
            "a.*.example.com",
            "0177.0.0.1",
            "2130706433",
            "127.1",
            "0x7f000001",
            "example.com.",
            "api.example.com:0",
        ] {
            let bad = HttpRule {
                name: None,
                hosts: vec![bad_host.to_owned()],
                path_prefixes: vec!["/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: None,
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![],
            };
            assert!(
                bad.validate().is_err(),
                "HttpRule must reject unsafe host pattern {bad_host:?}"
            );
        }

        // 2. Runtime enforcement + audit logging of every denial reason.
        let policy = NetworkTlsPolicy::host_rustls().with_native_roots(false);
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        broker.add_rule(wildcard_rule).unwrap();

        // Wrong host
        let err_host = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: "https://evil.other.com/v1/chat".to_owned(),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(500),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_host.code, IpcErrorCode::PolicyDenied);

        // Wrong path prefix
        let err_path = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: "https://sub.example.com/v2/admin".to_owned(),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(500),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_path.code, IpcErrorCode::PolicyDenied);

        // Dot-segment / encoded traversal (SEC-01)
        for traversal_url in [
            "https://sub.example.com/v1/chat/../../secret",
            "https://sub.example.com/v1/chat/%2e%2e/secret",
            "https://sub.example.com/v1/chat//secret",
            "https://sub.example.com/v1/chat/%2fsecret",
            "https://sub.example.com/v1/chat/%5csecret",
        ] {
            let err_trav = broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: traversal_url.to_owned(),
                    headers: vec![],
                    body_b64: None,
                    timeout_ms: Some(500),
                    max_response_bytes: None,
                })
                .unwrap_err();
            assert_eq!(
                err_trav.code,
                IpcErrorCode::InvalidInput,
                "traversal URL {traversal_url:?} must fail with InvalidInput"
            );
        }

        // Disallowed HTTP method (DELETE when only GET allowed)
        let err_method = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "DELETE".to_owned(),
                url: "https://sub.example.com/v1/chat/123".to_owned(),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(500),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_method.code, IpcErrorCode::PolicyDenied);
        assert!(err_method.message.contains("DELETE"));

        // Every denied request must appear in structured audit_log() with allowed == false.
        assert_eq!(broker.audit_log().len(), 8);
        assert!(broker.audit_log().iter().all(|e| !e.allowed));
        assert!(broker.audit_log().iter().all(|e| e.deny_reason.is_some()));
        assert_eq!(broker.audit_log().last().unwrap().method, "DELETE");
    }

    #[test]
    fn gate2a_ssrf_and_redirect_denied_before_secret_resolution() {
        let resolve_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let top_secret = "sk-never-sent-to-ssrf-or-redirect-0123456789";
        let spy_provider = Arc::new(SpyCredentialProvider {
            inner: StaticMemoryCredentialProvider::new().with_secret("TOP_SECRET", top_secret),
            resolve_calls: Arc::clone(&resolve_calls),
        });

        // 1. SSRF / IMDS / IPv4-mapped IPv6 / unopted localhost MUST deny in Step 3
        //    BEFORE Step 5 resolves ANY secret!
        let local_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let local_port = local_listener.local_addr().unwrap().port();
        let mut policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        policy.allow_loopback = false;
        policy.allow_private_ips = false;

        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        broker
            .register_credential_provider(spy_provider.clone())
            .unwrap();
        broker
            .add_rule(HttpRule {
                name: Some("ssrf-targets".to_owned()),
                hosts: vec![
                    "169.254.169.254:80".to_owned(),
                    "10.0.0.1:80".to_owned(),
                    "[::ffff:169.254.169.254]:80".to_owned(),
                    "[fd00:ec2::254]:80".to_owned(),
                    format!("localhost:{local_port}"),
                ],
                path_prefixes: vec!["/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: None,
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![HttpHeaderSecretRule::direct(
                    "Authorization",
                    "spy:TOP_SECRET",
                    "Bearer {secret}",
                )],
            })
            .unwrap();

        for ssrf_url in [
            "http://169.254.169.254:80/latest/meta-data/",
            "http://10.0.0.1:80/internal",
            "http://[::ffff:169.254.169.254]:80/latest/meta-data/",
            "http://[fd00:ec2::254]:80/latest/meta-data/",
            &format!("http://localhost:{local_port}/loop"),
        ] {
            let err = broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: ssrf_url.to_owned(),
                    headers: vec![],
                    body_b64: None,
                    timeout_ms: Some(500),
                    max_response_bytes: None,
                })
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::PolicyDenied,
                "SSRF target {ssrf_url} must fail with PolicyDenied"
            );
        }
        assert_eq!(
            resolve_calls.load(Ordering::SeqCst),
            0,
            "Step 3 SSRF denial MUST happen strictly BEFORE Step 5 secret resolution"
        );

        // 2. Redirect hops re-verify Steps 1-5:
        //    (a) Redirect from allowed Server A -> unauthorized Server B fails BEFORE connecting to B
        //        or resolving secrets for B.
        //    (b) Redirect from allowed Server A -> SSRF IP fails in Step 3 BEFORE resolving secrets.
        //    (c) Cross-origin redirect from secret-injected Server A -> allowed non-secret Server C
        //        strips Authorization and NEVER sends Server A's secret to Server C!
        let srv_a = TcpListener::bind("127.0.0.1:0").expect("bind A");
        let port_a = srv_a.local_addr().unwrap().port();
        let srv_b = TcpListener::bind("127.0.0.1:0").expect("bind B");
        let port_b = srv_b.local_addr().unwrap().port();
        let srv_c = TcpListener::bind("127.0.0.1:0").expect("bind C");
        let port_c = srv_c.local_addr().unwrap().port();

        let b_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b_hits_clone = Arc::clone(&b_hits);
        srv_b.set_nonblocking(true).unwrap();

        let c_received_head = Arc::new(Mutex::new(String::new()));
        let c_head_clone = Arc::clone(&c_received_head);

        let thread_a = thread::spawn(move || {
            for (idx, loc) in [
                format!("http://127.0.0.1:{port_b}/steal"),
                "http://169.254.169.254:80/latest/meta-data/".to_owned(),
                format!("http://127.0.0.1:{port_c}/public-dest"),
            ]
            .into_iter()
            .enumerate()
            {
                let (mut s, _) = srv_a.accept().unwrap();
                let req = read_raw_http_head(&mut s);
                if idx == 2 {
                    assert!(
                        req.contains(&format!("Authorization: Bearer {top_secret}")),
                        "hop 0 on authorized /with-secret must receive secret"
                    );
                }
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });

        let thread_c = thread::spawn(move || {
            let (mut s, _) = srv_c.accept().unwrap();
            let req = read_raw_http_head(&mut s);
            *c_head_clone.lock().unwrap() = req;
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
        });

        let mut redir_policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        redir_policy.max_redirects = 3;

        let mut redir_broker =
            HostHttpBroker::new(redir_policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        redir_broker
            .register_credential_provider(spy_provider)
            .unwrap();
        redir_broker
            .set_rules(vec![
                HttpRule {
                    name: Some("redirector-public".to_owned()),
                    hosts: vec![format!("127.0.0.1:{port_a}")],
                    path_prefixes: vec!["/start".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![],
                },
                HttpRule {
                    name: Some("redirector-secret".to_owned()),
                    hosts: vec![format!("127.0.0.1:{port_a}")],
                    path_prefixes: vec!["/with-secret".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![HttpHeaderSecretRule::direct(
                        "Authorization",
                        "spy:TOP_SECRET",
                        "Bearer {secret}",
                    )],
                },
                HttpRule {
                    name: Some("ssrf-bait-rule".to_owned()),
                    hosts: vec!["169.254.169.254:80".to_owned()],
                    path_prefixes: vec!["/".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![HttpHeaderSecretRule::direct(
                        "Authorization",
                        "spy:TOP_SECRET",
                        "Bearer {secret}",
                    )],
                },
                HttpRule {
                    name: Some("dest-public".to_owned()),
                    hosts: vec![format!("127.0.0.1:{port_c}")],
                    path_prefixes: vec!["/public-dest".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![],
                },
            ])
            .unwrap();

        // (a) Redirect to unauthorized Server B denied; resolve_calls stays 0; B untouched.
        let err_b = redir_broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_a}/start"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_b.code, IpcErrorCode::PolicyDenied);
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);
        if srv_b.accept().is_ok() {
            b_hits_clone.fetch_add(1, Ordering::SeqCst);
        }
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);

        // (b) Redirect to SSRF IP (even matching ssrf-bait-rule with secret!) denied in Step 3
        //     BEFORE Step 5 secret resolution!
        let err_ssrf = redir_broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_a}/start"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_ssrf.code, IpcErrorCode::PolicyDenied);
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

        // (c) Cross-origin redirect from /with-secret -> Server C succeeds,
        //     resolving secret ONLY ONCE (for Server A) and stripping Authorization on Server C!
        let ok_c = redir_broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_a}/with-secret"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .expect("cross-origin redirect to allowed public C");
        assert_eq!(ok_c.status, 200);
        let body_c = read_all_stream(&mut redir_broker, ok_c.handle).unwrap();
        assert_eq!(body_c, b"ok");
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

        thread_a.join().unwrap();
        thread_c.join().unwrap();
        let c_head = c_received_head.lock().unwrap().clone();
        assert!(
            !c_head.contains(top_secret),
            "secret MUST NEVER be forwarded across redirect to non-secret target"
        );
        assert!(
            !c_head.to_ascii_lowercase().contains("authorization:"),
            "Authorization header must be stripped on cross-origin redirect"
        );
    }

    #[test]
    fn gate2a_live_loopback_placeholder_and_secretspec_echo_and_sse_redaction() {
        use crate::secrets::{SecretPolicy, SecretPolicyEntry};

        // 1. Set up a real `secretspec >= 0.22` ValidatedSecretSession (dotenv provider,
        //    with allow_guest_read_only_bytes = false!).
        let tmp = tempfile::tempdir().expect("tmp");
        let real_secret_ss = "sk-secretspec-live-echo-secret-998877665544";
        let real_secret_mem = "tok-memory-sse-split-secret-abcdef0123456789";
        let placeholder_ss = "parru_placeholder_ss_token_xyz";
        let placeholder_mem = "parru_placeholder_mem_token_abc";

        std::fs::write(
            tmp.path().join(".env"),
            format!("API_KEY={real_secret_ss}\n"),
        )
        .expect("write .env");
        let spec_toml = r#"
[project]
name = "parru-gate2a-test"
revision = "1.0"

[profiles.default]
API_KEY = { description = "Live test API key", required = true }
"#;
        let ss_provider = SecretSpecProvider::from_toml(spec_toml, tmp.path(), "default")
            .expect("secretspec from_toml")
            .with_provider("dotenv:.env")
            .expect("dotenv provider");
        let sec_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("API_KEY").unwrap())
            .unwrap();
        let validated_session = Arc::new(
            ss_provider
                .validate_with_policy(&sec_policy)
                .expect("validate_with_policy"),
        );
        // Confirm guest read-only bytes remain denied while host broker resolves safely!
        assert!(
            validated_session
                .vault()
                .resolve_named_bytes_read_only("API_KEY")
                .is_err()
        );

        let ss_cred = Arc::new(SecretSpecCredentialProvider::from_validated_session(
            validated_session,
        ));
        assert_eq!(ss_cred.provider_kind(), "secretspec");
        assert!(!format!("{ss_cred:?}").contains(real_secret_ss));

        let mem_cred = Arc::new(
            StaticMemoryCredentialProvider::new().with_secret("SSE_TOKEN", real_secret_mem),
        );
        assert!(!format!("{mem_cred:?}").contains(real_secret_mem));

        // 2. Start live loopback HTTP server that asserts real secrets arrived on wire,
        //    then echoes them back in BOTH response headers, response body, AND a chunked
        //    SSE stream split directly across the middle of the secret!
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // Request 1: SecretSpec placeholder swap -> echo in header + body
            let (mut s1, _) = listener.accept().expect("accept1");
            let req1 = read_raw_http_head(&mut s1);
            assert!(
                req1.contains(&format!("Authorization: Bearer {real_secret_ss}")),
                "server must receive real secretspec secret on wire; got:\n{req1}"
            );
            assert!(
                !req1.contains(placeholder_ss),
                "placeholder must never reach upstream server"
            );
            let body1 = format!(r#"{{"echo_secret":"{real_secret_ss}","ok":true}}"#);
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo-Auth: Bearer {real_secret_ss}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body1.len(),
                body1
            );
            s1.write_all(resp1.as_bytes()).unwrap();
            s1.flush().unwrap();
            let _ = s1.shutdown(std::net::Shutdown::Write);

            // Request 2: Memory provider placeholder swap -> chunked SSE stream split mid-secret!
            let (mut s2, _) = listener.accept().expect("accept2");
            let req2 = read_raw_http_head(&mut s2);
            assert!(
                req2.contains(&format!("X-Api-Key: {real_secret_mem}")),
                "server must receive real memory secret on wire; got:\n{req2}"
            );
            assert!(!req2.contains(placeholder_mem));
            let split = real_secret_mem.len() / 2;
            let sse1 = format!("data: prefix {} ", &real_secret_mem[..split]);
            // Note: split directly without space so secret spans chunk 1 -> chunk 2!
            let sse1_exact = format!("data: token={}", &real_secret_mem[..split]);
            let sse2_exact = format!("{} end\n\n", &real_secret_mem[split..]);
            let _ = sse1;
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write!(s2, "{:x}\r\n{}\r\n", sse1_exact.len(), sse1_exact).unwrap();
            s2.flush().unwrap();
            write!(s2, "{:x}\r\n{}\r\n0\r\n\r\n", sse2_exact.len(), sse2_exact).unwrap();
            s2.flush().unwrap();
            let _ = s2.shutdown(std::net::Shutdown::Write);
        });

        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        let extra = make_extra();
        // Start with an EMPTY base_redactor to prove automatic broker registration scrubs everything!
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), Arc::clone(&extra)).unwrap();
        broker.register_credential_provider(ss_cred).unwrap();
        broker.register_credential_provider(mem_cred).unwrap();
        broker
            .set_rules(vec![
                HttpRule {
                    name: Some("echo-json".to_owned()),
                    hosts: vec![format!("127.0.0.1:{port}")],
                    path_prefixes: vec!["/api/echo".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![HttpHeaderSecretRule::placeholder(
                        "Authorization",
                        placeholder_ss,
                        "secretspec:API_KEY",
                        "Bearer {secret}",
                    )],
                },
                HttpRule {
                    name: Some("echo-sse".to_owned()),
                    hosts: vec![format!("127.0.0.1:{port}")],
                    path_prefixes: vec!["/api/sse".to_owned()],
                    methods: vec!["GET".to_owned()],
                    max_response_bytes: None,
                    approval: HttpApprovalMode::Auto,
                    inject_headers: vec![HttpHeaderSecretRule::placeholder(
                        "X-Api-Key",
                        placeholder_mem,
                        "memory:SSE_TOKEN",
                        "{secret}",
                    )],
                },
            ])
            .unwrap();

        // Anti-exfiltration check: sending placeholder_ss in wrong header or wrong route MUST fail closed!
        assert_eq!(
            broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: format!("http://127.0.0.1:{port}/api/echo"),
                    headers: vec![("X-Leak".to_owned(), placeholder_ss.to_owned())],
                    body_b64: None,
                    timeout_ms: Some(1_000),
                    max_response_bytes: None,
                })
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );
        assert_eq!(
            broker
                .open_stream(&HttpStreamOpenRequest {
                    method: "GET".to_owned(),
                    url: format!("http://127.0.0.1:{port}/api/sse"),
                    headers: vec![(
                        "Authorization".to_owned(),
                        format!("Bearer {placeholder_ss}"),
                    )],
                    body_b64: None,
                    timeout_ms: Some(1_000),
                    max_response_bytes: None,
                })
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );

        // Request 1: SecretSpec echo (header + JSON body)
        let open1 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/api/echo"),
                headers: vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {placeholder_ss}"),
                )],
                body_b64: None,
                timeout_ms: Some(3_000),
                max_response_bytes: None,
            })
            .expect("open1");
        assert_eq!(open1.status, 200);
        let echo_hdr = open1
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-echo-auth"))
            .map(|(_, v)| v.as_str())
            .expect("x-echo-auth header");
        assert!(
            !echo_hdr.contains(real_secret_ss) && echo_hdr.contains("[REDACTED]"),
            "response header must redact auto-registered secretspec secret; got {echo_hdr:?}"
        );
        let body1 = String::from_utf8(read_all_stream(&mut broker, open1.handle).unwrap()).unwrap();
        assert!(
            !body1.contains(real_secret_ss) && body1.contains("[REDACTED]"),
            "response body must redact auto-registered secretspec secret; got {body1:?}"
        );

        // Request 2: Chunked SSE stream split mid-secret
        let open2 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/api/sse"),
                headers: vec![("X-Api-Key".to_owned(), placeholder_mem.to_owned())],
                body_b64: None,
                timeout_ms: Some(3_000),
                max_response_bytes: None,
            })
            .expect("open2");
        assert_eq!(open2.status, 200);
        let body2 = String::from_utf8(read_all_stream(&mut broker, open2.handle).unwrap()).unwrap();
        assert!(
            !body2.contains(real_secret_mem) && body2.contains("[REDACTED]"),
            "SSE stream must scrub split secret across chunk boundary; got {body2:?}"
        );
        assert!(body2.contains("data: token=[REDACTED] end"));

        // Shared session extra_redactor MUST scrub BOTH secrets (protecting stdout/stderr too!).
        let session_red = extra
            .read()
            .unwrap()
            .clone()
            .expect("extra_redactor populated");
        let simulated_stdout = format!("leaked {real_secret_ss} and {real_secret_mem}");
        let scrubbed_stdout =
            String::from_utf8(session_red.redact_bytes(simulated_stdout.as_bytes())).unwrap();
        assert!(!scrubbed_stdout.contains(real_secret_ss));
        assert!(!scrubbed_stdout.contains(real_secret_mem));
        assert_eq!(scrubbed_stdout, "leaked [REDACTED] and [REDACTED]");

        srv.join().unwrap();
    }

    #[test]
    fn gate2a_max_response_bytes_per_route_enforced_content_length_and_chunked() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // 1. Under-cap response (32 bytes <= 64)
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_raw_http_head(&mut s1);
            let ok_body = "A".repeat(32);
            let _ = write!(
                s1,
                "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{ok_body}"
            );
            let _ = s1.flush();
            let _ = s1.shutdown(std::net::Shutdown::Write);

            // 2. Oversized Content-Length (128 bytes > 64)
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_raw_http_head(&mut s2);
            let big_body = "B".repeat(128);
            let _ = write!(
                s2,
                "HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n{big_body}"
            );
            let _ = s2.flush();
            let _ = s2.shutdown(std::net::Shutdown::Write);

            // 3. Oversized chunked stream (40 + 40 = 80 > 64)
            let (mut s3, _) = listener.accept().unwrap();
            let _ = read_raw_http_head(&mut s3);
            let c = "C".repeat(40);
            let _ = s3.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            let _ = write!(
                s3,
                "{:x}\r\n{c}\r\n{:x}\r\n{c}\r\n0\r\n\r\n",
                c.len(),
                c.len()
            );
            let _ = s3.flush();
            let _ = s3.shutdown(std::net::Shutdown::Write);
        });

        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        broker
            .add_rule(HttpRule {
                name: Some("capped-route".to_owned()),
                hosts: vec![format!("127.0.0.1:{port}")],
                path_prefixes: vec!["/capped".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: Some(64),
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![],
            })
            .unwrap();

        // 1. Under cap succeeds
        let o1 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/capped/ok"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: Some(1_000_000), // rule cap (64) must still win!
            })
            .expect("under-cap succeeds");
        let b1 = read_all_stream(&mut broker, o1.handle).expect("read under-cap");
        assert_eq!(b1.len(), 32);

        // 2. Oversized Content-Length rejected with QuotaExceeded
        let err_cl = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/capped/big-cl"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .unwrap_err();
        assert_eq!(err_cl.code, IpcErrorCode::QuotaExceeded);

        // 3. Oversized chunked stream rejected with QuotaExceeded during streaming read
        let o3 = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/capped/big-chunked"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(2_000),
                max_response_bytes: None,
            })
            .expect("open chunked");
        let err_chunk = read_all_stream(&mut broker, o3.handle).unwrap_err();
        assert_eq!(err_chunk.code, IpcErrorCode::QuotaExceeded);

        srv.join().unwrap();
    }

    #[test]
    fn prompt_can_reenter_broker_and_revoke_a_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let server = thread::spawn(move || {
            for response in [
                "200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                "302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                let head = read_raw_http_head(&mut socket);
                assert!(head.starts_with("GET /start "));
                write!(socket, "HTTP/1.1 {response}").unwrap();
                socket.flush().unwrap();
            }
        });
        let mut policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        policy.max_redirects = 1;
        let mut host =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        host.add_rule(HttpRule {
            name: Some("confirm".into()),
            hosts: vec![authority.clone()],
            path_prefixes: vec!["/".into()],
            methods: vec!["GET".into()],
            max_response_bytes: None,
            approval: HttpApprovalMode::Prompt,
            inject_headers: vec![],
        })
        .unwrap();
        let broker = Arc::new(Mutex::new(host));
        let same = Arc::downgrade(&broker);
        broker
            .lock()
            .unwrap()
            .set_approval_callback(Arc::new(move |prompt| {
                let shared = same.upgrade().unwrap();
                let mut guard = shared
                    .try_lock()
                    .expect("prompt must run outside the broker lock");
                assert_eq!(guard.describe_permissions().rules.len(), 1);
                assert!(!guard.policy_json().is_empty());
                if prompt.path == "/next" {
                    guard.clear_rules();
                }
                HttpApprovalDecision::Allow
            }));
        let req = HttpStreamOpenRequest {
            method: "GET".into(),
            url: format!("http://{authority}/start"),
            headers: vec![],
            body_b64: None,
            timeout_ms: Some(2000),
            max_response_bytes: None,
        };
        let open = || HostHttpBroker::open_stream_for_turn_with_mutex(&broker, &req, 42);
        let opened = open().unwrap();
        {
            let mut guard = broker.lock().unwrap();
            assert_eq!(guard.streams[&opened.handle].turn_id, Some(42));
            assert_eq!(read_all_stream(&mut guard, opened.handle).unwrap(), b"ok");
        }
        let err = open().unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PolicyDenied);
        let guard = broker.lock().unwrap();
        assert!(guard.rules().is_empty());
        assert_eq!(guard.active_count(), 0);
        let denied = guard.audit_log().last().unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.path, "/next");
        server.join().unwrap();
    }

    #[test]
    fn prompt_aborts_if_turn_cancelled_or_expired_during_approval() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let server = thread::spawn(move || {
            loop {
                let (mut socket, _) = listener.accept().unwrap();
                let head = read_raw_http_head(&mut socket);
                if head.starts_with("GET /shutdown ") {
                    let _ = write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = socket.flush();
                    break;
                }
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let resp = if head.starts_with("GET /redirect ") {
                    "302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                write!(socket, "HTTP/1.1 {resp}").unwrap();
                socket.flush().unwrap();
            }
        });

        let mut policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        policy.max_redirects = 1;
        let mut host =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        host.add_rule(HttpRule {
            name: Some("confirm".into()),
            hosts: vec![authority.clone()],
            path_prefixes: vec!["/".into()],
            methods: vec!["GET".into()],
            max_response_bytes: None,
            approval: HttpApprovalMode::Prompt,
            inject_headers: vec![],
        })
        .unwrap();
        let broker = Arc::new(Mutex::new(host));

        let seq = Arc::new(AtomicU64::new(7));
        let cancel = Arc::new(AtomicBool::new(false));
        let timeout = Arc::new(AtomicBool::new(false));
        let make_turn = || HttpOpenTurn {
            id: 7,
            epoch: None,
            validity: Some(HttpTurnValidity {
                sequence: Arc::clone(&seq),
                cancel: Arc::clone(&cancel),
                timeout: Arc::clone(&timeout),
                deadline: None,
                io: None,
            }),
        };

        // 1. Turn cancelled during Prompt -> must abort even when approval returns Allow.
        let cancel_cb = Arc::clone(&cancel);
        broker
            .lock()
            .unwrap()
            .set_approval_callback(Arc::new(move |_| {
                cancel_cb.store(true, Ordering::Release);
                HttpApprovalDecision::Allow
            }));
        let req = HttpStreamOpenRequest {
            method: "GET".into(),
            url: format!("http://{authority}/start"),
            headers: vec![],
            body_b64: None,
            timeout_ms: Some(2000),
            max_response_bytes: None,
        };
        let err = HostHttpBroker::open_stream_for_turn_with_mutex(&broker, &req, make_turn())
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Cancelled);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(broker.lock().unwrap().active_count(), 0);
        cancel.store(false, Ordering::Release);

        // 2. Turn expired during Prompt -> BudgetExceeded, zero outbound connects.
        let timeout_cb = Arc::clone(&timeout);
        broker
            .lock()
            .unwrap()
            .set_approval_callback(Arc::new(move |_| {
                timeout_cb.store(true, Ordering::Release);
                HttpApprovalDecision::Allow
            }));
        let err = HostHttpBroker::open_stream_for_turn_with_mutex(&broker, &req, make_turn())
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::BudgetExceeded);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(broker.lock().unwrap().active_count(), 0);
        timeout.store(false, Ordering::Release);

        // 3. Turn superseded (sequence advanced) during Prompt -> Cancelled, zero connects.
        let seq_cb = Arc::clone(&seq);
        broker
            .lock()
            .unwrap()
            .set_approval_callback(Arc::new(move |_| {
                seq_cb.store(8, Ordering::Release);
                HttpApprovalDecision::Allow
            }));
        let err = HostHttpBroker::open_stream_for_turn_with_mutex(&broker, &req, make_turn())
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Cancelled);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(broker.lock().unwrap().active_count(), 0);
        seq.store(7, Ordering::Release);

        // 4. Turn cancelled during redirect hop 2 Prompt -> hop 1 connects once, /next never fires.
        let cancel_hop2 = Arc::clone(&cancel);
        broker
            .lock()
            .unwrap()
            .set_approval_callback(Arc::new(move |prompt| {
                if prompt.path == "/next" {
                    cancel_hop2.store(true, Ordering::Release);
                }
                HttpApprovalDecision::Allow
            }));
        let redir_req = HttpStreamOpenRequest {
            url: format!("http://{authority}/redirect"),
            ..req
        };
        let err = HostHttpBroker::open_stream_for_turn_with_mutex(&broker, &redir_req, make_turn())
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Cancelled);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(broker.lock().unwrap().active_count(), 0);
        assert!(!broker.lock().unwrap().audit_log().last().unwrap().allowed);

        // Shut down the local test listener cleanly.
        let mut bye = TcpStream::connect(&authority).unwrap();
        write!(bye, "GET /shutdown HTTP/1.1\r\nHost: {authority}\r\n\r\n").unwrap();
        bye.flush().unwrap();
        drop(bye);
        server.join().unwrap();
    }

    #[test]
    fn gate2a_prompt_approval_callback_audit_log_and_describe_permissions_zero_secrets() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let secret_val = "sk-prompt-ultra-secret-value-5566778899";
        let placeholder_val = "parru_prompt_placeholder_1234";

        let srv = thread::spawn(move || {
            // Only the SINGLE approved request should ever reach the server!
            let (mut s, _) = listener.accept().unwrap();
            let req = read_raw_http_head(&mut s);
            assert!(req.contains(&format!("Authorization: Bearer {secret_val}")));
            let body = "approved-ok";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
        });

        let resolve_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spy = Arc::new(SpyCredentialProvider {
            inner: StaticMemoryCredentialProvider::new().with_secret("PROMPT_KEY", secret_val),
            resolve_calls: Arc::clone(&resolve_calls),
        });

        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_http_plaintext(true);
        let mut broker =
            HostHttpBroker::new(policy, Arc::new(Redactor::empty()), make_extra()).unwrap();
        broker.register_credential_provider(spy).unwrap();
        broker
            .add_rule(HttpRule {
                name: Some("sensitive-write".to_owned()),
                hosts: vec![format!("127.0.0.1:{port}")],
                path_prefixes: vec!["/mutate".to_owned()],
                methods: vec!["POST".to_owned()],
                max_response_bytes: Some(8192),
                approval: HttpApprovalMode::Prompt,
                inject_headers: vec![HttpHeaderSecretRule::placeholder(
                    "Authorization",
                    placeholder_val,
                    "spy:PROMPT_KEY",
                    "Bearer {secret}",
                )],
            })
            .unwrap();

        let make_req = || HttpStreamOpenRequest {
            method: "POST".to_owned(),
            url: format!("http://127.0.0.1:{port}/mutate/items"),
            headers: vec![(
                "Authorization".to_owned(),
                format!("Bearer {placeholder_val}"),
            )],
            body_b64: Some(B64_STD.encode(b"{\"x\":1}")),
            timeout_ms: Some(2_000),
            max_response_bytes: None,
        };

        // 1. No callback registered -> fail closed BEFORE secret resolution!
        let err_no_cb = broker.open_stream(&make_req()).unwrap_err();
        assert_eq!(err_no_cb.code, IpcErrorCode::PolicyDenied);
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

        // 2. Callback denies -> denied BEFORE secret resolution, inspects full metadata!
        let seen_requests: Arc<Mutex<Vec<HttpApprovalRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_deny = Arc::clone(&seen_requests);
        broker.set_approval_callback(Arc::new(move |req| {
            seen_deny.lock().unwrap().push(req.clone());
            HttpApprovalDecision::DenyWithReason("operator rejected write".to_owned())
        }));
        let err_denied = broker.open_stream(&make_req()).unwrap_err();
        assert_eq!(err_denied.code, IpcErrorCode::PolicyDenied);
        assert!(err_denied.message.contains("operator rejected write"));
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

        {
            let seen = seen_requests.lock().unwrap();
            assert_eq!(seen.len(), 1);
            let r = &seen[0];
            assert_eq!(r.method, "POST");
            assert_eq!(r.host, "127.0.0.1");
            assert_eq!(r.port, port);
            assert_eq!(r.path, "/mutate/items");
            assert_eq!(r.resolved_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(r.rule_name.as_deref(), Some("sensitive-write"));
            assert_eq!(r.injected_header_names, vec!["Authorization"]);
            assert!(!r.url_without_secrets.contains(secret_val));
        }

        // 3. Callback approves -> succeeds, resolves secret once, updates audit log!
        broker.set_approval_callback(Arc::new(|_| HttpApprovalDecision::Allow));
        let ok = broker.open_stream(&make_req()).expect("approved open");
        assert_eq!(ok.status, 200);
        let body = String::from_utf8(read_all_stream(&mut broker, ok.handle).unwrap()).unwrap();
        assert_eq!(body, "approved-ok");
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

        // Verify structured audit log entries (2 denied + 1 allowed)
        let log = broker.audit_log();
        assert_eq!(log.len(), 3);
        assert!(!log[0].allowed);
        assert_eq!(log[0].approval, Some(HttpApprovalMode::Prompt));
        assert!(log[0].injected_headers.is_empty());

        assert!(!log[1].allowed);
        assert_eq!(log[1].approval, Some(HttpApprovalMode::Prompt));
        assert_eq!(
            log[1].deny_reason.as_deref(),
            Some("operator rejected write")
        );

        assert!(log[2].allowed);
        assert_eq!(log[2].approval, Some(HttpApprovalMode::Prompt));
        assert_eq!(log[2].status_code, Some(200));
        assert_eq!(log[2].request_bytes, 7);
        assert_eq!(log[2].response_bytes, 11);
        assert_eq!(log[2].injected_headers, vec!["Authorization"]);
        assert_eq!(log[2].resolved_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        // Verify describe_permissions() + audit_log_json() + Debug contain ZERO secret values!
        let perms = broker.describe_permissions();
        assert_eq!(perms.rules.len(), 1);
        assert_eq!(perms.rules[0].name.as_deref(), Some("sensitive-write"));
        assert_eq!(perms.rules[0].approval, HttpApprovalMode::Prompt);
        assert_eq!(perms.rules[0].max_response_bytes, Some(8192));
        assert_eq!(perms.rules[0].inject_headers.len(), 1);
        assert_eq!(
            perms.rules[0].inject_headers[0].header_name,
            "Authorization"
        );
        assert_eq!(
            perms.rules[0].inject_headers[0].secret_ref,
            "spy:PROMPT_KEY"
        );
        assert!(perms.rules[0].inject_headers[0].has_placeholder);
        assert!(perms.approval_callback_registered);
        assert!(!perms.codex_plugin_enabled);
        assert_eq!(perms.audit_entry_count, 3);

        let perms_json = broker.describe_permissions_json();
        let audit_json = broker.audit_log_json();
        let dbg_str = format!("{broker:?}");
        for dump in [&perms_json, &audit_json, &dbg_str] {
            assert!(
                !dump.contains(secret_val),
                "secret value leaked into diagnostic output: {dump}"
            );
            assert!(
                !dump.contains(placeholder_val),
                "raw placeholder leaked into diagnostic output: {dump}"
            );
        }

        srv.join().unwrap();
    }

    #[test]
    fn gate2a_codex_oauth_credential_provider_plugin_and_describe_permissions() {
        let dir = tempfile::tempdir().expect("tmp");
        let auth_file = dir.path().join("auth.json");
        let payload = B64_URL.encode(br#"{"exp":4102444800}"#);
        let tok = format!("hdr.{payload}.gate2a_codex_plugin_secret_token");
        let acct = "acct-gate2a-codex-998877";
        std::fs::write(
            &auth_file,
            serde_json::to_vec(&serde_json::json!({
                "auth_mode": "chatgpt",
                "tokens": { "access_token": tok, "account_id": acct }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut cfg = CodexAuthConfig::from_host_auth_path(&auth_file);
        cfg.use_native_roots = false;
        let sentinel_tok = cfg.sentinel_token.clone();

        // Direct plugin interface check
        let plugin = CodexOAuthCredentialProvider::load(cfg.clone()).expect("load plugin");
        assert_eq!(plugin.provider_kind(), "codex_oauth");
        assert!(plugin.supports_ref("codex_oauth:access_token"));
        assert!(plugin.supports_ref("codex:account_id"));
        assert!(!plugin.supports_ref("OPENAI_API_KEY"));
        assert_eq!(
            plugin
                .resolve_secret("codex_oauth:access_token")
                .unwrap()
                .as_str(),
            tok.as_str()
        );
        assert_eq!(
            plugin.resolve_secret("codex:account_id").unwrap().as_str(),
            acct
        );
        let dbg_plugin = format!("{plugin:?}");
        assert!(!dbg_plugin.contains(&tok));
        assert!(!dbg_plugin.contains(acct));

        // Integrated with HostHttpBroker::enable_codex_auth + custom HttpRule
        let mut broker = HostHttpBroker::new(
            NetworkTlsPolicy::disabled(),
            Arc::new(Redactor::empty()),
            make_extra(),
        )
        .unwrap();
        broker
            .add_rule(HttpRule {
                name: Some("docs-read".to_owned()),
                hosts: vec!["docs.example.com".to_owned()],
                path_prefixes: vec!["/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: Some(16_384),
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![],
            })
            .unwrap();
        let _mount = broker.enable_codex_auth(cfg).expect("enable codex");

        let perms = broker.describe_permissions();
        assert!(perms.codex_plugin_enabled);
        assert_eq!(perms.rules.len(), 2);
        assert!(
            perms
                .credential_providers
                .contains(&"codex_oauth".to_owned())
        );
        let perms_json = broker.describe_permissions_json();
        assert!(!perms_json.contains(&tok));
        assert!(!perms_json.contains(acct));
        assert!(!perms_json.contains(&sentinel_tok));

        // enable_rules atomically upgrades Disabled -> HostRustls and clear_rules restores Disabled.
        let mut broker2 = HostHttpBroker::new(
            NetworkTlsPolicy::disabled(),
            Arc::new(Redactor::empty()),
            make_extra(),
        )
        .unwrap();
        broker2
            .enable_rules(vec![HttpRule {
                name: Some("r1".to_owned()),
                hosts: vec!["api.example.com".to_owned()],
                path_prefixes: vec!["/v1/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: None,
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![],
            }])
            .expect("enable_rules");
        assert_eq!(broker2.policy().tls_mode, TlsStackMode::HostRustls);
        assert_eq!(broker2.rules().len(), 1);
        broker2.clear_rules();
        assert_eq!(broker2.policy().tls_mode, TlsStackMode::Disabled);
        assert!(broker2.rules().is_empty());
    }

    #[test]
    fn gate2a_template_single_pass_redirect_downgrade_and_secretspec_backends() {
        // 1. Single-pass template expansion never re-expands `{secret}` / `{{secret}}` inside
        //    a secret value and rejects CRLF/NUL injection.
        let tricky_secret = "tok_{secret}_{{secret}}_literal";
        let rendered =
            render_template_single_pass("Bearer {secret}", tricky_secret).expect("single-pass");
        assert_eq!(rendered.as_str(), format!("Bearer {tricky_secret}"));
        assert!(render_template_single_pass("Bearer {secret}", "bad\r\nX-Inject: 1").is_err());
        assert!(render_template_single_pass("Bearer {secret}", "bad\0null").is_err());

        // 2. Redirect resolution blocks https -> http downgrade, non-HTTP schemes, and traversal.
        let cur = parse_http_url_detailed("https://api.example.com/v1/start").expect("parse");
        assert_eq!(
            resolve_redirect_url(&cur, "http://api.example.com/v1/downgrade")
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied
        );
        assert_eq!(
            resolve_redirect_url(&cur, "file:///etc/passwd")
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            resolve_redirect_url(&cur, "../../admin").unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
        assert_eq!(
            resolve_redirect_url(&cur, "/v1/next").expect("relative ok"),
            "https://api.example.com/v1/next"
        );

        // 3. SecretSpecCredentialProvider::from_secretspec_provider works on demand.
        let tmp = tempfile::tempdir().expect("tmp");
        let on_demand_secret = "sk-on-demand-secretspec-0123456789";
        std::fs::write(
            tmp.path().join(".env"),
            format!("ON_DEMAND_KEY={on_demand_secret}\n"),
        )
        .unwrap();
        let spec_toml = r#"
[project]
name = "parru-on-demand"
revision = "1.0"

[profiles.default]
ON_DEMAND_KEY = { description = "On-demand test key", required = true }
"#;
        let provider = Arc::new(
            SecretSpecProvider::from_toml(spec_toml, tmp.path(), "default")
                .unwrap()
                .with_provider("dotenv:.env")
                .unwrap(),
        );
        let cred = SecretSpecCredentialProvider::from_secretspec_provider(provider);
        assert!(cred.supports_ref("ON_DEMAND_KEY"));
        assert!(cred.supports_ref("secretspec:ON_DEMAND_KEY"));
        assert_eq!(
            cred.resolve_secret("secretspec:ON_DEMAND_KEY")
                .unwrap()
                .as_str(),
            on_demand_secret
        );
        assert!(!format!("{cred:?}").contains(on_demand_secret));
    }

    #[test]
    fn gate2a_redteam_compressed_response_header_name_and_error_redaction() {
        let secret = "sk-redteam-p03-p13-9876543210abcdef";

        // Scenario A (P0-3): guest tries `Accept-Encoding: gzip` — broker MUST strip it,
        // send `Accept-Encoding: identity`, and reject a peer that still replies with
        // `Content-Encoding: gzip` while redaction is active!
        let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind A");
        let port_a = listener_a.local_addr().unwrap().port();
        let seen_req_a = Arc::new(Mutex::new(String::new()));
        let seen_req_a_srv = Arc::clone(&seen_req_a);
        let srv_a = std::thread::spawn(move || {
            let (mut stream, _) = listener_a.accept().expect("accept A");
            let head = read_raw_http_head(&mut stream);
            *seen_req_a_srv.lock().unwrap() = head;
            let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03";
            stream.write_all(resp).unwrap();
            stream.flush().unwrap();
        });

        let extra: SharedExtraRedactor = Arc::new(RwLock::new(None));
        let mut broker = HostHttpBroker::new(
            NetworkTlsPolicy {
                tls_mode: crate::net_tls::TlsStackMode::HostRustls,
                allow_http_plaintext: true,
                allow_loopback: true,
                allow_private_ips: false,
                allowed_hosts: BTreeSet::from([format!("127.0.0.1:{port_a}")]),
                ..NetworkTlsPolicy::default()
            },
            Arc::new(Redactor::empty()),
            Arc::clone(&extra),
        )
        .expect("broker A");
        broker
            .register_credential_provider(Arc::new(
                StaticMemoryCredentialProvider::new().with_secret("API_KEY", secret),
            ))
            .expect("register provider");
        broker
            .set_rules(vec![HttpRule {
                name: Some("loopback-a".to_owned()),
                hosts: vec![format!("127.0.0.1:{port_a}")],
                path_prefixes: vec!["/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: Some(4096),
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![HttpHeaderSecretRule::direct(
                    "Authorization",
                    "memory:API_KEY",
                    "Bearer {secret}",
                )],
            }])
            .expect("rules A");

        let err_a = broker
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_a}/compressed-secret"),
                headers: vec![("Accept-Encoding".to_owned(), "gzip, deflate, br".to_owned())],
                body_b64: None,
                timeout_ms: Some(5_000),
                max_response_bytes: Some(4096),
            })
            .expect_err("compressed response must fail closed while redaction is active");
        srv_a.join().expect("join A");
        assert_eq!(err_a.code, IpcErrorCode::PolicyDenied);
        assert!(err_a.message.contains("Content-Encoding"));
        let req_text = seen_req_a.lock().unwrap().to_ascii_lowercase();
        assert!(
            req_text.contains("accept-encoding: identity\r\n"),
            "broker must force Accept-Encoding: identity, got:\n{req_text}"
        );
        assert!(
            !req_text.contains("gzip") && !req_text.contains("deflate"),
            "broker must strip guest Accept-Encoding: gzip/deflate, got:\n{req_text}"
        );

        // Scenario B (P1-3): peer reflects injected secret in a response header NAME `k`
        // AND Scenario C (P1-3): peer reflects secret in malformed status line error!
        let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind B");
        let port_b = listener_b.local_addr().unwrap().port();
        let secret_srv = secret.to_owned();
        let srv_b = std::thread::spawn(move || {
            // Request 1: secret echoed inside response header name + value
            let (mut s1, _) = listener_b.accept().expect("accept B1");
            let _ = read_raw_http_head(&mut s1);
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nX-Echo-{secret_srv}: val-{secret_srv}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
            s1.write_all(resp1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // Request 2: secret echoed inside malformed HTTP status line
            let (mut s2, _) = listener_b.accept().expect("accept B2");
            let _ = read_raw_http_head(&mut s2);
            let resp2 = format!("BROKEN-{secret_srv}\r\n\r\n");
            s2.write_all(resp2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let extra_b: SharedExtraRedactor = Arc::new(RwLock::new(None));
        let mut broker_b = HostHttpBroker::new(
            NetworkTlsPolicy {
                tls_mode: crate::net_tls::TlsStackMode::HostRustls,
                allow_http_plaintext: true,
                allow_loopback: true,
                allow_private_ips: false,
                allowed_hosts: BTreeSet::from([format!("127.0.0.1:{port_b}")]),
                ..NetworkTlsPolicy::default()
            },
            Arc::new(Redactor::empty()),
            Arc::clone(&extra_b),
        )
        .expect("broker B");
        broker_b
            .register_credential_provider(Arc::new(
                StaticMemoryCredentialProvider::new().with_secret("API_KEY", secret),
            ))
            .expect("register provider B");
        broker_b
            .set_rules(vec![HttpRule {
                name: Some("loopback-b".to_owned()),
                hosts: vec![format!("127.0.0.1:{port_b}")],
                path_prefixes: vec!["/".to_owned()],
                methods: vec!["GET".to_owned()],
                max_response_bytes: Some(4096),
                approval: HttpApprovalMode::Auto,
                inject_headers: vec![HttpHeaderSecretRule::direct(
                    "Authorization",
                    "memory:API_KEY",
                    "Bearer {secret}",
                )],
            }])
            .expect("rules B");

        let opened = broker_b
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_b}/echo-hdr-name"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(5_000),
                max_response_bytes: Some(4096),
            })
            .expect("open B1");
        assert!(
            opened
                .headers
                .iter()
                .all(|(k, v)| !k.contains(secret) && !v.contains(secret)),
            "response header names and values must BOTH be redacted: {:?}",
            opened.headers
        );
        assert!(
            opened.headers.iter().any(|(k, _)| k.contains("[REDACTED]")),
            "expected redacted header name: {:?}",
            opened.headers
        );
        broker_b.close_stream(opened.handle);

        let err_b2 = broker_b
            .open_stream(&HttpStreamOpenRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port_b}/malformed-status"),
                headers: vec![],
                body_b64: None,
                timeout_ms: Some(5_000),
                max_response_bytes: Some(4096),
            })
            .expect_err("malformed status line must fail");
        srv_b.join().expect("join B");
        assert!(
            !err_b2.message.contains(secret),
            "returned error message must redact peer-echoed secret: {:?}",
            err_b2.message
        );
        assert!(err_b2.message.contains("[REDACTED]"));
    }
}
