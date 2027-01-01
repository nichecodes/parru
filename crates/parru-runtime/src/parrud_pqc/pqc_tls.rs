//! Mandatory Post-Quantum Hybrid KEX (`X25519MLKEM768` / `SECP384R1MLKEM1024`)
//! and Ephemeral ML-DSA-65/87 mTLS for `parrud` (`#![forbid(unsafe_code)]`).
//!
//! Security invariants:
//! - Strictly `rustls >= 0.23.49` + `aws_lc_rs` (ZERO `ring`, ZERO `native-tls`).
//! - Strictly TLS 1.3 (`&[&rustls::version::TLS13]`), 0-RTT disabled.
//! - Hybrid PQ KEX groups ONLY (`X25519MLKEM768`, `SECP384R1MLKEM1024`) with
//!   explicit `NamedGroup` matching (NEVER relying on `NamedGroup::post_quantum_secure()`,
//!   which omits `secp384r1MLKEM1024` in `rustls 0.23.49`) and `hybrid_component() -> None`
//!   so classical fallback is structurally impossible.
//! - Ephemeral per-launch ML-DSA-65 (`2.16.840.1.101.3.4.3.18`) or ML-DSA-87
//!   (`2.16.840.1.101.3.4.3.19`) CA signing server + client leaves via `rcgen 0.14.12`
//!   + `zeroize`, immediately zeroizing & dropping the CA private key after issuance.
//! - Rejects `ML-DSA-44` (`2.16.840.1.101.3.4.3.17`), RSA, ECDSA, and Ed25519 at
//!   both X.509 OID inspection (`x509-parser`) and TLS 1.3 verification (`rustls-webpki`).
//! - Captures authentic per-connection [`PqcHandshakeEvidence`] in shipping release
//!   builds without relying on `quinn`'s private `__rustls-post-quantum-test` feature.

use std::cell::RefCell;
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, aws_lc_rs,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, TrustAnchor, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDn, Error,
    NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};
use webpki::EndEntityCert;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use zeroize::{Zeroize, Zeroizing};

use crate::parrud_pqc::keys::EphemeralClientIdentity;

/// ML-DSA-44 OID (FIPS 204) — explicitly REJECTED by Gate 2C verifiers.
pub const OID_ML_DSA_44_STR: &str = "2.16.840.1.101.3.4.3.17";
/// ML-DSA-65 OID (FIPS 204) — DEFAULT Gate 2C signature algorithm.
pub const OID_ML_DSA_65_STR: &str = "2.16.840.1.101.3.4.3.18";
/// ML-DSA-87 OID (FIPS 204) — SUPPORTED stronger Gate 2C signature algorithm.
pub const OID_ML_DSA_87_STR: &str = "2.16.840.1.101.3.4.3.19";

/// Primary HTTP/3 ALPN wire token.
pub const ALPN_H3: &[u8] = b"h3";
/// Isolated experimental MoQT ALPN wire token.
pub const ALPN_MOQT: &[u8] = b"moqt";

/// Strictly ML-DSA-65 and ML-DSA-87 signature verification algorithms for `rustls` / `rustls-webpki`.
static PQC_ML_DSA_VERIFY_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_65, webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[webpki::aws_lc_rs::ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87]),
    ],
};

/// Errors produced by PQC TLS certificate minting, OID validation, or config construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PqcTlsError {
    InvalidPolicy(String),
    CertGeneration(String),
    CertInspection(String),
    TlsConfig(String),
    EvidenceMissing(String),
}

impl fmt::Display for PqcTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid PQC TLS policy: {msg}"),
            Self::CertGeneration(msg) => {
                write!(f, "ephemeral ML-DSA cert generation failed: {msg}")
            }
            Self::CertInspection(msg) => write!(f, "PQC X.509 certificate rejected: {msg}"),
            Self::TlsConfig(msg) => write!(f, "PQC rustls configuration failed: {msg}"),
            Self::EvidenceMissing(msg) => write!(f, "PQC handshake evidence incomplete: {msg}"),
        }
    }
}

impl StdError for PqcTlsError {}

/// Allowed post-quantum signature algorithms for `parrud` mTLS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum PqcSigAlg {
    /// FIPS 204 ML-DSA-65 (OID `2.16.840.1.101.3.4.3.18`, TLS `0x0905`).
    #[default]
    #[serde(rename = "ml_dsa_65")]
    MlDsa65,
    /// FIPS 204 ML-DSA-87 (OID `2.16.840.1.101.3.4.3.19`, TLS `0x0906`).
    #[serde(rename = "ml_dsa_87")]
    MlDsa87,
}

impl PqcSigAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml_dsa_65",
            Self::MlDsa87 => "ml_dsa_87",
        }
    }

    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => OID_ML_DSA_65_STR,
            Self::MlDsa87 => OID_ML_DSA_87_STR,
        }
    }

    pub const fn signature_scheme(self) -> SignatureScheme {
        match self {
            Self::MlDsa65 => SignatureScheme::ML_DSA_65,
            Self::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    pub fn from_signature_scheme(scheme: SignatureScheme) -> Option<Self> {
        match scheme {
            SignatureScheme::ML_DSA_65 => Some(Self::MlDsa65),
            SignatureScheme::ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn from_oid_str(oid: &str) -> Option<Self> {
        match oid {
            OID_ML_DSA_65_STR => Some(Self::MlDsa65),
            OID_ML_DSA_87_STR => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PqcTlsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ml_dsa_65" | "ml-dsa-65" | "mldsa65" => Ok(Self::MlDsa65),
            "ml_dsa_87" | "ml-dsa-87" | "mldsa87" => Ok(Self::MlDsa87),
            other => Err(PqcTlsError::InvalidPolicy(format!(
                "unsupported PQC signature algorithm {other:?}; only ml_dsa_65 and ml_dsa_87 are permitted (ML-DSA-44 and classical schemes are rejected)"
            ))),
        }
    }

    pub(crate) fn rcgen_alg(self) -> &'static SignatureAlgorithm {
        match self {
            Self::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
            Self::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
        }
    }
}

/// Allowed hybrid post-quantum key exchange groups for `parrud` QUIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PqcKexGroup {
    #[serde(rename = "X25519MLKEM768")]
    X25519MlKem768,
    #[serde(rename = "SECP384R1MLKEM1024")]
    Secp384r1MlKem1024,
}

impl PqcKexGroup {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::Secp384r1MlKem1024 => "SECP384R1MLKEM1024",
        }
    }

    pub const fn named_group(self) -> NamedGroup {
        match self {
            Self::X25519MlKem768 => NamedGroup::X25519MLKEM768,
            Self::Secp384r1MlKem1024 => NamedGroup::secp384r1MLKEM1024,
        }
    }

    /// Explicit match on the two permitted hybrid PQ groups.
    ///
    /// NEVER delegates to `NamedGroup::post_quantum_secure()` because `rustls 0.23.49`
    /// omits `NamedGroup::secp384r1MLKEM1024` from that method.
    pub fn from_named_group(group: NamedGroup) -> Option<Self> {
        match group {
            NamedGroup::X25519MLKEM768 => Some(Self::X25519MlKem768),
            NamedGroup::secp384r1MLKEM1024 => Some(Self::Secp384r1MlKem1024),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PqcTlsError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "X25519MLKEM768" | "X25519_MLKEM768" => Ok(Self::X25519MlKem768),
            "SECP384R1MLKEM1024" | "SECP384R1_MLKEM1024" => Ok(Self::Secp384r1MlKem1024),
            other => Err(PqcTlsError::InvalidPolicy(format!(
                "unsupported KEX group {other:?}; expected X25519MLKEM768 or SECP384R1MLKEM1024"
            ))),
        }
    }

    fn instrumented_kx_group(self) -> &'static dyn SupportedKxGroup {
        match self {
            Self::X25519MlKem768 => &INSTRUMENTED_X25519MLKEM768,
            Self::Secp384r1MlKem1024 => &INSTRUMENTED_SECP384R1MLKEM1024,
        }
    }
}

/// Permitted ALPN protocols multiplexed on `parrud`'s dual-stack loopback QUIC listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlpnProtocol {
    H3,
    Moqt,
}

impl AlpnProtocol {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::H3 => ALPN_H3,
            Self::Moqt => ALPN_MOQT,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H3 => "h3",
            Self::Moqt => "moqt",
        }
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw == ALPN_H3 {
            Some(Self::H3)
        } else if raw == ALPN_MOQT {
            Some(Self::Moqt)
        } else {
            None
        }
    }
}

/// Cryptographically authentic post-quantum handshake evidence captured on every
/// accepted or initiated QUIC connection in shipping release builds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcHandshakeEvidence {
    pub alpn: AlpnProtocol,
    pub kex_group: PqcKexGroup,
    pub peer_cert_sig_alg: PqcSigAlg,
    pub peer_cert_spki_oid: String,
    pub peer_cert_sha256: String,
    pub handshake_sig_scheme: PqcSigAlg,
    pub tls_version: String,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
}

/// Parsed & verified PQC metadata extracted from an X.509 certificate DER blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectedPqcCert {
    pub cert_sig_alg: PqcSigAlg,
    pub spki_sig_alg: PqcSigAlg,
    pub spki_oid: String,
    pub sha256_bytes: [u8; 32],
    pub sha256_hex: String,
}

/// Compute lowercase 64-character hex SHA-256 of arbitrary bytes.
pub(crate) fn sha256_bytes_and_hex(bytes: &[u8]) -> ([u8; 32], String) {
    let digest = Sha256::digest(bytes);
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&digest);
    let mut hex = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    (raw, hex)
}

/// Constant-time 32-byte digest comparison.
pub(crate) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Decode a 64-char hex SHA-256 string into 32 raw bytes.
pub(crate) fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], PqcTlsError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(PqcTlsError::InvalidPolicy(format!(
            "expected 64-char hex SHA-256 pin, got {} chars",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let hi = hex_val(bytes[i * 2]).ok_or_else(|| {
            PqcTlsError::InvalidPolicy("invalid hex character in SHA-256 pin".into())
        })?;
        let lo = hex_val(bytes[i * 2 + 1]).ok_or_else(|| {
            PqcTlsError::InvalidPolicy("invalid hex character in SHA-256 pin".into())
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Inspect an X.509 DER certificate strictly enforcing FIPS 204 ML-DSA-65 or ML-DSA-87
/// for BOTH the certificate signature algorithm OID and SubjectPublicKeyInfo OID.
///
/// Explicitly rejects `ML-DSA-44` (`2.16.840.1.101.3.4.3.17`) and all classical
/// algorithms (RSA, ECDSA, Ed25519).
pub fn inspect_pqc_cert_der(cert_der: &[u8]) -> Result<InspectedPqcCert, PqcTlsError> {
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| PqcTlsError::CertInspection(format!("DER parse failed: {e}")))?;
    if !rem.is_empty() {
        return Err(PqcTlsError::CertInspection(
            "trailing bytes after X.509 DER certificate".into(),
        ));
    }
    let outer_sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let tbs_sig_oid = cert.tbs_certificate.signature.algorithm.to_id_string();
    if outer_sig_oid != tbs_sig_oid {
        return Err(PqcTlsError::CertInspection(format!(
            "outer signature OID {outer_sig_oid} does not match TBS signature OID {tbs_sig_oid}"
        )));
    }
    let spki_oid = cert.public_key().algorithm.algorithm.to_id_string();

    let cert_sig_alg = PqcSigAlg::from_oid_str(&outer_sig_oid).ok_or_else(|| {
        PqcTlsError::CertInspection(format!(
            "certificate signature OID {outer_sig_oid} is not permitted (require ML-DSA-65 {OID_ML_DSA_65_STR} or ML-DSA-87 {OID_ML_DSA_87_STR})"
        ))
    })?;
    let spki_sig_alg = PqcSigAlg::from_oid_str(&spki_oid).ok_or_else(|| {
        PqcTlsError::CertInspection(format!(
            "certificate SPKI OID {spki_oid} is not permitted (require ML-DSA-65 {OID_ML_DSA_65_STR} or ML-DSA-87 {OID_ML_DSA_87_STR})"
        ))
    })?;
    let (sha256_bytes, sha256_hex) = sha256_bytes_and_hex(cert_der);
    Ok(InspectedPqcCert {
        cert_sig_alg,
        spki_sig_alg,
        spki_oid,
        sha256_bytes,
        sha256_hex,
    })
}

/// Drop guard ensuring `rcgen::KeyPair` DER backing memory is zeroized on drop
/// (`rcgen 0.14.12` implements `Zeroize` without `ZeroizeOnDrop`).
struct ZeroizingKeyPair(KeyPair);

impl ZeroizingKeyPair {
    fn generate(sig_alg: PqcSigAlg) -> Result<Self, PqcTlsError> {
        KeyPair::generate_for(sig_alg.rcgen_alg())
            .map(Self)
            .map_err(|e| PqcTlsError::CertGeneration(format!("keygen {}: {e}", sig_alg.as_str())))
    }

    fn as_key_pair(&self) -> &KeyPair {
        &self.0
    }

    fn serialize_der_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize_der())
    }
}

impl Drop for ZeroizingKeyPair {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Ephemeral per-launch ML-DSA-65/87 mTLS bundle minted strictly in RAM.
///
/// The ephemeral CA private key is zeroized and dropped immediately after signing
/// the server and client leaf certificates and never stored in this struct.
pub struct EphemeralMtlsBundle {
    pub sig_alg: PqcSigAlg,
    pub ca_cert_der: CertificateDer<'static>,
    pub server_cert_der: CertificateDer<'static>,
    pub server_key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub server_cert_sha256_bytes: [u8; 32],
    pub server_cert_sha256: String,
    pub client_cert_sha256_bytes: [u8; 32],
    pub client_cert_sha256: String,
    pub client_identity: EphemeralClientIdentity,
}

impl fmt::Debug for EphemeralMtlsBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralMtlsBundle")
            .field("sig_alg", &self.sig_alg)
            .field("server_cert_sha256", &self.server_cert_sha256)
            .field("client_cert_sha256", &self.client_cert_sha256)
            .field("server_key_pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralMtlsBundle {
    /// Mint a fresh ephemeral ML-DSA-65 or ML-DSA-87 CA + server leaf + client leaf
    /// certificate bundle in memory, wiping the CA private key before returning.
    pub fn mint(sig_alg: PqcSigAlg) -> Result<Self, PqcTlsError> {
        let now = OffsetDateTime::now_utc();
        let not_before = now - TimeDuration::seconds(60);
        let not_after = now + TimeDuration::hours(24);
        let launch_id = uuid::Uuid::now_v7();

        let ca_key = ZeroizingKeyPair::generate(sig_alg)?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| PqcTlsError::CertGeneration(format!("CA params: {e}")))?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params.not_before = not_before;
        ca_params.not_after = not_after;
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(
            DnType::CommonName,
            format!("parrud-ephemeral-ca-{launch_id}"),
        );
        ca_params.distinguished_name = ca_dn;

        let ca_cert = ca_params
            .self_signed(ca_key.as_key_pair())
            .map_err(|e| PqcTlsError::CertGeneration(format!("self-sign CA: {e}")))?;
        let ca_cert_der = ca_cert.der().clone();
        let issuer = Issuer::from_params(&ca_params, ca_key.as_key_pair());

        // Server leaf certificate (strictly loopback SANs: 127.0.0.1, ::1, localhost).
        let server_key = ZeroizingKeyPair::generate(sig_alg)?;
        let mut server_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| PqcTlsError::CertGeneration(format!("server params: {e}")))?;
        server_params.is_ca = IsCa::NoCa;
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_params.not_before = not_before;
        server_params.not_after = not_after;
        let mut srv_dn = DistinguishedName::new();
        srv_dn.push(DnType::CommonName, "localhost");
        server_params.distinguished_name = srv_dn;
        server_params.subject_alt_names = vec![
            SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            SanType::DnsName(
                "localhost"
                    .try_into()
                    .map_err(|e| PqcTlsError::CertGeneration(format!("localhost SAN: {e}")))?,
            ),
        ];
        let server_cert = server_params
            .signed_by(server_key.as_key_pair(), &issuer)
            .map_err(|e| PqcTlsError::CertGeneration(format!("sign server leaf: {e}")))?;
        let server_cert_der = server_cert.der().clone();
        let server_key_pkcs8_der = server_key.serialize_der_zeroizing();
        drop(server_key);

        // Client leaf certificate (strictly ClientAuth EKU).
        let client_key = ZeroizingKeyPair::generate(sig_alg)?;
        let mut client_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| PqcTlsError::CertGeneration(format!("client params: {e}")))?;
        client_params.is_ca = IsCa::NoCa;
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client_params.not_before = not_before;
        client_params.not_after = not_after;
        let mut cli_dn = DistinguishedName::new();
        cli_dn.push(DnType::CommonName, format!("parru-client-{launch_id}"));
        client_params.distinguished_name = cli_dn;
        client_params.subject_alt_names =
            vec![SanType::DnsName("parru-client.local".try_into().map_err(
                |e| PqcTlsError::CertGeneration(format!("client SAN: {e}")),
            )?)];
        let client_cert = client_params
            .signed_by(client_key.as_key_pair(), &issuer)
            .map_err(|e| PqcTlsError::CertGeneration(format!("sign client leaf: {e}")))?;
        let client_cert_der = client_cert.der().clone();
        let client_key_pkcs8_der = client_key.serialize_der_zeroizing();
        drop(client_key);

        // Destroy the ephemeral CA signing key immediately before accepting connections.
        drop(issuer);
        drop(ca_key);

        // Self-check minted certs through our own strict OID inspector.
        let srv_info = inspect_pqc_cert_der(server_cert_der.as_ref())?;
        let cli_info = inspect_pqc_cert_der(client_cert_der.as_ref())?;
        let _ca_info = inspect_pqc_cert_der(ca_cert_der.as_ref())?;

        Ok(Self {
            sig_alg,
            ca_cert_der: ca_cert_der.clone(),
            server_cert_der,
            server_key_pkcs8_der,
            server_cert_sha256_bytes: srv_info.sha256_bytes,
            server_cert_sha256: srv_info.sha256_hex,
            client_cert_sha256_bytes: cli_info.sha256_bytes,
            client_cert_sha256: cli_info.sha256_hex,
            client_identity: EphemeralClientIdentity {
                ca_cert_der,
                client_cert_der,
                client_key_pkcs8_der,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Per-connection synchronous handshake evidence capture (zero `unsafe`,
// zero private `__rustls-post-quantum-test` feature flags!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub(crate) struct CapturedHandshakeEvidence {
    pub(crate) kex_group: Option<PqcKexGroup>,
    pub(crate) peer_cert_sig_alg: Option<PqcSigAlg>,
    pub(crate) peer_cert_spki_oid: Option<String>,
    pub(crate) peer_cert_sha256: Option<String>,
    pub(crate) handshake_sig_scheme: Option<PqcSigAlg>,
}

pub(crate) type SharedHandshakeCapture = Arc<Mutex<CapturedHandshakeEvidence>>;

thread_local! {
    static ACTIVE_HANDSHAKE_CAPTURE: RefCell<Option<SharedHandshakeCapture>> = const { RefCell::new(None) };
}

pub(crate) struct EvidenceCaptureGuard {
    prev: Option<SharedHandshakeCapture>,
}

impl EvidenceCaptureGuard {
    pub(crate) fn enter(slot: SharedHandshakeCapture) -> Self {
        let prev = ACTIVE_HANDSHAKE_CAPTURE.with(|cell| cell.borrow_mut().replace(slot));
        Self { prev }
    }
}

impl Drop for EvidenceCaptureGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        ACTIVE_HANDSHAKE_CAPTURE.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

fn record_kex_group(group: NamedGroup) {
    if let Some(pqc_group) = PqcKexGroup::from_named_group(group) {
        ACTIVE_HANDSHAKE_CAPTURE.with(|cell| {
            if let Some(slot) = cell.borrow().as_ref() {
                let mut guard = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.kex_group = Some(pqc_group);
            }
        });
    }
}

fn record_verified_peer_cert(info: &InspectedPqcCert) {
    ACTIVE_HANDSHAKE_CAPTURE.with(|cell| {
        if let Some(slot) = cell.borrow().as_ref() {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.peer_cert_sig_alg = Some(info.cert_sig_alg);
            guard.peer_cert_spki_oid = Some(info.spki_oid.clone());
            guard.peer_cert_sha256 = Some(info.sha256_hex.clone());
        }
    });
}

fn record_handshake_sig_scheme(alg: PqcSigAlg) {
    ACTIVE_HANDSHAKE_CAPTURE.with(|cell| {
        if let Some(slot) = cell.borrow().as_ref() {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.handshake_sig_scheme = Some(alg);
        }
    });
}

/// Instrumented hybrid PQ `SupportedKxGroup` wrapper that records the negotiated
/// group into the synchronous per-connection capture slot and keeps
/// `ActiveKeyExchange::hybrid_component()` returning `None` (no classical fallback).
#[derive(Debug)]
struct InstrumentedPqcKxGroup {
    inner: &'static dyn SupportedKxGroup,
}

static INSTRUMENTED_X25519MLKEM768: InstrumentedPqcKxGroup = InstrumentedPqcKxGroup {
    inner: aws_lc_rs::kx_group::X25519MLKEM768,
};

static INSTRUMENTED_SECP384R1MLKEM1024: InstrumentedPqcKxGroup = InstrumentedPqcKxGroup {
    inner: aws_lc_rs::kx_group::SECP384R1MLKEM1024,
};

struct InstrumentedActiveKx {
    inner: Box<dyn ActiveKeyExchange>,
}

impl ActiveKeyExchange for InstrumentedActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self.inner.complete(peer_pub_key)?;
        record_kex_group(group);
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
    // Intentionally do NOT override `hybrid_component()`: defaults to `None` so
    // rustls can never fall back to a classical-only key share.
}

impl SupportedKxGroup for InstrumentedPqcKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let inner = self.inner.start()?;
        Ok(Box::new(InstrumentedActiveKx { inner }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let completed = self.inner.start_and_complete(peer_pub_key)?;
        record_kex_group(completed.group);
        Ok(completed)
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3 && self.inner.usable_for_version(version)
    }
}

/// Build the dedicated `aws_lc_rs` [`CryptoProvider`] enforcing strictly hybrid
/// PQ KEX (`X25519MLKEM768` / `SECP384R1MLKEM1024`), TLS 1.3 QUIC cipher suites,
/// and ML-DSA-65/87-only verification algorithms.
pub fn build_pqc_crypto_provider(
    kex_groups: &[PqcKexGroup],
) -> Result<Arc<CryptoProvider>, PqcTlsError> {
    if kex_groups.is_empty() {
        return Err(PqcTlsError::InvalidPolicy(
            "at least one hybrid PQC KEX group must be configured".into(),
        ));
    }
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = kex_groups
        .iter()
        .map(|g| g.instrumented_kx_group())
        .collect();
    // Prefer 256-bit AEAD for 1-RTT traffic while retaining TLS13_AES_128_GCM_SHA256
    // as mandated by RFC 9001 for QUIC Initial packet protection.
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.signature_verification_algorithms = PQC_ML_DSA_VERIFY_ALGS;
    Ok(Arc::new(provider))
}

fn anchor_from_ca_der(
    ca_cert_der: &CertificateDer<'static>,
) -> Result<TrustAnchor<'static>, PqcTlsError> {
    webpki::anchor_from_trusted_cert(ca_cert_der)
        .map(|a| a.to_owned())
        .map_err(|e| PqcTlsError::CertInspection(format!("ephemeral CA trust anchor: {e}")))
}

fn verify_pqc_tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let scheme_alg = PqcSigAlg::from_signature_scheme(dss.scheme)
        .ok_or(Error::InvalidCertificate(CertificateError::BadSignature))?;
    let inspected = inspect_pqc_cert_der(cert.as_ref())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))?;
    if inspected.spki_sig_alg != scheme_alg {
        return Err(Error::InvalidCertificate(CertificateError::BadSignature));
    }
    let valid =
        rustls::crypto::verify_tls13_signature(message, cert, dss, &PQC_ML_DSA_VERIFY_ALGS)?;
    record_handshake_sig_scheme(scheme_alg);
    Ok(valid)
}

fn map_webpki_error(err: webpki::Error) -> Error {
    use CertificateError as C;

    Error::InvalidCertificate(match err {
        webpki::Error::CertExpired { .. } => C::Expired,
        webpki::Error::CertNotValidYet { .. } => C::NotValidYet,
        webpki::Error::UnknownIssuer => C::UnknownIssuer,
        webpki::Error::RequiredEkuNotFoundContext(_) => C::InvalidPurpose,
        webpki::Error::InvalidSignatureForPublicKey => C::BadSignature,
        other => C::Other(rustls::OtherError(Arc::new(other))),
    })
}

/// Client-side [`ServerCertVerifier`] pinning exact `server_cert_sha256`, verifying
/// the ephemeral ML-DSA CA chain + SAN + `ServerAuth` EKU, and enforcing strictly
/// ML-DSA-65/87 in both certificate OIDs and TLS 1.3 `CertificateVerify`.
#[derive(Debug)]
pub(crate) struct PinnedPqcServerCertVerifier {
    expected_server_cert_sha256: [u8; 32],
    ca_anchor: TrustAnchor<'static>,
}

impl PinnedPqcServerCertVerifier {
    pub(crate) fn new(
        expected_server_cert_sha256_hex: &str,
        ca_cert_der: &CertificateDer<'static>,
    ) -> Result<Self, PqcTlsError> {
        let _ca_info = inspect_pqc_cert_der(ca_cert_der.as_ref())?;
        let expected_server_cert_sha256 = parse_sha256_hex(expected_server_cert_sha256_hex)?;
        let ca_anchor = anchor_from_ca_der(ca_cert_der)?;
        Ok(Self {
            expected_server_cert_sha256,
            ca_anchor,
        })
    }
}

impl ServerCertVerifier for PinnedPqcServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // 1. Strict ML-DSA-65/87 OID inspection on leaf and all intermediates.
        let inspected = inspect_pqc_cert_der(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        for inter in intermediates {
            inspect_pqc_cert_der(inter.as_ref())
                .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        }
        // 2. Constant-time SHA-256 leaf pin check.
        if !constant_time_eq_32(&inspected.sha256_bytes, &self.expected_server_cert_sha256) {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        // 3. Full RFC 5280 chain, validity, strict ServerAuth EKU, and SAN check via rustls-webpki
        //    strictly under ML-DSA-65/87 verification algorithms.
        let ee = EndEntityCert::try_from(end_entity)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let anchors = [self.ca_anchor.clone()];
        ee.verify_for_usage(
            PQC_ML_DSA_VERIFY_ALGS.all,
            &anchors,
            intermediates,
            now,
            // Explicit id-kp-serverAuth (1.3.6.1.5.5.7.3.1) required.
            webpki::KeyUsage::required(b"\x2b\x06\x01\x05\x05\x07\x03\x01"),
            None,
            None,
        )
        .map_err(map_webpki_error)?;
        ee.verify_is_valid_for_subject_name(server_name)
            .map_err(|_| Error::InvalidCertificate(CertificateError::NotValidForName))?;

        record_verified_peer_cert(&inspected);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::CertificateVerify,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_pqc_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
    }
}

/// Server-side [`ClientCertVerifier`] requiring mandatory ephemeral ML-DSA-65/87
/// client authentication pinned to the launch CA and issued client leaf digest.
#[derive(Debug)]
pub(crate) struct EphemeralPqcClientCertVerifier {
    expected_client_cert_sha256: [u8; 32],
    ca_anchor: TrustAnchor<'static>,
    root_hint_subjects: Vec<RustlsDn>,
}

impl EphemeralPqcClientCertVerifier {
    pub(crate) fn new(
        expected_client_cert_sha256: [u8; 32],
        ca_cert_der: &CertificateDer<'static>,
    ) -> Result<Self, PqcTlsError> {
        let _ca_info = inspect_pqc_cert_der(ca_cert_der.as_ref())?;
        let ca_anchor = anchor_from_ca_der(ca_cert_der)?;
        let root_hint_subjects = vec![RustlsDn::in_sequence(ca_anchor.subject.as_ref())];
        Ok(Self {
            expected_client_cert_sha256,
            ca_anchor,
            root_hint_subjects,
        })
    }
}

impl ClientCertVerifier for EphemeralPqcClientCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &self.root_hint_subjects
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // 1. Strict ML-DSA-65/87 OID inspection on client leaf and intermediates.
        let inspected = inspect_pqc_cert_der(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        for inter in intermediates {
            inspect_pqc_cert_der(inter.as_ref())
                .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        }
        // 2. Pin to this launch's issued ephemeral client leaf certificate.
        if !constant_time_eq_32(&inspected.sha256_bytes, &self.expected_client_cert_sha256) {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        // 3. Full RFC 5280 chain, validity, and strict ClientAuth EKU verification via rustls-webpki.
        let ee = EndEntityCert::try_from(end_entity)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let anchors = [self.ca_anchor.clone()];
        ee.verify_for_usage(
            PQC_ML_DSA_VERIFY_ALGS.all,
            &anchors,
            intermediates,
            now,
            // Explicit id-kp-clientAuth (1.3.6.1.5.5.7.3.2) required.
            webpki::KeyUsage::required(b"\x2b\x06\x01\x05\x05\x07\x03\x02"),
            None,
            None,
        )
        .map_err(map_webpki_error)?;

        record_verified_peer_cert(&inspected);
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::CertificateVerify,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_pqc_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
    }
}

/// Build the `rustls::ServerConfig` for `parrud` enforcing TLS 1.3, hybrid PQ KEX,
/// ephemeral ML-DSA-65/87 mTLS, dual-ALPN (`h3`, `moqt`), disabled 0-RTT, and
/// explicitly disabled TLS 1.3 session resumption.
pub(crate) fn build_pqc_server_tls_config(
    bundle: &EphemeralMtlsBundle,
    kex_groups: &[PqcKexGroup],
) -> Result<Arc<ServerConfig>, PqcTlsError> {
    let provider = build_pqc_crypto_provider(kex_groups)?;
    let client_verifier = Arc::new(EphemeralPqcClientCertVerifier::new(
        bundle.client_cert_sha256_bytes,
        &bundle.ca_cert_der,
    )?);
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PqcTlsError::TlsConfig(format!("TLS 1.3 server versions: {e}")))?
        .with_client_cert_verifier(client_verifier);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        bundle.server_key_pkcs8_der.as_slice().to_vec(),
    ));
    let mut cfg = builder
        .with_single_cert(
            vec![bundle.server_cert_der.clone(), bundle.ca_cert_der.clone()],
            key_der,
        )
        .map_err(|e| PqcTlsError::TlsConfig(format!("server ML-DSA cert/key: {e}")))?;
    cfg.alpn_protocols = vec![ALPN_H3.to_vec(), ALPN_MOQT.to_vec()];
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    cfg.max_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

/// Build the `rustls::ClientConfig` for `parru` / `PyParrudClient` enforcing TLS 1.3,
/// hybrid PQ KEX, pinned `server_cert_sha256` ML-DSA verification, ephemeral ML-DSA
/// client auth, single ALPN (`h3` or `moqt`), disabled 0-RTT, and disabled resumption.
pub(crate) fn build_pqc_client_tls_config(
    expected_server_cert_sha256_hex: &str,
    identity: &EphemeralClientIdentity,
    alpn: AlpnProtocol,
    kex_groups: &[PqcKexGroup],
) -> Result<Arc<ClientConfig>, PqcTlsError> {
    let provider = build_pqc_crypto_provider(kex_groups)?;
    let server_verifier = Arc::new(PinnedPqcServerCertVerifier::new(
        expected_server_cert_sha256_hex,
        &identity.ca_cert_der,
    )?);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PqcTlsError::TlsConfig(format!("TLS 1.3 client versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        identity.client_key_pkcs8_der.as_slice().to_vec(),
    ));
    let mut cfg = builder
        .with_client_auth_cert(
            vec![
                identity.client_cert_der.clone(),
                identity.ca_cert_der.clone(),
            ],
            key_der,
        )
        .map_err(|e| PqcTlsError::TlsConfig(format!("client ML-DSA cert/key: {e}")))?;
    cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    fn drive_rustls_pair(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
        sig_alg: PqcSigAlg,
        group: PqcKexGroup,
    ) {
        let server_cap: SharedHandshakeCapture =
            Arc::new(Mutex::new(CapturedHandshakeEvidence::default()));
        let client_cap: SharedHandshakeCapture =
            Arc::new(Mutex::new(CapturedHandshakeEvidence::default()));

        let mut server = ServerConnection::new(server_cfg).expect("server conn");
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
                .expect("client conn");

        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..16 {
            {
                let _g = EvidenceCaptureGuard::enter(Arc::clone(&client_cap));
                while client.wants_write() {
                    client.write_tls(&mut c2s).expect("client write");
                }
            }
            if !c2s.is_empty() {
                let _g = EvidenceCaptureGuard::enter(Arc::clone(&server_cap));
                let mut slice = c2s.as_slice();
                while !slice.is_empty() {
                    let n = server.read_tls(&mut slice).expect("server read");
                    if n == 0 {
                        break;
                    }
                    server.process_new_packets().expect("server process");
                }
                c2s.clear();
            }
            {
                let _g = EvidenceCaptureGuard::enter(Arc::clone(&server_cap));
                while server.wants_write() {
                    server.write_tls(&mut s2c).expect("server write");
                }
            }
            if !s2c.is_empty() {
                let _g = EvidenceCaptureGuard::enter(Arc::clone(&client_cap));
                let mut slice = s2c.as_slice();
                while !slice.is_empty() {
                    let n = client.read_tls(&mut slice).expect("client read");
                    if n == 0 {
                        break;
                    }
                    client.process_new_packets().expect("client process");
                }
                s2c.clear();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());

        // Cross-verify our captured KEX group directly against rustls's internal
        // `negotiated_key_exchange_group()` for BOTH X25519MLKEM768 and SECP384R1MLKEM1024!
        let server_rustls_kx = server.negotiated_key_exchange_group().unwrap().name();
        let client_rustls_kx = client.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(server_rustls_kx, group.named_group());
        assert_eq!(client_rustls_kx, group.named_group());

        let sc = server_cap.lock().unwrap();
        let cc = client_cap.lock().unwrap();
        assert_eq!(sc.kex_group, Some(group));
        assert_eq!(cc.kex_group, Some(group));
        assert_eq!(sc.handshake_sig_scheme, Some(sig_alg));
        assert_eq!(cc.handshake_sig_scheme, Some(sig_alg));
        assert_eq!(sc.peer_cert_sig_alg, Some(sig_alg));
        assert_eq!(cc.peer_cert_sig_alg, Some(sig_alg));
        assert_eq!(sc.peer_cert_spki_oid.as_deref(), Some(sig_alg.oid_str()));
        assert_eq!(cc.peer_cert_spki_oid.as_deref(), Some(sig_alg.oid_str()));
    }

    fn run_direct_rustls_handshake(sig_alg: PqcSigAlg, group: PqcKexGroup) {
        let bundle = EphemeralMtlsBundle::mint(sig_alg).expect("mint bundle");
        let server_cfg = build_pqc_server_tls_config(&bundle, &[group]).expect("server cfg");
        let client_cfg = build_pqc_client_tls_config(
            &bundle.server_cert_sha256,
            &bundle.client_identity,
            AlpnProtocol::H3,
            &[group],
        )
        .expect("client cfg");
        drive_rustls_pair(server_cfg, client_cfg, sig_alg, group);
    }

    #[test]
    fn rustls_direct_parity_x25519mlkem768_and_secp384r1mlkem1024_mldsa65_and_mldsa87() {
        run_direct_rustls_handshake(PqcSigAlg::MlDsa65, PqcKexGroup::X25519MlKem768);
        run_direct_rustls_handshake(PqcSigAlg::MlDsa65, PqcKexGroup::Secp384r1MlKem1024);
        run_direct_rustls_handshake(PqcSigAlg::MlDsa87, PqcKexGroup::X25519MlKem768);
        run_direct_rustls_handshake(PqcSigAlg::MlDsa87, PqcKexGroup::Secp384r1MlKem1024);
    }

    #[test]
    fn reused_configs_disable_resumption_and_capture_full_evidence_twice() {
        let bundle = EphemeralMtlsBundle::mint(PqcSigAlg::MlDsa65).expect("mint bundle");
        let server_cfg = build_pqc_server_tls_config(&bundle, &[PqcKexGroup::X25519MlKem768])
            .expect("server cfg");
        let client_cfg = build_pqc_client_tls_config(
            &bundle.server_cert_sha256,
            &bundle.client_identity,
            AlpnProtocol::H3,
            &[PqcKexGroup::X25519MlKem768],
        )
        .expect("client cfg");
        // Both sequential connections reusing the exact same ServerConfig & ClientConfig
        // MUST execute full ML-DSA mTLS + hybrid PQ KEX with zero session resumption!
        drive_rustls_pair(
            Arc::clone(&server_cfg),
            Arc::clone(&client_cfg),
            PqcSigAlg::MlDsa65,
            PqcKexGroup::X25519MlKem768,
        );
        drive_rustls_pair(
            server_cfg,
            client_cfg,
            PqcSigAlg::MlDsa65,
            PqcKexGroup::X25519MlKem768,
        );
    }

    #[test]
    fn reject_ml_dsa_44_and_classical_ecdsa_oids() {
        let mut kp44 = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).expect("ml-dsa-44");
        let cert44 = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&kp44)
            .unwrap();
        kp44.zeroize();
        let err44 = inspect_pqc_cert_der(cert44.der().as_ref()).unwrap_err();
        assert!(err44.to_string().contains(OID_ML_DSA_44_STR), "{err44}");

        let mut kp_p256 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256");
        let cert_p256 = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&kp_p256)
            .unwrap();
        kp_p256.zeroize();
        assert!(inspect_pqc_cert_der(cert_p256.der().as_ref()).is_err());
    }

    #[test]
    fn pqc_serde_wire_names_match_contract() {
        assert_eq!(
            serde_json::to_string(&PqcSigAlg::MlDsa65).unwrap(),
            "\"ml_dsa_65\""
        );
        assert_eq!(
            serde_json::to_string(&PqcSigAlg::MlDsa87).unwrap(),
            "\"ml_dsa_87\""
        );
        assert_eq!(
            serde_json::from_str::<PqcSigAlg>("\"ml_dsa_65\"").unwrap(),
            PqcSigAlg::MlDsa65
        );
        assert_eq!(
            serde_json::from_str::<PqcSigAlg>("\"ml_dsa_87\"").unwrap(),
            PqcSigAlg::MlDsa87
        );
        assert_eq!(
            serde_json::to_string(&PqcKexGroup::X25519MlKem768).unwrap(),
            "\"X25519MLKEM768\""
        );
        assert_eq!(
            serde_json::to_string(&PqcKexGroup::Secp384r1MlKem1024).unwrap(),
            "\"SECP384R1MLKEM1024\""
        );
        assert_eq!(serde_json::to_string(&AlpnProtocol::H3).unwrap(), "\"h3\"");
        assert_eq!(
            serde_json::to_string(&AlpnProtocol::Moqt).unwrap(),
            "\"moqt\""
        );
    }
}
