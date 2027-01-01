//! Gate 2C Lane 1 — Zero-UDS Dual-Stack Loopback PQC QUIC, Ephemeral ML-DSA
//! mTLS, Key Hygiene, and `secretspec >= 0.22` Workload Secret Overlay
//! (`#![forbid(unsafe_code)]`).
//!
//! Frozen module tree (`gate2c_rust_seam_contract.md` §1.1–§3):
//! - [`pqc_tls`]: Mandatory hybrid PQ KEX (`X25519MLKEM768` / `SECP384R1MLKEM1024`),
//!   ephemeral ML-DSA-65/87 CA + leaf mTLS via `rcgen >= 0.14.12` + `zeroize`,
//!   custom pinned server/client verifiers, and release-build [`PqcHandshakeEvidence`].
//! - [`quic`]: Dual-stack loopback `quinn` listener & connector (`127.0.0.1:0` +
//!   optional `[::1]:0`; zero UDS), ALPN multiplexing (`h3` / `moqt`), and
//!   adversarial negative handshake probes.
//! - [`keys`]: Strictly non-secret `0600` `daemon.json` ([`DaemonDiscovery`]),
//!   platform [`KeyMaterialProvider`] (fail-closed macOS RAM-disk `file-lease ^0.2.1`
//!   and Linux [`InMemoryEphemeralKeyProvider`] plus zero-disk pipe FD handoff), and
//!   deterministic [`PARRU_BUILD_ID`].
//! - [`secrets_overlay`]: RAM-only RO [`PatchFsRoSecretOverlay`] (`/secrets/**`),
//!   deterministic [`SessionSecretLease`] (`ResolveResponse::close()`), unified
//!   [`SessionRedactor`], and [`DaemonWorkloadSecrets`].

#![forbid(unsafe_code)]

pub mod keys;
pub mod pqc_tls;
pub mod quic;
pub mod secrets_overlay;

pub use keys::{
    ClientKeyLoader, DAEMON_DISCOVERY_VERSION, DaemonDiscovery, DaemonKeyProvider,
    EphemeralClientIdentity, InMemoryEphemeralKeyProvider, KeyHygieneError, KeyMaterialProvider,
    PARRU_BUILD_ID, PARRU_LINUX_INMEM_KEY_FD_ENV, PublishedClientKey, read_discovery_0600,
    write_discovery_atomic_0600,
};
#[cfg(target_os = "macos")]
pub use keys::{MacOsFileLeaseClientLoader, MacOsRamDiskFileLeaseProvider};
#[cfg(not(target_os = "macos"))]
pub use keys::{
    read_identity_from_inherited_fd, read_identity_from_pipe, write_identity_to_inherited_fd,
    write_identity_to_pipe,
};

pub use pqc_tls::{
    ALPN_H3, ALPN_MOQT, AlpnProtocol, EphemeralMtlsBundle, OID_ML_DSA_44_STR, OID_ML_DSA_65_STR,
    OID_ML_DSA_87_STR, PqcHandshakeEvidence, PqcKexGroup, PqcSigAlg, PqcTlsError,
    inspect_pqc_cert_der,
};

pub use quic::{
    AcceptedQuicConnection, ConnectedQuicClient, NegativeHandshakeProbeMode, ParrudQuicClient,
    ParrudQuicConnector, ParrudQuicListener, QuicServerOptions, QuicTransportError,
    probe_negative_handshake, validate_loopback_bind,
};

pub use secrets_overlay::{
    DaemonWorkloadSecrets, PatchFsRoSecretOverlay, SecretOverlayError, SessionRedactor,
    SessionSecretLease, SessionSecretLeases,
};
