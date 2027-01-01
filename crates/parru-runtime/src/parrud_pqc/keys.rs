//! Strictly non-secret `daemon.json` (`0600`), platform ephemeral key material
//! providers (`file-lease ^0.2.1` macOS RAM-disk fail-closed + Linux in-memory
//! harness + zero-disk pipe FD handoff), and deterministic [`PARRU_BUILD_ID`]
//! (`#![forbid(unsafe_code)]`).

use std::error::Error as StdError;
use std::fmt;
#[cfg(not(target_os = "macos"))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Deterministic 64-character lowercase hex SHA-256 build identifier emitted by `build.rs`.
pub const PARRU_BUILD_ID: &str = env!("PARRU_BUILD_ID");

/// Current schema version of `daemon.json`.
pub const DAEMON_DISCOVERY_VERSION: u32 = 1;

/// Environment variable carrying an inherited anonymous-pipe FD number for
/// cross-process Linux harness tests (zero disk private keys; ignored on macOS).
pub const PARRU_LINUX_INMEM_KEY_FD_ENV: &str = "PARRU_LINUX_INMEM_KEY_FD";

const ENVELOPE_MAGIC: &[u8; 6] = b"TLID\x00\x01";
const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
const MAX_DISCOVERY_BYTES: usize = 64 * 1024;

/// Errors raised by `daemon.json` discovery I/O or ephemeral key hygiene providers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyHygieneError {
    InvalidPath(String),
    SymlinkRejected(String),
    InsecurePermissions(String),
    OwnershipMismatch(String),
    RamDiskLeaseUnavailable(String),
    SecretMaterialForbidden(String),
    InvalidEnvelope(String),
    MissingClientIdentity(String),
    Io(String),
}

impl fmt::Display for KeyHygieneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(m) => write!(f, "invalid runtime/discovery path: {m}"),
            Self::SymlinkRejected(m) => write!(f, "refusing symlink path: {m}"),
            Self::InsecurePermissions(m) => write!(f, "insecure file/dir permissions: {m}"),
            Self::OwnershipMismatch(m) => write!(f, "filesystem ownership mismatch: {m}"),
            Self::RamDiskLeaseUnavailable(m) => {
                write!(
                    f,
                    "RAM-disk file-lease unavailable (fail-closed, no disk fallback): {m}"
                )
            }
            Self::SecretMaterialForbidden(m) => {
                write!(f, "forbidden secret material in discovery metadata: {m}")
            }
            Self::InvalidEnvelope(m) => {
                write!(f, "invalid ephemeral client identity envelope: {m}")
            }
            Self::MissingClientIdentity(m) => {
                write!(f, "ephemeral client mTLS identity unavailable: {m}")
            }
            Self::Io(m) => write!(f, "key hygiene I/O error: {m}"),
        }
    }
}

impl StdError for KeyHygieneError {}

/// Strictly non-secret `daemon.json` (`0600`, atomic rename, zero symlinks).
///
/// Uses `#[serde(deny_unknown_fields)]` so no accidental `auth_token`,
/// `private_key`, or PEM field can ever be serialized or accepted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonDiscovery {
    pub version: u32,
    pub pid: u32,
    pub instance_id: String,
    pub started_at_unix_ms: u64,
    pub build_id: String,
    pub addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_addr: Option<String>,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_port: Option<u16>,
    pub server_cert_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_key_lease_path: Option<PathBuf>,
    pub alpn: Vec<String>,
    pub pqc_kex_groups: Vec<String>,
    pub pqc_sig_alg: String,
}

/// Ephemeral per-launch ML-DSA client mTLS identity held strictly in memory (or
/// macOS RAM-disk `file-lease`), never persisted to APFS/ext4 disk.
#[derive(Clone)]
pub struct EphemeralClientIdentity {
    pub ca_cert_der: CertificateDer<'static>,
    pub client_cert_der: CertificateDer<'static>,
    pub client_key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for EphemeralClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralClientIdentity")
            .field("ca_cert_der_len", &self.ca_cert_der.as_ref().len())
            .field("client_cert_der_len", &self.client_cert_der.as_ref().len())
            .field("client_key_pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralClientIdentity {
    /// Serialize into a compact binary envelope wrapped in [`Zeroizing`] (no PEM/base64 copies).
    pub fn to_envelope_bytes(&self) -> Result<Zeroizing<Vec<u8>>, KeyHygieneError> {
        let ca = self.ca_cert_der.as_ref();
        let cli = self.client_cert_der.as_ref();
        let key = self.client_key_pkcs8_der.as_slice();
        let total = ENVELOPE_MAGIC.len() + 12 + ca.len() + cli.len() + key.len();
        if total > MAX_ENVELOPE_BYTES {
            return Err(KeyHygieneError::InvalidEnvelope(format!(
                "envelope size {total} exceeds limit {MAX_ENVELOPE_BYTES}"
            )));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.extend_from_slice(&(ca.len() as u32).to_be_bytes());
        out.extend_from_slice(ca);
        out.extend_from_slice(&(cli.len() as u32).to_be_bytes());
        out.extend_from_slice(cli);
        out.extend_from_slice(&(key.len() as u32).to_be_bytes());
        out.extend_from_slice(key);
        Ok(out)
    }

    /// Deserialize from binary envelope bytes created by [`Self::to_envelope_bytes`].
    pub fn from_envelope_bytes(bytes: &[u8]) -> Result<Self, KeyHygieneError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(KeyHygieneError::InvalidEnvelope(format!(
                "envelope length {} exceeds max {MAX_ENVELOPE_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < ENVELOPE_MAGIC.len() + 12
            || &bytes[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC
        {
            return Err(KeyHygieneError::InvalidEnvelope(
                "missing or unsupported TLID envelope magic".into(),
            ));
        }
        let mut cursor = &bytes[ENVELOPE_MAGIC.len()..];
        let take_chunk = |cur: &mut &[u8], label: &str| -> Result<Vec<u8>, KeyHygieneError> {
            if cur.len() < 4 {
                return Err(KeyHygieneError::InvalidEnvelope(format!(
                    "truncated {label} length"
                )));
            }
            let len = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]) as usize;
            *cur = &cur[4..];
            if len == 0 || cur.len() < len {
                return Err(KeyHygieneError::InvalidEnvelope(format!(
                    "invalid or truncated {label} payload (len={len})"
                )));
            }
            let data = cur[..len].to_vec();
            *cur = &cur[len..];
            Ok(data)
        };

        let ca_bytes = take_chunk(&mut cursor, "ca_cert_der")?;
        let cli_bytes = take_chunk(&mut cursor, "client_cert_der")?;
        let key_bytes = Zeroizing::new(take_chunk(&mut cursor, "client_key_pkcs8_der")?);
        if !cursor.is_empty() {
            return Err(KeyHygieneError::InvalidEnvelope(
                "trailing bytes after client identity envelope".into(),
            ));
        }
        Ok(Self {
            ca_cert_der: CertificateDer::from(ca_bytes),
            client_cert_der: CertificateDer::from(cli_bytes),
            client_key_pkcs8_der: key_bytes,
        })
    }
}

/// Active lifetime guard for published ephemeral client mTLS key material.
///
/// Dropping this handle releases any macOS RAM-disk `file-lease` backing file
/// and detaches the ephemeral RAM volume.
pub struct PublishedClientKey {
    lease_path: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    _macos_lease: Option<(file_lease::FileLease, file_lease::LeasedFile)>,
}

impl fmt::Debug for PublishedClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedClientKey")
            .field("lease_path", &self.lease_path)
            .finish()
    }
}

impl PublishedClientKey {
    pub fn in_memory() -> Self {
        Self {
            lease_path: None,
            #[cfg(target_os = "macos")]
            _macos_lease: None,
        }
    }

    pub fn lease_path(&self) -> Option<&Path> {
        self.lease_path.as_deref()
    }
}

/// Platform key materializer used by `parrud` on startup.
pub trait KeyMaterialProvider: Send + Sync {
    /// Publish ephemeral client identity for authorized local clients.
    ///
    /// Returns a [`PublishedClientKey`] with `lease_path = Some(...)` on macOS
    /// RAM-disk `file-lease`, or `None` on the Linux in-memory harness.
    fn publish_client_identity(
        &self,
        identity: &EphemeralClientIdentity,
    ) -> Result<PublishedClientKey, KeyHygieneError>;
}

/// Doc/compat alias matching Lane 1 design naming.
pub type DaemonKeyProvider = dyn KeyMaterialProvider;

/// Platform client key loader used by `parru` CLI / `PyParrudClient`.
pub trait ClientKeyLoader: Send + Sync {
    fn load_client_identity(
        &self,
        discovery: &DaemonDiscovery,
    ) -> Result<EphemeralClientIdentity, KeyHygieneError>;
}

/// Linux verification harness & in-process test provider keeping 100% of
/// ephemeral client mTLS keys strictly in RAM (ZERO disk files created!).
#[derive(Clone, Default)]
pub struct InMemoryEphemeralKeyProvider {
    identity: Arc<RwLock<Option<EphemeralClientIdentity>>>,
}

impl fmt::Debug for InMemoryEphemeralKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let populated = self.identity.read().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("InMemoryEphemeralKeyProvider")
            .field("populated", &populated)
            .finish()
    }
}

impl InMemoryEphemeralKeyProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_identity(identity: EphemeralClientIdentity) -> Self {
        Self {
            identity: Arc::new(RwLock::new(Some(identity))),
        }
    }

    pub fn current_identity(&self) -> Option<EphemeralClientIdentity> {
        self.identity
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn clear(&self) {
        let mut guard = self
            .identity
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }
}

impl KeyMaterialProvider for InMemoryEphemeralKeyProvider {
    fn publish_client_identity(
        &self,
        identity: &EphemeralClientIdentity,
    ) -> Result<PublishedClientKey, KeyHygieneError> {
        let mut guard = self
            .identity
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(identity.clone());
        Ok(PublishedClientKey::in_memory())
    }
}

impl ClientKeyLoader for InMemoryEphemeralKeyProvider {
    fn load_client_identity(
        &self,
        _discovery: &DaemonDiscovery,
    ) -> Result<EphemeralClientIdentity, KeyHygieneError> {
        self.current_identity().ok_or_else(|| {
            KeyHygieneError::MissingClientIdentity(
                "in-memory ephemeral key provider has no published client identity".into(),
            )
        })
    }
}

/// Apple Silicon macOS RAM-disk `file-lease ^0.2.1` provider embedded inside `parrud`.
///
/// Materializes the ephemeral ML-DSA client key bundle exclusively on a macOS
/// HFS+ RAM disk (`MNT_NOEXEC | MNT_NOSUID | MNT_NODEV | MNT_DONTBROWSE`, mode `0400`).
/// **Fails closed** if the RAM-disk lease cannot be created — NEVER falls back to APFS disk!
#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
pub struct MacOsRamDiskFileLeaseProvider {
    helper_executable: PathBuf,
}

#[cfg(target_os = "macos")]
impl MacOsRamDiskFileLeaseProvider {
    pub fn for_current_exe() -> Result<Self, KeyHygieneError> {
        let exe = std::env::current_exe()
            .map_err(|e| KeyHygieneError::RamDiskLeaseUnavailable(format!("current_exe: {e}")))?;
        Ok(Self {
            helper_executable: exe,
        })
    }

    pub fn with_helper_executable(helper_executable: PathBuf) -> Self {
        Self { helper_executable }
    }
}

#[cfg(target_os = "macos")]
impl KeyMaterialProvider for MacOsRamDiskFileLeaseProvider {
    fn publish_client_identity(
        &self,
        identity: &EphemeralClientIdentity,
    ) -> Result<PublishedClientKey, KeyHygieneError> {
        let envelope = identity.to_envelope_bytes()?;
        let lease = file_lease::FileLease::new(std::process::id())
            .with_helper_executable(&self.helper_executable);
        let options = file_lease::FileOptions::new().suffix(".tlid");
        let leased = lease
            .materialize_with(envelope.as_slice(), &options)
            .map_err(|e| {
                KeyHygieneError::RamDiskLeaseUnavailable(format!(
                    "file-lease macOS RAM-disk materialize failed: {e}"
                ))
            })?;
        let path = leased.path().to_path_buf();
        // Verify regular owner-only mode 0400 (finalized by file-lease 0.2.1) and no symlink.
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            KeyHygieneError::RamDiskLeaseUnavailable(format!(
                "stat leased file {}: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(KeyHygieneError::SymlinkRejected(path.display().to_string()));
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        let mode = meta.permissions().mode() & 0o7777;
        if !meta.is_file() || meta.uid() != expected_uid || mode != 0o400 {
            return Err(KeyHygieneError::InsecurePermissions(format!(
                "leased key {} has is_file={} uid={} mode={:04o}; expected regular uid={expected_uid} mode=0400",
                path.display(),
                meta.is_file(),
                meta.uid(),
                mode
            )));
        }
        Ok(PublishedClientKey {
            lease_path: Some(path),
            _macos_lease: Some((lease, leased)),
        })
    }
}

/// macOS client key loader reading `DaemonDiscovery::client_key_lease_path`
/// with strict `O_NOFOLLOW`, opened-descriptor UID ownership, and owner-only mode verification.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsFileLeaseClientLoader;

#[cfg(target_os = "macos")]
impl ClientKeyLoader for MacOsFileLeaseClientLoader {
    fn load_client_identity(
        &self,
        discovery: &DaemonDiscovery,
    ) -> Result<EphemeralClientIdentity, KeyHygieneError> {
        let path = discovery.client_key_lease_path.as_deref().ok_or_else(|| {
            KeyHygieneError::MissingClientIdentity(
                "daemon.json lacks client_key_lease_path on macOS".into(),
            )
        })?;
        read_identity_file_secure(path)
    }
}

#[cfg(target_os = "macos")]
fn read_identity_file_secure(path: &Path) -> Result<EphemeralClientIdentity, KeyHygieneError> {
    if !path.is_absolute() {
        return Err(KeyHygieneError::InvalidPath(format!(
            "lease path must be absolute: {}",
            path.display()
        )));
    }
    let fh = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                KeyHygieneError::SymlinkRejected(path.display().to_string())
            } else {
                KeyHygieneError::Io(format!("open {}: {e}", path.display()))
            }
        })?;
    let meta = fh
        .metadata()
        .map_err(|e| KeyHygieneError::Io(format!("fstat {}: {e}", path.display())))?;
    let expected_uid = rustix::process::geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(KeyHygieneError::OwnershipMismatch(format!(
            "{} owned by uid {}, expected {expected_uid}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if !meta.is_file() || !matches!(mode, 0o400 | 0o600) {
        return Err(KeyHygieneError::InsecurePermissions(format!(
            "{} has mode {:04o}; expected regular file with mode 0400 or 0600",
            path.display(),
            mode
        )));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_ENVELOPE_BYTES + 1));
    fh.take((MAX_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| KeyHygieneError::Io(format!("read {}: {e}", path.display())))?;
    EphemeralClientIdentity::from_envelope_bytes(&buf)
}

/// Write a length-prefixed [`EphemeralClientIdentity`] envelope to an owned
/// anonymous [`std::io::PipeWriter`] and drop/close the write end on exit so
/// readers observe clean pipe EOF (`#![forbid(unsafe_code)]`).
#[cfg(not(target_os = "macos"))]
pub fn write_identity_to_pipe(
    mut writer: std::io::PipeWriter,
    id: &EphemeralClientIdentity,
) -> Result<(), KeyHygieneError> {
    let envelope = id.to_envelope_bytes()?;
    let len_be = (envelope.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .map_err(|e| KeyHygieneError::Io(format!("write length to pipe: {e}")))?;
    writer
        .write_all(envelope.as_slice())
        .map_err(|e| KeyHygieneError::Io(format!("write envelope to pipe: {e}")))?;
    writer
        .flush()
        .map_err(|e| KeyHygieneError::Io(format!("flush pipe: {e}")))?;
    drop(writer);
    Ok(())
}

/// Read a length-prefixed [`EphemeralClientIdentity`] envelope from an owned
/// anonymous [`std::io::PipeReader`] and drop/close the read end on exit.
#[cfg(not(target_os = "macos"))]
pub fn read_identity_from_pipe(
    mut reader: std::io::PipeReader,
) -> Result<EphemeralClientIdentity, KeyHygieneError> {
    let mut len_be = [0u8; 4];
    reader
        .read_exact(&mut len_be)
        .map_err(|e| KeyHygieneError::Io(format!("read length from pipe: {e}")))?;
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > MAX_ENVELOPE_BYTES {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "pipe envelope length {len} outside 1..={MAX_ENVELOPE_BYTES}"
        )));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader
        .read_exact(&mut buf)
        .map_err(|e| KeyHygieneError::Io(format!("read envelope from pipe: {e}")))?;
    drop(reader);
    EphemeralClientIdentity::from_envelope_bytes(&buf)
}

#[cfg(not(target_os = "macos"))]
fn verify_inherited_key_fd_metadata(fh: &File, proc_fd: &str) -> Result<(), KeyHygieneError> {
    use std::os::unix::fs::FileTypeExt;
    let meta = fh
        .metadata()
        .map_err(|e| KeyHygieneError::Io(format!("fstat {proc_fd}: {e}")))?;
    let ft = meta.file_type();
    if !(ft.is_fifo() || ft.is_file()) {
        return Err(KeyHygieneError::InvalidPath(format!(
            "{proc_fd} must be an anonymous pipe (FIFO) or memfd regular file"
        )));
    }
    Ok(())
}

/// Write a length-prefixed [`EphemeralClientIdentity`] envelope to an inherited
/// Linux anonymous pipe/memfd FD using strictly safe Rust (`/proc/self/fd/<fd>`,
/// `#![forbid(unsafe_code)]`).
///
/// Wire format: 4-byte big-endian `u32` payload length followed by exact envelope bytes.
/// Note: prefer [`write_identity_to_pipe`] whenever an owned `PipeWriter` is available.
#[cfg(not(target_os = "macos"))]
pub fn write_identity_to_inherited_fd(
    fd: i32,
    id: &EphemeralClientIdentity,
) -> Result<(), KeyHygieneError> {
    if fd < 3 {
        return Err(KeyHygieneError::InvalidPath(format!(
            "refusing inherited key FD {fd} (< 3)"
        )));
    }
    let envelope = id.to_envelope_bytes()?;
    let len_be = (envelope.len() as u32).to_be_bytes();
    let proc_fd = format!("/proc/self/fd/{fd}");
    let mut fh = OpenOptions::new()
        .write(true)
        .open(&proc_fd)
        .map_err(|e| KeyHygieneError::Io(format!("open {proc_fd} for write: {e}")))?;
    verify_inherited_key_fd_metadata(&fh, &proc_fd)?;
    fh.write_all(&len_be)
        .map_err(|e| KeyHygieneError::Io(format!("write length to {proc_fd}: {e}")))?;
    fh.write_all(envelope.as_slice())
        .map_err(|e| KeyHygieneError::Io(format!("write envelope to {proc_fd}: {e}")))?;
    fh.flush()
        .map_err(|e| KeyHygieneError::Io(format!("flush {proc_fd}: {e}")))?;
    Ok(())
}

/// Read a length-prefixed [`EphemeralClientIdentity`] envelope from an inherited
/// Linux anonymous pipe/memfd FD using strictly safe Rust (`/proc/self/fd/<fd>`).
#[cfg(not(target_os = "macos"))]
pub fn read_identity_from_inherited_fd(
    fd: i32,
) -> Result<EphemeralClientIdentity, KeyHygieneError> {
    if fd < 3 {
        return Err(KeyHygieneError::InvalidPath(format!(
            "refusing inherited key FD {fd} (< 3)"
        )));
    }
    let proc_fd = format!("/proc/self/fd/{fd}");
    let mut fh = File::open(&proc_fd)
        .map_err(|e| KeyHygieneError::Io(format!("open {proc_fd} for read: {e}")))?;
    verify_inherited_key_fd_metadata(&fh, &proc_fd)?;
    let mut len_be = [0u8; 4];
    fh.read_exact(&mut len_be)
        .map_err(|e| KeyHygieneError::Io(format!("read length from {proc_fd}: {e}")))?;
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > MAX_ENVELOPE_BYTES {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "inherited FD envelope length {len} outside 1..={MAX_ENVELOPE_BYTES}"
        )));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    fh.read_exact(&mut buf)
        .map_err(|e| KeyHygieneError::Io(format!("read envelope from {proc_fd}: {e}")))?;
    EphemeralClientIdentity::from_envelope_bytes(&buf)
}

fn ensure_secure_runtime_dir(runtime_dir: &Path) -> Result<(), KeyHygieneError> {
    if runtime_dir.as_os_str().is_empty() {
        return Err(KeyHygieneError::InvalidPath("empty runtime_dir".into()));
    }
    if runtime_dir.exists() {
        let meta = fs::symlink_metadata(runtime_dir)
            .map_err(|e| KeyHygieneError::Io(format!("stat {}: {e}", runtime_dir.display())))?;
        if meta.file_type().is_symlink() {
            return Err(KeyHygieneError::SymlinkRejected(
                runtime_dir.display().to_string(),
            ));
        }
        if !meta.is_dir() {
            return Err(KeyHygieneError::InvalidPath(format!(
                "{} is not a directory",
                runtime_dir.display()
            )));
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if meta.uid() != expected_uid {
            return Err(KeyHygieneError::OwnershipMismatch(format!(
                "{} owned by uid {}, expected {expected_uid}",
                runtime_dir.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if mode != 0o700 {
            return Err(KeyHygieneError::InsecurePermissions(format!(
                "runtime dir {} has mode {:04o}; expected exact 0700",
                runtime_dir.display(),
                mode
            )));
        }
    } else {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(runtime_dir)
            .map_err(|e| KeyHygieneError::Io(format!("create {}: {e}", runtime_dir.display())))?;
        fs::set_permissions(runtime_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            KeyHygieneError::Io(format!("chmod 0700 {}: {e}", runtime_dir.display()))
        })?;
    }
    Ok(())
}

fn assert_non_secret_discovery_json(json_str: &str) -> Result<(), KeyHygieneError> {
    let upper = json_str.to_ascii_uppercase();
    for forbidden in ["PRIVATE KEY", "AUTH_TOKEN", "BEARER", "SECRET_KEY"] {
        if upper.contains(forbidden) {
            return Err(KeyHygieneError::SecretMaterialForbidden(format!(
                "discovery payload contains forbidden marker {forbidden:?}"
            )));
        }
    }
    Ok(())
}

fn is_lower_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_discovery(discovery: &DaemonDiscovery) -> Result<(), KeyHygieneError> {
    if discovery.version != DAEMON_DISCOVERY_VERSION {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "unsupported daemon.json version {}; expected {DAEMON_DISCOVERY_VERSION}",
            discovery.version
        )));
    }
    if discovery.pid == 0 {
        return Err(KeyHygieneError::InvalidEnvelope(
            "daemon.json pid must be non-zero".into(),
        ));
    }
    if uuid::Uuid::parse_str(&discovery.instance_id).is_err() {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json instance_id {:?} is not a valid UUID",
            discovery.instance_id
        )));
    }
    if !is_lower_64_hex(&discovery.build_id) {
        return Err(KeyHygieneError::InvalidEnvelope(
            "daemon.json build_id must be 64 lowercase hex chars".into(),
        ));
    }
    if !is_lower_64_hex(&discovery.server_cert_sha256) {
        return Err(KeyHygieneError::InvalidEnvelope(
            "daemon.json server_cert_sha256 must be 64 lowercase hex chars".into(),
        ));
    }
    let addr: std::net::SocketAddr = discovery.addr.parse().map_err(|e| {
        KeyHygieneError::InvalidEnvelope(format!(
            "invalid daemon.json addr {:?}: {e}",
            discovery.addr
        ))
    })?;
    if !addr.is_ipv4()
        || !addr.ip().is_loopback()
        || addr.port() == 0
        || addr.port() != discovery.port
    {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json addr {:?} must be non-zero IPv4 loopback matching port {}",
            discovery.addr, discovery.port
        )));
    }
    match (&discovery.v6_addr, discovery.v6_port) {
        (Some(v6_raw), Some(v6_port)) => {
            let v6: std::net::SocketAddr = v6_raw.parse().map_err(|e| {
                KeyHygieneError::InvalidEnvelope(format!(
                    "invalid daemon.json v6_addr {v6_raw:?}: {e}"
                ))
            })?;
            if !v6.is_ipv6() || !v6.ip().is_loopback() || v6.port() == 0 || v6.port() != v6_port {
                return Err(KeyHygieneError::InvalidEnvelope(format!(
                    "daemon.json v6_addr {v6_raw:?} must be non-zero IPv6 loopback matching v6_port {v6_port}"
                )));
            }
        }
        (None, None) => {}
        _ => {
            return Err(KeyHygieneError::InvalidEnvelope(
                "daemon.json v6_addr and v6_port must both be present or both absent".into(),
            ));
        }
    }
    if discovery.alpn.is_empty()
        || !discovery
            .alpn
            .iter()
            .all(|a| matches!(a.as_str(), "h3" | "moqt"))
    {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json alpn {:?} must be non-empty subset of [\"h3\", \"moqt\"]",
            discovery.alpn
        )));
    }
    if discovery.pqc_kex_groups.is_empty()
        || !discovery
            .pqc_kex_groups
            .iter()
            .all(|g| crate::parrud_pqc::pqc_tls::PqcKexGroup::parse(g).is_ok())
    {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json pqc_kex_groups {:?} contains unsupported or empty group list",
            discovery.pqc_kex_groups
        )));
    }
    if crate::parrud_pqc::pqc_tls::PqcSigAlg::parse(&discovery.pqc_sig_alg).is_err() {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json pqc_sig_alg {:?} must be ml_dsa_65 or ml_dsa_87",
            discovery.pqc_sig_alg
        )));
    }
    #[cfg(not(target_os = "macos"))]
    if discovery.client_key_lease_path.is_some() {
        return Err(KeyHygieneError::SecretMaterialForbidden(
            "daemon.json client_key_lease_path must be None on Linux (in-memory/pipe harness only)"
                .into(),
        ));
    }
    Ok(())
}

/// Atomically write strictly non-secret `daemon.json` with mode `0600` inside a
/// verified `0700` owner-only, symlink-free `runtime_dir`.
pub fn write_discovery_atomic_0600(
    runtime_dir: &Path,
    discovery: &DaemonDiscovery,
) -> Result<PathBuf, KeyHygieneError> {
    ensure_secure_runtime_dir(runtime_dir)?;
    validate_discovery(discovery)?;
    let target = runtime_dir.join("daemon.json");
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(KeyHygieneError::SymlinkRejected(
            target.display().to_string(),
        ));
    }

    let payload = serde_json::to_string_pretty(discovery)
        .map_err(|e| KeyHygieneError::Io(format!("serialize daemon.json: {e}")))?;
    assert_non_secret_discovery_json(&payload)?;

    let tmp_name = format!(
        ".daemon.json.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    );
    let tmp_path = runtime_dir.join(tmp_name);
    let mut fh = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| KeyHygieneError::Io(format!("create {}: {e}", tmp_path.display())))?;
    if let Err(err) = (|| -> std::io::Result<()> {
        fh.write_all(payload.as_bytes())?;
        fh.write_all(b"\n")?;
        fh.sync_all()?;
        fh.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    })() {
        let _ = fs::remove_file(&tmp_path);
        return Err(KeyHygieneError::Io(format!(
            "write/sync {}: {err}",
            tmp_path.display()
        )));
    }
    drop(fh);

    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(KeyHygieneError::Io(format!(
            "atomic rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        )));
    }
    Ok(target)
}

/// Read and strictly validate `daemon.json` via `O_NOFOLLOW` descriptor metadata
/// checks (exact `0600`, owner-only, regular file, zero symlinks,
/// `#[serde(deny_unknown_fields)]`, zero secret markers, and full semantic checks).
pub fn read_discovery_0600(path: &Path) -> Result<DaemonDiscovery, KeyHygieneError> {
    let fh = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                KeyHygieneError::SymlinkRejected(path.display().to_string())
            } else {
                KeyHygieneError::Io(format!("open {}: {e}", path.display()))
            }
        })?;
    let meta = fh
        .metadata()
        .map_err(|e| KeyHygieneError::Io(format!("fstat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(KeyHygieneError::InvalidPath(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let expected_uid = rustix::process::geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(KeyHygieneError::OwnershipMismatch(format!(
            "{} owned by uid {}, expected {expected_uid}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o600 {
        return Err(KeyHygieneError::InsecurePermissions(format!(
            "{} has mode {:04o}; expected exact 0600",
            path.display(),
            mode
        )));
    }
    let mut raw = String::new();
    fh.take((MAX_DISCOVERY_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .map_err(|e| KeyHygieneError::Io(format!("read {}: {e}", path.display())))?;
    if raw.len() > MAX_DISCOVERY_BYTES {
        return Err(KeyHygieneError::InvalidEnvelope(format!(
            "daemon.json exceeds max size ({MAX_DISCOVERY_BYTES} bytes)"
        )));
    }
    assert_non_secret_discovery_json(&raw)?;
    let discovery: DaemonDiscovery = serde_json::from_str(&raw)
        .map_err(|e| KeyHygieneError::InvalidEnvelope(format!("parse daemon.json: {e}")))?;
    validate_discovery(&discovery)?;
    Ok(discovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parrud_pqc::pqc_tls::{EphemeralMtlsBundle, PqcSigAlg};

    #[test]
    fn build_id_is_deterministic_64_hex() {
        assert_eq!(PARRU_BUILD_ID.len(), 64);
        assert!(PARRU_BUILD_ID.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn envelope_round_trip_and_redacted_debug() {
        let bundle = EphemeralMtlsBundle::mint(PqcSigAlg::MlDsa65).unwrap();
        let bytes = bundle.client_identity.to_envelope_bytes().unwrap();
        let decoded = EphemeralClientIdentity::from_envelope_bytes(&bytes).unwrap();
        assert_eq!(
            decoded.ca_cert_der.as_ref(),
            bundle.client_identity.ca_cert_der.as_ref()
        );
        assert_eq!(
            decoded.client_cert_der.as_ref(),
            bundle.client_identity.client_cert_der.as_ref()
        );
        assert_eq!(
            decoded.client_key_pkcs8_der.as_slice(),
            bundle.client_identity.client_key_pkcs8_der.as_slice()
        );
        let dbg = format!("{:?}", decoded);
        assert!(dbg.contains("[REDACTED]"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn linux_inherited_pipe_fd_round_trip_without_disk_files() {
        use std::os::fd::AsRawFd;

        let bundle = EphemeralMtlsBundle::mint(PqcSigAlg::MlDsa65).unwrap();

        // 1. Owned PipeWriter/PipeReader cleanly closes write end so peer observes EOF.
        let (mut rx_owned, tx_owned) = std::io::pipe().expect("create owned pipe");
        let expected_owned = bundle.client_identity.clone();
        let writer_owned = std::thread::spawn(move || {
            write_identity_to_pipe(tx_owned, &expected_owned).expect("write owned pipe");
        });
        let mut len_be = [0u8; 4];
        rx_owned.read_exact(&mut len_be).expect("read len");
        let len = u32::from_be_bytes(len_be) as usize;
        let mut raw_buf = Zeroizing::new(vec![0u8; len]);
        rx_owned.read_exact(&mut raw_buf).expect("read payload");
        let mut eof_probe = [0u8; 1];
        assert_eq!(
            rx_owned.read(&mut eof_probe).expect("check pipe EOF"),
            0,
            "write_identity_to_pipe must close write end for clean EOF"
        );
        writer_owned.join().unwrap();
        let loaded_owned = EphemeralClientIdentity::from_envelope_bytes(&raw_buf).unwrap();
        assert_eq!(
            loaded_owned.client_key_pkcs8_der.as_slice(),
            bundle.client_identity.client_key_pkcs8_der.as_slice()
        );

        // 1b. Round-trip via read_identity_from_pipe directly.
        let (rx2, tx2) = std::io::pipe().expect("create owned pipe 2");
        let expected2 = bundle.client_identity.clone();
        let w2 = std::thread::spawn(move || {
            write_identity_to_pipe(tx2, &expected2).expect("write owned pipe 2");
        });
        let loaded2 = read_identity_from_pipe(rx2).expect("read owned pipe 2");
        w2.join().unwrap();
        assert_eq!(
            loaded2.client_key_pkcs8_der.as_slice(),
            bundle.client_identity.client_key_pkcs8_der.as_slice()
        );

        // 2. Inherited FD compatibility adapter.
        let (rx, tx) = std::io::pipe().expect("create anonymous pipe");
        let tx_fd = tx.as_raw_fd();
        let rx_fd = rx.as_raw_fd();
        let expected_id = bundle.client_identity.clone();
        let writer = std::thread::spawn(move || {
            let _keep_tx = tx;
            write_identity_to_inherited_fd(tx_fd, &expected_id).expect("write fd");
        });
        let loaded = read_identity_from_inherited_fd(rx_fd).expect("read fd");
        drop(rx);
        writer.join().unwrap();
        assert_eq!(
            loaded.client_key_pkcs8_der.as_slice(),
            bundle.client_identity.client_key_pkcs8_der.as_slice()
        );
    }

    #[test]
    fn discovery_0600_atomic_write_read_and_unknown_field_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let run_dir = tmp.path().join("run");
        let disc = DaemonDiscovery {
            version: DAEMON_DISCOVERY_VERSION,
            pid: std::process::id(),
            instance_id: uuid::Uuid::now_v7().to_string(),
            started_at_unix_ms: 1_700_000_000_000,
            build_id: PARRU_BUILD_ID.to_owned(),
            addr: "127.0.0.1:45678".to_owned(),
            v6_addr: Some("[::1]:45679".to_owned()),
            port: 45678,
            v6_port: Some(45679),
            server_cert_sha256: "a".repeat(64),
            client_key_lease_path: None,
            alpn: vec!["h3".to_owned(), "moqt".to_owned()],
            pqc_kex_groups: vec!["X25519MLKEM768".to_owned(), "SECP384R1MLKEM1024".to_owned()],
            pqc_sig_alg: "ml_dsa_65".to_owned(),
        };
        let path = write_discovery_atomic_0600(&run_dir, &disc).unwrap();
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::symlink_metadata(&run_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(read_discovery_0600(&path).unwrap(), disc);

        // 1. Independently exercise serde(deny_unknown_fields) using a benign unknown field.
        let mut val_benign: serde_json::Value = serde_json::to_value(&disc).unwrap();
        val_benign["extra_benign_field"] = serde_json::json!(123);
        fs::write(&path, serde_json::to_string(&val_benign).unwrap()).unwrap();
        assert!(matches!(
            read_discovery_0600(&path),
            Err(KeyHygieneError::InvalidEnvelope(_))
        ));

        // 2. Reject secret marker injected into daemon.json.
        let mut val: serde_json::Value = serde_json::to_value(&disc).unwrap();
        val["auth_token"] = serde_json::Value::String("leaked".to_owned());
        fs::write(&path, serde_json::to_string(&val).unwrap()).unwrap();
        assert!(matches!(
            read_discovery_0600(&path),
            Err(KeyHygieneError::SecretMaterialForbidden(_))
        ));

        // 3. Reject mode 0640 on daemon.json via opened-descriptor metadata check.
        write_discovery_atomic_0600(&run_dir, &disc).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            read_discovery_0600(&path),
            Err(KeyHygieneError::InsecurePermissions(_))
        ));
    }
}
