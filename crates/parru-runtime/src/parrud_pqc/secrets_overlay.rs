//! `secretspec >= 0.22` workload secret resolution, RAM-only RO
//! [`PatchFsRoSecretOverlay`] (`/secrets/**`), deterministic
//! [`SessionSecretLease`] (`ResolveResponse::close()`), and unified
//! [`SessionRedactor`] (`#![forbid(unsafe_code)]`).
//!
//! Security boundary:
//! - Hard separation from daemon mTLS: SecretSpec's `type = "x509_identity"`
//!   generates classical ECDSA P-256 PKCS#12 archives and is **NEVER** used for
//!   `parrud` mTLS (which uses ephemeral `rcgen` ML-DSA-65/87).
//! - Guest-visible `as_path` secrets materialize strictly into
//!   [`PatchFsRoSecretOverlay`] in RAM (`/secrets/<name>`), NEVER written to
//!   `fjall`, DuckDB, CoW snapshots, or workspace exports, and are zeroized
//!   deterministically on [`SessionSecretLease::close`] / `Drop`.
//! - Host `Secrets::set_file_storage(FileStorageMode::FileLease)` fails closed
//!   with zero disk fallback (`materialize_private_fallback` is NEVER used here).

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use zeroize::Zeroizing;

use crate::secrets::{RedactionStream, Redactor, SecretValue};

static OPEN_SECRET_LEASES: AtomicUsize = AtomicUsize::new(0);

/// Errors returned by [`PatchFsRoSecretOverlay`] and [`DaemonWorkloadSecrets`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretOverlayError {
    InvalidSecretPath(String),
    ForbiddenX509IdentityForDaemonMtls(String),
    ResolutionFailed(String),
}

impl fmt::Display for SecretOverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretPath(m) => write!(f, "invalid RO secret overlay path: {m}"),
            Self::ForbiddenX509IdentityForDaemonMtls(m) => {
                write!(
                    f,
                    "SecretSpec P-256 x509_identity forbidden for daemon mTLS: {m}"
                )
            }
            Self::ResolutionFailed(m) => write!(f, "workload secret resolution failed: {m}"),
        }
    }
}

impl StdError for SecretOverlayError {}

fn sanitize_overlay_name(rel_name: &str) -> Result<String, SecretOverlayError> {
    let trimmed = rel_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SecretOverlayError::InvalidSecretPath(format!(
            "invalid secret overlay name {rel_name:?}"
        )));
    }
    Ok(trimmed.to_owned())
}

fn normalize_secret_guest_path(guest_path: &str) -> Option<String> {
    let trimmed = guest_path.trim();
    if trimmed == "/secrets" || trimmed == "secrets" {
        return Some("/secrets".to_owned());
    }
    let rel = trimmed
        .strip_prefix("/secrets/")
        .or_else(|| trimmed.strip_prefix("secrets/"))?;
    let clean = sanitize_overlay_name(rel).ok()?;
    Some(format!("/secrets/{clean}"))
}

/// RAM-only read-only overlay mounted under `/secrets/**` above `PatchFsEngine`.
///
/// Contents are wrapped in [`Zeroizing<Vec<u8>>`], are NEVER written to `fjall`
/// WAL, DuckDB audit rows, CoW snapshots, or workspace exports, and are zeroized
/// immediately on [`Self::clear_and_zeroize`] or drop.
#[derive(Clone, Default)]
pub struct PatchFsRoSecretOverlay {
    entries: Arc<RwLock<BTreeMap<String, Zeroizing<Vec<u8>>>>>,
}

impl fmt::Debug for PatchFsRoSecretOverlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self
            .entries
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("PatchFsRoSecretOverlay")
            .field("paths", &names)
            .finish()
    }
}

impl PatchFsRoSecretOverlay {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a read-only secret strictly under `/secrets/<sanitized_rel_name>` in RAM.
    pub fn insert_ro(
        &self,
        rel_name: &str,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<String, SecretOverlayError> {
        let clean = sanitize_overlay_name(rel_name)?;
        let path = format!("/secrets/{clean}");
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(path.clone(), value);
        Ok(path)
    }

    /// Read a secret from `/secrets/<name>` (strictly read-only; returns a zeroizing copy).
    pub fn read_ro(&self, guest_path: &str) -> Option<Zeroizing<Vec<u8>>> {
        let norm = normalize_secret_guest_path(guest_path)?;
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&norm).cloned()
    }

    /// Lookup using `CpythonHostState`'s encoded relative byte path (e.g. `b"secrets/api_key"`).
    pub(crate) fn read_ro_key(&self, key: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let s = std::str::from_utf8(key).ok()?;
        self.read_ro(s)
    }

    /// Return `(entry_name, byte_len)` pairs under `/secrets` for virtual directory listing.
    pub fn list_entries(&self) -> Vec<(String, usize)> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .filter_map(|(k, v)| k.strip_prefix("/secrets/").map(|n| (n.to_owned(), v.len())))
            .collect()
    }

    /// Returns `true` for `/secrets` and any `/secrets/**` path (unconditionally RO -> `ERR_EROFS`).
    pub fn is_protected_path(guest_path: &str) -> bool {
        let trimmed = guest_path.trim().trim_start_matches('/');
        trimmed == "secrets" || trimmed.starts_with("secrets/")
    }

    /// Byte-key variant matching `CpythonHostState::is_readonly_rom_path`.
    pub(crate) fn is_protected_key(key: &[u8]) -> bool {
        key == b"secrets" || key.starts_with(b"secrets/")
    }

    /// Collect all materialized secret values for registration in [`SessionRedactor`].
    pub fn secret_values(&self) -> Vec<SecretValue> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .filter(|v| !v.is_empty())
            .map(|v| SecretValue::new(v.as_slice().to_vec()))
            .collect()
    }

    /// Zeroize and remove all materialized secrets from this overlay.
    pub fn clear_and_zeroize(&self) {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }

    pub fn len(&self) -> usize {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Deterministic session-scoped secret lease owner guaranteeing explicit
/// [`secretspec::ResolveResponse::close`] and [`PatchFsRoSecretOverlay::clear_and_zeroize`]
/// on session close, reset, eviction, cancellation, or drop.
pub struct SessionSecretLease {
    bytes_responses: Vec<secretspec::ResolveResponse<secretspec::SecretBytes>>,
    text_responses: Vec<secretspec::ResolveResponse<String>>,
    validated: Vec<secretspec::ValidatedSecrets>,
    overlay: PatchFsRoSecretOverlay,
    closed: bool,
    tracked_open: bool,
}

/// Compat alias matching Lane 1 design naming.
pub type SessionSecretLeases = SessionSecretLease;

impl fmt::Debug for SessionSecretLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecretLease")
            .field("bytes_responses", &self.bytes_responses.len())
            .field("text_responses", &self.text_responses.len())
            .field("validated", &self.validated.len())
            .field("overlay_entries", &self.overlay.len())
            .field("closed", &self.closed)
            .finish()
    }
}

impl SessionSecretLease {
    pub fn new(overlay: PatchFsRoSecretOverlay) -> Self {
        OPEN_SECRET_LEASES.fetch_add(1, Ordering::AcqRel);
        Self {
            bytes_responses: Vec::new(),
            text_responses: Vec::new(),
            validated: Vec::new(),
            overlay,
            closed: false,
            tracked_open: true,
        }
    }

    /// Global count of currently open session secret leases (exposed in `/v1/status`
    /// so Gate 2C tests verify zero leaked leases after close/evict/shutdown).
    pub fn open_lease_count() -> usize {
        OPEN_SECRET_LEASES.load(Ordering::Acquire)
    }

    pub fn overlay(&self) -> &PatchFsRoSecretOverlay {
        &self.overlay
    }

    pub fn push_bytes_response(
        &mut self,
        resp: secretspec::ResolveResponse<secretspec::SecretBytes>,
    ) {
        if self.closed {
            let _ = resp.close();
            return;
        }
        self.bytes_responses.push(resp);
    }

    pub fn push_text_response(&mut self, resp: secretspec::ResolveResponse<String>) {
        if self.closed {
            let _ = resp.close();
            return;
        }
        self.text_responses.push(resp);
    }

    pub fn push_validated(&mut self, validated: secretspec::ValidatedSecrets) {
        if self.closed {
            return;
        }
        self.validated.push(validated);
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Idempotently invoke `ResolveResponse::close()` on all held responses,
    /// release all `ValidatedSecrets` materializer owners, and zeroize the RO overlay.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        for resp in self.bytes_responses.drain(..) {
            let _ = resp.close();
        }
        for resp in self.text_responses.drain(..) {
            let _ = resp.close();
        }
        self.validated.clear();
        self.overlay.clear_and_zeroize();
        if self.tracked_open {
            self.tracked_open = false;
            OPEN_SECRET_LEASES.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for SessionSecretLease {
    fn drop(&mut self) {
        self.close();
    }
}

/// Unified redactor shared across Wasm stdout/stderr, MCP JSON-RPC responses,
/// experimental `moqt` task/log tracks, and the dedicated async DuckDB audit writer.
#[derive(Clone)]
pub struct SessionRedactor {
    inner: Arc<Redactor>,
}

impl fmt::Debug for SessionRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRedactor")
            .field("pattern_count", &self.inner.pattern_count())
            .finish()
    }
}

impl SessionRedactor {
    pub fn from_redactor(redactor: Arc<Redactor>) -> Self {
        Self { inner: redactor }
    }

    pub fn empty() -> Self {
        Self {
            inner: Arc::new(Redactor::empty()),
        }
    }

    pub fn from_secrets(secrets: &[SecretValue]) -> Self {
        Self {
            inner: Arc::new(Redactor::from_secrets(
                secrets.iter().map(|s| s.expose_bytes().to_vec()),
            )),
        }
    }

    pub fn inner(&self) -> Arc<Redactor> {
        Arc::clone(&self.inner)
    }

    /// Scrub `input` through a fresh `RedactionStream` region and return
    /// `(redacted_utf8, redaction_count)`.
    pub fn redact_str(&self, input: &str) -> (String, u64) {
        if self.inner.is_empty() || input.is_empty() {
            return (input.to_owned(), 0);
        }
        let mut stream = self.new_stream();
        let mut out = Vec::with_capacity(input.len());
        stream.write_chunk(input.as_bytes(), &mut out);
        stream.end_region(&mut out);
        let count = stream.redactions() as u64;
        (String::from_utf8_lossy(&out).into_owned(), count)
    }

    /// Create a stateful, chunk-boundary-safe [`RedactionStream`] for streaming
    /// sinks (`moqt` task log tracks, Wasm stdout/stderr, DuckDB writer).
    pub fn new_stream(&self) -> RedactionStream {
        RedactionStream::new(Arc::clone(&self.inner))
    }
}

/// `parrud` workload secret resolver backed by `secretspec = "=0.22.0"`.
///
/// Strictly separated from daemon mTLS (never uses SecretSpec's P-256 `x509_identity`),
/// enforces `FileStorageMode::FileLease` (zero disk fallback), materializes guest
/// `as_path` secrets into RAM-only RO [`PatchFsRoSecretOverlay`], and tracks every
/// `ResolveResponse` inside [`SessionSecretLease`] for deterministic `close()`.
pub struct DaemonWorkloadSecrets {
    profile: String,
    secrets: secretspec::Secrets,
    spec: secretspec::Spec,
}

impl fmt::Debug for DaemonWorkloadSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonWorkloadSecrets")
            .field("project", &self.spec.project())
            .field("profile", &self.profile)
            .finish()
    }
}

impl DaemonWorkloadSecrets {
    /// Construct from an inline TOML manifest rooted at `base_dir` for `profile`.
    pub fn from_toml(
        toml: &str,
        base_dir: impl AsRef<Path>,
        profile: impl Into<String>,
        provider_uri: Option<&str>,
    ) -> Result<Self, SecretOverlayError> {
        let profile = profile.into();
        let spec = secretspec::Spec::from_toml(toml).map_err(|e| {
            SecretOverlayError::ResolutionFailed(format!("parse spec: {}", e.kind()))
        })?;
        Self::from_spec_at(spec, base_dir.as_ref().to_path_buf(), profile, provider_uri)
    }

    /// Construct from an already-parsed [`secretspec::Spec`].
    pub fn from_spec_at(
        spec: secretspec::Spec,
        base_dir: PathBuf,
        profile: impl Into<String>,
        provider_uri: Option<&str>,
    ) -> Result<Self, SecretOverlayError> {
        let profile = profile.into();
        let mut secrets =
            secretspec::Secrets::from_spec_at(spec.clone(), base_dir).map_err(|e| {
                SecretOverlayError::ResolutionFailed(format!("init secrets: {}", e.kind()))
            })?;
        secrets.set_profile(&profile);
        secrets.set_ignore_ambient_scope(true);
        // Never fall back to disk temporary files inside parrud.
        secrets.set_file_storage(secretspec::FileStorageMode::FileLease);
        if let Some(uri) = provider_uri {
            secrets.set_provider(uri);
        }
        secrets = secrets
            .with_caller(secretspec::CallerContext::new("parrud"))
            .with_default_reason("parrud workload secret resolution");
        Ok(Self {
            profile,
            secrets,
            spec,
        })
    }

    /// Resolve a single inline secret strictly read-only via
    /// [`secretspec::Secrets::resolve_named_bytes_read_only`] (zero temp files,
    /// zero side-effect generation).
    pub fn resolve_named_bytes_read_only(
        &self,
        name: &str,
    ) -> Result<Option<SecretValue>, SecretOverlayError> {
        match self.secrets.resolve_named_bytes_read_only(name) {
            Ok(secretspec::NamedResolution::Resolved(resolved)) => {
                Ok(resolved.value.map(SecretValue::from_secret_bytes))
            }
            Ok(secretspec::NamedResolution::Missing { .. })
            | Ok(secretspec::NamedResolution::Undeclared) => Ok(None),
            Err(err) => Err(SecretOverlayError::ResolutionFailed(format!(
                "resolve_named_bytes_read_only({name}): {}",
                err.kind()
            ))),
        }
    }

    /// Resolve all declared inline secrets via `resolve_bytes()`, recording the
    /// [`secretspec::ResolveResponse`] inside `lease` so `lease.close()` guarantees
    /// `ResolveResponse::close()` on session end!
    pub fn resolve_all_inline_into_lease(
        &self,
        lease: &mut SessionSecretLease,
    ) -> Result<BTreeMap<String, SecretValue>, SecretOverlayError> {
        if lease.is_closed() {
            return Err(SecretOverlayError::ResolutionFailed(
                "cannot resolve secrets into a closed SessionSecretLease".to_owned(),
            ));
        }
        let resp = self.secrets.resolve_bytes().map_err(|e| {
            SecretOverlayError::ResolutionFailed(format!("resolve_bytes: {}", e.kind()))
        })?;
        if !resp.is_ok() {
            let missing = resp.missing_required.clone();
            let _ = resp.close();
            return Err(SecretOverlayError::ResolutionFailed(format!(
                "missing required workload secrets: {missing:?}"
            )));
        }
        let mut out = BTreeMap::new();
        for (name, resolved) in &resp.secrets {
            if let Some(bytes) = &resolved.value {
                out.insert(name.clone(), SecretValue::from_secret_bytes(bytes.clone()));
            }
        }
        lease.push_bytes_response(resp);
        Ok(out)
    }

    /// Materialize `as_path = true` secrets strictly into a RAM-only RO
    /// [`PatchFsRoSecretOverlay`] via [`secretspec::Secrets::set_as_path_materializer`]
    /// and [`secretspec::Secrets::validate`], returning the active [`SessionSecretLease`],
    /// a unified [`SessionRedactor`] covering every resolved inline and `as_path` secret,
    /// and the mapping `secret_name -> "/secrets/<slot>"`.
    pub fn materialize_ro_patchfs_session(
        mut self,
    ) -> Result<
        (
            SessionSecretLease,
            SessionRedactor,
            BTreeMap<String, String>,
        ),
        SecretOverlayError,
    > {
        let overlay = PatchFsRoSecretOverlay::new();
        let cb_overlay = overlay.clone();
        let slot_counter = Arc::new(AtomicUsize::new(0));
        let cb_counter = Arc::clone(&slot_counter);
        let materialized_paths = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::<
            String,
        >::new()));
        let cb_paths = Arc::clone(&materialized_paths);

        self.secrets.set_as_path_materializer(move |bytes, suffix| {
            let idx = cb_counter.fetch_add(1, Ordering::AcqRel);
            let ext = suffix
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 24
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                })
                .unwrap_or(".secret");
            let rel_name = format!("slot_{idx}{ext}");
            let path_str = cb_overlay
                .insert_ro(&rel_name, Zeroizing::new(bytes.to_vec()))
                .map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
                })?;
            cb_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(path_str.clone());
            Ok(PathBuf::from(path_str))
        });

        let validated = self
            .secrets
            .validate()
            .map_err(|e| SecretOverlayError::ResolutionFailed(format!("validate: {}", e.kind())))?
            .map_err(|_| {
                SecretOverlayError::ResolutionFailed(
                    "secretspec validation reported missing required secrets".to_owned(),
                )
            })?;

        let mut lease = SessionSecretLease::new(overlay.clone());
        let mut mounted_paths = BTreeMap::new();
        let mut redaction_values: Vec<SecretValue> = overlay.secret_values();
        let actual_mounts = materialized_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let as_path_names: std::collections::BTreeSet<String> = validated
            .report()
            .secrets
            .iter()
            .filter(|entry| entry.as_path)
            .map(|entry| entry.name.clone())
            .collect();

        for (name, val) in &validated.resolved.secrets {
            let raw = val.expose_secret();
            if as_path_names.contains(name)
                && let Ok(text) = std::str::from_utf8(raw)
                && actual_mounts.contains(text)
            {
                mounted_paths.insert(name.clone(), text.to_owned());
            } else if !raw.is_empty() {
                // Inline secrets (even if their plaintext begins with "/secrets/")
                // are ALWAYS registered in the unified SessionRedactor.
                redaction_values.push(SecretValue::new(raw.to_vec()));
            }
        }
        lease.push_validated(validated);

        let redactor = SessionRedactor::from_secrets(&redaction_values);
        Ok((lease, redactor, mounted_paths))
    }
}
