//! Provider-agnostic CDN / release artifact distribution client for Parru
//! (`#![forbid(unsafe_code)]`).
//!
//! Fetches custom Wasm64 builds (`parru-cpython-dyn.wasm`, `parru-stdlib-*.zip`,
//! `libparru_{blas_lapack,numpy,scipy}_{scalar,simd128}.wasm`, and site zips)
//! from pluggable mirrors — **Cloudflare R2**, generic **HTTP/S3/Fastly**,
//! **GitHub Releases** (with `302` redirect following), or local `file://` paths —
//! into a content-addressed SHA-256 cache.
//!
//! Invariants:
//! - Every downloaded and cached blob is verified against its SHA-256 digest
//!   from `release-index.json` (`schema = "parru.release-index.v1"`).
//! - Corrupt cache entries or tampered responses are deleted and rejected fail-closed.
//! - `fetch_core()` downloads ONLY `cpython-dyn` + `stdlib` (zero BLAS/NumPy/SciPy).
//! - `materialize_dylink_catalog()` resolves transitive deps of ONLY the requested
//!   bundle subset and enforces `EngineIsaPolicy` BEFORE downloading any `simd128` asset.
//! - Uses `rustls` (`aws-lc-rs`) + `rustls-native-certs` (zero `ring`, zero `openssl`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EngineIsaPolicy;
use crate::dylink_guest::{
    DylinkBundleCatalog, DylinkBundleEntry, DylinkBundleManifest, DylinkMainGuestMeta,
    DylinkSiteZip,
};

pub const RELEASE_INDEX_SCHEMA: &str = "parru.release-index.v1";
pub const MAX_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_INDEX_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: u8 = 5;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_READ_TIMEOUT_MS: u64 = 60_000;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn sanitize_cache_key(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn default_variant() -> String {
    "scalar".to_owned()
}

/// Entry describing a single downloadable Wasm64 or site-zip artifact in a release.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CdnArtifactEntry {
    pub rel_path: String,
    pub asset_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub isa_extensions: Vec<String>,
}

/// Metadata for a linkable `dylink.0` scientific bundle inside a [`ReleaseIndex`].
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CdnDylinkBundleMeta {
    pub name: String,
    pub version: String,
    pub variant: String,
    pub wasm_artifact: String,
    #[serde(default)]
    pub site_zip_artifact: Option<String>,
    #[serde(default)]
    pub site_zip_mount_path: Option<String>,
    #[serde(default)]
    pub site_zip_py_files: usize,
    #[serde(default)]
    pub site_zip_data_files: usize,
    #[serde(default)]
    pub depends: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<[String; 2]>,
    #[serde(default)]
    pub isa_extensions: Vec<String>,
    #[serde(default)]
    pub import_count: usize,
    #[serde(default)]
    pub export_count: usize,
}

/// Top-level release manifest (`parru.release-index.v1`).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ReleaseIndex {
    pub schema: String,
    pub release_tag: String,
    #[serde(default)]
    pub built_at_utc: String,
    #[serde(default)]
    pub compiler: String,
    #[serde(default)]
    pub cpython_version: String,
    #[serde(default)]
    pub numpy_version: String,
    #[serde(default)]
    pub scipy_version: String,
    #[serde(default = "default_variant")]
    pub default_variant: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, CdnArtifactEntry>,
    #[serde(default)]
    pub dylink_bundles: BTreeMap<String, BTreeMap<String, CdnDylinkBundleMeta>>,
}

impl ReleaseIndex {
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        let index: Self =
            serde_json::from_str(raw).map_err(|e| format!("parse release-index.json: {e}"))?;
        if index.schema != RELEASE_INDEX_SCHEMA {
            return Err(format!(
                "unsupported release index schema {:?}; expected {RELEASE_INDEX_SCHEMA:?}",
                index.schema
            ));
        }
        for (key, entry) in &index.artifacts {
            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(format!(
                    "invalid sha256 digest {:?} for artifact {key:?}",
                    entry.sha256
                ));
            }
        }
        Ok(index)
    }
}

/// Pluggable CDN / release mirror configuration.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case"
)]
pub enum CdnMirror {
    /// Cloudflare R2 (or R2 custom domain) hosting `{base_url}[/{release}]/{rel_path}`.
    CloudflareR2 {
        base_url: String,
        #[serde(default)]
        release: Option<String>,
    },
    /// Generic HTTP/HTTPS CDN (S3, Fastly, CloudFront, nginx) hosting `{base_url}[/{release}]/{rel_path}`.
    Http {
        base_url: String,
        #[serde(default)]
        release: Option<String>,
    },
    /// GitHub Releases hosting `{base_url_or_github}/{owner}/{repo}/releases/download/{tag}/{asset_name}`.
    GithubReleases {
        owner: String,
        repo: String,
        tag: String,
        #[serde(default)]
        base_url: Option<String>,
    },
    /// Local directory mirror supporting both nested `rel_path` and flat `asset_name`.
    Local { root: PathBuf },
}

impl CdnMirror {
    /// Parse a shorthand `--cdn-index` URL or local path into a [`CdnMirror`].
    ///
    /// Supported forms:
    /// - `github:<owner>/<repo>@<tag>`
    /// - `r2:<https-url>`
    /// - `https://.../release-index.json` or `http://.../`
    /// - `file:///path/to/release-dir` or `/path/to/release-index.json`
    pub fn from_index_spec(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CDN mirror spec must not be empty".to_owned());
        }
        if let Some(rest) = trimmed.strip_prefix("github:") {
            let (slug, tag) = rest.split_once('@').ok_or_else(|| {
                format!("invalid github mirror {trimmed:?}; expected github:<owner>/<repo>@<tag>")
            })?;
            let (owner, repo) = slug
                .split_once('/')
                .ok_or_else(|| format!("invalid github repo {slug:?}; expected <owner>/<repo>"))?;
            return Ok(Self::GithubReleases {
                owner: owner.trim().to_owned(),
                repo: repo.trim().to_owned(),
                tag: tag.trim().to_owned(),
                base_url: None,
            });
        }
        if let Some(rest) = trimmed.strip_prefix("r2:") {
            let base = rest
                .trim_end_matches('/')
                .strip_suffix("/release-index.json")
                .unwrap_or(rest.trim_end_matches('/'));
            return Ok(Self::CloudflareR2 {
                base_url: base.to_owned(),
                release: None,
            });
        }
        if let Some(path_str) = trimmed.strip_prefix("file://") {
            let p = PathBuf::from(path_str);
            let root = if p.is_file() || p.file_name().is_some_and(|n| n == "release-index.json") {
                p.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
            } else {
                p
            };
            return Ok(Self::Local { root });
        }
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            let clean = trimmed
                .trim_end_matches('/')
                .strip_suffix("/release-index.json")
                .unwrap_or(trimmed.trim_end_matches('/'));
            return Ok(Self::Http {
                base_url: clean.to_owned(),
                release: None,
            });
        }
        let p = PathBuf::from(trimmed);
        let root = if p.is_file() || p.file_name().is_some_and(|n| n == "release-index.json") {
            p.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
        } else {
            p
        };
        Ok(Self::Local { root })
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::CloudflareR2 { .. } => "cloudflare-r2",
            Self::Http { .. } => "http",
            Self::GithubReleases { .. } => "github-releases",
            Self::Local { .. } => "local",
        }
    }

    pub fn index_url(&self) -> String {
        match self {
            Self::CloudflareR2 { base_url, release } | Self::Http { base_url, release } => {
                join_url_base(base_url, release.as_deref(), "release-index.json")
            }
            Self::GithubReleases {
                owner,
                repo,
                tag,
                base_url,
            } => {
                let host = base_url
                    .as_deref()
                    .unwrap_or("https://github.com")
                    .trim_end_matches('/');
                format!("{host}/{owner}/{repo}/releases/download/{tag}/release-index.json")
            }
            Self::Local { root } => format!("file://{}", root.join("release-index.json").display()),
        }
    }

    pub fn artifact_url(&self, entry: &CdnArtifactEntry) -> String {
        match self {
            Self::CloudflareR2 { base_url, release } | Self::Http { base_url, release } => {
                join_url_base(base_url, release.as_deref(), &entry.rel_path)
            }
            Self::GithubReleases {
                owner,
                repo,
                tag,
                base_url,
            } => {
                let host = base_url
                    .as_deref()
                    .unwrap_or("https://github.com")
                    .trim_end_matches('/');
                format!(
                    "{host}/{owner}/{repo}/releases/download/{tag}/{}",
                    entry.asset_name
                )
            }
            Self::Local { root } => {
                let nested = root.join(&entry.rel_path);
                if nested.is_file() {
                    format!("file://{}", nested.display())
                } else {
                    format!("file://{}", root.join(&entry.asset_name).display())
                }
            }
        }
    }
}

fn join_url_base(base: &str, release: Option<&str>, tail: &str) -> String {
    let b = base.trim_end_matches('/');
    let t = tail.trim_start_matches('/');
    if let Some(rel) = release.map(str::trim).filter(|s| !s.is_empty()) {
        let r = rel.trim_matches('/');
        format!("{b}/{r}/{t}")
    } else {
        format!("{b}/{t}")
    }
}

/// Result of fetching a single verified artifact.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CdnFetchedArtifact {
    pub key: String,
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub cache_hit: bool,
    pub source_url: String,
}

/// Lean core runtime artifacts fetched without BLAS/LAPACK/NumPy/SciPy.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct FetchedCoreArtifacts {
    pub release_tag: String,
    pub cpython_dyn_wasm: CdnFetchedArtifact,
    pub stdlib_zip: CdnFetchedArtifact,
}

/// Summary report emitted when materializing a subsetted `dylink.0` catalog.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CdnFetchReport {
    pub release_tag: String,
    pub variant: String,
    pub requested_bundles: Vec<String>,
    pub materialized_bundles: Vec<String>,
    pub cache_hits: usize,
    pub downloads: usize,
    pub downloaded_bytes: u64,
    pub manifest_path: PathBuf,
    pub fetched_artifacts: Vec<CdnFetchedArtifact>,
}

/// Configuration for [`ArtifactRegistry`].
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ArtifactRegistryConfig {
    pub mirrors: Vec<CdnMirror>,
    pub cache_dir: PathBuf,
    #[serde(default)]
    pub release_tag: Option<String>,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub allow_http_plaintext: bool,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout")]
    pub read_timeout_ms: u64,
}

fn default_connect_timeout() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

fn default_read_timeout() -> u64 {
    DEFAULT_READ_TIMEOUT_MS
}

impl ArtifactRegistryConfig {
    pub fn default_cache_dir() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("parru").join("artifacts");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".cache")
                .join("parru")
                .join("artifacts");
        }
        std::env::temp_dir().join("parru-artifacts")
    }
}

/// Content-addressed artifact fetcher and cache backed by pluggable CDN/release mirrors.
#[derive(Clone, Debug)]
pub struct ArtifactRegistry {
    config: ArtifactRegistryConfig,
}

impl ArtifactRegistry {
    pub fn new(config: ArtifactRegistryConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ArtifactRegistryConfig {
        &self.config
    }

    pub fn cache_dir(&self) -> &Path {
        &self.config.cache_dir
    }

    fn blobs_dir(&self) -> PathBuf {
        self.config.cache_dir.join("blobs").join("sha256")
    }

    fn indexes_dir(&self) -> PathBuf {
        self.config.cache_dir.join("indexes")
    }

    fn manifests_dir(&self) -> PathBuf {
        self.config.cache_dir.join("manifests")
    }

    fn blob_path(&self, sha256: &str) -> PathBuf {
        self.blobs_dir().join(sha256.to_ascii_lowercase())
    }

    fn index_cache_path(&self, key: &str) -> PathBuf {
        self.indexes_dir()
            .join(format!("{}.json", sanitize_cache_key(key)))
    }

    fn write_atomic(&self, dest: &Path, bytes: &[u8]) -> Result<(), String> {
        let parent = dest
            .parent()
            .ok_or_else(|| format!("destination has no parent: {}", dest.display()))?;
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        let tmp_name = format!(
            ".{}.tmp-{}-{}",
            dest.file_name().and_then(|n| n.to_str()).unwrap_or("blob"),
            std::process::id(),
            sha256_hex(bytes).get(..8).unwrap_or("0")
        );
        let tmp_path = parent.join(tmp_name);
        {
            let mut f = File::create(&tmp_path)
                .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
            f.write_all(bytes)
                .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
            let _ = f.flush();
        }
        fs::rename(&tmp_path, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename {} -> {}: {e}", tmp_path.display(), dest.display())
        })
    }

    fn verify_requested_release_tag(&self, index: &ReleaseIndex) -> Result<(), String> {
        if let Some(expected) = &self.config.release_tag
            && index.release_tag != *expected
        {
            return Err(format!(
                "release index tag mismatch: expected {expected:?}, got {:?}",
                index.release_tag
            ));
        }
        Ok(())
    }

    /// Load and validate `release-index.json`, trying cache in offline mode or mirrors in order.
    pub fn load_index(&self) -> Result<ReleaseIndex, String> {
        if self.config.offline {
            if let Some(tag) = &self.config.release_tag {
                let p = self.index_cache_path(tag);
                let raw = fs::read_to_string(&p).map_err(|e| {
                    format!("offline: cached release index {} missing: {e}", p.display())
                })?;
                let index = ReleaseIndex::parse_json(&raw)?;
                self.verify_requested_release_tag(&index)?;
                return Ok(index);
            }
            for mirror in &self.config.mirrors {
                if let CdnMirror::Local { root } = mirror {
                    let p = root.join("release-index.json");
                    if p.is_file() {
                        let raw = fs::read_to_string(&p)
                            .map_err(|e| format!("read {}: {e}", p.display()))?;
                        let index = ReleaseIndex::parse_json(&raw)?;
                        self.verify_requested_release_tag(&index)?;
                        return Ok(index);
                    }
                }
                let p = self.index_cache_path(&mirror.index_url());
                if p.is_file() {
                    let raw = fs::read_to_string(&p)
                        .map_err(|e| format!("read cached index {}: {e}", p.display()))?;
                    let index = ReleaseIndex::parse_json(&raw)?;
                    self.verify_requested_release_tag(&index)?;
                    return Ok(index);
                }
            }
            return Err("offline: no cached release-index.json found".to_owned());
        }

        let mut errors = Vec::new();
        for mirror in &self.config.mirrors {
            let url = mirror.index_url();
            match self.download_url(&url, MAX_INDEX_BYTES) {
                Ok(bytes) => {
                    let raw = match String::from_utf8(bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            errors.push(format!("{url}: release-index.json is not UTF-8: {e}"));
                            continue;
                        }
                    };
                    let index = match ReleaseIndex::parse_json(&raw) {
                        Ok(idx) => idx,
                        Err(e) => {
                            errors.push(format!("{url}: {e}"));
                            continue;
                        }
                    };
                    if let Err(e) = self.verify_requested_release_tag(&index) {
                        errors.push(format!("{url}: {e}"));
                        continue;
                    }
                    let _ = self
                        .write_atomic(&self.index_cache_path(&index.release_tag), raw.as_bytes());
                    let _ = self.write_atomic(&self.index_cache_path(&url), raw.as_bytes());
                    return Ok(index);
                }
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        // Fallback to cached index if mirrors were unreachable.
        if let Some(tag) = &self.config.release_tag {
            let p = self.index_cache_path(tag);
            if p.is_file() {
                let raw = fs::read_to_string(&p)
                    .map_err(|e| format!("read cached index {}: {e}", p.display()))?;
                let index = ReleaseIndex::parse_json(&raw)?;
                self.verify_requested_release_tag(&index)?;
                return Ok(index);
            }
        }
        Err(format!(
            "failed to load release-index.json from any mirror: {}",
            errors.join(" | ")
        ))
    }

    /// Fetch a single artifact by key into the SHA-256 content-addressed cache.
    pub fn fetch_artifact(
        &self,
        index: &ReleaseIndex,
        key: &str,
    ) -> Result<CdnFetchedArtifact, String> {
        let entry = index.artifacts.get(key).ok_or_else(|| {
            format!(
                "artifact {key:?} not present in release index {:?}",
                index.release_tag
            )
        })?;
        let expected_sha = entry.sha256.to_ascii_lowercase();
        let dest = self.blob_path(&expected_sha);

        if dest.is_file() {
            let actual = sha256_file(&dest)?;
            if actual == expected_sha {
                let size_bytes = fs::metadata(&dest)
                    .map(|m| m.len())
                    .unwrap_or(entry.size_bytes);
                return Ok(CdnFetchedArtifact {
                    key: key.to_owned(),
                    path: dest,
                    sha256: expected_sha,
                    size_bytes,
                    cache_hit: true,
                    source_url: format!("cache://sha256/{actual}"),
                });
            }
            // Corrupt cache entry: delete immediately and fail closed in offline mode.
            let _ = fs::remove_file(&dest);
            if self.config.offline {
                return Err(format!(
                    "offline: SHA-256 mismatch for cached artifact {key:?}: expected {expected_sha}, got {actual}"
                ));
            }
        }

        if self.config.offline {
            // Still permit explicitly configured local mirrors when offline.
            let mut local_err = None;
            for mirror in &self.config.mirrors {
                if matches!(mirror, CdnMirror::Local { .. }) {
                    let url = mirror.artifact_url(entry);
                    match self.download_url(&url, MAX_ARTIFACT_BYTES) {
                        Ok(bytes) => {
                            let actual = sha256_hex(&bytes);
                            if actual != expected_sha {
                                return Err(format!(
                                    "SHA-256 mismatch for artifact {key:?} from {url}: expected {expected_sha}, got {actual}"
                                ));
                            }
                            self.write_atomic(&dest, &bytes)?;
                            return Ok(CdnFetchedArtifact {
                                key: key.to_owned(),
                                path: dest,
                                sha256: expected_sha,
                                size_bytes: bytes.len() as u64,
                                cache_hit: false,
                                source_url: url,
                            });
                        }
                        Err(e) => local_err = Some(e),
                    }
                }
            }
            return Err(format!(
                "offline: artifact {key:?} ({expected_sha}) not in cache{}",
                local_err
                    .map(|e| format!(" (local mirror error: {e})"))
                    .unwrap_or_default()
            ));
        }

        let mut errors = Vec::new();
        for mirror in &self.config.mirrors {
            let url = mirror.artifact_url(entry);
            match self.download_url(&url, MAX_ARTIFACT_BYTES) {
                Ok(bytes) => {
                    let actual = sha256_hex(&bytes);
                    if actual != expected_sha {
                        return Err(format!(
                            "SHA-256 mismatch for artifact {key:?} from {url}: expected {expected_sha}, got {actual}"
                        ));
                    }
                    self.write_atomic(&dest, &bytes)?;
                    return Ok(CdnFetchedArtifact {
                        key: key.to_owned(),
                        path: dest,
                        sha256: expected_sha,
                        size_bytes: bytes.len() as u64,
                        cache_hit: false,
                        source_url: url,
                    });
                }
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(format!(
            "failed to download artifact {key:?} from any mirror: {}",
            errors.join(" | ")
        ))
    }

    /// Fetch ONLY the lean core runtime (`cpython-dyn` + `stdlib`), never BLAS/NumPy/SciPy.
    pub fn fetch_core(&self) -> Result<FetchedCoreArtifacts, String> {
        let index = self.load_index()?;
        let cpython_dyn_wasm = self.fetch_artifact(&index, "cpython-dyn")?;
        let stdlib_zip = self.fetch_artifact(&index, "stdlib")?;
        Ok(FetchedCoreArtifacts {
            release_tag: index.release_tag,
            cpython_dyn_wasm,
            stdlib_zip,
        })
    }

    /// Fetch ONLY the transitive closure of `requested_bundles` for `variant`, verify
    /// `EngineIsaPolicy` fail-closed before downloading any `simd128` asset, and emit a
    /// materialized `dylink-scientific-bundles.json` pointing to cached blobs.
    pub fn materialize_dylink_catalog(
        &self,
        requested_bundles: Option<&BTreeSet<String>>,
        variant: &str,
        policy: EngineIsaPolicy,
    ) -> Result<(DylinkBundleCatalog, PathBuf, CdnFetchReport), String> {
        let index = self.load_index()?;
        let norm_var = {
            let t = variant.trim().to_ascii_lowercase();
            if t.is_empty() {
                index.default_variant.clone()
            } else {
                t
            }
        };
        let vmap = index.dylink_bundles.get(&norm_var).ok_or_else(|| {
            format!(
                "variant {norm_var:?} not present in release index {:?}",
                index.release_tag
            )
        })?;

        let requested: Vec<String> = match requested_bundles {
            Some(set) => set
                .iter()
                .map(|s| s.trim().replace('-', "_").to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            None => vmap.keys().cloned().collect(),
        };

        // Resolve transitive dependency order.
        let mut ordered_names: Vec<String> = Vec::new();
        let mut visited = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        fn dfs(
            vmap: &BTreeMap<String, CdnDylinkBundleMeta>,
            cur: &str,
            visited: &mut BTreeSet<String>,
            visiting: &mut BTreeSet<String>,
            out: &mut Vec<String>,
        ) -> Result<(), String> {
            if visited.contains(cur) {
                return Ok(());
            }
            if !visiting.insert(cur.to_owned()) {
                return Err(format!("cyclic bundle dependency involving {cur:?}"));
            }
            let meta = vmap
                .get(cur)
                .ok_or_else(|| format!("bundle {cur:?} is not present in release index"))?;
            for dep in &meta.depends {
                dfs(vmap, dep, visited, visiting, out)?;
            }
            visiting.remove(cur);
            visited.insert(cur.to_owned());
            out.push(cur.to_owned());
            Ok(())
        }
        for name in &requested {
            dfs(vmap, name, &mut visited, &mut visiting, &mut ordered_names)?;
        }

        // Enforce EngineIsaPolicy BEFORE downloading any bundle binary.
        for name in &ordered_names {
            let meta = &vmap[name];
            if meta.isa_extensions.iter().any(|x| x == "simd128") && !policy.allow_scientific_v128 {
                return Err(format!(
                    "policy denied: bundle '{name}/{norm_var}' requires simd128 opt-in (EngineIsaPolicy.allow_scientific_v128 = false)"
                ));
            }
        }

        let mut fetched_artifacts = Vec::new();
        let mut cache_hits = 0usize;
        let mut downloads = 0usize;
        let mut downloaded_bytes = 0u64;
        let mut manifest_entries = BTreeMap::new();

        for name in &ordered_names {
            let meta = &vmap[name];
            let wasm_art = self.fetch_artifact(&index, &meta.wasm_artifact)?;
            if wasm_art.cache_hit {
                cache_hits += 1;
            } else {
                downloads += 1;
                downloaded_bytes += wasm_art.size_bytes;
            }
            let wasm_path_str = wasm_art.path.to_string_lossy().into_owned();
            let wasm_sha = wasm_art.sha256.clone();
            let wasm_size = wasm_art.size_bytes;
            fetched_artifacts.push(wasm_art);

            let site_zip = if let Some(sz_key) = &meta.site_zip_artifact {
                let sz_art = self.fetch_artifact(&index, sz_key)?;
                if sz_art.cache_hit {
                    cache_hits += 1;
                } else {
                    downloads += 1;
                    downloaded_bytes += sz_art.size_bytes;
                }
                let mount_path = meta
                    .site_zip_mount_path
                    .clone()
                    .unwrap_or_else(|| format!("/lib/site-packages/parru-{name}-site.zip"));
                let entry = DylinkSiteZip {
                    path: sz_art.path.to_string_lossy().into_owned(),
                    mount_path,
                    size_bytes: sz_art.size_bytes,
                    sha256: sz_art.sha256.clone(),
                    py_files: meta.site_zip_py_files,
                    data_files: meta.site_zip_data_files,
                };
                fetched_artifacts.push(sz_art);
                Some(entry)
            } else {
                None
            };

            manifest_entries.insert(
                name.clone(),
                DylinkBundleEntry {
                    name: meta.name.clone(),
                    version: meta.version.clone(),
                    variant: norm_var.clone(),
                    wasm_path: wasm_path_str,
                    wasm_size_bytes: wasm_size,
                    wasm_sha256: wasm_sha,
                    isa_extensions: meta.isa_extensions.clone(),
                    depends: meta.depends.clone(),
                    extensions: meta.extensions.clone(),
                    site_zip,
                    import_count: meta.import_count,
                    export_count: meta.export_count,
                },
            );
        }

        let main_entry = index.artifacts.get("cpython-dyn");
        let main_guest = DylinkMainGuestMeta {
            path: main_entry.map_or_else(
                || "parru-cpython-dyn.wasm".to_owned(),
                |e| self.blob_path(&e.sha256).to_string_lossy().into_owned(),
            ),
            size_bytes: main_entry.map_or(0, |e| e.size_bytes),
            sha256: main_entry.map_or_else(String::new, |e| e.sha256.clone()),
            export_count: 0,
            isa_extensions: main_entry.map_or_else(Vec::new, |e| e.isa_extensions.clone()),
        };
        let mut variants = BTreeMap::new();
        variants.insert(norm_var.clone(), manifest_entries);

        let manifest = DylinkBundleManifest {
            schema: "parru.dylink-scientific-bundles.v1".to_owned(),
            built_at_utc: index.built_at_utc.clone(),
            compiler: index.compiler.clone(),
            cpython_version: index.cpython_version.clone(),
            numpy_version: index.numpy_version.clone(),
            scipy_version: index.scipy_version.clone(),
            main_guest,
            default_variant: norm_var.clone(),
            variants,
        };

        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("serialize materialized dylink manifest: {e}"))?;
        let manifest_hash = sha256_hex(manifest_json.as_bytes());
        let manifest_path = self
            .manifests_dir()
            .join(format!("dylink-{}.json", &manifest_hash[..16]));
        self.write_atomic(&manifest_path, manifest_json.as_bytes())?;

        let catalog = DylinkBundleCatalog::from_manifest(self.cache_dir().to_path_buf(), manifest);
        let report = CdnFetchReport {
            release_tag: index.release_tag,
            variant: norm_var,
            requested_bundles: requested,
            materialized_bundles: ordered_names,
            cache_hits,
            downloads,
            downloaded_bytes,
            manifest_path: manifest_path.clone(),
            fetched_artifacts,
        };
        Ok((catalog, manifest_path, report))
    }

    fn download_url(&self, raw_url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut current = raw_url.to_owned();
        for hop in 0..=MAX_REDIRECTS {
            if let Some(path_str) = current.strip_prefix("file://") {
                let bytes = fs::read(path_str)
                    .map_err(|e| format!("read local artifact {path_str}: {e}"))?;
                if bytes.len() > max_bytes {
                    return Err(format!(
                        "local artifact {path_str} exceeds max size ({} > {max_bytes})",
                        bytes.len()
                    ));
                }
                return Ok(bytes);
            }
            let parsed = parse_http_url(&current)?;
            if !parsed.is_tls
                && !is_loopback_host(&parsed.host)
                && !self.config.allow_http_plaintext
            {
                return Err(format!(
                    "plaintext http:// forbidden for non-loopback CDN host {:?} (set allow_http_plaintext=true to override)",
                    parsed.host
                ));
            }
            let resp = http_get_once(
                &parsed,
                Duration::from_millis(self.config.connect_timeout_ms.max(100)),
                Duration::from_millis(self.config.read_timeout_ms.max(100)),
                max_bytes,
            )?;
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    return Err(format!("too many redirects fetching {raw_url}"));
                }
                let loc = resp
                    .location
                    .ok_or_else(|| format!("redirect {} missing Location header", resp.status))?;
                current = resolve_redirect_url(&parsed, &loc);
                continue;
            }
            if resp.status < 200 || resp.status >= 300 {
                return Err(format!("HTTP {} fetching {current}", resp.status));
            }
            return Ok(resp.body);
        }
        Err(format!("exceeded redirect limit fetching {raw_url}"))
    }
}

struct ParsedUrl {
    is_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let (is_tls, rest, default_port) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(format!("unsupported URL scheme in {raw:?}"));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid URL authority in {raw:?}"));
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 literal in {raw:?}"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in {raw:?}"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(format!("invalid IPv6 authority in {raw:?}"));
        };
        (ip.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {raw:?}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(format!("empty host in {raw:?}"));
    }
    Ok(ParsedUrl {
        is_tls,
        host,
        port,
        path_and_query,
    })
}

fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        return location.to_owned();
    }
    let scheme = if base.is_tls { "https" } else { "http" };
    let host_part = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    let default_port = if base.is_tls { 443 } else { 80 };
    let authority = if base.port == default_port {
        host_part
    } else {
        format!("{host_part}:{}", base.port)
    };
    if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else {
        format!("{scheme}://{authority}/{location}")
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

#[derive(Debug)]
struct HttpResp {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn build_tls_client_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config error: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn http_get_once(
    url: &ParsedUrl,
    connect_timeout: Duration,
    read_timeout: Duration,
    max_bytes: usize,
) -> Result<HttpResp, String> {
    let addr = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}:{} failed: {e}", url.host, url.port))?
        .next()
        .ok_or_else(|| format!("no socket address for {}:{}", url.host, url.port))?;
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|e| format!("connect {}:{} failed: {e}", url.host, url.port))?;
    let _ = tcp.set_read_timeout(Some(read_timeout));
    let _ = tcp.set_write_timeout(Some(read_timeout));

    let host_header = if url.host.contains(':') {
        if (url.is_tls && url.port == 443) || (!url.is_tls && url.port == 80) {
            format!("[{}]", url.host)
        } else {
            format!("[{}]:{}", url.host, url.port)
        }
    } else if (url.is_tls && url.port == 443) || (!url.is_tls && url.port == 80) {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let req = format!(
        concat!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\n",
            "User-Agent: parru-artifact-cdn/",
            env!("CARGO_PKG_VERSION"),
            "\r\nConnection: close\r\nAccept: */*\r\n\r\n"
        ),
        url.path_and_query,
        host_header = host_header,
    );

    if url.is_tls {
        let cfg = build_tls_client_config()?;
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|e| format!("invalid TLS server name {:?}: {e}", url.host))?;
        let conn = ClientConnection::new(cfg, server_name)
            .map_err(|e| format!("TLS init failed for {}: {e}", url.host))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("TLS write request: {e}"))?;
        tls.flush().map_err(|e| format!("TLS flush request: {e}"))?;
        read_http_response(BufReader::new(tls), max_bytes)
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("HTTP write request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("HTTP flush request: {e}"))?;
        read_http_response(BufReader::new(stream), max_bytes)
    }
}

fn read_http_response<R: Read>(
    mut reader: BufReader<R>,
    max_bytes: usize,
) -> Result<HttpResp, String> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read HTTP status line: {e}"))?;
    if n == 0 {
        return Err("empty HTTP response".to_owned());
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut location: Option<String> = None;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| format!("read HTTP header: {e}"))?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if kl == "location" {
                location = Some(val.to_owned());
            }
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308 | 204 | 304) {
        return Ok(HttpResp {
            status,
            location,
            body: Vec::new(),
        });
    }

    let body = if chunked {
        read_chunked_body(&mut reader, max_bytes)?
    } else if let Some(len) = content_length {
        if len > max_bytes {
            return Err(format!(
                "HTTP response body exceeds max size ({len} > {max_bytes})"
            ));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read HTTP body ({len} bytes): {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = reader.take((max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("read HTTP body: {e}"))?;
        if buf.len() > max_bytes {
            return Err(format!("HTTP response body exceeds max size ({max_bytes})"));
        }
        buf
    };

    Ok(HttpResp {
        status,
        location,
        body,
    })
}

fn read_chunked_body<R: Read>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size: {e}"))?;
        if n == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex, 16).map_err(|_| format!("invalid chunk size {hex:?}"))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked HTTP body exceeds max size ({max_bytes})"));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..start + chunk_len])
            .map_err(|e| format!("read chunk data: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("read chunk terminator: {e}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_url_resolution_covers_r2_github_http_local() {
        let entry = CdnArtifactEntry {
            rel_path: "wasm64/dylink/scalar/libparru_numpy_scalar.wasm".to_owned(),
            asset_name: "libparru_numpy_scalar.wasm".to_owned(),
            size_bytes: 10,
            sha256: "a".repeat(64),
            isa_extensions: Vec::new(),
        };
        let r2 = CdnMirror::CloudflareR2 {
            base_url: "https://cdn.example.org/".to_owned(),
            release: Some("v0.0.2-py3.15.3".to_owned()),
        };
        assert_eq!(
            r2.index_url(),
            "https://cdn.example.org/v0.0.2-py3.15.3/release-index.json"
        );
        assert_eq!(
            r2.artifact_url(&entry),
            "https://cdn.example.org/v0.0.2-py3.15.3/wasm64/dylink/scalar/libparru_numpy_scalar.wasm"
        );

        let gh = CdnMirror::GithubReleases {
            owner: "example".to_owned(),
            repo: "parru".to_owned(),
            tag: "v0.0.2-py3.15.3".to_owned(),
            base_url: None,
        };
        assert_eq!(
            gh.artifact_url(&entry),
            "https://github.com/example/parru/releases/download/v0.0.2-py3.15.3/libparru_numpy_scalar.wasm"
        );

        let parsed_gh =
            CdnMirror::from_index_spec("github:example/parru@v0.0.2-py3.15.3").unwrap();
        assert_eq!(parsed_gh, gh);
    }

    #[test]
    fn remote_plaintext_http_rejected_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Http {
                base_url: "http://example.invalid/rel".to_owned(),
                release: None,
            }],
            cache_dir: tmp.path().to_path_buf(),
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let err = reg.load_index().unwrap_err();
        assert!(err.contains("plaintext http:// forbidden"), "got: {err}");
    }

    fn write_test_mirror_release(
        mirror_root: &Path,
        blobs: &[(&str, &str, &[u8])],
        bundles: BTreeMap<String, BTreeMap<String, CdnDylinkBundleMeta>>,
    ) -> ReleaseIndex {
        let mut artifacts = BTreeMap::new();
        for &(key, rel_path, bytes) in blobs {
            let full = mirror_root.join(rel_path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, bytes).unwrap();
            let asset_name = Path::new(rel_path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            artifacts.insert(
                key.to_owned(),
                CdnArtifactEntry {
                    rel_path: rel_path.to_owned(),
                    asset_name,
                    size_bytes: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    isa_extensions: Vec::new(),
                },
            );
        }
        let idx = ReleaseIndex {
            schema: RELEASE_INDEX_SCHEMA.to_owned(),
            release_tag: "v0.0.2-test".to_owned(),
            built_at_utc: "2026-12-25T00:00:00Z".to_owned(),
            compiler: "clang-20".to_owned(),
            cpython_version: "3.15.3".to_owned(),
            numpy_version: "2.6.0".to_owned(),
            scipy_version: "1.17.0".to_owned(),
            default_variant: "scalar".to_owned(),
            artifacts,
            dylink_bundles: bundles,
        };
        let raw = serde_json::to_string_pretty(&idx).unwrap();
        fs::write(mirror_root.join("release-index.json"), raw).unwrap();
        idx
    }

    #[test]
    fn release_index_parse_json_valid_and_rejects_bad_schema_or_sha256() {
        let valid = serde_json::json!({
            "schema": RELEASE_INDEX_SCHEMA,
            "release_tag": "v0.0.2",
            "artifacts": {
                "cpython-dyn": {
                    "rel_path": "cpython.wasm",
                    "asset_name": "cpython.wasm",
                    "size_bytes": 4,
                    "sha256": "ABCDEF01".repeat(8)
                }
            }
        });
        let parsed = ReleaseIndex::parse_json(&valid.to_string()).unwrap();
        assert_eq!(parsed.default_variant, "scalar");
        assert_eq!(parsed.artifacts.len(), 1);

        let bad_schema = serde_json::json!({
            "schema": "parru.release-index.v99",
            "release_tag": "v0.0.2"
        });
        assert!(
            ReleaseIndex::parse_json(&bad_schema.to_string())
                .unwrap_err()
                .contains("unsupported release index schema")
        );

        let short_sha = serde_json::json!({
            "schema": RELEASE_INDEX_SCHEMA,
            "release_tag": "v0.0.2",
            "artifacts": {
                "bad": {
                    "rel_path": "a.wasm",
                    "asset_name": "a.wasm",
                    "size_bytes": 1,
                    "sha256": "deadbeef"
                }
            }
        });
        assert!(
            ReleaseIndex::parse_json(&short_sha.to_string())
                .unwrap_err()
                .contains("invalid sha256 digest")
        );

        let non_hex_sha = serde_json::json!({
            "schema": RELEASE_INDEX_SCHEMA,
            "release_tag": "v0.0.2",
            "artifacts": {
                "bad": {
                    "rel_path": "a.wasm",
                    "asset_name": "a.wasm",
                    "size_bytes": 1,
                    "sha256": "g".repeat(64)
                }
            }
        });
        assert!(
            ReleaseIndex::parse_json(&non_hex_sha.to_string())
                .unwrap_err()
                .contains("invalid sha256 digest")
        );
        assert!(ReleaseIndex::parse_json("{not json").is_err());
    }

    #[test]
    fn cdn_mirror_from_index_spec_covers_all_forms_and_rejects_invalid() {
        assert!(CdnMirror::from_index_spec("   ").is_err());
        assert!(CdnMirror::from_index_spec("github:owner/repo").is_err());
        assert!(CdnMirror::from_index_spec("github:noslash@v1").is_err());

        let r2 =
            CdnMirror::from_index_spec("r2:https://r2.example.dev/rel/release-index.json").unwrap();
        assert_eq!(r2.kind_name(), "cloudflare-r2");
        assert_eq!(
            r2.index_url(),
            "https://r2.example.dev/rel/release-index.json"
        );

        let http =
            CdnMirror::from_index_spec("https://cdn.example.dev/v1/release-index.json").unwrap();
        assert_eq!(http.kind_name(), "http");
        assert_eq!(
            http.index_url(),
            "https://cdn.example.dev/v1/release-index.json"
        );

        let tmp = tempfile::tempdir().unwrap();
        let idx_file = tmp.path().join("release-index.json");
        let file_spec =
            CdnMirror::from_index_spec(&format!("file://{}", idx_file.display())).unwrap();
        assert_eq!(file_spec.kind_name(), "local");
        assert_eq!(
            file_spec,
            CdnMirror::Local {
                root: tmp.path().to_path_buf()
            }
        );

        let bare = CdnMirror::from_index_spec(&idx_file.to_string_lossy()).unwrap();
        assert_eq!(bare, file_spec);

        // Local mirror artifact_url chooses nested rel_path if present, else flat asset_name.
        let entry = CdnArtifactEntry {
            rel_path: "nested/dir/foo.wasm".to_owned(),
            asset_name: "foo.wasm".to_owned(),
            size_bytes: 3,
            sha256: "b".repeat(64),
            isa_extensions: Vec::new(),
        };
        assert_eq!(
            file_spec.artifact_url(&entry),
            format!("file://{}", tmp.path().join("foo.wasm").display())
        );
        fs::create_dir_all(tmp.path().join("nested/dir")).unwrap();
        fs::write(tmp.path().join("nested/dir/foo.wasm"), b"abc").unwrap();
        assert_eq!(
            file_spec.artifact_url(&entry),
            format!(
                "file://{}",
                tmp.path().join("nested/dir/foo.wasm").display()
            )
        );

        let gh_custom = CdnMirror::GithubReleases {
            owner: "o".to_owned(),
            repo: "r".to_owned(),
            tag: "v1".to_owned(),
            base_url: Some("http://127.0.0.1:9000/".to_owned()),
        };
        assert_eq!(gh_custom.kind_name(), "github-releases");
        assert_eq!(
            gh_custom.index_url(),
            "http://127.0.0.1:9000/o/r/releases/download/v1/release-index.json"
        );
    }

    #[test]
    fn parse_http_url_and_resolve_redirect_url_edge_cases() {
        let u1 = parse_http_url("https://cdn.example.dev/a/b?x=1").unwrap();
        assert!(u1.is_tls);
        assert_eq!(u1.host, "cdn.example.dev");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.path_and_query, "/a/b?x=1");

        let u2 = parse_http_url("http://127.0.0.1:8080").unwrap();
        assert!(!u2.is_tls);
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 8080);
        assert_eq!(u2.path_and_query, "/");

        let u3 = parse_http_url("http://[::1]:9090/index.json").unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 9090);
        assert_eq!(u3.path_and_query, "/index.json");

        let u4 = parse_http_url("https://[::1]/x").unwrap();
        assert_eq!(u4.port, 443);

        for bad in [
            "ftp://example.com/a",
            "https://",
            "https://user:pw@example.com/a",
            "https://[::1/a",
            "https://[::1]junk/a",
            "https://[::1]:notport/a",
            "https://example.com:notport/a",
            "https://:443/a",
        ] {
            assert!(parse_http_url(bad).is_err(), "expected error for {bad:?}");
        }

        assert_eq!(
            resolve_redirect_url(&u2, "https://other.test/z"),
            "https://other.test/z"
        );
        assert_eq!(
            resolve_redirect_url(&u2, "/assets/file.wasm"),
            "http://127.0.0.1:8080/assets/file.wasm"
        );
        assert_eq!(
            resolve_redirect_url(&u1, "rel/file.wasm"),
            "https://cdn.example.dev/rel/file.wasm"
        );
        assert_eq!(resolve_redirect_url(&u3, "/next"), "http://[::1]:9090/next");
        assert_eq!(resolve_redirect_url(&u4, "/next"), "https://[::1]/next");

        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("example.com"));
    }

    #[test]
    fn fetch_artifact_local_mirror_caches_and_hits_on_second_fetch() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let payload = b"wasm-core-bytes-v1";
        write_test_mirror_release(
            &mirror,
            &[("cpython-dyn", "core/cpython-dyn.wasm", payload)],
            BTreeMap::new(),
        );

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local {
                root: mirror.clone(),
            }],
            cache_dir: cache,
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let idx = reg.load_index().unwrap();
        let first = reg.fetch_artifact(&idx, "cpython-dyn").unwrap();
        assert!(!first.cache_hit);
        assert_eq!(first.size_bytes, payload.len() as u64);
        assert_eq!(fs::read(&first.path).unwrap(), payload);

        // Remove original file from mirror to prove second fetch comes strictly from cache.
        fs::remove_file(mirror.join("core/cpython-dyn.wasm")).unwrap();
        let second = reg.fetch_artifact(&idx, "cpython-dyn").unwrap();
        assert!(second.cache_hit);
        assert!(second.source_url.starts_with("cache://sha256/"));
        assert_eq!(second.path, first.path);
    }

    #[test]
    fn fetch_artifact_rejects_tampered_download_and_missing_key() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let payload = b"authentic-payload";
        write_test_mirror_release(
            &mirror,
            &[("stdlib", "core/stdlib.zip", payload)],
            BTreeMap::new(),
        );
        // Tamper with blob on mirror after index was written.
        fs::write(mirror.join("core/stdlib.zip"), b"tampered-payload!").unwrap();

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache.clone(),
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let idx = reg.load_index().unwrap();
        let err = reg.fetch_artifact(&idx, "stdlib").unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "got: {err}");
        // Tampered blob must not be left in cache.
        assert!(
            !cache
                .join("blobs/sha256")
                .join(sha256_hex(payload))
                .exists()
        );

        let missing = reg.fetch_artifact(&idx, "nonexistent").unwrap_err();
        assert!(missing.contains("not present in release index"));
    }

    #[test]
    fn fetch_artifact_corrupt_cache_evicts_and_fails_closed_offline_or_recovers_online() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let payload = b"clean-stdlib-archive";
        let idx = write_test_mirror_release(
            &mirror,
            &[("stdlib", "core/stdlib.zip", payload)],
            BTreeMap::new(),
        );

        let online_reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local {
                root: mirror.clone(),
            }],
            cache_dir: cache.clone(),
            release_tag: Some(idx.release_tag.clone()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let fetched = online_reg.fetch_artifact(&idx, "stdlib").unwrap();
        // Corrupt the cached blob on disk.
        fs::write(&fetched.path, b"corrupted-cache-bytes").unwrap();

        // Offline mode MUST delete corrupt cache entry and fail closed.
        let offline_reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache,
            release_tag: Some(idx.release_tag.clone()),
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let err = offline_reg.fetch_artifact(&idx, "stdlib").unwrap_err();
        assert!(err.contains("offline: SHA-256 mismatch"), "got: {err}");
        assert!(
            !fetched.path.exists(),
            "corrupt cache file must be evicted immediately"
        );

        // Online mode recovers by re-downloading authentic bytes from mirror.
        let recovered = online_reg.fetch_artifact(&idx, "stdlib").unwrap();
        assert!(!recovered.cache_hit);
        assert_eq!(fs::read(&recovered.path).unwrap(), payload);
    }

    #[test]
    fn offline_mode_load_index_and_fetch_from_cache_and_local_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let payload = b"offline-local-artifact";
        let idx = write_test_mirror_release(
            &mirror,
            &[("cpython-dyn", "cpython-dyn.wasm", payload)],
            BTreeMap::new(),
        );

        // Empty cache + unreachable HTTP mirror in offline mode -> fails closed.
        let cold_offline = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Http {
                base_url: "https://unreachable.invalid/rel".to_owned(),
                release: None,
            }],
            cache_dir: cache.clone(),
            release_tag: None,
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 500,
            read_timeout_ms: 500,
        });
        assert!(
            cold_offline
                .load_index()
                .unwrap_err()
                .contains("no cached release-index.json found")
        );
        assert!(
            cold_offline
                .fetch_artifact(&idx, "cpython-dyn")
                .unwrap_err()
                .contains("not in cache")
        );

        // Offline mode with Local mirror can read release-index.json & verify local blob.
        let local_offline = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local {
                root: mirror.clone(),
            }],
            cache_dir: cache.clone(),
            release_tag: None,
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 500,
            read_timeout_ms: 500,
        });
        let loaded = local_offline.load_index().unwrap();
        assert_eq!(loaded.release_tag, "v0.0.2-test");
        let fetched = local_offline
            .fetch_artifact(&loaded, "cpython-dyn")
            .unwrap();
        assert!(!fetched.cache_hit);
        assert_eq!(fs::read(&fetched.path).unwrap(), payload);

        // Warm cache via online load, then load_index offline by release_tag with zero mirrors.
        let warm = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache.clone(),
            release_tag: Some("v0.0.2-test".to_owned()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 500,
            read_timeout_ms: 500,
        });
        let _ = warm.load_index().unwrap();
        let tag_offline = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: Vec::new(),
            cache_dir: cache,
            release_tag: Some("v0.0.2-test".to_owned()),
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 500,
            read_timeout_ms: 500,
        });
        assert_eq!(tag_offline.load_index().unwrap().release_tag, "v0.0.2-test");
    }

    #[test]
    fn fetch_core_downloads_only_cpython_dyn_and_stdlib() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        write_test_mirror_release(
            &mirror,
            &[
                ("cpython-dyn", "core/cpython-dyn.wasm", b"cpython-bytes"),
                ("stdlib", "core/stdlib.zip", b"stdlib-bytes"),
                ("numpy-wasm", "sci/numpy.wasm", b"numpy-bytes"),
            ],
            BTreeMap::new(),
        );
        // Delete numpy from mirror; fetch_core MUST NOT touch it.
        fs::remove_file(mirror.join("sci/numpy.wasm")).unwrap();

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache,
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let core = reg.fetch_core().unwrap();
        assert_eq!(core.release_tag, "v0.0.2-test");
        assert_eq!(
            fs::read(&core.cpython_dyn_wasm.path).unwrap(),
            b"cpython-bytes"
        );
        assert_eq!(fs::read(&core.stdlib_zip.path).unwrap(), b"stdlib-bytes");
    }

    #[test]
    fn materialize_dylink_catalog_resolves_transitive_deps_and_site_zips() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let mut scalar = BTreeMap::new();
        scalar.insert(
            "blas_lapack".to_owned(),
            CdnDylinkBundleMeta {
                name: "blas_lapack".to_owned(),
                version: "0.3.29".to_owned(),
                variant: "scalar".to_owned(),
                wasm_artifact: "blas-wasm".to_owned(),
                site_zip_artifact: None,
                site_zip_mount_path: None,
                site_zip_py_files: 0,
                site_zip_data_files: 0,
                depends: Vec::new(),
                extensions: Vec::new(),
                isa_extensions: Vec::new(),
                import_count: 1,
                export_count: 2,
            },
        );
        scalar.insert(
            "numpy".to_owned(),
            CdnDylinkBundleMeta {
                name: "numpy".to_owned(),
                version: "2.6.0".to_owned(),
                variant: "scalar".to_owned(),
                wasm_artifact: "numpy-wasm".to_owned(),
                site_zip_artifact: Some("numpy-zip".to_owned()),
                site_zip_mount_path: None,
                site_zip_py_files: 10,
                site_zip_data_files: 2,
                depends: vec!["blas_lapack".to_owned()],
                extensions: vec![[
                    "numpy._core._multiarray_umath".to_owned(),
                    "PyInit_np".to_owned(),
                ]],
                isa_extensions: Vec::new(),
                import_count: 3,
                export_count: 4,
            },
        );
        scalar.insert(
            "scipy".to_owned(),
            CdnDylinkBundleMeta {
                name: "scipy".to_owned(),
                version: "1.17.0".to_owned(),
                variant: "scalar".to_owned(),
                wasm_artifact: "scipy-wasm".to_owned(),
                site_zip_artifact: None,
                site_zip_mount_path: None,
                site_zip_py_files: 0,
                site_zip_data_files: 0,
                depends: vec!["numpy".to_owned()],
                extensions: Vec::new(),
                isa_extensions: Vec::new(),
                import_count: 5,
                export_count: 6,
            },
        );
        let mut bundles = BTreeMap::new();
        bundles.insert("scalar".to_owned(), scalar);
        write_test_mirror_release(
            &mirror,
            &[
                ("cpython-dyn", "core/cpython.wasm", b"main"),
                ("blas-wasm", "dylink/blas.wasm", b"blas-bin"),
                ("numpy-wasm", "dylink/numpy.wasm", b"numpy-bin"),
                ("numpy-zip", "dylink/numpy-site.zip", b"numpy-zip-data"),
                ("scipy-wasm", "dylink/scipy.wasm", b"scipy-bin"),
            ],
            bundles,
        );
        // Remove scipy from mirror to prove requesting ONLY numpy never fetches scipy.
        fs::remove_file(mirror.join("dylink/scipy.wasm")).unwrap();

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache,
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let req: BTreeSet<String> = ["numpy".to_owned()].into_iter().collect();
        let (catalog, manifest_path, report) = reg
            .materialize_dylink_catalog(Some(&req), "", EngineIsaPolicy::core_strict())
            .unwrap();
        assert_eq!(report.variant, "scalar");
        assert_eq!(report.materialized_bundles, vec!["blas_lapack", "numpy"]);
        assert_eq!(report.downloads, 3);
        assert_eq!(report.cache_hits, 0);
        assert!(manifest_path.is_file());
        assert_eq!(catalog.available_names(), vec!["blas_lapack", "numpy"]);

        // Second materialization is 100% cache hits.
        let (_, _, report2) = reg
            .materialize_dylink_catalog(Some(&req), "scalar", EngineIsaPolicy::core_strict())
            .unwrap();
        assert_eq!(report2.downloads, 0);
        assert_eq!(report2.cache_hits, 3);
    }

    #[test]
    fn materialize_dylink_catalog_enforces_simd128_policy_before_download() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let mut simd = BTreeMap::new();
        simd.insert(
            "blas_lapack".to_owned(),
            CdnDylinkBundleMeta {
                name: "blas_lapack".to_owned(),
                version: "0.3.29".to_owned(),
                variant: "simd128".to_owned(),
                wasm_artifact: "blas-simd".to_owned(),
                site_zip_artifact: None,
                site_zip_mount_path: None,
                site_zip_py_files: 0,
                site_zip_data_files: 0,
                depends: Vec::new(),
                extensions: Vec::new(),
                isa_extensions: vec!["simd128".to_owned()],
                import_count: 1,
                export_count: 1,
            },
        );
        let mut bundles = BTreeMap::new();
        bundles.insert("simd128".to_owned(), simd);
        write_test_mirror_release(
            &mirror,
            &[("blas-simd", "dylink/blas_simd.wasm", b"simd-wasm-bytes")],
            bundles,
        );
        // Delete the blob temporarily: policy denial MUST fire BEFORE attempting download!
        fs::remove_file(mirror.join("dylink/blas_simd.wasm")).unwrap();

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local {
                root: mirror.clone(),
            }],
            cache_dir: cache,
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let err = reg
            .materialize_dylink_catalog(None, "simd128", EngineIsaPolicy::core_strict())
            .unwrap_err();
        assert!(err.contains("policy denied"), "got: {err}");

        // Restore blob and opt-in -> succeeds.
        fs::write(mirror.join("dylink/blas_simd.wasm"), b"simd-wasm-bytes").unwrap();
        let (_, _, report) = reg
            .materialize_dylink_catalog(
                None,
                "simd128",
                EngineIsaPolicy::scientific_bundle_opt_in(),
            )
            .unwrap();
        assert_eq!(report.materialized_bundles, vec!["blas_lapack"]);
    }

    #[test]
    fn materialize_dylink_catalog_rejects_unknown_variant_bundle_and_cycles() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        let make_meta = |name: &str, deps: Vec<&str>| CdnDylinkBundleMeta {
            name: name.to_owned(),
            version: "1.0".to_owned(),
            variant: "scalar".to_owned(),
            wasm_artifact: "a-wasm".to_owned(),
            site_zip_artifact: None,
            site_zip_mount_path: None,
            site_zip_py_files: 0,
            site_zip_data_files: 0,
            depends: deps.into_iter().map(str::to_owned).collect(),
            extensions: Vec::new(),
            isa_extensions: Vec::new(),
            import_count: 0,
            export_count: 0,
        };
        let mut scalar = BTreeMap::new();
        scalar.insert(
            "self_cyc".to_owned(),
            make_meta("self_cyc", vec!["self_cyc"]),
        );
        scalar.insert("cyc_a".to_owned(), make_meta("cyc_a", vec!["cyc_b"]));
        scalar.insert("cyc_b".to_owned(), make_meta("cyc_b", vec!["cyc_a"]));
        let mut bundles = BTreeMap::new();
        bundles.insert("scalar".to_owned(), scalar);
        write_test_mirror_release(&mirror, &[("a-wasm", "a.wasm", b"x")], bundles);

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: mirror }],
            cache_dir: cache,
            release_tag: None,
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        assert!(
            reg.materialize_dylink_catalog(None, "unknown_var", EngineIsaPolicy::core_strict())
                .unwrap_err()
                .contains("not present in release index")
        );
        let missing: BTreeSet<String> = ["ghost".to_owned()].into_iter().collect();
        assert!(
            reg.materialize_dylink_catalog(
                Some(&missing),
                "scalar",
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("is not present in release index")
        );
        let self_req: BTreeSet<String> = ["self_cyc".to_owned()].into_iter().collect();
        assert!(
            reg.materialize_dylink_catalog(
                Some(&self_req),
                "scalar",
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("cyclic bundle dependency")
        );
        let two_req: BTreeSet<String> = ["cyc_a".to_owned()].into_iter().collect();
        assert!(
            reg.materialize_dylink_catalog(
                Some(&two_req),
                "scalar",
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("cyclic bundle dependency")
        );
    }

    #[test]
    fn mirror_failover_falls_back_to_secondary_mirror_and_cached_index() {
        let tmp = tempfile::tempdir().unwrap();
        let broken = tmp.path().join("missing-primary");
        let healthy = tmp.path().join("healthy-secondary");
        let cache = tmp.path().join("cache");
        write_test_mirror_release(
            &healthy,
            &[("cpython-dyn", "cpython-dyn.wasm", b"from-secondary")],
            BTreeMap::new(),
        );

        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![
                CdnMirror::Local {
                    root: broken.clone(),
                },
                CdnMirror::Local { root: healthy },
            ],
            cache_dir: cache.clone(),
            release_tag: Some("v0.0.2-test".to_owned()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        let idx = reg.load_index().unwrap();
        let art = reg.fetch_artifact(&idx, "cpython-dyn").unwrap();
        assert_eq!(fs::read(&art.path).unwrap(), b"from-secondary");

        // Now with ONLY the broken mirror, load_index falls back to cached release_tag index!
        let fallback_reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local { root: broken }],
            cache_dir: cache,
            release_tag: Some("v0.0.2-test".to_owned()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
        });
        assert_eq!(
            fallback_reg.load_index().unwrap().release_tag,
            "v0.0.2-test"
        );
    }

    #[test]
    fn http_response_parser_handles_content_length_chunked_redirects_and_limits() {
        use std::io::Cursor;

        // 1. 200 with Content-Length
        let r1 = read_http_response(
            BufReader::new(Cursor::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            )),
            64,
        )
        .unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"hello");

        // 2. 200 with chunked transfer encoding + chunk extension
        let r2 = read_http_response(
            BufReader::new(Cursor::new(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            )),
            64,
        )
        .unwrap();
        assert_eq!(r2.body, b"hello world");

        // 3. 200 EOF-delimited without Content-Length
        let r3 = read_http_response(
            BufReader::new(Cursor::new(b"HTTP/1.1 200 OK\r\n\r\nstreamed")),
            64,
        )
        .unwrap();
        assert_eq!(r3.body, b"streamed");

        // 4. 302 redirect with Location header
        let r4 = read_http_response(
            BufReader::new(Cursor::new(
                b"HTTP/1.1 302 Found\r\nLocation: /assets/x.wasm\r\n\r\n",
            )),
            64,
        )
        .unwrap();
        assert_eq!(r4.status, 302);
        assert_eq!(r4.location.as_deref(), Some("/assets/x.wasm"));
        assert!(r4.body.is_empty());

        // 5. Error & size-limit paths
        assert!(read_http_response(BufReader::new(Cursor::new(b"")), 64).is_err());
        assert!(read_http_response(BufReader::new(Cursor::new(b"GARBAGE\r\n\r\n")), 64).is_err());
        assert!(
            read_http_response(
                BufReader::new(Cursor::new(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhi"
                )),
                10,
            )
            .unwrap_err()
            .contains("exceeds max size")
        );
        assert!(
            read_http_response(
                BufReader::new(Cursor::new(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi"
                )),
                64,
            )
            .is_err()
        );
        assert!(
            read_http_response(
                BufReader::new(Cursor::new(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
                )),
                64,
            )
            .unwrap_err()
            .contains("invalid chunk size")
        );
        assert!(
            read_http_response(
                BufReader::new(Cursor::new(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
                )),
                8,
            )
            .unwrap_err()
            .contains("exceeds max size")
        );
        assert!(
            read_http_response(
                BufReader::new(Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n0123456789")),
                5,
            )
            .unwrap_err()
            .contains("exceeds max size")
        );
    }

    #[test]
    fn loopback_http_server_follows_302_redirect_and_enforces_redirect_limit() {
        use std::net::TcpListener;

        let payload = b"redirected-wasm-payload";
        let idx = ReleaseIndex {
            schema: RELEASE_INDEX_SCHEMA.to_owned(),
            release_tag: "v0.0.2-http".to_owned(),
            built_at_utc: String::new(),
            compiler: String::new(),
            cpython_version: "3.15.3".to_owned(),
            numpy_version: String::new(),
            scipy_version: String::new(),
            default_variant: "scalar".to_owned(),
            artifacts: BTreeMap::from([(
                "cpython-dyn".to_owned(),
                CdnArtifactEntry {
                    rel_path: "redirect-me".to_owned(),
                    asset_name: "redirect-me".to_owned(),
                    size_bytes: payload.len() as u64,
                    sha256: sha256_hex(payload),
                    isa_extensions: Vec::new(),
                },
            )]),
            dylink_bundles: BTreeMap::new(),
        };
        let idx_json = serde_json::to_vec(&idx).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let idx_clone = idx_json.clone();
        let server = std::thread::spawn(move || {
            // Serve up to 12 requests (index, 302 -> blob, redirect loop x6, 404).
            for _ in 0..12 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                let resp = match path {
                    "/release-index.json" => {
                        let mut b = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            idx_clone.len()
                        )
                        .into_bytes();
                        b.extend_from_slice(&idx_clone);
                        b
                    }
                    "/redirect-me" => {
                        b"HTTP/1.1 302 Found\r\nLocation: /final-blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    }
                    "/final-blob" => {
                        let mut b = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        )
                        .into_bytes();
                        b.extend_from_slice(payload);
                        b
                    }
                    "/loop" => {
                        b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    }
                    _ => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Http {
                base_url: format!("http://{addr}"),
                release: None,
            }],
            cache_dir: tmp.path().to_path_buf(),
            release_tag: None,
            offline: false,
            allow_http_plaintext: false, // Loopback HTTP allowed even when remote plaintext is false!
            connect_timeout_ms: 2000,
            read_timeout_ms: 2000,
        });

        let loaded = reg.load_index().unwrap();
        let art = reg.fetch_artifact(&loaded, "cpython-dyn").unwrap();
        assert_eq!(fs::read(&art.path).unwrap(), payload);

        let loop_err = reg
            .download_url(&format!("http://{addr}/loop"), 1024)
            .unwrap_err();
        assert!(loop_err.contains("too many redirects"), "got: {loop_err}");

        let not_found = reg
            .download_url(&format!("http://{addr}/missing"), 1024)
            .unwrap_err();
        assert!(not_found.contains("HTTP 404"), "got: {not_found}");

        // Drain remaining accept slots cleanly so thread joins promptly.
        for _ in 0..4 {
            let _ = TcpStream::connect(addr);
        }
        let _ = server.join();
    }

    #[test]
    fn load_index_rejects_requested_release_tag_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror_root = tmp.path().join("mirror");
        fs::create_dir_all(&mirror_root).unwrap();
        let stale_index = serde_json::json!({
            "schema": RELEASE_INDEX_SCHEMA,
            "release_tag": "v0.0.2-py3.15.3",
            "cpython_version": "3.15.3",
            "default_variant": "scalar",
            "artifacts": {
                "cpython-dyn": {
                    "rel_path": "wasm64/parru-cpython-dyn.wasm",
                    "asset_name": "parru-cpython-dyn.wasm",
                    "size_bytes": 4,
                    "sha256": sha256_hex(b"wasm"),
                    "isa_extensions": []
                }
            },
            "dylink_bundles": {}
        });
        let raw = serde_json::to_string_pretty(&stale_index).unwrap();
        fs::write(mirror_root.join("release-index.json"), &raw).unwrap();

        let cache = tmp.path().join("cache");
        let reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![CdnMirror::Local {
                root: mirror_root.clone(),
            }],
            cache_dir: cache.clone(),
            release_tag: Some("v0.0.3-py3.15.3".to_owned()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1_000,
            read_timeout_ms: 1_000,
        });
        let err = reg.load_index().unwrap_err();
        assert!(
            err.contains("release index tag mismatch"),
            "expected tag mismatch error, got: {err}"
        );

        // Even if a cache entry under v0.0.3-py3.15.3 is poisoned with v0.0.2 JSON, offline mode fails closed.
        let poisoned_path = reg.index_cache_path("v0.0.3-py3.15.3");
        reg.write_atomic(&poisoned_path, raw.as_bytes()).unwrap();
        let offline_reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![],
            cache_dir: cache,
            release_tag: Some("v0.0.3-py3.15.3".to_owned()),
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 1_000,
            read_timeout_ms: 1_000,
        });
        let offline_err = offline_reg.load_index().unwrap_err();
        assert!(
            offline_err.contains("release index tag mismatch"),
            "expected offline tag mismatch error, got: {offline_err}"
        );

        // Stale first mirror + valid second mirror must skip the stale mirror and load & cache the valid v0.0.3 index.
        let valid_mirror = tmp.path().join("mirror_v3");
        fs::create_dir_all(&valid_mirror).unwrap();
        let valid_index = serde_json::json!({
            "schema": RELEASE_INDEX_SCHEMA,
            "release_tag": "v0.0.3-py3.15.3",
            "cpython_version": "3.15.3",
            "default_variant": "scalar",
            "artifacts": {
                "cpython-dyn": {
                    "rel_path": "wasm64/parru-cpython-dyn.wasm",
                    "asset_name": "parru-cpython-dyn.wasm",
                    "size_bytes": 4,
                    "sha256": sha256_hex(b"wasm"),
                    "isa_extensions": []
                }
            },
            "dylink_bundles": {}
        });
        fs::write(
            valid_mirror.join("release-index.json"),
            serde_json::to_string_pretty(&valid_index).unwrap(),
        )
        .unwrap();

        let failover_cache = tmp.path().join("cache_failover");
        let failover_reg = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![
                CdnMirror::Local { root: mirror_root },
                CdnMirror::Local { root: valid_mirror },
            ],
            cache_dir: failover_cache.clone(),
            release_tag: Some("v0.0.3-py3.15.3".to_owned()),
            offline: false,
            allow_http_plaintext: false,
            connect_timeout_ms: 1_000,
            read_timeout_ms: 1_000,
        });
        let loaded = failover_reg.load_index().unwrap();
        assert_eq!(loaded.release_tag, "v0.0.3-py3.15.3");

        let offline_ok = ArtifactRegistry::new(ArtifactRegistryConfig {
            mirrors: vec![],
            cache_dir: failover_cache,
            release_tag: Some("v0.0.3-py3.15.3".to_owned()),
            offline: true,
            allow_http_plaintext: false,
            connect_timeout_ms: 1_000,
            read_timeout_ms: 1_000,
        })
        .load_index()
        .unwrap();
        assert_eq!(offline_ok.release_tag, "v0.0.3-py3.15.3");
    }
}
