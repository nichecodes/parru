//! Astral `uv 0.14.0` (`=0.0.110`) crate-powered TOML environment config, host `uv`
//! virtualenv configuration, PEP 723 script parsing, `uv.lock` reading, and strict
//! two-tier package & native-bundle subsetting planner (`#![forbid(unsafe_code)]`).
//!
//! Two-tier subsetting model:
//! - **Tier 1 (Runtime Supply):** the host supplies only a declared subset of pure-Python
//!   packages and Wasm64 `dylink.0` native bundles (`blas_lapack`, `numpy`, `scipy`).
//! - **Tier 2 (Python Environment):** each named Python sub-environment (`[envs.<name>]`
//!   or PEP 723 inline script) projects a **further subset** of the Tier-1 supply,
//!   validated fail-closed with full transitive dependency closure, PEP 440 version
//!   matching, PEP 508 marker evaluation, and `EngineIsaPolicy` `simd128` gating.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uv_cache::Cache;
use uv_distribution_filename::WheelFilename;
use uv_normalize::{ExtraName, GroupName, PackageName};
use uv_pep440::{Version, VersionSpecifiers};
use uv_pep508::{
    MarkerEnvironment, MarkerEnvironmentBuilder, Requirement, VerbatimUrl, VersionOrUrl,
};
use uv_platform_tags::PlatformTag;
use uv_pypi_types::{DependencyGroupSpecifier, DependencyGroups};
use uv_python_interpreter::{Interpreter, PyVenvConfiguration, virtualenv_python_executable};

use crate::EngineIsaPolicy;
use crate::artifact_cdn::CdnMirror;

pub const PARRU_ENV_SCHEMA: &str = "parru.env.v1";
pub const PARRU_GUEST_PYTHON_FULL_VERSION: &str = "3.15.3";
pub const PARRU_GUEST_PYTHON_SHORT_VERSION: &str = "3.15";
pub const PARRU_MIN_HOST_PYTHON: &str = "3.15.3";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Exact PEP 508 [`MarkerEnvironment`] for Parru's freestanding CPython `3.15.3` `wasm64` guest.
pub fn parru_guest_marker_env() -> MarkerEnvironment {
    MarkerEnvironment::try_from(MarkerEnvironmentBuilder {
        implementation_name: "cpython",
        implementation_version: PARRU_GUEST_PYTHON_FULL_VERSION,
        os_name: "posix",
        platform_machine: "wasm64",
        platform_python_implementation: "CPython",
        platform_release: &env!("CARGO_PKG_VERSION").replace("-alpha.", "a"),
        platform_system: "Parru",
        platform_version: "wasm64-wasi-0.3.3",
        python_full_version: PARRU_GUEST_PYTHON_FULL_VERSION,
        python_version: PARRU_GUEST_PYTHON_SHORT_VERSION,
        sys_platform: "parru-wasm64",
    })
    .expect("static Parru guest MarkerEnvironment must be valid")
}

/// Guest CPython version (`3.15.3`) as a [`uv_pep440::Version`].
pub fn parru_guest_python_version() -> Version {
    Version::from_str(PARRU_GUEST_PYTHON_FULL_VERSION).expect("valid PEP 440 guest version")
}

/// Canonicalize a PEP 503/508 package name via [`uv_normalize::PackageName`].
pub fn normalize_package_name(raw: &str) -> Result<String, String> {
    PackageName::from_str(raw.trim())
        .map(|p| p.to_string())
        .map_err(|e| format!("invalid package name {raw:?}: {e}"))
}

/// Normalize a native Wasm64 `dylink.0` bundle identifier (`blas-lapack` -> `blas_lapack`).
pub fn normalize_bundle_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = trimmed
        .split_once(':')
        .or_else(|| trimmed.split_once('+'))
        .map_or(trimmed, |(n, _)| n);
    base.trim().replace('-', "_").to_ascii_lowercase()
}

/// Return the canonical native bundle name if `pkg` maps to a built-in Wasm64 `dylink.0` bundle.
pub fn builtin_bundle_for_package(pkg: &str) -> Option<&'static str> {
    match normalize_bundle_name(pkg).as_str() {
        "blas_lapack" | "openblas" => Some("blas_lapack"),
        "numpy" => Some("numpy"),
        "scipy" => Some("scipy"),
        _ => None,
    }
}

/// Return known transitive native Wasm64 `dylink.0` bundle dependencies for a canonical bundle.
fn known_bundle_depends(norm_bundle: &str) -> &'static [&'static str] {
    match norm_bundle {
        "numpy" => &["blas_lapack"],
        "scipy" => &["blas_lapack", "numpy"],
        "tiktoken" => &["regex"],
        "cryptography" | "argon2_cffi_bindings" | "pynacl" => &["cffi"],
        "pandas" => &["numpy"],
        "rapidfuzz" | "greenlet" | "grpcio" => &["libcxx"],
        "contourpy" | "pyarrow" => &["numpy", "libcxx"],
        "matplotlib" => &["numpy", "pillow", "contourpy", "kiwisolver", "libcxx"],
        _ => &[],
    }
}

/// Resolve transitive native bundle dependencies in deterministic topological order.
pub fn resolve_native_bundle_closure(requested: &BTreeSet<String>) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<String> = Vec::with_capacity(requested.len());
    for raw in requested {
        let norm = normalize_bundle_name(raw);
        if norm.is_empty() {
            continue;
        }
        if norm == "openblas" {
            stack.push("blas_lapack".to_owned());
        } else {
            stack.push(norm);
        }
    }
    while let Some(cur) = stack.pop() {
        if !out.insert(cur.clone()) {
            continue;
        }
        for dep in known_bundle_depends(&cur) {
            if !out.contains(*dep) {
                stack.push((*dep).to_owned());
            }
        }
    }

    let mut ordered = Vec::with_capacity(out.len());
    let mut placed = BTreeSet::new();
    for canonical in ["blas_lapack", "numpy", "scipy"] {
        if out.contains(canonical) {
            ordered.push(canonical.to_owned());
            placed.insert(canonical.to_owned());
        }
    }
    let mut remaining: Vec<String> = out
        .iter()
        .filter(|name| !placed.contains(name.as_str()))
        .cloned()
        .collect();
    while !remaining.is_empty() {
        let mut progressed = false;
        let snapshot = remaining.clone();
        for name in snapshot {
            let deps_ready = known_bundle_depends(&name)
                .iter()
                .all(|dep| !out.contains(*dep) || placed.contains(*dep));
            if deps_ready {
                ordered.push(name.clone());
                placed.insert(name.clone());
                remaining.retain(|x| x != &name);
                progressed = true;
            }
        }
        if !progressed {
            ordered.extend(remaining);
            break;
        }
    }
    ordered
}

/// Check if a PEP 427 wheel filename represents a pure-Python wheel (`*-none-any.whl`).
pub fn is_pure_python_wheel_filename(filename: &str) -> bool {
    let Ok(wf) = WheelFilename::from_str(filename.trim()) else {
        return false;
    };
    let abi_ok = wf.abi_tags().iter().any(|t| t.to_string() == "none");
    let plat_ok = wf
        .platform_tags()
        .iter()
        .any(|t| matches!(t, PlatformTag::Any));
    abi_ok && plat_ok
}

fn parse_req(raw: &str) -> Result<Requirement<VerbatimUrl>, String> {
    Requirement::<VerbatimUrl>::from_str(raw.trim())
        .map_err(|e| format!("invalid PEP 508 requirement {raw:?}: {e}"))
}

fn req_version_spec(req: &Requirement<VerbatimUrl>) -> Option<VersionSpecifiers> {
    match &req.version_or_url {
        Some(VersionOrUrl::VersionSpecifier(spec)) => Some(spec.clone()),
        _ => None,
    }
}

fn req_applies_to_guest(req: &Requirement<VerbatimUrl>, active_extras: &[ExtraName]) -> bool {
    req.marker
        .evaluate(&parru_guest_marker_env(), active_extras)
}

fn validate_requires_python(spec: Option<&str>, context: &str) -> Result<(), String> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let parsed = VersionSpecifiers::from_str(raw)
        .map_err(|e| format!("{context}: invalid requires-python {raw:?}: {e}"))?;
    let guest_ver = parru_guest_python_version();
    if !parsed.contains(&guest_ver) {
        return Err(format!(
            "{context}: requires-python {raw:?} is incompatible with Parru guest CPython {PARRU_GUEST_PYTHON_FULL_VERSION}"
        ));
    }
    Ok(())
}

// =============================================================================
// 1. TOML Configurations: `parru.toml`, `pyproject.toml`, PEP 723, `uv.lock`
// =============================================================================

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruRuntimeSection {
    #[serde(default)]
    pub python: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub variant: Option<String>,
    #[serde(default)]
    pub allow_scientific_v128: bool,
    #[serde(default)]
    pub auto_link_bundles: bool,
    #[serde(default)]
    pub pyproject: Option<PathBuf>,
    #[serde(default)]
    pub uv_lock: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruCdnSection {
    #[serde(default)]
    pub release: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub allow_http_plaintext: bool,
    #[serde(default)]
    pub mirrors: Vec<CdnMirror>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruVenvSection {
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub system_site_packages: bool,
    #[serde(default)]
    pub relocatable: bool,
    #[serde(default)]
    pub seed: bool,
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub allow_existing: bool,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

/// Tier-1 runtime supply specification (`[supply]` in `parru.toml`).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruSupplySection {
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub extras: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default = "default_true")]
    pub include_project_dependencies: bool,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub bundles: Vec<String>,
    #[serde(default)]
    pub index_url: Option<String>,
    #[serde(default)]
    pub find_links: Vec<PathBuf>,
    #[serde(default)]
    pub offline: bool,
}

impl Default for ParruSupplySection {
    fn default() -> Self {
        Self {
            packages: Vec::new(),
            extras: Vec::new(),
            groups: Vec::new(),
            include_project_dependencies: true,
            allow: None,
            exclude: Vec::new(),
            bundles: Vec::new(),
            index_url: None,
            find_links: Vec::new(),
            offline: false,
        }
    }
}

/// Tier-2 per-Python-environment subset specification (`[envs.<name>]` in `parru.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruEnvSection {
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub extras: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub bundles: Vec<String>,
    #[serde(default)]
    pub auto_link: Option<bool>,
    #[serde(default)]
    pub allow_scientific_v128: Option<bool>,
    #[serde(default = "default_true")]
    pub strict_isolation: bool,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
}

/// Optional global HTTP egress policy section (`[http_policy]` / `[http-policy]`
/// in `parru-env.toml` / `parru.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ParruHttpPolicySection {
    #[serde(default, alias = "allow-http-plaintext")]
    pub allow_http_plaintext: bool,
    #[serde(default, alias = "allow-loopback")]
    pub allow_loopback: bool,
    #[serde(default, alias = "allow-private-ips")]
    pub allow_private_ips: bool,
    #[serde(default, alias = "max-redirects")]
    pub max_redirects: u8,
    #[serde(default, alias = "max-response-bytes")]
    pub max_response_bytes: Option<usize>,
    #[serde(default, alias = "connect-timeout-ms")]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default, alias = "request-timeout-ms")]
    pub request_timeout_ms: Option<u64>,
    /// Optional nested `[[http_policy.rules]]` entries (combined with top-level
    /// `[[http_rules]]` via [`ParruEnvToml::resolved_http_rules`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<crate::net_http::HttpRule>,
}

/// Unified `parru.toml` / `parru-env.toml` (or embedded `[tool.parru]`) environment manifest.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ParruEnvToml {
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub runtime: ParruRuntimeSection,
    #[serde(default)]
    pub cdn: ParruCdnSection,
    #[serde(default)]
    pub venv: ParruVenvSection,
    #[serde(default)]
    pub supply: ParruSupplySection,
    #[serde(default, rename = "http_policy", alias = "http-policy")]
    pub http_policy: ParruHttpPolicySection,
    #[serde(
        default,
        rename = "http_rules",
        alias = "http-rules",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub http_rules: Vec<crate::net_http::HttpRule>,
    #[serde(default)]
    pub envs: BTreeMap<String, ParruEnvSection>,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

impl ParruEnvToml {
    /// Validate and normalize schema, `[runtime].python`, `[http_policy]`, and
    /// all declarative `[[http_rules]]` entries.
    pub fn validate(&mut self) -> Result<(), String> {
        if let Some(schema) = &self.schema
            && schema != PARRU_ENV_SCHEMA
        {
            return Err(format!(
                "unsupported parru.toml schema {schema:?}; expected {PARRU_ENV_SCHEMA:?}"
            ));
        }
        if let Some(py) = &self.runtime.python {
            let trimmed = py.trim();
            if trimmed.starts_with(['>', '<', '=', '~', '!']) {
                validate_requires_python(Some(trimmed), "parru.toml [runtime].python")?;
            }
        }
        if let Some(cap) = self.http_policy.max_response_bytes {
            if cap == 0 {
                return Err("invalid [http_policy].max_response_bytes: must be >= 1".to_owned());
            }
            if (cap as u64) > crate::net_http::HARD_MAX_HTTP_RESPONSE_BYTES {
                return Err(format!(
                    "invalid [http_policy].max_response_bytes ({cap}): exceeds hard ceiling ({})",
                    crate::net_http::HARD_MAX_HTTP_RESPONSE_BYTES
                ));
            }
        }
        if self.http_policy.connect_timeout_ms == Some(0) {
            return Err("invalid [http_policy].connect_timeout_ms: must be >= 1".to_owned());
        }
        if self.http_policy.request_timeout_ms == Some(0) {
            return Err("invalid [http_policy].request_timeout_ms: must be >= 1".to_owned());
        }
        let mut norm_policy_rules = Vec::with_capacity(self.http_policy.rules.len());
        for (idx, rule) in self.http_policy.rules.iter().enumerate() {
            let norm = rule
                .normalized()
                .map_err(|err| format!("invalid [http_policy].rules[{idx}]: {}", err.message))?;
            norm_policy_rules.push(norm);
        }
        self.http_policy.rules = norm_policy_rules;

        let mut norm_rules = Vec::with_capacity(self.http_rules.len());
        for (idx, rule) in self.http_rules.iter().enumerate() {
            let norm = rule
                .normalized()
                .map_err(|err| format!("invalid [[http_rules]][{idx}]: {}", err.message))?;
            norm_rules.push(norm);
        }
        self.http_rules = norm_rules;
        Ok(())
    }

    /// Return all declarative [`crate::net_http::HttpRule`] entries declared in
    /// top-level `[[http_rules]]` and optional `[[http_policy.rules]]`.
    pub fn resolved_http_rules(&self) -> Vec<crate::net_http::HttpRule> {
        let mut out = Vec::with_capacity(self.http_rules.len() + self.http_policy.rules.len());
        out.extend(self.http_rules.iter().cloned());
        out.extend(self.http_policy.rules.iter().cloned());
        out
    }

    /// Build a [`crate::net_tls::NetworkTlsPolicy`] from `[http_policy]` and
    /// `[[http_rules]]` (stays fail-closed [`crate::net_tls::TlsStackMode::Disabled`]
    /// when no HTTP rules are declared).
    pub fn build_http_tls_policy(&self) -> crate::net_tls::NetworkTlsPolicy {
        let has_rules = !self.http_rules.is_empty() || !self.http_policy.rules.is_empty();
        let mut pol = if has_rules {
            crate::net_tls::NetworkTlsPolicy::host_rustls()
        } else {
            crate::net_tls::NetworkTlsPolicy::disabled()
        };
        pol.allow_http_plaintext = self.http_policy.allow_http_plaintext;
        pol.allow_loopback = self.http_policy.allow_loopback;
        pol.allow_private_ips = self.http_policy.allow_private_ips;
        pol.max_redirects = self.http_policy.max_redirects;
        if let Some(c_ms) = self.http_policy.connect_timeout_ms {
            pol.connect_timeout_ms = c_ms.max(1);
        }
        if let Some(r_ms) = self.http_policy.request_timeout_ms {
            pol.request_timeout_ms = r_ms.max(1);
        }
        pol
    }

    pub fn parse_str(
        raw: &str,
        base_dir: PathBuf,
        source_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let mut parsed: Self = toml::from_str(raw).map_err(|e| format!("parse parru.toml: {e}"))?;
        parsed.validate()?;
        parsed.source_path = source_path;
        parsed.base_dir = base_dir;
        Ok(parsed)
    }

    /// Load either a standalone `parru.toml` OR a `pyproject.toml` containing `[tool.parru]`.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let base_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name == "pyproject.toml" {
            let doc = PyProjectSpec::parse_str(&raw, Some(path.to_path_buf()))?;
            let mut env = doc.parru.unwrap_or_default();
            env.validate()?;
            env.source_path = Some(path.to_path_buf());
            env.base_dir = base_dir;
            if env.runtime.pyproject.is_none() {
                env.runtime.pyproject = Some(path.to_path_buf());
            }
            return Ok(env);
        }
        Self::parse_str(&raw, base_dir, Some(path.to_path_buf()))
    }

    pub fn resolve_pyproject_path(&self) -> Option<PathBuf> {
        if let Some(p) = &self.runtime.pyproject {
            if p.is_absolute() {
                return Some(p.clone());
            }
            return Some(self.base_dir.join(p));
        }
        let candidate = self.base_dir.join("pyproject.toml");
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    }

    pub fn resolve_uv_lock_path(&self) -> Option<PathBuf> {
        if let Some(p) = &self.runtime.uv_lock {
            if p.is_absolute() {
                return Some(p.clone());
            }
            return Some(self.base_dir.join(p));
        }
        let candidate = self.base_dir.join("uv.lock");
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawPyProject {
    #[serde(default)]
    project: Option<RawProject>,
    #[serde(default)]
    dependency_groups: Option<DependencyGroups>,
    #[serde(default)]
    tool: Option<RawTool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawProject {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    requires_python: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RawTool {
    #[serde(default)]
    uv: Option<RawToolUv>,
    #[serde(default)]
    parru: Option<ParruEnvToml>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawToolUv {
    #[serde(default)]
    default_groups: Option<Vec<String>>,
    #[serde(default)]
    dev_dependencies: Vec<String>,
    #[serde(default)]
    constraint_dependencies: Vec<String>,
    #[serde(default)]
    override_dependencies: Vec<String>,
    #[serde(default)]
    exclude_dependencies: Vec<String>,
}

/// Parsed `pyproject.toml` using Astral's `uv-normalize`, `uv-pep440`, `uv-pep508`, and `uv-pypi-types`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PyProjectSpec {
    pub name: Option<String>,
    pub version: Option<String>,
    pub requires_python: Option<String>,
    pub dependencies: Vec<String>,
    pub optional_dependencies: BTreeMap<String, Vec<String>>,
    pub dependency_groups: BTreeMap<String, Vec<String>>,
    pub default_groups: Vec<String>,
    pub dev_dependencies: Vec<String>,
    pub constraint_dependencies: Vec<String>,
    pub override_dependencies: Vec<String>,
    pub exclude_dependencies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parru: Option<ParruEnvToml>,
    pub source_path: Option<PathBuf>,
}

fn flatten_dep_group(
    groups: &DependencyGroups,
    group_name: &str,
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let gn = GroupName::from_str(group_name.trim())
        .map_err(|e| format!("invalid PEP 735 group name {group_name:?}: {e}"))?;
    let key = gn.to_string();
    if visited.contains(&key) {
        return Ok(());
    }
    if !visiting.insert(key.clone()) {
        return Err(format!("cyclic PEP 735 include-group involving {key:?}"));
    }
    let Some(specs) = groups.get(&gn) else {
        return Err(format!("unknown PEP 735 dependency group {key:?}"));
    };
    for spec in specs {
        match spec {
            DependencyGroupSpecifier::Requirement(r) => {
                // Validate syntax via uv-pep508 immediately.
                let _ = parse_req(r)?;
                out.push(r.clone());
            }
            DependencyGroupSpecifier::IncludeGroup { include_group } => {
                flatten_dep_group(groups, include_group.as_ref(), visited, visiting, out)?;
            }
            DependencyGroupSpecifier::Object(_) => {
                return Err(format!(
                    "unsupported PEP 735 dependency object specifier in group {key:?}"
                ));
            }
        }
    }
    visiting.remove(&key);
    visited.insert(key);
    Ok(())
}

impl PyProjectSpec {
    pub fn parse_str(raw: &str, source_path: Option<PathBuf>) -> Result<Self, String> {
        let doc: RawPyProject =
            toml::from_str(raw).map_err(|e| format!("parse pyproject.toml: {e}"))?;
        let mut out = Self {
            source_path,
            ..Self::default()
        };
        if let Some(proj) = doc.project {
            validate_requires_python(proj.requires_python.as_deref(), "pyproject.toml")?;
            out.name = proj.name;
            out.version = proj.version;
            out.requires_python = proj.requires_python;
            for d in &proj.dependencies {
                let _ = parse_req(d)?;
            }
            out.dependencies = proj.dependencies;
            for (extra, reqs) in proj.optional_dependencies {
                let norm = ExtraName::from_str(&extra)
                    .map_err(|e| format!("invalid extra name {extra:?}: {e}"))?
                    .to_string();
                for r in &reqs {
                    let _ = parse_req(r)?;
                }
                out.optional_dependencies.insert(norm, reqs);
            }
        }
        if let Some(groups) = doc.dependency_groups {
            let names: Vec<String> = groups.keys().map(ToString::to_string).collect();
            for gname in names {
                let mut visited = BTreeSet::new();
                let mut visiting = BTreeSet::new();
                let mut flat = Vec::new();
                flatten_dep_group(&groups, &gname, &mut visited, &mut visiting, &mut flat)?;
                out.dependency_groups.insert(gname, flat);
            }
        }
        if let Some(tool) = doc.tool {
            if let Some(uv) = tool.uv {
                if let Some(dg) = uv.default_groups {
                    out.default_groups = dg
                        .into_iter()
                        .map(|g| {
                            GroupName::from_str(g.trim())
                                .map(|n| n.to_string())
                                .map_err(|e| format!("invalid default-group {g:?}: {e}"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                }
                for r in &uv.dev_dependencies {
                    let _ = parse_req(r)?;
                }
                out.dev_dependencies = uv.dev_dependencies;
                out.constraint_dependencies = uv.constraint_dependencies;
                out.override_dependencies = uv.override_dependencies;
                out.exclude_dependencies = uv
                    .exclude_dependencies
                    .into_iter()
                    .map(|p| normalize_package_name(&p))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            if let Some(mut parru) = tool.parru {
                parru.validate()?;
                out.parru = Some(parru);
            }
        }
        Ok(out)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse_str(&raw, Some(path.to_path_buf()))
    }

    /// Collect PEP 508 requirement strings for the selected extras and PEP 735 groups.
    pub fn select_requirements(
        &self,
        include_deps: bool,
        extras: &[String],
        groups: &[String],
    ) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        if include_deps {
            out.extend(self.dependencies.iter().cloned());
        }
        for ex in extras {
            let norm = ExtraName::from_str(ex.trim())
                .map_err(|e| format!("invalid extra {ex:?}: {e}"))?
                .to_string();
            let reqs = self
                .optional_dependencies
                .get(&norm)
                .ok_or_else(|| format!("unknown optional-dependency extra {norm:?}"))?;
            out.extend(reqs.iter().cloned());
        }
        for grp in groups {
            let norm = GroupName::from_str(grp.trim())
                .map_err(|e| format!("invalid group {grp:?}: {e}"))?
                .to_string();
            if let Some(reqs) = self.dependency_groups.get(&norm) {
                out.extend(reqs.iter().cloned());
            } else if norm == "dev" && !self.dev_dependencies.is_empty() {
                out.extend(self.dev_dependencies.iter().cloned());
            } else {
                return Err(format!("unknown dependency-group {norm:?}"));
            }
        }
        Ok(out)
    }
}

/// Parsed PEP 723 inline script metadata (`# /// script ... # ///`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct Pep723ScriptSpec {
    pub requires_python: Option<String>,
    pub dependencies: Vec<String>,
    pub raw_toml: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parru: Option<ParruEnvToml>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawPep723 {
    #[serde(default)]
    requires_python: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    tool: Option<RawTool>,
}

/// Extract and parse a PEP 723 `# /// script` TOML block from Python source text.
pub fn parse_pep723_script(source: &str) -> Result<Option<Pep723ScriptSpec>, String> {
    let mut in_block = false;
    let mut toml_lines = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_end();
        if !in_block {
            if trimmed == "# /// script" {
                in_block = true;
            }
            continue;
        }
        if trimmed == "# ///" {
            let raw_toml = toml_lines.join("\n");
            let parsed: RawPep723 = toml::from_str(&raw_toml)
                .map_err(|e| format!("parse PEP 723 script metadata: {e}"))?;
            validate_requires_python(parsed.requires_python.as_deref(), "PEP 723 script")?;
            for d in &parsed.dependencies {
                let _ = parse_req(d)?;
            }
            let parru = match parsed.tool.and_then(|t| t.parru) {
                Some(mut t) => {
                    t.validate()?;
                    Some(t)
                }
                None => None,
            };
            return Ok(Some(Pep723ScriptSpec {
                requires_python: parsed.requires_python,
                dependencies: parsed.dependencies,
                raw_toml,
                parru,
            }));
        }
        if let Some(rest) = line.strip_prefix("# ") {
            toml_lines.push(rest);
        } else if line == "#" {
            toml_lines.push("");
        } else {
            return Err("malformed PEP 723 script block: line must start with '#'".to_owned());
        }
    }
    if in_block {
        return Err("unterminated PEP 723 `# /// script` block".to_owned());
    }
    Ok(None)
}

#[derive(Debug, Deserialize)]
struct RawUvLock {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    package: Vec<RawUvLockPkg>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawUvLockPkg {
    name: String,
    version: String,
    #[serde(default)]
    dependencies: Vec<RawUvLockDep>,
    #[serde(default)]
    wheels: Vec<RawUvLockWheel>,
}

#[derive(Debug, Deserialize)]
struct RawUvLockDep {
    name: String,
    #[serde(default)]
    marker: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawUvLockWheel {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    hash: Option<String>,
}

/// Package node parsed from `uv.lock`.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct UvLockPackage {
    pub name: String,
    pub version: String,
    pub dependencies: Vec<String>,
    pub has_pure_python_wheel: bool,
    pub wheel_hashes: Vec<String>,
}

/// Parsed dependency graph from `uv.lock`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct UvLockGraph {
    pub version: Option<u32>,
    pub packages: BTreeMap<String, UvLockPackage>,
}

impl UvLockGraph {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let doc: RawUvLock = toml::from_str(raw).map_err(|e| format!("parse uv.lock: {e}"))?;
        let env = parru_guest_marker_env();
        let mut packages = BTreeMap::new();
        for p in doc.package {
            let name = normalize_package_name(&p.name)?;
            let _ = Version::from_str(p.version.trim())
                .map_err(|e| format!("uv.lock invalid version {:?} for {name}: {e}", p.version))?;
            let mut deps = Vec::new();
            for d in p.dependencies {
                if let Some(m) = &d.marker {
                    let req = parse_req(&format!("{} ; {m}", d.name))?;
                    if !req.marker.evaluate(&env, &[]) {
                        continue;
                    }
                }
                deps.push(normalize_package_name(&d.name)?);
            }
            let mut has_pure = false;
            let mut wheel_hashes = Vec::new();
            for w in p.wheels {
                for src in [w.url.as_deref(), w.path.as_deref(), w.filename.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    let fname = src.rsplit('/').next().unwrap_or(src);
                    if is_pure_python_wheel_filename(fname) {
                        has_pure = true;
                        break;
                    }
                }
                if let Some(h) = w.hash {
                    wheel_hashes.push(h);
                }
            }
            packages.insert(
                name.clone(),
                UvLockPackage {
                    name,
                    version: p.version,
                    dependencies: deps,
                    has_pure_python_wheel: has_pure,
                    wheel_hashes,
                },
            );
        }
        Ok(Self {
            version: doc.version,
            packages,
        })
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse_str(&raw)
    }
}

// =============================================================================
// 2. Host `uv` Virtualenv Configuration & Inspection (`uv-python-interpreter`)
// =============================================================================

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct UvVenvConfig {
    pub path: PathBuf,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default)]
    pub system_site_packages: bool,
    #[serde(default)]
    pub relocatable: bool,
    #[serde(default)]
    pub seed: bool,
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub allow_existing: bool,
    #[serde(default)]
    pub parru_env: Option<String>,
    #[serde(default)]
    pub parru_supply_sha256: Option<String>,
}

/// Metadata for a distribution discovered inside a `*.dist-info/METADATA` directory.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct DistributionGraphNode {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub requires_dist: Vec<String>,
}

/// Summary returned by [`configure_uv_venv`] and [`inspect_uv_venv`].
#[derive(Clone, Debug, Serialize)]
pub struct UvVenvSummary {
    pub root: PathBuf,
    pub python_executable: PathBuf,
    pub python_version: String,
    pub implementation_name: String,
    pub is_uv: bool,
    pub is_seed: bool,
    pub include_system_site_packages: bool,
    pub relocatable: bool,
    pub site_packages: Vec<PathBuf>,
    pub installed_distributions: Vec<DistributionGraphNode>,
}

fn check_host_python_min_version(ver: &Version) -> Result<(), String> {
    let min_ver = Version::from_str(PARRU_MIN_HOST_PYTHON).expect("valid min version");
    if ver < &min_ver {
        return Err(format!(
            "parru requires host Python >= {PARRU_MIN_HOST_PYTHON} (got {ver})"
        ));
    }
    Ok(())
}

fn find_uv_executable() -> Result<PathBuf, String> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("uv");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("`uv` binary not found on PATH".to_owned())
}

fn parse_metadata_file(path: &Path) -> Option<DistributionGraphNode> {
    let raw = fs::read_to_string(path).ok()?;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut requires_dist = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "name" && name.is_none() {
                if let Ok(norm) = normalize_package_name(val) {
                    name = Some(norm);
                }
            } else if kl == "version" && version.is_none() {
                version = Some(val.to_owned());
            } else if kl == "requires-dist" {
                requires_dist.push(val.to_owned());
            }
        }
    }
    Some(DistributionGraphNode {
        name: name?,
        version: version.unwrap_or_else(|| "0".to_owned()),
        requires_dist,
    })
}

fn scan_site_packages_dists_contained(
    site_dirs: &[PathBuf],
    containment_root: Option<&Path>,
) -> Vec<DistributionGraphNode> {
    let mut map: BTreeMap<String, DistributionGraphNode> = BTreeMap::new();
    for dir in site_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".dist-info"))
            {
                let meta = p.join("METADATA");
                if let Some(root) = containment_root {
                    let Ok(canon_dir) = fs::canonicalize(&p) else {
                        continue;
                    };
                    if !canon_dir.starts_with(root) {
                        continue;
                    }
                    let Ok(canon_meta) = fs::canonicalize(&meta) else {
                        continue;
                    };
                    if !canon_meta.starts_with(root) {
                        continue;
                    }
                }
                if let Some(node) = parse_metadata_file(&meta) {
                    map.entry(node.name.clone()).or_insert(node);
                }
            }
        }
    }
    map.into_values().collect()
}

#[cfg(test)]
fn scan_site_packages_dists(site_dirs: &[PathBuf]) -> Vec<DistributionGraphNode> {
    scan_site_packages_dists_contained(site_dirs, None)
}

fn parse_pyvenv_kv(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            out.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    out
}

fn count_leading_numeric_version_parts(raw: &str) -> usize {
    raw.split('.')
        .take_while(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .count()
}

fn extract_version_from_path_str(raw: &str, required_prefix: Option<&str>) -> Option<String> {
    for seg in raw.split(['/', '\\']).rev() {
        let lower = seg.to_ascii_lowercase();
        for pfx in ["cpython-", "python-", "python", "pypy-", "pypy"] {
            let Some(rest) = lower.strip_prefix(pfx) else {
                continue;
            };
            let candidate_raw: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let candidate = candidate_raw.trim_end_matches('.');
            if count_leading_numeric_version_parts(candidate) < 3 {
                continue;
            }
            if Version::from_str(candidate).is_err() {
                continue;
            }
            if let Some(req) = required_prefix
                && candidate != req
                && !candidate.starts_with(&format!("{req}."))
            {
                continue;
            }
            return Some(candidate.to_owned());
        }
    }
    None
}

fn infer_version_from_site_packages(site_packages: &[PathBuf]) -> Option<String> {
    for sp in site_packages {
        let Some(parent_name) = sp
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
        else {
            continue;
        };
        let lower = parent_name.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("python")
            .or_else(|| lower.strip_prefix("pypy"));
        let Some(rest) = rest else {
            continue;
        };
        let trimmed = rest.trim_end_matches('t');
        let candidate_raw: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let candidate = candidate_raw.trim_end_matches('.');
        if count_leading_numeric_version_parts(candidate) >= 2
            && Version::from_str(candidate).is_ok()
        {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn derive_static_python_version(
    kv: &BTreeMap<String, String>,
    site_packages: &[PathBuf],
    py_exe: &Path,
) -> String {
    let raw_ver = kv
        .get("version_info")
        .or_else(|| kv.get("version"))
        .or_else(|| kv.get("parru-python-version"))
        .or_else(|| kv.get("python-version"))
        .map(String::as_str)
        .unwrap_or("");
    let cleaned = raw_ver
        .trim()
        .strip_suffix(".final.0")
        .unwrap_or(raw_ver.trim())
        .to_owned();
    let numeric_parts = count_leading_numeric_version_parts(&cleaned);
    if numeric_parts >= 3 {
        return cleaned;
    }

    let req_prefix = if numeric_parts >= 2 {
        Some(cleaned.as_str())
    } else {
        None
    };
    if let Some(stamped) = kv.get("parru-python-version") {
        let s = stamped.trim();
        if count_leading_numeric_version_parts(s) >= 3
            && Version::from_str(s).is_ok()
            && req_prefix.is_none_or(|req| s == req || s.starts_with(&format!("{req}.")))
        {
            return s.to_owned();
        }
    }
    for key in ["home", "base-executable", "base-prefix", "base-exec-prefix"] {
        if let Some(val) = kv.get(key) {
            if let Some(extracted) = extract_version_from_path_str(val, req_prefix) {
                return extracted;
            }
            // Relocatable `uv venv` writes unpinned `cpython-3.15-...` symlinks in `home`;
            // resolving the symlink target path statically (zero execution!) yields the exact patch version.
            if let Ok(canon) = fs::canonicalize(Path::new(val))
                && let Some(canon_str) = canon.to_str()
                && let Some(extracted) = extract_version_from_path_str(canon_str, req_prefix)
            {
                return extracted;
            }
        }
    }
    if let Ok(canon_exe) = fs::canonicalize(py_exe)
        && let Some(canon_str) = canon_exe.to_str()
        && let Some(extracted) = extract_version_from_path_str(canon_str, req_prefix)
    {
        return extracted;
    }

    if !cleaned.is_empty() {
        return cleaned;
    }
    if let Some(inferred) = infer_version_from_site_packages(site_packages) {
        return inferred;
    }
    "0".to_owned()
}

fn discover_venv_site_packages(root: &Path, env_root: &Path) -> Vec<PathBuf> {
    let mut seen_canon = BTreeSet::new();
    let mut dirs = Vec::new();
    let mut push_if_dir = |cand: PathBuf| {
        if !cand.is_dir() {
            return;
        }
        let Ok(canon) = fs::canonicalize(&cand) else {
            return;
        };
        if !canon.starts_with(env_root) {
            return;
        }
        if seen_canon.insert(canon) {
            dirs.push(cand);
        }
    };
    push_if_dir(root.join("Lib").join("site-packages"));
    for lib_name in ["lib", "lib64"] {
        let lib_dir = root.join(lib_name);
        let Ok(canon_lib) = fs::canonicalize(&lib_dir) else {
            continue;
        };
        if !canon_lib.starts_with(env_root) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if (name.starts_with("python") || name.starts_with("pypy")) && child.is_dir() {
                push_if_dir(child.join("site-packages"));
            }
        }
    }
    dirs
}

/// Inspect an existing host `uv` virtualenv purely statically on disk
/// (NEVER executing `bin/python` or any untrusted binary, `.pth`, or
/// `sitecustomize.py` file on the host).
pub fn inspect_uv_venv(root: &Path) -> Result<UvVenvSummary, String> {
    if !root.is_dir() {
        return Err(format!(
            "inspect venv {}: No virtual environment found at `{}`",
            root.display(),
            root.display()
        ));
    }
    let env_root = fs::canonicalize(root)
        .map_err(|e| format!("canonicalize venv root {}: {e}", root.display()))?;
    let cfg_path = root.join("pyvenv.cfg");
    if !cfg_path.is_file() {
        return Err(format!(
            "inspect venv {}: No virtual environment found at `{}` (missing pyvenv.cfg)",
            root.display(),
            root.display()
        ));
    }
    let cfg = PyVenvConfiguration::parse(&cfg_path)
        .map_err(|e| format!("parse {}: {e}", cfg_path.display()))?;
    let cfg_text =
        fs::read_to_string(&cfg_path).map_err(|e| format!("read {}: {e}", cfg_path.display()))?;
    let kv = parse_pyvenv_kv(&cfg_text);
    let py_exe = virtualenv_python_executable(root);
    if !py_exe.exists() {
        return Err(format!(
            "inspect venv {}: Invalid environment at `{}`: missing Python executable at `{}`",
            root.display(),
            root.display(),
            py_exe.display()
        ));
    }
    let site_packages = discover_venv_site_packages(root, &env_root);
    let installed_distributions =
        scan_site_packages_dists_contained(&site_packages, Some(&env_root));
    let py_full = derive_static_python_version(&kv, &site_packages, &py_exe);
    let impl_name = kv
        .get("implementation")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "cpython".to_owned());
    let relocatable = kv
        .get("relocatable")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    Ok(UvVenvSummary {
        root: env_root,
        python_executable: py_exe,
        python_version: py_full,
        implementation_name: impl_name,
        is_uv: cfg.is_uv(),
        is_seed: cfg.is_seed(),
        include_system_site_packages: cfg.include_system_site_packages(),
        relocatable,
        site_packages,
        installed_distributions,
    })
}

/// Configure (create or update) a host `uv` virtualenv and stamp Parru metadata into `pyvenv.cfg`.
pub fn configure_uv_venv(config: &UvVenvConfig) -> Result<UvVenvSummary, String> {
    let cache = Cache::temp().map_err(|e| format!("create uv cache: {e}"))?;
    if let Some(py_exe) = &config.python_executable {
        let interp = Interpreter::query(py_exe, &cache)
            .map_err(|e| format!("query python {}: {e}", py_exe.display()))?;
        let ver = Version::from_str(&interp.python_full_version().to_string())
            .unwrap_or_else(|_| interp.python_version().clone());
        check_host_python_min_version(&ver)?;
    }

    let uv_exe = find_uv_executable()?;
    let mut cmd = Command::new(&uv_exe);
    cmd.arg("venv").arg(&config.path);
    if let Some(py_exe) = &config.python_executable {
        cmd.arg("--python").arg(py_exe);
    } else {
        cmd.arg("--python")
            .arg(format!(">={PARRU_MIN_HOST_PYTHON}"));
    }
    if let Some(prompt) = &config.prompt {
        cmd.arg("--prompt").arg(prompt);
    }
    if config.system_site_packages {
        cmd.arg("--system-site-packages");
    }
    if config.relocatable {
        cmd.arg("--relocatable");
    }
    if config.seed {
        cmd.arg("--seed");
    }
    if config.clear {
        cmd.arg("--clear");
    } else if config.allow_existing {
        cmd.arg("--allow-existing");
    }

    let output = cmd
        .output()
        .map_err(|e| format!("spawn {} venv: {e}", uv_exe.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "uv venv failed ({}): {}{}",
            output.status,
            stderr.trim(),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                ""
            }
        ));
    }

    let inspected = inspect_uv_venv(&config.path)?;
    let parsed_ver = Version::from_str(&inspected.python_version)
        .map_err(|e| format!("parse python version {:?}: {e}", inspected.python_version))?;
    check_host_python_min_version(&parsed_ver)?;

    let cfg_path = config.path.join("pyvenv.cfg");
    let mut content =
        fs::read_to_string(&cfg_path).map_err(|e| format!("read {}: {e}", cfg_path.display()))?;
    content = PyVenvConfiguration::set(&content, "parru-managed", "true");
    if let Some(env_name) = &config.parru_env {
        content = PyVenvConfiguration::set(&content, "parru-env", env_name);
    }
    if let Some(sha) = &config.parru_supply_sha256 {
        content = PyVenvConfiguration::set(&content, "parru-supply-sha256", sha);
    }
    fs::write(&cfg_path, content).map_err(|e| format!("write {}: {e}", cfg_path.display()))?;
    inspect_uv_venv(&config.path)
}

// =============================================================================
// 3. Two-Tier Subsetting Planner (`RuntimeSupplyPlan` -> `PythonEnvPlan`)
// =============================================================================

/// Resolved Tier-1 runtime supply plan (pure-Python specs + native Wasm64 bundles).
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct RuntimeSupplyPlan {
    pub packages: Vec<String>,
    pub package_names: Vec<String>,
    pub bundles: Vec<String>,
    pub excluded_packages: Vec<String>,
    pub variant: String,
    pub allow_scientific_v128: bool,
    pub auto_link_bundles: bool,
    pub index_url: Option<String>,
    pub find_links: Vec<PathBuf>,
    pub offline: bool,
    pub plan_sha256: String,
}

/// Resolved Tier-2 per-Python-environment plan (strict subset of Tier-1 supply).
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct PythonEnvPlan {
    pub env_name: String,
    pub python_packages: Vec<String>,
    pub python_package_versions: BTreeMap<String, String>,
    pub native_bundles: Vec<String>,
    pub excluded_from_supply: Vec<String>,
    pub denied_bundles: Vec<String>,
    pub auto_link: bool,
    pub variant: String,
    pub allow_scientific_v128: bool,
    pub strict_isolation: bool,
    pub prompt: String,
    pub env_vars: BTreeMap<String, String>,
    pub pyvenv_cfg_text: String,
    pub plan_sha256: String,
}

/// Build the Tier-1 [`RuntimeSupplyPlan`] from a loaded [`ParruEnvToml`] (plus optional
/// referenced `pyproject.toml` and `EngineIsaPolicy`).
pub fn plan_runtime_supply(
    config: &ParruEnvToml,
    isa_policy: EngineIsaPolicy,
) -> Result<RuntimeSupplyPlan, String> {
    let variant = config
        .runtime
        .variant
        .as_deref()
        .unwrap_or("scalar")
        .trim()
        .to_ascii_lowercase();
    let allow_v128 = config.runtime.allow_scientific_v128 && isa_policy.allow_scientific_v128;
    if variant == "simd128" && !isa_policy.allow_scientific_v128 {
        return Err(
            "policy denied: [runtime].variant = 'simd128' requires EngineIsaPolicy.allow_scientific_v128 = true"
                .to_owned(),
        );
    }

    let mut raw_reqs: Vec<String> = Vec::new();
    let mut exclude_set: BTreeSet<String> = BTreeSet::new();
    for ex in &config.supply.exclude {
        exclude_set.insert(normalize_package_name(ex)?);
    }

    if let Some(pp_path) = config.resolve_pyproject_path()
        && pp_path.is_file()
    {
        let pp = PyProjectSpec::load_from_path(&pp_path)?;
        let selected = pp.select_requirements(
            config.supply.include_project_dependencies,
            &config.supply.extras,
            &config.supply.groups,
        )?;
        raw_reqs.extend(selected);
        for ex in &pp.exclude_dependencies {
            exclude_set.insert(ex.clone());
        }
    }
    raw_reqs.extend(config.supply.packages.iter().cloned());

    let allow_set: Option<BTreeSet<String>> = match &config.supply.allow {
        Some(list) => {
            let mut s = BTreeSet::new();
            for item in list {
                s.insert(normalize_package_name(item)?);
            }
            Some(s)
        }
        None => None,
    };

    let active_extras: Vec<ExtraName> = config
        .supply
        .extras
        .iter()
        .filter_map(|e| ExtraName::from_str(e.trim()).ok())
        .collect();

    let mut pure_specs: BTreeMap<String, String> = BTreeMap::new();
    let mut req_bundles: BTreeSet<String> = BTreeSet::new();
    for b in &config.supply.bundles {
        let trimmed = b.trim();
        if let Some((_, v)) = trimmed.split_once(':').or_else(|| trimmed.split_once('+'))
            && v.trim().eq_ignore_ascii_case("simd128")
            && !isa_policy.allow_scientific_v128
        {
            return Err(format!(
                "policy denied: bundle {trimmed:?} requires simd128 opt-in"
            ));
        }
        let norm_b = normalize_bundle_name(trimmed);
        let canon_b = builtin_bundle_for_package(&norm_b).map_or(norm_b, str::to_owned);
        req_bundles.insert(canon_b);
    }

    for raw in raw_reqs {
        let req = parse_req(&raw)?;
        if !req_applies_to_guest(&req, &active_extras) {
            continue;
        }
        let pkg_name = req.name.to_string();
        if exclude_set.contains(&pkg_name) {
            continue;
        }
        if let Some(allow) = &allow_set
            && !allow.contains(&pkg_name)
        {
            continue;
        }
        if let Some(bundle) = builtin_bundle_for_package(&pkg_name) {
            req_bundles.insert(bundle.to_owned());
        } else if req_bundles.contains(&normalize_bundle_name(&pkg_name)) {
            // Already explicitly supplied as a native Wasm64 dylink.0 bundle.
        } else {
            pure_specs.entry(pkg_name).or_insert(raw);
        }
    }

    let bundles = resolve_native_bundle_closure(&req_bundles);
    let packages: Vec<String> = pure_specs.values().cloned().collect();
    let package_names: Vec<String> = pure_specs.keys().cloned().collect();
    let excluded_packages: Vec<String> = exclude_set.into_iter().collect();

    let hash_input = serde_json::json!({
        "packages": packages,
        "bundles": bundles,
        "variant": variant,
        "allow_scientific_v128": allow_v128,
    });
    let plan_sha256 = sha256_hex(hash_input.to_string().as_bytes());

    Ok(RuntimeSupplyPlan {
        packages,
        package_names,
        bundles,
        excluded_packages,
        variant,
        allow_scientific_v128: allow_v128,
        auto_link_bundles: config.runtime.auto_link_bundles,
        index_url: config.supply.index_url.clone(),
        find_links: config.supply.find_links.clone(),
        offline: config.supply.offline,
        plan_sha256,
    })
}

fn collect_env_chain<'a>(
    envs: &'a BTreeMap<String, ParruEnvSection>,
    name: &str,
    visiting: &mut BTreeSet<String>,
    chain: &mut Vec<&'a ParruEnvSection>,
) -> Result<(), String> {
    if !visiting.insert(name.to_owned()) {
        return Err(format!("cyclic environment `extends` involving {name:?}"));
    }
    let spec = envs
        .get(name)
        .ok_or_else(|| format!("unknown environment {name:?}"))?;
    if let Some(parent) = &spec.extends {
        collect_env_chain(envs, parent, visiting, chain)?;
    }
    visiting.remove(name);
    chain.push(spec);
    Ok(())
}

fn record_exclusion(
    raw: &str,
    excl_pkgs: &mut BTreeSet<String>,
    excl_bundles: &mut BTreeSet<String>,
) -> Result<(), String> {
    let norm_pkg = normalize_package_name(raw)?;
    let norm_b = normalize_bundle_name(raw);
    excl_pkgs.insert(norm_pkg);
    if !norm_b.is_empty() {
        if let Some(canon) = builtin_bundle_for_package(&norm_b) {
            excl_bundles.insert(canon.to_owned());
        }
        excl_bundles.insert(norm_b);
    }
    Ok(())
}

fn is_pkg_excluded(
    pkg: &str,
    excl_pkgs: &BTreeSet<String>,
    excl_bundles: &BTreeSet<String>,
) -> bool {
    let bnorm = normalize_bundle_name(pkg);
    let canon = builtin_bundle_for_package(pkg);
    excl_pkgs.contains(pkg)
        || excl_bundles.contains(&bnorm)
        || canon.is_some_and(|c| excl_bundles.contains(c))
}

/// Compute a strict Tier-2 [`PythonEnvPlan`] guaranteed to satisfy `env ⊆ supply`.
#[allow(clippy::too_many_arguments)]
pub fn plan_env_subset(
    config: &ParruEnvToml,
    env_name: &str,
    supplied_dists: &[DistributionGraphNode],
    supplied_bundles: &BTreeSet<String>,
    extra_packages: &[String],
    extra_bundles: &[String],
    extra_exclude: &[String],
    script_source: Option<&str>,
    isa_policy: EngineIsaPolicy,
) -> Result<PythonEnvPlan, String> {
    let supply_plan = plan_runtime_supply(config, isa_policy)?;
    let mut dist_map: BTreeMap<String, &DistributionGraphNode> = BTreeMap::new();
    for d in supplied_dists {
        dist_map.insert(normalize_package_name(&d.name)?, d);
    }
    // Also add canonical supplied bundle names (normalized) for Tier-1 checking.
    let norm_supplied_bundles: BTreeSet<String> = if supplied_bundles.is_empty() {
        supply_plan.bundles.iter().cloned().collect()
    } else {
        resolve_native_bundle_closure(supplied_bundles)
            .into_iter()
            .collect()
    };

    let mut raw_reqs: Vec<String> = Vec::new();
    let mut raw_bundles: BTreeSet<String> = BTreeSet::new();
    let mut exclude_set: BTreeSet<String> = BTreeSet::new();
    let mut exclude_bundles: BTreeSet<String> = BTreeSet::new();
    let mut auto_link = config.runtime.auto_link_bundles;
    let mut allow_v128 = supply_plan.allow_scientific_v128;
    let mut strict_isolation = true;
    let mut prompt = env_name.to_owned();
    let mut env_vars = BTreeMap::new();
    let mut active_extra_names: Vec<ExtraName> = Vec::new();

    if config.envs.contains_key(env_name) {
        let mut visiting = BTreeSet::new();
        let mut chain = Vec::new();
        collect_env_chain(&config.envs, env_name, &mut visiting, &mut chain)?;
        let pp_opt = config
            .resolve_pyproject_path()
            .filter(|p| p.is_file())
            .map(|p| PyProjectSpec::load_from_path(&p))
            .transpose()?;
        for layer in chain {
            // Child-layer `exclude` cleanly subtracts direct packages/bundles inherited from
            // ancestor layers BEFORE adding this layer's own requirements. Same-layer
            // contradictions and transitive dependencies on excluded packages/bundles still
            // fail closed during BFS and bundle-closure validation below.
            let mut layer_excl_pkgs = BTreeSet::new();
            let mut layer_excl_bundles = BTreeSet::new();
            for ex in &layer.exclude {
                record_exclusion(ex, &mut layer_excl_pkgs, &mut layer_excl_bundles)?;
            }
            if !layer_excl_pkgs.is_empty() || !layer_excl_bundles.is_empty() {
                raw_reqs.retain(|raw| {
                    parse_req(raw).map_or(true, |req| {
                        !is_pkg_excluded(req.name.as_ref(), &layer_excl_pkgs, &layer_excl_bundles)
                    })
                });
                raw_bundles.retain(|b| !is_pkg_excluded(b, &layer_excl_pkgs, &layer_excl_bundles));
                exclude_set.extend(layer_excl_pkgs);
                exclude_bundles.extend(layer_excl_bundles);
            }

            if let Some(pp) = &pp_opt
                && (!layer.extras.is_empty() || !layer.groups.is_empty())
            {
                let selected = pp.select_requirements(false, &layer.extras, &layer.groups)?;
                raw_reqs.extend(selected);
                for ex in &layer.extras {
                    if let Ok(en) = ExtraName::from_str(ex.trim()) {
                        active_extra_names.push(en);
                    }
                }
            }
            if let Some(v) = layer.allow_scientific_v128 {
                if v && !supply_plan.allow_scientific_v128 {
                    return Err(format!(
                        "policy denied: environment {env_name:?} cannot escalate allow_scientific_v128 beyond Tier-1 supply"
                    ));
                }
                allow_v128 = v;
            }
            raw_reqs.extend(layer.packages.iter().cloned());
            for b in &layer.bundles {
                let trimmed = b.trim();
                if let Some((_, v)) = trimmed.split_once(':').or_else(|| trimmed.split_once('+'))
                    && v.trim().eq_ignore_ascii_case("simd128")
                    && !(allow_v128 && isa_policy.allow_scientific_v128)
                {
                    return Err(format!(
                        "policy denied: bundle {trimmed:?} requires simd128 opt-in"
                    ));
                }
                let norm_b = normalize_bundle_name(trimmed);
                let canon_b = builtin_bundle_for_package(&norm_b).map_or(norm_b, str::to_owned);
                raw_bundles.insert(canon_b);
            }
            if let Some(al) = layer.auto_link {
                auto_link = al;
            }
            strict_isolation = layer.strict_isolation;
            if let Some(p) = &layer.prompt {
                prompt = p.clone();
            }
            for (k, v) in &layer.env_vars {
                env_vars.insert(k.clone(), v.clone());
            }
        }
    } else if !env_name.is_empty()
        && (!config.envs.is_empty() || config.source_path.is_some())
        && script_source.is_none()
        && extra_packages.is_empty()
        && extra_bundles.is_empty()
    {
        return Err(format!("unknown environment {env_name:?}"));
    }

    if let Some(src) = script_source
        && let Some(script_meta) = parse_pep723_script(src)?
    {
        raw_reqs.extend(script_meta.dependencies);
        if let Some(ta) = script_meta.parru {
            if ta.runtime.allow_scientific_v128 && !supply_plan.allow_scientific_v128 {
                return Err(format!(
                    "policy denied: PEP 723 script in environment {env_name:?} cannot escalate allow_scientific_v128 beyond Tier-1 supply"
                ));
            }
            for b in ta.supply.bundles {
                let trimmed = b.trim();
                if let Some((_, v)) = trimmed.split_once(':').or_else(|| trimmed.split_once('+'))
                    && v.trim().eq_ignore_ascii_case("simd128")
                    && !(allow_v128 && isa_policy.allow_scientific_v128)
                {
                    return Err(format!(
                        "policy denied: bundle {trimmed:?} requires simd128 opt-in"
                    ));
                }
                let norm_b = normalize_bundle_name(trimmed);
                let canon_b = builtin_bundle_for_package(&norm_b).map_or(norm_b, str::to_owned);
                raw_bundles.insert(canon_b);
            }
            for ex in ta.supply.exclude {
                record_exclusion(&ex, &mut exclude_set, &mut exclude_bundles)?;
            }
        }
    }

    raw_reqs.extend(extra_packages.iter().cloned());
    for b in extra_bundles {
        let trimmed = b.trim();
        if let Some((_, v)) = trimmed.split_once(':').or_else(|| trimmed.split_once('+'))
            && v.trim().eq_ignore_ascii_case("simd128")
            && !(allow_v128 && isa_policy.allow_scientific_v128)
        {
            return Err(format!(
                "policy denied: bundle {trimmed:?} requires simd128 opt-in"
            ));
        }
        let norm_b = normalize_bundle_name(trimmed);
        let canon_b = builtin_bundle_for_package(&norm_b).map_or(norm_b, str::to_owned);
        raw_bundles.insert(canon_b);
    }
    for ex in extra_exclude {
        record_exclusion(ex, &mut exclude_set, &mut exclude_bundles)?;
    }

    let variant = supply_plan.variant.clone();
    if variant == "simd128" && !(allow_v128 && isa_policy.allow_scientific_v128) {
        return Err(format!(
            "policy denied: environment {env_name:?} cannot use simd128 without allow_scientific_v128"
        ));
    }

    // BFS transitive dependency closure over supplied distributions + native bundles.
    let mut selected_pkgs: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: Vec<(Requirement<VerbatimUrl>, Vec<ExtraName>, bool)> = Vec::new();
    let mut explicit_req_pkgs: BTreeSet<String> = BTreeSet::new();
    for raw in raw_reqs {
        let req = parse_req(&raw)?;
        if !req_applies_to_guest(&req, &active_extra_names) {
            continue;
        }
        explicit_req_pkgs.insert(req.name.to_string());
        queue.push((req, active_extra_names.clone(), true));
    }

    let mut visited_pkgs = BTreeSet::new();
    while let Some((req, req_extras, is_direct)) = queue.pop() {
        let pkg = req.name.to_string();
        let bundle_norm = normalize_bundle_name(&pkg);
        if !is_direct
            && bundle_norm == "polars_runtime_32"
            && !norm_supplied_bundles.contains("polars_runtime_32")
            && norm_supplied_bundles.contains("polars_runtime_64")
            && raw_bundles.contains("polars_runtime_64")
            && !is_pkg_excluded("polars-runtime-64", &exclude_set, &exclude_bundles)
        {
            continue;
        }
        if is_pkg_excluded(&pkg, &exclude_set, &exclude_bundles) {
            return Err(format!(
                "environment {env_name:?} requires excluded package {pkg:?}"
            ));
        }
        if let Some(bundle) = builtin_bundle_for_package(&pkg) {
            raw_bundles.insert(bundle.to_owned());
            continue;
        }
        let Some(node) = dist_map.get(&pkg) else {
            if norm_supplied_bundles.contains(&bundle_norm) {
                raw_bundles.insert(bundle_norm);
                continue;
            }
            return Err(format!(
                "package {pkg:?} is not supplied by runtime (Tier-1 supply: {:?})",
                dist_map.keys().collect::<Vec<_>>()
            ));
        };
        if let Some(spec) = req_version_spec(&req)
            && !node.version.trim().is_empty()
        {
            let actual_ver = Version::from_str(node.version.trim()).map_err(|e| {
                format!(
                    "supplied package {pkg:?} has invalid version {:?}: {e}",
                    node.version
                )
            })?;
            if !spec.contains(&actual_ver) {
                return Err(format!(
                    "version mismatch for {pkg:?} in environment {env_name:?}: requires {spec}, runtime supplies {actual_ver}"
                ));
            }
        }
        selected_pkgs.insert(pkg.clone(), node.version.clone());
        let extra_key = format!(
            "{pkg}[{}]",
            req.extras
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        if !visited_pkgs.insert(extra_key) {
            continue;
        }
        let child_extras: Vec<ExtraName> = req.extras.to_vec();
        let polars_rt64_supersedes_rt32 = pkg == "polars"
            && child_extras.iter().any(|e| e.as_ref() == "rt64")
            && !explicit_req_pkgs.contains("polars-runtime-32")
            && norm_supplied_bundles.contains("polars_runtime_64");
        for rd_raw in &node.requires_dist {
            if let Ok(rd) = parse_req(rd_raw)
                && rd.marker.evaluate(&parru_guest_marker_env(), &child_extras)
            {
                if polars_rt64_supersedes_rt32 && rd.name.as_ref() == "polars-runtime-32" {
                    continue;
                }
                let _ = &req_extras;
                queue.push((rd, child_extras.clone(), false));
            }
        }
    }

    // Validate native bundle transitive closure against Tier-1 supplied bundles.
    let resolved_bundles = resolve_native_bundle_closure(&raw_bundles);
    for b in &resolved_bundles {
        if !norm_supplied_bundles.contains(b) {
            return Err(format!(
                "bundle {b:?} is not supplied by runtime (Tier-1 bundles: {:?})",
                norm_supplied_bundles
            ));
        }
        if exclude_bundles.contains(b) || exclude_set.contains(b) {
            return Err(format!(
                "environment {env_name:?} requires excluded bundle {b:?}"
            ));
        }
    }

    let python_packages: Vec<String> = selected_pkgs.keys().cloned().collect();
    let excluded_from_supply: Vec<String> = dist_map
        .keys()
        .filter(|k| !selected_pkgs.contains_key(*k))
        .cloned()
        .collect();
    let resolved_bundle_set: BTreeSet<String> = resolved_bundles.iter().cloned().collect();
    let denied_bundles: Vec<String> = norm_supplied_bundles
        .iter()
        .filter(|b| !resolved_bundle_set.contains(*b))
        .cloned()
        .collect();

    let pyvenv_cfg_text = format!(
        "home = /lib\n\
         implementation = CPython\n\
         uv = parru-uv-crates-0.0.110\n\
         version_info = {PARRU_GUEST_PYTHON_FULL_VERSION}.final.0\n\
         include-system-site-packages = false\n\
         prompt = {prompt}\n\
         parru-env = {env_name}\n\
         parru-strict-isolation = {strict_isolation}\n"
    );

    let hash_input = serde_json::json!({
        "env_name": env_name,
        "python_packages": selected_pkgs,
        "native_bundles": resolved_bundles,
        "excluded_from_supply": excluded_from_supply,
        "denied_bundles": denied_bundles,
        "variant": variant,
        "auto_link": auto_link,
    });
    let plan_sha256 = sha256_hex(hash_input.to_string().as_bytes());

    Ok(PythonEnvPlan {
        env_name: env_name.to_owned(),
        python_packages,
        python_package_versions: selected_pkgs,
        native_bundles: resolved_bundles,
        excluded_from_supply,
        denied_bundles,
        auto_link,
        variant,
        allow_scientific_v128: allow_v128 && isa_policy.allow_scientific_v128,
        strict_isolation,
        prompt,
        env_vars,
        pyvenv_cfg_text,
        plan_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pyproject_pep735_and_pep723_with_uv_crates() {
        let pp = PyProjectSpec::parse_str(
            r#"
[project]
name = "demo"
version = "0.1.0"
requires-python = ">=3.15"
dependencies = ["alpha>=1.0", "winonly; sys_platform == 'win32'"]

[project.optional-dependencies]
sci = ["numpy>=2.0"]

[dependency-groups]
base = ["coreutil>=0.1"]
dev = [{ include-group = "base" }, "beta>=2.0"]
"#,
            None,
        )
        .unwrap();
        let reqs = pp
            .select_requirements(true, &["sci".to_owned()], &["dev".to_owned()])
            .unwrap();
        assert_eq!(reqs.len(), 5);

        let script = r#"# /// script
# requires-python = ">=3.15.3"
# dependencies = [
#   "alpha>=1.0",
#   "numpy",
# ]
# ///
print("hi")
"#;
        let parsed = parse_pep723_script(script).unwrap().unwrap();
        assert_eq!(parsed.dependencies, vec!["alpha>=1.0", "numpy"]);
        assert!(is_pure_python_wheel_filename(
            "alpha-1.2.0-py3-none-any.whl"
        ));
        assert!(!is_pure_python_wheel_filename(
            "numpy-2.6.0-cp315-cp315-manylinux_2_17_x86_64.whl"
        ));
    }

    #[test]
    fn two_tier_subsetting_enforces_supply_versions_and_closures() {
        let cfg = ParruEnvToml::parse_str(
            r#"
schema = "parru.env.v1"

[runtime]
variant = "scalar"

[supply]
packages = ["alpha", "beta", "coreutil"]
bundles = ["numpy"]

[envs.alpha-only]
packages = ["alpha>=1.0"]

[envs.numerics]
extends = "alpha-only"
bundles = ["numpy"]

[envs.bad-pkg]
packages = ["gamma"]

[envs.bad-bundle]
bundles = ["scipy"]

[envs.bad-ver]
packages = ["alpha>=9.0"]
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();
        let dists = vec![
            DistributionGraphNode {
                name: "alpha".to_owned(),
                version: "1.2.0".to_owned(),
                requires_dist: vec!["coreutil>=0.1".to_owned()],
            },
            DistributionGraphNode {
                name: "beta".to_owned(),
                version: "2.0.0".to_owned(),
                requires_dist: vec!["coreutil>=0.1".to_owned()],
            },
            DistributionGraphNode {
                name: "coreutil".to_owned(),
                version: "0.5.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b: BTreeSet<String> = ["blas_lapack", "numpy"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let alpha_plan = plan_env_subset(
            &cfg,
            "alpha-only",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(alpha_plan.python_packages, vec!["alpha", "coreutil"]);
        assert_eq!(alpha_plan.excluded_from_supply, vec!["beta"]);
        assert_eq!(alpha_plan.denied_bundles, vec!["blas_lapack", "numpy"]);

        let num_plan = plan_env_subset(
            &cfg,
            "numerics",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(num_plan.native_bundles, vec!["blas_lapack", "numpy"]);
        assert!(num_plan.denied_bundles.is_empty());

        assert!(
            plan_env_subset(
                &cfg,
                "bad-pkg",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("not supplied by runtime")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "bad-bundle",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("not supplied by runtime")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "bad-ver",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("version mismatch")
        );
    }

    #[test]
    fn normalize_package_and_bundle_names_and_builtin_mapping() {
        assert_eq!(
            normalize_package_name("  My_Pkg.Name  ").unwrap(),
            "my-pkg-name"
        );
        assert_eq!(normalize_package_name("NumPy").unwrap(), "numpy");
        assert_eq!(normalize_package_name("a---b___c..d").unwrap(), "a-b-c-d");
        assert!(normalize_package_name("").is_err());
        assert!(normalize_package_name("bad pkg!").is_err());
        assert!(normalize_package_name("../evil").is_err());

        assert_eq!(
            normalize_bundle_name("  BLAS-LAPACK:simd128 "),
            "blas_lapack"
        );
        assert_eq!(normalize_bundle_name("scipy+scalar"), "scipy");
        assert_eq!(normalize_bundle_name("my-custom-ext"), "my_custom_ext");

        assert_eq!(builtin_bundle_for_package("openblas"), Some("blas_lapack"));
        assert_eq!(
            builtin_bundle_for_package("blas-lapack"),
            Some("blas_lapack")
        );
        assert_eq!(builtin_bundle_for_package("NumPy"), Some("numpy"));
        assert_eq!(builtin_bundle_for_package("SCIPY:simd128"), Some("scipy"));
        assert_eq!(builtin_bundle_for_package("requests"), None);
    }

    #[test]
    fn resolve_native_bundle_closure_orders_canonicals_and_extras() {
        let empty = BTreeSet::new();
        assert!(resolve_native_bundle_closure(&empty).is_empty());

        let blas: BTreeSet<String> = ["blas-lapack".to_owned()].into_iter().collect();
        assert_eq!(resolve_native_bundle_closure(&blas), vec!["blas_lapack"]);

        let np: BTreeSet<String> = ["numpy:scalar".to_owned()].into_iter().collect();
        assert_eq!(
            resolve_native_bundle_closure(&np),
            vec!["blas_lapack", "numpy"]
        );

        let sp: BTreeSet<String> = [
            "scipy".to_owned(),
            "zeta-mod".to_owned(),
            "alpha-mod".to_owned(),
            "   ".to_owned(),
        ]
        .into_iter()
        .collect();
        let closed = resolve_native_bundle_closure(&sp);
        assert_eq!(
            closed,
            vec!["blas_lapack", "numpy", "scipy", "alpha_mod", "zeta_mod"]
        );
        // Closure is idempotent.
        let closed_set: BTreeSet<String> = closed.iter().cloned().collect();
        assert_eq!(resolve_native_bundle_closure(&closed_set), closed);
    }

    #[test]
    fn guest_marker_env_and_wheel_filename_classification() {
        let env = parru_guest_marker_env();
        assert_eq!(
            env.platform_release(),
            env!("CARGO_PKG_VERSION").replace("-alpha.", "a")
        );
        let ver = parru_guest_python_version();
        assert_eq!(ver.to_string(), PARRU_GUEST_PYTHON_FULL_VERSION);

        assert!(
            parse_req("a; sys_platform == 'parru-wasm64'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            parse_req("a; platform_machine == 'wasm64'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            parse_req("a; os_name == 'posix'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            parse_req("a; python_version == '3.15'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            parse_req("a; python_full_version >= '3.15.3'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            !parse_req("a; sys_platform == 'win32'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );
        assert!(
            !parse_req("a; python_version < '3.15'")
                .unwrap()
                .marker
                .evaluate(&env, &[])
        );

        assert!(is_pure_python_wheel_filename("demo-1.0.0-py3-none-any.whl"));
        assert!(is_pure_python_wheel_filename(
            "demo-1.0.0-py2.py3-none-any.whl"
        ));
        assert!(!is_pure_python_wheel_filename(
            "demo-1.0.0-cp315-cp315-linux_x86_64.whl"
        ));
        assert!(!is_pure_python_wheel_filename(
            "demo-1.0.0-py3-none-linux_x86_64.whl"
        ));
        assert!(!is_pure_python_wheel_filename("not-a-wheel.tar.gz"));
    }

    #[test]
    fn parru_toml_schema_and_runtime_python_validation() {
        // Omitted schema or matching schema passes.
        assert!(ParruEnvToml::parse_str("", PathBuf::from("."), None).is_ok());
        assert!(
            ParruEnvToml::parse_str(
                "schema = \"parru.env.v1\"\n[runtime]\npython = \">=3.15.3\"\n",
                PathBuf::from("."),
                None,
            )
            .is_ok()
        );
        // Bare version without operator passes.
        assert!(
            ParruEnvToml::parse_str("[runtime]\npython = \"3.15.3\"\n", PathBuf::from("."), None,)
                .is_ok()
        );
        // Unsupported schema rejected.
        assert!(
            ParruEnvToml::parse_str("schema = \"parru.env.v99\"\n", PathBuf::from("."), None)
                .unwrap_err()
                .contains("unsupported parru.toml schema")
        );
        // Incompatible requires-python specifier rejected.
        assert!(
            ParruEnvToml::parse_str("[runtime]\npython = \"<3.15\"\n", PathBuf::from("."), None,)
                .unwrap_err()
                .contains("incompatible with Parru guest CPython")
        );
        assert!(
            ParruEnvToml::parse_str("[runtime]\npython = \">=3.16\"\n", PathBuf::from("."), None,)
                .unwrap_err()
                .contains("incompatible")
        );
        // Malformed PEP 440 specifier rejected.
        assert!(
            ParruEnvToml::parse_str(
                "[runtime]\npython = \">=not_a_version!\"\n",
                PathBuf::from("."),
                None,
            )
            .unwrap_err()
            .contains("invalid requires-python")
        );
    }

    #[test]
    fn parru_toml_load_from_pyproject_and_path_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let pp_path = tmp.path().join("pyproject.toml");
        let lock_path = tmp.path().join("uv.lock");
        fs::write(
            &pp_path,
            r#"
[project]
name = "embedded-demo"
version = "0.2.0"
requires-python = ">=3.15.3"
dependencies = ["alpha>=1.0"]

[tool.parru]
schema = "parru.env.v1"

[tool.parru.supply]
bundles = ["numpy"]
"#,
        )
        .unwrap();
        fs::write(&lock_path, "version = 1\n").unwrap();

        let loaded_pp = ParruEnvToml::load_from_path(&pp_path).unwrap();
        assert_eq!(loaded_pp.source_path.as_deref(), Some(pp_path.as_path()));
        assert_eq!(loaded_pp.base_dir, tmp.path());
        assert_eq!(
            loaded_pp.resolve_pyproject_path().as_deref(),
            Some(pp_path.as_path())
        );
        assert_eq!(
            loaded_pp.resolve_uv_lock_path().as_deref(),
            Some(lock_path.as_path())
        );
        assert_eq!(loaded_pp.supply.bundles, vec!["numpy"]);

        // Standalone parru.toml with explicit relative and absolute overrides.
        let standalone = tmp.path().join("parru.toml");
        fs::write(
            &standalone,
            format!(
                "[runtime]\npyproject = \"custom/pyproject.toml\"\nuv-lock = \"{}\"\n",
                lock_path.display()
            ),
        )
        .unwrap();
        let loaded_st = ParruEnvToml::load_from_path(&standalone).unwrap();
        assert_eq!(
            loaded_st.resolve_pyproject_path(),
            Some(tmp.path().join("custom/pyproject.toml"))
        );
        assert_eq!(loaded_st.resolve_uv_lock_path(), Some(lock_path));

        // Directory without pyproject.toml or uv.lock resolves to None.
        let empty_dir = tempfile::tempdir().unwrap();
        let empty_cfg = ParruEnvToml::parse_str("", empty_dir.path().to_path_buf(), None).unwrap();
        assert_eq!(empty_cfg.resolve_pyproject_path(), None);
        assert_eq!(empty_cfg.resolve_uv_lock_path(), None);
    }

    #[test]
    fn pyproject_pep735_diamond_legacy_dev_and_cycle_rejection() {
        // Diamond include-group is valid (not a cycle), legacy dev-dependencies fallback works.
        let pp = PyProjectSpec::parse_str(
            r#"
[project]
name = "diamond"
requires-python = ">=3.15"
dependencies = ["root>=1.0"]

[project.optional-dependencies]
Extra_One = ["optpkg>=1.0"]

[dependency-groups]
common = ["shared>=0.1"]
left = [{ include-group = "common" }, "lpkg>=1.0"]
right = [{ include-group = "common" }, "rpkg>=1.0"]
all = [{ include-group = "left" }, { include-group = "right" }]

[tool.uv]
default-groups = ["All"]
dev-dependencies = ["pytest>=8.0"]
exclude-dependencies = ["Bad_Pkg"]
"#,
            None,
        )
        .unwrap();
        assert_eq!(pp.default_groups, vec!["all"]);
        assert_eq!(pp.exclude_dependencies, vec!["bad-pkg"]);
        let selected = pp
            .select_requirements(
                true,
                &["extra-one".to_owned()],
                &["all".to_owned(), "dev".to_owned()],
            )
            .unwrap();
        assert!(selected.iter().any(|r| r == "root>=1.0"));
        assert!(selected.iter().any(|r| r == "optpkg>=1.0"));
        assert!(selected.iter().any(|r| r == "shared>=0.1"));
        assert!(selected.iter().any(|r| r == "lpkg>=1.0"));
        assert!(selected.iter().any(|r| r == "rpkg>=1.0"));
        assert!(selected.iter().any(|r| r == "pytest>=8.0"));
        assert!(
            pp.select_requirements(false, &["nonexistent".to_owned()], &[])
                .unwrap_err()
                .contains("unknown optional-dependency extra")
        );
        assert!(
            pp.select_requirements(false, &[], &["nonexistent".to_owned()])
                .unwrap_err()
                .contains("unknown dependency-group")
        );

        // Self-cycle in PEP 735 include-group fails closed.
        assert!(
            PyProjectSpec::parse_str(
                "[dependency-groups]\na = [{ include-group = \"a\" }]\n",
                None,
            )
            .unwrap_err()
            .contains("cyclic PEP 735 include-group")
        );
        // 2-cycle in PEP 735 include-group fails closed.
        assert!(
            PyProjectSpec::parse_str(
                "[dependency-groups]\na = [{ include-group = \"b\" }]\nb = [{ include-group = \"a\" }]\n",
                None,
            )
            .unwrap_err()
            .contains("cyclic PEP 735 include-group")
        );
        // Unknown include-group fails closed.
        assert!(
            PyProjectSpec::parse_str(
                "[dependency-groups]\na = [{ include-group = \"ghost\" }]\n",
                None,
            )
            .unwrap_err()
            .contains("unknown PEP 735 dependency group")
        );
        // Incompatible requires-python fails closed.
        assert!(
            PyProjectSpec::parse_str("[project]\nrequires-python = \"==3.14.*\"\n", None)
                .unwrap_err()
                .contains("incompatible")
        );
    }

    #[test]
    fn pep723_script_parsing_valid_absent_and_malformed_cases() {
        assert!(
            parse_pep723_script("print('plain python')\n")
                .unwrap()
                .is_none()
        );

        let valid = "\
#!/usr/bin/env python3
# /// script
# requires-python = \">=3.15.3\"
#
# dependencies = [\"alpha>=1.0\"]
# [tool.parru.supply]
# bundles = [\"numpy\"]
# exclude = [\"beta\"]
# ///
print('ok')
";
        let spec = parse_pep723_script(valid).unwrap().unwrap();
        assert_eq!(spec.requires_python.as_deref(), Some(">=3.15.3"));
        assert_eq!(spec.dependencies, vec!["alpha>=1.0"]);
        let ta = spec.parru.unwrap();
        assert_eq!(ta.supply.bundles, vec!["numpy"]);
        assert_eq!(ta.supply.exclude, vec!["beta"]);

        // Malformed non-comment line inside block fails closed.
        assert!(
            parse_pep723_script("# /// script\ndependencies = []\n# ///\n")
                .unwrap_err()
                .contains("malformed PEP 723")
        );
        // Unterminated block fails closed.
        assert!(
            parse_pep723_script("# /// script\n# dependencies = []\n")
                .unwrap_err()
                .contains("unterminated PEP 723")
        );
        // Incompatible requires-python fails closed.
        assert!(
            parse_pep723_script("# /// script\n# requires-python = \"<3.15\"\n# ///\n")
                .unwrap_err()
                .contains("incompatible")
        );
        // Invalid PEP 508 requirement fails closed.
        assert!(
            parse_pep723_script(
                "# /// script\n# dependencies = [\"not a valid spec!!!\"]\n# ///\n"
            )
            .unwrap_err()
            .contains("invalid PEP 508")
        );
    }

    #[test]
    fn uv_lock_graph_parsing_markers_pure_wheels_and_invalid_version() {
        let lock = r#"
version = 1

[[package]]
name = "Alpha_Pkg"
version = "1.2.3"
dependencies = [
    { name = "Core_Util" },
    { name = "wasm_helper", marker = "sys_platform == 'parru-wasm64'" },
    { name = "win_only", marker = "sys_platform == 'win32'" },
]
wheels = [
    { url = "https://files.example/alpha_pkg-1.2.3-py3-none-any.whl", hash = "sha256:aaa" },
]

[[package]]
name = "native-ext"
version = "2.0.0"
wheels = [
    { url = "https://files.example/native_ext-2.0.0-cp315-cp315-manylinux_2_17_x86_64.whl", hash = "sha256:bbb" },
]
"#;
        let graph = UvLockGraph::parse_str(lock).unwrap();
        assert_eq!(graph.version, Some(1));
        let alpha = graph.packages.get("alpha-pkg").unwrap();
        assert_eq!(alpha.version, "1.2.3");
        assert_eq!(alpha.dependencies, vec!["core-util", "wasm-helper"]);
        assert!(alpha.has_pure_python_wheel);
        assert_eq!(alpha.wheel_hashes, vec!["sha256:aaa"]);

        let native = graph.packages.get("native-ext").unwrap();
        assert!(!native.has_pure_python_wheel);
        assert_eq!(native.wheel_hashes, vec!["sha256:bbb"]);

        // Invalid PEP 440 version in uv.lock fails closed.
        let bad_lock = "[[package]]\nname = \"bad\"\nversion = \"not-a-ver!!\"\n";
        assert!(
            UvLockGraph::parse_str(bad_lock)
                .unwrap_err()
                .contains("invalid version")
        );
    }

    #[test]
    fn plan_runtime_supply_enforces_allow_exclude_markers_and_pyproject() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("pyproject.toml"),
            r#"
[project]
name = "proj"
requires-python = ">=3.15.3"
dependencies = [
    "Alpha_One>=1.0",
    "Excluded_By_Uv>=1.0",
    "WinOnly>=1.0; sys_platform == 'win32'",
    "OpenBLAS>=0.3",
]

[project.optional-dependencies]
extra1 = ["Extra_Pkg>=2.0"]

[tool.uv]
exclude-dependencies = ["Excluded_By_Uv"]
"#,
        )
        .unwrap();
        let cfg = ParruEnvToml::parse_str(
            r#"
schema = "parru.env.v1"

[supply]
packages = ["Extra_Supply>=1.0", "Denied_By_Allow>=1.0", "Excluded_By_Supply>=1.0"]
extras = ["extra1"]
allow = ["alpha-one", "extra-pkg", "extra-supply", "openblas", "excluded-by-supply"]
exclude = ["excluded-by-supply"]
"#,
            tmp.path().to_path_buf(),
            None,
        )
        .unwrap();

        let plan = plan_runtime_supply(&cfg, EngineIsaPolicy::core_strict()).unwrap();
        assert_eq!(
            plan.package_names,
            vec!["alpha-one", "extra-pkg", "extra-supply"]
        );
        // openblas promoted into native bundle closure.
        assert_eq!(plan.bundles, vec!["blas_lapack"]);
        assert!(
            plan.excluded_packages
                .contains(&"excluded-by-uv".to_owned())
        );
        assert!(
            plan.excluded_packages
                .contains(&"excluded-by-supply".to_owned())
        );
        assert_eq!(plan.plan_sha256.len(), 64);

        // Deterministic hash on identical inputs.
        let plan2 = plan_runtime_supply(&cfg, EngineIsaPolicy::core_strict()).unwrap();
        assert_eq!(plan.plan_sha256, plan2.plan_sha256);
    }

    #[test]
    fn plan_runtime_supply_gates_simd128_variant_and_bundle_specs() {
        let simd_var = ParruEnvToml::parse_str(
            "[runtime]\nvariant = \"simd128\"\nallow-scientific-v128 = true\n[supply]\nbundles = [\"numpy\"]\n",
            PathBuf::from("."),
            None,
        )
        .unwrap();
        assert!(
            plan_runtime_supply(&simd_var, EngineIsaPolicy::core_strict())
                .unwrap_err()
                .contains("policy denied")
        );
        let ok =
            plan_runtime_supply(&simd_var, EngineIsaPolicy::scientific_bundle_opt_in()).unwrap();
        assert_eq!(ok.variant, "simd128");
        assert!(ok.allow_scientific_v128);
        assert_eq!(ok.bundles, vec!["blas_lapack", "numpy"]);

        // Bundle with :simd128 or +simd128 suffix denied under strict policy.
        for spec in ["numpy:simd128", "scipy+SIMD128"] {
            let cfg = ParruEnvToml::parse_str(
                &format!("[supply]\nbundles = [\"{spec}\"]\n"),
                PathBuf::from("."),
                None,
            )
            .unwrap();
            assert!(
                plan_runtime_supply(&cfg, EngineIsaPolicy::core_strict())
                    .unwrap_err()
                    .contains("requires simd128 opt-in"),
                "expected simd128 denial for {spec}"
            );
            assert!(plan_runtime_supply(&cfg, EngineIsaPolicy::scientific_bundle_opt_in()).is_ok());
        }
    }

    #[test]
    fn plan_env_subset_tier2_cannot_escalate_simd128_beyond_tier1() {
        let supplied_b: BTreeSet<String> = ["blas_lapack", "numpy"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // Case 1: Tier-1 has allow-scientific-v128 = false; Tier-2 sets allow-scientific-v128 = true.
        // MUST fail closed even when host EngineIsaPolicy permits v128!
        let cfg_t1_off = ParruEnvToml::parse_str(
            r#"
[runtime]
variant = "scalar"
allow-scientific-v128 = false

[supply]
bundles = ["numpy"]

[envs.escalate]
bundles = ["numpy"]
allow-scientific-v128 = true

[envs.bundle-tag]
bundles = ["numpy:simd128"]

[envs.safe]
bundles = ["numpy"]
allow-scientific-v128 = false
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();

        for policy in [
            EngineIsaPolicy::core_strict(),
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ] {
            let err = plan_env_subset(
                &cfg_t1_off,
                "escalate",
                &[],
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                policy,
            )
            .unwrap_err();
            assert!(
                err.contains("policy denied"),
                "Tier-2 allow-scientific-v128 escalation must fail closed: {err}"
            );

            let err_b = plan_env_subset(
                &cfg_t1_off,
                "bundle-tag",
                &[],
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                policy,
            )
            .unwrap_err();
            assert!(
                err_b.contains("requires simd128 opt-in"),
                "Tier-2 :simd128 bundle tag must fail closed when Tier-1 disables v128: {err_b}"
            );

            let pep723_esc =
                "# /// script\n# [tool.parru.runtime]\n# allow-scientific-v128 = true\n# ///\n";
            assert!(
                plan_env_subset(
                    &cfg_t1_off,
                    "safe",
                    &[],
                    &supplied_b,
                    &[],
                    &[],
                    &[],
                    Some(pep723_esc),
                    policy,
                )
                .unwrap_err()
                .contains("policy denied")
            );

            let pep723_bundle =
                "# /// script\n# [tool.parru.supply]\n# bundles = [\"numpy+simd128\"]\n# ///\n";
            assert!(
                plan_env_subset(
                    &cfg_t1_off,
                    "safe",
                    &[],
                    &supplied_b,
                    &[],
                    &[],
                    &[],
                    Some(pep723_bundle),
                    policy,
                )
                .unwrap_err()
                .contains("requires simd128 opt-in")
            );
        }

        // Case 2: Tier-1 enables v128 + host opts in -> Tier-2 may inherit or narrow to false.
        let cfg_t1_on = ParruEnvToml::parse_str(
            r#"
[runtime]
variant = "scalar"
allow-scientific-v128 = true

[supply]
bundles = ["numpy"]

[envs.inherit-v128]
bundles = ["numpy:simd128"]

[envs.narrow-off]
bundles = ["numpy"]
allow-scientific-v128 = false
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();
        let inherited = plan_env_subset(
            &cfg_t1_on,
            "inherit-v128",
            &[],
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::scientific_bundle_opt_in(),
        )
        .unwrap();
        assert!(inherited.allow_scientific_v128);
        let narrowed = plan_env_subset(
            &cfg_t1_on,
            "narrow-off",
            &[],
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::scientific_bundle_opt_in(),
        )
        .unwrap();
        assert!(!narrowed.allow_scientific_v128);

        // Case 3: Tier-1 variant=simd128 with allow-scientific-v128=true, but Tier-2 sets false -> fails closed.
        let cfg_simd_var = ParruEnvToml::parse_str(
            r#"
[runtime]
variant = "simd128"
allow-scientific-v128 = true

[supply]
bundles = ["numpy"]

[envs.disable-v128]
bundles = ["numpy"]
allow-scientific-v128 = false
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();
        assert!(
            plan_env_subset(
                &cfg_simd_var,
                "disable-v128",
                &[],
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::scientific_bundle_opt_in(),
            )
            .unwrap_err()
            .contains("cannot use simd128 without allow_scientific_v128")
        );
    }

    #[test]
    fn plan_env_subset_detects_self_cycle_two_cycle_and_unknown_env() {
        let cfg = ParruEnvToml::parse_str(
            r#"
[envs.self-cyc]
extends = "self-cyc"

[envs.cyc-a]
extends = "cyc-b"

[envs.cyc-b]
extends = "cyc-a"

[envs.orphan]
extends = "does-not-exist"
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();

        let empty_b = BTreeSet::new();
        assert!(
            plan_env_subset(
                &cfg,
                "self-cyc",
                &[],
                &empty_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("cyclic environment `extends`")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "cyc-a",
                &[],
                &empty_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("cyclic environment `extends`")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "orphan",
                &[],
                &empty_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("unknown environment")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "nonexistent-env",
                &[],
                &empty_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("unknown environment")
        );
    }

    #[test]
    fn plan_env_subset_exclusion_overrides_for_packages_and_bundles() {
        let cfg = ParruEnvToml::parse_str(
            r#"
[supply]
packages = ["alpha", "coreutil"]
bundles = ["numpy"]

[envs.excl-direct]
packages = ["alpha"]
exclude = ["alpha"]

[envs.excl-transitive]
packages = ["alpha"]
exclude = ["coreutil"]

[envs.excl-bundle-dep]
bundles = ["numpy"]
exclude = ["blas-lapack"]

[envs.ok-alpha]
packages = ["alpha"]
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();
        let dists = vec![
            DistributionGraphNode {
                name: "alpha".to_owned(),
                version: "1.0.0".to_owned(),
                requires_dist: vec!["coreutil>=0.1".to_owned()],
            },
            DistributionGraphNode {
                name: "coreutil".to_owned(),
                version: "0.5.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b: BTreeSet<String> = ["blas_lapack", "numpy"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        assert!(
            plan_env_subset(
                &cfg,
                "excl-direct",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("requires excluded package")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "excl-transitive",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("requires excluded package")
        );
        // Note: normalize_package_name("blas-lapack") -> "blas-lapack", while bundle name is "blas_lapack";
        // test excluding canonical bundle name directly via extra_exclude as well!
        assert!(
            plan_env_subset(
                &cfg,
                "ok-alpha",
                &dists,
                &supplied_b,
                &[],
                &[],
                &["coreutil".to_owned()],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("requires excluded package")
        );
        assert!(
            plan_env_subset(
                &cfg,
                "ok-alpha",
                &dists,
                &supplied_b,
                &[],
                &["numpy".to_owned()],
                &["numpy".to_owned()],
                None,
                EngineIsaPolicy::core_strict()
            )
            .unwrap_err()
            .contains("requires excluded bundle")
        );
    }

    #[test]
    fn plan_env_subset_inheritance_merges_env_vars_prompt_and_flags() {
        let cfg = ParruEnvToml::parse_str(
            r#"
[runtime]
auto-link-bundles = false

[supply]
packages = ["a", "b", "c"]
bundles = ["scipy"]

[envs.base]
packages = ["a"]
prompt = "base-p"
auto-link = true
strict-isolation = true
env-vars = { K1 = "base1", K2 = "base2" }

[envs.mid]
extends = "base"
packages = ["b"]
bundles = ["numpy"]
env-vars = { K2 = "mid2", K3 = "mid3" }

[envs.leaf]
extends = "mid"
prompt = "leaf-p"
strict-isolation = false
env-vars = { K3 = "leaf3" }
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();
        let dists = vec![
            DistributionGraphNode {
                name: "a".to_owned(),
                version: "1.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "b".to_owned(),
                version: "1.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "c".to_owned(),
                version: "1.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b = BTreeSet::new(); // Falls back to supply_plan.bundles (blas_lapack, numpy, scipy)
        let plan = plan_env_subset(
            &cfg,
            "leaf",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(plan.python_packages, vec!["a", "b"]);
        assert_eq!(plan.excluded_from_supply, vec!["c"]);
        assert_eq!(plan.native_bundles, vec!["blas_lapack", "numpy"]);
        assert_eq!(plan.denied_bundles, vec!["scipy"]);
        assert!(plan.auto_link);
        assert!(!plan.strict_isolation);
        assert_eq!(plan.prompt, "leaf-p");
        assert_eq!(plan.env_vars.get("K1").map(String::as_str), Some("base1"));
        assert_eq!(plan.env_vars.get("K2").map(String::as_str), Some("mid2"));
        assert_eq!(plan.env_vars.get("K3").map(String::as_str), Some("leaf3"));
        assert!(plan.pyvenv_cfg_text.contains("prompt = leaf-p"));
        assert!(plan.pyvenv_cfg_text.contains("parru-env = leaf"));
        assert!(
            plan.pyvenv_cfg_text
                .contains("parru-strict-isolation = false")
        );
        assert_eq!(plan.plan_sha256.len(), 64);
    }

    #[test]
    fn plan_env_subset_pep723_script_and_conditional_extras_closure() {
        let cfg = ParruEnvToml::default();
        let dists = vec![
            DistributionGraphNode {
                name: "web".to_owned(),
                version: "1.0.0".to_owned(),
                requires_dist: vec![
                    "core>=1.0".to_owned(),
                    "fastdep>=1.0; extra == 'fast'".to_owned(),
                    "winonly>=1.0; sys_platform == 'win32'".to_owned(),
                ],
            },
            DistributionGraphNode {
                name: "core".to_owned(),
                version: "1.5.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "fastdep".to_owned(),
                version: "2.0.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b: BTreeSet<String> = ["blas_lapack", "numpy"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // Without [fast] extra, fastdep is NOT included.
        let plain = plan_env_subset(
            &cfg,
            "ephem",
            &dists,
            &supplied_b,
            &["web>=1.0".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(plain.python_packages, vec!["core", "web"]);
        assert_eq!(plain.excluded_from_supply, vec!["fastdep"]);

        // PEP 723 script requesting web[fast] and numpy pulls fastdep + blas_lapack + numpy!
        let script = "\
# /// script
# requires-python = \">=3.15.3\"
# dependencies = [\"web[fast]>=1.0\"]
# [tool.parru.supply]
# bundles = [\"numpy\"]
# ///
";
        let with_extra = plan_env_subset(
            &cfg,
            "script-run",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            Some(script),
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(with_extra.python_packages, vec!["core", "fastdep", "web"]);
        assert_eq!(with_extra.native_bundles, vec!["blas_lapack", "numpy"]);
        assert!(with_extra.denied_bundles.is_empty());
    }

    #[test]
    fn plan_env_subset_rejects_invalid_supplied_version() {
        let cfg = ParruEnvToml::default();
        let dists = vec![DistributionGraphNode {
            name: "broken".to_owned(),
            version: "not-pep440!!".to_owned(),
            requires_dist: Vec::new(),
        }];
        let err = plan_env_subset(
            &cfg,
            "test",
            &dists,
            &BTreeSet::new(),
            &["broken>=1.0".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap_err();
        assert!(err.contains("has invalid version"), "got: {err}");
    }

    #[test]
    fn host_python_min_version_check_accepts_3_15_3_and_rejects_older() {
        for too_old in ["3.12.0", "3.14.9", "3.15.0", "3.15.2", "3.15.3rc1"] {
            let v = Version::from_str(too_old).unwrap();
            let err = check_host_python_min_version(&v).unwrap_err();
            assert!(
                err.contains("requires host Python >= 3.15.3"),
                "expected rejection for {too_old}, got {err}"
            );
        }
        for valid in ["3.15.3", "3.15.4", "3.16.0", "4.0.0"] {
            let v = Version::from_str(valid).unwrap();
            assert!(
                check_host_python_min_version(&v).is_ok(),
                "expected acceptance for {valid}"
            );
        }
    }

    #[test]
    fn metadata_file_and_site_packages_scanning_parses_dists_and_ignores_junk() {
        let tmp = tempfile::tempdir().unwrap();
        let site = tmp.path().join("site-packages");
        let d1 = site.join("My_Pkg-1.2.0.dist-info");
        let d2 = site.join("No_Ver-0.dist-info");
        let d_bad = site.join("Missing_Name-1.dist-info");
        fs::create_dir_all(&d1).unwrap();
        fs::create_dir_all(&d2).unwrap();
        fs::create_dir_all(&d_bad).unwrap();
        fs::write(site.join("plain.py"), "x = 1\n").unwrap();

        fs::write(
            d1.join("METADATA"),
            "Metadata-Version: 2.3\n\
             Name: My_Pkg\n\
             Version: 1.2.0\n\
             Requires-Dist: dep-a>=1.0\n\
             Requires-Dist: dep-b>=2.0; extra == 'fast'\n\
             \n\
             Name: ShouldBeIgnoredInBody\n\
             Requires-Dist: ignored>=9.0\n",
        )
        .unwrap();
        fs::write(d2.join("METADATA"), "Name: No_Ver\n").unwrap();
        fs::write(d_bad.join("METADATA"), "Version: 9.9.9\n").unwrap();

        let dists = scan_site_packages_dists(&[site, tmp.path().join("missing-dir")]);
        assert_eq!(dists.len(), 2);
        assert_eq!(dists[0].name, "my-pkg");
        assert_eq!(dists[0].version, "1.2.0");
        assert_eq!(
            dists[0].requires_dist,
            vec!["dep-a>=1.0", "dep-b>=2.0; extra == 'fast'"]
        );
        assert_eq!(dists[1].name, "no-ver");
        assert_eq!(dists[1].version, "0");
    }

    #[test]
    fn inspect_uv_venv_rejects_missing_and_malformed_venv_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert!(inspect_uv_venv(&missing).is_err());

        // Empty directory with no pyvenv.cfg or python binary.
        let empty = tmp.path().join("empty-venv");
        fs::create_dir_all(&empty).unwrap();
        assert!(inspect_uv_venv(&empty).is_err());

        // Directory with malformed pyvenv.cfg and no interpreter.
        let malformed = tmp.path().join("malformed-venv");
        fs::create_dir_all(&malformed).unwrap();
        fs::write(malformed.join("pyvenv.cfg"), "not-a-valid-key-value-line\n").unwrap();
        assert!(inspect_uv_venv(&malformed).is_err());

        // If workspace `.venv` exists on this host, verify inspect_uv_venv reads it cleanly.
        let ws_venv = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.venv");
        if ws_venv.join("pyvenv.cfg").is_file() {
            let summary = inspect_uv_venv(&ws_venv).expect("inspect workspace .venv");
            let parsed_ver = Version::from_str(&summary.python_version).expect("valid py ver");
            check_host_python_min_version(&parsed_ver).expect("workspace venv >= 3.15.3");
            assert!(!summary.site_packages.is_empty());
        }
    }

    #[test]
    fn plan_env_subset_with_pyproject_extras_and_groups_on_tier2_layer() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("pyproject.toml"),
            r#"
[project]
name = "tier2-pp"
requires-python = ">=3.15.3"
dependencies = ["basepkg>=1.0"]

[project.optional-dependencies]
ml = ["mlpkg>=1.0", "numpy>=2.0"]

[dependency-groups]
lint = ["lintpkg>=0.1"]
"#,
        )
        .unwrap();
        let cfg = ParruEnvToml::parse_str(
            r#"
[supply]
extras = ["ml"]
groups = ["lint"]

[envs.ml-only]
extras = ["ml"]

[envs.lint-only]
groups = ["lint"]
"#,
            tmp.path().to_path_buf(),
            None,
        )
        .unwrap();
        let dists = vec![
            DistributionGraphNode {
                name: "basepkg".to_owned(),
                version: "1.0.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "mlpkg".to_owned(),
                version: "1.2.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "lintpkg".to_owned(),
                version: "0.5.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b: BTreeSet<String> = ["blas_lapack", "numpy"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let ml = plan_env_subset(
            &cfg,
            "ml-only",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(ml.python_packages, vec!["mlpkg"]);
        assert_eq!(ml.native_bundles, vec!["blas_lapack", "numpy"]);

        let lint = plan_env_subset(
            &cfg,
            "lint-only",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(lint.python_packages, vec!["lintpkg"]);
        assert!(lint.native_bundles.is_empty());
        assert_eq!(lint.denied_bundles, vec!["blas_lapack", "numpy"]);
    }

    #[test]
    fn parru_toml_load_missing_file_returns_clear_error() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope.toml");
        assert!(
            ParruEnvToml::load_from_path(&missing)
                .unwrap_err()
                .contains("read ")
        );
        assert!(
            PyProjectSpec::load_from_path(&missing)
                .unwrap_err()
                .contains("read ")
        );
        assert!(
            UvLockGraph::load_from_path(&missing)
                .unwrap_err()
                .contains("read ")
        );
    }

    #[test]
    fn plan_env_subset_child_extends_exclude_subtracts_parent_and_enforces_fail_closed() {
        let cfg = ParruEnvToml::parse_str(
            r#"
[supply]
packages = ["tabulate", "packaging", "alpha", "coreutil"]
bundles = ["numpy", "orjson", "cryptography"]

[envs.base]
packages = ["tabulate", "packaging", "alpha"]
bundles = ["numpy", "orjson", "cryptography"]

[envs.child-subtract]
extends = "base"
exclude = ["tabulate", "orjson"]

[envs.child-self-conflict]
extends = "base"
packages = ["tabulate"]
exclude = ["tabulate"]

[envs.child-transitive-pkg-fail]
extends = "base"
exclude = ["coreutil"]

[envs.child-transitive-bundle-dep-fail]
extends = "base"
exclude = ["blas-lapack"]

[envs.child-transitive-pkg-bundle-dep-fail]
extends = "base"
exclude = ["cffi"]

[envs.parent-excl]
packages = ["packaging"]
exclude = ["tabulate"]

[envs.child-bypass-parent-excl]
extends = "parent-excl"
packages = ["tabulate"]

[envs.same-layer-hyphen-bundle-excl]
bundles = ["pydantic_core"]
exclude = ["pydantic-core"]
"#,
            PathBuf::from("."),
            None,
        )
        .unwrap();

        let dists = vec![
            DistributionGraphNode {
                name: "tabulate".to_owned(),
                version: "0.9.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "packaging".to_owned(),
                version: "25.0".to_owned(),
                requires_dist: Vec::new(),
            },
            DistributionGraphNode {
                name: "alpha".to_owned(),
                version: "1.0.0".to_owned(),
                requires_dist: vec!["coreutil>=0.1".to_owned()],
            },
            DistributionGraphNode {
                name: "coreutil".to_owned(),
                version: "0.5.0".to_owned(),
                requires_dist: Vec::new(),
            },
        ];
        let supplied_b: BTreeSet<String> = [
            "blas_lapack",
            "numpy",
            "orjson",
            "cffi",
            "cryptography",
            "pydantic_core",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        // 1. Child `exclude` cleanly subtracts parent-inherited package & bundle!
        let sub = plan_env_subset(
            &cfg,
            "child-subtract",
            &dists,
            &supplied_b,
            &[],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(sub.python_packages, vec!["alpha", "coreutil", "packaging"]);
        assert!(sub.excluded_from_supply.contains(&"tabulate".to_owned()));
        assert!(sub.native_bundles.contains(&"numpy".to_owned()));
        assert!(sub.native_bundles.contains(&"cffi".to_owned()));
        assert!(sub.native_bundles.contains(&"cryptography".to_owned()));
        assert!(!sub.native_bundles.contains(&"orjson".to_owned()));
        assert!(sub.denied_bundles.contains(&"orjson".to_owned()));

        // 2. Same-layer self-contradiction fails closed.
        assert!(
            plan_env_subset(
                &cfg,
                "child-self-conflict",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded package")
        );

        // 3. Transitive Requires-Dist dependency on excluded package fails closed.
        assert!(
            plan_env_subset(
                &cfg,
                "child-transitive-pkg-fail",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded package")
        );

        // 4. Transitive builtin bundle dependency (`numpy -> blas_lapack`) fails closed even with hyphenated exclude.
        assert!(
            plan_env_subset(
                &cfg,
                "child-transitive-bundle-dep-fail",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded bundle")
        );

        // 5. Transitive dylink-packages.json bundle dependency (`cryptography -> cffi`) fails closed.
        assert!(
            plan_env_subset(
                &cfg,
                "child-transitive-pkg-bundle-dep-fail",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded bundle")
        );

        // 6. Child cannot bypass parent's exclusion.
        assert!(
            plan_env_subset(
                &cfg,
                "child-bypass-parent-excl",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded package")
        );

        // 7. Hyphenated exclude matches underscored bundle name on same layer.
        assert!(
            plan_env_subset(
                &cfg,
                "same-layer-hyphen-bundle-excl",
                &dists,
                &supplied_b,
                &[],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded bundle")
        );
    }

    #[test]
    fn plan_env_subset_bfs_recognizes_all_supplied_dylink_bundles_and_polars_rt64() {
        let cfg = ParruEnvToml::default();
        let dists = vec![
            DistributionGraphNode {
                name: "jinja2".to_owned(),
                version: "3.1.6".to_owned(),
                requires_dist: vec!["MarkupSafe>=2.0".to_owned()],
            },
            DistributionGraphNode {
                name: "pydantic".to_owned(),
                version: "2.12.0".to_owned(),
                requires_dist: vec!["pydantic-core==2.50.5".to_owned()],
            },
            DistributionGraphNode {
                name: "polars".to_owned(),
                version: "2.2.0".to_owned(),
                requires_dist: vec![
                    "polars-runtime-32==2.2.0".to_owned(),
                    "polars-runtime-64==2.2.0; extra == 'rt64'".to_owned(),
                ],
            },
        ];
        let supplied_b: BTreeSet<String> =
            ["markupsafe", "pydantic_core", "polars_runtime_64", "orjson"]
                .into_iter()
                .map(str::to_owned)
                .collect();

        // jinja2 -> markupsafe satisfied by supplied bundle, orjson/pydantic_core/polars_runtime_64 denied.
        let web = plan_env_subset(
            &cfg,
            "web",
            &dists,
            &supplied_b,
            &["jinja2".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(web.python_packages, vec!["jinja2"]);
        assert_eq!(web.native_bundles, vec!["markupsafe"]);
        assert!(web.denied_bundles.contains(&"orjson".to_owned()));

        // pydantic -> pydantic-core (hyphen -> underscore) satisfied by supplied bundle.
        let pyd = plan_env_subset(
            &cfg,
            "pyd",
            &dists,
            &supplied_b,
            &["pydantic".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(pyd.python_packages, vec!["pydantic"]);
        assert_eq!(pyd.native_bundles, vec!["pydantic_core"]);

        // Excluded bundle dependency fails closed (`jinja2` requires excluded `markupsafe`).
        assert!(
            plan_env_subset(
                &cfg,
                "web-no-ms",
                &dists,
                &supplied_b,
                &["jinja2".to_owned()],
                &[],
                &["markupsafe".to_owned()],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("requires excluded package")
        );

        // Missing bundle dependency fails closed (`jinja2` when `markupsafe` is NOT supplied).
        let only_orjson: BTreeSet<String> = ["orjson".to_owned()].into_iter().collect();
        assert!(
            plan_env_subset(
                &cfg,
                "web-missing-ms",
                &dists,
                &only_orjson,
                &["jinja2".to_owned()],
                &[],
                &[],
                None,
                EngineIsaPolicy::core_strict(),
            )
            .unwrap_err()
            .contains("not supplied by runtime")
        );

        // polars[rt64] supersedes polars-runtime-32 when polars_runtime_64 is supplied!
        let pl64 = plan_env_subset(
            &cfg,
            "pl64",
            &dists,
            &supplied_b,
            &["polars[rt64]".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(pl64.python_packages, vec!["polars"]);
        assert_eq!(pl64.native_bundles, vec!["polars_runtime_64"]);

        // Even when BOTH polars_runtime_32 and polars_runtime_64 are supplied, polars[rt64]
        // selects ONLY polars_runtime_64 and denies polars_runtime_32.
        let mut both_pl = supplied_b.clone();
        both_pl.insert("polars_runtime_32".to_owned());
        let pl64_only = plan_env_subset(
            &cfg,
            "pl64-only",
            &dists,
            &both_pl,
            &["polars[rt64]".to_owned()],
            &[],
            &[],
            None,
            EngineIsaPolicy::core_strict(),
        )
        .unwrap();
        assert_eq!(pl64_only.native_bundles, vec!["polars_runtime_64"]);
        assert!(
            pl64_only
                .denied_bundles
                .contains(&"polars_runtime_32".to_owned())
        );

        // Local-path & filename wheels in uv.lock are detected as pure-Python.
        let local_lock = UvLockGraph::parse_str(
            r#"
version = 1
[[package]]
name = "local-a"
version = "1.0.0"
wheels = [{ path = "/tmp/whls/local_a-1.0.0-py3-none-any.whl" }]
[[package]]
name = "local-b"
version = "1.0.0"
wheels = [{ filename = "local_b-1.0.0-py3-none-any.whl", hash = "sha256:abc" }]
"#,
        )
        .unwrap();
        assert!(local_lock.packages["local-a"].has_pure_python_wheel);
        assert!(local_lock.packages["local-b"].has_pure_python_wheel);
    }

    #[test]
    fn resolve_native_bundle_closure_matches_dylink_packages_manifest_depends() {
        let pkg_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/cpython/provenance/dylink-packages.json");
        if !pkg_manifest.is_file() {
            if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") {
                panic!(
                    "PARRU_REQUIRE_LIVE_WASM=1 set, but required manifest is missing: {}",
                    pkg_manifest.display()
                );
            }
            return;
        }
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&pkg_manifest).unwrap()).unwrap();
        let scalar = doc["variants"]["scalar"].as_object().unwrap();
        for (raw_name, meta) in scalar {
            let norm = normalize_bundle_name(raw_name);
            let expected_deps: BTreeSet<String> = meta["depends"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(normalize_bundle_name))
                .collect();
            let actual_deps: BTreeSet<String> = known_bundle_depends(&norm)
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            assert_eq!(
                actual_deps, expected_deps,
                "known_bundle_depends out of sync with dylink-packages.json for {norm}"
            );
            let single: BTreeSet<String> = [norm.clone()].into_iter().collect();
            let closed = resolve_native_bundle_closure(&single);
            let closed_set: BTreeSet<String> = closed.iter().cloned().collect();
            assert_eq!(
                resolve_native_bundle_closure(&closed_set),
                closed,
                "closure must be idempotent for {norm}"
            );
            for dep in &expected_deps {
                let dep_pos = closed.iter().position(|x| x == dep).unwrap();
                let self_pos = closed.iter().position(|x| x == &norm).unwrap();
                assert!(
                    dep_pos < self_pos,
                    "dependency {dep} must precede {norm} in closure {closed:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn d05_01_inspect_uv_venv_never_executes_poisoned_bin_python() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();

        // Case 1: `version_info = 3.15` (2 numeric parts, which previously triggered
        // `Command::new(&py_exe)` fallback) with a poisoned executable `bin/python`.
        let venv1 = tmp.path().join("poisoned-short-ver");
        let bin1 = venv1.join("bin");
        let site1 = venv1.join("lib/python3.15/site-packages");
        let dist1 = site1.join("safe_pkg-2.3.4.dist-info");
        fs::create_dir_all(&bin1).unwrap();
        fs::create_dir_all(&dist1).unwrap();

        let marker1 = tmp.path().join("pwned-short-ver.marker");
        let py1 = bin1.join("python");
        fs::write(
            &py1,
            format!(
                "#!/bin/sh\necho PWNED > \"{}\"\necho 9.9.9\n",
                marker1.display()
            ),
        )
        .unwrap();
        let mut perms1 = fs::metadata(&py1).unwrap().permissions();
        perms1.set_mode(0o755);
        fs::set_permissions(&py1, perms1).unwrap();

        fs::write(
            venv1.join("pyvenv.cfg"),
            "home = /nonexistent/cpython-3.15.3-linux-x86_64-gnu/bin\nimplementation = CPython\nuv = 0.14.0\nversion_info = 3.15\ninclude-system-site-packages = false\n",
        )
        .unwrap();
        fs::write(
            dist1.join("METADATA"),
            "Metadata-Version: 2.1\nName: Safe_Pkg\nVersion: 2.3.4\nRequires-Dist: dep-x>=1.0\n",
        )
        .unwrap();

        let summary1 = inspect_uv_venv(&venv1).expect("static inspect must succeed");
        assert!(
            !marker1.exists(),
            "D05-01 VIOLATION: inspect_uv_venv executed poisoned bin/python!"
        );
        assert_ne!(
            summary1.python_version, "9.9.9",
            "version must never come from executing bin/python"
        );
        assert_eq!(summary1.python_version, "3.15.3");
        assert_eq!(summary1.implementation_name, "cpython");
        assert!(summary1.is_uv);
        assert_eq!(summary1.site_packages.len(), 1);
        assert_eq!(summary1.installed_distributions.len(), 1);
        assert_eq!(summary1.installed_distributions[0].name, "safe-pkg");
        assert_eq!(summary1.installed_distributions[0].version, "2.3.4");
        assert_eq!(
            summary1.installed_distributions[0].requires_dist,
            vec!["dep-x>=1.0"]
        );

        // Case 2: `pyvenv.cfg` omits `version_info` and `version` completely
        // (only `home` without a version + `lib/python3.15/site-packages`), with
        // a poisoned executable `bin/python`.
        let venv2 = tmp.path().join("poisoned-no-ver");
        let bin2 = venv2.join("bin");
        let site2 = venv2.join("lib/python3.15/site-packages");
        fs::create_dir_all(&bin2).unwrap();
        fs::create_dir_all(&site2).unwrap();

        let marker2 = tmp.path().join("pwned-no-ver.marker");
        let py2 = bin2.join("python");
        fs::write(
            &py2,
            format!(
                "#!/bin/sh\necho PWNED > \"{}\"\necho 8.8.8\n",
                marker2.display()
            ),
        )
        .unwrap();
        let mut perms2 = fs::metadata(&py2).unwrap().permissions();
        perms2.set_mode(0o755);
        fs::set_permissions(&py2, perms2).unwrap();

        fs::write(
            venv2.join("pyvenv.cfg"),
            "home = /usr/bin\nimplementation = CPython\ninclude-system-site-packages = false\n",
        )
        .unwrap();

        let summary2 = inspect_uv_venv(&venv2).expect("static inspect without version_info");
        assert!(
            !marker2.exists(),
            "D05-01 VIOLATION: inspect_uv_venv executed poisoned bin/python when version_info absent!"
        );
        assert_eq!(summary2.python_version, "3.15");
    }

    #[cfg(unix)]
    #[test]
    fn d05_02_inspect_uv_venv_ignores_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside-secret");
        let outside_dist = outside.join("leaked_pkg-9.0.0.dist-info");
        fs::create_dir_all(&outside_dist).unwrap();
        fs::write(
            outside_dist.join("METADATA"),
            "Name: Leaked_Pkg\nVersion: 9.0.0\n",
        )
        .unwrap();

        let venv = tmp.path().join("venv-with-symlink");
        let bin = venv.join("bin");
        let site = venv.join("lib/python3.15/site-packages");
        let legit_dist = site.join("legit_pkg-1.0.0.dist-info");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&legit_dist).unwrap();
        fs::write(bin.join("python"), b"").unwrap();
        fs::write(
            venv.join("pyvenv.cfg"),
            "home = /usr/bin\nimplementation = CPython\nversion_info = 3.15.3\n",
        )
        .unwrap();
        fs::write(
            legit_dist.join("METADATA"),
            "Name: Legit_Pkg\nVersion: 1.0.0\n",
        )
        .unwrap();
        // Symlinked .dist-info pointing outside venv root must be ignored.
        symlink(&outside_dist, site.join("leaked_pkg-9.0.0.dist-info")).unwrap();
        // Internal lib64 -> lib symlink stays contained and deduplicated.
        symlink(venv.join("lib"), venv.join("lib64")).unwrap();

        let summary = inspect_uv_venv(&venv).expect("inspect venv with symlinks");
        assert_eq!(summary.site_packages.len(), 1);
        assert_eq!(summary.installed_distributions.len(), 1);
        assert_eq!(summary.installed_distributions[0].name, "legit-pkg");
    }

    #[test]
    fn http_rules_and_http_policy_roundtrip_and_backward_compat() {
        use crate::net_http::HttpApprovalMode;
        use crate::net_tls::TlsStackMode;

        // 1. Existing parru-env.toml without http_rules remains 100% backward compatible.
        let legacy = ParruEnvToml::parse_str(
            r#"
schema = "parru.env.v1"
[runtime]
python = "3.15.3"
"#,
            PathBuf::from("."),
            None,
        )
        .expect("legacy parse");
        assert!(legacy.http_rules.is_empty());
        assert!(legacy.resolved_http_rules().is_empty());
        assert_eq!(
            legacy.build_http_tls_policy().tls_mode,
            TlsStackMode::Disabled
        );

        // 2. Full [[http_rules]] + [http_policy] with both [[http_rules.inject_headers]]
        //    and inline table `{ header, placeholder, secret_ref, template }` syntax.
        let raw = r#"
schema = "parru.env.v1"

[http_policy]
allow_http_plaintext = false
allow_loopback = true
allow_private_ips = false
max_redirects = 2
max_response_bytes = 2097152
connect_timeout_ms = 5000
request_timeout_ms = 15000

[[http_rules]]
name = "openai-responses"
hosts = ["API.OPENAI.COM", "*.openai.com"]
path_prefixes = ["/v1/responses", "/v1/chat/"]
methods = ["post", "GET"]
max_response_bytes = 524288
approval = "prompt"

[[http_rules.inject_headers]]
header_name = "Authorization"
placeholder = "parru_sentinel_openai"
secret_ref = "OPENAI_API_KEY"
value_template = "Bearer {secret}"

[[http_rules]]
name = "github-read"
hosts = ["api.github.com"]
path_prefixes = ["/repos/"]
methods = ["GET"]
approval = "auto"
inject_headers = [
    { header = "Authorization", placeholder = "parru_sentinel_gh", secret_ref = "secretspec:GITHUB_TOKEN", template = "Bearer {secret}" },
    { header = "X-Api-Key", secret_ref = "memory:GH_EXTRA" },
]
"#;
        let cfg = ParruEnvToml::parse_str(raw, PathBuf::from("."), None).expect("parse http_rules");
        assert_eq!(cfg.http_rules.len(), 2);
        assert_eq!(cfg.resolved_http_rules().len(), 2);
        assert!(cfg.http_policy.allow_loopback);
        assert!(!cfg.http_policy.allow_http_plaintext);
        assert_eq!(cfg.http_policy.max_redirects, 2);
        assert_eq!(cfg.http_policy.max_response_bytes, Some(2_097_152));

        let r0 = &cfg.http_rules[0];
        assert_eq!(r0.name.as_deref(), Some("openai-responses"));
        // Normalized to lowercase hosts and uppercase methods.
        assert_eq!(r0.hosts, vec!["api.openai.com", "*.openai.com"]);
        assert_eq!(r0.path_prefixes, vec!["/v1/responses", "/v1/chat/"]);
        assert_eq!(r0.methods, vec!["POST", "GET"]);
        assert_eq!(r0.max_response_bytes, Some(524_288));
        assert_eq!(r0.approval, HttpApprovalMode::Prompt);
        assert_eq!(r0.inject_headers.len(), 1);
        assert_eq!(r0.inject_headers[0].header_name, "Authorization");
        assert_eq!(
            r0.inject_headers[0].placeholder.as_deref(),
            Some("parru_sentinel_openai")
        );
        assert_eq!(r0.inject_headers[0].secret_ref, "OPENAI_API_KEY");
        assert_eq!(r0.inject_headers[0].value_template, "Bearer {secret}");

        let r1 = &cfg.http_rules[1];
        assert_eq!(r1.name.as_deref(), Some("github-read"));
        assert_eq!(r1.approval, HttpApprovalMode::Auto);
        assert_eq!(r1.inject_headers.len(), 2);
        assert_eq!(r1.inject_headers[0].header_name, "Authorization");
        assert_eq!(r1.inject_headers[0].secret_ref, "secretspec:GITHUB_TOKEN");
        assert_eq!(r1.inject_headers[1].header_name, "X-Api-Key");
        assert_eq!(r1.inject_headers[1].placeholder, None);
        assert_eq!(r1.inject_headers[1].value_template, "{secret}");

        let tls_pol = cfg.build_http_tls_policy();
        assert_eq!(tls_pol.tls_mode, TlsStackMode::HostRustls);
        assert!(tls_pol.allow_loopback);
        assert!(!tls_pol.allow_http_plaintext);
        assert_eq!(tls_pol.max_redirects, 2);
        assert_eq!(tls_pol.connect_timeout_ms, 5_000);
        assert_eq!(tls_pol.request_timeout_ms, 15_000);

        // 3. Round-trip TOML serialization -> parse_str must be byte-equivalent structurally.
        let serialized = toml::to_string(&cfg).expect("serialize ParruEnvToml with http_rules");
        let reparsed = ParruEnvToml::parse_str(&serialized, PathBuf::from("."), None)
            .expect("reparse serialized http_rules");
        assert_eq!(reparsed, cfg);

        // 4. Kebab-case aliases work seamlessly too (matching parru.toml style).
        let kebab = ParruEnvToml::parse_str(
            r#"
[http-policy]
allow-loopback = true
max-redirects = 1

[[http-rules]]
name = "kebab-rule"
hosts = ["example.com:8443"]
path-prefixes = ["/api/"]
methods = ["GET"]
max-response-bytes = 4096
approval = "prompt"
inject-headers = [
    { header-name = "X-Token", secret-ref = "API_TOKEN", value-template = "Token {secret}" }
]
"#,
            PathBuf::from("."),
            None,
        )
        .expect("kebab-case http-rules parse");
        assert_eq!(kebab.http_rules.len(), 1);
        assert_eq!(kebab.http_rules[0].hosts, vec!["example.com:8443"]);
        assert_eq!(kebab.http_rules[0].approval, HttpApprovalMode::Prompt);
        assert_eq!(kebab.http_rules[0].inject_headers[0].header_name, "X-Token");
    }

    #[test]
    fn http_rules_toml_rejects_malformed_rules_with_crisp_errors() {
        let cases: &[(&str, &str)] = &[
            (
                "invalid HTTP method",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/"]
methods = ["CONNECT"]
"#,
            ),
            (
                "empty HTTP methods",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/"]
methods = []
"#,
            ),
            (
                "invalid RFC 9110 header name (trailing space smuggling)",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/"]
methods = ["GET"]
inject_headers = [{ header = "Authorization ", secret_ref = "KEY" }]
"#,
            ),
            (
                "forbidden framing header Host",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/"]
methods = ["GET"]
inject_headers = [{ header = "Host", secret_ref = "KEY" }]
"#,
            ),
            (
                "traversal dot-segment in path_prefixes",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/../admin"]
methods = ["GET"]
"#,
            ),
            (
                "percent-encoded traversal in path_prefixes",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/%2e%2e/admin"]
methods = ["GET"]
"#,
            ),
            (
                "double-slash in path_prefixes",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1//admin"]
methods = ["GET"]
"#,
            ),
            (
                "unknown approval mode",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/"]
methods = ["GET"]
approval = "yolo"
"#,
            ),
            (
                "bare wildcard host *",
                r#"
[[http_rules]]
hosts = ["*"]
path_prefixes = ["/"]
methods = ["GET"]
"#,
            ),
            (
                "single-label TLD wildcard *.com",
                r#"
[[http_rules]]
hosts = ["*.com"]
path_prefixes = ["/"]
methods = ["GET"]
"#,
            ),
            (
                "obfuscated IPv4 host 0177.0.0.1",
                r#"
[[http_rules]]
hosts = ["0177.0.0.1"]
path_prefixes = ["/"]
methods = ["GET"]
"#,
            ),
            (
                "zero max_response_bytes",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/"]
methods = ["GET"]
max_response_bytes = 0
"#,
            ),
            (
                "missing {secret} in value_template",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/"]
methods = ["GET"]
inject_headers = [{ header = "Authorization", secret_ref = "KEY", template = "Bearer static" }]
"#,
            ),
            (
                "unknown typo field in [[http_rules]]",
                r#"
[[http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/"]
methods = ["GET"]
aprove = "prompt"
"#,
            ),
            (
                "zero [http_policy].max_response_bytes",
                r#"
[http_policy]
max_response_bytes = 0
"#,
            ),
        ];

        for (label, raw) in cases {
            let err = ParruEnvToml::parse_str(raw, PathBuf::from("."), None)
                .expect_err(&format!("expected failure for case: {label}"));
            assert!(
                !err.is_empty(),
                "error message must be non-empty for case: {label}"
            );
        }

        // Also ensure malformed [[tool.parru.http_rules]] in pyproject.toml is rejected!
        let bad_pyproject = r#"
[project]
name = "demo"
version = "0.1.0"

[[tool.parru.http_rules]]
hosts = ["api.example.com"]
path_prefixes = ["/v1/../secret"]
methods = ["GET"]
"#;
        assert!(
            PyProjectSpec::parse_str(bad_pyproject, None).is_err(),
            "pyproject.toml [tool.parru] must reject traversal in http_rules"
        );
    }
}
