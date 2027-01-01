//! Host-side secret boundary, opaque handles, and streaming output redaction.
//!
//! This module wires Parru's host-side secret boundary directly to real
//! `secretspec = "=0.22.0"` (`default-features = false`):
//!
//! - [`SecretSpecProvider`] loads declarative `secretspec.toml` manifests (or
//!   Rust-built [`secretspec::Spec`]s) with configured providers/profiles/scopes
//!   and resolves inline secret bytes strictly on the host via
//!   [`secretspec::Secrets::resolve_named_bytes_read_only`] without leaking
//!   plaintext or provider credentials in `Debug` or error messages.
//! - Secrets stay on the host by default; guests receive only opaque
//!   [`SecretHandle`] tokens and metadata descriptors.
//! - Host-mediated actions (HTTP header injection and template rendering)
//!   substitute secret bytes strictly on the host while rejecting CRLF/NUL
//!   header splitting and second-order template expansion.
//! - Direct guest byte reads via [`SecretVault::resolve_named_bytes_read_only`]
//!   and [`SecretVault::resolve_handle_bytes_read_only`] fail closed unless
//!   explicitly opted in per secret in [`SecretPolicy`].
//! - All host-captured guest `stdout`/`stderr` bytes stream through a
//!   chunk-boundary-safe [`RedactionStream`] backed directly by
//!   `secretspec 0.22`'s [`secretspec::Redactor`] and
//!   [`secretspec::RedactionStream`] (supporting [`RedactionStream::end_region`]
//!   so warm `Store` turns can reuse a single redaction stream across regions
//!   without leaking secrets split across chunk boundaries).
//! - [`InMemorySecretProvider`] remains available for fast deterministic unit
//!   tests and programmatic host embedding.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
    fmt, io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::io::AsyncWrite;
use zeroize::Zeroize;

/// Replacement token emitted by [`RedactionStream`] for every matched secret.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
/// Byte form of [`REDACTED_PLACEHOLDER`].
pub const REDACTED_BYTES: &[u8] = REDACTED_PLACEHOLDER.as_bytes();

const HEADER_SECRET_PLACEHOLDER: &str = "{{secret}}";
const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_PROFILE_LEN: usize = 64;
const MAX_HEADER_NAME_LEN: usize = 128;

fn zeroize_slice(bytes: &mut [u8]) {
    bytes.zeroize();
}

fn zeroize_and_clear(bytes: &mut Vec<u8>) {
    zeroize_slice(bytes.as_mut_slice());
    bytes.clear();
}

/// Host-only secret bytes whose [`fmt::Debug`] output is always redacted and
/// whose backing storage is zeroized on drop.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretValue {
    bytes: Vec<u8>,
}

impl SecretValue {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    pub fn from_utf8(value: impl Into<String>) -> Self {
        Self {
            bytes: value.into().into_bytes(),
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Host-only access to the underlying secret bytes.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Construct a zeroizing [`SecretValue`] from `secretspec 0.22`'s
    /// zeroizing [`secretspec::SecretBytes`].
    pub fn from_secret_bytes(bytes: secretspec::SecretBytes) -> Self {
        Self::new(bytes.to_vec())
    }

    /// Copy these secret bytes into `secretspec 0.22`'s zeroizing
    /// [`secretspec::SecretBytes`].
    pub fn to_secret_bytes(&self) -> secretspec::SecretBytes {
        secretspec::SecretBytes::from_slice(&self.bytes)
    }
}

impl From<secretspec::SecretBytes> for SecretValue {
    fn from(bytes: secretspec::SecretBytes) -> Self {
        Self::from_secret_bytes(bytes)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretValue([REDACTED])")
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        zeroize_and_clear(&mut self.bytes);
    }
}

/// Opaque capability handle referencing a single secret bound in a [`SecretVault`].
///
/// Guests only ever hold handles (matching `parru:secrets/vault`), never raw
/// secret bytes unless explicitly opted in by host policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct SecretHandle(u64);

impl SecretHandle {
    pub fn raw_id(self) -> u64 {
        self.0
    }
}

/// Non-secret metadata describing a bound secret handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretDescriptor {
    pub handle: SecretHandle,
    pub name: String,
    pub allow_guest_read_only_bytes: bool,
    pub allow_as_path: bool,
    pub allow_generation: bool,
    pub allowed_headers: BTreeSet<String>,
    pub redact_in_output: bool,
}

/// Host-constructed HTTP header with an injected secret value.
///
/// Its [`fmt::Debug`] representation always hides the header value and its
/// backing memory is zeroized on drop.
#[derive(Clone, Eq, PartialEq)]
pub struct InjectedHeader {
    name: String,
    value: SecretValue,
}

impl InjectedHeader {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value_bytes(&self) -> &[u8] {
        self.value.expose_bytes()
    }

    pub fn value_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(self.value.expose_bytes())
    }
}

impl fmt::Debug for InjectedHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InjectedHeader")
            .field("name", &self.name)
            .field("value", &REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Fail-closed secret policy and resolution errors.
///
/// Variants never embed raw secret values in [`fmt::Debug`] or [`fmt::Display`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretError {
    InvalidProfileName,
    InvalidSecretName { name: String },
    DuplicateSecretName { name: String },
    SecretNotFound { name: String },
    UnknownHandle(SecretHandle),
    ReadOnlyBytesDenied { name: String },
    AsPathDenied { name: String },
    GenerationDenied { name: String },
    InvalidHeaderName,
    InvalidHeaderValue,
    HeaderInjectionDenied { name: String, header: String },
    InvalidTemplate,
    UnknownTemplateBinding { placeholder: String },
    Provider(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfileName => {
                formatter.write_str("secret profile name is empty or contains invalid characters")
            }
            Self::InvalidSecretName { name } => {
                write!(formatter, "invalid secret name: {name:?}")
            }
            Self::DuplicateSecretName { name } => {
                write!(formatter, "duplicate secret policy entry: {name}")
            }
            Self::SecretNotFound { name } => {
                write!(formatter, "required secret is not available: {name}")
            }
            Self::UnknownHandle(handle) => {
                write!(formatter, "unknown opaque secret handle: {}", handle.0)
            }
            Self::ReadOnlyBytesDenied { name } => {
                write!(
                    formatter,
                    "read-only guest byte access is denied by policy for secret {name}"
                )
            }
            Self::AsPathDenied { name } => {
                write!(
                    formatter,
                    "as_path materialization is denied by policy for secret {name}"
                )
            }
            Self::GenerationDenied { name } => {
                write!(
                    formatter,
                    "secret generation is denied by policy for secret {name}"
                )
            }
            Self::InvalidHeaderName => {
                formatter.write_str("HTTP header name is empty or contains invalid token bytes")
            }
            Self::InvalidHeaderValue => {
                formatter.write_str("HTTP header value contains forbidden control characters")
            }
            Self::HeaderInjectionDenied { name, header } => {
                write!(
                    formatter,
                    "header injection into {header:?} is denied by policy for secret {name}"
                )
            }
            Self::InvalidTemplate => formatter.write_str("secret injection template is malformed"),
            Self::UnknownTemplateBinding { placeholder } => {
                write!(
                    formatter,
                    "template placeholder {placeholder:?} has no authorized binding"
                )
            }
            Self::Provider(detail) => write!(formatter, "secret provider failed: {detail}"),
        }
    }
}

impl StdError for SecretError {}

fn validate_profile_name(profile: &str) -> Result<(), SecretError> {
    if profile.is_empty()
        || profile.len() > MAX_PROFILE_LEN
        || !profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(SecretError::InvalidProfileName);
    }
    Ok(())
}

fn validate_secret_name(name: &str) -> Result<(), SecretError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTIFIER_LEN
        || !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(SecretError::InvalidSecretName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn normalize_header_name(header: &str) -> Result<String, SecretError> {
    if header.is_empty() || header.len() > MAX_HEADER_NAME_LEN {
        return Err(SecretError::InvalidHeaderName);
    }
    // RFC 9110 token characters (tchar).
    let valid = header.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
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
    });
    if !valid {
        return Err(SecretError::InvalidHeaderName);
    }
    Ok(header.to_ascii_lowercase())
}

fn contains_header_control_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

/// Host-side secret backend abstraction aligned with the `secretspec 0.22`
/// profile/provider resolution model.
pub trait SecretProvider: Send + Sync {
    /// Active profile name (e.g., `"development"`, `"production"`).
    fn profile(&self) -> &str;

    /// Resolve a declared secret by name for this provider's active profile.
    fn resolve_secret(&self, name: &str) -> Result<Option<SecretValue>, SecretError>;

    /// Return all secret names known to this provider (never values).
    fn list_names(&self) -> Result<Vec<String>, SecretError>;
}

/// Deterministic in-memory [`SecretProvider`] for offline Phase 1 execution,
/// unit testing, and programmatic host embedding.
#[derive(Clone)]
pub struct InMemorySecretProvider {
    profile: String,
    secrets: BTreeMap<String, SecretValue>,
}

impl InMemorySecretProvider {
    pub fn new(profile: impl Into<String>) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        Ok(Self {
            profile,
            secrets: BTreeMap::new(),
        })
    }

    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<&mut Self, SecretError> {
        let name = name.into();
        validate_secret_name(&name)?;
        self.secrets.insert(name, SecretValue::new(value));
        Ok(self)
    }

    pub fn with_secret(
        mut self,
        name: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, SecretError> {
        self.insert(name, value)?;
        Ok(self)
    }
}

impl fmt::Debug for InMemorySecretProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        formatter
            .debug_struct("InMemorySecretProvider")
            .field("profile", &self.profile)
            .field("secret_names", &names)
            .finish()
    }
}

impl SecretProvider for InMemorySecretProvider {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn resolve_secret(&self, name: &str) -> Result<Option<SecretValue>, SecretError> {
        validate_secret_name(name)?;
        Ok(self.secrets.get(name).cloned())
    }

    fn list_names(&self) -> Result<Vec<String>, SecretError> {
        Ok(self.secrets.keys().cloned().collect())
    }
}

fn map_secretspec_error(error: &secretspec::SecretSpecError) -> SecretError {
    match error {
        secretspec::SecretSpecError::InvalidProfile(_) => SecretError::InvalidProfileName,
        secretspec::SecretSpecError::ProviderFeatureDisabled { provider, feature } => {
            SecretError::Provider(format!(
                "secretspec provider {provider:?} requires disabled feature {feature:?}"
            ))
        }
        other => {
            let kind = other.kind();
            if let Some(protocol_kind) = other.protocol_kind() {
                SecretError::Provider(format!(
                    "secretspec error ({kind}, protocol={})",
                    protocol_kind.as_str()
                ))
            } else {
                SecretError::Provider(format!("secretspec error ({kind})"))
            }
        }
    }
}

fn extract_provider_scheme(provider: &str) -> String {
    let trimmed = provider.trim();
    let scheme = trimmed.split(':').next().unwrap_or(trimmed);
    if !scheme.is_empty()
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
    {
        scheme.to_ascii_lowercase()
    } else {
        "custom".to_owned()
    }
}

fn toml_quote_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        key.to_owned()
    } else {
        toml_quote_string(key)
    }
}

fn toml_quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_toml_value(val: &serde_json::Value) -> Result<String, SecretError> {
    match val {
        serde_json::Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::String(s) => Ok(toml_quote_string(s)),
        serde_json::Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(format_toml_value(item)?);
            }
            Ok(format!("[{}]", parts.join(", ")))
        }
        serde_json::Value::Object(map) => {
            let mut parts = Vec::with_capacity(map.len());
            for (k, v) in map {
                if v.is_null() {
                    continue;
                }
                parts.push(format!("{} = {}", toml_quote_key(k), format_toml_value(v)?));
            }
            Ok(format!("{{ {} }}", parts.join(", ")))
        }
        serde_json::Value::Null => Err(SecretError::Provider(
            "invalid inline secretspec JSON: unexpected null value".to_owned(),
        )),
    }
}

fn check_allowed_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), SecretError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(SecretError::Provider(format!(
                "invalid inline secretspec JSON: unknown {context} field"
            )));
        }
    }
    Ok(())
}

fn format_group_names(val: &serde_json::Value) -> Result<String, SecretError> {
    match val {
        serde_json::Value::String(one) => Ok(format!("[{}]", toml_quote_string(one))),
        serde_json::Value::Array(many) => {
            let mut parts = Vec::with_capacity(many.len());
            for item in many {
                let s = item.as_str().ok_or_else(|| {
                    SecretError::Provider(
                        "invalid inline secretspec JSON: required group names must be strings"
                            .to_owned(),
                    )
                })?;
                parts.push(toml_quote_string(s));
            }
            Ok(format!("[{}]", parts.join(", ")))
        }
        _ => Err(SecretError::Provider(
            "invalid inline secretspec JSON: required group must be a string or array of strings"
                .to_owned(),
        )),
    }
}

fn inline_spec_v2_to_toml(value: &serde_json::Value) -> Result<String, SecretError> {
    let root = value.as_object().ok_or_else(|| {
        SecretError::Provider("invalid inline secretspec JSON: root must be an object".to_owned())
    })?;
    check_allowed_keys(
        root,
        &["project", "profiles", "defaults", "providers", "scopes"],
        "top-level",
    )?;

    let project = root
        .get("project")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: missing project object".to_owned(),
            )
        })?;
    check_allowed_keys(
        project,
        &["name", "revision", "extends", "require_reason"],
        "project",
    )?;
    let project_name = project
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: project.name must be a non-empty string"
                    .to_owned(),
            )
        })?;
    if let Some(extends_val) = project.get("extends") {
        let extends_arr = extends_val.as_array().ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: project.extends must be an array".to_owned(),
            )
        })?;
        if !extends_arr.is_empty() {
            return Err(SecretError::Provider(
                "inline secretspec with project.extends requires a manifest path or PyPI secretspec resolver".to_owned(),
            ));
        }
    }

    let mut out = String::new();
    out.push_str("[project]\n");
    out.push_str(&format!("name = {}\n", toml_quote_string(project_name)));
    let revision = project
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("1.0");
    out.push_str(&format!("revision = {}\n", toml_quote_string(revision)));
    if let Some(req_reason) = project.get("require_reason")
        && !req_reason.is_null()
    {
        out.push_str(&format!(
            "require_reason = {}\n",
            format_toml_value(req_reason)?
        ));
    }

    if let Some(defaults_val) = root.get("defaults")
        && !defaults_val.is_null()
    {
        let defaults = defaults_val.as_object().ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: defaults must be an object".to_owned(),
            )
        })?;
        check_allowed_keys(defaults, &["providers"], "defaults")?;
        if let Some(providers) = defaults.get("providers")
            && !providers.is_null()
        {
            out.push_str("\n[defaults]\n");
            out.push_str(&format!("providers = {}\n", format_toml_value(providers)?));
        }
    }

    if let Some(providers_val) = root.get("providers")
        && !providers_val.is_null()
    {
        let providers = providers_val.as_object().ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: providers must be an object".to_owned(),
            )
        })?;
        if !providers.is_empty() {
            out.push_str("\n[providers]\n");
            for (alias, def) in providers {
                if def.is_null() {
                    continue;
                }
                out.push_str(&format!(
                    "{} = {}\n",
                    toml_quote_key(alias),
                    format_toml_value(def)?
                ));
            }
        }
    }

    if let Some(scopes_val) = root.get("scopes")
        && !scopes_val.is_null()
    {
        let scopes = scopes_val.as_object().ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: scopes must be an object".to_owned(),
            )
        })?;
        for (scope_name, scope_val) in scopes {
            let scope_obj = scope_val.as_object().ok_or_else(|| {
                SecretError::Provider(
                    "invalid inline secretspec JSON: scope entry must be an object".to_owned(),
                )
            })?;
            check_allowed_keys(scope_obj, &["secrets"], "scope")?;
            let secrets = scope_obj.get("secrets").ok_or_else(|| {
                SecretError::Provider(
                    "invalid inline secretspec JSON: scope missing secrets".to_owned(),
                )
            })?;
            out.push_str(&format!("\n[scopes.{}]\n", toml_quote_key(scope_name)));
            out.push_str(&format!("secrets = {}\n", format_toml_value(secrets)?));
        }
    }

    let profiles = root
        .get("profiles")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: missing profiles object".to_owned(),
            )
        })?;

    for (profile_name, profile_val) in profiles {
        let profile_obj = profile_val.as_object().ok_or_else(|| {
            SecretError::Provider(
                "invalid inline secretspec JSON: profile entry must be an object".to_owned(),
            )
        })?;
        check_allowed_keys(profile_obj, &["defaults", "secrets"], "profile")?;
        out.push_str(&format!("\n[profiles.{}]\n", toml_quote_key(profile_name)));
        if let Some(p_defaults_val) = profile_obj.get("defaults")
            && !p_defaults_val.is_null()
        {
            let p_defaults = p_defaults_val.as_object().ok_or_else(|| {
                SecretError::Provider(
                    "invalid inline secretspec JSON: profile.defaults must be an object".to_owned(),
                )
            })?;
            check_allowed_keys(
                p_defaults,
                &["inherit", "required", "default", "providers"],
                "profile.defaults",
            )?;
            if !p_defaults.is_empty() {
                out.push_str(&format!(
                    "\n[profiles.{}.defaults]\n",
                    toml_quote_key(profile_name)
                ));
                for (k, v) in p_defaults {
                    if v.is_null() {
                        continue;
                    }
                    out.push_str(&format!(
                        "{} = {}\n",
                        toml_quote_key(k),
                        format_toml_value(v)?
                    ));
                }
            }
        }
        let secrets = profile_obj
            .get("secrets")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                SecretError::Provider(
                    "invalid inline secretspec JSON: profile missing secrets object".to_owned(),
                )
            })?;
        const ALLOWED_SECRET_FIELDS: &[&str] = &[
            "description",
            "required",
            "default",
            "composed",
            "providers",
            "ref",
            "refs",
            "as_path",
            "encoding",
            "extract",
            "type",
            "format",
            "from",
            "credentials",
            "generate",
            "prompt",
        ];
        for (secret_name, secret_val) in secrets {
            let secret_obj = secret_val.as_object().ok_or_else(|| {
                SecretError::Provider(
                    "invalid inline secretspec JSON: secret entry must be an object".to_owned(),
                )
            })?;
            check_allowed_keys(secret_obj, ALLOWED_SECRET_FIELDS, "secret")?;
            out.push_str(&format!(
                "\n[profiles.{}.{}]\n",
                toml_quote_key(profile_name),
                toml_quote_key(secret_name)
            ));
            for (field, fval) in secret_obj {
                if fval.is_null() {
                    continue;
                }
                if field == "required"
                    && let Some(req_obj) = fval.as_object()
                {
                    check_allowed_keys(
                        req_obj,
                        &["at_least_one", "exactly_one"],
                        "secret.required",
                    )?;
                    if req_obj.is_empty() {
                        return Err(SecretError::Provider(
                            "invalid inline secretspec JSON: required table must set at_least_one or exactly_one".to_owned(),
                        ));
                    }
                    let mut req_parts = Vec::with_capacity(req_obj.len());
                    if let Some(alo) = req_obj.get("at_least_one")
                        && !alo.is_null()
                    {
                        req_parts.push(format!("at_least_one = {}", format_group_names(alo)?));
                    }
                    if let Some(eo) = req_obj.get("exactly_one")
                        && !eo.is_null()
                    {
                        req_parts.push(format!("exactly_one = {}", format_group_names(eo)?));
                    }
                    if req_parts.is_empty() {
                        return Err(SecretError::Provider(
                            "invalid inline secretspec JSON: required table must set at_least_one or exactly_one".to_owned(),
                        ));
                    }
                    out.push_str(&format!("required = {{ {} }}\n", req_parts.join(", ")));
                    continue;
                }
                out.push_str(&format!(
                    "{} = {}\n",
                    toml_quote_key(field),
                    format_toml_value(fval)?
                ));
            }
        }
    }

    Ok(out)
}

/// Pure in-memory zeroizing vault backing `secretspec::Secrets::set_as_path_materializer`.
///
/// Materializes `as_path` secrets strictly under synthetic `/memvault/slot/...`
/// URIs without creating any temporary files on disk, wiping every byte with
/// `zeroize` on drop.
#[derive(Clone, Default)]
pub struct ZeroizingMemoryVault {
    inner: Arc<std::sync::Mutex<MemoryVaultInner>>,
}

#[derive(Default)]
struct MemoryVaultInner {
    next_id: u64,
    slots: BTreeMap<String, Vec<u8>>,
    name_to_uri: BTreeMap<String, String>,
    disk_files_created: usize,
}

impl Drop for MemoryVaultInner {
    fn drop(&mut self) {
        for buf in self.slots.values_mut() {
            zeroize_and_clear(buf);
        }
    }
}

impl fmt::Debug for ZeroizingMemoryVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (slot_count, bound_names, disk_files_created) = match self.inner.lock() {
            Ok(g) => (
                g.slots.len(),
                g.name_to_uri.keys().cloned().collect::<Vec<_>>(),
                g.disk_files_created,
            ),
            Err(_) => (0, Vec::new(), 0),
        };
        formatter
            .debug_struct("ZeroizingMemoryVault")
            .field("slot_count", &slot_count)
            .field("bound_names", &bound_names)
            .field("disk_files_created", &disk_files_created)
            .finish()
    }
}

impl ZeroizingMemoryVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store raw `as_path` bytes strictly in RAM and return a synthetic URI path.
    pub fn store(&self, bytes: &[u8], suffix: Option<&str>) -> io::Result<PathBuf> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("memory vault lock poisoned"))?;
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        let ext = suffix
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .unwrap_or(".bin");
        let uri = format!("/memvault/slot/{id}{ext}");
        guard.slots.insert(uri.clone(), bytes.to_vec());
        Ok(PathBuf::from(uri))
    }

    pub fn bind_name(&self, secret_name: &str, uri: &str) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.slots.contains_key(uri)
        {
            guard
                .name_to_uri
                .insert(secret_name.to_owned(), uri.to_owned());
        }
    }

    pub fn slot_len(&self, secret_name: &str) -> Option<usize> {
        let guard = self.inner.lock().ok()?;
        let uri = guard.name_to_uri.get(secret_name)?;
        guard.slots.get(uri).map(Vec::len)
    }

    /// Host-only scoped inspection of materialized bytes without cloning them out.
    pub fn with_slot_bytes<R>(&self, secret_name: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        let uri = guard.name_to_uri.get(secret_name)?;
        let bytes = guard.slots.get(uri)?;
        Some(f(bytes.as_slice()))
    }

    pub fn slot_count(&self) -> usize {
        self.inner.lock().map(|g| g.slots.len()).unwrap_or(0)
    }

    pub fn disk_files_created(&self) -> usize {
        self.inner.lock().map(|g| g.disk_files_created).unwrap_or(0)
    }
}

/// Host delivery policy for `secretspec` `as_path = true` secrets.
#[derive(Clone, Debug, Default)]
pub enum AsPathDeliveryMode {
    /// Fail closed before any materialization occurs (default).
    #[default]
    Forbidden,
    /// Materialize strictly into a zeroizing RAM-only [`ZeroizingMemoryVault`].
    MemoryVault(ZeroizingMemoryVault),
    /// Materialize via `secretspec::FileStorageMode::FileLease` so files are
    /// owned by [`ValidatedSecretSession`] and deleted automatically on drop.
    EphemeralFileLease,
    /// Fail-closed RAM-only `file-lease` backed by an embedded helper executable
    /// (e.g., `parrud`). NEVER falls back to APFS/temp disk files.
    StrictRamFileLease(PathBuf),
}

/// Wire protocol constants exported by `secretspec-ipc = "=0.22.0"`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecretSpecIpcInfo {
    pub wire_version: u32,
    pub max_frame_bytes: usize,
    pub min_frame_bytes: usize,
    pub max_in_flight: usize,
}

/// Owns all ephemeral file-lease materializations for a single
/// [`ValidatedSecretSession`], revoking native `secretspec::FileLease`
/// handles and zeroing+unlinking any in-process private `0o600` fallback files
/// immediately on drop.
#[derive(Default)]
struct EphemeralLeaseBatch {
    native_leases: Vec<secretspec::FileLease>,
    fallback_files: Vec<(PathBuf, usize)>,
    fallback_dirs: Vec<tempfile::TempDir>,
}

impl Drop for EphemeralLeaseBatch {
    fn drop(&mut self) {
        self.native_leases.clear();
        for (path, len) in self.fallback_files.drain(..) {
            if len > 0
                && let Ok(mut fh) = std::fs::OpenOptions::new().write(true).open(&path)
            {
                use std::io::Write;
                let zeros = vec![0u8; len.min(1024 * 1024)];
                let mut rem = len;
                while rem > 0 {
                    let chunk = rem.min(zeros.len());
                    if fh.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    rem -= chunk;
                }
                let _ = fh.flush();
            }
            let _ = std::fs::remove_file(&path);
        }
        self.fallback_dirs.clear();
    }
}

#[derive(Clone, Default)]
struct EphemeralFileLeaseCollector {
    inner: Arc<std::sync::Mutex<EphemeralLeaseBatch>>,
}

impl EphemeralFileLeaseCollector {
    fn new() -> Self {
        Self::default()
    }

    fn take_batch(&self) -> EphemeralLeaseBatch {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    fn sanitize_suffix(suffix: Option<&str>) -> String {
        let Some(raw) = suffix.filter(|s| !s.is_empty()) else {
            return String::new();
        };
        if raw.len() > 32
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains("..")
            || raw.contains('\0')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return String::new();
        }
        raw.to_owned()
    }

    fn materialize_private_fallback(
        &self,
        bytes: &[u8],
        suffix: Option<&str>,
    ) -> std::io::Result<PathBuf> {
        use std::io::Write;
        let mut dir_builder = tempfile::Builder::new();
        dir_builder.prefix("parru-secret-lease-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dir_builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = dir_builder.tempdir()?;
        let clean_suffix = Self::sanitize_suffix(suffix);
        let file_name = format!("secret{clean_suffix}");
        let file_path = dir.path().join(file_name);

        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let mut fh = open_opts.open(&file_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fh.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        fh.write_all(bytes)?;
        fh.flush()?;
        drop(fh);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.fallback_files.push((file_path.clone(), bytes.len()));
        guard.fallback_dirs.push(dir);
        Ok(file_path)
    }

    fn materialize(&self, bytes: &[u8], suffix: Option<&str>) -> std::io::Result<PathBuf> {
        // Primary path: RAM-backed `secretspec::FileLease` (Linux memfd+mlock /
        // macOS RAM-disk) when the external `secretspec` keeper helper is
        // available and permitted by the host sandbox.
        let native_lease = secretspec::FileLease::new(std::process::id());
        if let Ok(path) = native_lease.materialize(bytes, suffix) {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.native_leases.push(native_lease);
            return Ok(path);
        }
        // Fallback path: self-contained private `0o700` dir + `0o600` file
        // owned by `ValidatedSecretSession` and zeroed+unlinked on Drop.
        // Ensures clean CI runners without a `secretspec` CLI on PATH and
        // restricted sandboxes (no socketpair/pidfd/mlock) work reliably.
        self.materialize_private_fallback(bytes, suffix)
    }

    /// Strict fail-closed RAM-only materialization via `secretspec::FileLease`
    /// backed by an explicit embedded helper executable (e.g., `parrud`).
    /// NEVER falls back to APFS/temp disk files.
    fn materialize_strict_ram_only(
        &self,
        helper_exe: &Path,
        bytes: &[u8],
        suffix: Option<&str>,
    ) -> std::io::Result<PathBuf> {
        let native_lease = secretspec::FileLease::new(std::process::id())
            .with_keeper_executable(helper_exe.to_path_buf());
        let path = native_lease.materialize(bytes, suffix)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.native_leases.push(native_lease);
        Ok(path)
    }
}

/// Owns a validated `secretspec 0.22` session, keeping any ephemeral
/// `FileLease` materializations alive until dropped.
pub struct ValidatedSecretSession {
    vault: Arc<SecretVault>,
    report: secretspec::ResolutionReport,
    memvault: Option<ZeroizingMemoryVault>,
    _ephemeral_lease: Option<EphemeralLeaseBatch>,
    _owner: secretspec::ValidatedSecrets,
}

impl fmt::Debug for ValidatedSecretSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedSecretSession")
            .field("vault", &self.vault)
            .field("secret_count", &self.report.secrets.len())
            .field("has_memvault", &self.memvault.is_some())
            .finish()
    }
}

impl ValidatedSecretSession {
    pub fn vault(&self) -> &SecretVault {
        &self.vault
    }

    pub fn vault_arc(&self) -> Arc<SecretVault> {
        self.vault.clone()
    }

    pub fn report(&self) -> &secretspec::ResolutionReport {
        &self.report
    }

    pub fn memvault(&self) -> Option<&ZeroizingMemoryVault> {
        self.memvault.as_ref()
    }

    pub fn redactor(&self) -> Arc<Redactor> {
        self.vault.redactor()
    }
}

/// Host-side [`SecretProvider`] backed by real `secretspec = "=0.22.0"`.
///
/// Loads declarative manifests (`secretspec.toml`, TOML documents, or
/// Rust-built [`secretspec::Spec`]s) and resolves inline secret bytes strictly
/// on the host using [`secretspec::Secrets::resolve_named_bytes_read_only`] or
/// policy-gated [`Self::validate_with_policy`].
///
/// Security invariants:
/// - [`fmt::Debug`] never prints secret payloads, raw filesystem paths, or
///   credentialed provider URIs (only project, profile, scope, sanitized
///   provider scheme, and declared secret names).
/// - Ambient `SECRETSPEC_SCOPE` is ignored unless explicitly configured via
///   [`Self::with_scope`], preventing environment drift from narrowing host
///   policy silently.
/// - `as_path` delivery defaults to [`AsPathDeliveryMode::Forbidden`] and fails
///   closed before any file creation or generation side effects.
/// - Errors are mapped via [`secretspec::SecretSpecError::kind`] so raw backend
///   diagnostics or provider URIs never leak into logs or error strings.
pub struct SecretSpecProvider {
    project: String,
    profile: String,
    provider_scheme: Option<String>,
    scope: Option<String>,
    declared_names: Vec<String>,
    available_profiles: Vec<String>,
    spec: secretspec::Spec,
    as_path_mode: AsPathDeliveryMode,
    memvault: Option<ZeroizingMemoryVault>,
    ephemeral_lease: Option<EphemeralFileLeaseCollector>,
    secrets: secretspec::Secrets,
}

impl SecretSpecProvider {
    /// Load a declarative manifest from `path` for `profile`.
    pub fn from_manifest_path(
        path: impl AsRef<Path>,
        profile: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        let spec = secretspec::Spec::try_from(path.as_ref())
            .map_err(|error| map_secretspec_error(&error))?;
        Self::from_spec_inner(spec, None, profile)
    }

    /// Parse an inline SecretSpec TOML document with relative provider paths
    /// rooted at `base_dir` for `profile`.
    pub fn from_toml(
        toml: &str,
        base_dir: impl AsRef<Path>,
        profile: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        let spec =
            secretspec::Spec::from_toml(toml).map_err(|error| map_secretspec_error(&error))?;
        Self::from_spec_inner(spec, Some(base_dir.as_ref().to_path_buf()), profile)
    }

    /// Parse an inline SecretSpec v2 JSON specification rooted at `base_dir` for `profile`.
    ///
    /// Strictly validates the inline-spec v2 shape (matching `secretspec 0.22`'s
    /// `native.rs` schema) and rejects unknown top-level/profile/secret fields and
    /// `project.extends` inheritance (use a manifest path or PyPI resolver instead).
    pub fn from_inline_spec_json(
        spec_json: &str,
        base_dir: impl AsRef<Path>,
        profile: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        let value: serde_json::Value = serde_json::from_str(spec_json)
            .map_err(|_| SecretError::Provider("invalid inline secretspec JSON".to_owned()))?;
        let toml = inline_spec_v2_to_toml(&value)?;
        Self::from_toml(&toml, base_dir, profile)
    }

    /// Build a provider from an already-validated [`secretspec::Spec`].
    pub fn from_spec(
        spec: secretspec::Spec,
        profile: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        Self::from_spec_inner(spec, None, profile)
    }

    /// Build a provider from an already-validated [`secretspec::Spec`] with an
    /// explicit logical `base_dir` for relative provider paths.
    pub fn from_spec_at(
        spec: secretspec::Spec,
        base_dir: impl Into<PathBuf>,
        profile: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        Self::from_spec_inner(spec, Some(base_dir.into()), profile)
    }

    fn from_spec_inner(
        spec: secretspec::Spec,
        base_dir: Option<PathBuf>,
        profile: String,
    ) -> Result<Self, SecretError> {
        let Some(secret_iter) = spec.secrets(&profile) else {
            return Err(SecretError::InvalidProfileName);
        };
        let mut declared_names: Vec<String> = secret_iter.map(str::to_owned).collect();
        declared_names.sort();
        let available_profiles: Vec<String> = spec.profiles().map(str::to_owned).collect();
        let project = spec.project().to_owned();
        let retained_spec = spec.clone();

        let mut secrets = match base_dir {
            Some(dir) => secretspec::Secrets::from_spec_at(spec, dir),
            None => secretspec::Secrets::from_spec(spec),
        }
        .map_err(|error| map_secretspec_error(&error))?;
        secrets.set_profile(&profile);
        secrets.set_ignore_ambient_scope(true);
        secrets = secrets
            .with_caller(secretspec::CallerContext::new("parru-runtime"))
            .with_default_reason("parru-runtime host secret vault resolution");

        Ok(Self {
            project,
            profile,
            provider_scheme: None,
            scope: None,
            declared_names,
            available_profiles,
            spec: retained_spec,
            as_path_mode: AsPathDeliveryMode::Forbidden,
            memvault: None,
            ephemeral_lease: None,
            secrets,
        })
    }

    /// Configure how `as_path = true` secrets may be materialized during
    /// [`Self::validate_with_policy`]. Defaults to [`AsPathDeliveryMode::Forbidden`].
    pub fn with_as_path_delivery(mut self, mode: AsPathDeliveryMode) -> Self {
        match &mode {
            AsPathDeliveryMode::Forbidden => {
                self.memvault = None;
                self.ephemeral_lease = None;
            }
            AsPathDeliveryMode::MemoryVault(vault) => {
                let cb_vault = vault.clone();
                self.secrets
                    .set_as_path_materializer(move |bytes, suffix| cb_vault.store(bytes, suffix));
                self.memvault = Some(vault.clone());
                self.ephemeral_lease = None;
            }
            AsPathDeliveryMode::EphemeralFileLease => {
                let collector = EphemeralFileLeaseCollector::new();
                let cb_collector = collector.clone();
                self.secrets.set_as_path_materializer(move |bytes, suffix| {
                    cb_collector.materialize(bytes, suffix)
                });
                self.memvault = None;
                self.ephemeral_lease = Some(collector);
            }
            AsPathDeliveryMode::StrictRamFileLease(helper_exe) => {
                let collector = EphemeralFileLeaseCollector::new();
                let cb_collector = collector.clone();
                let exe = helper_exe.clone();
                self.secrets
                    .set_file_storage(secretspec::FileStorageMode::FileLease);
                self.secrets.set_as_path_materializer(move |bytes, suffix| {
                    cb_collector.materialize_strict_ram_only(&exe, bytes, suffix)
                });
                self.memvault = None;
                self.ephemeral_lease = Some(collector);
            }
        }
        self.as_path_mode = mode;
        self
    }

    /// Configure retry policy for provider network/IPC resolution.
    pub fn with_retry_policy(mut self, policy: secretspec::RetryPolicy) -> Self {
        self.secrets = self.secrets.with_retry_policy(policy);
        self
    }

    /// Override the `secretspec` backend provider name or URI (e.g. `"env"`,
    /// `"dotenv:.env.production"`, `"file:./.secrets"`).
    pub fn with_provider(mut self, provider: impl Into<String>) -> Result<Self, SecretError> {
        let provider = provider.into();
        let trimmed = provider.trim();
        if trimmed.is_empty() || contains_header_control_bytes(trimmed.as_bytes()) {
            return Err(SecretError::Provider(
                "provider specification must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        self.provider_scheme = Some(extract_provider_scheme(trimmed));
        self.secrets.set_provider(trimmed);
        Ok(self)
    }

    /// Narrow resolution to a declared `secretspec` scope.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Result<Self, SecretError> {
        let scope = scope.into();
        validate_profile_name(&scope)?;
        self.secrets.set_scope(&scope);
        self.scope = Some(scope);
        Ok(self)
    }

    /// Attach a human-readable access reason forwarded to audited `secretspec`
    /// providers, overriding any ambient `SECRETSPEC_REASON` or default reason.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.secrets = self.secrets.with_reason(reason);
        self
    }

    /// Supply a fallback access reason used only when neither
    /// [`Self::with_reason`] nor `SECRETSPEC_REASON` is set.
    pub fn with_default_reason(mut self, reason: impl Into<String>) -> Self {
        self.secrets = self.secrets.with_default_reason(reason);
        self
    }

    /// Attach caller attribution metadata forwarded to `secretspec` audit logs.
    pub fn with_caller(mut self, caller: secretspec::CallerContext) -> Self {
        self.secrets = self.secrets.with_caller(caller);
        self
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn available_profiles(&self) -> &[String] {
        &self.available_profiles
    }

    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// Credential-free scheme token for the explicitly configured provider, if
    /// any (for example `"dotenv"`, `"env"`, or `"file"`).
    pub fn provider_scheme(&self) -> Option<&str> {
        self.provider_scheme.as_deref()
    }

    pub fn declared_names(&self) -> &[String] {
        &self.declared_names
    }

    pub fn as_path_delivery_mode(&self) -> &AsPathDeliveryMode {
        &self.as_path_mode
    }

    /// Emit a value-free JSON Schema describing this provider's declared spec.
    pub fn schema_json(&self, profile: Option<&str>) -> Result<String, SecretError> {
        self.spec
            .schema_json(profile)
            .map_err(|error| map_secretspec_error(&error))
    }

    /// Return `secretspec-ipc = "=0.22.0"` wire capabilities and frame bounds.
    pub fn ipc_capabilities() -> SecretSpecIpcInfo {
        SecretSpecIpcInfo {
            wire_version: secretspec_ipc::WIRE_VERSION,
            max_frame_bytes: secretspec_ipc::ABSOLUTE_MAX_FRAME_BYTES,
            min_frame_bytes: secretspec_ipc::MIN_FRAME_BYTES,
            max_in_flight: secretspec_ipc::MAX_IN_FLIGHT,
        }
    }

    /// Produce a value-free, side-effect-free `secretspec 0.22`
    /// [`secretspec::ResolutionReport`] for the active profile and scope.
    pub fn report(&self) -> Result<secretspec::ResolutionReport, SecretError> {
        self.secrets
            .report()
            .map_err(|error| map_secretspec_error(&error))
    }

    /// Validate and resolve secrets under explicit fail-closed `as_path` and
    /// generation policies.
    ///
    /// Runs a side-effect-free [`Self::report`] pre-flight check before calling
    /// `secretspec::Secrets::validate()` so denied `as_path` materialization or
    /// secret generation fails closed without creating temp files or minting values.
    pub fn validate_with_policy(
        &self,
        policy: &SecretPolicy,
    ) -> Result<ValidatedSecretSession, SecretError> {
        validate_profile_name(&self.profile)?;
        validate_profile_name(&policy.profile)?;
        if self.profile != policy.profile {
            return Err(SecretError::Provider(format!(
                "provider profile {:?} does not match policy profile {:?}",
                self.profile, policy.profile
            )));
        }

        let pre_report = self.report()?;
        for entry in &pre_report.secrets {
            let pe = policy.entries.get(&entry.name);
            if entry.as_path
                && (matches!(self.as_path_mode, AsPathDeliveryMode::Forbidden)
                    || !pe.is_some_and(|p| p.allow_as_path))
            {
                return Err(SecretError::AsPathDenied {
                    name: entry.name.clone(),
                });
            }
            if entry.generated && !pe.is_some_and(|p| p.allow_generation) {
                return Err(SecretError::GenerationDenied {
                    name: entry.name.clone(),
                });
            }
        }

        let validate_res = self.secrets.validate();
        // Always claim ownership of any materialized ephemeral lease handles
        // immediately so error paths drop and revoke them without leaking.
        let owned_ephemeral_lease = self.ephemeral_lease.as_ref().map(|c| c.take_batch());

        let validated = validate_res
            .map_err(|error| map_secretspec_error(&error))?
            .map_err(|_| SecretError::Provider("secretspec validation failed".to_owned()))?;

        // Defense-in-depth post-check on actual resolution provenance.
        for entry in &validated.resolution {
            if entry.generated
                && !policy
                    .entries
                    .get(&entry.name)
                    .is_some_and(|p| p.allow_generation)
            {
                let denied_name = entry.name.clone();
                drop(validated);
                drop(owned_ephemeral_lease);
                return Err(SecretError::GenerationDenied { name: denied_name });
            }
        }

        if let Some(mv) = &self.memvault {
            for (name, val) in &validated.resolved.secrets {
                if let Ok(s) = std::str::from_utf8(val.expose_secret())
                    && s.starts_with("/memvault/slot/")
                {
                    mv.bind_name(name, s);
                }
            }
        }

        let mut pairs = BTreeMap::new();
        for (name, val) in &validated.resolved.secrets {
            pairs.insert(name.clone(), SecretValue::new(val.expose_secret().to_vec()));
        }

        let ss_redactor = validated.redactor().map_err(|_| {
            SecretError::Provider("secretspec redactor failed to compile".to_owned())
        })?;
        let distinct_redacted: BTreeSet<&[u8]> = pairs
            .iter()
            .filter(|(name, val)| {
                !val.is_empty()
                    && policy
                        .entries
                        .get(*name)
                        .is_some_and(|entry| entry.redact_in_output)
            })
            .map(|(_, val)| val.expose_bytes())
            .collect();
        let pattern_count = distinct_redacted
            .len()
            .max(usize::from(!ss_redactor.is_empty()));
        let vault = Arc::new(SecretVault::from_resolved_pairs(
            &policy.profile,
            policy,
            pairs,
            Some(Arc::new(Redactor::from_secretspec_with_count(
                ss_redactor,
                pattern_count,
            ))),
        )?);
        let report = validated.report();
        Ok(ValidatedSecretSession {
            vault,
            report,
            memvault: self.memvault.clone(),
            _ephemeral_lease: owned_ephemeral_lease,
            _owner: validated,
        })
    }
}

impl fmt::Debug for SecretSpecProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretSpecProvider")
            .field("project", &self.project)
            .field("profile", &self.profile)
            .field("provider_scheme", &self.provider_scheme)
            .field("scope", &self.scope)
            .field("declared_secret_names", &self.declared_names)
            .field("as_path_mode", &self.as_path_mode)
            .finish()
    }
}

impl SecretProvider for SecretSpecProvider {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn resolve_secret(&self, name: &str) -> Result<Option<SecretValue>, SecretError> {
        validate_secret_name(name)?;
        match self
            .secrets
            .resolve_named_bytes_read_only(name)
            .map_err(|error| map_secretspec_error(&error))?
        {
            secretspec::NamedResolution::Resolved(resolved) => {
                let Some(secret_bytes) = resolved.value else {
                    return Err(SecretError::Provider(
                        "secretspec read-only resolution returned no inline bytes".to_owned(),
                    ));
                };
                Ok(Some(SecretValue::from_secret_bytes(secret_bytes)))
            }
            secretspec::NamedResolution::Missing { .. }
            | secretspec::NamedResolution::Undeclared => Ok(None),
        }
    }

    fn list_names(&self) -> Result<Vec<String>, SecretError> {
        if self.scope.is_none() {
            return Ok(self.declared_names.clone());
        }
        let report = self.report()?;
        Ok(report.secrets.into_iter().map(|entry| entry.name).collect())
    }
}

/// Per-secret access and redaction policy.
///
/// Defaults are strictly least-privilege:
/// - `required = true`
/// - `allow_guest_read_only_bytes = false` (zero plaintext enters Wasm64)
/// - `allowed_headers` empty (no header injection until explicitly granted)
/// - `redact_in_output = true` (every resolved value feeds [`Redactor`])
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretPolicyEntry {
    pub name: String,
    pub required: bool,
    pub allow_guest_read_only_bytes: bool,
    pub allow_as_path: bool,
    pub allow_generation: bool,
    pub allowed_headers: BTreeSet<String>,
    pub redact_in_output: bool,
}

impl SecretPolicyEntry {
    pub fn new(name: impl Into<String>) -> Result<Self, SecretError> {
        let name = name.into();
        validate_secret_name(&name)?;
        Ok(Self {
            name,
            required: true,
            allow_guest_read_only_bytes: false,
            allow_as_path: false,
            allow_generation: false,
            allowed_headers: BTreeSet::new(),
            redact_in_output: true,
        })
    }

    pub fn optional(mut self) -> Self {
        self.required = false;
        self
    }

    pub fn allow_guest_read_only_bytes(mut self, allow: bool) -> Self {
        self.allow_guest_read_only_bytes = allow;
        self
    }

    pub fn allow_as_path(mut self, allow: bool) -> Self {
        self.allow_as_path = allow;
        self
    }

    pub fn allow_generation(mut self, allow: bool) -> Self {
        self.allow_generation = allow;
        self
    }

    pub fn allow_header(mut self, header: &str) -> Result<Self, SecretError> {
        let normalized = normalize_header_name(header)?;
        self.allowed_headers.insert(normalized);
        Ok(self)
    }

    pub fn redact_in_output(mut self, redact: bool) -> Self {
        self.redact_in_output = redact;
        self
    }
}

/// Declarative set of secrets and host-boundary permissions for a profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretPolicy {
    profile: String,
    entries: BTreeMap<String, SecretPolicyEntry>,
}

impl SecretPolicy {
    pub fn new(profile: impl Into<String>) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        Ok(Self {
            profile,
            entries: BTreeMap::new(),
        })
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn add_entry(mut self, entry: SecretPolicyEntry) -> Result<Self, SecretError> {
        validate_secret_name(&entry.name)?;
        if self.entries.contains_key(&entry.name) {
            return Err(SecretError::DuplicateSecretName { name: entry.name });
        }
        let mut normalized_headers = BTreeSet::new();
        for header in &entry.allowed_headers {
            normalized_headers.insert(normalize_header_name(header)?);
        }
        let mut normalized = entry;
        normalized.allowed_headers = normalized_headers;
        self.entries.insert(normalized.name.clone(), normalized);
        Ok(self)
    }
}

struct VaultRecord {
    handle: SecretHandle,
    name: String,
    value: SecretValue,
    allow_guest_read_only_bytes: bool,
    allow_as_path: bool,
    allow_generation: bool,
    allowed_headers: BTreeSet<String>,
    redact_in_output: bool,
}

impl VaultRecord {
    fn descriptor(&self) -> SecretDescriptor {
        SecretDescriptor {
            handle: self.handle,
            name: self.name.clone(),
            allow_guest_read_only_bytes: self.allow_guest_read_only_bytes,
            allow_as_path: self.allow_as_path,
            allow_generation: self.allow_generation,
            allowed_headers: self.allowed_headers.clone(),
            redact_in_output: self.redact_in_output,
        }
    }
}

/// Host-owned vault binding resolved secrets to opaque [`SecretHandle`]s and
/// building a matching [`Redactor`] for output capture.
pub struct SecretVault {
    profile: String,
    records: BTreeMap<SecretHandle, VaultRecord>,
    by_name: BTreeMap<String, SecretHandle>,
    redactor: Arc<Redactor>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<SecretDescriptor> = self.handles();
        formatter
            .debug_struct("SecretVault")
            .field("profile", &self.profile)
            .field("handles", &handles)
            .field("redactor_patterns", &self.redactor.pattern_count())
            .finish()
    }
}

impl SecretVault {
    pub fn empty(profile: impl Into<String>) -> Result<Self, SecretError> {
        let profile = profile.into();
        validate_profile_name(&profile)?;
        Ok(Self {
            profile,
            records: BTreeMap::new(),
            by_name: BTreeMap::new(),
            redactor: Arc::new(Redactor::empty()),
        })
    }

    pub fn from_resolved_pairs(
        profile: &str,
        policy: &SecretPolicy,
        resolved: BTreeMap<String, SecretValue>,
        redactor_override: Option<Arc<Redactor>>,
    ) -> Result<Self, SecretError> {
        Self::from_resolved_pairs_with_extra_redactions(
            profile,
            policy,
            resolved,
            &[],
            redactor_override,
        )
    }

    /// Build a [`SecretVault`] from pre-resolved pairs while also registering
    /// `extra_redaction_patterns` (such as host-only `as_path` file contents) in
    /// the compiled [`Redactor`] without exposing them as guest-readable values.
    pub fn from_resolved_pairs_with_extra_redactions(
        profile: &str,
        policy: &SecretPolicy,
        mut resolved: BTreeMap<String, SecretValue>,
        extra_redaction_patterns: &[SecretValue],
        redactor_override: Option<Arc<Redactor>>,
    ) -> Result<Self, SecretError> {
        validate_profile_name(profile)?;
        validate_profile_name(&policy.profile)?;
        if profile != policy.profile {
            return Err(SecretError::Provider(format!(
                "provider profile {:?} does not match policy profile {:?}",
                profile, policy.profile
            )));
        }

        let mut records = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        let mut next_id = 1u64;

        for entry in policy.entries.values() {
            validate_secret_name(&entry.name)?;
            let mut normalized_headers = BTreeSet::new();
            for header in &entry.allowed_headers {
                normalized_headers.insert(normalize_header_name(header)?);
            }
            let Some(value) = resolved.remove(&entry.name) else {
                if entry.required {
                    return Err(SecretError::SecretNotFound {
                        name: entry.name.clone(),
                    });
                }
                continue;
            };
            let handle = SecretHandle(next_id);
            next_id = next_id.saturating_add(1);
            by_name.insert(entry.name.clone(), handle);
            records.insert(
                handle,
                VaultRecord {
                    handle,
                    name: entry.name.clone(),
                    value,
                    allow_guest_read_only_bytes: entry.allow_guest_read_only_bytes,
                    allow_as_path: entry.allow_as_path,
                    allow_generation: entry.allow_generation,
                    allowed_headers: normalized_headers,
                    redact_in_output: entry.redact_in_output,
                },
            );
        }

        let redactor = match redactor_override {
            Some(r) => r,
            None => Arc::new(Redactor::try_from_secret_bytes(
                records
                    .values()
                    .filter(|record| record.redact_in_output && !record.value.is_empty())
                    .map(|record| record.value.to_secret_bytes())
                    .chain(
                        extra_redaction_patterns
                            .iter()
                            .filter(|secret| !secret.is_empty())
                            .map(SecretValue::to_secret_bytes),
                    ),
            )?),
        };

        Ok(Self {
            profile: policy.profile.clone(),
            records,
            by_name,
            redactor,
        })
    }

    pub fn from_provider(
        provider: &dyn SecretProvider,
        policy: &SecretPolicy,
    ) -> Result<Self, SecretError> {
        validate_profile_name(provider.profile())?;
        validate_profile_name(&policy.profile)?;
        if provider.profile() != policy.profile {
            return Err(SecretError::Provider(format!(
                "provider profile {:?} does not match policy profile {:?}",
                provider.profile(),
                policy.profile
            )));
        }

        let mut pairs = BTreeMap::new();
        for entry in policy.entries.values() {
            validate_secret_name(&entry.name)?;
            if let Some(value) = provider.resolve_secret(&entry.name)? {
                pairs.insert(entry.name.clone(), value);
            }
        }
        Self::from_resolved_pairs(provider.profile(), policy, pairs, None)
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn handle_for_name(&self, name: &str) -> Option<SecretHandle> {
        self.by_name.get(name).copied()
    }

    pub fn describe(&self, handle: SecretHandle) -> Result<SecretDescriptor, SecretError> {
        self.records
            .get(&handle)
            .map(VaultRecord::descriptor)
            .ok_or(SecretError::UnknownHandle(handle))
    }

    pub fn handles(&self) -> Vec<SecretDescriptor> {
        self.records.values().map(VaultRecord::descriptor).collect()
    }

    /// Shared immutable [`Redactor`] populated from all resolved secrets whose
    /// policy enables output redaction.
    pub fn redactor(&self) -> Arc<Redactor> {
        self.redactor.clone()
    }

    /// Perform host-mediated HTTP header injection for an opaque handle.
    ///
    /// `template` must contain `{{secret}}` (for example `"Bearer {{secret}}"`),
    /// must not contain other unresolved `{{...}}` placeholders, and neither
    /// `template` nor the resolved secret may contain CR, LF, or NUL bytes.
    pub fn inject_header(
        &self,
        handle: SecretHandle,
        header_name: &str,
        template: &str,
    ) -> Result<InjectedHeader, SecretError> {
        let normalized_header = normalize_header_name(header_name)?;
        let record = self
            .records
            .get(&handle)
            .ok_or(SecretError::UnknownHandle(handle))?;
        if !record.allowed_headers.contains(&normalized_header) {
            return Err(SecretError::HeaderInjectionDenied {
                name: record.name.clone(),
                header: normalized_header,
            });
        }
        if contains_header_control_bytes(template.as_bytes())
            || contains_header_control_bytes(record.value.expose_bytes())
        {
            return Err(SecretError::InvalidHeaderValue);
        }
        if !template.contains(HEADER_SECRET_PLACEHOLDER) {
            return Err(SecretError::InvalidTemplate);
        }
        let rendered = self.render_template(template, &[("secret", handle)])?;
        if contains_header_control_bytes(rendered.expose_bytes()) {
            return Err(SecretError::InvalidHeaderValue);
        }
        Ok(InjectedHeader {
            name: normalized_header,
            value: rendered,
        })
    }

    /// Host-side single-pass template substitution using explicit opaque handle
    /// bindings.
    ///
    /// Substituted secret values are never re-scanned for `{{...}}`, preventing
    /// second-order template expansion when a secret itself contains braces.
    pub fn render_template(
        &self,
        template: &str,
        bindings: &[(&str, SecretHandle)],
    ) -> Result<SecretValue, SecretError> {
        let mut resolved_bindings: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for &(placeholder, handle) in bindings {
            if placeholder.is_empty()
                || !placeholder
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(SecretError::InvalidTemplate);
            }
            let record = self
                .records
                .get(&handle)
                .ok_or(SecretError::UnknownHandle(handle))?;
            if resolved_bindings
                .insert(placeholder, record.value.expose_bytes())
                .is_some()
            {
                return Err(SecretError::InvalidTemplate);
            }
        }

        let bytes = template.as_bytes();
        let mut output = Vec::with_capacity(bytes.len());
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index..].starts_with(b"{{") {
                let rest = &template[index + 2..];
                let Some(end_rel) = rest.find("}}") else {
                    zeroize_and_clear(&mut output);
                    return Err(SecretError::InvalidTemplate);
                };
                let key = &rest[..end_rel];
                if key.is_empty() || key.contains('{') || key.contains('}') {
                    zeroize_and_clear(&mut output);
                    return Err(SecretError::InvalidTemplate);
                }
                let Some(secret_bytes) = resolved_bindings.get(key) else {
                    zeroize_and_clear(&mut output);
                    return Err(SecretError::UnknownTemplateBinding {
                        placeholder: key.to_owned(),
                    });
                };
                output.extend_from_slice(secret_bytes);
                index += 2 + end_rel + 2;
            } else {
                output.push(bytes[index]);
                index += 1;
            }
        }
        Ok(SecretValue::new(output))
    }

    /// Explicit policy-gated read-only byte access by secret name.
    ///
    /// Fails closed with [`SecretError::ReadOnlyBytesDenied`] unless the
    /// secret's [`SecretPolicyEntry`] explicitly sets
    /// `allow_guest_read_only_bytes = true`.
    pub fn resolve_named_bytes_read_only(&self, name: &str) -> Result<&[u8], SecretError> {
        validate_secret_name(name)?;
        let Some(&handle) = self.by_name.get(name) else {
            return Err(SecretError::SecretNotFound {
                name: name.to_owned(),
            });
        };
        self.resolve_handle_bytes_read_only(handle)
    }

    /// Explicit policy-gated read-only byte access by opaque [`SecretHandle`].
    pub fn resolve_handle_bytes_read_only(
        &self,
        handle: SecretHandle,
    ) -> Result<&[u8], SecretError> {
        let record = self
            .records
            .get(&handle)
            .ok_or(SecretError::UnknownHandle(handle))?;
        if !record.allow_guest_read_only_bytes {
            return Err(SecretError::ReadOnlyBytesDenied {
                name: record.name.clone(),
            });
        }
        Ok(record.value.expose_bytes())
    }
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        if &haystack[offset..offset + needle.len()] == needle {
            count = count.saturating_add(1);
            offset += needle.len();
        } else {
            offset += 1;
        }
    }
    count
}

/// Immutable set of secret byte patterns backed directly by `secretspec 0.22`'s
/// [`secretspec::Redactor`] zeroizing Aho-Corasick matcher.
///
/// Exact byte sequences (including arbitrary binary, overlapping, multiline, or
/// ANSI-wrapped values) are replaced with `[REDACTED]` while preserving
/// surrounding bytes. Distinct non-empty patterns are capped at `secretspec`'s
/// 64 KiB combined limit.
#[derive(Clone)]
pub struct Redactor {
    inner: secretspec::Redactor,
    pattern_count: usize,
    max_pattern_len: usize,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Redactor")
            .field("pattern_count", &self.pattern_count)
            .field("max_pattern_len", &self.max_pattern_len)
            .finish()
    }
}

impl Redactor {
    pub fn empty() -> Self {
        let inner = secretspec::Redactor::new(std::iter::empty())
            .expect("empty secretspec::Redactor cannot exceed 64 KiB combined limit");
        Self {
            inner,
            pattern_count: 0,
            max_pattern_len: 0,
        }
    }

    /// Build a [`Redactor`] backed by `secretspec 0.22`'s [`secretspec::Redactor`],
    /// failing closed if distinct non-empty secret bytes exceed `secretspec`'s
    /// 64 KiB combined pattern limit.
    pub fn try_from_secrets<I, B>(secrets: I) -> Result<Self, SecretError>
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        Self::try_from_secret_bytes(
            secrets
                .into_iter()
                .map(|secret| secretspec::SecretBytes::from_vec(secret.into())),
        )
    }

    /// Build a [`Redactor`] from zeroizing [`secretspec::SecretBytes`].
    pub fn try_from_secret_bytes<I>(secrets: I) -> Result<Self, SecretError>
    where
        I: IntoIterator<Item = secretspec::SecretBytes>,
    {
        let mut patterns: Vec<secretspec::SecretBytes> = secrets
            .into_iter()
            .filter(|secret| !secret.expose_secret().is_empty())
            .collect();
        patterns.sort_by(|left, right| left.expose_secret().cmp(right.expose_secret()));
        patterns.dedup_by(|left, right| left.expose_secret() == right.expose_secret());
        let pattern_count = patterns.len();
        let max_pattern_len = patterns
            .iter()
            .map(|secret| secret.expose_secret().len())
            .max()
            .unwrap_or(0);
        let inner = secretspec::Redactor::new(patterns).map_err(|_| {
            SecretError::Provider(
                "redactor secret patterns exceed secretspec 64 KiB combined limit".to_owned(),
            )
        })?;
        Ok(Self {
            inner,
            pattern_count,
            max_pattern_len,
        })
    }

    /// Infallible convenience constructor for small deterministic secret sets.
    ///
    /// # Panics
    ///
    /// Panics if distinct non-empty secret values exceed `secretspec 0.22`'s
    /// 64 KiB combined pattern limit (fail-closed; use
    /// [`Self::try_from_secrets`] for fallible construction).
    pub fn from_secrets<I, B>(secrets: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        Self::try_from_secrets(secrets)
            .expect("redactor secrets exceed secretspec 64 KiB combined limit; use Redactor::try_from_secrets")
    }

    /// Wrap an already-constructed `secretspec 0.22` [`secretspec::Redactor`]
    /// with an explicit lower-bound pattern count.
    pub fn from_secretspec_with_count(inner: secretspec::Redactor, pattern_count: usize) -> Self {
        let normalized_count = if inner.is_empty() {
            0
        } else {
            pattern_count.max(1)
        };
        Self {
            inner,
            pattern_count: normalized_count,
            max_pattern_len: 0,
        }
    }

    /// Wrap an already-constructed `secretspec 0.22` [`secretspec::Redactor`]
    /// (for example from [`secretspec::ValidatedSecrets::redactor`]).
    pub fn from_secretspec(inner: secretspec::Redactor) -> Self {
        let pattern_count = usize::from(!inner.is_empty());
        Self::from_secretspec_with_count(inner, pattern_count)
    }

    /// Borrow the underlying `secretspec 0.22` [`secretspec::Redactor`].
    pub fn as_secretspec(&self) -> &secretspec::Redactor {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    pub fn stream(self: &Arc<Self>) -> RedactionStream {
        RedactionStream::new(self.clone())
    }

    /// Start `secretspec 0.22`'s 7-bit ANSI-aware [`secretspec::TerminalRedactionStream`].
    pub fn terminal_stream(&self) -> secretspec::TerminalRedactionStream {
        self.inner.terminal_stream()
    }

    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        self.inner.redact(input)
    }
}

/// Chunk-boundary-safe streaming redactor backed directly by `secretspec 0.22`'s
/// [`secretspec::RedactionStream`] (including [`RedactionStream::end_region`]
/// for reusing one stream across distinct parsed regions or warm `Store` turns).
///
/// Any trailing suffix that could still complete a registered secret (or a
/// longer overlapping secret) is retained inside `secretspec`'s internal
/// zeroized buffer until subsequent bytes arrive or
/// [`RedactionStream::end_region`] is called. Adjacent and overlapping secret
/// intervals coalesce into a single `[REDACTED]` token per `secretspec 0.22`.
pub struct RedactionStream {
    redactor: Arc<Redactor>,
    inner: secretspec::RedactionStream,
    unflushed_input: bool,
    region_input_bytes: usize,
    region_emitted_bytes: usize,
    region_had_redaction: bool,
    redactions: usize,
    regions_ended: usize,
}

impl fmt::Debug for RedactionStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactionStream")
            .field("pattern_count", &self.redactor.pattern_count())
            .field("unflushed_input", &self.unflushed_input)
            .field("redactions", &self.redactions)
            .field("regions_ended", &self.regions_ended)
            .finish()
    }
}

impl RedactionStream {
    pub fn new(redactor: Arc<Redactor>) -> Self {
        let inner = redactor.as_secretspec().stream();
        Self {
            redactor,
            inner,
            unflushed_input: false,
            region_input_bytes: 0,
            region_emitted_bytes: 0,
            region_had_redaction: false,
            redactions: 0,
            regions_ended: 0,
        }
    }

    /// Feed a chunk of arbitrary bytes through `secretspec::RedactionStream::push`
    /// and append all safely finalized redacted output to `out`.
    pub fn write_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) {
        if input.is_empty() {
            return;
        }
        if self.redactor.is_empty() {
            self.inner.push(input, out);
            return;
        }
        let before = out.len();
        self.inner.push(input, out);
        let emitted = &out[before..];
        self.unflushed_input = true;
        self.region_input_bytes = self.region_input_bytes.saturating_add(input.len());
        self.region_emitted_bytes = self.region_emitted_bytes.saturating_add(emitted.len());

        let emitted_masks = count_non_overlapping(emitted, REDACTED_BYTES);
        let literal_masks = if emitted == input {
            emitted_masks
        } else {
            count_non_overlapping(input, REDACTED_BYTES)
        };
        let added = emitted_masks.saturating_sub(literal_masks);
        if added > 0 {
            self.region_had_redaction = true;
            self.redactions = self.redactions.saturating_add(added);
        }
    }

    /// Finalize the current text/byte region via
    /// [`secretspec::RedactionStream::end_region`], redacting any complete
    /// secret still buffered and emitting any non-matching tail while leaving
    /// this stream ready for subsequent regions.
    pub fn end_region(&mut self, out: &mut Vec<u8>) {
        let before = out.len();
        self.inner.end_region(out);
        let emitted = &out[before..];
        if !self.redactor.is_empty() {
            let added = count_non_overlapping(emitted, REDACTED_BYTES);
            if added > 0 {
                self.redactions = self.redactions.saturating_add(added);
            }
        }
        self.unflushed_input = false;
        self.region_input_bytes = 0;
        self.region_emitted_bytes = 0;
        self.region_had_redaction = false;
        self.regions_ended = self.regions_ended.saturating_add(1);
    }

    /// Finalize the stream at EOF (delegating to [`Self::end_region`]).
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.end_region(out);
    }

    /// Consume this wrapper and return the underlying `secretspec 0.22`
    /// [`secretspec::RedactionStream`].
    pub fn into_secretspec(self) -> secretspec::RedactionStream {
        self.inner
    }

    /// Whether bytes have been pushed into a non-empty redactor since the last
    /// [`Self::end_region`] call and may still hold a retained candidate prefix.
    pub fn has_unflushed_input(&self) -> bool {
        self.unflushed_input
    }

    /// Retained prefix byte count before any redaction in the active region
    /// (and `0` after [`Self::end_region`] or when the redactor is empty).
    ///
    /// Callers checking whether [`Self::end_region`] may still flush bytes
    /// should prefer [`Self::has_unflushed_input`].
    pub fn pending_len(&self) -> usize {
        if !self.unflushed_input || self.redactor.is_empty() {
            0
        } else if !self.region_had_redaction {
            self.region_input_bytes
                .saturating_sub(self.region_emitted_bytes)
        } else {
            self.region_input_bytes
                .saturating_sub(self.region_emitted_bytes)
                .max(1)
        }
    }

    /// Number of coalesced `[REDACTED]` substitutions observed across this
    /// stream.
    pub fn redactions(&self) -> usize {
        self.redactions
    }

    pub fn regions_ended(&self) -> usize {
        self.regions_ended
    }
}

struct ZeroizingBuffer(Vec<u8>);

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        zeroize_and_clear(&mut self.0);
    }
}

/// [`AsyncWrite`] wrapper applying [`RedactionStream`] in front of any async
/// output sink (such as Parru's `BoundedOutput`).
pub struct RedactingAsyncWriter<W> {
    inner: W,
    stream: RedactionStream,
    staged: ZeroizingBuffer,
    staged_offset: usize,
    shutdown_finalized: bool,
}

impl<W> RedactingAsyncWriter<W> {
    pub fn new(inner: W, redactor: Arc<Redactor>) -> Self {
        Self {
            inner,
            stream: RedactionStream::new(redactor),
            staged: ZeroizingBuffer(Vec::new()),
            staged_offset: 0,
            shutdown_finalized: false,
        }
    }

    pub fn redactions(&self) -> usize {
        self.stream.redactions()
    }

    pub fn regions_ended(&self) -> usize {
        self.stream.regions_ended()
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    fn drain_staged(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while self.staged_offset < self.staged.0.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.staged.0[self.staged_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "redacting async writer failed to write staged bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.staged_offset = self.staged_offset.saturating_add(written);
                }
                Poll::Ready(Err(error)) => {
                    zeroize_and_clear(&mut self.staged.0);
                    self.staged_offset = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.staged.0.is_empty() {
            zeroize_and_clear(&mut self.staged.0);
            self.staged_offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> RedactingAsyncWriter<W> {
    /// Finalize the active redaction region, drain all remaining bytes to the
    /// underlying sink, and flush it while keeping the writer reusable.
    pub async fn end_region(&mut self) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        self.stream.end_region(&mut self.staged.0);
        std::future::poll_fn(|cx| self.drain_staged(cx)).await?;
        self.inner.flush().await
    }
}

impl<W> fmt::Debug for RedactingAsyncWriter<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactingAsyncWriter")
            .field("stream", &self.stream)
            .field(
                "staged_remaining",
                &(self.staged.0.len() - self.staged_offset),
            )
            .finish()
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for RedactingAsyncWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.as_mut().get_mut();
        match this.drain_staged(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        this.shutdown_finalized = false;
        this.stream.write_chunk(buf, &mut this.staged.0);
        match this.drain_staged(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // Input bytes have already been ingested into `stream`/`staged`, so
            // report full consumption whether `inner` drained synchronously or
            // parked on backpressure.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.drain_staged(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.shutdown_finalized {
            this.stream.end_region(&mut this.staged.0);
            this.shutdown_finalized = true;
        }
        match this.drain_staged(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn sample_provider() -> InMemorySecretProvider {
        InMemorySecretProvider::new("production")
            .unwrap()
            .with_secret("OPENAI_API_KEY", b"sk-live-secret-987654321")
            .unwrap()
            .with_secret("DB_READ_TOKEN", b"db_ro_optin_token_42")
            .unwrap()
            .with_secret("SHORT_PREFIX", b"sk-live")
            .unwrap()
    }

    fn sample_policy() -> SecretPolicy {
        SecretPolicy::new("production")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("OPENAI_API_KEY")
                    .unwrap()
                    .allow_header("Authorization")
                    .unwrap(),
            )
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("DB_READ_TOKEN")
                    .unwrap()
                    .allow_guest_read_only_bytes(true),
            )
            .unwrap()
            .add_entry(SecretPolicyEntry::new("SHORT_PREFIX").unwrap())
            .unwrap()
    }

    #[test]
    fn vault_denies_guest_plaintext_reads_by_default_and_allows_explicit_opt_in() {
        let provider = sample_provider();
        let policy = sample_policy();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();

        let api_handle = vault.handle_for_name("OPENAI_API_KEY").unwrap();
        let db_handle = vault.handle_for_name("DB_READ_TOKEN").unwrap();
        assert_ne!(api_handle, db_handle);

        // Default policy fails closed on both name-based and handle-based reads.
        assert_eq!(
            vault.resolve_named_bytes_read_only("OPENAI_API_KEY"),
            Err(SecretError::ReadOnlyBytesDenied {
                name: "OPENAI_API_KEY".to_owned(),
            })
        );
        assert_eq!(
            vault.resolve_handle_bytes_read_only(api_handle),
            Err(SecretError::ReadOnlyBytesDenied {
                name: "OPENAI_API_KEY".to_owned(),
            })
        );

        // Explicit opt-in returns read-only bytes.
        assert_eq!(
            vault
                .resolve_named_bytes_read_only("DB_READ_TOKEN")
                .unwrap(),
            b"db_ro_optin_token_42"
        );
        assert_eq!(
            vault.resolve_handle_bytes_read_only(db_handle).unwrap(),
            b"db_ro_optin_token_42"
        );

        // Unknown handle fails closed.
        assert_eq!(
            vault.resolve_handle_bytes_read_only(SecretHandle(999)),
            Err(SecretError::UnknownHandle(SecretHandle(999)))
        );
    }

    #[test]
    fn vault_debug_and_descriptors_never_leak_plaintext() {
        let provider = sample_provider();
        let policy = sample_policy();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();
        let handle = vault.handle_for_name("OPENAI_API_KEY").unwrap();
        let header = vault
            .inject_header(handle, "Authorization", "Bearer {{secret}}")
            .unwrap();

        let rendered_debug = format!(
            "{:?} {:?} {:?} {:?}",
            provider,
            vault,
            vault.describe(handle).unwrap(),
            header
        );
        assert!(!rendered_debug.contains("sk-live-secret-987654321"));
        assert!(!rendered_debug.contains("db_ro_optin_token_42"));
        assert!(!rendered_debug.contains("sk-live"));
        assert!(rendered_debug.contains("[REDACTED]"));
    }

    #[test]
    fn header_injection_enforces_allowlist_and_blocks_crlf_splitting() {
        let mut provider = sample_provider();
        provider
            .insert("BAD_HEADER_SECRET", b"token\r\nX-Injected: evil")
            .unwrap();
        let policy = sample_policy()
            .add_entry(
                SecretPolicyEntry::new("BAD_HEADER_SECRET")
                    .unwrap()
                    .allow_header("X-Custom-Auth")
                    .unwrap(),
            )
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();

        let api_handle = vault.handle_for_name("OPENAI_API_KEY").unwrap();
        let header = vault
            .inject_header(api_handle, "AUTHORIZATION", "Bearer {{secret}}")
            .unwrap();
        assert_eq!(header.name(), "authorization");
        assert_eq!(
            header.value_str().unwrap(),
            "Bearer sk-live-secret-987654321"
        );

        // Header not in allowlist is rejected.
        assert_eq!(
            vault.inject_header(api_handle, "X-Other", "Bearer {{secret}}"),
            Err(SecretError::HeaderInjectionDenied {
                name: "OPENAI_API_KEY".to_owned(),
                header: "x-other".to_owned(),
            })
        );

        // Template CRLF injection is rejected.
        assert_eq!(
            vault.inject_header(api_handle, "Authorization", "Bearer {{secret}}\r\nEvil: 1"),
            Err(SecretError::InvalidHeaderValue)
        );

        // Secret containing CRLF cannot split HTTP headers.
        let bad_handle = vault.handle_for_name("BAD_HEADER_SECRET").unwrap();
        assert_eq!(
            vault.inject_header(bad_handle, "X-Custom-Auth", "{{secret}}"),
            Err(SecretError::InvalidHeaderValue)
        );
    }

    #[test]
    fn template_rendering_is_single_pass_and_rejects_unknown_placeholders() {
        let mut provider = InMemorySecretProvider::new("dev").unwrap();
        provider.insert("FIRST", b"literal-{{second}}").unwrap();
        provider.insert("SECOND", b"top-secret-second").unwrap();
        let policy = SecretPolicy::new("dev")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("FIRST").unwrap())
            .unwrap()
            .add_entry(SecretPolicyEntry::new("SECOND").unwrap())
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();
        let first = vault.handle_for_name("FIRST").unwrap();
        let second = vault.handle_for_name("SECOND").unwrap();

        // `FIRST` contains `{{second}}`, which must NOT be re-expanded.
        let rendered = vault
            .render_template(
                "a={{first}}&b={{second}}",
                &[("first", first), ("second", second)],
            )
            .unwrap();
        assert_eq!(
            rendered.expose_bytes(),
            b"a=literal-{{second}}&b=top-secret-second"
        );

        assert_eq!(
            vault.render_template("a={{missing}}", &[("first", first)]),
            Err(SecretError::UnknownTemplateBinding {
                placeholder: "missing".to_owned(),
            })
        );
        assert_eq!(
            vault.render_template("a={{unclosed", &[("first", first)]),
            Err(SecretError::InvalidTemplate)
        );
    }

    #[test]
    fn required_missing_secret_fails_closed_while_optional_succeeds() {
        let provider = InMemorySecretProvider::new("prod").unwrap();
        let required_policy = SecretPolicy::new("prod")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("MUST_EXIST").unwrap())
            .unwrap();
        assert_eq!(
            SecretVault::from_provider(&provider, &required_policy).unwrap_err(),
            SecretError::SecretNotFound {
                name: "MUST_EXIST".to_owned(),
            }
        );

        let optional_policy = SecretPolicy::new("prod")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("OPTIONAL_KEY").unwrap().optional())
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &optional_policy).unwrap();
        assert!(vault.handle_for_name("OPTIONAL_KEY").is_none());
        assert!(vault.redactor().is_empty());
    }

    #[test]
    fn redaction_stream_handles_arbitrary_chunk_splits_and_overlapping_prefixes() {
        let provider = sample_provider();
        let policy = sample_policy();
        let vault = SecretVault::from_provider(&provider, &policy).unwrap();
        let redactor = vault.redactor();

        let payload =
            b"hdr=\x1b[31msk-live-secret-987654321\x1b[0m mid=sk-live tail=db_ro_optin_token_42!";
        let expected = b"hdr=\x1b[31m[REDACTED]\x1b[0m mid=[REDACTED] tail=[REDACTED]!";

        // Test every fixed chunk width from 1 byte up to the full payload length.
        for chunk_size in 1..=payload.len() {
            let mut stream = redactor.stream();
            let mut out = Vec::new();
            for chunk in payload.chunks(chunk_size) {
                stream.write_chunk(chunk, &mut out);
                assert!(
                    !out.windows(b"secret-987654321".len())
                        .any(|w| w == b"secret-987654321"),
                    "chunk_size={chunk_size} leaked secret mid-stream"
                );
            }
            stream.end_region(&mut out);
            assert_eq!(out, expected, "mismatch for chunk_size={chunk_size}");
            assert_eq!(stream.redactions(), 3);
            assert_eq!(stream.pending_len(), 0);
        }
    }

    #[test]
    fn redaction_stream_end_region_isolates_regions_and_flushes_partial_prefixes() {
        let redactor = Arc::new(Redactor::from_secrets([b"SUPERSECRET".as_slice()]));
        let mut stream = redactor.stream();
        let mut out = Vec::new();

        // Region 1 ends with partial prefix "SUPER" — buffered until end_region().
        stream.write_chunk(b"region1: SUPER", &mut out);
        assert_eq!(out, b"region1: ");
        assert_eq!(stream.pending_len(), 5);

        stream.end_region(&mut out);
        assert_eq!(out, b"region1: SUPER");
        assert_eq!(stream.pending_len(), 0);
        assert_eq!(stream.regions_ended(), 1);
        assert_eq!(stream.redactions(), 0);

        // Region 2 starts with "SECRET": must NOT combine with Region 1's "SUPER",
        // but must still redact a full secret inside Region 2.
        out.clear();
        stream.write_chunk(b"SECRET then SUPER", &mut out);
        stream.write_chunk(b"SECRET!", &mut out);
        stream.end_region(&mut out);
        assert_eq!(out, b"SECRET then [REDACTED]!");
        assert_eq!(stream.regions_ended(), 2);
        assert_eq!(stream.redactions(), 1);
    }

    #[test]
    fn redaction_stream_handles_binary_bytes_coalesced_and_separated_secrets() {
        let secret = vec![0x00, 0xff, 0xde, 0xad, 0xbe, 0xef];
        let redactor = Arc::new(Redactor::from_secrets([secret.clone()]));

        // Per `secretspec 0.22`, immediately adjacent or overlapping secret
        // intervals coalesce into a single `[REDACTED]` span so secret-count
        // boundaries are not leaked.
        let mut adjacent_input = vec![0x01, 0x02];
        adjacent_input.extend_from_slice(&secret);
        adjacent_input.extend_from_slice(&secret);
        adjacent_input.extend_from_slice(&[0xfe, 0x00]);

        let mut adjacent_stream = redactor.stream();
        let mut adjacent_out = Vec::new();
        for chunk in adjacent_input.chunks(2) {
            adjacent_stream.write_chunk(chunk, &mut adjacent_out);
        }
        adjacent_stream.finish(&mut adjacent_out);

        let mut expected_adjacent = vec![0x01, 0x02];
        expected_adjacent.extend_from_slice(REDACTED_BYTES);
        expected_adjacent.extend_from_slice(&[0xfe, 0x00]);
        assert_eq!(adjacent_out, expected_adjacent);
        assert_eq!(adjacent_stream.redactions(), 1);

        // Separated binary secrets emit distinct `[REDACTED]` markers.
        let mut separated_input = vec![0x01, 0x02];
        separated_input.extend_from_slice(&secret);
        separated_input.push(0x20);
        separated_input.extend_from_slice(&secret);
        separated_input.extend_from_slice(&[0xfe, 0x00]);

        let mut separated_stream = redactor.stream();
        let mut separated_out = Vec::new();
        for chunk in separated_input.chunks(2) {
            separated_stream.write_chunk(chunk, &mut separated_out);
        }
        separated_stream.finish(&mut separated_out);

        let mut expected_separated = vec![0x01, 0x02];
        expected_separated.extend_from_slice(REDACTED_BYTES);
        expected_separated.push(0x20);
        expected_separated.extend_from_slice(REDACTED_BYTES);
        expected_separated.extend_from_slice(&[0xfe, 0x00]);
        assert_eq!(separated_out, expected_separated);
        assert_eq!(separated_stream.redactions(), 2);
    }

    #[tokio::test]
    async fn redacting_async_writer_redacts_split_chunks_and_supports_end_region() {
        let redactor = Arc::new(Redactor::from_secrets([b"tok_999_secret".as_slice()]));
        let mut writer = RedactingAsyncWriter::new(Vec::<u8>::new(), redactor);

        writer.write_all(b"turn1: tok_999").await.unwrap();
        writer.write_all(b"_secret\n").await.unwrap();
        writer.end_region().await.unwrap();

        writer.write_all(b"turn2: tok_999").await.unwrap();
        writer.end_region().await.unwrap();

        writer.write_all(b"_secret_tail").await.unwrap();
        writer.shutdown().await.unwrap();

        assert_eq!(writer.redactions(), 1);
        assert_eq!(writer.regions_ended(), 3);
        let captured = writer.into_inner();
        assert_eq!(captured, b"turn1: [REDACTED]\nturn2: tok_999_secret_tail");
    }

    #[test]
    fn secretspec_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SecretSpecProvider>();
        assert_send_sync::<SecretVault>();
        assert_send_sync::<Redactor>();
        assert_send_sync::<RedactionStream>();
    }

    #[test]
    fn secretspec_provider_loads_manifest_and_dotenv_with_opaque_handles_and_host_injection() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("secretspec.toml");
        let dotenv_path = dir.path().join(".env.production");

        let manifest = r#"
[project]
name = "parru-host"
revision = "1.0"

[profiles.default]
OPENAI_API_KEY = { description = "OpenAI API key", required = true }
DB_READ_TOKEN = { description = "Read-only database token", required = true }
OPTIONAL_HOOK = { description = "Optional webhook token", required = false }

[profiles.production]
OPENAI_API_KEY = { description = "Production OpenAI API key", required = true }
"#;
        std::fs::write(&manifest_path, manifest).unwrap();
        std::fs::write(
            &dotenv_path,
            "OPENAI_API_KEY=sk-prod-real-secretspec-99887766\nDB_READ_TOKEN=db_ro_secretspec_token_77\n",
        )
        .unwrap();

        let provider = SecretSpecProvider::from_manifest_path(&manifest_path, "production")
            .unwrap()
            .with_provider("dotenv:.env.production")
            .unwrap()
            .with_caller(secretspec::CallerContext::new("parru-runtime-test"))
            .with_reason("unit test host vault binding");

        assert_eq!(provider.project(), "parru-host");
        assert_eq!(provider.profile(), "production");
        assert_eq!(provider.provider_scheme(), Some("dotenv"));
        assert_eq!(
            provider.available_profiles(),
            &["default".to_owned(), "production".to_owned()]
        );
        assert_eq!(
            provider.list_names().unwrap(),
            vec![
                "DB_READ_TOKEN".to_owned(),
                "OPENAI_API_KEY".to_owned(),
                "OPTIONAL_HOOK".to_owned(),
            ]
        );

        // Value-free preflight report must never include plaintext secret bytes.
        let report = provider.report().unwrap();
        assert_eq!(report.profile, "production");
        assert!(report.all_required_present());

        let policy = SecretPolicy::new("production")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("OPENAI_API_KEY")
                    .unwrap()
                    .allow_header("Authorization")
                    .unwrap(),
            )
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("DB_READ_TOKEN")
                    .unwrap()
                    .allow_guest_read_only_bytes(true),
            )
            .unwrap()
            .add_entry(SecretPolicyEntry::new("OPTIONAL_HOOK").unwrap().optional())
            .unwrap();

        let vault = SecretVault::from_provider(&provider, &policy).unwrap();
        let api_handle = vault.handle_for_name("OPENAI_API_KEY").unwrap();
        let db_handle = vault.handle_for_name("DB_READ_TOKEN").unwrap();
        assert!(vault.handle_for_name("OPTIONAL_HOOK").is_none());

        // Host-mediated header injection works strictly on the host.
        let header = vault
            .inject_header(api_handle, "Authorization", "Bearer {{secret}}")
            .unwrap();
        assert_eq!(header.name(), "authorization");
        assert_eq!(
            header.value_str().unwrap(),
            "Bearer sk-prod-real-secretspec-99887766"
        );

        // Denied-by-default guest byte reads vs explicit opt-in.
        assert_eq!(
            vault.resolve_named_bytes_read_only("OPENAI_API_KEY"),
            Err(SecretError::ReadOnlyBytesDenied {
                name: "OPENAI_API_KEY".to_owned(),
            })
        );
        assert_eq!(
            vault.resolve_handle_bytes_read_only(api_handle),
            Err(SecretError::ReadOnlyBytesDenied {
                name: "OPENAI_API_KEY".to_owned(),
            })
        );
        assert_eq!(
            vault
                .resolve_named_bytes_read_only("DB_READ_TOKEN")
                .unwrap(),
            b"db_ro_secretspec_token_77"
        );
        assert_eq!(
            vault.resolve_handle_bytes_read_only(db_handle).unwrap(),
            b"db_ro_secretspec_token_77"
        );

        // Zero plaintext leakage across Debug and report representations, and
        // zero raw dotenv file paths in provider/vault Debug formatting.
        let debug_dump = format!(
            "{:?} {:?} {:?} {:?} {:?} {:?}",
            provider,
            vault,
            vault.describe(api_handle).unwrap(),
            header,
            vault.redactor(),
            vault.redactor().stream(),
        );
        assert!(!debug_dump.contains("sk-prod-real-secretspec-99887766"));
        assert!(!debug_dump.contains("db_ro_secretspec_token_77"));
        assert!(!debug_dump.contains(".env.production"));
        assert!(debug_dump.contains("[REDACTED]"));

        let report_explain = report.to_explain_string();
        assert!(!report_explain.contains("sk-prod-real-secretspec-99887766"));
        assert!(!report_explain.contains("db_ro_secretspec_token_77"));
    }

    #[test]
    fn secretspec_provider_supports_env_provider_and_scopes() {
        let expected_pkg = std::env::var("CARGO_PKG_NAME")
            .ok()
            .filter(|value| !value.is_empty());
        let (env_var_name, expected_value) = match expected_pkg {
            Some(value) => ("CARGO_PKG_NAME", value),
            None => (
                "PATH",
                std::env::var("PATH").expect("PATH or CARGO_PKG_NAME must exist"),
            ),
        };

        let spec = secretspec::Spec::builder("parru-env-test")
            .profile(
                "default",
                secretspec::Profile::new()
                    .secret(
                        env_var_name,
                        secretspec::Secret::required("Known process env value"),
                    )
                    .secret(
                        "PARRU_UNSET_TEST_SECRET_9999",
                        secretspec::Secret::optional("Unset optional secret"),
                    ),
            )
            .scope("only_present", [env_var_name])
            .build()
            .unwrap();

        let provider = SecretSpecProvider::from_spec(spec, "default")
            .unwrap()
            .with_provider("env")
            .unwrap()
            .with_scope("only_present")
            .unwrap();

        assert_eq!(provider.scope(), Some("only_present"));
        assert_eq!(provider.provider_scheme(), Some("env"));
        assert_eq!(
            provider.list_names().unwrap(),
            vec![env_var_name.to_owned()]
        );

        // Scoped-out secret returns Undeclared -> None (fails closed if required by policy).
        let blocked_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("PARRU_UNSET_TEST_SECRET_9999").unwrap())
            .unwrap();
        assert_eq!(
            SecretVault::from_provider(&provider, &blocked_policy).unwrap_err(),
            SecretError::SecretNotFound {
                name: "PARRU_UNSET_TEST_SECRET_9999".to_owned(),
            }
        );

        // Scoped-in secret resolves cleanly through `secretspec 0.22`'s env provider.
        let allowed_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new(env_var_name)
                    .unwrap()
                    .allow_guest_read_only_bytes(true),
            )
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &allowed_policy).unwrap();
        assert_eq!(
            vault.resolve_named_bytes_read_only(env_var_name).unwrap(),
            expected_value.as_bytes()
        );
    }

    #[test]
    fn secretspec_provider_resolves_binary_bytes_and_rejects_as_path_and_generation() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir
            .path()
            .join("bin_secrets")
            .join("parru-binary-test")
            .join("default");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        let raw_binary = vec![0x00, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x10, 0x20];
        std::fs::write(secrets_dir.join("RAW_KEY"), &raw_binary).unwrap();
        std::fs::write(secrets_dir.join("CERT_FILE"), b"PEM-SECRET-BODY").unwrap();

        let toml = r#"
[project]
name = "parru-binary-test"
revision = "1.0"

[profiles.default]
RAW_KEY = { description = "Raw binary key", required = true }
CERT_FILE = { description = "File-delivered cert", required = true, as_path = true }
MINTED_SECRET = { description = "Generated secret", type = "hex", generate = { bytes = 16 } }
"#;
        let provider = SecretSpecProvider::from_toml(toml, dir.path(), "default")
            .unwrap()
            .with_provider("file:./bin_secrets")
            .unwrap();

        // Arbitrary non-UTF-8 bytes resolve verbatim via `resolve_named_bytes_read_only`.
        let bin_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("RAW_KEY")
                    .unwrap()
                    .allow_guest_read_only_bytes(true),
            )
            .unwrap();
        let vault = SecretVault::from_provider(&provider, &bin_policy).unwrap();
        assert_eq!(
            vault.resolve_named_bytes_read_only("RAW_KEY").unwrap(),
            raw_binary.as_slice()
        );
        assert_eq!(
            vault
                .redactor()
                .redact_bytes(&[0xaa, 0x00, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0xbb]),
            [&[0xaa][..], REDACTED_BYTES, &[0xbb][..]].concat()
        );

        // `as_path = true` is rejected fail-closed by `resolve_named_bytes_read_only`
        // (zero temporary files written to disk).
        let as_path_err = provider.resolve_secret("CERT_FILE").unwrap_err();
        assert!(matches!(as_path_err, SecretError::Provider(_)));
        assert!(!as_path_err.to_string().contains("PEM-SECRET-BODY"));

        // Unprovisioned generatable secret is rejected fail-closed by
        // `resolve_named_bytes_read_only` (no surprise mutations).
        let gen_err = provider.resolve_secret("MINTED_SECRET").unwrap_err();
        assert!(matches!(gen_err, SecretError::Provider(_)));
        assert!(!secrets_dir.join("MINTED_SECRET").exists());
    }

    #[test]
    fn secretspec_provider_sanitizes_errors_and_hides_provider_credentials_in_debug() {
        let dir = tempfile::tempdir().unwrap();
        let toml = r#"
[project]
name = "parru-sanitize-test"
revision = "1.0"

[profiles.default]
API_KEY = { description = "API key", required = true }
"#;
        // Undeclared profile fails closed.
        assert_eq!(
            SecretSpecProvider::from_toml(toml, dir.path(), "unknown_profile").unwrap_err(),
            SecretError::InvalidProfileName
        );

        // Blank or CRLF provider specifications fail closed.
        assert!(
            SecretSpecProvider::from_toml(toml, dir.path(), "default")
                .unwrap()
                .with_provider("   ")
                .is_err()
        );
        assert!(
            SecretSpecProvider::from_toml(toml, dir.path(), "default")
                .unwrap()
                .with_provider("dotenv:.env\r\nX-Bad: 1")
                .is_err()
        );

        // Credentialed provider URI must never appear in Debug or sanitized errors.
        let provider = SecretSpecProvider::from_toml(toml, dir.path(), "default")
            .unwrap()
            .with_provider("unknownscheme://user:super-secret-pass@127.0.0.1/vault")
            .unwrap();
        assert_eq!(provider.provider_scheme(), Some("unknownscheme"));
        let debug_text = format!("{provider:?}");
        assert!(!debug_text.contains("super-secret-pass"));
        assert!(!debug_text.contains("127.0.0.1"));

        let err = provider.resolve_secret("API_KEY").unwrap_err();
        let err_text = format!("{err} {err:?}");
        assert!(!err_text.contains("super-secret-pass"));
        assert!(!err_text.contains("127.0.0.1"));
        assert!(err_text.contains("provider_not_found"));

        // Undeclared scope fails closed with sanitized `invalid_scope` error.
        let scoped = SecretSpecProvider::from_toml(toml, dir.path(), "default")
            .unwrap()
            .with_provider("env")
            .unwrap()
            .with_scope("nonexistent_scope")
            .unwrap();
        let list_err = scoped.list_names().unwrap_err();
        assert!(list_err.to_string().contains("invalid_scope"));
        let resolve_err = scoped.resolve_secret("API_KEY").unwrap_err();
        assert!(resolve_err.to_string().contains("invalid_scope"));
    }

    #[test]
    fn secretspec_provider_honors_manifest_declared_provider_and_validated_redactor() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("secretspec.toml");
        let dotenv_path = dir.path().join(".env.manifest");

        std::fs::write(
            &manifest_path,
            r#"
[project]
name = "parru-manifest-provider"
revision = "1.0"

[defaults]
providers = ["dotenv:.env.manifest"]

[profiles.default]
MANIFEST_TOKEN = { description = "Token loaded from manifest default provider", required = true }
"#,
        )
        .unwrap();
        std::fs::write(&dotenv_path, "MANIFEST_TOKEN=mf_live_secret_2026\n").unwrap();

        // Only run the un-overridden manifest provider assertion if the ambient
        // environment hasn't forced SECRETSPEC_PROVIDER to a different backend.
        if std::env::var_os("SECRETSPEC_PROVIDER").is_none() {
            let provider =
                SecretSpecProvider::from_manifest_path(&manifest_path, "default").unwrap();
            assert_eq!(provider.provider_scheme(), None);
            let policy = SecretPolicy::new("default")
                .unwrap()
                .add_entry(
                    SecretPolicyEntry::new("MANIFEST_TOKEN")
                        .unwrap()
                        .allow_header("X-Api-Key")
                        .unwrap(),
                )
                .unwrap();
            let vault = SecretVault::from_provider(&provider, &policy).unwrap();
            let handle = vault.handle_for_name("MANIFEST_TOKEN").unwrap();
            assert_eq!(
                vault.resolve_named_bytes_read_only("MANIFEST_TOKEN"),
                Err(SecretError::ReadOnlyBytesDenied {
                    name: "MANIFEST_TOKEN".to_owned(),
                })
            );
            let header = vault
                .inject_header(handle, "X-Api-Key", "{{secret}}")
                .unwrap();
            assert_eq!(header.value_str().unwrap(), "mf_live_secret_2026");
        }

        // Verify interoperability with `secretspec::ValidatedSecrets::redactor()`.
        let mut raw = secretspec::Secrets::load_from(&manifest_path)
            .unwrap()
            .with_reason("verify validated redactor interop");
        raw.set_provider("dotenv:.env.manifest");
        raw.set_profile("default");
        let validated = raw.validate().unwrap().unwrap();
        let redactor = Arc::new(Redactor::from_secretspec(validated.redactor().unwrap()));
        let mut stream = redactor.stream();
        let mut out = Vec::new();
        stream.write_chunk(b"tok=mf_live_", &mut out);
        stream.write_chunk(b"secret_2026!", &mut out);
        stream.end_region(&mut out);
        assert_eq!(out, b"tok=[REDACTED]!");
    }

    #[test]
    fn gate2a_redaction_matches_independent_byte_interval_model_for_all_partitions() {
        // Build the union of secret intervals without using the upstream matcher.
        // A connected run of marked bytes becomes one marker, independent of frames.
        let patterns: &[&[u8]] = &[b"abc", b"bcd", b"abcde", b"\0\xff"];
        let redactor = Arc::new(Redactor::try_from_secrets(patterns.iter().copied()).unwrap());
        for input in [
            b"zabcde\0\xffq".as_slice(),
            b"abcdabc",
            b"\0\0\xffab",
            b"abcabxabc",
            b"abcdex",
        ] {
            let mut mask = vec![false; input.len()];
            for pattern in patterns {
                for (i, window) in input.windows(pattern.len()).enumerate() {
                    if window == *pattern {
                        mask[i..i + window.len()].fill(true);
                    }
                }
            }
            let mut expected = Vec::new();
            for (i, &byte) in input.iter().enumerate() {
                if !mask[i] {
                    expected.push(byte);
                } else if i == 0 || !mask[i - 1] {
                    expected.extend_from_slice(b"[REDACTED]");
                }
            }
            assert_eq!(redactor.redact_bytes(input), expected);
            for partition in 0..(1usize << (input.len() - 1)) {
                let mut stream = redactor.stream();
                let mut output = Vec::new();
                let mut start = 0;
                for end in 1..=input.len() {
                    if end == input.len() || partition & (1 << (end - 1)) != 0 {
                        stream.write_chunk(&input[start..end], &mut output);
                        assert!(expected.starts_with(&output));
                        start = end;
                    }
                }
                stream.end_region(&mut output);
                assert_eq!(output, expected, "partition {partition}");
            }
        }
    }

    #[test]
    fn redactor_and_redaction_stream_match_real_secretspec_byte_for_byte() {
        let raw_patterns: Vec<&[u8]> = vec![
            b"abcd",
            b"cdef",
            b"sk-live",
            b"sk-live-secret-987654321",
            b"line1\nline2",
            &[0x00, 0xfe, 0xed, 0xfa, 0xce],
        ];
        let upstream = secretspec::Redactor::new(
            raw_patterns
                .iter()
                .map(|bytes| secretspec::SecretBytes::from_slice(bytes)),
        )
        .unwrap();
        let wrapped = Arc::new(Redactor::try_from_secrets(raw_patterns.iter().copied()).unwrap());

        let region1 = b"ov=abcdef pfx=sk-live-secret-987654321 ml=line1\nline2 tail=sk-li";
        let region2 = b"ve-secret-987654321 bin=\x00\xfe\xed\xfa\xce ok=[REDACTED] end";

        for chunk_size in 1..=region1.len() {
            let mut up_stream = upstream.stream();
            let mut wrap_stream = wrapped.stream();
            let mut up_out = Vec::new();
            let mut wrap_out = Vec::new();

            for chunk in region1.chunks(chunk_size) {
                up_stream.push(chunk, &mut up_out);
                wrap_stream.write_chunk(chunk, &mut wrap_out);
                assert_eq!(
                    wrap_out, up_out,
                    "region1 chunk parity failed for chunk_size={chunk_size}"
                );
            }
            up_stream.end_region(&mut up_out);
            wrap_stream.end_region(&mut wrap_out);
            assert_eq!(
                wrap_out, up_out,
                "region1 end_region parity failed for chunk_size={chunk_size}"
            );

            for chunk in region2.chunks(chunk_size) {
                up_stream.push(chunk, &mut up_out);
                wrap_stream.write_chunk(chunk, &mut wrap_out);
                assert_eq!(
                    wrap_out, up_out,
                    "region2 chunk parity failed for chunk_size={chunk_size}"
                );
            }
            up_stream.end_region(&mut up_out);
            wrap_stream.end_region(&mut wrap_out);
            assert_eq!(
                wrap_out, up_out,
                "region2 end_region parity failed for chunk_size={chunk_size}"
            );
            assert!(!wrap_out.windows(b"abcdef".len()).any(|w| w == b"abcdef"));
            assert!(!wrap_out.windows(b"ef".len()).any(|w| w == b"ef"));
            assert!(!wrap_out.windows(b"line2".len()).any(|w| w == b"line2"));
        }

        // Verify `Redactor::from_secretspec` and `terminal_stream()` interoperability.
        let imported = Redactor::from_secretspec(upstream);
        assert!(!imported.is_empty());
        assert_eq!(imported.redact_bytes(b"ov=abcdef!"), b"ov=[REDACTED]!");

        let mut term = wrapped.terminal_stream();
        let mut term_out = Vec::new();
        term.push(b"\x1b[31msk-live-secret-987654321\x1b[0m", &mut term_out);
        term.finish(&mut term_out);
        assert_eq!(term_out, b"\x1b[31m[REDACTED]\x1b[0m");

        // Verify `try_from_secrets` fails closed when exceeding secretspec's 64 KiB cap.
        let oversized = vec![b'A'; 64 * 1024 + 1];
        assert!(matches!(
            Redactor::try_from_secrets([oversized]),
            Err(SecretError::Provider(_))
        ));
    }

    #[test]
    fn from_inline_spec_json_supports_v2_schema_policies_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let api_tok = "parru_inline_tok_91a2b3";
        let pem_body = "-----BEGIN PRIVATE KEY-----\nINLINE_KEY_BODY_77\n-----END PRIVATE KEY-----";
        std::fs::write(
            dir.path().join("inline.env"),
            format!(
                "API_TOKEN=\"{api_tok}\"\nTLS_KEY=\"{}\"\n",
                pem_body.replace('\n', "\\n")
            ),
        )
        .unwrap();

        let inline_json = serde_json::json!({
            "project": { "name": "parru-inline-test", "revision": "1.0" },
            "defaults": { "providers": ["dotenv:inline.env"] },
            "scopes": { "core": { "secrets": ["API_TOKEN", "TLS_KEY"] } },
            "profiles": {
                "default": {
                    "defaults": { "required": true },
                    "secrets": {
                        "API_TOKEN": {
                            "description": "API token",
                            "required": { "at_least_one": ["auth"] }
                        },
                        "ALT_API_TOKEN": {
                            "description": "Alternate API token",
                            "required": { "at_least_one": ["auth"] }
                        },
                        "TLS_KEY": {
                            "description": "TLS key",
                            "as_path": true,
                            "required": true
                        },
                        "GEN_NONCE": {
                            "description": "Generated nonce",
                            "required": false,
                            "type": "password",
                            "generate": { "length": 24 }
                        }
                    }
                }
            }
        })
        .to_string();

        let mv = ZeroizingMemoryVault::new();
        let provider =
            SecretSpecProvider::from_inline_spec_json(&inline_json, dir.path(), "default")
                .unwrap()
                .with_provider("dotenv:inline.env")
                .unwrap()
                .with_as_path_delivery(AsPathDeliveryMode::MemoryVault(mv.clone()));
        assert_eq!(provider.project(), "parru-inline-test");
        assert_eq!(
            provider.declared_names(),
            &["ALT_API_TOKEN", "API_TOKEN", "GEN_NONCE", "TLS_KEY"]
        );
        assert!(matches!(
            provider.as_path_delivery_mode(),
            AsPathDeliveryMode::MemoryVault(_)
        ));

        // Deny generation by default.
        let deny_gen_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("API_TOKEN").unwrap())
            .unwrap()
            .add_entry(SecretPolicyEntry::new("ALT_API_TOKEN").unwrap().optional())
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("TLS_KEY")
                    .unwrap()
                    .allow_as_path(true),
            )
            .unwrap()
            .add_entry(SecretPolicyEntry::new("GEN_NONCE").unwrap().optional())
            .unwrap();
        assert_eq!(
            provider.validate_with_policy(&deny_gen_policy).unwrap_err(),
            SecretError::GenerationDenied {
                name: "GEN_NONCE".to_owned()
            }
        );
        assert_eq!(mv.slot_count(), 0);

        // Allow both as_path (RAM vault) and generation.
        let allow_policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(SecretPolicyEntry::new("API_TOKEN").unwrap())
            .unwrap()
            .add_entry(SecretPolicyEntry::new("ALT_API_TOKEN").unwrap().optional())
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("TLS_KEY")
                    .unwrap()
                    .allow_as_path(true),
            )
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("GEN_NONCE")
                    .unwrap()
                    .optional()
                    .allow_generation(true),
            )
            .unwrap();
        let session = provider.validate_with_policy(&allow_policy).unwrap();
        assert_eq!(mv.disk_files_created(), 0);
        assert_eq!(mv.slot_count(), 1);
        let shared_vault = session.vault_arc();
        assert_eq!(shared_vault.redactor().pattern_count(), 3);
        let tls_h = shared_vault.handle_for_name("TLS_KEY").unwrap();
        let tls_desc = shared_vault.describe(tls_h).unwrap();
        assert!(tls_desc.allow_as_path);
        assert!(!tls_desc.allow_generation);
        let nonce_h = shared_vault.handle_for_name("GEN_NONCE").unwrap();
        assert!(shared_vault.describe(nonce_h).unwrap().allow_generation);

        let dbg = format!("{provider:?} {session:?}");
        assert!(!dbg.contains(api_tok));
        assert!(!dbg.contains("INLINE_KEY_BODY_77"));
        assert!(!dbg.contains("inline.env"));

        // Reject unknown top-level / secret fields.
        let unknown_top = serde_json::json!({
            "project": { "name": "bad" },
            "profiles": { "default": { "secrets": {} } },
            "extra_bogus": 1
        })
        .to_string();
        assert!(
            SecretSpecProvider::from_inline_spec_json(&unknown_top, dir.path(), "default").is_err()
        );

        let unknown_secret = serde_json::json!({
            "project": { "name": "bad" },
            "profiles": { "default": { "secrets": { "X": { "typo": true } } } }
        })
        .to_string();
        assert!(
            SecretSpecProvider::from_inline_spec_json(&unknown_secret, dir.path(), "default")
                .is_err()
        );

        // Reject project.extends without leaking target path.
        let with_extends = serde_json::json!({
            "project": { "name": "bad", "extends": ["../secret-base.toml"] },
            "profiles": { "default": { "secrets": {} } }
        })
        .to_string();
        let ext_err =
            SecretSpecProvider::from_inline_spec_json(&with_extends, dir.path(), "default")
                .unwrap_err()
                .to_string();
        assert!(ext_err.contains("project.extends"));
        assert!(!ext_err.contains("secret-base.toml"));
    }

    #[test]
    fn from_resolved_pairs_with_extra_redactions_redacts_host_only_material() {
        let policy = SecretPolicy::new("default")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("TLS_PATH")
                    .unwrap()
                    .allow_as_path(true),
            )
            .unwrap();
        let mut pairs = BTreeMap::new();
        pairs.insert(
            "TLS_PATH".to_owned(),
            SecretValue::from_utf8("/tmp/ephemeral-lease/key.pem"),
        );
        let extra = [SecretValue::from_utf8("SUPER_SECRET_PEM_BODY_42")];
        let vault = SecretVault::from_resolved_pairs_with_extra_redactions(
            "default", &policy, pairs, &extra, None,
        )
        .unwrap();
        let redacted = vault
            .redactor()
            .redact_bytes(b"leak=SUPER_SECRET_PEM_BODY_42!");
        assert_eq!(redacted, b"leak=[REDACTED]!");
        assert!(vault.resolve_named_bytes_read_only("TLS_PATH").is_err());
    }

    #[test]
    fn ephemeral_file_lease_private_fallback_permissions_and_drop_cleanup() {
        let collector = EphemeralFileLeaseCollector::new();
        let secret_payload =
            b"-----BEGIN PRIVATE KEY-----\nFALLBACK_KEY_99\n-----END PRIVATE KEY-----";
        // Traversal / unsafe suffixes are sanitized safely without escaping the private tempdir.
        assert_eq!(
            EphemeralFileLeaseCollector::sanitize_suffix(Some("../evil.pem")),
            ""
        );
        assert_eq!(
            EphemeralFileLeaseCollector::sanitize_suffix(Some(".pem")),
            ".pem"
        );

        let path = collector
            .materialize_private_fallback(secret_payload, Some(".pem"))
            .expect("materialize private fallback");
        let batch = collector.take_batch();
        assert!(
            path.is_file(),
            "fallback file must exist while batch is alive"
        );
        assert!(path.to_string_lossy().ends_with(".pem"));
        assert_eq!(std::fs::read(&path).unwrap(), secret_payload);
        let parent_dir = path.parent().expect("parent dir").to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let dir_mode = std::fs::metadata(&parent_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "fallback secret file must be 0o600");
            assert_eq!(dir_mode, 0o700, "fallback secret dir must be 0o700");
        }
        drop(batch);
        assert!(
            !path.exists(),
            "fallback secret file must be deleted on drop"
        );
        assert!(
            !parent_dir.exists(),
            "fallback secret dir must be deleted on drop"
        );
    }
}
