//! GIL-released PyO3 bindings over `parru_runtime::secrets` (`secretspec 0.22.0`).
//!
//! Enforces Parru's zero-plaintext-leakage invariants:
//! - `__repr__` and error strings never embed raw secret bytes, file paths, or
//!   credentialed provider URIs.
//! - Direct byte reads, `as_path` materialization, and secret generation fail
//!   closed unless explicitly opted in per secret policy.
//! - All streaming output passes through chunk-boundary-safe `RedactionStream`.
//! - Live `secretspec 0.22.0` manifest, TOML, inline-spec v2, and pre-resolved
//!   PyPI `secretspec` loading executes off-GIL (`py.detach`).

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use parru_runtime::secrets::{
    AsPathDeliveryMode, InMemorySecretProvider, InjectedHeader, REDACTED_PLACEHOLDER,
    RedactionStream, Redactor, SecretDescriptor, SecretError, SecretHandle, SecretPolicy,
    SecretPolicyEntry, SecretSpecIpcInfo, SecretSpecProvider, SecretValue, SecretVault,
    ValidatedSecretSession, ZeroizingMemoryVault,
};
use pyo3::{
    exceptions::{PyTypeError, PyValueError},
    prelude::*,
    types::{PyByteArray, PyBytes, PyDict, PyList, PyString},
};
use secretspec::{CallerContext, ResolutionReport, ResolutionStatus, RetryPolicy};

use crate::{SecretVaultError, extract_bytes_or_str, extract_bytes_strict, lock_unpoisoned};

fn map_secret_err(err: SecretError) -> PyErr {
    SecretVaultError::new_err(err.to_string())
}

fn sanitize_provider_scheme(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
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

fn parse_as_path_delivery(raw: &str) -> PyResult<(&'static str, AsPathDeliveryMode)> {
    match raw {
        "forbidden" => Ok(("forbidden", AsPathDeliveryMode::Forbidden)),
        "memory_vault" => Ok((
            "memory_vault",
            AsPathDeliveryMode::MemoryVault(ZeroizingMemoryVault::new()),
        )),
        "ephemeral_file_lease" => Ok((
            "ephemeral_file_lease",
            AsPathDeliveryMode::EphemeralFileLease,
        )),
        other => Err(PyValueError::new_err(format!(
            "unknown as_path_delivery mode {other:?}; expected 'forbidden', 'memory_vault', or 'ephemeral_file_lease'"
        ))),
    }
}

fn parse_retry_policy(max_attempts: Option<u32>) -> PyResult<Option<RetryPolicy>> {
    match max_attempts {
        Some(n) => RetryPolicy::new(n)
            .map(Some)
            .map_err(|_| SecretVaultError::new_err("retry_max_attempts must be between 1 and 10")),
        None => Ok(None),
    }
}

fn extract_optional_policies(
    policies: Option<&Bound<'_, PyList>>,
) -> PyResult<Option<Vec<SecretPolicyEntry>>> {
    match policies {
        Some(list) => {
            let mut entries = Vec::with_capacity(list.len());
            for item in list.iter() {
                let py_entry: PySecretPolicyEntry = item.extract()?;
                entries.push(py_entry.entry);
            }
            Ok(Some(entries))
        }
        None => Ok(None),
    }
}

fn extract_optional_str_attr(obj: &Bound<'_, PyAny>, attr: &str) -> PyResult<Option<String>> {
    let val = match obj.getattr(attr) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if val.is_none() {
        return Ok(None);
    }
    let s: String = val
        .extract()
        .map_err(|_| PyTypeError::new_err(format!("caller.{attr} must be str or None")))?;
    Ok(Some(s))
}

/// Extract a [`CallerContext`] from either [`PyCallerContext`] or a duck-typed
/// Python object (such as PyPI `secretspec.CallerContext`).
fn extract_caller_context(caller: Option<&Bound<'_, PyAny>>) -> PyResult<Option<CallerContext>> {
    let Some(obj) = caller else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if let Ok(py_caller) = obj.extract::<PyCallerContext>() {
        return Ok(Some(py_caller.to_rust()?));
    }
    let name_attr = obj
        .getattr("name")
        .map_err(|_| PyTypeError::new_err("caller must expose a non-empty str `name` attribute"))?;
    let name: String = name_attr
        .extract()
        .map_err(|_| PyTypeError::new_err("caller.name must be str"))?;
    if name.trim().is_empty() {
        return Err(PyValueError::new_err("caller.name must be non-empty"));
    }
    let mut ctx = CallerContext::new(name);
    if let Some(version) = extract_optional_str_attr(obj, "version")? {
        ctx = ctx.with_version(version);
    }
    if let Some(operation) = extract_optional_str_attr(obj, "operation")? {
        ctx = ctx.with_operation(operation);
    }
    if let Some(resource) = extract_optional_str_attr(obj, "resource")? {
        ctx = ctx.with_resource(resource);
    }
    Ok(Some(ctx))
}

fn extract_extra_redaction_patterns(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<SecretValue>> {
    let Some(iter_obj) = obj else {
        return Ok(Vec::new());
    };
    if iter_obj.is_none() {
        return Ok(Vec::new());
    }
    if iter_obj.is_instance_of::<PyString>()
        || iter_obj.is_instance_of::<PyBytes>()
        || iter_obj.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(
            "extra_redaction_patterns must be an iterable of bytes/str, not a single str, bytes, or bytearray",
        ));
    }
    let mut patterns = Vec::new();
    for item in iter_obj.try_iter()? {
        let item = item?;
        let bytes = extract_bytes_or_str(&item, "extra_redaction_pattern")?;
        patterns.push(SecretValue::new(bytes.into_vec()));
    }
    Ok(patterns)
}

fn resolution_status_str(status: &ResolutionStatus) -> &'static str {
    match status {
        ResolutionStatus::Resolved => "resolved",
        ResolutionStatus::MissingRequired => "missing_required",
        ResolutionStatus::MissingOptional => "missing_optional",
    }
}

fn load_spec_provider_from_args(
    manifest_path: Option<PathBuf>,
    toml: Option<String>,
    inline_spec_json: Option<String>,
    base_dir: Option<PathBuf>,
    profile: &str,
) -> Result<SecretSpecProvider, SecretError> {
    let count = usize::from(manifest_path.is_some())
        + usize::from(toml.is_some())
        + usize::from(inline_spec_json.is_some());
    if count != 1 {
        return Err(SecretError::Provider(
            "supply exactly one of manifest_path, toml, or inline_spec_json".to_owned(),
        ));
    }
    if let Some(path) = manifest_path {
        SecretSpecProvider::from_manifest_path(path, profile)
    } else if let Some(toml_src) = toml {
        let dir = base_dir.ok_or_else(|| {
            SecretError::Provider("base_dir is required when using toml source".to_owned())
        })?;
        SecretSpecProvider::from_toml(&toml_src, dir, profile)
    } else if let Some(spec_json) = inline_spec_json {
        let dir = base_dir.ok_or_else(|| {
            SecretError::Provider(
                "base_dir is required when using inline_spec_json source".to_owned(),
            )
        })?;
        SecretSpecProvider::from_inline_spec_json(&spec_json, dir, profile)
    } else {
        unreachable!()
    }
}

struct LoadedSecretSpecVault {
    vault: Arc<SecretVault>,
    project: Option<String>,
    scope: Option<String>,
    provider_scheme: Option<String>,
    as_path_delivery: &'static str,
    memvault: Option<ZeroizingMemoryVault>,
    report: PySecretReport,
    schema_json: Option<String>,
    session_lease: ValidatedSecretSession,
}

#[allow(clippy::too_many_arguments)]
fn build_vault_from_secretspec(
    mut spec_provider: SecretSpecProvider,
    profile: String,
    provider: Option<String>,
    scope: Option<String>,
    reason: Option<String>,
    caller: Option<CallerContext>,
    retry_policy: Option<RetryPolicy>,
    as_path_label: &'static str,
    as_path_mode: AsPathDeliveryMode,
    explicit_policies: Option<Vec<SecretPolicyEntry>>,
) -> Result<LoadedSecretSpecVault, SecretError> {
    if let Some(provider_spec) = provider {
        spec_provider = spec_provider.with_provider(provider_spec)?;
    }
    if let Some(scope_name) = scope {
        spec_provider = spec_provider.with_scope(scope_name)?;
    }
    if let Some(reason_text) = reason {
        spec_provider = spec_provider.with_reason(reason_text);
    }
    if let Some(caller_ctx) = caller {
        spec_provider = spec_provider.with_caller(caller_ctx);
    }
    if let Some(policy_retry) = retry_policy {
        spec_provider = spec_provider.with_retry_policy(policy_retry);
    }
    spec_provider = spec_provider.with_as_path_delivery(as_path_mode);

    let schema_json = spec_provider.schema_json(None).ok();

    let mut policy = SecretPolicy::new(profile)?;
    match explicit_policies {
        Some(entries) => {
            for entry in entries {
                policy = policy.add_entry(entry)?;
            }
        }
        None => {
            // Validate active profile/scope via value-free report and mirror each
            // declared secret's required/optional contract with strict least-privilege
            // defaults (deny guest bytes, deny as_path, deny generation, no headers,
            // redact in output).
            let report = spec_provider.report()?;
            for item in report.secrets {
                let mut entry = SecretPolicyEntry::new(item.name)?;
                if !item.required {
                    entry = entry.optional();
                }
                policy = policy.add_entry(entry)?;
            }
        }
    }

    let session = spec_provider.validate_with_policy(&policy)?;
    let vault = session.vault_arc();
    let memvault = session.memvault().cloned();
    let project = Some(spec_provider.project().to_owned());
    let active_scope = spec_provider.scope().map(str::to_owned);
    let provider_scheme = spec_provider
        .provider_scheme()
        .map(str::to_owned)
        .or_else(|| {
            let s = sanitize_provider_scheme(&session.report().provider);
            (!s.is_empty()).then_some(s)
        });
    let py_report = PySecretReport::from_rust(session.report(), active_scope.clone());
    Ok(LoadedSecretSpecVault {
        vault,
        project,
        scope: active_scope,
        provider_scheme,
        as_path_delivery: as_path_label,
        memvault,
        report: py_report,
        schema_json,
        session_lease: session,
    })
}

/// Caller-asserted software-integration attribution metadata forwarded to
/// audited `secretspec 0.22` providers. Never satisfies `require_reason`.
#[pyclass(name = "PyCallerContext", frozen, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PyCallerContext {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub version: Option<String>,
    #[pyo3(get)]
    pub operation: Option<String>,
    #[pyo3(get)]
    pub resource: Option<String>,
}

impl PyCallerContext {
    fn to_rust(&self) -> PyResult<CallerContext> {
        if self.name.trim().is_empty() {
            return Err(PyValueError::new_err("caller.name must be non-empty"));
        }
        let mut ctx = CallerContext::new(self.name.clone());
        if let Some(version) = &self.version {
            ctx = ctx.with_version(version.clone());
        }
        if let Some(operation) = &self.operation {
            ctx = ctx.with_operation(operation.clone());
        }
        if let Some(resource) = &self.resource {
            ctx = ctx.with_resource(resource.clone());
        }
        Ok(ctx)
    }
}

#[pymethods]
impl PyCallerContext {
    #[new]
    #[pyo3(signature = (name, version=None, operation=None, resource=None))]
    pub fn new(
        name: String,
        version: Option<String>,
        operation: Option<String>,
        resource: Option<String>,
    ) -> PyResult<Self> {
        if name.trim().is_empty() {
            return Err(PyValueError::new_err("caller name must be non-empty"));
        }
        Ok(Self {
            name,
            version,
            operation,
            resource,
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "CallerContext(name={:?}, version={:?}, operation={:?}, resource={:?})",
            self.name, self.version, self.operation, self.resource,
        )
    }
}

/// Wire protocol constants exported by `secretspec-ipc = "=0.22.0"`.
#[pyclass(name = "PySecretSpecIpcInfo", frozen, from_py_object)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PySecretSpecIpcInfo {
    #[pyo3(get)]
    pub wire_version: u32,
    #[pyo3(get)]
    pub max_frame_bytes: usize,
    #[pyo3(get)]
    pub min_frame_bytes: usize,
    #[pyo3(get)]
    pub max_in_flight: usize,
}

impl From<SecretSpecIpcInfo> for PySecretSpecIpcInfo {
    fn from(info: SecretSpecIpcInfo) -> Self {
        Self {
            wire_version: info.wire_version,
            max_frame_bytes: info.max_frame_bytes,
            min_frame_bytes: info.min_frame_bytes,
            max_in_flight: info.max_in_flight,
        }
    }
}

#[pymethods]
impl PySecretSpecIpcInfo {
    fn __repr__(&self) -> String {
        format!(
            "SecretSpecIpcInfo(wire_version={}, max_frame_bytes={}, min_frame_bytes={}, max_in_flight={})",
            self.wire_version, self.max_frame_bytes, self.min_frame_bytes, self.max_in_flight,
        )
    }
}

/// Value-free resolution provenance entry for a single declared secret.
#[pyclass(name = "PySecretReportEntry", frozen, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PySecretReportEntry {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub status: String,
    #[pyo3(get)]
    pub required: bool,
    #[pyo3(get)]
    pub source_provider: Option<String>,
    #[pyo3(get)]
    pub default_applied: bool,
    #[pyo3(get)]
    pub generated: bool,
    #[pyo3(get)]
    pub as_path: bool,
}

#[pymethods]
impl PySecretReportEntry {
    fn __repr__(&self) -> String {
        format!(
            "SecretReportEntry(name={:?}, status={:?}, required={}, source_provider={:?}, default_applied={}, generated={}, as_path={})",
            self.name,
            self.status,
            self.required,
            self.source_provider,
            self.default_applied,
            self.generated,
            self.as_path,
        )
    }
}

/// Value-free, credential-sanitized resolution report for a profile/scope.
#[pyclass(name = "PySecretReport", frozen, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PySecretReport {
    #[pyo3(get)]
    pub provider_scheme: String,
    #[pyo3(get)]
    pub profile: String,
    #[pyo3(get)]
    pub scope: Option<String>,
    #[pyo3(get)]
    pub secrets: Vec<PySecretReportEntry>,
}

impl PySecretReport {
    fn from_rust(report: &ResolutionReport, scope_override: Option<String>) -> Self {
        let secrets = report
            .secrets
            .iter()
            .map(|entry| PySecretReportEntry {
                name: entry.name.clone(),
                status: resolution_status_str(&entry.status).to_owned(),
                required: entry.required,
                source_provider: entry
                    .source_provider
                    .as_deref()
                    .map(sanitize_provider_scheme)
                    .filter(|s| !s.is_empty()),
                default_applied: entry.default_applied,
                generated: entry.generated,
                as_path: entry.as_path,
            })
            .collect();
        Self {
            provider_scheme: sanitize_provider_scheme(&report.provider),
            profile: report.profile.clone(),
            scope: scope_override.or_else(|| report.scope.clone()),
            secrets,
        }
    }
}

#[pymethods]
impl PySecretReport {
    pub fn __repr__(&self) -> String {
        format!(
            "SecretReport(provider_scheme={:?}, profile={:?}, scope={:?}, secrets={})",
            self.provider_scheme,
            self.profile,
            self.scope,
            self.secrets.len(),
        )
    }
}

/// Opaque capability handle referencing a bound secret inside a [`PySecretVault`].
#[pyclass(name = "PySecretHandle", frozen, eq, hash, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PySecretHandle {
    handle: SecretHandle,
}

impl PySecretHandle {
    pub(crate) fn inner(&self) -> SecretHandle {
        self.handle
    }
}

#[pymethods]
impl PySecretHandle {
    #[getter]
    pub fn raw_id(&self) -> u64 {
        self.handle.raw_id()
    }

    fn __repr__(&self) -> String {
        format!("SecretHandle({})", self.handle.raw_id())
    }
}

/// Flexible argument accepting either a [`PySecretHandle`] or a numeric handle ID.
#[derive(FromPyObject)]
pub enum HandleArg {
    Handle(PySecretHandle),
    RawId(u64),
}

/// Non-secret metadata describing a bound secret handle.
#[pyclass(name = "PySecretDescriptor", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PySecretDescriptor {
    #[pyo3(get)]
    pub handle: PySecretHandle,
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub allow_guest_read_only_bytes: bool,
    #[pyo3(get)]
    pub allow_as_path: bool,
    #[pyo3(get)]
    pub allow_generation: bool,
    #[pyo3(get)]
    pub allowed_headers: Vec<String>,
    #[pyo3(get)]
    pub redact_in_output: bool,
}

impl From<SecretDescriptor> for PySecretDescriptor {
    fn from(desc: SecretDescriptor) -> Self {
        Self {
            handle: PySecretHandle {
                handle: desc.handle,
            },
            name: desc.name,
            allow_guest_read_only_bytes: desc.allow_guest_read_only_bytes,
            allow_as_path: desc.allow_as_path,
            allow_generation: desc.allow_generation,
            allowed_headers: desc.allowed_headers.into_iter().collect(),
            redact_in_output: desc.redact_in_output,
        }
    }
}

#[pymethods]
impl PySecretDescriptor {
    fn __repr__(&self) -> String {
        format!(
            "SecretDescriptor(name={:?}, handle={}, allow_guest_read_only_bytes={}, allow_as_path={}, allow_generation={}, allowed_headers={:?}, redact_in_output={})",
            self.name,
            self.handle.raw_id(),
            self.allow_guest_read_only_bytes,
            self.allow_as_path,
            self.allow_generation,
            self.allowed_headers,
            self.redact_in_output,
        )
    }
}

/// Declarative per-secret access and redaction policy entry.
#[pyclass(name = "PySecretPolicyEntry", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PySecretPolicyEntry {
    entry: SecretPolicyEntry,
}

#[pymethods]
impl PySecretPolicyEntry {
    #[new]
    #[pyo3(signature = (
        name,
        required=true,
        allow_guest_read_only_bytes=false,
        allowed_headers=Vec::new(),
        redact_in_output=true,
        allow_as_path=false,
        allow_generation=false
    ))]
    pub fn new(
        name: String,
        required: bool,
        allow_guest_read_only_bytes: bool,
        allowed_headers: Vec<String>,
        redact_in_output: bool,
        allow_as_path: bool,
        allow_generation: bool,
    ) -> PyResult<Self> {
        let mut entry = SecretPolicyEntry::new(name)
            .map_err(map_secret_err)?
            .allow_guest_read_only_bytes(allow_guest_read_only_bytes)
            .allow_as_path(allow_as_path)
            .allow_generation(allow_generation)
            .redact_in_output(redact_in_output);
        if !required {
            entry = entry.optional();
        }
        for header in allowed_headers {
            entry = entry.allow_header(&header).map_err(map_secret_err)?;
        }
        Ok(Self { entry })
    }

    #[getter]
    pub fn name(&self) -> &str {
        &self.entry.name
    }

    #[getter]
    pub fn required(&self) -> bool {
        self.entry.required
    }

    #[getter]
    pub fn allow_guest_read_only_bytes(&self) -> bool {
        self.entry.allow_guest_read_only_bytes
    }

    #[getter]
    pub fn allow_as_path(&self) -> bool {
        self.entry.allow_as_path
    }

    #[getter]
    pub fn allow_generation(&self) -> bool {
        self.entry.allow_generation
    }

    #[getter]
    pub fn allowed_headers(&self) -> Vec<String> {
        self.entry.allowed_headers.iter().cloned().collect()
    }

    #[getter]
    pub fn redact_in_output(&self) -> bool {
        self.entry.redact_in_output
    }

    fn __repr__(&self) -> String {
        format!(
            "SecretPolicyEntry(name={:?}, required={}, allow_guest_read_only_bytes={}, allow_as_path={}, allow_generation={}, allowed_headers={:?}, redact_in_output={})",
            self.entry.name,
            self.entry.required,
            self.entry.allow_guest_read_only_bytes,
            self.entry.allow_as_path,
            self.entry.allow_generation,
            self.entry.allowed_headers,
            self.entry.redact_in_output,
        )
    }
}

/// Host-constructed HTTP header with an injected secret value.
///
/// `__repr__` always hides the secret value with `[REDACTED]`.
#[pyclass(name = "PyInjectedHeader", frozen)]
pub struct PyInjectedHeader {
    #[pyo3(get)]
    pub name: String,
    inner: InjectedHeader,
}

#[pymethods]
impl PyInjectedHeader {
    /// Host-only explicit access to the rendered header bytes.
    pub fn expose_value_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.value_bytes())
    }

    /// Host-only explicit access to the rendered header as UTF-8 text.
    pub fn expose_value_str(&self) -> PyResult<String> {
        self.inner
            .value_str()
            .map(str::to_owned)
            .map_err(|_| SecretVaultError::new_err("injected header value is not valid UTF-8"))
    }

    pub fn __repr__(&self) -> String {
        format!(
            "InjectedHeader(name={:?}, value={:?})",
            self.name, REDACTED_PLACEHOLDER
        )
    }
}

/// Chunk-boundary-safe streaming output redactor with reusable `end_region()`.
#[pyclass(name = "PyRedactionStream", frozen)]
pub struct PyRedactionStream {
    stream: Mutex<RedactionStream>,
}

impl PyRedactionStream {
    pub(crate) fn from_redactor(redactor: Arc<Redactor>) -> Self {
        Self {
            stream: Mutex::new(RedactionStream::new(redactor)),
        }
    }
}

#[pymethods]
impl PyRedactionStream {
    /// Construct a standalone streaming redactor from an iterable of secret values (`bytes` or `str`).
    ///
    /// Fails closed with `SecretVaultError` if distinct patterns exceed `secretspec`'s
    /// 64 KiB combined limit (never panics across FFI).
    #[classmethod]
    pub fn from_secrets(
        _cls: &Bound<'_, pyo3::types::PyType>,
        py: Python<'_>,
        secrets: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        if secrets.is_instance_of::<PyString>()
            || secrets.is_instance_of::<PyBytes>()
            || secrets.is_instance_of::<PyByteArray>()
        {
            return Err(PyTypeError::new_err(
                "secrets must be an iterable of secret values, not a single str, bytes, or bytearray",
            ));
        }
        let mut patterns: Vec<SecretValue> = Vec::new();
        for item in secrets.try_iter()? {
            let item = item?;
            let bytes = extract_bytes_or_str(&item, "secret")?;
            patterns.push(SecretValue::new(bytes.into_vec()));
        }
        let redactor = py
            .detach(move || {
                Redactor::try_from_secret_bytes(patterns.iter().map(SecretValue::to_secret_bytes))
            })
            .map_err(map_secret_err)?;
        Ok(Self::from_redactor(Arc::new(redactor)))
    }

    /// Feed an arbitrary byte chunk and return all safely finalized redacted bytes.
    pub fn write_chunk<'py>(
        &self,
        py: Python<'py>,
        chunk: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let input = extract_bytes_strict(chunk, "chunk")?;
        let stream = &self.stream;
        let out = py.detach(|| {
            let slice = input.as_bytes();
            let mut out = Vec::with_capacity(slice.len());
            lock_unpoisoned(stream).write_chunk(slice, &mut out);
            out
        });
        Ok(PyBytes::new(py, &out))
    }

    /// Finalize the active region and emit any non-matching tail while keeping the stream reusable.
    pub fn end_region<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let stream = &self.stream;
        let out = py.detach(|| {
            let mut out = Vec::new();
            lock_unpoisoned(stream).end_region(&mut out);
            out
        });
        PyBytes::new(py, &out)
    }

    /// Finalize the stream at EOF (equivalent to `end_region()`).
    pub fn finish<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.end_region(py)
    }

    pub fn pending_len(&self, py: Python<'_>) -> usize {
        let stream = &self.stream;
        py.detach(|| lock_unpoisoned(stream).pending_len())
    }

    pub fn redactions(&self, py: Python<'_>) -> usize {
        let stream = &self.stream;
        py.detach(|| lock_unpoisoned(stream).redactions())
    }

    pub fn regions_ended(&self, py: Python<'_>) -> usize {
        let stream = &self.stream;
        py.detach(|| lock_unpoisoned(stream).regions_ended())
    }

    fn __repr__(&self) -> String {
        let guard = lock_unpoisoned(&self.stream);
        format!(
            "RedactionStream(pending_len={}, redactions={}, regions_ended={})",
            guard.pending_len(),
            guard.redactions(),
            guard.regions_ended(),
        )
    }
}

/// Host-owned secret vault binding opaque handles, host header injection,
/// deny-by-default guest byte reads, `as_path` delivery, and output redaction.
#[pyclass(name = "PySecretVault", frozen)]
pub struct PySecretVault {
    vault: Arc<SecretVault>,
    /// Sorted `(raw_id, SecretHandle)` table for O(log N), zero-allocation raw-ID lookups
    /// and O(1) handle-count reporting.
    handles_by_id: Vec<(u64, SecretHandle)>,
    project: Option<String>,
    scope: Option<String>,
    provider_scheme: Option<String>,
    as_path_delivery: &'static str,
    memvault: Option<ZeroizingMemoryVault>,
    report: Option<PySecretReport>,
    schema_json: Option<String>,
    session_lease: Mutex<Option<ValidatedSecretSession>>,
}

impl PySecretVault {
    #[allow(clippy::too_many_arguments)]
    fn from_vault_arc(
        vault: Arc<SecretVault>,
        project: Option<String>,
        scope: Option<String>,
        provider_scheme: Option<String>,
        as_path_delivery: &'static str,
        memvault: Option<ZeroizingMemoryVault>,
        report: Option<PySecretReport>,
        schema_json: Option<String>,
        session_lease: Option<ValidatedSecretSession>,
    ) -> Self {
        let mut handles_by_id: Vec<(u64, SecretHandle)> = vault
            .handles()
            .into_iter()
            .map(|desc| (desc.handle.raw_id(), desc.handle))
            .collect();
        handles_by_id.sort_unstable_by_key(|(raw_id, _)| *raw_id);
        Self {
            vault,
            handles_by_id,
            project,
            scope,
            provider_scheme,
            as_path_delivery,
            memvault,
            report,
            schema_json,
            session_lease: Mutex::new(session_lease),
        }
    }

    fn from_vault(
        vault: SecretVault,
        project: Option<String>,
        scope: Option<String>,
        provider_scheme: Option<String>,
        as_path_delivery: &'static str,
    ) -> Self {
        Self::from_vault_arc(
            Arc::new(vault),
            project,
            scope,
            provider_scheme,
            as_path_delivery,
            None,
            None,
            None,
            None,
        )
    }

    fn from_loaded(loaded: LoadedSecretSpecVault) -> Self {
        Self::from_vault_arc(
            loaded.vault,
            loaded.project,
            loaded.scope,
            loaded.provider_scheme,
            loaded.as_path_delivery,
            loaded.memvault,
            Some(loaded.report),
            loaded.schema_json,
            Some(loaded.session_lease),
        )
    }

    fn resolve_handle_arg(&self, arg: HandleArg) -> Result<SecretHandle, SecretError> {
        match arg {
            HandleArg::Handle(h) => Ok(h.inner()),
            HandleArg::RawId(raw) => self
                .handles_by_id
                .binary_search_by_key(&raw, |(id, _)| *id)
                .map(|idx| self.handles_by_id[idx].1)
                .map_err(|_| SecretError::Provider(format!("unknown opaque secret handle: {raw}"))),
        }
    }

    pub(crate) fn redactor(&self) -> Arc<Redactor> {
        self.vault.redactor()
    }

    pub(crate) fn vault_arc(&self) -> Arc<SecretVault> {
        Arc::clone(&self.vault)
    }
}

#[pymethods]
impl PySecretVault {
    /// Construct an empty vault for `profile`.
    #[staticmethod]
    #[pyo3(signature = (profile="default".to_owned()))]
    pub fn empty(py: Python<'_>, profile: String) -> PyResult<Self> {
        let vault = py
            .detach(move || SecretVault::empty(profile))
            .map_err(map_secret_err)?;
        Ok(Self::from_vault(vault, None, None, None, "forbidden"))
    }

    /// Build a host vault from a `dict[str, bytes | str]` and optional `list[PySecretPolicyEntry]`.
    ///
    /// When `policies` is omitted, every entry in `secrets` receives the strict
    /// least-privilege default policy (`required=True`, `allow_guest_read_only_bytes=False`,
    /// `allow_as_path=False`, `allow_generation=False`, `allowed_headers=[]`,
    /// `redact_in_output=True`).
    #[staticmethod]
    #[pyo3(signature = (profile, secrets, policies=None))]
    pub fn from_entries(
        py: Python<'_>,
        profile: String,
        secrets: &Bound<'_, PyDict>,
        policies: Option<&Bound<'_, PyList>>,
    ) -> PyResult<Self> {
        let mut raw_secrets: Vec<(String, SecretValue)> = Vec::with_capacity(secrets.len());
        for (key, value) in secrets.iter() {
            let name = key
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("secret name must be str"))?
                .to_str()?
                .to_owned();
            let raw_val = extract_bytes_or_str(&value, "secret value")?;
            raw_secrets.push((name, SecretValue::new(raw_val.into_vec())));
        }

        let explicit_policies = extract_optional_policies(policies)?;

        let vault = py
            .detach(move || {
                let mut provider = InMemorySecretProvider::new(profile.clone())?;
                let mut names = Vec::with_capacity(raw_secrets.len());
                for (name, value) in raw_secrets {
                    names.push(name.clone());
                    provider.insert(name, value.expose_bytes())?;
                }
                let mut policy = SecretPolicy::new(profile)?;
                match explicit_policies {
                    Some(entries) => {
                        for entry in entries {
                            policy = policy.add_entry(entry)?;
                        }
                    }
                    None => {
                        for name in names {
                            policy = policy.add_entry(SecretPolicyEntry::new(name)?)?;
                        }
                    }
                }
                SecretVault::from_provider(&provider, &policy)
            })
            .map_err(map_secret_err)?;

        Ok(Self::from_vault(
            vault,
            None,
            None,
            Some("in_memory".to_owned()),
            "forbidden",
        ))
    }

    /// Build a Rust `SecretVault` from pre-resolved entries (such as a PyPI
    /// `secretspec.Resolved` result), optionally registering host-only
    /// `extra_redaction_patterns` (such as `as_path` file bodies) in the
    /// compiled `secretspec::Redactor`.
    #[staticmethod]
    #[pyo3(signature = (
        profile,
        secrets,
        policies=None,
        project=None,
        scope=None,
        provider_scheme=None,
        as_path_delivery="forbidden".to_owned(),
        extra_redaction_patterns=None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_resolved_entries(
        py: Python<'_>,
        profile: String,
        secrets: &Bound<'_, PyDict>,
        policies: Option<&Bound<'_, PyList>>,
        project: Option<String>,
        scope: Option<String>,
        provider_scheme: Option<String>,
        as_path_delivery: String,
        extra_redaction_patterns: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let (delivery_label, _mode) = parse_as_path_delivery(&as_path_delivery)?;
        let mut pairs: BTreeMap<String, SecretValue> = BTreeMap::new();
        for (key, value) in secrets.iter() {
            let name = key
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("secret name must be str"))?
                .to_str()?
                .to_owned();
            let raw_val = extract_bytes_or_str(&value, "secret value")?;
            pairs.insert(name, SecretValue::new(raw_val.into_vec()));
        }
        let explicit_policies = extract_optional_policies(policies)?;
        let extra = extract_extra_redaction_patterns(extra_redaction_patterns)?;
        let sanitized_scheme = provider_scheme
            .as_deref()
            .map(sanitize_provider_scheme)
            .filter(|s| !s.is_empty());

        let vault = py
            .detach(move || {
                let mut policy = SecretPolicy::new(profile.clone())?;
                match explicit_policies {
                    Some(entries) => {
                        for entry in entries {
                            policy = policy.add_entry(entry)?;
                        }
                    }
                    None => {
                        for name in pairs.keys() {
                            policy = policy.add_entry(SecretPolicyEntry::new(name.clone())?)?;
                        }
                    }
                }
                SecretVault::from_resolved_pairs_with_extra_redactions(
                    &profile, &policy, pairs, &extra, None,
                )
            })
            .map_err(map_secret_err)?;

        Ok(Self::from_vault(
            vault,
            project,
            scope,
            sanitized_scheme,
            delivery_label,
        ))
    }

    /// Load a live `secretspec 0.22.0` manifest (`secretspec.toml`) and profile off-GIL.
    ///
    /// Security invariants:
    /// - `as_path` delivery defaults to `'forbidden'` and fails closed before any
    ///   materialization or secret generation side effects occur.
    /// - When `policies` is omitted, mirrors each declared secret's required/optional flag
    ///   with strict least-privilege defaults (`allow_guest_read_only_bytes=False`,
    ///   `allow_as_path=False`, `allow_generation=False`, `allowed_headers=[]`,
    ///   `redact_in_output=True`).
    /// - Never leaks plaintext secrets, raw filesystem paths, or credentialed provider URIs
    ///   in `__repr__` or error strings.
    #[staticmethod]
    #[pyo3(signature = (
        manifest_path,
        profile="default".to_owned(),
        provider=None,
        scope=None,
        reason=None,
        policies=None,
        caller=None,
        retry_max_attempts=None,
        as_path_delivery="forbidden".to_owned()
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_secretspec(
        py: Python<'_>,
        manifest_path: PathBuf,
        profile: String,
        provider: Option<String>,
        scope: Option<String>,
        reason: Option<String>,
        policies: Option<&Bound<'_, PyList>>,
        caller: Option<&Bound<'_, PyAny>>,
        retry_max_attempts: Option<u32>,
        as_path_delivery: String,
    ) -> PyResult<Self> {
        let explicit_policies = extract_optional_policies(policies)?;
        let caller_ctx = extract_caller_context(caller)?;
        let retry_policy = parse_retry_policy(retry_max_attempts)?;
        let (as_path_label, as_path_mode) = parse_as_path_delivery(&as_path_delivery)?;
        let loaded = py
            .detach(move || {
                let spec_provider =
                    SecretSpecProvider::from_manifest_path(manifest_path, &profile)?;
                build_vault_from_secretspec(
                    spec_provider,
                    profile,
                    provider,
                    scope,
                    reason,
                    caller_ctx,
                    retry_policy,
                    as_path_label,
                    as_path_mode,
                    explicit_policies,
                )
            })
            .map_err(map_secret_err)?;
        Ok(Self::from_loaded(loaded))
    }

    /// Parse an inline `secretspec 0.22.0` TOML manifest rooted at `base_dir` off-GIL.
    #[staticmethod]
    #[pyo3(signature = (
        toml,
        base_dir,
        profile="default".to_owned(),
        provider=None,
        scope=None,
        reason=None,
        policies=None,
        caller=None,
        retry_max_attempts=None,
        as_path_delivery="forbidden".to_owned()
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_secretspec_toml(
        py: Python<'_>,
        toml: String,
        base_dir: PathBuf,
        profile: String,
        provider: Option<String>,
        scope: Option<String>,
        reason: Option<String>,
        policies: Option<&Bound<'_, PyList>>,
        caller: Option<&Bound<'_, PyAny>>,
        retry_max_attempts: Option<u32>,
        as_path_delivery: String,
    ) -> PyResult<Self> {
        let explicit_policies = extract_optional_policies(policies)?;
        let caller_ctx = extract_caller_context(caller)?;
        let retry_policy = parse_retry_policy(retry_max_attempts)?;
        let (as_path_label, as_path_mode) = parse_as_path_delivery(&as_path_delivery)?;
        let loaded = py
            .detach(move || {
                let spec_provider = SecretSpecProvider::from_toml(&toml, base_dir, &profile)?;
                build_vault_from_secretspec(
                    spec_provider,
                    profile,
                    provider,
                    scope,
                    reason,
                    caller_ctx,
                    retry_policy,
                    as_path_label,
                    as_path_mode,
                    explicit_policies,
                )
            })
            .map_err(map_secret_err)?;
        Ok(Self::from_loaded(loaded))
    }

    /// Parse an inline SecretSpec v2 JSON specification rooted at `base_dir` off-GIL.
    #[staticmethod]
    #[pyo3(signature = (
        spec_json,
        base_dir,
        profile="default".to_owned(),
        provider=None,
        scope=None,
        reason=None,
        policies=None,
        caller=None,
        retry_max_attempts=None,
        as_path_delivery="forbidden".to_owned()
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_secretspec_inline_spec(
        py: Python<'_>,
        spec_json: String,
        base_dir: PathBuf,
        profile: String,
        provider: Option<String>,
        scope: Option<String>,
        reason: Option<String>,
        policies: Option<&Bound<'_, PyList>>,
        caller: Option<&Bound<'_, PyAny>>,
        retry_max_attempts: Option<u32>,
        as_path_delivery: String,
    ) -> PyResult<Self> {
        let explicit_policies = extract_optional_policies(policies)?;
        let caller_ctx = extract_caller_context(caller)?;
        let retry_policy = parse_retry_policy(retry_max_attempts)?;
        let (as_path_label, as_path_mode) = parse_as_path_delivery(&as_path_delivery)?;
        let loaded = py
            .detach(move || {
                let spec_provider =
                    SecretSpecProvider::from_inline_spec_json(&spec_json, base_dir, &profile)?;
                build_vault_from_secretspec(
                    spec_provider,
                    profile,
                    provider,
                    scope,
                    reason,
                    caller_ctx,
                    retry_policy,
                    as_path_label,
                    as_path_mode,
                    explicit_policies,
                )
            })
            .map_err(map_secret_err)?;
        Ok(Self::from_loaded(loaded))
    }

    /// Produce a value-free, side-effect-free `secretspec 0.22` preflight report off-GIL.
    #[staticmethod]
    #[pyo3(signature = (
        manifest_path=None,
        toml=None,
        inline_spec_json=None,
        base_dir=None,
        profile="default".to_owned(),
        provider=None,
        scope=None,
        reason=None,
        caller=None,
        retry_max_attempts=None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn report_secretspec(
        py: Python<'_>,
        manifest_path: Option<PathBuf>,
        toml: Option<String>,
        inline_spec_json: Option<String>,
        base_dir: Option<PathBuf>,
        profile: String,
        provider: Option<String>,
        scope: Option<String>,
        reason: Option<String>,
        caller: Option<&Bound<'_, PyAny>>,
        retry_max_attempts: Option<u32>,
    ) -> PyResult<PySecretReport> {
        let caller_ctx = extract_caller_context(caller)?;
        let retry_policy = parse_retry_policy(retry_max_attempts)?;
        py.detach(move || {
            let mut spec_provider = load_spec_provider_from_args(
                manifest_path,
                toml,
                inline_spec_json,
                base_dir,
                &profile,
            )?;
            if let Some(provider_spec) = provider {
                spec_provider = spec_provider.with_provider(provider_spec)?;
            }
            if let Some(scope_name) = scope {
                spec_provider = spec_provider.with_scope(scope_name)?;
            }
            if let Some(reason_text) = reason {
                spec_provider = spec_provider.with_reason(reason_text);
            }
            if let Some(ctx) = caller_ctx {
                spec_provider = spec_provider.with_caller(ctx);
            }
            if let Some(retry) = retry_policy {
                spec_provider = spec_provider.with_retry_policy(retry);
            }
            let report = spec_provider.report()?;
            let active_scope = spec_provider.scope().map(str::to_owned);
            Ok(PySecretReport::from_rust(&report, active_scope))
        })
        .map_err(map_secret_err)
    }

    /// Emit a value-free JSON Schema for a SecretSpec manifest, TOML, or inline-spec v2 JSON.
    #[staticmethod]
    #[pyo3(signature = (
        manifest_path=None,
        toml=None,
        inline_spec_json=None,
        base_dir=None,
        profile=None
    ))]
    pub fn schema_json_from_secretspec(
        py: Python<'_>,
        manifest_path: Option<PathBuf>,
        toml: Option<String>,
        inline_spec_json: Option<String>,
        base_dir: Option<PathBuf>,
        profile: Option<String>,
    ) -> PyResult<String> {
        let load_profile = profile.clone().unwrap_or_else(|| "default".to_owned());
        py.detach(move || {
            let spec_provider = load_spec_provider_from_args(
                manifest_path,
                toml,
                inline_spec_json,
                base_dir,
                &load_profile,
            )?;
            spec_provider.schema_json(profile.as_deref())
        })
        .map_err(map_secret_err)
    }

    /// Return `secretspec-ipc = "=0.22.0"` wire capabilities and frame bounds.
    #[staticmethod]
    pub fn ipc_capabilities() -> PySecretSpecIpcInfo {
        PySecretSpecIpcInfo::from(SecretSpecProvider::ipc_capabilities())
    }

    #[getter]
    pub fn profile(&self) -> &str {
        self.vault.profile()
    }

    #[getter]
    pub fn project(&self) -> Option<&str> {
        self.project.as_deref()
    }

    #[getter]
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// Credential-free scheme token for the explicitly configured provider (e.g. `'dotenv'`, `'env'`, `'file'`).
    #[getter]
    pub fn provider_scheme(&self) -> Option<&str> {
        self.provider_scheme.as_deref()
    }

    #[getter]
    pub fn as_path_delivery(&self) -> &str {
        self.as_path_delivery
    }

    #[getter]
    pub fn memvault_slot_count(&self) -> usize {
        self.memvault
            .as_ref()
            .map_or(0, ZeroizingMemoryVault::slot_count)
    }

    #[getter]
    pub fn memvault_disk_files_created(&self) -> usize {
        self.memvault
            .as_ref()
            .map_or(0, ZeroizingMemoryVault::disk_files_created)
    }

    pub fn memvault_slot_len(&self, name: &str) -> Option<usize> {
        self.memvault.as_ref().and_then(|mv| mv.slot_len(name))
    }

    #[getter]
    pub fn report(&self) -> Option<PySecretReport> {
        self.report.clone()
    }

    #[getter]
    pub fn schema_json(&self) -> Option<&str> {
        self.schema_json.as_deref()
    }

    #[getter]
    pub fn redactor_pattern_count(&self) -> usize {
        self.vault.redactor().pattern_count()
    }

    /// Drop any retained `ValidatedSecretSession` lease, immediately revoking
    /// ephemeral `FileLease` temp files. Safe to call repeatedly.
    pub fn close(&self, py: Python<'_>) -> bool {
        let lease_slot = &self.session_lease;
        py.detach(|| lock_unpoisoned(lease_slot).take().is_some())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> bool {
        let _ = self.close(py);
        false
    }

    /// Resolve the opaque handle bound to `name`, or `None` if absent.
    pub fn handle_for_name(&self, name: &str) -> Option<PySecretHandle> {
        self.vault
            .handle_for_name(name)
            .map(|handle| PySecretHandle { handle })
    }

    /// Return non-secret policy metadata for an opaque handle.
    pub fn describe(&self, py: Python<'_>, handle: HandleArg) -> PyResult<PySecretDescriptor> {
        let resolved = self.resolve_handle_arg(handle).map_err(map_secret_err)?;
        let vault = &self.vault;
        let desc = py
            .detach(|| vault.describe(resolved))
            .map_err(map_secret_err)?;
        Ok(PySecretDescriptor::from(desc))
    }

    /// List descriptors for all bound secrets in this vault (never values).
    pub fn handles(&self, py: Python<'_>) -> Vec<PySecretDescriptor> {
        let vault = &self.vault;
        py.detach(|| vault.handles())
            .into_iter()
            .map(PySecretDescriptor::from)
            .collect()
    }

    /// Perform host-mediated HTTP header injection for an opaque handle.
    pub fn inject_header(
        &self,
        py: Python<'_>,
        handle: HandleArg,
        header_name: String,
        template: String,
    ) -> PyResult<PyInjectedHeader> {
        let resolved = self.resolve_handle_arg(handle).map_err(map_secret_err)?;
        let vault = &self.vault;
        let injected = py
            .detach(|| vault.inject_header(resolved, &header_name, &template))
            .map_err(map_secret_err)?;
        Ok(PyInjectedHeader {
            name: injected.name().to_owned(),
            inner: injected,
        })
    }

    /// Host-side single-pass template rendering using explicit `(placeholder, handle)` bindings.
    pub fn render_template<'py>(
        &self,
        py: Python<'py>,
        template: String,
        bindings: Vec<(String, HandleArg)>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut resolved = Vec::with_capacity(bindings.len());
        for (placeholder, handle_arg) in bindings {
            let h = self
                .resolve_handle_arg(handle_arg)
                .map_err(map_secret_err)?;
            resolved.push((placeholder, h));
        }
        let vault = &self.vault;
        // Keep rendered bytes in zeroizing `SecretValue` until copied into `PyBytes`.
        let rendered: SecretValue = py
            .detach(|| {
                let borrowed: Vec<(&str, SecretHandle)> = resolved
                    .iter()
                    .map(|(name, h)| (name.as_str(), *h))
                    .collect();
                vault.render_template(&template, &borrowed)
            })
            .map_err(map_secret_err)?;
        Ok(PyBytes::new(py, rendered.expose_bytes()))
    }

    /// Policy-gated read-only byte access by name (fails closed unless explicitly opted in).
    pub fn resolve_named_bytes_read_only<'py>(
        &self,
        py: Python<'py>,
        name: String,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let slice = self
            .vault
            .resolve_named_bytes_read_only(&name)
            .map_err(map_secret_err)?;
        Ok(PyBytes::new(py, slice))
    }

    /// Policy-gated read-only byte access by opaque handle (fails closed unless explicitly opted in).
    pub fn resolve_handle_bytes_read_only<'py>(
        &self,
        py: Python<'py>,
        handle: HandleArg,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let resolved = self.resolve_handle_arg(handle).map_err(map_secret_err)?;
        let slice = self
            .vault
            .resolve_handle_bytes_read_only(resolved)
            .map_err(map_secret_err)?;
        Ok(PyBytes::new(py, slice))
    }

    /// One-shot byte redaction against all redacted secrets registered in this vault.
    pub fn redact_bytes<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw = extract_bytes_strict(data, "data")?;
        let redactor = self.vault.redactor();
        let redacted = py.detach(|| redactor.redact_bytes(raw.as_bytes()));
        Ok(PyBytes::new(py, &redacted))
    }

    /// One-shot UTF-8 string redaction against all redacted secrets registered in this vault.
    pub fn redact_str(&self, py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<String> {
        let raw = text.to_str()?;
        let redactor = self.vault.redactor();
        let redacted = py.detach(|| {
            let bytes = redactor.redact_bytes(raw.as_bytes());
            String::from_utf8(bytes)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
        });
        Ok(redacted)
    }

    /// Create a reusable chunk-boundary-safe [`PyRedactionStream`] for this vault.
    pub fn new_redaction_stream(&self) -> PyRedactionStream {
        PyRedactionStream::from_redactor(self.vault.redactor())
    }

    pub fn __repr__(&self) -> String {
        format!(
            "SecretVault(profile={:?}, project={:?}, provider_scheme={:?}, as_path_delivery={:?}, handles={}, redactor_patterns={})",
            self.vault.profile(),
            self.project,
            self.provider_scheme,
            self.as_path_delivery,
            self.handles_by_id.len(),
            self.vault.redactor().pattern_count(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_provider_scheme_strips_paths_credentials_and_handles_custom() {
        assert_eq!(sanitize_provider_scheme("dotenv:.env.production"), "dotenv");
        assert_eq!(
            sanitize_provider_scheme("vault://user:topsecret@10.0.0.1/path"),
            "vault"
        );
        assert_eq!(sanitize_provider_scheme("  ENV  "), "env");
        assert_eq!(sanitize_provider_scheme(""), "");
        assert_eq!(sanitize_provider_scheme("   "), "");
        assert_eq!(
            sanitize_provider_scheme("my+custom_1-2:secret-arg"),
            "my+custom_1-2"
        );
        assert_eq!(sanitize_provider_scheme("/etc/secret.env"), "custom");
        assert_eq!(sanitize_provider_scheme("bad scheme:arg"), "custom");
    }

    #[test]
    fn parse_as_path_delivery_and_retry_policy_validation() {
        Python::initialize();
        let (lbl1, _) = parse_as_path_delivery("forbidden").unwrap();
        assert_eq!(lbl1, "forbidden");
        let (lbl2, _) = parse_as_path_delivery("memory_vault").unwrap();
        assert_eq!(lbl2, "memory_vault");
        let (lbl3, _) = parse_as_path_delivery("ephemeral_file_lease").unwrap();
        assert_eq!(lbl3, "ephemeral_file_lease");
        assert!(parse_as_path_delivery("disk_plaintext").is_err());

        assert!(parse_retry_policy(None).unwrap().is_none());
        assert!(parse_retry_policy(Some(1)).unwrap().is_some());
        assert!(parse_retry_policy(Some(10)).unwrap().is_some());
        assert!(parse_retry_policy(Some(0)).is_err());
        assert!(parse_retry_policy(Some(11)).is_err());
    }

    #[test]
    fn resolution_status_and_caller_context_validation() {
        Python::initialize();
        assert_eq!(
            resolution_status_str(&ResolutionStatus::Resolved),
            "resolved"
        );
        assert_eq!(
            resolution_status_str(&ResolutionStatus::MissingRequired),
            "missing_required"
        );
        assert_eq!(
            resolution_status_str(&ResolutionStatus::MissingOptional),
            "missing_optional"
        );

        assert!(PyCallerContext::new("   ".to_owned(), None, None, None).is_err());
        let ctx = PyCallerContext::new(
            "parru-py".to_owned(),
            Some(env!("CARGO_PKG_VERSION").to_owned()),
            Some("eval".to_owned()),
            Some("res".to_owned()),
        )
        .unwrap();
        assert!(ctx.to_rust().is_ok());
        assert!(ctx.__repr__().contains("parru-py"));
        assert!(
            PySecretVault::ipc_capabilities()
                .__repr__()
                .contains("wire_version=1")
        );
    }

    #[test]
    fn load_spec_provider_arg_exclusivity_and_base_dir_enforcement() {
        // 0 sources -> error
        assert!(load_spec_provider_from_args(None, None, None, None, "default").is_err());
        // 2 sources -> error
        assert!(
            load_spec_provider_from_args(
                Some(PathBuf::from("a.toml")),
                Some("toml".to_owned()),
                None,
                Some(PathBuf::from(".")),
                "default",
            )
            .is_err()
        );
        // toml without base_dir -> error
        assert!(
            load_spec_provider_from_args(
                None,
                Some("[project]\n".to_owned()),
                None,
                None,
                "default"
            )
            .is_err()
        );
        // inline_spec_json without base_dir -> error
        assert!(
            load_spec_provider_from_args(None, None, Some("{}".to_owned()), None, "default")
                .is_err()
        );
    }

    #[test]
    fn py_secret_policy_entry_and_extra_redaction_patterns_validation() {
        Python::initialize();
        let entry = PySecretPolicyEntry::new(
            "MY_TOKEN".to_owned(),
            false,
            true,
            vec!["X-Api-Key".to_owned()],
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(entry.name(), "MY_TOKEN");
        assert!(!entry.required());
        assert!(entry.allow_guest_read_only_bytes());
        assert!(entry.allow_as_path());
        assert!(!entry.allow_generation());
        assert!(entry.redact_in_output());
        assert_eq!(entry.allowed_headers(), vec!["x-api-key"]);
        assert!(entry.__repr__().contains("MY_TOKEN"));

        // Invalid secret name or header name fails closed.
        assert!(
            PySecretPolicyEntry::new("".to_owned(), true, false, Vec::new(), true, false, false,)
                .is_err()
        );
        assert!(
            PySecretPolicyEntry::new(
                "OK_KEY".to_owned(),
                true,
                false,
                vec!["Bad\r\nHeader".to_owned()],
                true,
                false,
                false,
            )
            .is_err()
        );

        Python::attach(|py| {
            // Scalar str/bytes/bytearray rejected; list of str/bytes accepted.
            assert!(extract_extra_redaction_patterns(None).unwrap().is_empty());
            assert!(
                extract_extra_redaction_patterns(Some(PyString::new(py, "abc").as_any())).is_err()
            );
            assert!(
                extract_extra_redaction_patterns(Some(PyBytes::new(py, b"abc").as_any())).is_err()
            );
            assert!(
                extract_extra_redaction_patterns(Some(PyByteArray::new(py, b"abc").as_any()))
                    .is_err()
            );
            let list = PyList::new(
                py,
                [
                    PyString::new(py, "str-secret").into_any(),
                    PyBytes::new(py, b"bytes-secret").into_any(),
                ],
            )
            .unwrap();
            let extracted = extract_extra_redaction_patterns(Some(list.as_any())).unwrap();
            assert_eq!(extracted.len(), 2);

            // Empty vault sanity & handles().
            let empty_v = PySecretVault::empty(py, "dev".to_owned()).unwrap();
            assert_eq!(empty_v.profile(), "dev");
            assert!(empty_v.handles(py).is_empty());
            assert_eq!(empty_v.memvault_slot_count(), 0);
            assert_eq!(empty_v.memvault_disk_files_created(), 0);
            assert_eq!(empty_v.memvault_slot_len("NONE"), None);
        });
    }
}
