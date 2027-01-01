//! GIL-released (`py.detach(...)`), thread-safe (`#[pyclass(frozen)]`) PyO3 `0.30.1`
//! (`abi3-py315`, `gil_used = false`) bindings for `parrud` PQC QUIC (`h3` + `moqt`)
//! client and zero-disk-key in-memory embedded test daemon.
//!
//! Inherits `#![forbid(unsafe_code)]` from `crate`.
//! All `quinn`, `rustls`, `h3`, `moqt`, `aws-lc-rs`, `rcgen`, `file-lease`, and `tokio`
//! types stay strictly encapsulated inside `parru_runtime::parrud` so
//! `crates/parru-py/Cargo.toml` carries ZERO direct network/TLS/async-runtime dependencies.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parru_runtime::parrud::client::{
    ClientFacadeError, EmbeddedInMemoryParrud, EmbeddedParrudConfig, McpHttpReply,
    MoqtReceivedObject, NegativeProbeOutcome, ParrudClientHandle, RawH3Reply,
};
use parru_runtime::parrud::lifecycle::{
    DEFAULT_IDLE_TIMEOUT_SECS, DaemonStatusSnapshot, KillRequest,
};
use parru_runtime::parrud_pqc::keys::DaemonDiscovery;
use parru_runtime::parrud_pqc::pqc_tls::{AlpnProtocol, PqcHandshakeEvidence, PqcSigAlg};
use parru_runtime::parrud_pqc::quic::NegativeHandshakeProbeMode;
use pyo3::{
    exceptions::{PyTimeoutError, PyTypeError, PyValueError},
    prelude::*,
    types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PySequence, PyString},
};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue, json};

use crate::{ParrudClientError, extract_bytes_strict};

const MAX_JSON_DEPTH: usize = 64;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

fn parse_alpn(raw: &str) -> PyResult<AlpnProtocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "h3" => Ok(AlpnProtocol::H3),
        "moqt" => Ok(AlpnProtocol::Moqt),
        other => Err(PyValueError::new_err(format!(
            "unsupported ALPN {other:?}; expected 'h3' or 'moqt'"
        ))),
    }
}

fn parse_sig_alg(ml_dsa_level: u8) -> PyResult<PqcSigAlg> {
    match ml_dsa_level {
        65 => Ok(PqcSigAlg::MlDsa65),
        87 => Ok(PqcSigAlg::MlDsa87),
        other => Err(PyValueError::new_err(format!(
            "unsupported ml_dsa_level {other}; expected 65 or 87 (ML-DSA-44 is forbidden)"
        ))),
    }
}

/// Safe `#![forbid(unsafe_code)]` RAII guard that zeroes sensitive key buffers on drop (`S4-01`).
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn parse_timeout(timeout_secs: f64, field: &str) -> PyResult<Duration> {
    if !timeout_secs.is_finite() || timeout_secs <= 0.0 {
        return Err(PyValueError::new_err(format!(
            "{field} must be a finite positive number of seconds"
        )));
    }
    Duration::try_from_secs_f64(timeout_secs).map_err(|_| {
        PyValueError::new_err(format!(
            "{field} must be a representable positive number of seconds"
        ))
    })
}

fn parse_negative_probe_mode(raw: &str) -> PyResult<NegativeHandshakeProbeMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "classical_kex" | "classical_kex_only" => Ok(NegativeHandshakeProbeMode::ClassicalKexOnly),
        "wrong_pin" | "wrong_server_cert_pin" => Ok(NegativeHandshakeProbeMode::WrongServerCertPin),
        "anonymous_client" | "missing_client_cert" => {
            Ok(NegativeHandshakeProbeMode::AnonymousClient)
        }
        "ecdsa_client" | "classical_ecdsa_client" => {
            Ok(NegativeHandshakeProbeMode::ClassicalEcdsaClient)
        }
        "ml_dsa_44_client" | "mldsa44_client" => Ok(NegativeHandshakeProbeMode::MlDsa44Client),
        "bad_alpn" | "unsupported_alpn" => Ok(NegativeHandshakeProbeMode::UnsupportedAlpn),
        other => Err(PyValueError::new_err(format!(
            "unknown negative handshake probe mode {other:?}; expected one of \
             'classical_kex', 'wrong_pin', 'anonymous_client', 'ecdsa_client', \
             'ml_dsa_44_client', 'bad_alpn'"
        ))),
    }
}

fn map_facade_error(err: ClientFacadeError) -> PyErr {
    match err {
        ClientFacadeError::Timeout(msg) => PyTimeoutError::new_err(msg),
        ClientFacadeError::InvalidInput(msg) => PyValueError::new_err(msg),
        other => ParrudClientError::new_err(other.to_string()),
    }
}

fn py_to_json_value(obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<JsonValue> {
    if depth > MAX_JSON_DEPTH {
        return Err(PyValueError::new_err(
            "JSON payload nesting depth exceeds limit (64)",
        ));
    }
    if obj.is_none() {
        return Ok(JsonValue::Null);
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        return Ok(JsonValue::Bool(b.is_true()));
    }
    if let Ok(i) = obj.cast::<PyInt>() {
        if let Ok(v) = i.extract::<i64>() {
            return Ok(JsonValue::Number(JsonNumber::from(v)));
        }
        if let Ok(v) = i.extract::<u64>() {
            return Ok(JsonValue::Number(JsonNumber::from(v)));
        }
        return Err(PyValueError::new_err(
            "JSON integer out of 64-bit signed/unsigned range",
        ));
    }
    if let Ok(f) = obj.cast::<PyFloat>() {
        let v = f.value();
        let Some(num) = JsonNumber::from_f64(v) else {
            return Err(PyValueError::new_err(
                "non-finite float (NaN/Infinity) is not valid JSON",
            ));
        };
        return Ok(JsonValue::Number(num));
    }
    if let Ok(s) = obj.cast::<PyString>() {
        return Ok(JsonValue::String(s.to_str()?.to_owned()));
    }
    if let Ok(d) = obj.cast::<PyDict>() {
        let mut map = JsonMap::with_capacity(d.len());
        for (k, v) in d.iter() {
            let key = k
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("JSON object keys must be str"))?
                .to_str()?
                .to_owned();
            map.insert(key, py_to_json_value(&v, depth + 1)?);
        }
        return Ok(JsonValue::Object(map));
    }
    if let Ok(seq) = obj.cast::<PySequence>() {
        if obj.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err(
                "raw bytes are not JSON-serializable; encode as base64/hex",
            ));
        }
        let len = seq.len()?;
        let mut out = Vec::with_capacity(len);
        for idx in 0..len {
            let item = seq.get_item(idx)?;
            out.push(py_to_json_value(&item, depth + 1)?);
        }
        return Ok(JsonValue::Array(out));
    }
    Err(PyTypeError::new_err(format!(
        "unsupported JSON value type: {}",
        obj.get_type().name()?
    )))
}

fn json_value_to_py(py: Python<'_>, value: &JsonValue, depth: usize) -> PyResult<Py<PyAny>> {
    if depth > MAX_JSON_DEPTH {
        return Err(PyValueError::new_err(
            "JSON response nesting depth exceeds limit (64)",
        ));
    }
    match value {
        JsonValue::Null => Ok(py.None()),
        JsonValue::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Err(PyValueError::new_err("unrepresentable JSON number"))
            }
        }
        JsonValue::String(s) => Ok(PyString::new(py, s).into_any().unbind()),
        JsonValue::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(json_value_to_py(py, item, depth + 1)?)?;
            }
            Ok(list.into_any().unbind())
        }
        JsonValue::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_value_to_py(py, v, depth + 1)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

fn json_dict_to_py(py: Python<'_>, value: &JsonValue) -> PyResult<Py<PyDict>> {
    let any = json_value_to_py(py, value, 0)?;
    any.cast_bound::<PyDict>(py)
        .map(|d| d.clone().unbind())
        .map_err(|_| ParrudClientError::new_err("expected JSON object from parrud"))
}

fn parse_request_json_arg(obj: &Bound<'_, PyAny>) -> PyResult<JsonValue> {
    if let Ok(s) = obj.cast::<PyString>() {
        let raw = s.to_str()?;
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(PyValueError::new_err(
                "request JSON exceeds MAX_REQUEST_BYTES (4 MiB)",
            ));
        }
        return serde_json::from_str::<JsonValue>(raw)
            .map_err(|err| PyValueError::new_err(format!("invalid JSON string: {err}")));
    }
    py_to_json_value(obj, 0)
}

fn extract_headers_arg(headers: Option<&Bound<'_, PyDict>>) -> PyResult<Vec<(String, String)>> {
    let Some(dict) = headers else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(dict.len());
    for (k, v) in dict.iter() {
        let name = k
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("header name must be str"))?
            .to_str()?
            .to_owned();
        let val = v
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("header value must be str"))?
            .to_str()?
            .to_owned();
        out.push((name, val));
    }
    Ok(out)
}

fn extract_namespace_arg(namespace: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    if let Ok(s) = namespace.cast::<PyString>() {
        let raw = s.to_str()?;
        let parts: Vec<String> = raw
            .split('/')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if parts.is_empty() {
            return Err(PyValueError::new_err("MoQT namespace must not be empty"));
        }
        return Ok(parts);
    }
    if let Ok(seq) = namespace.cast::<PySequence>() {
        if namespace.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err(
                "MoQT namespace must be str or sequence of str",
            ));
        }
        let len = seq.len()?;
        let mut parts = Vec::with_capacity(len);
        for idx in 0..len {
            let item = seq.get_item(idx)?;
            let seg = item
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("MoQT namespace elements must be str"))?
                .to_str()?
                .to_owned();
            if seg.is_empty() {
                return Err(PyValueError::new_err(
                    "MoQT namespace segments must be non-empty",
                ));
            }
            parts.push(seg);
        }
        if parts.is_empty() {
            return Err(PyValueError::new_err("MoQT namespace must not be empty"));
        }
        return Ok(parts);
    }
    Err(PyTypeError::new_err(
        "MoQT namespace must be str or sequence of str",
    ))
}

fn evidence_to_py_dict(py: Python<'_>, ev: &PqcHandshakeEvidence) -> PyResult<Py<PyDict>> {
    let val = serde_json::to_value(ev)
        .map_err(|err| ParrudClientError::new_err(format!("serialize evidence: {err}")))?;
    json_dict_to_py(py, &val)
}

fn discovery_to_py_dict(py: Python<'_>, disc: &DaemonDiscovery) -> PyResult<Py<PyDict>> {
    let val = serde_json::to_value(disc)
        .map_err(|err| ParrudClientError::new_err(format!("serialize discovery: {err}")))?;
    json_dict_to_py(py, &val)
}

fn status_to_py_dict(py: Python<'_>, status: &DaemonStatusSnapshot) -> PyResult<Py<PyDict>> {
    let val = serde_json::to_value(status)
        .map_err(|err| ParrudClientError::new_err(format!("serialize status: {err}")))?;
    json_dict_to_py(py, &val)
}

fn mcp_reply_to_py_dict(py: Python<'_>, reply: McpHttpReply) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("status", reply.status)?;
    let hdrs = PyDict::new(py);
    for (k, v) in reply.headers {
        hdrs.set_item(k, v)?;
    }
    dict.set_item("headers", hdrs)?;
    match reply.body {
        Some(ref body_val) => dict.set_item("body", json_value_to_py(py, body_val, 0)?)?,
        None => dict.set_item("body", py.None())?,
    }
    dict.set_item("raw_body", PyBytes::new(py, &reply.raw_body))?;
    Ok(dict.unbind())
}

fn raw_h3_reply_to_py_dict(py: Python<'_>, reply: RawH3Reply) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("status", reply.status)?;
    let hdrs = PyDict::new(py);
    for (k, v) in reply.headers {
        hdrs.set_item(k, v)?;
    }
    dict.set_item("headers", hdrs)?;
    dict.set_item("body", PyBytes::new(py, &reply.body))?;
    let parsed = serde_json::from_slice::<JsonValue>(&reply.body).ok();
    match parsed {
        Some(ref val) => dict.set_item("json", json_value_to_py(py, val, 0)?)?,
        None => dict.set_item("json", py.None())?,
    }
    Ok(dict.unbind())
}

fn moqt_object_to_py_dict(py: Python<'_>, obj: MoqtReceivedObject) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("subscription_id", obj.subscription_id)?;
    dict.set_item("group_id", obj.group_id)?;
    dict.set_item("object_id", obj.object_id)?;
    let text = std::str::from_utf8(&obj.payload)
        .ok()
        .map(ToOwned::to_owned);
    dict.set_item("payload", PyBytes::new(py, &obj.payload))?;
    match text {
        Some(s) => dict.set_item("text", s)?,
        None => dict.set_item("text", py.None())?,
    }
    dict.set_item("end_of_track", obj.end_of_track)?;
    Ok(dict.unbind())
}

fn probe_outcome_to_py_dict(
    py: Python<'_>,
    mode: &str,
    outcome: NegativeProbeOutcome,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("rejected", outcome.rejected)?;
    dict.set_item("mode", mode)?;
    dict.set_item("error", outcome.error)?;
    Ok(dict.unbind())
}

fn resolve_daemon_json_path(
    daemon_json: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
) -> Result<PathBuf, ClientFacadeError> {
    match (daemon_json, runtime_dir) {
        (Some(path), _) => Ok(path),
        (None, Some(dir)) => Ok(dir.join("daemon.json")),
        (None, None) => {
            let dir = parru_runtime::parrud::lifecycle::DaemonRuntimeDir::resolve_default(None)
                .map_err(|err| ClientFacadeError::Transport(err.to_string()))?;
            Ok(dir.join("daemon.json"))
        }
    }
}

/// Thread-safe, GIL-released PQC QUIC (`h3` + `moqt`) client for `parrud`.
#[pyclass(frozen, name = "PyParrudClient")]
pub struct PyParrudClient {
    handle: Arc<ParrudClientHandle>,
    primary_alpn: AlpnProtocol,
}

impl PyParrudClient {
    fn from_handle(handle: ParrudClientHandle, primary_alpn: AlpnProtocol) -> Self {
        Self {
            handle: Arc::new(handle),
            primary_alpn,
        }
    }
}

#[pymethods]
impl PyParrudClient {
    /// Connect to a running `parrud` instance using non-secret `0600` `daemon.json`
    /// and pinned `server_cert_sha256` (loading the ephemeral ML-DSA client key from
    /// macOS RAM-disk `file-lease` `0400` path).
    #[classmethod]
    #[pyo3(signature = (
        daemon_json=None,
        *,
        runtime_dir=None,
        alpn="h3",
        timeout_secs=60.0,
        expected_server_cert_sha256=None
    ))]
    pub fn connect(
        _cls: &Bound<'_, pyo3::types::PyType>,
        py: Python<'_>,
        daemon_json: Option<PathBuf>,
        runtime_dir: Option<PathBuf>,
        alpn: &str,
        timeout_secs: f64,
        expected_server_cert_sha256: Option<String>,
    ) -> PyResult<Self> {
        let parsed_alpn = parse_alpn(alpn)?;
        let timeout = parse_timeout(timeout_secs, "timeout_secs")?;
        let handle = py
            .detach(|| {
                let path = resolve_daemon_json_path(daemon_json, runtime_dir)?;
                ParrudClientHandle::connect_from_discovery(
                    &path,
                    parsed_alpn,
                    timeout,
                    expected_server_cert_sha256.as_deref(),
                )
            })
            .map_err(map_facade_error)?;
        Ok(Self::from_handle(handle, parsed_alpn))
    }

    /// Connect using an in-memory ephemeral `ClientIdentityEnvelope` byte buffer
    /// (e.g. received over Linux `PARRU_LINUX_INMEM_KEY_FD` anonymous pipe; zero disk keys).
    #[classmethod]
    #[pyo3(signature = (
        daemon_json,
        identity_envelope_bytes,
        *,
        alpn="h3",
        timeout_secs=60.0,
        expected_server_cert_sha256=None
    ))]
    pub fn connect_with_ephemeral_identity(
        _cls: &Bound<'_, pyo3::types::PyType>,
        py: Python<'_>,
        daemon_json: PathBuf,
        identity_envelope_bytes: &Bound<'_, PyAny>,
        alpn: &str,
        timeout_secs: f64,
        expected_server_cert_sha256: Option<String>,
    ) -> PyResult<Self> {
        let parsed_alpn = parse_alpn(alpn)?;
        let timeout = parse_timeout(timeout_secs, "timeout_secs")?;
        let raw_bytes = ZeroizingBytes(
            extract_bytes_strict(identity_envelope_bytes, "identity_envelope_bytes")?.into_vec(),
        );
        let handle = py
            .detach(|| {
                ParrudClientHandle::connect_with_ephemeral_identity(
                    &daemon_json,
                    raw_bytes.as_slice(),
                    parsed_alpn,
                    timeout,
                    expected_server_cert_sha256.as_deref(),
                )
            })
            .map_err(map_facade_error)?;
        Ok(Self::from_handle(handle, parsed_alpn))
    }

    #[getter]
    pub fn alpn(&self) -> &'static str {
        match self.primary_alpn {
            AlpnProtocol::H3 => "h3",
            AlpnProtocol::Moqt => "moqt",
        }
    }

    #[getter]
    pub fn remote_addr(&self) -> String {
        self.handle.discovery().addr.clone()
    }

    #[getter]
    pub fn server_cert_sha256(&self) -> String {
        self.handle.discovery().server_cert_sha256.clone()
    }

    #[getter]
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Return verified release-build `PqcHandshakeEvidence` (KEX group, ML-DSA alg/OID, ALPN).
    #[pyo3(signature = (*, alpn=None))]
    pub fn handshake_info(&self, py: Python<'_>, alpn: Option<&str>) -> PyResult<Py<PyDict>> {
        let parsed = alpn.map(parse_alpn).transpose()?;
        let handle = Arc::clone(&self.handle);
        let ev = py
            .detach(move || handle.handshake_evidence(parsed))
            .map_err(map_facade_error)?;
        evidence_to_py_dict(py, &ev)
    }

    /// Return non-secret `DaemonDiscovery` (`daemon.json`) metadata.
    pub fn daemon_info(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        discovery_to_py_dict(py, self.handle.discovery())
    }

    // -----------------------------------------------------------------------
    // Primary ALPN "h3" Control-Plane, MCP 2026-07-28+ & Delegation RPCs
    // -----------------------------------------------------------------------

    #[pyo3(signature = (request_json, *, protocol_version="2026-07-28", extra_headers=None))]
    pub fn mcp_call(
        &self,
        py: Python<'_>,
        request_json: &Bound<'_, PyAny>,
        protocol_version: Option<&str>,
        extra_headers: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyDict>> {
        let req = parse_request_json_arg(request_json)?;
        let pv_owned = protocol_version.map(str::to_owned);
        let hdrs = extract_headers_arg(extra_headers)?;
        let handle = Arc::clone(&self.handle);
        let reply = py
            .detach(move || handle.mcp_call(&req, pv_owned.as_deref(), &hdrs))
            .map_err(map_facade_error)?;
        mcp_reply_to_py_dict(py, reply)
    }

    #[pyo3(signature = (method, path, *, headers=None, body=None))]
    pub fn raw_h3_request(
        &self,
        py: Python<'_>,
        method: String,
        path: String,
        headers: Option<&Bound<'_, PyDict>>,
        body: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyDict>> {
        let hdrs = extract_headers_arg(headers)?;
        let body_bytes = match body {
            Some(obj) => extract_bytes_strict(obj, "body")?.into_vec(),
            None => Vec::new(),
        };
        if body_bytes.len() > MAX_REQUEST_BYTES {
            return Err(PyValueError::new_err(
                "HTTP/3 request body exceeds MAX_REQUEST_BYTES (4 MiB)",
            ));
        }
        let handle = Arc::clone(&self.handle);
        let reply = py
            .detach(move || handle.raw_h3_request(&method, &path, &hdrs, &body_bytes))
            .map_err(map_facade_error)?;
        raw_h3_reply_to_py_dict(py, reply)
    }

    pub fn ping(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let val = py.detach(move || handle.ping()).map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn status(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let snap = py
            .detach(move || handle.status())
            .map_err(map_facade_error)?;
        status_to_py_dict(py, &snap)
    }

    pub fn ps(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let handle = Arc::clone(&self.handle);
        let val = py.detach(move || handle.ps()).map_err(map_facade_error)?;
        json_value_to_py(py, &val, 0)
    }

    #[pyo3(signature = (target=None, *, all_sessions=false, daemon=false, force=false, reason=None))]
    pub fn kill(
        &self,
        py: Python<'_>,
        target: Option<String>,
        all_sessions: bool,
        daemon: bool,
        force: bool,
        reason: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let req = KillRequest {
            session_id: target,
            all: all_sessions,
            daemon,
            force,
            reason,
        };
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.kill(req))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    #[pyo3(signature = (session_id, *, cell_id=None, task_id=None))]
    pub fn cancel(
        &self,
        py: Python<'_>,
        session_id: String,
        cell_id: Option<u64>,
        task_id: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.cancel(&session_id, cell_id, task_id.as_deref()))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    #[pyo3(signature = (method, params=None))]
    pub fn rpc(
        &self,
        py: Python<'_>,
        method: String,
        params: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let json_params = match params {
            Some(obj) => py_to_json_value(obj, 0)?,
            None => JsonValue::Object(JsonMap::new()),
        };
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.rpc(&method, json_params))
            .map_err(map_facade_error)?;
        json_value_to_py(py, &val, 0)
    }

    #[pyo3(signature = (params=None))]
    pub fn create_session(
        &self,
        py: Python<'_>,
        params: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyDict>> {
        let json_params = match params {
            Some(obj) => py_to_json_value(obj, 0)?,
            None => JsonValue::Object(JsonMap::new()),
        };
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.rpc("create_session", json_params))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    #[pyo3(signature = (session_id, code, *, cell_id=None, filename=None))]
    pub fn eval(
        &self,
        py: Python<'_>,
        session_id: String,
        code: String,
        cell_id: Option<u64>,
        filename: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let mut map = JsonMap::new();
        map.insert("session_id".to_owned(), JsonValue::String(session_id));
        map.insert("code".to_owned(), JsonValue::String(code));
        map.insert(
            "cell_id".to_owned(),
            cell_id.map_or(JsonValue::Null, |id| {
                JsonValue::Number(JsonNumber::from(id))
            }),
        );
        if let Some(fname) = filename {
            map.insert("filename".to_owned(), JsonValue::String(fname));
        }
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.rpc("eval", JsonValue::Object(map)))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn close_session(&self, py: Python<'_>, session_id: String) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.rpc("close_session", json!({ "session_id": session_id })))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn patchfs_write(
        &self,
        py: Python<'_>,
        session_id: String,
        path: String,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyDict>> {
        let raw = extract_bytes_strict(data, "data")?;
        let hex_str = encode_hex(raw.as_bytes());
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || {
                handle.rpc(
                    "patchfs_write",
                    json!({ "session_id": session_id, "path": path, "data_hex": hex_str }),
                )
            })
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn patchfs_read(
        &self,
        py: Python<'_>,
        session_id: String,
        path: String,
    ) -> PyResult<Py<PyBytes>> {
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || {
                handle.rpc(
                    "patchfs_read",
                    json!({ "session_id": session_id, "path": path }),
                )
            })
            .map_err(map_facade_error)?;
        let hex_str = val
            .get("data_hex")
            .or_else(|| val.get("hex"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ParrudClientError::new_err("patchfs_read returned non-string data_hex field")
            })?;
        let bytes = decode_hex(hex_str)?;
        Ok(PyBytes::new(py, &bytes).unbind())
    }

    #[pyo3(signature = (session_id, path, *, channel=None))]
    pub fn patchfs_delete(
        &self,
        py: Python<'_>,
        session_id: String,
        path: String,
        channel: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || {
                handle.rpc(
                    "patchfs_delete",
                    json!({ "session_id": session_id, "path": path, "channel": channel }),
                )
            })
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn shutdown(&self, py: Python<'_>) -> PyResult<()> {
        let handle = Arc::clone(&self.handle);
        py.detach(move || handle.shutdown())
            .map_err(map_facade_error)
    }

    // -----------------------------------------------------------------------
    // Experimental ALPN "moqt" Client Methods (Isolated From h3)
    // -----------------------------------------------------------------------

    /// Establish/verify an isolated ALPN `"moqt"` connection and return its PQC evidence.
    pub fn moqt_handshake_info(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let handle = Arc::clone(&self.handle);
        let ev = py
            .detach(move || handle.moqt_handshake_evidence())
            .map_err(map_facade_error)?;
        evidence_to_py_dict(py, &ev)
    }

    #[pyo3(signature = (namespace, track_name, *, fill_latest=false))]
    pub fn subscribe_track(
        &self,
        py: Python<'_>,
        namespace: &Bound<'_, PyAny>,
        track_name: String,
        fill_latest: bool,
    ) -> PyResult<u64> {
        let ns = extract_namespace_arg(namespace)?;
        let handle = Arc::clone(&self.handle);
        py.detach(move || handle.subscribe_track(&ns, &track_name, fill_latest))
            .map_err(map_facade_error)
    }

    pub fn unsubscribe_track(&self, py: Python<'_>, subscription_id: u64) -> PyResult<()> {
        let handle = Arc::clone(&self.handle);
        py.detach(move || handle.unsubscribe_track(subscription_id))
            .map_err(map_facade_error)
    }

    #[pyo3(signature = (subscription_id, *, timeout_secs=5.0))]
    pub fn read_track_object(
        &self,
        py: Python<'_>,
        subscription_id: u64,
        timeout_secs: f64,
    ) -> PyResult<Option<Py<PyDict>>> {
        let timeout = parse_timeout(timeout_secs, "timeout_secs")?;
        let handle = Arc::clone(&self.handle);
        let maybe_obj = py
            .detach(move || handle.read_track_object(subscription_id, timeout))
            .map_err(map_facade_error)?;
        match maybe_obj {
            Some(obj) => Ok(Some(moqt_object_to_py_dict(py, obj)?)),
            None => Ok(None),
        }
    }

    pub fn fetch_track_latest(
        &self,
        py: Python<'_>,
        namespace: &Bound<'_, PyAny>,
        track_name: String,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let ns = extract_namespace_arg(namespace)?;
        let handle = Arc::clone(&self.handle);
        let objs = py
            .detach(move || handle.fetch_track_latest(&ns, &track_name))
            .map_err(map_facade_error)?;
        let mut out = Vec::with_capacity(objs.len());
        for obj in objs {
            out.push(moqt_object_to_py_dict(py, obj)?);
        }
        Ok(out)
    }

    #[pyo3(signature = (*, skill_name=None, include_instructions=false))]
    pub fn discover_skills(
        &self,
        py: Python<'_>,
        skill_name: Option<String>,
        include_instructions: bool,
    ) -> PyResult<Py<PyAny>> {
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.discover_skills(skill_name.as_deref(), include_instructions))
            .map_err(map_facade_error)?;
        json_value_to_py(py, &val, 0)
    }

    #[pyo3(signature = (request_json, *, timeout_secs=10.0))]
    pub fn mcp_call_moqt(
        &self,
        py: Python<'_>,
        request_json: &Bound<'_, PyAny>,
        timeout_secs: f64,
    ) -> PyResult<Py<PyDict>> {
        let req = parse_request_json_arg(request_json)?;
        let timeout = parse_timeout(timeout_secs, "timeout_secs")?;
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.mcp_call_moqt(&req, timeout))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    /// Send arbitrary/malformed bytes over an isolated ALPN `"moqt"` connection
    /// for live adversarial isolation testing (proving `h3` is never degraded).
    pub fn send_raw_moqt_bytes(
        &self,
        py: Python<'_>,
        payload: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyDict>> {
        let bytes = extract_bytes_strict(payload, "payload")?.into_vec();
        let handle = Arc::clone(&self.handle);
        let val = py
            .detach(move || handle.send_raw_moqt_bytes(&bytes))
            .map_err(map_facade_error)?;
        json_dict_to_py(py, &val)
    }

    pub fn close(&self, py: Python<'_>) {
        let handle = Arc::clone(&self.handle);
        py.detach(move || handle.close());
    }

    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc=None, _tb=None))]
    pub fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) {
        self.close(py);
    }
}

/// Live dual-stack loopback PQC QUIC (`h3` + `moqt`) `parrud` harness backed by
/// `InMemoryEphemeralKeyProvider` (ZERO private-key files ever written to disk!).
#[pyclass(frozen, name = "PyEmbeddedParrud")]
pub struct PyEmbeddedParrud {
    server: Arc<EmbeddedInMemoryParrud>,
}

#[pymethods]
impl PyEmbeddedParrud {
    #[new]
    #[pyo3(signature = (
        *,
        runtime_dir,
        cpython_wasm=None,
        cpython_dyn_wasm=None,
        dylink_manifest=None,
        stdlib_zip=None,
        composed_wasm=None,
        env_toml=None,
        cdn_index=None,
        cdn_cache_dir=None,
        supply_bundles=None,
        cdn_offline=false,
        cdn_allow_http=false,
        scientific_wasm=None,
        scientific_simd128_wasm=None,
        scientific_site_zip=None,
        allow_scientific_v128=false,
        idle_timeout_secs=DEFAULT_IDLE_TIMEOUT_SECS,
        bind_v6=true,
        ml_dsa_level=65
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        py: Python<'_>,
        runtime_dir: PathBuf,
        cpython_wasm: Option<PathBuf>,
        cpython_dyn_wasm: Option<PathBuf>,
        dylink_manifest: Option<PathBuf>,
        stdlib_zip: Option<PathBuf>,
        composed_wasm: Option<PathBuf>,
        env_toml: Option<PathBuf>,
        cdn_index: Option<String>,
        cdn_cache_dir: Option<PathBuf>,
        supply_bundles: Option<Vec<String>>,
        cdn_offline: bool,
        cdn_allow_http: bool,
        scientific_wasm: Option<PathBuf>,
        scientific_simd128_wasm: Option<PathBuf>,
        scientific_site_zip: Option<PathBuf>,
        allow_scientific_v128: bool,
        idle_timeout_secs: u64,
        bind_v6: bool,
        ml_dsa_level: u8,
    ) -> PyResult<Self> {
        let sig_alg = parse_sig_alg(ml_dsa_level)?;
        let cfg = EmbeddedParrudConfig {
            runtime_dir,
            cpython_wasm,
            cpython_dyn_wasm,
            dylink_manifest,
            stdlib_zip,
            composed_wasm,
            env_toml,
            cdn_index,
            cdn_cache_dir,
            supply_bundles,
            cdn_offline,
            cdn_allow_http,
            scientific_wasm,
            scientific_simd128_wasm,
            scientific_site_zip,
            allow_scientific_v128,
            idle_timeout_secs,
            bind_v6,
            sig_alg,
        };
        let server = py
            .detach(move || EmbeddedInMemoryParrud::start(cfg))
            .map_err(map_facade_error)?;
        Ok(Self {
            server: Arc::new(server),
        })
    }

    #[getter]
    pub fn runtime_dir(&self) -> String {
        self.server.runtime_dir().to_string_lossy().into_owned()
    }

    #[getter]
    pub fn daemon_json_path(&self) -> String {
        self.server
            .daemon_json_path()
            .to_string_lossy()
            .into_owned()
    }

    #[getter]
    pub fn discovery(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        discovery_to_py_dict(py, self.server.discovery())
    }

    #[pyo3(signature = (*, alpn="h3", timeout_secs=60.0))]
    pub fn connect_client(
        &self,
        py: Python<'_>,
        alpn: &str,
        timeout_secs: f64,
    ) -> PyResult<PyParrudClient> {
        let parsed_alpn = parse_alpn(alpn)?;
        let timeout = parse_timeout(timeout_secs, "timeout_secs")?;
        let server = Arc::clone(&self.server);
        let handle = py
            .detach(move || server.connect_client(parsed_alpn, timeout))
            .map_err(map_facade_error)?;
        Ok(PyParrudClient::from_handle(handle, parsed_alpn))
    }

    /// Execute a mandatory negative PQC / mTLS / ALPN handshake probe against this
    /// live loopback server and return `{"rejected": bool, "mode": str, "error": str}`.
    pub fn probe_negative_handshake(&self, py: Python<'_>, mode: &str) -> PyResult<Py<PyDict>> {
        let parsed = parse_negative_probe_mode(mode)?;
        let server = Arc::clone(&self.server);
        let outcome = py
            .detach(move || server.probe_negative_handshake(parsed))
            .map_err(map_facade_error)?;
        probe_outcome_to_py_dict(py, mode, outcome)
    }

    pub fn shutdown(&self, py: Python<'_>) -> PyResult<()> {
        let server = Arc::clone(&self.server);
        py.detach(move || server.shutdown())
            .map_err(map_facade_error)
    }

    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc=None, _tb=None))]
    pub fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) {
        let _ = self.shutdown(py);
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(raw: &str) -> PyResult<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return Err(ParrudClientError::new_err(
            "invalid hex payload: odd length",
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> PyResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ParrudClientError::new_err(
            "invalid hex payload: non-hex digit",
        )),
    }
}
