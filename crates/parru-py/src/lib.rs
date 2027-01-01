//! Pure PyO3 `0.30.1` (`abi3-py315`, free-threading-safe) native extension for Parru.
//!
//! Exposes GIL-released (`py.detach(...)`), thread-safe (`#[pyclass(frozen)]`)
//! Python `3.15.3+` bindings directly over Parru's Rust host engines:
//! - [`PyPatchFs`] / [`PyChannel`] wrapping `parru_os::patchfs::PatchFsEngine`
//!   over both `InMemoryPatchGraph` and persistent DuckDB `2.0.1+` (`DuckDbPatchGraph`)
//! - [`PySecretVault`] / [`PyRedactionStream`] wrapping `parru_runtime::secrets`
//!   (both `InMemorySecretProvider` and live `secretspec 0.22.0` manifest/profile loading)
//! - [`PyWarmSessionRegistry`] / [`PyTurnLease`] wrapping `parru_runtime::warm_session`

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

pub mod component;
pub mod daemon_client;
pub mod kernel;
pub mod patchfs;
pub mod secrets;
pub mod uv_env;
pub mod warm_session;

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub(crate) use parru_runtime::EngineIsaPolicy;
use pyo3::{
    create_exception,
    exceptions::{PyException, PyRuntimeError, PyTypeError},
    prelude::*,
    types::{PyByteArray, PyBytes, PyString},
};

pub use component::{
    PyComponent, PyComponentFunc, PyComponentInstance, PyComponentLinker, PyFutureProducer,
    PyFutureReader, PyResourceHandle, PyResourceType, PyStreamProducer, PyStreamReader, PyValType,
};
pub use daemon_client::{PyEmbeddedParrud, PyParrudClient};
pub use kernel::{
    PyCpythonGuest, PyGrpcPolicy, PyHostKernel, PyL4OsProbeReport, PyTlsPolicy, PyWarmEnginePool,
};
pub use patchfs::{
    PyApplyOutcome, PyChannel, PyChannelDiffEntry, PyChannelInfo, PyConflictRecord, PyConflictSide,
    PyListDirPage, PyNodeStat, PyPatchFs, PySnapshotInfo, PyTreeEntry,
};
pub use secrets::{
    PyCallerContext, PyInjectedHeader, PyRedactionStream, PySecretDescriptor, PySecretHandle,
    PySecretPolicyEntry, PySecretReport, PySecretReportEntry, PySecretSpecIpcInfo, PySecretVault,
};
pub use uv_env::{
    PyArtifactRegistry, configure_uv_venv, inspect_uv_venv, parse_parru_toml, parse_pep723_script,
    parse_pyproject_toml, parse_uv_lock, plan_env_subset, plan_runtime_supply,
};
pub use warm_session::{PySessionSnapshot, PyTurnLease, PyWarmSessionRegistry};

create_exception!(parru._native, ParruNativeError, PyException);
create_exception!(parru._native, ComponentError, ParruNativeError);
create_exception!(parru._native, PatchFsError, ParruNativeError);
create_exception!(parru._native, SecretVaultError, ParruNativeError);
create_exception!(parru._native, WarmSessionError, ParruNativeError);
create_exception!(parru._native, ParrudClientError, ParruNativeError);

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn read_unpoisoned<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn write_unpoisoned<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Zero-copy view for immutable Python `bytes`/`str` inputs, with a safe owned
/// snapshot for mutable `bytearray` objects so `py.detach(...)` remains
/// data-race-free under Python 3.15 free-threading.
pub(crate) enum BytesInput<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl BytesInput<'_> {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(vec) => vec.as_slice(),
        }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Borrowed(slice) => slice.to_vec(),
            Self::Owned(vec) => vec,
        }
    }
}

/// Extract strict raw bytes (`bytes` or `bytearray`) without accepting `str` or `list[int]`.
pub(crate) fn extract_bytes_strict<'a>(
    obj: &'a Bound<'_, PyAny>,
    field: &str,
) -> PyResult<BytesInput<'a>> {
    if let Ok(py_bytes) = obj.cast::<PyBytes>() {
        return Ok(BytesInput::Borrowed(py_bytes.as_bytes()));
    }
    if let Ok(py_bytearray) = obj.cast::<PyByteArray>() {
        return Ok(BytesInput::Owned(py_bytearray.to_vec()));
    }
    Err(PyTypeError::new_err(format!(
        "{field} must be bytes or bytearray"
    )))
}

/// Extract raw bytes from `bytes`, `bytearray`, or UTF-8 `str`.
pub(crate) fn extract_bytes_or_str<'a>(
    obj: &'a Bound<'_, PyAny>,
    field: &str,
) -> PyResult<BytesInput<'a>> {
    if let Ok(py_bytes) = obj.cast::<PyBytes>() {
        return Ok(BytesInput::Borrowed(py_bytes.as_bytes()));
    }
    if let Ok(py_bytearray) = obj.cast::<PyByteArray>() {
        return Ok(BytesInput::Owned(py_bytearray.to_vec()));
    }
    if let Ok(py_str) = obj.cast::<PyString>() {
        return Ok(BytesInput::Borrowed(py_str.to_str()?.as_bytes()));
    }
    Err(PyTypeError::new_err(format!(
        "{field} must be str, bytes, or bytearray"
    )))
}

pub const MIN_PYTHON_VERSION: (u8, u8, u8) = (3, 15, 3);

pub(crate) fn check_min_python_version(
    major: u8,
    minor: u8,
    patch: u8,
    suffix: Option<&str>,
) -> Result<(), String> {
    let current = (major, minor, patch);
    if current < MIN_PYTHON_VERSION || (current == MIN_PYTHON_VERSION && suffix.is_some()) {
        return Err(format!(
            "parru._native requires Python >= {}.{}.{} (got {}.{}.{}{})",
            MIN_PYTHON_VERSION.0,
            MIN_PYTHON_VERSION.1,
            MIN_PYTHON_VERSION.2,
            major,
            minor,
            patch,
            suffix.unwrap_or(""),
        ));
    }
    Ok(())
}

#[pyfunction]
fn shutdown_patchfs_standby(py: Python<'_>) {
    py.detach(|| parru_runtime::warm_pool::PatchFsStandbyPool::global().shutdown());
}

#[pymodule(name = "_native", gil_used = false)]
mod native {
    use super::*;

    #[pymodule_export]
    use super::{
        PyApplyOutcome, PyArtifactRegistry, PyCallerContext, PyChannel, PyChannelDiffEntry,
        PyChannelInfo, PyComponent, PyComponentFunc, PyComponentInstance, PyComponentLinker,
        PyConflictRecord, PyConflictSide, PyCpythonGuest, PyEmbeddedParrud, PyFutureProducer,
        PyFutureReader, PyGrpcPolicy, PyHostKernel, PyInjectedHeader, PyL4OsProbeReport,
        PyListDirPage, PyNodeStat, PyParrudClient, PyPatchFs, PyRedactionStream, PyResourceHandle,
        PyResourceType, PySecretDescriptor, PySecretHandle, PySecretPolicyEntry, PySecretReport,
        PySecretReportEntry, PySecretSpecIpcInfo, PySecretVault, PySessionSnapshot, PySnapshotInfo,
        PyStreamProducer, PyStreamReader, PyTlsPolicy, PyTreeEntry, PyTurnLease, PyValType,
        PyWarmEnginePool, PyWarmSessionRegistry, configure_uv_venv, inspect_uv_venv,
        parse_parru_toml, parse_pep723_script, parse_pyproject_toml, parse_uv_lock,
        plan_env_subset, plan_runtime_supply,
    };

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        let py = m.py();
        let py_ver = py.version_info();
        check_min_python_version(py_ver.major, py_ver.minor, py_ver.patch, py_ver.suffix)
            .map_err(PyRuntimeError::new_err)?;
        py.import("atexit")?.call_method1(
            "register",
            (wrap_pyfunction!(shutdown_patchfs_standby, m)?,),
        )?;
        m.add("MIN_PYTHON_VERSION", MIN_PYTHON_VERSION)?;
        m.add(
            "__version__",
            env!("CARGO_PKG_VERSION").replace("-alpha.", "a"),
        )?;
        m.add("ABI_TARGET", "abi3-py315")?;
        m.add("GIL_USED", false)?;
        m.add(
            "REDACTED_PLACEHOLDER",
            parru_runtime::secrets::REDACTED_PLACEHOLDER,
        )?;
        m.add(
            "DEFAULT_MAX_WORKSPACE_BYTES",
            parru_os::patchfs::DEFAULT_MAX_WORKSPACE_BYTES,
        )?;
        m.add(
            "DEFAULT_LINEAR_MEMORY_LIMIT_BYTES",
            parru_runtime::DEFAULT_LINEAR_MEMORY_LIMIT_BYTES,
        )?;
        m.add(
            "DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES",
            parru_runtime::DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES,
        )?;
        m.add(
            "DEFAULT_TURN_TIMEOUT_MS",
            parru_runtime::DEFAULT_TURN_TIMEOUT_MS,
        )?;
        m.add(
            "DEFAULT_MAX_OUTPUT_BYTES",
            parru_runtime::DEFAULT_MAX_OUTPUT_BYTES,
        )?;

        // Exception hierarchy.
        m.add("ParruNativeError", py.get_type::<ParruNativeError>())?;
        m.add("ComponentError", py.get_type::<ComponentError>())?;
        m.add("PatchFsError", py.get_type::<PatchFsError>())?;
        m.add("SecretVaultError", py.get_type::<SecretVaultError>())?;
        m.add("WarmSessionError", py.get_type::<WarmSessionError>())?;
        m.add("ParrudClientError", py.get_type::<ParrudClientError>())?;

        // Ergonomic short-name aliases alongside explicit `Py*` class names.
        m.add("ValType", py.get_type::<PyValType>())?;
        m.add("Component", py.get_type::<PyComponent>())?;
        m.add("ComponentLinker", py.get_type::<PyComponentLinker>())?;
        m.add("ComponentInstance", py.get_type::<PyComponentInstance>())?;
        m.add("ComponentFunc", py.get_type::<PyComponentFunc>())?;
        m.add("ResourceType", py.get_type::<PyResourceType>())?;
        m.add("ResourceHandle", py.get_type::<PyResourceHandle>())?;
        m.add("StreamReader", py.get_type::<PyStreamReader>())?;
        m.add("StreamProducer", py.get_type::<PyStreamProducer>())?;
        m.add("FutureReader", py.get_type::<PyFutureReader>())?;
        m.add("FutureProducer", py.get_type::<PyFutureProducer>())?;
        m.add("PatchFs", py.get_type::<PyPatchFs>())?;
        m.add("Channel", py.get_type::<PyChannel>())?;
        m.add("ChannelInfo", py.get_type::<PyChannelInfo>())?;
        m.add("NodeStat", py.get_type::<PyNodeStat>())?;
        m.add("TreeEntry", py.get_type::<PyTreeEntry>())?;
        m.add("ListDirPage", py.get_type::<PyListDirPage>())?;
        m.add("ConflictSide", py.get_type::<PyConflictSide>())?;
        m.add("ConflictRecord", py.get_type::<PyConflictRecord>())?;
        m.add("ChannelDiffEntry", py.get_type::<PyChannelDiffEntry>())?;
        m.add("ApplyOutcome", py.get_type::<PyApplyOutcome>())?;
        m.add("SnapshotInfo", py.get_type::<PySnapshotInfo>())?;
        m.add("CallerContext", py.get_type::<PyCallerContext>())?;
        m.add("SecretSpecIpcInfo", py.get_type::<PySecretSpecIpcInfo>())?;
        m.add("SecretReportEntry", py.get_type::<PySecretReportEntry>())?;
        m.add("SecretReport", py.get_type::<PySecretReport>())?;
        m.add("SecretVault", py.get_type::<PySecretVault>())?;
        m.add("SecretHandle", py.get_type::<PySecretHandle>())?;
        m.add("SecretDescriptor", py.get_type::<PySecretDescriptor>())?;
        m.add("SecretPolicyEntry", py.get_type::<PySecretPolicyEntry>())?;
        m.add("InjectedHeader", py.get_type::<PyInjectedHeader>())?;
        m.add("RedactionStream", py.get_type::<PyRedactionStream>())?;
        m.add(
            "WarmSessionRegistry",
            py.get_type::<PyWarmSessionRegistry>(),
        )?;
        m.add("SessionSnapshot", py.get_type::<PySessionSnapshot>())?;
        m.add("TurnLease", py.get_type::<PyTurnLease>())?;
        m.add("TlsPolicy", py.get_type::<PyTlsPolicy>())?;
        m.add("GrpcPolicy", py.get_type::<PyGrpcPolicy>())?;
        m.add("L4OsProbeReport", py.get_type::<PyL4OsProbeReport>())?;
        m.add("HostKernel", py.get_type::<PyHostKernel>())?;
        m.add("CpythonGuest", py.get_type::<PyCpythonGuest>())?;
        m.add("WarmEnginePool", py.get_type::<PyWarmEnginePool>())?;
        m.add("ArtifactRegistry", py.get_type::<PyArtifactRegistry>())?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parru_os::patchfs::DEFAULT_MAX_WORKSPACE_BYTES;
    use pyo3::types::{PyDict, PyList};
    use tempfile::TempDir;

    #[test]
    fn patchfs_secrets_and_warm_sessions_round_trip_through_python() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create temp patchfs dir");
        let root_path = temp_dir.path().to_path_buf();

        Python::attach(|py| {
            // 1. PyPatchFs / PyChannel end-to-end: create, upsert, fork, splice, conflict, resolve, diff.
            let patchfs =
                PyPatchFs::open(py, root_path, "strict", Some(DEFAULT_MAX_WORKSPACE_BYTES))
                    .expect("open PyPatchFs");
            assert_eq!(patchfs.backend(), "in_memory");
            assert_eq!(patchfs.duckdb_version(), None);
            let main_ch = patchfs
                .create_channel(py, "main".to_owned(), false)
                .expect("create main");
            let main_info = main_ch.info(py).expect("main info");
            assert_eq!(main_info.name, "main");
            assert!(!main_info.read_only);

            let path_obj = PyString::new(py, "data/blob.bin").into_any();
            let initial_bytes = PyBytes::new(py, b"\x00\x01hello\xfe\xff").into_any();
            let _ = main_ch
                .upsert_bytes(py, &path_obj, &initial_bytes, "tester", "run-1", None, None)
                .expect("upsert initial bytes");
            assert_eq!(
                main_ch
                    .read_bytes(py, &path_obj)
                    .expect("read initial")
                    .as_bytes(),
                b"\x00\x01hello\xfe\xff"
            );

            // Fork channel and introduce concurrent edits at the same byte locus.
            let exp_ch = main_ch
                .fork(py, "exp-1".to_owned(), false)
                .expect("fork exp-1");
            let splice_a = PyBytes::new(py, b"ALPHA").into_any();
            let change_a = main_ch
                .splice_bytes(py, &path_obj, 2, 5, &splice_a, "alice", "run-1", None, None)
                .expect("splice on main");
            let splice_b = PyBytes::new(py, b"BETA").into_any();
            let change_b = exp_ch
                .splice_bytes(py, &path_obj, 2, 5, &splice_b, "bob", "run-2", None, None)
                .expect("splice on exp-1");

            // Diff shows modification between main and exp-1.
            let diffs = main_ch.diff_to(py, &exp_ch).expect("diff channels");
            assert_eq!(diffs.len(), 1);
            assert_eq!(diffs[0].path, "data/blob.bin");
            assert_eq!(diffs[0].kind, "modified");

            // Applying change_b onto main creates a structured conflict (zero inline markers).
            let outcome = main_ch
                .apply_change(py, change_b.clone())
                .expect("apply change_b");
            assert!(!outcome.already_applied);
            assert_eq!(outcome.new_conflicts.len(), 1);

            let conflicts = main_ch.list_conflicts(py, None).expect("list conflicts");
            assert_eq!(conflicts.len(), 1);
            let conflict_id = conflicts[0].conflict_id;
            let raw_after_conflict = main_ch
                .read_bytes(py, &path_obj)
                .expect("read conflicted bytes")
                .as_bytes()
                .to_vec();
            assert!(!raw_after_conflict.windows(7).any(|w| w == b"<<<<<<<"));

            // Resolve structured conflict by keeping Alice's side.
            let _ = main_ch
                .resolve_conflict_keep_side(py, conflict_id, change_a, "alice", "run-3", None)
                .expect("resolve conflict");
            assert!(
                main_ch
                    .list_conflicts(py, None)
                    .expect("list conflicts after resolve")
                    .is_empty()
            );
            assert_eq!(
                main_ch
                    .read_bytes(py, &path_obj)
                    .expect("read resolved")
                    .as_bytes(),
                b"\x00\x01ALPHA\xfe\xff"
            );

            // 2. PySecretVault / PyRedactionStream: deny-by-default reads, opt-in reads, header injection, redaction.
            let secrets_dict = PyDict::new(py);
            secrets_dict
                .set_item("API_KEY", PyBytes::new(py, b"sk-top-secret-9999"))
                .expect("set API_KEY");
            secrets_dict
                .set_item("RO_OPTIN", "readonly-optin-secret-42")
                .expect("set RO_OPTIN");

            let entry_api = PySecretPolicyEntry::new(
                "API_KEY".to_owned(),
                true,
                false,
                vec!["Authorization".to_owned()],
                true,
                false,
                false,
            )
            .expect("policy API_KEY");
            let entry_ro = PySecretPolicyEntry::new(
                "RO_OPTIN".to_owned(),
                true,
                true,
                Vec::new(),
                true,
                false,
                false,
            )
            .expect("policy RO_OPTIN");
            let policy_list = PyList::new(
                py,
                [
                    Py::new(py, entry_api).expect("wrap entry_api"),
                    Py::new(py, entry_ro).expect("wrap entry_ro"),
                ],
            )
            .expect("policy list");

            let vault = PySecretVault::from_entries(
                py,
                "production".to_owned(),
                &secrets_dict,
                Some(&policy_list),
            )
            .expect("build PySecretVault");
            assert!(!vault.__repr__().contains("sk-top-secret-9999"));
            assert!(!vault.__repr__().contains("readonly-optin-secret-42"));

            let api_handle = vault
                .handle_for_name("API_KEY")
                .expect("API_KEY handle exists");
            // Deny-by-default guest byte read fails closed.
            assert!(
                vault
                    .resolve_named_bytes_read_only(py, "API_KEY".to_owned())
                    .is_err()
            );
            // Explicit opt-in read succeeds.
            assert_eq!(
                vault
                    .resolve_named_bytes_read_only(py, "RO_OPTIN".to_owned())
                    .expect("RO_OPTIN read")
                    .as_bytes(),
                b"readonly-optin-secret-42"
            );
            // Host header injection works and repr never leaks value.
            let injected = vault
                .inject_header(
                    py,
                    secrets::HandleArg::Handle(api_handle.clone()),
                    "Authorization".to_owned(),
                    "Bearer {{secret}}".to_owned(),
                )
                .expect("inject header");
            assert_eq!(injected.name, "authorization");
            assert!(!injected.__repr__().contains("sk-top-secret-9999"));
            assert_eq!(
                injected.expose_value_str().expect("expose header"),
                "Bearer sk-top-secret-9999"
            );
            // Raw-ID lookup via O(log N) table works identically.
            let described = vault
                .describe(py, secrets::HandleArg::RawId(api_handle.raw_id()))
                .expect("describe by raw_id");
            assert_eq!(described.name, "API_KEY");

            // Chunk-boundary-safe RedactionStream.
            let stream = vault.new_redaction_stream();
            let c1 = PyBytes::new(py, b"leak=sk-top-").into_any();
            let c2 = PyBytes::new(py, b"secret-9999!").into_any();
            let mut redacted = stream.write_chunk(py, &c1).expect("c1").as_bytes().to_vec();
            redacted.extend_from_slice(stream.write_chunk(py, &c2).expect("c2").as_bytes());
            redacted.extend_from_slice(stream.end_region(py).as_bytes());
            assert_eq!(redacted, b"leak=[REDACTED]!");
            assert_eq!(stream.redactions(py), 1);

            // 3. PyWarmSessionRegistry / PyTurnLease: create, rebind, begin_turn, cancel, reset, close.
            let registry = PyWarmSessionRegistry::new(4).expect("create registry");
            let created = registry
                .create_session(
                    py,
                    "main".to_owned(),
                    None,
                    false,
                    "host_terminal_ipython".to_owned(),
                    Some(vec!["numpy".to_owned(), "polars".to_owned()]),
                    300.0,
                    Some("ipy-session-1".to_owned()),
                    Some(&vault),
                )
                .expect("create session");
            assert_eq!(created.session_id, "ipy-session-1");
            assert_eq!(created.state, "idle");

            let lease = registry
                .begin_turn(
                    py,
                    "ipy-session-1".to_owned(),
                    Some("main".to_owned()),
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                )
                .expect("begin turn");
            assert_eq!(lease.turn_number, 1);
            assert!(
                registry
                    .cancel_active_turn(py, "ipy-session-1".to_owned())
                    .expect("cancel active turn")
            );
            assert!(lease.is_cancelled());
            let after_cancel = lease
                .complete_cancelled(py, 42, 16)
                .expect("complete cancelled");
            assert_eq!(after_cancel.state, "idle");
            assert_eq!(after_cancel.turns_cancelled, 1);

            let rebound = registry
                .rebind_channel(
                    py,
                    "ipy-session-1".to_owned(),
                    "exp-1".to_owned(),
                    Some("rev-002".to_owned()),
                    false,
                )
                .expect("rebind channel");
            assert_eq!(rebound.channel_name, "exp-1");
            assert_eq!(rebound.revision_token.as_deref(), Some("rev-002"));

            let bundled = registry
                .attach_bundle(py, "ipy-session-1".to_owned(), "polars".to_owned())
                .expect("attach polars");
            assert_eq!(bundled.loaded_bundles, vec!["polars".to_owned()]);
            assert!(
                registry
                    .attach_bundle(py, "ipy-session-1".to_owned(), "scipy".to_owned())
                    .is_err()
            );

            let reset = registry
                .reset_session(py, "ipy-session-1".to_owned())
                .expect("reset session");
            assert_eq!(reset.reset_count, 1);
            assert!(reset.loaded_bundles.is_empty());

            let closed = registry
                .close_session(py, "ipy-session-1".to_owned())
                .expect("close session");
            assert_eq!(closed.state, "closed");
            assert!(registry.list_sessions(py).is_empty());
        });
    }

    #[test]
    fn persistent_duckdb_patchfs_reopen_move_path_and_cursor_list_dir() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create duckdb temp dir");
        let root_path = temp_dir.path().to_path_buf();

        Python::attach(|py| {
            // Phase 1: open persistent DuckDB PatchFS, create tree, move_path, paginate list_dir.
            let pf = PyPatchFs::open_duckdb(
                py,
                root_path.clone(),
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .expect("open_duckdb");
            assert_eq!(pf.backend(), "duckdb");
            let duckdb_ver = pf.duckdb_version().expect("duckdb_version must be present");
            assert!(
                duckdb_ver.contains("2.0"),
                "expected DuckDB >= 2.0.1, got {duckdb_ver}"
            );

            let main = pf
                .create_channel(py, "main".to_owned(), false)
                .expect("create main");
            assert_eq!(main.backend(), "duckdb");

            let dir_data = PyString::new(py, "data").into_any();
            let _ = main
                .create_directory(py, &dir_data, "tester", "run-1", None, None)
                .expect("mkdir data");

            // Insert ASCII + non-UTF-8 binary filenames out of order to prove cursor pagination.
            let p_z = PyBytes::new(py, b"data/\xfflast.bin").into_any();
            let p_a = PyString::new(py, "data/alpha.bin").into_any();
            let p_m = PyString::new(py, "data/middle.bin").into_any();
            let p_b = PyString::new(py, "data/beta.bin").into_any();
            let payload_z = PyBytes::new(py, b"\xff\xfe").into_any();
            let payload_a = PyBytes::new(py, b"AAA").into_any();
            let payload_m = PyBytes::new(py, b"MMM").into_any();
            let payload_b = PyBytes::new(py, b"BBB").into_any();

            let _ = main
                .upsert_bytes(py, &p_z, &payload_z, "tester", "r1", None, None)
                .expect("upsert z");
            let _ = main
                .upsert_bytes(py, &p_m, &payload_m, "tester", "r1", None, None)
                .expect("upsert m");
            let _ = main
                .upsert_bytes(py, &p_a, &payload_a, "tester", "r1", None, None)
                .expect("upsert a");
            let _ = main
                .upsert_bytes(py, &p_b, &payload_b, "tester", "r1", None, None)
                .expect("upsert b");

            // Cursor-paginated list_dir with page size 2 across all 4 entries.
            let page1 = main
                .list_dir(py, Some(&dir_data), None, 2)
                .expect("list_dir page 1");
            assert_eq!(page1.entries.len(), 2);
            assert_eq!(page1.entries[0].name_bytes(py).as_bytes(), b"alpha.bin");
            assert_eq!(page1.entries[1].name_bytes(py).as_bytes(), b"beta.bin");
            let cursor1 = page1
                .next_cursor_bytes(py)
                .expect("cursor1 present")
                .into_any();

            let page2 = main
                .list_dir(py, Some(&dir_data), Some(&cursor1), 2)
                .expect("list_dir page 2");
            assert_eq!(page2.entries.len(), 2);
            assert_eq!(page2.entries[0].name_bytes(py).as_bytes(), b"middle.bin");
            assert_eq!(page2.entries[1].name_bytes(py).as_bytes(), b"\xfflast.bin");
            assert!(page2.next_cursor_bytes(py).is_none());

            // Root listing with dir_path=None shows `data`.
            let root_page = main.list_dir(py, None, None, 10).expect("list_dir root");
            assert_eq!(root_page.entries.len(), 1);
            assert_eq!(root_page.entries[0].name, "data");
            assert_eq!(root_page.entries[0].stat.kind, "directory");

            // Zero-copy atomic move_path on directory (moves all descendants too).
            let moved_dir = PyString::new(py, "archive/v1").into_any();
            let _ = main
                .move_path(py, &dir_data, &moved_dir, "tester", "r2", None, None)
                .expect("move directory");
            assert!(main.stat_path(py, &dir_data).is_err());
            let moved_alpha = PyString::new(py, "archive/v1/alpha.bin").into_any();
            assert_eq!(
                main.read_bytes(py, &moved_alpha)
                    .expect("read moved")
                    .as_bytes(),
                b"AAA"
            );

            // Fork channel in persistent DuckDB and drop all handles to release fjall + DuckDB locks.
            let branch = main.fork(py, "exp-duck".to_owned(), false).expect("fork");
            drop(branch);
            drop(main);
            drop(pf);

            // Phase 2: reopen persistent DuckDB from disk and verify full durability!
            let reopened =
                PyPatchFs::open_duckdb(py, root_path, "strict", Some(DEFAULT_MAX_WORKSPACE_BYTES))
                    .expect("reopen duckdb");
            let channels = reopened.list_channels(py).expect("list reopened channels");
            assert_eq!(channels.len(), 2);
            let main_reopened = reopened
                .open_channel_by_name(py, "main".to_owned())
                .expect("open main after reopen");
            assert_eq!(
                main_reopened
                    .read_bytes(py, &moved_alpha)
                    .expect("read after reopen")
                    .as_bytes(),
                b"AAA"
            );
            let moved_bin = PyBytes::new(py, b"archive/v1/\xfflast.bin").into_any();
            assert_eq!(
                main_reopened
                    .read_bytes(py, &moved_bin)
                    .expect("read binary after reopen")
                    .as_bytes(),
                b"\xff\xfe"
            );
            let reopened_page = main_reopened
                .list_dir(py, Some(&moved_dir), None, 16)
                .expect("list_dir after reopen");
            assert_eq!(reopened_page.entries.len(), 4);
        });
    }

    #[test]
    fn live_secretspec_manifest_and_toml_loading_enforces_zero_leakage() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create secretspec temp dir");
        let manifest_path = temp_dir.path().join("secretspec.toml");
        let dotenv_path = temp_dir.path().join(".env.production");

        let manifest = r#"
[project]
name = "parru-py-secretspec"
revision = "1.0"

[profiles.default]
OPENAI_API_KEY = { description = "OpenAI key", required = true }
DB_RO_TOKEN = { description = "DB read token", required = true }
OPTIONAL_HOOK = { description = "Optional webhook", required = false }

[profiles.production]
OPENAI_API_KEY = { description = "Production OpenAI key", required = true }

[scopes.api_only]
secrets = ["OPENAI_API_KEY"]
"#;
        std::fs::write(&manifest_path, manifest).expect("write manifest");
        std::fs::write(
            &dotenv_path,
            "OPENAI_API_KEY=sk-py-secretspec-live-778899\nDB_RO_TOKEN=db-ro-secretspec-4455\n",
        )
        .expect("write dotenv");

        Python::attach(|py| {
            // 1. Default least-privilege loading from manifest path (optional secret absent -> ok!).
            let default_vault = PySecretVault::from_secretspec(
                py,
                manifest_path.clone(),
                "production".to_owned(),
                Some("dotenv:.env.production".to_owned()),
                None,
                Some("pyhost-bridge rust test".to_owned()),
                None,
                None,
                None,
                "forbidden".to_owned(),
            )
            .expect("load secretspec vault");

            assert_eq!(default_vault.profile(), "production");
            assert_eq!(default_vault.project(), Some("parru-py-secretspec"));
            assert_eq!(default_vault.provider_scheme(), Some("dotenv"));
            assert_eq!(default_vault.as_path_delivery(), "forbidden");
            assert!(default_vault.handle_for_name("OPENAI_API_KEY").is_some());
            assert!(default_vault.handle_for_name("DB_RO_TOKEN").is_some());
            assert!(default_vault.handle_for_name("OPTIONAL_HOOK").is_none());

            // Deny-by-default guest byte reads fail closed.
            assert!(
                default_vault
                    .resolve_named_bytes_read_only(py, "OPENAI_API_KEY".to_owned())
                    .is_err()
            );

            // Redaction catches live secretspec values cleanly.
            let sample = PyString::new(py, "auth=sk-py-secretspec-live-778899 ok");
            assert_eq!(
                default_vault.redact_str(py, &sample).expect("redact_str"),
                "auth=[REDACTED] ok"
            );

            // Zero plaintext or raw dotenv filename leakage in repr.
            let vault_repr = default_vault.__repr__();
            assert!(!vault_repr.contains("sk-py-secretspec-live-778899"));
            assert!(!vault_repr.contains("db-ro-secretspec-4455"));
            assert!(!vault_repr.contains(".env.production"));

            // 2. Explicit policies + scope narrowing via `from_secretspec_toml`.
            let api_policy = PySecretPolicyEntry::new(
                "OPENAI_API_KEY".to_owned(),
                true,
                false,
                vec!["Authorization".to_owned()],
                true,
                false,
                false,
            )
            .expect("api_policy");
            let plist = PyList::new(py, [Py::new(py, api_policy).expect("wrap")]).expect("plist");

            let scoped_vault = PySecretVault::from_secretspec_toml(
                py,
                manifest.to_owned(),
                temp_dir.path().to_path_buf(),
                "production".to_owned(),
                Some("dotenv:.env.production".to_owned()),
                Some("api_only".to_owned()),
                Some("scoped test".to_owned()),
                Some(&plist),
                None,
                None,
                "forbidden".to_owned(),
            )
            .expect("load scoped secretspec vault");
            assert_eq!(scoped_vault.scope(), Some("api_only"));
            assert!(scoped_vault.handle_for_name("DB_RO_TOKEN").is_none());
            let h = scoped_vault
                .handle_for_name("OPENAI_API_KEY")
                .expect("api handle");
            let hdr = scoped_vault
                .inject_header(
                    py,
                    secrets::HandleArg::Handle(h),
                    "Authorization".to_owned(),
                    "Bearer {{secret}}".to_owned(),
                )
                .expect("inject header");
            assert_eq!(
                hdr.expose_value_str().expect("expose"),
                "Bearer sk-py-secretspec-live-778899"
            );
            assert!(!hdr.__repr__().contains("sk-py-secretspec-live-778899"));

            // 3. Credentialed invalid provider URI must fail closed without leaking password.
            let bad_err = PySecretVault::from_secretspec(
                py,
                manifest_path,
                "production".to_owned(),
                Some("unknownscheme://user:super-secret-pass@127.0.0.1/vault".to_owned()),
                None,
                None,
                None,
                None,
                None,
                "forbidden".to_owned(),
            )
            .err()
            .expect("unknown provider must fail");
            let err_msg = bad_err.to_string();
            assert!(!err_msg.contains("super-secret-pass"));
            assert!(!err_msg.contains("127.0.0.1"));
        });
    }

    #[test]
    fn concurrent_threads_exercise_gil_detached_duckdb_patchfs_and_registry() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create temp dir");
        let root_path = temp_dir.path().to_path_buf();

        let (patchfs, registry) = Python::attach(|py| {
            let patchfs = Py::new(
                py,
                PyPatchFs::open_duckdb(py, root_path, "strict", Some(DEFAULT_MAX_WORKSPACE_BYTES))
                    .expect("open duckdb patchfs"),
            )
            .expect("Py<PyPatchFs>");
            let registry = Py::new(py, PyWarmSessionRegistry::new(16).expect("create registry"))
                .expect("Py<PyWarmSessionRegistry>");
            (patchfs, registry)
        });

        let mut handles = Vec::new();
        for worker in 0..4usize {
            let pf = Python::attach(|py| patchfs.clone_ref(py));
            let reg = Python::attach(|py| registry.clone_ref(py));
            handles.push(std::thread::spawn(move || {
                Python::attach(|py| {
                    let pf_ref = pf.borrow(py);
                    let ch = pf_ref
                        .create_channel(py, format!("worker-{worker}"), false)
                        .expect("create worker channel");
                    let path = PyString::new(py, &format!("f-{worker}.bin")).into_any();
                    let payload = format!("payload-{worker}").into_bytes();
                    let py_bytes = PyBytes::new(py, &payload).into_any();
                    let _ = ch
                        .upsert_bytes(py, &path, &py_bytes, "worker", "mt", None, None)
                        .expect("upsert");
                    assert_eq!(
                        ch.read_bytes(py, &path).expect("read").as_bytes(),
                        payload.as_slice()
                    );
                    let page = ch.list_dir(py, None, None, 16).expect("list_dir");
                    assert_eq!(page.entries.len(), 1);

                    let reg_ref = reg.borrow(py);
                    let sid = format!("mt-session-{worker}");
                    let _ = reg_ref
                        .create_session(
                            py,
                            format!("worker-{worker}"),
                            None,
                            false,
                            "python_sdk".to_owned(),
                            None,
                            60.0,
                            Some(sid.clone()),
                            None,
                        )
                        .expect("create session");
                    let lease = reg_ref
                        .begin_turn(py, sid.clone(), None, None, false, None, None, None, None)
                        .expect("begin turn");
                    let snap = lease.complete(py, 10, 5).expect("complete turn");
                    assert_eq!(snap.turns_completed, 1);
                });
            }));
        }

        for handle in handles {
            handle.join().expect("worker thread completed");
        }

        Python::attach(|py| {
            assert_eq!(
                patchfs
                    .borrow(py)
                    .list_channels(py)
                    .expect("channels")
                    .len(),
                4
            );
            assert_eq!(registry.borrow(py).list_sessions(py).len(), 4);
        });
    }

    #[test]
    fn error_conversion_and_edge_cases_fail_closed_without_panicking() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create temp dir");
        let root_path = temp_dir.path().to_path_buf();

        Python::attach(|py| {
            // 1. PatchFS error paths, read_range, snapshot, keep_both & replace_bytes resolution, list_dir limit=0.
            let pf = PyPatchFs::open_duckdb_in_memory(
                py,
                root_path,
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .expect("open patchfs");
            assert_eq!(pf.backend(), "duckdb_in_memory");
            assert!(pf.duckdb_version().is_some());
            let ro_ch = pf
                .create_channel(py, "readonly".to_owned(), true)
                .expect("create ro");
            let path = PyString::new(py, "f.bin").into_any();
            let payload = PyBytes::new(py, b"0123456789").into_any();
            assert!(
                ro_ch
                    .upsert_bytes(py, &path, &payload, "u", "r", None, None)
                    .is_err()
            );
            assert!(ro_ch.apply_change(py, "not-valid-hex".to_owned()).is_err());
            assert!(ro_ch.list_dir(py, None, None, 0).is_err());

            let rw_ch = pf
                .create_channel(py, "rw".to_owned(), false)
                .expect("create rw");
            let _ = rw_ch
                .upsert_bytes(py, &path, &payload, "u", "r", None, None)
                .expect("upsert");
            assert_eq!(
                rw_ch
                    .read_range(py, &path, 3, 4)
                    .expect("read_range")
                    .as_bytes(),
                b"3456"
            );
            let snap = rw_ch
                .create_snapshot(py, Some("v1".to_owned()))
                .expect("snapshot");
            assert_eq!(snap.label.as_deref(), Some("v1"));

            let fork_ch = rw_ch.fork(py, "fork".to_owned(), false).expect("fork");
            let ins_a = PyBytes::new(py, b"AAA").into_any();
            let ins_b = PyBytes::new(py, b"BBB").into_any();
            let _ = rw_ch
                .splice_bytes(py, &path, 2, 2, &ins_a, "u", "r1", None, None)
                .expect("splice a");
            let cb = fork_ch
                .splice_bytes(py, &path, 2, 2, &ins_b, "u", "r2", None, None)
                .expect("splice b");
            let outcome = rw_ch.apply_change(py, cb).expect("apply conflict");
            assert_eq!(outcome.new_conflicts.len(), 1);
            let cid = outcome.new_conflicts[0].conflict_id;
            let repl = PyBytes::new(py, b"ZZZ").into_any();
            let _ = rw_ch
                .resolve_conflict_replace_bytes(py, cid, &repl, "u", "r3", None)
                .expect("resolve replace_bytes");
            assert_eq!(
                rw_ch.read_bytes(py, &path).expect("read").as_bytes(),
                b"01ZZZ456789"
            );
            let _ = pf.collect_garbage(py, 64).expect("gc");

            // 2. SecretVault CRLF blocking, unknown handle, oversized redactor & scalar string fail-closed, single-pass template rendering.
            let oversized = vec![b'A'; 64 * 1024 + 1];
            let oversized_list = PyList::new(py, [PyBytes::new(py, &oversized)]).expect("list");
            let stream_ty = py.get_type::<PyRedactionStream>();
            assert!(
                PyRedactionStream::from_secrets(&stream_ty, py, oversized_list.as_any()).is_err()
            );
            let scalar_str = PyString::new(py, "single-secret");
            assert!(PyRedactionStream::from_secrets(&stream_ty, py, scalar_str.as_any()).is_err());
            let scalar_bytes = PyBytes::new(py, b"single-secret");
            assert!(
                PyRedactionStream::from_secrets(&stream_ty, py, scalar_bytes.as_any()).is_err()
            );

            let secrets_dict = PyDict::new(py);
            secrets_dict
                .set_item("FIRST", b"val-{{second}}")
                .expect("set FIRST");
            secrets_dict
                .set_item("SECOND", b"secret-two")
                .expect("set SECOND");
            let p1 = PySecretPolicyEntry::new(
                "FIRST".to_owned(),
                true,
                false,
                vec!["X-Auth".to_owned()],
                true,
                false,
                false,
            )
            .expect("p1");
            let p2 = PySecretPolicyEntry::new(
                "SECOND".to_owned(),
                true,
                false,
                Vec::new(),
                true,
                false,
                false,
            )
            .expect("p2");
            let plist = PyList::new(
                py,
                [
                    Py::new(py, p1).expect("wrap p1"),
                    Py::new(py, p2).expect("wrap p2"),
                ],
            )
            .expect("plist");
            let vault =
                PySecretVault::from_entries(py, "dev".to_owned(), &secrets_dict, Some(&plist))
                    .expect("vault");
            let h1 = vault.handle_for_name("FIRST").expect("h1");
            let h2 = vault.handle_for_name("SECOND").expect("h2");
            let rendered = vault
                .render_template(
                    py,
                    "a={{first}}&b={{second}}".to_owned(),
                    vec![
                        ("first".to_owned(), secrets::HandleArg::Handle(h1.clone())),
                        ("second".to_owned(), secrets::HandleArg::Handle(h2)),
                    ],
                )
                .expect("render_template");
            assert_eq!(rendered.as_bytes(), b"a=val-{{second}}&b=secret-two");
            assert!(
                vault
                    .inject_header(
                        py,
                        secrets::HandleArg::Handle(h1),
                        "X-Auth".to_owned(),
                        "{{secret}}\r\nEvil: 1".to_owned(),
                    )
                    .is_err()
            );
            assert!(
                vault
                    .describe(py, secrets::HandleArg::RawId(999_999))
                    .is_err()
            );

            // 3. WarmSessionRegistry invalid inputs, abandon, hard-limit, and double-complete error.
            assert!(PyWarmSessionRegistry::new(0).is_err());
            let reg = PyWarmSessionRegistry::new(2).expect("reg");
            assert!(
                reg.create_session(
                    py,
                    "main".to_owned(),
                    None,
                    false,
                    "invalid_client".to_owned(),
                    None,
                    10.0,
                    None,
                    None,
                )
                .is_err()
            );
            assert!(
                reg.create_session(
                    py,
                    "main".to_owned(),
                    None,
                    false,
                    "python_sdk".to_owned(),
                    None,
                    f64::NAN,
                    None,
                    None,
                )
                .is_err()
            );
            let s = reg
                .create_session(
                    py,
                    "main".to_owned(),
                    None,
                    false,
                    "python_sdk".to_owned(),
                    None,
                    30.0,
                    Some("edge-sess-1".to_owned()),
                    None,
                )
                .expect("create edge-sess-1");
            let l1 = reg
                .begin_turn(
                    py,
                    s.session_id.clone(),
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                )
                .expect("l1");
            assert!(l1.abandon(py));
            assert!(!l1.abandon(py));
            assert!(l1.complete(py, 1, 0).is_err());
            assert_eq!(
                reg.snapshot(py, s.session_id.clone())
                    .expect("snap")
                    .turns_abandoned,
                1
            );

            let l2 = reg
                .begin_turn(
                    py,
                    s.session_id.clone(),
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                )
                .expect("l2");
            let closed_snap = l2
                .complete_hard_limit(py, "memory_limit_exceeded".to_owned(), 100, 0)
                .expect("hard limit");
            assert_eq!(closed_snap.state, "closed");
            assert_eq!(
                closed_snap.last_hard_limit.as_deref(),
                Some("memory_limit_exceeded")
            );
        });
    }

    #[test]
    fn phase_b_inline_spec_memvault_lease_generation_caller_and_resolved_bridge() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("create temp dir");
        let api_tok = "parru_py_phase_b_tok_7319";
        let pem_body = "-----BEGIN PRIVATE KEY-----\nPYO3_PEM_BODY_4411\n-----END PRIVATE KEY-----";
        std::fs::write(
            temp_dir.path().join("phase_b.env"),
            format!(
                "API_TOKEN=\"{api_tok}\"\nTLS_KEY=\"{}\"\n",
                pem_body.replace('\n', "\\n")
            ),
        )
        .expect("write phase_b.env");

        let inline_spec = r#"{
            "project": { "name": "parru-pyo3-phase-b", "revision": "1.0" },
            "profiles": {
                "default": {
                    "secrets": {
                        "API_TOKEN": { "description": "API token", "required": true },
                        "TLS_KEY": { "description": "TLS key", "as_path": true, "required": true },
                        "GEN_NONCE": {
                            "description": "Generated nonce",
                            "required": false,
                            "type": "password",
                            "generate": { "length": 24 }
                        }
                    }
                }
            }
        }"#;

        Python::attach(|py| {
            // 1. IPC capabilities and value-free schema/report.
            let ipc = PySecretVault::ipc_capabilities();
            assert_eq!(ipc.wire_version, 1);
            assert_eq!(ipc.max_frame_bytes, 1_048_576);
            assert_eq!(ipc.min_frame_bytes, 4_096);
            assert_eq!(ipc.max_in_flight, 32);

            let schema = PySecretVault::schema_json_from_secretspec(
                py,
                None,
                None,
                Some(inline_spec.to_owned()),
                Some(temp_dir.path().to_path_buf()),
                None,
            )
            .expect("schema_json");
            assert!(schema.contains("TLS_KEY"));
            assert!(!schema.contains(api_tok));
            assert!(!schema.contains("PYO3_PEM_BODY_4411"));

            // Duck-typed caller object mimicking PyPI secretspec.CallerContext.
            let ns = PyDict::new(py);
            let types_mod = py.import("types").expect("import types");
            let simple_ns = types_mod
                .getattr("SimpleNamespace")
                .expect("SimpleNamespace");
            let kwargs = PyDict::new(py);
            kwargs.set_item("name", "parru-pypi-test").expect("name");
            kwargs.set_item("version", "0.22.0").expect("version");
            kwargs.set_item("operation", "report").expect("operation");
            kwargs.set_item("resource", "local").expect("resource");
            let duck_caller = simple_ns.call((), Some(&kwargs)).expect("duck caller");
            let _ = ns;

            let pre_report = PySecretVault::report_secretspec(
                py,
                None,
                None,
                Some(inline_spec.to_owned()),
                Some(temp_dir.path().to_path_buf()),
                "default".to_owned(),
                Some("dotenv:phase_b.env".to_owned()),
                None,
                Some("pyo3 preflight".to_owned()),
                Some(&duck_caller),
                Some(2),
            )
            .expect("report_secretspec");
            assert_eq!(pre_report.provider_scheme, "dotenv");
            assert!(!pre_report.__repr__().contains("phase_b.env"));
            assert_eq!(pre_report.secrets.len(), 3);

            // Invalid retry_max_attempts fails closed.
            assert!(
                PySecretVault::report_secretspec(
                    py,
                    None,
                    None,
                    Some(inline_spec.to_owned()),
                    Some(temp_dir.path().to_path_buf()),
                    "default".to_owned(),
                    Some("dotenv:phase_b.env".to_owned()),
                    None,
                    None,
                    None,
                    Some(0),
                )
                .is_err()
            );
            assert!(
                PySecretVault::report_secretspec(
                    py,
                    None,
                    None,
                    Some(inline_spec.to_owned()),
                    Some(temp_dir.path().to_path_buf()),
                    "default".to_owned(),
                    Some("dotenv:phase_b.env".to_owned()),
                    None,
                    None,
                    None,
                    Some(11),
                )
                .is_err()
            );

            let make_policies = |allow_as_path: bool, allow_generation: bool| -> Py<PyList> {
                let p_api = PySecretPolicyEntry::new(
                    "API_TOKEN".to_owned(),
                    true,
                    false,
                    vec!["Authorization".to_owned()],
                    true,
                    false,
                    false,
                )
                .expect("p_api");
                let p_tls = PySecretPolicyEntry::new(
                    "TLS_KEY".to_owned(),
                    true,
                    allow_as_path,
                    Vec::new(),
                    true,
                    allow_as_path,
                    false,
                )
                .expect("p_tls");
                let p_gen = PySecretPolicyEntry::new(
                    "GEN_NONCE".to_owned(),
                    false,
                    false,
                    Vec::new(),
                    true,
                    false,
                    allow_generation,
                )
                .expect("p_gen");
                PyList::new(
                    py,
                    [
                        Py::new(py, p_api).expect("w1"),
                        Py::new(py, p_tls).expect("w2"),
                        Py::new(py, p_gen).expect("w3"),
                    ],
                )
                .expect("plist")
                .unbind()
            };

            let py_caller = Py::new(
                py,
                PyCallerContext::new(
                    "parru-py".to_owned(),
                    Some(env!("CARGO_PKG_VERSION").to_owned()),
                    Some("load".to_owned()),
                    None,
                )
                .expect("caller"),
            )
            .expect("wrap caller");

            // 2. Default forbidden denies as_path.
            let deny_as_path_list = make_policies(false, true).into_bound(py);
            assert!(
                PySecretVault::from_secretspec_inline_spec(
                    py,
                    inline_spec.to_owned(),
                    temp_dir.path().to_path_buf(),
                    "default".to_owned(),
                    Some("dotenv:phase_b.env".to_owned()),
                    None,
                    Some("deny as_path".to_owned()),
                    Some(&deny_as_path_list),
                    Some(py_caller.bind(py).as_any()),
                    None,
                    "forbidden".to_owned(),
                )
                .is_err()
            );

            // 3. allow_generation=false denies generated secret even under memory_vault.
            let deny_gen_list = make_policies(true, false).into_bound(py);
            assert!(
                PySecretVault::from_secretspec_inline_spec(
                    py,
                    inline_spec.to_owned(),
                    temp_dir.path().to_path_buf(),
                    "default".to_owned(),
                    Some("dotenv:phase_b.env".to_owned()),
                    None,
                    Some("deny gen".to_owned()),
                    Some(&deny_gen_list),
                    Some(&duck_caller),
                    None,
                    "memory_vault".to_owned(),
                )
                .is_err()
            );

            // 4. MemoryVault: zero disk files, accurate slot length, redaction works.
            let allow_all_list = make_policies(true, true).into_bound(py);
            let mv_vault = PySecretVault::from_secretspec_inline_spec(
                py,
                inline_spec.to_owned(),
                temp_dir.path().to_path_buf(),
                "default".to_owned(),
                Some("dotenv:phase_b.env".to_owned()),
                None,
                Some("memvault test".to_owned()),
                Some(&allow_all_list),
                Some(&duck_caller),
                Some(2),
                "memory_vault".to_owned(),
            )
            .expect("memvault load");
            assert_eq!(mv_vault.as_path_delivery(), "memory_vault");
            assert_eq!(mv_vault.memvault_disk_files_created(), 0);
            assert_eq!(mv_vault.memvault_slot_count(), 1);
            assert_eq!(mv_vault.memvault_slot_len("TLS_KEY"), Some(pem_body.len()));
            assert!(mv_vault.redactor_pattern_count() >= 3);
            let tls_h = mv_vault.handle_for_name("TLS_KEY").expect("tls handle");
            let tls_desc = mv_vault
                .describe(py, secrets::HandleArg::Handle(tls_h))
                .expect("tls desc");
            assert!(tls_desc.allow_as_path);
            assert!(!tls_desc.allow_generation);
            let leak = PyString::new(py, &format!("k={pem_body} t={api_tok}"));
            let redacted = mv_vault.redact_str(py, &leak).expect("redact");
            assert!(!redacted.contains("PYO3_PEM_BODY_4411"));
            assert!(!redacted.contains(api_tok));
            assert_eq!(redacted, "k=[REDACTED] t=[REDACTED]");
            assert!(!mv_vault.__repr__().contains("phase_b.env"));
            assert!(!mv_vault.__repr__().contains(api_tok));
            assert!(mv_vault.close(py));
            assert!(!mv_vault.close(py));

            // 5. EphemeralFileLease: file exists while open and is deleted immediately on close().
            let lease_vault = PySecretVault::from_secretspec_inline_spec(
                py,
                inline_spec.to_owned(),
                temp_dir.path().to_path_buf(),
                "default".to_owned(),
                Some("dotenv:phase_b.env".to_owned()),
                None,
                Some("lease test".to_owned()),
                Some(&allow_all_list),
                Some(py_caller.bind(py).as_any()),
                None,
                "ephemeral_file_lease".to_owned(),
            )
            .expect("lease load");
            let leased_path = std::path::PathBuf::from(
                std::str::from_utf8(
                    lease_vault
                        .resolve_named_bytes_read_only(py, "TLS_KEY".to_owned())
                        .expect("read path")
                        .as_bytes(),
                )
                .expect("utf8 path"),
            );
            assert!(
                leased_path.is_file(),
                "leased file must exist before close()"
            );
            assert_eq!(
                std::fs::read(&leased_path).expect("read leased secret bytes"),
                pem_body.as_bytes(),
                "leased file must contain exact secret payload"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&leased_path)
                    .expect("stat leased file")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    mode & 0o077,
                    0,
                    "leased file must have zero group/other permissions, got {mode:#o}"
                );
                assert!(
                    mode == 0o600 || mode == 0o400,
                    "leased file mode must be 0o600 or 0o400, got {mode:#o}"
                );
            }
            assert!(lease_vault.close(py));
            assert!(
                !leased_path.exists(),
                "leased file must be removed on close()"
            );

            // 6. from_resolved_entries bridges pre-resolved PyPI secrets + extra_redaction_patterns.
            let resolved_dict = PyDict::new(py);
            resolved_dict
                .set_item("API_TOKEN", api_tok)
                .expect("set API_TOKEN");
            resolved_dict
                .set_item("TLS_KEY", "/tmp/synthetic-lease/key.pem")
                .expect("set TLS_KEY");
            let p_api2 = PySecretPolicyEntry::new(
                "API_TOKEN".to_owned(),
                true,
                false,
                vec!["Authorization".to_owned()],
                true,
                false,
                false,
            )
            .expect("p_api2");
            let p_tls2 = PySecretPolicyEntry::new(
                "TLS_KEY".to_owned(),
                true,
                false,
                Vec::new(),
                true,
                true,
                false,
            )
            .expect("p_tls2");
            let plist2 = PyList::new(
                py,
                [
                    Py::new(py, p_api2).expect("w1"),
                    Py::new(py, p_tls2).expect("w2"),
                ],
            )
            .expect("plist2");
            let extra = PyList::new(py, [PyBytes::new(py, pem_body.as_bytes())]).expect("extra");
            let bridged = PySecretVault::from_resolved_entries(
                py,
                "default".to_owned(),
                &resolved_dict,
                Some(&plist2),
                Some("pypi-proj".to_owned()),
                None,
                Some("dotenv:should_strip.env".to_owned()),
                "ephemeral_file_lease".to_owned(),
                Some(extra.as_any()),
            )
            .expect("from_resolved_entries");
            assert_eq!(bridged.provider_scheme(), Some("dotenv"));
            assert!(!bridged.__repr__().contains("should_strip.env"));
            let red2 = bridged.redact_str(py, &leak).expect("redact2");
            assert!(!red2.contains("PYO3_PEM_BODY_4411"));
            assert!(!red2.contains(api_tok));
        });
    }

    #[test]
    fn min_python_version_guard_enforces_3_15_3() {
        assert!(check_min_python_version(3, 15, 2, None).is_err());
        assert!(check_min_python_version(3, 15, 3, Some("rc1")).is_err());
        assert!(check_min_python_version(3, 14, 11, None).is_err());
        assert!(check_min_python_version(3, 15, 3, None).is_ok());
        assert!(check_min_python_version(3, 15, 4, None).is_ok());
        assert!(check_min_python_version(3, 16, 0, Some("a3")).is_ok());

        Python::attach(|py| {
            let module = pyo3::wrap_pymodule!(native)(py);
            let min_ver: (u8, u8, u8) = module
                .bind(py)
                .getattr("MIN_PYTHON_VERSION")
                .expect("MIN_PYTHON_VERSION attr")
                .extract()
                .expect("tuple");
            assert_eq!(min_ver, (3, 15, 3));
        });
    }

    #[test]
    fn py_host_kernel_tls_policy_and_live_l4os_probe() {
        Python::initialize();
        let temp_dir = TempDir::new().expect("temp patchfs dir");
        let comp_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/wasm64-l4os/l4-os-component.wasm");
        assert!(comp_path.is_file(), "missing {}", comp_path.display());

        Python::attach(|py| {
            let tls_disabled = PyTlsPolicy::disabled();
            assert_eq!(tls_disabled.mode(), "disabled");
            assert!(!tls_disabled.allows_host_rustls());
            assert!(!tls_disabled.allows_guest_openssl());

            let tls_host = PyTlsPolicy::host_rustls(
                Some(vec!["api.example.test:443".to_owned()]),
                false,
                5_000,
                30_000,
                0,
                false,
            )
            .expect("host_rustls policy");
            assert!(tls_host.allows_host_rustls());
            assert!(!tls_host.allows_guest_openssl());

            let kernel = PyHostKernel::boot(
                py,
                Some(temp_dir.path().join("pfs")),
                "main",
                Some("pyo3-session-1".to_owned()),
                None,
                Some(vec!["sqlite".to_owned()]),
                Some(tls_host),
                Some(comp_path),
                4,
                64 * 1024,
                None,
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .expect("boot PyHostKernel");
            assert_eq!(kernel.session_id(), "pyo3-session-1");
            assert!(kernel.l4os_component_attached(py));

            let probe = kernel.l4os_probe(py, 64).expect("l4os_probe");
            // A probe observes the idle diagnostic kernel between commands.
            assert_eq!(probe.current_task, 0);
            assert_eq!(probe.active_task_count, 0);
            assert!(probe.interrupt_toggled_ok);
            assert_ne!(probe.self_test_checksum, 0);

            // Empty/comment cell succeeds cleanly inside HostKernel.
            let noop = kernel
                .eval_cell(py, "# comment only\n".to_owned(), true, false, None)
                .expect("noop eval_cell");
            assert!(
                noop.bind(py)
                    .get_item("succeeded")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );

            // Live probe sentinel executes inside the wasm64 guest.
            let probe_cell = kernel
                .eval_cell(py, "__parru_l4os_probe__".to_owned(), true, false, None)
                .expect("probe eval_cell");
            assert!(
                probe_cell
                    .bind(py)
                    .get_item("succeeded")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );

            // Arbitrary Python fails closed (zero host exec()/eval()!).
            let blocked = kernel
                .eval_cell(py, "1 + 1".to_owned(), true, false, None)
                .expect("blocked eval_cell");
            assert!(
                !blocked
                    .bind(py)
                    .get_item("succeeded")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );
            let exc_type: String = blocked
                .bind(py)
                .get_item("exception_type")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(exc_type, "NotImplementedError");

            // Fork and rebind PatchFS channel through HostKernel.
            let forked = kernel
                .fork_channel(py, "main", "exp-c", false)
                .expect("fork_channel");
            let forked_name: String = forked
                .bind(py)
                .get_item("name")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(forked_name, "exp-c");
            let rebound = kernel.rebind_channel(py, "exp-c").expect("rebind_channel");
            let rebound_name: String = rebound
                .bind(py)
                .get_item("name")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(rebound_name, "exp-c");

            kernel
                .reset_state(true, false, true, false)
                .expect("reset_state");
            kernel.close(py);
            assert!(kernel.is_closed());
        });
    }

    #[test]
    fn bytes_input_and_strict_vs_or_str_extractors() {
        Python::initialize();
        Python::attach(|py| {
            let py_bytes = PyBytes::new(py, b"raw-bytes");
            let py_ba = PyByteArray::new(py, b"mut-bytes");
            let py_str = PyString::new(py, "utf8-text");
            let py_int = 42i64.into_pyobject(py).unwrap().into_any();
            let py_list = PyList::new(py, [1u8, 2, 3]).unwrap();

            // Strict bytes accepts bytes (Borrowed) and bytearray (Owned), rejects str/int/list[int].
            let b_strict = extract_bytes_strict(py_bytes.as_any(), "f").unwrap();
            assert!(matches!(b_strict, BytesInput::Borrowed(_)));
            assert_eq!(b_strict.as_bytes(), b"raw-bytes");
            assert_eq!(b_strict.into_vec(), b"raw-bytes");

            let ba_strict = extract_bytes_strict(py_ba.as_any(), "f").unwrap();
            assert!(matches!(ba_strict, BytesInput::Owned(_)));
            assert_eq!(ba_strict.as_bytes(), b"mut-bytes");
            assert_eq!(ba_strict.into_vec(), b"mut-bytes");

            assert!(extract_bytes_strict(py_str.as_any(), "f").is_err());
            assert!(extract_bytes_strict(&py_int, "f").is_err());
            assert!(extract_bytes_strict(py_list.as_any(), "f").is_err());

            // Bytes-or-str accepts bytes, bytearray, str; rejects int/list/None.
            assert_eq!(
                extract_bytes_or_str(py_bytes.as_any(), "f")
                    .unwrap()
                    .as_bytes(),
                b"raw-bytes"
            );
            assert_eq!(
                extract_bytes_or_str(py_ba.as_any(), "f")
                    .unwrap()
                    .as_bytes(),
                b"mut-bytes"
            );
            assert_eq!(
                extract_bytes_or_str(py_str.as_any(), "f")
                    .unwrap()
                    .as_bytes(),
                b"utf8-text"
            );
            assert!(extract_bytes_or_str(&py_int, "f").is_err());
            assert!(extract_bytes_or_str(py.None().bind(py), "f").is_err());
        });
    }

    #[test]
    fn pymodule_init_exports_exception_hierarchy_and_aliases() {
        Python::initialize();
        Python::attach(|py| {
            let module = pyo3::wrap_pymodule!(native)(py);
            let m = module.bind(py);

            let abi: String = m.getattr("ABI_TARGET").unwrap().extract().unwrap();
            assert_eq!(abi, "abi3-py315");
            let gil_used: bool = m.getattr("GIL_USED").unwrap().extract().unwrap();
            assert!(!gil_used);
            let placeholder: String = m
                .getattr("REDACTED_PLACEHOLDER")
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(placeholder, parru_runtime::secrets::REDACTED_PLACEHOLDER);

            // Every native subsystem exception inherits ParruNativeError.
            let base_exc = m.getattr("ParruNativeError").unwrap();
            let builtins = py.import("builtins").unwrap();
            let issubclass = builtins.getattr("issubclass").unwrap();
            for sub_name in [
                "ComponentError",
                "PatchFsError",
                "SecretVaultError",
                "WarmSessionError",
            ] {
                let sub = m.getattr(sub_name).unwrap();
                let ok: bool = issubclass
                    .call1((&sub, &base_exc))
                    .unwrap()
                    .extract()
                    .unwrap();
                assert!(ok, "{sub_name} must subclass ParruNativeError");
            }

            // Short-name aliases point to identical class objects.
            for (short, full) in [
                ("ValType", "PyValType"),
                ("Component", "PyComponent"),
                ("ComponentLinker", "PyComponentLinker"),
                ("ComponentInstance", "PyComponentInstance"),
                ("ComponentFunc", "PyComponentFunc"),
                ("ResourceType", "PyResourceType"),
                ("ResourceHandle", "PyResourceHandle"),
                ("StreamReader", "PyStreamReader"),
                ("StreamProducer", "PyStreamProducer"),
                ("FutureReader", "PyFutureReader"),
                ("FutureProducer", "PyFutureProducer"),
                ("PatchFs", "PyPatchFs"),
                ("Channel", "PyChannel"),
                ("SecretVault", "PySecretVault"),
                ("RedactionStream", "PyRedactionStream"),
                ("WarmSessionRegistry", "PyWarmSessionRegistry"),
                ("TlsPolicy", "PyTlsPolicy"),
                ("GrpcPolicy", "PyGrpcPolicy"),
                ("HostKernel", "PyHostKernel"),
                ("ArtifactRegistry", "PyArtifactRegistry"),
            ] {
                assert!(
                    m.getattr(short).unwrap().is(m.getattr(full).unwrap()),
                    "alias {short} must match {full}"
                );
            }
        });
    }
}
