//! GIL-released PyO3 bindings over `parru_os::patchfs::PatchFsEngine`
//! supporting both audited in-memory (`InMemoryPatchGraph`) and persistent
//! DuckDB `2.0.1+` (`DuckDbPatchGraph`) patch graphs paired with `fjall`.

use std::{
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex, RwLock},
};

use parru_os::{
    AccessMode, BytePath, CancellationToken,
    patchfs::{
        ApplyOutcome, ByteSplice, ChangeId, ChangeMetadata, ChannelDiffEntry, ChannelDiffKind,
        ChannelId, ChannelInfo, ConflictKind, ConflictRecord, ConflictResolution, ConflictSide,
        DEFAULT_MAX_WORKSPACE_BYTES, DuckDbPatchGraph, InMemoryPatchGraph, ListDirPage, NodeKind,
        NodeStat, PATCHFS_SCHEMA_SQL, PatchError, PatchErrorCode, PatchFsConfig, PatchFsDurability,
        PatchFsEngine, PatchGraphStore, SnapshotInfo, TreeEntry, encode_byte_path,
    },
};
use parru_runtime::warm_pool::StandbyDirGuard;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict},
};

use crate::{
    PatchFsError, extract_bytes_or_str, extract_bytes_strict, lock_unpoisoned, read_unpoisoned,
    write_unpoisoned,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BackendKind {
    InMemory,
    DuckDb,
    DuckDbInMemory,
}

impl BackendKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InMemory => "in_memory",
            Self::DuckDb => "duckdb",
            Self::DuckDbInMemory => "duckdb_in_memory",
        }
    }

    const fn repr_label(self) -> &'static str {
        match self {
            Self::InMemory => "in_memory_graph+fjall",
            Self::DuckDb => "duckdb+fjall",
            Self::DuckDbInMemory => "duckdb_in_memory+fjall",
        }
    }
}

pub(crate) fn parse_durability(raw: &str) -> PyResult<PatchFsDurability> {
    let normalized = raw.trim().to_ascii_lowercase();
    PatchFsDurability::from_str(&normalized).map_err(|err| PyValueError::new_err(err.to_string()))
}

enum PatchFsBackend {
    InMemory(RwLock<Box<PatchFsEngine<InMemoryPatchGraph>>>),
    DuckDb(Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>),
}

macro_rules! with_engine_ref {
    ($backend:expr, $engine:ident => $body:expr) => {
        match $backend {
            PatchFsBackend::InMemory(lock) => {
                let guard = read_unpoisoned(lock);
                let $engine = guard.as_ref();
                $body
            }
            PatchFsBackend::DuckDb(mutex) => {
                let guard = lock_unpoisoned(mutex);
                let $engine = &*guard;
                $body
            }
        }
    };
}

macro_rules! with_engine_mut {
    ($backend:expr, $engine:ident => $body:expr) => {
        match $backend {
            PatchFsBackend::InMemory(lock) => {
                let mut guard = write_unpoisoned(lock);
                let $engine = guard.as_mut();
                $body
            }
            PatchFsBackend::DuckDb(mutex) => {
                let mut guard = lock_unpoisoned(mutex);
                let $engine = &mut *guard;
                $body
            }
        }
    };
}

struct EngineInner {
    backend: PatchFsBackend,
    kind: BackendKind,
    duckdb_version: Option<String>,
    max_path_bytes: usize,
    max_path_depth: usize,
    /// Declared last so `backend` closes DuckDB/`fjall` handles before temp dir cleanup.
    _ephemeral_guard: Option<Arc<StandbyDirGuard>>,
}

impl EngineInner {
    fn from_in_memory(engine: PatchFsEngine<InMemoryPatchGraph>) -> Self {
        let quota = &engine.chunk_store().config().quota;
        let max_path_bytes = quota.max_path_bytes;
        let max_path_depth = quota.max_path_depth;
        Self {
            backend: PatchFsBackend::InMemory(RwLock::new(Box::new(engine))),
            kind: BackendKind::InMemory,
            duckdb_version: None,
            max_path_bytes,
            max_path_depth,
            _ephemeral_guard: None,
        }
    }

    fn from_duckdb(engine: PatchFsEngine<DuckDbPatchGraph>, kind: BackendKind) -> Self {
        Self::from_shared_duckdb(Arc::new(Mutex::new(engine)), kind, None)
    }

    fn from_shared_duckdb(
        engine: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        kind: BackendKind,
        ephemeral_guard: Option<Arc<StandbyDirGuard>>,
    ) -> Self {
        let (max_path_bytes, max_path_depth, duckdb_version) = {
            let guard = lock_unpoisoned(&engine);
            let quota = &guard.chunk_store().config().quota;
            (
                quota.max_path_bytes,
                quota.max_path_depth,
                Some(guard.graph().duckdb_version().to_owned()),
            )
        };
        Self {
            backend: PatchFsBackend::DuckDb(engine),
            kind,
            duckdb_version,
            max_path_bytes,
            max_path_depth,
            _ephemeral_guard: ephemeral_guard,
        }
    }

    /// Lock-free path parsing against immutable engine quotas before lock acquisition.
    fn parse_byte_path(&self, raw: &[u8]) -> Result<BytePath, PatchError> {
        BytePath::parse(raw, self.max_path_bytes, self.max_path_depth).map_err(PatchError::from)
    }
}

type EngineHandle = Arc<EngineInner>;

fn map_patch_err(err: PatchError) -> PyErr {
    PatchFsError::new_err(err.to_string())
}

fn parse_change_id_hex(raw: &str) -> PyResult<ChangeId> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(PyValueError::new_err(format!(
            "change_id must be a 64-character hex digest, got length {}",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(ChangeId::from_bytes(out))
}

fn decode_hex_nibble(byte: u8) -> PyResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(PyValueError::new_err(
            "change_id contains non-hexadecimal characters",
        )),
    }
}

fn access_mode_from_read_only(read_only: bool) -> AccessMode {
    if read_only {
        AccessMode::ReadOnly
    } else {
        AccessMode::ReadWrite
    }
}

fn conflict_kind_str(kind: ConflictKind) -> &'static str {
    match kind {
        ConflictKind::ConcurrentEdit => "concurrent_edit",
        ConflictKind::OrderCycle => "order_cycle",
        ConflictKind::ZombieResurrection => "zombie_resurrection",
        ConflictKind::TreeDivergence => "tree_divergence",
    }
}

fn diff_kind_str(kind: ChannelDiffKind) -> &'static str {
    match kind {
        ChannelDiffKind::Added => "added",
        ChannelDiffKind::Deleted => "deleted",
        ChannelDiffKind::Modified => "modified",
    }
}

fn node_kind_str(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::ByteStream => "byte_stream",
        NodeKind::Directory => "directory",
    }
}

fn build_metadata(
    author: String,
    run_id: String,
    commit_message: Option<String>,
    metadata_json: Option<String>,
) -> ChangeMetadata {
    ChangeMetadata {
        author,
        run_id,
        commit_message,
        metadata_json,
        timestamp_unix_ns: 0,
    }
}

/// Immutable metadata describing a branchable PatchFS channel.
#[pyclass(name = "PyChannelInfo", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyChannelInfo {
    #[pyo3(get)]
    pub channel_id: u64,
    #[pyo3(get)]
    pub token: String,
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub read_only: bool,
    #[pyo3(get)]
    pub head_state: String,
    #[pyo3(get)]
    pub parent_channel_id: Option<u64>,
    #[pyo3(get)]
    pub created_unix_ns: i64,
}

impl From<ChannelInfo> for PyChannelInfo {
    fn from(info: ChannelInfo) -> Self {
        Self {
            channel_id: info.id.get(),
            token: info.token,
            name: info.name,
            read_only: info.access == AccessMode::ReadOnly,
            head_state: info.head_state.to_hex(),
            parent_channel_id: info.parent_channel.map(ChannelId::get),
            created_unix_ns: info.created_unix_ns,
        }
    }
}

#[pymethods]
impl PyChannelInfo {
    fn __repr__(&self) -> String {
        format!(
            "ChannelInfo(channel_id={}, name={:?}, token={:?}, read_only={}, head_state={:?})",
            self.channel_id,
            self.name,
            self.token,
            self.read_only,
            &self.head_state[..16.min(self.head_state.len())],
        )
    }
}

/// Point-in-time channel snapshot receipt.
#[pyclass(name = "PySnapshotInfo", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PySnapshotInfo {
    #[pyo3(get)]
    pub snapshot_id: u64,
    #[pyo3(get)]
    pub channel_id: u64,
    #[pyo3(get)]
    pub state_hash: String,
    #[pyo3(get)]
    pub label: Option<String>,
    #[pyo3(get)]
    pub created_unix_ns: i64,
}

impl From<SnapshotInfo> for PySnapshotInfo {
    fn from(info: SnapshotInfo) -> Self {
        Self {
            snapshot_id: info.snapshot_id,
            channel_id: info.channel_id.get(),
            state_hash: info.state_hash.to_hex(),
            label: info.label,
            created_unix_ns: info.created_unix_ns,
        }
    }
}

#[pymethods]
impl PySnapshotInfo {
    fn __repr__(&self) -> String {
        format!(
            "SnapshotInfo(snapshot_id={}, channel_id={}, label={:?})",
            self.snapshot_id, self.channel_id, self.label
        )
    }
}

/// Non-POSIX node metadata in a PatchFS channel tree.
#[pyclass(name = "PyNodeStat", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyNodeStat {
    path_bytes_raw: Vec<u8>,
    #[pyo3(get)]
    pub path: String,
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub byte_length: u64,
    #[pyo3(get)]
    pub latest_change: String,
    #[pyo3(get)]
    pub modified_unix_ns: i64,
    #[pyo3(get)]
    pub has_conflicts: bool,
}

impl From<NodeStat> for PyNodeStat {
    fn from(stat: NodeStat) -> Self {
        let path_bytes_raw = encode_byte_path(&stat.path);
        let path = String::from_utf8_lossy(&path_bytes_raw).into_owned();
        Self {
            path_bytes_raw,
            path,
            kind: node_kind_str(stat.kind).to_owned(),
            byte_length: stat.byte_length,
            latest_change: stat.latest_change.to_hex(),
            modified_unix_ns: stat.modified_unix_ns,
            has_conflicts: stat.has_conflicts,
        }
    }
}

#[pymethods]
impl PyNodeStat {
    #[getter]
    fn path_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.path_bytes_raw)
    }

    fn __repr__(&self) -> String {
        format!(
            "NodeStat(path={:?}, kind={:?}, byte_length={}, has_conflicts={})",
            self.path, self.kind, self.byte_length, self.has_conflicts
        )
    }
}

/// Immediate directory entry returned by cursor-paginated `PyChannel.list_dir(...)`.
#[pyclass(name = "PyTreeEntry", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyTreeEntry {
    name_bytes_raw: Vec<u8>,
    #[pyo3(get)]
    pub name: String,
    path_bytes_raw: Vec<u8>,
    #[pyo3(get)]
    pub path: String,
    #[pyo3(get)]
    pub stat: PyNodeStat,
}

impl From<TreeEntry> for PyTreeEntry {
    fn from(entry: TreeEntry) -> Self {
        let name = String::from_utf8_lossy(&entry.name).into_owned();
        let path_bytes_raw = encode_byte_path(&entry.path);
        let path = String::from_utf8_lossy(&path_bytes_raw).into_owned();
        Self {
            name_bytes_raw: entry.name,
            name,
            path_bytes_raw,
            path,
            stat: PyNodeStat::from(entry.stat),
        }
    }
}

#[pymethods]
impl PyTreeEntry {
    #[getter]
    pub fn name_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.name_bytes_raw)
    }

    #[getter]
    pub fn path_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.path_bytes_raw)
    }

    fn __repr__(&self) -> String {
        format!(
            "TreeEntry(name={:?}, path={:?}, kind={:?}, byte_length={})",
            self.name, self.path, self.stat.kind, self.stat.byte_length
        )
    }
}

/// Cursor-paginated directory listing page returned by `PyChannel.list_dir(...)`.
#[pyclass(name = "PyListDirPage", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyListDirPage {
    #[pyo3(get)]
    pub entries: Vec<PyTreeEntry>,
    next_cursor_raw: Option<Vec<u8>>,
    #[pyo3(get)]
    pub next_cursor: Option<String>,
}

impl From<ListDirPage> for PyListDirPage {
    fn from(page: ListDirPage) -> Self {
        let next_cursor = page
            .next_cursor
            .as_deref()
            .map(|raw| String::from_utf8_lossy(raw).into_owned());
        Self {
            entries: page.entries.into_iter().map(PyTreeEntry::from).collect(),
            next_cursor_raw: page.next_cursor,
            next_cursor,
        }
    }
}

#[pymethods]
impl PyListDirPage {
    #[getter]
    pub fn next_cursor_bytes<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.next_cursor_raw
            .as_deref()
            .map(|raw| PyBytes::new(py, raw))
    }

    fn __len__(&self) -> usize {
        self.entries.len()
    }

    fn __repr__(&self) -> String {
        format!(
            "ListDirPage(entries={}, has_more={})",
            self.entries.len(),
            self.next_cursor_raw.is_some()
        )
    }
}

/// One competing side of a structured PatchFS conflict.
#[pyclass(name = "PyConflictSide", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyConflictSide {
    #[pyo3(get)]
    pub change_id: String,
    preview_raw: Vec<u8>,
    #[pyo3(get)]
    pub total_bytes: u64,
}

impl From<ConflictSide> for PyConflictSide {
    fn from(side: ConflictSide) -> Self {
        Self {
            change_id: side.change_id.to_hex(),
            preview_raw: side.preview_bytes,
            total_bytes: side.total_bytes,
        }
    }
}

#[pymethods]
impl PyConflictSide {
    #[getter]
    fn preview_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.preview_raw)
    }

    fn __repr__(&self) -> String {
        format!(
            "ConflictSide(change_id={:?}, total_bytes={})",
            &self.change_id[..16.min(self.change_id.len())],
            self.total_bytes
        )
    }
}

/// Structured graph conflict record (zero inline conflict markers).
#[pyclass(name = "PyConflictRecord", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyConflictRecord {
    #[pyo3(get)]
    pub conflict_id: u64,
    path_bytes_raw: Vec<u8>,
    #[pyo3(get)]
    pub path: String,
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub byte_offset: u64,
    #[pyo3(get)]
    pub sides: Vec<PyConflictSide>,
}

impl From<ConflictRecord> for PyConflictRecord {
    fn from(record: ConflictRecord) -> Self {
        let path_bytes_raw = encode_byte_path(&record.path);
        let path = String::from_utf8_lossy(&path_bytes_raw).into_owned();
        Self {
            conflict_id: record.conflict_id,
            path_bytes_raw,
            path,
            kind: conflict_kind_str(record.kind).to_owned(),
            byte_offset: record.byte_offset,
            sides: record.sides.into_iter().map(PyConflictSide::from).collect(),
        }
    }
}

#[pymethods]
impl PyConflictRecord {
    #[getter]
    fn path_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.path_bytes_raw)
    }

    fn __repr__(&self) -> String {
        format!(
            "ConflictRecord(conflict_id={}, path={:?}, kind={:?}, byte_offset={}, sides={})",
            self.conflict_id,
            self.path,
            self.kind,
            self.byte_offset,
            self.sides.len()
        )
    }
}

/// Cross-channel diff entry.
#[pyclass(name = "PyChannelDiffEntry", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyChannelDiffEntry {
    path_bytes_raw: Vec<u8>,
    #[pyo3(get)]
    pub path: String,
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub base_change: Option<String>,
    #[pyo3(get)]
    pub branch_change: Option<String>,
    #[pyo3(get)]
    pub base_bytes: Option<u64>,
    #[pyo3(get)]
    pub branch_bytes: Option<u64>,
}

impl From<ChannelDiffEntry> for PyChannelDiffEntry {
    fn from(entry: ChannelDiffEntry) -> Self {
        let path_bytes_raw = encode_byte_path(&entry.path);
        let path = String::from_utf8_lossy(&path_bytes_raw).into_owned();
        Self {
            path_bytes_raw,
            path,
            kind: diff_kind_str(entry.kind).to_owned(),
            base_change: entry.base_change.map(|id| id.to_hex()),
            branch_change: entry.branch_change.map(|id| id.to_hex()),
            base_bytes: entry.base_bytes,
            branch_bytes: entry.branch_bytes,
        }
    }
}

#[pymethods]
impl PyChannelDiffEntry {
    #[getter]
    fn path_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.path_bytes_raw)
    }

    fn __repr__(&self) -> String {
        format!(
            "ChannelDiffEntry(path={:?}, kind={:?}, base_bytes={:?}, branch_bytes={:?})",
            self.path, self.kind, self.base_bytes, self.branch_bytes
        )
    }
}

/// Outcome returned when commutatively applying a change onto a channel.
#[pyclass(name = "PyApplyOutcome", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyApplyOutcome {
    #[pyo3(get)]
    pub change_id: String,
    #[pyo3(get)]
    pub already_applied: bool,
    #[pyo3(get)]
    pub new_conflicts: Vec<PyConflictRecord>,
    #[pyo3(get)]
    pub head_state: String,
}

impl From<ApplyOutcome> for PyApplyOutcome {
    fn from(outcome: ApplyOutcome) -> Self {
        Self {
            change_id: outcome.change_id.to_hex(),
            already_applied: outcome.already_applied,
            new_conflicts: outcome
                .new_conflicts
                .into_iter()
                .map(PyConflictRecord::from)
                .collect(),
            head_state: outcome.head_state.to_hex(),
        }
    }
}

#[pymethods]
impl PyApplyOutcome {
    fn __repr__(&self) -> String {
        format!(
            "ApplyOutcome(change_id={:?}, already_applied={}, new_conflicts={})",
            &self.change_id[..16.min(self.change_id.len())],
            self.already_applied,
            self.new_conflicts.len()
        )
    }
}

/// Thread-safe, GIL-released host facade over `PatchFsEngine`
/// supporting both in-memory and persistent DuckDB `2.0.1+` patch graphs.
#[pyclass(name = "PyPatchFs", frozen)]
pub struct PyPatchFs {
    engine: EngineHandle,
}

pub(crate) type SharedDuckDbEngine = Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>;
pub(crate) type SharedDuckDbWorkspace = (SharedDuckDbEngine, Option<Arc<StandbyDirGuard>>);
pub(crate) type OpenedDuckDbWorkspace = (
    SharedDuckDbEngine,
    parru_os::patchfs::ChannelInfo,
    Option<Arc<StandbyDirGuard>>,
);

impl PyPatchFs {
    pub(crate) fn from_shared_duckdb(
        engine: SharedDuckDbEngine,
        kind: BackendKind,
        ephemeral_guard: Option<Arc<StandbyDirGuard>>,
    ) -> Self {
        Self {
            engine: Arc::new(EngineInner::from_shared_duckdb(
                engine,
                kind,
                ephemeral_guard,
            )),
        }
    }

    pub(crate) fn shared_duckdb(&self) -> Option<SharedDuckDbWorkspace> {
        match &self.engine.backend {
            PatchFsBackend::DuckDb(mutex) => {
                Some((Arc::clone(mutex), self.engine._ephemeral_guard.clone()))
            }
            PatchFsBackend::InMemory(_) => None,
        }
    }
}

#[pymethods]
impl PyPatchFs {
    /// Open a persistent `fjall` chunk store paired with an in-memory PatchFS graph.
    #[new]
    #[pyo3(signature = (root, durability="strict", max_workspace_bytes=Some(DEFAULT_MAX_WORKSPACE_BYTES)))]
    pub fn open(
        py: Python<'_>,
        root: PathBuf,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        Self::open_in_memory(py, root, durability, max_workspace_bytes)
    }

    /// Open a persistent `fjall` chunk store paired with an audited in-memory PatchFS graph.
    #[staticmethod]
    #[pyo3(signature = (root, durability="strict", max_workspace_bytes=Some(DEFAULT_MAX_WORKSPACE_BYTES)))]
    pub fn open_in_memory(
        py: Python<'_>,
        root: PathBuf,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        let mode = parse_durability(durability)?;
        let cfg = PatchFsConfig::new(root)
            .with_durability_mode(mode)
            .with_max_workspace_bytes(max_workspace_bytes);
        let engine = py
            .detach(move || PatchFsEngine::open_in_memory(cfg))
            .map_err(map_patch_err)?;
        Ok(Self {
            engine: Arc::new(EngineInner::from_in_memory(engine)),
        })
    }

    /// Open a persistent `fjall` chunk store paired with a file-backed DuckDB `2.0.1+`
    /// patch graph at `<root>/patchfs_graph.duckdb`.
    #[staticmethod]
    #[pyo3(signature = (root, durability="strict", max_workspace_bytes=Some(DEFAULT_MAX_WORKSPACE_BYTES)))]
    pub fn open_duckdb(
        py: Python<'_>,
        root: PathBuf,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        let mode = parse_durability(durability)?;
        let cfg = PatchFsConfig::new(root)
            .with_durability_mode(mode)
            .with_max_workspace_bytes(max_workspace_bytes);
        let engine = py
            .detach(move || PatchFsEngine::open_duckdb(cfg))
            .map_err(map_patch_err)?;
        Ok(Self {
            engine: Arc::new(EngineInner::from_duckdb(engine, BackendKind::DuckDb)),
        })
    }

    /// Check out a shared, temporary workspace. Its directory lives as long as
    /// the last native handle to this workspace.
    #[staticmethod]
    #[pyo3(signature = (durability="strict", max_workspace_bytes=Some(DEFAULT_MAX_WORKSPACE_BYTES)))]
    pub fn open_ephemeral(
        py: Python<'_>,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        let mode = parse_durability(durability)?;
        let (engine, _, guard) = py
            .detach(move || {
                crate::kernel::open_or_checkout_shared_patchfs(
                    None,
                    "main",
                    mode,
                    max_workspace_bytes,
                    "parru-hub",
                )
            })
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
        Ok(Self::from_shared_duckdb(engine, BackendKind::DuckDb, guard))
    }

    /// Open a persistent `fjall` chunk store paired with an in-memory DuckDB `2.0.1+`
    /// patch graph.
    #[staticmethod]
    #[pyo3(signature = (root, durability="strict", max_workspace_bytes=Some(DEFAULT_MAX_WORKSPACE_BYTES)))]
    pub fn open_duckdb_in_memory(
        py: Python<'_>,
        root: PathBuf,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        let mode = parse_durability(durability)?;
        let cfg = PatchFsConfig::new(root)
            .with_durability_mode(mode)
            .with_max_workspace_bytes(max_workspace_bytes);
        let engine = py
            .detach(move || PatchFsEngine::open_duckdb_in_memory(cfg))
            .map_err(map_patch_err)?;
        Ok(Self {
            engine: Arc::new(EngineInner::from_duckdb(
                engine,
                BackendKind::DuckDbInMemory,
            )),
        })
    }

    /// Active patch-graph backend identifier (`'in_memory'`, `'duckdb'`, or `'duckdb_in_memory'`).
    #[getter]
    pub fn backend(&self) -> &'static str {
        self.engine.kind.as_str()
    }

    /// Verified embedded DuckDB engine version when DuckDB-backed, or `None` for in-memory graph.
    #[getter]
    pub fn duckdb_version(&self) -> Option<&str> {
        self.engine.duckdb_version.as_deref()
    }

    /// Active durability mode (`'strict'` or `'ephemeral'`).
    #[getter]
    pub fn durability(&self) -> &'static str {
        with_engine_ref!(&self.engine.backend, eng => eng.durability_mode().as_str())
    }

    /// Update durability mode (`'strict'` or `'ephemeral'`).
    pub fn set_durability(&self, durability: &str) -> PyResult<()> {
        let mode = parse_durability(durability)?;
        with_engine_mut!(&self.engine.backend, eng => eng.set_durability_mode(mode));
        Ok(())
    }

    /// Return durability counters (`mode`, `fjall_sync_all_commits`, `fjall_buffer_commits`, `duckdb_checkpoints`).
    pub fn durability_stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let stats = with_engine_ref!(&self.engine.backend, eng => eng.durability_stats());
        let d = PyDict::new(py);
        d.set_item("mode", stats.mode.as_str())?;
        d.set_item("fjall_sync_all_commits", stats.fjall_sync_all_commits)?;
        d.set_item("fjall_buffer_commits", stats.fjall_buffer_commits)?;
        d.set_item("duckdb_checkpoints", stats.duckdb_checkpoints)?;
        Ok(d.unbind())
    }

    /// Execute an explicit durable barrier (`DuckDB CHECKPOINT` + `fjall SyncAll`).
    pub fn sync_durable(&self, py: Python<'_>) -> PyResult<()> {
        let engine = &self.engine;
        py.detach(|| with_engine_mut!(&engine.backend, eng => eng.sync_durable()))
            .map_err(map_patch_err)
    }

    /// Active per-workspace byte quota cap (`None` = unlimited; default `1 GiB`).
    #[getter]
    pub fn max_workspace_bytes(&self) -> Option<u64> {
        with_engine_ref!(&self.engine.backend, eng => eng.max_workspace_bytes())
    }

    /// Override per-workspace byte quota cap (`None` disables enforcement).
    pub fn set_max_workspace_bytes(&self, max_bytes: Option<u64>) {
        with_engine_mut!(&self.engine.backend, eng => eng.set_max_workspace_bytes(max_bytes));
    }

    /// Current logical workspace bytes accounted against `max_workspace_bytes`.
    #[getter]
    pub fn workspace_used_bytes(&self) -> u64 {
        with_engine_ref!(&self.engine.backend, eng => eng.workspace_used_bytes())
    }

    /// Return the embedded DuckDB `2.0.1+` Sanakirja-role PatchFS schema SQL.
    #[staticmethod]
    pub fn schema_sql() -> &'static str {
        PATCHFS_SCHEMA_SQL
    }

    /// Create a new root channel.
    #[pyo3(signature = (name, read_only=false))]
    pub fn create_channel(
        &self,
        py: Python<'_>,
        name: String,
        read_only: bool,
    ) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let access = access_mode_from_read_only(read_only);
        let info = py
            .detach(|| with_engine_mut!(&engine.backend, eng => eng.create_channel(&name, access)))
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// Fork an existing channel by numeric `parent_channel_id` in O(1) logical time.
    #[pyo3(signature = (parent_channel_id, new_name, read_only=false))]
    pub fn fork_channel(
        &self,
        py: Python<'_>,
        parent_channel_id: u64,
        new_name: String,
        read_only: bool,
    ) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let access = access_mode_from_read_only(read_only);
        let info = py
            .detach(|| {
                with_engine_mut!(&engine.backend, eng => {
                    eng.fork_channel(ChannelId::new(parent_channel_id), &new_name, access)
                })
            })
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// Open an existing channel handle by numeric `channel_id`.
    pub fn open_channel(&self, py: Python<'_>, channel_id: u64) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let info = py
            .detach(|| {
                with_engine_ref!(&engine.backend, eng => eng.get_channel(ChannelId::new(channel_id)))
            })
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// Open an existing channel handle by its opaque channel token.
    pub fn open_channel_by_token(&self, py: Python<'_>, token: String) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let info = py
            .detach(|| with_engine_ref!(&engine.backend, eng => eng.get_channel_by_token(&token)))
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// Open an existing channel handle by human-readable channel name.
    pub fn open_channel_by_name(&self, py: Python<'_>, name: String) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let info = py
            .detach(|| {
                let channels = with_engine_ref!(&engine.backend, eng => eng.list_channels())?;
                channels
                    .into_iter()
                    .find(|ch| ch.name == name)
                    .ok_or_else(|| {
                        PatchError::new(
                            PatchErrorCode::NotFound,
                            format!("channel `{name}` not found"),
                        )
                    })
            })
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// List metadata for all channels in this PatchFS instance.
    pub fn list_channels(&self, py: Python<'_>) -> PyResult<Vec<PyChannelInfo>> {
        let engine = &self.engine;
        let channels = py
            .detach(|| with_engine_ref!(&engine.backend, eng => eng.list_channels()))
            .map_err(map_patch_err)?;
        Ok(channels.into_iter().map(PyChannelInfo::from).collect())
    }

    /// Diff two channels without reading immutable payload chunks.
    pub fn diff_channels(
        &self,
        py: Python<'_>,
        base_channel_id: u64,
        branch_channel_id: u64,
    ) -> PyResult<Vec<PyChannelDiffEntry>> {
        let engine = &self.engine;
        let entries = py
            .detach(|| {
                with_engine_ref!(&engine.backend, eng => {
                    eng.diff_channels(
                        ChannelId::new(base_channel_id),
                        ChannelId::new(branch_channel_id),
                    )
                })
            })
            .map_err(map_patch_err)?;
        Ok(entries.into_iter().map(PyChannelDiffEntry::from).collect())
    }

    /// Commutatively apply an existing change (identified by 64-char hex `change_id`) onto `target_channel_id`.
    pub fn apply_change(
        &self,
        py: Python<'_>,
        target_channel_id: u64,
        change_id: String,
    ) -> PyResult<PyApplyOutcome> {
        let cid = parse_change_id_hex(&change_id)?;
        let engine = &self.engine;
        let outcome = py
            .detach(|| {
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    let record = eng.graph().get_change(cid)?.ok_or_else(|| {
                        PatchError::new(
                            PatchErrorCode::NotFound,
                            format!("change {cid} not found"),
                        )
                    })?;
                    eng.apply_change(ChannelId::new(target_channel_id), &record, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(PyApplyOutcome::from(outcome))
    }

    /// Reclaim up to `max_chunks` unreferenced chunks from the `fjall` payload store.
    #[pyo3(signature = (max_chunks=1024))]
    pub fn collect_garbage(&self, py: Python<'_>, max_chunks: usize) -> PyResult<usize> {
        let engine = &self.engine;
        py.detach(|| {
            let cancel = CancellationToken::default();
            // Hold exclusive lock during GC so orphan discovery and chunk deletion
            // cannot race with concurrent staging or duplicate GC invocations.
            with_engine_mut!(&engine.backend, eng => eng.collect_garbage(max_chunks, &cancel))
        })
        .map_err(map_patch_err)
    }

    fn __repr__(&self) -> String {
        match &self.engine.duckdb_version {
            Some(ver) => format!(
                "PatchFs(backend={:?}, duckdb_version={:?})",
                self.engine.kind.repr_label(),
                ver
            ),
            None => format!("PatchFs(backend={:?})", self.engine.kind.repr_label()),
        }
    }
}

/// Capability-scoped handle bound to a single PatchFS channel.
#[pyclass(name = "PyChannel", frozen)]
pub struct PyChannel {
    engine: EngineHandle,
    channel_id: ChannelId,
}

#[pymethods]
impl PyChannel {
    #[getter]
    pub fn channel_id(&self) -> u64 {
        self.channel_id.get()
    }

    #[getter]
    pub fn backend(&self) -> &'static str {
        self.engine.kind.as_str()
    }

    /// Retrieve current metadata for this channel.
    pub fn info(&self, py: Python<'_>) -> PyResult<PyChannelInfo> {
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let info = py
            .detach(|| with_engine_ref!(&engine.backend, eng => eng.get_channel(channel_id)))
            .map_err(map_patch_err)?;
        Ok(PyChannelInfo::from(info))
    }

    /// Fork this channel into a sibling branch in O(1) logical time.
    #[pyo3(signature = (new_name, read_only=false))]
    pub fn fork(&self, py: Python<'_>, new_name: String, read_only: bool) -> PyResult<PyChannel> {
        let engine = &self.engine;
        let parent = self.channel_id;
        let access = access_mode_from_read_only(read_only);
        let info = py
            .detach(|| {
                with_engine_mut!(&engine.backend, eng => eng.fork_channel(parent, &new_name, access))
            })
            .map_err(map_patch_err)?;
        Ok(PyChannel {
            engine: Arc::clone(&self.engine),
            channel_id: info.id,
        })
    }

    /// Create an immutable snapshot receipt pinning this channel's referenced chunks.
    #[pyo3(signature = (label=None))]
    pub fn create_snapshot(
        &self,
        py: Python<'_>,
        label: Option<String>,
    ) -> PyResult<PySnapshotInfo> {
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let info = py
            .detach(
                || with_engine_mut!(&engine.backend, eng => eng.create_snapshot(channel_id, label)),
            )
            .map_err(map_patch_err)?;
        Ok(PySnapshotInfo::from(info))
    }

    /// Create a directory node at `path`.
    #[pyo3(signature = (path, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    pub fn create_directory(
        &self,
        py: Python<'_>,
        path: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<String> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.create_directory(channel_id, &bp, meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Create or replace a uniform byte stream at `path`.
    #[pyo3(signature = (path, data, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_bytes(
        &self,
        py: Python<'_>,
        path: &Bound<'_, PyAny>,
        data: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<String> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let raw_data = extract_bytes_strict(data, "data")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.upsert_path(channel_id, &bp, raw_data.as_bytes(), meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Atomically create missing parent directories and upsert multiple `(path, data)`
    /// entries in a single `ChangeRecord` (one `CHECKPOINT` in `Strict` durability mode).
    #[pyo3(signature = (entries, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    pub fn upsert_batch(
        &self,
        py: Python<'_>,
        entries: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<Option<String>> {
        let mut owned: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
        for (path_obj, data_obj) in &entries {
            let raw_path = extract_bytes_or_str(path_obj, "path")?;
            let raw_data = extract_bytes_strict(data_obj, "data")?;
            owned.push((raw_path.into_vec(), raw_data.into_vec()));
        }
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let mut parsed: Vec<(BytePath, &[u8])> = Vec::with_capacity(owned.len());
                for (raw_p, raw_d) in &owned {
                    let bp = engine.parse_byte_path(raw_p)?;
                    parsed.push((bp, raw_d.as_slice()));
                }
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.upsert_batch(channel_id, &parsed, meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.map(|c| c.id.to_hex()))
    }

    /// Atomically splice `[offset .. offset + delete_len) -> insert_bytes` on a byte stream.
    #[pyo3(signature = (path, offset, delete_len, insert_bytes, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn splice_bytes(
        &self,
        py: Python<'_>,
        path: &Bound<'_, PyAny>,
        offset: u64,
        delete_len: u64,
        insert_bytes: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<String> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let raw_insert = extract_bytes_strict(insert_bytes, "insert_bytes")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let splice = ByteSplice::new(offset, delete_len, raw_insert.into_vec());
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.splice_bytes(channel_id, &bp, splice, meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Atomically move or rename a byte stream or directory (including descendants) within this channel.
    #[pyo3(signature = (from_path, to_path, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn move_path(
        &self,
        py: Python<'_>,
        from_path: &Bound<'_, PyAny>,
        to_path: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<String> {
        let raw_from = extract_bytes_or_str(from_path, "from_path")?;
        let raw_to = extract_bytes_or_str(to_path, "to_path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let from_bp = engine.parse_byte_path(raw_from.as_bytes())?;
                let to_bp = engine.parse_byte_path(raw_to.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.move_path(channel_id, &from_bp, &to_bp, meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Read the complete uniform byte stream at `path`.
    pub fn read_bytes<'py>(
        &self,
        py: Python<'py>,
        path: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let data = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_ref!(&engine.backend, eng => eng.read_bytes(channel_id, &bp, &cancel))
            })
            .map_err(map_patch_err)?;
        Ok(PyBytes::new(py, &data))
    }

    /// Read up to `max_len` bytes starting at `offset` from `path`.
    pub fn read_range<'py>(
        &self,
        py: Python<'py>,
        path: &Bound<'_, PyAny>,
        offset: u64,
        max_len: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let data = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_ref!(&engine.backend, eng => {
                    eng.read_range(channel_id, &bp, offset, max_len, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(PyBytes::new(py, &data))
    }

    /// Delete `path` on this channel.
    #[pyo3(signature = (path, author="parru-host", run_id="default", commit_message=None, metadata_json=None))]
    pub fn delete_path(
        &self,
        py: Python<'_>,
        path: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
        metadata_json: Option<String>,
    ) -> PyResult<String> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(
            author.to_owned(),
            run_id.to_owned(),
            commit_message,
            metadata_json,
        );
        let change = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => eng.delete_path(channel_id, &bp, meta, &cancel))
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Return metadata for `path` on this channel.
    pub fn stat_path(&self, py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<PyNodeStat> {
        let raw_path = extract_bytes_or_str(path, "path")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let stat = py
            .detach(|| {
                let bp = engine.parse_byte_path(raw_path.as_bytes())?;
                with_engine_ref!(&engine.backend, eng => eng.stat_path(channel_id, &bp))
            })
            .map_err(map_patch_err)?;
        Ok(PyNodeStat::from(stat))
    }

    /// List nodes on this channel, optionally restricted by component prefix.
    #[pyo3(signature = (prefix=None))]
    pub fn list_paths(
        &self,
        py: Python<'_>,
        prefix: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PyNodeStat>> {
        let raw_prefix = match prefix {
            Some(obj) => Some(extract_bytes_or_str(obj, "prefix")?),
            None => None,
        };
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let stats = py
            .detach(|| {
                let bp = match raw_prefix.as_ref() {
                    Some(raw) => {
                        let parsed = engine.parse_byte_path(raw.as_bytes())?;
                        if parsed.is_root() { None } else { Some(parsed) }
                    }
                    None => None,
                };
                with_engine_ref!(&engine.backend, eng => eng.list_paths(channel_id, bp.as_ref()))
            })
            .map_err(map_patch_err)?;
        Ok(stats.into_iter().map(PyNodeStat::from).collect())
    }

    /// Cursor-paginated immediate directory listing ordered lexicographically by component name.
    ///
    /// Pass `dir_path=None` (or `""` / `"/"`) to list the channel root, and pass
    /// `page.next_cursor_bytes` (or `page.next_cursor`) to retrieve subsequent pages.
    #[pyo3(signature = (dir_path=None, cursor=None, limit=256))]
    pub fn list_dir(
        &self,
        py: Python<'_>,
        dir_path: Option<&Bound<'_, PyAny>>,
        cursor: Option<&Bound<'_, PyAny>>,
        limit: u32,
    ) -> PyResult<PyListDirPage> {
        let raw_dir = match dir_path {
            Some(obj) => Some(extract_bytes_or_str(obj, "dir_path")?),
            None => None,
        };
        let raw_cursor = match cursor {
            Some(obj) => Some(extract_bytes_or_str(obj, "cursor")?),
            None => None,
        };
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let page = py
            .detach(|| {
                let bp = match raw_dir.as_ref() {
                    Some(raw) => engine.parse_byte_path(raw.as_bytes())?,
                    None => BytePath::root(),
                };
                let cursor_slice = raw_cursor.as_ref().map(|c| c.as_bytes());
                let cancel = CancellationToken::default();
                with_engine_ref!(&engine.backend, eng => {
                    eng.list_dir(channel_id, &bp, cursor_slice, limit, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(PyListDirPage::from(page))
    }

    /// List unresolved structured conflicts on this channel.
    #[pyo3(signature = (path_prefix=None))]
    pub fn list_conflicts(
        &self,
        py: Python<'_>,
        path_prefix: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PyConflictRecord>> {
        let raw_prefix = match path_prefix {
            Some(obj) => Some(extract_bytes_or_str(obj, "path_prefix")?),
            None => None,
        };
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let conflicts = py
            .detach(|| {
                let bp = match raw_prefix.as_ref() {
                    Some(raw) => Some(engine.parse_byte_path(raw.as_bytes())?),
                    None => None,
                };
                let cancel = CancellationToken::default();
                with_engine_ref!(&engine.backend, eng => {
                    eng.list_conflicts(channel_id, bp.as_ref(), &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(conflicts.into_iter().map(PyConflictRecord::from).collect())
    }

    /// Resolve a structured conflict by keeping one competing `winner_change_id`.
    #[pyo3(signature = (conflict_id, winner_change_id, author="parru-host", run_id="default", commit_message=None))]
    pub fn resolve_conflict_keep_side(
        &self,
        py: Python<'_>,
        conflict_id: u64,
        winner_change_id: String,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
    ) -> PyResult<String> {
        let winner = parse_change_id_hex(&winner_change_id)?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(author.to_owned(), run_id.to_owned(), commit_message, None);
        let change = py
            .detach(|| {
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.resolve_conflict(
                        channel_id,
                        conflict_id,
                        ConflictResolution::KeepSide(winner),
                        meta,
                        &cancel,
                    )
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Resolve a structured conflict by keeping all competing alive sides in deterministic order.
    #[pyo3(signature = (conflict_id, author="parru-host", run_id="default", commit_message=None))]
    pub fn resolve_conflict_keep_both(
        &self,
        py: Python<'_>,
        conflict_id: u64,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
    ) -> PyResult<String> {
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(author.to_owned(), run_id.to_owned(), commit_message, None);
        let change = py
            .detach(|| {
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    eng.resolve_conflict(
                        channel_id,
                        conflict_id,
                        ConflictResolution::KeepBoth,
                        meta,
                        &cancel,
                    )
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Resolve a structured conflict by replacing the conflict locus with explicit raw bytes.
    #[pyo3(signature = (conflict_id, replacement, author="parru-host", run_id="default", commit_message=None))]
    pub fn resolve_conflict_replace_bytes(
        &self,
        py: Python<'_>,
        conflict_id: u64,
        replacement: &Bound<'_, PyAny>,
        author: &str,
        run_id: &str,
        commit_message: Option<String>,
    ) -> PyResult<String> {
        let raw_replacement = extract_bytes_strict(replacement, "replacement")?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let meta = build_metadata(author.to_owned(), run_id.to_owned(), commit_message, None);
        let change = py
            .detach(|| {
                let cancel = CancellationToken::default();
                let resolution = ConflictResolution::ReplaceWithBytes(raw_replacement.into_vec());
                with_engine_mut!(&engine.backend, eng => {
                    eng.resolve_conflict(channel_id, conflict_id, resolution, meta, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(change.id.to_hex())
    }

    /// Commutatively apply an existing change by hex `change_id` onto this channel.
    pub fn apply_change(&self, py: Python<'_>, change_id: String) -> PyResult<PyApplyOutcome> {
        let cid = parse_change_id_hex(&change_id)?;
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let outcome = py
            .detach(|| {
                let cancel = CancellationToken::default();
                with_engine_mut!(&engine.backend, eng => {
                    let record = eng.graph().get_change(cid)?.ok_or_else(|| {
                        PatchError::new(
                            PatchErrorCode::NotFound,
                            format!("change {cid} not found"),
                        )
                    })?;
                    eng.apply_change(channel_id, &record, &cancel)
                })
            })
            .map_err(map_patch_err)?;
        Ok(PyApplyOutcome::from(outcome))
    }

    /// Diff this channel (base) against `other` (branch).
    pub fn diff_to(&self, py: Python<'_>, other: &PyChannel) -> PyResult<Vec<PyChannelDiffEntry>> {
        if !Arc::ptr_eq(&self.engine, &other.engine) {
            return Err(PatchFsError::new_err(
                "cannot diff channels belonging to different PatchFs instances",
            ));
        }
        let engine = &self.engine;
        let base_id = self.channel_id;
        let branch_id = other.channel_id;
        let entries = py
            .detach(
                || with_engine_ref!(&engine.backend, eng => eng.diff_channels(base_id, branch_id)),
            )
            .map_err(map_patch_err)?;
        Ok(entries.into_iter().map(PyChannelDiffEntry::from).collect())
    }

    /// Return the current causal head change IDs (64-char hex) for this channel.
    pub fn heads(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        let engine = &self.engine;
        let channel_id = self.channel_id;
        let heads = py
            .detach(
                || with_engine_ref!(&engine.backend, eng => eng.graph().channel_heads(channel_id)),
            )
            .map_err(map_patch_err)?;
        Ok(heads.into_iter().map(|id| id.to_hex()).collect())
    }

    fn __repr__(&self) -> String {
        format!(
            "Channel(channel_id={}, backend={:?})",
            self.channel_id.get(),
            self.engine.kind.as_str()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyString;
    use tempfile::TempDir;

    #[test]
    fn parse_change_id_hex_valid_trimmed_and_rejects_bad_inputs() {
        Python::initialize();
        let hex_lower = "0123456789abcdef".repeat(4);
        let cid = parse_change_id_hex(&format!("  {hex_lower}\n")).expect("valid lower hex");
        assert_eq!(cid.to_hex(), hex_lower);

        let hex_upper = hex_lower.to_ascii_uppercase();
        let cid_u = parse_change_id_hex(&hex_upper).expect("valid upper hex");
        assert_eq!(cid_u, cid);

        assert!(parse_change_id_hex(&"a".repeat(63)).is_err());
        assert!(parse_change_id_hex(&"a".repeat(65)).is_err());
        assert!(parse_change_id_hex(&format!("{}z", "a".repeat(63))).is_err());
        assert!(parse_change_id_hex("").is_err());
    }

    #[test]
    fn backend_kind_and_enum_string_mappings() {
        assert_eq!(BackendKind::InMemory.as_str(), "in_memory");
        assert_eq!(BackendKind::DuckDb.as_str(), "duckdb");
        assert_eq!(BackendKind::DuckDbInMemory.as_str(), "duckdb_in_memory");
        assert_eq!(BackendKind::InMemory.repr_label(), "in_memory_graph+fjall");
        assert_eq!(BackendKind::DuckDb.repr_label(), "duckdb+fjall");
        assert_eq!(
            BackendKind::DuckDbInMemory.repr_label(),
            "duckdb_in_memory+fjall"
        );

        assert_eq!(access_mode_from_read_only(true), AccessMode::ReadOnly);
        assert_eq!(access_mode_from_read_only(false), AccessMode::ReadWrite);
        assert_eq!(
            conflict_kind_str(ConflictKind::ConcurrentEdit),
            "concurrent_edit"
        );
        assert_eq!(conflict_kind_str(ConflictKind::OrderCycle), "order_cycle");
        assert_eq!(
            conflict_kind_str(ConflictKind::ZombieResurrection),
            "zombie_resurrection"
        );
        assert_eq!(
            conflict_kind_str(ConflictKind::TreeDivergence),
            "tree_divergence"
        );
        assert_eq!(diff_kind_str(ChannelDiffKind::Added), "added");
        assert_eq!(diff_kind_str(ChannelDiffKind::Deleted), "deleted");
        assert_eq!(diff_kind_str(ChannelDiffKind::Modified), "modified");
        assert_eq!(node_kind_str(NodeKind::ByteStream), "byte_stream");
        assert_eq!(node_kind_str(NodeKind::Directory), "directory");

        let meta = build_metadata(
            "alice".to_owned(),
            "run-9".to_owned(),
            Some("msg".to_owned()),
            Some("{\"k\":1}".to_owned()),
        );
        assert_eq!(meta.author, "alice");
        assert_eq!(meta.run_id, "run-9");
        assert_eq!(meta.commit_message.as_deref(), Some("msg"));
        assert_eq!(meta.metadata_json.as_deref(), Some("{\"k\":1}"));
    }

    #[test]
    fn py_dto_conversions_and_reprs_preserve_metadata_and_raw_bytes() {
        use parru_os::patchfs::{VertexAnchor, VertexId};
        Python::initialize();
        let bp = BytePath::from_components(vec![b"dir".to_vec(), b"\xffraw.bin".to_vec()]).unwrap();
        let cid = ChangeId::from_bytes([0xab; 32]);
        let vid = VertexId::new(cid, 0, 3).unwrap();
        let stat = NodeStat {
            path: bp.clone(),
            kind: NodeKind::ByteStream,
            byte_length: 42,
            root_vertex: vid,
            latest_change: cid,
            modified_unix_ns: 12345,
            has_conflicts: true,
        };
        let py_stat = PyNodeStat::from(stat.clone());
        assert_eq!(py_stat.kind, "byte_stream");
        assert_eq!(py_stat.byte_length, 42);
        assert!(py_stat.has_conflicts);
        assert!(py_stat.__repr__().contains("byte_length=42"));

        let entry = PyTreeEntry::from(TreeEntry {
            name: b"\xffraw.bin".to_vec(),
            path: bp.clone(),
            stat,
        });
        assert!(entry.__repr__().contains("TreeEntry("));

        let page = PyListDirPage::from(ListDirPage {
            entries: vec![],
            next_cursor: Some(b"\xffnext".to_vec()),
        });
        assert_eq!(page.__len__(), 0);
        assert!(page.__repr__().contains("has_more=true"));

        let conflict = PyConflictRecord::from(ConflictRecord {
            conflict_id: 7,
            path: bp.clone(),
            node_root: VertexAnchor::new(cid, 0),
            kind: ConflictKind::ConcurrentEdit,
            byte_offset: 3,
            sides: vec![ConflictSide {
                change_id: cid,
                vertex: vid,
                vertices: vec![vid],
                preview_bytes: b"abc".to_vec(),
                total_bytes: 3,
            }],
        });
        assert_eq!(conflict.conflict_id, 7);
        assert!(conflict.__repr__().contains("conflict_id=7"));
        assert!(conflict.sides[0].__repr__().contains("total_bytes=3"));

        let diff = PyChannelDiffEntry::from(ChannelDiffEntry {
            path: bp,
            kind: ChannelDiffKind::Added,
            base_change: None,
            branch_change: Some(cid),
            base_bytes: None,
            branch_bytes: Some(99),
        });
        assert_eq!(diff.kind, "added");
        assert!(diff.__repr__().contains("branch_bytes=Some(99)"));

        Python::attach(|py| {
            assert_eq!(py_stat.path_bytes(py).as_bytes(), b"dir/\xffraw.bin");
            assert_eq!(entry.name_bytes(py).as_bytes(), b"\xffraw.bin");
            assert_eq!(page.next_cursor_bytes(py).unwrap().as_bytes(), b"\xffnext");
            assert_eq!(conflict.path_bytes(py).as_bytes(), b"dir/\xffraw.bin");
            assert_eq!(conflict.sides[0].preview_bytes(py).as_bytes(), b"abc");
            assert_eq!(diff.path_bytes(py).as_bytes(), b"dir/\xffraw.bin");
        });
    }

    #[test]
    fn py_patchfs_cross_instance_diff_and_channel_lookup_errors() {
        Python::initialize();
        let d1 = TempDir::new().unwrap();
        let d2 = TempDir::new().unwrap();
        Python::attach(|py| {
            let pf1 = PyPatchFs::open_in_memory(
                py,
                d1.path().to_path_buf(),
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .unwrap();
            let pf2 = PyPatchFs::open_in_memory(
                py,
                d2.path().to_path_buf(),
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .unwrap();
            let c1 = pf1.create_channel(py, "main".to_owned(), false).unwrap();
            let c2 = pf2.create_channel(py, "main".to_owned(), false).unwrap();

            assert!(c1.diff_to(py, &c2).is_err());
            assert!(pf1.open_channel(py, 9999).is_err());
            assert!(pf1.open_channel_by_name(py, "ghost".to_owned()).is_err());
            assert!(
                pf1.open_channel_by_token(py, "no-such-token".to_owned())
                    .is_err()
            );
            assert!(pf1.__repr__().contains("in_memory_graph+fjall"));
            assert!(c1.__repr__().contains("in_memory"));
            assert!(!PyPatchFs::schema_sql().is_empty());

            // Lookup by id, token, and name succeeds for existing channel.
            let info = c1.info(py).unwrap();
            assert_eq!(
                pf1.open_channel(py, info.channel_id).unwrap().channel_id(),
                info.channel_id
            );
            assert_eq!(
                pf1.open_channel_by_token(py, info.token.clone())
                    .unwrap()
                    .channel_id(),
                info.channel_id
            );
            assert_eq!(
                pf1.open_channel_by_name(py, "main".to_owned())
                    .unwrap()
                    .channel_id(),
                info.channel_id
            );
        });
    }

    #[test]
    fn py_channel_keep_both_conflict_resolution_delete_and_heads_tracking() {
        Python::initialize();
        let dir = TempDir::new().unwrap();
        Python::attach(|py| {
            let pf = PyPatchFs::open_duckdb_in_memory(
                py,
                dir.path().to_path_buf(),
                "strict",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .unwrap();
            let main = pf.create_channel(py, "main".to_owned(), false).unwrap();
            let p = PyString::new(py, "sub/doc.txt").into_any();
            let init = PyBytes::new(py, b"012345").into_any();
            let _ = main
                .upsert_bytes(py, &p, &init, "a", "r1", None, None)
                .unwrap();
            assert_eq!(main.heads(py).unwrap().len(), 1);

            let fork = pf
                .fork_channel(py, main.channel_id(), "fork".to_owned(), false)
                .unwrap();
            let ins_a = PyBytes::new(py, b"AA").into_any();
            let ins_b = PyBytes::new(py, b"BB").into_any();
            let _ = main
                .splice_bytes(py, &p, 2, 2, &ins_a, "a", "r2", None, None)
                .unwrap();
            let cb = fork
                .splice_bytes(py, &p, 2, 2, &ins_b, "b", "r3", None, None)
                .unwrap();
            let applied = pf.apply_change(py, main.channel_id(), cb).unwrap();
            assert_eq!(applied.new_conflicts.len(), 1);

            let cid = applied.new_conflicts[0].conflict_id;
            let _ = main
                .resolve_conflict_keep_both(py, cid, "merger", "r4", Some("keep both".to_owned()))
                .unwrap();
            assert!(main.list_conflicts(py, None).unwrap().is_empty());
            let body = main.read_bytes(py, &p).unwrap().as_bytes().to_vec();
            assert!(body.windows(2).any(|w| w == b"AA") && body.windows(2).any(|w| w == b"BB"));

            let prefix = PyString::new(py, "sub").into_any();
            assert_eq!(main.list_paths(py, Some(&prefix)).unwrap().len(), 1);
            let _ = main.delete_path(py, &p, "a", "r5", None, None).unwrap();
            assert!(main.stat_path(py, &p).is_err());
        });
    }

    #[test]
    fn py_patchfs_durability_quota_and_upsert_batch() {
        Python::initialize();
        let dir = TempDir::new().unwrap();
        Python::attach(|py| {
            assert!(
                PyPatchFs::open_duckdb(py, dir.path().join("bad"), "bogus", Some(1024)).is_err()
            );

            let pf =
                PyPatchFs::open_duckdb(py, dir.path().join("ok"), "ephemeral", Some(64)).unwrap();
            assert_eq!(pf.durability(), "ephemeral");
            assert_eq!(pf.max_workspace_bytes(), Some(64));

            let ch = pf.create_channel(py, "main".to_owned(), false).unwrap();
            let entries = vec![
                (
                    PyString::new(py, "/work/a.txt").into_any(),
                    PyBytes::new(py, b"hello").into_any(),
                ),
                (
                    PyString::new(py, "/work/sub/b.txt").into_any(),
                    PyBytes::new(py, b"world!").into_any(),
                ),
            ];
            let cid = ch
                .upsert_batch(py, entries, "tester", "r1", None, None)
                .unwrap();
            assert!(cid.is_some());
            assert_eq!(pf.workspace_used_bytes(), 11);

            // Quota exceeded fails closed.
            let big_path = PyString::new(py, "/work/big.bin").into_any();
            let big_data = PyBytes::new(py, &[b'X'; 100]).into_any();
            let err = ch
                .upsert_bytes(py, &big_path, &big_data, "tester", "r2", None, None)
                .unwrap_err();
            assert!(err.to_string().contains("ENOSPC") || err.to_string().contains("Quota"));

            // Durability switch + sync_durable works.
            pf.set_durability("strict").unwrap();
            assert_eq!(pf.durability(), "strict");
            pf.sync_durable(py).unwrap();
        });
    }
}
