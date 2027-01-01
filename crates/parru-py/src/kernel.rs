//! GIL-released (`py.detach(...)`), thread-safe (`#[pyclass(frozen)]`) PyO3
//! bindings over a unified shared-PatchFS `L4Kernel`,
//! `parru_runtime::net_tls::NetworkTlsPolicy`,
//! `parru_runtime::net_grpc::NetworkGrpcPolicy`,
//! `parru_runtime::cpython_guest::LiveCpythonGuest`, and
//! `parru_runtime::component::{ComponentRuntime, LiveL4OsComponent}`.
//!
//! Inherits `#![forbid(unsafe_code)]` from `crate`.
//! ZERO host Python `exec()` or `eval()` ever occurs here or in any caller.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parru_l4os::{
    AccessMode as L4AccessMode, BundleMapping, CellExecutionOutcome, CompartmentId,
    CompletionResult, DisplayItem, EgressRequest, EgressResponse, EvalException, EvalRequest,
    FsConflictSummary, FsEntry, FsPatchReceipt, FsSpliceOp, FsStat, HostBackend, HostBundleId,
    HostChannelId, HostSecretId, HostStreamId, InspectDetail, InspectResult, IpcError,
    IpcErrorCode, L4Kernel, L4KernelConfig, NodeKind as L4NodeKind, OutputKind, ReplExecutor,
    ResetOptions, SecretInfo, SessionError, SessionErrorCode, UserSyscallGate,
};
use parru_os::patchfs::{
    ByteSplice, ChangeMetadata, ChannelId, ChannelInfo, DEFAULT_MAX_WORKSPACE_BYTES,
    DuckDbPatchGraph, NodeKind as PatchNodeKind, NodeStat, PatchError, PatchErrorCode,
    PatchFsConfig, PatchFsDurability, PatchFsEngine, PatchFsPathAcl, PatchGraphStore as _,
    decode_byte_path, encode_byte_path,
};
use parru_os::{AccessMode as OsAccessMode, BytePath, CancellationToken};
use parru_runtime::component::{ComponentRuntime, L4OsProbeReport, LiveL4OsComponent};
use parru_runtime::component_reflect::{CallbackCode, notify_reflect_completion};
use parru_runtime::cpython_guest::{
    GuestSessionLimits, LiveCpythonGuest, MAX_HOST_FUNCTION_NAME_BYTES,
    MAX_HOST_FUNCTION_REQUEST_BYTES, MAX_HOST_FUNCTION_RESPONSE_BYTES, WitCallbackHandler,
    WitStreamCallbackHandler, WitStreamSender,
};
use parru_runtime::host::{BundleRegistry, RedactedHostOutput};
use parru_runtime::net_grpc::{DualGrpcDefault, GrpcStackMode, NetworkGrpcPolicy};
use parru_runtime::net_http::{HttpApprovalDecision, HttpRule};
use parru_runtime::net_tls::{NetworkTlsPolicy, TlsStackMode};
use parru_runtime::secrets::{SecretError, SecretHandle, SecretVault};
use parru_runtime::warm_pool::{PatchFsStandbyPool, StandbyDirGuard, WarmEnginePool};
use parru_runtime::warm_session::{
    ChannelBinding, SessionClientKind, SessionConfig, SessionId, TurnOutcome, WarmSessionRegistry,
};
use parru_runtime::{
    DEFAULT_LINEAR_MEMORY_LIMIT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TURN_TIMEOUT_MS,
    EngineIsaPolicy, RunFailureKind, RunLimits,
};
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyString},
};

use crate::{
    WarmSessionError,
    component::{AsyncCallback, require_component_worker},
    lock_unpoisoned,
    patchfs::{
        BackendKind, OpenedDuckDbWorkspace, PyPatchFs, SharedDuckDbEngine, SharedDuckDbWorkspace,
        parse_durability,
    },
    secrets::PySecretVault,
};

const DEFAULT_OUTPUT_LIMIT_BYTES: u64 = DEFAULT_MAX_OUTPUT_BYTES as u64;
const DEFAULT_BUNDLE_MEM_CEILING: u64 = 256 * 1024 * 1024;

pub(crate) fn open_or_checkout_shared_patchfs(
    patchfs_root: Option<PathBuf>,
    channel_name: &str,
    durability: PatchFsDurability,
    max_workspace_bytes: Option<u64>,
    ephemeral_prefix: &str,
) -> Result<OpenedDuckDbWorkspace, String> {
    match patchfs_root {
        None if channel_name == "main" => {
            let mut standby = PatchFsStandbyPool::global().checkout_main()?;
            standby.engine.set_durability_mode(durability);
            standby.engine.set_max_workspace_bytes(max_workspace_bytes);
            Ok((
                Arc::new(Mutex::new(standby.engine)),
                standby.channel,
                Some(Arc::new(standby.guard)),
            ))
        }
        Some(root) => {
            let mut cfg = PatchFsConfig::new(root)
                .with_durability_mode(durability)
                .with_max_workspace_bytes(max_workspace_bytes);
            cfg.duckdb_reader_pool_size = 1;
            cfg.fjall_worker_threads = 1;
            let (engine, ch) = PatchFsEngine::open_duckdb_with_channel(cfg, channel_name)
                .map_err(|err| format!("open DuckDB PatchFS failed: {err}"))?;
            Ok((Arc::new(Mutex::new(engine)), ch, None))
        }
        None => {
            let guard = Arc::new(StandbyDirGuard::create(ephemeral_prefix)?);
            let root = guard.path().to_owned();
            let mut cfg = PatchFsConfig::new(root)
                .with_durability_mode(durability)
                .with_max_workspace_bytes(max_workspace_bytes);
            cfg.duckdb_reader_pool_size = 1;
            cfg.fjall_worker_threads = 1;
            let (engine, ch) = PatchFsEngine::open_duckdb_with_channel(cfg, channel_name)
                .map_err(|err| format!("open DuckDB PatchFS failed: {err}"))?;
            Ok((Arc::new(Mutex::new(engine)), ch, Some(guard)))
        }
    }
}

fn resolve_or_create_channel_info(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_name: &str,
) -> Result<ChannelInfo, String> {
    let mut guard = lock_unpoisoned(patchfs);
    let all = guard
        .list_channels()
        .map_err(|err| format!("list patchfs channels: {err}"))?;
    if let Some(found) = all
        .into_iter()
        .find(|c| c.name == channel_name || c.token == channel_name)
    {
        return Ok(found);
    }
    guard
        .create_channel(channel_name, OsAccessMode::ReadWrite)
        .map_err(|err| format!("create patchfs channel '{channel_name}': {err}"))
}

fn map_os_access(mode: OsAccessMode) -> L4AccessMode {
    match mode {
        OsAccessMode::ReadOnly => L4AccessMode::ReadOnly,
        OsAccessMode::ReadWrite => L4AccessMode::ReadWrite,
    }
}

fn map_patch_error(err: PatchError) -> IpcError {
    let code = match err.code() {
        PatchErrorCode::AccessDenied => IpcErrorCode::AccessDenied,
        PatchErrorCode::AlreadyExists => IpcErrorCode::AlreadyExists,
        PatchErrorCode::Cancelled => IpcErrorCode::Cancelled,
        PatchErrorCode::Conflict => IpcErrorCode::Conflict,
        PatchErrorCode::Corrupt | PatchErrorCode::Storage => IpcErrorCode::Internal,
        PatchErrorCode::InvalidInput | PatchErrorCode::InvalidRevision => {
            IpcErrorCode::InvalidInput
        }
        PatchErrorCode::IsDirectory => IpcErrorCode::IsDirectory,
        PatchErrorCode::NotDirectory => IpcErrorCode::NotDirectory,
        PatchErrorCode::NotEmpty => IpcErrorCode::NotEmpty,
        PatchErrorCode::NotFound => IpcErrorCode::NotFound,
        PatchErrorCode::Overflow | PatchErrorCode::QuotaExceeded => IpcErrorCode::BudgetExceeded,
        PatchErrorCode::ReadOnly => IpcErrorCode::ReadOnly,
        PatchErrorCode::StaleHandle => IpcErrorCode::StaleHandle,
        PatchErrorCode::Unsupported => IpcErrorCode::Unsupported,
    };
    IpcError::new(code, err.to_string())
}

fn map_secret_error(err: SecretError) -> IpcError {
    IpcError::new(IpcErrorCode::PolicyDenied, err.to_string())
}

fn map_node_stat(stat: &NodeStat) -> FsStat {
    FsStat {
        kind: match stat.kind {
            PatchNodeKind::ByteStream => L4NodeKind::ByteStream,
            PatchNodeKind::Directory => L4NodeKind::Directory,
        },
        byte_length: stat.byte_length,
        latest_change: *stat.latest_change.as_bytes(),
        modified_unix_nanos: stat.modified_unix_ns,
        has_conflicts: stat.has_conflicts,
    }
}

fn channel_info_to_dict(py: Python<'_>, info: &ChannelInfo) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("channel_id", info.id.get())?;
    d.set_item("name", info.name.clone())?;
    d.set_item("token", info.token.clone())?;
    d.set_item("read_only", info.access == OsAccessMode::ReadOnly)?;
    d.set_item("head_state_hex", info.head_state.to_hex())?;
    d.set_item("parent_channel_id", info.parent_channel.map(ChannelId::get))?;
    Ok(d.unbind())
}

/// Unified `HostBackend` implementation backed directly by a shared
/// `Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>` (`LIVE-04`), eliminating
/// split-brain PatchFS engines between `PyPatchFs`, `PyHostKernel`, and
/// `PyCpythonGuest`.
struct SharedPatchFsHostBackend {
    patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    default_channel_token: String,
    author: String,
    run_id: String,
    vault: Arc<SecretVault>,
    tls_policy: NetworkTlsPolicy,
    bundles: BundleRegistry,
    output: RedactedHostOutput,
    cancel_token: CancellationToken,
    boot_instant: Instant,
    rng_counter: u64,
    next_channel_id: u64,
    next_stream_id: u64,
    next_secret_id: u64,
    open_channels: BTreeMap<HostChannelId, (ChannelId, L4AccessMode)>,
    open_streams: BTreeMap<HostStreamId, (ChannelId, BytePath, L4AccessMode)>,
    open_secrets: BTreeMap<HostSecretId, SecretHandle>,
}

impl SharedPatchFsHostBackend {
    fn new(
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        default_channel_token: String,
        vault: Arc<SecretVault>,
        tls_policy: NetworkTlsPolicy,
        bundles: BundleRegistry,
        output_limit_bytes: u64,
    ) -> Result<Self, IpcError> {
        {
            let guard = lock_unpoisoned(&patchfs);
            let _ = guard
                .get_channel_by_token(&default_channel_token)
                .map_err(map_patch_error)?;
        }
        let output = RedactedHostOutput::new(Arc::clone(&vault), output_limit_bytes);
        Ok(Self {
            patchfs,
            default_channel_token,
            author: "parru-py".to_owned(),
            run_id: concat!("sandbox-", env!("CARGO_PKG_VERSION")).to_owned(),
            vault,
            tls_policy,
            bundles,
            output,
            cancel_token: CancellationToken::default(),
            boot_instant: Instant::now(),
            rng_counter: 1,
            next_channel_id: 1,
            next_stream_id: 1,
            next_secret_id: 1,
            open_channels: BTreeMap::new(),
            open_streams: BTreeMap::new(),
            open_secrets: BTreeMap::new(),
        })
    }

    fn default_channel_token(&self) -> &str {
        &self.default_channel_token
    }

    fn set_default_channel_token(&mut self, token: impl Into<String>) -> Result<(), IpcError> {
        let token = token.into();
        {
            let guard = lock_unpoisoned(&self.patchfs);
            let _ = guard
                .get_channel_by_token(&token)
                .map_err(map_patch_error)?;
        }
        self.default_channel_token = token;
        Ok(())
    }

    fn output_mut(&mut self) -> &mut RedactedHostOutput {
        &mut self.output
    }

    fn reset_cancel_token(&mut self) {
        self.cancel_token = CancellationToken::default();
    }

    fn change_metadata(&self, commit_message: Option<&str>) -> ChangeMetadata {
        ChangeMetadata {
            author: self.author.clone(),
            run_id: self.run_id.clone(),
            commit_message: commit_message.map(str::to_owned),
            metadata_json: None,
            timestamp_unix_ns: self.system_now_unix_ns(),
        }
    }

    fn channel_entry(&self, channel: HostChannelId) -> Result<(ChannelId, L4AccessMode), IpcError> {
        self.open_channels
            .get(&channel)
            .copied()
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host channel"))
    }

    fn stream_entry(
        &self,
        stream: HostStreamId,
    ) -> Result<&(ChannelId, BytePath, L4AccessMode), IpcError> {
        self.open_streams
            .get(&stream)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host byte-stream"))
    }

    fn fill_random_bytes(&mut self, buf: &mut [u8]) -> Result<(), IpcError> {
        if buf.is_empty() {
            return Ok(());
        }
        if let Ok(mut urandom) = File::open("/dev/urandom")
            && urandom.read_exact(buf).is_ok()
        {
            return Ok(());
        }
        let mut x = self
            .monotonic_now_ns()
            .wrapping_add(self.rng_counter.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        self.rng_counter = self.rng_counter.wrapping_add(1);
        for chunk in buf.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = x.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl HostBackend for SharedPatchFsHostBackend {
    fn monotonic_now_ns(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn system_now_unix_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(0)
    }

    fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        let len = usize::try_from(max_len)
            .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "random_bytes len overflow"))?;
        let mut out = vec![0u8; len];
        self.fill_random_bytes(&mut out)?;
        Ok(out)
    }

    fn hash_seed(&mut self) -> (u64, u64) {
        let mut buf = [0u8; 16];
        let _ = self.fill_random_bytes(&mut buf);
        let lo = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let hi = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        (lo, hi)
    }

    fn open_default_channel(&mut self) -> Result<(HostChannelId, L4AccessMode), IpcError> {
        let token = self.default_channel_token.clone();
        self.open_channel_by_token(&token)
    }

    fn open_channel_by_token(
        &mut self,
        token: &str,
    ) -> Result<(HostChannelId, L4AccessMode), IpcError> {
        let info = {
            let guard = lock_unpoisoned(&self.patchfs);
            guard.get_channel_by_token(token).map_err(map_patch_error)?
        };
        let mode = map_os_access(info.access);
        let id = HostChannelId(self.next_channel_id);
        self.next_channel_id = self.next_channel_id.saturating_add(1);
        self.open_channels.insert(id, (info.id, mode));
        Ok((id, mode))
    }

    fn close_channel(&mut self, channel: HostChannelId) {
        self.open_channels.remove(&channel);
    }

    fn fs_lookup(&self, channel: HostChannelId, path: &[u8]) -> Result<FsStat, IpcError> {
        let (channel_id, _) = self.channel_entry(channel)?;
        let guard = lock_unpoisoned(&self.patchfs);
        if path.is_empty() {
            let info = guard.get_channel(channel_id).map_err(map_patch_error)?;
            let has_conflicts = !guard
                .graph()
                .list_conflicts(channel_id, None)
                .map_err(map_patch_error)?
                .is_empty();
            return Ok(FsStat {
                kind: L4NodeKind::Directory,
                byte_length: 0,
                latest_change: *info.head_state.as_bytes(),
                modified_unix_nanos: info.created_unix_ns,
                has_conflicts,
            });
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        let stat = guard.stat_path(channel_id, &bp).map_err(map_patch_error)?;
        Ok(map_node_stat(&stat))
    }

    fn fs_list(
        &self,
        channel: HostChannelId,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        let (channel_id, _) = self.channel_entry(channel)?;
        let dir_path = if path.is_empty() {
            BytePath::root()
        } else {
            decode_byte_path(path).map_err(map_patch_error)?
        };
        let guard = lock_unpoisoned(&self.patchfs);
        let page = guard
            .list_dir(channel_id, &dir_path, cursor, limit, &self.cancel_token)
            .map_err(map_patch_error)?;
        let entries = page
            .entries
            .into_iter()
            .map(|entry| FsEntry {
                name: entry.name,
                path: encode_byte_path(&entry.path),
                stat: map_node_stat(&entry.stat),
            })
            .collect();
        Ok((entries, page.next_cursor))
    }

    fn fs_open(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        mode: L4AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<HostStreamId, IpcError> {
        let (channel_id, ch_mode) = self.channel_entry(channel)?;
        if ch_mode == L4AccessMode::ReadOnly && (mode == L4AccessMode::ReadWrite || create) {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot open writable or create stream on read-only channel",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        if bp.is_root() {
            return Err(IpcError::new(
                IpcErrorCode::IsDirectory,
                "cannot open channel root as a byte-stream",
            ));
        }
        let meta = self.change_metadata(None);
        {
            let mut guard = lock_unpoisoned(&self.patchfs);
            match guard.stat_path(channel_id, &bp) {
                Ok(stat) => {
                    if stat.kind == PatchNodeKind::Directory {
                        return Err(IpcError::new(
                            IpcErrorCode::IsDirectory,
                            "path refers to a directory",
                        ));
                    }
                    if create && exclusive {
                        return Err(IpcError::new(
                            IpcErrorCode::AlreadyExists,
                            "exclusive creation failed: path already exists",
                        ));
                    }
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {
                    if !create {
                        return Err(IpcError::new(
                            IpcErrorCode::NotFound,
                            "byte-stream path not found",
                        ));
                    }
                    guard
                        .upsert_path(channel_id, &bp, b"", meta, &self.cancel_token)
                        .map_err(map_patch_error)?;
                }
                Err(err) => return Err(map_patch_error(err)),
            }
        }
        let id = HostStreamId(self.next_stream_id);
        self.next_stream_id = self.next_stream_id.saturating_add(1);
        self.open_streams.insert(id, (channel_id, bp, mode));
        Ok(id)
    }

    fn close_stream(&mut self, stream: HostStreamId) {
        self.open_streams.remove(&stream);
    }

    fn fs_create_dir(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, ch_mode) = self.channel_entry(channel)?;
        if ch_mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "channel is read-only",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        let meta = self.change_metadata(None);
        let mut guard = lock_unpoisoned(&self.patchfs);
        let change = if recursive {
            let comps: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
            let mut dirs = Vec::with_capacity(comps.len());
            for depth in 1..=comps.len() {
                let sub = BytePath::from_components(comps[..depth].to_vec()).map_err(|e| {
                    IpcError::new(IpcErrorCode::InvalidInput, format!("invalid path: {e}"))
                })?;
                dirs.push(sub);
            }
            match guard
                .ensure_directories_batch(channel_id, &dirs, meta, &self.cancel_token)
                .map_err(map_patch_error)?
            {
                Some(rec) => *rec.id.as_bytes(),
                None => [0u8; 32],
            }
        } else {
            let rec = guard
                .create_directory(channel_id, &bp, meta, &self.cancel_token)
                .map_err(map_patch_error)?;
            *rec.id.as_bytes()
        };
        Ok(FsPatchReceipt {
            change,
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_remove(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        _recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, ch_mode) = self.channel_entry(channel)?;
        if ch_mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "channel is read-only",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        let meta = self.change_metadata(None);
        let mut guard = lock_unpoisoned(&self.patchfs);
        let rec = guard
            .delete_path(channel_id, &bp, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *rec.id.as_bytes(),
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_move(
        &mut self,
        channel: HostChannelId,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, ch_mode) = self.channel_entry(channel)?;
        if ch_mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "channel is read-only",
            ));
        }
        let from_bp = decode_byte_path(from_path).map_err(map_patch_error)?;
        let to_bp = decode_byte_path(to_path).map_err(map_patch_error)?;
        let meta = self.change_metadata(None);
        let mut guard = lock_unpoisoned(&self.patchfs);
        let rec = guard
            .move_path(channel_id, &from_bp, &to_bp, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *rec.id.as_bytes(),
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_conflicts(
        &self,
        channel: HostChannelId,
        path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        let (channel_id, _) = self.channel_entry(channel)?;
        let prefix = match path_prefix {
            Some(raw) if !raw.is_empty() => Some(decode_byte_path(raw).map_err(map_patch_error)?),
            _ => None,
        };
        let guard = lock_unpoisoned(&self.patchfs);
        let records = guard
            .list_conflicts(channel_id, prefix.as_ref(), &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(records
            .into_iter()
            .map(|rec| FsConflictSummary {
                conflict_id: rec.conflict_id,
                path: encode_byte_path(&rec.path),
                byte_offset: rec.byte_offset,
                side_count: u32::try_from(rec.sides.len()).unwrap_or(u32::MAX),
            })
            .collect())
    }

    fn stream_stat(&self, stream: HostStreamId) -> Result<FsStat, IpcError> {
        let (channel_id, bp, _) = self.stream_entry(stream)?;
        let guard = lock_unpoisoned(&self.patchfs);
        let stat = guard.stat_path(*channel_id, bp).map_err(map_patch_error)?;
        Ok(map_node_stat(&stat))
    }

    fn stream_read_range(
        &self,
        stream: HostStreamId,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let (channel_id, bp, _) = self.stream_entry(stream)?;
        let guard = lock_unpoisoned(&self.patchfs);
        guard
            .read_range(*channel_id, bp, offset, max_len, &self.cancel_token)
            .map_err(map_patch_error)
    }

    fn stream_splice(
        &mut self,
        stream: HostStreamId,
        ops: &[FsSpliceOp],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, bp, mode) = self.stream_entry(stream)?.clone();
        if mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(IpcErrorCode::ReadOnly, "stream is read-only"));
        }
        let mut last_change = [0u8; 32];
        let mut inserted = 0u64;
        let mut deleted = 0u64;
        let mut guard = lock_unpoisoned(&self.patchfs);
        for op in ops {
            let meta = self.change_metadata(commit_message);
            let splice = ByteSplice::new(op.offset, op.delete_len, op.insert_bytes.clone());
            let rec = guard
                .splice_bytes(channel_id, &bp, splice, meta, &self.cancel_token)
                .map_err(map_patch_error)?;
            last_change = *rec.id.as_bytes();
            inserted = inserted.saturating_add(op.insert_bytes.len() as u64);
            deleted = deleted.saturating_add(op.delete_len);
        }
        let stat = guard.stat_path(channel_id, &bp).map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: last_change,
            new_byte_length: stat.byte_length,
            bytes_inserted: inserted,
            bytes_deleted: deleted,
        })
    }

    fn stream_append(
        &mut self,
        stream: HostStreamId,
        data: &[u8],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, bp, mode) = self.stream_entry(stream)?.clone();
        if mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(IpcErrorCode::ReadOnly, "stream is read-only"));
        }
        let meta = self.change_metadata(commit_message);
        let mut guard = lock_unpoisoned(&self.patchfs);
        let stat = guard.stat_path(channel_id, &bp).map_err(map_patch_error)?;
        let splice = ByteSplice::new(stat.byte_length, 0, data.to_vec());
        let rec = guard
            .splice_bytes(channel_id, &bp, splice, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *rec.id.as_bytes(),
            new_byte_length: stat.byte_length.saturating_add(data.len() as u64),
            bytes_inserted: data.len() as u64,
            bytes_deleted: 0,
        })
    }

    fn stream_truncate(
        &mut self,
        stream: HostStreamId,
        new_len: u64,
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let (channel_id, bp, mode) = self.stream_entry(stream)?.clone();
        if mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(IpcErrorCode::ReadOnly, "stream is read-only"));
        }
        let meta = self.change_metadata(commit_message);
        let mut guard = lock_unpoisoned(&self.patchfs);
        let stat = guard.stat_path(channel_id, &bp).map_err(map_patch_error)?;
        if new_len >= stat.byte_length {
            let pad = usize::try_from(new_len - stat.byte_length)
                .map_err(|_| IpcError::new(IpcErrorCode::BudgetExceeded, "truncate overflow"))?;
            let splice = ByteSplice::new(stat.byte_length, 0, vec![0u8; pad]);
            let rec = guard
                .splice_bytes(channel_id, &bp, splice, meta, &self.cancel_token)
                .map_err(map_patch_error)?;
            return Ok(FsPatchReceipt {
                change: *rec.id.as_bytes(),
                new_byte_length: new_len,
                bytes_inserted: pad as u64,
                bytes_deleted: 0,
            });
        }
        let del = stat.byte_length - new_len;
        let splice = ByteSplice::new(new_len, del, Vec::new());
        let rec = guard
            .splice_bytes(channel_id, &bp, splice, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *rec.id.as_bytes(),
            new_byte_length: new_len,
            bytes_inserted: 0,
            bytes_deleted: del,
        })
    }

    fn list_secrets(&self) -> Vec<SecretInfo> {
        self.vault
            .handles()
            .into_iter()
            .map(|desc| SecretInfo {
                name: desc.name,
                profile: self.vault.profile().to_owned(),
                allow_egress_injection: false,
                allow_read_only_bytes: desc.allow_guest_read_only_bytes,
                allowed_hosts: Vec::new(),
            })
            .collect()
    }

    fn acquire_secret(&mut self, name: &str) -> Result<(HostSecretId, SecretInfo), IpcError> {
        let Some(handle) = self.vault.handle_for_name(name) else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown secret {name:?}"),
            ));
        };
        let desc = self.vault.describe(handle).map_err(map_secret_error)?;
        let info = SecretInfo {
            name: desc.name,
            profile: self.vault.profile().to_owned(),
            allow_egress_injection: false,
            allow_read_only_bytes: desc.allow_guest_read_only_bytes,
            allowed_hosts: Vec::new(),
        };
        let id = HostSecretId(self.next_secret_id);
        self.next_secret_id = self.next_secret_id.saturating_add(1);
        self.open_secrets.insert(id, handle);
        Ok((id, info))
    }

    fn release_secret(&mut self, secret: HostSecretId) {
        self.open_secrets.remove(&secret);
    }

    fn secret_authenticated_http(
        &mut self,
        _secret: HostSecretId,
        _request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            "host egress denied by default policy",
        ))
    }

    fn secret_resolve_read_only_bytes(&self, secret: HostSecretId) -> Result<Vec<u8>, IpcError> {
        let Some(&handle) = self.open_secrets.get(&secret) else {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "unknown host secret handle",
            ));
        };
        self.vault
            .resolve_handle_bytes_read_only(handle)
            .map(|slice| slice.to_vec())
            .map_err(map_secret_error)
    }

    fn list_bundles(&self) -> Vec<String> {
        self.bundles.list_allowlisted()
    }

    fn load_bundle(
        &mut self,
        name: &str,
        _expected_sha256: Option<&str>,
    ) -> Result<(HostBundleId, BundleMapping), IpcError> {
        self.tls_policy.ensure_bundle_allowed(name)?;
        Err(IpcError::new(
            IpcErrorCode::NotFound,
            format!("bundle {name:?} must be loaded via dynamic guest link_bundle"),
        ))
    }

    fn io_write_chunk(&mut self, kind: OutputKind, data: &[u8]) -> Result<u64, IpcError> {
        self.output.write_chunk(kind, data)
    }

    fn io_emit_display(
        &mut self,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        self.output.emit_display(items, transient_id)
    }

    fn io_flush(&mut self) -> Result<(), IpcError> {
        self.output.flush();
        Ok(())
    }
}

/// Write `bytes` to `gate` respecting `remaining` output budget without
/// silently dropping prefixes on `BudgetExceeded` (`LIVE-05`).
fn write_bounded_to_gate(
    gate: &mut UserSyscallGate<'_, SharedPatchFsHostBackend>,
    kind: OutputKind,
    bytes: &[u8],
    remaining: &mut u64,
    truncated: &mut bool,
) -> Result<(), SessionError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let avail = usize::try_from(*remaining).unwrap_or(usize::MAX);
    if avail == 0 {
        *truncated = true;
        return Ok(());
    }
    let to_write = if bytes.len() > avail {
        *truncated = true;
        let mut end = avail;
        while end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
        }
        &bytes[..end]
    } else {
        bytes
    };
    if to_write.is_empty() {
        return Ok(());
    }
    let cap = gate.open_output(kind).map_err(|err| {
        SessionError::new(
            SessionErrorCode::Internal,
            format!("open output capability failed: {err}"),
        )
    })?;
    let write_res = gate.stream_write(cap, to_write);
    let _ = gate.stream_flush(cap);
    let _ = gate.revoke_handle(cap);
    match write_res {
        Ok(written) => {
            *remaining = remaining.saturating_sub(written);
            Ok(())
        }
        Err(err) if err.code == IpcErrorCode::BudgetExceeded => {
            *remaining = 0;
            *truncated = true;
            Ok(())
        }
        Err(err) => Err(SessionError::new(
            SessionErrorCode::Internal,
            format!("output stream write failed: {err}"),
        )),
    }
}

/// Zero-host-`exec` Rust `ReplExecutor` driving `L4Kernel::eval_cell`
/// accounting, `TurnLease`, `RedactionStream`, bounded output (`LIVE-05`),
/// and cancellation.
struct SandboxReplExecutor {
    l4os: Option<LiveL4OsComponent>,
    cpython: Option<LiveCpythonGuest>,
    tracked_objects: u64,
    evals: u64,
    resets: u64,
    turn_output_remaining: u64,
    last_output_truncated: bool,
    last_turn_fuel_consumed: u64,
}

impl SandboxReplExecutor {
    fn new(l4os: Option<LiveL4OsComponent>) -> Self {
        Self {
            l4os,
            cpython: None,
            tracked_objects: 0,
            evals: 0,
            resets: 0,
            turn_output_remaining: DEFAULT_OUTPUT_LIMIT_BYTES,
            last_output_truncated: false,
            last_turn_fuel_consumed: 0,
        }
    }
}

impl ReplExecutor<SharedPatchFsHostBackend> for SandboxReplExecutor {
    fn eval(
        &mut self,
        gate: &mut UserSyscallGate<'_, SharedPatchFsHostBackend>,
        request: &EvalRequest,
    ) -> Result<CellExecutionOutcome, SessionError> {
        self.evals = self.evals.saturating_add(1);
        if gate.check_interrupt() {
            return Ok(CellExecutionOutcome::interrupted(
                "cell cancelled before sandbox execution",
            ));
        }
        let trimmed = request.code.trim();
        if trimmed.is_empty()
            || trimmed
                .lines()
                .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        {
            return Ok(CellExecutionOutcome::ok(None));
        }
        if trimmed == "__parru_l4os_probe__" {
            let Some(live) = &self.l4os else {
                return Ok(CellExecutionOutcome::exception(EvalException {
                    exception_type: "RuntimeError".to_owned(),
                    message: "l4-os-component.wasm is not attached".to_owned(),
                    frames: Vec::new(),
                    interrupted: false,
                }));
            };
            let report = live.probe(64).map_err(|err| {
                SessionError::new(
                    SessionErrorCode::Internal,
                    format!("l4-os probe failed: {err}"),
                )
            })?;
            let rendered = format!(
                "l4os_probe(task={}, active={}, intr_ok={}, checksum=0x{:x})",
                report.current_task,
                report.active_task_count,
                report.interrupt_toggled_ok,
                report.self_test_checksum
            );
            let line = format!("{rendered}\n");
            write_bounded_to_gate(
                gate,
                OutputKind::Stdout,
                line.as_bytes(),
                &mut self.turn_output_remaining,
                &mut self.last_output_truncated,
            )?;
            return Ok(CellExecutionOutcome::ok(Some(rendered)));
        }
        if let Some(guest) = &self.cpython {
            let outcome = guest
                .eval_cell_named(
                    request.cell_id,
                    &request.code,
                    request.filename.as_deref().unwrap_or("<cell>"),
                )
                .map_err(|err| {
                    SessionError::new(
                        SessionErrorCode::Internal,
                        format!("cpython guest eval failed: {err}"),
                    )
                })?;
            self.last_turn_fuel_consumed = outcome.fuel_consumed;
            if outcome.truncated {
                self.last_output_truncated = true;
            }
            write_bounded_to_gate(
                gate,
                OutputKind::Stdout,
                outcome.stdout.as_bytes(),
                &mut self.turn_output_remaining,
                &mut self.last_output_truncated,
            )?;
            write_bounded_to_gate(
                gate,
                OutputKind::Stderr,
                outcome.stderr.as_bytes(),
                &mut self.turn_output_remaining,
                &mut self.last_output_truncated,
            )?;
            if outcome.ok {
                let repr = if outcome.summary.is_empty() {
                    None
                } else {
                    Some(outcome.summary)
                };
                return Ok(CellExecutionOutcome::ok(repr));
            }
            let (exc_type, exc_msg) = match outcome.summary.split_once(": ") {
                Some((t, m)) => (t.to_owned(), m.to_owned()),
                None => ("RuntimeError".to_owned(), outcome.summary),
            };
            return Ok(CellExecutionOutcome::exception(EvalException {
                interrupted: exc_type == "KeyboardInterrupt",
                exception_type: exc_type,
                message: exc_msg,
                frames: Vec::new(),
            }));
        }
        // Fail closed: host Python exec()/eval() is strictly forbidden!
        write_bounded_to_gate(
            gate,
            OutputKind::Stderr,
            b"sandbox_not_ready: Phase H CPython 3.15.3 user-world Wasm64 component is not attached; host exec()/eval() is forbidden.\n",
            &mut self.turn_output_remaining,
            &mut self.last_output_truncated,
        )?;
        Ok(CellExecutionOutcome::exception(EvalException {
            exception_type: "NotImplementedError".to_owned(),
            message: "sandbox_not_ready: host exec()/eval() is forbidden; attach the CPython 3.15.3 Wasm64 guest component to evaluate Python code".to_owned(),
            frames: Vec::new(),
            interrupted: false,
        }))
    }

    fn complete(
        &self,
        _code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, SessionError> {
        Ok(CompletionResult {
            cursor_start: cursor_byte_offset,
            cursor_end: cursor_byte_offset,
            matches: Vec::new(),
        })
    }

    fn inspect(
        &self,
        expression: &str,
        _detail: InspectDetail,
    ) -> Result<InspectResult, SessionError> {
        Ok(InspectResult {
            found: false,
            name: expression.to_owned(),
            type_name: None,
            signature: None,
            docstring: None,
            source: None,
            shape_summary: None,
            module_name: None,
        })
    }

    fn reset(&mut self, options: &ResetOptions) -> Result<(), SessionError> {
        if let Some(guest) = &self.cpython {
            let reset = match guest {
                LiveCpythonGuest::Dylink(dynamic) if options.unload_dynamic_bundles => {
                    if !options.clear_namespace {
                        return Err(SessionError::new(
                            SessionErrorCode::InvalidInput,
                            "cannot unload dynamic bundles while retaining Python objects",
                        ));
                    }
                    dynamic.unload_and_reset()
                }
                _ => guest.reset_state(options.clear_namespace).map(|_| ()),
            };
            reset.map_err(|err| {
                SessionError::new(
                    SessionErrorCode::Internal,
                    format!("cpython guest reset failed: {err}"),
                )
            })?;
        }
        self.resets = self.resets.saturating_add(1);
        self.tracked_objects = 0;
        Ok(())
    }

    fn tracked_objects(&self) -> u64 {
        self.tracked_objects
    }
}

/// Toggleable TLS stack policy (`parru:net/tls-policy@0.3.0`).
#[pyclass(name = "PyTlsPolicy", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyTlsPolicy {
    pub(crate) inner: NetworkTlsPolicy,
}

impl PyTlsPolicy {
    fn from_rust(inner: NetworkTlsPolicy) -> Self {
        Self { inner }
    }
}

#[pymethods]
impl PyTlsPolicy {
    #[new]
    #[pyo3(signature = (
        mode = "disabled",
        allowed_hosts = None,
        allow_http_plaintext = false,
        use_native_roots = true,
        connect_timeout_ms = 10_000,
        request_timeout_ms = 30_000,
        custom_root_certs_der = None,
        max_redirects = 0,
        allow_loopback = false,
        allow_private_ips = false,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        mode: &str,
        allowed_hosts: Option<Vec<String>>,
        allow_http_plaintext: bool,
        use_native_roots: bool,
        connect_timeout_ms: u64,
        request_timeout_ms: u64,
        custom_root_certs_der: Option<Vec<Vec<u8>>>,
        max_redirects: u8,
        allow_loopback: bool,
        allow_private_ips: bool,
    ) -> PyResult<Self> {
        let parsed_mode =
            TlsStackMode::parse(mode).map_err(|err| PyValueError::new_err(err.message))?;
        let mut policy = match parsed_mode {
            TlsStackMode::Disabled => NetworkTlsPolicy::disabled(),
            TlsStackMode::HostRustls => NetworkTlsPolicy::host_rustls(),
            TlsStackMode::GuestOpenSsl => NetworkTlsPolicy::guest_openssl(),
            TlsStackMode::DualStack => NetworkTlsPolicy::dual_stack(),
        }
        .with_allow_http_plaintext(allow_http_plaintext)
        .with_native_roots(use_native_roots)
        .with_timeouts(connect_timeout_ms, request_timeout_ms)
        .with_allow_loopback(allow_loopback)
        .with_allow_private_ips(allow_private_ips);
        policy.max_redirects = max_redirects;
        if let Some(certs) = custom_root_certs_der {
            for der in certs {
                policy = policy.with_custom_root_der(der);
            }
        }
        if let Some(hosts) = allowed_hosts {
            for host in hosts {
                policy = policy
                    .allow_host(host)
                    .map_err(|err| PyValueError::new_err(err.message))?;
            }
        }
        Ok(Self { inner: policy })
    }

    #[staticmethod]
    pub fn disabled() -> Self {
        Self::from_rust(NetworkTlsPolicy::disabled())
    }

    #[staticmethod]
    #[pyo3(signature = (
        allowed_hosts = None,
        allow_http_plaintext = false,
        connect_timeout_ms = 10_000,
        request_timeout_ms = 30_000,
        max_redirects = 0,
        allow_loopback = false,
    ))]
    pub fn host_rustls(
        allowed_hosts: Option<Vec<String>>,
        allow_http_plaintext: bool,
        connect_timeout_ms: u64,
        request_timeout_ms: u64,
        max_redirects: u8,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "host_rustls",
            allowed_hosts,
            allow_http_plaintext,
            true,
            connect_timeout_ms,
            request_timeout_ms,
            None,
            max_redirects,
            allow_loopback,
            false,
        )
    }

    #[staticmethod]
    #[pyo3(signature = (allowed_hosts = None, allow_loopback = false))]
    pub fn guest_openssl(
        allowed_hosts: Option<Vec<String>>,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "guest_openssl",
            allowed_hosts,
            false,
            true,
            10_000,
            30_000,
            None,
            0,
            allow_loopback,
            false,
        )
    }

    #[staticmethod]
    #[pyo3(signature = (allowed_hosts = None, allow_http_plaintext = false, allow_loopback = false))]
    pub fn dual_stack(
        allowed_hosts: Option<Vec<String>>,
        allow_http_plaintext: bool,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "dual_stack",
            allowed_hosts,
            allow_http_plaintext,
            true,
            10_000,
            30_000,
            None,
            0,
            allow_loopback,
            false,
        )
    }

    #[getter]
    pub fn mode(&self) -> &'static str {
        self.inner.tls_mode.as_str()
    }

    #[getter]
    pub fn allowed_hosts(&self) -> Vec<String> {
        self.inner.allowed_hosts.iter().cloned().collect()
    }

    #[getter]
    pub fn allow_http_plaintext(&self) -> bool {
        self.inner.allow_http_plaintext
    }

    #[getter]
    pub fn max_redirects(&self) -> u8 {
        self.inner.max_redirects
    }

    #[getter]
    pub fn allow_loopback(&self) -> bool {
        self.inner.allow_loopback
    }

    #[getter]
    pub fn allow_private_ips(&self) -> bool {
        self.inner.allow_private_ips
    }

    pub fn allows_host_rustls(&self) -> bool {
        self.inner.allows_host_rustls()
    }

    pub fn allows_guest_openssl(&self) -> bool {
        self.inner.allows_guest_openssl()
    }

    pub fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let d = PyDict::new(py);
        d.set_item("mode", self.mode())?;
        d.set_item("allows_host_rustls", self.allows_host_rustls())?;
        d.set_item("allows_guest_openssl", self.allows_guest_openssl())?;
        d.set_item("allow_http_plaintext", self.allow_http_plaintext())?;
        d.set_item("allowed_hosts", self.allowed_hosts())?;
        d.set_item("max_redirects", self.max_redirects())?;
        d.set_item("allow_loopback", self.allow_loopback())?;
        d.set_item("allow_private_ips", self.allow_private_ips())?;
        Ok(d.unbind())
    }

    fn __repr__(&self) -> String {
        format!(
            "PyTlsPolicy(mode={:?}, hosts={:?}, plaintext={}, loopback={})",
            self.mode(),
            self.allowed_hosts(),
            self.allow_http_plaintext(),
            self.allow_loopback(),
        )
    }
}

/// Host-enforced dual-stack gRPC policy (`disabled`, `host_broker`, `guest_grpc_core`, `dual_stack`).
#[pyclass(name = "PyGrpcPolicy", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyGrpcPolicy {
    pub(crate) inner: NetworkGrpcPolicy,
}

impl PyGrpcPolicy {
    pub(crate) fn from_rust(inner: NetworkGrpcPolicy) -> Self {
        Self { inner }
    }
}

#[pymethods]
impl PyGrpcPolicy {
    #[new]
    #[pyo3(signature = (
        mode = "disabled",
        dual_default = "host_broker",
        allowed_hosts = None,
        allow_plaintext_h2c = false,
        use_native_roots = true,
        connect_timeout_ms = 10_000,
        request_timeout_ms = 30_000,
        allow_loopback = false,
        allow_private_ips = false,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        mode: &str,
        dual_default: &str,
        allowed_hosts: Option<Vec<String>>,
        allow_plaintext_h2c: bool,
        use_native_roots: bool,
        connect_timeout_ms: u64,
        request_timeout_ms: u64,
        allow_loopback: bool,
        allow_private_ips: bool,
    ) -> PyResult<Self> {
        let parsed_mode =
            GrpcStackMode::parse(mode).map_err(|err| PyValueError::new_err(err.message))?;
        let parsed_default = DualGrpcDefault::parse(dual_default)
            .map_err(|err| PyValueError::new_err(err.message))?;
        let mut policy = match parsed_mode {
            GrpcStackMode::Disabled => NetworkGrpcPolicy::disabled(),
            GrpcStackMode::HostBroker => NetworkGrpcPolicy::host_broker(),
            GrpcStackMode::GuestGrpcCore => NetworkGrpcPolicy::guest_grpc_core(),
            GrpcStackMode::DualStack => NetworkGrpcPolicy::dual_stack(),
        }
        .with_dual_default(parsed_default)
        .with_allow_plaintext_h2c(allow_plaintext_h2c)
        .with_native_roots(use_native_roots)
        .with_timeouts(connect_timeout_ms, request_timeout_ms)
        .with_allow_loopback(allow_loopback)
        .with_allow_private_ips(allow_private_ips);
        if let Some(hosts) = allowed_hosts {
            for host in hosts {
                policy = policy
                    .allow_host(host)
                    .map_err(|err| PyValueError::new_err(err.message))?;
            }
        }
        Ok(Self { inner: policy })
    }

    #[staticmethod]
    pub fn disabled() -> Self {
        Self::from_rust(NetworkGrpcPolicy::disabled())
    }

    #[staticmethod]
    #[pyo3(signature = (allowed_hosts = None, allow_plaintext_h2c = false, allow_loopback = false))]
    pub fn host_broker(
        allowed_hosts: Option<Vec<String>>,
        allow_plaintext_h2c: bool,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "host_broker",
            "host_broker",
            allowed_hosts,
            allow_plaintext_h2c,
            true,
            10_000,
            30_000,
            allow_loopback,
            false,
        )
    }

    #[staticmethod]
    #[pyo3(signature = (allowed_hosts = None, allow_plaintext_h2c = false, allow_loopback = false))]
    pub fn guest_grpc_core(
        allowed_hosts: Option<Vec<String>>,
        allow_plaintext_h2c: bool,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "guest_grpc_core",
            "guest_grpc_core",
            allowed_hosts,
            allow_plaintext_h2c,
            true,
            10_000,
            30_000,
            allow_loopback,
            false,
        )
    }

    #[staticmethod]
    #[pyo3(signature = (
        allowed_hosts = None,
        dual_default = "host_broker",
        allow_plaintext_h2c = false,
        allow_loopback = false,
    ))]
    pub fn dual_stack(
        allowed_hosts: Option<Vec<String>>,
        dual_default: &str,
        allow_plaintext_h2c: bool,
        allow_loopback: bool,
    ) -> PyResult<Self> {
        Self::new(
            "dual_stack",
            dual_default,
            allowed_hosts,
            allow_plaintext_h2c,
            true,
            10_000,
            30_000,
            allow_loopback,
            false,
        )
    }

    #[getter]
    pub fn mode(&self) -> &'static str {
        self.inner.mode.as_str()
    }

    #[getter]
    pub fn dual_default(&self) -> &'static str {
        self.inner.dual_default.as_str()
    }

    #[getter]
    pub fn effective_default(&self) -> &'static str {
        self.inner.effective_default_backend()
    }

    #[getter]
    pub fn allowed_hosts(&self) -> Vec<String> {
        self.inner.allowed_hosts.iter().cloned().collect()
    }

    #[getter]
    pub fn allow_plaintext_h2c(&self) -> bool {
        self.inner.allow_plaintext_h2c
    }

    #[getter]
    pub fn allow_loopback(&self) -> bool {
        self.inner.allow_loopback
    }

    #[getter]
    pub fn allow_private_ips(&self) -> bool {
        self.inner.allow_private_ips
    }

    pub fn allows_host_broker(&self) -> bool {
        self.inner.mode.allows_host_broker()
    }

    pub fn allows_guest_grpc_core(&self) -> bool {
        self.inner.mode.allows_guest_grpc_core()
    }

    pub fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let d = PyDict::new(py);
        d.set_item("mode", self.mode())?;
        d.set_item("dual_default", self.dual_default())?;
        d.set_item("effective_default", self.effective_default())?;
        d.set_item("allows_host_broker", self.allows_host_broker())?;
        d.set_item("allows_guest_grpc_core", self.allows_guest_grpc_core())?;
        d.set_item("allow_plaintext_h2c", self.allow_plaintext_h2c())?;
        d.set_item("allowed_hosts", self.allowed_hosts())?;
        d.set_item("allow_loopback", self.allow_loopback())?;
        d.set_item("allow_private_ips", self.allow_private_ips())?;
        Ok(d.unbind())
    }

    fn __repr__(&self) -> String {
        format!(
            "PyGrpcPolicy(mode={:?}, default={:?}, hosts={:?}, h2c={}, loopback={})",
            self.mode(),
            self.effective_default(),
            self.allowed_hosts(),
            self.allow_plaintext_h2c(),
            self.allow_loopback(),
        )
    }
}

/// Snapshot returned by [`PyHostKernel::l4os_probe`].
#[pyclass(name = "PyL4OsProbeReport", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyL4OsProbeReport {
    #[pyo3(get)]
    pub current_task: u64,
    #[pyo3(get)]
    pub active_task_count: u32,
    #[pyo3(get)]
    pub interrupt_toggled_ok: bool,
    #[pyo3(get)]
    pub monotonic_now_ns: u64,
    #[pyo3(get)]
    pub hash_seed_xor: u64,
    #[pyo3(get)]
    pub self_test_checksum: u64,
}

impl From<L4OsProbeReport> for PyL4OsProbeReport {
    fn from(r: L4OsProbeReport) -> Self {
        Self {
            current_task: r.current_task,
            active_task_count: r.active_task_count,
            interrupt_toggled_ok: r.interrupt_toggled_ok,
            monotonic_now_ns: r.monotonic_now_ns,
            hash_seed_xor: r.hash_seed_xor,
            self_test_checksum: r.self_test_checksum,
        }
    }
}

struct KernelState {
    kernel: Option<L4Kernel<SharedPatchFsHostBackend>>,
    sessions: WarmSessionRegistry,
    session_id_parsed: SessionId,
    l4os: Option<LiveL4OsComponent>,
    executor: SandboxReplExecutor,
    shared_patchfs: Option<Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>>,
    session_id: String,
    cell_counter: u64,
    truncated_cell_count: u64,
    turns_cancelled: u64,
    reset_count: u64,
    total_fuel_consumed: u64,
    total_output_bytes: u64,
    output_limit_bytes: u64,
    last_output_truncated: bool,
    allowed_bundles: Vec<String>,
    tls_policy: NetworkTlsPolicy,
    /// Declared last so `kernel`, `executor`, and `shared_patchfs` drop PatchFS handles before temp dir removal.
    _ephemeral_pfs_guard: Option<Arc<StandbyDirGuard>>,
}

/// GIL-released Python `3.15.3+` handle over a live unified Rust `L4Kernel`
/// sharing ONE single `Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>` with
/// `PyPatchFs` and the attached `PyCpythonGuest` (`LIVE-04`).
#[pyclass(name = "PyHostKernel", frozen)]
pub struct PyHostKernel {
    // The kernel can require 128-byte alignment, beyond CPython's object allocator.
    // Let Rust allocate the state and keep only the pointer in the Python object.
    state: Box<Mutex<KernelState>>,
    cancel_guest: Arc<Mutex<Option<LiveCpythonGuest>>>,
    closed: Arc<AtomicBool>,
    session_id: String,
    tls_policy: NetworkTlsPolicy,
    shared_patchfs: Mutex<Option<SharedDuckDbEngine>>,
    output_limit_bytes: AtomicU64,
    l4os_attached: AtomicBool,
}

impl PyHostKernel {
    fn try_lock_state(&self) -> PyResult<std::sync::MutexGuard<'_, KernelState>> {
        match self.state.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(err)) => Ok(err.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err(WarmSessionError::new_err(
                "HostKernel is busy evaluating a cell; cannot re-enter from a host callback",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_kernel_inner(
        patchfs_root: Option<PathBuf>,
        channel_name: String,
        session_id: Option<String>,
        vault: Arc<SecretVault>,
        allowed_bundles: Vec<String>,
        tls_policy: NetworkTlsPolicy,
        l4os_component_path: Option<PathBuf>,
        max_sessions: usize,
        output_limit_bytes: u64,
        shared_in: Option<SharedDuckDbWorkspace>,
        durability: PatchFsDurability,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<KernelState> {
        let (shared_patchfs, ch_info, ephemeral_guard) = match shared_in {
            Some((existing, guard)) => {
                let ch = resolve_or_create_channel_info(&existing, &channel_name)
                    .map_err(WarmSessionError::new_err)?;
                (existing, ch, guard)
            }
            None => open_or_checkout_shared_patchfs(
                patchfs_root,
                &channel_name,
                durability,
                max_workspace_bytes,
                "parru-pfs-ephem",
            )
            .map_err(WarmSessionError::new_err)?,
        };

        let backend = SharedPatchFsHostBackend::new(
            Arc::clone(&shared_patchfs),
            ch_info.token.clone(),
            Arc::clone(&vault),
            tls_policy.clone(),
            BundleRegistry::new(DEFAULT_BUNDLE_MEM_CEILING)
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?,
            output_limit_bytes,
        )
        .map_err(|err| WarmSessionError::new_err(err.message))?;

        let sessions = WarmSessionRegistry::new(max_sessions.max(1))
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        let binding = if ch_info.access == OsAccessMode::ReadOnly {
            ChannelBinding::read_only(ch_info.name.clone())
        } else {
            ChannelBinding::writable(ch_info.name.clone())
        }
        .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        let mut sess_cfg = SessionConfig::new(binding, SessionClientKind::PythonSdk);
        for b in &allowed_bundles {
            sess_cfg = sess_cfg
                .allow_bundle(b)
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        }
        let parsed_id = match session_id {
            Some(raw) => {
                SessionId::parse(&raw).map_err(|err| WarmSessionError::new_err(err.to_string()))?
            }
            None => SessionId::generate(),
        };
        let created = sessions
            .create_session_with_id(parsed_id.clone(), sess_cfg, vault.redactor())
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;

        let kernel_cfg = L4KernelConfig {
            max_output_bytes: output_limit_bytes,
            ..L4KernelConfig::default()
        };
        let mut kernel = L4Kernel::boot(backend, kernel_cfg).map_err(|err| {
            let _ = sessions.close_session(&created.session_id);
            WarmSessionError::new_err(err.to_string())
        })?;
        if let Err(err) = kernel.bind_default_channel(CompartmentId::USER_SPACE) {
            let _ = sessions.close_session(&created.session_id);
            return Err(WarmSessionError::new_err(err.to_string()));
        }

        let l4os = match l4os_component_path {
            Some(path) => {
                let rt = ComponentRuntime::new().map_err(WarmSessionError::new_err)?;
                Some(
                    rt.instantiate_file(&path)
                        .map_err(WarmSessionError::new_err)?,
                )
            }
            None => None,
        };
        let sid = created.session_id.as_str().to_owned();
        let executor = SandboxReplExecutor::new(l4os.clone());
        Ok(KernelState {
            kernel: Some(kernel),
            sessions,
            session_id_parsed: created.session_id,
            l4os,
            executor,
            shared_patchfs: Some(shared_patchfs),
            session_id: sid,
            cell_counter: 0,
            truncated_cell_count: 0,
            turns_cancelled: 0,
            reset_count: 0,
            total_fuel_consumed: 0,
            total_output_bytes: 0,
            output_limit_bytes,
            last_output_truncated: false,
            allowed_bundles,
            tls_policy,
            _ephemeral_pfs_guard: ephemeral_guard,
        })
    }
}

#[pymethods]
impl PyHostKernel {
    #[staticmethod]
    #[pyo3(signature = (
        patchfs_root = None,
        channel_name = "main",
        session_id = None,
        vault = None,
        allowed_bundles = None,
        tls_policy = None,
        l4os_component_path = None,
        max_sessions = 16,
        output_limit_bytes = DEFAULT_OUTPUT_LIMIT_BYTES,
        patchfs = None,
        durability = "strict",
        max_workspace_bytes = Some(DEFAULT_MAX_WORKSPACE_BYTES),
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn boot(
        py: Python<'_>,
        patchfs_root: Option<PathBuf>,
        channel_name: &str,
        session_id: Option<String>,
        vault: Option<&PySecretVault>,
        allowed_bundles: Option<Vec<String>>,
        tls_policy: Option<PyTlsPolicy>,
        l4os_component_path: Option<PathBuf>,
        max_sessions: usize,
        output_limit_bytes: u64,
        patchfs: Option<&PyPatchFs>,
        durability: &str,
        max_workspace_bytes: Option<u64>,
    ) -> PyResult<Self> {
        let parsed_durability = parse_durability(durability)?;
        let shared_in = match patchfs {
            Some(pf) => Some(pf.shared_duckdb().ok_or_else(|| {
                PyValueError::new_err(
                    "PyHostKernel requires a DuckDB-backed PyPatchFs for shared_patchfs",
                )
            })?),
            None => None,
        };
        let vault_arc = match vault {
            Some(v) => v.vault_arc(),
            None => Arc::new(
                SecretVault::empty("dev")
                    .map_err(|err| WarmSessionError::new_err(err.to_string()))?,
            ),
        };
        let ch_name = channel_name.to_owned();
        let bundles = allowed_bundles.unwrap_or_default();
        let tls = tls_policy
            .map(|p| p.inner)
            .unwrap_or_else(NetworkTlsPolicy::disabled);
        let state = py.detach(move || {
            Self::open_kernel_inner(
                patchfs_root,
                ch_name,
                session_id,
                vault_arc,
                bundles,
                tls,
                l4os_component_path,
                max_sessions,
                output_limit_bytes,
                shared_in,
                parsed_durability,
                max_workspace_bytes,
            )
        })?;
        let sid = state.session_id.clone();
        let tls_snapshot = state.tls_policy.clone();
        let shared_snapshot = state.shared_patchfs.clone();
        let limit_snapshot = state.output_limit_bytes;
        let l4os_snapshot = state.l4os.is_some();
        Ok(Self {
            state: Box::new(Mutex::new(state)),
            cancel_guest: Arc::new(Mutex::new(None)),
            closed: Arc::new(AtomicBool::new(false)),
            session_id: sid,
            tls_policy: tls_snapshot,
            shared_patchfs: Mutex::new(shared_snapshot),
            output_limit_bytes: AtomicU64::new(limit_snapshot),
            l4os_attached: AtomicBool::new(l4os_snapshot),
        })
    }

    #[getter]
    pub fn session_id(&self) -> String {
        self.session_id.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Return a `PyPatchFs` handle sharing this kernel's single unified
    /// `Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>` (`LIVE-04`).
    pub fn patchfs(&self, py: Python<'_>) -> PyResult<PyPatchFs> {
        let (shared, guard) = py.detach(|| -> PyResult<_> {
            let st = self.try_lock_state()?;
            let shared = st
                .shared_patchfs
                .as_ref()
                .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
            Ok((Arc::clone(shared), st._ephemeral_pfs_guard.clone()))
        })?;
        Ok(PyPatchFs::from_shared_duckdb(
            shared,
            BackendKind::DuckDb,
            guard,
        ))
    }

    #[getter]
    pub fn durability(&self, py: Python<'_>) -> PyResult<&'static str> {
        let shared = lock_unpoisoned(&self.shared_patchfs)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        Ok(py.detach(move || lock_unpoisoned(&shared).durability_mode().as_str()))
    }

    pub fn set_durability(&self, py: Python<'_>, durability: &str) -> PyResult<()> {
        let mode = parse_durability(durability)?;
        let shared = lock_unpoisoned(&self.shared_patchfs)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        py.detach(move || lock_unpoisoned(&shared).set_durability_mode(mode));
        Ok(())
    }

    #[getter]
    pub fn max_workspace_bytes(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        let shared = lock_unpoisoned(&self.shared_patchfs)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        Ok(py.detach(move || lock_unpoisoned(&shared).max_workspace_bytes()))
    }

    pub fn set_max_workspace_bytes(&self, py: Python<'_>, max_bytes: Option<u64>) -> PyResult<()> {
        let shared = lock_unpoisoned(&self.shared_patchfs)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        py.detach(move || lock_unpoisoned(&shared).set_max_workspace_bytes(max_bytes));
        Ok(())
    }

    #[getter]
    pub fn workspace_used_bytes(&self, py: Python<'_>) -> PyResult<u64> {
        let shared = lock_unpoisoned(&self.shared_patchfs)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        Ok(py.detach(move || lock_unpoisoned(&shared).workspace_used_bytes()))
    }

    #[getter]
    pub fn output_limit_bytes(&self) -> PyResult<u64> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        Ok(self.output_limit_bytes.load(Ordering::Acquire))
    }

    pub fn set_output_limit_bytes(&self, py: Python<'_>, limit_bytes: u64) -> PyResult<()> {
        py.detach(move || {
            let mut st = self.try_lock_state()?;
            if st.kernel.is_none() {
                return Err(WarmSessionError::new_err("HostKernel is closed"));
            }
            st.output_limit_bytes = limit_bytes;
            self.output_limit_bytes
                .store(limit_bytes, Ordering::Release);
            Ok(())
        })
    }

    pub fn l4os_component_attached(&self, _py: Python<'_>) -> bool {
        self.l4os_attached.load(Ordering::Acquire)
    }

    pub fn tls_policy(&self) -> PyTlsPolicy {
        PyTlsPolicy::from_rust(self.tls_policy.clone())
    }

    pub fn attach_l4os_component(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        let live = py.detach(move || {
            let rt = ComponentRuntime::new().map_err(WarmSessionError::new_err)?;
            rt.instantiate_file(&path)
                .map_err(WarmSessionError::new_err)
        })?;
        let mut st = self.try_lock_state()?;
        if st.kernel.is_none() {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        st.l4os = Some(live.clone());
        st.executor.l4os = Some(live);
        self.l4os_attached.store(true, Ordering::Release);
        Ok(())
    }

    #[pyo3(signature = (payload_len = 64))]
    pub fn l4os_probe(&self, py: Python<'_>, payload_len: u32) -> PyResult<PyL4OsProbeReport> {
        let live = {
            let st = self.try_lock_state()?;
            if st.kernel.is_none() {
                return Err(WarmSessionError::new_err("HostKernel is closed"));
            }
            st.l4os
                .clone()
                .ok_or_else(|| WarmSessionError::new_err("l4-os-component.wasm is not attached"))?
        };
        let report = py
            .detach(move || live.probe(payload_len))
            .map_err(WarmSessionError::new_err)?;
        Ok(report.into())
    }

    pub fn channel_info(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let info = py.detach(|| -> PyResult<_> {
            let st = self.try_lock_state()?;
            let kernel = st
                .kernel
                .as_ref()
                .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
            let shared = st
                .shared_patchfs
                .as_ref()
                .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
            let token = kernel.host().default_channel_token();
            lock_unpoisoned(shared)
                .get_channel_by_token(token)
                .map_err(|err| WarmSessionError::new_err(err.to_string()))
        })?;
        channel_info_to_dict(py, &info)
    }

    pub fn list_channels(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        let channels = py.detach(|| -> PyResult<_> {
            let st = self.try_lock_state()?;
            if st.kernel.is_none() {
                return Err(WarmSessionError::new_err("HostKernel is closed"));
            }
            let shared = st
                .shared_patchfs
                .as_ref()
                .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
            lock_unpoisoned(shared)
                .list_channels()
                .map_err(|err| WarmSessionError::new_err(err.to_string()))
        })?;
        let list = PyList::empty(py);
        for info in &channels {
            list.append(channel_info_to_dict(py, info)?)?;
        }
        Ok(list.unbind())
    }

    #[pyo3(signature = (parent_channel, new_name, read_only = false))]
    pub fn fork_channel(
        &self,
        py: Python<'_>,
        parent_channel: &str,
        new_name: &str,
        read_only: bool,
    ) -> PyResult<Py<PyDict>> {
        let st = self.try_lock_state()?;
        if st.kernel.is_none() {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        let shared = st
            .shared_patchfs
            .as_ref()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        let mut pfs = lock_unpoisoned(shared);
        let all = pfs
            .list_channels()
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        let parent = all
            .into_iter()
            .find(|c| c.name == parent_channel || c.token == parent_channel)
            .ok_or_else(|| {
                WarmSessionError::new_err(format!("unknown parent channel {parent_channel:?}"))
            })?;
        let access = if read_only {
            OsAccessMode::ReadOnly
        } else {
            OsAccessMode::ReadWrite
        };
        let info = pfs
            .fork_channel(parent.id, new_name, access)
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        channel_info_to_dict(py, &info)
    }

    pub fn rebind_channel(
        &self,
        py: Python<'_>,
        channel_name_or_token: &str,
    ) -> PyResult<Py<PyDict>> {
        let mut st = self.try_lock_state()?;
        let KernelState {
            kernel,
            sessions,
            session_id_parsed,
            executor,
            shared_patchfs,
            ..
        } = &mut *st;
        let kernel = kernel
            .as_mut()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        let shared = shared_patchfs
            .as_ref()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;

        let (prev_info, target) = {
            let pfs = lock_unpoisoned(shared);
            let prev_token = kernel.host().default_channel_token().to_owned();
            let prev_info = pfs
                .get_channel_by_token(&prev_token)
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
            let all = pfs
                .list_channels()
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
            let target = all
                .into_iter()
                .find(|c| c.name == channel_name_or_token || c.token == channel_name_or_token)
                .ok_or_else(|| {
                    WarmSessionError::new_err(format!("unknown channel {channel_name_or_token:?}"))
                })?;
            (prev_info, target)
        };

        let binding = if target.access == OsAccessMode::ReadOnly {
            ChannelBinding::read_only(target.name.clone())
        } else {
            ChannelBinding::writable(target.name.clone())
        }
        .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        let prev_binding = if prev_info.access == OsAccessMode::ReadOnly {
            ChannelBinding::read_only(prev_info.name.clone())
        } else {
            ChannelBinding::writable(prev_info.name.clone())
        }
        .map_err(|err| WarmSessionError::new_err(err.to_string()))?;

        // 1. Rebind L4Kernel channel capability + default token.
        kernel
            .bind_channel(CompartmentId::USER_SPACE, &target.token)
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        if let Err(err) = kernel.host_mut().set_default_channel_token(&target.token) {
            let _ = kernel.bind_channel(CompartmentId::USER_SPACE, &prev_info.token);
            return Err(WarmSessionError::new_err(err.to_string()));
        }

        // 2. Rebind WarmSessionRegistry.
        if let Err(err) = sessions.rebind_channel(session_id_parsed, binding) {
            let _ = kernel
                .host_mut()
                .set_default_channel_token(&prev_info.token);
            let _ = kernel.bind_channel(CompartmentId::USER_SPACE, &prev_info.token);
            return Err(WarmSessionError::new_err(err.to_string()));
        }

        // 3. Rebind attached live CPython/dylink guest onto the exact same channel (`LIVE-04`)!
        if let Some(guest) = &executor.cpython
            && let Err(err) = guest.rebind_channel(target.id, target.name.clone())
        {
            let _ = sessions.rebind_channel(session_id_parsed, prev_binding);
            let _ = kernel
                .host_mut()
                .set_default_channel_token(&prev_info.token);
            let _ = kernel.bind_channel(CompartmentId::USER_SPACE, &prev_info.token);
            return Err(WarmSessionError::new_err(err));
        }

        channel_info_to_dict(py, &target)
    }

    #[pyo3(signature = (code, store_history = true, silent = false, filename = None))]
    pub fn eval_cell(
        &self,
        py: Python<'_>,
        code: String,
        store_history: bool,
        silent: bool,
        filename: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let code_owned = code;
        let (response, stdout, stderr, fuel_consumed, truncated) =
            py.detach(move || -> PyResult<_> {
                let mut st = lock_unpoisoned(&self.state);
                let KernelState {
                    kernel,
                    sessions,
                    session_id_parsed,
                    executor,
                    cell_counter,
                    truncated_cell_count,
                    turns_cancelled,
                    total_fuel_consumed,
                    total_output_bytes,
                    output_limit_bytes,
                    last_output_truncated,
                    ..
                } = &mut *st;
                let kernel = kernel
                    .as_mut()
                    .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
                *cell_counter = cell_counter.saturating_add(1);
                let cell_id = *cell_counter;

                let turn_limits = RunLimits {
                    output_bytes_total: usize::try_from(*output_limit_bytes).unwrap_or(usize::MAX),
                    ..RunLimits::default()
                };
                let lease = sessions
                    .begin_turn(session_id_parsed, Some(turn_limits), None)
                    .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
                let limit_u64 = *output_limit_bytes;
                kernel.reset_turn_output_budget(Some(limit_u64));
                kernel.host_mut().reset_cancel_token();
                kernel.host_mut().output_mut().begin_turn(limit_u64);
                executor.turn_output_remaining = limit_u64;
                executor.last_output_truncated = false;
                executor.last_turn_fuel_consumed = 0;

                let req = EvalRequest {
                    cell_id,
                    code: code_owned,
                    filename,
                    channel_token: None,
                    store_history,
                    silent,
                };
                let eval_res = kernel.eval_cell(executor, req);
                let (stdout, stderr, displays, output_budget) =
                    kernel.host_mut().output_mut().finish_turn();
                let fuel = kernel
                    .last_cell_fuel_consumed()
                    .saturating_add(executor.last_turn_fuel_consumed);
                let turn_output_bytes = stdout.len()
                    + stderr.len()
                    + displays
                        .iter()
                        .map(|d| d.items.iter().map(|i| i.data.len()).sum::<usize>())
                        .sum::<usize>();
                let truncated = executor.last_output_truncated || output_budget.truncated;

                match eval_res {
                    Ok(response) => {
                        *last_output_truncated = truncated;
                        if truncated {
                            *truncated_cell_count = truncated_cell_count.saturating_add(1);
                        }
                        let outcome = if response.cancelled {
                            *turns_cancelled = turns_cancelled.saturating_add(1);
                            TurnOutcome::CancelledNonDestructive {
                                fuel_consumed: fuel,
                                output_bytes: turn_output_bytes,
                            }
                        } else {
                            TurnOutcome::Completed {
                                fuel_consumed: fuel,
                                output_bytes: turn_output_bytes,
                            }
                        };
                        let _ = lease
                            .complete(outcome)
                            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
                        *total_fuel_consumed = total_fuel_consumed.saturating_add(fuel);
                        *total_output_bytes =
                            total_output_bytes.saturating_add((stdout.len() + stderr.len()) as u64);
                        Ok((response, stdout, stderr, fuel, truncated))
                    }
                    Err(session_err) => {
                        match session_err.code {
                            SessionErrorCode::MemoryExhausted => {
                                let _ = lease.complete(TurnOutcome::HardLimitTripped {
                                    kind: RunFailureKind::MemoryLimitExceeded,
                                    fuel_consumed: fuel,
                                    output_bytes: turn_output_bytes,
                                });
                            }
                            SessionErrorCode::Cancelled => {
                                let _ = lease.complete(TurnOutcome::CancelledNonDestructive {
                                    fuel_consumed: fuel,
                                    output_bytes: turn_output_bytes,
                                });
                            }
                            _ => drop(lease),
                        }
                        let code = match session_err.code {
                            SessionErrorCode::Busy => "busy",
                            SessionErrorCode::InvalidInput => "invalid_input",
                            SessionErrorCode::NotInitialized => "not_initialized",
                            SessionErrorCode::Cancelled => "cancelled",
                            SessionErrorCode::MemoryExhausted => "memory_exhausted",
                            SessionErrorCode::Internal => "internal",
                        };
                        Err(WarmSessionError::new_err((code, session_err.message)))
                    }
                }
            })?;

        let d = PyDict::new(py);
        d.set_item("cell_id", response.cell_id)?;
        d.set_item("succeeded", response.succeeded)?;
        d.set_item("execution_count", response.execution_count)?;
        d.set_item("result_repr", response.result_repr)?;
        d.set_item("stdout", String::from_utf8_lossy(&stdout).into_owned())?;
        d.set_item("stderr", String::from_utf8_lossy(&stderr).into_owned())?;
        d.set_item("cancelled", response.cancelled)?;
        d.set_item("truncated", truncated)?;
        d.set_item("elapsed_ns", response.elapsed_ns)?;
        d.set_item("fuel_consumed", fuel_consumed)?;
        if let Some(exc) = response.exception {
            d.set_item("exception_type", exc.exception_type)?;
            d.set_item("exception_message", exc.message)?;
            d.set_item("exception_interrupted", exc.interrupted)?;
        } else {
            d.set_item("exception_type", py.None())?;
            d.set_item("exception_message", py.None())?;
            d.set_item("exception_interrupted", false)?;
        }
        Ok(d.unbind())
    }

    /// Never wait for the Store or kernel mutex from this out-of-band path.
    pub fn active_cell_id(&self) -> Option<u64> {
        lock_unpoisoned(&self.cancel_guest)
            .as_ref()
            .and_then(LiveCpythonGuest::active_cell_id)
    }

    #[pyo3(signature = (cell_id = None))]
    pub fn cancel(&self, cell_id: Option<u64>) -> PyResult<&'static str> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        let guest = lock_unpoisoned(&self.cancel_guest).clone();
        Ok(guest.map_or("no_active_cell", |guest| {
            guest.cancel_cell(cell_id).as_str()
        }))
    }

    pub fn interrupt(&self, cell_id: u64, grace_ms: u64) -> PyResult<&'static str> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        let guest = lock_unpoisoned(&self.cancel_guest).clone();
        Ok(guest.map_or("no_active_cell", |guest| {
            guest
                .interrupt_cell(cell_id, Duration::from_millis(grace_ms))
                .as_str()
        }))
    }

    #[pyo3(signature = (clear_namespace = true, clear_history = false, run_gc = true, unload_dynamic_bundles = false))]
    pub fn reset_state(
        &self,
        clear_namespace: bool,
        clear_history: bool,
        run_gc: bool,
        unload_dynamic_bundles: bool,
    ) -> PyResult<()> {
        let mut st = self.try_lock_state()?;
        let KernelState {
            kernel,
            sessions,
            session_id_parsed,
            executor,
            reset_count,
            last_output_truncated,
            ..
        } = &mut *st;
        let kernel = kernel
            .as_mut()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        let opts = ResetOptions {
            clear_namespace,
            clear_history,
            run_gc,
            unload_dynamic_bundles,
        };
        kernel
            .reset_state(executor, opts)
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        sessions
            .reset_session(session_id_parsed)
            .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        for name in kernel.telemetry(0).loaded_bundles {
            sessions
                .attach_bundle(session_id_parsed, &name)
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?;
        }
        executor.last_output_truncated = false;
        *last_output_truncated = false;
        *reset_count = reset_count.saturating_add(1);
        Ok(())
    }

    pub fn list_bundles(&self) -> PyResult<(Vec<String>, Vec<String>)> {
        let st = self.try_lock_state()?;
        let kernel = st
            .kernel
            .as_ref()
            .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
        let loaded = kernel.telemetry(0).loaded_bundles;
        Ok((st.allowed_bundles.clone(), loaded))
    }

    pub fn telemetry(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let (
            session_id,
            tel,
            turns_cancelled,
            reset_count,
            total_fuel_consumed,
            total_output_bytes,
            last_output_truncated,
            truncated_cell_count,
            allowed_bundles,
            tls_mode,
            l4os_attached,
            guest_opt,
        ) = {
            let st = self.try_lock_state()?;
            let kernel = st
                .kernel
                .as_ref()
                .ok_or_else(|| WarmSessionError::new_err("HostKernel is closed"))?;
            let tel = kernel.telemetry(st.executor.tracked_objects);
            (
                st.session_id.clone(),
                tel,
                st.turns_cancelled,
                st.reset_count,
                st.total_fuel_consumed,
                st.total_output_bytes,
                st.last_output_truncated,
                st.truncated_cell_count,
                st.allowed_bundles.clone(),
                st.tls_policy.tls_mode.as_str(),
                st.l4os.is_some(),
                st.executor.cpython.clone(),
            )
        };

        let guest_tel = match guest_opt {
            Some(guest) => Some(
                py.detach(move || guest.telemetry())
                    .map_err(WarmSessionError::new_err)?,
            ),
            None => None,
        };

        let arenas = PyList::empty(py);
        for a in tel.l4_arenas {
            let ad = PyDict::new(py);
            ad.set_item("name", a.name)?;
            ad.set_item("allocated_bytes", a.allocated_bytes)?;
            ad.set_item("capacity_bytes", a.capacity_bytes)?;
            ad.set_item("peak_bytes", a.peak_bytes)?;
            ad.set_item("live_allocations", a.live_allocations)?;
            arenas.append(ad)?;
        }

        let store_generation = guest_tel.as_ref().map_or(0, |t| t.store_generation);
        let (
            linear_memory_bytes,
            linear_memory_limit_bytes,
            peak_linear_memory_bytes,
            output_truncated,
            fuel_enabled,
            turn_timeout_ms,
            effective_total_fuel_consumed,
        ) = match guest_tel {
            Some(gt) => (
                gt.linear_memory_bytes,
                gt.linear_memory_limit_bytes,
                gt.peak_linear_memory_bytes,
                // Authoritatively reflects the latest completed session cell
                // (comment-only and empty cells reset `last_output_truncated`
                // to `false` even when CPython guest evaluation was skipped).
                last_output_truncated,
                gt.fuel_enabled,
                gt.turn_timeout_ms,
                gt.total_fuel_consumed.max(total_fuel_consumed),
            ),
            None => (
                tel.linear_memory_bytes,
                DEFAULT_LINEAR_MEMORY_LIMIT_BYTES as u64,
                tel.linear_memory_bytes,
                last_output_truncated,
                false,
                DEFAULT_TURN_TIMEOUT_MS,
                total_fuel_consumed,
            ),
        };

        let d = PyDict::new(py);
        d.set_item("session_id", session_id)?;
        d.set_item("warm_store_uptime_ns", tel.warm_store_uptime_ns)?;
        d.set_item("cells_executed", tel.cells_executed)?;
        d.set_item("turns_cancelled", turns_cancelled)?;
        d.set_item("reset_count", reset_count)?;
        d.set_item("active_coop_tasks", tel.active_coop_tasks)?;
        d.set_item("total_fuel_consumed", effective_total_fuel_consumed)?;
        d.set_item("total_output_bytes", total_output_bytes)?;
        d.set_item("linear_memory_bytes", linear_memory_bytes)?;
        d.set_item("linear_memory_limit_bytes", linear_memory_limit_bytes)?;
        d.set_item("peak_linear_memory_bytes", peak_linear_memory_bytes)?;
        d.set_item("output_truncated", output_truncated)?;
        d.set_item("truncated_cell_count", truncated_cell_count)?;
        d.set_item("store_generation", store_generation)?;
        d.set_item("fuel_enabled", fuel_enabled)?;
        d.set_item("turn_timeout_ms", turn_timeout_ms)?;
        d.set_item("allowed_bundles", allowed_bundles)?;
        d.set_item("loaded_bundles", tel.loaded_bundles)?;
        d.set_item("cpython_objects_tracked", tel.cpython_objects_tracked)?;
        d.set_item("l4_arenas", arenas)?;
        d.set_item("tls_mode", tls_mode)?;
        d.set_item("l4os_component_attached", l4os_attached)?;
        Ok(d.unbind())
    }

    pub fn attach_cpython_guest(&self, guest: &PyCpythonGuest) -> PyResult<()> {
        let g = lock_unpoisoned(&guest.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let mut st = self.try_lock_state()?;
        if st.kernel.is_none() {
            return Err(WarmSessionError::new_err("HostKernel is closed"));
        }
        st.executor.cpython = Some(g.clone());
        *lock_unpoisoned(&self.cancel_guest) = Some(g);
        Ok(())
    }

    pub fn close(&self, py: Python<'_>) {
        self.closed.store(true, Ordering::Release);
        self.l4os_attached.store(false, Ordering::Release);
        *lock_unpoisoned(&self.cancel_guest) = None;
        *lock_unpoisoned(&self.shared_patchfs) = None;
        py.detach(|| {
            let mut st = lock_unpoisoned(&self.state);
            let _ = st.sessions.close_session(&st.session_id_parsed);
            st.kernel = None;
            st.l4os = None;
            st.executor.l4os = None;
            st.executor.cpython = None;
            st.shared_patchfs = None;
            st._ephemeral_pfs_guard = None;
        });
    }

    fn __repr__(&self) -> String {
        let closed = self.closed.load(Ordering::Acquire);
        let cpython_attached = lock_unpoisoned(&self.cancel_guest).is_some();
        format!(
            "PyHostKernel(session_id={:?}, closed={}, tls_mode={:?}, cpython_attached={})",
            self.session_id,
            closed,
            self.tls_policy.tls_mode.as_str(),
            cpython_attached,
        )
    }
}

/// Thread-safe, GIL-released wrapper over `WarmEnginePool` (zero `.cwasm` deserialization).
#[pyclass(name = "PyWarmEnginePool", frozen)]
pub struct PyWarmEnginePool {
    inner: WarmEnginePool,
}

#[pymethods]
impl PyWarmEnginePool {
    #[new]
    #[pyo3(signature = (allow_scientific_v128 = false, consume_fuel = false, backing_capacity_bytes = None))]
    fn new(
        allow_scientific_v128: bool,
        consume_fuel: bool,
        backing_capacity_bytes: Option<usize>,
    ) -> PyResult<Self> {
        let policy = if allow_scientific_v128 {
            EngineIsaPolicy::scientific_bundle_opt_in()
        } else {
            EngineIsaPolicy::core_strict()
        };
        let inner = WarmEnginePool::new_with_backing(policy, consume_fuel, backing_capacity_bytes)
            .map_err(WarmSessionError::new_err)?;
        // Only the Python host checks out standby workspaces. Compiling an
        // unrelated Rust component should not start a background database.
        PatchFsStandbyPool::global().warm_up();
        Ok(Self { inner })
    }

    #[getter]
    pub fn consume_fuel(&self) -> bool {
        self.inner.consume_fuel()
    }

    pub fn stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let st = self.inner.stats();
        let d = PyDict::new(py);
        d.set_item("cache_hits", st.cache_hits)?;
        d.set_item("cache_misses", st.cache_misses)?;
        d.set_item("cached_components", st.cached_components)?;
        d.set_item("total_instantiations", st.total_instantiations)?;
        d.set_item("last_compile_us", st.last_compile_us)?;
        d.set_item("last_instantiate_us", st.last_instantiate_us)?;
        d.set_item(
            "cwasm_deserialization_enabled",
            st.cwasm_deserialization_enabled,
        )?;
        d.set_item("consume_fuel", self.inner.consume_fuel())?;
        d.set_item(
            "backing_capacity_bytes",
            self.inner.backing_capacity_bytes(),
        )?;
        Ok(d.unbind())
    }

    #[pyo3(signature = (
        wasm_path,
        patchfs_dir = None,
        stdlib_zip_path = None,
        channel = "main",
        vault = None,
        turn_fuel = None,
        scientific_site_zip_path = None,
        dylink_manifest_path = None,
        allowed_bundles = None,
        auto_link_bundles = false,
        patchfs = None,
        durability = "strict",
        max_workspace_bytes = Some(DEFAULT_MAX_WORKSPACE_BYTES),
        memory_limit_bytes = None,
        turn_timeout_ms = Some(DEFAULT_TURN_TIMEOUT_MS),
        max_output_bytes = DEFAULT_MAX_OUTPUT_BYTES,
        allow_unsigned_guest_dlopen = false,
        max_host_objects = None,
        max_callback_streams = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_cpython(
        &self,
        py: Python<'_>,
        wasm_path: &str,
        patchfs_dir: Option<&str>,
        stdlib_zip_path: Option<&str>,
        channel: &str,
        vault: Option<&PySecretVault>,
        turn_fuel: Option<u64>,
        scientific_site_zip_path: Option<&str>,
        dylink_manifest_path: Option<&str>,
        allowed_bundles: Option<Vec<String>>,
        auto_link_bundles: bool,
        patchfs: Option<&PyPatchFs>,
        durability: &str,
        max_workspace_bytes: Option<u64>,
        memory_limit_bytes: Option<usize>,
        turn_timeout_ms: Option<u64>,
        max_output_bytes: usize,
        allow_unsigned_guest_dlopen: bool,
        max_host_objects: Option<usize>,
        max_callback_streams: Option<usize>,
    ) -> PyResult<PyCpythonGuest> {
        let parsed_durability = parse_durability(durability)?;
        if turn_fuel.is_some() && !self.inner.consume_fuel() {
            return Err(PyRuntimeError::new_err(
                "turn_fuel requires a fuel-enabled PyWarmEnginePool(consume_fuel=True); current pool is epoch-only",
            ));
        }
        let shared_in = match patchfs {
            Some(pf) => Some(pf.shared_duckdb().ok_or_else(|| {
                PyValueError::new_err(
                    "instantiate_cpython patchfs argument must be a DuckDB-backed PyPatchFs",
                )
            })?),
            None => None,
        };
        let image = py
            .detach(|| self.inner.read_cached_blob(std::path::Path::new(wasm_path)))
            .map_err(WarmSessionError::new_err)?;
        let stdlib_bytes = match stdlib_zip_path {
            Some(p) => Some(
                self.inner
                    .read_cached_file(std::path::Path::new(p))
                    .map_err(WarmSessionError::new_err)?
                    .1,
            ),
            None => None,
        };
        let scientific_site_bytes = match scientific_site_zip_path {
            Some(p) => Some(
                self.inner
                    .read_cached_file(std::path::Path::new(p))
                    .map_err(WarmSessionError::new_err)?
                    .1,
            ),
            None => None,
        };
        let dylink_catalog = match dylink_manifest_path {
            Some(p) => parru_runtime::dylink_guest::DylinkBundleCatalog::load_from_file(
                std::path::Path::new(p),
            )
            .map_err(WarmSessionError::new_err)?,
            None => parru_runtime::dylink_guest::DylinkBundleCatalog::empty(),
        };
        let allowed_set = allowed_bundles.map(|v| {
            v.into_iter()
                .map(|s| s.trim().replace('-', "_").to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<String>>()
        });
        let credential_vault = vault.map(PySecretVault::vault_arc);
        let redactor = match vault {
            Some(v) => v.redactor(),
            None => SecretVault::empty("default")
                .map_err(|err| WarmSessionError::new_err(err.to_string()))?
                .redactor(),
        };
        let mut limits = GuestSessionLimits::default()
            .with_turn_timeout_ms(turn_timeout_ms)
            .with_max_output_bytes(max_output_bytes)
            .with_allow_unsigned_guest_dlopen(allow_unsigned_guest_dlopen);
        if let Some(mem_limit) = memory_limit_bytes {
            limits = limits.with_memory_limit_bytes(mem_limit);
        }
        if let Some(max) = max_host_objects {
            limits.callback_limits.max_host_objects = max;
        }
        if let Some(max) = max_callback_streams {
            limits.callback_limits.max_callback_streams = max;
        }

        let pfs_path = patchfs_dir.map(PathBuf::from);
        let ch_name = channel.to_owned();
        let pool = self.inner.clone();
        let (guest, ephemeral_guard) = py
            .detach(move || {
                let (guest, ephemeral_guard) = match shared_in {
                    Some((shared_engine, guard)) => {
                        let guest = pool.instantiate_cached_cpython(
                            image,
                            shared_engine,
                            None,
                            &ch_name,
                            redactor,
                            limits,
                        )?;
                        (guest, guard)
                    }
                    None => {
                        let (shared_engine, ch, guard) = open_or_checkout_shared_patchfs(
                            pfs_path,
                            &ch_name,
                            parsed_durability,
                            max_workspace_bytes,
                            "parru-pfs-cpython",
                        )?;
                        let guest = pool.instantiate_cached_cpython(
                            image,
                            shared_engine,
                            Some(ch.id),
                            &ch.name,
                            redactor,
                            limits,
                        )?;
                        (guest, guard)
                    }
                };
                if let Some(fuel) = turn_fuel {
                    guest.set_turn_fuel(fuel)?;
                }
                if let Some(zip) = stdlib_bytes {
                    guest.mount_stdlib_zip_arc(zip)?;
                }
                if let Some(sci_zip) = scientific_site_bytes {
                    guest.mount_scientific_site_zip_arc(sci_zip)?;
                }
                if guest.supports_dynamic_linking() {
                    if let Some(vault) = credential_vault {
                        guest.register_http_credential_provider(Arc::new(
                            parru_runtime::net_http::SecretSpecCredentialProvider::from_secret_vault(vault)
                        ))?;
                    }
                    guest.configure_dylink_bundles(
                        dylink_catalog,
                        allowed_set,
                        auto_link_bundles,
                    )?;
                }
                Ok::<(LiveCpythonGuest, Option<Arc<StandbyDirGuard>>), String>((
                    guest,
                    ephemeral_guard,
                ))
            })
            .map_err(WarmSessionError::new_err)?;
        Ok(PyCpythonGuest {
            inner: Arc::new(Mutex::new(Some(guest))),
            ephemeral_guard: Mutex::new(ephemeral_guard),
        })
    }
}

fn validate_wit_name(name: &str, method: bool) -> PyResult<()> {
    let valid = (1..=MAX_HOST_FUNCTION_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !valid || (method && (name.starts_with('_') || name.contains('.'))) {
        return Err(PyValueError::new_err(
            "invalid callback or resource method name",
        ));
    }
    Ok(())
}

// The component host decodes both frames with WitCodecLimits::live_callback()
// around the handler. Keep the pre-copy byte cap here and let that single
// validator distinguish malformed values from excessive depth or item counts.
fn wit_dispatch(
    callback: AsyncCallback,
    resource: Option<String>,
    names: &[String],
) -> WitCallbackHandler {
    let allowed: std::collections::BTreeSet<_> = names.iter().cloned().collect();
    Arc::new(move |name, request| {
        let permitted = allowed.contains(&name);
        let callback = callback.clone();
        let resource = resource.clone();
        Box::pin(async move {
            if !permitted {
                return Err("denied".to_owned());
            }
            if request.len() > MAX_HOST_FUNCTION_REQUEST_BYTES {
                return Err("too-large".to_owned());
            }
            if request.len() < 6 || !request.starts_with(b"TWIT\x01") {
                return Err("invalid".to_owned());
            }
            let outcome = callback
                .invoke(
                    move |py| {
                        let frame = PyBytes::new(py, &request);
                        let mut args = Vec::with_capacity(3);
                        if let Some(object) = resource {
                            args.push(PyString::new(py, &object).into_any().unbind());
                        }
                        args.push(PyString::new(py, &name).into_any().unbind());
                        args.push(frame.into_any().unbind());
                        Ok(args)
                    },
                    |value| {
                        let frame = value.cast::<PyBytes>()?;
                        if frame.as_bytes().len() > MAX_HOST_FUNCTION_RESPONSE_BYTES {
                            return Ok(Err("too-large".to_owned()));
                        }
                        Ok(Ok(frame.as_bytes().to_vec()))
                    },
                )
                .await;
            match outcome {
                Ok(inner) => inner,
                Err(err) => Err(err
                    .callback_code()
                    .unwrap_or(CallbackCode::Failed)
                    .token()
                    .to_owned()),
            }
        })
    })
}

/// The Python streaming driver owns this sink and awaits each acknowledgement.
/// A reader dropping its endpoint wakes a pending send with `false`.
#[pyclass(frozen)]
struct CallbackStreamSink(WitStreamSender);

#[pymethods]
impl CallbackStreamSink {
    fn send(&self, frame: &Bound<'_, PyBytes>, acknowledged: Py<PyAny>) -> PyResult<bool> {
        if frame.as_bytes().len() > MAX_HOST_FUNCTION_RESPONSE_BYTES {
            return Ok(false);
        }
        let bytes = frame.as_bytes().to_vec();
        let sender = self.0.clone();
        notify_reflect_completion(
            async move { sender.send(Ok(bytes)).await.is_ok() },
            move |sent| {
                Python::try_attach(|py| {
                    let _ = acknowledged.call1(py, (sent,));
                });
            },
        )
        .map_err(|err| PyRuntimeError::new_err(err.to_string()))?;
        Ok(true)
    }
}

fn wit_stream_dispatch(callback: AsyncCallback) -> WitStreamCallbackHandler {
    Arc::new(move |name, request, sender| {
        let callback = callback.clone();
        Box::pin(async move {
            callback
                .invoke(
                    move |py| {
                        Ok(vec![
                            PyString::new(py, &name).into_any().unbind(),
                            PyBytes::new(py, &request).into_any().unbind(),
                            Py::new(py, CallbackStreamSink(sender))?.into_any(),
                        ])
                    },
                    |_| Ok(()),
                )
                .await
                .map_err(|err| {
                    err.callback_code()
                        .unwrap_or(CallbackCode::Failed)
                        .token()
                        .to_owned()
                })
        })
    })
}

/// Thread-safe, GIL-released live freestanding CPython `3.15.3` `wasm64` guest handle
/// (supports both sealed Component and `dylink.0` dynamic CPython guests).
#[pyclass(name = "PyCpythonGuest", frozen)]
pub struct PyCpythonGuest {
    inner: Arc<Mutex<Option<LiveCpythonGuest>>>,
    /// Declared after `inner` so the Wasmtime Store / PatchFS handles drop before any ephemeral dir cleanup.
    ephemeral_guard: Mutex<Option<Arc<StandbyDirGuard>>>,
}

impl PyCpythonGuest {
    fn live(&self) -> PyResult<LiveCpythonGuest> {
        lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))
    }

    fn wit_guest(&self, py: Python<'_>) -> PyResult<LiveCpythonGuest> {
        let guest = self.live()?;
        if !py.detach(|| guest.supports_wit_callbacks()) {
            return Err(PyValueError::new_err("guest lacks WIT host callbacks"));
        }
        Ok(guest)
    }
}

#[pymethods]
impl PyCpythonGuest {
    #[getter]
    fn store_generation(&self) -> PyResult<u64> {
        Ok(self.live()?.store_generation())
    }

    fn callback_usage(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let guest = self.live()?;
        let usage = py
            .detach(|| guest.callback_usage())
            .map_err(PyValueError::new_err)?;
        let dict = PyDict::new(py);
        dict.set_item("host_objects", usage.host_objects)?;
        dict.set_item("max_host_objects", usage.limits.max_host_objects)?;
        dict.set_item("callback_streams", usage.callback_streams)?;
        dict.set_item("max_callback_streams", usage.limits.max_callback_streams)?;
        Ok(dict.unbind())
    }

    fn set_fs_acl_json(&self, py: Python<'_>, policy: &str) -> PyResult<()> {
        let guest = self.live()?;
        let acl = PatchFsPathAcl::from_json_str(policy)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        py.detach(move || guest.set_fs_acl(acl));
        Ok(())
    }

    #[pyo3(signature = (label = None, channel = None))]
    fn create_snapshot_json(
        &self,
        py: Python<'_>,
        label: Option<String>,
        channel: Option<String>,
    ) -> PyResult<String> {
        let guest = self.live()?;
        py.detach(move || guest.create_snapshot(channel.as_deref(), label))
            .map(|r| r.to_json_string())
            .map_err(WarmSessionError::new_err)
    }

    #[pyo3(signature = (channel = None))]
    fn list_snapshots_json(&self, py: Python<'_>, channel: Option<String>) -> PyResult<String> {
        let guest = self.live()?;
        let receipts = py
            .detach(move || guest.list_snapshots(channel.as_deref()))
            .map_err(WarmSessionError::new_err)?;
        Ok(
            serde_json::Value::Array(receipts.iter().map(|r| r.to_json_value()).collect())
                .to_string(),
        )
    }

    #[pyo3(signature = (snapshot_id, include_inputs = false, channel = None))]
    fn restore_snapshot_json(
        &self,
        py: Python<'_>,
        snapshot_id: String,
        include_inputs: bool,
        channel: Option<String>,
    ) -> PyResult<String> {
        let guest = self.live()?;
        py.detach(move || match snapshot_id.parse::<u64>() {
            Ok(seq) => guest.restore_snapshot_by_id(channel.as_deref(), seq, include_inputs),
            Err(_) => guest.restore_snapshot(channel.as_deref(), &snapshot_id, include_inputs),
        })
        .map(|r| r.to_json_string())
        .map_err(WarmSessionError::new_err)
    }

    #[pyo3(signature = (change_id, channel = None))]
    fn unapply_change_json(
        &self,
        py: Python<'_>,
        change_id: String,
        channel: Option<String>,
    ) -> PyResult<String> {
        let guest = self.live()?;
        py.detach(move || guest.unapply_change_hex(channel.as_deref(), &change_id))
            .map(|r| r.to_json_string())
            .map_err(WarmSessionError::new_err)
    }

    fn describe_permissions_json(&self, py: Python<'_>) -> PyResult<String> {
        let guest = self.live()?;
        Ok(py.detach(move || guest.describe_permissions_json()))
    }

    fn set_http_rules_json(&self, py: Python<'_>, rules: &str) -> PyResult<()> {
        let guest = self.live()?;
        let parsed: Vec<HttpRule> = serde_json::from_str(rules)
            .map_err(|e| PyValueError::new_err(format!("invalid HTTP rules: {e}")))?;
        py.detach(move || guest.enable_http_rules(parsed))
            .map_err(PyValueError::new_err)
    }

    fn clear_http_rules(&self, py: Python<'_>) -> PyResult<()> {
        let guest = self.live()?;
        py.detach(move || guest.clear_http_rules());
        Ok(())
    }

    #[pyo3(signature = (source, *, pyproject = false))]
    fn apply_env_toml(&self, py: Python<'_>, source: &str, pyproject: bool) -> PyResult<()> {
        let guest = self.live()?;
        let env = if pyproject {
            let mut env = parru_runtime::uv_env::PyProjectSpec::parse_str(source, None)
                .map_err(PyValueError::new_err)?
                .parru
                .unwrap_or_default();
            env.validate().map_err(PyValueError::new_err)?;
            env
        } else {
            parru_runtime::uv_env::ParruEnvToml::parse_str(source, PathBuf::from("."), None)
                .map_err(PyValueError::new_err)?
        };
        py.detach(move || guest.apply_env_toml(&env))
            .map_err(PyValueError::new_err)
    }

    fn set_http_approval_callback(
        &self,
        py: Python<'_>,
        callback: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let guest = self.live()?;
        py.detach(move || {
            if let Some(cb) = callback {
                guest.set_http_approval_callback(Arc::new(move |request| {
                    let Ok(json) = serde_json::to_string(request) else {
                        return HttpApprovalDecision::Deny;
                    };
                    // Only an explicit True authorizes a request. Never expose a
                    // Python exception (which could include credentials) in the audit.
                    if Python::attach(|py| cb.call1(py, (json,))?.extract::<bool>(py))
                        .unwrap_or(false)
                    {
                        HttpApprovalDecision::Allow
                    } else {
                        HttpApprovalDecision::Deny
                    }
                }));
            } else {
                guest.clear_http_approval_callback();
            }
        });
        Ok(())
    }

    fn http_audit_log_json(&self, py: Python<'_>) -> PyResult<String> {
        let guest = self.live()?;
        Ok(py.detach(move || guest.http_audit_log_json()))
    }

    fn clear_http_audit_log(&self, py: Python<'_>) -> PyResult<()> {
        let guest = self.live()?;
        py.detach(move || guest.clear_http_audit_log());
        Ok(())
    }

    fn supports_wit_host_callbacks(&self, py: Python<'_>) -> PyResult<bool> {
        let guest = self.live()?;
        Ok(py.detach(move || guest.supports_wit_callbacks()))
    }

    fn is_frozen_v002_core(&self, py: Python<'_>) -> PyResult<bool> {
        let guest = self.live()?;
        Ok(py.detach(move || guest.is_frozen_v002_core()))
    }

    #[pyo3(signature = (names, callback=None, event_loop=None))]
    fn set_host_callback_handler(
        &self,
        py: Python<'_>,
        names: Vec<String>,
        callback: Option<Py<PyAny>>,
        event_loop: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let guest = self.wit_guest(py)?;
        for name in &names {
            validate_wit_name(name, false)?;
        }
        let handler = match callback {
            Some(callback) => {
                let callback = AsyncCallback::new(py, callback, event_loop)?;
                Some(wit_dispatch(callback, None, &names))
            }
            None => None,
        };
        py.detach(move || guest.set_wit_callback_handler(names, handler))
            .map_err(PyValueError::new_err)
    }

    #[pyo3(signature = (names, callback=None, event_loop=None))]
    fn set_host_stream_callback_handler(
        &self,
        py: Python<'_>,
        names: Vec<String>,
        callback: Option<Py<PyAny>>,
        event_loop: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let guest = self.wit_guest(py)?;
        for name in &names {
            validate_wit_name(name, false)?;
        }
        let handler = callback
            .map(|f| AsyncCallback::stream(py, f, event_loop).map(wit_stream_dispatch))
            .transpose()?;
        py.detach(move || guest.set_wit_stream_callback_handler(names, handler))
            .map_err(PyValueError::new_err)
    }

    #[pyo3(signature = (name, methods, handler, event_loop=None, *, streaming=None))]
    fn register_host_resource(
        &self,
        py: Python<'_>,
        name: String,
        methods: Vec<String>,
        handler: Py<PyAny>,
        event_loop: Option<Py<PyAny>>,
        streaming: Option<(Vec<String>, Py<PyAny>)>,
    ) -> PyResult<()> {
        let guest = self.wit_guest(py)?;
        validate_wit_name(&name, false)?;
        for method in &methods {
            validate_wit_name(method, true)?;
        }
        let callback =
            AsyncCallback::new(py, handler, event_loop.as_ref().map(|l| l.clone_ref(py)))?;
        let handler = wit_dispatch(callback, Some(name.clone()), &methods);
        if let Some((stream_methods, stream_callback)) = streaming {
            for method in &stream_methods {
                validate_wit_name(method, true)?;
            }
            let dispatch =
                wit_stream_dispatch(AsyncCallback::stream(py, stream_callback, event_loop)?);
            return py
                .detach(move || {
                    guest.register_host_resource_with_streams(
                        name,
                        methods,
                        handler,
                        stream_methods,
                        dispatch,
                    )
                })
                .map_err(PyValueError::new_err);
        }
        py.detach(move || guest.register_host_resource(name, methods, handler))
            .map_err(PyValueError::new_err)
    }

    fn unregister_host_resource(&self, py: Python<'_>, name: &str) -> PyResult<bool> {
        let guest = self.wit_guest(py)?;
        validate_wit_name(name, false)?;
        py.detach(move || guest.unregister_host_resource(name))
            .map_err(PyValueError::new_err)
    }

    #[pyo3(signature = (names, callback=None))]
    fn set_host_function_handler(
        &self,
        py: Python<'_>,
        names: Vec<String>,
        callback: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let guest = self.live()?;
        py.detach(move || {
            if !guest.is_frozen_v002_core() || guest.supports_wit_callbacks() {
                return Err("legacy host functions require a verified v0.0.2 core guest".to_owned());
            }
            let Some(handler) = callback else {
                guest.clear_host_function_handler();
                return Ok(());
            };
            guest.set_host_function_handler_with_names(
                Arc::new(move |name, request| {
                    Python::attach(|py| handler.call1(py, (name, request))?.extract::<String>(py))
                        .map_err(|_| "host function failed".to_owned())
                }),
                names,
            )
        })
        .map_err(PyValueError::new_err)
    }

    #[pyo3(signature = (code, cell_id = 1))]
    pub fn eval_cell(&self, py: Python<'_>, code: String, cell_id: u64) -> PyResult<Py<PyDict>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        if py.detach(|| guest.supports_wit_callbacks()) {
            require_component_worker(py)?;
        }
        let outcome = py
            .detach(move || guest.eval_cell(cell_id, &code))
            .map_err(WarmSessionError::new_err)?;
        let d = PyDict::new(py);
        d.set_item("cell_id", outcome.cell_id)?;
        d.set_item("execution_count", outcome.execution_count)?;
        d.set_item("ok", outcome.ok)?;
        d.set_item("value", outcome.value)?;
        d.set_item("stdout", outcome.stdout)?;
        d.set_item("stderr", outcome.stderr)?;
        d.set_item("summary", outcome.summary)?;
        d.set_item("truncated", outcome.truncated)?;
        d.set_item("fuel_consumed", outcome.fuel_consumed)?;
        Ok(d.unbind())
    }

    /// Return a `PyPatchFs` handle sharing this guest's underlying `Arc<Mutex<PatchFsEngine>>`.
    pub fn patchfs(&self) -> PyResult<PyPatchFs> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let guard = lock_unpoisoned(&self.ephemeral_guard).clone();
        Ok(PyPatchFs::from_shared_duckdb(
            guest.patchfs(),
            BackendKind::DuckDb,
            guard,
        ))
    }

    #[getter]
    pub fn channel_name(&self) -> PyResult<String> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.active_channel_name())
    }

    pub fn rebind_channel(&self, channel_name: &str) -> PyResult<u64> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest
            .rebind_channel_by_name(channel_name)
            .map(ChannelId::get)
            .map_err(WarmSessionError::new_err)
    }

    #[getter]
    pub fn durability(&self) -> PyResult<&'static str> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let pfs = guest.patchfs();
        let guard = lock_unpoisoned(&pfs);
        Ok(guard.durability_mode().as_str())
    }

    pub fn set_durability(&self, durability: &str) -> PyResult<()> {
        let mode = parse_durability(durability)?;
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let pfs = guest.patchfs();
        let mut guard = lock_unpoisoned(&pfs);
        guard.set_durability_mode(mode);
        Ok(())
    }

    #[getter]
    pub fn max_workspace_bytes(&self) -> PyResult<Option<u64>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let pfs = guest.patchfs();
        let guard = lock_unpoisoned(&pfs);
        Ok(guard.max_workspace_bytes())
    }

    pub fn set_max_workspace_bytes(&self, max_bytes: Option<u64>) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let pfs = guest.patchfs();
        let mut guard = lock_unpoisoned(&pfs);
        guard.set_max_workspace_bytes(max_bytes);
        Ok(())
    }

    #[getter]
    pub fn workspace_used_bytes(&self) -> PyResult<u64> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let pfs = guest.patchfs();
        let guard = lock_unpoisoned(&pfs);
        Ok(guard.workspace_used_bytes())
    }

    pub fn supports_dynamic_linking(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.supports_dynamic_linking())
    }

    #[pyo3(signature = (manifest_path = None, allowed_bundles = None, auto_link = false))]
    pub fn configure_dylink_bundles(
        &self,
        manifest_path: Option<&str>,
        allowed_bundles: Option<Vec<String>>,
        auto_link: bool,
    ) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let catalog = match manifest_path {
            Some(p) => parru_runtime::dylink_guest::DylinkBundleCatalog::load_from_file(
                std::path::Path::new(p),
            )
            .map_err(WarmSessionError::new_err)?,
            None => parru_runtime::dylink_guest::DylinkBundleCatalog::empty(),
        };
        let allowed_set = allowed_bundles.map(|v| {
            v.into_iter()
                .map(|s| s.trim().replace('-', "_").to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<String>>()
        });
        guest
            .configure_dylink_bundles(catalog, allowed_set, auto_link)
            .map_err(WarmSessionError::new_err)
    }

    #[getter]
    pub fn allow_unsigned_guest_dlopen(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.allow_unsigned_guest_dlopen())
    }

    pub fn set_allow_unsigned_guest_dlopen(&self, allow: bool) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest
            .set_allow_unsigned_guest_dlopen(allow)
            .map_err(WarmSessionError::new_err)
    }

    pub fn set_grpc_policy(&self, policy: &PyGrpcPolicy) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest
            .set_grpc_policy(policy.inner.clone())
            .map_err(WarmSessionError::new_err)
    }

    pub fn register_grpc_secret(&self, key: String, value: String) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.register_grpc_secret(key, value);
        Ok(())
    }

    pub fn grpc_policy_json(&self) -> PyResult<String> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.grpc_policy_json())
    }

    pub fn set_tls_policy(&self, policy: &PyTlsPolicy) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest
            .set_tls_policy(policy.inner.clone())
            .map_err(WarmSessionError::new_err)
    }

    pub fn tls_policy_json(&self) -> PyResult<String> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.tls_policy_json())
    }

    #[pyo3(signature = (
        host_auth_path = None,
        allowed_authority = None,
        allowed_path_prefix = None,
        refresh_url = None,
    ))]
    pub fn configure_codex_auth(
        &self,
        py: Python<'_>,
        host_auth_path: Option<String>,
        allowed_authority: Option<String>,
        allowed_path_prefix: Option<String>,
        refresh_url: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let mut cfg = match host_auth_path {
            Some(p) => parru_runtime::net_http::CodexAuthConfig::try_from_host_auth_path(p)
                .map_err(|e| WarmSessionError::new_err(e.message))?,
            None => parru_runtime::net_http::CodexAuthConfig::default_home()
                .map_err(|e| WarmSessionError::new_err(e.message))?,
        };
        if let Some(auth) = allowed_authority {
            cfg.allowed_authority = auth;
        }
        if let Some(prefix) = allowed_path_prefix {
            cfg.allowed_path_prefix = prefix;
        }
        if let Some(url) = refresh_url {
            cfg.refresh_url = url;
        }
        let info = guest
            .configure_codex_auth(cfg)
            .map_err(WarmSessionError::new_err)?;
        let d = PyDict::new(py);
        d.set_item("sentinel_auth_json", info.sentinel_auth_json)?;
        d.set_item("allowed_authority", info.allowed_authority)?;
        d.set_item("allowed_path_prefix", info.allowed_path_prefix)?;
        d.set_item("host_auth_mode", info.host_auth_mode)?;
        Ok(d.unbind())
    }

    pub fn disable_codex_auth(&self) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.disable_codex_auth();
        Ok(())
    }

    pub fn link_bundle(&self, py: Python<'_>, bundle: String) -> PyResult<Py<PyDict>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let receipt = py
            .detach(move || guest.link_bundle(&bundle))
            .map_err(WarmSessionError::new_err)?;
        let d = PyDict::new(py);
        d.set_item("requested", receipt.requested)?;
        d.set_item("variant", receipt.variant)?;
        d.set_item("newly_linked", receipt.newly_linked)?;
        d.set_item("all_linked", receipt.all_linked)?;
        d.set_item("extensions_registered", receipt.extensions_registered)?;
        d.set_item("site_zips_mounted", receipt.site_zips_mounted)?;
        d.set_item("isa_extensions", receipt.isa_extensions)?;
        Ok(d.unbind())
    }

    #[pyo3(signature = (name, wasm_bytes, extensions=None))]
    pub fn link_dylink_bytes(
        &self,
        py: Python<'_>,
        name: String,
        wasm_bytes: Vec<u8>,
        extensions: Option<Vec<(String, String)>>,
    ) -> PyResult<Py<PyDict>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let exts = extensions.unwrap_or_default();
        let receipt = py
            .detach(move || guest.link_dylink_bytes(&name, &wasm_bytes, &exts))
            .map_err(WarmSessionError::new_err)?;
        let d = PyDict::new(py);
        d.set_item("name", receipt.name)?;
        d.set_item("wasm_sha256", receipt.wasm_sha256)?;
        d.set_item("extensions", receipt.extensions)?;
        d.set_item("exported_functions", receipt.exported_functions)?;
        d.set_item("exported_data", receipt.exported_data)?;
        d.set_item("isa_extensions", receipt.isa_extensions)?;
        Ok(d.unbind())
    }

    pub fn linked_bundles(&self) -> PyResult<Vec<String>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.linked_bundles())
    }

    pub fn available_bundles(&self) -> PyResult<Vec<String>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.available_bundles())
    }

    #[pyo3(signature = (allowed_bundles = None, auto_link = None))]
    pub fn set_allowed_bundles(
        &self,
        allowed_bundles: Option<Vec<String>>,
        auto_link: Option<bool>,
    ) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let allowed_set = allowed_bundles.map(|v| {
            v.into_iter()
                .map(|s| s.trim().replace('-', "_").to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<String>>()
        });
        guest
            .update_allowed_bundles(allowed_set, auto_link)
            .map_err(WarmSessionError::new_err)
    }

    pub fn auto_link_enabled(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.auto_link_enabled())
    }

    pub fn write_file(&self, py: Python<'_>, path: &str, data: Vec<u8>) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let p = path.to_owned();
        py.detach(move || guest.write_workspace_file(&p, &data))
            .map_err(WarmSessionError::new_err)
    }

    pub fn write_files(&self, py: Python<'_>, entries: Vec<(String, Vec<u8>)>) -> PyResult<usize> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        py.detach(move || {
            let borrowed: Vec<(&str, &[u8])> = entries
                .iter()
                .map(|(p, b)| (p.as_str(), b.as_slice()))
                .collect();
            guest.write_workspace_files(&borrowed)
        })
        .map_err(WarmSessionError::new_err)
    }

    pub fn fuel_enabled(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.fuel_enabled())
    }

    pub fn turn_fuel(&self) -> PyResult<u64> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.turn_fuel())
    }

    pub fn set_turn_fuel(&self, fuel: u64) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.set_turn_fuel(fuel).map_err(PyRuntimeError::new_err)
    }

    pub fn memory_limit_bytes(&self) -> PyResult<usize> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.memory_limit_bytes())
    }

    pub fn set_memory_limit_bytes(&self, limit_bytes: usize) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest
            .set_memory_limit_bytes(limit_bytes)
            .map_err(PyValueError::new_err)
    }

    pub fn turn_timeout_ms(&self) -> PyResult<Option<u64>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.turn_timeout_ms())
    }

    pub fn set_turn_timeout_ms(&self, timeout_ms: Option<u64>) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.set_turn_timeout_ms(timeout_ms);
        Ok(())
    }

    pub fn max_output_bytes(&self) -> PyResult<usize> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.max_output_bytes())
    }

    pub fn set_max_output_bytes(&self, max_bytes: usize) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.set_max_output_bytes(max_bytes);
        Ok(())
    }

    pub fn supports_soft_interrupt(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.supports_soft_interrupt())
    }

    pub fn try_soft_interrupt(&self) -> PyResult<bool> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        Ok(guest.try_soft_interrupt())
    }

    pub fn cancel_active(&self) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        guest.cancel_active();
        Ok(())
    }

    #[pyo3(signature = (grace_ms = 50))]
    pub fn cancel_active_with_soft_grace(&self, py: Python<'_>, grace_ms: u64) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        py.detach(move || guest.cancel_active_with_soft_grace(Duration::from_millis(grace_ms)));
        Ok(())
    }

    pub fn mount_readonly_rom_file(
        &self,
        py: Python<'_>,
        path: &str,
        data: Vec<u8>,
    ) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let p = path.to_owned();
        py.detach(move || guest.mount_readonly_rom_file(&p, Arc::new(data)))
            .map_err(WarmSessionError::new_err)
    }

    pub fn read_file(&self, py: Python<'_>, path: &str) -> PyResult<Vec<u8>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let p = path.to_owned();
        py.detach(move || guest.read_workspace_file(&p))
            .map_err(WarmSessionError::new_err)
    }

    #[pyo3(signature = (clear_namespace = true))]
    pub fn reset_state(&self, py: Python<'_>, clear_namespace: bool) -> PyResult<u32> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        py.detach(move || guest.reset_state(clear_namespace))
            .map_err(WarmSessionError::new_err)
    }

    pub fn telemetry(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        let t = py
            .detach(move || guest.telemetry())
            .map_err(WarmSessionError::new_err)?;
        let d = PyDict::new(py);
        d.set_item("uptime_ns", t.uptime_ns)?;
        d.set_item("cells_executed", t.cells_executed)?;
        d.set_item("last_value", t.last_value)?;
        d.set_item("linear_memory_bytes", t.linear_memory_bytes)?;
        d.set_item("linear_memory_limit_bytes", t.linear_memory_limit_bytes)?;
        d.set_item("peak_linear_memory_bytes", t.peak_linear_memory_bytes)?;
        d.set_item("heap_allocated_bytes", t.heap_allocated_bytes)?;
        d.set_item("heap_capacity_bytes", t.heap_capacity_bytes)?;
        d.set_item("output_truncated", t.output_truncated)?;
        d.set_item("truncated_cell_count", t.truncated_cell_count)?;
        d.set_item("store_generation", t.store_generation)?;
        d.set_item("fuel_enabled", t.fuel_enabled)?;
        d.set_item("turn_timeout_ms", t.turn_timeout_ms)?;
        d.set_item("total_fuel_consumed", t.total_fuel_consumed)?;
        Ok(d.unbind())
    }

    pub fn mount_scientific_site_zip(&self, py: Python<'_>, zip_bytes: Vec<u8>) -> PyResult<()> {
        let guest = lock_unpoisoned(&self.inner)
            .clone()
            .ok_or_else(|| WarmSessionError::new_err("PyCpythonGuest is closed"))?;
        py.detach(move || guest.mount_scientific_site_zip(&zip_bytes))
            .map_err(WarmSessionError::new_err)
    }

    pub fn close(&self) {
        {
            let mut guard = lock_unpoisoned(&self.inner);
            *guard = None;
        }
        let mut dir_guard = lock_unpoisoned(&self.ephemeral_guard);
        *dir_guard = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn python_kernel_handle_fits_cpython_object_alignment() {
        assert!(align_of::<PyHostKernel>() <= align_of::<pyo3::ffi::PyObject>());
    }

    #[test]
    fn py_tls_policy_modes_hosts_plaintext_loopback_and_to_dict() {
        Python::initialize();
        let dis = PyTlsPolicy::disabled();
        assert_eq!(dis.mode(), "disabled");
        assert!(!dis.allows_host_rustls());
        assert!(!dis.allows_guest_openssl());
        assert!(!dis.allow_http_plaintext());
        assert!(!dis.allow_loopback());
        assert!(!dis.allow_private_ips());
        assert!(dis.__repr__().contains("disabled"));

        let hr = PyTlsPolicy::host_rustls(
            Some(vec!["api.example.test:443".to_owned()]),
            true,
            5_000,
            30_000,
            0,
            true,
        )
        .unwrap();
        assert_eq!(hr.mode(), "host_rustls");
        assert!(hr.allows_host_rustls());
        assert!(!hr.allows_guest_openssl());
        assert!(hr.allow_http_plaintext());
        assert!(hr.allow_loopback());
        assert!(!hr.allow_private_ips());
        assert_eq!(hr.allowed_hosts(), vec!["api.example.test:443"]);

        let go = PyTlsPolicy::guest_openssl(None, false).unwrap();
        assert!(!go.allows_host_rustls());
        assert!(go.allows_guest_openssl());

        let ds = PyTlsPolicy::dual_stack(None, false, false).unwrap();
        assert!(ds.allows_host_rustls());
        assert!(ds.allows_guest_openssl());

        assert!(
            PyTlsPolicy::new(
                "invalid_mode",
                None,
                false,
                true,
                1000,
                1000,
                None,
                0,
                false,
                false
            )
            .is_err()
        );
        assert!(
            PyTlsPolicy::host_rustls(Some(vec!["".to_owned()]), false, 5_000, 30_000, 0, false)
                .is_err()
        );

        Python::attach(|py| {
            let d = hr.to_dict(py).unwrap();
            let b = d.bind(py);
            assert_eq!(
                b.get_item("mode")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "host_rustls"
            );
            assert!(
                b.get_item("allow_loopback")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );
        });
    }

    #[test]
    fn py_grpc_policy_modes_dual_defaults_hosts_loopback_and_to_dict() {
        Python::initialize();
        let dis = PyGrpcPolicy::disabled();
        assert_eq!(dis.mode(), "disabled");
        assert!(!dis.allows_host_broker());
        assert!(!dis.allows_guest_grpc_core());
        assert!(!dis.allow_loopback());
        assert!(dis.__repr__().contains("disabled"));

        let hb =
            PyGrpcPolicy::host_broker(Some(vec!["grpc.test:443".to_owned()]), false, true).unwrap();
        assert!(hb.allows_host_broker());
        assert!(!hb.allows_guest_grpc_core());
        assert!(hb.allow_loopback());
        assert_eq!(hb.effective_default(), "host_broker");
        assert_eq!(hb.allowed_hosts(), vec!["grpc.test:443"]);

        let gc = PyGrpcPolicy::guest_grpc_core(None, true, false).unwrap();
        assert!(!gc.allows_host_broker());
        assert!(gc.allows_guest_grpc_core());
        assert!(gc.allow_plaintext_h2c());
        assert_eq!(gc.effective_default(), "guest_grpc_core");

        let ds = PyGrpcPolicy::dual_stack(None, "guest_grpc_core", false, false).unwrap();
        assert!(ds.allows_host_broker());
        assert!(ds.allows_guest_grpc_core());
        assert_eq!(ds.dual_default(), "guest_grpc_core");
        assert_eq!(ds.effective_default(), "guest_grpc_core");

        assert!(
            PyGrpcPolicy::new(
                "bogus",
                "host_broker",
                None,
                false,
                true,
                1000,
                1000,
                false,
                false
            )
            .is_err()
        );
        assert!(
            PyGrpcPolicy::new(
                "dual_stack",
                "bogus",
                None,
                false,
                true,
                1000,
                1000,
                false,
                false
            )
            .is_err()
        );
        assert!(PyGrpcPolicy::host_broker(Some(vec!["".to_owned()]), false, false).is_err());

        Python::attach(|py| {
            let d = ds.to_dict(py).unwrap();
            let b = d.bind(py);
            assert_eq!(
                b.get_item("effective_default")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "guest_grpc_core"
            );
            assert!(
                !b.get_item("allow_loopback")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );
        });
    }

    #[test]
    fn py_warm_engine_pool_strict_opt_in_and_fuel_stats() {
        // This Rust test embeds Python without finalizing the interpreter,
        // so the extension's Python atexit hook cannot drain the standby pool.
        struct DrainStandbys;
        impl Drop for DrainStandbys {
            fn drop(&mut self) {
                PatchFsStandbyPool::global().shutdown();
            }
        }
        let _drain = DrainStandbys;
        Python::initialize();
        let strict = PyWarmEnginePool::new(false, false, None).unwrap();
        let opt_in = PyWarmEnginePool::new(true, false, None).unwrap();
        let fueled = PyWarmEnginePool::new(false, true, None).unwrap();
        assert!(!strict.consume_fuel());
        assert!(fueled.consume_fuel());

        Python::attach(|py| {
            for (pool, want_fuel) in [(&strict, false), (&opt_in, false), (&fueled, true)] {
                let st = pool.stats(py).unwrap();
                let b = st.bind(py);
                assert!(
                    !b.get_item("cwasm_deserialization_enabled")
                        .unwrap()
                        .unwrap()
                        .extract::<bool>()
                        .unwrap()
                );
                assert_eq!(
                    b.get_item("consume_fuel")
                        .unwrap()
                        .unwrap()
                        .extract::<bool>()
                        .unwrap(),
                    want_fuel
                );
                assert_eq!(
                    b.get_item("total_instantiations")
                        .unwrap()
                        .unwrap()
                        .extract::<u64>()
                        .unwrap(),
                    0
                );
            }
            // Passing turn_fuel to an epoch-only pool fails loudly!
            assert!(
                strict
                    .instantiate_cpython(
                        py,
                        "/nonexistent/parru-cpython.wasm",
                        None,
                        None,
                        "main",
                        None,
                        Some(100_000),
                        None,
                        None,
                        None,
                        false,
                        None,
                        "strict",
                        Some(DEFAULT_MAX_WORKSPACE_BYTES),
                        None,
                        Some(DEFAULT_TURN_TIMEOUT_MS),
                        DEFAULT_MAX_OUTPUT_BYTES,
                        false,
                        None,
                        None,
                    )
                    .is_err()
            );
            assert!(
                strict
                    .instantiate_cpython(
                        py,
                        "/nonexistent/parru-cpython.wasm",
                        None,
                        None,
                        "main",
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        "strict",
                        Some(DEFAULT_MAX_WORKSPACE_BYTES),
                        None,
                        Some(DEFAULT_TURN_TIMEOUT_MS),
                        DEFAULT_MAX_OUTPUT_BYTES,
                        false,
                        None,
                        None,
                    )
                    .is_err()
            );
        });
    }

    #[test]
    fn py_host_kernel_lifecycle_shared_patchfs_errors_and_closed_guard() {
        Python::initialize();
        let tmp = TempDir::new().unwrap();
        Python::attach(|py| {
            let kernel = PyHostKernel::boot(
                py,
                Some(tmp.path().join("pfs")),
                "main",
                Some("kernel-unit-1".to_owned()),
                None,
                Some(vec!["numpy".to_owned()]),
                Some(PyTlsPolicy::disabled()),
                None,
                4,
                DEFAULT_OUTPUT_LIMIT_BYTES,
                None,
                "ephemeral",
                Some(DEFAULT_MAX_WORKSPACE_BYTES),
            )
            .unwrap();
            assert!(!kernel.is_closed());
            assert!(!kernel.l4os_component_attached(py));
            assert_eq!(kernel.durability(py).unwrap(), "ephemeral");
            assert_eq!(
                kernel.max_workspace_bytes(py).unwrap(),
                Some(DEFAULT_MAX_WORKSPACE_BYTES)
            );
            assert_eq!(kernel.tls_policy().mode(), "disabled");
            assert_eq!(kernel.cancel(None).unwrap(), "no_active_cell");
            assert_eq!(
                kernel.list_bundles().unwrap(),
                (vec!["numpy".to_owned()], Vec::new())
            );
            assert!(kernel.__repr__().contains("kernel-unit-1"));

            // Shared PyPatchFs handle shares the exact same engine with kernel!
            let shared_pf = kernel.patchfs(py).unwrap();
            assert_eq!(shared_pf.durability(), "ephemeral");
            let forked = kernel.fork_channel(py, "main", "exp-shared", true).unwrap();
            assert!(
                forked
                    .bind(py)
                    .get_item("read_only")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );
            assert_eq!(shared_pf.list_channels(py).unwrap().len(), 2);

            // Unattached l4os probe fails cleanly via both direct method and sentinel eval_cell.
            assert!(kernel.l4os_probe(py, 32).is_err());
            let probe_cell = kernel
                .eval_cell(py, "__parru_l4os_probe__".to_owned(), true, false, None)
                .unwrap();
            assert_eq!(
                probe_cell
                    .bind(py)
                    .get_item("exception_type")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "RuntimeError"
            );
            assert!(
                !probe_cell
                    .bind(py)
                    .get_item("truncated")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );

            // Channel queries and error paths.
            assert_eq!(
                kernel
                    .channel_info(py)
                    .unwrap()
                    .bind(py)
                    .get_item("name")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "main"
            );
            assert_eq!(kernel.list_channels(py).unwrap().bind(py).len(), 2);
            assert!(kernel.fork_channel(py, "missing", "x", false).is_err());
            assert!(kernel.rebind_channel(py, "missing").is_err());
            let tel = kernel.telemetry(py).unwrap();
            let tb = tel.bind(py);
            assert_eq!(
                tb.get_item("session_id")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "kernel-unit-1"
            );
            assert_eq!(
                tb.get_item("linear_memory_limit_bytes")
                    .unwrap()
                    .unwrap()
                    .extract::<u64>()
                    .unwrap(),
                DEFAULT_LINEAR_MEMORY_LIMIT_BYTES as u64
            );

            // Close and confirm every method fails closed.
            kernel.close(py);
            assert!(kernel.is_closed());
            assert!(kernel.patchfs(py).is_err());
            assert!(kernel.l4os_probe(py, 32).is_err());
            assert!(kernel.channel_info(py).is_err());
            assert!(kernel.list_channels(py).is_err());
            assert!(kernel.fork_channel(py, "main", "x", false).is_err());
            assert!(kernel.rebind_channel(py, "main").is_err());
            assert!(
                kernel
                    .eval_cell(py, "1".to_owned(), true, false, None)
                    .is_err()
            );
            assert!(kernel.cancel(None).is_err());
            assert!(kernel.reset_state(true, false, true, false).is_err());
            assert!(kernel.list_bundles().is_err());
            assert!(kernel.telemetry(py).is_err());
        });
    }

    #[test]
    fn py_cpython_guest_closed_state_fails_closed() {
        Python::initialize();
        let guest = PyCpythonGuest {
            inner: Arc::new(Mutex::new(None)),
            ephemeral_guard: Mutex::new(None),
        };
        Python::attach(|py| {
            assert!(guest.eval_cell(py, "1+1".to_owned(), 1).is_err());
            assert!(guest.patchfs().is_err());
            assert!(guest.channel_name().is_err());
            assert!(guest.rebind_channel("main").is_err());
            assert!(guest.durability().is_err());
            assert!(guest.set_durability("ephemeral").is_err());
            assert!(guest.max_workspace_bytes().is_err());
            assert!(guest.set_max_workspace_bytes(None).is_err());
            assert!(guest.workspace_used_bytes().is_err());
            assert!(guest.supports_dynamic_linking().is_err());
            assert!(guest.configure_dylink_bundles(None, None, false).is_err());
            assert!(guest.allow_unsigned_guest_dlopen().is_err());
            assert!(guest.set_allow_unsigned_guest_dlopen(false).is_err());
            assert!(guest.set_grpc_policy(&PyGrpcPolicy::disabled()).is_err());
            assert!(
                guest
                    .register_grpc_secret("k".to_owned(), "v".to_owned())
                    .is_err()
            );
            assert!(guest.grpc_policy_json().is_err());
            assert!(guest.link_bundle(py, "numpy".to_owned()).is_err());
            assert!(
                guest
                    .link_dylink_bytes(py, "m".to_owned(), vec![], None)
                    .is_err()
            );
            assert!(guest.linked_bundles().is_err());
            assert!(guest.available_bundles().is_err());
            assert!(guest.set_allowed_bundles(None, None).is_err());
            assert!(guest.auto_link_enabled().is_err());
            assert!(guest.write_file(py, "/a", vec![1]).is_err());
            assert!(
                guest
                    .write_files(py, vec![("/a".to_owned(), vec![1])])
                    .is_err()
            );
            assert!(guest.fuel_enabled().is_err());
            assert!(guest.turn_fuel().is_err());
            assert!(guest.set_turn_fuel(10).is_err());
            assert!(guest.memory_limit_bytes().is_err());
            assert!(guest.set_memory_limit_bytes(65536).is_err());
            assert!(guest.turn_timeout_ms().is_err());
            assert!(guest.set_turn_timeout_ms(Some(1000)).is_err());
            assert!(guest.max_output_bytes().is_err());
            assert!(guest.set_max_output_bytes(1024).is_err());
            assert!(guest.read_file(py, "/a").is_err());
            assert!(guest.reset_state(py, true).is_err());
            assert!(guest.telemetry(py).is_err());
            assert!(guest.mount_scientific_site_zip(py, vec![]).is_err());
            guest.close(); // idempotent
        });
    }
}
