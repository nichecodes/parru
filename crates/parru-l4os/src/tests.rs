use std::alloc::{Allocator, Layout};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::arena::{ArenaError, ArenaId, ArenaPool, ArenaPurpose, L4Arena, WASM64_PAGE_BYTES};
use crate::exchange::{EXCHANGE_SLOT_BYTES, EXCHANGE_SLOTS, ExchangeError, ExchangeSlab};
use crate::ipc::{
    AccessMode, BundleMapping, BundleSymbol, CancelDisposition, CapHandle, CellExecutionOutcome,
    CompartmentId, CompletionItem, CompletionKind, CompletionResult, DisplayItem, EgressHeader,
    EgressHttpMethod, EgressRequest, EgressResponse, EvalRequest, FsConflictSummary, FsEntry,
    FsPatchReceipt, FsSpliceOp, FsStat, HostBackend, HostBundleId, HostChannelId, HostSecretId,
    HostStreamId, InspectDetail, InspectResult, IpcError, IpcErrorCode, L4Kernel, L4KernelConfig,
    NodeKind, OutputKind, ReplExecutor, ResetOptions, SecretHeaderFormat, SecretInfo, SessionError,
    SessionErrorCode, UserSyscallGate, hmac_sha256, sha256_bytes, sha256_hex, validate_byte_path,
    validate_sha256_hex,
};
use crate::pareto_policy::{
    McsPolicyMode, select_step_rounds_relu_scalar, select_step_rounds_sympy,
};
use crate::scheduler::{
    COOP_STACK_SLOTS, CancelTaskOutcome, CoopScheduler, CoopStackPool, InterruptDisposition,
    SchedulerConfig, SchedulerError, TaskId, TaskKind, TaskPriority, TaskState, WaitableId,
    WakeReason, YieldAdvice,
};
use crate::slab::{
    APPLE_CACHE_LINE, ClementsSlabPool, QuotaBumpArena, SLAB_CLASS_BYTES, SLAB_SLOTS_PER_CLASS,
    SlabError, ZeroizingSecretAllocator,
};

// =============================================================================
// Test Doubles: Pure In-Memory Non-POSIX HostBackend & Warm ReplExecutor
// =============================================================================

#[derive(Clone, Debug)]
struct MockSecret {
    info: SecretInfo,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct MockStream {
    token: String,
    path: Vec<u8>,
}

struct MockHostBackend {
    monotonic_ns: u64,
    system_unix_ns: i64,
    rng_state: u64,
    next_channel_id: u64,
    next_stream_id: u64,
    next_secret_id: u64,
    next_bundle_id: u64,
    default_channel_token: String,
    channels_by_token: BTreeMap<String, AccessMode>,
    open_channels: BTreeMap<HostChannelId, (String, AccessMode)>,
    files: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    dirs: BTreeMap<(String, Vec<u8>), ()>,
    open_streams: BTreeMap<HostStreamId, MockStream>,
    secrets: BTreeMap<String, MockSecret>,
    open_secrets: BTreeMap<HostSecretId, String>,
    bundles: BTreeMap<String, BundleMapping>,
    open_bundles: BTreeMap<HostBundleId, String>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    displays: Vec<(Vec<DisplayItem>, Option<String>)>,
    flushes: u64,
    closed_channels: usize,
    closed_streams: usize,
    released_secrets: usize,
    unloaded_bundles: usize,
    secret_read_calls: AtomicUsize,
    egress_requests: Vec<(String, String)>,
}

impl MockHostBackend {
    fn new() -> Self {
        let mut channels_by_token = BTreeMap::new();
        channels_by_token.insert("chan-main".to_owned(), AccessMode::ReadWrite);
        channels_by_token.insert("chan-ro".to_owned(), AccessMode::ReadOnly);

        let mut files = BTreeMap::new();
        files.insert(
            ("chan-main".to_owned(), b"hello.txt".to_vec()),
            b"hello world".to_vec(),
        );
        files.insert(
            ("chan-ro".to_owned(), b"readonly.bin".to_vec()),
            vec![0, 1, 2, 3, 255],
        );

        let mut dirs = BTreeMap::new();
        dirs.insert(("chan-main".to_owned(), Vec::new()), ());
        dirs.insert(("chan-ro".to_owned(), Vec::new()), ());

        Self {
            monotonic_ns: 10_000,
            system_unix_ns: 1_766_000_000_000_000_000,
            rng_state: 0x9e37_79b9_7f4a_7c15,
            next_channel_id: 1,
            next_stream_id: 1,
            next_secret_id: 1,
            next_bundle_id: 1,
            default_channel_token: "chan-main".to_owned(),
            channels_by_token,
            open_channels: BTreeMap::new(),
            files,
            dirs,
            open_streams: BTreeMap::new(),
            secrets: BTreeMap::new(),
            open_secrets: BTreeMap::new(),
            bundles: BTreeMap::new(),
            open_bundles: BTreeMap::new(),
            stdout: Vec::new(),
            stderr: Vec::new(),
            displays: Vec::new(),
            flushes: 0,
            closed_channels: 0,
            closed_streams: 0,
            released_secrets: 0,
            unloaded_bundles: 0,
            secret_read_calls: AtomicUsize::new(0),
            egress_requests: Vec::new(),
        }
    }

    fn advance_time(&mut self, delta_ns: u64) {
        self.monotonic_ns = self.monotonic_ns.saturating_add(delta_ns);
        self.system_unix_ns = self.system_unix_ns.saturating_add(delta_ns as i64);
    }

    fn add_secret(&mut self, info: SecretInfo, bytes: impl Into<Vec<u8>>) {
        self.secrets.insert(
            info.name.clone(),
            MockSecret {
                info,
                bytes: bytes.into(),
            },
        );
    }

    fn add_bundle(&mut self, mapping: BundleMapping) {
        self.bundles.insert(mapping.name.clone(), mapping);
    }

    fn channel_token(&self, channel: HostChannelId) -> Result<String, IpcError> {
        self.open_channels
            .get(&channel)
            .map(|(token, _)| token.clone())
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host channel"))
    }
}

impl HostBackend for MockHostBackend {
    fn monotonic_now_ns(&self) -> u64 {
        self.monotonic_ns
    }

    fn system_now_unix_ns(&self) -> i64 {
        self.system_unix_ns
    }

    fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        let len = usize::try_from(max_len)
            .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "max_len overflow"))?;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            self.rng_state = self
                .rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((self.rng_state >> 56) as u8);
        }
        Ok(out)
    }

    fn hash_seed(&mut self) -> (u64, u64) {
        self.rng_state = self.rng_state.wrapping_add(0x1234_5678_9abc_def0);
        (self.rng_state, self.rng_state.rotate_left(17))
    }

    fn open_default_channel(&mut self) -> Result<(HostChannelId, AccessMode), IpcError> {
        let token = self.default_channel_token.clone();
        self.open_channel_by_token(&token)
    }

    fn open_channel_by_token(
        &mut self,
        token: &str,
    ) -> Result<(HostChannelId, AccessMode), IpcError> {
        let Some(&mode) = self.channels_by_token.get(token) else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown channel token {token:?}"),
            ));
        };
        let id = HostChannelId(self.next_channel_id);
        self.next_channel_id += 1;
        self.open_channels.insert(id, (token.to_owned(), mode));
        Ok((id, mode))
    }

    fn close_channel(&mut self, channel: HostChannelId) {
        if self.open_channels.remove(&channel).is_some() {
            self.closed_channels += 1;
        }
    }

    fn fs_lookup(&self, channel: HostChannelId, path: &[u8]) -> Result<FsStat, IpcError> {
        let token = self.channel_token(channel)?;
        if let Some(bytes) = self.files.get(&(token.clone(), path.to_vec())) {
            return Ok(FsStat {
                kind: NodeKind::ByteStream,
                byte_length: bytes.len() as u64,
                latest_change: sha256_bytes(bytes),
                modified_unix_nanos: self.system_unix_ns,
                has_conflicts: false,
            });
        }
        if self.dirs.contains_key(&(token, path.to_vec())) {
            return Ok(FsStat {
                kind: NodeKind::Directory,
                byte_length: 0,
                latest_change: [0u8; 32],
                modified_unix_nanos: self.system_unix_ns,
                has_conflicts: false,
            });
        }
        Err(IpcError::new(IpcErrorCode::NotFound, "path not found"))
    }

    fn fs_list(
        &self,
        channel: HostChannelId,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        let token = self.channel_token(channel)?;
        if !self.dirs.contains_key(&(token.clone(), path.to_vec())) {
            return Err(IpcError::new(IpcErrorCode::NotFound, "directory not found"));
        }
        let mut entries = Vec::new();
        for ((tok, fpath), bytes) in &self.files {
            if tok != &token {
                continue;
            }
            let parent = match fpath.iter().rposition(|&b| b == b'/') {
                Some(idx) => &fpath[..idx],
                None => b"".as_slice(),
            };
            if parent == path {
                let name = match fpath.iter().rposition(|&b| b == b'/') {
                    Some(idx) => fpath[idx + 1..].to_vec(),
                    None => fpath.clone(),
                };
                if cursor.is_some_and(|c| name.as_slice() <= c) {
                    continue;
                }
                entries.push(FsEntry {
                    name,
                    path: fpath.clone(),
                    stat: FsStat {
                        kind: NodeKind::ByteStream,
                        byte_length: bytes.len() as u64,
                        latest_change: sha256_bytes(bytes),
                        modified_unix_nanos: self.system_unix_ns,
                        has_conflicts: false,
                    },
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let limit_usize = limit as usize;
        if entries.len() > limit_usize {
            let next_cursor = entries[limit_usize - 1].name.clone();
            entries.truncate(limit_usize);
            Ok((entries, Some(next_cursor)))
        } else {
            Ok((entries, None))
        }
    }

    fn fs_open(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        _mode: AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<HostStreamId, IpcError> {
        let token = self.channel_token(channel)?;
        let key = (token.clone(), path.to_vec());
        if self.dirs.contains_key(&key) {
            return Err(IpcError::new(
                IpcErrorCode::IsDirectory,
                "path is directory",
            ));
        }
        let exists = self.files.contains_key(&key);
        if exists && create && exclusive {
            return Err(IpcError::new(
                IpcErrorCode::AlreadyExists,
                "exclusive create failed",
            ));
        }
        if !exists {
            if !create {
                return Err(IpcError::new(IpcErrorCode::NotFound, "file not found"));
            }
            self.files.insert(key, Vec::new());
        }
        let id = HostStreamId(self.next_stream_id);
        self.next_stream_id += 1;
        self.open_streams.insert(
            id,
            MockStream {
                token,
                path: path.to_vec(),
            },
        );
        Ok(id)
    }

    fn close_stream(&mut self, stream: HostStreamId) {
        if self.open_streams.remove(&stream).is_some() {
            self.closed_streams += 1;
        }
    }

    fn fs_create_dir(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        _recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let token = self.channel_token(channel)?;
        self.dirs.insert((token, path.to_vec()), ());
        Ok(FsPatchReceipt {
            change: sha256_bytes(path),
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
        let token = self.channel_token(channel)?;
        let key = (token, path.to_vec());
        if let Some(old) = self.files.remove(&key) {
            return Ok(FsPatchReceipt {
                change: sha256_bytes(path),
                new_byte_length: 0,
                bytes_inserted: 0,
                bytes_deleted: old.len() as u64,
            });
        }
        if self.dirs.remove(&key).is_some() {
            return Ok(FsPatchReceipt {
                change: sha256_bytes(path),
                new_byte_length: 0,
                bytes_inserted: 0,
                bytes_deleted: 0,
            });
        }
        Err(IpcError::new(IpcErrorCode::NotFound, "path not found"))
    }

    fn fs_move(
        &mut self,
        channel: HostChannelId,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        let token = self.channel_token(channel)?;
        let Some(data) = self.files.remove(&(token.clone(), from_path.to_vec())) else {
            return Err(IpcError::new(IpcErrorCode::NotFound, "source not found"));
        };
        let len = data.len() as u64;
        self.files.insert((token, to_path.to_vec()), data);
        Ok(FsPatchReceipt {
            change: sha256_bytes(to_path),
            new_byte_length: len,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_conflicts(
        &self,
        channel: HostChannelId,
        _path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        let _ = self.channel_token(channel)?;
        Ok(Vec::new())
    }

    fn stream_stat(&self, stream: HostStreamId) -> Result<FsStat, IpcError> {
        let s = self
            .open_streams
            .get(&stream)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host stream"))?;
        let data = self
            .files
            .get(&(s.token.clone(), s.path.clone()))
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "backing stream deleted"))?;
        Ok(FsStat {
            kind: NodeKind::ByteStream,
            byte_length: data.len() as u64,
            latest_change: sha256_bytes(data),
            modified_unix_nanos: self.system_unix_ns,
            has_conflicts: false,
        })
    }

    fn stream_read_range(
        &self,
        stream: HostStreamId,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let s = self
            .open_streams
            .get(&stream)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host stream"))?;
        let data = self
            .files
            .get(&(s.token.clone(), s.path.clone()))
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "backing stream deleted"))?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let len = usize::try_from(max_len).unwrap_or(usize::MAX);
        let end = start.saturating_add(len).min(data.len());
        Ok(data[start..end].to_vec())
    }

    fn stream_splice(
        &mut self,
        stream: HostStreamId,
        ops: &[FsSpliceOp],
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let s = self
            .open_streams
            .get(&stream)
            .cloned()
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host stream"))?;
        let data = self
            .files
            .get_mut(&(s.token, s.path))
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "backing stream deleted"))?;
        let mut inserted = 0u64;
        let mut deleted = 0u64;
        for op in ops {
            let start = usize::try_from(op.offset)
                .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "offset overflow"))?;
            let del = usize::try_from(op.delete_len)
                .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "delete_len overflow"))?;
            if start > data.len() || start.saturating_add(del) > data.len() {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "splice range out of bounds",
                ));
            }
            data.splice(start..start + del, op.insert_bytes.iter().copied());
            inserted += op.insert_bytes.len() as u64;
            deleted += op.delete_len;
        }
        Ok(FsPatchReceipt {
            change: sha256_bytes(data),
            new_byte_length: data.len() as u64,
            bytes_inserted: inserted,
            bytes_deleted: deleted,
        })
    }

    fn stream_append(
        &mut self,
        stream: HostStreamId,
        bytes: &[u8],
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let s = self
            .open_streams
            .get(&stream)
            .cloned()
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host stream"))?;
        let data = self
            .files
            .get_mut(&(s.token, s.path))
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "backing stream deleted"))?;
        data.extend_from_slice(bytes);
        Ok(FsPatchReceipt {
            change: sha256_bytes(data),
            new_byte_length: data.len() as u64,
            bytes_inserted: bytes.len() as u64,
            bytes_deleted: 0,
        })
    }

    fn stream_truncate(
        &mut self,
        stream: HostStreamId,
        new_len: u64,
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let s = self
            .open_streams
            .get(&stream)
            .cloned()
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host stream"))?;
        let data = self
            .files
            .get_mut(&(s.token, s.path))
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "backing stream deleted"))?;
        let target = usize::try_from(new_len)
            .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "truncate overflow"))?;
        let old_len = data.len();
        data.resize(target, 0);
        Ok(FsPatchReceipt {
            change: sha256_bytes(data),
            new_byte_length: data.len() as u64,
            bytes_inserted: target.saturating_sub(old_len) as u64,
            bytes_deleted: old_len.saturating_sub(target) as u64,
        })
    }

    fn list_secrets(&self) -> Vec<SecretInfo> {
        self.secrets.values().map(|s| s.info.clone()).collect()
    }

    fn acquire_secret(&mut self, name: &str) -> Result<(HostSecretId, SecretInfo), IpcError> {
        let Some(secret) = self.secrets.get(name) else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown secret {name:?}"),
            ));
        };
        let id = HostSecretId(self.next_secret_id);
        self.next_secret_id += 1;
        self.open_secrets.insert(id, name.to_owned());
        Ok((id, secret.info.clone()))
    }

    fn release_secret(&mut self, secret: HostSecretId) {
        if self.open_secrets.remove(&secret).is_some() {
            self.released_secrets += 1;
        }
    }

    fn secret_authenticated_http(
        &mut self,
        secret: HostSecretId,
        request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        let name = self
            .open_secrets
            .get(&secret)
            .cloned()
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host secret"))?;
        self.egress_requests.push((name, request.url.clone()));
        Ok(EgressResponse {
            status: 200,
            headers: vec![EgressHeader {
                name: "x-redacted".to_owned(),
                value: b"true".to_vec(),
            }],
            body: b"ok:[REDACTED]".to_vec(),
            truncated: false,
        })
    }

    fn secret_resolve_read_only_bytes(&self, secret: HostSecretId) -> Result<Vec<u8>, IpcError> {
        self.secret_read_calls.fetch_add(1, Ordering::Relaxed);
        let name = self
            .open_secrets
            .get(&secret)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host secret"))?;
        let entry = self
            .secrets
            .get(name)
            .ok_or_else(|| IpcError::new(IpcErrorCode::NotFound, "missing secret"))?;
        Ok(entry.bytes.clone())
    }

    fn list_bundles(&self) -> Vec<String> {
        self.bundles.keys().cloned().collect()
    }

    fn load_bundle(
        &mut self,
        name: &str,
        _expected_sha256: Option<&str>,
    ) -> Result<(HostBundleId, BundleMapping), IpcError> {
        let Some(mapping) = self.bundles.get(name).cloned() else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown bundle {name:?}"),
            ));
        };
        let id = HostBundleId(self.next_bundle_id);
        self.next_bundle_id += 1;
        self.open_bundles.insert(id, name.to_owned());
        Ok((id, mapping))
    }

    fn unload_bundle(&mut self, bundle: HostBundleId) {
        if self.open_bundles.remove(&bundle).is_some() {
            self.unloaded_bundles += 1;
        }
    }

    fn io_write_chunk(&mut self, kind: OutputKind, data: &[u8]) -> Result<u64, IpcError> {
        match kind {
            OutputKind::Stdout => self.stdout.extend_from_slice(data),
            OutputKind::Stderr => self.stderr.extend_from_slice(data),
        }
        Ok(data.len() as u64)
    }

    fn io_emit_display(
        &mut self,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        self.displays
            .push((items.to_vec(), transient_id.map(str::to_owned)));
        Ok(())
    }

    fn io_flush(&mut self) -> Result<(), IpcError> {
        self.flushes += 1;
        Ok(())
    }
}

/// Minimal persistent warm interpreter test double exercising `UserSyscallGate`.
struct MockWarmRepl {
    vars: BTreeMap<String, i64>,
    gc_runs: u64,
    scratch_arena: crate::arena::ArenaId,
}

impl MockWarmRepl {
    fn new(scratch_arena: crate::arena::ArenaId) -> Self {
        Self {
            vars: BTreeMap::new(),
            gc_runs: 0,
            scratch_arena,
        }
    }

    fn eval_expr(&self, expr: &str) -> Result<i64, SessionError> {
        let expr = expr.trim();
        if let Some((lhs, rhs)) = expr.split_once('+') {
            return Ok(self.eval_expr(lhs)? + self.eval_expr(rhs)?);
        }
        if let Ok(val) = expr.parse::<i64>() {
            return Ok(val);
        }
        self.vars.get(expr).copied().ok_or_else(|| {
            SessionError::new(
                SessionErrorCode::InvalidInput,
                format!("undefined variable {expr:?}"),
            )
        })
    }
}

impl ReplExecutor<MockHostBackend> for MockWarmRepl {
    fn eval(
        &mut self,
        gate: &mut UserSyscallGate<'_, MockHostBackend>,
        request: &EvalRequest,
    ) -> Result<CellExecutionOutcome, SessionError> {
        // Allocate temporary scratch memory inside the per-cell scratch arena to
        // verify automatic deterministic scratch reclamation on cell finish.
        let _scratch_ptr = gate.arena_alloc(self.scratch_arena, 256, 16)?;
        if gate.check_interrupt() {
            return Ok(CellExecutionOutcome::interrupted("interrupted before eval"));
        }
        let code = request.code.trim();
        if let Some((name, rhs)) = code.split_once('=') {
            let value = self.eval_expr(rhs)?;
            self.vars.insert(name.trim().to_owned(), value);
            return Ok(CellExecutionOutcome::ok(None));
        }
        let value = self.eval_expr(code)?;
        Ok(CellExecutionOutcome::ok(Some(value.to_string())))
    }

    fn complete(
        &self,
        code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, SessionError> {
        let prefix = &code[..cursor_byte_offset as usize];
        let matches = self
            .vars
            .keys()
            .filter(|name| name.starts_with(prefix))
            .map(|name| CompletionItem {
                text: name.clone(),
                kind: CompletionKind::Variable,
                type_hint: Some("int".to_owned()),
                signature: None,
            })
            .collect();
        Ok(CompletionResult {
            cursor_start: 0,
            cursor_end: cursor_byte_offset,
            matches,
        })
    }

    fn inspect(
        &self,
        expression: &str,
        detail: InspectDetail,
    ) -> Result<InspectResult, SessionError> {
        let Some(&value) = self.vars.get(expression) else {
            return Ok(InspectResult {
                found: false,
                name: expression.to_owned(),
                type_name: None,
                signature: None,
                docstring: None,
                source: None,
                shape_summary: None,
                module_name: None,
            });
        };
        Ok(InspectResult {
            found: true,
            name: expression.to_owned(),
            type_name: Some("int".to_owned()),
            signature: None,
            docstring: Some(format!("Warm integer value = {value}")),
            source: (detail == InspectDetail::Verbose).then(|| format!("{expression} = {value}")),
            shape_summary: None,
            module_name: Some("__main__".to_owned()),
        })
    }

    fn reset(&mut self, options: &ResetOptions) -> Result<(), SessionError> {
        if options.clear_namespace {
            self.vars.clear();
        }
        if options.run_gc {
            self.gc_runs += 1;
        }
        Ok(())
    }

    fn tracked_objects(&self) -> u64 {
        self.vars.len() as u64
    }
}

fn sha256_hex_of(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[test]
fn crypto_sha256_and_hmac_sha256_match_standard_vectors() {
    // NIST FIPS 180-4 SHA-256 test vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 64]),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );

    // RFC 4231 Test Case 2: HMAC-SHA256(key = "Jefe", data = "what do ya want for nothing?").
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let mut mac_hex = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write;
        let _ = write!(&mut mac_hex, "{b:02x}");
    }
    assert_eq!(
        mac_hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

// =============================================================================
// Group A: `arena.rs` — `std::alloc::Allocator`, Alignment, Quota OOM & Reset
// =============================================================================

#[test]
fn arena_box_new_in_and_vec_new_in_track_live_peak_and_reclaim() {
    let arena = L4Arena::new(ArenaId::new(1).unwrap(), ArenaPurpose::CpythonHeap, 4096)
        .expect("create arena");
    let alloc_a = arena.allocator();
    let alloc_b = alloc_a.clone();

    {
        let boxed: Box<[u64; 8], _> = Box::new_in([7u64; 8], alloc_a.clone());
        assert_eq!(boxed.iter().sum::<u64>(), 56);
        let q1 = arena.quota();
        assert_eq!(q1.allocated_bytes, 64);
        assert_eq!(q1.peak_bytes, 64);
        assert_eq!(q1.live_allocations, 1);

        let mut vec: Vec<u64, _> = Vec::new_in(alloc_b);
        for i in 0..32u64 {
            vec.push(i * 3);
        }
        assert_eq!(vec.len(), 32);
        assert_eq!(vec[31], 93);

        let q2 = arena.quota();
        assert!(q2.allocated_bytes >= 64 + 32 * 8);
        assert_eq!(q2.peak_bytes, q2.allocated_bytes);
        assert_eq!(q2.live_allocations, 2);

        // Move ownership across clones: dropping `boxed` and `vec` releases exact bytes.
        drop(boxed);
        assert_eq!(arena.quota().live_allocations, 1);
    }

    let after_drop = arena.quota();
    assert_eq!(after_drop.allocated_bytes, 0);
    assert_eq!(after_drop.live_allocations, 0);
    assert!(after_drop.peak_bytes >= 64 + 32 * 8);

    // Deterministic reset clears peak and advances generation cleanly.
    let report = arena.reset().expect("reset empty arena");
    assert_eq!(report.new_generation, 2);
    assert_eq!(arena.quota().peak_bytes, 0);
}

#[test]
fn arena_allocator_alignment_zeroed_and_zst_contract() {
    #[repr(align(256))]
    struct OverAligned([u8; 256]);

    let arena = L4Arena::new(ArenaId::new(2).unwrap(), ArenaPurpose::NativeBundle, 16_384)
        .expect("create arena");
    let alloc = arena.allocator();

    // Over-aligned Box::new_in.
    let aligned_box = Box::new_in(OverAligned([0x5a; 256]), alloc.clone());
    let raw_addr = (&*aligned_box as *const OverAligned) as usize;
    assert_eq!(raw_addr % 256, 0);
    assert!(aligned_box.0.iter().all(|&b| b == 0x5a));
    drop(aligned_box);

    // Direct allocate_zeroed across alignments up to 4096 bytes.
    for align in [1usize, 2, 4, 8, 16, 64, 256, 4096] {
        let layout = Layout::from_size_align(align, align).expect("valid layout");
        let block = alloc.allocate_zeroed(layout).expect("allocate_zeroed");
        assert_eq!(block.len(), align);
        assert_eq!(block.cast::<u8>().addr().get() % align, 0);
        // SAFETY: `block` is a live zero-initialized allocation of `align` bytes.
        let slice = unsafe { std::slice::from_raw_parts(block.cast::<u8>().as_ptr(), align) };
        assert!(slice.iter().all(|&b| b == 0));
        // SAFETY: `block` was allocated by `alloc` with `layout`.
        unsafe { alloc.deallocate(block.cast(), layout) };
    }

    // Zero-sized layout obeys Allocator without consuming quota.
    let zst_layout = Layout::from_size_align(0, 64).expect("zst layout");
    let zst = alloc.allocate(zst_layout).expect("zst allocate");
    assert_eq!(zst.len(), 0);
    assert_eq!(zst.cast::<u8>().addr().get() % 64, 0);
    assert_eq!(arena.quota().allocated_bytes, 0);
    // SAFETY: `zst` matches `zst_layout`.
    unsafe { alloc.deallocate(zst.cast(), zst_layout) };
    assert_eq!(arena.quota().live_allocations, 0);
}

#[test]
fn arena_allocator_grow_grow_zeroed_and_shrink_preserve_data_and_quotas() {
    let arena =
        L4Arena::new(ArenaId::new(3).unwrap(), ArenaPurpose::IpcRing, 2048).expect("create arena");
    let alloc = arena.allocator();

    let l1 = Layout::from_size_align(32, 8).unwrap();
    let b1 = alloc.allocate(l1).expect("initial alloc");
    // SAFETY: `b1` is valid for 32 writable bytes.
    unsafe { b1.cast::<u8>().as_ptr().write_bytes(0xAB, 32) };
    assert_eq!(arena.quota().allocated_bytes, 32);

    // Grow zeroed + increase alignment (8 -> 64).
    let l2 = Layout::from_size_align(128, 64).unwrap();
    // SAFETY: `b1`/`l1` is a live allocation from `alloc`.
    let b2 = unsafe { alloc.grow_zeroed(b1.cast(), l1, l2) }.expect("grow_zeroed");
    assert_eq!(b2.len(), 128);
    assert_eq!(b2.cast::<u8>().addr().get() % 64, 0);
    assert_eq!(arena.quota().allocated_bytes, 128);
    assert_eq!(arena.quota().peak_bytes, 128);
    // SAFETY: `b2` is readable for 128 bytes.
    let s2 = unsafe { std::slice::from_raw_parts(b2.cast::<u8>().as_ptr(), 128) };
    assert!(s2[..32].iter().all(|&b| b == 0xAB));
    assert!(s2[32..].iter().all(|&b| b == 0));

    // Shrink down to 48 bytes (releases 80 bytes while keeping peak = 128).
    let l3 = Layout::from_size_align(48, 16).unwrap();
    // SAFETY: `b2`/`l2` is the current live allocation.
    let b3 = unsafe { alloc.shrink(b2.cast(), l2, l3) }.expect("shrink");
    assert_eq!(b3.len(), 48);
    assert_eq!(b3.cast::<u8>().addr().get() % 16, 0);
    assert_eq!(arena.quota().allocated_bytes, 48);
    assert_eq!(arena.quota().peak_bytes, 128);
    // SAFETY: `b3` is readable for 48 bytes.
    let s3 = unsafe { std::slice::from_raw_parts(b3.cast::<u8>().as_ptr(), 48) };
    assert!(s3[..32].iter().all(|&b| b == 0xAB));
    assert!(s3[32..48].iter().all(|&b| b == 0));

    // Shrink to zero bytes frees allocation completely.
    let l4 = Layout::from_size_align(0, 16).unwrap();
    // SAFETY: `b3`/`l3` is the current live allocation.
    let b4 = unsafe { alloc.shrink(b3.cast(), l3, l4) }.expect("shrink to zero");
    assert_eq!(b4.len(), 0);
    assert_eq!(arena.quota().allocated_bytes, 0);
    assert_eq!(arena.quota().live_allocations, 0);

    // Vec::with_capacity_in + shrink_to_fit exercises grow/shrink end-to-end.
    let mut vec: Vec<u32, _> = Vec::with_capacity_in(64, alloc.clone());
    vec.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(arena.quota().allocated_bytes, 256);
    vec.shrink_to_fit();
    assert_eq!(arena.quota().allocated_bytes, 16);
    assert_eq!(arena.quota().peak_bytes, 256);
    assert_eq!(vec.as_slice(), &[1, 2, 3, 4]);
    drop(vec);
    assert_eq!(arena.quota().allocated_bytes, 0);
}

#[test]
fn arena_allocator_quota_oom_fails_closed_and_preserves_live_blocks() {
    let arena = L4Arena::new(ArenaId::new(4).unwrap(), ArenaPurpose::Scratch, 256)
        .expect("create bounded arena");
    let alloc = arena.allocator();

    // Vec::try_reserve must fail cleanly on OOM without losing existing elements.
    let mut vec: Vec<u64, _> = Vec::with_capacity_in(8, alloc.clone()); // 64 bytes
    vec.extend_from_slice(&[10, 20, 30, 40]);
    assert_eq!(arena.quota().allocated_bytes, 64);

    assert!(vec.try_reserve(100).is_err());
    assert_eq!(vec.as_slice(), &[10, 20, 30, 40]);
    assert_eq!(arena.quota().allocated_bytes, 64);
    assert!(arena.diagnostics().oom_failures >= 1);

    // Direct grow exceeding quota leaves original block intact and usable.
    let l_small = Layout::from_size_align(128, 8).unwrap();
    let block = alloc
        .allocate(l_small)
        .expect("fits in remaining 192 bytes");
    // SAFETY: `block` is writable for 128 bytes.
    unsafe { block.cast::<u8>().as_ptr().write_bytes(0xCC, 128) };
    assert_eq!(arena.quota().allocated_bytes, 192);

    let l_too_big = Layout::from_size_align(256, 8).unwrap();
    // SAFETY: `block`/`l_small` is live; failed grow preserves `block`.
    assert!(unsafe { alloc.grow(block.cast(), l_small, l_too_big) }.is_err());
    assert_eq!(arena.quota().allocated_bytes, 192);
    // SAFETY: `block` remains valid after failed grow.
    let intact = unsafe { std::slice::from_raw_parts(block.cast::<u8>().as_ptr(), 128) };
    assert!(intact.iter().all(|&b| b == 0xCC));

    // SAFETY: `block`/`l_small` is still live.
    unsafe { alloc.deallocate(block.cast(), l_small) };
    drop(vec);
    assert_eq!(arena.quota().allocated_bytes, 0);
    assert_eq!(arena.quota().live_allocations, 0);
}

#[test]
fn arena_deterministic_reset_reclaims_guest_memory_and_revokes_stale_allocators() {
    let arena =
        L4Arena::new(ArenaId::new(5).unwrap(), ArenaPurpose::Scratch, 4096).expect("create arena");
    let gen1_alloc = arena.allocator();
    let live_box = Box::new_in(0xdead_beef_u64, gen1_alloc.clone());

    // Cannot reset while Rust `Box` is still alive (zero UAF / zero quota bypass).
    assert_eq!(
        arena.reset(),
        Err(ArenaError::LiveRustAllocations {
            arena: ArenaId::new(5).unwrap(),
            count: 1,
            bytes: 8,
        })
    );
    assert_eq!(*live_box, 0xdead_beef_u64);
    drop(live_box);

    // Guest linear allocations are deterministically reclaimed on reset.
    let p1 = arena.guest_alloc(1024, 64).expect("guest alloc 1");
    let p2 = arena.guest_alloc(2048, 256).expect("guest alloc 2");
    assert_ne!(p1, p2);
    assert_eq!(arena.quota().allocated_bytes, 3072);
    assert_eq!(arena.quota().live_allocations, 2);

    let report = arena.reset().expect("deterministic compartment reset");
    assert_eq!(report.reclaimed_guest_allocations, 2);
    assert_eq!(report.reclaimed_guest_bytes, 3072);
    assert_eq!(report.new_generation, 2);
    assert_eq!(arena.quota().allocated_bytes, 0);
    assert_eq!(arena.quota().peak_bytes, 0);
    assert_eq!(arena.quota().live_allocations, 0);

    // Old generation allocator fails closed!
    assert!(gen1_alloc.allocate(Layout::new::<u64>()).is_err());

    // Fresh generation allocator works cleanly up to full 4096-byte quota.
    let gen2_alloc = arena.allocator();
    let full = gen2_alloc
        .allocate(Layout::from_size_align(4096, 64).unwrap())
        .expect("full quota available after reset");
    assert_eq!(arena.quota().allocated_bytes, 4096);
    // SAFETY: `full` matches its allocation layout.
    unsafe { gen2_alloc.deallocate(full.cast(), Layout::from_size_align(4096, 64).unwrap()) };
}

#[test]
fn arena_guest_linear_memory_coalescing_and_forgery_rejection() {
    let arena = L4Arena::new(ArenaId::new(6).unwrap(), ArenaPurpose::CpythonHeap, 4096)
        .expect("create arena");

    let a = arena.guest_alloc(1024, 16).expect("alloc A");
    let b = arena.guest_alloc(1024, 64).expect("alloc B");
    let c = arena.guest_alloc(2048, 256).expect("alloc C");
    assert!(a >= WASM64_PAGE_BYTES);
    assert_eq!(a % 16, 0);
    assert_eq!(b % 64, 0);
    assert_eq!(c % 256, 0);
    assert!(arena.guest_alloc(1, 1).is_err());

    // Reject forged, wrong-size, wrong-align, and non-power-of-two calls.
    assert!(matches!(
        arena.guest_dealloc(a + 8, 1024, 16),
        Err(ArenaError::InvalidAllocation { .. })
    ));
    assert!(matches!(
        arena.guest_dealloc(a, 512, 16),
        Err(ArenaError::InvalidAllocation { .. })
    ));
    assert!(matches!(
        arena.guest_dealloc(a, 1024, 32),
        Err(ArenaError::InvalidAllocation { .. })
    ));
    assert!(matches!(
        arena.guest_alloc(16, 3),
        Err(ArenaError::InvalidAlignment { align: 3 })
    ));

    // Free out of order (A, C, then B) -> must coalesce back to full 4096 span.
    arena.guest_dealloc(a, 1024, 16).expect("free A");
    assert!(matches!(
        arena.guest_dealloc(a, 1024, 16),
        Err(ArenaError::InvalidAllocation { .. })
    )); // double-free rejected
    arena.guest_dealloc(c, 2048, 256).expect("free C");
    arena.guest_dealloc(b, 1024, 64).expect("free B");

    let full = arena
        .guest_alloc(4096, 64)
        .expect("coalesced full span alloc");
    assert_eq!(full, a);
    arena.guest_dealloc(full, 4096, 64).expect("free full");
}

#[test]
fn arena_pool_compartment_partitioning_and_va_reuse() {
    let mut pool = ArenaPool::new(1024 * 1024, 8).expect("create 1 MiB pool");
    let kernel_id = pool
        .create_arena(ArenaPurpose::Kernel, 256 * 1024)
        .expect("kernel");
    let cpy_id = pool
        .create_arena(ArenaPurpose::CpythonHeap, 512 * 1024)
        .expect("cpython");
    let ipc_id = pool
        .create_arena(ArenaPurpose::IpcRing, 128 * 1024)
        .expect("ipc");
    let scratch_id = pool
        .create_arena(ArenaPurpose::Scratch, 128 * 1024)
        .expect("scratch");

    assert_eq!(pool.available_limit_bytes(), 0);
    // Cannot oversubscribe pool!
    assert!(matches!(
        pool.create_arena(ArenaPurpose::NativeBundle, 1),
        Err(ArenaError::QuotaExceeded { .. })
    ));

    // Exhausting scratch never starves kernel or CPython heap.
    let s_ptr = pool
        .guest_alloc(scratch_id, 128 * 1024, 64)
        .expect("fill scratch");
    assert!(pool.guest_alloc(scratch_id, 1, 1).is_err());
    let k_ptr = pool
        .guest_alloc(kernel_id, 1024, 64)
        .expect("kernel unaffected");
    let c_ptr = pool
        .guest_alloc(cpy_id, 2048, 64)
        .expect("cpython unaffected");
    assert_ne!(s_ptr, k_ptr);
    assert_ne!(k_ptr, c_ptr);

    // Non-overlapping VA ranges across all 4 arenas.
    let bases: Vec<u64> = [kernel_id, cpy_id, ipc_id, scratch_id]
        .into_iter()
        .map(|id| pool.arena(id).unwrap().diagnostics().base_offset)
        .collect();
    assert!(bases[0] < bases[1] && bases[1] < bases[2] && bases[2] < bases[3]);

    // Destroying scratch returns both quota and virtual address span for reuse.
    let old_scratch_base = bases[3];
    let destroy_report = pool.destroy_arena(scratch_id).expect("destroy scratch");
    assert_eq!(destroy_report.reclaimed_guest_bytes, 128 * 1024);
    assert_eq!(pool.available_limit_bytes(), 128 * 1024);

    let reused_id = pool
        .create_arena(ArenaPurpose::NativeBundle, 128 * 1024)
        .expect("recreate in freed quota");
    assert_eq!(
        pool.arena(reused_id).unwrap().diagnostics().base_offset,
        old_scratch_base
    );

    // Destroying an arena with live Rust Box fails closed.
    let live_box = Box::new_in(99u64, pool.allocator(reused_id).unwrap());
    assert!(matches!(
        pool.destroy_arena(reused_id),
        Err(ArenaError::LiveRustAllocations { count: 1, .. })
    ));
    drop(live_box);
    pool.destroy_arena(reused_id)
        .expect("destroy succeeds once Rust objects drop");
}

// =============================================================================
// Group B: `scheduler.rs` — WASI 0.3.3 Cooperative Scheduling & Cancel
// =============================================================================

#[test]
fn scheduler_fifo_round_robin_and_fuel_quanta() {
    let mut sched = CoopScheduler::default();
    let t1 = sched
        .spawn_task(
            "worker-1",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            250,
        )
        .unwrap();
    let t2 = sched
        .spawn_task(
            "worker-2",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            250,
        )
        .unwrap();
    let t3 = sched
        .spawn_task(
            "worker-3",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            250,
        )
        .unwrap();
    assert_eq!(sched.active_task_count(), 3);

    // Exact FIFO round-robin across 2 full cycles.
    let mut observed = Vec::new();
    let first = sched.dispatch_next(0).unwrap().unwrap();
    observed.push(first);

    // Verify fuel quantum advice.
    assert_eq!(sched.consume_fuel(60).unwrap(), YieldAdvice::Continue);
    assert_eq!(sched.consume_fuel(40).unwrap(), YieldAdvice::YieldRequired);

    for step in 1..6u64 {
        let next = sched.yield_current(step * 10).unwrap().unwrap();
        observed.push(next);
    }
    assert_eq!(observed, vec![t1, t2, t3, t1, t2, t3]);

    // Exhausting total_fuel_limit returns FuelExhausted; replenish_fuel restores it.
    assert_eq!(sched.consume_fuel(100).unwrap(), YieldAdvice::YieldRequired);
    let _ = sched.yield_current(70).unwrap(); // -> t1
    let _ = sched.yield_current(80).unwrap(); // -> t2
    let _ = sched.yield_current(90).unwrap(); // -> t3
    assert_eq!(sched.current_task(), Some(t3));
    assert_eq!(sched.consume_fuel(100).unwrap(), YieldAdvice::YieldRequired);
    assert_eq!(
        sched.consume_fuel(100),
        Err(SchedulerError::FuelExhausted {
            task_id: t3,
            limit: 250,
        })
    );
    assert_eq!(sched.replenish_fuel(t3, 200).unwrap(), 450);
    assert_eq!(sched.consume_fuel(100).unwrap(), YieldAdvice::YieldRequired);
}

#[test]
fn scheduler_priority_ordering_and_anti_starvation_fairness() {
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 16,
        fairness_streak_limit: 2,
    })
    .unwrap();

    let bg = sched
        .spawn_task(
            "bg",
            TaskKind::UserWorker,
            TaskPriority::Background,
            10,
            1000,
        )
        .unwrap();
    let norm = sched
        .spawn_task("norm", TaskKind::UserWorker, TaskPriority::Normal, 10, 1000)
        .unwrap();
    let high = sched
        .spawn_task(
            "high",
            TaskKind::ReplCell { cell_id: 1 },
            TaskPriority::High,
            10,
            1000,
        )
        .unwrap();
    let crit = sched
        .spawn_task(
            "crit",
            TaskKind::KernelService,
            TaskPriority::Critical,
            10,
            1000,
        )
        .unwrap();

    let mut order = Vec::new();
    order.push(sched.dispatch_next(0).unwrap().unwrap());
    for tick in 1..12u64 {
        order.push(sched.yield_current(tick).unwrap().unwrap());
    }

    // Critical runs first (priority order), AND every lower band runs within bounded ticks.
    assert_eq!(order[0], crit);
    assert_eq!(order[1], crit);
    assert!(order.contains(&high), "high must not starve: {order:?}");
    assert!(order.contains(&norm), "normal must not starve: {order:?}");
    assert!(order.contains(&bg), "background must not starve: {order:?}");
}

#[test]
fn scheduler_waitable_park_wake_one_wake_all_and_direct_wake() {
    let mut sched = CoopScheduler::default();
    let waitable = WaitableId::new(u64::MAX); // full u64 range never collides with TaskDirect
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 50, 500)
        .unwrap();
    let t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 50, 500)
        .unwrap();
    let t3 = sched
        .spawn_task("t3", TaskKind::UserWorker, TaskPriority::Normal, 50, 500)
        .unwrap();
    assert_ne!(waitable, WaitableId::for_task(t1));

    // Park all 3 tasks on `waitable` in order t1, t2, t3.
    for expected in [t1, t2, t3] {
        assert_eq!(sched.dispatch_next(100).unwrap(), Some(expected));
        assert_eq!(sched.park_current(waitable, None, 100).unwrap(), None);
        assert_eq!(
            sched.task_state(expected).unwrap(),
            TaskState::Parked(waitable)
        );
    }
    assert_eq!(sched.waiter_count(waitable), 3);
    assert_eq!(sched.dispatch_next(200).unwrap(), None);

    // wake_one wakes oldest waiter (t1) with WakeReason::Woken.
    assert_eq!(sched.wake_one(waitable), Some(t1));
    assert_eq!(sched.task_state(t1).unwrap(), TaskState::Ready);
    assert_eq!(
        sched.task_snapshot(t1).unwrap().last_wake_reason,
        Some(WakeReason::Woken)
    );
    assert_eq!(sched.waiter_count(waitable), 2);

    // Direct wake_task on already-ready t1 returns false; on parked t3 returns true.
    assert!(!sched.wake_task(t1).unwrap());
    assert!(sched.wake_task(t3).unwrap());
    assert_eq!(sched.waiter_count(waitable), 1);

    // wake_all wakes remaining waiter (t2).
    assert_eq!(sched.wake_all(waitable), vec![t2]);
    assert_eq!(sched.waiter_count(waitable), 0);
}

#[test]
fn scheduler_monotonic_timeouts_and_zero_timeout_immediate_return() {
    let mut sched = CoopScheduler::default();
    let t_fast = sched
        .spawn_task("fast", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    let t_slow = sched
        .spawn_task("slow", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    let t_inf = sched
        .spawn_task("inf", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();

    // Zero timeout returns immediately without parking.
    assert_eq!(sched.dispatch_next(1_000).unwrap(), Some(t_fast));
    assert_eq!(
        sched
            .park_current(WaitableId::for_task(t_fast), Some(0), 1_000)
            .unwrap(),
        Some(WakeReason::TimedOut)
    );
    assert_eq!(sched.task_state(t_fast).unwrap(), TaskState::Running);

    // Park t_fast (deadline 1500), t_slow (deadline 2000), t_inf (no timeout).
    assert_eq!(
        sched
            .park_current(WaitableId::for_task(t_fast), Some(500), 1_000)
            .unwrap(),
        None
    );
    assert_eq!(sched.dispatch_next(1_000).unwrap(), Some(t_slow));
    assert_eq!(
        sched
            .park_current(WaitableId::for_task(t_slow), Some(1_000), 1_000)
            .unwrap(),
        None
    );
    assert_eq!(sched.dispatch_next(1_000).unwrap(), Some(t_inf));
    assert_eq!(
        sched
            .park_current(WaitableId::for_task(t_inf), None, 1_000)
            .unwrap(),
        None
    );

    assert!(sched.poll_timers(1_499).is_empty());
    assert_eq!(sched.poll_timers(1_500), vec![t_fast]);
    assert_eq!(
        sched.task_snapshot(t_fast).unwrap().last_wake_reason,
        Some(WakeReason::TimedOut)
    );
    assert_eq!(sched.poll_timers(2_000), vec![t_slow]);
    assert_eq!(
        sched.task_state(t_inf).unwrap(),
        TaskState::Parked(WaitableId::for_task(t_inf))
    );
}

#[test]
fn scheduler_non_destructive_cancel_and_interrupt_preserve_warm_sibling_tasks() {
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 4,
        fairness_streak_limit: 4,
    })
    .unwrap();

    let warm_bg = sched
        .spawn_task(
            "warm-bg",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            1000,
        )
        .unwrap();
    let cell = sched
        .spawn_task(
            "cell-1",
            TaskKind::ReplCell { cell_id: 1 },
            TaskPriority::High,
            100,
            1000,
        )
        .unwrap();

    // Dispatch cell and park it on a waitable.
    assert_eq!(sched.dispatch_next(0).unwrap(), Some(cell));
    let w = WaitableId::new(7);
    assert_eq!(sched.park_current(w, Some(10_000), 0).unwrap(), None);

    // Signal cooperative interrupt -> wakes parked cell immediately with Interrupted!
    assert_eq!(
        sched.request_interrupt(cell).unwrap(),
        InterruptDisposition::Signalled
    );
    assert_eq!(
        sched.request_interrupt(cell).unwrap(),
        InterruptDisposition::AlreadyPending
    );
    assert_eq!(sched.task_state(cell).unwrap(), TaskState::Ready);
    assert_eq!(
        sched.task_snapshot(cell).unwrap().last_wake_reason,
        Some(WakeReason::Interrupted)
    );

    // Dispatch cell: check_interrupt() is true, consume_fuel returns Interrupted,
    // and attempting to re-park immediately returns WakeReason::Interrupted (no deadlock).
    assert_eq!(sched.dispatch_next(5).unwrap(), Some(cell));
    assert!(sched.check_interrupt());
    assert_eq!(sched.consume_fuel(1).unwrap(), YieldAdvice::Interrupted);
    assert_eq!(
        sched.park_current(w, None, 5).unwrap(),
        Some(WakeReason::Interrupted)
    );

    // Non-destructive cancel transitions cell -> Cancelled while keeping warm_bg alive!
    assert_eq!(
        sched.cancel_task(cell).unwrap(),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Running
        }
    );
    assert_eq!(
        sched.cancel_task(cell).unwrap(),
        CancelTaskOutcome::AlreadyCancelled
    );
    assert_eq!(sched.task_state(cell).unwrap(), TaskState::Cancelled);
    assert_eq!(sched.active_task_count(), 1);
    assert_eq!(sched.current_task(), None);

    // Warm sibling task runs and completes cleanly after cell cancellation.
    assert_eq!(sched.dispatch_next(10).unwrap(), Some(warm_bg));
    assert!(!sched.check_interrupt());
    assert_eq!(sched.complete_current().unwrap(), warm_bg);
    assert_eq!(
        sched.cancel_task(warm_bg).unwrap(),
        CancelTaskOutcome::AlreadyCompleted
    );
    assert_eq!(sched.active_task_count(), 0);
    assert_eq!(sched.reap_finished(), 2);
}

#[test]
fn scheduler_enforces_max_live_tasks_quota() {
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 2,
        fairness_streak_limit: 2,
    })
    .unwrap();
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    let _t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    assert_eq!(
        sched.spawn_task("t3", TaskKind::UserWorker, TaskPriority::Normal, 10, 100),
        Err(SchedulerError::TaskLimitReached { max_live_tasks: 2 })
    );

    // Cancelling one task immediately restores capacity.
    let _ = sched.cancel_task(t1).unwrap();
    assert!(
        sched
            .spawn_task("t3", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
            .is_ok()
    );
}

// =============================================================================
// Group C: `ipc.rs` — Capability Isolation, Forgery, Quotas, L4Kernel & REPL
// =============================================================================

#[test]
fn ipc_capability_forgery_revocation_type_confusion_and_compartment_isolation() {
    let mut host = MockHostBackend::new();
    let numpy_sha = sha256_hex_of(b"numpy-wasm64-image");
    host.add_bundle(BundleMapping {
        name: "numpy".to_owned(),
        version: "2.2.0".to_owned(),
        sha256: numpy_sha.clone(),
        base_memory_offset: 0x20_0000,
        mapped_bytes: 65_536,
        table_base: 1024,
        init_symbol: Some("PyInit_numpy".to_owned()),
        exports_python_module: Some("numpy".to_owned()),
        symbols: vec![BundleSymbol {
            name: "PyInit_numpy".to_owned(),
            table_index: 1024,
            signature_hash: 0xabcd_1234,
        }],
    });
    host.add_secret(
        SecretInfo {
            name: "API_TOKEN".to_owned(),
            profile: "dev".to_owned(),
            allow_egress_injection: true,
            allow_read_only_bytes: false,
            allowed_hosts: vec!["api.example.com".to_owned()],
        },
        b"super-secret-value",
    );

    let config = L4KernelConfig::default()
        .allow_bundle("numpy", numpy_sha)
        .unwrap();
    let mut kernel = L4Kernel::boot(host, config).expect("boot kernel");

    let user = CompartmentId::USER_SPACE;
    let other = CompartmentId::new(2);

    let chan = kernel.bind_default_channel(user).expect("bind default");
    let stream = kernel
        .fs_open(
            user,
            Some(chan),
            b"hello.txt",
            AccessMode::ReadOnly,
            false,
            false,
        )
        .expect("open byte stream");
    let secret = kernel
        .acquire_secret(user, "API_TOKEN")
        .expect("acquire secret");
    let bundle = kernel
        .load_bundle(user, "numpy", None)
        .expect("load bundle");
    let io_out = kernel
        .open_output(user, OutputKind::Stdout)
        .expect("open stdout");

    // 1. Unknown slot forgery rejected fail-closed.
    let forged_unknown = CapHandle::from_raw_parts(999, 1, 0xdead_beef);
    assert_eq!(
        kernel
            .fs_stream_stat(user, forged_unknown)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );

    // 2. Single-bit MAC tag tamper and generation tamper rejected fail-closed.
    let (slot, generation, tag) = stream.raw_parts();
    let tampered_tag = CapHandle::from_raw_parts(slot, generation, tag ^ 1);
    let tampered_gen = CapHandle::from_raw_parts(slot, generation + 1, tag);
    assert_eq!(
        kernel.fs_stream_stat(user, tampered_tag).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.fs_stream_stat(user, tampered_gen).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );

    // 3. Capability type confusion rejected fail-closed.
    assert_eq!(
        kernel.fs_stream_stat(user, secret).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.secret_metadata(user, bundle).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.stream_write(user, stream, b"nope").unwrap_err().code,
        IpcErrorCode::AccessDenied
    );

    // 4. Cross-compartment isolation: `other` cannot use or revoke `user`'s handles,
    //    nor access `user` or `kernel` arenas!
    assert_eq!(
        kernel.fs_stream_stat(other, stream).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.secret_metadata(other, secret).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.bundle_info(other, bundle).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel
            .stream_write(other, io_out, b"cross")
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.revoke_handle(other, stream).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel
            .create_arena(user, ArenaPurpose::Kernel, 4096)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel
            .arena_alloc(user, kernel.kernel_arena_id(), 64, 8)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel
            .arena_alloc(other, kernel.cpython_arena_id(), 64, 8)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );

    // 5. Revocation rejects stale handle with StaleHandle and closes host resource.
    let other_out = kernel.open_output(other, OutputKind::Stderr).unwrap();
    kernel.revoke_handle(user, stream).expect("revoke stream");
    assert_eq!(kernel.host().closed_streams, 1);
    assert_eq!(
        kernel.fs_stream_stat(user, stream).unwrap_err().code,
        IpcErrorCode::StaleHandle
    );
    assert_eq!(
        kernel.revoke_handle(user, stream).unwrap_err().code,
        IpcErrorCode::StaleHandle
    );
    // Forged tag against revoked slot still rejected as AccessDenied.
    assert_eq!(
        kernel.fs_stream_stat(user, tampered_tag).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );

    // 6. Full compartment revocation cleans all remaining `user` handles without touching `other`.
    let revoked_count = kernel.revoke_compartment_handles(user);
    assert_eq!(revoked_count, 4); // chan, secret, bundle, io_out
    assert_eq!(kernel.compartment_handle_count(user), 0);
    assert_eq!(kernel.compartment_handle_count(other), 1);
    assert_eq!(kernel.host().closed_channels, 1);
    assert_eq!(kernel.host().released_secrets, 1);
    assert_eq!(kernel.host().unloaded_bundles, 1);
    assert!(kernel.stream_write(other, other_out, b"alive").is_ok());
}

#[test]
fn ipc_patchfs_rights_paths_and_quotas_enforced_fail_closed() {
    let host = MockHostBackend::new();
    let config = L4KernelConfig {
        max_open_handles_per_compartment: 2,
        max_path_bytes: 32,
        max_path_depth: 3,
        max_read_bytes_per_op: 8,
        max_total_read_bytes: 12,
        max_write_bytes_per_op: 8,
        max_total_write_bytes: 12,
        ..L4KernelConfig::default()
    };
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;

    // Path normalization & traversal defense (arbitrary non-NUL binary bytes allowed).
    assert_eq!(
        validate_byte_path(b"a/b/../\xff\xfe.bin", 32, 4).unwrap(),
        b"a/\xff\xfe.bin"
    );
    assert_eq!(
        validate_byte_path(b"a/../../escape", 32, 4)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        validate_byte_path(b"bad\0path", 32, 4).unwrap_err().code,
        IpcErrorCode::InvalidInput
    );
    assert_eq!(
        validate_byte_path(b"a/b/c/d", 32, 3).unwrap_err().code,
        IpcErrorCode::QuotaExceeded
    );

    // ReadOnly channel blocks all mutations.
    let ro_chan = kernel.bind_channel(user, "chan-ro").expect("bind ro");
    assert_eq!(
        kernel
            .fs_open(
                user,
                Some(ro_chan),
                b"readonly.bin",
                AccessMode::ReadWrite,
                false,
                false
            )
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );
    assert_eq!(
        kernel
            .fs_open(
                user,
                Some(ro_chan),
                b"new.bin",
                AccessMode::ReadOnly,
                true,
                false
            )
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );
    assert_eq!(
        kernel
            .fs_create_dir(user, Some(ro_chan), b"sub", false)
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );
    assert_eq!(
        kernel
            .fs_remove(user, Some(ro_chan), b"readonly.bin", false)
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );
    assert_eq!(
        kernel
            .fs_move(user, Some(ro_chan), b"readonly.bin", b"moved.bin")
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );

    // ReadOnly byte-stream allows reads within quota, blocks writes.
    let ro_stream = kernel
        .fs_open(
            user,
            Some(ro_chan),
            b"readonly.bin",
            AccessMode::ReadOnly,
            false,
            false,
        )
        .expect("open ro stream");
    // Now at 2/2 handles -> opening a 3rd fails QuotaExceeded.
    assert_eq!(
        kernel
            .open_output(user, OutputKind::Stdout)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    // Rebinding active channel replaces previous active channel cleanly even at 2/2!
    let rw_chan = kernel
        .bind_channel(user, "chan-main")
        .expect("rebind at cap limit");
    assert_eq!(kernel.compartment_handle_count(user), 2);
    assert_eq!(
        kernel
            .fs_stream_append(user, ro_stream, b"x", None)
            .unwrap_err()
            .code,
        IpcErrorCode::ReadOnly
    );

    // Read quota checks: per-op > 8 denied; cumulative > 12 denied.
    assert_eq!(
        kernel
            .fs_stream_read_range(user, ro_stream, 0, 9)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    assert_eq!(
        kernel.fs_stream_read_range(user, ro_stream, 0, 5).unwrap(),
        vec![0, 1, 2, 3, 255]
    );
    assert_eq!(
        kernel.fs_stream_read_range(user, ro_stream, 0, 5).unwrap(),
        vec![0, 1, 2, 3, 255]
    );
    assert_eq!(
        kernel
            .fs_stream_read_range(user, ro_stream, 0, 5)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    kernel.revoke_handle(user, ro_stream).unwrap();

    // ReadWrite byte-stream splice, append, truncate, and write quota enforcement.
    let rw_stream = kernel
        .fs_open(
            user,
            Some(rw_chan),
            b"\xfe\xff.dat",
            AccessMode::ReadWrite,
            true,
            true,
        )
        .expect("create binary-named byte stream");
    let r1 = kernel
        .fs_stream_append(user, rw_stream, b"abcd1234", Some("init"))
        .expect("append 8 bytes");
    assert_eq!(r1.new_byte_length, 8);
    // Per-op write > 8 rejected.
    assert_eq!(
        kernel
            .fs_stream_append(user, rw_stream, b"123456789", None)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    // Splice 4 bytes -> total write 12/12 succeeds.
    let r2 = kernel
        .fs_stream_splice(
            user,
            rw_stream,
            &[FsSpliceOp {
                offset: 4,
                delete_len: 4,
                insert_bytes: b"WXYZ".to_vec(),
            }],
            Some("replace"),
        )
        .expect("splice 4 bytes");
    assert_eq!(r2.new_byte_length, 8);
    // Next 1-byte write exceeds cumulative 12-byte quota!
    assert_eq!(
        kernel
            .fs_stream_append(user, rw_stream, b"!", None)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    let r3 = kernel
        .fs_stream_truncate(user, rw_stream, 4, None)
        .expect("truncate");
    assert_eq!(r3.new_byte_length, 4);
}

#[test]
fn ipc_secret_policy_deny_by_default_and_host_egress_allowlist() {
    let mut host = MockHostBackend::new();
    host.add_secret(
        SecretInfo {
            name: "OPENAI_KEY".to_owned(),
            profile: "prod".to_owned(),
            allow_egress_injection: true,
            allow_read_only_bytes: false,
            allowed_hosts: vec![
                "api.openai.com".to_owned(),
                "vault.internal:8443".to_owned(),
            ],
        },
        b"sk-never-enters-guest",
    );
    host.add_secret(
        SecretInfo {
            name: "OPTIN_CERT".to_owned(),
            profile: "prod".to_owned(),
            allow_egress_injection: false,
            allow_read_only_bytes: true,
            allowed_hosts: Vec::new(),
        },
        b"readonly-cert-bytes",
    );

    let config = L4KernelConfig {
        max_egress_response_bytes: 1024,
        ..L4KernelConfig::default()
    };
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;

    let key_cap = kernel.acquire_secret(user, "OPENAI_KEY").unwrap();
    let cert_cap = kernel.acquire_secret(user, "OPTIN_CERT").unwrap();

    // Deny-by-default read-only bytes fails closed inside L4-OS.
    assert_eq!(
        kernel
            .secret_resolve_read_only_bytes(user, key_cap)
            .unwrap_err()
            .code,
        IpcErrorCode::PolicyDenied
    );
    assert_eq!(kernel.host().secret_read_calls.load(Ordering::Relaxed), 0);

    // Explicit opt-in read-only bytes succeeds.
    assert_eq!(
        kernel
            .secret_resolve_read_only_bytes(user, cert_cap)
            .unwrap(),
        b"readonly-cert-bytes"
    );
    assert_eq!(kernel.host().secret_read_calls.load(Ordering::Relaxed), 1);

    // Secret without egress permission fails closed.
    let base_req = EgressRequest {
        method: EgressHttpMethod::Post,
        url: "https://api.openai.com/v1/responses".to_owned(),
        header_name: "Authorization".to_owned(),
        format: SecretHeaderFormat::BearerToken,
        username: None,
        extra_headers: vec![EgressHeader {
            name: "Content-Type".to_owned(),
            value: b"application/json".to_vec(),
        }],
        body: Some(b"{}".to_vec()),
        timeout_ms: Some(5000),
        max_response_bytes: 512,
    };
    assert_eq!(
        kernel
            .secret_authenticated_http(user, cert_cap, &base_req)
            .unwrap_err()
            .code,
        IpcErrorCode::PolicyDenied
    );

    // Allowlisted host succeeds and never leaks plaintext secret into L4-OS/user.
    let resp = kernel
        .secret_authenticated_http(user, key_cap, &base_req)
        .expect("allowlisted egress");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok:[REDACTED]");

    // Non-allowlisted host, credential-confusion SSRF, backslash confusion, CRLF headers,
    // and oversized max_response_bytes ALL fail closed.
    let mut bad_host = base_req.clone();
    bad_host.url = "https://evil.example.com/steal".to_owned();
    assert_eq!(
        kernel
            .secret_authenticated_http(user, key_cap, &bad_host)
            .unwrap_err()
            .code,
        IpcErrorCode::PolicyDenied
    );

    let mut ssrf_userinfo = base_req.clone();
    ssrf_userinfo.url = "https://api.openai.com@evil.example.com/steal".to_owned();
    assert_eq!(
        kernel
            .secret_authenticated_http(user, key_cap, &ssrf_userinfo)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );

    let mut backslash_url = base_req.clone();
    backslash_url.url = "https://api.openai.com\\@evil.example.com/".to_owned();
    assert_eq!(
        kernel
            .secret_authenticated_http(user, key_cap, &backslash_url)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );

    let mut crlf_header = base_req.clone();
    crlf_header.extra_headers.push(EgressHeader {
        name: "X-Test".to_owned(),
        value: b"ok\r\nX-Injected: evil".to_vec(),
    });
    assert_eq!(
        kernel
            .secret_authenticated_http(user, key_cap, &crlf_header)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );

    let mut huge_resp = base_req;
    huge_resp.max_response_bytes = 2048;
    assert_eq!(
        kernel
            .secret_authenticated_http(user, key_cap, &huge_resp)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
}

#[test]
fn ipc_dynamic_bundle_sha256_allowlist_and_tamper_rejection() {
    let mut host = MockHostBackend::new();
    let numpy_sha = sha256_hex_of(b"numpy-verified-wasm64");
    let expected_tamper_sha = sha256_hex_of(b"expected-polars-wasm64");
    let actual_tamper_sha = sha256_hex_of(b"malicious-polars-wasm64");

    host.add_bundle(BundleMapping {
        name: "numpy".to_owned(),
        version: "2.2.0".to_owned(),
        sha256: numpy_sha.clone(),
        base_memory_offset: 0x100_0000,
        mapped_bytes: 131_072,
        table_base: 512,
        init_symbol: Some("PyInit_numpy".to_owned()),
        exports_python_module: Some("numpy".to_owned()),
        symbols: vec![BundleSymbol {
            name: "PyInit_numpy".to_owned(),
            table_index: 512,
            signature_hash: 0x1122_3344,
        }],
    });
    host.add_bundle(BundleMapping {
        name: "scipy".to_owned(),
        version: "1.15.0".to_owned(),
        sha256: sha256_hex_of(b"scipy-unlisted"),
        base_memory_offset: 0x200_0000,
        mapped_bytes: 65_536,
        table_base: 768,
        init_symbol: None,
        exports_python_module: Some("scipy".to_owned()),
        symbols: Vec::new(),
    });
    host.add_bundle(BundleMapping {
        name: "polars".to_owned(),
        version: "1.30.0".to_owned(),
        sha256: actual_tamper_sha,
        base_memory_offset: 0x300_0000,
        mapped_bytes: 65_536,
        table_base: 1024,
        init_symbol: None,
        exports_python_module: Some("polars".to_owned()),
        symbols: Vec::new(),
    });

    let config = L4KernelConfig::default()
        .allow_bundle("numpy", &numpy_sha)
        .unwrap()
        .allow_bundle("polars", &expected_tamper_sha)
        .unwrap();
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;

    assert!(validate_sha256_hex(&numpy_sha).is_ok());
    assert!(validate_sha256_hex("UPPERCASE_BAD").is_err());

    // Only allowlisted bundles appear in list_bundles.
    assert_eq!(
        kernel.list_bundles(),
        vec!["numpy".to_owned(), "polars".to_owned()]
    );

    // Non-allowlisted bundle rejected fail-closed.
    assert_eq!(
        kernel.load_bundle(user, "scipy", None).unwrap_err().code,
        IpcErrorCode::PolicyDenied
    );
    // Wrong expected_sha256 rejected fail-closed.
    assert_eq!(
        kernel
            .load_bundle(user, "numpy", Some(&expected_tamper_sha))
            .unwrap_err()
            .code,
        IpcErrorCode::PolicyDenied
    );
    // Malformed sha256 rejected as InvalidInput.
    assert_eq!(
        kernel
            .load_bundle(user, "numpy", Some("not-a-sha"))
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
    // Defense-in-depth: mismatched host-returned digest rejected & unloaded!
    assert_eq!(
        kernel.load_bundle(user, "polars", None).unwrap_err().code,
        IpcErrorCode::PolicyDenied
    );
    assert_eq!(kernel.host().unloaded_bundles, 1);

    // Verified allowlisted bundle succeeds and resolves relocated symbols.
    let numpy_cap = kernel
        .load_bundle(user, "numpy", Some(&numpy_sha))
        .expect("load verified numpy");
    let info = kernel.bundle_info(user, numpy_cap).unwrap();
    assert_eq!(info.sha256, numpy_sha);
    let sym = kernel
        .bundle_lookup_symbol(user, numpy_cap, "PyInit_numpy")
        .unwrap()
        .expect("PyInit_numpy present");
    assert_eq!(sym.table_index, 512);

    // Duplicate load fails with AlreadyExists.
    assert_eq!(
        kernel.load_bundle(user, "numpy", None).unwrap_err().code,
        IpcErrorCode::AlreadyExists
    );
}

#[test]
fn ipc_output_stream_sticky_budget_and_wasi033_clocks_random() {
    let host = MockHostBackend::new();
    let config = L4KernelConfig {
        max_output_bytes: 16,
        max_random_bytes_per_call: 32,
        ..L4KernelConfig::default()
    };
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;

    let stdout = kernel.open_output(user, OutputKind::Stdout).unwrap();
    let stderr = kernel.open_output(user, OutputKind::Stderr).unwrap();

    assert_eq!(kernel.stream_write(user, stdout, b"hello ").unwrap(), 6);
    kernel
        .stream_emit_display(
            user,
            stdout,
            &[DisplayItem {
                mime_type: "text/plain".to_owned(),
                data: b"1234".to_vec(),
            }],
            Some("disp-1"),
        )
        .unwrap();
    kernel.stream_flush(user, stdout).unwrap();
    assert_eq!(kernel.host().stdout, b"hello ");
    assert_eq!(kernel.host().displays.len(), 1);
    assert_eq!(kernel.host().flushes, 1);

    // Overflowing 16-byte aggregate budget trips sticky flag without partial write.
    assert_eq!(
        kernel
            .stream_write(user, stderr, b"1234567")
            .unwrap_err()
            .code,
        IpcErrorCode::BudgetExceeded
    );
    assert!(kernel.host().stderr.is_empty());
    // Sticky: even a 1-byte write now fails closed with BudgetExceeded!
    assert_eq!(
        kernel.stream_write(user, stdout, b"!").unwrap_err().code,
        IpcErrorCode::BudgetExceeded
    );

    // Non-POSIX WASI 0.3.3 clocks and bounded CSPRNG forwarding.
    let t0 = kernel.monotonic_now_ns();
    kernel.host_mut().advance_time(5_000);
    assert_eq!(kernel.monotonic_now_ns(), t0 + 5_000);
    assert!(kernel.system_now_unix_ns() > 0);

    let r = kernel.random_bytes(16).unwrap();
    assert_eq!(r.len(), 16);
    assert_eq!(
        kernel.random_bytes(33).unwrap_err().code,
        IpcErrorCode::QuotaExceeded
    );
    let (h1, h2) = kernel.hash_seed();
    assert_ne!(h1, h2);
}

#[test]
fn kernel_warm_repl_session_lifecycle_non_destructive_cancel_and_reset() {
    let mut host = MockHostBackend::new();
    let numpy_sha = sha256_hex_of(b"numpy-warm-session");
    host.add_bundle(BundleMapping {
        name: "numpy".to_owned(),
        version: "2.2.0".to_owned(),
        sha256: numpy_sha.clone(),
        base_memory_offset: 0x400_0000,
        mapped_bytes: 65_536,
        table_base: 256,
        init_symbol: Some("PyInit_numpy".to_owned()),
        exports_python_module: Some("numpy".to_owned()),
        symbols: Vec::new(),
    });

    let config = L4KernelConfig::default()
        .allow_bundle("numpy", &numpy_sha)
        .unwrap();
    let mut kernel = L4Kernel::boot(host, config).expect("boot kernel");
    let mut repl = MockWarmRepl::new(kernel.scratch_arena_id());

    // Load a dynamic Wasm64 bundle into the warm user-space compartment.
    let numpy_cap = kernel
        .load_bundle(CompartmentId::USER_SPACE, "numpy", Some(&numpy_sha))
        .expect("load numpy");

    // Cell 1: define persistent variable `x = 40` and bind channel.
    kernel.host_mut().advance_time(1_000);
    let r1 = kernel
        .eval_cell(
            &mut repl,
            EvalRequest {
                cell_id: 1,
                code: "x = 40".to_owned(),
                filename: Some("<cell-1>".to_owned()),
                channel_token: Some("chan-main".to_owned()),
                store_history: true,
                silent: false,
            },
        )
        .expect("cell 1");
    assert!(r1.succeeded);
    assert!(!r1.cancelled);
    assert_eq!(r1.execution_count, 1);
    assert_eq!(r1.result_repr, None);
    // Per-cell scratch arena was deterministically reclaimed after cell 1!
    assert_eq!(
        kernel
            .arena_stats(CompartmentId::USER_SPACE, kernel.scratch_arena_id())
            .unwrap()
            .allocated_bytes,
        0
    );

    // Cell 2: warm namespace retains `x` across turns.
    let r2 = kernel
        .eval_cell(
            &mut repl,
            EvalRequest {
                cell_id: 2,
                code: "y = x + 2".to_owned(),
                filename: None,
                channel_token: None,
                store_history: true,
                silent: false,
            },
        )
        .expect("cell 2");
    assert!(r2.succeeded);
    assert_eq!(r2.execution_count, 2);

    // Live completion and introspection (`?` / `??`) without mutating state.
    let comp = kernel.complete(&repl, "y", 1).expect("complete");
    assert_eq!(comp.matches.len(), 1);
    assert_eq!(comp.matches[0].text, "y");
    assert_eq!(
        kernel.complete(&repl, "y", 99).unwrap_err().code,
        SessionErrorCode::InvalidInput
    );

    let brief = kernel.inspect(&repl, "y", InspectDetail::Brief).unwrap();
    assert!(brief.found);
    assert_eq!(brief.source, None);
    let verbose = kernel.inspect(&repl, "y", InspectDetail::Verbose).unwrap();
    assert_eq!(verbose.source.as_deref(), Some("y = 42"));
    assert_eq!(
        kernel
            .inspect(&repl, "   ", InspectDetail::Brief)
            .unwrap_err()
            .code,
        SessionErrorCode::InvalidInput
    );

    // Cancel with no active cell returns NoActiveCell.
    assert_eq!(
        kernel.cancel(None).unwrap(),
        CancelDisposition::NoActiveCell
    );

    // Cell 3: start active cell, park cooperatively, signal non-destructive cancel!
    let cell3_req = EvalRequest {
        cell_id: 3,
        code: "infinite_wait()".to_owned(),
        filename: Some("<cell-3>".to_owned()),
        channel_token: None,
        store_history: true,
        silent: false,
    };
    let active3 = kernel.begin_cell(&cell3_req).expect("begin cell 3");
    assert_eq!(kernel.current_task(), Some(active3.task_id));
    // Starting another cell concurrently is rejected with Busy.
    assert_eq!(
        kernel.begin_cell(&cell3_req).unwrap_err().code,
        SessionErrorCode::Busy
    );
    // Park cell 3 on a waitable, then host sends Ctrl+C (`cancel`).
    assert_eq!(kernel.park(Some(50_000)).unwrap(), None);
    assert_eq!(
        kernel.cancel(Some(999)).unwrap(),
        CancelDisposition::NoActiveCell
    );
    assert_eq!(
        kernel.cancel(Some(3)).unwrap(),
        CancelDisposition::Signalled
    );
    assert_eq!(
        kernel.cancel(Some(3)).unwrap(),
        CancelDisposition::AlreadyCancelling
    );
    // Cell 3 was woken immediately with WakeReason::Interrupted!
    assert_eq!(
        kernel
            .scheduler()
            .task_snapshot(active3.task_id)
            .unwrap()
            .last_wake_reason,
        Some(WakeReason::Interrupted)
    );
    kernel.host_mut().advance_time(2_500);
    let r3 = kernel
        .finish_cell(
            &cell3_req.code,
            CellExecutionOutcome::interrupted("Ctrl+C received"),
        )
        .expect("finish interrupted cell 3");
    assert!(!r3.succeeded);
    assert!(r3.cancelled);
    assert_eq!(r3.elapsed_ns, 2_500);
    let exc = r3.exception.expect("KeyboardInterrupt exception");
    assert_eq!(exc.exception_type, "KeyboardInterrupt");
    assert!(exc.interrupted);

    // Cell 4: warm state (`x = 40`, `y = 42`) and loaded `numpy` bundle SURVIVED cancel!
    let r4 = kernel
        .eval_cell(
            &mut repl,
            EvalRequest {
                cell_id: 4,
                code: "y + 10".to_owned(),
                filename: None,
                channel_token: None,
                store_history: true,
                silent: false,
            },
        )
        .expect("cell 4 after cancel");
    assert!(r4.succeeded);
    assert_eq!(r4.result_repr.as_deref(), Some("52"));

    // Telemetry accurately reflects uptime, cells, arenas, loaded bundles, and objects.
    let tel = kernel.telemetry(repl.tracked_objects());
    assert_eq!(tel.warm_store_uptime_ns, 3_500);
    assert_eq!(tel.cells_executed, 4);
    assert_eq!(tel.active_coop_tasks, 0);
    assert_eq!(tel.l4_arenas.len(), 4);
    assert_eq!(tel.loaded_bundles, vec!["numpy".to_owned()]);
    assert_eq!(tel.cpython_objects_tracked, 2);

    // Warm reset_state clears namespace, history, runs GC, and unloads dynamic bundles
    // while keeping the warm L4-OS Store alive!
    kernel
        .reset_state(
            &mut repl,
            ResetOptions {
                clear_namespace: true,
                clear_history: true,
                run_gc: true,
                unload_dynamic_bundles: true,
            },
        )
        .expect("reset warm state");
    assert_eq!(repl.tracked_objects(), 0);
    assert_eq!(repl.gc_runs, 1);
    assert!(kernel.history().is_empty());
    assert!(kernel.telemetry(0).loaded_bundles.is_empty());
    // Unloaded bundle handle is now stale!
    assert_eq!(
        kernel
            .bundle_info(CompartmentId::USER_SPACE, numpy_cap)
            .unwrap_err()
            .code,
        IpcErrorCode::StaleHandle
    );

    // Warm Store remains alive and executes Cell 5 cleanly.
    let r5 = kernel
        .eval_cell(
            &mut repl,
            EvalRequest {
                cell_id: 5,
                code: "z = 7 + 8".to_owned(),
                filename: None,
                channel_token: None,
                store_history: false,
                silent: false,
            },
        )
        .expect("cell 5 after reset");
    assert!(r5.succeeded);
    assert_eq!(repl.vars.get("z"), Some(&15));
    assert!(kernel.history().is_empty()); // store_history = false respected

    // Protocol error during eval_cell cleans up active cell + scratch arena cleanly.
    let err = kernel
        .eval_cell(
            &mut repl,
            EvalRequest {
                cell_id: 6,
                code: "undefined_symbol".to_owned(),
                filename: None,
                channel_token: None,
                store_history: true,
                silent: false,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, SessionErrorCode::InvalidInput);
    assert!(kernel.active_cell().is_none());
    assert_eq!(kernel.active_task_count(), 0);
    assert_eq!(
        kernel
            .arena_stats(CompartmentId::USER_SPACE, kernel.scratch_arena_id())
            .unwrap()
            .allocated_bytes,
        0
    );
}

#[test]
fn scheduler_cancelling_middle_waiter_preserves_fifo_order_of_siblings() {
    let mut sched = CoopScheduler::default();
    let w = WaitableId::new(101);
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 20, 200)
        .unwrap();
    let t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 20, 200)
        .unwrap();
    let t3 = sched
        .spawn_task("t3", TaskKind::UserWorker, TaskPriority::Normal, 20, 200)
        .unwrap();

    for expected in [t1, t2, t3] {
        assert_eq!(sched.dispatch_next(0).unwrap(), Some(expected));
        assert_eq!(sched.park_current(w, None, 0).unwrap(), None);
    }
    assert_eq!(sched.waiter_count(w), 3);

    // Cancel middle waiter t2; t1 then t3 must still wake in exact FIFO order.
    assert_eq!(
        sched.cancel_task(t2).unwrap(),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Parked(w),
        }
    );
    assert_eq!(sched.waiter_count(w), 2);
    assert_eq!(sched.wake_all(w), vec![t1, t3]);
    assert_eq!(sched.active_task_count(), 2);
}

#[test]
fn user_syscall_gate_arenas_patchfs_pagination_and_ipv6_egress() {
    let mut host = MockHostBackend::new();
    host.add_secret(
        SecretInfo {
            name: "IPV6_SECRET".to_owned(),
            profile: "dev".to_owned(),
            allow_egress_injection: true,
            allow_read_only_bytes: false,
            allowed_hosts: vec!["[::1]:8443".to_owned()],
        },
        b"v6-token",
    );
    let mut kernel = L4Kernel::boot(host, L4KernelConfig::default()).expect("boot");
    let scratch_id = kernel.scratch_arena_id();

    let mut gate = kernel.user_gate(CompartmentId::USER_SPACE);

    // Core boot arenas cannot be destroyed by user-space, while dynamic user arenas can.
    assert_eq!(
        gate.destroy_arena(scratch_id).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    let dyn_arena = gate
        .create_arena(ArenaPurpose::NativeBundle, 65_536)
        .expect("create dynamic bundle arena");
    let ptr = gate.arena_alloc(dyn_arena, 1024, 64).expect("alloc");
    gate.arena_dealloc(dyn_arena, ptr, 1024, 64)
        .expect("dealloc");
    gate.destroy_arena(dyn_arena)
        .expect("destroy dynamic arena");
    assert_eq!(
        gate.arena_stats(dyn_arena).unwrap_err().code,
        IpcErrorCode::StaleHandle
    );

    // PatchFS directory creation, pagination, move, remove through UserSyscallGate.
    let _chan = gate.bind_channel("chan-main").expect("bind channel");
    gate.fs_create_dir(b"work", false).expect("mkdir");
    for name in [b"work/a.bin".as_slice(), b"work/b.bin", b"work/c.bin"] {
        let h = gate
            .fs_open(name, AccessMode::ReadWrite, true, true)
            .expect("create file");
        gate.fs_stream_append(h, b"payload", None).expect("append");
        gate.revoke_handle(h).expect("close");
    }
    let (page1, cursor1) = gate.fs_list(b"work", None, 2).expect("page 1");
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].name, b"a.bin");
    assert_eq!(page1[1].name, b"b.bin");
    let cursor1 = cursor1.expect("next cursor");
    let (page2, cursor2) = gate.fs_list(b"work", Some(&cursor1), 2).expect("page 2");
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].name, b"c.bin");
    assert!(cursor2.is_none());

    gate.fs_move(b"work/c.bin", b"work/d.bin").expect("move");
    assert_eq!(
        gate.fs_lookup(b"work/d.bin")
            .expect("lookup moved")
            .byte_length,
        7
    );
    gate.fs_remove(b"work/d.bin", false).expect("remove");
    assert_eq!(
        gate.fs_lookup(b"work/d.bin").unwrap_err().code,
        IpcErrorCode::NotFound
    );

    // IPv6 host allowlist succeeds; trailing-dot bypass and port 0 fail closed.
    let sec = gate.acquire_secret("IPV6_SECRET").expect("acquire");
    let ok_v6 = EgressRequest {
        method: EgressHttpMethod::Get,
        url: "https://[::1]:8443/health".to_owned(),
        header_name: "Authorization".to_owned(),
        format: SecretHeaderFormat::BearerToken,
        username: None,
        extra_headers: Vec::new(),
        body: None,
        timeout_ms: None,
        max_response_bytes: 256,
    };
    assert_eq!(
        gate.secret_authenticated_http(sec, &ok_v6).unwrap().status,
        200
    );

    let mut bad_port = ok_v6.clone();
    bad_port.url = "https://[::1]:0/health".to_owned();
    assert_eq!(
        gate.secret_authenticated_http(sec, &bad_port)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
    let mut trailing_dot = ok_v6;
    trailing_dot.url = "https://api.example.com./health".to_owned();
    assert_eq!(
        gate.secret_authenticated_http(sec, &trailing_dot)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
}

// =============================================================================
// Group D: Optimization Correctness, Slot Recycling, Stress & Microbenchmarks
// =============================================================================

#[test]
fn crypto_sha256_boundaries_and_rfc4231_long_key_hmac() {
    fn to_hex(bytes: [u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    // Edge-length inputs around the 55/56/64/120/128-byte SHA-256 padding thresholds.
    assert_eq!(
        sha256_hex(&[b'a'; 55]),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 56]),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 63]),
        "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 65]),
        "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
    );

    // RFC 4231 Test Case 1 (20-byte key 0x0b, data = "Hi There").
    assert_eq!(
        to_hex(hmac_sha256(&[0x0bu8; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    // RFC 4231 Test Case 6 (131-byte key > 64-byte block size).
    assert_eq!(
        to_hex(hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // RFC 4231 Test Case 7 (131-byte key + 152-byte multi-block message).
    assert_eq!(
        to_hex(hmac_sha256(
            &[0xaau8; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
        )),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );
}

#[test]
fn arena_fragmented_coalescing_zero_overlap_and_fast_path_recovery() {
    const COUNT: usize = 512;
    const BLOCK_SIZE: u64 = 128;
    let total = (COUNT as u64) * BLOCK_SIZE;
    let arena =
        L4Arena::new(ArenaId::new(9).unwrap(), ArenaPurpose::CpythonHeap, total).expect("arena");

    let mut ptrs = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let p = arena.guest_alloc(BLOCK_SIZE, 64).expect("bump alloc");
        ptrs.push(p);
    }
    assert_eq!(arena.quota().allocated_bytes, total);
    assert!(arena.guest_alloc(1, 1).is_err());

    // Free every even block -> 256 disjoint fragmented free extents.
    for (idx, &p) in ptrs.iter().enumerate() {
        if idx % 2 == 0 {
            arena.guest_dealloc(p, BLOCK_SIZE, 64).expect("free even");
        }
    }
    assert_eq!(arena.quota().allocated_bytes, total / 2);

    // Re-allocate half-sized blocks into the fragmented holes and confirm zero overlap.
    let mut sub_ptrs = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let p = arena
            .guest_alloc(BLOCK_SIZE / 2, 32)
            .expect("fragmented best-fit alloc");
        assert_eq!(p % 32, 0);
        sub_ptrs.push(p);
    }
    assert_eq!(arena.quota().allocated_bytes, total);

    // Verify all live ranges (odd originals + new sub blocks) are strictly disjoint.
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(COUNT + COUNT / 2);
    for (idx, &p) in ptrs.iter().enumerate() {
        if idx % 2 == 1 {
            intervals.push((p, p + BLOCK_SIZE));
        }
    }
    for &p in &sub_ptrs {
        intervals.push((p, p + BLOCK_SIZE / 2));
    }
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        assert!(
            pair[0].1 <= pair[1].0,
            "overlapping allocations: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }

    // Free everything -> must coalesce back to a single full-capacity contiguous extent.
    for (idx, &p) in ptrs.iter().enumerate() {
        if idx % 2 == 1 {
            arena.guest_dealloc(p, BLOCK_SIZE, 64).expect("free odd");
        }
    }
    for &p in &sub_ptrs {
        arena
            .guest_dealloc(p, BLOCK_SIZE / 2, 32)
            .expect("free sub");
    }
    assert_eq!(arena.quota().allocated_bytes, 0);
    assert_eq!(arena.quota().live_allocations, 0);

    let whole = arena
        .guest_alloc(total, 64)
        .expect("coalesced single full span");
    assert_eq!(whole, ptrs[0]);
    let report = arena.reset().expect("O(1) reset reclaim");
    assert_eq!(report.reclaimed_guest_allocations, 1);
    assert_eq!(report.reclaimed_guest_bytes, total);
}

#[test]
fn scheduler_intrusive_queues_timer_wheel_and_bounded_reap_at_scale() {
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 256,
        fairness_streak_limit: 3,
    })
    .unwrap();

    let waitable = WaitableId::new(42);
    let mut parked_with_timers = Vec::new();
    let mut shared_waiters = Vec::new();
    let mut runners = Vec::new();

    for i in 0..32u64 {
        let t = sched
            .spawn_task(
                format!("timer-{i}"),
                TaskKind::UserWorker,
                TaskPriority::Normal,
                100,
                10_000,
            )
            .unwrap();
        sched.dispatch_task(t, 1_000).unwrap();
        // Deliberately park out of deadline order to test timer-wheel ordering.
        let timeout = (32 - i) * 100;
        assert_eq!(
            sched
                .park_current(WaitableId::for_task(t), Some(timeout), 1_000)
                .unwrap(),
            None
        );
        parked_with_timers.push((1_000 + timeout, t));
    }

    for i in 0..16u64 {
        let t = sched
            .spawn_task(
                format!("waiter-{i}"),
                TaskKind::UserWorker,
                TaskPriority::Background,
                100,
                10_000,
            )
            .unwrap();
        sched.dispatch_task(t, 1_000).unwrap();
        assert_eq!(sched.park_current(waitable, None, 1_000).unwrap(), None);
        shared_waiters.push(t);
    }

    for i in 0..8u64 {
        let prio = if i < 2 {
            TaskPriority::High
        } else {
            TaskPriority::Normal
        };
        let t = sched
            .spawn_task(format!("run-{i}"), TaskKind::UserWorker, prio, 50, 100_000)
            .unwrap();
        runners.push(t);
    }

    let stats = sched.stats();
    assert_eq!(stats.active_tasks, 56);
    assert_eq!(stats.parked_tasks, 48);
    assert_eq!(stats.ready_tasks, 8);
    assert_eq!(sched.waiter_count(waitable), 16);

    // Yield 200 times at t = 1_050 (before earliest timer at 1_100): zero timers fire.
    let first = sched.dispatch_next(1_050).unwrap().unwrap();
    assert!(runners.contains(&first));
    for _ in 0..200 {
        let next = sched.yield_current(1_050).unwrap().unwrap();
        assert!(runners.contains(&next));
    }
    assert_eq!(sched.stats().total_timeouts, 0);

    // Cancel head, middle, and tail of shared waitable in O(1); FIFO order of remaining holds.
    let head = shared_waiters.remove(0);
    let mid = shared_waiters.remove(7);
    let tail = shared_waiters.pop().unwrap();
    for cancelled in [head, mid, tail] {
        assert!(matches!(
            sched.cancel_task(cancelled).unwrap(),
            CancelTaskOutcome::Cancelled { .. }
        ));
    }
    assert_eq!(sched.waiter_count(waitable), 13);
    assert_eq!(sched.wake_all(waitable), shared_waiters);
    assert_eq!(sched.waiter_count(waitable), 0);

    // Advance monotonic clock past first 10 timers; they expire in exact deadline order.
    parked_with_timers.sort_by_key(|&(deadline, id)| (deadline, id));
    let expected_expired: Vec<_> = parked_with_timers[..10].iter().map(|&(_, id)| id).collect();
    let expired = sched.poll_timers(2_000);
    assert_eq!(expired, expected_expired);
    assert_eq!(sched.stats().total_timeouts, 10);

    // Reap the 3 cancelled tasks cleanly in O(K_finished).
    assert_eq!(sched.reap_finished(), 3);
    assert_eq!(sched.reap_finished(), 0);
}

#[test]
fn ipc_capability_slot_recycling_generation_monotonicity_and_mac_audit() {
    use crate::ipc::CapKind;

    let host = MockHostBackend::new();
    let config = L4KernelConfig {
        max_open_handles_per_compartment: 8,
        ..L4KernelConfig::default()
    };
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;
    let other = CompartmentId::new(7);
    let _chan = kernel.bind_default_channel(user).expect("bind default");

    // Mint and revoke 500 handles while staying well below the 8-handle limit:
    // slots must recycle with monotonically increasing generations.
    let mut retired = Vec::new();
    let mut max_slot_seen = 0u32;
    let mut max_gen_seen = 0u32;
    for _ in 0..500 {
        let h = kernel
            .fs_open(user, None, b"hello.txt", AccessMode::ReadOnly, false, false)
            .expect("open stream");
        let (slot, generation, _tag) = h.raw_parts();
        max_slot_seen = max_slot_seen.max(slot);
        max_gen_seen = max_gen_seen.max(generation);
        kernel
            .verify_capability_mac(user, h, CapKind::ByteStream)
            .expect("live MAC valid");
        kernel.revoke_handle(user, h).expect("revoke stream");
        retired.push(h);
    }
    assert!(
        max_slot_seen <= 8,
        "slot recycling failed: allocated {max_slot_seen} slots"
    );
    assert!(
        max_gen_seen >= 500,
        "generation did not advance monotonically on reuse: {max_gen_seen}"
    );

    // Mint a fresh handle occupying the recycled slot for a DIFFERENT compartment.
    let live_other = kernel
        .open_output(other, OutputKind::Stdout)
        .expect("other output");
    kernel
        .verify_capability_mac(other, live_other, CapKind::IoStream)
        .expect("live other MAC valid");

    // Every retired handle owned by `user` still resolves to StaleHandle (not AccessDenied
    // and never aliasing `other`'s live handle in the same slot!).
    for old_handle in [retired[0], retired[250], retired[499]] {
        assert_eq!(
            kernel.fs_stream_stat(user, old_handle).unwrap_err().code,
            IpcErrorCode::StaleHandle
        );
        assert_eq!(
            kernel.revoke_handle(user, old_handle).unwrap_err().code,
            IpcErrorCode::StaleHandle
        );
        // Tampering even 1 bit of a retired handle's MAC turns it into AccessDenied!
        let (s, g, t) = old_handle.raw_parts();
        let forged_old = CapHandle::from_raw_parts(s, g, t ^ 0x80);
        assert_eq!(
            kernel.fs_stream_stat(user, forged_old).unwrap_err().code,
            IpcErrorCode::AccessDenied
        );
    }

    // `other`'s live handle remains fully usable.
    assert_eq!(kernel.stream_write(other, live_other, b"ok").unwrap(), 2);
}

#[test]
fn ipc_truncate_growth_write_quota_and_egress_header_smuggling_rejected() {
    let mut host = MockHostBackend::new();
    host.add_secret(
        SecretInfo {
            name: "API_TOKEN".to_owned(),
            profile: "prod".to_owned(),
            allow_egress_injection: true,
            allow_read_only_bytes: false,
            allowed_hosts: vec!["api.example.com".to_owned()],
        },
        b"tok-secret",
    );
    let config = L4KernelConfig {
        max_write_bytes_per_op: 8,
        max_total_write_bytes: 12,
        ..L4KernelConfig::default()
    };
    let mut kernel = L4Kernel::boot(host, config).expect("boot");
    let user = CompartmentId::USER_SPACE;
    let _chan = kernel.bind_default_channel(user).expect("bind");

    let stream = kernel
        .fs_open(user, None, b"trunc.bin", AccessMode::ReadWrite, true, true)
        .expect("open");
    // Growing by 6 bytes succeeds (6/12 total write quota).
    assert_eq!(
        kernel
            .fs_stream_truncate(user, stream, 6, None)
            .expect("grow to 6")
            .new_byte_length,
        6
    );
    // Growing by 9 bytes exceeds per-op limit (8).
    assert_eq!(
        kernel
            .fs_stream_truncate(user, stream, 15, None)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    // Growing by 7 bytes exceeds cumulative write quota (6 + 7 = 13 > 12).
    assert_eq!(
        kernel
            .fs_stream_truncate(user, stream, 13, None)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );
    // Growing by 6 bytes hits exact 12/12 quota; shrinking still succeeds.
    assert_eq!(
        kernel
            .fs_stream_truncate(user, stream, 12, None)
            .expect("grow to 12")
            .new_byte_length,
        12
    );
    assert_eq!(
        kernel
            .fs_stream_truncate(user, stream, 4, None)
            .expect("shrink to 4")
            .new_byte_length,
        4
    );

    // Colliding auth header and framing headers in extra_headers fail closed.
    let sec = kernel.acquire_secret(user, "API_TOKEN").expect("secret");
    let colliding = EgressRequest {
        method: EgressHttpMethod::Post,
        url: "https://api.example.com/v1".to_owned(),
        header_name: "Authorization".to_owned(),
        format: SecretHeaderFormat::BearerToken,
        username: None,
        extra_headers: vec![EgressHeader {
            name: "authorization".to_owned(),
            value: b"Bearer attacker".to_vec(),
        }],
        body: None,
        timeout_ms: None,
        max_response_bytes: 256,
    };
    assert_eq!(
        kernel
            .secret_authenticated_http(user, sec, &colliding)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
    for forbidden in ["Host", "Content-Length", "Transfer-Encoding", "Connection"] {
        let mut smuggled = colliding.clone();
        smuggled.extra_headers = vec![EgressHeader {
            name: forbidden.to_owned(),
            value: b"evil".to_vec(),
        }];
        assert_eq!(
            kernel
                .secret_authenticated_http(user, sec, &smuggled)
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
    }
}

#[test]
fn microbench_l4os_arena_scheduler_cap_mac_and_ipc_hot_paths() {
    use crate::ipc::CapKind;
    use std::hint::black_box;
    use std::time::Instant;

    let iterations: usize = if cfg!(debug_assertions) {
        2_000
    } else {
        100_000
    };

    // 1. Arena bump alloc + O(1) reset reclaim throughput.
    let arena = L4Arena::new(
        ArenaId::new(1).unwrap(),
        ArenaPurpose::Scratch,
        64 * 1024 * 1024,
    )
    .expect("arena");
    let t0 = Instant::now();
    let batch = 64usize;
    let batches = (iterations / batch).max(1);
    for _ in 0..batches {
        for _ in 0..batch {
            let ptr = arena.guest_alloc(256, 16).expect("alloc");
            black_box(ptr);
        }
        let report = arena.reset().expect("reset");
        black_box(report);
    }
    let arena_bump_ns = t0.elapsed().as_nanos() as f64 / (batches * batch) as f64;

    // 2. Arena alloc + immediate LIFO dealloc throughput.
    let t1 = Instant::now();
    for _ in 0..iterations {
        let ptr = arena.guest_alloc(128, 16).expect("alloc");
        arena.guest_dealloc(ptr, 128, 16).expect("dealloc");
    }
    let arena_alloc_free_ns = t1.elapsed().as_nanos() as f64 / iterations as f64;

    // 3. L4 IPC dispatch latency (O(1) CapHandle resolve + zero-copy path + HostBackend)
    //    AND full cryptographic HMAC-SHA256 MAC verification overhead.
    let host = MockHostBackend::new();
    let mut kernel = L4Kernel::boot(host, L4KernelConfig::default()).expect("boot");
    let user = CompartmentId::USER_SPACE;
    let _chan = kernel.bind_default_channel(user).expect("bind");
    let stream = kernel
        .fs_open(user, None, b"hello.txt", AccessMode::ReadOnly, false, false)
        .expect("open");

    let t2 = Instant::now();
    for _ in 0..iterations {
        let stat = kernel.fs_stream_stat(user, stream).expect("stat");
        black_box(stat.byte_length);
    }
    let ipc_stat_ns = t2.elapsed().as_nanos() as f64 / iterations as f64;

    let t3 = Instant::now();
    for _ in 0..iterations {
        kernel
            .verify_capability_mac(user, stream, CapKind::ByteStream)
            .expect("mac");
    }
    let cap_mac_verify_ns = t3.elapsed().as_nanos() as f64 / iterations as f64;

    // 4. Cooperative scheduler yield_current latency with parked timer tasks present.
    let mut sched = CoopScheduler::default();
    let sleeper = sched
        .spawn_task(
            "sleeper",
            TaskKind::UserWorker,
            TaskPriority::Background,
            100,
            1_000_000,
        )
        .unwrap();
    sched.dispatch_task(sleeper, 0).unwrap();
    let _ = sched
        .park_current(WaitableId::for_task(sleeper), Some(u64::MAX / 2), 0)
        .unwrap();
    let _r1 = sched
        .spawn_task(
            "r1",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            u64::MAX,
        )
        .unwrap();
    let _r2 = sched
        .spawn_task(
            "r2",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            u64::MAX,
        )
        .unwrap();
    let _ = sched.dispatch_next(1).unwrap();

    let t4 = Instant::now();
    for tick in 2..(iterations as u64 + 2) {
        let next = sched.yield_current(tick).expect("yield");
        black_box(next);
    }
    let sched_yield_ns = t4.elapsed().as_nanos() as f64 / iterations as f64;

    assert!(arena_bump_ns >= 0.0 && arena_alloc_free_ns >= 0.0);
    assert!(ipc_stat_ns >= 0.0 && cap_mac_verify_ns >= 0.0 && sched_yield_ns >= 0.0);
    eprintln!(
        "[l4os microbench ({mode}, n={iterations})] \
         arena_bump_reset={arena_bump_ns:.1}ns/op \
         arena_alloc_free={arena_alloc_free_ns:.1}ns/op \
         ipc_stream_stat={ipc_stat_ns:.1}ns/op \
         cap_hmac_verify={cap_mac_verify_ns:.1}ns/op \
         sched_yield={sched_yield_ns:.1}ns/op",
        mode = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
}

#[test]
fn clements_slab_pool_exhaustion_double_free_and_generation() {
    let pool = ClementsSlabPool::new();
    let mut handles = Vec::new();
    for i in 0..SLAB_SLOTS_PER_CLASS {
        let h = pool.alloc_for_size(64).expect("alloc 64B slot");
        assert_eq!(h.class_index, 0);
        pool.write_slot(h, &[i as u8; 8]).expect("write slot");
        handles.push(h);
    }
    assert_eq!(pool.alloc_for_size(64), Err(SlabError::OutOfMemory));
    assert!(matches!(
        pool.alloc_for_size(8192),
        Err(SlabError::SizeTooLarge {
            requested: 8192,
            max_slot: 4096
        })
    ));

    let first = handles[0];
    let mut buf = [0u8; 8];
    pool.read_slot(first, &mut buf).expect("read slot");
    assert_eq!(buf, [0u8; 8]);
    pool.free_slot(first).expect("free first");
    assert_eq!(pool.free_slot(first), Err(SlabError::DoubleFree));

    let reused = pool.alloc_for_size(32).expect("reuse freed slot");
    assert_eq!(reused.slot.slot_index, first.slot.slot_index);
    assert!(reused.slot.generation > first.slot.generation);
    assert_eq!(pool.free_slot(first), Err(SlabError::StaleGeneration));
    assert_eq!(
        pool.read_slot(first, &mut buf),
        Err(SlabError::StaleGeneration)
    );

    // Freeing all remaining slots returns pool to zero live slots.
    for h in handles.into_iter().skip(1) {
        pool.free_slot(h).expect("free remaining");
    }
    pool.free_slot(reused).expect("free reused");
    let stats = pool.aggregate_stats();
    assert_eq!(stats.allocated_slots, 0);
    assert_eq!(stats.peak_slots, SLAB_SLOTS_PER_CLASS);
    assert_eq!(stats.rejected_frees, 2);

    // Exercise all 6 size classes.
    for size in SLAB_CLASS_BYTES {
        let h = pool.alloc_for_size(size).expect("alloc size class");
        let payload = vec![0xABu8; size];
        pool.write_slot(h, &payload).expect("write class");
        let mut out = vec![0u8; size];
        pool.read_slot(h, &mut out).expect("read class");
        assert_eq!(out, payload);
        pool.free_slot(h).expect("free class");
    }
}

#[test]
fn zeroizing_secret_allocator_enforces_128b_alignment_and_wipes() {
    use std::alloc::{Allocator, Layout};
    use std::cell::UnsafeCell;

    let backing = UnsafeCell::new([0u8; 4096]);
    let arena = QuotaBumpArena::new(&backing, 4096);
    let sec_alloc = ZeroizingSecretAllocator::new(&arena);
    let layout = Layout::from_size_align(45, 8).expect("layout");
    let slice = sec_alloc.allocate(layout).expect("allocate secret");
    let ptr = slice.cast::<u8>();
    assert_eq!((ptr.as_ptr() as usize) % APPLE_CACHE_LINE, 0);
    assert!(slice.len() >= 45);
    unsafe {
        std::ptr::write_bytes(ptr.as_ptr(), 0x5A, 45);
        sec_alloc.deallocate(ptr, layout);
        for i in 0..45 {
            assert_eq!(std::ptr::read_volatile(ptr.as_ptr().add(i)), 0);
        }
    }
}

#[test]
fn exchange_slab_seals_verifies_rejects_tamper_and_revokes_epoch() {
    let mut slab = ExchangeSlab::new(0xDEAD_BEEF_CAFE_BABEu64);
    let handle = slab
        .write_and_seal(b"sealed-ipc-payload", 0x42)
        .expect("write sealed");
    assert_eq!(
        slab.verify_and_read(handle).expect("verify read"),
        b"sealed-ipc-payload"
    );

    // Tampered seal or type tag rejected fail-closed.
    let mut tampered = handle;
    tampered.seal ^= 1;
    assert_eq!(
        slab.verify_and_read(tampered),
        Err(ExchangeError::SealMismatch)
    );
    let mut bad_tag = handle;
    bad_tag.type_tag ^= 2;
    assert_eq!(
        slab.verify_and_read(bad_tag),
        Err(ExchangeError::SealMismatch)
    );

    // Oversized payload rejected.
    assert!(matches!(
        slab.write_and_seal(&vec![1u8; EXCHANGE_SLOT_BYTES + 1], 1),
        Err(ExchangeError::PayloadTooLarge { .. })
    ));

    // O(1) epoch revocation invalidates prior handle immediately.
    let prev_epoch = slab.epoch().get();
    let new_epoch = slab.revoke_epoch().get();
    assert!(new_epoch > prev_epoch);
    assert_eq!(
        slab.verify_and_read(handle),
        Err(ExchangeError::StaleEpoch {
            expected: new_epoch,
            actual: prev_epoch,
        })
    );
    assert_eq!(slab.stats().active_slots, 0);

    // Exhaust all slots.
    let mut handles = Vec::new();
    for i in 0..EXCHANGE_SLOTS {
        handles.push(
            slab.write_and_seal(&[i as u8], 7)
                .expect("fill exchange slot"),
        );
    }
    assert_eq!(
        slab.write_and_seal(b"overflow", 7),
        Err(ExchangeError::OutOfSlots)
    );
    for h in handles {
        slab.release_slot(h).expect("release slot");
    }
    assert_eq!(slab.stats().active_slots, 0);
}

#[test]
fn pareto_mcs_policies_and_16_stack_pool_integrates_with_scheduler() {
    // SymPy closed-form & scalar ReLU stay strictly within safe bounds.
    for rt_susp in [0u32, 1] {
        for rem_rt in [0u64, 1_500, 5_000, 25_000, 100_000] {
            for rem_bud in [0u64, 500, 10_000, 50_000] {
                let sympy = select_step_rounds_sympy(rem_rt, rem_bud, rt_susp);
                assert!((48..=3600).contains(&sympy));
                let relu = select_step_rounds_relu_scalar(rem_rt, rem_bud, rt_susp);
                assert!((24..=3600).contains(&relu));
            }
        }
    }
    // When RT task is NOT suspended, SymPy stays at minimum quantum (48).
    assert_eq!(select_step_rounds_sympy(50_000, 50_000, 0), 48);
    // Monotonicity when RT task IS suspended.
    assert!(
        select_step_rounds_sympy(40_000, 40_000, 1) >= select_step_rounds_sympy(5_000, 5_000, 1)
    );

    let mut sched = CoopScheduler::default();
    assert_eq!(sched.mcs_policy_mode(), McsPolicyMode::SymPyClosedForm);
    sched.set_mcs_policy_mode(McsPolicyMode::ReLuScalar);
    assert_eq!(sched.mcs_policy_mode(), McsPolicyMode::ReLuScalar);
    assert!((24..=3600).contains(&sched.recommended_step_rounds(10_000, 10_000, 1)));

    let mut slots = Vec::new();
    for i in 1..=(COOP_STACK_SLOTS as u64) {
        let tid = TaskId::new(i).expect("tid");
        let slot = sched.acquire_stack_slot(tid).expect("acquire stack slot");
        assert!(sched.verify_stack_canary(slot));
        slots.push(slot);
    }
    assert_eq!(sched.acquire_stack_slot(TaskId::new(99).unwrap()), None);
    for slot in slots {
        assert!(sched.release_stack_slot(slot));
    }
    assert_eq!(sched.stack_pool_stats().active_slots, 0);
    assert_eq!(sched.stack_pool_stats().peak_slots, COOP_STACK_SLOTS);
    assert_eq!(sched.stack_pool_stats().canary_errors, 0);

    // Direct canary corruption detection.
    let mut pool = CoopStackPool::new();
    let slot = pool.acquire_slot(TaskId::new(7).unwrap()).unwrap();
    assert!(pool.verify_canary(slot));
    pool.corrupt_canary_for_test(slot);
    assert!(!pool.release_slot(slot));
    assert_eq!(pool.canary_errors(), 1);
}

#[test]
fn l4_kernel_wires_exchange_slab_clements_pool_and_mcs_policy() {
    let mut kernel =
        L4Kernel::boot(MockHostBackend::new(), L4KernelConfig::default()).expect("boot");
    let h = kernel
        .exchange_write_sealed(b"hello-l4os", 123)
        .expect("seal in kernel");
    assert_eq!(
        kernel.exchange_read_verified(h).expect("verify in kernel"),
        b"hello-l4os"
    );
    assert_eq!(kernel.exchange_stats().active_slots, 1);

    let ph = kernel.slab_pool().alloc_for_size(200).expect("pool alloc");
    assert_eq!(ph.class_index, 2); // 256 B class
    assert_eq!(kernel.slab_stats().allocated_slots, 1);
    kernel.slab_pool().free_slot(ph).expect("pool free");

    kernel.set_mcs_policy_mode(McsPolicyMode::Fixed512);
    assert_eq!(kernel.mcs_policy_mode(), McsPolicyMode::Fixed512);
    assert_eq!(kernel.coop_stack_stats().capacity_slots, COOP_STACK_SLOTS);

    let mut repl = MockWarmRepl::new(kernel.scratch_arena_id());
    kernel
        .reset_state(
            &mut repl,
            ResetOptions {
                clear_namespace: false,
                clear_history: false,
                run_gc: false,
                unload_dynamic_bundles: true,
            },
        )
        .expect("hard reset");
    // Hard reset revoked exchange epoch and invalidated prior handle.
    assert!(matches!(
        kernel.exchange_read_verified(h),
        Err(ExchangeError::StaleEpoch { .. })
    ));
}

mod cont_eh_tests {
    use crate::{
        ContMode, L4ArenaContScheduler, L4ContError, L4ContScheduler, L4ContShadowStack, L4ExnSlab,
        MAX_L4_EXN_SLOTS, ROOT_CONT_SLOT,
    };

    #[test]
    fn l4_cont_shadow_stack_push_pop_rewind_and_bounds() {
        let mut stack = L4ContShadowStack::new(64, 0x10_0000, 4096).expect("shadow stack");
        assert_eq!(stack.used(), 0);
        assert_eq!(stack.remaining(), 64);

        let mark = stack.push_frame(7, b"locals-1").expect("push frame 1");
        assert_eq!(mark, 16);
        stack.push_frame(42, b"locals-2").expect("push frame 2");
        assert_eq!(stack.used(), 32);

        // Overflow fails closed without mutating cursor.
        assert!(matches!(
            stack.push_frame(99, &[0xAB; 40]),
            Err(L4ContError::ShadowOverflow { .. })
        ));
        assert_eq!(stack.used(), 32);

        let (site2, p2) = stack.pop_frame().expect("pop frame 2");
        assert_eq!(site2, 42);
        assert_eq!(p2, b"locals-2");
        assert_eq!(stack.used(), mark);

        stack.rewind_to(0).expect("rewind to base");
        assert_eq!(stack.used(), 0);
        assert!(matches!(
            stack.pop_frame(),
            Err(L4ContError::ShadowUnderflow { .. })
        ));
        assert!(matches!(
            L4ContShadowStack::new(64, 0x10_0004, 4096),
            Err(L4ContError::StackBoundsViolation)
        ));
    }

    #[test]
    fn l4_exn_slab_refcounts_rethrow_and_emergency_bad_alloc() {
        let mut slab = L4ExnSlab::new();
        let e1 = slab
            .alloc_exception(101, b"boom-payload")
            .expect("alloc e1");
        slab.mark_thrown(e1).expect("mark thrown");
        assert_eq!(slab.stats().uncaught_exceptions, 1);
        slab.begin_catch(e1).expect("begin catch");
        assert_eq!(slab.stats().uncaught_exceptions, 0);
        assert_eq!(slab.current_caught(), Some(e1));

        // Nested rethrow increments refcount and uncaught count.
        let rethrown = slab.rethrow_current().expect("rethrow");
        assert_eq!(rethrown, e1);
        assert_eq!(slab.stats().total_refcount, 2);
        assert_eq!(slab.stats().uncaught_exceptions, 1);
        slab.begin_catch(rethrown).expect("re-catch");
        assert_eq!(slab.end_catch().expect("end inner"), (e1, false));
        assert_eq!(slab.end_catch().expect("end outer"), (e1, true));
        assert_eq!(slab.stats().live_exceptions, 0);
        assert_eq!(slab.stats().total_refcount, 0);

        // Fill all regular slots; emergency bad_alloc slot must still succeed!
        let mut ids = Vec::new();
        for i in 0..MAX_L4_EXN_SLOTS {
            ids.push(
                slab.alloc_exception(200 + i as u64, b"fill")
                    .expect("fill slot"),
            );
        }
        assert_eq!(
            slab.alloc_exception(999, b"overflow"),
            Err(L4ContError::ExnTableFull)
        );
        let emerg = slab
            .alloc_emergency_bad_alloc(777)
            .expect("emergency bad_alloc succeeds when full");
        let mut buf = [0u8; 32];
        let n = slab.read_payload(emerg, &mut buf).expect("read emergency");
        assert_eq!(&buf[..n], b"std::bad_alloc");
        assert!(slab.stats().emergency_active);
        assert!(slab.decrement_refcount(emerg).expect("free emergency"));
        assert!(!slab.stats().emergency_active);

        for id in ids {
            assert!(slab.decrement_refcount(id).expect("free regular"));
        }
        assert_eq!(slab.stats().live_exceptions, 0);
    }

    #[test]
    fn l4_cont_scheduler_and_arena_allocator_aba_and_quota() {
        let mut sched = L4ContScheduler::new(0x20_0000, 64 * 1024).expect("sched");
        let c1 = sched.alloc_cont(256, 4096).expect("alloc c1");
        let c2 = sched.alloc_cont(256, 4096).expect("alloc c2");
        assert_ne!(
            sched.stack(c1).unwrap().c_stack_base(),
            sched.stack(c2).unwrap().c_stack_base()
        );
        let c1_top = sched.stack(c1).unwrap().c_stack_top();
        assert_eq!(sched.resume_cont(c1).expect("resume c1"), c1_top);
        assert_eq!(sched.mode(), ContMode::Rewinding);
        let parent = sched.suspend_current(c1_top - 64).expect("suspend c1");
        assert_eq!(parent.slot, ROOT_CONT_SLOT);
        assert_eq!(sched.mode(), ContMode::Suspending);

        // Destroying c1 and reallocating bumps generation so stale c1 fails closed.
        sched.destroy_cont(c1).expect("destroy c1");
        assert!(matches!(
            sched.resume_cont(c1),
            Err(L4ContError::InvalidHandle(_))
        ));
        let c1_new = sched.alloc_cont(256, 4096).expect("realloc slot 1");
        assert_eq!(c1_new.slot, c1.slot);
        assert!(c1_new.generation > c1.generation);
        assert!(matches!(
            sched.destroy_cont(c1),
            Err(L4ContError::InvalidHandle(_))
        ));

        // Host std ArenaPool + stabilized Rust 1.102 L4ArenaAllocator scheduler.
        let mut arena_sched = L4ArenaContScheduler::new(16 * 1024).expect("arena sched");
        let a1 = arena_sched.alloc_cont(2048, 4096).expect("alloc a1");
        assert!(arena_sched.push_shadow(a1, b"rust-1.102-alloc").is_ok());
        assert!(matches!(
            arena_sched.alloc_cont(12 * 1024, 4096),
            Err(L4ContError::QuotaExceeded { .. })
        ));
        let mut out = [0u8; 16];
        arena_sched.pop_shadow(a1, &mut out).expect("pop shadow");
        assert_eq!(&out, b"rust-1.102-alloc");
        let avail_before = arena_sched.pool().available_limit_bytes();
        arena_sched.destroy_cont(a1).expect("destroy a1");
        assert!(arena_sched.pool().available_limit_bytes() > avail_before);
        assert_eq!(arena_sched.live_count(), 0);
    }
}

#[test]
fn coop_stack_pool_canary_all_16_slots_bitflip_and_reacquire_recovery() {
    let mut pool = CoopStackPool::new();
    for expected_slot in 0..COOP_STACK_SLOTS {
        let tid = TaskId::new((expected_slot + 10) as u64).unwrap();
        let slot = pool.acquire_slot(tid).expect("acquire slot");
        assert_eq!(slot, expected_slot);
        assert!(pool.verify_canary(slot));

        let errs_before = pool.canary_errors();
        pool.corrupt_canary_for_test(slot);
        assert!(!pool.verify_canary(slot));
        assert_eq!(pool.canary_errors(), errs_before + 1);
        // release_slot detects the corrupted canary (returns false) while still freeing the slot.
        assert!(!pool.release_slot(slot));
        assert_eq!(pool.canary_errors(), errs_before + 2);

        // Reacquiring the freed slot restores a fresh valid canary.
        let tid2 = TaskId::new((expected_slot + 100) as u64).unwrap();
        let reacquired = pool.acquire_slot(tid2).expect("reacquire slot");
        assert_eq!(reacquired, expected_slot);
        assert!(pool.verify_canary(reacquired));
    }
    assert_eq!(pool.active_slots(), COOP_STACK_SLOTS);
    for slot in 0..COOP_STACK_SLOTS {
        assert!(pool.release_slot(slot));
    }
    assert_eq!(pool.active_slots(), 0);
}

#[test]
fn coop_stack_pool_canary_corruption_is_isolated_to_target_slot() {
    let mut pool = CoopStackPool::new();
    for i in 0..COOP_STACK_SLOTS {
        let slot = pool
            .acquire_slot(TaskId::new((i + 1) as u64).unwrap())
            .unwrap();
        assert_eq!(slot, i);
    }
    for victim in 0..COOP_STACK_SLOTS {
        pool.corrupt_canary_for_test(victim);
        assert!(!pool.verify_canary(victim));
        for sibling in 0..COOP_STACK_SLOTS {
            if sibling != victim {
                assert!(
                    pool.verify_canary(sibling),
                    "sibling slot {sibling} was affected by corrupting slot {victim}"
                );
            }
        }
        // Flip bit 0 back to clean state before testing next slot.
        pool.corrupt_canary_for_test(victim);
        assert!(pool.verify_canary(victim));
    }
}

#[test]
fn fast_int_hasher_determinism_avalanche_and_byte_tail_lengths() {
    use crate::hash::FastIntHasher;
    use std::collections::BTreeSet;
    use std::hash::Hasher;

    let hash_bytes = |data: &[u8]| -> u64 {
        let mut h = FastIntHasher::default();
        h.write(data);
        h.finish()
    };

    // Determinism & length-tagged tail separation: [], [0], [0,0], ..., [0; 33] all produce distinct hashes!
    let mut seen_zero_slices = BTreeSet::new();
    for len in 0..=33usize {
        let buf = vec![0u8; len];
        let d1 = hash_bytes(&buf);
        let d2 = hash_bytes(&buf);
        assert_eq!(d1, d2);
        assert!(
            seen_zero_slices.insert(d1),
            "collision among zero-byte slices at len {len}"
        );
    }

    // Distinct typed integer writes match determinism and produce zero collisions over 0..1024.
    let mut seen_ints = BTreeSet::new();
    for v in 0u64..1024 {
        let mut h = FastIntHasher::default();
        h.write_u64(v);
        let digest = h.finish();
        assert!(seen_ints.insert(digest), "u64 hash collision at {v}");
    }

    let mut h8 = FastIntHasher::default();
    h8.write_u8(7);
    let mut h16 = FastIntHasher::default();
    h16.write_u16(7);
    let mut h32 = FastIntHasher::default();
    h32.write_u32(7);
    let mut h64 = FastIntHasher::default();
    h64.write_u64(7);
    let mut husize = FastIntHasher::default();
    husize.write_usize(7);
    assert_eq!(h8.finish(), h16.finish());
    assert_eq!(h16.finish(), h32.finish());
    assert_eq!(h32.finish(), h64.finish());
    assert_eq!(h64.finish(), husize.finish());
}

#[test]
fn fast_hash_map_crud_and_delete_parity_with_btree_map() {
    use crate::hash::FastHashMap;

    let mut fast = FastHashMap::<u64, u64>::default();
    let mut oracle = BTreeMap::<u64, u64>::new();
    let mut seed: u64 = 0xFA57_4A54_2026;
    let mut next = || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for step in 0..2000u64 {
        let key = next() % 256;
        match next() % 3 {
            0 => {
                assert_eq!(fast.insert(key, step), oracle.insert(key, step));
            }
            1 => {
                assert_eq!(fast.remove(&key), oracle.remove(&key));
            }
            _ => {
                assert_eq!(fast.get(&key), oracle.get(&key));
            }
        }
        assert_eq!(fast.len(), oracle.len());
    }
    for (k, v) in &oracle {
        assert_eq!(fast.get(k), Some(v));
    }
}

#[test]
fn l4_kernel_bulk_user_revocation_releases_host_resources_and_preserves_kernel_caps() {
    use crate::ipc::CapKind;

    let mut host = MockHostBackend::new();
    let digest = sha256_hex_of(b"kernel-vs-user-bundle");
    host.add_bundle(BundleMapping {
        name: "shared_mod".to_owned(),
        version: "1.0".to_owned(),
        sha256: digest.clone(),
        base_memory_offset: 0x10_0000,
        mapped_bytes: 4096,
        table_base: 0,
        symbols: Vec::new(),
        init_symbol: None,
        exports_python_module: None,
    });
    host.add_secret(
        SecretInfo {
            name: "K_SEC".to_owned(),
            profile: "default".to_owned(),
            allow_egress_injection: true,
            allow_read_only_bytes: true,
            allowed_hosts: vec!["api.example.com".to_owned()],
        },
        b"super-secret",
    );

    let cfg = L4KernelConfig::default()
        .allow_bundle("shared_mod", digest)
        .unwrap();
    let mut kernel = L4Kernel::boot(host, cfg).unwrap();

    let k = CompartmentId::KERNEL;
    let u = CompartmentId::USER_SPACE;

    let k_chan = kernel.bind_default_channel(k).unwrap();
    let k_stream = kernel
        .fs_open(
            k,
            Some(k_chan),
            b"hello.txt",
            AccessMode::ReadOnly,
            false,
            false,
        )
        .unwrap();
    let k_sec = kernel.acquire_secret(k, "K_SEC").unwrap();
    let k_bun = kernel.load_bundle(k, "shared_mod", None).unwrap();

    let u_chan = kernel.bind_default_channel(u).unwrap();
    let _u_stream = kernel
        .fs_open(
            u,
            Some(u_chan),
            b"hello.txt",
            AccessMode::ReadOnly,
            false,
            false,
        )
        .unwrap();
    let _u_sec = kernel.acquire_secret(u, "K_SEC").unwrap();
    let _u_bun = kernel.load_bundle(u, "shared_mod", None).unwrap();

    assert_eq!(kernel.revoke_compartment_handles(u), 4);
    assert_eq!(kernel.host().closed_channels, 1);
    assert_eq!(kernel.host().closed_streams, 1);
    assert_eq!(kernel.host().released_secrets, 1);
    assert_eq!(kernel.host().unloaded_bundles, 1);

    // Every kernel capability remains completely intact and functional.
    kernel
        .verify_capability_mac(k, k_chan, CapKind::PatchFsChannel)
        .unwrap();
    kernel
        .verify_capability_mac(k, k_stream, CapKind::ByteStream)
        .unwrap();
    kernel
        .verify_capability_mac(k, k_sec, CapKind::SecretRef)
        .unwrap();
    kernel
        .verify_capability_mac(k, k_bun, CapKind::BundleModule)
        .unwrap();
    assert_eq!(
        kernel.fs_stream_read_range(k, k_stream, 0, 5).unwrap(),
        b"hello"
    );
    assert_eq!(
        kernel.secret_resolve_read_only_bytes(k, k_sec).unwrap(),
        b"super-secret"
    );
}
