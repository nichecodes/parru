#![forbid(unsafe_code)]

use std::alloc::Layout;
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock};

use parru_l4os::{
    APPLE_CACHE_LINE, AccessMode, ArenaError, ArenaId, ArenaPool, ArenaPurpose, BundleMapping,
    BundleSymbol, CancelDisposition, CapKind, CellExecutionOutcome, ClementsSlab, ClementsSlabPool,
    CompartmentId, CompletionResult, DisplayItem, EXCHANGE_SLOT_BYTES, EXCHANGE_SLOTS,
    EgressHeader, EgressHttpMethod, EgressRequest, EgressResponse, EvalRequest, ExchangeError,
    ExchangeSlab, FsConflictSummary, FsEntry, FsPatchReceipt, FsSpliceOp, FsStat, HostBackend,
    HostBundleId, HostChannelId, HostSecretId, HostStreamId, InspectDetail, InspectResult,
    IpcError, IpcErrorCode, L4Arena, L4Kernel, L4KernelConfig, MAX_GUEST_ALIGN, McsPolicyMode,
    NodeKind, OutputKind, PoolSlotHandle, QuotaBumpArena, ReplExecutor, ResetOptions,
    SLAB_CLASS_BYTES, SLAB_SLOTS_PER_CLASS, SecretHeaderFormat, SecretInfo, SessionError,
    SessionErrorCode, SlabError, SlabSlotHandle, UserSyscallGate, WASM64_PAGE_BYTES,
    ZeroizingSecretAllocator, hmac_sha256, select_step_rounds, select_step_rounds_relu_scalar,
    select_step_rounds_sympy, sha256_bytes, sha256_hex, validate_byte_path, validate_sha256_hex,
    wide_mac_seal64,
};

// =============================================================================
// Minimal In-Memory HostBackend & ReplExecutor for Integration Tests
// =============================================================================

struct MinimalHost {
    mono_ns: u64,
    rng: u64,
    next_id: u64,
    secrets: BTreeMap<String, (SecretInfo, Vec<u8>)>,
    bundles: BTreeMap<String, BundleMapping>,
    unloaded_bundles: usize,
    closed_channels: usize,
    closed_streams: usize,
    released_secrets: usize,
    final_counts: Arc<OnceLock<[usize; 4]>>,
}

impl MinimalHost {
    fn new() -> Self {
        Self {
            mono_ns: 1_000,
            rng: 0x1234_5678_9ABC_DEF0,
            next_id: 1,
            secrets: BTreeMap::new(),
            bundles: BTreeMap::new(),
            unloaded_bundles: 0,
            closed_channels: 0,
            closed_streams: 0,
            released_secrets: 0,
            final_counts: Arc::default(),
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

impl Drop for MinimalHost {
    fn drop(&mut self) {
        let _ = self.final_counts.set([
            self.closed_channels,
            self.closed_streams,
            self.released_secrets,
            self.unloaded_bundles,
        ]);
    }
}

impl HostBackend for MinimalHost {
    fn monotonic_now_ns(&self) -> u64 {
        self.mono_ns
    }

    fn system_now_unix_ns(&self) -> i64 {
        1_766_000_000_000_000_000
    }

    fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        let mut out = Vec::with_capacity(max_len as usize);
        for _ in 0..max_len {
            self.rng = self
                .rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((self.rng >> 56) as u8);
        }
        Ok(out)
    }

    fn hash_seed(&mut self) -> (u64, u64) {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        (self.rng, self.rng.rotate_left(19))
    }

    fn open_default_channel(&mut self) -> Result<(HostChannelId, AccessMode), IpcError> {
        Ok((HostChannelId(self.alloc_id()), AccessMode::ReadWrite))
    }

    fn open_channel_by_token(
        &mut self,
        token: &str,
    ) -> Result<(HostChannelId, AccessMode), IpcError> {
        if token == "missing" {
            return Err(IpcError::new(IpcErrorCode::NotFound, "missing token"));
        }
        Ok((HostChannelId(self.alloc_id()), AccessMode::ReadWrite))
    }

    fn close_channel(&mut self, _channel: HostChannelId) {
        self.closed_channels += 1;
    }

    fn fs_lookup(&self, _channel: HostChannelId, _path: &[u8]) -> Result<FsStat, IpcError> {
        Ok(FsStat {
            kind: NodeKind::ByteStream,
            byte_length: 0,
            latest_change: [0; 32],
            modified_unix_nanos: 0,
            has_conflicts: false,
        })
    }

    fn fs_list(
        &self,
        _channel: HostChannelId,
        _path: &[u8],
        _cursor: Option<&[u8]>,
        _limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        Ok((Vec::new(), None))
    }

    fn fs_open(
        &mut self,
        _channel: HostChannelId,
        _path: &[u8],
        _mode: AccessMode,
        _create: bool,
        _exclusive: bool,
    ) -> Result<HostStreamId, IpcError> {
        Ok(HostStreamId(self.alloc_id()))
    }

    fn close_stream(&mut self, _stream: HostStreamId) {
        self.closed_streams += 1;
    }

    fn fs_create_dir(
        &mut self,
        _channel: HostChannelId,
        _path: &[u8],
        _recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_remove(
        &mut self,
        _channel: HostChannelId,
        _path: &[u8],
        _recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_move(
        &mut self,
        _channel: HostChannelId,
        _from_path: &[u8],
        _to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_conflicts(
        &self,
        _channel: HostChannelId,
        _path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        Ok(Vec::new())
    }

    fn stream_stat(&self, _stream: HostStreamId) -> Result<FsStat, IpcError> {
        Ok(FsStat {
            kind: NodeKind::ByteStream,
            byte_length: 0,
            latest_change: [0; 32],
            modified_unix_nanos: 0,
            has_conflicts: false,
        })
    }

    fn stream_read_range(
        &self,
        _stream: HostStreamId,
        _offset: u64,
        _max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        Ok(Vec::new())
    }

    fn stream_splice(
        &mut self,
        _stream: HostStreamId,
        _ops: &[FsSpliceOp],
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn stream_append(
        &mut self,
        _stream: HostStreamId,
        bytes: &[u8],
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: bytes.len() as u64,
            bytes_inserted: bytes.len() as u64,
            bytes_deleted: 0,
        })
    }

    fn stream_truncate(
        &mut self,
        _stream: HostStreamId,
        new_len: u64,
        _commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        Ok(FsPatchReceipt {
            change: [0; 32],
            new_byte_length: new_len,
            bytes_inserted: new_len,
            bytes_deleted: 0,
        })
    }

    fn list_secrets(&self) -> Vec<SecretInfo> {
        self.secrets.values().map(|(i, _)| i.clone()).collect()
    }

    fn acquire_secret(&mut self, name: &str) -> Result<(HostSecretId, SecretInfo), IpcError> {
        let Some((info, _)) = self.secrets.get(name).cloned() else {
            return Err(IpcError::new(IpcErrorCode::NotFound, "unknown secret"));
        };
        Ok((HostSecretId(self.alloc_id()), info))
    }

    fn release_secret(&mut self, _secret: HostSecretId) {
        self.released_secrets += 1;
    }

    fn secret_authenticated_http(
        &mut self,
        _secret: HostSecretId,
        _request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        Ok(EgressResponse {
            status: 200,
            headers: Vec::new(),
            body: b"ok".to_vec(),
            truncated: false,
        })
    }

    fn secret_resolve_read_only_bytes(&self, _secret: HostSecretId) -> Result<Vec<u8>, IpcError> {
        Ok(b"secret".to_vec())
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
            return Err(IpcError::new(IpcErrorCode::NotFound, "unknown bundle"));
        };
        Ok((HostBundleId(self.alloc_id()), mapping))
    }

    fn unload_bundle(&mut self, _bundle: HostBundleId) {
        self.unloaded_bundles += 1;
    }

    fn io_write_chunk(&mut self, _kind: OutputKind, data: &[u8]) -> Result<u64, IpcError> {
        Ok(data.len() as u64)
    }

    fn io_emit_display(
        &mut self,
        _items: &[DisplayItem],
        _transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        Ok(())
    }

    fn io_flush(&mut self) -> Result<(), IpcError> {
        Ok(())
    }
}

struct DummyRepl;

impl ReplExecutor<MinimalHost> for DummyRepl {
    fn eval(
        &mut self,
        _gate: &mut UserSyscallGate<'_, MinimalHost>,
        _request: &EvalRequest,
    ) -> Result<CellExecutionOutcome, SessionError> {
        Ok(CellExecutionOutcome::ok(Some("42".to_owned())))
    }

    fn complete(
        &self,
        _code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, SessionError> {
        Ok(CompletionResult {
            cursor_start: 0,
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
            found: true,
            name: expression.to_owned(),
            type_name: None,
            signature: None,
            docstring: None,
            source: None,
            shape_summary: None,
            module_name: None,
        })
    }

    fn reset(&mut self, _options: &ResetOptions) -> Result<(), SessionError> {
        Ok(())
    }

    fn tracked_objects(&self) -> u64 {
        0
    }
}

// =============================================================================
// 1. Circular IPC Ring Wraparound Exact FIFO (ACL2 capability_ipc_kernel.lisp)
// =============================================================================

/// Physical circular byte ring backed by a capability-scoped `L4ArenaAllocator`
/// (`ArenaPurpose::IpcRing`), mirroring `capability_ipc_kernel.lisp` Theorems 11-15.
struct ArenaCircularIpcRing {
    buf: Vec<u8, parru_l4os::L4ArenaAllocator>,
    head: usize,
    used: usize,
    cap: usize,
}

impl ArenaCircularIpcRing {
    fn new(alloc: parru_l4os::L4ArenaAllocator, cap: usize) -> Self {
        let mut buf = Vec::new_in(alloc);
        buf.try_reserve_exact(cap).expect("reserve ipc ring");
        buf.resize(cap, 0u8);
        Self {
            buf,
            head: 0,
            used: 0,
            cap,
        }
    }

    fn logical_bytes(&self) -> Vec<u8> {
        (0..self.used)
            .map(|i| self.buf[(self.head + i) % self.cap])
            .collect()
    }

    fn push_byte(&mut self, b: u8) -> bool {
        if self.used >= self.cap {
            return false;
        }
        let w = (self.head + self.used) % self.cap;
        self.buf[w] = b;
        self.used += 1;
        true
    }

    fn pop_byte(&mut self) -> Option<u8> {
        if self.used == 0 {
            return None;
        }
        let val = self.buf[self.head];
        self.head = (self.head + 1) % self.cap;
        self.used -= 1;
        Some(val)
    }
}

#[test]
fn circular_ipc_ring_wraparound_exact_fifo_and_zero_unread_overwrite() {
    let mut pool = ArenaPool::new(1024 * 1024, 8).expect("pool");
    let ring_arena = pool
        .create_arena(ArenaPurpose::IpcRing, 64 * 1024)
        .expect("ipc ring arena");

    // ACL2 Witness 3: cap=4, head advances to 3, writes [10,20,30,40] wrapping 3->0->1->2,
    // rejects 5th byte 99 without overwriting unread bytes, pops exact FIFO!
    {
        let mut ring = ArenaCircularIpcRing::new(pool.allocator(ring_arena).unwrap(), 4);
        for b in [1u8, 2, 3] {
            assert!(ring.push_byte(b));
        }
        assert_eq!(
            [ring.pop_byte(), ring.pop_byte(), ring.pop_byte()],
            [Some(1), Some(2), Some(3)]
        );
        assert_eq!(ring.head, 3);
        assert_eq!(ring.used, 0);

        for b in [10u8, 20, 30, 40] {
            assert!(ring.push_byte(b));
        }
        // Full ring refuses overwrite and leaves unread bytes intact.
        assert!(!ring.push_byte(99));
        assert_eq!(ring.logical_bytes(), vec![10, 20, 30, 40]);
        assert_eq!(
            [
                ring.pop_byte(),
                ring.pop_byte(),
                ring.pop_byte(),
                ring.pop_byte(),
                ring.pop_byte()
            ],
            [Some(10), Some(20), Some(30), Some(40), None]
        );
    }

    // Multi-step 2,000-op lockstep trace across capacities 1, 4, 7, 64, 257 vs ideal VecDeque oracle.
    let mut seed: u64 = 0x19C_F1F0_A1C2;
    let mut next_u64 = || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for cap in [1usize, 4, 7, 64, 257] {
        let mut ring = ArenaCircularIpcRing::new(pool.allocator(ring_arena).unwrap(), cap);
        let mut oracle: VecDeque<u8> = VecDeque::with_capacity(cap);

        for step in 0..400usize {
            if (next_u64() & 1) == 0 {
                let byte = ((step * 37) ^ (next_u64() as usize)) as u8;
                let before = ring.logical_bytes();
                let pushed = ring.push_byte(byte);
                if oracle.len() < cap {
                    assert!(pushed);
                    oracle.push_back(byte);
                    // Unread prefix never disturbed.
                    assert_eq!(&ring.logical_bytes()[..before.len()], before.as_slice());
                } else {
                    assert!(!pushed);
                    assert_eq!(ring.logical_bytes(), before);
                }
            } else {
                let got = ring.pop_byte();
                let expected = oracle.pop_front();
                assert_eq!(got, expected);
            }
            assert!(ring.used <= ring.cap);
            assert!(ring.head < ring.cap);
            assert_eq!(
                ring.logical_bytes(),
                oracle.iter().copied().collect::<Vec<u8>>()
            );
        }
    }
}

// =============================================================================
// 2. Capability MAC Domain Separation & Bulk User Revocation (ipc.rs)
// =============================================================================

#[test]
fn capability_mac_domain_separation_and_bulk_user_revocation_preserves_kernel() {
    let mut host = MinimalHost::new();
    let digest = sha256_hex(b"bundle-v1");
    host.bundles.insert(
        "mod_a".to_owned(),
        BundleMapping {
            name: "mod_a".to_owned(),
            version: "1.0.0".to_owned(),
            sha256: digest.clone(),
            base_memory_offset: 0x10_0000,
            mapped_bytes: 4096,
            table_base: 0,
            symbols: vec![BundleSymbol {
                name: "init".to_owned(),
                table_index: 1,
                signature_hash: 0xAA,
            }],
            init_symbol: Some("init".to_owned()),
            exports_python_module: None,
        },
    );
    host.secrets.insert(
        "TOK".to_owned(),
        (
            SecretInfo {
                name: "TOK".to_owned(),
                profile: "dev".to_owned(),
                allow_egress_injection: true,
                allow_read_only_bytes: false,
                allowed_hosts: vec!["api.example.com".to_owned()],
            },
            b"secret".to_vec(),
        ),
    );

    let cfg = L4KernelConfig::default()
        .allow_bundle("mod_a", digest)
        .expect("allow bundle");
    let mut kernel = L4Kernel::boot(host, cfg).expect("boot");

    let k = CompartmentId::KERNEL;
    let u = CompartmentId::USER_SPACE;
    let c2 = CompartmentId::new(2);

    // Mint all 5 CapKinds for KERNEL and USER_SPACE (plus a channel for compartment 2).
    let k_chan = kernel.bind_default_channel(k).unwrap();
    let k_stream = kernel
        .fs_open(
            k,
            Some(k_chan),
            b"k.bin",
            AccessMode::ReadWrite,
            true,
            false,
        )
        .unwrap();
    let k_sec = kernel.acquire_secret(k, "TOK").unwrap();
    let k_bun = kernel.load_bundle(k, "mod_a", None).unwrap();
    let k_io = kernel.open_output(k, OutputKind::Stdout).unwrap();

    let u_chan = kernel.bind_default_channel(u).unwrap();
    let u_stream = kernel
        .fs_open(
            u,
            Some(u_chan),
            b"u.bin",
            AccessMode::ReadWrite,
            true,
            false,
        )
        .unwrap();
    let u_sec = kernel.acquire_secret(u, "TOK").unwrap();
    let u_bun = kernel.load_bundle(u, "mod_a", None).unwrap();
    let u_io = kernel.open_output(u, OutputKind::Stderr).unwrap();

    let c2_chan = kernel.bind_default_channel(c2).unwrap();

    let all_kinds = [
        CapKind::PatchFsChannel,
        CapKind::ByteStream,
        CapKind::SecretRef,
        CapKind::BundleModule,
        CapKind::IoStream,
    ];
    let k_caps = [
        (k_chan, CapKind::PatchFsChannel),
        (k_stream, CapKind::ByteStream),
        (k_sec, CapKind::SecretRef),
        (k_bun, CapKind::BundleModule),
        (k_io, CapKind::IoStream),
    ];
    let u_caps = [
        (u_chan, CapKind::PatchFsChannel),
        (u_stream, CapKind::ByteStream),
        (u_sec, CapKind::SecretRef),
        (u_bun, CapKind::BundleModule),
        (u_io, CapKind::IoStream),
    ];

    // Strict domain separation: exact (owner, kind) passes; any wrong owner OR wrong kind fails AccessDenied.
    for &(handle, kind) in &k_caps {
        kernel
            .verify_capability_mac(k, handle, kind)
            .expect("kernel cap valid");
        for other_owner in [u, c2] {
            assert_eq!(
                kernel
                    .verify_capability_mac(other_owner, handle, kind)
                    .unwrap_err()
                    .code,
                IpcErrorCode::AccessDenied
            );
        }
        for other_kind in all_kinds.into_iter().filter(|&x| x != kind) {
            assert_eq!(
                kernel
                    .verify_capability_mac(k, handle, other_kind)
                    .unwrap_err()
                    .code,
                IpcErrorCode::AccessDenied
            );
        }
    }
    for &(handle, kind) in &u_caps {
        kernel
            .verify_capability_mac(u, handle, kind)
            .expect("user cap valid");
        assert_eq!(
            kernel
                .verify_capability_mac(k, handle, kind)
                .unwrap_err()
                .code,
            IpcErrorCode::AccessDenied
        );
    }

    // Bulk revoke USER_SPACE: all 5 user handles become StaleHandle; KERNEL & c2 remain 100% intact!
    assert_eq!(kernel.compartment_handle_count(u), 5);
    assert_eq!(kernel.compartment_handle_count(k), 5);
    assert_eq!(kernel.revoke_compartment_handles(u), 5);
    assert_eq!(kernel.compartment_handle_count(u), 0);
    assert_eq!(kernel.compartment_handle_count(k), 5);
    assert_eq!(kernel.compartment_handle_count(c2), 1);

    for &(handle, kind) in &u_caps {
        assert_eq!(
            kernel
                .verify_capability_mac(u, handle, kind)
                .unwrap_err()
                .code,
            IpcErrorCode::StaleHandle
        );
    }
    for &(handle, kind) in &k_caps {
        kernel
            .verify_capability_mac(k, handle, kind)
            .expect("kernel cap preserved");
    }
    kernel
        .verify_capability_mac(c2, c2_chan, CapKind::PatchFsChannel)
        .expect("compartment 2 cap preserved");

    // Recycling user slots increments generation and still reports StaleHandle on gen-1 handles.
    let u_new = kernel.bind_default_channel(u).unwrap();
    assert!(u_new.raw_parts().1 >= 2);
    for &(old_handle, kind) in &u_caps {
        assert_eq!(
            kernel
                .verify_capability_mac(u, old_handle, kind)
                .unwrap_err()
                .code,
            IpcErrorCode::StaleHandle
        );
    }
    // The explicitly revoked user resources count once. Kernel, compartment
    // 2 and rebound user capabilities all need their host-side releases too.
    let counts = kernel.host().final_counts.clone();
    drop(kernel);
    assert_eq!(counts.get(), Some(&[4, 2, 2, 2]));
}

#[test]
fn synchronous_cell_does_not_steal_a_running_sibling_or_create_a_ready_task() {
    use parru_l4os::{TaskKind, TaskPriority};

    let mut kernel = L4Kernel::boot(MinimalHost::new(), L4KernelConfig::default()).unwrap();
    let worker = kernel
        .scheduler_mut()
        .spawn_task(
            "worker",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            10,
            100,
        )
        .unwrap();
    kernel.scheduler_mut().dispatch_task(worker, 1).unwrap();
    let request = EvalRequest {
        cell_id: 42,
        code: "1 + 1".into(),
        filename: None,
        store_history: true,
        silent: false,
        channel_token: None,
    };
    assert_eq!(
        kernel.begin_cell(&request).unwrap_err().code,
        SessionErrorCode::Busy
    );
    assert_eq!(kernel.scheduler().current_task(), Some(worker));
    assert_eq!(kernel.active_task_count(), 1);
    assert!(kernel.active_cell().is_none());
}

// =============================================================================
// 3. L4ArenaPool & QuotaBumpArena Rollback Bit-Identity (arena.rs, slab.rs)
// =============================================================================

#[test]
fn l4_arena_pool_quota_conservation_rollback_and_va_disjointness() {
    assert_eq!(ArenaPool::new(0, 4).unwrap_err(), ArenaError::InvalidLimit);
    assert_eq!(
        ArenaPool::new(4096, 0).unwrap_err(),
        ArenaError::InvalidLimit
    );
    assert_eq!(ArenaId::new(0), None);
    assert_eq!(
        L4Arena::new(ArenaId::new(1).unwrap(), ArenaPurpose::Scratch, 0).unwrap_err(),
        ArenaError::InvalidLimit
    );

    let mut pool = ArenaPool::new(1024 * 1024, 3).expect("pool");
    let a1 = pool.create_arena(ArenaPurpose::Kernel, 256 * 1024).unwrap();
    let a2 = pool
        .create_arena(ArenaPurpose::CpythonHeap, 512 * 1024)
        .unwrap();
    let a3 = pool
        .create_arena(ArenaPurpose::Scratch, 256 * 1024)
        .unwrap();

    assert_eq!(
        pool.reserved_limit_bytes() + pool.available_limit_bytes(),
        pool.total_limit_bytes()
    );
    assert_eq!(pool.available_limit_bytes(), 0);

    // Table exhausted and zero-limit failures leave pool untouched.
    assert_eq!(
        pool.create_arena(ArenaPurpose::IpcRing, 1024),
        Err(ArenaError::ArenaTableExhausted)
    );
    assert_eq!(
        pool.create_arena(ArenaPurpose::IpcRing, 0),
        Err(ArenaError::InvalidLimit)
    );

    // Non-overlapping VA ranges, all >= WASM64_PAGE_BYTES (null-page guard).
    let mut ranges: Vec<(u64, u64)> = [a1, a2, a3]
        .iter()
        .map(|&id| {
            let d = pool.arena(id).unwrap().diagnostics();
            assert!(d.base_offset >= WASM64_PAGE_BYTES);
            assert_eq!(d.base_offset % WASM64_PAGE_BYTES, 0);
            (d.base_offset, d.base_offset + d.quota.limit_bytes)
        })
        .collect();
    ranges.sort_unstable();
    for w in ranges.windows(2) {
        assert!(w[0].1 <= w[1].0, "VA overlap: {:?} vs {:?}", w[0], w[1]);
    }

    // Invalid guest alignments and OOM fail closed with exact state preservation.
    let before = pool.arena(a3).unwrap().diagnostics();
    for bad_align in [0u64, 3, 5, MAX_GUEST_ALIGN * 2] {
        assert_eq!(
            pool.guest_alloc(a3, 64, bad_align),
            Err(ArenaError::InvalidAlignment { align: bad_align })
        );
    }
    assert_eq!(
        pool.guest_alloc(a3, 256 * 1024 + 1, 16),
        Err(ArenaError::OutOfMemory {
            arena: a3,
            requested: 256 * 1024 + 1,
            available: 256 * 1024,
        })
    );
    let after = pool.arena(a3).unwrap().diagnostics();
    assert_eq!(after.quota.allocated_bytes, before.quota.allocated_bytes);
    assert_eq!(after.quota.live_allocations, before.quota.live_allocations);
    assert_eq!(after.oom_failures, before.oom_failures + 1);

    // Reset/destroy refused while Rust Vec allocation is live; succeeds once dropped.
    let alloc = pool.allocator(a3).unwrap();
    let mut v: Vec<u8, _> = Vec::new_in(alloc);
    v.try_reserve_exact(128).unwrap();
    v.extend_from_slice(&[0x55; 128]);
    assert!(matches!(
        pool.reset_arena(a3),
        Err(ArenaError::LiveRustAllocations {
            count: 1,
            bytes: 128,
            ..
        })
    ));
    assert!(matches!(
        pool.destroy_arena(a3),
        Err(ArenaError::LiveRustAllocations {
            count: 1,
            bytes: 128,
            ..
        })
    ));
    drop(v);
    pool.destroy_arena(a3).expect("destroy after drop");
    assert_eq!(pool.available_limit_bytes(), 256 * 1024);
}

#[test]
fn l4_arena_allocator_vec_grow_shrink_oom_rollback_bit_identity() {
    let arena = L4Arena::new(ArenaId::new(1).unwrap(), ArenaPurpose::Scratch, 1024).unwrap();
    let alloc = arena.allocator();
    let mut v: Vec<u8, _> = Vec::new_in(alloc.clone());
    v.try_reserve_exact(512).unwrap();
    for i in 0..512usize {
        v.push((i % 251) as u8);
    }
    let snapshot_bytes: Vec<u8> = v.to_vec();
    assert_eq!(arena.quota().allocated_bytes, 512);
    assert_eq!(arena.quota().live_allocations, 1);

    // OOM growth rolls back cleanly: bytes, allocated_bytes, live_allocations all bit-identical.
    assert!(v.try_reserve_exact(600).is_err());
    assert_eq!(v.as_slice(), snapshot_bytes.as_slice());
    assert_eq!(arena.quota().allocated_bytes, 512);
    assert_eq!(arena.quota().live_allocations, 1);
    assert!(arena.diagnostics().oom_failures >= 1);

    // Valid grow + shrink preserve prefix bytes and update exact ledger.
    v.try_reserve_exact(256).unwrap();
    assert_eq!(&v[..512], snapshot_bytes.as_slice());
    assert_eq!(arena.quota().allocated_bytes, 768);
    v.truncate(256);
    v.shrink_to_fit();
    assert_eq!(&v[..256], &snapshot_bytes[..256]);
    assert_eq!(arena.quota().allocated_bytes, 256);
    assert!(arena.diagnostics().total_shrinks >= 1);

    drop(v);
    assert_eq!(arena.quota().allocated_bytes, 0);
    let report = arena.reset().expect("reset");
    assert_eq!(report.new_generation, 2);

    // Stale generation allocator fails closed on new allocation.
    let mut stale_v: Vec<u8, _> = Vec::new_in(alloc);
    assert!(stale_v.try_reserve_exact(16).is_err());
}

#[test]
fn quota_bump_arena_inplace_grow_disjoint_fallback_shrink_and_oom_rollback() {
    let backing = UnsafeCell::new([0u8; 4096]);
    let arena = QuotaBumpArena::new(&backing, 1024);

    // 1. In-place grow when Vec is the most recent allocation (`last_ptr`).
    let mut v1: Vec<u8, &QuotaBumpArena<'_>> = Vec::new_in(&arena);
    v1.try_reserve_exact(64).expect("initial 64");
    for i in 0..64u8 {
        v1.push(i ^ 0xA5);
    }
    let ptr1 = v1.as_ptr() as usize;
    let saved1: Vec<u8> = v1.to_vec();
    v1.try_reserve_exact(64).expect("in-place grow to 128");
    assert_eq!(
        v1.as_ptr() as usize,
        ptr1,
        "most recent alloc should grow in-place"
    );
    assert_eq!(v1.as_slice(), saved1.as_slice());
    assert_eq!(arena.used_bytes(), 128);

    // 2. Interleaved allocation shifts `last_ptr` -> growing v1 takes disjoint fallback copy!
    let mut v2: Vec<u8, &QuotaBumpArena<'_>> = Vec::new_in(&arena);
    v2.try_reserve_exact(32).expect("v2");
    v2.extend_from_slice(&[0xEE; 32]);
    let used_before_fallback = arena.used_bytes();
    v1.try_reserve_exact(192)
        .expect("fallback disjoint grow to 256");
    let ptr1_new = v1.as_ptr() as usize;
    assert!(
        ptr1_new >= ptr1 + 128,
        "fallback grow must target disjoint region >= prior offset"
    );
    assert_eq!(v1.as_slice(), saved1.as_slice());
    assert_eq!(v2.as_slice(), &[0xEE; 32]);
    assert!(arena.used_bytes() > used_before_fallback);

    // 3. OOM grow fails closed preserving exact used_bytes, remaining_bytes, and bytes.
    let used_before_oom = arena.used_bytes();
    let rem_before_oom = arena.remaining_bytes();
    assert!(v1.try_reserve_exact(2048).is_err());
    assert_eq!(arena.used_bytes(), used_before_oom);
    assert_eq!(arena.remaining_bytes(), rem_before_oom);
    assert_eq!(v1.as_slice(), saved1.as_slice());

    // 4. Shrink narrows without moving; reset reclaims wholesale.
    let ptr_before_shrink = v1.as_ptr() as usize;
    v1.shrink_to_fit();
    assert_eq!(v1.as_ptr() as usize, ptr_before_shrink);
    drop(v1);
    drop(v2);

    arena.reset();
    assert_eq!(arena.used_bytes(), 0);
    assert_eq!(arena.remaining_bytes(), 1024);

    // 5. alloc_raw alignment guarantees up to 256 B.
    for align in [1usize, 2, 8, 16, 64, 128, 256] {
        let p = arena.alloc_raw(align, 7).expect("aligned alloc_raw");
        assert_eq!((p.as_ptr() as usize) % align, 0);
    }
    assert!(arena.alloc_raw(1, 2048).is_none());
}

// =============================================================================
// 4. ClementsBitset Slab & ZeroizingSecretAllocator 2-Phase Wipe (slab.rs)
// =============================================================================

#[test]
fn clements_slab_64bit_mask_duality_and_trace_conservation() {
    // Full 64-slot slab (INIT_MASK == u64::MAX) + odd-sized slab (7 slots, 19B tail wipe).
    let slab64 = ClementsSlab::<64, 128>::new();
    let mut live: Vec<(SlabSlotHandle, u8)> = Vec::new();
    let mut seed: u64 = 0xC1E3_E475_64B1;
    let mut next_u64 = || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for step in 0..500usize {
        if (next_u64() % 3) != 0 && live.len() < 64 {
            let h = slab64.alloc_slot().expect("alloc within 64");
            // Freshly allocated (or reused) slot MUST be zeroed!
            let mut probe = [0xFFu8; 128];
            slab64.read_slot(h, &mut probe).unwrap();
            assert!(
                probe.iter().all(|&b| b == 0),
                "slot not zeroized before reuse"
            );

            let tag = ((step * 13) & 0xFF) as u8 | 1;
            slab64.write_slot(h, &[tag; 37]).unwrap();
            // Tail bytes [37..128) must be zero-padded.
            slab64.read_slot(h, &mut probe).unwrap();
            assert!(probe[..37].iter().all(|&b| b == tag));
            assert!(probe[37..].iter().all(|&b| b == 0));
            live.push((h, tag));
        } else if !live.is_empty() {
            let idx = (next_u64() as usize) % live.len();
            let (h, tag) = live.remove(idx);
            let mut probe = [0u8; 37];
            slab64.read_slot(h, &mut probe).unwrap();
            assert!(probe.iter().all(|&b| b == tag));
            slab64.free_slot(h).expect("free live");
            // Immediate double-free rejected.
            assert_eq!(slab64.free_slot(h), Err(SlabError::DoubleFree));
        }
        // Exact 64-bit bitmap duality invariant at every step!
        assert_eq!(slab64.allocated_slots() + slab64.free_slots(), 64);
        assert_eq!(slab64.allocated_slots(), live.len());
        let st = slab64.stats();
        assert_eq!(st.total_allocs - st.total_frees, st.allocated_slots as u64);
        assert!(st.peak_slots >= st.allocated_slots);
    }

    // Saturate remaining slots, confirm 65th fails OutOfMemory, then drain all.
    while live.len() < 64 {
        live.push((slab64.alloc_slot().unwrap(), 0));
    }
    assert_eq!(slab64.free_slots(), 0);
    assert_eq!(slab64.alloc_slot(), Err(SlabError::OutOfMemory));
    assert_eq!(
        slab64.free_slot(SlabSlotHandle {
            slot_index: 64,
            generation: core::num::NonZeroU32::MIN,
        }),
        Err(SlabError::InvalidSlot)
    );
    for (h, _) in live {
        slab64.free_slot(h).unwrap();
    }
    assert_eq!(slab64.allocated_slots(), 0);
    assert_eq!(slab64.free_slots(), 64);

    // Non-64 INIT_MASK + odd 19-byte slot tail zeroing check.
    let odd = ClementsSlab::<7, 19>::new();
    let mut odd_handles = Vec::new();
    for i in 0..7u8 {
        let h = odd.alloc_slot().unwrap();
        odd.write_slot(h, &[0xA0 + i; 19]).unwrap();
        odd_handles.push(h);
    }
    assert_eq!(odd.alloc_slot(), Err(SlabError::OutOfMemory));
    assert_eq!(
        odd.write_slot(odd_handles[0], &[0u8; 20]),
        Err(SlabError::SizeTooLarge {
            requested: 20,
            max_slot: 19,
        })
    );
    odd.free_slot(odd_handles[0]).unwrap();
    let reused = odd.alloc_slot().unwrap();
    assert_eq!(reused.slot_index, odd_handles[0].slot_index);
    let mut check = [0xFFu8; 19];
    odd.read_slot(reused, &mut check).unwrap();
    assert_eq!(check, [0u8; 19]);
}

#[test]
fn clements_slab_allocator_trait_safe_vec_disjointness_and_bounds() {
    let slab = ClementsSlab::<64, 64>::new();
    let mut vecs: Vec<Vec<u8, &ClementsSlab<64, 64>>> = Vec::new();
    for i in 0..64u8 {
        let mut v = Vec::new_in(&slab);
        v.try_reserve_exact(64).expect("vec in slab");
        v.resize(64, i);
        vecs.push(v);
    }
    assert_eq!(slab.allocated_slots(), 64);
    let mut overflow: Vec<u8, _> = Vec::new_in(&slab);
    assert!(overflow.try_reserve_exact(64).is_err());

    // All 64 allocated slot addresses are pairwise disjoint with stride 64.
    let mut addrs: Vec<usize> = vecs.iter().map(|v| v.as_ptr() as usize).collect();
    addrs.sort_unstable();
    assert_eq!(addrs[0] % APPLE_CACHE_LINE, 0);
    for pair in addrs.windows(2) {
        assert_eq!(pair[1] - pair[0], 64);
    }

    // Oversized allocation fails closed through Allocator trait without mutating stats.
    drop(vecs);
    assert_eq!(slab.allocated_slots(), 0);
    assert_eq!(slab.stats().total_frees, 64);
    let mut too_big: Vec<u8, _> = Vec::new_in(&slab);
    assert!(too_big.try_reserve_exact(65).is_err());
    assert_eq!(slab.allocated_slots(), 0);
}

#[test]
fn clements_slab_pool_all_classes_selection_and_zeroize_all() {
    assert_eq!(ClementsSlabPool::class_for_size(0), Some(0));
    assert_eq!(ClementsSlabPool::class_for_size(64), Some(0));
    assert_eq!(ClementsSlabPool::class_for_size(65), Some(1));
    assert_eq!(ClementsSlabPool::class_for_size(128), Some(1));
    assert_eq!(ClementsSlabPool::class_for_size(129), Some(2));
    assert_eq!(ClementsSlabPool::class_for_size(256), Some(2));
    assert_eq!(ClementsSlabPool::class_for_size(257), Some(3));
    assert_eq!(ClementsSlabPool::class_for_size(512), Some(3));
    assert_eq!(ClementsSlabPool::class_for_size(513), Some(4));
    assert_eq!(ClementsSlabPool::class_for_size(1024), Some(4));
    assert_eq!(ClementsSlabPool::class_for_size(1025), Some(5));
    assert_eq!(ClementsSlabPool::class_for_size(4096), Some(5));
    assert_eq!(ClementsSlabPool::class_for_size(4097), None);
    assert_eq!(ClementsSlabPool::class_for_size(usize::MAX), None);

    let pool = ClementsSlabPool::new();
    let mut handles = Vec::new();
    for (idx, &bytes) in SLAB_CLASS_BYTES.iter().enumerate() {
        let h = pool.alloc_for_size(bytes).expect("alloc class");
        assert_eq!(h.class_index, idx);
        pool.write_slot(h, &vec![0xCC; bytes]).unwrap();
        handles.push(h);
    }
    let agg = pool.aggregate_stats();
    assert_eq!(
        agg.capacity_slots,
        SLAB_SLOTS_PER_CLASS * SLAB_CLASS_BYTES.len()
    );
    assert_eq!(agg.allocated_slots, 6);

    // Invalid class_index fails closed.
    let bogus = PoolSlotHandle {
        class_index: 99,
        slot: handles[0].slot,
    };
    assert_eq!(pool.free_slot(bogus), Err(SlabError::InvalidSlot));
    assert_eq!(pool.write_slot(bogus, b"x"), Err(SlabError::InvalidSlot));
    let mut dst = [0u8; 4];
    assert_eq!(pool.read_slot(bogus, &mut dst), Err(SlabError::InvalidSlot));

    // zeroize_all frees all classes, bumps generations, and wipes payloads.
    pool.zeroize_all();
    assert_eq!(pool.aggregate_stats().allocated_slots, 0);
    for h in handles {
        assert_eq!(pool.read_slot(h, &mut dst), Err(SlabError::StaleGeneration));
    }
}

#[test]
fn zeroizing_secret_allocator_two_phase_wipe_all_remainders_and_alignment() {
    // Tests every remainder `size % 8 in 0..8` (8-byte word phase + 0..7-byte tail phase)
    // completely safely via UnsafeCell::into_inner()!
    let sizes = [
        1usize, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 45, 127, 128, 129, 255,
    ];
    for sz in sizes {
        let backing = UnsafeCell::new([0xCCu8; 2048]);
        let base_addr = backing.get() as usize;
        let offset = {
            let arena = QuotaBumpArena::new(&backing, 2048);
            let sec = ZeroizingSecretAllocator::new(&arena);
            assert_eq!(sec.inner().used_bytes(), 0);

            let mut secret: Vec<u8, _> = Vec::new_in(&sec);
            secret.try_reserve_exact(sz).expect("alloc secret");
            secret.resize(sz, 0x5A);
            let ptr_addr = secret.as_ptr() as usize;
            assert_eq!(
                ptr_addr % APPLE_CACHE_LINE,
                0,
                "size {sz}: secret pointer not 128 B aligned"
            );
            let off = ptr_addr - base_addr;
            drop(secret); // Invokes ZeroizingSecretAllocator::deallocate two-phase wipe!
            off
        };
        let raw = backing.into_inner();
        assert!(
            raw[offset..offset + sz].iter().all(|&b| b == 0),
            "size {sz} (rem {}): secret bytes were not completely wiped",
            sz & 7
        );
        // Bytes strictly outside the 128-byte padded region remain untouched sentinel 0xCC.
        let padded_end = offset
            + Layout::from_size_align(sz, APPLE_CACHE_LINE)
                .unwrap()
                .pad_to_align()
                .size();
        if padded_end < raw.len() {
            assert!(
                raw[padded_end..].iter().all(|&b| b == 0xCC),
                "size {sz}: zeroizer overran past allocated region"
            );
        }
    }
}

// =============================================================================
// 5. SymPy Pareto 159/1024 Clamping & Monotonicity (pareto_policy.rs)
// =============================================================================

#[test]
fn pareto_sympy_exact_159_over_1024_clamping_regimes_and_dispatch() {
    // ACL2 pareto_and_arena_traces.lisp exact closed-form law:
    //   slack = min(min(sat_sub(rt, 1800), sat_sub(bud, 300)), 50_000)
    //   rounds = if rt_suspended == 0 { 48 } else { min(3600, 48 + ((slack * 159) >> 10)) }
    let oracle = |rt: u64, bud: u64, susp: u32| -> u32 {
        if susp == 0 {
            return 48;
        }
        let eff_rt = rt.saturating_sub(1800);
        let eff_bud = bud.saturating_sub(300);
        let slack = eff_rt.min(eff_bud).min(50_000);
        let delta = ((slack * 159) >> 10) as u32;
        48u32.saturating_add(delta).min(3600)
    };

    let rt_samples = [
        0u64,
        1,
        1799,
        1800,
        1801,
        2824,
        5_000,
        15_000,
        24_672,
        51_800,
        100_000,
        u64::MAX,
    ];
    let bud_samples = [
        0u64,
        1,
        299,
        300,
        301,
        1324,
        5_000,
        15_000,
        23_172,
        50_300,
        100_000,
        u64::MAX,
    ];

    for &rt in &rt_samples {
        for &bud in &bud_samples {
            for susp in [0u32, 1, 2, u32::MAX] {
                let got = select_step_rounds_sympy(rt, bud, susp);
                let exp = oracle(rt, bud, susp);
                assert_eq!(got, exp, "rt={rt} bud={bud} susp={susp}");
                assert!((48..=3600).contains(&got));
            }
        }
    }

    // Floor regime checks:
    assert_eq!(select_step_rounds_sympy(u64::MAX, u64::MAX, 0), 48);
    assert_eq!(select_step_rounds_sympy(1800, 100_000, 1), 48);
    assert_eq!(select_step_rounds_sympy(100_000, 300, 1), 48);

    // Ceiling regime checks:
    assert_eq!(select_step_rounds_sympy(51_800, 50_300, 1), 3600);
    assert_eq!(select_step_rounds_sympy(u64::MAX, u64::MAX, 1), 3600);

    // Mode dispatch table:
    assert_eq!(
        select_step_rounds(McsPolicyMode::Disabled, 50_000, 50_000, 1),
        64
    );
    assert_eq!(
        select_step_rounds(McsPolicyMode::Fixed64, 50_000, 50_000, 1),
        64
    );
    assert_eq!(
        select_step_rounds(McsPolicyMode::Fixed512, 50_000, 50_000, 1),
        512
    );
    assert_eq!(
        select_step_rounds(McsPolicyMode::SymPyClosedForm, 20_000, 20_000, 1),
        select_step_rounds_sympy(20_000, 20_000, 1)
    );
    assert_eq!(
        select_step_rounds(McsPolicyMode::ReLuScalar, 20_000, 20_000, 1),
        select_step_rounds_relu_scalar(20_000, 20_000, 1)
    );
}

#[test]
fn pareto_sympy_monotonicity_in_both_axes_and_relu_bounds() {
    let grid: Vec<u64> = (0..=60_000u64).step_by(500).chain([u64::MAX]).collect();
    for susp in [0u32, 1] {
        // Monotone non-decreasing in rem_budget_ns for fixed rem_rt_ns.
        for &rt in &grid {
            let mut prev = 0u32;
            for &bud in &grid {
                let cur = select_step_rounds_sympy(rt, bud, susp);
                assert!(
                    cur >= prev,
                    "non-monotone in bud: rt={rt} bud={bud} {cur} < {prev}"
                );
                prev = cur;
            }
        }
        // Monotone non-decreasing in rem_rt_ns for fixed rem_budget_ns.
        for &bud in &grid {
            let mut prev = 0u32;
            for &rt in &grid {
                let cur = select_step_rounds_sympy(rt, bud, susp);
                assert!(
                    cur >= prev,
                    "non-monotone in rt: rt={rt} bud={bud} {cur} < {prev}"
                );
                prev = cur;
            }
        }
    }

    // ReLU scalar policy stays strictly within [24, 3600] across extreme boundaries.
    for &rt in &[0u64, 1, 2_500, 5_000, 25_000, 50_000, 100_000, u64::MAX] {
        for &bud in &[0u64, 1, 10_000, 20_000, 100_000, u64::MAX] {
            for susp in [0u32, 1, 7] {
                let r = select_step_rounds_relu_scalar(rt, bud, susp);
                assert!((24..=3600).contains(&r), "relu out of range: {r}");
            }
        }
    }
}

// =============================================================================
// 6. 128-bit carrying_mul_add Seal Parity & ExchangeSlab (exchange.rs)
// =============================================================================

fn mul64_32limb(a: u64, b: u64) -> (u64, u64) {
    let a0 = a & 0xFFFF_FFFF;
    let a1 = a >> 32;
    let b0 = b & 0xFFFF_FFFF;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & 0xFFFF_FFFF) + (p10 & 0xFFFF_FFFF);
    let lo = (p00 & 0xFFFF_FFFF) | ((mid & 0xFFFF_FFFF) << 32);
    let hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    (lo, hi)
}

fn add128_split(al: u64, ah: u64, bl: u64, bh: u64) -> (u64, u64) {
    let (lo, carry) = al.overflowing_add(bl);
    let hi = ah.wrapping_add(bh).wrapping_add(u64::from(carry));
    (lo, hi)
}

/// Exact 32-bit limb-split emulated MAC from `proofs/acl2/wasm64_tcb/exchange_slab_and_seal.lisp`.
fn emulated_mac_seal64_32limb(
    slot_idx: u64,
    epoch: u64,
    len: u64,
    type_tag: u64,
    seed: u64,
) -> u64 {
    const K1: u64 = 0x9E37_79B9_7F4A_7C15;
    const K2: u64 = 0xBF58_476D_1CE4_E5B9;
    let x = (slot_idx ^ epoch).wrapping_add(epoch.rotate_left(13));
    let (m0l, m0h) = mul64_32limb(x, K1);
    let (s0l, s0h) = add128_split(m0l, m0h, seed ^ type_tag, 0);
    let (m1l, m1h) = mul64_32limb(s0l, K2);
    let (s1al, s1ah) = add128_split(m1l, m1h, len, 0);
    let (s1l, s1h) = add128_split(s1al, s1ah, s0h, 0);
    s1l ^ s1h.rotate_left(17)
}

/// Independent `u128` arithmetic oracle for `wide_mac_seal64`.
fn u128_mac_seal64(slot_idx: u64, epoch: u64, len: u64, type_tag: u64, seed: u64) -> u64 {
    const K1: u128 = 0x9E37_79B9_7F4A_7C15;
    const K2: u128 = 0xBF58_476D_1CE4_E5B9;
    let x = (slot_idx ^ epoch).wrapping_add(epoch.rotate_left(13)) as u128;
    let p0 = x * K1 + ((seed ^ type_tag) as u128);
    let lo0 = p0 as u64 as u128;
    let hi0 = p0 >> 64;
    let p1 = lo0 * K2 + (len as u128) + hi0;
    let lo1 = p1 as u64;
    let hi1 = (p1 >> 64) as u64;
    lo1 ^ hi1.rotate_left(17)
}

#[test]
fn wide_mac_seal64_bit_exact_parity_with_32bit_limb_and_u128_oracles() {
    let edges = [
        0u64,
        1,
        2,
        0x7FFF_FFFF,
        0x8000_0000,
        u32::MAX as u64,
        1u64 << 32,
        0xFFFF_FFFF_0000_0000,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &s in &edges {
        for &e in &edges {
            let l = s.rotate_left(7);
            let t = e.rotate_right(11);
            let seed = s ^ e.wrapping_mul(0x517C_C1B7_2722_0A95);
            let hw = wide_mac_seal64(s, e, l, t, seed);
            let limb = emulated_mac_seal64_32limb(s, e, l, t, seed);
            let wide128 = u128_mac_seal64(s, e, l, t, seed);
            assert_eq!(hw, limb, "32-limb mismatch at ({s:#x}, {e:#x})");
            assert_eq!(hw, wide128, "u128 mismatch at ({s:#x}, {e:#x})");
        }
    }

    // 2,000 pseudo-random 5-tuples verifying universal bit-exact parity.
    let mut st: u64 = 0x5EA1_128B_CAFE_BABE;
    let mut next = || {
        st = st.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = st;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for _ in 0..2000 {
        let (a, b, c, d, e) = (next(), next(), next(), next(), next());
        let hw = wide_mac_seal64(a, b, c, d, e);
        assert_eq!(hw, emulated_mac_seal64_32limb(a, b, c, d, e));
        assert_eq!(hw, u128_mac_seal64(a, b, c, d, e));
    }

    // Sensitivity check: flipping a single bit in each input alters the MAC.
    let base = wide_mac_seal64(3, 5, 1024, 0x42, 0xDEAD_BEEF);
    assert_ne!(wide_mac_seal64(3 ^ 1, 5, 1024, 0x42, 0xDEAD_BEEF), base);
    assert_ne!(wide_mac_seal64(3, 5 ^ 1, 1024, 0x42, 0xDEAD_BEEF), base);
    assert_ne!(wide_mac_seal64(3, 5, 1024 ^ 1, 0x42, 0xDEAD_BEEF), base);
    assert_ne!(wide_mac_seal64(3, 5, 1024, 0x42 ^ 1, 0xDEAD_BEEF), base);
    assert_ne!(wide_mac_seal64(3, 5, 1024, 0x42, 0xDEAD_BEEF ^ 1), base);
}

#[test]
fn exchange_slab_error_paths_zero_and_max_payloads_and_stats() {
    let mut slab = ExchangeSlab::default();

    // 0-byte and exact max (4096-byte) payloads succeed.
    let h_empty = slab.write_and_seal(&[], 0x10).expect("empty payload");
    assert_eq!(slab.verify_and_read(h_empty).unwrap(), b"");

    let max_payload = vec![0x7E; EXCHANGE_SLOT_BYTES];
    let h_max = slab
        .write_and_seal(&max_payload, 0x20)
        .expect("max payload");
    assert_eq!(slab.verify_and_read(h_max).unwrap(), max_payload.as_slice());

    // Mutating length in handle rejected with SealMismatch.
    let mut bad_len = h_max;
    bad_len.len -= 1;
    assert_eq!(
        slab.verify_and_read(bad_len),
        Err(ExchangeError::SealMismatch)
    );

    // Invalid slot index rejected on both read & release.
    let mut bad_slot = h_empty;
    bad_slot.slot_index = EXCHANGE_SLOTS as u32;
    assert_eq!(
        slab.verify_and_read(bad_slot),
        Err(ExchangeError::InvalidSlot)
    );
    assert_eq!(slab.release_slot(bad_slot), Err(ExchangeError::InvalidSlot));

    // Wrong seal on release rejected without releasing the slot.
    let mut bad_release = h_empty;
    bad_release.seal ^= 1;
    assert_eq!(
        slab.release_slot(bad_release),
        Err(ExchangeError::SealMismatch)
    );
    assert_eq!(slab.stats().active_slots, 2);

    // Valid release followed by read/double-release reports SlotNotOccupied.
    slab.release_slot(h_empty).unwrap();
    assert_eq!(
        slab.verify_and_read(h_empty),
        Err(ExchangeError::SlotNotOccupied)
    );
    assert_eq!(
        slab.release_slot(h_empty),
        Err(ExchangeError::SlotNotOccupied)
    );

    // Revoking epoch invalidates remaining handle cleanly.
    let old_epoch = h_max.epoch.get();
    let new_epoch = slab.revoke_epoch().get();
    assert_eq!(
        slab.release_slot(h_max),
        Err(ExchangeError::StaleEpoch {
            expected: new_epoch,
            actual: old_epoch,
        })
    );
    let stats = slab.stats();
    assert_eq!(stats.active_slots, 0);
    assert_eq!(stats.total_writes, 2);
    assert_eq!(stats.total_reads, 2);
    assert_eq!(stats.total_releases, 1);
    assert_eq!(stats.total_revocations, 1);
    assert!(stats.rejected_ops >= 7);
}

// =============================================================================
// 7. IPC Validators, Crypto Boundaries, Egress Security & Session Guards
// =============================================================================

#[test]
fn ipc_validate_byte_path_and_sha256_hex_edge_cases() {
    // Fast-path already normalized (zero-copy) & slow-path normalization parity.
    assert_eq!(validate_byte_path(b"", 128, 8).unwrap(), b"");
    assert_eq!(validate_byte_path(b"a/b/c", 128, 8).unwrap(), b"a/b/c");
    assert_eq!(
        validate_byte_path(b"///a//./b/../c/", 128, 8).unwrap(),
        b"a/c"
    );
    assert_eq!(
        validate_byte_path(b"raw/\xff\xfe/bin\x80", 128, 8).unwrap(),
        b"raw/\xff\xfe/bin\x80"
    );

    // NUL byte rejected anywhere.
    for bad in [b"\0".as_slice(), b"a/\0b", b"a/b\0"] {
        assert_eq!(
            validate_byte_path(bad, 128, 8).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }
    // Root escape rejected AccessDenied.
    for esc in [b"..".as_slice(), b"/..", b"a/../..", b"./a/../../x"] {
        assert_eq!(
            validate_byte_path(esc, 128, 8).unwrap_err().code,
            IpcErrorCode::AccessDenied
        );
    }
    // Exact length & depth boundaries (both fast-path and slow-path!).
    assert!(validate_byte_path(b"abcd", 4, 4).is_ok());
    assert_eq!(
        validate_byte_path(b"abcde", 4, 4).unwrap_err().code,
        IpcErrorCode::QuotaExceeded
    );
    assert!(validate_byte_path(b"a/b/c", 64, 3).is_ok());
    assert_eq!(
        validate_byte_path(b"a/b/c/d", 64, 3).unwrap_err().code,
        IpcErrorCode::QuotaExceeded
    );
    assert_eq!(
        validate_byte_path(b"./a/b/c/d", 64, 3).unwrap_err().code,
        IpcErrorCode::QuotaExceeded
    );

    // SHA-256 hex validator.
    assert!(validate_sha256_hex(&"0123456789abcdef".repeat(4)).is_ok());
    for bad in [
        "",
        &"a".repeat(63),
        &"a".repeat(65),
        &"A".repeat(64),
        &format!("{}g", "a".repeat(63)),
        &format!("{} ", "a".repeat(63)),
    ] {
        assert_eq!(
            validate_sha256_hex(bad).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }
}

#[test]
fn ipc_crypto_rfc4231_vectors_and_block_boundary_lengths() {
    let to_hex = |bytes: [u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    // RFC 4231 Test Case 1: key = 20 bytes of 0x0b, data = "Hi There"
    assert_eq!(
        to_hex(hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // RFC 4231 Test Case 3: key = 20 bytes of 0xaa, data = 50 bytes of 0xdd
    assert_eq!(
        to_hex(hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    // RFC 4231 Test Case 4: key = 0x01..=0x19 (25B), data = 50 bytes of 0xcd
    let k4: Vec<u8> = (1u8..=25).collect();
    assert_eq!(
        to_hex(hmac_sha256(&k4, &[0xcd; 50])),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    // RFC 4231 Test Case 6: 131-byte key of 0xaa (> 64-byte SHA-256 block size!)
    assert_eq!(
        to_hex(hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    // RFC 4231 Test Case 7: 131-byte key + 152-byte data
    assert_eq!(
        to_hex(hmac_sha256(
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
        )),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );

    // Verify SHA-256 determinism & distinctness across all critical padding boundaries.
    let mut seen = std::collections::BTreeSet::new();
    for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 129, 256] {
        let data = vec![b'x'; len];
        let d = sha256_bytes(&data);
        assert_eq!(sha256_hex(&data), to_hex(d));
        assert!(seen.insert(d), "unexpected SHA-256 collision at len {len}");
    }
}

#[test]
fn ipc_kernel_config_validation_and_compartment_arena_isolation() {
    let zero_cfg = L4KernelConfig {
        linear_memory_limit_bytes: 0,
        ..Default::default()
    };
    assert_eq!(
        L4Kernel::boot(MinimalHost::new(), zero_cfg)
            .err()
            .unwrap()
            .code,
        IpcErrorCode::InvalidInput
    );
    let bad_cfg = L4KernelConfig {
        linear_memory_limit_bytes: 1024, // smaller than core arenas sum
        ..Default::default()
    };
    assert_eq!(
        L4Kernel::boot(MinimalHost::new(), bad_cfg)
            .err()
            .unwrap()
            .code,
        IpcErrorCode::QuotaExceeded
    );

    assert_eq!(
        L4KernelConfig::default()
            .allow_bundle("BAD_UPPER", sha256_hex(b"x"))
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
    assert_eq!(
        L4KernelConfig::default()
            .allow_bundle("good_name", "not-a-sha256")
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );

    let mut kernel = L4Kernel::boot(MinimalHost::new(), L4KernelConfig::default()).expect("boot");
    let u = CompartmentId::USER_SPACE;
    let c2 = CompartmentId::new(2);

    // User cannot create Kernel arena or destroy boot-provisioned core arenas.
    assert_eq!(
        kernel
            .create_arena(u, ArenaPurpose::Kernel, 4096)
            .unwrap_err()
            .code,
        IpcErrorCode::AccessDenied
    );
    for core_id in [
        kernel.cpython_arena_id(),
        kernel.ipc_ring_arena_id(),
        kernel.scratch_arena_id(),
    ] {
        assert_eq!(
            kernel.destroy_arena(u, core_id).unwrap_err().code,
            IpcErrorCode::AccessDenied
        );
    }
    // User cannot inspect/alloc in kernel arena.
    let k_arena = kernel.kernel_arena_id();
    assert_eq!(
        kernel.arena_stats(u, k_arena).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    assert_eq!(
        kernel.arena_alloc(u, k_arena, 64, 8).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );

    // Compartment 2 arena is invisible and inaccessible to USER_SPACE.
    let c2_arena = kernel
        .create_arena(c2, ArenaPurpose::Scratch, 8192)
        .unwrap();
    assert!(!kernel.list_arenas(u).iter().any(|q| q.arena == c2_arena));
    assert_eq!(
        kernel.arena_alloc(u, c2_arena, 64, 8).unwrap_err().code,
        IpcErrorCode::AccessDenied
    );
    kernel
        .destroy_arena(c2, c2_arena)
        .expect("c2 destroys own arena");
}

#[test]
fn ipc_egress_url_ssrf_userinfo_port_and_framing_header_validation() {
    let mut host = MinimalHost::new();
    host.secrets.insert(
        "API".to_owned(),
        (
            SecretInfo {
                name: "API".to_owned(),
                profile: "prod".to_owned(),
                allow_egress_injection: true,
                allow_read_only_bytes: false,
                allowed_hosts: vec![
                    "API.Example.COM".to_owned(),
                    "[2001:db8::1]:8443".to_owned(),
                ],
            },
            b"tok".to_vec(),
        ),
    );
    host.secrets.insert(
        "NO_EGRESS".to_owned(),
        (
            SecretInfo {
                name: "NO_EGRESS".to_owned(),
                profile: "prod".to_owned(),
                allow_egress_injection: false,
                allow_read_only_bytes: false,
                allowed_hosts: vec!["api.example.com".to_owned()],
            },
            b"tok".to_vec(),
        ),
    );

    let cfg = L4KernelConfig {
        max_egress_response_bytes: 1024,
        ..Default::default()
    };
    let mut kernel = L4Kernel::boot(host, cfg).unwrap();
    let u = CompartmentId::USER_SPACE;
    let sec = kernel.acquire_secret(u, "API").unwrap();
    let no_egress = kernel.acquire_secret(u, "NO_EGRESS").unwrap();

    let base_req = |url: &str| EgressRequest {
        method: EgressHttpMethod::Get,
        url: url.to_owned(),
        header_name: "Authorization".to_owned(),
        format: SecretHeaderFormat::BearerToken,
        username: None,
        extra_headers: Vec::new(),
        body: None,
        timeout_ms: None,
        max_response_bytes: 512,
    };

    // Case-normalized allowlisted HTTPS & bracketed IPv6 succeed.
    assert_eq!(
        kernel
            .secret_authenticated_http(u, sec, &base_req("https://API.EXAMPLE.COM/v1"))
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        kernel
            .secret_authenticated_http(u, sec, &base_req("https://[2001:DB8::1]:8443/data"))
            .unwrap()
            .status,
        200
    );

    // Malformed URLs, non-http schemes, userinfo, backslashes, port 0/overflow, bad IPv6 -> InvalidInput.
    for bad_url in [
        "",
        "file:///etc/passwd",
        "ftp://api.example.com/a",
        "https://user:pass@api.example.com/",
        "https://api.example.com\\@evil.com/",
        "https://api.example.com:0/x",
        "https://api.example.com:65536/x",
        "https://api.example.com:abc/x",
        "https://[::1/bad",
        "https://[not-ipv6]/x",
        "https://api.example.com/a b",
        "https://api..example.com/",
    ] {
        assert_eq!(
            kernel
                .secret_authenticated_http(u, sec, &base_req(bad_url))
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput,
            "expected InvalidInput for {bad_url:?}"
        );
    }

    // SSRF targets & non-allowlisted domains -> PolicyDenied.
    for ssrf_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://[::1]:8080/",
        "http://10.0.0.1/",
        "https://api.example.com.evil.com/",
        "https://api.example.com:8443/",
    ] {
        assert_eq!(
            kernel
                .secret_authenticated_http(u, sec, &base_req(ssrf_url))
                .unwrap_err()
                .code,
            IpcErrorCode::PolicyDenied,
            "expected PolicyDenied for {ssrf_url:?}"
        );
    }

    // Policy-disabled egress injection fails PolicyDenied.
    assert_eq!(
        kernel
            .secret_authenticated_http(u, no_egress, &base_req("https://api.example.com/"))
            .unwrap_err()
            .code,
        IpcErrorCode::PolicyDenied
    );

    // Oversized max_response_bytes fails QuotaExceeded.
    let mut big = base_req("https://api.example.com/");
    big.max_response_bytes = 2048;
    assert_eq!(
        kernel
            .secret_authenticated_http(u, sec, &big)
            .unwrap_err()
            .code,
        IpcErrorCode::QuotaExceeded
    );

    // Forbidden framing headers in header_name & CRLF/NUL in username/extra_headers fail InvalidInput.
    for forbidden in ["Host", "TE", "Upgrade", "Proxy-Connection", "Keep-Alive"] {
        let mut r = base_req("https://api.example.com/");
        r.header_name = forbidden.to_owned();
        assert_eq!(
            kernel
                .secret_authenticated_http(u, sec, &r)
                .unwrap_err()
                .code,
            IpcErrorCode::InvalidInput
        );
    }
    let mut bad_user = base_req("https://api.example.com/");
    bad_user.username = Some("alice\r\nX-Injected: 1".to_owned());
    assert_eq!(
        kernel
            .secret_authenticated_http(u, sec, &bad_user)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
    let mut bad_val = base_req("https://api.example.com/");
    bad_val.extra_headers = vec![EgressHeader {
        name: "X-Custom".to_owned(),
        value: b"ok\nEvil: yes".to_vec(),
    }];
    assert_eq!(
        kernel
            .secret_authenticated_http(u, sec, &bad_val)
            .unwrap_err()
            .code,
        IpcErrorCode::InvalidInput
    );
}

#[test]
fn ipc_session_guards_and_channel_token_and_bundle_oversize_checks() {
    let mut host = MinimalHost::new();
    let digest = sha256_hex(b"huge-bundle");
    host.bundles.insert(
        "huge_mod".to_owned(),
        BundleMapping {
            name: "huge_mod".to_owned(),
            version: "1.0".to_owned(),
            sha256: digest.clone(),
            base_memory_offset: 0x10_0000,
            mapped_bytes: u64::MAX, // exceeds linear_memory_limit_bytes
            table_base: 0,
            symbols: Vec::new(),
            init_symbol: None,
            exports_python_module: None,
        },
    );
    let cfg = L4KernelConfig::default()
        .allow_bundle("huge_mod", digest)
        .unwrap();
    let mut kernel = L4Kernel::boot(host, cfg).unwrap();
    let u = CompartmentId::USER_SPACE;

    // Invalid channel tokens rejected fail-closed.
    for bad_tok in [
        "",
        "has space",
        "bad\"quote",
        "bad\\slash",
        &"a".repeat(257),
    ] {
        assert_eq!(
            kernel.bind_channel(u, bad_tok).unwrap_err().code,
            IpcErrorCode::InvalidInput
        );
    }
    // Oversized bundle rejected OutOfMemory and host unload_bundle invoked!
    assert_eq!(
        kernel.load_bundle(u, "huge_mod", None).unwrap_err().code,
        IpcErrorCode::OutOfMemory
    );
    assert_eq!(kernel.host().unloaded_bundles, 1);

    // Session lifecycle guards: complete UTF-8 boundary, inspect blank, busy/not-init/cancel.
    let mut repl = DummyRepl;
    assert_eq!(
        kernel.complete(&repl, "αβ", 1).unwrap_err().code,
        SessionErrorCode::InvalidInput
    );
    assert_eq!(
        kernel.complete(&repl, "abc", 4).unwrap_err().code,
        SessionErrorCode::InvalidInput
    );
    assert_eq!(
        kernel
            .inspect(&repl, "   ", InspectDetail::Brief)
            .unwrap_err()
            .code,
        SessionErrorCode::InvalidInput
    );
    assert_eq!(
        kernel
            .finish_cell("1", CellExecutionOutcome::ok(None))
            .unwrap_err()
            .code,
        SessionErrorCode::NotInitialized
    );
    assert_eq!(
        kernel.cancel(None).unwrap(),
        CancelDisposition::NoActiveCell
    );

    let req = EvalRequest {
        cell_id: 7,
        code: "1 + 1".to_owned(),
        filename: None,
        store_history: true,
        silent: false,
        channel_token: None,
    };
    kernel.begin_cell(&req).expect("begin cell 7");
    assert_eq!(
        kernel.begin_cell(&req).unwrap_err().code,
        SessionErrorCode::Busy
    );
    assert_eq!(
        kernel
            .reset_state(
                &mut repl,
                ResetOptions {
                    clear_namespace: false,
                    clear_history: false,
                    run_gc: false,
                    unload_dynamic_bundles: false,
                }
            )
            .unwrap_err()
            .code,
        SessionErrorCode::Busy
    );
    assert_eq!(
        kernel.cancel(Some(99)).unwrap(),
        CancelDisposition::NoActiveCell
    );
    assert_eq!(
        kernel.cancel(Some(7)).unwrap(),
        CancelDisposition::Signalled
    );
    assert_eq!(
        kernel.cancel(Some(7)).unwrap(),
        CancelDisposition::AlreadyCancelling
    );
    let resp = kernel
        .finish_cell(&req.code, CellExecutionOutcome::ok(Some("2".to_owned())))
        .expect("finish cancelled");
    assert!(resp.cancelled);
    assert!(!resp.succeeded);
}
