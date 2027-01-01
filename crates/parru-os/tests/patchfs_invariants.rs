#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use parru_os::{
    AccessMode, BytePath, CancellationToken,
    patchfs::{
        ByteSplice, ChangeId, ChangeMetadata, ChangeRecord, ChunkHash, ConflictKind,
        ConflictResolution, FastCdcConfig, GraggleSpanEntry, NodeKind, ObjectHeadRecord,
        PatchChunkStore, PatchErrorCode, PatchFsConfig, PatchFsEngine, PatchGraphStore, PatchOp,
        StagingTxn, StateHash, UuidV7Clock, VertexAnchor, VertexId, VertexRecord,
    },
};

static INTEG_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = INTEG_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "parru-os-integ-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &[u8]) -> BytePath {
    BytePath::parse(raw, 4096, 128).expect("valid test BytePath")
}

fn meta(author: &str, run_id: &str, msg: &str) -> ChangeMetadata {
    ChangeMetadata {
        author: author.to_owned(),
        run_id: run_id.to_owned(),
        commit_message: Some(msg.to_owned()),
        metadata_json: Some(format!(r#"{{"cell_id":"{run_id}"}}"#)),
        timestamp_unix_ns: 0,
    }
}

fn small_cfg(root: PathBuf) -> PatchFsConfig {
    let mut cfg = PatchFsConfig::new(root);
    cfg.chunker = FastCdcConfig::new(64, 256, 1024);
    cfg
}

// =============================================================================
// 1. 3-Way 6-Permutation CRDT Confluence & Conflict Symmetry (Dual-Backend)
// =============================================================================

fn run_three_way_6_perm_adjacent_and_mixed<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();
    let path = p(b"matrix/tensor.bin");
    let base = b"00001111222233334444";
    engine
        .upsert_path(main.id, &path, base, meta("sys", "0", "base"), &cancel)
        .unwrap();

    let br_a = engine
        .fork_channel(main.id, "a", AccessMode::ReadWrite)
        .unwrap();
    let br_b = engine
        .fork_channel(main.id, "b", AccessMode::ReadWrite)
        .unwrap();
    let br_c = engine
        .fork_channel(main.id, "c", AccessMode::ReadWrite)
        .unwrap();

    // Three zero-gap adjacent & boundary edits:
    // A: replace [0..4) with b"AAAA++" (grow)
    // B: delete  [4..8)                (pure delete touching A)
    // C: replace [16..20) with b"\x00\xff" (binary shrink at EOF)
    let ca = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::new(0, 4, b"AAAA++"),
            meta("a", "1", "a"),
            &cancel,
        )
        .unwrap();
    let cb = engine
        .splice_bytes(
            br_b.id,
            &path,
            ByteSplice::delete(4, 4),
            meta("b", "2", "b"),
            &cancel,
        )
        .unwrap();
    let cc = engine
        .splice_bytes(
            br_c.id,
            &path,
            ByteSplice::new(16, 4, b"\x00\xff"),
            meta("c", "3", "c"),
            &cancel,
        )
        .unwrap();

    let expected: &[u8] = b"AAAA++22223333\x00\xff";
    let perms = [
        ("abc", [&ca, &cb, &cc]),
        ("acb", [&ca, &cc, &cb]),
        ("bac", [&cb, &ca, &cc]),
        ("bca", [&cb, &cc, &ca]),
        ("cab", [&cc, &ca, &cb]),
        ("cba", [&cc, &cb, &ca]),
    ];

    let mut converged_hash: Option<StateHash> = None;
    let mut merge_ids = Vec::new();
    for (name, order) in perms {
        let m = engine
            .fork_channel(main.id, name, AccessMode::ReadWrite)
            .unwrap();
        let mut last = StateHash::ZERO;
        for ch in order {
            let out = engine.apply_change(m.id, ch, &cancel).unwrap();
            assert!(
                out.new_conflicts.is_empty(),
                "perm {name} unexpected conflict"
            );
            last = out.head_state;
        }
        assert_eq!(engine.read_bytes(m.id, &path, &cancel).unwrap(), expected);
        if let Some(prev) = converged_hash {
            assert_eq!(last, prev, "perm {name} state hash diverged");
        } else {
            converged_hash = Some(last);
        }
        merge_ids.push(m.id);
    }
    for &id in &merge_ids[1..] {
        assert!(engine.diff_channels(merge_ids[0], id).unwrap().is_empty());
    }
}

#[test]
fn three_way_6_perm_adjacent_and_mixed_in_memory() {
    let tmp = TempDir::new("3way-adj-mem");
    let engine = PatchFsEngine::open_in_memory(small_cfg(tmp.path())).unwrap();
    run_three_way_6_perm_adjacent_and_mixed(engine);
}

#[test]
fn three_way_6_perm_adjacent_and_mixed_duckdb() {
    let tmp = TempDir::new("3way-adj-duck");
    let engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    run_three_way_6_perm_adjacent_and_mixed(engine);
}

fn run_three_way_6_perm_conflicting_symmetry<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();
    let path = p(b"conflict/three_way.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789ABCDEF",
            meta("s", "0", "base"),
            &cancel,
        )
        .unwrap();

    let ba = engine
        .fork_channel(main.id, "ba", AccessMode::ReadWrite)
        .unwrap();
    let bb = engine
        .fork_channel(main.id, "bb", AccessMode::ReadWrite)
        .unwrap();
    let bc = engine
        .fork_channel(main.id, "bc", AccessMode::ReadWrite)
        .unwrap();

    // All three branches concurrently insert at the exact same interior offset 8!
    let ca = engine
        .splice_bytes(
            ba.id,
            &path,
            ByteSplice::insert(8, b"[SIDE_A]"),
            meta("a", "1", "a"),
            &cancel,
        )
        .unwrap();
    let cb = engine
        .splice_bytes(
            bb.id,
            &path,
            ByteSplice::insert(8, b"[SIDE_B]"),
            meta("b", "2", "b"),
            &cancel,
        )
        .unwrap();
    let cc = engine
        .splice_bytes(
            bc.id,
            &path,
            ByteSplice::insert(8, b"[SIDE_C]"),
            meta("c", "3", "c"),
            &cancel,
        )
        .unwrap();

    let perms = [
        ("abc", [&ca, &cb, &cc]),
        ("acb", [&ca, &cc, &cb]),
        ("bac", [&cb, &ca, &cc]),
        ("bca", [&cb, &cc, &ca]),
        ("cab", [&cc, &ca, &cb]),
        ("cba", [&cc, &cb, &ca]),
    ];

    let mut ref_state: Option<StateHash> = None;
    let mut ref_bytes: Option<Vec<u8>> = None;
    let mut ref_conflict_ids: Option<Vec<u64>> = None;

    for (name, order) in perms {
        let m = engine
            .fork_channel(main.id, name, AccessMode::ReadWrite)
            .unwrap();
        let mut last = StateHash::ZERO;
        for ch in order {
            last = engine.apply_change(m.id, ch, &cancel).unwrap().head_state;
        }
        let bytes = engine.read_bytes(m.id, &path, &cancel).unwrap();
        // Zero inline conflict markers in binary payload!
        assert!(!bytes.windows(7).any(|w| w == b"<<<<<<<"));
        assert!(!bytes.windows(7).any(|w| w == b">>>>>>>"));

        let conflicts = engine.list_conflicts(m.id, None, &cancel).unwrap();
        assert_eq!(
            conflicts.len(),
            1,
            "perm {name} expected single merged conflict locus"
        );
        assert_eq!(conflicts[0].kind, ConflictKind::ConcurrentEdit);
        assert_eq!(
            conflicts[0].sides.len(),
            3,
            "perm {name} expected all 3 sides"
        );
        let cids: Vec<u64> = conflicts.iter().map(|c| c.conflict_id).collect();

        if let Some(rs) = ref_state {
            assert_eq!(last, rs, "perm {name} state hash asymmetry");
            assert_eq!(
                &bytes,
                ref_bytes.as_ref().unwrap(),
                "perm {name} bytes asymmetry"
            );
            assert_eq!(
                &cids,
                ref_conflict_ids.as_ref().unwrap(),
                "perm {name} conflict_id asymmetry"
            );
        } else {
            ref_state = Some(last);
            ref_bytes = Some(bytes);
            ref_conflict_ids = Some(cids);
        }
    }
}

#[test]
fn three_way_6_perm_conflicting_symmetry_in_memory() {
    let tmp = TempDir::new("3way-conf-mem");
    let engine = PatchFsEngine::open_in_memory(small_cfg(tmp.path())).unwrap();
    run_three_way_6_perm_conflicting_symmetry(engine);
}

#[test]
fn three_way_6_perm_conflicting_symmetry_duckdb() {
    let tmp = TempDir::new("3way-conf-duck");
    let engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    run_three_way_6_perm_conflicting_symmetry(engine);
}

fn run_same_locus_offset0_eof_and_zombie_replace_symmetry<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();
    let path = p(b"loci.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"ABCDEFGHIJ",
            meta("s", "0", "init"),
            &cancel,
        )
        .unwrap();

    // Test same-locus concurrent inserts at offset 0 AND at EOF (offset 10).
    for (tag, off) in [("start", 0u64), ("eof", 10u64)] {
        let a = engine
            .fork_channel(main.id, &format!("{tag}-a"), AccessMode::ReadWrite)
            .unwrap();
        let b = engine
            .fork_channel(main.id, &format!("{tag}-b"), AccessMode::ReadWrite)
            .unwrap();
        let ab = engine
            .fork_channel(main.id, &format!("{tag}-ab"), AccessMode::ReadWrite)
            .unwrap();
        let ba = engine
            .fork_channel(main.id, &format!("{tag}-ba"), AccessMode::ReadWrite)
            .unwrap();

        let ca = engine
            .splice_bytes(
                a.id,
                &path,
                ByteSplice::insert(off, b"XX"),
                meta("a", "1", "a"),
                &cancel,
            )
            .unwrap();
        let cb = engine
            .splice_bytes(
                b.id,
                &path,
                ByteSplice::insert(off, b"YY"),
                meta("b", "2", "b"),
                &cancel,
            )
            .unwrap();

        engine.apply_change(ab.id, &ca, &cancel).unwrap();
        let out_ab = engine.apply_change(ab.id, &cb, &cancel).unwrap();
        engine.apply_change(ba.id, &cb, &cancel).unwrap();
        let out_ba = engine.apply_change(ba.id, &ca, &cancel).unwrap();

        assert_eq!(out_ab.new_conflicts.len(), 1);
        assert_eq!(out_ba.new_conflicts.len(), 1);
        assert_eq!(out_ab.new_conflicts[0].kind, ConflictKind::ConcurrentEdit);
        assert_eq!(
            out_ab.new_conflicts[0].conflict_id,
            out_ba.new_conflicts[0].conflict_id
        );
        assert_eq!(out_ab.head_state, out_ba.head_state);
        assert_eq!(
            engine.read_bytes(ab.id, &path, &cancel).unwrap(),
            engine.read_bytes(ba.id, &path, &cancel).unwrap()
        );
    }

    // Zombie resurrection with overlapping replace inside deleted interior [1..9).
    let d = engine
        .fork_channel(main.id, "z-del", AccessMode::ReadWrite)
        .unwrap();
    let r = engine
        .fork_channel(main.id, "z-rep", AccessMode::ReadWrite)
        .unwrap();
    let dr = engine
        .fork_channel(main.id, "z-dr", AccessMode::ReadWrite)
        .unwrap();
    let rd = engine
        .fork_channel(main.id, "z-rd", AccessMode::ReadWrite)
        .unwrap();

    let c_del = engine
        .splice_bytes(
            d.id,
            &path,
            ByteSplice::delete(1, 8),
            meta("a", "d", "del"),
            &cancel,
        )
        .unwrap();
    let c_rep = engine
        .splice_bytes(
            r.id,
            &path,
            ByteSplice::new(3, 3, b"NEW"),
            meta("b", "r", "rep"),
            &cancel,
        )
        .unwrap();

    engine.apply_change(dr.id, &c_del, &cancel).unwrap();
    let o_dr = engine.apply_change(dr.id, &c_rep, &cancel).unwrap();
    engine.apply_change(rd.id, &c_rep, &cancel).unwrap();
    let o_rd = engine.apply_change(rd.id, &c_del, &cancel).unwrap();

    assert_eq!(o_dr.new_conflicts.len(), 1);
    assert_eq!(o_rd.new_conflicts.len(), 1);
    assert_eq!(o_dr.new_conflicts[0].kind, ConflictKind::ZombieResurrection);
    assert_eq!(
        o_dr.new_conflicts[0].conflict_id,
        o_rd.new_conflicts[0].conflict_id
    );
    assert_eq!(o_dr.head_state, o_rd.head_state);

    // Resolving in favor of either side clears 100% of conflicts (regression check against
    // duplicate Pass 1 + Pass 2 ZombieResurrection emission on interior delete-vs-replace).
    engine
        .resolve_conflict(
            dr.id,
            o_dr.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(c_rep.id),
            meta("b", "keep-rep", "keep replacement"),
            &cancel,
        )
        .unwrap();
    assert!(
        engine
            .list_conflicts(dr.id, None, &cancel)
            .unwrap()
            .is_empty()
    );
    assert_eq!(engine.read_bytes(dr.id, &path, &cancel).unwrap(), b"ANEWJ");

    engine
        .resolve_conflict(
            rd.id,
            o_rd.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(c_del.id),
            meta("a", "keep-del", "keep deletion"),
            &cancel,
        )
        .unwrap();
    assert!(
        engine
            .list_conflicts(rd.id, None, &cancel)
            .unwrap()
            .is_empty()
    );
    assert_eq!(engine.read_bytes(rd.id, &path, &cancel).unwrap(), b"AJ");

    // Nested replace-vs-replace ([1..9) -> OUTER vs [3..6) -> INNER) emits a single ConcurrentEdit.
    let o_br = engine
        .fork_channel(main.id, "nest-outer", AccessMode::ReadWrite)
        .unwrap();
    let i_br = engine
        .fork_channel(main.id, "nest-inner", AccessMode::ReadWrite)
        .unwrap();
    let m_oi = engine
        .fork_channel(main.id, "nest-oi", AccessMode::ReadWrite)
        .unwrap();
    let m_io = engine
        .fork_channel(main.id, "nest-io", AccessMode::ReadWrite)
        .unwrap();
    let c_outer = engine
        .splice_bytes(
            o_br.id,
            &path,
            ByteSplice::new(1, 8, b"OUTER"),
            meta("a", "no", "outer"),
            &cancel,
        )
        .unwrap();
    let c_inner = engine
        .splice_bytes(
            i_br.id,
            &path,
            ByteSplice::new(3, 3, b"INNER"),
            meta("b", "ni", "inner"),
            &cancel,
        )
        .unwrap();
    engine.apply_change(m_oi.id, &c_outer, &cancel).unwrap();
    let oi_res = engine.apply_change(m_oi.id, &c_inner, &cancel).unwrap();
    engine.apply_change(m_io.id, &c_inner, &cancel).unwrap();
    let io_res = engine.apply_change(m_io.id, &c_outer, &cancel).unwrap();
    assert_eq!(oi_res.new_conflicts.len(), 1);
    assert_eq!(io_res.new_conflicts.len(), 1);
    assert_eq!(oi_res.new_conflicts[0].kind, ConflictKind::ConcurrentEdit);
    assert_eq!(
        oi_res.new_conflicts[0].conflict_id,
        io_res.new_conflicts[0].conflict_id
    );
    assert_eq!(oi_res.head_state, io_res.head_state);
}

#[test]
fn same_locus_offset0_eof_and_zombie_replace_symmetry_in_memory() {
    let tmp = TempDir::new("loci-mem");
    let engine = PatchFsEngine::open_in_memory(small_cfg(tmp.path())).unwrap();
    run_same_locus_offset0_eof_and_zombie_replace_symmetry(engine);
}

#[test]
fn same_locus_offset0_eof_and_zombie_replace_symmetry_duckdb() {
    let tmp = TempDir::new("loci-duck");
    let engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    run_same_locus_offset0_eof_and_zombie_replace_symmetry(engine);
}

// =============================================================================
// 2. 2PC Commit Fences, Compaction Filter, and Crash-Recovery Reconciliation
// =============================================================================

#[test]
fn two_pc_commit_fence_lifecycle_and_compaction_filter_selectivity() {
    let tmp = TempDir::new("2pc-fence-selectivity");
    let store = PatchChunkStore::open(small_cfg(tmp.path())).unwrap();
    let cancel = CancellationToken::default();

    let mk_change = |label: &str| {
        ChangeRecord::build_content_addressed(
            Vec::new(),
            meta("tester", label, label),
            vec![PatchOp::CreatePath {
                path: p(format!("{label}.bin").as_bytes()),
                kind: NodeKind::Directory,
                node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
                inserted_vertices: Vec::new(),
            }],
        )
    };

    let ch_commit = mk_change("committed");
    let ch_rollback = mk_change("rolled_back");
    let ch_prepared = mk_change("still_prepared");

    let pu_commit = store.prepare_change_record(&ch_commit, &cancel).unwrap();
    let pu_rollback = store.prepare_change_record(&ch_rollback, &cancel).unwrap();
    let pu_prepared = store.prepare_change_record(&ch_prepared, &cancel).unwrap();

    // All 3 start as PREPARED.
    assert_eq!(store.list_prepared_fences().unwrap().len(), 3);

    // Advance pu_commit -> COMMITTED with ObjectHeadRecord + GraggleSpanEntry.
    let obj_uuid = store.next_uuidv7();
    let head = ObjectHeadRecord {
        epoch: 1,
        live_bytes: 512,
        head_patch_uuid: pu_commit,
        tag_epoch_uuid: store.next_uuidv7(),
    };
    let graggle = vec![GraggleSpanEntry {
        vertex_uuid: store.next_uuidv7(),
        chunk_hash: ChunkHash::compute(b"abc"),
        chunk_off: 0,
        len: 512,
        flags: GraggleSpanEntry::FLAG_ALIVE,
        patch_uuid: pu_commit,
    }];
    store
        .commit_fence(
            pu_commit,
            &[(obj_uuid, head)],
            &[(obj_uuid, graggle.clone())],
        )
        .unwrap();
    assert_eq!(
        store.get_fence_state(pu_commit).unwrap().as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(store.get_object_head(obj_uuid).unwrap(), Some(head));
    assert_eq!(store.get_object_graggle(obj_uuid).unwrap(), Some(graggle));

    // Roll back pu_rollback -> ROLLED_BACK; leave pu_prepared -> PREPARED.
    store.rollback_fence_durable(pu_rollback).unwrap();
    assert_eq!(
        store.get_fence_state(pu_rollback).unwrap().as_deref(),
        Some("ROLLED_BACK")
    );
    assert_eq!(store.list_prepared_fences().unwrap().len(), 1);
    assert_eq!(store.list_prepared_fences().unwrap()[0].0, pu_prepared);

    // Major compaction triggers CoordFenceCompactionFilter:
    // ONLY ROLLED_BACK is pruned; COMMITTED and PREPARED MUST be preserved!
    store.compact_coord_fences().unwrap();
    assert_eq!(store.get_fence_state(pu_rollback).unwrap(), None);
    assert_eq!(
        store.get_fence_state(pu_commit).unwrap().as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(
        store.get_fence_state(pu_prepared).unwrap().as_deref(),
        Some("PREPARED")
    );
}

#[test]
fn two_pc_crash_recovery_rolls_back_uncommitted_orphan_and_commits_duckdb_present_fence() {
    let tmp = TempDir::new("2pc-reconcile-both-windows");
    let cfg = small_cfg(tmp.path());
    let cancel = CancellationToken::default();

    let (ch_id, committed_pu, orphan_pu) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).unwrap();
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .unwrap();
        let committed = engine
            .upsert_path(
                ch.id,
                &p(b"durable.bin"),
                b"COMMITTED_BEFORE_CRASH",
                meta("a", "c1", "durable"),
                &cancel,
            )
            .unwrap();
        let committed_pu = engine
            .chunk_store()
            .get_patch_uuid_for_change(committed.id)
            .unwrap()
            .expect("committed patch uuid");

        // Window A: simulate crash AFTER Phase 2 DuckDB commit but BEFORE Phase 3 COMMITTED fence
        // by resetting committed_pu's fence back to PREPARED!
        engine
            .chunk_store()
            .write_prepared_fence_durable(committed_pu, &committed)
            .unwrap();
        assert_eq!(
            engine
                .chunk_store()
                .get_fence_state(committed_pu)
                .unwrap()
                .as_deref(),
            Some("PREPARED")
        );

        // Window B: simulate crash AFTER Phase 1 fjall prepare but BEFORE Phase 2 DuckDB commit
        // by writing an orphan PREPARED fence absent from DuckDB!
        let orphan_pu = engine.chunk_store().next_uuidv7();
        let orphan_change = ChangeRecord::build_content_addressed(
            Vec::new(),
            meta("a", "orphan", "never reached duckdb"),
            vec![PatchOp::CreatePath {
                path: p(b"ghost.bin"),
                kind: NodeKind::Directory,
                node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
                inserted_vertices: Vec::new(),
            }],
        );
        engine
            .chunk_store()
            .write_prepared_fence_durable(orphan_pu, &orphan_change)
            .unwrap();

        // Also leave uncommitted WAL staging entries to verify zero impact on committed data.
        let txn = StagingTxn::new("crashed-session", 9).unwrap();
        engine
            .chunk_store()
            .stage_write(&txn, 0, b"UNCOMMITTED_STAGED_DATA", &cancel)
            .unwrap();

        (ch.id, committed_pu, orphan_pu)
    };

    // Reopen runs reconcile_orphan_fences() automatically!
    let reopened = PatchFsEngine::open_duckdb(cfg).unwrap();
    // Window A reconciled forward to COMMITTED; Window B reconciled backward to ROLLED_BACK!
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(committed_pu)
            .unwrap()
            .as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(orphan_pu)
            .unwrap()
            .as_deref(),
        Some("ROLLED_BACK")
    );
    assert!(
        reopened
            .chunk_store()
            .list_prepared_fences()
            .unwrap()
            .is_empty()
    );

    // Committed file is intact; orphan ghost is invisible!
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"durable.bin"), &cancel)
            .unwrap(),
        b"COMMITTED_BEFORE_CRASH"
    );
    assert_eq!(
        reopened
            .stat_path(ch_id, &p(b"ghost.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Uncommitted staging swept cleanly without disturbing committed data.
    assert_eq!(reopened.chunk_store().discard_all_staging().unwrap(), 1);
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"durable.bin"), &cancel)
            .unwrap(),
        b"COMMITTED_BEFORE_CRASH"
    );
}

// =============================================================================
// 3. O(1) Lazy CoW Overlay Fork Multi-Step Trace & Tombstone Precedence
// =============================================================================

#[test]
fn cow_overlay_fork_bidirectional_isolation_and_grandchild_multi_step_trace() {
    let tmp = TempDir::new("cow-bidirectional-trace");
    let cfg = small_cfg(tmp.path());
    let cancel = CancellationToken::default();

    let mut parent_oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut child_oracle: BTreeMap<Vec<u8>, Vec<u8>>;
    let mut grand_oracle: BTreeMap<Vec<u8>, Vec<u8>>;

    let (parent_id, child_id, grand_id) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).unwrap();
        let parent = engine
            .create_channel("parent", AccessMode::ReadWrite)
            .unwrap();

        for i in 0..16usize {
            let name = format!("item_{i:02}.bin");
            let data = format!("BASE_{i:02}_CONTENT").into_bytes();
            engine
                .upsert_path(
                    parent.id,
                    &p(name.as_bytes()),
                    &data,
                    meta("p", "init", "init"),
                    &cancel,
                )
                .unwrap();
            parent_oracle.insert(name.into_bytes(), data);
        }

        // Fork child -> O(1) lazy overlay starts completely empty!
        let child = engine
            .fork_channel(parent.id, "child", AccessMode::ReadWrite)
            .unwrap();
        assert_eq!(
            engine.graph().count_overlay_rows(child.id).unwrap(),
            (0, 0, 0)
        );
        child_oracle = parent_oracle.clone();

        // Interleave mutations on parent and child before forking grandchild.
        for i in 0..4usize {
            let p_name = format!("item_{i:02}.bin");
            let c_name = format!("item_{:02}.bin", i + 4);
            let p_new = format!("PARENT_V2_{i:02}").into_bytes();
            let c_new = format!("CHILD_V2_{i:02}").into_bytes();

            engine
                .upsert_path(
                    parent.id,
                    &p(p_name.as_bytes()),
                    &p_new,
                    meta("p", "u", "u"),
                    &cancel,
                )
                .unwrap();
            parent_oracle.insert(p_name.into_bytes(), p_new);

            engine
                .upsert_path(
                    child.id,
                    &p(c_name.as_bytes()),
                    &c_new,
                    meta("c", "u", "u"),
                    &cancel,
                )
                .unwrap();
            child_oracle.insert(c_name.into_bytes(), c_new);
        }

        // Delete item_08 on child, item_09 on parent.
        engine
            .delete_path(child.id, &p(b"item_08.bin"), meta("c", "d", "del"), &cancel)
            .unwrap();
        child_oracle.remove(b"item_08.bin".as_slice());
        engine
            .delete_path(
                parent.id,
                &p(b"item_09.bin"),
                meta("p", "d", "del"),
                &cancel,
            )
            .unwrap();
        parent_oracle.remove(b"item_09.bin".as_slice());

        // Fork grandchild from child (chained CoW overlay!).
        let grand = engine
            .fork_channel(child.id, "grand", AccessMode::ReadWrite)
            .unwrap();
        grand_oracle = child_oracle.clone();

        // Mutate all 3 channels independently on overlapping and distinct keys.
        engine
            .splice_bytes(
                parent.id,
                &p(b"item_08.bin"),
                ByteSplice::insert(0, b"P_EDIT_"),
                meta("p", "s", "s"),
                &cancel,
            )
            .unwrap();
        parent_oracle
            .get_mut(b"item_08.bin".as_slice())
            .unwrap()
            .splice(0..0, *b"P_EDIT_");

        engine
            .splice_bytes(
                child.id,
                &p(b"item_09.bin"),
                ByteSplice::insert(0, b"C_EDIT_"),
                meta("c", "s", "s"),
                &cancel,
            )
            .unwrap();
        child_oracle
            .get_mut(b"item_09.bin".as_slice())
            .unwrap()
            .splice(0..0, *b"C_EDIT_");

        engine
            .upsert_path(
                grand.id,
                &p(b"grand_only.bin"),
                b"GRAND_BYTES",
                meta("g", "new", "g"),
                &cancel,
            )
            .unwrap();
        grand_oracle.insert(b"grand_only.bin".to_vec(), b"GRAND_BYTES".to_vec());
        engine
            .delete_path(
                grand.id,
                &p(b"item_00.bin"),
                meta("g", "del0", "d"),
                &cancel,
            )
            .unwrap();
        grand_oracle.remove(b"item_00.bin".as_slice());

        // Verify all 3 channels match their exact reference maps.
        for (cid, oracle) in [
            (parent.id, &parent_oracle),
            (child.id, &child_oracle),
            (grand.id, &grand_oracle),
        ] {
            let paths = engine.list_paths(cid, None).unwrap();
            assert_eq!(paths.len(), oracle.len());
            for (k, expected) in oracle {
                assert_eq!(engine.read_bytes(cid, &p(k), &cancel).unwrap(), *expected);
            }
        }
        (parent.id, child.id, grand.id)
    };

    // Reopen from disk and confirm full CoW parity across restart!
    let reopened = PatchFsEngine::open_duckdb(cfg).unwrap();
    for (cid, oracle) in [
        (parent_id, &parent_oracle),
        (child_id, &child_oracle),
        (grand_id, &grand_oracle),
    ] {
        let paths = reopened.list_paths(cid, None).unwrap();
        assert_eq!(paths.len(), oracle.len());
        for (k, expected) in oracle {
            assert_eq!(reopened.read_bytes(cid, &p(k), &cancel).unwrap(), *expected);
        }
    }
    assert_eq!(
        reopened
            .stat_path(child_id, &p(b"item_08.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        reopened
            .stat_path(parent_id, &p(b"item_09.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        reopened
            .stat_path(grand_id, &p(b"item_00.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
}

// =============================================================================
// 4. Causal UUIDv7 Ordering, Batch Ops, Read-Range, Unapply, and ReadOnly Guards
// =============================================================================

#[test]
fn uuidv7_causal_chain_strict_lexicographical_ordering_in_patch_wal() {
    let tmp = TempDir::new("uuidv7-causal-chain");
    let mut engine = PatchFsEngine::open_duckdb(small_cfg(tmp.path())).unwrap();
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();

    let mut uuids = Vec::with_capacity(25);
    let c0 = engine
        .upsert_path(
            ch.id,
            &p(b"chain.bin"),
            b"SEED",
            meta("u", "0", "seed"),
            &cancel,
        )
        .unwrap();
    uuids.push(
        engine
            .chunk_store()
            .get_patch_uuid_for_change(c0.id)
            .unwrap()
            .unwrap(),
    );

    for step in 1..25usize {
        let append = format!("-{step:02}");
        let cur_len = engine
            .stat_path(ch.id, &p(b"chain.bin"))
            .unwrap()
            .byte_length;
        let ci = engine
            .splice_bytes(
                ch.id,
                &p(b"chain.bin"),
                ByteSplice::insert(cur_len, append.as_bytes()),
                meta("u", &format!("s{step}"), "append"),
                &cancel,
            )
            .unwrap();
        let pu = engine
            .chunk_store()
            .get_patch_uuid_for_change(ci.id)
            .unwrap()
            .unwrap();
        UuidV7Clock::verify_v7(pu).expect("valid v7");
        uuids.push(pu);
    }

    for pair in uuids.windows(2) {
        assert!(pair[0] < pair[1], "causal UUIDv7s must strictly increase");
        assert!(pair[0].as_bytes() < pair[1].as_bytes());
    }

    let scanned = engine
        .chunk_store()
        .scan_patch_wal_range(*uuids.first().unwrap(), *uuids.last().unwrap())
        .unwrap();
    assert_eq!(scanned.len(), 25);
    for (i, (u, _)) in scanned.iter().enumerate() {
        assert_eq!(*u, uuids[i]);
    }
    // Reversed range returns empty cleanly.
    assert!(
        engine
            .chunk_store()
            .scan_patch_wal_range(*uuids.last().unwrap(), *uuids.first().unwrap())
            .unwrap()
            .is_empty()
    );
}

fn run_batch_upsert_directories_and_pagination<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();

    let dirs = vec![p(b"pkg/a"), p(b"pkg/b"), p(b"pkg/a/sub")];
    engine
        .ensure_directories_batch(ch.id, &dirs, meta("u", "dirs", "mkdirs"), &cancel)
        .unwrap();
    // Idempotent second call succeeds cleanly.
    engine
        .ensure_directories_batch(ch.id, &dirs, meta("u", "dirs2", "mkdirs2"), &cancel)
        .unwrap();

    let items: Vec<(BytePath, Vec<u8>)> = (0..11usize)
        .map(|i| {
            (
                p(format!("pkg/f_{i:02}.bin").as_bytes()),
                format!("VAL_{i:02}").into_bytes(),
            )
        })
        .collect();
    let refs: Vec<(BytePath, &[u8])> = items
        .iter()
        .map(|(k, v)| (k.clone(), v.as_slice()))
        .collect();
    engine
        .upsert_paths_batch(ch.id, &refs, meta("u", "batch", "upsert batch"), &cancel)
        .unwrap();

    // Paginate `pkg` (2 subdirs + 11 files = 13 direct children) with page sizes 1, 3, 7, 50.
    for limit in [1u32, 3, 7, 50] {
        let mut collected = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = engine
                .list_dir(ch.id, &p(b"pkg"), cursor.as_deref(), limit, &cancel)
                .unwrap();
            assert!(page.entries.len() <= limit as usize);
            collected.extend(page.entries.into_iter().map(|e| e.name));
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(
            collected.len(),
            13,
            "limit={limit} missed or duplicated entries"
        );
        let mut sorted = collected.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            collected, sorted,
            "limit={limit} pagination must be strictly sorted & unique"
        );
    }
}

#[test]
fn batch_upsert_directories_and_pagination_in_memory() {
    let tmp = TempDir::new("batch-pag-mem");
    let engine = PatchFsEngine::open_in_memory(small_cfg(tmp.path())).unwrap();
    run_batch_upsert_directories_and_pagination(engine);
}

#[test]
fn batch_upsert_directories_and_pagination_duckdb() {
    let tmp = TempDir::new("batch-pag-duck");
    let engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    run_batch_upsert_directories_and_pagination(engine);
}

#[test]
fn staging_txn_session_id_bounds_and_out_of_order_part_seq_reassembly() {
    let tmp = TempDir::new("staging-bounds");
    let store = PatchChunkStore::open(small_cfg(tmp.path())).unwrap();
    let cancel = CancellationToken::default();

    assert_eq!(
        StagingTxn::new("", 0).unwrap_err().code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        StagingTxn::new("x".repeat(4097), 0).unwrap_err().code(),
        PatchErrorCode::InvalidInput
    );
    assert!(StagingTxn::new("a", 0).is_ok());
    assert!(StagingTxn::new("x".repeat(4096), 0).is_ok());

    // Stage parts in scrambled order (2, 0, 1); commit must reassemble in exact (0, 1, 2) order!
    let txn = StagingTxn::new("sess-order", 7).unwrap();
    store.stage_write(&txn, 2, b"-TAIL", &cancel).unwrap();
    store.stage_write(&txn, 0, b"HEAD-", &cancel).unwrap();
    store.stage_write(&txn, 1, b"MID", &cancel).unwrap();

    let slices = store.commit_staging(&txn, &cancel).unwrap();
    let mut bytes = Vec::new();
    for s in slices {
        bytes.extend_from_slice(&store.read_slice(s, &cancel).unwrap());
    }
    assert_eq!(bytes, b"HEAD-MID-TAIL");
    assert_eq!(store.stats().unwrap().staged_entries, 0);
}

fn run_read_range_bounds_and_cross_vertex_slicing<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();
    let path = p(b"frag.bin");

    // Build a fragmented file via 15 interleaved splices so it spans many distinct vertices.
    let mut oracle: Vec<u8> = (0..300u16).map(|i| (i % 251) as u8).collect();
    engine
        .upsert_path(ch.id, &path, &oracle, meta("u", "0", "init"), &cancel)
        .unwrap();
    for k in 0..15usize {
        let off = (k * 17) % oracle.len();
        let ins = format!("<{k:02}>").into_bytes();
        engine
            .splice_bytes(
                ch.id,
                &path,
                ByteSplice::new(off as u64, 3, ins.clone()),
                meta("u", &format!("s{k}"), "sp"),
                &cancel,
            )
            .unwrap();
        oracle.splice(off..(off + 3), ins);
    }

    let total = oracle.len() as u64;
    assert_eq!(engine.read_bytes(ch.id, &path, &cancel).unwrap(), oracle);
    assert_eq!(engine.read_range(ch.id, &path, 0, 0, &cancel).unwrap(), b"");
    assert_eq!(
        engine.read_range(ch.id, &path, total, 0, &cancel).unwrap(),
        b""
    );
    assert_eq!(
        engine.read_range(ch.id, &path, total, 10, &cancel).unwrap(),
        b""
    );
    assert_eq!(
        engine
            .read_range(ch.id, &path, total + 100, 10, &cancel)
            .unwrap(),
        b""
    );

    // Verify slices crossing arbitrary vertex boundaries match oracle bit-for-bit.
    for &(off, len) in &[
        (0u64, 1u64),
        (0, total),
        (13, 77),
        (total - 1, 1),
        (total - 5, 50),
    ] {
        let got = engine.read_range(ch.id, &path, off, len, &cancel).unwrap();
        let start = (off as usize).min(oracle.len());
        let end = start.saturating_add(len as usize).min(oracle.len());
        assert_eq!(got, &oracle[start..end], "mismatch at off={off} len={len}");
    }
}

#[test]
fn read_range_bounds_and_cross_vertex_slicing_in_memory() {
    let tmp = TempDir::new("range-mem");
    let engine = PatchFsEngine::open_in_memory(small_cfg(tmp.path())).unwrap();
    run_read_range_bounds_and_cross_vertex_slicing(engine);
}

#[test]
fn read_range_bounds_and_cross_vertex_slicing_duckdb() {
    let tmp = TempDir::new("range-duck");
    let engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    run_read_range_bounds_and_cross_vertex_slicing(engine);
}

#[test]
fn chunk_store_prepare_batch_dedup_quota_atomicity_and_idempotence() {
    let tmp = TempDir::new("batch-prepare-quota");
    let mut cfg = small_cfg(tmp.path());
    cfg.max_chunks = 2;
    cfg.max_stored_chunk_bytes = 256;
    let store = PatchChunkStore::open(cfg).unwrap();
    let cancel = CancellationToken::default();

    // Batch with 3 payloads where 2 are identical: only 2 unique chunks fit within max_chunks = 2!
    let (pu, ch, inserted) = store
        .prepare_fastcdc_batch_and_change(
            &[b"AAA_UNIQUE_1", b"AAA_UNIQUE_1", b"BBB_UNIQUE_2"],
            &cancel,
            |per_item| {
                assert_eq!(per_item[0], per_item[1]);
                assert_ne!(per_item[0], per_item[2]);
                let s0 = per_item[0][0];
                Ok(ChangeRecord::build_content_addressed(
                    Vec::new(),
                    meta("u", "b1", "dedup batch"),
                    vec![PatchOp::CreatePath {
                        path: p(b"f.bin"),
                        kind: NodeKind::ByteStream,
                        node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
                        inserted_vertices: vec![
                            VertexRecord::new(
                                VertexId::new(ChangeId::ZERO, 0, s0.len).unwrap(),
                                s0,
                            )
                            .unwrap(),
                        ],
                    }],
                ))
            },
        )
        .unwrap();
    assert!(inserted);
    assert_eq!(store.stats().unwrap().stored_chunks, 2);
    store.commit_fence(pu, &[], &[]).unwrap();

    // Re-preparing identical already-committed change is idempotent (inserted == false).
    let (pu2, ch2, inserted2) = store
        .prepare_fastcdc_batch_and_change(
            &[b"AAA_UNIQUE_1", b"AAA_UNIQUE_1", b"BBB_UNIQUE_2"],
            &cancel,
            |_| Ok(ch.clone()),
        )
        .unwrap();
    assert!(!inserted2);
    assert_eq!(pu2, pu);
    assert_eq!(ch2.id, ch.id);

    // Exceeding chunk quota in a batch fails QuotaExceeded atomically (zero extra patches/chunks).
    let stats_before = store.stats().unwrap();
    let err = store
        .prepare_fastcdc_batch_and_change(&[b"CCC_NEW_3"], &cancel, |_| {
            Ok(ChangeRecord::build_content_addressed(
                Vec::new(),
                meta("u", "b2", "over quota"),
                vec![PatchOp::DeletePath {
                    path: p(b"f.bin"),
                    node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
                }],
            ))
        })
        .unwrap_err();
    assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(store.stats().unwrap(), stats_before);
}

#[test]
fn conflict_resolution_invalid_inputs_unapply_isolation_and_readonly_denials() {
    let tmp = TempDir::new("ro-unapply-res");
    let mut engine = PatchFsEngine::open_duckdb_in_memory(small_cfg(tmp.path())).unwrap();
    let cancel = CancellationToken::default();

    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .unwrap();
    let path = p(b"doc.bin");
    let c0 = engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789",
            meta("a", "0", "init"),
            &cancel,
        )
        .unwrap();
    let ro = engine
        .fork_channel(main.id, "ro", AccessMode::ReadOnly)
        .unwrap();

    // Every mutating operation on ReadOnly channel fails with ReadOnly.
    assert_eq!(
        engine
            .create_directory(ro.id, &p(b"d"), meta("a", "1", "d"), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .upsert_path(ro.id, &p(b"x"), b"1", meta("a", "2", "x"), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .splice_bytes(
                ro.id,
                &path,
                ByteSplice::insert(0, b"!"),
                meta("a", "3", "s"),
                &cancel
            )
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .move_path(ro.id, &path, &p(b"doc2.bin"), meta("a", "4", "m"), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .delete_path(ro.id, &path, meta("a", "5", "del"), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine.apply_change(ro.id, &c0, &cancel).unwrap_err().code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine.unapply_change(ro.id, c0.id).unwrap_err().code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .resolve_conflict(
                ro.id,
                1,
                ConflictResolution::KeepBoth,
                meta("a", "6", "r"),
                &cancel
            )
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );

    // Cross-channel unapply isolation: unapplying c1 on branch_b leaves main untouched.
    let c1 = engine
        .splice_bytes(
            main.id,
            &path,
            ByteSplice::new(0, 4, b"AAAA"),
            meta("a", "s1", "s1"),
            &cancel,
        )
        .unwrap();
    let branch_b = engine
        .fork_channel(main.id, "b", AccessMode::ReadWrite)
        .unwrap();
    engine.unapply_change(branch_b.id, c1.id).unwrap();
    assert_eq!(
        engine.read_bytes(branch_b.id, &path, &cancel).unwrap(),
        b"0123456789"
    );
    assert_eq!(
        engine.read_bytes(main.id, &path, &cancel).unwrap(),
        b"AAAA456789"
    );
    // Unapplying an already-unapplied / unknown ChangeId fails closed.
    assert_eq!(
        engine
            .unapply_change(branch_b.id, c1.id)
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .unapply_change(branch_b.id, ChangeId::from_bytes([0x99; 32]))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Unknown conflict_id fails with NotFound; KeepSide with non-participating ChangeId fails InvalidInput.
    assert_eq!(
        engine
            .resolve_conflict(
                main.id,
                999_999,
                ConflictResolution::KeepBoth,
                meta("a", "r", "r"),
                &cancel
            )
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Trigger real conflict and test invalid KeepSide winner rejection.
    let fa = engine
        .fork_channel(branch_b.id, "fa", AccessMode::ReadWrite)
        .unwrap();
    let fb = engine
        .fork_channel(branch_b.id, "fb", AccessMode::ReadWrite)
        .unwrap();
    let fm = engine
        .fork_channel(branch_b.id, "fm", AccessMode::ReadWrite)
        .unwrap();
    let ca = engine
        .splice_bytes(
            fa.id,
            &path,
            ByteSplice::insert(2, b"A"),
            meta("a", "ca", "a"),
            &cancel,
        )
        .unwrap();
    let cb = engine
        .splice_bytes(
            fb.id,
            &path,
            ByteSplice::insert(2, b"B"),
            meta("b", "cb", "b"),
            &cancel,
        )
        .unwrap();
    engine.apply_change(fm.id, &ca, &cancel).unwrap();
    let out = engine.apply_change(fm.id, &cb, &cancel).unwrap();
    let cid = out.new_conflicts[0].conflict_id;
    assert_eq!(
        engine
            .resolve_conflict(
                fm.id,
                cid,
                ConflictResolution::KeepSide(ChangeId::from_bytes([0xEE; 32])),
                meta("a", "bad", "bad winner"),
                &cancel,
            )
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
}
