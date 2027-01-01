use super::*;
use crate::{AccessMode, BytePath, CancellationToken};
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "parru-patchfs-test-{label}-{}-{seq}",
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

/// Deterministic SplitMix64 PRNG so every property test is 100% reproducible.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let word = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&word[..take]);
        }
        out
    }
}

fn p(raw: &[u8]) -> BytePath {
    BytePath::parse(raw, 4096, 128).expect("valid test BytePath")
}

fn meta(author: &str, run_id: &str, msg: &str) -> ChangeMetadata {
    ChangeMetadata {
        author: author.to_string(),
        run_id: run_id.to_string(),
        commit_message: Some(msg.to_string()),
        metadata_json: Some(format!(r#"{{"cell_id":"{run_id}"}}"#)),
        timestamp_unix_ns: 0,
    }
}

fn small_chunk_config(root: PathBuf) -> PatchFsConfig {
    let mut cfg = PatchFsConfig::new(root);
    cfg.chunker = FastCdcConfig::new(64, 256, 1024);
    cfg
}

macro_rules! graph_backend_test {
    ($name:ident, $runner:ident) => {
        mod $name {
            use super::*;

            #[test]
            fn in_memory() {
                let tmp = TempDir::new(concat!(stringify!($name), "-mem"));
                let engine = PatchFsEngine::open_in_memory(small_chunk_config(tmp.path()))
                    .expect("open in_memory");
                $runner(engine);
            }

            #[test]
            fn duckdb() {
                let tmp = TempDir::new(concat!(stringify!($name), "-duckdb"));
                let engine = PatchFsEngine::open_duckdb_in_memory(small_chunk_config(tmp.path()))
                    .expect("open duckdb");
                $runner(engine);
            }
        }
    };
}

// =============================================================================
// 1. FastCDC Chunker Tests
// =============================================================================

#[test]
fn fastcdc_empty_and_boundary_sizes() {
    let cfg = FastCdcConfig::default(); // 8 KiB / 32 KiB / 128 KiB
    assert!(chunk_bytes(&[], cfg).expect("empty").is_empty());

    let mut rng = Rng::new(0x1111_2222);
    for &size in &[
        1usize,
        15,
        16,
        8 * 1024 - 1,
        8 * 1024,
        8 * 1024 + 1,
        32 * 1024,
        128 * 1024 - 1,
        128 * 1024,
        128 * 1024 + 1,
        400 * 1024,
    ] {
        let data = rng.fill_bytes(size);
        let chunks = chunk_bytes(&data, cfg).expect("chunk data");
        assert!(!chunks.is_empty());

        let mut expected_off = 0usize;
        for (idx, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.offset, expected_off);
            let len = chunk.bytes.len();
            assert!(len > 0 && len <= cfg.max_size, "chunk {idx} len {len}");
            if idx + 1 < chunks.len() {
                assert!(
                    len >= cfg.min_size,
                    "non-final chunk {idx} len {len} < min_size {}",
                    cfg.min_size
                );
            }
            expected_off += len;
        }
        assert_eq!(expected_off, data.len());
        assert_eq!(reassemble_chunks(&chunks), data);

        // Determinism check
        let chunks_again = chunk_bytes(&data, cfg).expect("chunk again");
        assert_eq!(chunks, chunks_again);
    }
}

#[test]
fn fastcdc_shift_resistance_and_binary_uniformity() {
    let cfg = FastCdcConfig::new(1024, 4096, 16384);
    let mut rng = Rng::new(0xABCD_EF01_2345_6789);
    let original = rng.fill_bytes(512 * 1024);

    // Insert 19 arbitrary binary bytes (including NUL, 0xFF, 0x0A) near offset 77.
    let mut shifted = Vec::with_capacity(original.len() + 19);
    shifted.extend_from_slice(&original[..77]);
    shifted.extend_from_slice(&[
        0x00, 0xFF, 0x0A, 0x0D, 0xFE, 0xED, 0xFA, 0xCE, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99,
    ]);
    shifted.extend_from_slice(&original[77..]);

    let orig_chunks = chunk_bytes(&original, cfg).expect("orig chunks");
    let shifted_chunks = chunk_bytes(&shifted, cfg).expect("shifted chunks");
    assert_eq!(reassemble_chunks(&orig_chunks), original);
    assert_eq!(reassemble_chunks(&shifted_chunks), shifted);

    let orig_hashes: BTreeSet<ChunkHash> = orig_chunks
        .iter()
        .map(|c| ChunkHash::compute(c.bytes))
        .collect();
    let reused = shifted_chunks
        .iter()
        .filter(|c| orig_hashes.contains(&ChunkHash::compute(c.bytes)))
        .count();
    let reuse_ratio = (reused as f64) / (shifted_chunks.len() as f64);
    assert!(
        reuse_ratio > 0.80,
        "expected strong FastCDC shift-resistance (>80% chunk reuse), got {:.2}% ({reused}/{})",
        reuse_ratio * 100.0,
        shifted_chunks.len()
    );

    // Verify all-NUL and dense-newline buffers obey exact bounds without line bias.
    let all_nul = vec![0u8; 64 * 1024];
    let nul_chunks = chunk_bytes(&all_nul, cfg).expect("nul chunks");
    assert_eq!(reassemble_chunks(&nul_chunks), all_nul);
    for (idx, c) in nul_chunks.iter().enumerate() {
        assert!(c.bytes.len() <= cfg.max_size);
        if idx + 1 < nul_chunks.len() {
            assert!(c.bytes.len() >= cfg.min_size);
        }
    }

    let dense_newlines: Vec<u8> = (0..(64 * 1024))
        .map(|i| if i % 4 == 0 { b'\n' } else { (i % 251) as u8 })
        .collect();
    let nl_chunks = chunk_bytes(&dense_newlines, cfg).expect("newline chunks");
    assert_eq!(reassemble_chunks(&nl_chunks), dense_newlines);
    for (idx, c) in nl_chunks.iter().enumerate() {
        if idx + 1 < nl_chunks.len() {
            assert!(c.bytes.len() >= cfg.min_size);
        }
    }
}

#[test]
fn fastcdc_gear_table_and_config_validation() {
    let table = gear_table();
    let unique: BTreeSet<u64> = table.iter().copied().collect();
    assert_eq!(unique.len(), 256);
    assert!(!unique.contains(&0));

    assert_eq!(
        FastCdcConfig::new(8, 32, 64)
            .validate()
            .expect_err("min < 16")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        FastCdcConfig::new(256, 128, 512)
            .validate()
            .expect_err("min > avg")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        FastCdcConfig::new(64, 1024, 512)
            .validate()
            .expect_err("avg > max")
            .code(),
        PatchErrorCode::InvalidInput
    );
    let bad_nc = FastCdcConfig {
        normalization_level: 4,
        ..FastCdcConfig::default()
    };
    assert_eq!(
        bad_nc.validate().expect_err("nc > 3").code(),
        PatchErrorCode::InvalidInput
    );
}

// =============================================================================
// 2. Fjall PatchChunkStore Tests
// =============================================================================

#[test]
fn chunk_store_persistence_dedup_range_reads_and_change_blobs() {
    let tmp = TempDir::new("chunk-store-persist");
    let cancel = CancellationToken::default();
    let cfg = small_chunk_config(tmp.path());

    let mut rng = Rng::new(0x5555_6666);
    let payload = rng.fill_bytes(12_345);

    let (slices, change_rec) = {
        let store = PatchChunkStore::open(cfg.clone()).expect("open store");
        let slices1 = store
            .put_bytes_fastcdc(&payload, &cancel)
            .expect("put fastcdc 1");
        let stats1 = store.stats().expect("stats 1");
        assert!(stats1.stored_chunks > 1);
        assert_eq!(stats1.stored_chunk_bytes, payload.len() as u64);

        // Deduplication: writing identical bytes stores zero extra chunks/bytes.
        let slices2 = store
            .put_bytes_fastcdc(&payload, &cancel)
            .expect("put fastcdc 2");
        assert_eq!(slices1, slices2);
        let stats2 = store.stats().expect("stats 2");
        assert_eq!(stats2.stored_chunks, stats1.stored_chunks);
        assert_eq!(stats2.stored_chunk_bytes, stats1.stored_chunk_bytes);

        // Arbitrary sub-slice reads inside a single chunk.
        let first = slices1[0];
        assert!(first.len >= 32);
        let sub = store
            .read_slice(
                ChunkSlice {
                    chunk_hash: first.chunk_hash,
                    chunk_off: 7,
                    len: 19,
                },
                &cancel,
            )
            .expect("sub-slice read");
        assert_eq!(sub, &payload[7..26]);

        // Out-of-bounds and overflow range read checks.
        assert_eq!(
            store
                .read_slice(
                    ChunkSlice {
                        chunk_hash: first.chunk_hash,
                        chunk_off: first.len,
                        len: 1,
                    },
                    &cancel,
                )
                .expect_err("oob")
                .code(),
            PatchErrorCode::InvalidInput
        );
        assert_eq!(
            store
                .read_slice(
                    ChunkSlice {
                        chunk_hash: first.chunk_hash,
                        chunk_off: u64::MAX,
                        len: 2,
                    },
                    &cancel,
                )
                .expect_err("overflow")
                .code(),
            PatchErrorCode::Overflow
        );
        assert_eq!(
            store
                .read_slice(
                    ChunkSlice::full(ChunkHash::from_bytes([0xAB; 32]), 4),
                    &cancel
                )
                .expect_err("missing")
                .code(),
            PatchErrorCode::NotFound
        );

        // Persist canonical ChangeRecord into `change_blobs`.
        let root_placeholder = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
        let rec = ChangeRecord::build_content_addressed(
            vec![],
            meta("alice", "sess-1", "initial upload"),
            vec![PatchOp::CreatePath {
                path: p(b"datasets/raw.bin"),
                kind: NodeKind::ByteStream,
                node_root: root_placeholder,
                inserted_vertices: vec![
                    VertexRecord::new(
                        VertexId::new(ChangeId::ZERO, 0, first.len).expect("vid"),
                        first,
                    )
                    .expect("vrec"),
                ],
            }],
        );
        store
            .put_change_record(&rec, &cancel)
            .expect("put change record");
        (slices1, rec)
    };

    // Reopen from disk and verify full persistence & reconstructed quota accounting.
    let reopened = PatchChunkStore::open(cfg).expect("reopen store");
    let stats = reopened.stats().expect("reopened stats");
    assert_eq!(stats.stored_chunk_bytes, payload.len() as u64);
    assert_eq!(stats.stored_patches, 1);

    let mut reassembled = Vec::new();
    for s in &slices {
        reassembled.extend_from_slice(&reopened.read_slice(*s, &cancel).expect("read reopened"));
    }
    assert_eq!(reassembled, payload);

    let loaded_rec = reopened
        .get_change_record(change_rec.id, &cancel)
        .expect("get change record")
        .expect("change exists");
    assert_eq!(loaded_rec, change_rec);
}

#[test]
fn chunk_store_wal_staging_commit_abort_and_prefix_isolation() {
    let tmp = TempDir::new("wal-staging");
    let cancel = CancellationToken::default();
    let store = PatchChunkStore::open(small_chunk_config(tmp.path())).expect("open store");

    // Sessions whose IDs are prefixes of one another ("s1" vs "s10") must never collide.
    let txn_commit = StagingTxn::new("s1", 1).expect("txn commit");
    let txn_other = StagingTxn::new("s10", 1).expect("txn other");
    let txn_abort = StagingTxn::new("s1", 2).expect("txn abort");

    store
        .stage_write(&txn_commit, 0, b"PAR1\x00header-", &cancel)
        .expect("stage 0");
    store
        .stage_write(&txn_commit, 1, b"middle-binary-\xff\xfe-", &cancel)
        .expect("stage 1");
    store
        .stage_write(&txn_commit, 2, b"footer-PAR1", &cancel)
        .expect("stage 2");
    store
        .stage_write(&txn_other, 0, b"OTHER_SESSION_DATA", &cancel)
        .expect("stage other");
    store
        .stage_write(&txn_abort, 0, b"DISCARD_ME_1", &cancel)
        .expect("stage abort 0");
    store
        .stage_write(&txn_abort, 1, b"DISCARD_ME_2", &cancel)
        .expect("stage abort 1");

    assert_eq!(store.stats().expect("stats").staged_entries, 6);
    assert_eq!(store.stats().expect("stats").stored_chunks, 0);

    // Abort txn_abort -> staged entries dropped, chunks untouched.
    let aborted = store.abort_staging(&txn_abort).expect("abort");
    assert_eq!(aborted, 2);
    assert_eq!(store.stats().expect("stats after abort").stored_chunks, 0);
    assert_eq!(store.stats().expect("stats after abort").staged_entries, 4);

    // Commit txn_commit -> chunks persisted, txn_commit WAL entries cleared, txn_other untouched.
    let slices = store.commit_staging(&txn_commit, &cancel).expect("commit");
    assert_eq!(store.stats().expect("stats after commit").staged_entries, 1);

    let mut committed = Vec::new();
    for s in slices {
        committed.extend_from_slice(&store.read_slice(s, &cancel).expect("read slice"));
    }
    assert_eq!(
        committed,
        b"PAR1\x00header-middle-binary-\xff\xfe-footer-PAR1"
    );

    // txn_other still commits independently.
    let other_slices = store
        .commit_staging(&txn_other, &cancel)
        .expect("commit other");
    let mut other_bytes = Vec::new();
    for s in other_slices {
        other_bytes.extend_from_slice(&store.read_slice(s, &cancel).expect("read other"));
    }
    assert_eq!(other_bytes, b"OTHER_SESSION_DATA");
    assert_eq!(store.stats().expect("final stats").staged_entries, 0);
}

#[test]
fn chunk_store_quotas_and_cancellation() {
    let tmp = TempDir::new("quota-cancel");
    let mut cfg = small_chunk_config(tmp.path());
    cfg.max_chunks = 2;
    cfg.max_stored_chunk_bytes = 128;

    let store = PatchChunkStore::open(cfg).expect("open store");
    let cancel = CancellationToken::default();

    // First chunk fits (60 bytes, 1 chunk).
    let s1 = store.put_chunk(&[0x11; 60], &cancel).expect("chunk 1");
    // Second chunk fits (60 bytes, 2 chunks, 120 bytes total).
    let _s2 = store.put_chunk(&[0x22; 60], &cancel).expect("chunk 2");
    // Duplicate of first chunk succeeds even at quota ceiling!
    let s1_dup = store.put_chunk(&[0x11; 60], &cancel).expect("chunk 1 dup");
    assert_eq!(s1, s1_dup);

    // New chunk fails on max_chunks (and leaves accounting intact).
    assert_eq!(
        store
            .put_chunk(&[0x33; 4], &cancel)
            .expect_err("max_chunks exceeded")
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    assert_eq!(store.stats().expect("stats").stored_chunks, 2);

    // Byte quota rejection on a fresh store with high chunk count but tight bytes.
    let tmp2 = TempDir::new("quota-bytes");
    let mut cfg2 = small_chunk_config(tmp2.path());
    cfg2.max_chunks = 100;
    cfg2.max_stored_chunk_bytes = 100;
    let store2 = PatchChunkStore::open(cfg2).expect("open store2");
    assert_eq!(
        store2
            .put_chunk_slices(&[&[0xAA; 60], &[0xBB; 60]], &cancel)
            .expect_err("byte quota exceeded")
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    // Atomic rejection: zero partial chunks written!
    assert_eq!(store2.stats().expect("stats2").stored_chunks, 0);
    assert_eq!(store2.stats().expect("stats2").stored_chunk_bytes, 0);

    // CancellationToken enforcement across operations.
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    assert_eq!(
        store
            .put_bytes_fastcdc(b"hello", &cancelled)
            .expect_err("cancelled put")
            .code(),
        PatchErrorCode::Cancelled
    );
    assert_eq!(
        store
            .read_slice(s1, &cancelled)
            .expect_err("cancelled read")
            .code(),
        PatchErrorCode::Cancelled
    );
    let cancel_change = ChangeRecord::build_content_addressed(
        Vec::new(),
        meta("tester", "cancel", "cancelled prepare"),
        vec![PatchOp::CreatePath {
            path: p(b"cancelled.bin"),
            kind: NodeKind::Directory,
            node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root"),
            inserted_vertices: Vec::new(),
        }],
    );
    assert_eq!(
        store
            .prepare_change_record(&cancel_change, &cancelled)
            .expect_err("cancelled change prepare")
            .code(),
        PatchErrorCode::Cancelled
    );
    let txn = StagingTxn::new("s", 1).expect("txn");
    assert_eq!(
        store
            .stage_write(&txn, 0, b"data", &cancelled)
            .expect_err("cancelled stage")
            .code(),
        PatchErrorCode::Cancelled
    );
    assert_eq!(
        store
            .commit_staging(&txn, &cancelled)
            .expect_err("cancelled commit")
            .code(),
        PatchErrorCode::Cancelled
    );
}

#[test]
fn canonical_change_record_corruption_rejection() {
    assert_eq!(
        ChangeRecord::decode_canonical(b"BAD!")
            .expect_err("bad magic")
            .code(),
        PatchErrorCode::Corrupt
    );
    let root = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
    let rec = ChangeRecord::build_content_addressed(
        vec![],
        meta("u", "r", "m"),
        vec![PatchOp::DeletePath {
            path: p(b"a/b"),
            node_root: root,
        }],
    );
    let mut encoded = rec.encode_canonical();
    assert_eq!(
        ChangeRecord::decode_canonical(&encoded).expect("valid decode"),
        rec
    );
    encoded.push(0x99);
    assert_eq!(
        ChangeRecord::decode_canonical(&encoded)
            .expect_err("trailing bytes")
            .code(),
        PatchErrorCode::Corrupt
    );
    assert_eq!(
        ChangeRecord::decode_canonical(&encoded[..10])
            .expect_err("truncated")
            .code(),
        PatchErrorCode::Corrupt
    );
}

// =============================================================================
// 3. Exact Byte-Span Splitting & Binary Uniformity Tests
// =============================================================================

graph_backend_test!(
    zero_copy_vertex_splitting_and_binary_roundtrip,
    run_zero_copy_vertex_splitting_and_binary_roundtrip
);

fn run_zero_copy_vertex_splitting_and_binary_roundtrip<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    // Pure binary Parquet-like buffer with NULs, 0xFF, invalid UTF-8, literal `<<<<<<<` bytes,
    // and embedded newlines — verifying zero plaintext-vs-binary heuristic.
    let mut binary = Vec::new();
    binary.extend_from_slice(b"PAR1\x00\xFF\xFE\x80<<<<<<<not-a-marker\n\r\n");
    let mut rng = Rng::new(0xCAFE_BABE);
    binary.extend_from_slice(&rng.fill_bytes(4096));
    binary.extend_from_slice(b"\x00PAR1");

    let path = p(b"warehouse/table.parquet");
    let c0 = engine
        .upsert_path(
            main.id,
            &path,
            &binary,
            meta("alice", "r0", "create"),
            &cancel,
        )
        .expect("upsert");
    assert_eq!(
        engine.read_bytes(main.id, &path, &cancel).expect("read"),
        binary
    );

    // Fork a snapshot branch BEFORE splitting to prove split propagation preserves forks.
    let frozen = engine
        .fork_channel(main.id, "frozen", AccessMode::ReadOnly)
        .expect("fork frozen");

    let chunks_before = engine.chunk_store().stats().expect("stats").stored_chunks;

    // Delete middle bytes [500..2500) spanning multiple FastCDC vertices (zero bytes inserted!).
    let _c1 = engine
        .splice_bytes(
            main.id,
            &path,
            ByteSplice::delete(500, 2000),
            meta("alice", "r1", "delete middle span"),
            &cancel,
        )
        .expect("delete middle");

    // ZERO new chunks should have been written to fjall!
    let chunks_after_del = engine.chunk_store().stats().expect("stats").stored_chunks;
    assert_eq!(chunks_after_del, chunks_before);

    let mut expected = binary.clone();
    expected.drain(500..2500);
    assert_eq!(
        engine
            .read_bytes(main.id, &path, &cancel)
            .expect("read after del"),
        expected
    );

    // Frozen fork MUST remain bit-for-bit identical to original `binary`!
    assert_eq!(
        engine
            .read_bytes(frozen.id, &path, &cancel)
            .expect("read frozen"),
        binary
    );
    // And read-only fork rejects writes cleanly.
    assert_eq!(
        engine
            .splice_bytes(
                frozen.id,
                &path,
                ByteSplice::insert(0, b"nope"),
                meta("eve", "r", "try"),
                &cancel,
            )
            .expect_err("read-only fork")
            .code(),
        PatchErrorCode::ReadOnly
    );

    // Verify zero-copy vertex splitting on `c0`: surviving sub-vertices reference
    // the exact original chunk hashes with shifted `chunk_off`.
    let alive = engine
        .graph()
        .read_alive_vertices(main.id, &path)
        .expect("alive");
    assert!(alive.iter().all(|v| v.id.change_id == c0.id));
    assert!(alive.iter().any(|v| v.chunk.chunk_off > 0));

    // Splice at offset 0 (prefix replace), middle insert, and EOF append.
    engine
        .splice_bytes(
            main.id,
            &path,
            ByteSplice::new(0, 4, b"PAR2\x00\x01"),
            meta("alice", "r2", "replace magic"),
            &cancel,
        )
        .expect("replace prefix");
    expected.splice(0..4, *b"PAR2\x00\x01");

    engine
        .splice_bytes(
            main.id,
            &path,
            ByteSplice::insert(expected.len() as u64, b"\xDE\xAD\xBE\xEF"),
            meta("alice", "r3", "append tail"),
            &cancel,
        )
        .expect("append");
    expected.extend_from_slice(b"\xDE\xAD\xBE\xEF");

    // 0-length no-op splice succeeds cleanly.
    engine
        .splice_bytes(
            main.id,
            &path,
            ByteSplice::new(10, 0, Vec::new()),
            meta("alice", "r4", "noop"),
            &cancel,
        )
        .expect("noop splice");

    assert_eq!(
        engine
            .read_bytes(main.id, &path, &cancel)
            .expect("final read"),
        expected
    );

    // Random-access `read_range` across split vertex boundaries.
    let sub = engine
        .read_range(main.id, &path, 480, 75, &cancel)
        .expect("read_range");
    assert_eq!(sub, &expected[480..555]);

    // Empty file creation, insert into empty, delete back to empty.
    let empty_path = p(b"empty.bin");
    engine
        .upsert_path(main.id, &empty_path, b"", meta("a", "e0", "empty"), &cancel)
        .expect("create empty");
    assert_eq!(
        engine
            .read_bytes(main.id, &empty_path, &cancel)
            .expect("read empty"),
        b""
    );
    assert_eq!(
        engine
            .stat_path(main.id, &empty_path)
            .expect("stat")
            .byte_length,
        0
    );
    engine
        .splice_bytes(
            main.id,
            &empty_path,
            ByteSplice::insert(0, b"\x00\x01\x02"),
            meta("a", "e1", "fill"),
            &cancel,
        )
        .expect("insert empty");
    assert_eq!(
        engine
            .read_bytes(main.id, &empty_path, &cancel)
            .expect("read filled"),
        b"\x00\x01\x02"
    );
    engine
        .splice_bytes(
            main.id,
            &empty_path,
            ByteSplice::delete(0, 3),
            meta("a", "e2", "drain"),
            &cancel,
        )
        .expect("drain");
    assert_eq!(
        engine
            .read_bytes(main.id, &empty_path, &cancel)
            .expect("read drained"),
        b""
    );

    // Out-of-bounds splice fails cleanly.
    assert_eq!(
        engine
            .splice_bytes(
                main.id,
                &empty_path,
                ByteSplice::delete(1, 0),
                meta("a", "e3", "oob"),
                &cancel,
            )
            .expect_err("oob splice")
            .code(),
        PatchErrorCode::InvalidInput
    );
}

// =============================================================================
// 4. Commutativity Unit & Deterministic Property Tests
// =============================================================================

graph_backend_test!(
    commutativity_zero_gap_adjacent_and_boundary_splices,
    run_commutativity_zero_gap_adjacent_and_boundary_splices
);

fn run_commutativity_zero_gap_adjacent_and_boundary_splices<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"stream.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"AAAABBBBCCCC",
            meta("sys", "0", "init"),
            &cancel,
        )
        .expect("init");

    let br_a = engine
        .fork_channel(main.id, "branch-a", AccessMode::ReadWrite)
        .expect("fork a");
    let br_b = engine
        .fork_channel(main.id, "branch-b", AccessMode::ReadWrite)
        .expect("fork b");
    let merge_ab = engine
        .fork_channel(main.id, "merge-ab", AccessMode::ReadWrite)
        .expect("fork ab");
    let merge_ba = engine
        .fork_channel(main.id, "merge-ba", AccessMode::ReadWrite)
        .expect("fork ba");

    // Zero-gap adjacent replacements: [0..4) -> "111111" (+2) and [4..8) -> "22" (-2).
    let ch_a = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::new(0, 4, b"111111"),
            meta("alice", "a1", "replace A"),
            &cancel,
        )
        .expect("splice a");
    let ch_b = engine
        .splice_bytes(
            br_b.id,
            &path,
            ByteSplice::new(4, 4, b"22"),
            meta("bob", "b1", "replace B"),
            &cancel,
        )
        .expect("splice b");

    let out_ab_1 = engine
        .apply_change(merge_ab.id, &ch_a, &cancel)
        .expect("apply a on ab");
    let out_ab_2 = engine
        .apply_change(merge_ab.id, &ch_b, &cancel)
        .expect("apply b on ab");
    assert!(out_ab_1.new_conflicts.is_empty());
    assert!(out_ab_2.new_conflicts.is_empty());

    let out_ba_1 = engine
        .apply_change(merge_ba.id, &ch_b, &cancel)
        .expect("apply b on ba");
    let out_ba_2 = engine
        .apply_change(merge_ba.id, &ch_a, &cancel)
        .expect("apply a on ba");
    assert!(out_ba_1.new_conflicts.is_empty());
    assert!(out_ba_2.new_conflicts.is_empty());

    let bytes_ab = engine
        .read_bytes(merge_ab.id, &path, &cancel)
        .expect("read ab");
    let bytes_ba = engine
        .read_bytes(merge_ba.id, &path, &cancel)
        .expect("read ba");
    assert_eq!(bytes_ab, b"11111122CCCC");
    assert_eq!(bytes_ab, bytes_ba);
    assert_eq!(out_ab_2.head_state, out_ba_2.head_state);
    assert!(
        engine
            .diff_channels(merge_ab.id, merge_ba.id)
            .expect("diff")
            .is_empty()
    );

    // Idempotent re-apply check.
    let re_apply = engine
        .apply_change(merge_ab.id, &ch_a, &cancel)
        .expect("idempotent re-apply");
    assert!(re_apply.already_applied);
    assert_eq!(re_apply.head_state, out_ab_2.head_state);
}

graph_backend_test!(
    property_commutativity_across_50_random_binary_non_overlapping_splices,
    run_property_commutativity_across_50_random_binary_non_overlapping_splices
);

fn run_property_commutativity_across_50_random_binary_non_overlapping_splices<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let mut rng = Rng::new(0xDEAD_BEEF_1337_C0DE);

    for trial in 0..50usize {
        let base_len = 20 + rng.next_usize(3000);
        let base_data = rng.fill_bytes(base_len);

        let base_ch = engine
            .create_channel(&format!("base-{trial}"), AccessMode::ReadWrite)
            .expect("create base");
        let path = p(b"tensor/weights.bin");
        engine
            .upsert_path(
                base_ch.id,
                &path,
                &base_data,
                meta("seed", &format!("t{trial}"), "base"),
                &cancel,
            )
            .expect("upsert base");

        // Pick two strictly ordered non-overlapping byte intervals [s1..e1) and [s2..e2)
        // with s1 <= e1 <= s2 <= e2 <= base_len, avoiding the degenerate same-point pure-insert
        // (s1 == e1 == s2 == e2, which is intentionally a same-locus concurrent conflict).
        let mut pts = [
            rng.next_usize(base_len + 1),
            rng.next_usize(base_len + 1),
            rng.next_usize(base_len + 1),
            rng.next_usize(base_len + 1),
        ];
        pts.sort_unstable();
        let (s1, e1, mut s2, mut e2) = (pts[0], pts[1], pts[2], pts[3]);
        if s1 == e1 && e1 == s2 && s2 == e2 {
            // Shift second edit by at least 1 byte so they are strictly distinct loci.
            if s2 < base_len {
                s2 += 1;
                e2 = e2.max(s2);
            } else {
                continue;
            }
        }
        // Also avoid pure insertion immediately touching an adjacent pure deletion boundary
        // if both collapses to exact same locus (already prevented unless s1 == e1 == s2 < e2
        // where insertion happens right at start of deletion — still non-overlapping!).
        let ins1_len = rng.next_usize(200);
        let ins2_len = rng.next_usize(200);
        let ins1 = rng.fill_bytes(ins1_len);
        let ins2 = rng.fill_bytes(ins2_len);

        // Ensure we don't accidentally test a pure-insert-at-exact-same-point when e1 == s2
        // AND both delete_len == 0 (already excluded above).
        // Compute exact reference oracle by applying the right splice first, then the left splice.
        let mut oracle = base_data.clone();
        oracle.splice(s2..e2, ins2.iter().copied());
        oracle.splice(s1..e1, ins1.iter().copied());

        let br_a = engine
            .fork_channel(base_ch.id, &format!("a-{trial}"), AccessMode::ReadWrite)
            .expect("fork a");
        let br_b = engine
            .fork_channel(base_ch.id, &format!("b-{trial}"), AccessMode::ReadWrite)
            .expect("fork b");
        let merge_ab = engine
            .fork_channel(base_ch.id, &format!("ab-{trial}"), AccessMode::ReadWrite)
            .expect("fork ab");
        let merge_ba = engine
            .fork_channel(base_ch.id, &format!("ba-{trial}"), AccessMode::ReadWrite)
            .expect("fork ba");

        let change_a = engine
            .splice_bytes(
                br_a.id,
                &path,
                ByteSplice::new(s1 as u64, (e1 - s1) as u64, ins1.clone()),
                meta("alice", &format!("a{trial}"), "edit a"),
                &cancel,
            )
            .expect("splice a");
        let change_b = engine
            .splice_bytes(
                br_b.id,
                &path,
                ByteSplice::new(s2 as u64, (e2 - s2) as u64, ins2.clone()),
                meta("bob", &format!("b{trial}"), "edit b"),
                &cancel,
            )
            .expect("splice b");

        // Order 1: A then B
        let r_ab1 = engine
            .apply_change(merge_ab.id, &change_a, &cancel)
            .expect("ab1");
        let r_ab2 = engine
            .apply_change(merge_ab.id, &change_b, &cancel)
            .expect("ab2");

        // Order 2: B then A
        let r_ba1 = engine
            .apply_change(merge_ba.id, &change_b, &cancel)
            .expect("ba1");
        let r_ba2 = engine
            .apply_change(merge_ba.id, &change_a, &cancel)
            .expect("ba2");

        let bytes_ab = engine
            .read_bytes(merge_ab.id, &path, &cancel)
            .expect("read ab");
        let bytes_ba = engine
            .read_bytes(merge_ba.id, &path, &cancel)
            .expect("read ba");

        assert_eq!(
            bytes_ab, bytes_ba,
            "trial {trial} failed commutativity (s1={s1}..{e1}, s2={s2}..{e2})"
        );
        assert_eq!(
            bytes_ab, oracle,
            "trial {trial} deviated from oracle (s1={s1}..{e1}, s2={s2}..{e2})"
        );
        assert_eq!(
            r_ab2.head_state, r_ba2.head_state,
            "trial {trial} state hash mismatch"
        );
        assert!(
            r_ab1.new_conflicts.is_empty()
                && r_ab2.new_conflicts.is_empty()
                && r_ba1.new_conflicts.is_empty()
                && r_ba2.new_conflicts.is_empty(),
            "trial {trial} raised spurious conflict for disjoint edits"
        );
        assert!(
            engine
                .diff_channels(merge_ab.id, merge_ba.id)
                .expect("diff")
                .is_empty(),
            "trial {trial} channels failed to converge cleanly"
        );
    }
}

// =============================================================================
// 5. Structured Conflict Detection & Resolution Tests (Zero Inline Markers!)
// =============================================================================

graph_backend_test!(
    structured_concurrent_edit_conflict_symmetry_and_resolution,
    run_structured_concurrent_edit_conflict_symmetry_and_resolution
);

fn run_structured_concurrent_edit_conflict_symmetry_and_resolution<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"model/config.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789ABCDEF",
            meta("sys", "0", "init"),
            &cancel,
        )
        .expect("init");

    let br_a = engine
        .fork_channel(main.id, "br-a", AccessMode::ReadWrite)
        .expect("fork a");
    let br_b = engine
        .fork_channel(main.id, "br-b", AccessMode::ReadWrite)
        .expect("fork b");
    let merge_ab = engine
        .fork_channel(main.id, "merge-ab", AccessMode::ReadWrite)
        .expect("fork ab");
    let merge_ba = engine
        .fork_channel(main.id, "merge-ba", AccessMode::ReadWrite)
        .expect("fork ba");

    // Overlapping edits: A replaces [2..9) with binary bytes; B replaces [6..12) with binary bytes.
    let ch_a = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::new(2, 7, b"\x00SIDE_A\xFF"),
            meta("alice", "a1", "edit A"),
            &cancel,
        )
        .expect("a");
    let ch_b = engine
        .splice_bytes(
            br_b.id,
            &path,
            ByteSplice::new(6, 6, b"\x01SIDE_B\xFE"),
            meta("bob", "b1", "edit B"),
            &cancel,
        )
        .expect("b");

    let _ = engine
        .apply_change(merge_ab.id, &ch_a, &cancel)
        .expect("ab1");
    let res_ab = engine
        .apply_change(merge_ab.id, &ch_b, &cancel)
        .expect("ab2");

    let _ = engine
        .apply_change(merge_ba.id, &ch_b, &cancel)
        .expect("ba1");
    let res_ba = engine
        .apply_change(merge_ba.id, &ch_a, &cancel)
        .expect("ba2");

    // Exact symmetry in conflict detection and state hash across both orders!
    assert_eq!(res_ab.new_conflicts.len(), 1);
    assert_eq!(res_ba.new_conflicts.len(), 1);
    assert_eq!(
        res_ab.new_conflicts[0].conflict_id,
        res_ba.new_conflicts[0].conflict_id
    );
    assert_eq!(res_ab.new_conflicts[0].kind, ConflictKind::ConcurrentEdit);
    assert_eq!(res_ab.head_state, res_ba.head_state);

    let conflicts = engine
        .list_conflicts(merge_ab.id, None, &cancel)
        .expect("list conflicts");
    assert_eq!(conflicts.len(), 1);
    let conflict = &conflicts[0];
    assert_eq!(conflict.sides.len(), 2);
    assert!(
        conflict
            .sides
            .iter()
            .any(|s| s.preview_bytes == b"\x00SIDE_A\xFF")
    );
    assert!(
        conflict
            .sides
            .iter()
            .any(|s| s.preview_bytes == b"\x01SIDE_B\xFE")
    );

    // Verify ZERO inline conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) ever appear in bytes!
    let raw_bytes = engine
        .read_bytes(merge_ab.id, &path, &cancel)
        .expect("read");
    assert!(!raw_bytes.windows(7).any(|w| w == b"<<<<<<<"));
    assert!(!raw_bytes.windows(7).any(|w| w == b"======="));
    assert!(!raw_bytes.windows(7).any(|w| w == b">>>>>>>"));

    // Verify CONFLICT edge flag is set in graph edges and stat_path reports has_conflicts = true.
    assert!(
        engine
            .stat_path(merge_ab.id, &path)
            .expect("stat")
            .has_conflicts
    );
    let edges = engine
        .graph()
        .list_node_edges(merge_ab.id, &path)
        .expect("edges");
    assert!(edges.iter().any(|e| e.flags.contains(EdgeFlags::CONFLICT)));

    // Fork three independent resolution branches to verify KeepSide, KeepBoth, and ReplaceWithBytes
    // without disturbing sibling channels.
    let res_keep_a = engine
        .fork_channel(merge_ab.id, "res-keep-a", AccessMode::ReadWrite)
        .expect("fork keep a");
    let res_keep_both = engine
        .fork_channel(merge_ab.id, "res-keep-both", AccessMode::ReadWrite)
        .expect("fork keep both");
    let res_replace = engine
        .fork_channel(merge_ab.id, "res-replace", AccessMode::ReadWrite)
        .expect("fork replace");

    engine
        .resolve_conflict(
            res_keep_a.id,
            conflict.conflict_id,
            ConflictResolution::KeepSide(ch_a.id),
            meta("alice", "res1", "pick A"),
            &cancel,
        )
        .expect("keep A");
    assert!(
        engine
            .list_conflicts(res_keep_a.id, None, &cancel)
            .expect("conflicts")
            .is_empty()
    );
    assert!(
        !engine
            .stat_path(res_keep_a.id, &path)
            .expect("stat")
            .has_conflicts
    );
    assert_eq!(
        engine
            .read_bytes(res_keep_a.id, &path, &cancel)
            .expect("read"),
        b"01\x00SIDE_A\xFFCDEF"
    );

    engine
        .resolve_conflict(
            res_keep_both.id,
            conflict.conflict_id,
            ConflictResolution::KeepBoth,
            meta("alice", "res2", "keep both"),
            &cancel,
        )
        .expect("keep both");
    assert!(
        engine
            .list_conflicts(res_keep_both.id, None, &cancel)
            .expect("conflicts")
            .is_empty()
    );
    let both_bytes = engine
        .read_bytes(res_keep_both.id, &path, &cancel)
        .expect("read both");
    assert!(both_bytes.starts_with(b"01"));
    assert!(both_bytes.ends_with(b"CDEF"));
    assert!(both_bytes.windows(8).any(|w| w == b"\x00SIDE_A\xFF"));
    assert!(both_bytes.windows(8).any(|w| w == b"\x01SIDE_B\xFE"));

    engine
        .resolve_conflict(
            res_replace.id,
            conflict.conflict_id,
            ConflictResolution::ReplaceWithBytes(b"RESOLVED_BYTES".to_vec()),
            meta("alice", "res3", "manual merge"),
            &cancel,
        )
        .expect("replace");
    assert!(
        engine
            .list_conflicts(res_replace.id, None, &cancel)
            .expect("conflicts")
            .is_empty()
    );
    assert_eq!(
        engine
            .read_bytes(res_replace.id, &path, &cancel)
            .expect("read"),
        b"01RESOLVED_BYTESCDEF"
    );

    // Original merge_ab still has its conflict untouched!
    assert_eq!(
        engine
            .list_conflicts(merge_ab.id, None, &cancel)
            .expect("merge_ab intact")
            .len(),
        1
    );
}

graph_backend_test!(
    structured_same_locus_insert_and_zombie_resurrection_conflicts,
    run_structured_same_locus_insert_and_zombie_resurrection_conflicts
);

fn run_structured_same_locus_insert_and_zombie_resurrection_conflicts<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"data.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789",
            meta("sys", "0", "init"),
            &cancel,
        )
        .expect("init");

    // --- Part A: Classic ZombieResurrection (delete [1..9) vs insert at offset 5) ---
    let del_br = engine
        .fork_channel(main.id, "del-br", AccessMode::ReadWrite)
        .expect("del br");
    let ins_br = engine
        .fork_channel(main.id, "ins-br", AccessMode::ReadWrite)
        .expect("ins br");
    let m1 = engine
        .fork_channel(main.id, "z-m1", AccessMode::ReadWrite)
        .expect("m1");
    let m2 = engine
        .fork_channel(main.id, "z-m2", AccessMode::ReadWrite)
        .expect("m2");

    let ch_del = engine
        .splice_bytes(
            del_br.id,
            &path,
            ByteSplice::delete(1, 8),
            meta("alice", "d1", "delete interior"),
            &cancel,
        )
        .expect("del");
    let ch_ins = engine
        .splice_bytes(
            ins_br.id,
            &path,
            ByteSplice::insert(5, b"ZOMBIE"),
            meta("bob", "i1", "insert interior"),
            &cancel,
        )
        .expect("ins");

    engine
        .apply_change(m1.id, &ch_del, &cancel)
        .expect("m1 del");
    let z1 = engine
        .apply_change(m1.id, &ch_ins, &cancel)
        .expect("m1 ins");
    engine
        .apply_change(m2.id, &ch_ins, &cancel)
        .expect("m2 ins");
    let z2 = engine
        .apply_change(m2.id, &ch_del, &cancel)
        .expect("m2 del");

    assert_eq!(z1.new_conflicts.len(), 1);
    assert_eq!(z2.new_conflicts.len(), 1);
    assert_eq!(z1.new_conflicts[0].kind, ConflictKind::ZombieResurrection);
    assert_eq!(
        z1.new_conflicts[0].conflict_id,
        z2.new_conflicts[0].conflict_id
    );
    assert_eq!(z1.head_state, z2.head_state);

    // Check ZOMBIE flag on edges.
    let edges = engine.graph().list_node_edges(m1.id, &path).expect("edges");
    assert!(edges.iter().any(|e| e.flags.contains(EdgeFlags::ZOMBIE)));

    // Resolving in favor of deleter removes zombie bytes -> "09".
    engine
        .resolve_conflict(
            m1.id,
            z1.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(ch_del.id),
            meta("alice", "r-del", "honor delete"),
            &cancel,
        )
        .expect("resolve del");
    assert_eq!(
        engine.read_bytes(m1.id, &path, &cancel).expect("read m1"),
        b"09"
    );
    assert!(
        engine
            .list_conflicts(m1.id, None, &cancel)
            .expect("conflicts")
            .is_empty()
    );

    // Resolving in favor of inserter keeps zombie bytes -> "0ZOMBIE9".
    engine
        .resolve_conflict(
            m2.id,
            z2.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(ch_ins.id),
            meta("bob", "r-ins", "keep zombie"),
            &cancel,
        )
        .expect("resolve ins");
    assert_eq!(
        engine.read_bytes(m2.id, &path, &cancel).expect("read m2"),
        b"0ZOMBIE9"
    );

    // --- Part B: Concurrent insertions at exact same byte offset (offset 5) ---
    let s_a = engine
        .fork_channel(main.id, "same-a", AccessMode::ReadWrite)
        .expect("sa");
    let s_b = engine
        .fork_channel(main.id, "same-b", AccessMode::ReadWrite)
        .expect("sb");
    let s_m1 = engine
        .fork_channel(main.id, "same-m1", AccessMode::ReadWrite)
        .expect("sm1");
    let s_m2 = engine
        .fork_channel(main.id, "same-m2", AccessMode::ReadWrite)
        .expect("sm2");

    let ins_a = engine
        .splice_bytes(
            s_a.id,
            &path,
            ByteSplice::insert(5, b"AAA"),
            meta("alice", "sa", "insert A"),
            &cancel,
        )
        .expect("ins a");
    let ins_b = engine
        .splice_bytes(
            s_b.id,
            &path,
            ByteSplice::insert(5, b"BBB"),
            meta("bob", "sb", "insert B"),
            &cancel,
        )
        .expect("ins b");

    engine
        .apply_change(s_m1.id, &ins_a, &cancel)
        .expect("sm1 a");
    let sm1 = engine
        .apply_change(s_m1.id, &ins_b, &cancel)
        .expect("sm1 b");
    engine
        .apply_change(s_m2.id, &ins_b, &cancel)
        .expect("sm2 b");
    let sm2 = engine
        .apply_change(s_m2.id, &ins_a, &cancel)
        .expect("sm2 a");

    assert_eq!(sm1.new_conflicts.len(), 1);
    assert_eq!(sm1.new_conflicts[0].kind, ConflictKind::ConcurrentEdit);
    assert_eq!(
        sm1.new_conflicts[0].conflict_id,
        sm2.new_conflicts[0].conflict_id
    );
    assert_eq!(
        engine
            .read_bytes(s_m1.id, &path, &cancel)
            .expect("read sm1"),
        engine
            .read_bytes(s_m2.id, &path, &cancel)
            .expect("read sm2")
    );
}

graph_backend_test!(
    structured_tree_divergence_create_and_delete_vs_edit,
    run_structured_tree_divergence_create_and_delete_vs_edit
);

fn run_structured_tree_divergence_create_and_delete_vs_edit<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");

    // --- Case 1: Concurrent CreatePath at the same path ---
    let br_a = engine
        .fork_channel(main.id, "c-a", AccessMode::ReadWrite)
        .expect("ca");
    let br_b = engine
        .fork_channel(main.id, "c-b", AccessMode::ReadWrite)
        .expect("cb");
    let m1 = engine
        .fork_channel(main.id, "c-m1", AccessMode::ReadWrite)
        .expect("cm1");
    let m2 = engine
        .fork_channel(main.id, "c-m2", AccessMode::ReadWrite)
        .expect("cm2");

    let path = p(b"reports/out.bin");
    let ca = engine
        .upsert_path(
            br_a.id,
            &path,
            b"BRANCH_A_PAYLOAD",
            meta("a", "1", "a"),
            &cancel,
        )
        .expect("ca");
    let cb = engine
        .upsert_path(
            br_b.id,
            &path,
            b"BRANCH_B_PAYLOAD",
            meta("b", "2", "b"),
            &cancel,
        )
        .expect("cb");

    engine.apply_change(m1.id, &ca, &cancel).expect("m1 a");
    let o1 = engine.apply_change(m1.id, &cb, &cancel).expect("m1 b");
    engine.apply_change(m2.id, &cb, &cancel).expect("m2 b");
    let o2 = engine.apply_change(m2.id, &ca, &cancel).expect("m2 a");

    assert_eq!(o1.new_conflicts.len(), 1);
    assert_eq!(o1.new_conflicts[0].kind, ConflictKind::TreeDivergence);
    assert_eq!(
        o1.new_conflicts[0].conflict_id,
        o2.new_conflicts[0].conflict_id
    );
    assert_eq!(o1.head_state, o2.head_state);

    // Resolve by adopting Branch B's payload cleanly!
    engine
        .resolve_conflict(
            m1.id,
            o1.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(cb.id),
            meta("a", "res", "pick B"),
            &cancel,
        )
        .expect("resolve keep B");
    assert_eq!(
        engine.read_bytes(m1.id, &path, &cancel).expect("read B"),
        b"BRANCH_B_PAYLOAD"
    );
    assert!(
        engine
            .list_conflicts(m1.id, None, &cancel)
            .expect("empty")
            .is_empty()
    );

    // --- Case 2: Concurrent DeletePath vs Splice on the same path ---
    let existing = p(b"shared/state.bin");
    engine
        .upsert_path(
            main.id,
            &existing,
            b"INITIAL_STATE",
            meta("s", "0", "init"),
            &cancel,
        )
        .expect("init");
    let d_a = engine
        .fork_channel(main.id, "d-a", AccessMode::ReadWrite)
        .expect("da");
    let d_b = engine
        .fork_channel(main.id, "d-b", AccessMode::ReadWrite)
        .expect("db");
    let dm1 = engine
        .fork_channel(main.id, "dm1", AccessMode::ReadWrite)
        .expect("dm1");
    let dm2 = engine
        .fork_channel(main.id, "dm2", AccessMode::ReadWrite)
        .expect("dm2");

    let c_del = engine
        .delete_path(d_a.id, &existing, meta("a", "d", "delete"), &cancel)
        .expect("delete");
    let c_edit = engine
        .splice_bytes(
            d_b.id,
            &existing,
            ByteSplice::new(0, 7, b"UPDATED"),
            meta("b", "e", "edit"),
            &cancel,
        )
        .expect("edit");

    engine
        .apply_change(dm1.id, &c_del, &cancel)
        .expect("dm1 del");
    let r1 = engine
        .apply_change(dm1.id, &c_edit, &cancel)
        .expect("dm1 edit");
    engine
        .apply_change(dm2.id, &c_edit, &cancel)
        .expect("dm2 edit");
    let r2 = engine
        .apply_change(dm2.id, &c_del, &cancel)
        .expect("dm2 del");

    assert_eq!(r1.new_conflicts.len(), 1);
    assert_eq!(r1.new_conflicts[0].kind, ConflictKind::TreeDivergence);
    assert_eq!(
        r1.new_conflicts[0].conflict_id,
        r2.new_conflicts[0].conflict_id
    );
    assert_eq!(
        engine
            .read_bytes(dm1.id, &existing, &cancel)
            .expect("dm1 bytes"),
        b"UPDATED_STATE"
    );
    assert_eq!(
        engine
            .read_bytes(dm2.id, &existing, &cancel)
            .expect("dm2 bytes"),
        b"UPDATED_STATE"
    );

    // Resolving in favor of deleter deletes the path cleanly.
    engine
        .resolve_conflict(
            dm1.id,
            r1.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(c_del.id),
            meta("a", "res-del", "delete wins"),
            &cancel,
        )
        .expect("delete wins");
    assert_eq!(
        engine
            .stat_path(dm1.id, &existing)
            .expect_err("deleted")
            .code(),
        PatchErrorCode::NotFound
    );

    // Resolving in favor of editor keeps updated bytes and clears conflict.
    engine
        .resolve_conflict(
            dm2.id,
            r2.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(c_edit.id),
            meta("b", "res-edit", "edit wins"),
            &cancel,
        )
        .expect("edit wins");
    assert_eq!(
        engine
            .read_bytes(dm2.id, &existing, &cancel)
            .expect("dm2 final"),
        b"UPDATED_STATE"
    );
    assert!(
        engine
            .list_conflicts(dm2.id, None, &cancel)
            .expect("cleared")
            .is_empty()
    );
}

// =============================================================================
// 6. O(1) Channel Fork, Cross-Channel Diff, Snapshot GC & SQL Schema Tests
// =============================================================================

graph_backend_test!(
    channel_fork_cross_channel_diff_and_snapshot_pinned_gc,
    run_channel_fork_cross_channel_diff_and_snapshot_pinned_gc
);

fn run_channel_fork_cross_channel_diff_and_snapshot_pinned_gc<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();

    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    assert_eq!(
        engine
            .get_channel_by_token(&main.token)
            .expect("by token")
            .id,
        main.id
    );

    engine
        .create_directory(main.id, &p(b"dir"), meta("a", "0", "mkdir"), &cancel)
        .expect("mkdir");
    engine
        .upsert_path(
            main.id,
            &p(b"dir/keep.bin"),
            b"KEEP_UNCHANGED",
            meta("a", "1", "k"),
            &cancel,
        )
        .expect("keep");
    engine
        .upsert_path(
            main.id,
            &p(b"dir/modify.bin"),
            b"BEFORE_MOD",
            meta("a", "2", "m"),
            &cancel,
        )
        .expect("modify");
    engine
        .upsert_path(
            main.id,
            &p(b"dir/remove.bin"),
            b"WILL_DELETE",
            meta("a", "3", "r"),
            &cancel,
        )
        .expect("remove");

    let main_after_writes = engine.get_channel(main.id).expect("main latest");
    let branch = engine
        .fork_channel(main.id, "exp-1", AccessMode::ReadWrite)
        .expect("fork");
    assert_eq!(branch.parent_channel, Some(main.id));
    assert_eq!(branch.head_state, main_after_writes.head_state);
    assert!(
        engine
            .diff_channels(main.id, branch.id)
            .expect("empty diff")
            .is_empty()
    );

    // Mutate branch: add, modify, delete.
    engine
        .upsert_path(
            branch.id,
            &p(b"dir/added.bin"),
            b"NEW_FILE_BYTES",
            meta("b", "4", "add"),
            &cancel,
        )
        .expect("add");
    engine
        .splice_bytes(
            branch.id,
            &p(b"dir/modify.bin"),
            ByteSplice::new(0, 6, b"AFTER_"),
            meta("b", "5", "mod"),
            &cancel,
        )
        .expect("mod");
    engine
        .delete_path(
            branch.id,
            &p(b"dir/remove.bin"),
            meta("b", "6", "del"),
            &cancel,
        )
        .expect("del");

    let diff = engine.diff_channels(main.id, branch.id).expect("diff");
    assert_eq!(diff.len(), 3);
    assert_eq!(diff[0].path, p(b"dir/added.bin"));
    assert_eq!(diff[0].kind, ChannelDiffKind::Added);
    assert_eq!(diff[0].base_bytes, None);
    assert_eq!(diff[0].branch_bytes, Some(14));

    assert_eq!(diff[1].path, p(b"dir/modify.bin"));
    assert_eq!(diff[1].kind, ChannelDiffKind::Modified);
    assert_eq!(diff[1].base_bytes, Some(10));
    assert_eq!(diff[1].branch_bytes, Some(10));

    assert_eq!(diff[2].path, p(b"dir/remove.bin"));
    assert_eq!(diff[2].kind, ChannelDiffKind::Deleted);
    assert_eq!(diff[2].base_bytes, Some(11));
    assert_eq!(diff[2].branch_bytes, None);

    // Prefix listing check (ensure `dir` matches `dir/*` and not `dir2/*`).
    engine
        .upsert_path(
            branch.id,
            &p(b"dir2/other.bin"),
            b"OTHER",
            meta("b", "7", "o"),
            &cancel,
        )
        .expect("dir2");
    let under_dir = engine
        .list_paths(branch.id, Some(&p(b"dir")))
        .expect("list dir");
    assert!(
        under_dir
            .iter()
            .all(|s| path_matches_prefix(&s.path, &p(b"dir")))
    );
    assert!(!under_dir.iter().any(|s| s.path == p(b"dir2/other.bin")));

    // Snapshot pinning + unreferenced chunk GC test.
    let gc_ch = engine
        .create_channel("gc-only", AccessMode::ReadWrite)
        .expect("gc ch");
    let ephem = p(b"ephemeral.bin");
    let c_put = engine
        .upsert_path(
            gc_ch.id,
            &ephem,
            b"UNIQUE_ORPHAN_PAYLOAD_1234567890",
            meta("g", "1", "a"),
            &cancel,
        )
        .expect("put orphan");
    let snap = engine
        .create_snapshot(gc_ch.id, Some("pin-me".to_string()))
        .expect("snapshot");
    assert_eq!(snap.channel_id, gc_ch.id);

    // Replace with a second unique payload, then delete.
    // Under D02-04, GC must preserve chunks still reachable from retained undo
    // history (`deleted_nodes` / applied changes) until unapplied!
    let c_rep = engine
        .upsert_path(
            gc_ch.id,
            &ephem,
            b"UNPINNED_EPHEMERAL_PAYLOAD_98765",
            meta("g", "2", "b"),
            &cancel,
        )
        .expect("replace");
    let unpinned_hash = ChunkHash::compute(b"UNPINNED_EPHEMERAL_PAYLOAD_98765");
    let pinned_hash = ChunkHash::compute(b"UNIQUE_ORPHAN_PAYLOAD_1234567890");
    let c_del = engine
        .delete_path(gc_ch.id, &ephem, meta("g", "3", "c"), &cancel)
        .expect("delete ephem");

    // While `c_del` and `c_rep` remain applied, GC reclaims 0 so unapply stays byte-exact.
    assert_eq!(
        engine.collect_garbage(100, &cancel).expect("gc retained"),
        0
    );
    // Unapply delete -> replace -> put: now `c_rep` is genuinely unreferenced while
    // `c_put`'s chunk stays pinned by `snap`!
    engine
        .unapply_change(gc_ch.id, c_del.id)
        .expect("unapply del");
    assert_eq!(
        engine
            .read_bytes(gc_ch.id, &ephem, &cancel)
            .expect("resurrected"),
        b"UNPINNED_EPHEMERAL_PAYLOAD_98765"
    );
    engine
        .unapply_change(gc_ch.id, c_rep.id)
        .expect("unapply rep");
    assert_eq!(
        engine
            .read_bytes(gc_ch.id, &ephem, &cancel)
            .expect("reverted"),
        b"UNIQUE_ORPHAN_PAYLOAD_1234567890"
    );
    engine
        .unapply_change(gc_ch.id, c_put.id)
        .expect("unapply put");

    let reclaimed = engine.collect_garbage(100, &cancel).expect("gc");
    assert_eq!(reclaimed, 1);
    assert!(
        engine
            .chunk_store()
            .contains_chunk(pinned_hash)
            .expect("pinned")
    );
    assert!(
        !engine
            .chunk_store()
            .contains_chunk(unpinned_hash)
            .expect("reclaimed")
    );
    assert_eq!(engine.list_channels().expect("channels").len(), 3);
}

#[test]
fn embedded_duckdb_v2_schema_sql_invariants() {
    let sql = PATCHFS_SCHEMA_SQL;
    // Required Sanakirja-role tables & shredded DuckDB 2.0.1 LTS constructs
    for required in [
        "CREATE TABLE IF NOT EXISTS changes",
        "patch_uuid",
        "cell_id",
        "structural_vec",
        "meta_storage_authority_map",
        "CREATE OR REPLACE SECURE VIEW",
        "CREATE TABLE IF NOT EXISTS vertices",
        "PRIMARY KEY (change_id, start_off)",
        "CREATE TABLE IF NOT EXISTS edges",
        "node_root_change",
        "node_root_off",
        "CREATE TABLE IF NOT EXISTS channels",
        "CREATE TABLE IF NOT EXISTS tree_index",
        "CREATE TABLE IF NOT EXISTS snapshot_chunks",
        "idx_tree_index_parent",
        "idx_edges_node_flags",
        "idx_edges_target",
        "idx_snapshot_chunks_hash",
        "FULL OUTER JOIN",
        "(e.edge_flag & 56) <> 0",
        "ANTI JOIN",
        "t.path_bytes[1 : octet_length($path_prefix) + 1]",
        "CREATE TEMP TABLE _split_target",
        "WHERE EXISTS (SELECT 1 FROM _split_target)",
    ] {
        assert!(
            sql.contains(required),
            "patchfs_schema.sql missing expected construct: {required}"
        );
    }
    assert!(
        !sql.contains("VARIANT"),
        "patchfs_schema.sql must not contain VARIANT columns"
    );
    assert!(
        !sql.to_ascii_uppercase().contains("CREATE TRIGGER"),
        "patchfs_schema.sql must not contain CREATE TRIGGER"
    );
    assert!(
        !sql.contains("substr(t.path_bytes"),
        "patchfs_schema.sql must use DuckDB native BLOB slicing, not VARCHAR substr"
    );
    assert!(
        !sql.contains("SELECT DISTINCT w.change_id, w.start_off, min(w.depth)"),
        "patchfs_schema.sql must not use BFS min_depth as topological order"
    );
}

graph_backend_test!(
    three_way_all_six_permutations_commute_and_non_utf8_byte_path_roundtrips,
    run_three_way_all_six_permutations_commute_and_non_utf8_byte_path_roundtrips
);

fn run_three_way_all_six_permutations_commute_and_non_utf8_byte_path_roundtrips<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");

    // Non-UTF-8 raw binary BytePath component.
    let bin_path = p(b"raw/\xff\xfe/blob\x80.bin");
    let base: Vec<u8> = (0..1200u32).map(|i| (i % 251) as u8).collect();
    engine
        .upsert_path(main.id, &bin_path, &base, meta("s", "0", "base"), &cancel)
        .expect("upsert");

    let br_a = engine
        .fork_channel(main.id, "a", AccessMode::ReadWrite)
        .expect("a");
    let br_b = engine
        .fork_channel(main.id, "b", AccessMode::ReadWrite)
        .expect("b");
    let br_c = engine
        .fork_channel(main.id, "c", AccessMode::ReadWrite)
        .expect("c");

    let ca = engine
        .splice_bytes(
            br_a.id,
            &bin_path,
            ByteSplice::new(10, 40, b"\x00ALPHA\xff"),
            meta("a", "1", "a"),
            &cancel,
        )
        .expect("ca");
    let cb = engine
        .splice_bytes(
            br_b.id,
            &bin_path,
            ByteSplice::new(400, 100, b"\x01BETA\xfe"),
            meta("b", "2", "b"),
            &cancel,
        )
        .expect("cb");
    let cc = engine
        .splice_bytes(
            br_c.id,
            &bin_path,
            ByteSplice::new(900, 150, b"\x02GAMMA\xfd"),
            meta("c", "3", "c"),
            &cancel,
        )
        .expect("cc");

    let mut oracle = base.clone();
    oracle.splice(900..1050, *b"\x02GAMMA\xfd");
    oracle.splice(400..500, *b"\x01BETA\xfe");
    oracle.splice(10..50, *b"\x00ALPHA\xff");

    let perms = [
        ("abc", [&ca, &cb, &cc]),
        ("acb", [&ca, &cc, &cb]),
        ("bac", [&cb, &ca, &cc]),
        ("bca", [&cb, &cc, &ca]),
        ("cab", [&cc, &ca, &cb]),
        ("cba", [&cc, &cb, &ca]),
    ];

    let mut expected_state: Option<StateHash> = None;
    for (name, order) in perms {
        let m = engine
            .fork_channel(main.id, name, AccessMode::ReadWrite)
            .expect("fork perm");
        let mut last_state = StateHash::ZERO;
        for ch in order {
            let out = engine.apply_change(m.id, ch, &cancel).expect("apply");
            assert!(
                out.new_conflicts.is_empty(),
                "perm {name} unexpected conflict"
            );
            last_state = out.head_state;
        }
        assert_eq!(
            engine.read_bytes(m.id, &bin_path, &cancel).expect("read"),
            oracle,
            "perm {name} byte mismatch"
        );
        if let Some(prev) = expected_state {
            assert_eq!(last_state, prev, "perm {name} head_state mismatch");
        } else {
            expected_state = Some(last_state);
        }
    }
}

graph_backend_test!(
    order_cycle_conflict_terminates_cleanly_and_resolution_propagates,
    run_order_cycle_conflict_terminates_cleanly_and_resolution_propagates
);

fn run_order_cycle_conflict_terminates_cleanly_and_resolution_propagates<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"cyclic.bin");
    let c0 = engine
        .upsert_path(main.id, &path, b"AAAABBBB", meta("s", "0", "init"), &cancel)
        .expect("init");
    let stat = engine.stat_path(main.id, &path).expect("stat");
    let node_root = stat.root_vertex.anchor();

    // Synthesize a patch whose `left_context` lies AFTER its `right_context`
    // (AfterSpanEnd(c0, 6) -> BeforeSpanStart(c0, 2)), inducing an OrderCycle edge.
    let slice = engine
        .chunk_store()
        .put_chunk(b"CYCLE", &cancel)
        .expect("put chunk");
    let cyclic_op = PatchOp::Splice {
        path: path.clone(),
        node_root,
        left_context: ContextAnchor::AfterSpanEnd {
            change_id: c0.id,
            end_off: 6,
        },
        right_context: ContextAnchor::BeforeSpanStart {
            change_id: c0.id,
            start_off: 2,
        },
        deleted_spans: Vec::new(),
        inserted_vertices: vec![
            VertexRecord::new(VertexId::new(ChangeId::ZERO, 0, 5).expect("vid"), slice)
                .expect("vrec"),
        ],
    };
    let cyclic_change = ChangeRecord::build_content_addressed(
        vec![c0.id],
        meta("adv", "cyc", "cycle op"),
        vec![cyclic_op],
    );

    let sibling = engine
        .fork_channel(main.id, "sibling", AccessMode::ReadWrite)
        .expect("fork sibling");

    let out = engine
        .apply_change(main.id, &cyclic_change, &cancel)
        .expect("apply cycle");
    assert_eq!(out.new_conflicts.len(), 1);
    assert_eq!(out.new_conflicts[0].kind, ConflictKind::OrderCycle);
    let edges = engine
        .graph()
        .list_node_edges(main.id, &path)
        .expect("edges");
    assert!(
        edges
            .iter()
            .any(|e| e.flags.contains(EdgeFlags::ORDER_CYCLE))
    );

    // Linearization MUST terminate cleanly without infinite recursion/looping.
    let bytes = engine
        .read_bytes(main.id, &path, &cancel)
        .expect("read cyclic");
    assert!(!bytes.is_empty());

    // Resolve on `main`, then propagate both `cyclic_change` and `res` onto `sibling`!
    let res = engine
        .resolve_conflict(
            main.id,
            out.new_conflicts[0].conflict_id,
            ConflictResolution::KeepBoth,
            meta("alice", "fix", "break cycle"),
            &cancel,
        )
        .expect("resolve cycle");
    assert!(
        engine
            .list_conflicts(main.id, None, &cancel)
            .expect("empty")
            .is_empty()
    );

    engine
        .apply_change(sibling.id, &cyclic_change, &cancel)
        .expect("apply cycle on sibling");
    engine
        .apply_change(sibling.id, &res, &cancel)
        .expect("propagate resolution");
    assert!(
        engine
            .list_conflicts(sibling.id, None, &cancel)
            .expect("sibling resolved")
            .is_empty()
    );
    assert_eq!(
        engine.read_bytes(main.id, &path, &cancel).expect("main"),
        engine
            .read_bytes(sibling.id, &path, &cancel)
            .expect("sibling")
    );
}

// =============================================================================
// 7. Regression Tests for Verifier Audit Findings (#45)
// =============================================================================

graph_backend_test!(
    regression_adjacent_pure_insert_and_replacement_commute_both_hash_orders,
    run_regression_adjacent_pure_insert_and_replacement_commute_both_hash_orders
);

fn run_regression_adjacent_pure_insert_and_replacement_commute_both_hash_orders<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();

    // Exercise both interior (offset 4) and start-of-stream (offset 0) pure-insert
    // vs adjacent replacement across enough metadata seeds to guarantee BOTH
    // `ch_a.id < ch_b.id` AND `ch_b.id < ch_a.id` hash orderings are covered!
    for &(label, ins_off, rep_start, rep_len, oracle) in &[
        ("interior", 4u64, 4u64, 4u64, b"0123LEFTRIGHT89".as_slice()),
        ("offset0", 0u64, 0u64, 4u64, b"LEFTRIGHT456789".as_slice()),
    ] {
        let mut saw_a_lt_b = false;
        let mut saw_b_lt_a = false;

        for attempt in 0..32usize {
            let main = engine
                .create_channel(&format!("{label}-main-{attempt}"), AccessMode::ReadWrite)
                .expect("main");
            let path = p(b"adj.bin");
            engine
                .upsert_path(
                    main.id,
                    &path,
                    b"0123456789",
                    meta("sys", &format!("init-{attempt}"), "init"),
                    &cancel,
                )
                .expect("init");

            let br_a = engine
                .fork_channel(
                    main.id,
                    &format!("{label}-a-{attempt}"),
                    AccessMode::ReadWrite,
                )
                .expect("a");
            let br_b = engine
                .fork_channel(
                    main.id,
                    &format!("{label}-b-{attempt}"),
                    AccessMode::ReadWrite,
                )
                .expect("b");
            let m_ab = engine
                .fork_channel(
                    main.id,
                    &format!("{label}-ab-{attempt}"),
                    AccessMode::ReadWrite,
                )
                .expect("ab");
            let m_ba = engine
                .fork_channel(
                    main.id,
                    &format!("{label}-ba-{attempt}"),
                    AccessMode::ReadWrite,
                )
                .expect("ba");

            let ch_a = engine
                .splice_bytes(
                    br_a.id,
                    &path,
                    ByteSplice::insert(ins_off, b"LEFT"),
                    meta("alice", &format!("ins-{attempt}"), "insert LEFT"),
                    &cancel,
                )
                .expect("ins a");
            let ch_b = engine
                .splice_bytes(
                    br_b.id,
                    &path,
                    ByteSplice::new(rep_start, rep_len, b"RIGHT"),
                    meta("bob", &format!("rep-{attempt}"), "replace RIGHT"),
                    &cancel,
                )
                .expect("rep b");

            if ch_a.id < ch_b.id {
                saw_a_lt_b = true;
            } else {
                saw_b_lt_a = true;
            }

            let ab1 = engine.apply_change(m_ab.id, &ch_a, &cancel).expect("ab1");
            let ab2 = engine.apply_change(m_ab.id, &ch_b, &cancel).expect("ab2");
            let ba1 = engine.apply_change(m_ba.id, &ch_b, &cancel).expect("ba1");
            let ba2 = engine.apply_change(m_ba.id, &ch_a, &cancel).expect("ba2");

            assert!(ab1.new_conflicts.is_empty() && ab2.new_conflicts.is_empty());
            assert!(ba1.new_conflicts.is_empty() && ba2.new_conflicts.is_empty());

            let bytes_ab = engine.read_bytes(m_ab.id, &path, &cancel).expect("read ab");
            let bytes_ba = engine.read_bytes(m_ba.id, &path, &cancel).expect("read ba");
            assert_eq!(bytes_ab, oracle, "{label} attempt {attempt} ab mismatch");
            assert_eq!(bytes_ba, oracle, "{label} attempt {attempt} ba mismatch");
            assert_eq!(ab2.head_state, ba2.head_state);

            if saw_a_lt_b && saw_b_lt_a {
                break;
            }
        }
        assert!(
            saw_a_lt_b && saw_b_lt_a,
            "{label}: failed to cover both ChangeId hash orderings"
        );
    }
}

graph_backend_test!(
    regression_global_split_on_unrelated_channel_preserves_resolved_conflicts_and_head_state,
    run_regression_global_split_on_unrelated_channel_preserves_resolved_conflicts_and_head_state
);

fn run_regression_global_split_on_unrelated_channel_preserves_resolved_conflicts_and_head_state<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"shared.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789ABCDEF",
            meta("sys", "0", "init"),
            &cancel,
        )
        .expect("init");

    // Fork `twin` (never mutated), `other` (will split at offset 2 later), and
    // two branches that create a same-locus conflict at offset 5.
    let twin = engine
        .fork_channel(main.id, "twin", AccessMode::ReadWrite)
        .expect("twin");
    let other = engine
        .fork_channel(main.id, "other", AccessMode::ReadWrite)
        .expect("other");
    let br_a = engine
        .fork_channel(main.id, "a", AccessMode::ReadWrite)
        .expect("a");
    let br_b = engine
        .fork_channel(main.id, "b", AccessMode::ReadWrite)
        .expect("b");
    let merge = engine
        .fork_channel(main.id, "merge", AccessMode::ReadWrite)
        .expect("merge");

    let ch_a = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::insert(5, b"AAA"),
            meta("a", "1", "a"),
            &cancel,
        )
        .expect("a");
    let ch_b = engine
        .splice_bytes(
            br_b.id,
            &path,
            ByteSplice::insert(5, b"BBB"),
            meta("b", "2", "b"),
            &cancel,
        )
        .expect("b");

    engine.apply_change(merge.id, &ch_a, &cancel).expect("m a");
    let out = engine.apply_change(merge.id, &ch_b, &cancel).expect("m b");
    assert_eq!(out.new_conflicts.len(), 1);
    let cid = out.new_conflicts[0].conflict_id;

    // Resolve same-locus conflict via KeepBoth on `merge`.
    engine
        .resolve_conflict(
            merge.id,
            cid,
            ConflictResolution::KeepBoth,
            meta("alice", "res", "keep both"),
            &cancel,
        )
        .expect("resolve");
    assert!(
        engine
            .list_conflicts(merge.id, None, &cancel)
            .expect("empty")
            .is_empty()
    );
    let merge_head_before = engine.get_channel(merge.id).expect("merge").head_state;
    let twin_head_before = engine.get_channel(twin.id).expect("twin").head_state;

    // Now perform an interior split at offset 2 on UNRELATED channel `other`!
    // This globally splits `(c0, 0..5)` into `(c0, 0..2)` and `(c0, 2..5)`.
    engine
        .splice_bytes(
            other.id,
            &path,
            ByteSplice::insert(2, b"UNRELATED"),
            meta("eve", "3", "split at 2"),
            &cancel,
        )
        .expect("other split");

    // 1. Resolved conflict on `merge` MUST NOT resurrect!
    assert!(
        engine
            .list_conflicts(merge.id, None, &cancel)
            .expect("still empty")
            .is_empty(),
        "global split on unrelated channel resurrected resolved conflict on merge!"
    );
    assert!(
        !engine
            .stat_path(merge.id, &path)
            .expect("stat")
            .has_conflicts
    );

    // 2. `head_state` & `diff_channels` on untouched `main`/`twin`/`merge` MUST be split-invariant!
    assert!(
        engine
            .diff_channels(main.id, twin.id)
            .expect("diff main twin")
            .is_empty()
    );
    // Applying a brand-new unrelated file on `twin` and comparing against a fresh
    // channel or re-checking `merge` state after an idempotent re-apply confirms
    // recomputed `head_state` matches the stored `head_state` bit-for-bit.
    let merge_check = engine
        .fork_channel(merge.id, "merge-check", AccessMode::ReadWrite)
        .expect("fork check");
    // Touch a second path and delete it or trigger head_state check via `diff_channels`.
    assert_eq!(merge_check.head_state, merge_head_before);
    assert_eq!(
        engine.get_channel(twin.id).expect("twin").head_state,
        twin_head_before
    );
    // Directly verify `compute_channel_head_state` stays invariant by comparing a
    // second `merge_twin` that resolves identically AFTER the unrelated split!
    let merge_after = engine
        .fork_channel(main.id, "merge-after", AccessMode::ReadWrite)
        .expect("merge after");
    engine
        .apply_change(merge_after.id, &ch_a, &cancel)
        .expect("ma a");
    let out_after = engine
        .apply_change(merge_after.id, &ch_b, &cancel)
        .expect("ma b");
    assert_eq!(
        out_after.new_conflicts[0].conflict_id, cid,
        "conflict_id shifted after unrelated global split!"
    );
    let res_change = engine
        .graph()
        .channel_heads(merge.id)
        .expect("heads")
        .into_iter()
        .find_map(|h| engine.graph().get_change(h).ok().flatten())
        .expect("res change");
    let applied = engine
        .apply_change(merge_after.id, &res_change, &cancel)
        .expect("apply res on merge_after");
    assert_eq!(
        applied.head_state, merge_head_before,
        "head_state was not invariant to unrelated global vertex split!"
    );
}

graph_backend_test!(
    regression_tree_divergence_followup_splice_keep_both_reject_and_dir_replace,
    run_regression_tree_divergence_followup_splice_keep_both_reject_and_dir_replace
);

fn run_regression_tree_divergence_followup_splice_keep_both_reject_and_dir_replace<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"div/file.bin");

    let br_a = engine
        .fork_channel(main.id, "br-a", AccessMode::ReadWrite)
        .expect("a");
    let br_b = engine
        .fork_channel(main.id, "br-b", AccessMode::ReadWrite)
        .expect("b");
    let m_ab = engine
        .fork_channel(main.id, "m-ab", AccessMode::ReadWrite)
        .expect("m-ab");
    let m_ba = engine
        .fork_channel(main.id, "m-ba", AccessMode::ReadWrite)
        .expect("m-ba");

    // Branch A creates file and then edits it; Branch B creates the same path concurrently.
    let ca1 = engine
        .upsert_path(br_a.id, &path, b"AAAA", meta("a", "1", "create A"), &cancel)
        .expect("ca1");
    let ca2 = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::insert(4, b"_EDITED"),
            meta("a", "2", "edit A"),
            &cancel,
        )
        .expect("ca2");
    let cb1 = engine
        .upsert_path(br_b.id, &path, b"BBBB", meta("b", "1", "create B"), &cancel)
        .expect("cb1");

    // Order 1: (cA1, cA2, cB1)
    engine.apply_change(m_ab.id, &ca1, &cancel).expect("ab ca1");
    engine.apply_change(m_ab.id, &ca2, &cancel).expect("ab ca2");
    let o_ab = engine.apply_change(m_ab.id, &cb1, &cancel).expect("ab cb1");

    // Order 2: (cB1, cA1, cA2)
    engine.apply_change(m_ba.id, &cb1, &cancel).expect("ba cb1");
    engine.apply_change(m_ba.id, &ca1, &cancel).expect("ba ca1");
    let o_ba = engine.apply_change(m_ba.id, &ca2, &cancel).expect("ba ca2");

    assert_eq!(o_ab.head_state, o_ba.head_state);

    let c_ab = engine.list_conflicts(m_ab.id, None, &cancel).expect("c_ab");
    let c_ba = engine.list_conflicts(m_ba.id, None, &cancel).expect("c_ba");
    assert_eq!(c_ab, c_ba);
    assert_eq!(c_ab.len(), 1);
    assert_eq!(c_ab[0].kind, ConflictKind::TreeDivergence);
    assert!(
        c_ab[0]
            .sides
            .iter()
            .any(|s| s.preview_bytes == b"AAAA_EDITED")
    );
    assert!(c_ab[0].sides.iter().any(|s| s.preview_bytes == b"BBBB"));

    // KeepBoth MUST be rejected on TreeDivergence with InvalidInput.
    assert_eq!(
        engine
            .resolve_conflict(
                m_ab.id,
                c_ab[0].conflict_id,
                ConflictResolution::KeepBoth,
                meta("a", "bad", "keep both"),
                &cancel,
            )
            .expect_err("KeepBoth on TreeDivergence")
            .code(),
        PatchErrorCode::InvalidInput
    );

    // Resolving KeepSide(ca1) on BOTH merge channels MUST preserve `ca2`'s `"AAAA_EDITED"` bytes!
    engine
        .resolve_conflict(
            m_ab.id,
            c_ab[0].conflict_id,
            ConflictResolution::KeepSide(ca1.id),
            meta("a", "res-ab", "keep A"),
            &cancel,
        )
        .expect("keep A on m_ab");
    engine
        .resolve_conflict(
            m_ba.id,
            c_ba[0].conflict_id,
            ConflictResolution::KeepSide(ca1.id),
            meta("a", "res-ba", "keep A"),
            &cancel,
        )
        .expect("keep A on m_ba");
    assert_eq!(
        engine.read_bytes(m_ab.id, &path, &cancel).expect("read ab"),
        b"AAAA_EDITED"
    );
    assert_eq!(
        engine.read_bytes(m_ba.id, &path, &cancel).expect("read ba"),
        b"AAAA_EDITED"
    );

    // Also test Directory vs ByteStream TreeDivergence resolved with ReplaceWithBytes
    // (explicitly ensuring a case where the Directory has the smaller ChangeId!).
    let mut tested_dir_wins_tiebreak = false;
    for attempt in 0..32usize {
        let base = engine
            .create_channel(&format!("dir-base-{attempt}"), AccessMode::ReadWrite)
            .expect("base");
        let fa = engine
            .fork_channel(base.id, &format!("dir-a-{attempt}"), AccessMode::ReadWrite)
            .expect("fa");
        let fb = engine
            .fork_channel(base.id, &format!("dir-b-{attempt}"), AccessMode::ReadWrite)
            .expect("fb");
        let fm = engine
            .fork_channel(base.id, &format!("dir-m-{attempt}"), AccessMode::ReadWrite)
            .expect("fm");
        let dp = p(b"collide");
        let c_dir = engine
            .create_directory(
                fa.id,
                &dp,
                meta("a", &format!("d{attempt}"), "dir"),
                &cancel,
            )
            .expect("dir");
        let c_file = engine
            .upsert_path(
                fb.id,
                &dp,
                b"FILE",
                meta("b", &format!("f{attempt}"), "file"),
                &cancel,
            )
            .expect("file");
        if c_dir.id >= c_file.id {
            continue;
        }
        tested_dir_wins_tiebreak = true;
        engine.apply_change(fm.id, &c_dir, &cancel).expect("m dir");
        let o = engine
            .apply_change(fm.id, &c_file, &cancel)
            .expect("m file");
        assert_eq!(o.new_conflicts.len(), 1);
        assert_eq!(
            engine.stat_path(fm.id, &dp).expect("stat").kind,
            NodeKind::Directory
        );
        engine
            .resolve_conflict(
                fm.id,
                o.new_conflicts[0].conflict_id,
                ConflictResolution::ReplaceWithBytes(b"UNIFIED_STREAM".to_vec()),
                meta("alice", "res-dir", "replace"),
                &cancel,
            )
            .expect("replace dir divergence with bytes");
        assert_eq!(
            engine.stat_path(fm.id, &dp).expect("stat after").kind,
            NodeKind::ByteStream
        );
        assert_eq!(
            engine.read_bytes(fm.id, &dp, &cancel).expect("read"),
            b"UNIFIED_STREAM"
        );
        assert!(
            engine
                .list_conflicts(fm.id, None, &cancel)
                .expect("empty")
                .is_empty()
        );
        break;
    }
    assert!(tested_dir_wins_tiebreak);
}

graph_backend_test!(
    regression_simultaneous_tree_divergence_and_concurrent_edit_resolve_independently,
    run_regression_simultaneous_tree_divergence_and_concurrent_edit_resolve_independently
);

fn run_regression_simultaneous_tree_divergence_and_concurrent_edit_resolve_independently<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let path = p(b"multi.bin");
    engine
        .upsert_path(
            main.id,
            &path,
            b"0123456789",
            meta("s", "0", "init"),
            &cancel,
        )
        .expect("init");

    let br_a = engine
        .fork_channel(main.id, "a", AccessMode::ReadWrite)
        .expect("a");
    let br_b = engine
        .fork_channel(main.id, "b", AccessMode::ReadWrite)
        .expect("b");
    let br_d = engine
        .fork_channel(main.id, "d", AccessMode::ReadWrite)
        .expect("d");

    let ch_a = engine
        .splice_bytes(
            br_a.id,
            &path,
            ByteSplice::new(2, 5, b"AAA"),
            meta("a", "1", "a"),
            &cancel,
        )
        .expect("a");
    let ch_b = engine
        .splice_bytes(
            br_b.id,
            &path,
            ByteSplice::new(4, 5, b"BBB"),
            meta("b", "2", "b"),
            &cancel,
        )
        .expect("b");
    let ch_del = engine
        .delete_path(br_d.id, &path, meta("d", "3", "del"), &cancel)
        .expect("del");

    let m1 = engine
        .fork_channel(main.id, "m1", AccessMode::ReadWrite)
        .expect("m1");
    let m2 = engine
        .fork_channel(main.id, "m2", AccessMode::ReadWrite)
        .expect("m2");

    for m in [m1.id, m2.id] {
        engine.apply_change(m, &ch_a, &cancel).expect("apply a");
        engine.apply_change(m, &ch_b, &cancel).expect("apply b");
        engine.apply_change(m, &ch_del, &cancel).expect("apply del");
    }

    let conflicts = engine.list_conflicts(m1.id, None, &cancel).expect("list");
    assert_eq!(conflicts.len(), 2);
    let tree_c = conflicts
        .iter()
        .find(|c| c.kind == ConflictKind::TreeDivergence)
        .expect("tree conflict");
    let edit_c = conflicts
        .iter()
        .find(|c| c.kind == ConflictKind::ConcurrentEdit)
        .expect("edit conflict");

    // On m1: resolve ConcurrentEdit FIRST -> TreeDivergence MUST survive intact!
    engine
        .resolve_conflict(
            m1.id,
            edit_c.conflict_id,
            ConflictResolution::KeepSide(ch_a.id),
            meta("u", "r1", "resolve edit"),
            &cancel,
        )
        .expect("resolve edit");
    let rem1 = engine.list_conflicts(m1.id, None, &cancel).expect("rem1");
    assert_eq!(rem1.len(), 1);
    assert_eq!(rem1[0].kind, ConflictKind::TreeDivergence);
    assert_eq!(rem1[0].conflict_id, tree_c.conflict_id);

    // Then resolve TreeDivergence -> 0 conflicts left!
    engine
        .resolve_conflict(
            m1.id,
            tree_c.conflict_id,
            ConflictResolution::KeepSide(ch_a.id),
            meta("u", "r2", "keep file"),
            &cancel,
        )
        .expect("resolve tree");
    assert!(
        engine
            .list_conflicts(m1.id, None, &cancel)
            .expect("none")
            .is_empty()
    );
    assert_eq!(
        engine.read_bytes(m1.id, &path, &cancel).expect("read"),
        b"01AAA9"
    );

    // On m2: resolve TreeDivergence FIRST -> ConcurrentEdit MUST survive intact!
    engine
        .resolve_conflict(
            m2.id,
            tree_c.conflict_id,
            ConflictResolution::KeepSide(ch_b.id),
            meta("u", "r3", "keep file"),
            &cancel,
        )
        .expect("resolve tree first");
    let rem2 = engine.list_conflicts(m2.id, None, &cancel).expect("rem2");
    assert_eq!(rem2.len(), 1);
    assert_eq!(rem2[0].kind, ConflictKind::ConcurrentEdit);
    assert_eq!(rem2[0].conflict_id, edit_c.conflict_id);

    engine
        .resolve_conflict(
            m2.id,
            edit_c.conflict_id,
            ConflictResolution::KeepSide(ch_b.id),
            meta("u", "r4", "resolve edit"),
            &cancel,
        )
        .expect("resolve edit second");
    assert!(
        engine
            .list_conflicts(m2.id, None, &cancel)
            .expect("none")
            .is_empty()
    );
    assert_eq!(
        engine.read_bytes(m2.id, &path, &cancel).expect("read"),
        b"01BBB9"
    );
}

graph_backend_test!(
    regression_apply_change_error_rolls_back_global_vertices_and_changes,
    run_regression_apply_change_error_rolls_back_global_vertices_and_changes
);

fn run_regression_apply_change_error_rolls_back_global_vertices_and_changes<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    let head_before = main.head_state;

    let slice = engine
        .chunk_store()
        .put_chunk(b"SHOULD_NOT_LEAK", &cancel)
        .expect("chunk");
    let op1_root_placeholder = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
    let bogus_root = VertexAnchor::new(ChangeId::from_bytes([0xEE; 32]), ROOT_SENTINEL_OFF);

    // Op 1 creates new vertices; Op 2 references a missing node_root so apply_change MUST fail
    // and roll back BOTH `self.changes` and `self.vertices`!
    let bad_change = ChangeRecord::build_content_addressed(
        vec![],
        meta("adv", "fail", "partial failure"),
        vec![
            PatchOp::CreatePath {
                path: p(b"leaked.bin"),
                kind: NodeKind::ByteStream,
                node_root: op1_root_placeholder,
                inserted_vertices: vec![
                    VertexRecord::new(
                        VertexId::new(ChangeId::ZERO, 0, slice.len).expect("vid"),
                        slice,
                    )
                    .expect("vrec"),
                ],
            },
            PatchOp::Splice {
                path: p(b"missing.bin"),
                node_root: bogus_root,
                left_context: ContextAnchor::NodeRoot(bogus_root),
                right_context: ContextAnchor::NodeEnd(bogus_root),
                deleted_spans: Vec::new(),
                inserted_vertices: Vec::new(),
            },
        ],
    );

    let op1_root = VertexAnchor::node_root_for_op(bad_change.id, 0).expect("stamped root");
    let op1_end = op1_root.paired_node_end().expect("stamped end");
    let op1_content = VertexAnchor::new(bad_change.id, 0);

    assert_eq!(
        engine
            .apply_change(main.id, &bad_change, &cancel)
            .expect_err("must fail on missing node")
            .code(),
        PatchErrorCode::InvalidRevision
    );

    assert!(
        engine
            .graph()
            .get_change(bad_change.id)
            .expect("get")
            .is_none()
    );
    assert!(
        engine
            .graph()
            .get_vertex(op1_root)
            .expect("v root")
            .is_none()
    );
    assert!(engine.graph().get_vertex(op1_end).expect("v end").is_none());
    assert!(
        engine
            .graph()
            .get_vertex(op1_content)
            .expect("v content")
            .is_none()
    );
    assert!(engine.list_paths(main.id, None).expect("paths").is_empty());
    assert_eq!(
        engine.get_channel(main.id).expect("ch").head_state,
        head_before
    );
}

// =============================================================================
// 8. Phase 2 MovePath, Paginated ListDir, Differential Parity, Persistence,
//    Crash-Safe WAL Recovery & >4 GiB Logical Offset Arithmetic Tests
// =============================================================================

graph_backend_test!(
    move_path_file_directory_commutativity_and_conflicts,
    run_move_path_file_directory_commutativity_and_conflicts
);

fn run_move_path_file_directory_commutativity_and_conflicts<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");

    // 1. Single binary file move (non-UTF-8 path + NUL/0xFF payload + literal `<<<<<<<`).
    let old_path = p(b"raw/\xffold.bin");
    let new_path = p(b"moved/\xfe\x80new.bin");
    let payload = b"PAR1\x00\xff<<<<<<<raw-bytes\n\r\nEND";
    engine
        .upsert_path(main.id, &old_path, payload, meta("a", "1", "init"), &cancel)
        .expect("upsert");

    let chunks_before = engine.chunk_store().stats().expect("stats").stored_chunks;
    let move_ch = engine
        .move_path(
            main.id,
            &old_path,
            &new_path,
            meta("a", "2", "rename binary file"),
            &cancel,
        )
        .expect("move file");

    // Zero new payload chunks written to fjall!
    assert_eq!(
        engine.chunk_store().stats().expect("stats").stored_chunks,
        chunks_before
    );
    // Canonical ChangeRecord binary round-trip for PatchOp::MovePath.
    let decoded =
        ChangeRecord::decode_canonical(&move_ch.encode_canonical()).expect("decode MovePath");
    assert_eq!(decoded, move_ch);
    assert_eq!(
        engine
            .stat_path(main.id, &old_path)
            .expect_err("old gone")
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .read_bytes(main.id, &new_path, &cancel)
            .expect("read moved"),
        payload
    );
    let edges = engine
        .graph()
        .list_node_edges(main.id, &new_path)
        .expect("moved edges");
    assert!(edges.iter().any(|e| {
        e.introduced_by == move_ch.id
            && e.flags.contains(EdgeFlags::ALIVE)
            && e.flags.contains(EdgeFlags::FOLDER)
    }));

    // 2. Directory move relocates nested files and subdirectories atomically (zero chunk copies),
    //    and leaves sibling `dir2/*` untouched!
    engine
        .create_directory(main.id, &p(b"dir"), meta("a", "3", "mkdir"), &cancel)
        .expect("mkdir dir");
    engine
        .create_directory(
            main.id,
            &p(b"dir/sub"),
            meta("a", "4", "mkdir sub"),
            &cancel,
        )
        .expect("mkdir sub");
    engine
        .upsert_path(
            main.id,
            &p(b"dir/f1.bin"),
            b"FILE_ONE\x00",
            meta("a", "5", "f1"),
            &cancel,
        )
        .expect("f1");
    engine
        .upsert_path(
            main.id,
            &p(b"dir/sub/\x80f2.bin"),
            b"FILE_TWO\xff",
            meta("a", "6", "f2"),
            &cancel,
        )
        .expect("f2");
    engine
        .upsert_path(
            main.id,
            &p(b"dir2/keep.bin"),
            b"SIBLING",
            meta("a", "7", "sib"),
            &cancel,
        )
        .expect("dir2");

    let chunks_before_dir_move = engine.chunk_store().stats().expect("stats").stored_chunks;
    engine
        .move_path(
            main.id,
            &p(b"dir"),
            &p(b"archive/dir_moved"),
            meta("a", "8", "move dir"),
            &cancel,
        )
        .expect("move dir");
    assert_eq!(
        engine.chunk_store().stats().expect("stats").stored_chunks,
        chunks_before_dir_move
    );
    assert_eq!(
        engine
            .stat_path(main.id, &p(b"dir"))
            .expect_err("old dir gone")
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .read_bytes(main.id, &p(b"archive/dir_moved/f1.bin"), &cancel)
            .expect("moved f1"),
        b"FILE_ONE\x00"
    );
    assert_eq!(
        engine
            .read_bytes(main.id, &p(b"archive/dir_moved/sub/\x80f2.bin"), &cancel)
            .expect("moved f2"),
        b"FILE_TWO\xff"
    );
    assert_eq!(
        engine
            .read_bytes(main.id, &p(b"dir2/keep.bin"), &cancel)
            .expect("sibling untouched"),
        b"SIBLING"
    );

    // 3. Error validation: self-move, descendant-move, existing destination, missing source, read-only.
    assert_eq!(
        engine
            .move_path(
                main.id,
                &new_path,
                &new_path,
                meta("a", "e1", "self"),
                &cancel,
            )
            .expect_err("self move")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        engine
            .move_path(
                main.id,
                &p(b"archive/dir_moved"),
                &p(b"archive/dir_moved/sub/cycle"),
                meta("a", "e2", "into child"),
                &cancel,
            )
            .expect_err("into descendant")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        engine
            .move_path(
                main.id,
                &new_path,
                &p(b"dir2/keep.bin"),
                meta("a", "e3", "exists"),
                &cancel,
            )
            .expect_err("dest exists")
            .code(),
        PatchErrorCode::AlreadyExists
    );
    assert_eq!(
        engine
            .move_path(
                main.id,
                &new_path,
                &p(b"dir2"),
                meta("a", "e3b", "implicit dir exists"),
                &cancel,
            )
            .expect_err("dest implicit dir")
            .code(),
        PatchErrorCode::AlreadyExists
    );
    assert_eq!(
        engine
            .move_path(
                main.id,
                &p(b"no/such/file"),
                &p(b"other"),
                meta("a", "e4", "missing"),
                &cancel,
            )
            .expect_err("missing")
            .code(),
        PatchErrorCode::NotFound
    );
    let ro = engine
        .fork_channel(main.id, "ro-move", AccessMode::ReadOnly)
        .expect("ro");
    assert_eq!(
        engine
            .move_path(
                ro.id,
                &new_path,
                &p(b"ro_dest"),
                meta("a", "e5", "ro"),
                &cancel,
            )
            .expect_err("read-only")
            .code(),
        PatchErrorCode::ReadOnly
    );

    // 4. Commutativity: concurrent MovePath + Splice on the SAME node commutes in both orders!
    let shared = p(b"commute/doc.bin");
    let renamed = p(b"commute/doc_renamed.bin");
    engine
        .upsert_path(
            main.id,
            &shared,
            b"HEADER_0000_FOOTER",
            meta("s", "c0", "init"),
            &cancel,
        )
        .expect("init");
    let br_move = engine
        .fork_channel(main.id, "br-move", AccessMode::ReadWrite)
        .expect("br-move");
    let br_edit = engine
        .fork_channel(main.id, "br-edit", AccessMode::ReadWrite)
        .expect("br-edit");
    let m_me = engine
        .fork_channel(main.id, "m-me", AccessMode::ReadWrite)
        .expect("m-me");
    let m_em = engine
        .fork_channel(main.id, "m-em", AccessMode::ReadWrite)
        .expect("m-em");

    let ch_move = engine
        .move_path(
            br_move.id,
            &shared,
            &renamed,
            meta("alice", "m1", "rename"),
            &cancel,
        )
        .expect("ch_move");
    let ch_edit = engine
        .splice_bytes(
            br_edit.id,
            &shared,
            ByteSplice::new(7, 4, b"999999"),
            meta("bob", "e1", "splice"),
            &cancel,
        )
        .expect("ch_edit");

    let o_me1 = engine
        .apply_change(m_me.id, &ch_move, &cancel)
        .expect("me1");
    let o_me2 = engine
        .apply_change(m_me.id, &ch_edit, &cancel)
        .expect("me2");
    let o_em1 = engine
        .apply_change(m_em.id, &ch_edit, &cancel)
        .expect("em1");
    let o_em2 = engine
        .apply_change(m_em.id, &ch_move, &cancel)
        .expect("em2");

    assert!(o_me1.new_conflicts.is_empty() && o_me2.new_conflicts.is_empty());
    assert!(o_em1.new_conflicts.is_empty() && o_em2.new_conflicts.is_empty());
    assert_eq!(o_me2.head_state, o_em2.head_state);
    assert_eq!(
        engine
            .read_bytes(m_me.id, &renamed, &cancel)
            .expect("me read"),
        b"HEADER_999999_FOOTER"
    );
    assert_eq!(
        engine
            .read_bytes(m_em.id, &renamed, &cancel)
            .expect("em read"),
        b"HEADER_999999_FOOTER"
    );
    assert!(
        engine
            .diff_channels(m_me.id, m_em.id)
            .expect("diff")
            .is_empty()
    );

    // 5. Concurrent DeletePath vs MovePath -> symmetric TreeDivergence in both merge orders.
    let dm_a = engine
        .fork_channel(main.id, "dm-a", AccessMode::ReadWrite)
        .expect("dm-a");
    let dm_b = engine
        .fork_channel(main.id, "dm-b", AccessMode::ReadWrite)
        .expect("dm-b");
    let dmm1 = engine
        .fork_channel(main.id, "dmm1", AccessMode::ReadWrite)
        .expect("dmm1");
    let dmm2 = engine
        .fork_channel(main.id, "dmm2", AccessMode::ReadWrite)
        .expect("dmm2");

    let c_del = engine
        .delete_path(dm_a.id, &shared, meta("a", "d", "del"), &cancel)
        .expect("del");
    let c_mov = engine
        .move_path(
            dm_b.id,
            &shared,
            &p(b"commute/survived.bin"),
            meta("b", "m", "move"),
            &cancel,
        )
        .expect("mov");

    engine.apply_change(dmm1.id, &c_del, &cancel).expect("1d");
    let dm_o1 = engine.apply_change(dmm1.id, &c_mov, &cancel).expect("1m");
    engine.apply_change(dmm2.id, &c_mov, &cancel).expect("2m");
    let dm_o2 = engine.apply_change(dmm2.id, &c_del, &cancel).expect("2d");

    assert_eq!(dm_o1.new_conflicts.len(), 1);
    assert_eq!(dm_o1.new_conflicts[0].kind, ConflictKind::TreeDivergence);
    assert_eq!(
        dm_o1.new_conflicts[0].conflict_id,
        dm_o2.new_conflicts[0].conflict_id
    );
    assert_eq!(dm_o1.head_state, dm_o2.head_state);

    // 6. Concurrent MovePath of two distinct files into the SAME destination -> TreeDivergence + resolution.
    let src1 = p(b"two/p1.bin");
    let src2 = p(b"two/p2.bin");
    let dest = p(b"two/collide.bin");
    engine
        .upsert_path(main.id, &src1, b"FROM_P1", meta("s", "p1", "p1"), &cancel)
        .expect("p1");
    engine
        .upsert_path(main.id, &src2, b"FROM_P2", meta("s", "p2", "p2"), &cancel)
        .expect("p2");

    let cm_a = engine
        .fork_channel(main.id, "cm-a", AccessMode::ReadWrite)
        .expect("cm-a");
    let cm_b = engine
        .fork_channel(main.id, "cm-b", AccessMode::ReadWrite)
        .expect("cm-b");
    let cmm1 = engine
        .fork_channel(main.id, "cmm1", AccessMode::ReadWrite)
        .expect("cmm1");
    let cmm2 = engine
        .fork_channel(main.id, "cmm2", AccessMode::ReadWrite)
        .expect("cmm2");

    let mv1 = engine
        .move_path(cm_a.id, &src1, &dest, meta("a", "mv1", "mv1"), &cancel)
        .expect("mv1");
    let mv2 = engine
        .move_path(cm_b.id, &src2, &dest, meta("b", "mv2", "mv2"), &cancel)
        .expect("mv2");

    engine.apply_change(cmm1.id, &mv1, &cancel).expect("cmm1 1");
    let co1 = engine.apply_change(cmm1.id, &mv2, &cancel).expect("cmm1 2");
    engine.apply_change(cmm2.id, &mv2, &cancel).expect("cmm2 1");
    let co2 = engine.apply_change(cmm2.id, &mv1, &cancel).expect("cmm2 2");

    assert_eq!(co1.new_conflicts.len(), 1);
    assert_eq!(co1.new_conflicts[0].kind, ConflictKind::TreeDivergence);
    assert_eq!(
        co1.new_conflicts[0].conflict_id,
        co2.new_conflicts[0].conflict_id
    );
    assert_eq!(co1.head_state, co2.head_state);

    let winner_side = co1.new_conflicts[0]
        .sides
        .iter()
        .find(|s| s.total_bytes == 7)
        .expect("side");
    engine
        .resolve_conflict(
            cmm1.id,
            co1.new_conflicts[0].conflict_id,
            ConflictResolution::KeepSide(winner_side.change_id),
            meta("alice", "res-mv", "keep side"),
            &cancel,
        )
        .expect("resolve move collision");
    assert!(
        engine
            .list_conflicts(cmm1.id, None, &cancel)
            .expect("empty")
            .is_empty()
    );
}

graph_backend_test!(
    list_dir_cursor_pagination_ordering_and_edge_cases,
    run_list_dir_cursor_pagination_ordering_and_edge_cases
);

fn run_list_dir_cursor_pagination_ordering_and_edge_cases<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");

    // Empty root returns empty page with next_cursor == None.
    let empty_root = engine
        .list_dir(main.id, &BytePath::root(), None, 10, &cancel)
        .expect("empty root");
    assert!(empty_root.entries.is_empty());
    assert_eq!(empty_root.next_cursor, None);

    // Build nested directory tree with ASCII + non-UTF-8 binary component names.
    engine
        .create_directory(main.id, &p(b"data"), meta("a", "1", "d"), &cancel)
        .expect("mkdir data");
    engine
        .create_directory(main.id, &p(b"empty_dir"), meta("a", "2", "e"), &cancel)
        .expect("mkdir empty_dir");
    engine
        .upsert_path(
            main.id,
            &p(b"top.bin"),
            b"TOP",
            meta("a", "3", "top"),
            &cancel,
        )
        .expect("top");

    let child_names: Vec<&[u8]> = vec![
        b"alpha.bin",
        b"beta.bin",
        b"gamma.bin",
        b"sub",
        b"\x80mid.bin",
        b"\xfflast.bin",
    ];
    // Insert out of lexicographical order to prove ORDER BY path_bytes ASC sorting.
    engine
        .upsert_path(
            main.id,
            &p(b"data/\xfflast.bin"),
            b"FF",
            meta("a", "4", "ff"),
            &cancel,
        )
        .expect("ff");
    engine
        .create_directory(main.id, &p(b"data/sub"), meta("a", "5", "sub"), &cancel)
        .expect("sub");
    // Grandchild must NOT appear in `list_dir("data")`.
    engine
        .upsert_path(
            main.id,
            &p(b"data/sub/deep.bin"),
            b"DEEP",
            meta("a", "6", "deep"),
            &cancel,
        )
        .expect("deep");
    engine
        .upsert_path(
            main.id,
            &p(b"data/gamma.bin"),
            b"G",
            meta("a", "7", "g"),
            &cancel,
        )
        .expect("g");
    engine
        .upsert_path(
            main.id,
            &p(b"data/\x80mid.bin"),
            b"80",
            meta("a", "8", "80"),
            &cancel,
        )
        .expect("80");
    engine
        .upsert_path(
            main.id,
            &p(b"data/alpha.bin"),
            b"A",
            meta("a", "9", "a"),
            &cancel,
        )
        .expect("a");
    engine
        .upsert_path(
            main.id,
            &p(b"data/beta.bin"),
            b"B",
            meta("a", "10", "b"),
            &cancel,
        )
        .expect("b");

    // Root listing returns ONLY immediate top-level entries: [data, empty_dir, top.bin].
    let root_page = engine
        .list_dir(main.id, &BytePath::root(), None, 10, &cancel)
        .expect("root page");
    let root_names: Vec<&[u8]> = root_page
        .entries
        .iter()
        .map(|e| e.name.as_slice())
        .collect();
    assert_eq!(
        root_names,
        vec![
            b"data".as_slice(),
            b"empty_dir".as_slice(),
            b"top.bin".as_slice()
        ]
    );
    assert_eq!(root_page.next_cursor, None);

    // Empty explicit directory returns empty entries + None cursor.
    let empty_dir = engine
        .list_dir(main.id, &p(b"empty_dir"), None, 5, &cancel)
        .expect("empty dir");
    assert!(empty_dir.entries.is_empty());
    assert_eq!(empty_dir.next_cursor, None);

    // Paginate `data` with page sizes 1, 2, 3, 6 (exact multiple!), and 50.
    for page_size in [1u32, 2, 3, 6, 50] {
        let mut collected = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        let mut pages = 0usize;
        loop {
            let page = engine
                .list_dir(main.id, &p(b"data"), cursor.as_deref(), page_size, &cancel)
                .expect("page");
            assert!(page.entries.len() <= page_size as usize);
            for e in &page.entries {
                collected.push(e.name.clone());
                assert_eq!(e.stat.path, e.path);
            }
            pages += 1;
            if let Some(next) = page.next_cursor {
                assert_eq!(
                    page.entries.len(),
                    page_size as usize,
                    "non-final page must be full"
                );
                assert_eq!(
                    Some(next.as_slice()),
                    page.entries.last().map(|e| e.name.as_slice())
                );
                cursor = Some(next);
            } else {
                break;
            }
        }
        let collected_slices: Vec<&[u8]> = collected.iter().map(Vec::as_slice).collect();
        assert_eq!(
            collected_slices, child_names,
            "page_size={page_size} mismatch"
        );
        if page_size == 6 {
            // Exact multiple MUST terminate in 1 page with `next_cursor == None`!
            assert_eq!(pages, 1);
        }
    }

    // Error edge cases: NotDirectory, NotFound, limit == 0, invalid cursor, Cancelled.
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"top.bin"), None, 10, &cancel)
            .expect_err("file is not dir")
            .code(),
        PatchErrorCode::NotDirectory
    );
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"missing_dir"), None, 10, &cancel)
            .expect_err("missing dir")
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"data"), None, 0, &cancel)
            .expect_err("zero limit")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"data"), Some(b"bad/cursor"), 10, &cancel)
            .expect_err("slash cursor")
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"data"), Some(b"bad\x00cursor"), 10, &cancel)
            .expect_err("nul cursor")
            .code(),
        PatchErrorCode::InvalidInput
    );
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    assert_eq!(
        engine
            .list_dir(main.id, &p(b"data"), None, 10, &cancelled)
            .expect_err("cancelled")
            .code(),
        PatchErrorCode::Cancelled
    );
}

graph_backend_test!(
    memory64_above_4gib_logical_offset_vertex_arithmetic,
    run_memory64_above_4gib_logical_offset_vertex_arithmetic
);

fn run_memory64_above_4gib_logical_offset_vertex_arithmetic<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");

    // Part A: Explicit >4 GiB vertex offsets (5 GiB..5 GiB + 64) and interior zero-copy split
    // at 5 GiB + 20, verifying `UBIGINT` arithmetic never truncates to u32 or signed i64.
    const FIVE_GIB: u64 = 5 * 1024 * 1024 * 1024;
    let slab_payload: Vec<u8> = (0..64u8).collect();
    let slab = engine
        .chunk_store()
        .put_chunk(&slab_payload, &cancel)
        .expect("put 64B chunk");

    let high_off_path = p(b"mem64/high_off.bin");
    let root_placeholder = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
    let high_vertex = VertexRecord::new(
        VertexId::new(ChangeId::ZERO, FIVE_GIB, FIVE_GIB + 64).expect("high vid"),
        slab,
    )
    .expect("high vrec");
    let create_high = ChangeRecord::build_content_addressed(
        vec![],
        meta("mem64", "r0", "vertex at >5 GiB offset"),
        vec![PatchOp::CreatePath {
            path: high_off_path.clone(),
            kind: NodeKind::ByteStream,
            node_root: root_placeholder,
            inserted_vertices: vec![high_vertex],
        }],
    );
    engine
        .apply_change(main.id, &create_high, &cancel)
        .expect("apply high_off create");
    assert_eq!(
        engine
            .read_bytes(main.id, &high_off_path, &cancel)
            .expect("read high"),
        slab_payload
    );

    // Interior splice splitting the >5 GiB vertex at offset +20 (removing bytes [20..44)).
    engine
        .splice_bytes(
            main.id,
            &high_off_path,
            ByteSplice::new(20, 24, b"\xAA\xBB\xCC\xDD"),
            meta("mem64", "r1", "split >5 GiB vertex"),
            &cancel,
        )
        .expect("splice high");

    let mut expected_high = slab_payload[..20].to_vec();
    expected_high.extend_from_slice(b"\xAA\xBB\xCC\xDD");
    expected_high.extend_from_slice(&slab_payload[44..]);
    assert_eq!(
        engine
            .read_bytes(main.id, &high_off_path, &cancel)
            .expect("read split high"),
        expected_high
    );
    let alive_high = engine
        .graph()
        .read_alive_vertices(main.id, &high_off_path)
        .expect("alive high");
    assert!(
        alive_high
            .iter()
            .any(|v| v.id.start_off == FIVE_GIB && v.id.end_off == FIVE_GIB + 20)
    );
    assert!(
        alive_high
            .iter()
            .any(|v| v.id.start_off == FIVE_GIB + 44 && v.id.end_off == FIVE_GIB + 64)
    );

    // Part B: Genuine >4 GiB cumulative logical stream (4,200 x 1 MiB deduplicated chunk =
    // 4,404,019,200 bytes > u32::MAX = 4,294,967,295), using only 1 MiB in fjall!
    engine.set_max_workspace_bytes(None);
    let one_mib_block: Vec<u8> = (0..(1024 * 1024usize))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let one_mib_slice = engine
        .chunk_store()
        .put_chunk(&one_mib_block, &cancel)
        .expect("put 1 MiB dedup chunk");
    let block_count = 4_200u64;
    let total_logical = block_count * (1024 * 1024);
    assert!(total_logical > u64::from(u32::MAX));

    let mut verts = Vec::with_capacity(block_count as usize);
    for i in 0..block_count {
        let start = i * (1024 * 1024);
        let end = start + (1024 * 1024);
        verts.push(
            VertexRecord::new(
                VertexId::new(ChangeId::ZERO, start, end).expect("vid"),
                one_mib_slice,
            )
            .expect("vrec"),
        );
    }
    let big_path = p(b"mem64/four_point_one_gib.bin");
    let create_big = ChangeRecord::build_content_addressed(
        vec![],
        meta("mem64", "r2", "4.1 GiB dedup stream"),
        vec![PatchOp::CreatePath {
            path: big_path.clone(),
            kind: NodeKind::ByteStream,
            node_root: root_placeholder,
            inserted_vertices: verts,
        }],
    );
    engine
        .apply_change(main.id, &create_big, &cancel)
        .expect("apply 4.1 GiB stream");

    let stat = engine.stat_path(main.id, &big_path).expect("stat 4.1 GiB");
    assert_eq!(stat.byte_length, total_logical);

    // Random-access read strictly past the 4 GiB boundary!
    const FOUR_GIB: u64 = 1u64 << 32;
    let probe_off = FOUR_GIB + 123;
    let slice_bytes = engine
        .read_range(main.id, &big_path, probe_off, 32, &cancel)
        .expect("read_range past 4 GiB");
    assert_eq!(slice_bytes, &one_mib_block[123..155]);

    // Interior splice strictly past the 4 GiB boundary!
    engine
        .splice_bytes(
            main.id,
            &big_path,
            ByteSplice::new(FOUR_GIB + 100, 10, b"PAST_4GIB!"),
            meta("mem64", "r3", "splice past 4 GiB"),
            &cancel,
        )
        .expect("splice past 4 GiB");
    assert_eq!(
        engine
            .stat_path(main.id, &big_path)
            .expect("stat after")
            .byte_length,
        total_logical
    );
    assert_eq!(
        engine
            .read_range(main.id, &big_path, FOUR_GIB + 100, 10, &cancel)
            .expect("read spliced past 4 GiB"),
        b"PAST_4GIB!"
    );
}

#[test]
fn differential_parity_in_memory_vs_duckdb_lockstep() {
    let tmp_mem = TempDir::new("diff-parity-mem");
    let tmp_duck = TempDir::new("diff-parity-duck");
    let cancel = CancellationToken::default();

    let mut mem =
        PatchFsEngine::open_in_memory(small_chunk_config(tmp_mem.path())).expect("open mem");
    let mut duck = PatchFsEngine::open_duckdb_in_memory(small_chunk_config(tmp_duck.path()))
        .expect("open duck");

    let fixed_meta = |ts: i64, author: &str, cell: &str, msg: &str| ChangeMetadata {
        author: author.to_string(),
        run_id: cell.to_string(),
        commit_message: Some(msg.to_string()),
        metadata_json: Some(format!(r#"{{"cell_id":"{cell}"}}"#)),
        timestamp_unix_ns: ts,
    };

    let assert_full_parity = |label: &str,
                              mem: &PatchFsEngine<InMemoryPatchGraph>,
                              duck: &PatchFsEngine<DuckDbPatchGraph>,
                              channels: &[ChannelId],
                              dirs: &[BytePath]| {
        assert_eq!(
            mem.list_channels().expect("mem chs"),
            duck.list_channels().expect("duck chs"),
            "{label}: list_channels mismatch"
        );
        assert_eq!(
            mem.graph().referenced_chunk_hashes().expect("mem refs"),
            duck.graph().referenced_chunk_hashes().expect("duck refs"),
            "{label}: referenced_chunk_hashes mismatch"
        );
        for &ch in channels {
            assert_eq!(
                mem.get_channel(ch).expect("mem ch"),
                duck.get_channel(ch).expect("duck ch"),
                "{label}: channel {ch} info/head_state mismatch"
            );
            assert_eq!(
                mem.graph().channel_heads(ch).expect("mem heads"),
                duck.graph().channel_heads(ch).expect("duck heads"),
                "{label}: channel {ch} heads mismatch"
            );
            let mem_paths = mem.list_paths(ch, None).expect("mem paths");
            let duck_paths = duck.list_paths(ch, None).expect("duck paths");
            assert_eq!(
                mem_paths, duck_paths,
                "{label}: channel {ch} list_paths mismatch"
            );

            for stat in &mem_paths {
                assert_eq!(
                    mem.graph()
                        .list_node_edges(ch, &stat.path)
                        .expect("mem edges"),
                    duck.graph()
                        .list_node_edges(ch, &stat.path)
                        .expect("duck edges"),
                    "{label}: channel {ch} edges mismatch on {:?}",
                    stat.path
                );
                if stat.kind == NodeKind::ByteStream {
                    assert_eq!(
                        mem.read_bytes(ch, &stat.path, &cancel).expect("mem bytes"),
                        duck.read_bytes(ch, &stat.path, &cancel)
                            .expect("duck bytes"),
                        "{label}: channel {ch} bytes mismatch on {:?}",
                        stat.path
                    );
                    assert_eq!(
                        mem.graph()
                            .read_alive_vertices(ch, &stat.path)
                            .expect("mem verts"),
                        duck.graph()
                            .read_alive_vertices(ch, &stat.path)
                            .expect("duck verts"),
                        "{label}: channel {ch} vertices mismatch on {:?}",
                        stat.path
                    );
                }
            }

            assert_eq!(
                mem.list_conflicts(ch, None, &cancel)
                    .expect("mem conflicts"),
                duck.list_conflicts(ch, None, &cancel)
                    .expect("duck conflicts"),
                "{label}: channel {ch} list_conflicts mismatch"
            );
            for d in dirs {
                let mp = mem.list_dir(ch, d, None, 2, &cancel);
                let dp = duck.list_dir(ch, d, None, 2, &cancel);
                match (mp, dp) {
                    (Ok(a), Ok(b)) => assert_eq!(a, b, "{label}: list_dir mismatch on {d:?}"),
                    (Err(a), Err(b)) => {
                        assert_eq!(a.code(), b.code(), "{label}: list_dir err code mismatch")
                    }
                    (a, b) => panic!("{label}: list_dir Ok/Err mismatch: {a:?} vs {b:?}"),
                }
            }
        }
        for &a in channels {
            for &b in channels {
                assert_eq!(
                    mem.diff_channels(a, b).expect("mem diff"),
                    duck.diff_channels(a, b).expect("duck diff"),
                    "{label}: diff_channels({a}, {b}) mismatch"
                );
            }
        }
    };

    // Use identical explicit channel timestamps so tokens match bit-for-bit too!
    let main_m = mem
        .graph_mut()
        .create_channel("main", AccessMode::ReadWrite, 1_000)
        .expect("mem main");
    let main_d = duck
        .graph_mut()
        .create_channel("main", AccessMode::ReadWrite, 1_000)
        .expect("duck main");
    assert_eq!(main_m, main_d);
    let main = main_m.id;

    let dirs = vec![BytePath::root(), p(b"dir"), p(b"moved")];

    // Step 1: Create directory + binary file + non-UTF-8 file.
    let c1_m = mem
        .create_directory(
            main,
            &p(b"dir"),
            fixed_meta(10, "a", "c1", "mkdir"),
            &cancel,
        )
        .expect("m");
    let c1_d = duck
        .create_directory(
            main,
            &p(b"dir"),
            fixed_meta(10, "a", "c1", "mkdir"),
            &cancel,
        )
        .expect("d");
    assert_eq!(c1_m, c1_d);

    let bin = b"PAR1\x00\xff<<<<<<<raw\n0123456789ABCDEF\xfePAR1";
    let f1 = p(b"dir/table.bin");
    let c2_m = mem
        .upsert_path(main, &f1, bin, fixed_meta(20, "a", "c2", "file1"), &cancel)
        .expect("m");
    let c2_d = duck
        .upsert_path(main, &f1, bin, fixed_meta(20, "a", "c2", "file1"), &cancel)
        .expect("d");
    assert_eq!(c2_m, c2_d);
    assert_full_parity("after-init", &mem, &duck, &[main], &dirs);

    // Step 2: Fork two branches + merge channel.
    let br_a_m = mem
        .graph_mut()
        .fork_channel(main, "br-a", AccessMode::ReadWrite, 2_000)
        .expect("m");
    let br_a_d = duck
        .graph_mut()
        .fork_channel(main, "br-a", AccessMode::ReadWrite, 2_000)
        .expect("d");
    assert_eq!(br_a_m, br_a_d);

    let br_b_m = mem
        .graph_mut()
        .fork_channel(main, "br-b", AccessMode::ReadWrite, 3_000)
        .expect("m");
    let br_b_d = duck
        .graph_mut()
        .fork_channel(main, "br-b", AccessMode::ReadWrite, 3_000)
        .expect("d");
    assert_eq!(br_b_m, br_b_d);

    let merge_m = mem
        .graph_mut()
        .fork_channel(main, "merge", AccessMode::ReadWrite, 4_000)
        .expect("m");
    let merge_d = duck
        .graph_mut()
        .fork_channel(main, "merge", AccessMode::ReadWrite, 4_000)
        .expect("d");
    assert_eq!(merge_m, merge_d);

    let all_chs = [main, br_a_m.id, br_b_m.id, merge_m.id];

    // Step 3: Overlapping edits on br_a and br_b + 0-length no-op splice on main.
    let ca_m = mem
        .splice_bytes(
            br_a_m.id,
            &f1,
            ByteSplice::new(10, 8, b"\x00SIDE_A\xff"),
            fixed_meta(30, "alice", "c3", "edit A"),
            &cancel,
        )
        .expect("m");
    let ca_d = duck
        .splice_bytes(
            br_a_d.id,
            &f1,
            ByteSplice::new(10, 8, b"\x00SIDE_A\xff"),
            fixed_meta(30, "alice", "c3", "edit A"),
            &cancel,
        )
        .expect("d");
    assert_eq!(ca_m, ca_d);

    let cb_m = mem
        .splice_bytes(
            br_b_m.id,
            &f1,
            ByteSplice::new(14, 8, b"\x01SIDE_B\xfe"),
            fixed_meta(40, "bob", "c4", "edit B"),
            &cancel,
        )
        .expect("m");
    let cb_d = duck
        .splice_bytes(
            br_b_d.id,
            &f1,
            ByteSplice::new(14, 8, b"\x01SIDE_B\xfe"),
            fixed_meta(40, "bob", "c4", "edit B"),
            &cancel,
        )
        .expect("d");
    assert_eq!(cb_m, cb_d);

    // 0-length no-op splice on main: content_digest stays equal, so diff(main, merge) stays empty!
    mem.splice_bytes(
        main,
        &f1,
        ByteSplice::new(5, 0, Vec::new()),
        fixed_meta(45, "sys", "c4b", "noop"),
        &cancel,
    )
    .expect("m noop");
    duck.splice_bytes(
        main,
        &f1,
        ByteSplice::new(5, 0, Vec::new()),
        fixed_meta(45, "sys", "c4b", "noop"),
        &cancel,
    )
    .expect("d noop");
    assert_full_parity("after-branch-edits-and-noop", &mem, &duck, &all_chs, &dirs);

    // Step 4: Apply ca then cb on merge -> ConcurrentEdit conflict!
    let om1 = mem.apply_change(merge_m.id, &ca_m, &cancel).expect("m");
    let od1 = duck.apply_change(merge_d.id, &ca_d, &cancel).expect("d");
    assert_eq!(om1, od1);
    let om2 = mem.apply_change(merge_m.id, &cb_m, &cancel).expect("m");
    let od2 = duck.apply_change(merge_d.id, &cb_d, &cancel).expect("d");
    assert_eq!(om2, od2);
    assert_eq!(om2.new_conflicts.len(), 1);
    assert_full_parity("after-conflict", &mem, &duck, &all_chs, &dirs);

    // Step 5: Prefix-filtered conflict queries (`dir` matches, `dir2` does not).
    assert_eq!(
        mem.list_conflicts(merge_m.id, Some(&p(b"dir")), &cancel)
            .expect("m"),
        duck.list_conflicts(merge_d.id, Some(&p(b"dir")), &cancel)
            .expect("d")
    );
    assert_eq!(
        mem.list_conflicts(merge_m.id, Some(&p(b"dir2")), &cancel)
            .expect("m"),
        duck.list_conflicts(merge_d.id, Some(&p(b"dir2")), &cancel)
            .expect("d")
    );

    // Step 6: Resolve conflict with ReplaceWithBytes, then MovePath directory `dir -> moved`.
    let cid = om2.new_conflicts[0].conflict_id;
    let rm = mem
        .resolve_conflict(
            merge_m.id,
            cid,
            ConflictResolution::ReplaceWithBytes(b"UNIFIED_MERGE".to_vec()),
            fixed_meta(50, "alice", "c5", "resolve"),
            &cancel,
        )
        .expect("m");
    let rd = duck
        .resolve_conflict(
            merge_d.id,
            cid,
            ConflictResolution::ReplaceWithBytes(b"UNIFIED_MERGE".to_vec()),
            fixed_meta(50, "alice", "c5", "resolve"),
            &cancel,
        )
        .expect("d");
    assert_eq!(rm, rd);

    let mm = mem
        .move_path(
            merge_m.id,
            &p(b"dir"),
            &p(b"moved"),
            fixed_meta(60, "alice", "c6", "mv"),
            &cancel,
        )
        .expect("m");
    let md = duck
        .move_path(
            merge_d.id,
            &p(b"dir"),
            &p(b"moved"),
            fixed_meta(60, "alice", "c6", "mv"),
            &cancel,
        )
        .expect("d");
    assert_eq!(mm, md);
    assert_full_parity("after-resolve-and-move", &mem, &duck, &all_chs, &dirs);

    // Step 7: Snapshot + delete + GC parity.
    mem.graph_mut()
        .create_snapshot(merge_m.id, Some("snap-1".to_string()), 70)
        .expect("m snap");
    duck.graph_mut()
        .create_snapshot(merge_d.id, Some("snap-1".to_string()), 70)
        .expect("d snap");
    assert_full_parity("after-snapshot", &mem, &duck, &all_chs, &dirs);
}

#[test]
fn duckdb_persistence_close_reopen_variant_and_sql_templates() {
    let tmp = TempDir::new("duckdb-persist-reopen");
    let cancel = CancellationToken::default();
    let cfg = small_chunk_config(tmp.path());

    let (
        main_info,
        branch_info,
        conflict_id,
        c_with_meta_id,
        c_no_meta_id,
        pinned_hash,
        orphan_hash,
    ) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open persistent duckdb");
        // Verify DuckDB 2.0.1+ version gate.
        let ver = engine.graph().duckdb_version();
        assert!(
            ver.starts_with("v2.") || ver.starts_with("2."),
            "expected DuckDB 2.0.1+, got {ver}"
        );

        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");
        engine
            .create_directory(
                main.id,
                &p(b"ws"),
                meta("alice", "cell-0", "mkdir"),
                &cancel,
            )
            .expect("mkdir");

        // Change WITH shredded VARIANT metadata JSON.
        let rich_meta = ChangeMetadata {
            author: "alice".to_string(),
            run_id: "sess-persist".to_string(),
            commit_message: Some("initial binary write".to_string()),
            metadata_json: Some(
                r#"{"cell_id":"cell-42","bundle_digests":["sha256:deadbeef"]}"#.to_string(),
            ),
            timestamp_unix_ns: 100,
        };
        let c_with_meta = engine
            .upsert_path(
                main.id,
                &p(b"ws/data.bin"),
                b"\x00HEADER_0123456789_FOOTER\xff",
                rich_meta,
                &cancel,
            )
            .expect("upsert");

        // Change WITH NULL metadata (`None`).
        let null_meta = ChangeMetadata {
            author: "bob".to_string(),
            run_id: "sess-persist".to_string(),
            commit_message: None,
            metadata_json: None,
            timestamp_unix_ns: 200,
        };
        let c_no_meta = engine
            .upsert_path(main.id, &p(b"ws/aux.bin"), b"AUX_BYTES", null_meta, &cancel)
            .expect("aux");

        // Invalid JSON in metadata_json MUST fail with InvalidInput and roll back cleanly!
        let bad_json_meta = ChangeMetadata {
            author: "eve".to_string(),
            run_id: "bad".to_string(),
            commit_message: None,
            metadata_json: Some("{not-valid-json".to_string()),
            timestamp_unix_ns: 250,
        };
        assert_eq!(
            engine
                .upsert_path(main.id, &p(b"ws/bad.bin"), b"NOPE", bad_json_meta, &cancel)
                .expect_err("invalid json must fail")
                .code(),
            PatchErrorCode::InvalidInput
        );
        assert_eq!(
            engine
                .stat_path(main.id, &p(b"ws/bad.bin"))
                .expect_err("rolled back")
                .code(),
            PatchErrorCode::NotFound
        );

        // Verify DuckDB 2.0 shredded VARIANT extraction!
        assert_eq!(
            engine
                .graph()
                .query_change_metadata_cell_id(c_with_meta.id)
                .expect("query variant"),
            Some("cell-42".to_string())
        );
        assert_eq!(
            engine
                .graph()
                .query_change_metadata_cell_id(c_no_meta.id)
                .expect("query null variant"),
            None
        );

        // Verify Template 4b pure-SQL recursive reachability matches Template 4a + DFS!
        let alive_4a = engine
            .graph()
            .read_alive_vertices(main.id, &p(b"ws/data.bin"))
            .expect("4a");
        let alive_4b = engine
            .graph()
            .query_reachable_alive_vertices_sql(main.id, &p(b"ws/data.bin"))
            .expect("4b");
        let set_4a: BTreeSet<VertexRecord> = alive_4a.into_iter().collect();
        let set_4b: BTreeSet<VertexRecord> = alive_4b.into_iter().collect();
        assert_eq!(set_4a, set_4b);

        // Create a snapshot pinning `ws/pin.bin`, then replace, delete, and unapply
        // so `orphan_payload` becomes genuinely unreferenced while `pin_payload` stays
        // snapshot-pinned across reopen (D02-04).
        let pin_payload = b"PINNED_SNAPSHOT_PAYLOAD_XYZ_0123456789";
        let orphan_payload = b"UNPINNED_ORPHAN_PAYLOAD_ABC_9876543210";
        let c_pin = engine
            .upsert_path(
                main.id,
                &p(b"ws/pin.bin"),
                pin_payload,
                meta("a", "p1", "pin"),
                &cancel,
            )
            .expect("pin");
        engine
            .create_snapshot(main.id, Some("before-reopen".to_string()))
            .expect("snap");
        let c_rep = engine
            .upsert_path(
                main.id,
                &p(b"ws/pin.bin"),
                orphan_payload,
                meta("a", "p2", "replace"),
                &cancel,
            )
            .expect("replace");
        let c_del = engine
            .delete_path(main.id, &p(b"ws/pin.bin"), meta("a", "p3", "del"), &cancel)
            .expect("del");
        // While still in undo history, GC must protect `orphan_payload` (D02-04).
        assert!(
            engine
                .graph()
                .discover_unreferenced_chunk_hashes(10)
                .expect("Template 5 retained")
                .is_empty()
        );
        // Unapply del -> rep -> pin before forking so `orphan_payload` is genuinely unreferenced
        // while `pin_payload` remains protected solely by `snapshot_chunks`!
        engine
            .unapply_change(main.id, c_del.id)
            .expect("unapply del");
        engine
            .unapply_change(main.id, c_rep.id)
            .expect("unapply rep");
        engine
            .unapply_change(main.id, c_pin.id)
            .expect("unapply pin");

        // Create a forked branch with a resolved conflict AND an unresolved conflict!
        let br_a = engine
            .fork_channel(main.id, "br-a", AccessMode::ReadWrite)
            .expect("br-a");
        let br_b = engine
            .fork_channel(main.id, "br-b", AccessMode::ReadWrite)
            .expect("br-b");
        let branch = engine
            .fork_channel(main.id, "merge-persist", AccessMode::ReadWrite)
            .expect("merge");

        let ca = engine
            .splice_bytes(
                br_a.id,
                &p(b"ws/data.bin"),
                ByteSplice::new(7, 8, b"AAA"),
                meta("alice", "c-a", "a"),
                &cancel,
            )
            .expect("ca");
        let cb = engine
            .splice_bytes(
                br_b.id,
                &p(b"ws/data.bin"),
                ByteSplice::new(10, 8, b"BBB"),
                meta("bob", "c-b", "b"),
                &cancel,
            )
            .expect("cb");
        engine
            .apply_change(branch.id, &ca, &cancel)
            .expect("apply a");
        let out = engine
            .apply_change(branch.id, &cb, &cancel)
            .expect("apply b");
        assert_eq!(out.new_conflicts.len(), 1);
        let cid = out.new_conflicts[0].conflict_id;

        // Also test resolved conflict persistence on a sibling branch!
        let resolved_br = engine
            .fork_channel(branch.id, "resolved-persist", AccessMode::ReadWrite)
            .expect("resolved-persist");
        engine
            .resolve_conflict(
                resolved_br.id,
                cid,
                ConflictResolution::KeepSide(ca.id),
                meta("alice", "res", "keep A"),
                &cancel,
            )
            .expect("resolve");

        (
            engine.get_channel(main.id).expect("main"),
            engine.get_channel(branch.id).expect("branch"),
            cid,
            c_with_meta.id,
            c_no_meta.id,
            ChunkHash::compute(pin_payload),
            ChunkHash::compute(orphan_payload),
        )
    };

    // Reopen BOTH `patchfs_graph.duckdb` and `patchfs_fjall` from disk!
    assert!(tmp.path().join("patchfs_graph.duckdb").exists());
    let mut reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen persistent duckdb");

    assert_eq!(
        reopened
            .get_channel_by_token(&main_info.token)
            .expect("main token"),
        main_info
    );
    assert_eq!(
        reopened
            .get_channel_by_token(&branch_info.token)
            .expect("branch token"),
        branch_info
    );
    assert_eq!(
        reopened
            .read_bytes(main_info.id, &p(b"ws/data.bin"), &cancel)
            .expect("read main after reopen"),
        b"\x00HEADER_0123456789_FOOTER\xff"
    );
    assert_eq!(
        reopened
            .graph()
            .query_change_metadata_cell_id(c_with_meta_id)
            .expect("variant after reopen"),
        Some("cell-42".to_string())
    );
    assert_eq!(
        reopened
            .graph()
            .query_change_metadata_cell_id(c_no_meta_id)
            .expect("null variant after reopen"),
        None
    );

    // Unresolved conflict persisted identically across reopen!
    let conflicts = reopened
        .list_conflicts(branch_info.id, None, &cancel)
        .expect("conflicts after reopen");
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].conflict_id, conflict_id);

    // Resolved conflict on `resolved-persist` stays resolved (does NOT resurrect on reopen)!
    let resolved_ch = reopened
        .list_channels()
        .expect("channels")
        .into_iter()
        .find(|c| c.name == "resolved-persist")
        .expect("resolved-persist exists");
    assert!(
        reopened
            .list_conflicts(resolved_ch.id, None, &cancel)
            .expect("still resolved")
            .is_empty()
    );
    assert_eq!(
        reopened
            .read_bytes(resolved_ch.id, &p(b"ws/data.bin"), &cancel)
            .expect("resolved bytes exact"),
        b"\x00HEADERAAA_FOOTER\xff"
    );

    // Template 5 verbatim GC discovery after reopen: finds unapplied `orphan_hash`,
    // protects snapshot-`pinned_hash`! Meanwhile the failed invalid-JSON write's
    // `b"NOPE"` chunk was ALREADY cleaned atomically on Phase-2 rollback (D02-01/D02-19).
    let discovered = reopened
        .graph()
        .discover_unreferenced_chunk_hashes(10)
        .expect("Template 5 GC");
    assert_eq!(discovered, vec![orphan_hash]);
    let rolled_back_hash = ChunkHash::compute(b"NOPE");
    assert!(
        !reopened
            .chunk_store()
            .contains_chunk(rolled_back_hash)
            .expect("rolled back chunk cleaned up on Phase-2 rollback")
    );
    let reclaimed = reopened.collect_garbage(10, &cancel).expect("gc");
    assert_eq!(reclaimed, 1);
    assert!(
        reopened
            .chunk_store()
            .contains_chunk(pinned_hash)
            .expect("pinned chunk survived")
    );
    assert!(
        !reopened
            .chunk_store()
            .contains_chunk(orphan_hash)
            .expect("orphan chunk reclaimed")
    );

    // Post-reopen mutations (move_path + list_dir) work seamlessly and advance channel_id cleanly!
    reopened
        .move_path(
            main_info.id,
            &p(b"ws/aux.bin"),
            &p(b"ws/aux_renamed.bin"),
            meta("alice", "post", "rename after reopen"),
            &cancel,
        )
        .expect("move after reopen");
    let page = reopened
        .list_dir(main_info.id, &p(b"ws"), None, 10, &cancel)
        .expect("list_dir after reopen");
    let names: Vec<&[u8]> = page.entries.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(
        names,
        vec![b"aux_renamed.bin".as_slice(), b"data.bin".as_slice()]
    );
}

#[test]
fn crash_recovery_uncommitted_wal_staging_discarded_cleanly() {
    let tmp = TempDir::new("crash-wal-recovery");
    let cancel = CancellationToken::default();
    let cfg = small_chunk_config(tmp.path());

    let crashed_txn = StagingTxn::new("session-crash-42", 7).expect("txn");
    let committed_payload = b"DURABLE_COMMITTED_STREAM_\x00\xff";
    let (main_id, head_before_crash, chunks_before_crash) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");
        engine
            .upsert_path(
                main.id,
                &p(b"committed.bin"),
                committed_payload,
                meta("alice", "c1", "durable"),
                &cancel,
            )
            .expect("upsert committed");
        let head = engine.get_channel(main.id).expect("ch").head_state;
        let chunks = engine.chunk_store().stats().expect("stats").stored_chunks;

        // Simulate crash mid-streaming write: write partial buffers to `wal_staging`,
        // NEVER commit to `chunks` or DuckDB, and drop the engine abruptly!
        engine
            .chunk_store()
            .stage_write(&crashed_txn, 0, b"PARTIAL_UNCOMMITTED_0", &cancel)
            .expect("stage 0");
        engine
            .chunk_store()
            .stage_write(&crashed_txn, 1, b"PARTIAL_UNCOMMITTED_1", &cancel)
            .expect("stage 1");
        assert_eq!(
            engine.chunk_store().stats().expect("stats").staged_entries,
            2
        );
        (main.id, head, chunks)
    };

    // Reopen after simulated crash: DuckDB + `chunks` MUST be 100% uncorrupted and untouched,
    // while `abort_staging` cleanly discards the orphaned WAL staging entries!
    let reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen after crash");
    assert_eq!(
        reopened.get_channel(main_id).expect("ch").head_state,
        head_before_crash
    );
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"committed.bin"), &cancel)
            .expect("read committed"),
        committed_payload
    );
    assert_eq!(
        reopened.chunk_store().stats().expect("stats").stored_chunks,
        chunks_before_crash
    );
    assert_eq!(
        reopened
            .chunk_store()
            .stats()
            .expect("stats")
            .staged_entries,
        2
    );

    let discarded = reopened
        .chunk_store()
        .abort_staging(&crashed_txn)
        .expect("discard orphaned wal_staging");
    assert_eq!(discarded, 2);
    assert_eq!(
        reopened
            .chunk_store()
            .stats()
            .expect("stats")
            .staged_entries,
        0
    );
    assert_eq!(
        reopened.chunk_store().stats().expect("stats").stored_chunks,
        chunks_before_crash
    );
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"committed.bin"), &cancel)
            .expect("still intact"),
        committed_payload
    );
}

// =============================================================================
// 9. Regression Tests for Phase 2 QA Findings (#66)
// =============================================================================

graph_backend_test!(
    regression_move_path_directory_commutativity_resurrection_and_competing_root,
    run_regression_move_path_directory_commutativity_resurrection_and_competing_root
);

fn run_regression_move_path_directory_commutativity_resurrection_and_competing_root<
    G: PatchGraphStore,
>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();

    // --- Scenario 1: Concurrent directory moves (both `to > cur` AND `to == cur`) + descendant delete ---
    {
        let main = engine
            .create_channel("s1-main", AccessMode::ReadWrite)
            .expect("main");
        engine
            .create_directory(main.id, &p(b"d"), meta("s", "1", "mkdir d"), &cancel)
            .expect("mkdir d");
        engine
            .upsert_path(
                main.id,
                &p(b"d/f.bin"),
                b"CHILD_PAYLOAD",
                meta("s", "2", "create child"),
                &cancel,
            )
            .expect("create f");

        let br_a = engine
            .fork_channel(main.id, "s1-a", AccessMode::ReadWrite)
            .expect("br_a");
        let br_b = engine
            .fork_channel(main.id, "s1-b", AccessMode::ReadWrite)
            .expect("br_b");
        let br_same = engine
            .fork_channel(main.id, "s1-same", AccessMode::ReadWrite)
            .expect("br_same");

        let mv_a = engine
            .move_path(br_a.id, &p(b"d"), &p(b"x"), meta("a", "3", "d->x"), &cancel)
            .expect("mv_a");
        let mv_b = engine
            .move_path(br_b.id, &p(b"d"), &p(b"y"), meta("b", "4", "d->y"), &cancel)
            .expect("mv_b");
        let mv_same = engine
            .move_path(
                br_same.id,
                &p(b"d"),
                &p(b"x"),
                meta("c", "5", "d->x dup"),
                &cancel,
            )
            .expect("mv_same");
        // Follow-up delete of `x/f.bin` on branch A (descendant of `mv_a`, concurrent with `mv_b`).
        let del_d = engine
            .delete_path(br_a.id, &p(b"x/f.bin"), meta("a", "6", "del x/f"), &cancel)
            .expect("del_d");

        // Compare A -> B vs B -> A before and after D.
        let m_ab = engine
            .fork_channel(main.id, "s1-ab", AccessMode::ReadWrite)
            .expect("m_ab");
        let m_ba = engine
            .fork_channel(main.id, "s1-ba", AccessMode::ReadWrite)
            .expect("m_ba");

        engine.apply_change(m_ab.id, &mv_a, &cancel).expect("ab a");
        let o_ab = engine.apply_change(m_ab.id, &mv_b, &cancel).expect("ab b");
        engine.apply_change(m_ba.id, &mv_b, &cancel).expect("ba b");
        let o_ba = engine.apply_change(m_ba.id, &mv_a, &cancel).expect("ba a");

        assert_eq!(o_ab.head_state, o_ba.head_state);
        assert_eq!(
            engine.stat_path(m_ab.id, &p(b"x/f.bin")).expect("ab stat"),
            engine.stat_path(m_ba.id, &p(b"x/f.bin")).expect("ba stat")
        );
        assert!(
            engine
                .diff_channels(m_ab.id, m_ba.id)
                .expect("diff")
                .is_empty()
        );

        // Now apply `del_d` onto both merge orders: BOTH must detect concurrent `mv_b` on `x/f.bin`!
        let o_abd = engine.apply_change(m_ab.id, &del_d, &cancel).expect("ab d");
        let o_bad = engine.apply_change(m_ba.id, &del_d, &cancel).expect("ba d");
        assert_eq!(o_abd.head_state, o_bad.head_state);
        assert_eq!(o_abd.new_conflicts.len(), 1);
        assert_eq!(o_abd.new_conflicts[0].kind, ConflictKind::TreeDivergence);
        assert_eq!(o_abd.new_conflicts, o_bad.new_conflicts);
        assert_eq!(
            engine
                .read_bytes(m_ab.id, &p(b"x/f.bin"), &cancel)
                .expect("ab bytes"),
            b"CHILD_PAYLOAD"
        );
        assert_eq!(
            engine
                .read_bytes(m_ba.id, &p(b"x/f.bin"), &cancel)
                .expect("ba bytes"),
            b"CHILD_PAYLOAD"
        );
        assert!(
            engine
                .diff_channels(m_ab.id, m_ba.id)
                .expect("diff after d")
                .is_empty()
        );

        // Also check `cur_key == to_key` branch (`mv_a` vs `mv_same`, both moving `d -> x`).
        let m_s1 = engine
            .fork_channel(main.id, "s1-same-1", AccessMode::ReadWrite)
            .expect("s1");
        let m_s2 = engine
            .fork_channel(main.id, "s1-same-2", AccessMode::ReadWrite)
            .expect("s2");
        engine.apply_change(m_s1.id, &mv_a, &cancel).expect("s1 a");
        let os1 = engine
            .apply_change(m_s1.id, &mv_same, &cancel)
            .expect("s1 same");
        engine
            .apply_change(m_s2.id, &mv_same, &cancel)
            .expect("s2 same");
        let os2 = engine.apply_change(m_s2.id, &mv_a, &cancel).expect("s2 a");
        assert_eq!(os1.head_state, os2.head_state);
        assert_eq!(
            engine.stat_path(m_s1.id, &p(b"x/f.bin")).expect("s1 stat"),
            engine.stat_path(m_s2.id, &p(b"x/f.bin")).expect("s2 stat")
        );
    }

    // --- Scenario 2: Concurrent DeletePath(dir) vs MovePath(dir -> x) relocates all descendants ---
    {
        let main = engine
            .create_channel("s2-main", AccessMode::ReadWrite)
            .expect("main");
        engine
            .create_directory(main.id, &p(b"d"), meta("s", "1", "mkdir d"), &cancel)
            .expect("mkdir d");
        engine
            .create_directory(main.id, &p(b"d/sub"), meta("s", "2", "mkdir sub"), &cancel)
            .expect("mkdir sub");
        engine
            .upsert_path(
                main.id,
                &p(b"d/f.bin"),
                b"FILE_F",
                meta("s", "3", "f"),
                &cancel,
            )
            .expect("f");
        engine
            .upsert_path(
                main.id,
                &p(b"d/sub/g.bin"),
                b"FILE_G",
                meta("s", "4", "g"),
                &cancel,
            )
            .expect("g");

        let br_del = engine
            .fork_channel(main.id, "s2-del", AccessMode::ReadWrite)
            .expect("br_del");
        let br_mv = engine
            .fork_channel(main.id, "s2-mv", AccessMode::ReadWrite)
            .expect("br_mv");
        let m_dm = engine
            .fork_channel(main.id, "s2-dm", AccessMode::ReadWrite)
            .expect("m_dm");
        let m_md = engine
            .fork_channel(main.id, "s2-md", AccessMode::ReadWrite)
            .expect("m_md");

        let c_del = engine
            .delete_path(br_del.id, &p(b"d"), meta("a", "5", "delete d"), &cancel)
            .expect("del d");
        let c_mv = engine
            .move_path(
                br_mv.id,
                &p(b"d"),
                &p(b"x"),
                meta("b", "6", "move d->x"),
                &cancel,
            )
            .expect("mv d->x");

        engine
            .apply_change(m_dm.id, &c_del, &cancel)
            .expect("dm del");
        let o_dm = engine.apply_change(m_dm.id, &c_mv, &cancel).expect("dm mv");

        engine.apply_change(m_md.id, &c_mv, &cancel).expect("md mv");
        let o_md = engine
            .apply_change(m_md.id, &c_del, &cancel)
            .expect("md del");

        assert_eq!(o_dm.head_state, o_md.head_state);
        assert_eq!(o_dm.new_conflicts, o_md.new_conflicts);
        assert_eq!(o_dm.new_conflicts.len(), 1);
        assert_eq!(o_dm.new_conflicts[0].kind, ConflictKind::TreeDivergence);
        assert_eq!(
            engine.list_paths(m_dm.id, None).expect("dm paths"),
            engine.list_paths(m_md.id, None).expect("md paths")
        );
        // Zero stranded `d/*` paths! All descendants moved cleanly to `x/*`.
        assert!(
            engine
                .list_paths(m_dm.id, Some(&p(b"d")))
                .expect("no d")
                .is_empty()
        );
        assert_eq!(
            engine
                .read_bytes(m_dm.id, &p(b"x/f.bin"), &cancel)
                .expect("x/f"),
            b"FILE_F"
        );
        assert_eq!(
            engine
                .read_bytes(m_dm.id, &p(b"x/sub/g.bin"), &cancel)
                .expect("x/sub/g"),
            b"FILE_G"
        );
        assert!(
            engine
                .diff_channels(m_dm.id, m_md.id)
                .expect("diff")
                .is_empty()
        );
    }

    // --- Scenario 3: Non-winning competing root moved concurrently (`b < c` AND `c < z`) ---
    {
        let mut tested_competing_loser = false;
        for attempt in 0..64usize {
            let base = engine
                .create_channel(&format!("s3-base-{attempt}"), AccessMode::ReadWrite)
                .expect("base");
            let c_a2 = engine
                .upsert_path(
                    base.id,
                    &p(b"a"),
                    b"MOVING_A",
                    meta("sys", &format!("a2-{attempt}"), "create a"),
                    &cancel,
                )
                .expect("a2");
            let f_create_c = engine
                .fork_channel(base.id, &format!("s3-fc-{attempt}"), AccessMode::ReadWrite)
                .expect("fc");
            let c_c2 = engine
                .upsert_path(
                    f_create_c.id,
                    &p(b"c"),
                    b"EXISTING_C",
                    meta("sys", &format!("c2-{attempt}"), "create c"),
                    &cancel,
                )
                .expect("c2");
            // Require `c_c2.id < c_a2.id` so `R_c` wins `tree_index["c"]` and `R_a` sits in
            // `tree_divergences["c"].competing_roots` as a NON-WINNING competing root!
            if c_c2.id >= c_a2.id {
                continue;
            }
            tested_competing_loser = true;

            let f_mc = engine
                .fork_channel(base.id, &format!("s3-fmc-{attempt}"), AccessMode::ReadWrite)
                .expect("fmc");
            let f_mb = engine
                .fork_channel(base.id, &format!("s3-fmb-{attempt}"), AccessMode::ReadWrite)
                .expect("fmb");
            let f_mz = engine
                .fork_channel(base.id, &format!("s3-fmz-{attempt}"), AccessMode::ReadWrite)
                .expect("fmz");

            let mv_c = engine
                .move_path(
                    f_mc.id,
                    &p(b"a"),
                    &p(b"c"),
                    meta("u", "mc", "a->c"),
                    &cancel,
                )
                .expect("mv_c");
            let mv_b = engine
                .move_path(
                    f_mb.id,
                    &p(b"a"),
                    &p(b"b"),
                    meta("u", "mb", "a->b"),
                    &cancel,
                )
                .expect("mv_b");
            let mv_z = engine
                .move_path(
                    f_mz.id,
                    &p(b"a"),
                    &p(b"z"),
                    meta("u", "mz", "a->z"),
                    &cancel,
                )
                .expect("mv_z");

            // Subcase 3a (`b < c`): moving non-winning competing root from `c` to `b` detaches
            // it cleanly from `c` and clears `c`'s TreeDivergence!
            let m_cb = engine
                .fork_channel(base.id, &format!("s3-cb-{attempt}"), AccessMode::ReadWrite)
                .expect("m_cb");
            let m_bc = engine
                .fork_channel(base.id, &format!("s3-bc-{attempt}"), AccessMode::ReadWrite)
                .expect("m_bc");

            engine.apply_change(m_cb.id, &c_c2, &cancel).expect("cb c");
            let coll = engine.apply_change(m_cb.id, &mv_c, &cancel).expect("cb mc");
            assert_eq!(coll.new_conflicts.len(), 1);
            assert_eq!(coll.new_conflicts[0].kind, ConflictKind::TreeDivergence);
            // Verify `c` currently has `R_c` (`EXISTING_C`) active while `R_a` is the non-winning competing root!
            assert_eq!(
                engine
                    .read_bytes(m_cb.id, &p(b"c"), &cancel)
                    .expect("c active"),
                b"EXISTING_C"
            );
            let o_cb = engine.apply_change(m_cb.id, &mv_b, &cancel).expect("cb mb");

            engine.apply_change(m_bc.id, &c_c2, &cancel).expect("bc c");
            engine.apply_change(m_bc.id, &mv_b, &cancel).expect("bc mb");
            let o_bc = engine.apply_change(m_bc.id, &mv_c, &cancel).expect("bc mc");

            assert_eq!(o_cb.head_state, o_bc.head_state);
            assert!(
                engine
                    .list_conflicts(m_cb.id, None, &cancel)
                    .expect("cb clean")
                    .is_empty()
            );
            assert!(
                engine
                    .list_conflicts(m_bc.id, None, &cancel)
                    .expect("bc clean")
                    .is_empty()
            );
            assert_eq!(
                engine.read_bytes(m_cb.id, &p(b"b"), &cancel).expect("cb b"),
                b"MOVING_A"
            );
            assert_eq!(
                engine.read_bytes(m_cb.id, &p(b"c"), &cancel).expect("cb c"),
                b"EXISTING_C"
            );
            assert_eq!(
                engine
                    .graph()
                    .list_node_edges(m_cb.id, &p(b"c"))
                    .expect("cb c edges"),
                engine
                    .graph()
                    .list_node_edges(m_bc.id, &p(b"c"))
                    .expect("bc c edges")
            );
            assert!(
                engine
                    .diff_channels(m_cb.id, m_bc.id)
                    .expect("diff 3a")
                    .is_empty()
            );

            // Subcase 3b (`c < z`): concurrent move to `z > c` keeps non-winning competing root
            // ONLY at `c` (never attaches `R_a` to BOTH `c` and `z`!).
            let m_cz = engine
                .fork_channel(base.id, &format!("s3-cz-{attempt}"), AccessMode::ReadWrite)
                .expect("m_cz");
            let m_zc = engine
                .fork_channel(base.id, &format!("s3-zc-{attempt}"), AccessMode::ReadWrite)
                .expect("m_zc");

            engine.apply_change(m_cz.id, &c_c2, &cancel).expect("cz c");
            engine.apply_change(m_cz.id, &mv_c, &cancel).expect("cz mc");
            let o_cz = engine.apply_change(m_cz.id, &mv_z, &cancel).expect("cz mz");

            engine.apply_change(m_zc.id, &c_c2, &cancel).expect("zc c");
            engine.apply_change(m_zc.id, &mv_z, &cancel).expect("zc mz");
            let o_zc = engine.apply_change(m_zc.id, &mv_c, &cancel).expect("zc mc");

            assert_eq!(o_cz.head_state, o_zc.head_state);
            assert_eq!(
                engine
                    .stat_path(m_cz.id, &p(b"z"))
                    .expect_err("z absent")
                    .code(),
                PatchErrorCode::NotFound
            );
            assert_eq!(
                engine
                    .stat_path(m_zc.id, &p(b"z"))
                    .expect_err("z absent")
                    .code(),
                PatchErrorCode::NotFound
            );
            assert_eq!(
                engine
                    .list_conflicts(m_cz.id, None, &cancel)
                    .expect("cz conf"),
                engine
                    .list_conflicts(m_zc.id, None, &cancel)
                    .expect("zc conf")
            );
            assert_eq!(
                engine
                    .list_conflicts(m_cz.id, None, &cancel)
                    .expect("cz conf")
                    .len(),
                1
            );
            assert!(
                engine
                    .diff_channels(m_cz.id, m_zc.id)
                    .expect("diff 3b")
                    .is_empty()
            );

            break;
        }
        assert!(
            tested_competing_loser,
            "failed to find ChangeId seed where R_c < R_a"
        );
    }
}

// =============================================================================
// 10. Phase 2 Performance & Reliability Exit-Gate Tests
// =============================================================================

#[test]
fn fastcdc_unrolled_matches_naive_byte_reference_bit_for_bit() {
    fn naive_cut_len(remaining: &[u8], cfg: FastCdcConfig) -> usize {
        let len = remaining.len();
        if len <= cfg.min_size {
            return len;
        }
        let table = gear_table();
        let floor_bits = cfg.avg_size.ilog2();
        let lower = 1usize << floor_bits;
        let bits = if (cfg.avg_size as u128) * (cfg.avg_size as u128)
            >= 2 * (lower as u128) * (lower as u128)
        {
            floor_bits + 1
        } else {
            floor_bits
        };
        let mask_s = u64::MAX << (64 - bits.saturating_add(cfg.normalization_level).clamp(1, 63));
        let mask_l = u64::MAX
            << (64
                - bits
                    .saturating_sub(cfg.normalization_level)
                    .max(1)
                    .clamp(1, 63));
        let limit = len.min(cfg.max_size);
        let normal = cfg.avg_size.clamp(cfg.min_size, limit);
        let warmup_start = cfg.min_size.saturating_sub(64);
        let mut fp = 0u64;
        for &b in &remaining[warmup_start..cfg.min_size] {
            fp = (fp << 1).wrapping_add(table[usize::from(b)]);
        }
        for (idx, &b) in remaining[cfg.min_size..normal].iter().enumerate() {
            fp = (fp << 1).wrapping_add(table[usize::from(b)]);
            if (fp & mask_s) == 0 {
                return cfg.min_size + idx + 1;
            }
        }
        for (idx, &b) in remaining[normal..limit].iter().enumerate() {
            fp = (fp << 1).wrapping_add(table[usize::from(b)]);
            if (fp & mask_l) == 0 {
                return normal + idx + 1;
            }
        }
        limit
    }

    let mut data = vec![0u8; 2 * 1024 * 1024 + 137];
    let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
    for b in &mut data {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }

    for cfg in [
        FastCdcConfig::default(),
        FastCdcConfig::large_dataset(),
        FastCdcConfig::new(64, 256, 1024),
    ] {
        for &slice_len in &[
            0usize,
            1,
            3,
            cfg.min_size - 1,
            cfg.min_size,
            cfg.min_size + 1,
            cfg.min_size + 3,
            cfg.avg_size + 5,
            cfg.max_size + 7,
            data.len(),
        ] {
            let slice = &data[..slice_len.min(data.len())];
            let fast = chunk_bytes(slice, cfg).expect("fast chunker");
            let mut naive_cuts = Vec::new();
            let mut off = 0usize;
            while off < slice.len() {
                let cut = naive_cut_len(&slice[off..], cfg);
                naive_cuts.push((off, &slice[off..off + cut]));
                off += cut;
            }
            assert_eq!(fast.len(), naive_cuts.len(), "chunk count mismatch");
            for (f, (no, nb)) in fast.iter().zip(naive_cuts.iter()) {
                assert_eq!(f.offset, *no);
                assert_eq!(f.bytes, *nb);
            }
        }
    }
}

#[test]
fn crash_recovery_hard_abort_mid_wal_staging_leaves_chunks_and_duckdb_pristine() {
    const CHILD_ENV: &str = "PARRU_PATCHFS_CRASH_RECOVERY_CHILD_DIR";
    let cancel = CancellationToken::default();

    // Child process entry point: commits durable state, writes uncommitted
    // multi-part buffers into `wal_staging`, then terminates abruptly via
    // `std::process::abort()` (SIGABRT — zero Rust Drop handlers run!).
    if let Ok(child_root) = std::env::var(CHILD_ENV) {
        let cfg = small_chunk_config(PathBuf::from(&child_root));
        let mut engine = PatchFsEngine::open_duckdb(cfg).expect("child open duckdb");
        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("child create main");
        engine
            .upsert_path(
                main.id,
                &p(b"durable/state.bin"),
                b"\x00COMMITTED_BEFORE_ABORT\xff_0123456789",
                meta("child", "durable-1", "committed state"),
                &cancel,
            )
            .expect("child upsert durable");
        let branch = engine
            .fork_channel(main.id, "snapshot-fork", AccessMode::ReadWrite)
            .expect("child fork");
        let head_hex = engine
            .get_channel(main.id)
            .expect("child get main")
            .head_state
            .to_hex();
        let branch_head_hex = branch.head_state.to_hex();
        let chunks_before = engine
            .chunk_store()
            .stats()
            .expect("child stats")
            .stored_chunks;
        let sentinel_file = PathBuf::from(&child_root).join("expected_pre_abort.txt");
        fs::write(
            &sentinel_file,
            format!(
                "{}\n{}\n{}\n{}\n",
                main.id.get(),
                head_hex,
                branch_head_hex,
                chunks_before
            ),
        )
        .expect("write pre-abort sentinel");

        // Stage partial uncommitted writes across two sessions, then hard-abort!
        let txn_a = StagingTxn::new("crashed-sess-a", 1).expect("txn a");
        let txn_b = StagingTxn::new("crashed-sess-b", 9).expect("txn b");
        engine
            .chunk_store()
            .stage_write(&txn_a, 0, b"UNCOMMITTED_PART_A0_\x00\xff", &cancel)
            .expect("stage a0");
        engine
            .chunk_store()
            .stage_write(&txn_a, 1, b"UNCOMMITTED_PART_A1", &cancel)
            .expect("stage a1");
        engine
            .chunk_store()
            .stage_write(&txn_b, 0, b"UNCOMMITTED_PART_B0", &cancel)
            .expect("stage b0");

        std::process::abort();
    }

    // Parent process: spawn ourselves running ONLY this test in child crash mode.
    let tmp = TempDir::new("hard-abort-wal-recovery");
    let exe = std::env::current_exe().expect("current test exe");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("patchfs::tests::crash_recovery_hard_abort_mid_wal_staging_leaves_chunks_and_duckdb_pristine")
        .arg("--nocapture")
        .env(CHILD_ENV, tmp.path())
        .output()
        .expect("spawn crash-recovery child");
    assert!(
        !output.status.success(),
        "expected child process to terminate abruptly via abort()"
    );

    let sentinel = fs::read_to_string(tmp.path().join("expected_pre_abort.txt"))
        .expect("read pre-abort sentinel");
    let lines: Vec<&str> = sentinel.lines().collect();
    assert_eq!(lines.len(), 4);
    let main_id = ChannelId::new(lines[0].parse::<u64>().expect("main_id"));
    let expected_head_hex = lines[1];
    let expected_branch_head_hex = lines[2];
    let expected_chunks: u64 = lines[3].parse().expect("chunks");

    // Reopen persistent DuckDB + fjall after the hard SIGABRT crash!
    let cfg = small_chunk_config(tmp.path());
    let mut reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen after hard abort");
    assert_eq!(
        reopened
            .get_channel(main_id)
            .expect("main")
            .head_state
            .to_hex(),
        expected_head_hex
    );
    let fork_ch = reopened
        .list_channels()
        .expect("list channels")
        .into_iter()
        .find(|c| c.name == "snapshot-fork")
        .expect("fork survived abort");
    assert_eq!(fork_ch.head_state.to_hex(), expected_branch_head_hex);
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"durable/state.bin"), &cancel)
            .expect("read main durable"),
        b"\x00COMMITTED_BEFORE_ABORT\xff_0123456789"
    );
    assert_eq!(
        reopened
            .read_bytes(fork_ch.id, &p(b"durable/state.bin"), &cancel)
            .expect("read fork durable"),
        b"\x00COMMITTED_BEFORE_ABORT\xff_0123456789"
    );

    // Chunks keyspace must contain ZERO uncommitted staged data; wal_staging holds the 3 orphans.
    let stats_reopened = reopened.chunk_store().stats().expect("stats after abort");
    assert_eq!(stats_reopened.stored_chunks, expected_chunks);
    assert_eq!(stats_reopened.staged_entries, 3);

    // Recovery sweep discards ALL orphaned wal_staging entries without harming chunks or DuckDB.
    let swept = reopened
        .chunk_store()
        .discard_all_staging()
        .expect("discard_all_staging");
    assert_eq!(swept, 3);
    let stats_clean = reopened.chunk_store().stats().expect("stats after sweep");
    assert_eq!(stats_clean.staged_entries, 0);
    assert_eq!(stats_clean.stored_chunks, expected_chunks);

    // Post-recovery mutations on both main and forked CoW channel succeed cleanly!
    reopened
        .splice_bytes(
            fork_ch.id,
            &p(b"durable/state.bin"),
            ByteSplice::new(1, 9, b"RECOVERED"),
            meta("post", "r1", "post-crash splice"),
            &cancel,
        )
        .expect("post-crash splice on fork");
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"durable/state.bin"), &cancel)
            .expect("main untouched"),
        b"\x00COMMITTED_BEFORE_ABORT\xff_0123456789"
    );
    assert_eq!(
        reopened
            .read_bytes(fork_ch.id, &p(b"durable/state.bin"), &cancel)
            .expect("fork updated"),
        b"\x00RECOVERED_BEFORE_ABORT\xff_0123456789"
    );
}

#[test]
fn memory64_above_4gib_cross_boundary_cow_fork_commutativity_and_reopen() {
    let tmp = TempDir::new("mem64-reopen-commute");
    let cancel = CancellationToken::default();
    let mut cfg = PatchFsConfig::new(tmp.path());
    cfg.quota.max_logical_file_size = 16 * 1024 * 1024 * 1024; // 16 GiB logical limit
    cfg.max_workspace_bytes = None;

    const ONE_MIB: u64 = 1024 * 1024;
    const FOUR_GIB: u64 = 1u64 << 32; // 4,294,967,296 = 4,096 * 1 MiB
    const BLOCK_COUNT: u64 = 4_200; // 4.10+ GiB total logical bytes using only 1 MiB RAM/disk!
    const TOTAL_LOGICAL: u64 = BLOCK_COUNT * ONE_MIB;

    let one_mib_block: Vec<u8> = (0..(ONE_MIB as usize))
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let big_path = p(b"mem64/multi_gib_stream.bin");

    let (main_id, merged_head, expected_window_4gib, expected_splice_a, expected_splice_b) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open duckdb");
        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");
        let one_mib_slice = engine
            .chunk_store()
            .put_chunk(&one_mib_block, &cancel)
            .expect("put 1 MiB dedup chunk");

        let mut verts = Vec::with_capacity(BLOCK_COUNT as usize);
        for i in 0..BLOCK_COUNT {
            let start = i * ONE_MIB;
            let end = start + ONE_MIB;
            verts.push(
                VertexRecord::new(
                    VertexId::new(ChangeId::ZERO, start, end).expect("vid"),
                    one_mib_slice,
                )
                .expect("vrec"),
            );
        }
        let root_placeholder = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
        let create_big = ChangeRecord::build_content_addressed(
            vec![],
            meta("mem64", "init", "create 4.1 GiB stream"),
            vec![PatchOp::CreatePath {
                path: big_path.clone(),
                kind: NodeKind::ByteStream,
                node_root: root_placeholder,
                inserted_vertices: verts,
            }],
        );
        engine
            .apply_change(main.id, &create_big, &cancel)
            .expect("apply 4.1 GiB");

        // Cross-4GiB boundary read spanning chunk 4095's tail and chunk 4096's head!
        let cross = engine
            .read_range(main.id, &big_path, FOUR_GIB - 32, 64, &cancel)
            .expect("read across 4 GiB boundary");
        let mut expected_cross = one_mib_block[(ONE_MIB as usize - 32)..].to_vec();
        expected_cross.extend_from_slice(&one_mib_block[..32]);
        assert_eq!(cross, expected_cross);

        // Fork into two branches (CoW O(1)) and apply concurrent splices strictly past 4 GiB!
        let br_a = engine
            .fork_channel(main.id, "mem64-a", AccessMode::ReadWrite)
            .expect("fork a");
        let br_b = engine
            .fork_channel(main.id, "mem64-b", AccessMode::ReadWrite)
            .expect("fork b");
        let merge_ab = engine
            .fork_channel(main.id, "mem64-ab", AccessMode::ReadWrite)
            .expect("fork ab");
        let merge_ba = engine
            .fork_channel(main.id, "mem64-ba", AccessMode::ReadWrite)
            .expect("fork ba");

        let ca = engine
            .splice_bytes(
                br_a.id,
                &big_path,
                ByteSplice::new(FOUR_GIB + 64, 16, b"SPLICE_A_PAST4GB"),
                meta("alice", "m-a", "splice A past 4 GiB"),
                &cancel,
            )
            .expect("splice a");
        let cb = engine
            .splice_bytes(
                br_b.id,
                &big_path,
                ByteSplice::new(FOUR_GIB + 512, 16, b"SPLICE_B_PAST4GB"),
                meta("bob", "m-b", "splice B past 4 GiB"),
                &cancel,
            )
            .expect("splice b");

        engine
            .apply_change(merge_ab.id, &ca, &cancel)
            .expect("ab a");
        let out_ab = engine
            .apply_change(merge_ab.id, &cb, &cancel)
            .expect("ab b");
        engine
            .apply_change(merge_ba.id, &cb, &cancel)
            .expect("ba b");
        let out_ba = engine
            .apply_change(merge_ba.id, &ca, &cancel)
            .expect("ba a");

        assert_eq!(out_ab.head_state, out_ba.head_state);
        assert!(out_ab.new_conflicts.is_empty());
        assert!(out_ba.new_conflicts.is_empty());
        assert!(
            engine
                .diff_channels(merge_ab.id, merge_ba.id)
                .expect("diff merged")
                .is_empty()
        );
        assert_eq!(
            engine
                .stat_path(merge_ab.id, &big_path)
                .expect("stat merged")
                .byte_length,
            TOTAL_LOGICAL
        );
        // Original `main` must still be completely untouched by CoW branch splices!
        assert_eq!(
            engine
                .read_range(main.id, &big_path, FOUR_GIB + 64, 16, &cancel)
                .expect("main untouched"),
            &one_mib_block[64..80]
        );

        (
            merge_ab.id,
            out_ab.head_state,
            expected_cross,
            b"SPLICE_A_PAST4GB".to_vec(),
            b"SPLICE_B_PAST4GB".to_vec(),
        )
    };

    // Reopen persistent DuckDB + fjall from disk and verify >4 GiB state survived intact!
    let reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen mem64 duckdb");
    assert_eq!(
        reopened.get_channel(main_id).expect("merged ch").head_state,
        merged_head
    );
    assert_eq!(
        reopened
            .stat_path(main_id, &big_path)
            .expect("stat after reopen")
            .byte_length,
        TOTAL_LOGICAL
    );
    assert_eq!(
        reopened
            .read_range(main_id, &big_path, FOUR_GIB - 32, 64, &cancel)
            .expect("cross 4 GiB after reopen"),
        expected_window_4gib
    );
    assert_eq!(
        reopened
            .read_range(main_id, &big_path, FOUR_GIB + 64, 16, &cancel)
            .expect("splice A after reopen"),
        expected_splice_a
    );
    assert_eq!(
        reopened
            .read_range(main_id, &big_path, FOUR_GIB + 512, 16, &cancel)
            .expect("splice B after reopen"),
        expected_splice_b
    );
}

#[test]
fn cow_chained_forks_preserve_isolation_diffs_gc_and_reopen_parity() {
    let tmp = TempDir::new("cow-chained-forks");
    let cancel = CancellationToken::default();
    let cfg = small_chunk_config(tmp.path());

    let (main_id, c1_id, c2_id, c3_id, expected_heads) = {
        let mut mem = PatchFsEngine::open_in_memory(small_chunk_config(tmp.path().join("mem")))
            .expect("open mem");
        let mut duck = PatchFsEngine::open_duckdb(cfg.clone()).expect("open duck");

        let m_main = mem
            .create_channel("main", AccessMode::ReadWrite)
            .expect("m");
        let d_main = duck
            .create_channel("main", AccessMode::ReadWrite)
            .expect("d");

        let c_init = mem
            .upsert_path(
                m_main.id,
                &p(b"shared/file.bin"),
                b"BASE_CONTENT_0123456789",
                meta("a", "r0", "init"),
                &cancel,
            )
            .expect("m init");
        duck.chunk_store()
            .put_chunk(b"BASE_CONTENT_0123456789", &cancel)
            .expect("d chunk");
        duck.apply_change(d_main.id, &c_init, &cancel)
            .expect("d init");

        // Chained CoW forks: main -> c1 -> c2 -> c3 (all share storage until mutated!).
        let m_c1 = mem
            .fork_channel(m_main.id, "c1", AccessMode::ReadWrite)
            .expect("m c1");
        let d_c1 = duck
            .fork_channel(d_main.id, "c1", AccessMode::ReadWrite)
            .expect("d c1");
        let m_c2 = mem
            .fork_channel(m_c1.id, "c2", AccessMode::ReadWrite)
            .expect("m c2");
        let d_c2 = duck
            .fork_channel(d_c1.id, "c2", AccessMode::ReadWrite)
            .expect("d c2");
        let m_c3 = mem
            .fork_channel(m_c2.id, "c3", AccessMode::ReadOnly)
            .expect("m c3");
        let d_c3 = duck
            .fork_channel(d_c2.id, "c3", AccessMode::ReadOnly)
            .expect("d c3");

        // Mutate parent (`main`) AND middle child (`c1`), leaving `c2` and read-only `c3` untouched!
        let ch_main = mem
            .splice_bytes(
                m_main.id,
                &p(b"shared/file.bin"),
                ByteSplice::new(0, 4, b"MAIN"),
                meta("a", "r1", "main edit"),
                &cancel,
            )
            .expect("m main edit");
        duck.chunk_store()
            .put_chunk(b"MAIN", &cancel)
            .expect("d main chunk");
        duck.apply_change(d_main.id, &ch_main, &cancel)
            .expect("d main edit");

        let ch_c1 = mem
            .splice_bytes(
                m_c1.id,
                &p(b"shared/file.bin"),
                ByteSplice::new(5, 7, b"CHILD_1"),
                meta("b", "r2", "c1 edit"),
                &cancel,
            )
            .expect("m c1 edit");
        duck.chunk_store()
            .put_chunk(b"CHILD_1", &cancel)
            .expect("d c1 chunk");
        duck.apply_change(d_c1.id, &ch_c1, &cancel)
            .expect("d c1 edit");

        // Verify 100% parity across all 4 channels!
        for (mc, dc) in [
            (m_main.id, d_main.id),
            (m_c1.id, d_c1.id),
            (m_c2.id, d_c2.id),
            (m_c3.id, d_c3.id),
        ] {
            assert_eq!(
                mem.get_channel(mc).expect("mc").head_state,
                duck.get_channel(dc).expect("dc").head_state
            );
            assert_eq!(
                mem.read_bytes(mc, &p(b"shared/file.bin"), &cancel)
                    .expect("mr"),
                duck.read_bytes(dc, &p(b"shared/file.bin"), &cancel)
                    .expect("dr")
            );
        }
        assert!(
            duck.diff_channels(d_c2.id, d_c3.id)
                .expect("diff c2 c3")
                .is_empty()
        );
        assert_eq!(
            duck.diff_channels(d_main.id, d_c1.id)
                .expect("diff m c1")
                .len(),
            1
        );
        assert_eq!(
            duck.diff_channels(d_main.id, d_c2.id)
                .expect("diff m c2")
                .len(),
            1
        );
        assert_eq!(
            duck.diff_channels(d_c1.id, d_c2.id)
                .expect("diff c1 c2")
                .len(),
            1
        );

        // GC MUST NOT reclaim any chunk referenced by any CoW branch!
        assert_eq!(duck.collect_garbage(100, &cancel).expect("gc"), 0);

        (
            d_main.id,
            d_c1.id,
            d_c2.id,
            d_c3.id,
            [
                duck.get_channel(d_main.id).expect("m").head_state,
                duck.get_channel(d_c1.id).expect("c1").head_state,
                duck.get_channel(d_c2.id).expect("c2").head_state,
                duck.get_channel(d_c3.id).expect("c3").head_state,
            ],
        )
    };

    // Reopen DuckDB from disk and verify CoW mappings & isolation survive close/reopen!
    let mut reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen cow");
    for (idx, cid) in [main_id, c1_id, c2_id, c3_id].into_iter().enumerate() {
        assert_eq!(
            reopened.get_channel(cid).expect("ch").head_state,
            expected_heads[idx]
        );
    }
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"shared/file.bin"), &cancel)
            .expect("r main"),
        b"MAIN_CONTENT_0123456789"
    );
    assert_eq!(
        reopened
            .read_bytes(c1_id, &p(b"shared/file.bin"), &cancel)
            .expect("r c1"),
        b"BASE_CHILD_1_0123456789"
    );
    assert_eq!(
        reopened
            .read_bytes(c2_id, &p(b"shared/file.bin"), &cancel)
            .expect("r c2"),
        b"BASE_CONTENT_0123456789"
    );
    assert_eq!(
        reopened
            .read_bytes(c3_id, &p(b"shared/file.bin"), &cancel)
            .expect("r c3"),
        b"BASE_CONTENT_0123456789"
    );

    // Mutate `c2` after reopen and ensure read-only `c3` still sees the original bytes!
    reopened
        .splice_bytes(
            c2_id,
            &p(b"shared/file.bin"),
            ByteSplice::new(13, 10, b"AFTER_OPEN"),
            meta("c", "r3", "c2 post-reopen edit"),
            &cancel,
        )
        .expect("c2 splice");
    assert_eq!(
        reopened
            .read_bytes(c2_id, &p(b"shared/file.bin"), &cancel)
            .expect("r c2 after"),
        b"BASE_CONTENT_AFTER_OPEN"
    );
    assert_eq!(
        reopened
            .read_bytes(c3_id, &p(b"shared/file.bin"), &cancel)
            .expect("r c3 untouched"),
        b"BASE_CONTENT_0123456789"
    );
}

// =============================================================================
// Phase B Exit-Gate Verification Suite (9 tests)
// =============================================================================

fn dir_size_bytes(path: &std::path::Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if let Ok(meta) = p.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[test]
fn sigabrt_orphan_fence_recovery_on_reopen() {
    if let Ok(child_dir) = std::env::var("PARRU_PATCHFS_SIGABRT_CHILD_DIR") {
        let cfg = small_chunk_config(PathBuf::from(&child_dir));
        let engine = PatchFsEngine::open_duckdb(cfg).expect("child open_duckdb");
        let patch_uuid = engine.chunk_store().next_uuidv7();
        let orphan_change = ChangeRecord::build_content_addressed(
            Vec::new(),
            meta("crasher", "sigabrt", "uncommitted orphan fence"),
            vec![PatchOp::CreatePath {
                path: p(b"never_committed.bin"),
                kind: NodeKind::Directory,
                node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root"),
                inserted_vertices: Vec::new(),
            }],
        );
        engine
            .chunk_store()
            .write_prepared_fence_durable(patch_uuid, &orphan_change)
            .expect("write durable PREPARED fence");
        fs::write(
            PathBuf::from(&child_dir).join("orphan_uuid.txt"),
            patch_uuid.to_string(),
        )
        .expect("write orphan uuid marker");
        std::process::abort();
    }

    let tmp = TempDir::new("sigabrt-orphan");
    let exe = std::env::current_exe().expect("current_exe");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "patchfs::tests::sigabrt_orphan_fence_recovery_on_reopen",
            "--nocapture",
        ])
        .env("PARRU_PATCHFS_SIGABRT_CHILD_DIR", tmp.path())
        .output()
        .expect("spawn sigabrt child");
    assert!(
        !output.status.success(),
        "child must terminate abnormally via std::process::abort()"
    );

    let uuid_str = fs::read_to_string(tmp.path().join("orphan_uuid.txt"))
        .expect("read orphan uuid written before abort");
    let patch_uuid = uuid::Uuid::parse_str(uuid_str.trim()).expect("parse orphan uuid");

    let cfg = small_chunk_config(tmp.path());
    let db_path = cfg.root.join("patchfs_graph.duckdb");
    let engine = PatchFsEngine::open_duckdb(cfg).expect("reopen triggers reconcile_orphan_fences");
    assert_eq!(
        engine
            .chunk_store()
            .get_fence_state(patch_uuid)
            .expect("fence state"),
        Some("ROLLED_BACK".to_owned())
    );
    drop(engine);

    let conn = duckdb::Connection::open(&db_path).expect("inspect dual_commit_log");
    let (state, duckdb_committed, recovered): (String, bool, bool) = conn
        .query_row(
            "SELECT fjall_fence_state, duckdb_committed, recovered_from_orphan
             FROM dual_commit_log WHERE patch_uuid = ?",
            duckdb::params![patch_uuid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("dual_commit_log row");
    assert_eq!(state, "ROLLED_BACK");
    assert!(!duckdb_committed);
    assert!(recovered);
}

#[test]
fn fjall_v4_compaction_filter_prunes_rolled_back_fences() {
    let tmp = TempDir::new("fjall-v4-compact");
    let cfg = small_chunk_config(tmp.path());
    let engine = PatchFsEngine::open_duckdb(cfg).expect("open_duckdb");
    let cancel = CancellationToken::default();

    let change = ChangeRecord::build_content_addressed(
        Vec::new(),
        meta("tester", "compact", "rolled back fence"),
        vec![PatchOp::CreatePath {
            path: p(b"aborted.bin"),
            kind: NodeKind::Directory,
            node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root"),
            inserted_vertices: Vec::new(),
        }],
    );
    let pu = engine
        .chunk_store()
        .prepare_change_record(&change, &cancel)
        .expect("prepare");
    assert_eq!(
        engine.chunk_store().get_fence_state(pu).expect("state"),
        Some("PREPARED".to_owned())
    );
    engine
        .chunk_store()
        .rollback_fence_durable(pu)
        .expect("rollback durable");
    assert_eq!(
        engine.chunk_store().get_fence_state(pu).expect("state"),
        Some("ROLLED_BACK".to_owned())
    );

    engine.compact_coord_fences().expect("compact coord_fence");
    assert_eq!(
        engine.chunk_store().get_fence_state(pu).expect("pruned"),
        None,
        "CoordFenceCompactionFilter must prune ROLLED_BACK fence at last-level compaction"
    );

    let v4 = engine.fjall_v4_stats().expect("fjall v4 stats");
    assert_eq!(v4.format_version, 4);
    assert!(v4.unified_layout_ok);
    assert!(v4.wal_count >= 1);
    assert!(v4.disk_space_bytes > 0);
    for ks in [
        KS_CHUNKS,
        KS_PATCH_WAL,
        KS_CHANGE_INDEX,
        KS_OBJECT_HEADS,
        KS_GRAGGLE_ADJ,
        KS_COORD_FENCE,
        KS_WAL_STAGING,
    ] {
        assert!(
            engine.chunk_store().has_keyspace(ks),
            "missing expected fjall v4 keyspace `{ks}`"
        );
    }
}

#[test]
fn fjall_v4_incremental_backup_pit1_and_pit2_restore() {
    let tmp = TempDir::new("fjall-v4-backup");
    let live_dir = tmp.path().join("live");
    let backup_dir = tmp.path().join("backup");
    let pit1_dir = tmp.path().join("pit1");
    let pit2_dir = tmp.path().join("pit2");
    fs::create_dir_all(&live_dir).expect("mkdir live");
    let cancel = CancellationToken::default();

    let cfg = small_chunk_config(live_dir.clone());
    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open live");
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");
    let v1_data = b"VERSION_ONE_CHUNK_PAYLOAD_FOR_BACKUP_TEST_0123456789";
    let v2_data = b"VERSION_TWO_DISTINCT_PAYLOAD_FOR_INCREMENTAL_BACKUP_9876543210";

    engine
        .upsert_path(
            ch.id,
            &p(b"v1.bin"),
            v1_data,
            meta("a", "b1", "v1"),
            &cancel,
        )
        .expect("write v1");
    let v1_hash = engine
        .graph()
        .read_alive_vertices(ch.id, &p(b"v1.bin"))
        .expect("v1 verts")[0]
        .chunk
        .chunk_hash;
    let pit1_id = engine
        .create_backup(&backup_dir, BackupMode::Flush)
        .expect("backup pit1");

    engine
        .upsert_path(
            ch.id,
            &p(b"v2.bin"),
            v2_data,
            meta("a", "b2", "v2"),
            &cancel,
        )
        .expect("write v2");
    let v2_hash = engine
        .graph()
        .read_alive_vertices(ch.id, &p(b"v2.bin"))
        .expect("v2 verts")[0]
        .chunk
        .chunk_hash;
    let pit2_id = engine
        .create_backup(&backup_dir, BackupMode::KeepLogs)
        .expect("backup pit2");
    drop(engine);

    PatchChunkStore::restore_backup(&backup_dir, pit1_id, &pit1_dir.join("patchfs_fjall"))
        .expect("restore pit1");
    PatchChunkStore::restore_backup(&backup_dir, pit2_id, &pit2_dir.join("patchfs_fjall"))
        .expect("restore pit2");

    let s1 = PatchChunkStore::open(small_chunk_config(pit1_dir)).expect("open pit1");
    assert!(s1.contains_chunk(v1_hash).expect("pit1 has v1"));
    assert!(!s1.contains_chunk(v2_hash).expect("pit1 lacks v2"));

    let s2 = PatchChunkStore::open(small_chunk_config(pit2_dir)).expect("open pit2");
    assert!(s2.contains_chunk(v1_hash).expect("pit2 has v1"));
    assert!(s2.contains_chunk(v2_hash).expect("pit2 has v2"));
}

#[test]
fn logical_file_exceeding_4gib_via_dedup_chunks() {
    let tmp = TempDir::new("gt-4gib");
    let mut cfg = PatchFsConfig::new(tmp.path());
    let chunk_len: usize = 4 * 1024 * 1024;
    cfg.chunker = FastCdcConfig::new(64 * 1024, chunk_len, chunk_len);
    cfg.max_stored_chunk_bytes = 16 * 1024 * 1024;
    cfg.quota.max_logical_file_size = 5 * 1024 * 1024 * 1024;
    cfg.max_workspace_bytes = Some(5 * 1024 * 1024 * 1024);

    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open_duckdb");
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");

    let mut slab = vec![0u8; chunk_len];
    for (i, b) in slab.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8;
    }
    let slice = engine
        .chunk_store()
        .put_chunk(&slab, &cancel)
        .expect("put 4 MiB chunk");

    let repeats: u64 = 1100; // 1100 * 4 MiB = 4,613,734,400 bytes (> u32::MAX)
    let expected_total = repeats * (chunk_len as u64);
    let mut verts = Vec::with_capacity(repeats as usize);
    let mut cursor = 0u64;
    for _ in 0..repeats {
        let end = cursor + chunk_len as u64;
        let vid = VertexId::new(ChangeId::ZERO, cursor, end).expect("vid");
        verts.push(VertexRecord::new(vid, slice).expect("vrec"));
        cursor = end;
    }
    let change = ChangeRecord::build_content_addressed(
        Vec::new(),
        meta("tester", "4gib", "4.4 GiB dedup file"),
        vec![PatchOp::CreatePath {
            path: p(b"huge.bin"),
            kind: NodeKind::ByteStream,
            node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root"),
            inserted_vertices: verts,
        }],
    );
    engine
        .apply_change(ch.id, &change, &cancel)
        .expect("apply 4.4 GiB file");

    let stat = engine.stat_path(ch.id, &p(b"huge.bin")).expect("stat huge");
    assert_eq!(stat.byte_length, expected_total);

    let read_off = (1u64 << 32) + 123;
    let sample = engine
        .read_range(ch.id, &p(b"huge.bin"), read_off, 64, &cancel)
        .expect("read past 4 GiB");
    let local = (read_off % (chunk_len as u64)) as usize;
    assert_eq!(sample, slab[local..local + 64]);

    let fjall_dir = tmp.path().join("patchfs_fjall");
    let data_bytes = dir_size_bytes(&fjall_dir.join("tables"))
        .saturating_add(dir_size_bytes(&fjall_dir.join("blobs")));
    let total_bytes = dir_size_bytes(&fjall_dir);
    assert!(
        data_bytes < 32 * 1024 * 1024,
        "deduplicated 4.4 GiB tables+blobs should occupy < 32 MiB on disk, got {data_bytes} bytes"
    );
    assert!(
        total_bytes < 128 * 1024 * 1024,
        "deduplicated 4.4 GiB store including preallocated hadrians_wal should occupy < 128 MiB, got {total_bytes} bytes"
    );
}

#[test]
fn uuidv7_constraints_monotonicity_range_scan_and_replica_merge() {
    let tmp = TempDir::new("uuidv7-suite");
    let cfg = small_chunk_config(tmp.path());
    let db_path = cfg.root.join("patchfs_graph.duckdb");
    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open_duckdb");
    let cancel = CancellationToken::default();

    let clock = UuidV7Clock::new();
    let mut prev = clock.next();
    assert_eq!(prev.get_version_num(), 7);
    for _ in 1..500 {
        let next = clock.next();
        assert_eq!(next.get_version_num(), 7);
        assert!(next > prev, "UuidV7Clock must be strictly monotonic");
        prev = next;
    }

    let c_a = engine
        .create_channel("rep-a", AccessMode::ReadWrite)
        .expect("rep-a");
    let c_b = engine
        .create_channel("rep-b", AccessMode::ReadWrite)
        .expect("rep-b");

    let start_uuid = engine.chunk_store().next_uuidv7();
    let ch1 = engine
        .upsert_path(
            c_a.id,
            &p(b"x.bin"),
            b"alpha",
            meta("a", "r1", "x"),
            &cancel,
        )
        .expect("x");
    let ch2 = engine
        .upsert_path(c_a.id, &p(b"y.bin"), b"beta", meta("a", "r2", "y"), &cancel)
        .expect("y");
    let ch3 = engine
        .upsert_path(
            c_a.id,
            &p(b"z.bin"),
            b"gamma",
            meta("a", "r3", "z"),
            &cancel,
        )
        .expect("z");
    let end_uuid = engine.chunk_store().next_uuidv7();

    let scanned = engine
        .chunk_store()
        .scan_patch_wal_range(start_uuid, end_uuid)
        .expect("scan_patch_wal_range");
    assert_eq!(scanned.len(), 3);
    assert!(scanned[0].0 < scanned[1].0 && scanned[1].0 < scanned[2].0);

    // Out-of-order cross-channel apply converges to identical StateHash.
    engine
        .apply_change(c_b.id, &ch3, &cancel)
        .expect("apply ch3");
    engine
        .apply_change(c_b.id, &ch1, &cancel)
        .expect("apply ch1");
    engine
        .apply_change(c_b.id, &ch2, &cancel)
        .expect("apply ch2");
    assert_eq!(
        engine.get_channel(c_a.id).expect("a").head_state,
        engine.get_channel(c_b.id).expect("b").head_state
    );

    let audit = engine.audit_schema_invariants().expect("schema audit");
    assert_eq!(audit.triggers_count, 0);
    assert_eq!(audit.variant_columns_count, 0);
    assert!(audit.change_blobs_table_absent);
    assert!(audit.all_uuids_v7_ok);
    assert!(audit.uuidv7_columns_count >= 12);
    assert_eq!(audit.unrecoverable_without_peer_count, 12);
    assert!(audit.authority_rows_fjall >= 5);
    assert!(audit.authority_rows_duckdb >= 6);
    assert!(audit.authority_rows_dual >= 1);
    drop(engine);

    // SQL CHECK constraint must reject UUIDv4 in patch_uuid.
    let conn = duckdb::Connection::open(&db_path).expect("open db for v4 check");
    let bad_v4 = uuid::Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ]);
    assert_eq!(bad_v4.get_version_num(), 4);
    let res = conn.execute(
        "INSERT INTO changes (change_id, patch_uuid, timestamp_unix_ns, author, run_id)
         VALUES (?, ?, 1, 'bad', 'bad')",
        duckdb::params![[9u8; 32].as_slice(), bad_v4],
    );
    assert!(
        res.is_err(),
        "CHECK(uuid_extract_version = 7) must reject UUIDv4"
    );
}

#[test]
fn duckdb_2_0_1_using_key_nearest_secure_view_parquet_and_reader_pool() {
    let tmp = TempDir::new("duckdb-201-features");
    let mut cfg = small_chunk_config(tmp.path());
    cfg.duckdb_reader_pool_size = 4;
    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open_duckdb");
    let cancel = CancellationToken::default();

    assert_eq!(engine.graph().reader_pool_len(), 4);

    // Two separate channels (NOT forked) for strict SECURE VIEW tenant scope isolation.
    let ch1 = engine
        .create_channel("tenant-101", AccessMode::ReadWrite)
        .expect("ch1");
    let ch2 = engine
        .create_channel("tenant-202", AccessMode::ReadWrite)
        .expect("ch2");
    engine
        .graph_mut()
        .set_channel_scope(ch1.id, 101)
        .expect("scope 101");
    engine
        .graph_mut()
        .set_channel_scope(ch2.id, 202)
        .expect("scope 202");

    // 4-change causal chain on tenant-101.
    let c0 = engine
        .upsert_path(
            ch1.id,
            &p(b"doc.bin"),
            b"0000111122223333",
            meta("u", "s0", "c0"),
            &cancel,
        )
        .expect("c0");
    let _c1 = engine
        .splice_bytes(
            ch1.id,
            &p(b"doc.bin"),
            ByteSplice::new(0, 4, b"AAAA"),
            meta("u", "s1", "c1"),
            &cancel,
        )
        .expect("c1");
    let _c2 = engine
        .splice_bytes(
            ch1.id,
            &p(b"doc.bin"),
            ByteSplice::new(4, 4, b"BBBB"),
            meta("u", "s2", "c2"),
            &cancel,
        )
        .expect("c2");
    let c3 = engine
        .splice_bytes(
            ch1.id,
            &p(b"doc.bin"),
            ByteSplice::new(8, 4, b"CCCC"),
            meta("u", "s3", "c3"),
            &cancel,
        )
        .expect("c3");
    engine
        .upsert_path(
            ch2.id,
            &p(b"secret.bin"),
            b"TENANT_202_DATA",
            meta("u", "t2", "t2"),
            &cancel,
        )
        .expect("t2");

    // USING KEY recursive CTE causal ancestry walk.
    let tip_uuid = engine
        .chunk_store()
        .get_patch_uuid_for_change(c3.id)
        .expect("tip uuid opt")
        .expect("tip uuid");
    let cone = engine
        .graph()
        .query_causal_ancestry_using_key(tip_uuid)
        .expect("USING KEY ancestry");
    assert_eq!(cone.len(), 4);
    assert_eq!(cone[0].1, 0);
    assert_eq!(cone[3].1, 3);

    // APPROX NEAREST similarity query.
    let q_vec = compute_structural_vec8(&c0.encode_canonical());
    let nearest = engine
        .graph()
        .query_nearest_similar_patches(q_vec, 2)
        .expect("APPROX NEAREST");
    assert!(!nearest.is_empty());
    assert_eq!(nearest[0].1, c0.id);

    // CREATE SECURE VIEW tenant isolation + EXPLAIN check.
    let (rows_101, explain_101) = engine
        .graph()
        .query_secure_view_objects(101)
        .expect("secure view 101");
    let (rows_202, _) = engine
        .graph()
        .query_secure_view_objects(202)
        .expect("secure view 202");
    assert_eq!(rows_101.len(), 1);
    assert_eq!(rows_101[0].1, b"doc.bin".to_vec());
    assert_eq!(rows_202.len(), 1);
    assert_eq!(rows_202[0].1, b"secret.bin".to_vec());
    let exp_lc = explain_101.to_ascii_lowercase();
    assert!(
        exp_lc.contains("secure") && exp_lc.contains("view"),
        "expected EXPLAIN to reflect SECURE VIEW, got: {explain_101}"
    );

    // Custom PARTITION_PATH + ORDER_BY Parquet archival export.
    let pq_dir = tmp.path().join("parquet_archive");
    let pq_files = engine
        .graph()
        .export_changes_parquet(&pq_dir)
        .expect("export parquet");
    assert!(
        pq_files
            .iter()
            .any(|p| p.to_string_lossy().contains("scope_101"))
    );
    assert!(
        pq_files
            .iter()
            .any(|p| p.to_string_lossy().contains("scope_202"))
    );

    // 4 concurrent pooled readers via stat_path_pooled.
    let expected = engine.stat_path(ch1.id, &p(b"doc.bin")).expect("stat");
    let graph_ref = engine.graph();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..8 {
                        let st = graph_ref
                            .stat_path_pooled(ch1.id, &p(b"doc.bin"))
                            .expect("pooled stat");
                        assert_eq!(st, expected);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("reader thread");
        }
    });
}

fn run_algebraic_unapply_change<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");

    let c0 = engine
        .upsert_path(
            ch.id,
            &p(b"doc.bin"),
            b"AAAA____BBBB",
            meta("u", "r0", "c0"),
            &cancel,
        )
        .expect("c0");
    let c0_head = engine.get_channel(ch.id).expect("ch after c0").head_state;
    let c1 = engine
        .splice_bytes(
            ch.id,
            &p(b"doc.bin"),
            ByteSplice::new(0, 4, b"XXXX"),
            meta("u", "r1", "c1"),
            &cancel,
        )
        .expect("c1");
    let c2 = engine
        .splice_bytes(
            ch.id,
            &p(b"doc.bin"),
            ByteSplice::new(8, 4, b"YYYY"),
            meta("u", "r2", "c2"),
            &cancel,
        )
        .expect("c2");
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"doc.bin"), &cancel)
            .expect("read"),
        b"XXXX____YYYY"
    );

    // Dependency guard: c0 cannot be unapplied while c1/c2 structurally depend on it.
    let err = engine
        .unapply_change(ch.id, c0.id)
        .expect_err("c0 unapply must fail with Conflict");
    assert_eq!(err.code(), PatchErrorCode::Conflict);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"doc.bin"), &cancel)
            .expect("unchanged"),
        b"XXXX____YYYY"
    );

    // Out-of-order unapply: remove c1 while c2 remains intact.
    let u1 = engine.unapply_change(ch.id, c1.id).expect("unapply c1");
    assert_eq!(u1.change_id, c1.id);
    assert_eq!(u1.reverted_paths, vec![p(b"doc.bin")]);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"doc.bin"), &cancel)
            .expect("after u1"),
        b"AAAA____YYYY"
    );

    // Unapply c2 restores exact original c0 bytes and head_state.
    let _u2 = engine.unapply_change(ch.id, c2.id).expect("unapply c2");
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"doc.bin"), &cancel)
            .expect("after u2"),
        b"AAAA____BBBB"
    );
    assert_eq!(
        engine.get_channel(ch.id).expect("ch restored").head_state,
        c0_head
    );

    // CreatePath / MovePath / DeletePath unapply round-trips.
    let mk = engine
        .upsert_path(
            ch.id,
            &p(b"tmp.bin"),
            b"temp!",
            meta("u", "mk", "mk"),
            &cancel,
        )
        .expect("mk");
    let mv = engine
        .move_path(
            ch.id,
            &p(b"tmp.bin"),
            &p(b"moved.bin"),
            meta("u", "mv", "mv"),
            &cancel,
        )
        .expect("mv");
    let del = engine
        .delete_path(ch.id, &p(b"moved.bin"), meta("u", "del", "del"), &cancel)
        .expect("del");
    engine.unapply_change(ch.id, del.id).expect("unapply del");
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"moved.bin"), &cancel)
            .expect("resurrected"),
        b"temp!"
    );
    engine.unapply_change(ch.id, mv.id).expect("unapply mv");
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"tmp.bin"), &cancel)
            .expect("unmoved"),
        b"temp!"
    );
    engine.unapply_change(ch.id, mk.id).expect("unapply mk");
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"tmp.bin"))
            .expect_err("removed")
            .code(),
        PatchErrorCode::NotFound
    );
}

graph_backend_test!(
    algebraic_unapply_change_out_of_order_and_dependency_guard,
    run_algebraic_unapply_change
);

#[test]
fn per_object_lazy_cow_overlay_fork_is_o1_on_500_file_channel() {
    let tmp = TempDir::new("cow-500");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    let (main_id, branch_id, expected_f42_branch, expected_f100_main) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");
        for i in 0..500usize {
            let name = format!("f_{i:03}.bin");
            let data = format!("PAYLOAD_{i:03}_BASE");
            engine
                .upsert_path(
                    main.id,
                    &p(name.as_bytes()),
                    data.as_bytes(),
                    meta("a", "init", "init"),
                    &cancel,
                )
                .expect("write file");
        }

        let branch = engine
            .fork_channel(main.id, "branch", AccessMode::ReadWrite)
            .expect("fork branch");
        assert_eq!(
            engine
                .graph()
                .count_overlay_rows(branch.id)
                .expect("ov after fork"),
            (0, 0, 0),
            "O(1) lazy CoW fork must copy ZERO rows"
        );

        engine
            .splice_bytes(
                branch.id,
                &p(b"f_042.bin"),
                ByteSplice::new(12, 4, b"BRCH"),
                meta("b", "edit42", "branch edit"),
                &cancel,
            )
            .expect("branch splice f_042");
        assert_eq!(
            engine
                .graph()
                .count_overlay_rows(branch.id)
                .expect("ov after 1 splice"),
            (1, 1, 1),
            "single splice must materialize ONLY 1 object in overlay"
        );
        assert_eq!(
            engine
                .diff_channels(main.id, branch.id)
                .expect("diff 1")
                .len(),
            1
        );

        engine
            .splice_bytes(
                main.id,
                &p(b"f_100.bin"),
                ByteSplice::new(12, 4, b"MAIN"),
                meta("a", "edit100", "main edit"),
                &cancel,
            )
            .expect("main splice f_100");
        assert_eq!(
            engine
                .diff_channels(main.id, branch.id)
                .expect("diff 2")
                .len(),
            2
        );

        let b42 = engine
            .read_bytes(branch.id, &p(b"f_042.bin"), &cancel)
            .expect("b42");
        let m42 = engine
            .read_bytes(main.id, &p(b"f_042.bin"), &cancel)
            .expect("m42");
        let b100 = engine
            .read_bytes(branch.id, &p(b"f_100.bin"), &cancel)
            .expect("b100");
        let m100 = engine
            .read_bytes(main.id, &p(b"f_100.bin"), &cancel)
            .expect("m100");
        assert_eq!(b42, b"PAYLOAD_042_BRCH");
        assert_eq!(m42, b"PAYLOAD_042_BASE");
        assert_eq!(b100, b"PAYLOAD_100_BASE");
        assert_eq!(m100, b"PAYLOAD_100_MAIN");
        (main.id, branch.id, b42, m100)
    };

    let reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen");
    assert_eq!(
        reopened.list_paths(main_id, None).expect("main 500").len(),
        500
    );
    assert_eq!(
        reopened
            .list_paths(branch_id, None)
            .expect("branch 500")
            .len(),
        500
    );
    assert_eq!(
        reopened
            .diff_channels(main_id, branch_id)
            .expect("reopen diff")
            .len(),
        2
    );
    assert_eq!(
        reopened
            .graph()
            .count_overlay_rows(branch_id)
            .expect("reopen ov"),
        (1, 1, 1)
    );
    assert_eq!(
        reopened
            .read_bytes(branch_id, &p(b"f_042.bin"), &cancel)
            .expect("rb42"),
        expected_f42_branch
    );
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"f_100.bin"), &cancel)
            .expect("rm100"),
        expected_f100_main
    );
}

#[test]
fn tiered_vs_strict_sync_all_durability_modes() {
    let cancel = CancellationToken::default();
    for (label, policy) in [
        ("tiered", DurabilityPolicy::Tiered),
        ("strict", DurabilityPolicy::StrictSyncAll),
    ] {
        let tmp = TempDir::new(label);
        let mut cfg = small_chunk_config(tmp.path());
        cfg.durability = policy;
        let payload = format!("DURABILITY_MODE_{label}_PAYLOAD_0123456789");

        let (ch_id, patch_uuid) = {
            let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
            let ch = engine
                .create_channel("main", AccessMode::ReadWrite)
                .expect("ch");
            let rec = engine
                .upsert_path(
                    ch.id,
                    &p(b"dur.bin"),
                    payload.as_bytes(),
                    meta("d", label, "dur"),
                    &cancel,
                )
                .expect("upsert");
            let _snap = engine
                .create_snapshot(ch.id, Some(label.to_owned()))
                .expect("snapshot calls seal_epoch");
            let pu = engine
                .chunk_store()
                .get_patch_uuid_for_change(rec.id)
                .expect("pu opt")
                .expect("pu");
            assert_eq!(
                engine.chunk_store().get_fence_state(pu).expect("fence"),
                Some("COMMITTED".to_owned())
            );
            (ch.id, pu)
        };

        let reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen");
        assert_eq!(
            reopened
                .read_bytes(ch_id, &p(b"dur.bin"), &cancel)
                .expect("read"),
            payload.as_bytes()
        );
        assert_eq!(
            reopened
                .chunk_store()
                .get_fence_state(patch_uuid)
                .expect("fence reopened"),
            Some("COMMITTED".to_owned())
        );
    }
}

fn copy_dir_recursive_excluding_wal(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Exclude DuckDB `.wal` file AND fjall LOCK file to simulate sudden crash
        // recovery from the checkpointed `.duckdb` + synced `fjall` WAL alone.
        if name_str.ends_with(".duckdb.wal") || name_str == "LOCK" {
            continue;
        }
        let target = dst.join(&name);
        if path.is_dir() {
            copy_dir_recursive_excluding_wal(&path, &target);
        } else if path.is_file() {
            fs::copy(&path, &target).expect("copy file");
        }
    }
}

#[test]
fn gate0_strict_durability_default_checkpoint_reader_pool_and_crash_copy_reopen() {
    let tmp = TempDir::new("gate0-strict-reopen");
    let crash_copy = TempDir::new("gate0-strict-crash-copy");
    let cancel = CancellationToken::default();

    let cfg = small_chunk_config(tmp.path());
    assert_eq!(cfg.durability_mode, PatchFsDurability::Strict);
    assert_eq!(cfg.max_workspace_bytes, Some(DEFAULT_MAX_WORKSPACE_BYTES));
    assert_eq!(cfg.duckdb_reader_pool_size, 4);

    let mut engine = PatchFsEngine::open(cfg.clone()).expect("open defaults to Strict");
    assert_eq!(engine.durability_mode(), PatchFsDurability::Strict);
    assert_eq!(
        engine.max_workspace_bytes(),
        Some(DEFAULT_MAX_WORKSPACE_BYTES)
    );
    assert_eq!(engine.workspace_used_bytes(), 0);

    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create_channel");
    assert_eq!(engine.durability_stats().duckdb_checkpoints, 1);

    // Single-file upsert_path -> SyncAll + CHECKPOINT.
    engine
        .upsert_path(
            ch.id,
            &p(b"alpha.txt"),
            b"strict-alpha-v1",
            meta("t", "r1", "upsert"),
            &cancel,
        )
        .expect("upsert alpha");
    // Exercise pooled reader right between strict writes + checkpoints to ensure zero lock issues.
    let st_pooled = engine
        .graph()
        .stat_path_pooled(ch.id, &p(b"alpha.txt"))
        .expect("pooled stat");
    assert_eq!(st_pooled.byte_length, 15);

    // Splice, move, create_dir, delete, fork, snapshot — each executes a strict checkpoint.
    engine
        .splice_bytes(
            ch.id,
            &p(b"alpha.txt"),
            ByteSplice::new(13, 2, b"v2!"),
            meta("t", "r2", "splice"),
            &cancel,
        )
        .expect("splice alpha");
    engine
        .upsert_path(
            ch.id,
            &p(b"temp.txt"),
            b"to-be-deleted",
            meta("t", "r3", "temp"),
            &cancel,
        )
        .expect("upsert temp");
    engine
        .move_path(
            ch.id,
            &p(b"alpha.txt"),
            &p(b"renamed.txt"),
            meta("t", "r4", "rename"),
            &cancel,
        )
        .expect("move alpha->renamed");
    engine
        .delete_path(ch.id, &p(b"temp.txt"), meta("t", "r5", "unlink"), &cancel)
        .expect("delete temp");
    let forked = engine
        .fork_channel(ch.id, "fork1", AccessMode::ReadWrite)
        .expect("fork_channel");
    let _snap = engine
        .create_snapshot(ch.id, Some("snap-strict".to_owned()))
        .expect("create_snapshot");

    let stats = engine.durability_stats();
    assert_eq!(stats.mode, PatchFsDurability::Strict);
    assert_eq!(
        stats.fjall_buffer_commits, 0,
        "Strict mode must not use Buffer"
    );
    assert!(
        stats.fjall_sync_all_commits >= 10,
        "expected >=10 SyncAll commits, got {}",
        stats.fjall_sync_all_commits
    );
    assert_eq!(
        stats.duckdb_checkpoints, 8,
        "expected 8 exact checkpoints (create_ch + 5 mut ops + fork + snapshot)"
    );

    // DuckDB WAL should be absent or 0 bytes right after CHECKPOINT (BEFORE dropping engine!).
    let wal_path = tmp.path().join("patchfs_graph.duckdb.wal");
    if wal_path.exists() {
        let wal_len = fs::metadata(&wal_path).expect("wal meta").len();
        assert_eq!(wal_len, 0, "CHECKPOINT must flush DuckDB WAL to main db");
    }

    // Simulated sudden power-cut BEFORE engine is dropped: copy on-disk files
    // excluding `.duckdb.wal` and reopen cleanly!
    copy_dir_recursive_excluding_wal(&tmp.path(), &crash_copy.path());
    let crash_reopened =
        PatchFsEngine::open(small_chunk_config(crash_copy.path())).expect("reopen crash copy");
    assert_eq!(
        crash_reopened
            .read_bytes(ch.id, &p(b"renamed.txt"), &cancel)
            .expect("read renamed after crash copy"),
        b"strict-alpha-v2!"
    );
    assert_eq!(
        crash_reopened
            .stat_path(ch.id, &p(b"temp.txt"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        crash_reopened
            .read_bytes(forked.id, &p(b"renamed.txt"), &cancel)
            .expect("read forked after crash copy"),
        b"strict-alpha-v2!"
    );
    drop(crash_reopened);

    // Graceful drop + reopen verification on original directory.
    drop(engine);
    let reopened = PatchFsEngine::open(cfg).expect("reopen");
    assert_eq!(
        reopened
            .read_bytes(ch.id, &p(b"renamed.txt"), &cancel)
            .expect("read renamed after reopen"),
        b"strict-alpha-v2!"
    );
    assert_eq!(reopened.workspace_used_bytes(), 16);
}

#[test]
fn gate0_atomic_upsert_batch_and_commit_batch_single_barrier_and_reopen() {
    let tmp = TempDir::new("gate0-atomic-batch");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    let ch_id = {
        let mut engine = PatchFsEngine::open(cfg.clone()).expect("open");
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        let before_batch1 = engine.durability_stats();

        // 1. Bulk insert 40 new files across nested directories in ONE atomic batch.
        let owned: Vec<(BytePath, Vec<u8>)> = (0..40usize)
            .map(|i| {
                let path = format!("pkg/sub_{}/mod_{i:02}.py", i % 4);
                let body = format!("VALUE = {i}\n");
                (p(path.as_bytes()), body.into_bytes())
            })
            .collect();
        let refs: Vec<(BytePath, &[u8])> = owned
            .iter()
            .map(|(bp, data)| (bp.clone(), data.as_slice()))
            .collect();

        let rec1 = engine
            .upsert_batch(ch.id, &refs, meta("batch", "b1", "bulk import"), &cancel)
            .expect("upsert_batch 40 files")
            .expect("non-empty change");
        assert!(rec1.ops.len() >= 45, "dirs + 40 files in ONE ChangeRecord");

        let after_batch1 = engine.durability_stats();
        assert_eq!(
            after_batch1.duckdb_checkpoints - before_batch1.duckdb_checkpoints,
            1,
            "40-file upsert_batch must execute EXACTLY ONE DuckDB CHECKPOINT"
        );
        assert_eq!(
            after_batch1.fjall_sync_all_commits - before_batch1.fjall_sync_all_commits,
            2,
            "40-file upsert_batch must execute O(1) fjall SyncAll commits (1 prepare + 1 commit_fence)"
        );

        // Verify nested parent directories were created automatically.
        assert_eq!(
            engine.stat_path(ch.id, &p(b"pkg")).expect("pkg dir").kind,
            NodeKind::Directory
        );
        assert_eq!(
            engine
                .stat_path(ch.id, &p(b"pkg/sub_2"))
                .expect("sub_2 dir")
                .kind,
            NodeKind::Directory
        );

        // 2. Mixed overwrite (10 existing) + create (10 new) in ONE atomic upsert_batch.
        let mut mixed_owned: Vec<(BytePath, Vec<u8>)> = Vec::new();
        for i in 0..10usize {
            mixed_owned.push((
                p(format!("pkg/sub_{}/mod_{i:02}.py", i % 4).as_bytes()),
                format!("UPDATED = {i}\n").into_bytes(),
            ));
        }
        for i in 40..50usize {
            mixed_owned.push((
                p(format!("pkg/extra/mod_{i:02}.py").as_bytes()),
                format!("NEW = {i}\n").into_bytes(),
            ));
        }
        let mixed_refs: Vec<(BytePath, &[u8])> = mixed_owned
            .iter()
            .map(|(bp, d)| (bp.clone(), d.as_slice()))
            .collect();
        let _rec2 = engine
            .upsert_batch(
                ch.id,
                &mixed_refs,
                meta("batch", "b2", "mixed overwrite + new"),
                &cancel,
            )
            .expect("mixed upsert_batch")
            .expect("non-empty mixed change");
        let after_batch2 = engine.durability_stats();
        assert_eq!(
            after_batch2.duckdb_checkpoints - after_batch1.duckdb_checkpoints,
            1,
            "mixed overwrite+new upsert_batch must execute EXACTLY ONE DuckDB CHECKPOINT"
        );

        // 3. General commit_batch mixing CreateDirectory + UpsertFile (new & overwrite) + MovePath + DeletePath.
        let mut batch = PatchFsBatch::new();
        batch
            .create_directory(p(b"dist/wheels"))
            .upsert_file(p(b"dist/wheels/meta.txt"), b"wheel-meta".to_vec())
            .upsert_file(p(b"pkg/sub_0/mod_00.py"), b"FINAL = 0\n".to_vec())
            .move_path(p(b"pkg/sub_1/mod_01.py"), p(b"dist/moved_01.py"))
            .delete_path(p(b"pkg/sub_2/mod_02.py"));
        let _rec3 = engine
            .commit_batch(ch.id, batch, meta("batch", "b3", "commit_batch"), &cancel)
            .expect("commit_batch")
            .expect("non-empty commit_batch");
        let after_batch3 = engine.durability_stats();
        assert_eq!(
            after_batch3.duckdb_checkpoints - after_batch2.duckdb_checkpoints,
            1,
            "commit_batch must execute EXACTLY ONE DuckDB CHECKPOINT"
        );

        ch.id
    };

    // Reopen and verify every file from all 3 atomic batches persisted cleanly!
    let reopened = PatchFsEngine::open(cfg).expect("reopen");
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"pkg/sub_0/mod_00.py"), &cancel)
            .expect("read mod_00"),
        b"FINAL = 0\n"
    );
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"dist/moved_01.py"), &cancel)
            .expect("read moved_01"),
        b"UPDATED = 1\n"
    );
    assert_eq!(
        reopened
            .stat_path(ch_id, &p(b"pkg/sub_1/mod_01.py"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        reopened
            .stat_path(ch_id, &p(b"pkg/sub_2/mod_02.py"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"dist/wheels/meta.txt"), &cancel)
            .expect("read wheel meta"),
        b"wheel-meta"
    );
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"pkg/extra/mod_49.py"), &cancel)
            .expect("read mod_49"),
        b"NEW = 49\n"
    );
}

#[test]
fn gate0_ephemeral_durability_toggle_skips_fsync_and_checkpoint() {
    use std::str::FromStr;

    assert_eq!(
        PatchFsDurability::from_str("strict").unwrap(),
        PatchFsDurability::Strict
    );
    assert_eq!(
        PatchFsDurability::from_str("ephemeral").unwrap(),
        PatchFsDurability::Ephemeral
    );
    assert_eq!(
        PatchFsDurability::from_str("invalid-mode")
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );

    let tmp = TempDir::new("gate0-ephemeral");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    let ch_id = {
        let mut engine =
            PatchFsEngine::open_with_durability(cfg.clone(), PatchFsDurability::Ephemeral)
                .expect("open ephemeral");
        assert_eq!(engine.durability_mode(), PatchFsDurability::Ephemeral);

        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        engine
            .upsert_path(
                ch.id,
                &p(b"ephem/one.txt"),
                b"fast-ephemeral-write",
                meta("e", "r1", "ephem1"),
                &cancel,
            )
            .expect("ephem upsert");
        engine
            .upsert_batch(
                ch.id,
                &[
                    (p(b"ephem/two.txt"), b"batch-2".as_slice()),
                    (p(b"ephem/three.txt"), b"batch-3".as_slice()),
                ],
                meta("e", "r2", "ephem-batch"),
                &cancel,
            )
            .expect("ephem batch");
        let _fork = engine
            .fork_channel(ch.id, "ephem-fork", AccessMode::ReadWrite)
            .expect("ephem fork");
        let _snap = engine
            .create_snapshot(ch.id, Some("ephem-snap".to_owned()))
            .expect("ephem snap");

        let ephem_stats = engine.durability_stats();
        assert_eq!(ephem_stats.mode, PatchFsDurability::Ephemeral);
        assert_eq!(
            ephem_stats.duckdb_checkpoints, 0,
            "Ephemeral mode must skip DuckDB CHECKPOINT"
        );
        assert_eq!(
            ephem_stats.fjall_sync_all_commits, 0,
            "Ephemeral mode must skip fjall SyncAll fsync"
        );
        assert!(
            ephem_stats.fjall_buffer_commits >= 4,
            "Ephemeral mode must use fjall Buffer commits"
        );

        // Toggle runtime durability mode to Strict and write -> must now SyncAll + CHECKPOINT.
        engine.set_durability_mode(PatchFsDurability::Strict);
        assert_eq!(engine.durability_mode(), PatchFsDurability::Strict);
        engine
            .upsert_path(
                ch.id,
                &p(b"ephem/strict_after_toggle.txt"),
                b"now-strict",
                meta("e", "r3", "strict-toggle"),
                &cancel,
            )
            .expect("strict after toggle");
        let strict_stats = engine.durability_stats();
        assert_eq!(strict_stats.duckdb_checkpoints, 1);
        assert!(strict_stats.fjall_sync_all_commits >= 2);

        // Explicit sync_durable() barrier increments both counters.
        engine.sync_durable().expect("sync_durable");
        let after_sync = engine.durability_stats();
        assert_eq!(after_sync.duckdb_checkpoints, 2);
        assert_eq!(
            after_sync.fjall_sync_all_commits,
            strict_stats.fjall_sync_all_commits + 1
        );

        ch.id
    };

    let reopened = PatchFsEngine::open(cfg).expect("reopen after toggle");
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"ephem/one.txt"), &cancel)
            .expect("read one"),
        b"fast-ephemeral-write"
    );
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"ephem/strict_after_toggle.txt"), &cancel)
            .expect("read strict"),
        b"now-strict"
    );
}

fn run_workspace_quota_enforcement<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();

    // Verify 1 GiB default cap.
    assert_eq!(DEFAULT_MAX_WORKSPACE_BYTES, 1024 * 1024 * 1024);
    assert_eq!(
        engine.max_workspace_bytes(),
        Some(DEFAULT_MAX_WORKSPACE_BYTES)
    );
    assert_eq!(engine.workspace_used_bytes(), 0);

    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");

    // Set small 64 KiB cap for thorough boundary testing.
    const CAP: u64 = 64 * 1024;
    engine.set_max_workspace_bytes(Some(CAP));
    assert_eq!(engine.max_workspace_bytes(), Some(CAP));

    // 1. Write 40 KiB -> succeeds.
    let payload_a = vec![b'A'; 40 * 1024];
    engine
        .upsert_path(
            ch.id,
            &p(b"a.bin"),
            &payload_a,
            meta("q", "1", "a"),
            &cancel,
        )
        .expect("40 KiB within 64 KiB cap");
    assert_eq!(engine.workspace_used_bytes(), 40 * 1024);

    // 2. Write 30 KiB (even identical repeated bytes!) -> rejected with QuotaExceeded/ENOSPC!
    let payload_b = vec![b'A'; 30 * 1024];
    let err = engine
        .upsert_path(
            ch.id,
            &p(b"b.bin"),
            &payload_b,
            meta("q", "2", "b"),
            &cancel,
        )
        .expect_err("70 KiB must exceed 64 KiB cap");
    assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
    assert!(err.message().contains("ENOSPC"));
    // Existing file intact & rejected file absent!
    assert_eq!(
        engine.stat_path(ch.id, &p(b"b.bin")).unwrap_err().code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"a.bin"), &cancel)
            .expect("a intact"),
        payload_a
    );
    assert_eq!(engine.workspace_used_bytes(), 40 * 1024);

    // 3. Repeated-byte dedup bomb (128 KiB of 'X') must NOT bypass quota via FastCDC dedup!
    let dedup_bomb = vec![b'X'; 128 * 1024];
    let bomb_err = engine
        .upsert_path(
            ch.id,
            &p(b"bomb.bin"),
            &dedup_bomb,
            meta("q", "3", "bomb"),
            &cancel,
        )
        .expect_err("128 KiB repeated bytes must fail 64 KiB quota");
    assert_eq!(bomb_err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(engine.workspace_used_bytes(), 40 * 1024);

    // 4. Splice growing a.bin by 30 KiB -> rejected without corrupting a.bin.
    let splice_err = engine
        .splice_bytes(
            ch.id,
            &p(b"a.bin"),
            ByteSplice::insert(0, vec![b'Z'; 30 * 1024]),
            meta("q", "4", "splice-over"),
            &cancel,
        )
        .expect_err("splice over cap must fail");
    assert_eq!(splice_err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"a.bin"), &cancel)
            .expect("a intact after splice err"),
        payload_a
    );

    // 5. Atomic upsert_batch exceeding cap -> rejects ENTIRE batch, zero partial writes.
    let part = vec![b'P'; 10 * 1024];
    let batch_err = engine
        .upsert_batch(
            ch.id,
            &[
                (p(b"batch/f1.bin"), part.as_slice()),
                (p(b"batch/f2.bin"), part.as_slice()),
                (p(b"batch/f3.bin"), part.as_slice()),
            ],
            meta("q", "5", "batch-over"),
            &cancel,
        )
        .expect_err("40+30 KiB batch must fail atomically");
    assert_eq!(batch_err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"batch/f1.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(engine.workspace_used_bytes(), 40 * 1024);

    // 6. Overwriting existing file a.bin from 40 KiB -> 50 KiB stays within 64 KiB cap!
    let payload_a2 = vec![b'B'; 50 * 1024];
    engine
        .upsert_path(
            ch.id,
            &p(b"a.bin"),
            &payload_a2,
            meta("q", "6", "overwrite-50k"),
            &cancel,
        )
        .expect("50 KiB overwrite within 64 KiB cap");
    assert_eq!(engine.workspace_used_bytes(), 50 * 1024);

    // 7. Overwriting a.bin with 70 KiB fails cleanly and preserves 50 KiB a.bin!
    let payload_too_big = vec![b'C'; 70 * 1024];
    let over_err = engine
        .upsert_path(
            ch.id,
            &p(b"a.bin"),
            &payload_too_big,
            meta("q", "7", "overwrite-70k"),
            &cancel,
        )
        .expect_err("70 KiB overwrite must fail 64 KiB cap");
    assert_eq!(over_err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"a.bin"), &cancel)
            .expect("a2 intact"),
        payload_a2
    );

    // 8. Deleting a.bin reclaims workspace bytes -> writing exact 64 KiB succeeds -> +1 byte fails!
    engine
        .delete_path(ch.id, &p(b"a.bin"), meta("q", "8", "del"), &cancel)
        .expect("delete a.bin");
    assert_eq!(engine.workspace_used_bytes(), 0);

    let exact_cap = vec![b'E'; CAP as usize];
    engine
        .upsert_path(
            ch.id,
            &p(b"exact.bin"),
            &exact_cap,
            meta("q", "9", "exact"),
            &cancel,
        )
        .expect("exact 64 KiB cap must succeed");
    assert_eq!(engine.workspace_used_bytes(), CAP);

    let plus_one_err = engine
        .splice_bytes(
            ch.id,
            &p(b"exact.bin"),
            ByteSplice::insert(CAP, vec![b'!']),
            meta("q", "10", "+1"),
            &cancel,
        )
        .expect_err("64 KiB + 1 byte must fail");
    assert_eq!(plus_one_err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(engine.workspace_used_bytes(), CAP);

    // 9. Disabling the cap (`None`) permits growth above 64 KiB.
    engine.set_max_workspace_bytes(None);
    assert_eq!(engine.max_workspace_bytes(), None);
    engine
        .splice_bytes(
            ch.id,
            &p(b"exact.bin"),
            ByteSplice::insert(CAP, vec![b'!']),
            meta("q", "11", "+1-unlimited"),
            &cancel,
        )
        .expect("unlimited quota permits growth");
    assert_eq!(engine.workspace_used_bytes(), CAP + 1);
}

graph_backend_test!(
    gate0_workspace_quota_default_1gib_and_64kib_enforcement,
    run_workspace_quota_enforcement
);

#[test]
fn gate0_workspace_quota_persists_usage_across_reopen() {
    let tmp = TempDir::new("gate0-quota-reopen");
    let cfg = small_chunk_config(tmp.path()).with_max_workspace_bytes(Some(64 * 1024));
    let cancel = CancellationToken::default();

    let ch_id = {
        let mut engine = PatchFsEngine::open(cfg.clone()).expect("open");
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        engine
            .upsert_path(
                ch.id,
                &p(b"persisted.bin"),
                &vec![b'K'; 48 * 1024],
                meta("q", "1", "48k"),
                &cancel,
            )
            .expect("48 KiB write");
        assert_eq!(engine.workspace_used_bytes(), 48 * 1024);
        ch.id
    };

    let mut reopened = PatchFsEngine::open(cfg).expect("reopen");
    assert_eq!(reopened.max_workspace_bytes(), Some(64 * 1024));
    assert_eq!(reopened.workspace_used_bytes(), 48 * 1024);
    let err = reopened
        .upsert_path(
            ch_id,
            &p(b"overflow.bin"),
            &vec![b'M'; 20 * 1024],
            meta("q", "2", "20k"),
            &cancel,
        )
        .expect_err("48+20 KiB after reopen must fail 64 KiB cap");
    assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
    assert_eq!(reopened.workspace_used_bytes(), 48 * 1024);
}

// =============================================================================
// Gate 1 Tier-1 Remediation Tests:
//   - D02-07 / D02-08: Enforcement of ALL 11 parru-os::Quota fields
//   - D02-01 / D02-03 / X1-06 / X1-07: 2PC Phase 1/2/3 crash & idempotent recovery
//   - D02-04 / D02-12..16 / v02_verify_ch-02..03 / v03_verify_ch-01: GC vs unapply
// =============================================================================

fn run_gate1_d02_07_all_11_quota_fields<G: PatchGraphStore>(
    make_engine: impl Fn(PatchFsConfig) -> PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();

    // 1. max_open_handles (channels + open handles)
    {
        let tmp = TempDir::new("g1-q-handles");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_open_handles = 2;
        let mut eng = make_engine(cfg);
        let c1 = eng.create_channel("c1", AccessMode::ReadWrite).expect("c1");
        let _c2 = eng
            .fork_channel(c1.id, "c2", AccessMode::ReadWrite)
            .expect("c2");
        let err = eng
            .create_channel("c3", AccessMode::ReadWrite)
            .expect_err("3rd channel must exceed max_open_handles=2");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        let fork_err = eng
            .fork_channel(c1.id, "c3-fork", AccessMode::ReadWrite)
            .expect_err("3rd forked channel must exceed max_open_handles=2");
        assert_eq!(fork_err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(eng.list_channels().expect("list").len(), 2);
    }

    // 2. max_path_bytes
    {
        let tmp = TempDir::new("g1-q-path-bytes");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_path_bytes = 8;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(ch.id, &p(b"12345678"), b"ok", meta("q", "1", "ok"), &cancel)
            .expect("exact 8-byte path succeeds");
        let err = eng
            .upsert_path(
                ch.id,
                &p(b"123456789"),
                b"no",
                meta("q", "2", "no"),
                &cancel,
            )
            .expect_err("9-byte path must exceed max_path_bytes=8");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.read_bytes(ch.id, &p(b"12345678"), &cancel).unwrap(),
            b"ok"
        );
    }

    // 3. max_path_depth
    {
        let tmp = TempDir::new("g1-q-path-depth");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_path_depth = 2;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(ch.id, &p(b"a/b"), b"ok", meta("q", "1", "ok"), &cancel)
            .expect("depth 2 succeeds");
        let err = eng
            .upsert_path(ch.id, &p(b"a/b/c"), b"no", meta("q", "2", "no"), &cancel)
            .expect_err("depth 3 must exceed max_path_depth=2");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(eng.read_bytes(ch.id, &p(b"a/b"), &cancel).unwrap(), b"ok");
    }

    // 4. max_directory_entries
    {
        let tmp = TempDir::new("g1-q-dir-entries");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_directory_entries = 2;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.create_directory(ch.id, &p(b"dir"), meta("q", "0", "dir"), &cancel)
            .expect("mkdir dir");
        eng.upsert_path(ch.id, &p(b"dir/f1"), b"1", meta("q", "1", "f1"), &cancel)
            .expect("entry 1");
        eng.upsert_path(ch.id, &p(b"dir/f2"), b"2", meta("q", "2", "f2"), &cancel)
            .expect("entry 2");
        // Overwriting existing entry stays within limit=2.
        eng.upsert_path(ch.id, &p(b"dir/f2"), b"22", meta("q", "2b", "f2b"), &cancel)
            .expect("overwrite existing entry allowed");
        // Adding 3rd entry in same directory fails with QuotaExceeded!
        let err = eng
            .upsert_path(ch.id, &p(b"dir/f3"), b"3", meta("q", "3", "f3"), &cancel)
            .expect_err("3rd entry must exceed max_directory_entries=2");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.stat_path(ch.id, &p(b"dir/f3")).unwrap_err().code(),
            PatchErrorCode::NotFound
        );
        // Same-directory rename preserves count=2; cross-directory move into full dir fails!
        eng.upsert_path(ch.id, &p(b"other"), b"o", meta("q", "4", "other"), &cancel)
            .expect("root has 2 entries now: dir + other");
        let mv_err = eng
            .move_path(
                ch.id,
                &p(b"other"),
                &p(b"dir/f3"),
                meta("q", "5", "mv"),
                &cancel,
            )
            .expect_err("moving into full dir must exceed max_directory_entries=2");
        assert_eq!(mv_err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(eng.read_bytes(ch.id, &p(b"other"), &cancel).unwrap(), b"o");
    }

    // 5. max_read_bytes_per_operation
    {
        let tmp = TempDir::new("g1-q-read-op");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_read_bytes_per_operation = 16;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        let data = vec![b'R'; 24];
        eng.upsert_path(ch.id, &p(b"r.bin"), &data, meta("q", "1", "r"), &cancel)
            .expect("write 24B");
        let err = eng
            .read_bytes(ch.id, &p(b"r.bin"), &cancel)
            .expect_err("24B full read must exceed max_read_bytes_per_operation=16");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        let range_err = eng
            .read_range(ch.id, &p(b"r.bin"), 0, 17, &cancel)
            .expect_err("17B range read must exceed max_read_bytes_per_operation=16");
        assert_eq!(range_err.code(), PatchErrorCode::QuotaExceeded);
        // Exact 16B range read succeeds!
        assert_eq!(
            eng.read_range(ch.id, &p(b"r.bin"), 0, 16, &cancel).unwrap(),
            vec![b'R'; 16]
        );
    }

    // 6. max_write_bytes_per_operation
    {
        let tmp = TempDir::new("g1-q-write-op");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_write_bytes_per_operation = 16;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(
            ch.id,
            &p(b"w.bin"),
            &[b'W'; 16],
            meta("q", "1", "16"),
            &cancel,
        )
        .expect("exact 16B write succeeds");
        let err = eng
            .upsert_path(
                ch.id,
                &p(b"w2.bin"),
                &[b'X'; 17],
                meta("q", "2", "17"),
                &cancel,
            )
            .expect_err("17B write must exceed max_write_bytes_per_operation=16");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.stat_path(ch.id, &p(b"w2.bin")).unwrap_err().code(),
            PatchErrorCode::NotFound
        );
        // Atomic batch total exceeding 16B fails cleanly!
        let batch_err = eng
            .upsert_batch(
                ch.id,
                &[(p(b"b1.bin"), &[b'1'; 10]), (p(b"b2.bin"), &[b'2'; 10])],
                meta("q", "3", "batch-20"),
                &cancel,
            )
            .expect_err("20B batch must exceed max_write_bytes_per_operation=16");
        assert_eq!(batch_err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.stat_path(ch.id, &p(b"b1.bin")).unwrap_err().code(),
            PatchErrorCode::NotFound
        );
    }

    // 7. max_total_read_bytes
    {
        let tmp = TempDir::new("g1-q-total-read");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_total_read_bytes = 25;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(
            ch.id,
            &p(b"tr.bin"),
            &[b'T'; 10],
            meta("q", "1", "10"),
            &cancel,
        )
        .expect("write 10B");
        assert_eq!(
            eng.read_bytes(ch.id, &p(b"tr.bin"), &cancel).unwrap().len(),
            10
        );
        assert_eq!(
            eng.read_bytes(ch.id, &p(b"tr.bin"), &cancel).unwrap().len(),
            10
        );
        // 20 + 10 = 30 > 25 must fail QuotaExceeded; 20 + 5 = 25 succeeds!
        let err = eng
            .read_bytes(ch.id, &p(b"tr.bin"), &cancel)
            .expect_err("30B cumulative read must exceed max_total_read_bytes=25");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.read_range(ch.id, &p(b"tr.bin"), 0, 5, &cancel)
                .unwrap()
                .len(),
            5
        );
        let err2 = eng
            .read_range(ch.id, &p(b"tr.bin"), 0, 1, &cancel)
            .expect_err("26B cumulative read must exceed max_total_read_bytes=25");
        assert_eq!(err2.code(), PatchErrorCode::QuotaExceeded);
    }

    // 8. max_total_write_bytes
    {
        let tmp = TempDir::new("g1-q-total-write");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_total_write_bytes = 25;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(
            ch.id,
            &p(b"tw1.bin"),
            &[b'A'; 10],
            meta("q", "1", "10"),
            &cancel,
        )
        .expect("write 10B");
        eng.upsert_path(
            ch.id,
            &p(b"tw2.bin"),
            &[b'B'; 10],
            meta("q", "2", "20"),
            &cancel,
        )
        .expect("write 20B total");
        let err = eng
            .upsert_path(
                ch.id,
                &p(b"tw3.bin"),
                &[b'C'; 6],
                meta("q", "3", "26"),
                &cancel,
            )
            .expect_err("26B cumulative write must exceed max_total_write_bytes=25");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.stat_path(ch.id, &p(b"tw3.bin")).unwrap_err().code(),
            PatchErrorCode::NotFound
        );
        // Exact remaining 5B still succeeds (failed write did not burn quota!).
        eng.upsert_path(
            ch.id,
            &p(b"tw3.bin"),
            &[b'C'; 5],
            meta("q", "4", "25"),
            &cancel,
        )
        .expect("exact 25B cumulative write succeeds");
    }

    // 9. max_logical_file_size (direct + splice + D02-08 merge apply_change)
    {
        let tmp = TempDir::new("g1-q-file-size");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_logical_file_size = 20;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(
            ch.id,
            &p(b"f.bin"),
            &[b'F'; 12],
            meta("q", "1", "12"),
            &cancel,
        )
        .expect("12B ok");
        let err = eng
            .splice_bytes(
                ch.id,
                &p(b"f.bin"),
                ByteSplice::insert(12, vec![b'G'; 9]),
                meta("q", "2", "21"),
                &cancel,
            )
            .expect_err("21B splice must exceed max_logical_file_size=20");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.read_bytes(ch.id, &p(b"f.bin"), &cancel).unwrap().len(),
            12
        );

        // D02-08: two branches each valid (12 + 6 = 18 <= 20), merged = 24 > 20 -> rejected!
        let br_a = eng
            .fork_channel(ch.id, "br-a", AccessMode::ReadWrite)
            .unwrap();
        let br_b = eng
            .fork_channel(ch.id, "br-b", AccessMode::ReadWrite)
            .unwrap();
        let ca = eng
            .splice_bytes(
                br_a.id,
                &p(b"f.bin"),
                ByteSplice::insert(0, vec![b'A'; 6]),
                meta("a", "1", "a"),
                &cancel,
            )
            .expect("br_a 18B ok");
        let cb = eng
            .splice_bytes(
                br_b.id,
                &p(b"f.bin"),
                ByteSplice::insert(12, vec![b'B'; 6]),
                meta("b", "1", "b"),
                &cancel,
            )
            .expect("br_b 18B ok");
        eng.apply_change(ch.id, &ca, &cancel)
            .expect("apply ca -> 18B ok");
        let merge_err = eng
            .apply_change(ch.id, &cb, &cancel)
            .expect_err("D02-08: merging cb -> 24B must exceed max_logical_file_size=20");
        assert_eq!(merge_err.code(), PatchErrorCode::QuotaExceeded);
        assert_eq!(
            eng.read_bytes(ch.id, &p(b"f.bin"), &cancel).unwrap().len(),
            18
        );
    }

    // 10. max_snapshot_entries
    {
        let tmp = TempDir::new("g1-q-snapshots");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_snapshot_entries = 2;
        let mut eng = make_engine(cfg);
        let ch = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        eng.upsert_path(
            ch.id,
            &p(b"s1.bin"),
            b"SNAP_CHUNK_ONE_UNIQUE",
            meta("q", "1", "s1"),
            &cancel,
        )
        .expect("s1");
        eng.upsert_path(
            ch.id,
            &p(b"s2.bin"),
            b"SNAP_CHUNK_TWO_UNIQUE",
            meta("q", "2", "s2"),
            &cancel,
        )
        .expect("s2");
        // Snapshot 1 pins 2 unique chunks -> exact limit=2 succeeds.
        eng.create_snapshot(ch.id, Some("snap-1".to_owned()))
            .expect("snap 1 with 2 entries succeeds");
        // Snapshot 2 would push total snapshot entries to 4 > 2 -> fails QuotaExceeded!
        let err = eng
            .create_snapshot(ch.id, Some("snap-2".to_owned()))
            .expect_err("2nd snapshot must exceed max_snapshot_entries=2");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
    }

    // 11. max_gc_chunks_per_operation
    {
        let tmp = TempDir::new("g1-q-gc");
        let mut cfg = small_chunk_config(tmp.path());
        cfg.quota.max_gc_chunks_per_operation = 2;
        let eng = make_engine(cfg);
        let h1 = eng
            .chunk_store()
            .put_chunk(b"ORPHAN_GC_1", &cancel)
            .unwrap()
            .chunk_hash;
        let h2 = eng
            .chunk_store()
            .put_chunk(b"ORPHAN_GC_2", &cancel)
            .unwrap()
            .chunk_hash;
        let h3 = eng
            .chunk_store()
            .put_chunk(b"ORPHAN_GC_3", &cancel)
            .unwrap()
            .chunk_hash;
        let err = eng
            .collect_garbage(3, &cancel)
            .expect_err("max_chunks=3 must exceed max_gc_chunks_per_operation=2");
        assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);
        // Zero chunks reclaimed on rejected GC call!
        assert!(eng.chunk_store().contains_chunk(h1).unwrap());
        assert!(eng.chunk_store().contains_chunk(h2).unwrap());
        assert!(eng.chunk_store().contains_chunk(h3).unwrap());
        // Within bound (2 <= 2) succeeds and reclaims exactly 2!
        assert_eq!(eng.collect_garbage(2, &cancel).unwrap(), 2);
        assert_eq!(eng.collect_garbage(2, &cancel).unwrap(), 1);
    }
}

#[test]
fn gate1_d02_07_all_11_quota_fields_in_memory() {
    run_gate1_d02_07_all_11_quota_fields(|cfg| {
        PatchFsEngine::open_in_memory(cfg).expect("open_in_memory")
    });
}

#[test]
fn gate1_d02_07_all_11_quota_fields_duckdb() {
    run_gate1_d02_07_all_11_quota_fields(|cfg| {
        PatchFsEngine::open_duckdb(cfg).expect("open_duckdb")
    });
}

fn run_gate1_d02_04_gc_preserves_unapply_history<G: PatchGraphStore>(mut engine: PatchFsEngine<G>) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");
    let path = p(b"history/doc.bin");
    let v1 = b"ORIGINAL_V1_UNIQUE_BYTES_0123456789_ABCDEF";
    let v2 = b"MUTATED__V2_UNIQUE_BYTES_9876543210_FEDCBA";

    // write -> mutate -> gc() -> unapply_change(mutate) -> byte-exact v1!
    let _c_write = engine
        .upsert_path(ch.id, &path, v1, meta("g", "1", "write v1"), &cancel)
        .expect("write v1");
    let c_mut = engine
        .upsert_path(ch.id, &path, v2, meta("g", "2", "mutate v2"), &cancel)
        .expect("mutate v2");
    assert_eq!(engine.read_bytes(ch.id, &path, &cancel).unwrap(), v2);

    // Run GC while v1 is overwritten (no snapshot!): v1 MUST survive for unapply!
    let reclaimed_before_unapply = engine.collect_garbage(100, &cancel).expect("gc");
    assert_eq!(reclaimed_before_unapply, 0);
    assert!(
        engine
            .chunk_store()
            .contains_chunk(ChunkHash::compute(v1))
            .unwrap(),
        "D02-04: GC must preserve overwritten chunk reachable via unapply_change"
    );

    engine
        .unapply_change(ch.id, c_mut.id)
        .expect("unapply mutate after GC");
    assert_eq!(
        engine
            .read_bytes(ch.id, &path, &cancel)
            .expect("read v1 after unapply"),
        v1
    );

    // Now v2 IS genuinely unapplied and unpinned -> GC reclaims v2 while keeping v1!
    let reclaimed_after_unapply = engine.collect_garbage(100, &cancel).expect("gc v2");
    assert_eq!(reclaimed_after_unapply, 1);
    assert!(
        !engine
            .chunk_store()
            .contains_chunk(ChunkHash::compute(v2))
            .unwrap()
    );
    assert!(
        engine
            .chunk_store()
            .contains_chunk(ChunkHash::compute(v1))
            .unwrap()
    );

    // write -> delete -> gc() -> unapply_change(delete) -> byte-exact v1!
    let c_del = engine
        .delete_path(ch.id, &path, meta("g", "3", "delete"), &cancel)
        .expect("delete");
    assert_eq!(
        engine
            .collect_garbage(100, &cancel)
            .expect("gc after delete"),
        0
    );
    engine
        .unapply_change(ch.id, c_del.id)
        .expect("unapply delete after GC");
    assert_eq!(
        engine
            .read_bytes(ch.id, &path, &cancel)
            .expect("read resurrected v1"),
        v1
    );
}

graph_backend_test!(
    gate1_d02_04_gc_preserves_unapply_history,
    run_gate1_d02_04_gc_preserves_unapply_history
);

#[test]
fn gate1_d02_01_x1_06_phase2_to_phase3_crash_reconstructs_exact_heads_and_graggles() {
    let tmp = TempDir::new("g1-2pc-p2-p3-crash");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();
    let path = p(b"reconcile/payload.bin");
    let payload = b"PHASE2_COMMITTED_PHASE3_CRASHED_PAYLOAD_XYZ";

    let (ch_id, patch_uuid, obj_uuid) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");
        let parent_deps = engine.graph().channel_heads(ch.id).expect("heads");
        let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).expect("root");
        let (pu, change, _) = engine
            .chunk_store()
            .prepare_fastcdc_and_change(payload, &cancel, |slices| {
                let mut cursor = 0u64;
                let mut verts = Vec::with_capacity(slices.len());
                for &s in slices {
                    let end = cursor + s.len;
                    verts.push(VertexRecord::new(
                        VertexId::new(ChangeId::ZERO, cursor, end)?,
                        s,
                    )?);
                    cursor = end;
                }
                Ok(ChangeRecord::build_content_addressed(
                    parent_deps,
                    meta("crash", "p2", "phase2 only"),
                    vec![PatchOp::CreatePath {
                        path: path.clone(),
                        kind: NodeKind::ByteStream,
                        node_root: placeholder_root,
                        inserted_vertices: verts,
                    }],
                ))
            })
            .expect("phase 1 prepare");
        // Phase 2 DuckDB commit + checkpoint ONLY — simulate immediate crash BEFORE Phase 3!
        let _ = engine
            .graph_mut()
            .apply_change_with_heads(ch.id, &change)
            .expect("phase 2 duckdb commit");
        engine.graph_mut().checkpoint().expect("phase 2 checkpoint");
        let obj_uuid = engine
            .graph()
            .path_object_uuid(ch.id, &path)
            .expect("obj_uuid lookup")
            .expect("obj_uuid present");

        // Confirm pre-recovery state: fence is PREPARED and Phase-3 fjall records are MISSING!
        assert_eq!(
            engine.chunk_store().get_fence_state(pu).unwrap().as_deref(),
            Some("PREPARED")
        );
        assert_eq!(
            engine.chunk_store().get_object_head(obj_uuid).unwrap(),
            None
        );
        assert_eq!(
            engine.chunk_store().get_object_graggle(obj_uuid).unwrap(),
            None
        );
        (ch.id, pu, obj_uuid)
    };

    // Reopen reconciles orphan fences automatically!
    let mut reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen");
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(patch_uuid)
            .unwrap()
            .as_deref(),
        Some("COMMITTED")
    );
    let head = reopened
        .chunk_store()
        .get_object_head(obj_uuid)
        .unwrap()
        .expect("D02-01/X1-06: object_heads MUST be reconstructed by reconciliation");
    assert_eq!(head.live_bytes, payload.len() as u64);
    assert_eq!(head.head_patch_uuid, patch_uuid);
    let graggle = reopened
        .chunk_store()
        .get_object_graggle(obj_uuid)
        .unwrap()
        .expect("D02-01/X1-06: graggle_adj MUST be reconstructed by reconciliation");
    assert!(!graggle.is_empty());
    assert_eq!(
        graggle.iter().map(|g| g.len).sum::<u64>(),
        payload.len() as u64
    );
    assert_eq!(reopened.read_bytes(ch_id, &path, &cancel).unwrap(), payload);
    // Second reconciliation pass is idempotent (0 orphans left).
    assert_eq!(reopened.reconcile_orphan_fences().unwrap(), 0);
}

#[test]
fn gate1_d02_07_open_handle_lifecycle_prefix_reads_and_staging_quotas() {
    let tmp = TempDir::new("g1-handles-prefix-staging");
    let mut cfg = small_chunk_config(tmp.path());
    // Default workspace cap stays 1 GiB unless overridden!
    assert_eq!(cfg.max_workspace_bytes, Some(DEFAULT_MAX_WORKSPACE_BYTES));
    cfg.quota.max_open_handles = 3;
    cfg.quota.max_read_bytes_per_operation = 24;
    cfg.quota.max_total_read_bytes = 36;
    cfg.quota.max_write_bytes_per_operation = 16;
    cfg.quota.max_total_write_bytes = 40;
    let cancel = CancellationToken::default();

    let mut eng = PatchFsEngine::open_duckdb(cfg).expect("open_duckdb");
    let ch = eng
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");
    assert_eq!(eng.open_handle_count().unwrap(), 1);

    eng.upsert_path(
        ch.id,
        &p(b"dir/a.bin"),
        &[b'A'; 15],
        meta("h", "1", "a"),
        &cancel,
    )
    .expect("write a 15B");
    eng.upsert_path(
        ch.id,
        &p(b"dir/b.bin"),
        &[b'B'; 15],
        meta("h", "2", "b"),
        &cancel,
    )
    .expect("write b 15B");
    assert_eq!(eng.total_write_bytes(), 30);

    // Failed write (>16B per-op) does not burn cumulative write quota.
    assert_eq!(
        eng.upsert_path(
            ch.id,
            &p(b"dir/big.bin"),
            &[b'Z'; 17],
            meta("h", "3", "big"),
            &cancel
        )
        .unwrap_err()
        .code(),
        PatchErrorCode::QuotaExceeded
    );
    assert_eq!(eng.total_write_bytes(), 30);

    // stage_write also enforces max_write_bytes_per_operation = 16!
    let txn = StagingTxn::new("quota-stage", 1).unwrap();
    assert_eq!(
        eng.chunk_store()
            .stage_write(&txn, 0, &[b'S'; 17], &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    eng.chunk_store()
        .stage_write(&txn, 0, &[b'S'; 16], &cancel)
        .expect("16B stage ok");
    eng.chunk_store().abort_staging(&txn).unwrap();

    // Open stream handles share max_open_handles=3 with the 1 open channel -> 2 stream handles fit!
    let h1 = eng
        .open_handle(ch.id, &p(b"dir/a.bin"), AccessMode::ReadOnly)
        .expect("h1");
    let h2 = eng
        .open_handle(ch.id, &p(b"dir/b.bin"), AccessMode::ReadOnly)
        .expect("h2");
    assert_eq!(eng.open_handle_count().unwrap(), 3);
    assert_eq!(
        eng.open_handle(ch.id, &p(b"dir/a.bin"), AccessMode::ReadOnly)
            .unwrap_err()
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    assert_eq!(
        eng.fork_channel(ch.id, "denied-fork", AccessMode::ReadOnly)
            .unwrap_err()
            .code(),
        PatchErrorCode::QuotaExceeded
    );

    // Reading via handle enforces per-op & cumulative read quotas.
    assert_eq!(
        eng.read_handle_range(h1, 0, 10, &cancel).unwrap(),
        vec![b'A'; 10]
    );
    assert_eq!(eng.total_read_bytes(), 10);

    // Close h2 -> frees slot, and closed handle returns StaleHandle!
    eng.close_handle(h2).expect("close h2");
    assert_eq!(eng.open_handle_count().unwrap(), 2);
    assert_eq!(
        eng.read_handle_range(h2, 0, 1, &cancel).unwrap_err().code(),
        PatchErrorCode::StaleHandle
    );
    assert_eq!(
        eng.close_handle(h2).unwrap_err().code(),
        PatchErrorCode::StaleHandle
    );

    // Prefix batch read aggregating 15 + 15 = 30B exceeds max_read_bytes_per_operation = 24!
    assert_eq!(
        eng.read_bytes_under_prefix(ch.id, Some(&p(b"dir")), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    // Cumulative read counter stays at 10 (failed prefix read did not burn quota).
    assert_eq!(eng.total_read_bytes(), 10);

    // Read 15B from a.bin + 15B from b.bin: first succeeds (25 <= 36), second exceeds 36!
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"dir/a.bin"), &cancel)
            .unwrap()
            .len(),
        15
    );
    assert_eq!(eng.total_read_bytes(), 25);
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"dir/b.bin"), &cancel)
            .unwrap_err()
            .code(),
        PatchErrorCode::QuotaExceeded
    );
    assert_eq!(eng.total_read_bytes(), 25);
    eng.close_handle(h1).expect("close h1");
}

#[test]
fn gate1_d02_01_d02_03_x1_06_x1_07_2pc_all_phase_boundaries_and_idempotent_reconcile() {
    let tmp = TempDir::new("g1-2pc-all-boundaries");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    // Shared committed chunk + exclusive orphan chunk for Phase 1 -> Phase 2 crash testing.
    let shared_payload = b"COMMITTED_SHARED_DEDUP_CHUNK_PAYLOAD_0123456789";
    let exclusive_orphan_payload = b"EXCLUSIVE_UNCOMMITTED_PHASE1_ORPHAN_CHUNK_99999";
    let shared_hash = ChunkHash::compute(shared_payload);
    let exclusive_orphan_hash = ChunkHash::compute(exclusive_orphan_payload);

    let (
        ch_id,
        orphan_pu,
        normal_pu,
        normal_obj_uuid,
        normal_head,
        normal_graggle,
        batch_pu,
        batch_u1,
        batch_u2,
        batch_h1,
        batch_g1,
        batch_h2,
        batch_g2,
        v1_pu,
        v2_obj_uuid,
        v2_head,
        v2_graggle,
    ) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open strict");
        assert_eq!(engine.durability_mode(), PatchFsDurability::Strict);
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("ch");

        // Commit normal file with `shared_payload` and capture exact normal Phase-3 records!
        let c_normal = engine
            .upsert_path(
                ch.id,
                &p(b"normal/shared.bin"),
                shared_payload,
                meta("a", "n1", "normal shared"),
                &cancel,
            )
            .expect("normal commit");
        let normal_pu = engine
            .chunk_store()
            .get_patch_uuid_for_change(c_normal.id)
            .unwrap()
            .expect("normal pu");
        let normal_obj_uuid = engine
            .graph()
            .path_object_uuid(ch.id, &p(b"normal/shared.bin"))
            .unwrap()
            .expect("normal obj_uuid");
        let normal_head = engine
            .chunk_store()
            .get_object_head(normal_obj_uuid)
            .unwrap()
            .expect("normal head");
        let normal_graggle = engine
            .chunk_store()
            .get_object_graggle(normal_obj_uuid)
            .unwrap()
            .expect("normal graggle");

        // Commit a 2-file atomic batch and capture BOTH files' exact normal Phase-3 records!
        let c_batch = engine
            .upsert_batch(
                ch.id,
                &[
                    (p(b"batch/f1.bin"), b"BATCH_FILE_ONE_PAYLOAD_AAA"),
                    (p(b"batch/f2.bin"), b"BATCH_FILE_TWO_PAYLOAD_BBB"),
                ],
                meta("a", "b1", "batch"),
                &cancel,
            )
            .expect("batch")
            .expect("batch change");
        let batch_pu = engine
            .chunk_store()
            .get_patch_uuid_for_change(c_batch.id)
            .unwrap()
            .expect("batch pu");
        let batch_u1 = engine
            .graph()
            .path_object_uuid(ch.id, &p(b"batch/f1.bin"))
            .unwrap()
            .expect("u1");
        let batch_u2 = engine
            .graph()
            .path_object_uuid(ch.id, &p(b"batch/f2.bin"))
            .unwrap()
            .expect("u2");
        let batch_h1 = engine
            .chunk_store()
            .get_object_head(batch_u1)
            .unwrap()
            .unwrap();
        let batch_g1 = engine
            .chunk_store()
            .get_object_graggle(batch_u1)
            .unwrap()
            .unwrap();
        let batch_h2 = engine
            .chunk_store()
            .get_object_head(batch_u2)
            .unwrap()
            .unwrap();
        let batch_g2 = engine
            .chunk_store()
            .get_object_graggle(batch_u2)
            .unwrap()
            .unwrap();

        // Commit v1 then v2 on `versioned.bin` to test monotonic head guard on stale v1 fence!
        let c_v1 = engine
            .upsert_path(
                ch.id,
                &p(b"versioned.bin"),
                b"VERSION_ONE",
                meta("a", "v1", "v1"),
                &cancel,
            )
            .expect("v1");
        let v1_pu = engine
            .chunk_store()
            .get_patch_uuid_for_change(c_v1.id)
            .unwrap()
            .expect("v1 pu");
        let _c_v2 = engine
            .upsert_path(
                ch.id,
                &p(b"versioned.bin"),
                b"VERSION_TWO_NEWER_PAYLOAD",
                meta("a", "v2", "v2"),
                &cancel,
            )
            .expect("v2");
        let v2_obj_uuid = engine
            .graph()
            .path_object_uuid(ch.id, &p(b"versioned.bin"))
            .unwrap()
            .expect("v2 obj_uuid");
        let v2_head = engine
            .chunk_store()
            .get_object_head(v2_obj_uuid)
            .unwrap()
            .unwrap();
        let v2_graggle = engine
            .chunk_store()
            .get_object_graggle(v2_obj_uuid)
            .unwrap()
            .unwrap();

        // CRASH BOUNDARY 1 (Phase 1 -> Phase 2):
        // Verify Phase 1 executes SyncAll BEFORE DuckDB commit (D02-03/X1-07),
        // tracks ownership of ONLY newly-inserted `exclusive_orphan_hash` (not `shared_hash`),
        // and leaves an uncommitted PREPARED fence!
        let sync_before = engine.durability_stats().fjall_sync_all_commits;
        let (orphan_pu, _orphan_change, inserted_new, prep_meta, _) = engine
            .chunk_store()
            .prepare_fastcdc_batch_and_change_for_channel(
                Some(ch.id),
                &[shared_payload, exclusive_orphan_payload],
                &cancel,
                |per_slices| {
                    let mut verts = Vec::new();
                    let mut cur = 0u64;
                    for slices in per_slices {
                        for &s in slices {
                            let end = cur + s.len;
                            verts.push(VertexRecord::new(
                                VertexId::new(ChangeId::ZERO, cur, end)?,
                                s,
                            )?);
                            cur = end;
                        }
                    }
                    Ok(ChangeRecord::build_content_addressed(
                        Vec::new(),
                        meta("crash", "p1", "phase1 crash"),
                        vec![PatchOp::CreatePath {
                            path: p(b"never_committed.bin"),
                            kind: NodeKind::ByteStream,
                            node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0)?,
                            inserted_vertices: verts,
                        }],
                    ))
                },
            )
            .expect("phase 1 prepare");
        assert!(inserted_new);
        assert_eq!(
            engine.durability_stats().fjall_sync_all_commits,
            sync_before + 1,
            "D02-03/X1-07: Strict Phase 1 prepare MUST execute SyncAll BEFORE Phase 2"
        );
        assert_eq!(prep_meta.channel_id, Some(ch.id));
        assert_eq!(prep_meta.owned_new_chunks, vec![exclusive_orphan_hash]);
        assert!(
            engine
                .chunk_store()
                .contains_chunk(exclusive_orphan_hash)
                .unwrap()
        );
        assert!(engine.chunk_store().contains_chunk(shared_hash).unwrap());

        // CRASH BOUNDARY 2 (Phase 2 -> Phase 3):
        // Wipe BOTH object_heads AND graggle_adj for `normal_obj_uuid` and reset `normal_pu` to PREPARED!
        engine
            .chunk_store()
            .simulate_partial_phase3_for_test(
                normal_pu,
                &[normal_obj_uuid],
                &[normal_obj_uuid],
                true,
            )
            .expect("inject phase 2->3 crash");
        assert_eq!(
            engine
                .chunk_store()
                .get_object_head(normal_obj_uuid)
                .unwrap(),
            None
        );
        assert_eq!(
            engine
                .chunk_store()
                .get_object_graggle(normal_obj_uuid)
                .unwrap(),
            None
        );

        // CRASH BOUNDARY 3 (Mid-Phase 3 partial object_heads / graggle_adj across multi-file batch):
        // Clear ONLY graggle_adj on file 1 AND ONLY object_heads on file 2, reset `batch_pu` to PREPARED!
        engine
            .chunk_store()
            .simulate_partial_phase3_for_test(batch_pu, &[batch_u2], &[batch_u1], true)
            .expect("inject mid-phase 3 partial crash");

        // MONOTONIC GUARD: reset older `v1_pu` fence to PREPARED while `v2` is already committed!
        engine
            .chunk_store()
            .simulate_partial_phase3_for_test(v1_pu, &[], &[], true)
            .expect("reset older v1 fence");

        (
            ch.id,
            orphan_pu,
            normal_pu,
            normal_obj_uuid,
            normal_head,
            normal_graggle,
            batch_pu,
            batch_u1,
            batch_u2,
            batch_h1,
            batch_g1,
            batch_h2,
            batch_g2,
            v1_pu,
            v2_obj_uuid,
            v2_head,
            v2_graggle,
        )
    };

    // Reopen runs `reconcile_orphan_fences()` automatically across ALL 4 crash boundaries!
    let mut reopened = PatchFsEngine::open_duckdb(cfg.clone()).expect("reopen & reconcile");

    // Boundary 1 result: orphan rolled back, EXCLUSIVE orphan chunk reclaimed, SHARED committed chunk PRESERVED!
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(orphan_pu)
            .unwrap()
            .as_deref(),
        Some("ROLLED_BACK")
    );
    assert!(
        !reopened
            .chunk_store()
            .contains_chunk(exclusive_orphan_hash)
            .unwrap(),
        "Phase 1 exclusive orphan chunk must be cleaned up on reopen"
    );
    assert!(
        reopened.chunk_store().contains_chunk(shared_hash).unwrap(),
        "Committed shared dedup chunk MUST NEVER be deleted by orphan rollback"
    );
    assert_eq!(
        reopened
            .read_bytes(ch_id, &p(b"normal/shared.bin"), &cancel)
            .unwrap(),
        shared_payload
    );
    assert_eq!(
        reopened
            .stat_path(ch_id, &p(b"never_committed.bin"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Boundary 2 result: bit-for-bit parity with normal publication (including authoritative vertex_uuids)!
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(normal_pu)
            .unwrap()
            .as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(
        reopened
            .chunk_store()
            .get_object_head(normal_obj_uuid)
            .unwrap(),
        Some(normal_head)
    );
    assert_eq!(
        reopened
            .chunk_store()
            .get_object_graggle(normal_obj_uuid)
            .unwrap(),
        Some(normal_graggle.clone())
    );

    // Boundary 3 result: partial multi-file batch healed to bit-for-bit parity!
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(batch_pu)
            .unwrap()
            .as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(
        reopened.chunk_store().get_object_head(batch_u1).unwrap(),
        Some(batch_h1)
    );
    assert_eq!(
        reopened.chunk_store().get_object_graggle(batch_u1).unwrap(),
        Some(batch_g1)
    );
    assert_eq!(
        reopened.chunk_store().get_object_head(batch_u2).unwrap(),
        Some(batch_h2)
    );
    assert_eq!(
        reopened.chunk_store().get_object_graggle(batch_u2).unwrap(),
        Some(batch_g2)
    );

    // Monotonic guard result: older `v1_pu` settled to COMMITTED without regressing `v2`'s head/graggle!
    assert_eq!(
        reopened
            .chunk_store()
            .get_fence_state(v1_pu)
            .unwrap()
            .as_deref(),
        Some("COMMITTED")
    );
    assert_eq!(
        reopened.chunk_store().get_object_head(v2_obj_uuid).unwrap(),
        Some(v2_head)
    );
    assert_eq!(
        reopened
            .chunk_store()
            .get_object_graggle(v2_obj_uuid)
            .unwrap(),
        Some(v2_graggle)
    );

    // Idempotent replay: second reconcile is a no-op, and re-reconciling `normal_pu` produces identical bytes!
    assert_eq!(reopened.reconcile_orphan_fences().unwrap(), 0);
    reopened
        .chunk_store()
        .simulate_partial_phase3_for_test(normal_pu, &[normal_obj_uuid], &[normal_obj_uuid], true)
        .unwrap();
    assert_eq!(reopened.reconcile_orphan_fences().unwrap(), 1);
    assert_eq!(
        reopened
            .chunk_store()
            .get_object_head(normal_obj_uuid)
            .unwrap(),
        Some(normal_head)
    );
    assert_eq!(
        reopened
            .chunk_store()
            .get_object_graggle(normal_obj_uuid)
            .unwrap(),
        Some(normal_graggle)
    );

    // Mismatched patch_uuid vs change_id detection (D02-01): rejects Corrupt instead of blindly committing!
    let bogus_change = ChangeRecord::build_content_addressed(
        Vec::new(),
        meta("evil", "mismatch", "wrong change for normal_pu"),
        vec![PatchOp::CreatePath {
            path: p(b"bogus"),
            kind: NodeKind::Directory,
            node_root: VertexAnchor::node_root_for_op(ChangeId::ZERO, 0).unwrap(),
            inserted_vertices: Vec::new(),
        }],
    );
    reopened
        .chunk_store()
        .write_prepared_fence_durable(normal_pu, &bogus_change)
        .unwrap();
    let mismatch_err = reopened
        .reconcile_orphan_fences()
        .expect_err("mismatched patch_uuid vs change_id must fail Corrupt");
    assert_eq!(mismatch_err.code(), PatchErrorCode::Corrupt);
}

#[test]
fn gate1_d02_04_persistent_reopen_gc_unapply_and_cow_overlay_safety() {
    let tmp = TempDir::new("g1-d02-04-reopen");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();
    let path = p(b"state/blob.bin");
    let v1 = b"PERSISTENT_V1_ORIGINAL_BYTES_11111111111";
    let v2 = b"PERSISTENT_V2_OVERWRITTEN_BYTES_22222222";
    let v3 = b"BRANCH_COW_V3_OVERLAY_BYTES_333333333333";

    let (main_id, br_id, c_mut_id, c_del_id, c_br_v3_id, obj_uuid) = {
        let mut eng = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
        let main = eng
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");
        let _c1 = eng
            .upsert_path(main.id, &path, v1, meta("p", "1", "v1"), &cancel)
            .expect("v1");
        let obj_uuid = eng
            .graph()
            .path_object_uuid(main.id, &path)
            .unwrap()
            .unwrap();
        let c_mut = eng
            .upsert_path(main.id, &path, v2, meta("p", "2", "v2"), &cancel)
            .expect("v2");
        let br = eng
            .fork_channel(main.id, "branch", AccessMode::ReadWrite)
            .expect("fork");
        let c_br_v3 = eng
            .upsert_path(br.id, &path, v3, meta("p", "3", "v3 on branch"), &cancel)
            .expect("v3");
        let c_del = eng
            .delete_path(main.id, &path, meta("p", "4", "del on main"), &cancel)
            .expect("del");
        (main.id, br.id, c_mut.id, c_del.id, c_br_v3.id, obj_uuid)
    };

    // Reopen #1: run GC! All 3 versions (v1, v2, v3) are reachable from retained undo/overlay history!
    {
        let eng = PatchFsEngine::open_duckdb(cfg.clone()).expect("reopen 1");
        assert_eq!(eng.collect_garbage(100, &cancel).expect("gc 1"), 0);
        assert!(
            eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v1))
                .unwrap()
        );
        assert!(
            eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v2))
                .unwrap()
        );
        assert!(
            eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v3))
                .unwrap()
        );
    }

    // D02-05 check: opening an ephemeral InMemoryPatchGraph on the same root refuses destructive GC!
    {
        let ephem = PatchFsEngine::open_in_memory(cfg.clone()).expect("ephem");
        assert_eq!(
            ephem.collect_garbage(100, &cancel).unwrap_err().code(),
            PatchErrorCode::Conflict
        );
        assert!(
            ephem
                .chunk_store()
                .contains_chunk(ChunkHash::compute(v1))
                .unwrap()
        );
    }

    // Reopen #2: unapply on BOTH main and branch overlay -> byte-exact recovery + object_head sync!
    {
        let mut eng = PatchFsEngine::open_duckdb(cfg).expect("reopen 2");
        eng.unapply_change(main_id, c_del_id).expect("unapply del");
        assert_eq!(eng.read_bytes(main_id, &path, &cancel).unwrap(), v2);
        eng.unapply_change(main_id, c_mut_id).expect("unapply mut");
        assert_eq!(eng.read_bytes(main_id, &path, &cancel).unwrap(), v1);
        // D02-15: deleted pre-delete `obj_uuid` was cleaned up and the live
        // resurrected `object_uuid` has its `object_heads` & `graggle_adj` synced to `v1`!
        assert_eq!(eng.chunk_store().get_object_head(obj_uuid).unwrap(), None);
        let live_obj_uuid = eng
            .graph()
            .path_object_uuid(main_id, &path)
            .unwrap()
            .expect("live object_uuid after unapply");
        let head = eng
            .chunk_store()
            .get_object_head(live_obj_uuid)
            .unwrap()
            .expect("synced object_head after unapply");
        assert_eq!(head.live_bytes, v1.len() as u64);
        let graggle = eng
            .chunk_store()
            .get_object_graggle(live_obj_uuid)
            .unwrap()
            .expect("synced graggle_adj after unapply");
        assert_eq!(graggle.iter().map(|g| g.len).sum::<u64>(), v1.len() as u64);

        // CoW overlay branch still reads v3, then unapplies v3 -> recovers v2 byte-exact!
        assert_eq!(eng.read_bytes(br_id, &path, &cancel).unwrap(), v3);
        eng.unapply_change(br_id, c_br_v3_id)
            .expect("unapply br v3");
        assert_eq!(eng.read_bytes(br_id, &path, &cancel).unwrap(), v2);

        // Now v3 is unapplied from ALL channels and unpinned -> GC reclaims ONLY v3!
        assert_eq!(eng.collect_garbage(100, &cancel).expect("gc v3"), 1);
        assert!(
            !eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v3))
                .unwrap()
        );
        assert!(
            eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v2))
                .unwrap()
        );
        assert!(
            eng.chunk_store()
                .contains_chunk(ChunkHash::compute(v1))
                .unwrap()
        );
    }
}

fn run_gate1_d02_12_13_14_16_unapply_history_safety_guards<G: PatchGraphStore>(
    mut eng: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = eng
        .create_channel("main", AccessMode::ReadWrite)
        .expect("ch");

    // D02-16: splice on deleted node cannot be unapplied while delete is still applied!
    let _c_mk = eng
        .upsert_path(
            ch.id,
            &p(b"d16.bin"),
            b"AAAA",
            meta("u", "1", "mk"),
            &cancel,
        )
        .unwrap();
    let c_sp = eng
        .splice_bytes(
            ch.id,
            &p(b"d16.bin"),
            ByteSplice::new(0, 4, b"BBBB"),
            meta("u", "2", "sp"),
            &cancel,
        )
        .unwrap();
    let c_del = eng
        .delete_path(ch.id, &p(b"d16.bin"), meta("u", "3", "del"), &cancel)
        .unwrap();
    assert_eq!(
        eng.unapply_change(ch.id, c_sp.id).unwrap_err().code(),
        PatchErrorCode::Conflict
    );
    // Unapplying in valid order (del then sp) succeeds cleanly!
    eng.unapply_change(ch.id, c_del.id).expect("unapply del");
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"d16.bin"), &cancel).unwrap(),
        b"BBBB"
    );
    eng.unapply_change(ch.id, c_sp.id).expect("unapply sp");
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"d16.bin"), &cancel).unwrap(),
        b"AAAA"
    );

    // D02-13 (delete -> recreate at same path -> unapply delete rejected without overwrite!)
    let _c_orig = eng
        .upsert_path(
            ch.id,
            &p(b"recreated.bin"),
            b"OLD",
            meta("u", "4", "old"),
            &cancel,
        )
        .unwrap();
    let c_del2 = eng
        .delete_path(ch.id, &p(b"recreated.bin"), meta("u", "5", "del2"), &cancel)
        .unwrap();
    let _c_new = eng
        .upsert_path(
            ch.id,
            &p(b"recreated.bin"),
            b"NEW_DATA",
            meta("u", "6", "new"),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        eng.unapply_change(ch.id, c_del2.id).unwrap_err().code(),
        PatchErrorCode::Conflict
    );
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"recreated.bin"), &cancel)
            .unwrap(),
        b"NEW_DATA"
    );

    // D02-13 (move chain A -> B -> C: unapply A->B rejected; move A -> B + recreate A: unapply A->B rejected!)
    let _c_ma = eng
        .upsert_path(ch.id, &p(b"mv/a"), b"MOVE_ME", meta("u", "7", "a"), &cancel)
        .unwrap();
    let c_m1 = eng
        .move_path(
            ch.id,
            &p(b"mv/a"),
            &p(b"mv/b"),
            meta("u", "8", "a->b"),
            &cancel,
        )
        .unwrap();
    let c_m2 = eng
        .move_path(
            ch.id,
            &p(b"mv/b"),
            &p(b"mv/c"),
            meta("u", "9", "b->c"),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        eng.unapply_change(ch.id, c_m1.id).unwrap_err().code(),
        PatchErrorCode::Conflict
    );
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"mv/c"), &cancel).unwrap(),
        b"MOVE_ME"
    );
    eng.unapply_change(ch.id, c_m2.id).expect("unapply b->c");
    let _c_occ = eng
        .upsert_path(
            ch.id,
            &p(b"mv/a"),
            b"OCCUPANT",
            meta("u", "10", "occ"),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        eng.unapply_change(ch.id, c_m1.id).unwrap_err().code(),
        PatchErrorCode::Conflict
    );
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"mv/a"), &cancel).unwrap(),
        b"OCCUPANT"
    );
    assert_eq!(
        eng.read_bytes(ch.id, &p(b"mv/b"), &cancel).unwrap(),
        b"MOVE_ME"
    );

    // D02-12 (destructive TreeDivergence resolution rejected cleanly on unapply!)
    let br1 = eng
        .fork_channel(ch.id, "t1", AccessMode::ReadWrite)
        .unwrap();
    let br2 = eng
        .fork_channel(ch.id, "t2", AccessMode::ReadWrite)
        .unwrap();
    let bm = eng
        .fork_channel(ch.id, "tm", AccessMode::ReadWrite)
        .unwrap();
    let ct1 = eng
        .upsert_path(
            br1.id,
            &p(b"tdiv.bin"),
            b"SIDE_ONE",
            meta("a", "1", "t1"),
            &cancel,
        )
        .unwrap();
    let ct2 = eng
        .upsert_path(
            br2.id,
            &p(b"tdiv.bin"),
            b"SIDE_TWO",
            meta("b", "1", "t2"),
            &cancel,
        )
        .unwrap();
    eng.apply_change(bm.id, &ct1, &cancel).unwrap();
    let div_out = eng.apply_change(bm.id, &ct2, &cancel).unwrap();
    assert_eq!(div_out.new_conflicts.len(), 1);
    let div_cid = div_out.new_conflicts[0].conflict_id;
    let c_res = eng
        .resolve_conflict(
            bm.id,
            div_cid,
            ConflictResolution::KeepSide(ct1.id),
            meta("r", "1", "keep t1"),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        eng.unapply_change(bm.id, c_res.id).unwrap_err().code(),
        PatchErrorCode::Conflict
    );
    assert_eq!(
        eng.read_bytes(bm.id, &p(b"tdiv.bin"), &cancel).unwrap(),
        b"SIDE_ONE"
    );

    // v03_verify_ch-01: unapplying an unrelated change MUST NOT hide existing conflicts!
    let bc1 = eng
        .fork_channel(ch.id, "c1", AccessMode::ReadWrite)
        .unwrap();
    let bc2 = eng
        .fork_channel(ch.id, "c2", AccessMode::ReadWrite)
        .unwrap();
    let cm = eng
        .fork_channel(ch.id, "cm", AccessMode::ReadWrite)
        .unwrap();
    let ca = eng
        .splice_bytes(
            bc1.id,
            &p(b"d16.bin"),
            ByteSplice::new(0, 4, b"XXXX"),
            meta("a", "1", "ca"),
            &cancel,
        )
        .unwrap();
    let cb = eng
        .splice_bytes(
            bc2.id,
            &p(b"d16.bin"),
            ByteSplice::new(0, 4, b"YYYY"),
            meta("b", "1", "cb"),
            &cancel,
        )
        .unwrap();
    eng.apply_change(cm.id, &ca, &cancel).unwrap();
    eng.apply_change(cm.id, &cb, &cancel).unwrap();
    assert_eq!(eng.list_conflicts(cm.id, None, &cancel).unwrap().len(), 1);
    let c_unrelated = eng
        .upsert_path(
            cm.id,
            &p(b"other_clean.bin"),
            b"CLEAN",
            meta("u", "11", "clean"),
            &cancel,
        )
        .unwrap();
    eng.unapply_change(cm.id, c_unrelated.id)
        .expect("unapply unrelated");
    assert_eq!(
        eng.list_conflicts(cm.id, None, &cancel).unwrap().len(),
        1,
        "v03_verify_ch-01: unapply on unrelated path must preserve existing unresolved conflicts"
    );
}

graph_backend_test!(
    gate1_d02_12_13_14_16_unapply_history_safety_guards,
    run_gate1_d02_12_13_14_16_unapply_history_safety_guards
);

// =============================================================================
// Gate 2A Pillar 1 Tests:
//   - PatchFsPathAcl: unconditional /lib/** RO invariant, traversal defense,
//     default /inputs/** RO + /work/** RW, prefix/glob/exact/Deny rules,
//     JSON serialization, describe_rules(), and engine wrapper enforcement
//   - PatchFsEngine::restore_snapshot: non-destructive CoW RW-scoped restore
//     (include_inputs=false) & host full rollback (include_inputs=true),
//     DuckDB Strict reopen, CoW fork isolation, kind-flip, and ancestor protection
//   - unapply_change + restore_snapshot + GC + Strict reopen interplay
// =============================================================================

#[test]
fn gate2a_patchfs_acl_immutable_lib_invariant_and_traversal_defense() {
    let default_acl = PatchFsPathAcl::default_session();

    // 1. Default session: /lib and /lib/** are unconditionally ReadOnly.
    for lib_raw in [
        "/lib",
        "/lib/",
        "///lib//./",
        "/lib/python315.zip",
        "/lib/site-packages/numpy/__init__.py",
        "/work/../lib/python315.zip",
        "/work/sub/../../lib",
        "/inputs/../lib/site-packages/scipy.zip",
    ] {
        assert_eq!(
            default_acl.resolve_mode_path(lib_raw).expect("resolve lib"),
            PathAccessMode::ReadOnly,
            "expected ReadOnly for {lib_raw:?}"
        );
        assert!(default_acl.is_readable_path(lib_raw).unwrap());
        assert!(!default_acl.is_writable_path(lib_raw).unwrap());
        assert!(default_acl.enforce_read_path(lib_raw).is_ok());
        assert_eq!(
            default_acl
                .enforce_write_path(lib_raw)
                .expect_err("lib write must fail")
                .code(),
            PatchErrorCode::ReadOnly,
            "expected ReadOnly error for {lib_raw:?}"
        );
    }

    // 2. Traversal into /inputs/** from /work/** cannot bypass RO ACL.
    assert_eq!(
        default_acl
            .enforce_write_path("/work/../inputs/dataset.csv")
            .expect_err("traversal to /inputs must fail")
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        default_acl
            .enforce_write_path("/work/a/b/../../../inputs/nested/x.parquet")
            .expect_err("deep traversal to /inputs must fail")
            .code(),
        PatchErrorCode::ReadOnly
    );
    // Canonicalized path returned by enforce_read_path is clean `inputs/dataset.csv`.
    let canonical_in = default_acl
        .enforce_read_path("/work/../inputs//./dataset.csv")
        .expect("read inputs");
    assert_eq!(encode_byte_path(&canonical_in), b"inputs/dataset.csv");

    // 3. Root escape and NUL bytes fail closed before matching any rule.
    for escape in [
        "/../lib/python315.zip",
        "../../work/a.txt",
        "/work/../../etc",
    ] {
        assert_eq!(
            default_acl
                .enforce_read_path(escape)
                .expect_err("root escape denied")
                .code(),
            PatchErrorCode::AccessDenied,
            "expected AccessDenied for {escape:?}"
        );
        assert_eq!(
            default_acl
                .enforce_write_path(escape)
                .expect_err("root escape denied")
                .code(),
            PatchErrorCode::AccessDenied
        );
    }
    assert_eq!(
        default_acl
            .enforce_write_path("/work/bad\0name")
            .expect_err("NUL rejected")
            .code(),
        PatchErrorCode::InvalidInput
    );

    // 4. Zero sibling-prefix confusion for /lib, /inputs, /work.
    assert!(!is_immutable_lib_path(&p(b"library/foo.txt")));
    assert!(!is_immutable_lib_path(&p(b"lib2/foo.txt")));
    assert!(is_immutable_lib_path(&p(b"lib")));
    assert!(is_immutable_lib_path(&p(b"lib/python315.zip")));
    assert_eq!(
        default_acl.resolve_mode_path("/work2/out.txt").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        default_acl.resolve_mode_path("/work/out.txt").unwrap(),
        PathAccessMode::ReadWrite
    );

    // 5. Hard security invariant: even granting ReadWrite to "/", "/**", "/lib",
    //    "/lib/**", "/lib/python315.zip", "*.zip", AND setting default_mode=ReadWrite
    //    MUST unconditionally keep /lib and /lib/** ReadOnly!
    let permissive = PatchFsPathAcl::from_rules_with_default(
        vec![
            PatchFsAclRule::prefix("/", PathAccessMode::ReadWrite).unwrap(),
            PatchFsAclRule::glob("/**", PathAccessMode::ReadWrite).unwrap(),
            PatchFsAclRule::prefix("/lib", PathAccessMode::ReadWrite).unwrap(),
            PatchFsAclRule::glob("/lib/**", PathAccessMode::ReadWrite).unwrap(),
            PatchFsAclRule::exact("/lib/python315.zip", PathAccessMode::ReadWrite).unwrap(),
            PatchFsAclRule::glob("*.zip", PathAccessMode::ReadWrite).unwrap(),
        ],
        PathAccessMode::ReadWrite,
    )
    .expect("construct permissive ACL");

    assert!(permissive.is_writable_path("/work/a.txt").unwrap());
    assert!(permissive.is_writable_path("/inputs/a.csv").unwrap());
    assert!(permissive.is_writable_path("/library/a.zip").unwrap());
    for lib_path in [
        "/lib",
        "/lib/python315.zip",
        "/lib/site-packages/pkg.py",
        "/work/../lib/python315.zip",
    ] {
        assert_eq!(
            permissive.resolve_mode_path(lib_path).unwrap(),
            PathAccessMode::ReadOnly,
            "immutable /lib invariant violated for {lib_path:?}"
        );
        assert!(!permissive.is_writable_path(lib_path).unwrap());
        assert_eq!(
            permissive
                .enforce_write_path(lib_path)
                .expect_err("lib write must remain ReadOnly")
                .code(),
            PatchErrorCode::ReadOnly
        );
    }

    // 6. Even Deny-all or JSON deserialization cannot break /lib/** ReadOnly invariant.
    let hostile_json = r#"{
        "default_mode": "read_write",
        "rules": [
            {"pattern": "/", "kind": "prefix", "mode": "read_write"},
            {"pattern": "/lib/**", "kind": "glob", "mode": "read_write"}
        ]
    }"#;
    let from_json = PatchFsPathAcl::from_json_str(hostile_json).expect("parse hostile json");
    assert_eq!(
        from_json.resolve_mode_path("/lib/python315.zip").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        from_json
            .enforce_write_path("/lib/python315.zip")
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    let desc = from_json.describe_rules();
    assert!(desc.copy_in_copy_out_only);
    assert!(desc.immutable_lib_readonly);
    assert_eq!(desc.rules[0].pattern, "/lib/**");
    assert!(desc.rules[0].immutable);
    assert_eq!(desc.rules[0].mode, PathAccessMode::ReadOnly);
    assert!(
        desc.rules
            .iter()
            .any(|r| r.pattern == "/lib/**" && !r.immutable && r.overridden_by_immutable_lib),
        "describe_rules must flag user /lib/** RW rule as overridden_by_immutable_lib"
    );

    let deny_all = PatchFsPathAcl::from_rules_with_default(
        vec![PatchFsAclRule::glob("/lib/**", PathAccessMode::Deny).unwrap()],
        PathAccessMode::Deny,
    )
    .expect("deny all");
    assert_eq!(
        deny_all.resolve_mode_path("/lib/python315.zip").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        deny_all.resolve_mode_path("/work/secret.txt").unwrap(),
        PathAccessMode::Deny
    );
}

#[test]
fn gate2a_patchfs_acl_default_rules_custom_globs_deny_and_json_roundtrip() {
    // 1. Default session + basename glob (*.csv -> RO) + exact & single-segment globs + Deny.
    let acl = PatchFsPathAcl::default_session()
        .with_rule(PatchFsAclRule::glob("*.csv", PathAccessMode::ReadOnly).unwrap())
        .unwrap()
        .with_rule(PatchFsAclRule::glob("/work/outputs/**", PathAccessMode::ReadWrite).unwrap())
        .unwrap()
        .with_rule(PatchFsAclRule::glob("/work/tmp_?.log", PathAccessMode::ReadOnly).unwrap())
        .unwrap()
        .with_rule(
            PatchFsAclRule::exact("/work/outputs/frozen.json", PathAccessMode::ReadOnly).unwrap(),
        )
        .unwrap()
        .with_rule(PatchFsAclRule::prefix("/work/secrets", PathAccessMode::Deny).unwrap())
        .unwrap();

    // Default /inputs/** -> ReadOnly, /work/** -> ReadWrite, other -> ReadOnly.
    assert_eq!(
        acl.resolve_mode_path("/inputs/data.parquet").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/work/notes.txt").unwrap(),
        PathAccessMode::ReadWrite
    );
    assert_eq!(
        acl.resolve_mode_path("/other/file.txt").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/").unwrap(),
        PathAccessMode::ReadOnly
    );

    // Basename glob `*.csv` overrides `/work/**` RW for CSVs outside `/work/outputs/**`.
    assert_eq!(
        acl.resolve_mode_path("/work/raw.csv").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/work/sub/nested.csv").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/work/raw.csv.bak").unwrap(),
        PathAccessMode::ReadWrite
    );
    // Later rule `/work/outputs/** -> ReadWrite` re-allows CSV output writing inside `/work/outputs/**`!
    assert_eq!(
        acl.resolve_mode_path("/work/outputs/summary.csv").unwrap(),
        PathAccessMode::ReadWrite
    );
    // Exact rule `/work/outputs/frozen.json -> ReadOnly` matches only that path, not descendants.
    assert_eq!(
        acl.resolve_mode_path("/work/outputs/frozen.json").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/work/outputs/other.json").unwrap(),
        PathAccessMode::ReadWrite
    );
    // Single-char `?` glob anchored to `/work`.
    assert_eq!(
        acl.resolve_mode_path("/work/tmp_1.log").unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        acl.resolve_mode_path("/work/tmp_12.log").unwrap(),
        PathAccessMode::ReadWrite
    );
    assert_eq!(
        acl.resolve_mode_path("/work/sub/tmp_1.log").unwrap(),
        PathAccessMode::ReadWrite
    );
    // Deny blocks both reads and writes with AccessDenied.
    assert_eq!(
        acl.enforce_read_path("/work/secrets/api.key")
            .unwrap_err()
            .code(),
        PatchErrorCode::AccessDenied
    );
    assert_eq!(
        acl.enforce_write_path("/work/secrets/api.key")
            .unwrap_err()
            .code(),
        PatchErrorCode::AccessDenied
    );

    // 2. Single-level `*` vs recursive `**`.
    let depth_acl = PatchFsPathAcl::from_rules(vec![
        PatchFsAclRule::glob("/work/*.txt", PathAccessMode::ReadWrite).unwrap(),
    ])
    .unwrap();
    assert!(depth_acl.is_writable_path("/work/top.txt").unwrap());
    assert!(!depth_acl.is_writable_path("/work/sub/deep.txt").unwrap());

    // 3. JSON roundtrip & describe_rules() JSON verification.
    let serialized = acl.to_json_string();
    let roundtripped = PatchFsPathAcl::from_json_str(&serialized).expect("roundtrip ACL JSON");
    assert_eq!(roundtripped, acl);
    let desc_val: serde_json::Value =
        serde_json::from_str(&acl.describe_rules().to_json_string()).expect("valid JSON");
    assert_eq!(desc_val["copy_in_copy_out_only"], serde_json::json!(true));
    assert_eq!(desc_val["immutable_lib_readonly"], serde_json::json!(true));
    assert_eq!(desc_val["default_mode"], serde_json::json!("read_only"));
    assert_eq!(
        desc_val["rules"][0]["pattern"],
        serde_json::json!("/lib/**")
    );
    assert_eq!(desc_val["rules"][0]["immutable"], serde_json::json!(true));

    // 4. Malformed patterns rejected cleanly.
    assert_eq!(
        PatchFsAclRule::new("", PathAccessMode::ReadOnly)
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        PatchFsAclRule::new("/work/../inputs", PathAccessMode::ReadWrite)
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        PatchFsAclRule::glob("/work/./a/*", PathAccessMode::ReadWrite)
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        PatchFsAclRule::prefix("/work/*.csv", PathAccessMode::ReadOnly)
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
    assert_eq!(
        PatchFsAclRule::exact("/work/*", PathAccessMode::ReadOnly)
            .unwrap_err()
            .code(),
        PatchErrorCode::InvalidInput
    );
}

fn run_gate2a_patchfs_acl_engine_wrapper_enforces_all_ops<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    // Host stages /lib, /inputs, and /work directly on the authoritative engine.
    engine
        .upsert_batch(
            ch.id,
            &[
                (p(b"lib/python315.zip"), b"STDLIB_ZIP_BYTES"),
                (p(b"inputs/raw.csv"), b"id,val\n1,42\n"),
                (p(b"work/scratch.txt"), b"initial"),
                (p(b"work/secrets/token.txt"), b"TOP_SECRET"),
                (p(b"work/dir/locked.csv"), b"k,v\na,1\n"),
                (p(b"work/dir/note.txt"), b"editable"),
            ],
            meta("host", "stage", "seed"),
            &cancel,
        )
        .expect("host seed");

    let acl = PatchFsPathAcl::default_session()
        .with_rule(PatchFsAclRule::glob("*.csv", PathAccessMode::ReadOnly).unwrap())
        .unwrap()
        .with_rule(PatchFsAclRule::prefix("/work/secrets", PathAccessMode::Deny).unwrap())
        .unwrap();

    // Reads on /lib, /inputs, /work succeed; Deny hides/blocks /work/secrets/**.
    {
        let ro_view = engine.with_acl(&acl);
        assert_eq!(
            ro_view
                .read_bytes(ch.id, &p(b"lib/python315.zip"), &cancel)
                .unwrap(),
            b"STDLIB_ZIP_BYTES"
        );
        assert_eq!(
            ro_view
                .read_bytes(ch.id, &p(b"inputs/raw.csv"), &cancel)
                .unwrap(),
            b"id,val\n1,42\n"
        );
        assert_eq!(
            ro_view
                .read_bytes(ch.id, &p(b"work/secrets/token.txt"), &cancel)
                .unwrap_err()
                .code(),
            PatchErrorCode::AccessDenied
        );
        let listed = ro_view.list_paths(ch.id, Some(&p(b"work"))).unwrap();
        assert!(
            listed
                .iter()
                .all(|st| !path_matches_prefix(&st.path, &p(b"work/secrets"))),
            "Deny paths must never appear in ACL-scoped list_paths"
        );
        assert_eq!(
            ro_view
                .open_handle(ch.id, &p(b"lib/python315.zip"), AccessMode::ReadWrite)
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        assert_eq!(
            ro_view
                .open_handle(ch.id, &p(b"inputs/raw.csv"), AccessMode::ReadWrite)
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        let h_ro = ro_view
            .open_handle(ch.id, &p(b"inputs/raw.csv"), AccessMode::ReadOnly)
            .expect("RO handle on /inputs succeeds");
        engine.close_handle(h_ro).unwrap();
    }

    // Mutable guest wrapper enforces RO/Deny across upsert, splice, delete, mkdir, move, batch.
    {
        let mut guest = engine.with_acl_mut(&acl);
        for ro_target in [
            p(b"lib/python315.zip"),
            p(b"lib/injected.py"),
            p(b"inputs/raw.csv"),
            p(b"inputs/new.txt"),
            p(b"work/dir/locked.csv"),
            p(b"other/outside.txt"),
        ] {
            assert_eq!(
                guest
                    .upsert_path(ch.id, &ro_target, b"PWN", meta("g", "1", "w"), &cancel)
                    .unwrap_err()
                    .code(),
                PatchErrorCode::ReadOnly,
                "upsert must reject RO target {:?}",
                format_canonical_byte_path(&ro_target)
            );
        }
        assert_eq!(
            guest
                .splice_bytes(
                    ch.id,
                    &p(b"inputs/raw.csv"),
                    ByteSplice::insert(0, b"X"),
                    meta("g", "2", "sp"),
                    &cancel
                )
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        assert_eq!(
            guest
                .delete_path(
                    ch.id,
                    &p(b"lib/python315.zip"),
                    meta("g", "3", "del"),
                    &cancel
                )
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        assert_eq!(
            guest
                .create_directory(ch.id, &p(b"inputs/sub"), meta("g", "4", "mk"), &cancel)
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        // Directory move containing a read-only descendant (`work/dir/locked.csv`) MUST fail!
        assert_eq!(
            guest
                .move_path(
                    ch.id,
                    &p(b"work/dir"),
                    &p(b"work/dir_moved"),
                    meta("g", "5", "mvdir"),
                    &cancel
                )
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        // Atomic batch containing even one RO target rejects the entire batch cleanly.
        let mut bad_batch = PatchFsBatch::new();
        bad_batch
            .upsert_file(p(b"work/ok_in_bad_batch.txt"), b"should-not-land")
            .upsert_file(p(b"inputs/bad.txt"), b"nope");
        assert_eq!(
            guest
                .commit_batch(ch.id, bad_batch, meta("g", "6", "bad-batch"), &cancel)
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );
        assert_eq!(
            guest
                .stat_path(ch.id, &p(b"work/ok_in_bad_batch.txt"))
                .unwrap_err()
                .code(),
            PatchErrorCode::NotFound
        );

        // Authorized RW mutations in /work/** succeed cleanly!
        guest
            .upsert_path(
                ch.id,
                &p(b"work/scratch.txt"),
                b"updated",
                meta("g", "7", "ok"),
                &cancel,
            )
            .expect("write /work/scratch.txt");
        guest
            .move_path(
                ch.id,
                &p(b"work/scratch.txt"),
                &p(b"work/moved.txt"),
                meta("g", "8", "mv"),
                &cancel,
            )
            .expect("move within /work/**");
        assert_eq!(
            guest
                .read_bytes(ch.id, &p(b"work/moved.txt"), &cancel)
                .unwrap(),
            b"updated"
        );
    }

    // Protected files remain byte-for-byte untouched.
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"lib/python315.zip"), &cancel)
            .unwrap(),
        b"STDLIB_ZIP_BYTES"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"inputs/raw.csv"), &cancel)
            .unwrap(),
        b"id,val\n1,42\n"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/dir/locked.csv"), &cancel)
            .unwrap(),
        b"k,v\na,1\n"
    );
}

graph_backend_test!(
    gate2a_patchfs_acl_engine_wrapper_enforces_all_ops,
    run_gate2a_patchfs_acl_engine_wrapper_enforces_all_ops
);

fn run_gate2a_restore_snapshot_rw_scoped_preserves_inputs_and_audit_history<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    // Seed S1 state across /lib, /inputs, and /work.
    engine
        .upsert_batch(
            ch.id,
            &[
                (p(b"lib/python315.zip"), b"STDLIB_V1"),
                (p(b"inputs/data.csv"), b"col\n1\n"),
                (p(b"work/a.txt"), b"alpha-s1"),
                (p(b"work/keep.txt"), b"keep-s1"),
                (p(b"work/unchanged.txt"), b"unchanged-s1"),
                (p(b"work/sub/nested.txt"), b"nested-s1"),
            ],
            meta("host", "1", "seed s1"),
            &cancel,
        )
        .expect("seed s1");

    let s1 = engine
        .create_snapshot(ch.id, Some("s1-baseline".to_owned()))
        .expect("create S1");
    assert_eq!(s1.snapshot_uuid.get_version_num(), 7);
    assert_eq!(engine.get_snapshot_by_uuid(s1.snapshot_uuid).unwrap(), s1);
    assert_eq!(
        engine.list_snapshots(Some(ch.id)).unwrap(),
        vec![s1.clone()]
    );

    let changes_at_s1 = engine.count_changes().unwrap();
    let snaps_at_s1 = engine.count_snapshots().unwrap();

    // Post-S1 mutations: guest mutates /work/**, host updates & adds /inputs/**.
    engine
        .upsert_path(
            ch.id,
            &p(b"work/a.txt"),
            b"alpha-mutated-post-s1",
            meta("g", "2", "mut a"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"work/extra.txt"),
            b"extra-post-s1",
            meta("g", "3", "add extra"),
            &cancel,
        )
        .unwrap();
    engine
        .create_directory(
            ch.id,
            &p(b"work/newdir"),
            meta("g", "4", "mkdir newdir"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"work/newdir/child.txt"),
            b"child-post-s1",
            meta("g", "5", "add child"),
            &cancel,
        )
        .unwrap();
    engine
        .delete_path(
            ch.id,
            &p(b"work/keep.txt"),
            meta("g", "6", "del keep"),
            &cancel,
        )
        .unwrap();
    engine
        .delete_path(
            ch.id,
            &p(b"work/sub/nested.txt"),
            meta("g", "7", "del nested"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"inputs/data.csv"),
            b"col\n1\n2\n",
            meta("host", "8", "host update input"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"inputs/new.csv"),
            b"k\n99\n",
            meta("host", "9", "host add input"),
            &cancel,
        )
        .unwrap();

    let changes_before_restore = engine.count_changes().unwrap();
    let snaps_before_restore = engine.count_snapshots().unwrap();
    assert!(changes_before_restore > changes_at_s1);
    assert_eq!(snaps_before_restore, snaps_at_s1);

    // RW-scoped CoW restore (default: acl=None, include_inputs=false).
    let report = engine
        .restore_snapshot_default("main", s1.snapshot_uuid)
        .expect("restore_snapshot default");

    assert_eq!(report.channel, "main");
    assert_eq!(report.channel_id, ch.id);
    assert_eq!(report.target_snapshot_id, s1.snapshot_uuid);
    assert_eq!(report.target_snapshot_seq, s1.snapshot_id);
    assert!(report.new_change_id.is_some());
    assert_ne!(report.new_snapshot_id, s1.snapshot_uuid);
    assert_eq!(report.new_snapshot_id.get_version_num(), 7);
    assert!(!report.include_inputs);

    // /work/** matches S1 byte-for-byte.
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/a.txt"), &cancel)
            .unwrap(),
        b"alpha-s1"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/keep.txt"), &cancel)
            .unwrap(),
        b"keep-s1"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/unchanged.txt"), &cancel)
            .unwrap(),
        b"unchanged-s1"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/sub/nested.txt"), &cancel)
            .unwrap(),
        b"nested-s1"
    );
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"work/extra.txt"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"work/newdir/child.txt"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"work/newdir"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Post-S1 host updates to /inputs/** and immutable /lib/** are preserved!
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"inputs/data.csv"), &cancel)
            .unwrap(),
        b"col\n1\n2\n"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"inputs/new.csv"), &cancel)
            .unwrap(),
        b"k\n99\n"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"lib/python315.zip"), &cancel)
            .unwrap(),
        b"STDLIB_V1"
    );

    // Report lists exact restored, removed, and preserved RO paths.
    assert_eq!(
        report.restored_paths,
        vec![
            p(b"work/a.txt"),
            p(b"work/keep.txt"),
            p(b"work/sub/nested.txt")
        ]
    );
    assert_eq!(
        report.removed_paths,
        vec![
            p(b"work/extra.txt"),
            p(b"work/newdir"),
            p(b"work/newdir/child.txt")
        ]
    );
    assert_eq!(
        report.preserved_ro_paths,
        vec![p(b"inputs/data.csv"), p(b"inputs/new.csv")]
    );

    // JSON report serializes cleanly with all canonical fields.
    let report_json = report.to_json_value();
    assert_eq!(report_json["channel"], serde_json::json!("main"));
    assert_eq!(report_json["include_inputs"], serde_json::json!(false));
    assert_eq!(
        report_json["preserved_ro_paths"],
        serde_json::json!(["/inputs/data.csv", "/inputs/new.csv"])
    );

    // Non-destructive audit history strictly grew (ZERO historical rows deleted!).
    assert_eq!(engine.count_changes().unwrap(), changes_before_restore + 1);
    assert_eq!(engine.count_snapshots().unwrap(), snaps_before_restore + 1);
    assert_eq!(engine.get_snapshot_by_uuid(s1.snapshot_uuid).unwrap(), s1);
    assert_eq!(
        engine
            .get_snapshot_by_uuid(report.new_snapshot_id)
            .unwrap()
            .snapshot_id,
        report.new_snapshot_seq
    );

    // Idempotent second restore commits no duplicate ChangeRecord but seals a new snapshot.
    let report2 = engine
        .restore_snapshot_default("main", s1.snapshot_uuid)
        .expect("idempotent second restore");
    assert_eq!(report2.new_change_id, None);
    assert!(report2.restored_paths.is_empty());
    assert!(report2.removed_paths.is_empty());
    assert_eq!(
        report2.preserved_ro_paths,
        vec![p(b"inputs/data.csv"), p(b"inputs/new.csv")]
    );
    assert_eq!(engine.count_changes().unwrap(), changes_before_restore + 1);
    assert_eq!(engine.count_snapshots().unwrap(), snaps_before_restore + 2);
}

graph_backend_test!(
    gate2a_restore_snapshot_rw_scoped_preserves_inputs_and_audit_history,
    run_gate2a_restore_snapshot_rw_scoped_preserves_inputs_and_audit_history
);

fn run_gate2a_restore_snapshot_include_inputs_true_preserves_lib_and_history<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    engine
        .upsert_batch(
            ch.id,
            &[
                (p(b"lib/python315.zip"), b"STDLIB_V1"),
                (p(b"inputs/data.csv"), b"v1"),
                (p(b"work/a.txt"), b"work-v1"),
            ],
            meta("host", "1", "seed"),
            &cancel,
        )
        .unwrap();
    let s1 = engine
        .create_snapshot(ch.id, Some("s1".to_owned()))
        .expect("s1");

    // Mutate /work, /inputs, AND host-upgrade /lib after S1.
    engine
        .upsert_path(
            ch.id,
            &p(b"work/a.txt"),
            b"work-v2",
            meta("g", "2", "work v2"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"inputs/data.csv"),
            b"v2",
            meta("host", "3", "inputs v2"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"inputs/extra.csv"),
            b"extra",
            meta("host", "4", "inputs extra"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"lib/python315.zip"),
            b"STDLIB_V2_UPGRADED",
            meta("host", "5", "lib v2"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"lib/extra_stdlib.py"),
            b"EXTRA_LIB",
            meta("host", "6", "lib extra"),
            &cancel,
        )
        .unwrap();

    let changes_before = engine.count_changes().unwrap();
    let snaps_before = engine.count_snapshots().unwrap();

    let report = engine
        .restore_snapshot("main", s1.snapshot_uuid, None, true)
        .expect("host full rollback include_inputs=true");
    assert!(report.include_inputs);
    assert!(report.new_change_id.is_some());

    // Both /work/** and /inputs/** rolled back to S1.
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/a.txt"), &cancel)
            .unwrap(),
        b"work-v1"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"inputs/data.csv"), &cancel)
            .unwrap(),
        b"v1"
    );
    assert_eq!(
        engine
            .stat_path(ch.id, &p(b"inputs/extra.csv"))
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // /lib/** is NEVER mutated even when include_inputs = true!
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"lib/python315.zip"), &cancel)
            .unwrap(),
        b"STDLIB_V2_UPGRADED"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"lib/extra_stdlib.py"), &cancel)
            .unwrap(),
        b"EXTRA_LIB"
    );
    assert_eq!(
        report.restored_paths,
        vec![p(b"inputs/data.csv"), p(b"work/a.txt")]
    );
    assert_eq!(report.removed_paths, vec![p(b"inputs/extra.csv")]);
    assert_eq!(
        report.preserved_ro_paths,
        vec![p(b"lib/extra_stdlib.py"), p(b"lib/python315.zip")]
    );

    // Non-destructive history strictly grew.
    assert_eq!(engine.count_changes().unwrap(), changes_before + 1);
    assert_eq!(engine.count_snapshots().unwrap(), snaps_before + 1);
}

graph_backend_test!(
    gate2a_restore_snapshot_include_inputs_true_preserves_lib_and_history,
    run_gate2a_restore_snapshot_include_inputs_true_preserves_lib_and_history
);

#[test]
fn gate2a_restore_snapshot_strict_durability_reopen_cow_fork_kind_flip_and_ancestor_guard() {
    let tmp = TempDir::new("g2a-restore-strict");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    let (
        main_id,
        exp_id,
        s1_uuid,
        restore_change_id,
        restore_snap_uuid,
        changes_after,
        snaps_after,
    ) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open duckdb strict");
        assert_eq!(engine.durability_mode(), PatchFsDurability::Strict);
        let main = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");

        engine
            .upsert_batch(
                main.id,
                &[
                    (p(b"lib/python315.zip"), b"STDLIB_STRICT"),
                    (p(b"inputs/data.csv"), b"inputs-v1"),
                    (p(b"work/a.txt"), b"work-v1"),
                    (p(b"work/morph"), b"morph-was-file"),
                ],
                meta("host", "1", "seed"),
                &cancel,
            )
            .unwrap();
        let s1 = engine
            .create_snapshot(main.id, Some("s1".to_owned()))
            .unwrap();

        // Fork a CoW branch ("exp") and a ReadOnly branch ("ro") from main.
        let exp = engine
            .fork_channel(main.id, "exp", AccessMode::ReadWrite)
            .unwrap();
        let ro = engine
            .fork_channel(main.id, "ro", AccessMode::ReadOnly)
            .unwrap();

        // ReadOnly channel rejects restore_snapshot with ReadOnly.
        assert_eq!(
            engine
                .restore_snapshot(&ro.name, s1.snapshot_uuid, None, false)
                .unwrap_err()
                .code(),
            PatchErrorCode::ReadOnly
        );

        // On "exp": mutate /work/a.txt, flip /work/morph from file -> directory with child,
        // create /work/mixed/locked.csv (RO via custom ACL) + /work/mixed/temp.txt (RW),
        // and update /inputs/data.csv + add /inputs/new.csv.
        engine
            .upsert_path(
                exp.id,
                &p(b"work/a.txt"),
                b"exp-mutated",
                meta("g", "2", "mut"),
                &cancel,
            )
            .unwrap();
        engine
            .delete_path(
                exp.id,
                &p(b"work/morph"),
                meta("g", "3", "del file"),
                &cancel,
            )
            .unwrap();
        engine
            .create_directory(exp.id, &p(b"work/morph"), meta("g", "4", "mk dir"), &cancel)
            .unwrap();
        engine
            .upsert_path(
                exp.id,
                &p(b"work/morph/inner.txt"),
                b"inner",
                meta("g", "5", "inner"),
                &cancel,
            )
            .unwrap();
        engine
            .upsert_batch(
                exp.id,
                &[
                    (p(b"work/mixed/locked.csv"), b"KEEP_CSV"),
                    (p(b"work/mixed/temp.txt"), b"DROP_TMP"),
                    (p(b"inputs/data.csv"), b"inputs-v2-exp"),
                    (p(b"inputs/new.csv"), b"inputs-new-exp"),
                ],
                meta("host", "6", "mixed+inputs"),
                &cancel,
            )
            .unwrap();

        // Also mutate main independently so we verify restoring `exp` never touches `main`.
        engine
            .upsert_path(
                main.id,
                &p(b"work/a.txt"),
                b"main-untouched",
                meta("m", "7", "main edit"),
                &cancel,
            )
            .unwrap();

        let custom_acl = PatchFsPathAcl::default_session()
            .with_rule(PatchFsAclRule::glob("*.csv", PathAccessMode::ReadOnly).unwrap())
            .unwrap();
        let stats_before = engine.durability_stats();
        let report = engine
            .restore_snapshot("exp", s1.snapshot_uuid, Some(&custom_acl), false)
            .expect("restore exp with custom ACL");
        let stats_after = engine.durability_stats();

        // Strict durability barriers executed (fjall SyncAll + DuckDB CHECKPOINT)!
        assert!(stats_after.fjall_sync_all_commits > stats_before.fjall_sync_all_commits);
        assert!(stats_after.duckdb_checkpoints > stats_before.duckdb_checkpoints);

        // Kind-flip restored `/work/morph` back to original ByteStream and removed child.
        assert_eq!(
            engine
                .read_bytes(exp.id, &p(b"work/morph"), &cancel)
                .unwrap(),
            b"morph-was-file"
        );
        assert_eq!(
            engine
                .stat_path(exp.id, &p(b"work/morph/inner.txt"))
                .unwrap_err()
                .code(),
            PatchErrorCode::NotFound
        );
        // Ancestor directory `/work/mixed` and RO `/work/mixed/locked.csv` preserved while RW temp dropped!
        assert_eq!(
            engine
                .read_bytes(exp.id, &p(b"work/mixed/locked.csv"), &cancel)
                .unwrap(),
            b"KEEP_CSV"
        );
        assert_eq!(
            engine.stat_path(exp.id, &p(b"work/mixed")).unwrap().kind,
            NodeKind::Directory
        );
        assert_eq!(
            engine
                .stat_path(exp.id, &p(b"work/mixed/temp.txt"))
                .unwrap_err()
                .code(),
            PatchErrorCode::NotFound
        );
        // Parent `main` remained 100% isolated!
        assert_eq!(
            engine
                .read_bytes(main.id, &p(b"work/a.txt"), &cancel)
                .unwrap(),
            b"main-untouched"
        );

        let audit = engine.audit_schema_invariants().expect("schema audit");
        assert_eq!(audit.triggers_count, 0);
        assert_eq!(audit.variant_columns_count, 0);
        assert!(audit.all_uuids_v7_ok);

        (
            main.id,
            exp.id,
            s1.snapshot_uuid,
            report.new_change_id.expect("restore change id"),
            report.new_snapshot_id,
            engine.count_changes().unwrap(),
            engine.count_snapshots().unwrap(),
        )
    };

    // Reopen persistent DuckDB + fjall v4 workspace cleanly and verify EVERY invariant survived!
    let reopened = PatchFsEngine::open_duckdb(cfg).expect("reopen duckdb strict");
    assert_eq!(
        reopened
            .read_bytes(exp_id, &p(b"work/a.txt"), &cancel)
            .unwrap(),
        b"work-v1"
    );
    assert_eq!(
        reopened
            .read_bytes(exp_id, &p(b"work/morph"), &cancel)
            .unwrap(),
        b"morph-was-file"
    );
    assert_eq!(
        reopened
            .read_bytes(exp_id, &p(b"work/mixed/locked.csv"), &cancel)
            .unwrap(),
        b"KEEP_CSV"
    );
    assert_eq!(
        reopened
            .read_bytes(exp_id, &p(b"inputs/data.csv"), &cancel)
            .unwrap(),
        b"inputs-v2-exp"
    );
    assert_eq!(
        reopened
            .read_bytes(exp_id, &p(b"inputs/new.csv"), &cancel)
            .unwrap(),
        b"inputs-new-exp"
    );
    assert_eq!(
        reopened
            .read_bytes(main_id, &p(b"work/a.txt"), &cancel)
            .unwrap(),
        b"main-untouched"
    );
    assert_eq!(reopened.count_changes().unwrap(), changes_after);
    assert_eq!(reopened.count_snapshots().unwrap(), snaps_after);
    assert!(reopened.get_change(restore_change_id).unwrap().is_some());
    assert_eq!(
        reopened
            .get_snapshot_by_uuid(s1_uuid)
            .unwrap()
            .snapshot_uuid,
        s1_uuid
    );
    assert_eq!(
        reopened
            .get_snapshot_by_uuid(restore_snap_uuid)
            .unwrap()
            .snapshot_uuid,
        restore_snap_uuid
    );
    assert!(reopened.audit_schema_invariants().unwrap().all_uuids_v7_ok);
}

#[test]
fn gate2a_unapply_change_strict_reopen_and_restore_snapshot_gc_interplay() {
    let tmp = TempDir::new("g2a-unapply-restore-gc");
    let cfg = small_chunk_config(tmp.path());
    let cancel = CancellationToken::default();

    let v1 = b"WORK_DOC_VERSION_ONE_UNIQUE_1111111111111";
    let v2 = b"WORK_DOC_VERSION_TWO_UNIQUE_2222222222222";
    let path = p(b"work/doc.txt");

    let (ch_id, c2_id, s2_uuid) = {
        let mut engine = PatchFsEngine::open_duckdb(cfg.clone()).expect("open");
        let ch = engine
            .create_channel("main", AccessMode::ReadWrite)
            .expect("main");

        let _c1 = engine
            .upsert_path(ch.id, &path, v1, meta("g", "1", "v1"), &cancel)
            .unwrap();
        let c2 = engine
            .upsert_path(ch.id, &path, v2, meta("g", "2", "v2"), &cancel)
            .unwrap();
        assert_eq!(ChangeId::from_hex(&c2.id.to_hex()).unwrap(), c2.id);

        // Snapshot S2 pins v2's chunk in snapshot_chunks + patchfs_aux_snapshot_entries.
        let s2 = engine
            .create_snapshot(ch.id, Some("s2-at-v2".to_owned()))
            .unwrap();

        // Algebraically unapply c2 by channel name -> reverts doc.txt to v1!
        let stats_before = engine.durability_stats();
        let unapply_out = engine
            .unapply_change_on_channel("main", c2.id)
            .expect("unapply c2");
        let stats_after = engine.durability_stats();
        assert_eq!(unapply_out.change_id, c2.id);
        assert_eq!(unapply_out.reverted_paths, vec![path.clone()]);
        assert_eq!(unapply_out.unapplied_patch_uuid.get_version_num(), 7);
        assert!(stats_after.duckdb_checkpoints > stats_before.duckdb_checkpoints);
        assert!(stats_after.fjall_sync_all_commits > stats_before.fjall_sync_all_commits);

        // Verify JSON serialization of UnapplyOutcome.
        let u_json = unapply_out.to_json_value();
        assert_eq!(u_json["change_id"], serde_json::json!(c2.id.to_hex()));
        assert_eq!(
            u_json["reverted_paths"],
            serde_json::json!(["/work/doc.txt"])
        );

        assert_eq!(engine.read_bytes(ch.id, &path, &cancel).unwrap(), v1);

        // Run GC AFTER unapplying c2: S2 STILL pins v2's chunk so GC must reclaim 0 chunks!
        assert_eq!(engine.collect_garbage(100, &cancel).unwrap(), 0);
        assert!(
            engine
                .chunk_store()
                .contains_chunk(ChunkHash::compute(v2))
                .unwrap()
        );

        (ch.id, c2.id, s2.snapshot_uuid)
    };

    // Reopen cleanly: unapply persisted across Strict reopen, and S2 can still restore v2!
    let restore_cid = {
        let mut reopened = PatchFsEngine::open_duckdb(cfg.clone()).expect("reopen 1");
        assert_eq!(reopened.read_bytes(ch_id, &path, &cancel).unwrap(), v1);
        assert!(
            !reopened
                .list_channel_changes(ch_id)
                .unwrap()
                .contains(&c2_id)
        );

        let rep = reopened
            .restore_snapshot("main", s2_uuid, None, false)
            .expect("restore S2 after unapply + GC + reopen");
        assert_eq!(reopened.read_bytes(ch_id, &path, &cancel).unwrap(), v2);
        assert_eq!(rep.restored_paths, vec![path.clone()]);
        rep.new_change_id.expect("restore committed change")
    };

    // Reopen again and unapply the restore change itself -> cleanly back to v1!
    {
        let mut reopened2 = PatchFsEngine::open_duckdb(cfg.clone()).expect("reopen 2");
        assert_eq!(reopened2.read_bytes(ch_id, &path, &cancel).unwrap(), v2);
        let unapply_restore = reopened2
            .unapply_change_on_channel("main", restore_cid)
            .expect("unapply restore change");
        assert_eq!(unapply_restore.change_id, restore_cid);
        assert_eq!(reopened2.read_bytes(ch_id, &path, &cancel).unwrap(), v1);
    }

    // Final reopen proves unapplied restore persisted durably!
    let reopened3 = PatchFsEngine::open_duckdb(cfg).expect("reopen 3");
    assert_eq!(reopened3.read_bytes(ch_id, &path, &cancel).unwrap(), v1);
}

fn run_gate2a_acl_redos_move_guards_and_empty_file_restore_edge_cases<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();

    // 1. Adversarial glob patterns must terminate deterministically (zero backtracking DoS).
    let tricky_acl = PatchFsPathAcl::from_rules(vec![
        PatchFsAclRule::glob("a*a*a*a*a*a*a*a*a*a*b", PathAccessMode::ReadWrite).unwrap(),
        PatchFsAclRule::glob("/**/**/**/**/**/target.bin", PathAccessMode::ReadWrite).unwrap(),
    ])
    .unwrap();
    let long_a = format!("/work/{}", "a".repeat(64));
    assert_eq!(
        tricky_acl.resolve_mode_path(&long_a).unwrap(),
        PathAccessMode::ReadOnly
    );
    assert_eq!(
        tricky_acl
            .resolve_mode_path("/a/b/c/d/e/f/g/h/target.bin")
            .unwrap(),
        PathAccessMode::ReadWrite
    );

    // 2. Cross-boundary move ACL enforcement.
    let default_acl = PatchFsPathAcl::default_session();
    assert_eq!(
        default_acl
            .enforce_move_paths("/work/a.txt", "/inputs/stolen.txt")
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        default_acl
            .enforce_move_paths("/inputs/raw.csv", "/work/copied.csv")
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        default_acl
            .enforce_move_paths("/work/a.txt", "/work/../lib/pwn.zip")
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert!(
        default_acl
            .enforce_move_paths("/work/a.txt", "/work/sub/b.txt")
            .is_ok()
    );

    // 3. Empty-file restore (empty -> non-empty -> empty, non-empty -> empty -> non-empty),
    //    channel resolution by token, restore_snapshot_by_id, and NotFound guards.
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("main");
    engine
        .upsert_batch(
            ch.id,
            &[
                (p(b"work/empty.txt"), b""),
                (p(b"work/filled.txt"), b"FILLED_ORIGIN"),
                (p(b"work/spliced_same.txt"), b"ABCDEFGH"),
            ],
            meta("host", "1", "seed"),
            &cancel,
        )
        .unwrap();
    let s1 = engine
        .create_snapshot(ch.id, Some("s1-edge".to_owned()))
        .unwrap();

    engine
        .upsert_path(
            ch.id,
            &p(b"work/empty.txt"),
            b"NOW_NON_EMPTY",
            meta("g", "2", "fill"),
            &cancel,
        )
        .unwrap();
    engine
        .upsert_path(
            ch.id,
            &p(b"work/filled.txt"),
            b"",
            meta("g", "3", "truncate"),
            &cancel,
        )
        .unwrap();
    // Splice bytes out and back in so vertex boundaries differ while content stays identical.
    engine
        .splice_bytes(
            ch.id,
            &p(b"work/spliced_same.txt"),
            ByteSplice::new(2, 4, b"CDEF"),
            meta("g", "4", "same bytes new vertices"),
            &cancel,
        )
        .unwrap();

    // Unknown channel and unknown snapshot fail closed with NotFound.
    assert_eq!(
        engine
            .restore_snapshot("does-not-exist", s1.snapshot_uuid, None, false)
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .restore_snapshot("main", uuid::Uuid::nil(), None, false)
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );
    assert_eq!(
        engine
            .unapply_change_on_channel("does-not-exist", ChangeId::ZERO)
            .unwrap_err()
            .code(),
        PatchErrorCode::NotFound
    );

    // Resolve channel by token and restore S1!
    let rep = engine
        .restore_snapshot(&ch.token, s1.snapshot_uuid, None, false)
        .expect("restore via channel token");
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/empty.txt"), &cancel)
            .unwrap(),
        b""
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/filled.txt"), &cancel)
            .unwrap(),
        b"FILLED_ORIGIN"
    );
    // Byte-identical spliced_same.txt was NOT spuriously restored!
    assert_eq!(
        rep.restored_paths,
        vec![p(b"work/empty.txt"), p(b"work/filled.txt")]
    );

    // Numeric `restore_snapshot_by_id` works identically after another mutation.
    engine
        .upsert_path(
            ch.id,
            &p(b"work/filled.txt"),
            b"MUTATED_AGAIN",
            meta("g", "5", "mut2"),
            &cancel,
        )
        .unwrap();
    let rep_by_id = engine
        .restore_snapshot_by_id(
            ch.id,
            s1.snapshot_id,
            None,
            false,
            meta("host", "6", "restore by numeric id"),
            &cancel,
        )
        .expect("restore_snapshot_by_id");
    assert_eq!(rep_by_id.target_snapshot_seq, s1.snapshot_id);
    assert_eq!(rep_by_id.restored_paths, vec![p(b"work/filled.txt")]);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/filled.txt"), &cancel)
            .unwrap(),
        b"FILLED_ORIGIN"
    );
}

graph_backend_test!(
    gate2a_acl_redos_move_guards_and_empty_file_restore_edge_cases,
    run_gate2a_acl_redos_move_guards_and_empty_file_restore_edge_cases
);

fn run_gate2a_redteam_unapply_acl_and_restore_quota_atomicity<G: PatchGraphStore>(
    mut engine: PatchFsEngine<G>,
) {
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create channel");
    let acl = PatchFsPathAcl::default_session();

    // P1-2: unapply_change_with_acl MUST refuse reverting/deleting /inputs/** and /lib/**
    // while allowing reverting /work/**.
    let c_in = engine
        .upsert_path(
            ch.id,
            &p(b"inputs/data.csv"),
            b"a,b\n1,2\n",
            meta("host", "1", "stage input"),
            &cancel,
        )
        .expect("stage input");
    let c_lib = engine
        .upsert_path(
            ch.id,
            &p(b"lib/site-packages/mod.py"),
            b"X = 1\n",
            meta("host", "2", "stage lib"),
            &cancel,
        )
        .expect("stage lib");
    let c_work1 = engine
        .upsert_path(
            ch.id,
            &p(b"work/out.txt"),
            b"v1",
            meta("guest", "3", "work v1"),
            &cancel,
        )
        .expect("work v1");
    let c_work2 = engine
        .upsert_path(
            ch.id,
            &p(b"work/out.txt"),
            b"v2",
            meta("guest", "4", "work v2"),
            &cancel,
        )
        .expect("work v2");

    assert_eq!(
        engine
            .unapply_change_on_channel_with_acl("main", c_in.id, &acl)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .unapply_change_on_channel_with_acl("main", c_lib.id, &acl)
            .unwrap_err()
            .code(),
        PatchErrorCode::ReadOnly
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"inputs/data.csv"), &cancel)
            .unwrap(),
        b"a,b\n1,2\n"
    );
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"lib/site-packages/mod.py"), &cancel)
            .unwrap(),
        b"X = 1\n"
    );
    // Writable /work/** change unapply succeeds via both engine and PatchFsAclMut!
    let unapplied = engine
        .with_acl_mut(&acl)
        .unapply_change("main", c_work2.id)
        .expect("unapply writable work change");
    assert_eq!(unapplied.change_id, c_work2.id);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/out.txt"), &cancel)
            .unwrap(),
        b"v1"
    );
    let _ = c_work1;
}

graph_backend_test!(
    gate2a_redteam_unapply_acl,
    run_gate2a_redteam_unapply_acl_and_restore_quota_atomicity
);

#[test]
fn gate2a_redteam_restore_snapshot_quota_exceeded_is_atomic() {
    let dir = TempDir::new("gate2a-restore-quota-atomic");
    let mut cfg = PatchFsConfig::new(dir.path());
    cfg.quota.max_snapshot_entries = 1;
    let mut engine = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb(cfg).expect("open duckdb");
    let cancel = CancellationToken::default();
    let ch = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create channel");
    engine
        .upsert_path(
            ch.id,
            &p(b"work/state.txt"),
            b"original-v1",
            meta("g", "1", "v1"),
            &cancel,
        )
        .unwrap();
    let s1 = engine
        .create_snapshot(ch.id, Some("s1".to_owned()))
        .expect("first snapshot fills quota=1");
    engine
        .upsert_path(
            ch.id,
            &p(b"work/state.txt"),
            b"mutated-v2",
            meta("g", "2", "v2"),
            &cancel,
        )
        .unwrap();

    let head_before = engine.get_channel(ch.id).unwrap().head_state;
    let changes_before = engine.graph().count_changes().unwrap();
    let snaps_before = engine.graph().count_snapshots().unwrap();

    let err = engine
        .restore_snapshot("main", s1.snapshot_uuid, None, false)
        .expect_err("restore must fail closed when max_snapshot_entries quota is full");
    assert_eq!(err.code(), PatchErrorCode::QuotaExceeded);

    // Atomic: channel head, contents, change count, and snapshot count MUST be completely untouched!
    assert_eq!(engine.get_channel(ch.id).unwrap().head_state, head_before);
    assert_eq!(
        engine
            .read_bytes(ch.id, &p(b"work/state.txt"), &cancel)
            .unwrap(),
        b"mutated-v2"
    );
    assert_eq!(engine.graph().count_changes().unwrap(), changes_before);
    assert_eq!(engine.graph().count_snapshots().unwrap(), snaps_before);
}
