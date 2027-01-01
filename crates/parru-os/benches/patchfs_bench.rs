//! Release-mode macOS arm64 benchmark harness for Parru PatchFS.
//!
//! Measures all Phase 2 performance gates from `docs/architecture/phase2-patchfs-kickoff.md` §4:
//! 1. FastCDC single-threaded throughput (`>= 500 MiB/s`) on synthetic Parquet/NumPy binary buffers.
//! 2. Zero-copy 64-byte interior splice on a 100 MiB file (`<= 2` new `fjall` chunks, `< 5 ms`).
//! 3. O(1) channel fork on a 10,000-path channel (`< 10 ms`, `0` bytes copied in `fjall`).
//! 4. DuckDB SQL query latency:
//!    - `list_conflicts` via `idx_edges_node_flags` on `>= 100,000` edges (`< 2 ms`)
//!    - `diff_channels` via CTE-scoped `FULL OUTER JOIN` on `10,000` paths (`< 5 ms`)
//!    - `list_dir` cursor pagination via `idx_tree_index_parent` (`< 1 ms` per page)

use parru_os::{
    AccessMode, BytePath, CancellationToken,
    patchfs::{
        ByteSplice, ChangeId, ChangeMetadata, ChangeRecord, ChannelDiffKind, ChunkSlice,
        FastCdcChunker, FastCdcConfig, NodeKind, PatchFsConfig, PatchFsEngine, PatchGraphStore,
        PatchOp, VertexAnchor, VertexId, VertexRecord,
    },
};
use std::{
    env, fs,
    hint::black_box,
    path::PathBuf,
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

struct BenchTempDir {
    path: PathBuf,
}

impl BenchTempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "parru-patchfs-bench-{label}-{}-{id}",
            process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create bench tempdir");
        Self { path: dir }
    }

    fn path(&self) -> PathBuf {
        self.path.clone()
    }
}

impl Drop for BenchTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct LatencyStats {
    min_ms: f64,
    median_ms: f64,
    p95_ms: f64,
    mean_ms: f64,
}

fn summarize_durations(samples: &mut [Duration]) -> LatencyStats {
    assert!(!samples.is_empty());
    samples.sort_unstable();
    let to_ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let n = samples.len();
    let min_ms = to_ms(samples[0]);
    let median_ms = if n % 2 == 1 {
        to_ms(samples[n / 2])
    } else {
        0.5 * (to_ms(samples[n / 2 - 1]) + to_ms(samples[n / 2]))
    };
    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95_ms = to_ms(samples[p95_idx.saturating_sub(1).min(n - 1)]);
    let sum_ms: f64 = samples.iter().map(|&d| to_ms(d)).sum();
    let mean_ms = sum_ms / (n as f64);
    LatencyStats {
        min_ms,
        median_ms,
        p95_ms,
        mean_ms,
    }
}

fn p(raw: &[u8]) -> BytePath {
    BytePath::parse(raw, 4096, 32).expect("valid bench BytePath")
}

fn meta(run_id: &str, msg: &str, ts: i64) -> ChangeMetadata {
    ChangeMetadata {
        author: "bench".to_string(),
        run_id: run_id.to_string(),
        commit_message: Some(msg.to_string()),
        metadata_json: Some(format!(r#"{{"cell_id":"{run_id}"}}"#)),
        timestamp_unix_ns: ts,
    }
}

/// Generates a deterministic synthetic Parquet/NumPy-like binary payload
/// (columnar float64 strides, NUL/0xFF markers, dictionary runs, and SplitMix64 noise).
fn generate_synthetic_binary_buffer(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = seed;
    let mut i = 0usize;
    while i + 8 <= len {
        // Mix realistic binary structures: 1/4 patterned float64 strides, 3/4 high-entropy bytes.
        let word = if (i & 0x3F) == 0 {
            let f = (i as f64) * 0.125 + 1.0;
            f.to_bits()
        } else if (i & 0x7F) == 8 {
            0x00FF_00FF_5041_5231 // NUL + 0xFF + "PAR1" magic bytes
        } else {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        out[i..i + 8].copy_from_slice(&word.to_le_bytes());
        i += 8;
    }
    for byte in &mut out[i..] {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *byte = (state >> 56) as u8;
    }
    out
}

fn bench_fastcdc() {
    println!("\n=== 1. FastCDC Single-Threaded Throughput (Target: >= 500 MiB/s) ===");
    const BUF_MIB: usize = 64;
    const BUF_LEN: usize = BUF_MIB * 1024 * 1024;
    let data = generate_synthetic_binary_buffer(BUF_LEN, 0x5441_414C_4141_0001);

    for (label, cfg) in [
        (
            "FastCdcConfig::default() (8/32/128 KiB NC-2)",
            FastCdcConfig::default(),
        ),
        (
            "FastCdcConfig::large_dataset() (16/64/256 KiB NC-2)",
            FastCdcConfig::large_dataset(),
        ),
    ] {
        // Warmup + correctness verification.
        for _ in 0..2 {
            let mut total_bytes = 0usize;
            let mut count = 0usize;
            for chunk in FastCdcChunker::new(black_box(&data), cfg).expect("chunker") {
                assert!(chunk.bytes.len() <= cfg.max_size);
                total_bytes += chunk.bytes.len();
                count += 1;
            }
            assert_eq!(total_bytes, BUF_LEN);
            assert!(count > 0);
        }

        const ITERS: usize = 10;
        let mut samples = Vec::with_capacity(ITERS);
        let mut last_chunks = 0usize;
        for _ in 0..ITERS {
            let t0 = Instant::now();
            let mut count = 0usize;
            let mut total = 0usize;
            for chunk in FastCdcChunker::new(black_box(&data), cfg).expect("chunker") {
                total += chunk.bytes.len();
                count += 1;
            }
            let elapsed = t0.elapsed();
            black_box(total);
            last_chunks = count;
            samples.push(elapsed);
        }

        let stats = summarize_durations(&mut samples);
        let median_mib_s = (BUF_MIB as f64) / (stats.median_ms / 1000.0);
        let mean_mib_s = (BUF_MIB as f64) / (stats.mean_ms / 1000.0);
        let max_mib_s = (BUF_MIB as f64) / (stats.min_ms / 1000.0);
        println!(
            "  {label}:\n    chunks={last_chunks} (avg {:.1} KiB) | median={median_mib_s:.1} MiB/s | mean={mean_mib_s:.1} MiB/s | peak={max_mib_s:.1} MiB/s | median_time={:.2} ms",
            (BUF_LEN as f64) / (last_chunks as f64 * 1024.0),
            stats.median_ms
        );
    }
}

fn bench_zero_copy_100mib_splice() {
    println!(
        "\n=== 2. Zero-Copy 64-Byte Interior Splice on 100 MiB File (Target: <= 2 chunks, < 5 ms) ==="
    );
    const FILE_BYTES: usize = 100 * 1024 * 1024;
    let payload = generate_synthetic_binary_buffer(FILE_BYTES, 0x5441_414C_4141_0100);
    let cancel = CancellationToken::default();
    let path = p(b"datasets/embeddings_100mib.parquet");

    let tmp = BenchTempDir::new("100mib-splice");
    let mut cfg = PatchFsConfig::new(tmp.path());
    cfg.quota.max_logical_file_size = 256 * 1024 * 1024;
    // The benchmark seeds the entire fixture in one write before timing splices.
    cfg.quota.max_write_bytes_per_operation = FILE_BYTES;
    cfg.max_stored_chunk_bytes = 512 * 1024 * 1024;

    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open persistent duckdb");
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    let t_ingest = Instant::now();
    engine
        .upsert_path(
            main.id,
            &path,
            &payload,
            meta("ingest", "100 MiB ingest", 1),
            &cancel,
        )
        .expect("ingest 100 MiB file");
    let ingest_ms = t_ingest.elapsed().as_secs_f64() * 1000.0;
    let initial_stats = engine.chunk_store().stats().expect("stats");
    let initial_verts = engine
        .graph()
        .read_alive_vertices(main.id, &path)
        .expect("alive verts")
        .len();
    println!(
        "  Setup (persistent DuckDB + fjall): ingested 100 MiB in {ingest_ms:.1} ms ({initial_verts} vertices, {} fjall chunks)",
        initial_stats.stored_chunks
    );

    // Warmup 2 splices.
    for w in 0..2usize {
        let off = (50 * 1024 * 1024 + w * 4096) as u64;
        let replacement = vec![0xA0u8.wrapping_add(w as u8); 64];
        engine
            .splice_bytes(
                main.id,
                &path,
                ByteSplice::new(off, 64, replacement),
                meta(&format!("warm-{w}"), "warmup splice", (10 + w) as i64),
                &cancel,
            )
            .expect("warmup splice");
    }

    const ITERS: usize = 15;
    let mut samples = Vec::with_capacity(ITERS);
    let mut max_new_chunks = 0u64;
    for i in 0..ITERS {
        // Space offsets across distinct interior chunks near the 50 MiB midpoint.
        let off = (50 * 1024 * 1024 + (i + 4) * 65_536 + 777) as u64;
        let mut replacement = [0u8; 64];
        for (j, b) in replacement.iter_mut().enumerate() {
            *b = ((i * 37 + j * 13 + 0x5A) & 0xFF) as u8;
        }
        let before_chunks = engine
            .chunk_store()
            .stats()
            .expect("stats before")
            .stored_chunks;
        let t0 = Instant::now();
        engine
            .splice_bytes(
                main.id,
                &path,
                ByteSplice::new(off, 64, replacement.to_vec()),
                meta(&format!("sp-{i}"), "64B interior splice", (100 + i) as i64),
                &cancel,
            )
            .expect("timed interior splice");
        let elapsed = t0.elapsed();
        let after_chunks = engine
            .chunk_store()
            .stats()
            .expect("stats after")
            .stored_chunks;
        let delta_chunks = after_chunks - before_chunks;
        assert!(
            delta_chunks <= 2,
            "interior splice wrote {delta_chunks} new fjall chunks (expected <= 2)"
        );
        max_new_chunks = max_new_chunks.max(delta_chunks);
        samples.push(elapsed);

        // Spot-check byte integrity around the splice boundary.
        let readback = engine
            .read_range(main.id, &path, off - 8, 80, &cancel)
            .expect("verify splice bytes");
        assert_eq!(&readback[..8], &payload[(off as usize - 8)..(off as usize)]);
        assert_eq!(&readback[8..72], &replacement);
        assert_eq!(
            &readback[72..80],
            &payload[(off as usize + 64)..(off as usize + 72)]
        );
    }

    let stats = summarize_durations(&mut samples);
    println!(
        "  Persistent DuckDB + fjall SyncAll (100 MiB, {ITERS} iters): max_new_chunks={max_new_chunks} | min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        stats.min_ms, stats.median_ms, stats.p95_ms, stats.mean_ms
    );

    // Measure bare fjall PersistMode::SyncAll 64B flush floor on this host filesystem
    // alongside cached graph read/stat/heads overhead for full transparency.
    let t_stat = Instant::now();
    let st = engine.stat_path(main.id, &path).expect("stat");
    let stat_ms = t_stat.elapsed().as_secs_f64() * 1000.0;
    let t_read = Instant::now();
    let alive = engine
        .graph()
        .read_alive_vertices(main.id, &path)
        .expect("alive");
    let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
    let t_heads = Instant::now();
    let _heads = engine.graph().channel_heads(main.id).expect("heads");
    let heads_ms = t_heads.elapsed().as_secs_f64() * 1000.0;
    let mut fjall_samples = Vec::with_capacity(10);
    for k in 0..10u8 {
        let mut buf = [0x77u8; 64];
        buf[0] = k;
        let t_fjall = Instant::now();
        let _c = engine
            .chunk_store()
            .put_chunk(&buf, &cancel)
            .expect("put_chunk");
        fjall_samples.push(t_fjall.elapsed());
    }
    let fjall_stats = summarize_durations(&mut fjall_samples);
    println!(
        "  Breakdown: stat={stat_ms:.3} ms | read_alive({}v)={read_ms:.3} ms | heads={heads_ms:.3} ms | bare fjall SyncAll(64B) median={:.3} ms (min={:.3} ms) | file_len={}",
        alive.len(),
        fjall_stats.median_ms,
        fjall_stats.min_ms,
        st.byte_length
    );
}

fn populate_10k_paths(
    engine: &mut PatchFsEngine<parru_os::patchfs::DuckDbPatchGraph>,
    channel_id: parru_os::patchfs::ChannelId,
    cancel: &CancellationToken,
) {
    // Create 10,000 distinct paths in 10 bulk commits of 1,000 `CreatePath` ops each:
    // - 1,000 files under `big_dir/entry_0000.bin .. big_dir/entry_0999.bin` (for cursor `list_dir`)
    // - 9,000 files under `dir_00/file_000.bin .. dir_89/file_099.bin`
    // Total: exactly 10,000 distinct paths in `tree_index`.
    let mut chunk_slices: Vec<ChunkSlice> = Vec::with_capacity(64);
    for k in 0..64u32 {
        let mut buf = [0u8; 256];
        buf[..4].copy_from_slice(&k.to_le_bytes());
        for (idx, b) in buf[4..].iter_mut().enumerate() {
            *b = ((k as usize * 17 + idx * 31) & 0xFF) as u8;
        }
        chunk_slices.push(
            engine
                .chunk_store()
                .put_chunk(&buf, cancel)
                .expect("put template chunk"),
        );
    }

    let mut path_idx = 0usize;
    for batch in 0..10usize {
        let mut ops = Vec::with_capacity(1000);
        let mut off_cursor = 0u64;
        for op_i in 0..1000usize {
            let path_str = if path_idx < 1000 {
                format!("big_dir/entry_{path_idx:04}.bin")
            } else {
                let rem = path_idx - 1000;
                let dir_num = rem / 100;
                let file_num = rem % 100;
                format!("dir_{dir_num:02}/file_{file_num:03}.bin")
            };
            let slice = chunk_slices[path_idx % chunk_slices.len()];
            let node_root =
                VertexAnchor::node_root_for_op(ChangeId::ZERO, op_i as u64).expect("node root");
            let vid =
                VertexId::new(ChangeId::ZERO, off_cursor, off_cursor + slice.len).expect("vid");
            off_cursor += slice.len;
            let vrec = VertexRecord::new(vid, slice).expect("vrec");
            ops.push(PatchOp::CreatePath {
                path: p(path_str.as_bytes()),
                kind: NodeKind::ByteStream,
                node_root,
                inserted_vertices: vec![vrec],
            });
            path_idx += 1;
        }
        let parent_deps = engine.graph().channel_heads(channel_id).expect("heads");
        let change = ChangeRecord::build_content_addressed(
            parent_deps,
            meta(
                &format!("bulk-{batch}"),
                "bulk 1k paths",
                (batch + 1) as i64,
            ),
            ops,
        );
        engine
            .apply_change(channel_id, &change, cancel)
            .expect("apply bulk 1k paths");
    }
    assert_eq!(path_idx, 10_000);
}

fn bench_10k_channel_fork_diff_and_list_dir() {
    println!(
        "\n=== 3 & 4b & 4c. 10,000-Path Channel: O(1) Fork, CTE Diff, and Cursor list_dir ==="
    );
    let cancel = CancellationToken::default();
    let tmp = BenchTempDir::new("10k-paths");
    let cfg = PatchFsConfig::new(tmp.path());
    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open persistent duckdb");
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    let t_setup = Instant::now();
    populate_10k_paths(&mut engine, main.id, &cancel);
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
    let total_paths = engine.list_paths(main.id, None).expect("list_paths").len();
    assert_eq!(total_paths, 10_000);
    println!(
        "  Setup: populated {total_paths} paths in persistent DuckDB + fjall in {setup_ms:.1} ms"
    );

    // --- Benchmark 3: O(1) channel fork (< 10 ms, 0 fjall bytes copied) ---
    let fjall_before = engine.chunk_store().stats().expect("stats before fork");
    for w in 0..2usize {
        engine
            .fork_channel(main.id, &format!("warm-fork-{w}"), AccessMode::ReadWrite)
            .expect("warmup fork");
    }
    const FORK_ITERS: usize = 20;
    let mut fork_samples = Vec::with_capacity(FORK_ITERS);
    let mut last_fork = None;
    for i in 0..FORK_ITERS {
        let name = format!("exp-fork-{i}");
        let t0 = Instant::now();
        let ch = engine
            .fork_channel(main.id, &name, AccessMode::ReadWrite)
            .expect("fork 10k channel");
        fork_samples.push(t0.elapsed());
        last_fork = Some(ch);
    }
    let fjall_after = engine.chunk_store().stats().expect("stats after fork");
    assert_eq!(fjall_after.stored_chunks, fjall_before.stored_chunks);
    assert_eq!(
        fjall_after.stored_chunk_bytes,
        fjall_before.stored_chunk_bytes
    );

    // Spot-check read on forked channel matches main.
    let fork_ch = last_fork.expect("last fork");
    assert_eq!(
        engine
            .read_bytes(fork_ch.id, &p(b"big_dir/entry_0500.bin"), &cancel)
            .expect("read forked"),
        engine
            .read_bytes(main.id, &p(b"big_dir/entry_0500.bin"), &cancel)
            .expect("read main")
    );

    let fork_stats = summarize_durations(&mut fork_samples);
    println!(
        "  [3] O(1) 10,000-path channel fork (Target: < 10 ms, 0 fjall bytes):\n    fjall_bytes_copied=0 | min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        fork_stats.min_ms, fork_stats.median_ms, fork_stats.p95_ms, fork_stats.mean_ms
    );

    // --- Benchmark 4c: Cursor-paginated list_dir via idx_tree_index_parent (< 1 ms/page) ---
    let big_dir = p(b"big_dir");
    // Warmup one full walk.
    {
        let mut cursor: Option<Vec<u8>> = None;
        let mut seen = 0usize;
        loop {
            let page = engine
                .list_dir(main.id, &big_dir, cursor.as_deref(), 50, &cancel)
                .expect("warmup list_dir");
            seen += page.entries.len();
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, 1000);
    }

    let mut page_samples = Vec::with_capacity(100);
    for _pass in 0..5 {
        let mut cursor: Option<Vec<u8>> = None;
        let mut seen = 0usize;
        let mut prev_name: Option<Vec<u8>> = None;
        loop {
            let t0 = Instant::now();
            let page = engine
                .list_dir(main.id, &big_dir, cursor.as_deref(), 50, &cancel)
                .expect("timed list_dir");
            page_samples.push(t0.elapsed());
            for entry in &page.entries {
                if let Some(prev) = &prev_name {
                    assert!(prev.as_slice() < entry.name.as_slice());
                }
                prev_name = Some(entry.name.clone());
            }
            seen += page.entries.len();
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, 1000);
    }
    let page_stats = summarize_durations(&mut page_samples);
    println!(
        "  [4c] Cursor list_dir (Target: < 1 ms/page, 10k tree_index, 1,000 dir entries, 50/page, {} pages):\n    min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        page_samples.len(),
        page_stats.min_ms,
        page_stats.median_ms,
        page_stats.p95_ms,
        page_stats.mean_ms
    );

    // --- Benchmark 4b: CTE-scoped FULL OUTER JOIN diff_channels (< 5 ms on 10k paths) ---
    let diff_branch = engine
        .fork_channel(main.id, "diff-branch", AccessMode::ReadWrite)
        .expect("fork diff branch");
    // Apply genuine divergence (20 Added + 20 Modified + 20 Deleted = 60 real diffs)
    // so DuckDB materializes the CoW branch and executes the REAL 10k x 10k FULL OUTER JOIN.
    let t_cow_first = Instant::now();
    for i in 0..20usize {
        engine
            .upsert_path(
                diff_branch.id,
                &p(format!("added/new_{i:02}.bin").as_bytes()),
                format!("NEW_FILE_{i}").as_bytes(),
                meta("diff-add", "add", (1000 + i) as i64),
                &cancel,
            )
            .expect("add path");
    }
    let cow_first_and_20_adds_ms = t_cow_first.elapsed().as_secs_f64() * 1000.0;
    for i in 0..20usize {
        engine
            .splice_bytes(
                diff_branch.id,
                &p(format!("big_dir/entry_{i:04}.bin").as_bytes()),
                ByteSplice::new(10, 8, b"MODIFIED"),
                meta("diff-mod", "mod", (2000 + i) as i64),
                &cancel,
            )
            .expect("modify path");
    }
    for i in 20..40usize {
        engine
            .delete_path(
                diff_branch.id,
                &p(format!("big_dir/entry_{i:04}.bin").as_bytes()),
                meta("diff-del", "del", (3000 + i) as i64),
                &cancel,
            )
            .expect("delete path");
    }

    // Verify exact diff results & warmup.
    for _ in 0..3 {
        let diff = engine
            .diff_channels(main.id, diff_branch.id)
            .expect("warmup diff");
        assert_eq!(diff.len(), 60);
        assert_eq!(
            diff.iter()
                .filter(|d| d.kind == ChannelDiffKind::Added)
                .count(),
            20
        );
        assert_eq!(
            diff.iter()
                .filter(|d| d.kind == ChannelDiffKind::Modified)
                .count(),
            20
        );
        assert_eq!(
            diff.iter()
                .filter(|d| d.kind == ChannelDiffKind::Deleted)
                .count(),
            20
        );
    }

    const DIFF_ITERS: usize = 25;
    let mut diff_samples = Vec::with_capacity(DIFF_ITERS);
    for _ in 0..DIFF_ITERS {
        let t0 = Instant::now();
        let diff = engine
            .diff_channels(main.id, diff_branch.id)
            .expect("timed diff_channels");
        diff_samples.push(t0.elapsed());
        black_box(diff.len());
    }
    let diff_stats = summarize_durations(&mut diff_samples);
    println!(
        "  [4b] diff_channels CTE FULL OUTER JOIN (Target: < 5 ms, 10k vs 10k paths, 60 diffs, 0 fjall reads):\n    min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms (first-write CoW + 20 adds: {cow_first_and_20_adds_ms:.1} ms)",
        diff_stats.min_ms, diff_stats.median_ms, diff_stats.p95_ms, diff_stats.mean_ms
    );
}

fn bench_list_conflicts_100k_edges() {
    println!("\n=== 4a. DuckDB list_conflicts on >= 100,000 Edges (Target: < 2 ms) ===");
    let cancel = CancellationToken::default();
    let tmp = BenchTempDir::new("100k-edges-conflicts");
    let cfg = PatchFsConfig::new(tmp.path());
    let mut engine = PatchFsEngine::open_duckdb(cfg).expect("open persistent duckdb");
    let main = engine
        .create_channel("main", AccessMode::ReadWrite)
        .expect("create main");

    // Create 2,000 files each with 50 vertices (52 edges per file -> 104,000 edges total!).
    let t_setup = Instant::now();
    let template_slice = engine
        .chunk_store()
        .put_chunk(&[0x42u8; 64], &cancel)
        .expect("put 64B chunk");

    let mut total_edges_created = 0usize;
    for batch in 0..10usize {
        let mut ops = Vec::with_capacity(200);
        let mut off_cursor = 0u64;
        for op_i in 0..200usize {
            let file_id = batch * 200 + op_i;
            let dir_id = file_id / 100;
            let path = p(format!("bucket_{dir_id:02}/stream_{file_id:04}.bin").as_bytes());
            let node_root =
                VertexAnchor::node_root_for_op(ChangeId::ZERO, op_i as u64).expect("node root");
            let mut verts = Vec::with_capacity(50);
            for _ in 0..50 {
                let vid =
                    VertexId::new(ChangeId::ZERO, off_cursor, off_cursor + template_slice.len)
                        .expect("vid");
                off_cursor += template_slice.len;
                verts.push(VertexRecord::new(vid, template_slice).expect("vrec"));
            }
            // root->end (1) + root->v0 (1) + 49 internal links + v49->end (1) = 52 edges per file.
            total_edges_created += 52;
            ops.push(PatchOp::CreatePath {
                path,
                kind: NodeKind::ByteStream,
                node_root,
                inserted_vertices: verts,
            });
        }
        let parent_deps = engine.graph().channel_heads(main.id).expect("heads");
        let change = ChangeRecord::build_content_addressed(
            parent_deps,
            meta(
                &format!("edges-{batch}"),
                "bulk 50-vertex streams",
                (batch + 1) as i64,
            ),
            ops,
        );
        engine
            .apply_change(main.id, &change, &cancel)
            .expect("apply 50-vertex batch");
    }
    assert!(total_edges_created >= 100_000);

    // Introduce 5 real ConcurrentEdit conflicts across 5 different buckets using forked branches.
    let br_a = engine
        .fork_channel(main.id, "conflict-a", AccessMode::ReadWrite)
        .expect("fork a");
    let br_b = engine
        .fork_channel(main.id, "conflict-b", AccessMode::ReadWrite)
        .expect("fork b");

    let mut changes_a = Vec::new();
    let mut changes_b = Vec::new();
    for k in 0..5usize {
        let file_id = k * 100;
        let path = p(format!("bucket_{k:02}/stream_{file_id:04}.bin").as_bytes());
        changes_a.push(
            engine
                .splice_bytes(
                    br_a.id,
                    &path,
                    ByteSplice::new(16, 16, b"BRANCH_A_CONFLICT"),
                    meta("ca", "edit a", (1000 + k) as i64),
                    &cancel,
                )
                .expect("splice a"),
        );
        changes_b.push(
            engine
                .splice_bytes(
                    br_b.id,
                    &path,
                    ByteSplice::new(20, 16, b"BRANCH_B_CONFLICT"),
                    meta("cb", "edit b", (2000 + k) as i64),
                    &cancel,
                )
                .expect("splice b"),
        );
    }
    for ch in changes_a.iter().chain(changes_b.iter()) {
        engine
            .apply_change(main.id, ch, &cancel)
            .expect("merge conflict onto main");
    }
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  Setup: {total_edges_created}+ edges across 2,000 files with 5 real ConcurrentEdit conflicts in {setup_ms:.1} ms"
    );

    // Warmup & assert exact 5 conflicts.
    for _ in 0..3 {
        let c = engine
            .graph()
            .list_conflicts(main.id, None)
            .expect("warmup list_conflicts");
        assert_eq!(c.len(), 5);
    }

    const ITERS: usize = 30;
    let mut sql_samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        let c = engine
            .graph()
            .list_conflicts(main.id, None)
            .expect("timed graph list_conflicts");
        sql_samples.push(t0.elapsed());
        black_box(c.len());
    }
    let sql_stats = summarize_durations(&mut sql_samples);

    let mut e2e_samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        let c = engine
            .list_conflicts(main.id, None, &cancel)
            .expect("timed engine list_conflicts");
        e2e_samples.push(t0.elapsed());
        assert_eq!(c.len(), 5);
        black_box(c[0].sides[0].preview_bytes.len());
    }
    let e2e_stats = summarize_durations(&mut e2e_samples);

    let prefix = p(b"bucket_02");
    let mut prefix_samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        let c = engine
            .graph()
            .list_conflicts(main.id, Some(&prefix))
            .expect("timed prefix list_conflicts");
        prefix_samples.push(t0.elapsed());
        assert_eq!(c.len(), 1);
    }
    let prefix_stats = summarize_durations(&mut prefix_samples);

    println!(
        "  [4a] graph.list_conflicts (all, {total_edges_created}+ edges, 5 conflicts):\n    min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        sql_stats.min_ms, sql_stats.median_ms, sql_stats.p95_ms, sql_stats.mean_ms
    );
    println!(
        "  [4a] engine.list_conflicts (all + fjall 64B previews):\n    min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        e2e_stats.min_ms, e2e_stats.median_ms, e2e_stats.p95_ms, e2e_stats.mean_ms
    );
    println!(
        "  [4a] graph.list_conflicts (prefix `bucket_02`, 1 conflict):\n    min={:.3} ms | median={:.3} ms | p95={:.3} ms | mean={:.3} ms",
        prefix_stats.min_ms, prefix_stats.median_ms, prefix_stats.p95_ms, prefix_stats.mean_ms
    );
}

fn main() {
    println!("Parru PatchFS Release Benchmark Suite");
    println!(
        "arch={} os={} opt_level={}",
        env::consts::ARCH,
        env::consts::OS,
        if cfg!(debug_assertions) {
            "debug (WARNING: run with --release!)"
        } else {
            "release"
        }
    );

    bench_fastcdc();
    bench_zero_copy_100mib_splice();
    bench_10k_channel_fork_diff_and_list_dir();
    bench_list_conflicts_100k_edges();
}
