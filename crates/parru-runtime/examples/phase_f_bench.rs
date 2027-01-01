//! Phase F release-mode Wasmtime `53.0.0-dev` benchmark harness (`#![forbid(unsafe_code)]`):
//!   1. Cold `Module::new` / `Component::new` compile time (zero `.cwasm` deserialization!).
//!   2. Fair Model 1 (`Instance::new`, cold-pair & warm-attach), Model 2 (separate-Store
//!      single-copy `ExchangeSlab`), and Model 3 (`InstancePre`) instantiation latency.
//!   3. Real 1 / 4 / 16 concurrently live `Store`s scaling with `/proc/self/status` `VmRSS`
//!      deltas and 16-store cross-store isolation verification.
//!   4. Full 3-Way Bundle-ABI sweep across BOTH unmodified upstream `OpenBLAS 0.3.34` and
//!      unmodified upstream `BLIS 2.1` (`scalar` & opt-in portable `v128`):
//!      Arrow `f64` dot/axpy (`64 B`..`16 MiB`, with warmup & outside-timer `y` reset,
//!      bit-exact assertions for BOTH `ddot` and `daxpy`) and `zlib 1.4` (`1 KiB`..`1 MiB`).
//!   5. Separated prepare/run/checksum BLAS/LAPACK benchmarks across `n ∈ [32, 64, 127, 128,
//!      256, 512]` (NO `dpotrf` inside `dtrsm` timing!), full `n*n` matrix element parity
//!      verification at `n=127` (odd tail) and `n=128`, and residuals `< 1e-11`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use parru_runtime::{EngineIsaPolicy, engine_config_with_policy};
use serde::Serialize;
use wasmtime::component::Component;
use wasmtime::{Engine, Instance, Linker, Memory, Module, Store};

const APPLE_PAGE_BYTES: u64 = 16_384;

#[derive(Serialize)]
struct CompileEntry {
    name: String,
    size_bytes: u64,
    allow_simd128: bool,
    cold_compile_ms_median: f64,
    cold_compile_ms_runs: Vec<f64>,
}

#[derive(Serialize)]
struct InstEntry {
    model: String,
    backend: String,
    isa: String,
    cold_pair_inst_us_median: f64,
    cold_pair_inst_us_p95: f64,
    warm_attach_us_median: Option<f64>,
    warm_attach_us_p95: Option<f64>,
    stores_1_mem_bytes: u64,
    stores_4_mem_bytes: u64,
    stores_16_mem_bytes: u64,
    stores_1_rss_delta_bytes: u64,
    stores_4_rss_delta_bytes: u64,
    stores_16_rss_delta_bytes: u64,
    stores_1_batch_inst_ms: f64,
    stores_4_batch_inst_ms: f64,
    stores_16_batch_inst_ms: f64,
    stores_1_apple_pages: u64,
    stores_16_apple_pages: u64,
    isolation_16_stores_verified: bool,
}

#[derive(Serialize)]
struct TransferEntry {
    model: String,
    backend: String,
    isa: String,
    op: String,
    total_payload_bytes: u64,
    vec_count: i64,
    median_us: f64,
    p95_us: f64,
    gib_per_s: f64,
    checksum_bits: i64,
}

#[derive(Serialize)]
struct ZlibEntry {
    model: String,
    backend: String,
    payload_bytes: u64,
    median_us: f64,
    p95_us: f64,
    checksum: i64,
}

#[derive(Serialize)]
struct BlasEntry {
    backend: String,
    isa: String,
    op: String,
    n: i32,
    median_us: f64,
    p95_us: f64,
    gflops: f64,
    checksum: i64,
    max_residual: Option<f64>,
}

#[derive(Serialize)]
struct ModelBlasEntry {
    model: String,
    backend: String,
    isa: String,
    op: String,
    n: i32,
    median_us: f64,
    p95_us: f64,
    gflops: f64,
    checksum: i64,
}

#[derive(Serialize)]
struct Report {
    schema: String,
    wasmtime_profile: String,
    zero_cwasm_deserialization: bool,
    strict_rejects_m1_ob_simd128: bool,
    strict_rejects_m1_blis_simd128: bool,
    strict_rejects_m2_ob_simd128: bool,
    strict_rejects_m2_blis_simd128: bool,
    m1_scalar_user_shares_mem_with_simd128_bundle: bool,
    m2_disjoint_memory_isolation_verified: bool,
    m1_m2_m3_dot_bit_exact: bool,
    m1_m2_m3_daxpy_bit_exact: bool,
    zlib_bit_exact: bool,
    dgemm_127_full_matrix_max_diff: f64,
    dgemm_128_full_matrix_max_diff: f64,
    dgemm_127_elements_checked: usize,
    dgemm_128_elements_checked: usize,
    cross_isa_dgemm_128_bit_exact: bool,
    compile_times: Vec<CompileEntry>,
    instantiation_and_scaling: Vec<InstEntry>,
    transfer_sweep: Vec<TransferEntry>,
    zlib_sweep: Vec<ZlibEntry>,
    blas_benchmarks: Vec<BlasEntry>,
    model_blas_benchmarks: Vec<ModelBlasEntry>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

fn make_engine(allow_v128: bool) -> Engine {
    let policy = if allow_v128 {
        EngineIsaPolicy::scientific_bundle_opt_in()
    } else {
        EngineIsaPolicy::core_strict()
    };
    let mut cfg = engine_config_with_policy(policy);
    cfg.wasm_wide_arithmetic(true);
    cfg.consume_fuel(false);
    cfg.epoch_interruption(false);
    Engine::new(&cfg).expect("wasmtime engine init")
}

fn median_and_p95(samples: &mut [f64]) -> (f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let med = samples[n / 2];
    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95 = samples[p95_idx.min(n - 1)];
    (med, p95)
}

fn read_vm_rss_bytes() -> u64 {
    let Ok(txt) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

fn bench_cold_compile(
    engine: &Engine,
    name: &str,
    path: &Path,
    allow_simd128: bool,
    is_component: bool,
) -> CompileEntry {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut runs = Vec::with_capacity(3);
    for _ in 0..3 {
        let t0 = Instant::now();
        if is_component {
            let _ = Component::new(engine, &bytes).expect("compile component");
        } else {
            let _ = Module::new(engine, &bytes).expect("compile module");
        }
        runs.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let mut sorted = runs.clone();
    let (med, _) = median_and_p95(&mut sorted);
    CompileEntry {
        name: name.to_owned(),
        size_bytes: bytes.len() as u64,
        allow_simd128,
        cold_compile_ms_median: (med * 1000.0).round() / 1000.0,
        cold_compile_ms_runs: runs
            .into_iter()
            .map(|v| (v * 1000.0).round() / 1000.0)
            .collect(),
    }
}

fn load_module(engine: &Engine, path: &Path) -> Module {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Module::new(engine, &bytes).unwrap_or_else(|e| panic!("compile {}: {e}", path.display()))
}

fn touch_memory_pages(mem: Memory, store: &mut Store<()>, max_bytes: usize) {
    let data = mem.data_mut(store);
    let lim = data.len().min(max_bytes);
    let mut off = 0usize;
    while off < lim {
        data[off] = data[off].wrapping_add(0);
        off += 4096;
    }
}

fn measure_m1_scaling(
    eng: &Engine,
    user_mod: &Module,
    bnd_mod: &Module,
    backend: &str,
    isa: &str,
) -> InstEntry {
    let empty_lk: Linker<()> = Linker::new(eng);
    let user_pre = empty_lk.instantiate_pre(user_mod).expect("m1 user pre");

    // Warmup
    {
        let mut st = Store::new(eng, ());
        let u = user_pre.instantiate(&mut st).expect("u");
        let mem = u.get_memory(&mut st, "memory").expect("mem");
        let _b = Instance::new(&mut st, bnd_mod, &[mem.into()]).expect("b");
    }

    let mut cold_pair = Vec::with_capacity(20);
    let mut warm_attach = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let mut st = Store::new(eng, ());
        let u = user_pre.instantiate(&mut st).expect("u");
        let mem = u.get_memory(&mut st, "memory").expect("mem");
        let t_attach = Instant::now();
        let _b = Instance::new(&mut st, bnd_mod, &[mem.into()]).expect("b");
        warm_attach.push(t_attach.elapsed().as_secs_f64() * 1e6);
        cold_pair.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let (cp_med, cp_p95) = median_and_p95(&mut cold_pair);
    let (wa_med, wa_p95) = median_and_p95(&mut warm_attach);

    let mut mem_by_k = [0u64; 3];
    let mut rss_by_k = [0u64; 3];
    let mut ms_by_k = [0.0f64; 3];
    let mut iso_ok = true;
    for (slot, &k) in [1usize, 4, 16].iter().enumerate() {
        let rss0 = read_vm_rss_bytes();
        let t0 = Instant::now();
        let mut live: Vec<(Store<()>, Instance, Memory)> = Vec::with_capacity(k);
        let mut total_mem = 0u64;
        for i in 0..k {
            let mut st = Store::new(eng, ());
            let u = user_pre.instantiate(&mut st).expect("u");
            let mem = u.get_memory(&mut st, "memory").expect("mem");
            let _b = Instance::new(&mut st, bnd_mod, &[mem.into()]).expect("b");
            let reset = u
                .get_typed_func::<(), ()>(&mut st, "parru_user_reset")
                .unwrap();
            let alloc = u
                .get_typed_func::<u64, u64>(&mut st, "parru_user_alloc")
                .unwrap();
            let fill = u
                .get_typed_func::<(u64, i64, i32), u64>(&mut st, "parru_user_fill_f64")
                .unwrap();
            reset.call(&mut st, ()).unwrap();
            let ptr = alloc.call(&mut st, 1024).unwrap();
            fill.call(&mut st, (ptr, 128, (i as i32) + 1)).unwrap();
            touch_memory_pages(mem, &mut st, 256 * 1024);
            total_mem += mem.data_size(&st) as u64;
            live.push((st, u, mem));
        }
        ms_by_k[slot] = t0.elapsed().as_secs_f64() * 1000.0;
        let rss1 = read_vm_rss_bytes();
        mem_by_k[slot] = total_mem;
        rss_by_k[slot] = rss1.saturating_sub(rss0);
        if k == 16 {
            let mut cks = Vec::with_capacity(16);
            for (st, u, _) in &mut live {
                let rst = u
                    .get_typed_func::<(), ()>(&mut *st, "parru_user_reset")
                    .unwrap();
                rst.call(&mut *st, ()).unwrap();
                let p0 = u
                    .get_typed_func::<u64, u64>(&mut *st, "parru_user_alloc")
                    .unwrap()
                    .call(&mut *st, 1024)
                    .unwrap();
                let ck = u
                    .get_typed_func::<(u64, i64), i64>(&mut *st, "parru_user_checksum_f64")
                    .unwrap()
                    .call(&mut *st, (p0, 128))
                    .unwrap();
                cks.push(ck);
            }
            cks.sort_unstable();
            cks.dedup();
            iso_ok = cks.len() == 16;
            assert!(iso_ok, "m1 16-store isolation failed for {backend}/{isa}");
        }
        drop(live);
    }

    InstEntry {
        model: "shared_pic_w64".to_owned(),
        backend: backend.to_owned(),
        isa: isa.to_owned(),
        cold_pair_inst_us_median: cp_med,
        cold_pair_inst_us_p95: cp_p95,
        warm_attach_us_median: Some(wa_med),
        warm_attach_us_p95: Some(wa_p95),
        stores_1_mem_bytes: mem_by_k[0],
        stores_4_mem_bytes: mem_by_k[1],
        stores_16_mem_bytes: mem_by_k[2],
        stores_1_rss_delta_bytes: rss_by_k[0],
        stores_4_rss_delta_bytes: rss_by_k[1],
        stores_16_rss_delta_bytes: rss_by_k[2],
        stores_1_batch_inst_ms: ms_by_k[0],
        stores_4_batch_inst_ms: ms_by_k[1],
        stores_16_batch_inst_ms: ms_by_k[2],
        stores_1_apple_pages: mem_by_k[0] / APPLE_PAGE_BYTES,
        stores_16_apple_pages: mem_by_k[2] / APPLE_PAGE_BYTES,
        isolation_16_stores_verified: iso_ok,
    }
}

fn measure_m2_scaling(
    eng: &Engine,
    user_mod: &Module,
    bnd_mod: &Module,
    backend: &str,
    isa: &str,
) -> InstEntry {
    let empty_lk: Linker<()> = Linker::new(eng);
    let user_pre = empty_lk.instantiate_pre(user_mod).expect("m2 user pre");
    let bnd_pre = empty_lk.instantiate_pre(bnd_mod).expect("m2 bnd pre");

    // Warmup
    {
        let mut ust = Store::new(eng, ());
        let mut bst = Store::new(eng, ());
        let _u = user_pre.instantiate(&mut ust).expect("u");
        let _b = bnd_pre.instantiate(&mut bst).expect("b");
    }

    let mut cold_pair = Vec::with_capacity(40);
    let mut warm_attach = Vec::with_capacity(40);
    for _ in 0..40 {
        let t0 = Instant::now();
        let mut ust = Store::new(eng, ());
        let _u = user_pre.instantiate(&mut ust).expect("u");
        let t_attach = Instant::now();
        let mut bst = Store::new(eng, ());
        let _b = bnd_pre.instantiate(&mut bst).expect("b");
        warm_attach.push(t_attach.elapsed().as_secs_f64() * 1e6);
        cold_pair.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let (cp_med, cp_p95) = median_and_p95(&mut cold_pair);
    let (wa_med, wa_p95) = median_and_p95(&mut warm_attach);

    let mut mem_by_k = [0u64; 3];
    let mut rss_by_k = [0u64; 3];
    let mut ms_by_k = [0.0f64; 3];
    let mut iso_ok = true;
    for (slot, &k) in [1usize, 4, 16].iter().enumerate() {
        let rss0 = read_vm_rss_bytes();
        let t0 = Instant::now();
        struct M2LiveSlot {
            ust: Store<()>,
            _bst: Store<()>,
            u: Instance,
            _um: Memory,
            _bm: Memory,
        }
        let mut live: Vec<M2LiveSlot> = Vec::with_capacity(k);
        let mut total_mem = 0u64;
        for i in 0..k {
            let mut ust = Store::new(eng, ());
            let mut bst = Store::new(eng, ());
            let u = user_pre.instantiate(&mut ust).expect("u");
            let b = bnd_pre.instantiate(&mut bst).expect("b");
            let um = u.get_memory(&mut ust, "memory").expect("um");
            let bm = b.get_memory(&mut bst, "memory").expect("bm");
            u.get_typed_func::<(), ()>(&mut ust, "parru_user_reset")
                .unwrap()
                .call(&mut ust, ())
                .unwrap();
            let p0 = u
                .get_typed_func::<u64, u64>(&mut ust, "parru_user_alloc")
                .unwrap()
                .call(&mut ust, 1024)
                .unwrap();
            u.get_typed_func::<(u64, i64, i32), u64>(&mut ust, "parru_user_fill_f64")
                .unwrap()
                .call(&mut ust, (p0, 128, (i as i32) + 1))
                .unwrap();
            touch_memory_pages(um, &mut ust, 128 * 1024);
            touch_memory_pages(bm, &mut bst, 128 * 1024);
            total_mem += (um.data_size(&ust) + bm.data_size(&bst)) as u64;
            live.push(M2LiveSlot {
                ust,
                _bst: bst,
                u,
                _um: um,
                _bm: bm,
            });
        }
        ms_by_k[slot] = t0.elapsed().as_secs_f64() * 1000.0;
        let rss1 = read_vm_rss_bytes();
        mem_by_k[slot] = total_mem;
        rss_by_k[slot] = rss1.saturating_sub(rss0);
        if k == 16 {
            let mut cks = Vec::with_capacity(16);
            for slot_item in &mut live {
                let ust = &mut slot_item.ust;
                let u = &slot_item.u;
                u.get_typed_func::<(), ()>(&mut *ust, "parru_user_reset")
                    .unwrap()
                    .call(&mut *ust, ())
                    .unwrap();
                let p0 = u
                    .get_typed_func::<u64, u64>(&mut *ust, "parru_user_alloc")
                    .unwrap()
                    .call(&mut *ust, 1024)
                    .unwrap();
                let ck = u
                    .get_typed_func::<(u64, i64), i64>(&mut *ust, "parru_user_checksum_f64")
                    .unwrap()
                    .call(&mut *ust, (p0, 128))
                    .unwrap();
                cks.push(ck);
            }
            cks.sort_unstable();
            cks.dedup();
            iso_ok = cks.len() == 16;
            assert!(iso_ok, "m2 16-store isolation failed for {backend}/{isa}");
        }
        drop(live);
    }

    InstEntry {
        model: "isolated_exchange_w64".to_owned(),
        backend: backend.to_owned(),
        isa: isa.to_owned(),
        cold_pair_inst_us_median: cp_med,
        cold_pair_inst_us_p95: cp_p95,
        warm_attach_us_median: Some(wa_med),
        warm_attach_us_p95: Some(wa_p95),
        stores_1_mem_bytes: mem_by_k[0],
        stores_4_mem_bytes: mem_by_k[1],
        stores_16_mem_bytes: mem_by_k[2],
        stores_1_rss_delta_bytes: rss_by_k[0],
        stores_4_rss_delta_bytes: rss_by_k[1],
        stores_16_rss_delta_bytes: rss_by_k[2],
        stores_1_batch_inst_ms: ms_by_k[0],
        stores_4_batch_inst_ms: ms_by_k[1],
        stores_16_batch_inst_ms: ms_by_k[2],
        stores_1_apple_pages: mem_by_k[0] / APPLE_PAGE_BYTES,
        stores_16_apple_pages: mem_by_k[2] / APPLE_PAGE_BYTES,
        isolation_16_stores_verified: iso_ok,
    }
}

fn measure_m3_scaling(eng: &Engine, static_mod: &Module, backend: &str, isa: &str) -> InstEntry {
    let lk: Linker<()> = Linker::new(eng);
    let pre = lk.instantiate_pre(static_mod).expect("m3 pre");

    {
        let mut st = Store::new(eng, ());
        let _s = pre.instantiate(&mut st).expect("s");
    }

    let mut cold_pair = Vec::with_capacity(40);
    for _ in 0..40 {
        let t0 = Instant::now();
        let mut st = Store::new(eng, ());
        let _s = pre.instantiate(&mut st).expect("s");
        cold_pair.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let (cp_med, cp_p95) = median_and_p95(&mut cold_pair);

    let mut mem_by_k = [0u64; 3];
    let mut rss_by_k = [0u64; 3];
    let mut ms_by_k = [0.0f64; 3];
    let mut iso_ok = true;
    for (slot, &k) in [1usize, 4, 16].iter().enumerate() {
        let rss0 = read_vm_rss_bytes();
        let t0 = Instant::now();
        let mut live: Vec<(Store<()>, Instance, Memory)> = Vec::with_capacity(k);
        let mut total_mem = 0u64;
        for i in 0..k {
            let mut st = Store::new(eng, ());
            let s = pre.instantiate(&mut st).expect("s");
            let mem = s.get_memory(&mut st, "memory").expect("sm");
            s.get_typed_func::<(), ()>(&mut st, "parru_user_reset")
                .unwrap()
                .call(&mut st, ())
                .unwrap();
            let p0 = s
                .get_typed_func::<u64, u64>(&mut st, "parru_user_alloc")
                .unwrap()
                .call(&mut st, 1024)
                .unwrap();
            s.get_typed_func::<(u64, i64, i32), u64>(&mut st, "parru_user_fill_f64")
                .unwrap()
                .call(&mut st, (p0, 128, (i as i32) + 1))
                .unwrap();
            touch_memory_pages(mem, &mut st, 256 * 1024);
            total_mem += mem.data_size(&st) as u64;
            live.push((st, s, mem));
        }
        ms_by_k[slot] = t0.elapsed().as_secs_f64() * 1000.0;
        let rss1 = read_vm_rss_bytes();
        mem_by_k[slot] = total_mem;
        rss_by_k[slot] = rss1.saturating_sub(rss0);
        if k == 16 {
            let mut cks = Vec::with_capacity(16);
            for (st, s, _) in &mut live {
                s.get_typed_func::<(), ()>(&mut *st, "parru_user_reset")
                    .unwrap()
                    .call(&mut *st, ())
                    .unwrap();
                let p0 = s
                    .get_typed_func::<u64, u64>(&mut *st, "parru_user_alloc")
                    .unwrap()
                    .call(&mut *st, 1024)
                    .unwrap();
                let ck = s
                    .get_typed_func::<(u64, i64), i64>(&mut *st, "parru_user_checksum_f64")
                    .unwrap()
                    .call(&mut *st, (p0, 128))
                    .unwrap();
                cks.push(ck);
            }
            cks.sort_unstable();
            cks.dedup();
            iso_ok = cks.len() == 16;
            assert!(iso_ok, "m3 16-store isolation failed for {backend}/{isa}");
        }
        drop(live);
    }

    InstEntry {
        model: "static_profile_w64".to_owned(),
        backend: backend.to_owned(),
        isa: isa.to_owned(),
        cold_pair_inst_us_median: cp_med,
        cold_pair_inst_us_p95: cp_p95,
        warm_attach_us_median: None,
        warm_attach_us_p95: None,
        stores_1_mem_bytes: mem_by_k[0],
        stores_4_mem_bytes: mem_by_k[1],
        stores_16_mem_bytes: mem_by_k[2],
        stores_1_rss_delta_bytes: rss_by_k[0],
        stores_4_rss_delta_bytes: rss_by_k[1],
        stores_16_rss_delta_bytes: rss_by_k[2],
        stores_1_batch_inst_ms: ms_by_k[0],
        stores_4_batch_inst_ms: ms_by_k[1],
        stores_16_batch_inst_ms: ms_by_k[2],
        stores_1_apple_pages: mem_by_k[0] / APPLE_PAGE_BYTES,
        stores_16_apple_pages: mem_by_k[2] / APPLE_PAGE_BYTES,
        isolation_16_stores_verified: iso_ok,
    }
}

struct SweepOut<'a> {
    model: &'a str,
    backend: &'a str,
    isa: &'a str,
    pair_sizes: &'a [u64],
    transfer_out: &'a mut Vec<TransferEntry>,
    dot_cks: &'a mut BTreeMap<u64, Vec<i64>>,
    axpy_cks: &'a mut BTreeMap<u64, Vec<i64>>,
}

struct StoreEndpoint<'a> {
    st: &'a mut Store<()>,
    inst: &'a Instance,
    mem: Memory,
}

fn sweep_shared_or_static(st: &mut Store<()>, u: &Instance, b: &Instance, out: &mut SweepOut<'_>) {
    let SweepOut {
        model,
        backend,
        isa,
        pair_sizes,
        transfer_out,
        dot_cks,
        axpy_cks,
    } = out;
    let f_reset = u
        .get_typed_func::<(), ()>(&mut *st, "parru_user_reset")
        .unwrap();
    let f_alloc = u
        .get_typed_func::<u64, u64>(&mut *st, "parru_user_alloc")
        .unwrap();
    let f_fill = u
        .get_typed_func::<(u64, i64, i32), u64>(&mut *st, "parru_user_fill_f64")
        .unwrap();
    let f_dot = b
        .get_typed_func::<(u64, u64, i64), i64>(&mut *st, "parru_bundle_arrow_dot_ptr")
        .unwrap();
    let f_axpy = b
        .get_typed_func::<(u64, u64, i64, f64), i64>(&mut *st, "parru_bundle_arrow_axpy_ptr")
        .unwrap();

    for &total_bytes in *pair_sizes {
        let vec_bytes = total_bytes / 2;
        let count = (vec_bytes / 8) as i64;
        let iters: usize = if total_bytes >= 4 * 1024 * 1024 {
            15
        } else if total_bytes >= 256 * 1024 {
            35
        } else {
            80
        };
        f_reset.call(&mut *st, ()).unwrap();
        let px = f_alloc.call(&mut *st, vec_bytes).unwrap();
        let py = f_alloc.call(&mut *st, vec_bytes).unwrap();
        assert!(px != 0 && py != 0, "user arena exhausted");
        f_fill.call(&mut *st, (px, count, 3)).unwrap();
        f_fill.call(&mut *st, (py, count, 17)).unwrap();

        // Warmup dot
        for _ in 0..3 {
            let _ = f_dot.call(&mut *st, (px, py, count)).unwrap();
        }
        let mut ts = Vec::with_capacity(iters);
        let mut ck = 0i64;
        for _ in 0..iters {
            let t0 = Instant::now();
            ck = f_dot.call(&mut *st, (px, py, count)).unwrap();
            ts.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        dot_cks.entry(total_bytes).or_default().push(ck);
        let (med, p95) = median_and_p95(&mut ts);
        transfer_out.push(TransferEntry {
            model: model.to_owned(),
            backend: backend.to_owned(),
            isa: isa.to_owned(),
            op: "arrow_ddot".to_owned(),
            total_payload_bytes: total_bytes,
            vec_count: count,
            median_us: med,
            p95_us: p95,
            gib_per_s: (total_bytes as f64) / (med * 1e-6) / (1024.0 * 1024.0 * 1024.0),
            checksum_bits: ck,
        });

        // Warmup axpy (reset y outside timer on EVERY iteration!)
        for _ in 0..2 {
            f_fill.call(&mut *st, (py, count, 17)).unwrap();
            let _ = f_axpy.call(&mut *st, (px, py, count, 0.25)).unwrap();
        }
        let mut ats = Vec::with_capacity(iters);
        let mut ack = 0i64;
        for _ in 0..iters {
            f_fill.call(&mut *st, (py, count, 17)).unwrap();
            let t0 = Instant::now();
            ack = f_axpy.call(&mut *st, (px, py, count, 0.25)).unwrap();
            ats.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        axpy_cks.entry(total_bytes).or_default().push(ack);
        let (amed, ap95) = median_and_p95(&mut ats);
        transfer_out.push(TransferEntry {
            model: model.to_owned(),
            backend: backend.to_owned(),
            isa: isa.to_owned(),
            op: "arrow_daxpy".to_owned(),
            total_payload_bytes: total_bytes,
            vec_count: count,
            median_us: amed,
            p95_us: ap95,
            gib_per_s: (total_bytes as f64) / (amed * 1e-6) / (1024.0 * 1024.0 * 1024.0),
            checksum_bits: ack,
        });
    }
}

fn sweep_isolated_single_copy(
    user: &mut StoreEndpoint<'_>,
    bundle: &mut StoreEndpoint<'_>,
    out: &mut SweepOut<'_>,
) {
    let ust = &mut *user.st;
    let u = user.inst;
    let umem = user.mem;
    let bst = &mut *bundle.st;
    let b = bundle.inst;
    let bmem = bundle.mem;
    let SweepOut {
        backend,
        isa,
        pair_sizes,
        transfer_out,
        dot_cks,
        axpy_cks,
        ..
    } = out;
    // Separate Stores allow `#![forbid(unsafe_code)]` direct single-copy `copy_from_slice`
    // between `umem.data(&*ust)` and `bmem.data_mut(&mut *bst)` — zero intermediate Vec!
    let f_reset = u
        .get_typed_func::<(), ()>(&mut *ust, "parru_user_reset")
        .unwrap();
    let f_alloc = u
        .get_typed_func::<u64, u64>(&mut *ust, "parru_user_alloc")
        .unwrap();
    let f_fill = u
        .get_typed_func::<(u64, i64, i32), u64>(&mut *ust, "parru_user_fill_f64")
        .unwrap();
    let bx = b
        .get_typed_func::<(), u64>(&mut *bst, "parru_bundle_xfer_in_ptr")
        .unwrap()
        .call(&mut *bst, ())
        .unwrap();
    let f_dot = b
        .get_typed_func::<(u64, u64, i64), i64>(&mut *bst, "parru_bundle_arrow_dot_ptr")
        .unwrap();
    let f_axpy = b
        .get_typed_func::<(u64, u64, i64, f64), i64>(&mut *bst, "parru_bundle_arrow_axpy_ptr")
        .unwrap();

    for &total_bytes in *pair_sizes {
        let vec_bytes = total_bytes / 2;
        let vb = vec_bytes as usize;
        let count = (vec_bytes / 8) as i64;
        let iters: usize = if total_bytes >= 4 * 1024 * 1024 {
            15
        } else if total_bytes >= 256 * 1024 {
            35
        } else {
            80
        };
        f_reset.call(&mut *ust, ()).unwrap();
        let px = f_alloc.call(&mut *ust, vec_bytes).unwrap();
        let py = f_alloc.call(&mut *ust, vec_bytes).unwrap();
        assert!(px != 0 && py != 0, "m2 user arena exhausted");
        f_fill.call(&mut *ust, (px, count, 3)).unwrap();
        f_fill.call(&mut *ust, (py, count, 17)).unwrap();
        let by = bx + vec_bytes;

        // Warmup dot
        for _ in 0..3 {
            let udata = umem.data(&*ust);
            let bdata = bmem.data_mut(&mut *bst);
            bdata[bx as usize..bx as usize + vb]
                .copy_from_slice(&udata[px as usize..px as usize + vb]);
            bdata[by as usize..by as usize + vb]
                .copy_from_slice(&udata[py as usize..py as usize + vb]);
            let _ = f_dot.call(&mut *bst, (bx, by, count)).unwrap();
        }
        let mut ts = Vec::with_capacity(iters);
        let mut ck = 0i64;
        for _ in 0..iters {
            let t0 = Instant::now();
            {
                let udata = umem.data(&*ust);
                let bdata = bmem.data_mut(&mut *bst);
                bdata[bx as usize..bx as usize + vb]
                    .copy_from_slice(&udata[px as usize..px as usize + vb]);
                bdata[by as usize..by as usize + vb]
                    .copy_from_slice(&udata[py as usize..py as usize + vb]);
            }
            ck = f_dot.call(&mut *bst, (bx, by, count)).unwrap();
            ts.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        dot_cks.entry(total_bytes).or_default().push(ck);
        let (med, p95) = median_and_p95(&mut ts);
        transfer_out.push(TransferEntry {
            model: "isolated_exchange_w64".to_owned(),
            backend: backend.to_owned(),
            isa: isa.to_owned(),
            op: "arrow_ddot".to_owned(),
            total_payload_bytes: total_bytes,
            vec_count: count,
            median_us: med,
            p95_us: p95,
            gib_per_s: (total_bytes as f64) / (med * 1e-6) / (1024.0 * 1024.0 * 1024.0),
            checksum_bits: ck,
        });

        // Warmup axpy (reset user y outside timer!)
        for _ in 0..2 {
            f_fill.call(&mut *ust, (py, count, 17)).unwrap();
            {
                let udata = umem.data(&*ust);
                let bdata = bmem.data_mut(&mut *bst);
                bdata[bx as usize..bx as usize + vb]
                    .copy_from_slice(&udata[px as usize..px as usize + vb]);
                bdata[by as usize..by as usize + vb]
                    .copy_from_slice(&udata[py as usize..py as usize + vb]);
            }
            let _ = f_axpy.call(&mut *bst, (bx, by, count, 0.25)).unwrap();
            let bdata = bmem.data(&*bst);
            let udata = umem.data_mut(&mut *ust);
            udata[py as usize..py as usize + vb]
                .copy_from_slice(&bdata[by as usize..by as usize + vb]);
        }
        let mut ats = Vec::with_capacity(iters);
        let mut ack = 0i64;
        for _ in 0..iters {
            f_fill.call(&mut *ust, (py, count, 17)).unwrap();
            let t0 = Instant::now();
            {
                let udata = umem.data(&*ust);
                let bdata = bmem.data_mut(&mut *bst);
                bdata[bx as usize..bx as usize + vb]
                    .copy_from_slice(&udata[px as usize..px as usize + vb]);
                bdata[by as usize..by as usize + vb]
                    .copy_from_slice(&udata[py as usize..py as usize + vb]);
            }
            ack = f_axpy.call(&mut *bst, (bx, by, count, 0.25)).unwrap();
            {
                let bdata = bmem.data(&*bst);
                let udata = umem.data_mut(&mut *ust);
                udata[py as usize..py as usize + vb]
                    .copy_from_slice(&bdata[by as usize..by as usize + vb]);
            }
            ats.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        axpy_cks.entry(total_bytes).or_default().push(ack);
        let (amed, ap95) = median_and_p95(&mut ats);
        transfer_out.push(TransferEntry {
            model: "isolated_exchange_w64".to_owned(),
            backend: backend.to_owned(),
            isa: isa.to_owned(),
            op: "arrow_daxpy".to_owned(),
            total_payload_bytes: total_bytes,
            vec_count: count,
            median_us: amed,
            p95_us: ap95,
            gib_per_s: (total_bytes as f64) / (amed * 1e-6) / (1024.0 * 1024.0 * 1024.0),
            checksum_bits: ack,
        });
    }
}

fn bench_model_dgemm(
    model: &str,
    backend: &str,
    isa: &str,
    st: &mut Store<()>,
    b: &Instance,
    out: &mut Vec<ModelBlasEntry>,
) {
    let f_prep = b
        .get_typed_func::<i32, i32>(&mut *st, "parru_bench_prepare_dgemm")
        .unwrap();
    let f_run = b
        .get_typed_func::<i32, i32>(&mut *st, "parru_bench_run_dgemm")
        .unwrap();
    let f_ck = b
        .get_typed_func::<i32, i64>(&mut *st, "parru_bench_checksum_dgemm")
        .unwrap();
    for &n in &[128i32, 256] {
        assert_eq!(f_prep.call(&mut *st, n).unwrap(), 0);
        // Warmup
        assert_eq!(f_run.call(&mut *st, n).unwrap(), 0);
        let runs = if n >= 256 { 5 } else { 10 };
        let mut ts = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t0 = Instant::now();
            assert_eq!(f_run.call(&mut *st, n).unwrap(), 0);
            ts.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        let ck = f_ck.call(&mut *st, n).unwrap();
        let (med, p95) = median_and_p95(&mut ts);
        let nf = f64::from(n);
        out.push(ModelBlasEntry {
            model: model.to_owned(),
            backend: backend.to_owned(),
            isa: isa.to_owned(),
            op: "dgemm".to_owned(),
            n,
            median_us: med,
            p95_us: p95,
            gflops: (2.0 * nf * nf * nf) / (med * 1000.0),
            checksum: ck,
        });
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path = repo_root().join("target/phase-f/bench_measurements.json");
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--out" && idx + 1 < args.len() {
            out_path = PathBuf::from(&args[idx + 1]);
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let root = repo_root();
    let wdir = root.join("target/phase-f/wasm");
    let strict_eng = make_engine(false);
    let optin_eng = make_engine(true);

    // 1. Cold compile times (zero `.cwasm` deserialization!).
    let compile_specs: Vec<(&str, PathBuf, bool, bool)> = vec![
        (
            "openblas-c-scalar",
            wdir.join("openblas-c-scalar.wasm"),
            false,
            false,
        ),
        (
            "openblas-c-simd128",
            wdir.join("openblas-c-simd128.wasm"),
            true,
            false,
        ),
        (
            "blis-c-scalar",
            wdir.join("blis-c-scalar.wasm"),
            false,
            false,
        ),
        (
            "blis-c-simd128",
            wdir.join("blis-c-simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m1_user_scalar",
            wdir.join("abi_m1_user_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m2_user_scalar",
            wdir.join("abi_m2_user_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m1_ob_bundle_scalar",
            wdir.join("abi_m1_ob_bundle_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m1_ob_bundle_simd128",
            wdir.join("abi_m1_ob_bundle_simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m1_blis_bundle_scalar",
            wdir.join("abi_m1_blis_bundle_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m1_blis_bundle_simd128",
            wdir.join("abi_m1_blis_bundle_simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m2_ob_bundle_scalar",
            wdir.join("abi_m2_ob_bundle_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m2_ob_bundle_simd128",
            wdir.join("abi_m2_ob_bundle_simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m2_blis_bundle_scalar",
            wdir.join("abi_m2_blis_bundle_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m2_blis_bundle_simd128",
            wdir.join("abi_m2_blis_bundle_simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m3_ob_static_scalar",
            wdir.join("abi_m3_ob_static_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m3_ob_static_simd128",
            wdir.join("abi_m3_ob_static_simd128.wasm"),
            true,
            false,
        ),
        (
            "abi_m3_blis_static_scalar",
            wdir.join("abi_m3_blis_static_scalar.wasm"),
            false,
            false,
        ),
        (
            "abi_m3_blis_static_simd128",
            wdir.join("abi_m3_blis_static_simd128.wasm"),
            true,
            false,
        ),
        (
            "phase_e_sqlite355_comp",
            root.join("target/wasm64-bundles/sqlite355/sqlite355.wasm"),
            false,
            true,
        ),
        (
            "phase_e_zlib14_comp",
            root.join("target/wasm64-bundles/zlib14/zlib14.wasm"),
            false,
            true,
        ),
    ];
    let mut compile_times = Vec::with_capacity(compile_specs.len());
    for (name, path, is_simd, is_comp) in &compile_specs {
        let eng = if *is_simd { &optin_eng } else { &strict_eng };
        compile_times.push(bench_cold_compile(eng, name, path, *is_simd, *is_comp));
    }

    // 2. Verify ISA dual-gate rejection on all M1/M2 simd128 modules.
    let strict_rejects_m1_ob_simd128 = Module::new(
        &strict_eng,
        std::fs::read(wdir.join("abi_m1_ob_bundle_simd128.wasm")).unwrap(),
    )
    .is_err();
    let strict_rejects_m1_blis_simd128 = Module::new(
        &strict_eng,
        std::fs::read(wdir.join("abi_m1_blis_bundle_simd128.wasm")).unwrap(),
    )
    .is_err();
    let strict_rejects_m2_ob_simd128 = Module::new(
        &strict_eng,
        std::fs::read(wdir.join("abi_m2_ob_bundle_simd128.wasm")).unwrap(),
    )
    .is_err();
    let strict_rejects_m2_blis_simd128 = Module::new(
        &strict_eng,
        std::fs::read(wdir.join("abi_m2_blis_bundle_simd128.wasm")).unwrap(),
    )
    .is_err();
    assert!(
        strict_rejects_m1_ob_simd128
            && strict_rejects_m1_blis_simd128
            && strict_rejects_m2_ob_simd128
            && strict_rejects_m2_blis_simd128
    );

    // Precompile user modules once per engine.
    let m1_u_strict = load_module(&strict_eng, &wdir.join("abi_m1_user_scalar.wasm"));
    let m1_u_optin = load_module(&optin_eng, &wdir.join("abi_m1_user_scalar.wasm"));
    let m2_u_strict = load_module(&strict_eng, &wdir.join("abi_m2_user_scalar.wasm"));
    let m2_u_optin = load_module(&optin_eng, &wdir.join("abi_m2_user_scalar.wasm"));

    let pair_sizes: [u64; 7] = [
        64,
        1024,
        16 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
        16 * 1024 * 1024,
    ];
    let mut instantiation_and_scaling = Vec::with_capacity(12);
    let mut transfer_sweep = Vec::new();
    let mut model_blas_benchmarks = Vec::new();
    let mut zlib_sweep = Vec::new();
    let mut dot_cks: BTreeMap<u64, Vec<i64>> = BTreeMap::new();
    let mut axpy_cks: BTreeMap<u64, Vec<i64>> = BTreeMap::new();
    let mut zlib_cks: BTreeMap<u64, Vec<i64>> = BTreeMap::new();
    let mut m1_scalar_user_shares_mem_with_simd128_bundle = false;
    let mut m2_disjoint_memory_isolation_verified = false;

    for (btag, backend_name) in [("ob", "openblas_0_3_34"), ("blis", "blis_2_1")] {
        for (isa, is_simd) in [("scalar", false), ("simd128", true)] {
            let eng = if is_simd { &optin_eng } else { &strict_eng };
            let m1_u = if is_simd { &m1_u_optin } else { &m1_u_strict };
            let m2_u = if is_simd { &m2_u_optin } else { &m2_u_strict };
            let m1_b = load_module(eng, &wdir.join(format!("abi_m1_{btag}_bundle_{isa}.wasm")));
            let m2_b = load_module(eng, &wdir.join(format!("abi_m2_{btag}_bundle_{isa}.wasm")));
            let m3_s = load_module(eng, &wdir.join(format!("abi_m3_{btag}_static_{isa}.wasm")));

            // Instantiation & 1/4/16 live-store scaling (all 12 candidates measured directly!).
            instantiation_and_scaling.push(measure_m1_scaling(eng, m1_u, &m1_b, backend_name, isa));
            instantiation_and_scaling.push(measure_m2_scaling(eng, m2_u, &m2_b, backend_name, isa));
            instantiation_and_scaling.push(measure_m3_scaling(eng, &m3_s, backend_name, isa));

            // M1 live transfer + dgemm + zlib
            let mut m1_st = Store::new(eng, ());
            let m1_ui = Instance::new(&mut m1_st, m1_u, &[]).unwrap();
            let m1_mem = m1_ui.get_memory(&mut m1_st, "memory").unwrap();
            let m1_bi = Instance::new(&mut m1_st, &m1_b, &[m1_mem.into()]).unwrap();
            if is_simd {
                m1_scalar_user_shares_mem_with_simd128_bundle |= m1_bi
                    .get_typed_func::<(), i32>(&mut m1_st, "parru_blas_is_simd128")
                    .unwrap()
                    .call(&mut m1_st, ())
                    .unwrap()
                    == 1;
            }
            sweep_shared_or_static(
                &mut m1_st,
                &m1_ui,
                &m1_bi,
                &mut SweepOut {
                    model: "shared_pic_w64",
                    backend: backend_name,
                    isa,
                    pair_sizes: &pair_sizes,
                    transfer_out: &mut transfer_sweep,
                    dot_cks: &mut dot_cks,
                    axpy_cks: &mut axpy_cks,
                },
            );
            bench_model_dgemm(
                "shared_pic_w64",
                backend_name,
                isa,
                &mut m1_st,
                &m1_bi,
                &mut model_blas_benchmarks,
            );

            // M2 separate-Store single-copy transfer + fault-isolation check + dgemm
            let mut m2_ust = Store::new(eng, ());
            let mut m2_bst = Store::new(eng, ());
            let m2_ui = Instance::new(&mut m2_ust, m2_u, &[]).unwrap();
            let m2_bi = Instance::new(&mut m2_bst, &m2_b, &[]).unwrap();
            let m2_um = m2_ui.get_memory(&mut m2_ust, "memory").unwrap();
            let m2_bm = m2_bi.get_memory(&mut m2_bst, "memory").unwrap();
            if !is_simd && btag == "ob" {
                m2_ui
                    .get_typed_func::<(), ()>(&mut m2_ust, "parru_user_reset")
                    .unwrap()
                    .call(&mut m2_ust, ())
                    .unwrap();
                let ip = m2_ui
                    .get_typed_func::<u64, u64>(&mut m2_ust, "parru_user_alloc")
                    .unwrap()
                    .call(&mut m2_ust, 4096)
                    .unwrap();
                m2_ui
                    .get_typed_func::<(u64, i64, i32), u64>(&mut m2_ust, "parru_user_fill_f64")
                    .unwrap()
                    .call(&mut m2_ust, (ip, 512, 11))
                    .unwrap();
                let ck_before = m2_ui
                    .get_typed_func::<(u64, i64), i64>(&mut m2_ust, "parru_user_checksum_f64")
                    .unwrap()
                    .call(&mut m2_ust, (ip, 512))
                    .unwrap();
                let p = ip as usize;
                let saved = m2_bm.data(&m2_bst)[p..p + 4096].to_vec();
                m2_bm.data_mut(&mut m2_bst)[p..p + 4096].fill(0xAA);
                let ck_after = m2_ui
                    .get_typed_func::<(u64, i64), i64>(&mut m2_ust, "parru_user_checksum_f64")
                    .unwrap()
                    .call(&mut m2_ust, (ip, 512))
                    .unwrap();
                m2_bm.data_mut(&mut m2_bst)[p..p + 4096].copy_from_slice(&saved);
                m2_disjoint_memory_isolation_verified = ck_before == ck_after;
                assert!(m2_disjoint_memory_isolation_verified);
            }
            sweep_isolated_single_copy(
                &mut StoreEndpoint {
                    st: &mut m2_ust,
                    inst: &m2_ui,
                    mem: m2_um,
                },
                &mut StoreEndpoint {
                    st: &mut m2_bst,
                    inst: &m2_bi,
                    mem: m2_bm,
                },
                &mut SweepOut {
                    model: "isolated_exchange_w64",
                    backend: backend_name,
                    isa,
                    pair_sizes: &pair_sizes,
                    transfer_out: &mut transfer_sweep,
                    dot_cks: &mut dot_cks,
                    axpy_cks: &mut axpy_cks,
                },
            );
            bench_model_dgemm(
                "isolated_exchange_w64",
                backend_name,
                isa,
                &mut m2_bst,
                &m2_bi,
                &mut model_blas_benchmarks,
            );

            // M3 monolithic static link transfer + dgemm
            let mut m3_st = Store::new(eng, ());
            let m3_si = Instance::new(&mut m3_st, &m3_s, &[]).unwrap();
            sweep_shared_or_static(
                &mut m3_st,
                &m3_si,
                &m3_si,
                &mut SweepOut {
                    model: "static_profile_w64",
                    backend: backend_name,
                    isa,
                    pair_sizes: &pair_sizes,
                    transfer_out: &mut transfer_sweep,
                    dot_cks: &mut dot_cks,
                    axpy_cks: &mut axpy_cks,
                },
            );
            bench_model_dgemm(
                "static_profile_w64",
                backend_name,
                isa,
                &mut m3_st,
                &m3_si,
                &mut model_blas_benchmarks,
            );

            // zlib 1.4 roundtrip sweep (1 KiB, 64 KiB, 512 KiB, 1 MiB) on scalar builds.
            if !is_simd {
                for &zlen in &[1024u64, 65536, 512 * 1024, 1024 * 1024] {
                    // M1
                    m1_ui
                        .get_typed_func::<(), ()>(&mut m1_st, "parru_user_reset")
                        .unwrap()
                        .call(&mut m1_st, ())
                        .unwrap();
                    let p_in = m1_ui
                        .get_typed_func::<u64, u64>(&mut m1_st, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m1_st, zlen)
                        .unwrap();
                    let p_out = m1_ui
                        .get_typed_func::<u64, u64>(&mut m1_st, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m1_st, zlen)
                        .unwrap();
                    m1_ui
                        .get_typed_func::<(u64, u64, i32), u64>(&mut m1_st, "parru_user_fill_bytes")
                        .unwrap()
                        .call(&mut m1_st, (p_in, zlen, 5))
                        .unwrap();
                    let fz1 = m1_bi
                        .get_typed_func::<(u64, u64, u64), i64>(
                            &mut m1_st,
                            "parru_bundle_zlib_roundtrip_ptr",
                        )
                        .unwrap();
                    let _ = fz1.call(&mut m1_st, (p_in, zlen, p_out)).unwrap();
                    let mut t1 = Vec::with_capacity(8);
                    let mut c1 = 0;
                    for _ in 0..8 {
                        let t0 = Instant::now();
                        c1 = fz1.call(&mut m1_st, (p_in, zlen, p_out)).unwrap();
                        t1.push(t0.elapsed().as_secs_f64() * 1e6);
                    }
                    zlib_cks.entry(zlen).or_default().push(c1);
                    let (m, p) = median_and_p95(&mut t1);
                    zlib_sweep.push(ZlibEntry {
                        model: "shared_pic_w64".to_owned(),
                        backend: backend_name.to_owned(),
                        payload_bytes: zlen,
                        median_us: m,
                        p95_us: p,
                        checksum: c1,
                    });

                    // M2 (single-copy across separate Stores!)
                    m2_ui
                        .get_typed_func::<(), ()>(&mut m2_ust, "parru_user_reset")
                        .unwrap()
                        .call(&mut m2_ust, ())
                        .unwrap();
                    let u_in = m2_ui
                        .get_typed_func::<u64, u64>(&mut m2_ust, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m2_ust, zlen)
                        .unwrap();
                    let u_out = m2_ui
                        .get_typed_func::<u64, u64>(&mut m2_ust, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m2_ust, zlen)
                        .unwrap();
                    m2_ui
                        .get_typed_func::<(u64, u64, i32), u64>(
                            &mut m2_ust,
                            "parru_user_fill_bytes",
                        )
                        .unwrap()
                        .call(&mut m2_ust, (u_in, zlen, 5))
                        .unwrap();
                    let b_in = m2_bi
                        .get_typed_func::<(), u64>(&mut m2_bst, "parru_bundle_xfer_in_ptr")
                        .unwrap()
                        .call(&mut m2_bst, ())
                        .unwrap();
                    let b_out = m2_bi
                        .get_typed_func::<(), u64>(&mut m2_bst, "parru_bundle_xfer_out_ptr")
                        .unwrap()
                        .call(&mut m2_bst, ())
                        .unwrap();
                    let fz2 = m2_bi
                        .get_typed_func::<(u64, u64, u64), i64>(
                            &mut m2_bst,
                            "parru_bundle_zlib_roundtrip_ptr",
                        )
                        .unwrap();
                    let zl = zlen as usize;
                    {
                        let udata = m2_um.data(&m2_ust);
                        let bdata = m2_bm.data_mut(&mut m2_bst);
                        bdata[b_in as usize..b_in as usize + zl]
                            .copy_from_slice(&udata[u_in as usize..u_in as usize + zl]);
                    }
                    let _ = fz2.call(&mut m2_bst, (b_in, zlen, b_out)).unwrap();
                    let mut t2 = Vec::with_capacity(8);
                    let mut c2 = 0;
                    for _ in 0..8 {
                        let t0 = Instant::now();
                        {
                            let udata = m2_um.data(&m2_ust);
                            let bdata = m2_bm.data_mut(&mut m2_bst);
                            bdata[b_in as usize..b_in as usize + zl]
                                .copy_from_slice(&udata[u_in as usize..u_in as usize + zl]);
                        }
                        c2 = fz2.call(&mut m2_bst, (b_in, zlen, b_out)).unwrap();
                        {
                            let bdata = m2_bm.data(&m2_bst);
                            let udata = m2_um.data_mut(&mut m2_ust);
                            udata[u_out as usize..u_out as usize + zl]
                                .copy_from_slice(&bdata[b_out as usize..b_out as usize + zl]);
                        }
                        t2.push(t0.elapsed().as_secs_f64() * 1e6);
                    }
                    zlib_cks.entry(zlen).or_default().push(c2);
                    let (m2, p2) = median_and_p95(&mut t2);
                    zlib_sweep.push(ZlibEntry {
                        model: "isolated_exchange_w64".to_owned(),
                        backend: backend_name.to_owned(),
                        payload_bytes: zlen,
                        median_us: m2,
                        p95_us: p2,
                        checksum: c2,
                    });

                    // M3
                    m3_si
                        .get_typed_func::<(), ()>(&mut m3_st, "parru_user_reset")
                        .unwrap()
                        .call(&mut m3_st, ())
                        .unwrap();
                    let s_in = m3_si
                        .get_typed_func::<u64, u64>(&mut m3_st, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m3_st, zlen)
                        .unwrap();
                    let s_out = m3_si
                        .get_typed_func::<u64, u64>(&mut m3_st, "parru_user_alloc")
                        .unwrap()
                        .call(&mut m3_st, zlen)
                        .unwrap();
                    m3_si
                        .get_typed_func::<(u64, u64, i32), u64>(&mut m3_st, "parru_user_fill_bytes")
                        .unwrap()
                        .call(&mut m3_st, (s_in, zlen, 5))
                        .unwrap();
                    let fz3 = m3_si
                        .get_typed_func::<(u64, u64, u64), i64>(
                            &mut m3_st,
                            "parru_bundle_zlib_roundtrip_ptr",
                        )
                        .unwrap();
                    let _ = fz3.call(&mut m3_st, (s_in, zlen, s_out)).unwrap();
                    let mut t3 = Vec::with_capacity(8);
                    let mut c3 = 0;
                    for _ in 0..8 {
                        let t0 = Instant::now();
                        c3 = fz3.call(&mut m3_st, (s_in, zlen, s_out)).unwrap();
                        t3.push(t0.elapsed().as_secs_f64() * 1e6);
                    }
                    zlib_cks.entry(zlen).or_default().push(c3);
                    let (m3, p3) = median_and_p95(&mut t3);
                    zlib_sweep.push(ZlibEntry {
                        model: "static_profile_w64".to_owned(),
                        backend: backend_name.to_owned(),
                        payload_bytes: zlen,
                        median_us: m3,
                        p95_us: p3,
                        checksum: c3,
                    });
                }
            }
        }
    }

    let m1_m2_m3_dot_bit_exact = dot_cks.values().all(|v| v.iter().all(|c| *c == v[0]));
    let m1_m2_m3_daxpy_bit_exact = axpy_cks.values().all(|v| v.iter().all(|c| *c == v[0]));
    let zlib_bit_exact = zlib_cks.values().all(|v| v.iter().all(|c| *c == v[0]));
    assert!(
        m1_m2_m3_dot_bit_exact,
        "dot checksum mismatch across models/backends/ISAs"
    );
    assert!(
        m1_m2_m3_daxpy_bit_exact,
        "daxpy checksum mismatch across models/backends/ISAs"
    );
    assert!(
        zlib_bit_exact,
        "zlib checksum mismatch across models/backends"
    );

    // 7. Standalone canonical C BLAS/LAPACK benchmarks (`n ∈ [32, 64, 127, 128, 256, 512]`,
    //    pure compute `run_*` only, full `n*n` element verification at n=127 & n=128).
    let blas_specs = [
        (
            "openblas_0_3_34",
            "scalar",
            &strict_eng,
            "openblas-c-scalar.wasm",
        ),
        (
            "openblas_0_3_34",
            "simd128",
            &optin_eng,
            "openblas-c-simd128.wasm",
        ),
        ("blis_2_1", "scalar", &strict_eng, "blis-c-scalar.wasm"),
        ("blis_2_1", "simd128", &optin_eng, "blis-c-simd128.wasm"),
    ];
    let mut blas_benchmarks = Vec::new();
    let mut dgemm_127_elems: Vec<Vec<f64>> = Vec::with_capacity(4);
    let mut dgemm_128_elems: Vec<Vec<f64>> = Vec::with_capacity(4);
    let mut dgemm_128_cks: Vec<i64> = Vec::with_capacity(4);

    for (backend, isa, eng, fname) in blas_specs {
        let m = load_module(eng, &wdir.join(fname));
        let mut st = Store::new(eng, ());
        let inst = Instance::new(&mut st, &m, &[]).expect("blas inst");
        let f_pg = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_prepare_dgemm")
            .unwrap();
        let f_rg = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_run_dgemm")
            .unwrap();
        let f_cg = inst
            .get_typed_func::<i32, i64>(&mut st, "parru_bench_checksum_dgemm")
            .unwrap();
        let f_el = inst
            .get_typed_func::<(i32, i32), f64>(&mut st, "parru_bench_dgemm_elem")
            .unwrap();
        let f_pp = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_prepare_dpotrf")
            .unwrap();
        let f_rp = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_run_dpotrf")
            .unwrap();
        let f_cp = inst
            .get_typed_func::<i32, i64>(&mut st, "parru_bench_checksum_dpotrf")
            .unwrap();
        let f_pr = inst
            .get_typed_func::<i32, f64>(&mut st, "parru_bench_dpotrf_residual")
            .unwrap();
        let f_pt = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_prepare_dtrsm")
            .unwrap();
        let f_rrt = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_reset_dtrsm_rhs")
            .unwrap();
        let f_rt = inst
            .get_typed_func::<i32, i32>(&mut st, "parru_bench_run_dtrsm")
            .unwrap();
        let f_ct = inst
            .get_typed_func::<i32, i64>(&mut st, "parru_bench_checksum_dtrsm")
            .unwrap();
        let f_tr = inst
            .get_typed_func::<i32, f64>(&mut st, "parru_bench_dtrsm_residual")
            .unwrap();

        for &n in &[32i32, 64, 127, 128, 256, 512] {
            assert_eq!(f_pg.call(&mut st, n).unwrap(), 0);
            assert_eq!(f_rg.call(&mut st, n).unwrap(), 0); // warmup
            let runs = if n >= 512 {
                3
            } else if n >= 256 {
                5
            } else {
                15
            };
            let mut ts = Vec::with_capacity(runs);
            for _ in 0..runs {
                let t0 = Instant::now();
                assert_eq!(f_rg.call(&mut st, n).unwrap(), 0);
                ts.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            let ck = f_cg.call(&mut st, n).unwrap();
            let (med, p95) = median_and_p95(&mut ts);
            let nf = f64::from(n);
            blas_benchmarks.push(BlasEntry {
                backend: backend.to_owned(),
                isa: isa.to_owned(),
                op: "dgemm".to_owned(),
                n,
                median_us: med,
                p95_us: p95,
                gflops: (2.0 * nf * nf * nf) / (med * 1000.0),
                checksum: ck,
                max_residual: None,
            });
            if n == 127 || n == 128 {
                let total = (n * n) as usize;
                let mut all_elems = Vec::with_capacity(total);
                for i in 0..n * n {
                    all_elems.push(f_el.call(&mut st, (n, i)).unwrap());
                }
                if n == 127 {
                    dgemm_127_elems.push(all_elems);
                } else {
                    dgemm_128_cks.push(ck);
                    dgemm_128_elems.push(all_elems);
                }
            }
        }

        for &n in &[64i32, 127, 128, 256] {
            // Pure DPOTRF timing (prepare outside timer every iteration!).
            assert_eq!(f_pp.call(&mut st, n).unwrap(), 0);
            assert_eq!(f_rp.call(&mut st, n).unwrap(), 0); // warmup
            let runs = if n >= 256 { 5 } else { 12 };
            let mut ts = Vec::with_capacity(runs);
            for _ in 0..runs {
                assert_eq!(f_pp.call(&mut st, n).unwrap(), 0);
                let t0 = Instant::now();
                assert_eq!(f_rp.call(&mut st, n).unwrap(), 0);
                ts.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            let ck = f_cp.call(&mut st, n).unwrap();
            let res = f_pr.call(&mut st, n).unwrap();
            assert!(
                res < 1e-11,
                "dpotrf residual too high for {backend}/{isa} n={n}: {res}"
            );
            let (med, p95) = median_and_p95(&mut ts);
            let nf = f64::from(n);
            blas_benchmarks.push(BlasEntry {
                backend: backend.to_owned(),
                isa: isa.to_owned(),
                op: "dpotrf".to_owned(),
                n,
                median_us: med,
                p95_us: p95,
                gflops: ((nf * nf * nf) / 3.0) / (med * 1000.0),
                checksum: ck,
                max_residual: Some(res),
            });

            // Pure DTRSM timing (Cholesky factor precomputed once in prepare_dtrsm; only RHS reset!).
            assert_eq!(f_pt.call(&mut st, n).unwrap(), 0);
            assert_eq!(f_rt.call(&mut st, n).unwrap(), 0); // warmup
            let mut ts2 = Vec::with_capacity(runs);
            for _ in 0..runs {
                assert_eq!(f_rrt.call(&mut st, n).unwrap(), 0);
                let t0 = Instant::now();
                assert_eq!(f_rt.call(&mut st, n).unwrap(), 0);
                ts2.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            let ck2 = f_ct.call(&mut st, n).unwrap();
            let res2 = f_tr.call(&mut st, n).unwrap();
            assert!(
                res2 < 1e-11,
                "dtrsm residual too high for {backend}/{isa} n={n}: {res2}"
            );
            let (med2, p952) = median_and_p95(&mut ts2);
            blas_benchmarks.push(BlasEntry {
                backend: backend.to_owned(),
                isa: isa.to_owned(),
                op: "dtrsm".to_owned(),
                n,
                median_us: med2,
                p95_us: p952,
                gflops: (nf * nf * nf) / (med2 * 1000.0),
                checksum: ck2,
                max_residual: Some(res2),
            });
        }
    }

    let mut diff_127 = 0.0f64;
    for sample in &dgemm_127_elems {
        for (a, b) in dgemm_127_elems[0].iter().zip(sample.iter()) {
            diff_127 = diff_127.max((a - b).abs());
        }
    }
    let mut diff_128 = 0.0f64;
    for sample in &dgemm_128_elems {
        for (a, b) in dgemm_128_elems[0].iter().zip(sample.iter()) {
            diff_128 = diff_128.max((a - b).abs());
        }
    }
    assert!(
        diff_127 < 1e-11,
        "full-matrix n=127 diff too high: {diff_127}"
    );
    assert!(
        diff_128 < 1e-11,
        "full-matrix n=128 diff too high: {diff_128}"
    );
    let cross_isa_dgemm_128_bit_exact =
        dgemm_128_cks[0] == dgemm_128_cks[1] && dgemm_128_cks[2] == dgemm_128_cks[3];

    let report = Report {
        schema: "parru.phase-f.bench-measurements.v2".to_owned(),
        wasmtime_profile: "release-53.0.0-dev".to_owned(),
        zero_cwasm_deserialization: true,
        strict_rejects_m1_ob_simd128,
        strict_rejects_m1_blis_simd128,
        strict_rejects_m2_ob_simd128,
        strict_rejects_m2_blis_simd128,
        m1_scalar_user_shares_mem_with_simd128_bundle,
        m2_disjoint_memory_isolation_verified,
        m1_m2_m3_dot_bit_exact,
        m1_m2_m3_daxpy_bit_exact,
        zlib_bit_exact,
        dgemm_127_full_matrix_max_diff: diff_127,
        dgemm_128_full_matrix_max_diff: diff_128,
        dgemm_127_elements_checked: dgemm_127_elems[0].len(),
        dgemm_128_elements_checked: dgemm_128_elems[0].len(),
        cross_isa_dgemm_128_bit_exact,
        compile_times,
        instantiation_and_scaling,
        transfer_sweep,
        zlib_sweep,
        blas_benchmarks,
        model_blas_benchmarks,
    };

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).expect("create out dir");
    }
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(&report).expect("serialize report") + "\n",
    )
    .expect("write report");
    println!(
        "[phase_f_bench v2] OK -> {} (diff127={diff_127:.3e}, diff128={diff_128:.3e}, bit_exact_isa={cross_isa_dgemm_128_bit_exact}, dot={m1_m2_m3_dot_bit_exact}, daxpy={m1_m2_m3_daxpy_bit_exact}, zlib={zlib_bit_exact})",
        out_path.display()
    );
}
