//! Warm in-memory `Engine` + `InstancePre` pool (Axis 6 & Axis 7, `#![forbid(unsafe_code)]`).
//!
//! ZERO `.cwasm` deserialization in production: components are compiled once via
//! safe `Component::new(&engine, bytes)` and cached in memory keyed by their
//! SHA-256 hex digest. Subsequent instantiations reuse the pre-linked `InstancePre`
//! in microseconds with zero extra `unsafe`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use parru_os::patchfs::{ChannelId, ChannelInfo, DuckDbPatchGraph, PatchFsConfig, PatchFsEngine};
use sha2::{Digest, Sha256};
use wasmtime::Engine;
use wasmtime::component::{Component, InstancePre, Linker};

use crate::component::{ComponentHostState, ComponentRuntime, LiveComposedGuest};
use crate::cpython_guest::{
    CpythonGuestRuntime, CpythonHostState, GuestSessionLimits, LiveCpythonGuest,
    resolve_or_create_channel,
};
use crate::dylink_guest::{
    BundleWasmCache, DynHostState, DynamicCpythonGuest, DynamicMainPre, SiteZipCache,
    build_l4_linker, is_core_wasm_module, is_dynamic_cpython_component, parse_exported_elem_slots,
    validate_dylink_isa,
};
use crate::secrets::Redactor;
use crate::{EngineIsaPolicy, engine_config_with_backing};
use parru_vm_alloc::MemoryBackingConfig;

/// `(sha256_hex, compiled_core_module, exported_elem_slots)` for a cached `dylink.0` main guest.
pub type CompiledDylinkMain = (
    String,
    Arc<wasmtime::Module>,
    std::collections::HashMap<String, u64>,
);

type CompiledDylinkMainPre = (
    String,
    Arc<wasmtime::Module>,
    Arc<wasmtime::InstancePre<DynHostState>>,
    Arc<HashMap<String, u64>>,
);

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn checked_cpython_image(digest: String, bytes: &[u8]) -> Result<(String, &[u8]), String> {
    if sha256_hex(bytes) != digest {
        return Err("CPython outer digest mismatch".into());
    }
    Ok((digest, bytes))
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct FileStatKey {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

fn file_stat_key(file: &std::fs::File) -> Option<FileStatKey> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    Some(FileStatKey {
        len: meta.len(),
        modified: meta.modified().ok()?,
        #[cfg(unix)]
        identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
    })
}

/// Immutable bytes paired with the digest computed when they were read.
/// Private fields prevent substituting a different image under a cached digest.
#[derive(Clone)]
pub struct CachedFileBlob {
    sha256: String,
    bytes: Arc<Vec<u8>>,
}

type FileCache = Arc<Mutex<HashMap<PathBuf, (FileStatKey, CachedFileBlob)>>>;

/// Telemetry counters for [`WarmEnginePool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WarmPoolStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cached_components: usize,
    pub total_instantiations: u64,
    pub last_compile_us: u64,
    pub last_instantiate_us: u64,
    pub cwasm_deserialization_enabled: bool,
}

type CachedDynMain = (
    Arc<wasmtime::Module>,
    Arc<wasmtime::InstancePre<DynHostState>>,
    Arc<HashMap<String, u64>>,
);

struct PoolState {
    cpython_pre: BTreeMap<String, Arc<InstancePre<CpythonHostState>>>,
    dylink_main: BTreeMap<String, CachedDynMain>,
    dynamic_components: BTreeMap<(String, bool), Arc<DynamicMainPre>>,
    composed_pre: BTreeMap<String, Arc<Component>>,
    cache_hits: u64,
    cache_misses: u64,
    total_instantiations: u64,
    last_compile_us: u64,
    last_instantiate_us: u64,
}

const STANDBY_POOL_CAPACITY: usize = 4;

/// RAII temp-directory guard deleted strictly after the associated `PatchFsEngine` drops.
pub struct StandbyDirGuard(PathBuf);

impl StandbyDirGuard {
    /// Atomically create a private directory. PID namespaces and PID reuse
    /// mean a pre-existing path can belong to a different live workspace.
    pub fn create(prefix: &str) -> Result<Self, String> {
        let name = format!("{prefix}-");
        let mut builder = tempfile::Builder::new();
        builder.prefix(&name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = builder
            .tempdir()
            .map_err(|err| format!("create temporary PatchFS workspace: {err}"))?;
        Ok(Self(dir.keep()))
    }

    /// Adopt an already-owned directory for cleanup.
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for StandbyDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Pre-opened fresh `"main"`-channel PatchFS engine for sub-millisecond ephemeral checkout.
pub struct StandbyPatchFs {
    pub engine: PatchFsEngine<DuckDbPatchGraph>,
    pub channel: ChannelInfo,
    pub root: PathBuf,
    /// Declared last so `engine` closes DuckDB/`fjall` handles before directory deletion.
    pub guard: StandbyDirGuard,
}

fn open_fresh_standby_patchfs() -> Result<StandbyPatchFs, String> {
    let guard = StandbyDirGuard::create("parru-pfs-standby")?;
    let root = guard.path().to_owned();
    let mut cfg = PatchFsConfig::new(root.clone());
    cfg.duckdb_reader_pool_size = 1;
    cfg.fjall_worker_threads = 1;
    let (engine, channel) = PatchFsEngine::open_duckdb_with_channel(cfg, "main")
        .map_err(|err| format!("open standby patchfs: {err}"))?;
    Ok(StandbyPatchFs {
        engine,
        channel,
        root,
        guard,
    })
}

struct StandbyInner {
    ready: VecDeque<StandbyPatchFs>,
    worker: Option<std::thread::JoinHandle<()>>,
    stopping: bool,
}

/// Thread-safe background standby pool of fresh `"main"`-channel `PatchFsEngine` instances.
pub struct PatchFsStandbyPool {
    state: Mutex<StandbyInner>,
    wake: Condvar,
    capacity: usize,
}

impl PatchFsStandbyPool {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(StandbyInner {
                ready: VecDeque::with_capacity(capacity),
                worker: None,
                stopping: false,
            }),
            wake: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<PatchFsStandbyPool> = OnceLock::new();
        GLOBAL.get_or_init(|| PatchFsStandbyPool::new(STANDBY_POOL_CAPACITY))
    }

    fn ensure_worker_started(&'static self) {
        let mut st = lock_unpoisoned(&self.state);
        if st.worker.is_some() || st.stopping {
            return;
        }
        st.worker = std::thread::Builder::new()
            .name("parru-pfs-standby".to_owned())
            .spawn(move || self.refill_loop())
            .ok();
    }

    fn refill_loop(&'static self) {
        loop {
            {
                let mut st = lock_unpoisoned(&self.state);
                while !st.stopping && st.ready.len() >= self.capacity {
                    st = self
                        .wake
                        .wait(st)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                if st.stopping {
                    return;
                }
            }
            let opened = open_fresh_standby_patchfs();
            let mut st = lock_unpoisoned(&self.state);
            if st.stopping {
                return;
            }
            match opened {
                Ok(entry) => st.ready.push_back(entry),
                Err(_) => {
                    drop(st);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }

    pub fn warm_up(&'static self) {
        self.ensure_worker_started();
        self.wake.notify_all();
    }

    /// Finish any in-flight open and close unused engines before the embedding
    /// runtime unloads DuckDB. Checked-out engines retain their own guards.
    /// Later checkouts are still possible, without background prefetch.
    pub fn shutdown(&self) {
        let (worker, ready) = {
            let mut st = lock_unpoisoned(&self.state);
            st.stopping = true;
            self.wake.notify_all();
            (st.worker.take(), std::mem::take(&mut st.ready))
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
        drop(ready);
    }

    pub fn checkout_main(&'static self) -> Result<StandbyPatchFs, String> {
        self.ensure_worker_started();
        let popped = lock_unpoisoned(&self.state).ready.pop_front();
        self.wake.notify_all();
        if let Some(entry) = popped {
            return Ok(entry);
        }
        open_fresh_standby_patchfs()
    }

    pub fn ready_count(&self) -> usize {
        lock_unpoisoned(&self.state).ready.len()
    }
}

/// Thread-safe reusable warm `Engine` + `InstancePre` pool (zero `.cwasm`).
#[derive(Clone)]
pub struct WarmEnginePool {
    engine: Engine,
    policy: EngineIsaPolicy,
    consume_fuel: bool,
    backing_capacity_bytes: usize,
    cpython_linker: Arc<Linker<CpythonHostState>>,
    dylink_linker: Arc<wasmtime::Linker<DynHostState>>,
    composed_runtime: Arc<ComponentRuntime>,
    dylink_modules: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
    dylink_module_order: Arc<Mutex<VecDeque<String>>>,
    bundle_wasm_cache: BundleWasmCache,
    site_zip_cache: SiteZipCache,
    file_cache: FileCache,
    dynamic_compile: Arc<Mutex<()>>,
    state: Arc<Mutex<PoolState>>,
}

impl WarmEnginePool {
    /// Create a strict default epoch-only pool (`allow_scientific_v128 = false`, `consume_fuel = false`).
    pub fn new() -> Result<Self, String> {
        Self::new_with_policy(EngineIsaPolicy::core_strict())
    }

    /// Create an epoch-only pool (`consume_fuel = false`) with the given [`EngineIsaPolicy`].
    pub fn new_with_policy(policy: EngineIsaPolicy) -> Result<Self, String> {
        Self::new_with_options(policy, false)
    }

    /// Create a warm pool with deterministic Wasm instruction fuel metering explicitly
    /// enabled (`consume_fuel = true`) using [`crate::engine_config_with_fuel`], permitting
    /// per-turn step budgets via `set_turn_fuel(...)`.
    pub fn new_with_fuel(policy: EngineIsaPolicy) -> Result<Self, String> {
        Self::new_with_options(policy, true)
    }

    /// Create a warm pool with explicit [`EngineIsaPolicy`] and `consume_fuel` controls,
    /// using the default `16 GiB` Wasm64 virtual backing ceiling (`MemoryBackingConfig::default()`).
    pub fn new_with_options(policy: EngineIsaPolicy, consume_fuel: bool) -> Result<Self, String> {
        Self::new_with_backing(policy, consume_fuel, None)
    }

    /// Create a warm pool with explicit [`EngineIsaPolicy`], `consume_fuel`, and optional
    /// Wasm64 virtual linear-memory backing capacity (`backing_capacity_bytes`, defaulting to
    /// `MemoryBackingConfig::default().capacity_bytes` = `16 GiB`).
    pub fn new_with_backing(
        policy: EngineIsaPolicy,
        consume_fuel: bool,
        backing_capacity_bytes: Option<usize>,
    ) -> Result<Self, String> {
        let backing = match backing_capacity_bytes {
            Some(cap) => MemoryBackingConfig {
                capacity_bytes: cap,
            },
            None => MemoryBackingConfig::default(),
        };
        let mut cfg = engine_config_with_backing(policy, consume_fuel, backing)?;
        cfg.wasm_wide_arithmetic(true);
        cfg.wasm_component_model_async(true);
        cfg.wasm_component_model_more_async_builtins(true);
        let engine = Engine::new(&cfg).map_err(|e| format!("warm pool engine init: {e}"))?;
        let cpython_linker = Arc::new(CpythonGuestRuntime::build_linker(&engine)?);
        let dylink_linker = Arc::new(build_l4_linker(&engine)?);
        let composed_runtime = Arc::new(ComponentRuntime::new_with_backing(policy, backing)?);
        Ok(Self {
            engine,
            policy,
            consume_fuel,
            backing_capacity_bytes: backing.capacity_bytes,
            cpython_linker,
            dylink_linker,
            composed_runtime,
            dylink_modules: Arc::new(Mutex::new(BTreeMap::new())),
            dylink_module_order: Arc::new(Mutex::new(VecDeque::new())),
            bundle_wasm_cache: Arc::new(Mutex::new(HashMap::new())),
            site_zip_cache: Arc::new(Mutex::new(HashMap::new())),
            file_cache: Arc::new(Mutex::new(HashMap::new())),
            dynamic_compile: Arc::default(),
            state: Arc::new(Mutex::new(PoolState {
                cpython_pre: BTreeMap::new(),
                dylink_main: BTreeMap::new(),
                dynamic_components: BTreeMap::new(),
                composed_pre: BTreeMap::new(),
                cache_hits: 0,
                cache_misses: 0,
                total_instantiations: 0,
                last_compile_us: 0,
                last_instantiate_us: 0,
            })),
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn policy(&self) -> EngineIsaPolicy {
        self.policy
    }

    pub fn consume_fuel(&self) -> bool {
        self.consume_fuel
    }

    /// Configured Wasm64 virtual linear-memory backing capacity in bytes (`16 GiB` default).
    pub fn backing_capacity_bytes(&self) -> usize {
        self.backing_capacity_bytes
    }

    /// Read an immutable snapshot. Inspect the opened descriptor, including
    /// file identity and change time on POSIX, so an atomic replacement with
    /// identical length and modification time invalidates the cache.
    pub fn read_cached_blob(&self, path: &Path) -> Result<CachedFileBlob, String> {
        let mut file =
            std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let key = file_stat_key(&file);
        if let Some(key) = key {
            let guard = lock_unpoisoned(&self.file_cache);
            if let Some((cached_key, blob)) = guard.get(path)
                && *cached_key == key
            {
                return Ok(blob.clone());
            }
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if key != file_stat_key(&file) {
            return Err(format!("file changed while reading {}", path.display()));
        }
        let blob = CachedFileBlob {
            sha256: sha256_hex(&bytes),
            bytes: Arc::new(bytes),
        };
        if let Some(key) = key {
            lock_unpoisoned(&self.file_cache).insert(path.to_path_buf(), (key, blob.clone()));
        }
        Ok(blob)
    }

    pub fn read_cached_file(&self, path: &Path) -> Result<(String, Arc<Vec<u8>>), String> {
        let blob = self.read_cached_blob(path)?;
        Ok((blob.sha256, blob.bytes))
    }

    pub fn stats(&self) -> WarmPoolStats {
        let s = lock_unpoisoned(&self.state);
        let side_mods = lock_unpoisoned(&self.dylink_modules).len();
        WarmPoolStats {
            cache_hits: s.cache_hits,
            cache_misses: s.cache_misses,
            cached_components: s.cpython_pre.len()
                + s.dylink_main.len()
                + s.dynamic_components.len()
                + s.composed_pre.len()
                + side_mods,
            total_instantiations: s.total_instantiations,
            last_compile_us: s.last_compile_us,
            last_instantiate_us: s.last_instantiate_us,
            cwasm_deserialization_enabled: false,
        }
    }

    pub fn compile_or_get_cpython(
        &self,
        wasm_bytes: &[u8],
    ) -> Result<(String, Arc<InstancePre<CpythonHostState>>), String> {
        let digest = sha256_hex(wasm_bytes);
        self.compile_or_get_cpython_with_digest(digest, wasm_bytes)
    }

    fn compile_or_get_cpython_with_digest(
        &self,
        digest: String,
        wasm_bytes: &[u8],
    ) -> Result<(String, Arc<InstancePre<CpythonHostState>>), String> {
        {
            let mut s = lock_unpoisoned(&self.state);
            if let Some(pre) = s.cpython_pre.get(&digest).cloned() {
                s.cache_hits = s.cache_hits.saturating_add(1);
                return Ok((digest, pre));
            }
        }
        let start = Instant::now();
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|e| format!("compile cpython component: {e}"))?;
        let selected;
        let linker = if component
            .get_export_index(None, "parru:repl/session@0.3.0")
            .is_some()
        {
            selected = CpythonGuestRuntime::build_kernel_linker(&self.engine)?;
            &selected
        } else if digest == "1637273678b376fcd3a572ebad1a5ffdc9b045a2c17b02e4c724a188d4a080f4" {
            selected = CpythonGuestRuntime::build_frozen_linker(&self.engine)?;
            &selected
        } else {
            &self.cpython_linker
        };
        let pre = Arc::new(
            linker
                .instantiate_pre(&component)
                .map_err(|e| format!("pre-link cpython component: {e}"))?,
        );
        let compile_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut s = lock_unpoisoned(&self.state);
        s.cache_misses = s.cache_misses.saturating_add(1);
        s.last_compile_us = compile_us;
        let entry = s
            .cpython_pre
            .entry(digest.clone())
            .or_insert_with(|| Arc::clone(&pre));
        Ok((digest, Arc::clone(entry)))
    }

    pub fn compile_or_get_dylink_main(
        &self,
        wasm_bytes: &[u8],
    ) -> Result<CompiledDylinkMain, String> {
        let digest = sha256_hex(wasm_bytes);
        let (d, m, _pre, slots) =
            self.compile_or_get_dylink_main_with_digest(digest, wasm_bytes)?;
        Ok((d, m, (*slots).clone()))
    }

    fn compile_or_get_dylink_main_with_digest(
        &self,
        digest: String,
        wasm_bytes: &[u8],
    ) -> Result<CompiledDylinkMainPre, String> {
        {
            let mut s = lock_unpoisoned(&self.state);
            if let Some((m, pre, slots)) = s.dylink_main.get(&digest).cloned() {
                s.cache_hits = s.cache_hits.saturating_add(1);
                return Ok((digest, m, pre, slots));
            }
        }
        let start = Instant::now();
        let slots = Arc::new(parse_exported_elem_slots(wasm_bytes, 0)?);
        let module = Arc::new(
            wasmtime::Module::new(&self.engine, wasm_bytes)
                .map_err(|e| format!("compile dylink cpython main module: {e}"))?,
        );
        let pre = Arc::new(
            self.dylink_linker
                .instantiate_pre(&module)
                .map_err(|e| format!("pre-link dylink cpython main module: {e:#}"))?,
        );
        let compile_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut s = lock_unpoisoned(&self.state);
        s.cache_misses = s.cache_misses.saturating_add(1);
        s.last_compile_us = compile_us;
        let entry = s
            .dylink_main
            .entry(digest.clone())
            .or_insert_with(|| (Arc::clone(&module), Arc::clone(&pre), Arc::clone(&slots)));
        Ok((
            digest,
            Arc::clone(&entry.0),
            Arc::clone(&entry.1),
            Arc::clone(&entry.2),
        ))
    }

    fn dynamic_component(
        &self,
        digest: String,
        bytes: &[u8],
    ) -> Result<Arc<DynamicMainPre>, String> {
        // Coalesce simultaneous cold starts without holding the pool state
        // lock during validation or Cranelift compilation.
        let _compile = lock_unpoisoned(&self.dynamic_compile);
        let key = (digest, self.policy.allow_scientific_v128);
        {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(main) = state.dynamic_components.get(&key).cloned() {
                state.cache_hits = state.cache_hits.saturating_add(1);
                return Ok(main);
            }
        }
        let start = Instant::now();
        let main = Arc::new(DynamicMainPre::component(&self.engine, bytes, self.policy)?);
        let mut state = lock_unpoisoned(&self.state);
        state.cache_misses = state.cache_misses.saturating_add(1);
        state.last_compile_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok(state.dynamic_components.entry(key).or_insert(main).clone())
    }

    pub fn instantiate_cpython(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_cpython_with_limits(
            wasm_bytes,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            GuestSessionLimits::default(),
        )
    }

    pub fn instantiate_cpython_with_limits(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_prehashed(
            (sha256_hex(wasm_bytes), wasm_bytes),
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )
    }

    /// Instantiate a CPython guest directly over an external shared [`PatchFsEngine`]
    /// addressed by `channel_name`, resolving or creating the channel without opening a
    /// duplicate PatchFS handle (`LIVE-04`).
    pub fn instantiate_cpython_with_shared_patchfs(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_name: &str,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_cpython_with_shared_patchfs_and_limits(
            wasm_bytes,
            patchfs,
            channel_name,
            redactor,
            GuestSessionLimits::default(),
        )
    }

    /// Instantiate a CPython guest directly over an external shared [`PatchFsEngine`]
    /// with explicit [`GuestSessionLimits`] (`LIVE-02` + `LIVE-04`).
    pub fn instantiate_cpython_with_shared_patchfs_and_limits(
        &self,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_name: &str,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let channel_id = resolve_or_create_channel(&patchfs, channel_name)?;
        self.instantiate_prehashed(
            (sha256_hex(wasm_bytes), wasm_bytes),
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )
    }

    pub fn instantiate_cpython_with_digest_shared_patchfs(
        &self,
        digest: String,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_name: &str,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let image = checked_cpython_image(digest, wasm_bytes)?;
        let channel_id = resolve_or_create_channel(&patchfs, channel_name)?;
        self.instantiate_prehashed(image, patchfs, channel_id, channel_name, redactor, limits)
    }

    pub fn instantiate_cpython_with_digest(
        &self,
        digest: String,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_cpython_with_digest_and_limits(
            digest,
            wasm_bytes,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            GuestSessionLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_cpython_with_digest_and_limits(
        &self,
        digest: String,
        wasm_bytes: &[u8],
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        self.instantiate_prehashed(
            checked_cpython_image(digest, wasm_bytes)?,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )
    }

    /// Instantiate exactly the bytes read by `read_cached_blob`. Arbitrary
    /// caller-supplied digest and byte pairs still take the checked path.
    pub fn instantiate_cached_cpython(
        &self,
        image: CachedFileBlob,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: Option<ChannelId>,
        channel_name: &str,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        let channel_id = match channel_id {
            Some(id) => id,
            None => resolve_or_create_channel(&patchfs, channel_name)?,
        };
        self.instantiate_prehashed(
            (image.sha256, &image.bytes),
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )
    }

    fn instantiate_prehashed(
        &self,
        (digest, wasm_bytes): (String, &[u8]),
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        limits: GuestSessionLimits,
    ) -> Result<LiveCpythonGuest, String> {
        // Capability hint only. An uncooperative guest is still interrupted
        // by the host epoch watchdog. Older images always take the hard path.
        let checkpoints = wasm_bytes.ends_with(b"\x00\x13\x12parru.interrupt.v1");
        let main = if is_dynamic_cpython_component(wasm_bytes) {
            Some(self.dynamic_component(digest.clone(), wasm_bytes)?)
        } else if is_core_wasm_module(wasm_bytes) {
            validate_dylink_isa(wasm_bytes, self.policy)?;
            let (_, _, pre, slots) =
                self.compile_or_get_dylink_main_with_digest(digest.clone(), wasm_bytes)?;
            Some(Arc::new(DynamicMainPre::frozen(&digest, pre, slots)?))
        } else {
            None
        };
        if let Some(main) = main {
            let start = Instant::now();
            let dyn_guest = DynamicCpythonGuest::instantiate_main(
                &self.engine,
                main,
                patchfs,
                channel_id,
                channel_name,
                redactor,
                self.policy,
                Arc::clone(&self.dylink_modules),
                Arc::clone(&self.dylink_module_order),
                Arc::clone(&self.bundle_wasm_cache),
                Arc::clone(&self.site_zip_cache),
                limits,
            )?;
            let inst_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let mut s = lock_unpoisoned(&self.state);
            s.total_instantiations = s.total_instantiations.saturating_add(1);
            s.last_instantiate_us = inst_us;
            let guest = LiveCpythonGuest::from_dylink(dyn_guest);
            guest.set_backing_capacity_bytes(self.backing_capacity_bytes);
            if checkpoints {
                guest.enable_interrupt_checkpoints();
            }
            return Ok(guest);
        }
        let (_digest, pre) = self.compile_or_get_cpython_with_digest(digest, wasm_bytes)?;
        let start = Instant::now();
        let guest = CpythonGuestRuntime::instantiate_from_pre_with_limits(
            &self.engine,
            &pre,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            limits,
        )?;
        guest.set_backing_capacity_bytes(self.backing_capacity_bytes);
        if checkpoints {
            guest.enable_interrupt_checkpoints();
        }
        let inst_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut s = lock_unpoisoned(&self.state);
        s.total_instantiations = s.total_instantiations.saturating_add(1);
        s.last_instantiate_us = inst_us;
        Ok(guest)
    }

    pub fn instantiate_composed(&self, wasm_bytes: &[u8]) -> Result<LiveComposedGuest, String> {
        let digest = sha256_hex(wasm_bytes);
        let pre = {
            let mut s = lock_unpoisoned(&self.state);
            if let Some(c) = s.composed_pre.get(&digest).cloned() {
                s.cache_hits = s.cache_hits.saturating_add(1);
                c
            } else {
                drop(s);
                let start = Instant::now();
                let c = Arc::new(
                    Component::new(self.composed_runtime.engine(), wasm_bytes)
                        .map_err(|e| format!("compile composed guest: {e}"))?,
                );
                let compile_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                let mut s2 = lock_unpoisoned(&self.state);
                s2.cache_misses = s2.cache_misses.saturating_add(1);
                s2.last_compile_us = compile_us;
                s2.composed_pre
                    .entry(digest)
                    .or_insert_with(|| Arc::clone(&c));
                c
            }
        };
        let start = Instant::now();
        let _ = ComponentHostState::new();
        let guest = self.composed_runtime.instantiate_composed_component(&pre)?;
        let inst_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut s = lock_unpoisoned(&self.state);
        s.total_instantiations = s.total_instantiations.saturating_add(1);
        s.last_instantiate_us = inst_us;
        Ok(guest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    #[test]
    fn sha256_hex_known_vectors_are_lowercase_64_hex() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let h = sha256_hex(b"abc");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.len(), 64);
        assert!(
            h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn standby_dir_guard_removes_directory_on_drop_and_file_stat_key() {
        let base = tempfile::tempdir().expect("tempdir");
        let target = base.path().join("ephemeral-standby");
        std::fs::create_dir_all(target.join("nested")).expect("create dirs");
        let file = target.join("nested/data.bin");
        std::fs::write(&file, b"hello").expect("write file");

        let key = file_stat_key(&std::fs::File::open(&file).unwrap()).expect("stat existing file");
        assert_eq!(key.len, 5);

        {
            let guard = StandbyDirGuard::new(target.clone());
            assert_eq!(guard.path(), target.as_path());
            assert!(target.exists());
        }
        assert!(
            !target.exists(),
            "StandbyDirGuard must recursively remove directory on drop"
        );
    }

    #[test]
    fn standby_pool_new_clamps_zero_capacity_and_starts_empty() {
        let pool = PatchFsStandbyPool::new(0);
        assert_eq!(pool.capacity, 1);
        assert_eq!(pool.ready_count(), 0);
    }

    #[test]
    fn shutdown_stops_refill_and_keeps_checked_out_workspaces_live() {
        static POOL: OnceLock<PatchFsStandbyPool> = OnceLock::new();
        let pool = POOL.get_or_init(|| PatchFsStandbyPool::new(2));
        let active = pool.checkout_main().unwrap();
        let root = active.root.clone();
        let deadline = Instant::now() + std::time::Duration::from_secs(20);
        while pool.ready_count() != 2 {
            assert!(Instant::now() < deadline, "standby worker did not refill");
            thread::sleep(std::time::Duration::from_millis(5));
        }
        let unused: Vec<_> = lock_unpoisoned(&pool.state)
            .ready
            .iter()
            .map(|item| item.root.clone())
            .collect();
        pool.shutdown();
        pool.shutdown();
        assert_eq!(pool.ready_count(), 0);
        assert!(unused.iter().all(|path| !path.exists()));
        assert!(root.is_dir());
        let late = pool.checkout_main().unwrap();
        assert_ne!(late.root, root);
        assert!(lock_unpoisoned(&pool.state).worker.is_none());
        drop(active);
        assert!(!root.exists());
    }

    #[test]
    fn warm_pool_initial_stats_and_engine_fuel_separation() {
        let pool = WarmEnginePool::new().expect("warm pool");
        assert_eq!(pool.policy(), EngineIsaPolicy::core_strict());
        let stats = pool.stats();
        assert_eq!(stats.cache_hits, 0);
        assert_eq!(stats.cache_misses, 0);
        assert_eq!(stats.cached_components, 0);
        assert_eq!(stats.total_instantiations, 0);
        assert!(!stats.cwasm_deserialization_enabled);

        // Main pool engine is epoch-only (consume_fuel = false); composed_runtime engine has fuel enabled.
        let epoch_store = wasmtime::Store::new(pool.engine(), ());
        assert!(
            epoch_store.get_fuel().is_err(),
            "main WarmEnginePool engine must be epoch-only (no fuel instrumentation)"
        );
        let mut fuel_store =
            wasmtime::Store::new(pool.composed_runtime.engine(), ComponentHostState::new());
        fuel_store
            .set_fuel(42_000)
            .expect("composed_runtime engine must support fuel");
        assert_eq!(fuel_store.get_fuel().unwrap(), 42_000);
    }

    #[test]
    fn read_cached_file_caches_arc_invalidates_on_change_and_errors_on_missing() {
        let pool = WarmEnginePool::new().expect("warm pool");
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("does-not-exist.wasm");
        assert!(pool.read_cached_file(&missing).is_err());

        let file = tmp.path().join("blob.bin");
        std::fs::write(&file, b"version-1").expect("write v1");
        let (h1, b1) = pool.read_cached_file(&file).expect("read v1");
        assert_eq!(h1, sha256_hex(b"version-1"));
        assert_eq!(b1.as_slice(), b"version-1");

        // Second read with unchanged len/mtime hits cache and returns identical Arc allocation.
        let (h2, b2) = pool.read_cached_file(&file).expect("read v1 cached");
        assert_eq!(h1, h2);
        assert!(Arc::ptr_eq(&b1, &b2));

        // Changing content length invalidates the cache key (len, mtime_ns).
        std::fs::write(&file, b"version-2-longer").expect("write v2");
        let (h3, b3) = pool.read_cached_file(&file).expect("read v2");
        assert_eq!(h3, sha256_hex(b"version-2-longer"));
        assert_eq!(b3.as_slice(), b"version-2-longer");
        assert_ne!(h1, h3);
        assert!(!Arc::ptr_eq(&b1, &b3));
    }

    #[cfg(unix)]
    #[test]
    fn read_cached_file_observes_replaced_image_with_same_size_and_modification_time() {
        let pool = WarmEnginePool::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guest.wasm");
        std::fs::write(&path, b"image-A").unwrap();
        let modified = path.metadata().unwrap().modified().unwrap();
        let (digest_a, old) = pool.read_cached_file(&path).unwrap();
        let replacement = dir.path().join("update.wasm");
        std::fs::write(&replacement, b"image-B").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&replacement)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(path.metadata().unwrap().modified().unwrap(), modified);
        let (digest_b, current) = pool.read_cached_file(&path).unwrap();
        assert_eq!(current.as_slice(), b"image-B");
        assert_eq!(digest_b, sha256_hex(b"image-B"));
        assert_ne!(digest_b, digest_a);
        assert_eq!(old.as_slice(), b"image-A");
    }

    #[test]
    fn caller_digest_mismatch_does_not_hit_cached_component_or_create_channel() {
        let pool = WarmEnginePool::new().unwrap();
        let image = wat::parse_str("(component)").unwrap();
        let (digest, _) = pool.compile_or_get_cpython(&image).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let pfs = Arc::new(Mutex::new(
            PatchFsEngine::open_duckdb(PatchFsConfig::new(dir.path().join("workspace"))).unwrap(),
        ));
        let redactor = crate::secrets::SecretVault::empty("default")
            .unwrap()
            .redactor();
        let error = pool
            .instantiate_cpython_with_digest_shared_patchfs(
                digest,
                b"different bytes",
                Arc::clone(&pfs),
                "unverified",
                redactor,
                GuestSessionLimits::default(),
            )
            .err()
            .expect("reject an unrelated cached digest");
        assert_eq!(error, "CPython outer digest mismatch");
        assert_eq!(pool.stats().cache_hits, 0);
        assert!(
            lock_unpoisoned(&pfs)
                .list_channels()
                .unwrap()
                .iter()
                .all(|channel| channel.name != "unverified")
        );
    }

    #[test]
    fn compile_or_get_cpython_caches_by_sha256_and_updates_stats() {
        let pool = WarmEnginePool::new().expect("warm pool");
        let comp_a = wat::parse_str("(component (core module (memory i64 1)))").unwrap();
        let comp_b = wat::parse_str(
            "(component (core module (memory i64 1) (func (export \"x\") (result i64) i64.const 1)))",
        )
        .unwrap();

        let (da1, pre_a1) = pool.compile_or_get_cpython(&comp_a).expect("compile A");
        assert_eq!(da1, sha256_hex(&comp_a));
        let s1 = pool.stats();
        assert_eq!(s1.cache_misses, 1);
        assert_eq!(s1.cache_hits, 0);
        assert_eq!(s1.cached_components, 1);
        assert!(!s1.cwasm_deserialization_enabled);

        let (da2, pre_a2) = pool.compile_or_get_cpython(&comp_a).expect("cache hit A");
        assert_eq!(da1, da2);
        assert!(Arc::ptr_eq(&pre_a1, &pre_a2));
        let s2 = pool.stats();
        assert_eq!(s2.cache_misses, 1);
        assert_eq!(s2.cache_hits, 1);
        assert_eq!(s2.cached_components, 1);

        let (db, pre_b) = pool.compile_or_get_cpython(&comp_b).expect("compile B");
        assert_ne!(da1, db);
        assert!(!Arc::ptr_eq(&pre_a1, &pre_b));
        let s3 = pool.stats();
        assert_eq!(s3.cache_misses, 2);
        assert_eq!(s3.cache_hits, 1);
        assert_eq!(s3.cached_components, 2);
    }

    #[test]
    fn compile_or_get_dylink_main_caches_by_sha256_and_updates_stats() {
        let pool = WarmEnginePool::new().expect("warm pool");
        let mod_a = wat::parse_str(
            "(module (memory i64 1) (func (export \"f\") (result i64) i64.const 7))",
        )
        .unwrap();
        let mod_b = wat::parse_str(
            "(module (memory i64 1) (func (export \"g\") (result i64) i64.const 9))",
        )
        .unwrap();

        let (da1, m_a1, slots_a1) = pool
            .compile_or_get_dylink_main(&mod_a)
            .expect("compile mod A");
        assert_eq!(da1, sha256_hex(&mod_a));
        assert!(slots_a1.is_empty());
        assert_eq!(pool.stats().cache_misses, 1);
        assert_eq!(pool.stats().cache_hits, 0);
        assert_eq!(pool.stats().cached_components, 1);

        let (da2, m_a2, _) = pool.compile_or_get_dylink_main(&mod_a).expect("hit mod A");
        assert_eq!(da1, da2);
        assert!(Arc::ptr_eq(&m_a1, &m_a2));
        assert_eq!(pool.stats().cache_misses, 1);
        assert_eq!(pool.stats().cache_hits, 1);

        let (db, m_b, _) = pool
            .compile_or_get_dylink_main(&mod_b)
            .expect("compile mod B");
        assert_ne!(da1, db);
        assert!(!Arc::ptr_eq(&m_a1, &m_b));
        assert_eq!(pool.stats().cache_misses, 2);
        assert_eq!(pool.stats().cached_components, 2);
    }

    #[test]
    fn pool_policy_isolation_gates_v128_modules() {
        let strict = WarmEnginePool::new().expect("strict pool");
        let opt_in = WarmEnginePool::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in pool");
        assert_eq!(strict.policy(), EngineIsaPolicy::core_strict());
        assert_eq!(opt_in.policy(), EngineIsaPolicy::scientific_bundle_opt_in());

        let v128_mod = wat::parse_str(
            "(module (memory i64 1) (func (export \"v\") (param i32) (result v128) local.get 0 i32x4.splat))",
        )
        .unwrap();
        assert!(
            strict.compile_or_get_dylink_main(&v128_mod).is_err(),
            "strict pool must reject v128 module"
        );
        assert_eq!(strict.stats().cached_components, 0);

        assert!(
            opt_in.compile_or_get_dylink_main(&v128_mod).is_ok(),
            "opt-in pool must compile v128 module"
        );
        assert_eq!(opt_in.stats().cached_components, 1);
    }

    #[test]
    fn invalid_binaries_fail_cleanly_without_polluting_cache() {
        let pool = WarmEnginePool::new().expect("warm pool");
        assert!(pool.compile_or_get_cpython(b"garbage").is_err());
        assert!(pool.compile_or_get_dylink_main(b"garbage").is_err());
        assert!(pool.instantiate_composed(b"garbage").is_err());

        // Core module is not a component; component is not a core dylink main module.
        let core_mod = wat::parse_str("(module (memory i64 1))").unwrap();
        let comp = wat::parse_str("(component)").unwrap();
        assert!(pool.compile_or_get_cpython(&core_mod).is_err());
        assert!(pool.compile_or_get_dylink_main(&comp).is_err());

        let stats = pool.stats();
        assert_eq!(stats.cache_hits, 0);
        assert_eq!(stats.cache_misses, 0);
        assert_eq!(stats.cached_components, 0);
        assert_eq!(stats.total_instantiations, 0);
    }

    #[test]
    fn instantiate_composed_caches_compiled_component_even_on_missing_exports() {
        let pool = WarmEnginePool::new().expect("warm pool");
        let empty_comp = wat::parse_str("(component)").unwrap();
        // Compiles and caches Component in composed_pre, then fails export binding before incrementing total_instantiations.
        assert!(pool.instantiate_composed(&empty_comp).is_err());
        let s1 = pool.stats();
        assert_eq!(s1.cache_misses, 1);
        assert_eq!(s1.cached_components, 1);
        assert_eq!(s1.total_instantiations, 0);

        assert!(pool.instantiate_composed(&empty_comp).is_err());
        let s2 = pool.stats();
        assert_eq!(s2.cache_hits, 1);
        assert_eq!(s2.cache_misses, 1);
        assert_eq!(s2.total_instantiations, 0);
    }

    #[test]
    fn concurrent_pool_lookup_file_cache_and_stats_thread_safety() {
        let pool = WarmEnginePool::new().expect("warm pool");
        let tmp = tempfile::tempdir().expect("tempdir");
        let mod_path = tmp.path().join("tiny.wasm");
        let wasm = wat::parse_str(
            "(module (memory i64 1) (func (export \"id\") (param i64) (result i64) local.get 0))",
        )
        .unwrap();
        std::fs::write(&mod_path, &wasm).expect("write wasm");
        let expected_sha = sha256_hex(&wasm);

        let mut handles = Vec::new();
        for _ in 0..6 {
            let p = pool.clone();
            let path = mod_path.clone();
            let exp = expected_sha.clone();
            handles.push(thread::spawn(move || {
                for _ in 0..4 {
                    let (sha, bytes) = p.read_cached_file(&path).expect("read cached");
                    assert_eq!(sha, exp);
                    let (d, _m, _slots) = p.compile_or_get_dylink_main(&bytes).expect("compile");
                    assert_eq!(d, exp);
                    let st = p.stats();
                    assert!(!st.cwasm_deserialization_enabled);
                    assert!(st.cached_components >= 1);
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        let final_stats = pool.stats();
        assert_eq!(final_stats.cached_components, 1);
        assert_eq!(final_stats.cache_hits + final_stats.cache_misses, 24);
        assert!(final_stats.cache_hits >= 18);
    }

    #[test]
    fn warm_pool_epoch_only_default_vs_opt_in_fuel_pool() {
        let default_pool = WarmEnginePool::new().expect("default epoch-only pool");
        assert!(!default_pool.consume_fuel());
        assert!(
            wasmtime::Store::new(default_pool.engine(), ())
                .get_fuel()
                .is_err()
        );

        let fuel_pool =
            WarmEnginePool::new_with_fuel(EngineIsaPolicy::core_strict()).expect("fuel pool");
        assert!(fuel_pool.consume_fuel());
        assert!(
            wasmtime::Store::new(fuel_pool.engine(), ())
                .get_fuel()
                .is_ok()
        );
    }

    fn shared_live_epoch_pool() -> &'static WarmEnginePool {
        static POOL: OnceLock<WarmEnginePool> = OnceLock::new();
        POOL.get_or_init(|| WarmEnginePool::new().expect("shared epoch-only pool"))
    }

    fn live_cpython_artifacts() -> Option<(Vec<u8>, Vec<u8>)> {
        let require_live = std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1");
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()?
            .parent()?
            .to_path_buf();
        let dyn_path = root.join("target/wasm64-guest/parru-cpython-dyn.wasm");
        let stdlib_path = root.join("target/wasm64-guest/parru-stdlib-3.15.3.zip");
        if !dyn_path.is_file() || !stdlib_path.is_file() {
            if require_live {
                panic!(
                    "PARRU_REQUIRE_LIVE_WASM=1 set, but required live Wasm64 CPython artifact(s) are missing: \
                     dyn={} (exists={}), stdlib={} (exists={})",
                    dyn_path.display(),
                    dyn_path.is_file(),
                    stdlib_path.display(),
                    stdlib_path.is_file(),
                );
            }
            return None;
        }
        let wasm = match std::fs::read(&dyn_path) {
            Ok(bytes) => bytes,
            Err(err) if require_live => panic!(
                "PARRU_REQUIRE_LIVE_WASM=1 set, failed to read {}: {err}",
                dyn_path.display()
            ),
            Err(_) => return None,
        };
        let stdlib = match std::fs::read(&stdlib_path) {
            Ok(bytes) => bytes,
            Err(err) if require_live => panic!(
                "PARRU_REQUIRE_LIVE_WASM=1 set, failed to read {}: {err}",
                stdlib_path.display()
            ),
            Err(_) => return None,
        };
        Some((wasm, stdlib))
    }

    fn open_live_guest(
        pool: &WarmEnginePool,
        wasm: &[u8],
        stdlib: &[u8],
        tmp: &tempfile::TempDir,
        label: &str,
        limits: GuestSessionLimits,
    ) -> (
        Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        LiveCpythonGuest,
    ) {
        let pfs = Arc::new(Mutex::new(
            PatchFsEngine::open_duckdb(PatchFsConfig::new(tmp.path().join(label)))
                .expect("open duckdb patchfs"),
        ));
        let redactor = crate::secrets::SecretVault::empty("default")
            .expect("vault")
            .redactor();
        let guest = pool
            .instantiate_cpython_with_shared_patchfs_and_limits(
                wasm,
                Arc::clone(&pfs),
                "main",
                redactor,
                limits,
            )
            .expect("instantiate live cpython guest");
        guest.mount_stdlib_zip(stdlib).expect("mount stdlib");
        (pfs, guest)
    }

    #[test]
    fn live_gate2a_targeted_cancellation_recovery_filename_and_repr() {
        use crate::cpython_guest::CellCancellation;
        let Some((dynamic, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let sealed_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/wasm64-guest/parru-cpython-guest.wasm");
        let sealed = match std::fs::read(&sealed_path) {
            Ok(wasm) => wasm,
            Err(err) if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") => panic!(
                "PARRU_REQUIRE_LIVE_WASM=1: {}: {err}",
                sealed_path.display()
            ),
            Err(_) => return,
        };
        let tmp = tempfile::tempdir().unwrap();
        for (label, wasm) in [("sealed", &sealed), ("dynamic", &dynamic)] {
            let (_pfs, guest) = open_live_guest(
                shared_live_epoch_pool(),
                wasm,
                &stdlib,
                &tmp,
                label,
                GuestSessionLimits::default(),
            );
            let first = guest.eval_cell_named(1,
                "saved = 7\nopen('/work/kept', 'w').write('ok')\n(lambda: 0).__code__.co_filename",
                "/work/entrée.py").unwrap();
            assert!(first.ok, "{label}: {first:?}");
            assert_eq!(first.summary, "'/work/entrée.py'");
            let bad = guest
                .eval_cell(
                    2,
                    "class Bad:\n    def __repr__(self): raise ValueError('bad repr')\nBad()",
                )
                .unwrap();
            assert!(!bad.ok);
            assert!(bad.summary.contains("ValueError: bad repr"), "{bad:?}");
            assert_eq!(guest.cancel_cell(Some(2)), CellCancellation::NoActiveCell);
            let runner = guest.clone();
            let worker = std::thread::spawn(move || runner.eval_cell(3, "while True: pass"));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while guest.active_cell_id() != Some(3) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{label}: no active turn"
                );
                std::thread::yield_now();
            }
            assert_eq!(guest.cancel_cell(Some(2)), CellCancellation::StaleCell);
            assert_eq!(guest.active_cell_id(), Some(3));
            assert_eq!(guest.cancel_cell(Some(3)), CellCancellation::Signalled);
            let interrupted = worker.join().unwrap().unwrap();
            assert!(
                !interrupted.ok && interrupted.summary.contains("KeyboardInterrupt"),
                "{interrupted:?}"
            );
            assert_eq!(guest.active_cell_id(), None);
            assert_eq!(guest.cancel_cell(Some(3)), CellCancellation::NoActiveCell);
            assert_eq!(
                guest.store_generation(),
                1,
                "{label}: store was not replaced"
            );
            let after = guest
                .eval_cell(4, "assert 'saved' not in globals()\nassert open('/work/kept').read() == 'ok'\n6 * 7")
                .unwrap();
            assert!(after.ok, "{label}: {after:?}");
            assert_eq!(after.value, 42);
        }
    }

    #[test]
    fn live_cpython_x2_05_two_tenant_cancel_isolation_preserves_tenant_b_globals() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_pfs_a, guest_a) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "tenant-a",
            GuestSessionLimits::default(),
        );
        let (_pfs_b, guest_b) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "tenant-b",
            GuestSessionLimits::default(),
        );

        // Warm up both tenants and establish Tenant B's in-RAM Python global + Tenant A's PatchFS file.
        let init_a = guest_a
            .eval_cell(
                1,
                "a_mem = 'EPHEMERAL'\nwith open('/work/persist.txt', 'w') as f:\n    f.write('KEPT')\n1",
            )
            .unwrap();
        assert!(init_a.ok, "init_a failed: {init_a:?}");
        let init_b = guest_b
            .eval_cell(1, "tenant_b_secret_state = 'INTACT_ACROSS_A_CANCEL'\n2")
            .unwrap();
        assert!(init_b.ok, "init_b failed: {init_b:?}");

        // Concurrently run infinite loop in Tenant A and heavy computation in Tenant B.
        let ga_run = guest_a.clone();
        let t_a = thread::spawn(move || {
            ga_run.eval_cell(
                2,
                "with open('/work/entered.txt', 'w') as f:\n    f.write('GO')\nwhile True:\n    pass",
            )
        });

        let gb_run = guest_b.clone();
        let t_b = thread::spawn(move || {
            gb_run.eval_cell(
                2,
                "total = 0\nfor i in range(600_000):\n    total += (i & 7)\ntotal",
            )
        });

        // Wait deterministically until Tenant A has entered Python and is inside `while True: pass`.
        let wait_start = Instant::now();
        while guest_a.read_workspace_file("/work/entered.txt").is_err() {
            assert!(
                wait_start.elapsed() < std::time::Duration::from_secs(10),
                "Tenant A never wrote /work/entered.txt"
            );
            thread::sleep(std::time::Duration::from_millis(5));
        }
        thread::sleep(std::time::Duration::from_millis(20));
        // Repeatedly cancel ONLY Tenant A while Tenant B is actively computing on the same Engine!
        for _ in 0..3 {
            guest_a.cancel_active();
            thread::sleep(std::time::Duration::from_millis(10));
        }

        let res_a = t_a.join().unwrap().expect("Tenant A returned outcome");
        assert!(!res_a.ok, "Tenant A must be cancelled");
        assert!(
            res_a.summary.contains("epoch interrupt"),
            "expected hard epoch interrupt for Tenant A, got: {}",
            res_a.summary
        );

        // Tenant B MUST finish with ok=True and retain its in-RAM Python globals intact!
        let res_b = t_b.join().unwrap().expect("Tenant B returned outcome");
        assert!(res_b.ok, "Tenant B must survive Tenant A cancel: {res_b:?}");
        let check_b = guest_b
            .eval_cell(3, "tenant_b_secret_state")
            .expect("check Tenant B globals");
        assert!(check_b.ok);
        assert!(
            check_b.summary.contains("INTACT_ACROSS_A_CANCEL"),
            "Tenant B globals corrupted: {check_b:?}"
        );

        // Tenant A recovers cleanly on next turn: PatchFS file persists, in-RAM global reset!
        let check_a = guest_a
            .eval_cell(
                3,
                "open('/work/persist.txt').read() + ':' + str('a_mem' in globals())",
            )
            .expect("check Tenant A recovery");
        assert!(check_a.ok, "Tenant A recovery failed: {check_a:?}");
        assert!(
            check_a.summary.contains("KEPT:False"),
            "expected PatchFS persistence & RAM reset, got: {check_a:?}"
        );
    }

    #[test]
    fn live_cpython_watchdog_auto_stops_while_true_and_recovers() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "watchdog",
            GuestSessionLimits::default(),
        );
        // Default turn timeout is 120s (120_000 ms).
        assert_eq!(
            guest.turn_timeout_ms(),
            Some(crate::DEFAULT_TURN_TIMEOUT_MS)
        );

        // Set aggressive 300ms timeout BEFORE cold cell 1 (#125):
        // interpreter pre-warm must complete before arming 300ms AND not pollute execution_count!
        guest.set_turn_timeout_ms(Some(300));
        assert_eq!(guest.turn_timeout_ms(), Some(300));
        let warm = guest.eval_cell(1, "1 + 1").unwrap();
        assert!(warm.ok, "cold cell 1 failed at 300ms timeout: {warm:?}");
        assert_eq!(warm.value, 2);
        assert_eq!(
            warm.execution_count, 1,
            "pre-warm must not increment execution_count"
        );
        assert!(warm.stdout.is_empty() && warm.stderr.is_empty());

        let t0 = Instant::now();
        let timed = guest.eval_cell(2, "while True:\n    pass").unwrap();
        let elapsed = t0.elapsed();
        assert!(!timed.ok, "infinite loop must time out");
        assert!(
            timed.summary.contains("TimeoutError"),
            "expected TimeoutError, got: {}",
            timed.summary
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "watchdog took too long: {elapsed:?}"
        );

        // Keep 300ms timeout WITHOUT raising it (#125): post-trap recovery cell MUST succeed!
        let next = guest.eval_cell(3, "40 + 2").unwrap();
        assert!(
            next.ok,
            "session must recover cleanly at 300ms timeout: {next:?}"
        );
        assert_eq!(next.value, 42);
        assert_eq!(next.execution_count, 1);
    }

    #[test]
    fn live_cpython_set_turn_fuel_fails_loud_on_epoch_only_and_works_on_fuel_pool() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. Live CPython on default epoch-only pool: set_turn_fuel MUST fail loudly!
        if let Some((wasm, stdlib)) = live_cpython_artifacts() {
            let epoch_pool = shared_live_epoch_pool();
            let (_pfs1, epoch_guest) = open_live_guest(
                epoch_pool,
                &wasm,
                &stdlib,
                &tmp,
                "epoch-only",
                GuestSessionLimits::default(),
            );
            assert!(!epoch_guest.fuel_enabled());
            let err = epoch_guest.set_turn_fuel(1_000_000).unwrap_err();
            assert!(
                err.contains("epoch-only") && err.contains("new_with_fuel"),
                "got: {err}"
            );
            let r = epoch_guest.eval_cell(1, "1 + 1").unwrap();
            assert!(r.ok && r.fuel_consumed == 0);
            assert_eq!(epoch_guest.telemetry().unwrap().total_fuel_consumed, 0);
        }

        // 2. Opt-in fuel pool (`WarmEnginePool::new_with_fuel`): set_turn_fuel succeeds,
        //    actually traps an infinite loop with `FuelExhausted`, tracks exact `fuel_consumed`
        //    and cumulative `total_fuel_consumed`, and recovers cleanly on refuel!
        let wat = r#"
        (module
          (memory (export "memory") i64 2)
          (table (export "__indirect_function_table") i64 8 funcref)
          (global (export "__stack_pointer") (mut i64) (i64.const 65536))
          (global $bump (mut i64) (i64.const 1024))
          (func (export "cabi_realloc") (param i64 i64 i64 i64) (result i64)
            (local $p i64)
            (local.set $p (global.get $bump))
            (global.set $bump (i64.add (local.get $p) (i64.add (local.get 3) (i64.const 16))))
            (local.get $p))
          (func (export "parru:repl/session@0.2.0#eval-native") (param $cid i64) (param $ptr i64) (param $len i64) (result i64)
            ;; If cell_id == 2, spin forever to trigger deterministic FuelExhausted!
            (if (i64.eq (local.get $cid) (i64.const 2))
              (then (loop $spin (br $spin))))
            ;; Write 80-byte EvalResponse at offset 256: ok=0, cell_id=$cid, exec=1, value=42.
            (i32.store (i64.const 256) (i32.const 0))
            (i64.store (i64.const 264) (local.get $cid))
            (i64.store (i64.const 272) (i64.const 1))
            (i64.store (i64.const 280) (i64.const 42))
            (i64.store (i64.const 288) (i64.const 0))
            (i64.store (i64.const 296) (i64.const 0))
            (i64.store (i64.const 304) (i64.const 0))
            (i64.store (i64.const 312) (i64.const 0))
            (i64.store (i64.const 320) (i64.const 0))
            (i64.store (i64.const 328) (i64.const 0))
            (i64.const 256))
          (func (export "parru:repl/session@0.2.0#telemetry-native") (result i64)
            (i64.store (i64.const 512) (i64.const 1000))
            (i64.store (i64.const 520) (i64.const 1))
            (i64.store (i64.const 528) (i64.const 42))
            (i64.store (i64.const 536) (i64.const 131072))
            (i64.store (i64.const 544) (i64.const 1024))
            (i64.store (i64.const 552) (i64.const 4096))
            (i64.const 512)))
        "#;
        let test_wasm = wat::parse_str(wat).unwrap();

        // Also verify the same core guest fails loud on epoch-only WarmEnginePool::new().
        let pfs_epoch = Arc::new(Mutex::new(
            PatchFsEngine::open_duckdb(PatchFsConfig::new(tmp.path().join("wat-epoch")))
                .expect("open pfs"),
        ));
        let redactor = crate::secrets::SecretVault::empty("default")
            .expect("vault")
            .redactor();
        let fixture = |pool: &WarmEnginePool, pfs, redactor| {
            let (_, module, slots) = pool.compile_or_get_dylink_main(&test_wasm).unwrap();
            DynamicCpythonGuest::instantiate_with_shared_patchfs(
                &pool.engine,
                &module,
                slots,
                pfs,
                "main",
                redactor,
                pool.policy,
                pool.dylink_modules.clone(),
                GuestSessionLimits::default(),
            )
            .unwrap()
        };
        let epoch_wat_guest = fixture(
            &WarmEnginePool::new().expect("epoch pool"),
            pfs_epoch,
            redactor.clone(),
        );
        assert!(!epoch_wat_guest.fuel_enabled());
        assert!(
            epoch_wat_guest
                .set_turn_fuel(1_000)
                .unwrap_err()
                .contains("epoch-only")
        );

        let fuel_pool =
            WarmEnginePool::new_with_fuel(EngineIsaPolicy::core_strict()).expect("fuel pool");
        let pfs_fuel = Arc::new(Mutex::new(
            PatchFsEngine::open_duckdb(PatchFsConfig::new(tmp.path().join("wat-fuel")))
                .expect("open pfs"),
        ));
        let fuel_guest = fixture(&fuel_pool, pfs_fuel, redactor);
        assert!(fuel_guest.fuel_enabled());

        let warm = fuel_guest.eval_cell(1, "6 * 7").unwrap();
        assert!(
            warm.ok && warm.value == 42,
            "warm fuel eval failed: {warm:?}"
        );
        assert!(
            warm.fuel_consumed > 0,
            "expected > 0 fuel_consumed on fuel-enabled turn"
        );

        fuel_guest.set_turn_fuel(10_000).unwrap();
        let oom_fuel = fuel_guest.eval_cell(2, "while True:\n    pass").unwrap();
        assert!(!oom_fuel.ok, "expected FuelExhausted");
        assert!(
            oom_fuel.summary.contains("FuelExhausted"),
            "expected FuelExhausted summary, got: {}",
            oom_fuel.summary
        );
        assert!(
            oom_fuel.fuel_consumed >= 9_900,
            "expected near-full fuel_consumed on FuelExhausted, got {}",
            oom_fuel.fuel_consumed
        );

        // Refuel and confirm Store rebuilt cleanly and total_fuel_consumed accumulated all 3 turns!
        fuel_guest.set_turn_fuel(1_000_000).unwrap();
        let recovered = fuel_guest.eval_cell(3, "10 + 5").unwrap();
        assert!(recovered.ok && recovered.value == 42);
        assert!(recovered.fuel_consumed > 0);
        let tel = fuel_guest.telemetry().unwrap();
        assert!(tel.fuel_enabled);
        assert_eq!(
            tel.total_fuel_consumed,
            warm.fuel_consumed + oom_fuel.fuel_consumed + recovered.fuel_consumed
        );
    }

    #[test]
    fn live_cpython_stdout_gt_16kib_preserved_and_4mib_sets_truncated_true() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "stdout-cap",
            GuestSessionLimits::default(),
        );
        assert_eq!(guest.max_output_bytes(), crate::DEFAULT_MAX_OUTPUT_BYTES);

        // 1. > 16 KiB (32 KiB) MUST be fully preserved (fixing the >16 KiB silent drop!).
        let out_32k = guest
            .eval_cell(
                1,
                "import sys\nsys.stdout.write('A' * 32768)\nsys.stdout.flush()",
            )
            .unwrap();
        assert!(out_32k.ok, "32 KiB eval failed: {out_32k:?}");
        assert_eq!(out_32k.stdout.len(), 32_768);
        assert!(!out_32k.truncated);

        // 2. > 4 MiB (5 MiB) MUST cap at 4 MiB and set truncated == true + telemetry().output_truncated == true!
        let out_5m = guest
            .eval_cell(
                2,
                "import sys\nchunk = 'B' * 65536\nfor _ in range(80):\n    sys.stdout.write(chunk)\nsys.stdout.flush()",
            )
            .unwrap();
        assert!(out_5m.ok, "5 MiB eval failed: {out_5m:?}");
        assert_eq!(out_5m.stdout.len(), crate::DEFAULT_MAX_OUTPUT_BYTES);
        assert!(out_5m.truncated);
        let tel = guest.telemetry().unwrap();
        assert!(tel.output_truncated);
    }

    #[test]
    fn live_cpython_stdlib_zip_erofs_and_shared_patchfs_rebind_ro_channel() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (shared_pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "erofs-shared",
            GuestSessionLimits::default(),
        );
        assert!(Arc::ptr_eq(&guest.patchfs(), &shared_pfs));

        // Guest attempting to overwrite, append, unlink, or rename /lib/python315.zip gets EROFS (30)!
        let erofs_res = guest
            .eval_cell(
                1,
                r#"
import errno, os, json
for op in (
    lambda: open('/lib/python315.zip', 'wb'),
    lambda: open('/lib/python315.zip', 'ab'),
    lambda: os.unlink('/lib/python315.zip'),
    lambda: os.rename('/lib/python315.zip', '/tmp/stolen.zip'),
):
    try:
        op()
        raise AssertionError('mutation unexpectedly succeeded')
    except OSError as exc:
        assert exc.errno == errno.EROFS, f'expected EROFS(30), got {exc.errno}'
with open('/work/from_guest.txt', 'w') as fh:
    fh.write('SHARED_OK')
json.dumps({'ok': True})
"#,
            )
            .unwrap();
        assert!(erofs_res.ok, "EROFS check failed: {erofs_res:?}");

        // Fork ReadOnly branch on the SINGLE shared PatchFsEngine and rebind guest live!
        let main_id = guest.channel_id();
        {
            let mut pfs = lock_unpoisoned(&shared_pfs);
            pfs.fork_channel(main_id, "ro-branch", parru_os::AccessMode::ReadOnly)
                .unwrap();
        }
        guest.rebind_channel_by_name("ro-branch").unwrap();
        assert_eq!(guest.active_channel_name(), "ro-branch");

        let ro_res = guest
            .eval_cell(
                2,
                r#"
import errno
assert open('/work/from_guest.txt').read() == 'SHARED_OK'
try:
    open('/work/from_guest.txt', 'w').write('BAD')
    raise AssertionError('write on ReadOnly channel succeeded')
except OSError as exc:
    assert exc.errno == errno.EROFS, f'expected EROFS on RO channel, got {exc.errno}'
'RO_BRANCH_OK'
"#,
            )
            .unwrap();
        assert!(ro_res.ok, "RO branch check failed: {ro_res:?}");
        assert!(ro_res.summary.contains("RO_BRANCH_OK"));
    }

    #[test]
    fn live_cpython_telemetry_live_linear_memory_and_sec08_unsigned_dlopen_denied() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "telemetry-sec08",
            GuestSessionLimits::default(),
        );

        let r1 = guest
            .eval_cell(1, "x = [i for i in range(1000)]; len(x)")
            .unwrap();
        assert!(r1.ok && r1.value == 1000);

        let tel = guest.telemetry().unwrap();
        assert!(
            tel.linear_memory_bytes >= 32 * 1024 * 1024,
            "expected live Wasm linear_memory_bytes from memory.data_size (>= 32 MiB), got {}",
            tel.linear_memory_bytes
        );
        assert_eq!(
            tel.linear_memory_limit_bytes,
            crate::DEFAULT_LINEAR_MEMORY_LIMIT_BYTES as u64
        );
        assert!(tel.peak_linear_memory_bytes >= tel.linear_memory_bytes);
        assert!(!tel.fuel_enabled);
        assert_eq!(tel.turn_timeout_ms, crate::DEFAULT_TURN_TIMEOUT_MS);

        // Live Wasmtime ResourceLimiter stops Python allocations exceeding a custom ceiling with MemoryError!
        let ceiling = (tel.linear_memory_bytes as usize) + 8 * 1024 * 1024;
        guest.set_memory_limit_bytes(ceiling).unwrap();
        let oom_res = guest
            .eval_cell(
                2,
                r#"
res = 'UNEXPECTED'
try:
    _big = bytearray(32 * 1024 * 1024)
    raise AssertionError('32 MiB allocation exceeded ResourceLimiter ceiling')
except MemoryError:
    res = 'MEMORY_ERROR_CAUGHT'
res
"#,
            )
            .unwrap();
        assert!(
            oom_res.ok,
            "ResourceLimiter MemoryError check failed: {oom_res:?}"
        );
        assert!(
            oom_res.summary.contains("MEMORY_ERROR_CAUGHT"),
            "expected MEMORY_ERROR_CAUGHT, got: {oom_res:?}"
        );

        // SEC-08: Guest-authored unsigned .wasm in PatchFS is DENIED by ctypes.CDLL by default!
        guest
            .write_workspace_file(
                "/work/unsigned_guest.wasm",
                &wat::parse_str("(module (memory i64 1))").unwrap(),
            )
            .unwrap();
        let dl_res = guest
            .eval_cell(
                3,
                r#"
import ctypes
try:
    ctypes.CDLL('/work/unsigned_guest.wasm')
    raise AssertionError('unsigned dlopen should have failed by default')
except OSError as exc:
    assert 'SEC-08' in str(exc) or 'disabled by default' in str(exc), str(exc)
'SEC08_DENIED_OK'
"#,
            )
            .unwrap();
        assert!(dl_res.ok, "SEC-08 guest check failed: {dl_res:?}");
        assert!(dl_res.summary.contains("SEC08_DENIED_OK"));
    }

    #[test]
    fn live_gate2a_memory_backing_16gib_default_and_gt_4gib_wasm64_allocation() {
        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        assert_eq!(
            pool.backing_capacity_bytes(),
            16 * 1024 * 1024 * 1024,
            "default WarmEnginePool backing capacity must be 16 GiB"
        );
        // Custom backing validation: 0 bytes fails closed, 8 GiB succeeds.
        assert!(
            WarmEnginePool::new_with_backing(EngineIsaPolicy::core_strict(), false, Some(0))
                .is_err()
        );
        let custom_pool = WarmEnginePool::new_with_backing(
            EngineIsaPolicy::core_strict(),
            false,
            Some(8 * 1024 * 1024 * 1024),
        )
        .expect("8 GiB backing pool");
        assert_eq!(custom_pool.backing_capacity_bytes(), 8 * 1024 * 1024 * 1024);
        drop(custom_pool);

        // Live Wasm64 guest with explicit 5 GiB memory limit allocates past the 4 GiB boundary!
        let tmp = tempfile::tempdir().expect("tempdir");
        let five_gib = 5usize * 1024 * 1024 * 1024;
        let four_gib = 4u64 * 1024 * 1024 * 1024;
        let (_pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "gt-4gib-wasm64",
            GuestSessionLimits::default().with_memory_limit_bytes(five_gib),
        );

        let res = guest
            .eval_cell(
                1,
                r#"
# Allocate 17 x 256 MiB = 4.25 GiB inside Wasm64 linear memory (> 4 GiB boundary).
chunks = []
for i in range(17):
    b = bytearray(256 * 1024 * 1024)
    b[0] = (i + 1) & 0xFF
    b[-1] = (i + 7) & 0xFF
    chunks.append(b)
assert len(chunks) == 17
assert chunks[0][0] == 1 and chunks[16][0] == 17 and chunks[16][-1] == 23
# Attempting another 1.5 GiB must exceed the 5 GiB Store ceiling and raise MemoryError!
oom_caught = False
try:
    _over = bytearray(1536 * 1024 * 1024)
except MemoryError:
    oom_caught = True
assert oom_caught, "expected MemoryError above 5 GiB ceiling"
'GT_4GIB_WASM64_OK'
"#,
            )
            .unwrap();
        assert!(res.ok, ">4 GiB Wasm64 live test failed: {res:?}");
        assert!(res.summary.contains("GT_4GIB_WASM64_OK"));

        let tel = guest.telemetry().unwrap();
        assert!(
            tel.linear_memory_bytes > four_gib,
            "expected live Wasm64 linear_memory_bytes > 4 GiB ({four_gib}), got {}",
            tel.linear_memory_bytes
        );
        assert_eq!(tel.linear_memory_limit_bytes, five_gib as u64);
        assert!(tel.peak_linear_memory_bytes > four_gib);

        // Explicitly drop guest immediately so the >4 GiB mapping is unmapped right away.
        drop(guest);
    }

    #[test]
    fn live_gate2a_truncated_cell_count_acl_snapshots_host_fn_and_permissions() {
        use crate::cpython_guest::{
            HOST_FUNCTION_RESERVED_EXE, HostFunctionHandler, default_guest_fs_acl,
        };
        use crate::net_http::{HttpApprovalDecision, StaticMemoryCredentialProvider};
        use crate::test_transport::Listener as TcpListener;
        use crate::uv_env::ParruEnvToml;
        use parru_os::patchfs::{PatchFsAclRule, PathAccessMode};
        use std::io::{Read as _, Write as _};

        let Some((wasm, stdlib)) = live_cpython_artifacts() else {
            return;
        };
        let pool = shared_live_epoch_pool();
        let tmp = tempfile::tempdir().expect("tempdir");
        let (pfs, guest) = open_live_guest(
            pool,
            &wasm,
            &stdlib,
            &tmp,
            "gate2a-live",
            GuestSessionLimits::default().with_max_output_bytes(1024),
        );

        // 1. truncated_cell_count: monotonic across truncated cells, unchanged on small/empty/comment cells, preserved on reset_state().
        assert_eq!(guest.telemetry().unwrap().truncated_cell_count, 0);
        let c1 = guest.eval_cell(1, "print('A' * 4096)").unwrap();
        assert!(c1.ok && c1.truncated);
        let t1 = guest.telemetry().unwrap();
        assert!(t1.output_truncated);
        assert_eq!(t1.truncated_cell_count, 1);

        for (cid, src) in [(2, ""), (3, "# comment only\n"), (4, "print('small')")] {
            let r = guest.eval_cell(cid, src).unwrap();
            assert!(r.ok && !r.truncated, "cell {cid} unexpectedly truncated");
            let t = guest.telemetry().unwrap();
            assert!(!t.output_truncated);
            assert_eq!(t.truncated_cell_count, 1);
        }

        let c5 = guest.eval_cell(5, "print('B' * 4096)").unwrap();
        assert!(c5.ok && c5.truncated);
        let t5 = guest.telemetry().unwrap();
        assert!(t5.output_truncated);
        assert_eq!(t5.truncated_cell_count, 2);

        guest.reset_state(true).unwrap();
        let t_reset = guest.telemetry().unwrap();
        assert!(!t_reset.output_truncated);
        assert_eq!(t_reset.truncated_cell_count, 2);

        // Restore generous output cap for remaining checks.
        guest.set_max_output_bytes(crate::DEFAULT_MAX_OUTPUT_BYTES);

        // 2. PatchFsPathAcl + host-side staging + snapshots + unapply_change!
        guest
            .write_workspace_file("/inputs/data.csv", b"col\n10\n")
            .unwrap();
        guest
            .write_workspace_file("/work/notes.txt", b"v1")
            .unwrap();
        guest
            .write_workspace_file("/work/hidden/secret.txt", b"top-secret")
            .unwrap();

        let acl = default_guest_fs_acl()
            .with_rule(PatchFsAclRule::glob("/work/hidden/**", PathAccessMode::Deny).unwrap())
            .unwrap();
        guest.set_fs_acl(acl);

        let acl_res = guest
            .eval_cell(
                6,
                r#"
import errno, os, subprocess
assert open('/inputs/data.csv').read() == 'col\n10\n'
for p in ('/inputs/data.csv', '/inputs/new.csv', '/lib/evil.py'):
    try:
        open(p, 'w').write('x')
        raise AssertionError(f'{p} unexpectedly writable')
    except OSError as exc:
        assert exc.errno == errno.EROFS, (p, exc)
try:
    open('/work/hidden/secret.txt', 'r').read()
    raise AssertionError('/work/hidden/secret.txt unexpectedly readable')
except OSError as exc:
    assert exc.errno == errno.EACCES, exc
work_entries = os.listdir('/work')
assert 'notes.txt' in work_entries and 'hidden' not in work_entries, work_entries
rm_res = subprocess.run(['rm', '/inputs/data.csv'], capture_output=True, text=True)
assert rm_res.returncode != 0 and 'EROFS' in rm_res.stderr, rm_res
open('/work/notes.txt', 'w').write('v2-guest')
'ACL_LIVE_OK'
"#,
            )
            .unwrap();
        assert!(acl_res.ok, "live ACL check failed: {acl_res:?}");
        assert!(acl_res.summary.contains("ACL_LIVE_OK"));

        let snap = guest
            .create_snapshot(None, Some("after-v2".to_owned()))
            .unwrap();
        // Mutate both /work/notes.txt and /inputs/data.csv via host.
        let ch_id = guest.channel_id();
        let c_v3 = {
            let mut eng = pfs.lock().unwrap();
            let bp = parru_os::patchfs::decode_byte_path(b"work/notes.txt").unwrap();
            eng.upsert_path(
                ch_id,
                &bp,
                b"v3-host",
                parru_os::patchfs::ChangeMetadata::default(),
                &parru_os::CancellationToken::default(),
            )
            .unwrap()
        };
        guest
            .write_workspace_file("/inputs/data.csv", b"col\n99\n")
            .unwrap();

        // unapply_change reverts v3-host back to v2-guest!
        let unapplied = guest.unapply_change(None, c_v3.id).unwrap();
        assert_eq!(unapplied.change_id, c_v3.id);
        assert_eq!(
            guest.read_workspace_file("/work/notes.txt").unwrap(),
            b"v2-guest"
        );

        // Mutate /work again, then restore_snapshot(include_inputs=false) restores /work and preserves /inputs v2!
        guest
            .write_workspace_file("/work/notes.txt", b"v4-dirty")
            .unwrap();
        let rep1 = guest
            .restore_snapshot(None, &snap.snapshot_uuid.to_string(), false)
            .unwrap();
        assert!(!rep1.include_inputs);
        assert_eq!(
            guest.read_workspace_file("/work/notes.txt").unwrap(),
            b"v2-guest"
        );
        assert_eq!(
            guest.read_workspace_file("/inputs/data.csv").unwrap(),
            b"col\n99\n"
        );

        // Host-only restore_snapshot(include_inputs=true) restores /inputs too!
        let rep2 = guest
            .restore_snapshot(None, &snap.snapshot_uuid.to_string(), true)
            .unwrap();
        assert!(rep2.include_inputs);
        assert_eq!(
            guest.read_workspace_file("/inputs/data.csv").unwrap(),
            b"col\n10\n"
        );

        // 3. Kernel Components deny the legacy reserved executable and use typed callbacks.
        let denied_fn = guest
            .eval_cell(
                7,
                &format!(
                    r#"
import _parru_l4, json
blocked = False
try:
    _parru_l4.child_spawn(json.dumps(['{HOST_FUNCTION_RESERVED_EXE}', 'add']), '/', '{{}}', '[]')
except (PermissionError, OSError):
    blocked = True
assert blocked, 'expected PermissionError/OSError when no host function handler registered'
'HOST_FN_DEFAULT_DENIED_OK'
"#
                ),
            )
            .unwrap();
        assert!(denied_fn.ok, "host fn default deny failed: {denied_fn:?}");

        let handler: HostFunctionHandler = Arc::new(|name, payload| {
            let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
            if name == "add" {
                let a = v["a"].as_i64().unwrap_or(0);
                let b = v["b"].as_i64().unwrap_or(0);
                Ok(serde_json::json!({"sum": a + b}).to_string())
            } else {
                Err(format!("unknown fn {name}"))
            }
        });
        guest
            .set_host_function_handler_with_names(handler.clone(), ["add".to_owned()])
            .unwrap();

        use crate::wit_codec::{WitCodecLimits, WitValue, decode_wit_value, encode_wit_value};
        let callback: crate::cpython_guest::WitCallbackHandler = Arc::new(move |name, request| {
            let handler = handler.clone();
            Box::pin(async move {
                let limits = WitCodecLimits::live_callback();
                let WitValue::String(ref payload) =
                    decode_wit_value(&request, &limits).map_err(|e| e.to_string())?
                else {
                    return Err("invalid: expected JSON text".into());
                };
                let response = handler(&name, payload)?;
                encode_wit_value(&WitValue::String(response), &limits).map_err(|e| e.to_string())
            })
        });
        guest
            .set_wit_callback_handler(vec!["add".into()], Some(callback.clone()))
            .unwrap();
        guest
            .register_host_resource("calculator".into(), vec!["add".into()], callback)
            .unwrap();
        let fn_ok = guest
            .eval_cell(
                8,
                r#"
import _parru_l4 as l4, json
from parru.wit_codec import encode, decode
req = encode(json.dumps({'a': 19, 'b': 23}))
assert json.loads(decode(l4.host_callback_invoke('add', req))) == {'sum': 42}
obj = l4.host_object_acquire('calculator')
assert json.loads(decode(l4.host_object_call_method(obj, 'add', req))) == {'sum': 42}
l4.host_object_close(obj)
try:
    l4.host_callback_invoke('delete_all', req)
    raise AssertionError('unlisted host function must fail closed')
except PermissionError:
    pass
'HOST_FN_LIVE_OK'
"#,
            )
            .unwrap();
        assert!(guest.unregister_host_resource("calculator").unwrap());
        assert!(fn_ok.ok, "live host fn check failed: {fn_ok:?}");
        assert!(fn_ok.summary.contains("HOST_FN_LIVE_OK"));

        // 4. Declarative parru.toml HttpRule + credential provider + approval callback + extra_redactor + describe_permissions!
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let secret_token = "sk-gate2a-loopback-secret-774411";
        let server_secret = secret_token.to_owned();
        let srv_join = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                let body = if req_text.contains(&format!("Authorization: Bearer {server_secret}")) {
                    format!("{{\"authed\":true,\"echo\":\"{server_secret}\"}}")
                } else {
                    "{\"authed\":false}".to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let toml_text = format!(
            r#"
[http_policy]
allow_http_plaintext = true
allow_loopback = true

[[http_rules]]
hosts = ["127.0.0.1:{port}"]
methods = ["GET"]
path_prefixes = ["/v1/"]
approval = "prompt"
inject_headers = [{{ header = "Authorization", secret_ref = "API_KEY", template = "Bearer {{secret}}" }}]
"#
        );
        let env_cfg = ParruEnvToml::parse_str(&toml_text, tmp.path().to_path_buf(), None).unwrap();
        guest.apply_env_toml(&env_cfg).unwrap();
        let mem_creds =
            Arc::new(StaticMemoryCredentialProvider::new().with_secret("API_KEY", secret_token));
        guest.register_http_credential_provider(mem_creds).unwrap();
        let approval_hits = Arc::new(AtomicU64::new(0));
        let approval_hits_clone = Arc::clone(&approval_hits);
        guest.set_http_approval_callback(Arc::new(move |req| {
            approval_hits_clone.fetch_add(1, Ordering::SeqCst);
            if req.path.starts_with("/v1/ok") {
                HttpApprovalDecision::Allow
            } else {
                HttpApprovalDecision::DenyWithReason("denied-by-callback".to_owned())
            }
        }));

        let http_res = guest
            .eval_cell(
                9,
                &format!(
                    r#"
import json, urllib.request
resp = urllib.request.urlopen('http://127.0.0.1:{port}/v1/ok').read().decode()
print('HTTP_RESP:', resp)
data = json.loads(resp)
assert data['authed'] is True, data
assert '{secret_token}' not in resp, resp
# Also test approval callback denial on /v1/blocked
denied = False
try:
    urllib.request.urlopen('http://127.0.0.1:{port}/v1/blocked')
except Exception:
    denied = True
assert denied
'HTTP_GATE2A_OK'
"#
                ),
            )
            .unwrap();
        let _ = srv_join.join();
        assert!(http_res.ok, "live HTTP Gate 2A test failed: {http_res:?}");
        assert!(http_res.summary.contains("HTTP_GATE2A_OK"));
        assert!(!http_res.stdout.contains(secret_token));
        assert!(approval_hits.load(Ordering::SeqCst) >= 2);
        assert!(guest.http_audit_log().len() >= 2);

        // 5. describe_permissions_json() exposes all structured capabilities with ZERO secrets!
        let perms_json = guest.describe_permissions_json();
        assert!(!perms_json.contains(secret_token));
        let perms: serde_json::Value = serde_json::from_str(&perms_json).unwrap();
        assert_eq!(perms["channel"], "main");
        assert_eq!(perms["filesystem"]["immutable_lib_readonly"], true);
        assert_eq!(perms["http"]["approval_callback_registered"], true);
        assert_eq!(
            perms["http"]["rules"][0]["inject_headers"][0]["secret_ref"],
            "API_KEY"
        );
        assert_eq!(perms["host_functions"][0], "add");
        assert_eq!(perms["host_function_handler_registered"], true);
        assert_eq!(
            perms["limits"]["backing_capacity_bytes"],
            16u64 * 1024 * 1024 * 1024
        );
    }
}
