//! Parru host runtime core (`#![forbid(unsafe_code)]`).
//!
//! Coordinates the non-POSIX Wasm64 / WASI 0.3.3 execution engine,
//! [`parru_vm_alloc::MemoryProvider`], dual-gated Wasm ISA policy,
//! [`secrets`], [`warm_session`], and [`host`].

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use std::{error::Error as StdError, fmt, sync::Arc, time::Duration};

use wasmtime::Config;
#[cfg(test)]
use wasmtime::Trap;

pub use parru_vm_alloc::{MemoryBackingConfig, MemoryBackingStats, MemoryProvider};

pub mod artifact_cdn;
pub mod cli;
pub mod component_reflect;
pub mod cpython_guest;
pub mod dylink_guest;
pub mod net_grpc;
pub mod net_http;
pub mod net_tls;
#[cfg(all(test, feature = "local-ipc-fixtures"))]
mod test_transport;
#[cfg(all(test, not(feature = "local-ipc-fixtures")))]
mod test_transport {
    pub(crate) use std::net::{TcpListener as Listener, TcpStream as Stream};
}
pub mod component;
pub mod host;
pub mod parrud;
pub mod parrud_pqc;
pub mod patchfs_cli;
pub mod secrets;
pub mod uv_bootstrap;
pub mod uv_env;
pub mod virtual_pty;
pub mod warm_pool;
pub mod warm_session;
pub(crate) mod wit_bindings;
pub mod wit_codec;

/// Maximum UTF-8 source size accepted by the production file CLI.
pub const MAX_SCRIPT_SOURCE_BYTES: usize = 1024 * 1024;

/// Default WebAssembly linear-memory page size (64 KiB).
pub const WASM_PAGE_BYTES: usize = 64 * 1024;

/// Default per-session Wasm64 linear-memory ceiling (`512 MiB`, caller-overridable).
pub const DEFAULT_LINEAR_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;

/// Automatic per-session Wasm64 linear-memory ceiling (`2 GiB`) when scientific
/// bundles (`numpy`, `scipy`, `polars`, `pandas`, `pyarrow`, `blas_lapack`, etc.)
/// are linked, unless the caller explicitly pinned a custom `memory_limit_bytes`.
pub const DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Default automatic per-turn wall-clock watchdog timeout (`120_000 ms` = `120 s`;
/// `None` / `Some(0)` disables automatic timeout).
pub const DEFAULT_TURN_TIMEOUT_MS: u64 = 120_000;

/// Default per-turn combined stdout + stderr output cap (`4 MiB`, caller-overridable).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Per-session WebAssembly ISA policy for Parru engines.
///
/// - WasmGC (`wasm_gc`, `wasm_component_model_gc`, `wasm_function_references`),
///   Wasm exceptions (`wasm_exceptions`), and `relaxed-simd` (`wasm_relaxed_simd`)
///   are **unconditionally disabled**.
/// - Fixed-width portable SIMD (`v128` / `wasm_simd`) is **disabled by default**
///   and may be enabled only when **both** this host policy flag and the bundle
///   manifest tag (`isa_extensions: ["simd128"]`) explicitly opt in.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EngineIsaPolicy {
    pub allow_scientific_v128: bool,
}

impl EngineIsaPolicy {
    pub const fn core_strict() -> Self {
        Self {
            allow_scientific_v128: false,
        }
    }

    pub const fn scientific_bundle_opt_in() -> Self {
        Self {
            allow_scientific_v128: true,
        }
    }
}

/// Build the default strict Wasmtime [`Config`] (`allow_scientific_v128 = false`)
/// backed by [`MemoryProvider`].
pub fn engine_config() -> Config {
    engine_config_with_policy(EngineIsaPolicy::core_strict())
}

/// Build a Wasmtime [`Config`] enforcing Parru's Wasm64 non-POSIX ISA
/// gates under the provided [`EngineIsaPolicy`] (fuel enabled for callers
/// needing deterministic step accounting).
pub fn engine_config_with_policy(policy: EngineIsaPolicy) -> Config {
    let mut config = engine_features_with_fuel(policy, true);
    Arc::new(MemoryProvider::new(MemoryBackingConfig::default())).configure(&mut config);
    config
}

/// Build a Wasmtime [`Config`] enforcing Parru's Wasm64 non-POSIX ISA gates
/// with deterministic fuel metering explicitly enabled (`consume_fuel(true)`),
/// backed by [`MemoryProvider`].
///
/// Epoch-only interruption ([`engine_config_epoch_only`]) remains the fast
/// default for [`warm_pool::WarmEnginePool`]; use this config (or
/// [`warm_pool::WarmEnginePool::new_with_fuel`]) when deterministic per-turn
/// instruction step budgets via `set_turn_fuel(...)` are required.
pub fn engine_config_with_fuel(policy: EngineIsaPolicy) -> Config {
    engine_config_with_policy(policy)
}

/// Build a Wasmtime [`Config`] enforcing Parru's Wasm64 non-POSIX ISA gates
/// with explicit `consume_fuel` and [`MemoryBackingConfig`] controls.
///
/// Validates `backing` via [`MemoryBackingConfig::validate`] before configuring
/// [`MemoryProvider`]. Callers passing `MemoryBackingConfig::default()` get the
/// `16 GiB` virtual backing ceiling (zero physical RSS until touched), enabling
/// per-session `memory_limit_bytes > 4 GiB` cleanly.
pub fn engine_config_with_backing(
    policy: EngineIsaPolicy,
    consume_fuel: bool,
    backing: MemoryBackingConfig,
) -> Result<Config, String> {
    backing.validate().map_err(|e| {
        format!(
            "invalid MemoryBackingConfig ({} bytes): {e}",
            backing.capacity_bytes
        )
    })?;
    let mut config = engine_features_with_fuel(policy, consume_fuel);
    Arc::new(MemoryProvider::new(backing)).configure(&mut config);
    Ok(config)
}

/// Build a Wasmtime [`Config`] enforcing Parru's Wasm64 non-POSIX ISA
/// gates using epoch-only interruption (`consume_fuel(false)`). Avoids per-block
/// fuel instrumentation overhead inside CPython and BLAS/LAPACK loops while
/// preserving instant cancellation via `engine.increment_epoch()`.
pub fn engine_config_epoch_only(policy: EngineIsaPolicy) -> Config {
    let mut config = engine_features_with_fuel(policy, false);
    Arc::new(MemoryProvider::new(MemoryBackingConfig::default())).configure(&mut config);
    config
}

fn configure_safe_disk_cache(config: &mut Config) {
    if matches!(
        std::env::var("PARRU_WASMTIME_CACHE").as_deref(),
        Ok("0") | Ok("false") | Ok("off") | Ok("no")
    ) {
        return;
    }
    let cache_dir = std::env::var_os("PARRU_WASMTIME_CACHE_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(|p| std::path::PathBuf::from(p).join("parru").join("wasmtime"))
        })
        .or_else(|| {
            std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|p| {
                std::path::PathBuf::from(p)
                    .join(".cache")
                    .join("parru")
                    .join("wasmtime")
            })
        });
    let Some(dir) = cache_dir else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let mut cache_cfg = wasmtime::CacheConfig::default();
    cache_cfg.with_directory(&dir);
    if let Ok(cache) = wasmtime::Cache::new(cache_cfg) {
        config.cache(Some(cache));
    }
}

fn engine_features_with_fuel(policy: EngineIsaPolicy, consume_fuel: bool) -> Config {
    let mut config = Config::new();
    config
        .wasm_component_model(true)
        .wasm_memory64(true)
        .wasm_component_model_memory64(true)
        .wasm_component_model_async(true)
        .wasm_component_model_more_async_builtins(true)
        .wasm_component_model_async_stackful(true)
        .wasm_component_model_threading(true)
        .concurrency_support(true)
        .wasm_gc(false)
        .wasm_component_model_gc(false)
        // `wasm_function_references` and `wasm_exceptions` are only compiled when
        // Wasmtime's `gc` feature is enabled; leaving `gc` off disables both at compile time.
        .wasm_relaxed_simd(false)
        .wasm_simd(policy.allow_scientific_v128)
        .wasm_tail_call(true)
        .wasm_wide_arithmetic(true)
        .cranelift_opt_level(wasmtime::OptLevel::Speed)
        .consume_fuel(consume_fuel)
        .epoch_interruption(true)
        .max_wasm_stack(1_536 * 1024);
    configure_safe_disk_cache(&mut config);
    config
}

/// Source, guest metadata, and input are separate from host authority.
pub struct RunRequest {
    pub source: String,
    pub filename: String,
    pub arguments: Vec<String>,
    pub stdin: Vec<u8>,
}

/// Cancellation is observed by the run supervisor; committed writes persist.
#[derive(Clone)]
pub struct RunCancellation(tokio::sync::watch::Sender<bool>);

impl Default for RunCancellation {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }
}

impl RunCancellation {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    #[allow(dead_code)]
    async fn cancelled(&self) {
        let mut receiver = self.0.subscribe();
        loop {
            if *receiver.borrow_and_update() {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct RunLimits {
    /// Aggregate linear-memory ceiling for the whole Store, not per memory.
    pub memory_bytes_total: usize,
    pub wall_time: Duration,
    pub fuel: u64,
    pub fuel_yield_interval: u64,
    pub output_bytes_total: usize,
    pub max_instances: usize,
    pub max_memories: usize,
    pub max_tables: usize,
    pub max_table_elements: usize,
    /// Maximum live resources in the host-owned WASI `ResourceTable`.
    pub max_host_resources: usize,
    /// Maximum live entries in Wasmtime's Component Model Async resource table.
    pub max_component_async_resources: usize,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            memory_bytes_total: DEFAULT_LINEAR_MEMORY_LIMIT_BYTES,
            wall_time: Duration::from_millis(DEFAULT_TURN_TIMEOUT_MS),
            fuel: 2_000_000_000,
            fuel_yield_interval: 100_000,
            output_bytes_total: DEFAULT_MAX_OUTPUT_BYTES,
            max_instances: 64,
            max_memories: 4,
            max_tables: 8,
            max_table_elements: 100_000,
            max_host_resources: 1_024,
            max_component_async_resources: 1_024,
        }
    }
}

impl RunLimits {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.memory_bytes_total < WASM_PAGE_BYTES {
            return Err("memory limit must be at least one WebAssembly page");
        }
        if self.wall_time.is_zero() {
            return Err("wall-time limit must be non-zero");
        }
        if self.fuel_yield_interval == 0 {
            return Err("fuel yield interval must be non-zero");
        }
        if self.max_instances == 0
            || self.max_memories == 0
            || self.max_tables == 0
            || self.max_table_elements == 0
            || self.max_host_resources == 0
            || self.max_component_async_resources == 0
        {
            return Err("store object limits must be non-zero");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapturedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CapturedOutput {
    pub fn total_bytes(&self) -> usize {
        self.stdout.len().saturating_add(self.stderr.len())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunResult {
    pub output: CapturedOutput,
    pub fuel_consumed: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunFailureKind {
    InvalidLimits,
    InvalidScript,
    MemoryLimitExceeded,
    WallTimeExceeded,
    Cancelled,
    FuelExhausted,
    OutputLimitExceeded,
    ComponentResourceLimitExceeded,
    GuestReturnedFailure,
    Runtime,
}

#[derive(Debug)]
pub struct RunFailure {
    pub kind: RunFailureKind,
    pub output: CapturedOutput,
    pub fuel_consumed: u64,
    detail: Option<String>,
    source: Option<wasmtime::Error>,
}

impl RunFailure {
    pub fn classified(kind: RunFailureKind, output: CapturedOutput, fuel_consumed: u64) -> Self {
        Self {
            kind,
            output,
            fuel_consumed,
            detail: None,
            source: None,
        }
    }

    pub fn invalid_limits(detail: &'static str) -> Self {
        Self {
            kind: RunFailureKind::InvalidLimits,
            output: CapturedOutput::default(),
            fuel_consumed: 0,
            detail: Some(detail.to_owned()),
            source: None,
        }
    }

    pub fn invalid_script(detail: impl Into<String>) -> Self {
        Self {
            kind: RunFailureKind::InvalidScript,
            output: CapturedOutput::default(),
            fuel_consumed: 0,
            detail: Some(detail.into()),
            source: None,
        }
    }

    pub fn runtime(error: wasmtime::Error, output: CapturedOutput, fuel_consumed: u64) -> Self {
        Self {
            kind: RunFailureKind::Runtime,
            output,
            fuel_consumed,
            detail: None,
            source: Some(error),
        }
    }
}

impl fmt::Display for RunFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self.kind {
            RunFailureKind::InvalidLimits => "invalid execution limits",
            RunFailureKind::InvalidScript => "invalid Python script request",
            RunFailureKind::MemoryLimitExceeded => "guest memory limit exceeded",
            RunFailureKind::WallTimeExceeded => "guest wall-time limit exceeded",
            RunFailureKind::Cancelled => "guest execution cancelled",
            RunFailureKind::FuelExhausted => "guest fuel budget exhausted",
            RunFailureKind::OutputLimitExceeded => "guest output limit exceeded",
            RunFailureKind::ComponentResourceLimitExceeded => {
                "guest component resource limit exceeded"
            }
            RunFailureKind::GuestReturnedFailure => "guest returned a failure status",
            RunFailureKind::Runtime => "Wasmtime execution failed",
        };
        formatter.write_str(message)?;
        if let Some(detail) = &self.detail {
            write!(formatter, ": {detail}")?;
        }
        if let Some(source) = &self.source {
            write!(formatter, ": {source}")?;
        }
        Ok(())
    }
}

impl StdError for RunFailure {}

#[cfg(test)]
pub(crate) fn is_trap(error: &wasmtime::Error, expected: Trap) -> bool {
    error
        .downcast_ref::<Trap>()
        .is_some_and(|actual| *actual == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::{Engine, Module};

    #[test]
    fn isa_policy_allows_scalar_wasm64_in_both_modes() {
        let wasm = wat::parse_str(
            r#"(module
                (memory i64 1)
                (func (export "add") (param i64 i64) (result i64)
                    local.get 0
                    local.get 1
                    i64.add)
            )"#,
        )
        .unwrap();

        let strict_engine = Engine::new(&engine_config()).unwrap();
        assert!(Module::new(&strict_engine, &wasm).is_ok());

        let opt_in_engine = Engine::new(&engine_config_with_policy(
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ))
        .unwrap();
        assert!(Module::new(&opt_in_engine, &wasm).is_ok());
    }

    #[test]
    fn isa_policy_rejects_wasmgc_in_both_modes() {
        let wasm = wat::parse_str(
            r#"(module
                (type $pair (struct (field i32) (field i32)))
                (func (export "mk") (result (ref $pair))
                    i32.const 1
                    i32.const 2
                    struct.new $pair)
            )"#,
        )
        .unwrap();

        let strict_engine = Engine::new(&engine_config()).unwrap();
        assert!(Module::new(&strict_engine, &wasm).is_err());

        let opt_in_engine = Engine::new(&engine_config_with_policy(
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ))
        .unwrap();
        assert!(Module::new(&opt_in_engine, &wasm).is_err());
    }

    #[test]
    fn isa_policy_rejects_i31_gc_backdoor_in_both_modes() {
        let strict_engine = Engine::new(&engine_config()).unwrap();
        let opt_in_engine = Engine::new(&engine_config_with_policy(
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ))
        .unwrap();
        for snippet in [
            "(module (func (drop (ref.i31 (i32.const 0)))))",
            "(module (func (result i32) unreachable i31.get_s))",
            "(module (func (result i32) unreachable i31.get_u))",
        ] {
            let wasm = wat::parse_str(snippet).unwrap();
            assert!(
                Module::new(&strict_engine, &wasm).is_err(),
                "strict engine must reject i31 GC backdoor: {snippet}"
            );
            assert!(
                Module::new(&opt_in_engine, &wasm).is_err(),
                "opt-in engine must reject i31 GC backdoor: {snippet}"
            );
        }
    }

    #[test]
    fn isa_policy_gates_fixed_v128_on_host_opt_in() {
        let wasm = wat::parse_str(
            r#"(module
                (memory i64 1)
                (func (export "splat") (param i32) (result v128)
                    local.get 0
                    i32x4.splat)
            )"#,
        )
        .unwrap();

        let strict_engine = Engine::new(&engine_config()).unwrap();
        assert!(
            Module::new(&strict_engine, &wasm).is_err(),
            "core strict engine must reject fixed-width v128"
        );

        let opt_in_engine = Engine::new(&engine_config_with_policy(
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ))
        .unwrap();
        assert!(
            Module::new(&opt_in_engine, &wasm).is_ok(),
            "scientific opt-in engine must allow portable fixed-width v128"
        );
    }

    #[test]
    fn isa_policy_rejects_relaxed_simd_in_both_modes() {
        let wasm = wat::parse_str(
            r#"(module
                (memory i64 1)
                (func (export "madd") (param v128 v128 v128) (result v128)
                    local.get 0
                    local.get 1
                    local.get 2
                    f32x4.relaxed_madd)
            )"#,
        )
        .unwrap();

        let strict_engine = Engine::new(&engine_config()).unwrap();
        assert!(Module::new(&strict_engine, &wasm).is_err());

        let opt_in_engine = Engine::new(&engine_config_with_policy(
            EngineIsaPolicy::scientific_bundle_opt_in(),
        ))
        .unwrap();
        assert!(Module::new(&opt_in_engine, &wasm).is_err());
    }

    #[test]
    fn engine_config_with_fuel_enables_fuel_while_epoch_only_disables_it() {
        let fuel_engine = Engine::new(&engine_config_with_fuel(EngineIsaPolicy::core_strict()))
            .expect("fuel engine");
        let mut fuel_store = wasmtime::Store::new(&fuel_engine, ());
        fuel_store
            .set_fuel(1_000)
            .expect("engine_config_with_fuel must allow set_fuel");
        assert_eq!(fuel_store.get_fuel().unwrap(), 1_000);

        let epoch_engine = Engine::new(&engine_config_epoch_only(EngineIsaPolicy::core_strict()))
            .expect("epoch-only engine");
        let epoch_store = wasmtime::Store::new(&epoch_engine, ());
        assert!(
            epoch_store.get_fuel().is_err(),
            "engine_config_epoch_only must keep consume_fuel=false"
        );
    }

    #[test]
    fn run_limits_defaults_match_data_science_ceilings() {
        let defaults = RunLimits::default();
        assert_eq!(defaults.memory_bytes_total, 512 * 1024 * 1024);
        assert_eq!(defaults.wall_time, Duration::from_secs(120));
        assert_eq!(defaults.output_bytes_total, 4 * 1024 * 1024);
        assert_eq!(
            DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES,
            2 * 1024 * 1024 * 1024
        );
        assert!(defaults.validate().is_ok());
    }
}
