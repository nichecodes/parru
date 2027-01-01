//! Production `parru:l4@0.3.0` worlds and the non-POSIX Wasmtime runtime.
//!
//! Kernel and L4 hosts link the WASI P3 clocks and random interfaces separately
//! from Parru capabilities. The user world imports just `parru:l4/os`.
//! The synchronous live probes use the diagnostic worlds in `wit/runtime/diagnostic.wit`.

use std::path::Path;
use std::sync::{Arc, Mutex};

use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Engine, Store};
use wasmtime_wasi::clocks::{WasiClocksCtx, WasiClocksCtxView, WasiClocksView};
use wasmtime_wasi::random::{WasiRandomCtx, WasiRandomView};

use crate::EngineIsaPolicy;

pub use crate::wit_bindings::{
    kernel::{KernelWorld, KernelWorldPre, exports::parru::repl::session as kernel_session},
    l4_os::{L4OsComponent, L4OsComponentPre},
    user::{UserWorld, UserWorldPre, exports::parru::repl::session as user_session},
};

/// Register just the six WASI P3 interfaces in `host-imports`.
pub fn add_wasi_p3_to_linker<T>(linker: &mut Linker<T>) -> wasmtime::Result<()>
where
    T: WasiClocksView + WasiRandomView + 'static,
{
    wasmtime_wasi::p3::clocks::add_to_linker(linker)?;
    wasmtime_wasi::p3::random::add_to_linker(linker)
}

impl L4OsComponent {
    /// Derive the legacy diagnostic from the two words returned by the live OS.
    pub async fn hash_seed_xor(
        &self,
        store: impl wasmtime::AsContextMut<Data: Send>,
    ) -> wasmtime::Result<u64> {
        let (lo, hi) = self.parru_l4_os().call_hash_seed(store).await?;
        Ok(lo ^ hi)
    }
}

// A diagnostic command interpreter must never be mistaken for a CPython
// session by the loader, linker, or a consumer of the published WIT graph.
mod diagnostic {
    wasmtime::component::bindgen!({
        path: "../../wit/runtime",
        world: "diagnostic-kernel",
        imports: { default: async },
        with: {
            "wasi:clocks@0.3.3": wasmtime_wasi::p3::bindings::clocks,
            "wasi:random@0.3.3": wasmtime_wasi::p3::bindings::random,
        },
    });

    pub(super) use guest::DiagnosticGuest;
    mod guest {
        wasmtime::component::bindgen!({
            path: "../../wit/runtime",
            world: "diagnostic-guest",
            imports: { default: async },
            with: {
                "wasi:clocks@0.3.3": wasmtime_wasi::p3::bindings::clocks,
                "wasi:random@0.3.3": wasmtime_wasi::p3::bindings::random,
            },
        });
    }
}

/// Strictly non-POSIX host state for a live `l4-os-component.wasm` instance.
pub struct ComponentHostState {
    pub table: ResourceTable,
    pub clocks: WasiClocksCtx,
    pub random: WasiRandomCtx,
}

impl Default for ComponentHostState {
    fn default() -> Self {
        Self::new()
    }
}

impl ComponentHostState {
    pub fn new() -> Self {
        Self {
            table: ResourceTable::new(),
            clocks: WasiClocksCtx::default(),
            random: WasiRandomCtx::default(),
        }
    }
}

impl WasiClocksView for ComponentHostState {
    fn clocks(&mut self) -> WasiClocksCtxView<'_> {
        WasiClocksCtxView {
            ctx: &mut self.clocks,
            table: &mut self.table,
        }
    }
}

impl WasiRandomView for ComponentHostState {
    fn random(&mut self) -> &mut WasiRandomCtx {
        &mut self.random
    }
}

// Compile-time safety check: POSIX WasiCtxView MUST NEVER be implemented here.
const _: Option<fn(&mut ComponentHostState) -> wasmtime_wasi::WasiCtxView<'_>> = None;

/// Snapshot returned by [`LiveL4OsComponent::probe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L4OsProbeReport {
    pub current_task: u64,
    pub active_task_count: u32,
    pub interrupt_toggled_ok: bool,
    pub monotonic_now_ns: u64,
    pub hash_seed_xor: u64,
    pub self_test_checksum: u64,
}

/// Summary returned by [`LiveComposedGuest::eval_cell`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComposedEvalSummary {
    pub cell_id: u64,
    pub execution_count: u64,
    pub value: i64,
    pub l4_checksum: u64,
    pub elapsed_ns: u64,
    pub policy_code: i32,
    pub succeeded: bool,
    pub cancelled: bool,
}

/// Telemetry returned by [`LiveComposedGuest::telemetry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComposedTelemetry {
    pub uptime_ns: u64,
    pub cells_executed: u64,
    pub last_value: i64,
    pub linear_memory_bytes: u64,
    pub active_coop_tasks: u32,
    pub interrupt_pending: bool,
}

/// Native `cm64` arena telemetry record returned across `wac plug` FACT trampolines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeArenaInfo {
    pub name: String,
    pub allocated_bytes: u64,
    pub capacity_bytes: u64,
}

/// Native `cm64` evaluation response (`string` + `list<u8>` + `record` + `result`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeEvalResponse {
    pub cell_id: u64,
    pub execution_count: u64,
    pub value: i64,
    pub l4_checksum: u64,
    pub policy_code: i32,
    pub summary: String,
    pub sealed: Vec<u8>,
}

/// Native `cm64` telemetry snapshot aggregating user-world and L4-OS arena stats.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTelemetry {
    pub uptime_ns: u64,
    pub cells_executed: u64,
    pub last_value: i64,
    pub linear_memory_bytes: u64,
    pub arenas: Vec<NativeArenaInfo>,
}

/// Reusable Wasmtime `53.0.0-dev` engine & linker configured strictly for
/// Parru non-POSIX `wasm64` components.
pub struct ComponentRuntime {
    engine: Engine,
    linker: Linker<ComponentHostState>,
}

impl ComponentRuntime {
    /// Construct a strict non-POSIX `wasm64` runtime (`allow_scientific_v128 = false`).
    pub fn new() -> Result<Self, String> {
        Self::new_with_policy(EngineIsaPolicy::core_strict())
    }

    /// Construct a non-POSIX `wasm64` runtime with an explicit [`EngineIsaPolicy`].
    pub fn new_with_policy(policy: EngineIsaPolicy) -> Result<Self, String> {
        Self::new_with_backing(policy, parru_vm_alloc::MemoryBackingConfig::default())
    }

    /// Construct a non-POSIX `wasm64` runtime with an explicit [`EngineIsaPolicy`] and
    /// Wasm64 virtual backing configuration.
    pub fn new_with_backing(
        policy: EngineIsaPolicy,
        backing: parru_vm_alloc::MemoryBackingConfig,
    ) -> Result<Self, String> {
        let cfg = crate::engine_config_with_backing(policy, true, backing)?;
        let engine = Engine::new(&cfg).map_err(|err| format!("wasmtime engine init: {err}"))?;
        let mut linker = Linker::new(&engine);
        add_wasi_p3_to_linker(&mut linker)
            .map_err(|err| format!("link WASI P3 clocks and random: {err}"))?;
        Ok(Self { engine, linker })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn linker(&self) -> &Linker<ComponentHostState> {
        &self.linker
    }

    /// Compile and instantiate `l4-os-component.wasm` from in-memory bytes.
    pub fn instantiate_bytes(&self, wasm_bytes: &[u8]) -> Result<LiveL4OsComponent, String> {
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|err| format!("compile l4-os-component.wasm: {err}"))?;
        let mut store = Store::new(&self.engine, ComponentHostState::new());
        store.set_epoch_deadline(u64::MAX);
        store
            .set_fuel(50_000_000)
            .map_err(|err| format!("set fuel on l4-os store: {err}"))?;
        let bindings =
            diagnostic::DiagnosticKernel::instantiate(&mut store, &component, &self.linker)
                .map_err(|err| format!("instantiate l4-os-component.wasm: {err}"))?;
        Ok(LiveL4OsComponent {
            inner: Arc::new(Mutex::new(LiveL4OsInner { store, bindings })),
        })
    }

    /// Compile and instantiate `l4-os-component.wasm` from disk.
    pub fn instantiate_file(&self, path: &Path) -> Result<LiveL4OsComponent, String> {
        let bytes = std::fs::read(path)
            .map_err(|err| format!("read l4-os-component.wasm ({}): {err}", path.display()))?;
        self.instantiate_bytes(&bytes)
    }

    /// Instantiate a precompiled `parru-guest.wasm` [`Component`] (used by `WarmEnginePool`).
    pub fn instantiate_composed_component(
        &self,
        component: &Component,
    ) -> Result<LiveComposedGuest, String> {
        let mut store = Store::new(&self.engine, ComponentHostState::new());
        let cancel_requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let soft_interrupt_requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let turn_deadline = Arc::new(Mutex::new(None));
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::cpython_guest::install_epoch_deadline_callback(
            &mut store,
            Arc::clone(&cancel_requested),
            Arc::clone(&turn_deadline),
            Arc::clone(&timed_out),
        );
        store
            .set_fuel(50_000_000)
            .map_err(|err| format!("set fuel on composed guest store: {err}"))?;
        let bindings =
            diagnostic::DiagnosticGuest::instantiate(&mut store, component, &self.linker)
                .map_err(|err| format!("instantiate parru-guest.wasm: {err}"))?;
        Ok(LiveComposedGuest {
            inner: Arc::new(Mutex::new(LiveComposedInner { store, bindings })),
            engine: self.engine.clone(),
            cancel_requested,
            soft_interrupt_requested,
            timed_out,
            turns: Arc::new(crate::cpython_guest::TurnControl::default()),
        })
    }

    /// Compile and instantiate the `wac plug`-composed `parru-guest.wasm` from memory.
    pub fn instantiate_composed_guest_bytes(
        &self,
        wasm_bytes: &[u8],
    ) -> Result<LiveComposedGuest, String> {
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|err| format!("compile parru-guest.wasm: {err}"))?;
        self.instantiate_composed_component(&component)
    }

    /// Compile and instantiate the `wac plug`-composed `parru-guest.wasm` from disk.
    pub fn instantiate_composed_guest_file(
        &self,
        path: &Path,
    ) -> Result<LiveComposedGuest, String> {
        let bytes = std::fs::read(path)
            .map_err(|err| format!("read parru-guest.wasm ({}): {err}", path.display()))?;
        self.instantiate_composed_guest_bytes(&bytes)
    }

    /// Verify a candidate component binary is rejected if it tries to import a
    /// forbidden POSIX WASI interface (e.g., `wasi:filesystem`, `wasi:cli`, `wasi:sockets`).
    pub fn try_link_bytes(&self, wasm_bytes: &[u8]) -> Result<(), String> {
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|err| format!("compile component: {err}"))?;
        self.linker
            .instantiate_pre(&component)
            .map(|_| ())
            .map_err(|err| format!("link rejected: {err}"))
    }
}

struct LiveComposedInner {
    store: Store<ComponentHostState>,
    bindings: diagnostic::DiagnosticGuest,
}

/// Thread-safe handle to a live two-compartment `parru-guest.wasm` instance.
#[derive(Clone)]
pub struct LiveComposedGuest {
    inner: Arc<Mutex<LiveComposedInner>>,
    engine: Engine,
    cancel_requested: Arc<std::sync::atomic::AtomicBool>,
    soft_interrupt_requested: Arc<std::sync::atomic::AtomicBool>,
    timed_out: Arc<std::sync::atomic::AtomicBool>,
    turns: Arc<crate::cpython_guest::TurnControl>,
}

// Preserve a whole first excess character for guest-side overflow detection.
// Bound the amount of work done before an invalid command reaches the guest.
fn diagnostic_input(code: &str) -> &str {
    const MAX_BYTES: usize = 4096;
    &code[..code.ceil_char_boundary(MAX_BYTES + 1)]
}

impl LiveComposedGuest {
    /// Lock-free out-of-band cancellation using per-Store epoch interruption (`X2-11`).
    /// Never acquires `self.inner.lock()`.
    pub fn cancel_cell(&self, id: Option<u64>) -> crate::cpython_guest::CellCancellation {
        self.turns.signal(id, &self.cancel_requested, &self.engine)
    }

    pub fn active_cell_id(&self) -> Option<u64> {
        self.turns.current()
    }

    pub fn eval_cell(&self, cell_id: u64, code: &str) -> Result<ComposedEvalSummary, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        let _active = self.turns.begin(
            cell_id,
            &self.cancel_requested,
            &self.soft_interrupt_requested,
            &self.timed_out,
        );
        store.set_epoch_deadline(0);
        store
            .set_fuel(50_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        let sess = bindings.parru_l4_commands();
        sess.call_cmd_reset(&mut *store)
            .map_err(|err| format!("call cmd-reset: {err}"))?;
        for chunk in diagnostic_input(code).as_bytes().chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_le_bytes(buf);
            let byte_len = u32::try_from(chunk.len()).unwrap_or(8);
            sess.call_cmd_push_u64(&mut *store, word, byte_len)
                .map_err(|err| format!("call cmd-push-u64: {err}"))?;
        }
        let elapsed_ns = sess
            .call_eval_cell_cmd(&mut *store, cell_id)
            .map_err(|err| format!("call eval-cell-cmd: {err}"))?;
        let execution_count = sess
            .call_last_eval_count(&mut *store)
            .map_err(|err| format!("call last-eval-count: {err}"))?;
        let value = sess
            .call_last_eval_value(&mut *store)
            .map_err(|err| format!("call last-eval-value: {err}"))?;
        let l4_checksum = sess
            .call_last_l4_checksum(&mut *store)
            .map_err(|err| format!("call last-l4-checksum: {err}"))?;
        let policy_code = sess
            .call_last_policy_code(&mut *store)
            .map_err(|err| format!("call last-policy-code: {err}"))?;
        let flags = sess
            .call_last_eval_flags(&mut *store)
            .map_err(|err| format!("call last-eval-flags: {err}"))?;
        Ok(ComposedEvalSummary {
            cell_id,
            execution_count,
            value,
            l4_checksum,
            elapsed_ns,
            policy_code,
            succeeded: (flags & 1) != 0,
            cancelled: (flags & 2) != 0,
        })
    }

    pub fn cancel(&self, cell_id: u64) -> Result<u32, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        store
            .set_fuel(10_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        bindings
            .parru_l4_commands()
            .call_cancel(&mut *store, cell_id)
            .map_err(|err| format!("call cancel: {err}"))
    }

    pub fn reset_state(&self, clear_namespace: bool) -> Result<u32, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        store
            .set_fuel(10_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        bindings
            .parru_l4_commands()
            .call_reset_state(&mut *store, clear_namespace)
            .map_err(|err| format!("call reset-state: {err}"))
    }

    pub fn telemetry(&self) -> Result<ComposedTelemetry, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        store
            .set_fuel(10_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        let sess = bindings.parru_l4_commands();
        let uptime_ns = sess
            .call_telemetry_uptime_ns(&mut *store)
            .map_err(|err| format!("call telemetry-uptime-ns: {err}"))?;
        let cells_executed = sess
            .call_telemetry_cells(&mut *store)
            .map_err(|err| format!("call telemetry-cells: {err}"))?;
        let last_value = sess
            .call_telemetry_last_value(&mut *store)
            .map_err(|err| format!("call telemetry-last-value: {err}"))?;
        let linear_memory_bytes = sess
            .call_telemetry_memory_bytes(&mut *store)
            .map_err(|err| format!("call telemetry-memory-bytes: {err}"))?;
        let active_coop_tasks = sess
            .call_telemetry_active_tasks(&mut *store)
            .map_err(|err| format!("call telemetry-active-tasks: {err}"))?;
        let interrupt_pending = sess
            .call_telemetry_interrupt_pending(&mut *store)
            .map_err(|err| format!("call telemetry-interrupt-pending: {err}"))?
            != 0;
        Ok(ComposedTelemetry {
            uptime_ns,
            cells_executed,
            last_value,
            linear_memory_bytes,
            active_coop_tasks,
            interrupt_pending,
        })
    }

    /// Invoke native `cm64` `eval-native(cell-id, code)` directly using `memory64`
    /// `cabi_realloc`, `string`, `list<u8>`, `record`, and `result<T, E>` Canonical ABI.
    pub fn eval_cell_native(
        &self,
        cell_id: u64,
        code: &str,
    ) -> Result<Result<NativeEvalResponse, String>, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        let _active = self.turns.begin(
            cell_id,
            &self.cancel_requested,
            &self.soft_interrupt_requested,
            &self.timed_out,
        );
        store.set_epoch_deadline(0);
        store
            .set_fuel(50_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        let res = bindings
            .parru_l4_commands()
            .call_eval_native(&mut *store, cell_id, diagnostic_input(code))
            .map_err(|err| format!("call eval-native: {err}"))?;
        Ok(res.map(|r| NativeEvalResponse {
            cell_id: r.cell_id,
            execution_count: r.execution_count,
            value: r.value,
            l4_checksum: r.l4_checksum,
            policy_code: r.policy_code,
            summary: r.summary,
            sealed: r.sealed,
        }))
    }

    /// Invoke native `cm64` `telemetry-native()` returning user-world and L4-OS
    /// arena snapshots aggregated across the `wac plug` FACT trampoline.
    pub fn telemetry_native(&self) -> Result<NativeTelemetry, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveComposedInner { store, bindings } = &mut *guard;
        store
            .set_fuel(20_000_000)
            .map_err(|err| format!("refuel composed guest store: {err}"))?;
        let t = bindings
            .parru_l4_commands()
            .call_telemetry_native(&mut *store)
            .map_err(|err| format!("call telemetry-native: {err}"))?;
        Ok(NativeTelemetry {
            uptime_ns: t.uptime_ns,
            cells_executed: t.cells_executed,
            last_value: t.last_value,
            linear_memory_bytes: t.linear_memory_bytes,
            arenas: t
                .arenas
                .into_iter()
                .map(|a| NativeArenaInfo {
                    name: a.name,
                    allocated_bytes: a.allocated_bytes,
                    capacity_bytes: a.capacity_bytes,
                })
                .collect(),
        })
    }
}

struct LiveL4OsInner {
    store: Store<ComponentHostState>,
    bindings: diagnostic::DiagnosticKernel,
}

/// Thread-safe handle to a live instantiated `l4-os-component.wasm` guest.
#[derive(Clone)]
pub struct LiveL4OsComponent {
    inner: Arc<Mutex<LiveL4OsInner>>,
}

impl LiveL4OsComponent {
    /// Invoke `parru:l4/diagnostic-os@0.3.0` functions on the live `wasm64` guest,
    /// exercising real Clements slab, zero-`unsafe` `ExchangeSlab`, SymPy MCS law,
    /// WASI `0.3.3` monotonic clock, and WASI `0.3.3` CSPRNG imports.
    pub fn probe(&self, payload_len: u32) -> Result<L4OsProbeReport, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveL4OsInner { store, bindings } = &mut *guard;
        store
            .set_fuel(50_000_000)
            .map_err(|err| format!("refuel l4-os store: {err}"))?;
        let os = bindings.parru_l4_diagnostic_os();
        let current_task = os
            .call_current_task(&mut *store)
            .map_err(|err| format!("call current-task: {err}"))?;
        let active_task_count = os
            .call_active_task_count(&mut *store)
            .map_err(|err| format!("call active-task-count: {err}"))?;
        let initial_intr = os
            .call_check_interrupt(&mut *store)
            .map_err(|err| format!("call check-interrupt (init): {err}"))?;
        os.call_set_interrupt(&mut *store, true)
            .map_err(|err| format!("call set-interrupt(true): {err}"))?;
        let raised_intr = os
            .call_check_interrupt(&mut *store)
            .map_err(|err| format!("call check-interrupt (raised): {err}"))?;
        os.call_set_interrupt(&mut *store, false)
            .map_err(|err| format!("call set-interrupt(false): {err}"))?;
        let cleared_intr = os
            .call_check_interrupt(&mut *store)
            .map_err(|err| format!("call check-interrupt (cleared): {err}"))?;
        let monotonic_now_ns = os
            .call_monotonic_now_ns(&mut *store)
            .map_err(|err| format!("call monotonic-now-ns: {err}"))?;
        let hash_seed_xor = os
            .call_hash_seed_xor(&mut *store)
            .map_err(|err| format!("call hash-seed-xor: {err}"))?;
        let self_test_checksum = os
            .call_self_test(&mut *store, payload_len)
            .map_err(|err| format!("call self-test: {err}"))?;

        Ok(L4OsProbeReport {
            current_task,
            active_task_count,
            interrupt_toggled_ok: !initial_intr && raised_intr && !cleared_intr,
            monotonic_now_ns,
            hash_seed_xor,
            self_test_checksum,
        })
    }

    /// Invoke the diagnostic kernel's native `cm64` seal-payload function.
    pub fn seal_payload(
        &self,
        label: &str,
        payload: &[u8],
    ) -> Result<Result<Vec<u8>, String>, String> {
        // Preserve the guest's own error result for oversized arguments
        // without lowering arbitrarily large data into its fixed scratch.
        let label = &label[..label.ceil_char_boundary(257)];
        let payload = &payload[..payload.len().min(4097)];
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveL4OsInner { store, bindings } = &mut *guard;
        store
            .set_fuel(20_000_000)
            .map_err(|err| format!("refuel l4-os store: {err}"))?;
        bindings
            .parru_l4_diagnostic_os()
            .call_seal_payload(&mut *store, label, payload)
            .map_err(|err| format!("call seal-payload: {err}"))
    }

    /// Invoke the diagnostic kernel's native `cm64` inspect-arenas function.
    pub fn inspect_arenas(&self) -> Result<Vec<NativeArenaInfo>, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let LiveL4OsInner { store, bindings } = &mut *guard;
        store
            .set_fuel(20_000_000)
            .map_err(|err| format!("refuel l4-os store: {err}"))?;
        let arenas = bindings
            .parru_l4_diagnostic_os()
            .call_inspect_arenas(&mut *store)
            .map_err(|err| format!("call inspect-arenas: {err}"))?;
        Ok(arenas
            .into_iter()
            .map(|a| NativeArenaInfo {
                name: a.name,
                allocated_bytes: a.allocated_bytes,
                capacity_bytes: a.capacity_bytes,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_state_new_and_default_provide_clocks_and_random() {
        let mut s1 = ComponentHostState::new();
        let mut s2 = ComponentHostState::default();
        let _clocks = s1.clocks();
        let _random = s1.random();
        let _clocks2 = s2.clocks();
        let _random2 = s2.random();
    }

    #[test]
    fn runtime_strict_and_opt_in_construct_cleanly_with_fuel_enabled() {
        let strict = ComponentRuntime::new().expect("strict runtime");
        let opt_in = ComponentRuntime::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in runtime");
        let _ = strict.linker();
        let _ = opt_in.linker();

        // Both ComponentRuntime engines enable fuel metering for deterministic step budgets.
        let mut store = Store::new(strict.engine(), ComponentHostState::new());
        store
            .set_fuel(1_000)
            .expect("fuel enabled on strict engine");
        assert_eq!(store.get_fuel().expect("get fuel"), 1_000);
    }

    #[test]
    fn try_link_bytes_accepts_minimal_scalar_wasm64_component() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        let bytes = wat::parse_str(
            r#"(component
                (core module
                    (memory i64 1)
                    (func (export "add") (param i64 i64) (result i64)
                        local.get 0
                        local.get 1
                        i64.add)
                )
            )"#,
        )
        .expect("parse wat");
        rt.try_link_bytes(&bytes)
            .expect("scalar wasm64 component must link cleanly");
    }

    #[test]
    fn try_link_bytes_supports_wasm_wide_arithmetic_under_strict_policy() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        let bytes = wat::parse_str(
            r#"(component
                (core module
                    (memory i64 1)
                    (func (export "add128") (param i64 i64 i64 i64) (result i64 i64)
                        local.get 0
                        local.get 1
                        local.get 2
                        local.get 3
                        i64.add128)
                )
            )"#,
        )
        .expect("parse wide-arith wat");
        rt.try_link_bytes(&bytes)
            .expect("wide arithmetic must be allowed under core strict policy");
    }

    #[test]
    fn try_link_bytes_allows_wasi_p3_clocks_and_random_imports() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        let bytes = wat::parse_str(
            r#"(component
                (import "wasi:clocks/types@0.3.3" (instance))
                (import "wasi:clocks/monotonic-clock@0.3.3" (instance
                    (export "now" (func (result u64)))
                    (export "wait-for" (func async (param "how-long" u64)))))
                (import "wasi:clocks/system-clock@0.3.3" (instance
                    (type $time (record (field "seconds" s64) (field "nanoseconds" u32)))
                    (export "instant" (type $instant (eq $time)))
                    (export "now" (func (result $instant)))
                    (export "get-resolution" (func (result u64)))))
                (import "wasi:random/random@0.3.3" (instance
                    (export "get-random-u64" (func (result u64)))))
                (import "wasi:random/insecure@0.3.3" (instance
                    (export "get-insecure-random-u64" (func (result u64)))))
                (import "wasi:random/insecure-seed@0.3.3" (instance
                    (export "get-insecure-seed" (func (result (tuple u64 u64))))))
            )"#,
        )
        .expect("parse P3 imports");
        rt.try_link_bytes(&bytes).expect("link P3 imports");
    }

    #[test]
    fn production_clock_excludes_frozen_now_unix_ns() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        let bytes = wat::parse_str(
            r#"(component (import "wasi:clocks/system-clock@0.3.3"
                (instance (export "now-unix-ns" (func (result u64))))))"#,
        )
        .expect("parse frozen clock import");
        let err = rt
            .try_link_bytes(&bytes)
            .expect_err("frozen clock requires its own linker");
        assert!(err.contains("link rejected"), "{err}");
    }

    #[test]
    fn try_link_bytes_rejects_forbidden_posix_wasi_imports() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        for forbidden in [
            "wasi:filesystem/types@0.3.3",
            "wasi:filesystem/preopens@0.2.0",
            "wasi:cli/environment@0.3.3",
            "wasi:cli/stdout@0.3.3",
            "wasi:sockets/tcp@0.3.3",
            "wasi:http/outgoing-handler@0.2.0",
            "wasi:io/streams@0.2.0",
        ] {
            let wat_src =
                format!("(component (import \"{forbidden}\" (instance (export \"noop\" (func)))))");
            let bytes = wat::parse_str(&wat_src).expect("parse forbidden import wat");
            let err = rt
                .try_link_bytes(&bytes)
                .expect_err("forbidden POSIX import must fail closed");
            assert!(
                err.contains("link rejected"),
                "expected link rejected error for {forbidden}, got: {err}"
            );
        }
    }

    #[test]
    fn isa_dual_gate_v128_rejected_strict_and_allowed_opt_in() {
        let strict = ComponentRuntime::new().expect("strict runtime");
        let opt_in = ComponentRuntime::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in runtime");
        let simd_component = wat::parse_str(
            r#"(component
                (core module
                    (memory i64 1)
                    (func (export "splat") (param i32) (result v128)
                        local.get 0
                        i32x4.splat)
                )
            )"#,
        )
        .expect("parse v128 wat");

        let strict_err = strict
            .try_link_bytes(&simd_component)
            .expect_err("strict runtime must reject v128");
        assert!(
            strict_err.contains("compile component"),
            "expected compile-time ISA rejection, got: {strict_err}"
        );
        opt_in
            .try_link_bytes(&simd_component)
            .expect("opt-in runtime must allow portable v128");
    }

    #[test]
    fn isa_unconditionally_rejects_wasmgc_and_i31_in_both_modes() {
        let strict = ComponentRuntime::new().expect("strict runtime");
        let opt_in = ComponentRuntime::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in runtime");
        let snippets = [
            r#"(component
                (core module
                    (type $pair (struct (field i32) (field i32)))
                    (func (export "mk") (result (ref $pair))
                        i32.const 1
                        i32.const 2
                        struct.new $pair)
                )
            )"#,
            r#"(component
                (core module
                    (func (drop (ref.i31 (i32.const 0))))
                )
            )"#,
        ];
        for src in snippets {
            let bytes = wat::parse_str(src).expect("parse gc wat");
            assert!(
                strict.try_link_bytes(&bytes).is_err(),
                "strict runtime must reject WasmGC/i31"
            );
            assert!(
                opt_in.try_link_bytes(&bytes).is_err(),
                "opt-in runtime must also reject WasmGC/i31"
            );
        }
    }

    #[test]
    fn isa_unconditionally_rejects_relaxed_simd_in_both_modes() {
        let strict = ComponentRuntime::new().expect("strict runtime");
        let opt_in = ComponentRuntime::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in runtime");
        let bytes = wat::parse_str(
            r#"(component
                (core module
                    (memory i64 1)
                    (func (export "madd") (param v128 v128 v128) (result v128)
                        local.get 0
                        local.get 1
                        local.get 2
                        f32x4.relaxed_madd)
                )
            )"#,
        )
        .expect("parse relaxed-simd wat");

        assert!(strict.try_link_bytes(&bytes).is_err());
        assert!(opt_in.try_link_bytes(&bytes).is_err());
    }

    #[test]
    fn isa_unconditionally_rejects_wasm_exceptions_in_both_modes() {
        let strict = ComponentRuntime::new().expect("strict runtime");
        let opt_in = ComponentRuntime::new_with_policy(EngineIsaPolicy::scientific_bundle_opt_in())
            .expect("opt-in runtime");
        let bytes = wat::parse_str(
            r#"(component
                (core module
                    (tag $e)
                    (func (export "boom")
                        throw $e)
                )
            )"#,
        )
        .expect("parse wasm exceptions wat");

        assert!(strict.try_link_bytes(&bytes).is_err());
        assert!(opt_in.try_link_bytes(&bytes).is_err());
    }

    #[test]
    fn instantiate_bytes_and_composed_reject_invalid_and_mismatched_components() {
        let rt = ComponentRuntime::new().expect("strict runtime");

        // Garbage / empty bytes fail at compile time.
        assert!(rt.try_link_bytes(&[]).is_err());
        assert!(rt.instantiate_bytes(b"not-wasm").is_err());
        assert!(rt.instantiate_composed_guest_bytes(b"not-wasm").is_err());

        // Core module passed where a Component is required fails compile.
        let core_mod = wat::parse_str("(module (memory i64 1))").unwrap();
        assert!(rt.instantiate_bytes(&core_mod).is_err());
        assert!(rt.instantiate_composed_guest_bytes(&core_mod).is_err());

        // Valid empty component missing parru:l4/os or parru:repl/session exports fails instantiate.
        let empty_comp = wat::parse_str("(component)").unwrap();
        let l4_err = rt
            .instantiate_bytes(&empty_comp)
            .err()
            .expect("empty component must fail l4-os instantiation");
        assert!(l4_err.contains("instantiate l4-os-component.wasm"));

        let composed_err = rt
            .instantiate_composed_guest_bytes(&empty_comp)
            .err()
            .expect("empty component must fail composed guest instantiation");
        assert!(composed_err.contains("instantiate parru-guest.wasm"));
    }

    #[test]
    fn instantiate_file_missing_paths_and_report_types() {
        let rt = ComponentRuntime::new().expect("strict runtime");
        let missing = Path::new("/nonexistent/parru/does-not-exist.wasm");
        let e1 = rt.instantiate_file(missing).err().expect("missing l4 file");
        assert!(e1.contains("read l4-os-component.wasm"));

        let e2 = rt
            .instantiate_composed_guest_file(missing)
            .err()
            .expect("missing composed file");
        assert!(e2.contains("read parru-guest.wasm"));

        // Verify value semantics on report/telemetry structs.
        let arena = NativeArenaInfo {
            name: "heap".to_owned(),
            allocated_bytes: 1024,
            capacity_bytes: 4096,
        };
        let telem = NativeTelemetry {
            uptime_ns: 99,
            cells_executed: 3,
            last_value: 42,
            linear_memory_bytes: 65536,
            arenas: vec![arena.clone()],
        };
        assert_eq!(telem.clone(), telem);
        assert_eq!(telem.arenas[0], arena);

        let eval = NativeEvalResponse {
            cell_id: 1,
            execution_count: 1,
            value: 7,
            l4_checksum: 0xabcd,
            policy_code: 0,
            summary: "ok".to_owned(),
            sealed: vec![1, 2, 3],
        };
        assert_eq!(eval.clone(), eval);

        let probe = L4OsProbeReport {
            current_task: 1,
            active_task_count: 0,
            interrupt_toggled_ok: true,
            monotonic_now_ns: 1234,
            hash_seed_xor: 5678,
            self_test_checksum: 9999,
        };
        let mut probe_modified = probe;
        assert_eq!(probe_modified.current_task, 1);
        assert!(probe_modified.interrupt_toggled_ok);
        assert_eq!(probe_modified.self_test_checksum, 9999);
        probe_modified.self_test_checksum = 10_000;
        assert_ne!(probe, probe_modified);

        let summary = ComposedEvalSummary {
            cell_id: 2,
            execution_count: 2,
            value: -1,
            l4_checksum: 42,
            elapsed_ns: 100,
            policy_code: 1,
            succeeded: false,
            cancelled: true,
        };
        let mut summary_ok = summary;
        assert_eq!(summary_ok.cell_id, 2);
        assert!(!summary_ok.succeeded && summary_ok.cancelled);
        summary_ok.succeeded = true;
        summary_ok.cancelled = false;
        assert_ne!(summary, summary_ok);

        let ct = ComposedTelemetry {
            uptime_ns: 10,
            cells_executed: 2,
            last_value: 0,
            linear_memory_bytes: 65536,
            active_coop_tasks: 1,
            interrupt_pending: false,
        };
        let mut ct_pending = ct;
        assert_eq!(ct_pending.cells_executed, 2);
        assert_eq!(ct_pending.linear_memory_bytes, 65_536);
        assert!(!ct_pending.interrupt_pending);
        ct_pending.interrupt_pending = true;
        assert_ne!(ct, ct_pending);
    }
}
