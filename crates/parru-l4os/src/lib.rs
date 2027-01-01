//! Privileged L4-like Rust microkernel OS component (`crates/parru-l4os`) for
//! Parru (`WASM64 ONLY`, Component Model `0.3.x`, WASI `0.3.3` non-POSIX).
//!
//! Aligns 1:1 with `wit/runtime/l4.wit` (`parru:l4/l4-os-component@0.3.0` ->
//! `parru:l4/os@0.3.0`) and `wit/runtime/deps/parru-repl.wit`
//! (`parru:repl/session@0.3.0`):
//!
//! - [`arena`]: Capability-scoped [`L4Arena`], [`L4ArenaAllocator`]
//!   implementing stabilized [`std::alloc::Allocator`], and [`ArenaPool`] for
//!   deterministic per-compartment memory partitioning and reclamation.
//! - [`scheduler`]: Cooperative task scheduler ([`CoopScheduler`]) tuned for
//!   **WASI `0.3.3` cooperative threading** (fuel quanta, priority-safe
//!   anti-starvation FIFO queues, waitable park/wake/timeout, and
//!   non-destructive cell cancellation).
//! - [`ipc`]: MAC-authenticated opaque [`CapHandle`] capability table,
//!   typed L4 IPC gatekeeper, [`HostBackend`] abstraction, [`UserSyscallGate`],
//!   and [`L4Kernel`] orchestrating warm `ReplSession` lifecycles.
//!
//! Zero POSIX or `wasi-libc` assumptions: no ambient filesystem, sockets,
//! TTY/CLI, or OS clock/thread calls exist anywhere in this crate.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "std")]
pub mod arena;
#[forbid(unsafe_code)]
pub mod cont_eh;
#[forbid(unsafe_code)]
pub mod exchange;
#[cfg(feature = "std")]
pub(crate) mod hash;
#[cfg(feature = "std")]
pub mod ipc;
pub mod pareto_policy;
#[cfg(feature = "std")]
pub mod scheduler;
pub mod slab;

#[cfg(all(test, feature = "std"))]
mod tests;

#[cfg(feature = "std")]
pub use arena::{
    ArenaDiagnostics, ArenaError, ArenaId, ArenaPool, ArenaPurpose, ArenaQuota, ArenaReclaimReport,
    L4Arena, L4ArenaAllocator, MAX_GUEST_ALIGN, WASM64_PAGE_BYTES,
};
#[cfg(feature = "std")]
pub use cont_eh::L4ArenaContScheduler;
pub use cont_eh::{
    ContHandle, ContMode, EMERGENCY_BAD_ALLOC_SLOT, L4ContError, L4ContScheduler,
    L4ContShadowStack, L4ExnMeta, L4ExnSlab, L4ExnStats, MAX_L4_CATCH_DEPTH, MAX_L4_CONTINUATIONS,
    MAX_L4_EXN_SLOTS, ROOT_CONT_SLOT,
};
pub use exchange::{
    EXCHANGE_SLOT_BYTES, EXCHANGE_SLOTS, ExchangeError, ExchangeHandle, ExchangeSlab,
    ExchangeSlabStats, wide_mac_seal64,
};
#[cfg(feature = "std")]
pub use ipc::{
    AccessMode, ActiveCellInfo, BundleMapping, BundleSymbol, CancelDisposition, CapHandle, CapKind,
    CellExecutionOutcome, CompartmentId, CompletionItem, CompletionKind, CompletionResult,
    DisplayItem, EgressHeader, EgressHttpMethod, EgressRequest, EgressResponse, EvalException,
    EvalRequest, EvalResponse, FsConflictSummary, FsEntry, FsPatchReceipt, FsSpliceOp, FsStat,
    HostBackend, HostBundleId, HostChannelId, HostSecretId, HostStreamId, InspectDetail,
    InspectResult, IpcError, IpcErrorCode, L4Kernel, L4KernelConfig, MimeBundleEntry, NodeKind,
    OutputKind, ReplExecutor, ResetOptions, SecretHeaderFormat, SecretInfo, SessionError,
    SessionErrorCode, SessionTelemetry, TracebackFrame, UserSyscallGate, hmac_sha256, sha256_bytes,
    sha256_hex, validate_byte_path, validate_sha256_hex,
};
pub use pareto_policy::{
    McsPolicyMode, select_step_rounds, select_step_rounds_relu_scalar, select_step_rounds_sympy,
};
#[cfg(feature = "std")]
pub use scheduler::{
    COOP_STACK_SIZE_BYTES, COOP_STACK_SLOTS, CancelTaskOutcome, CoopScheduler, CoopStackPool,
    CoopStackStats, DEFAULT_FAIRNESS_STREAK_LIMIT, DEFAULT_MAX_LIVE_TASKS, DEFAULT_QUANTUM_FUEL,
    InterruptDisposition, SchedulerConfig, SchedulerError, SchedulerStats, TaskBudget, TaskId,
    TaskKind, TaskPriority, TaskSnapshot, TaskState, WaitableId, WakeReason, YieldAdvice,
};
pub use slab::{
    APPLE_CACHE_LINE, APPLE_PAGE_BYTES, AlignedSlabBuffer, ClementsSlab, ClementsSlabPool,
    ClementsSlabStats, PoolSlotHandle, QuotaBumpArena, SLAB_CLASS_BYTES, SLAB_CLASS_COUNT,
    SLAB_SLOTS_PER_CLASS, SlabError, SlabSlotHandle, ZeroizingSecretAllocator,
};
