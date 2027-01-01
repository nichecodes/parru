//! Capability-scoped deterministic memory arenas implementing stabilized
//! [`std::alloc::Allocator`].
//!
//! Aligns with `parru:l4/os@0.3.0` (`create-arena`, `arena-alloc`,
//! `arena-dealloc`, `arena-stats`, `list-arenas`, `destroy-arena`) and supports
//! deterministic per-compartment memory partitioning across:
//!
//! - Privileged L4-OS internal structures ([`ArenaPurpose::Kernel`])
//! - Freestanding CPython 3.15 heap ([`ArenaPurpose::CpythonHeap`])
//! - Shared user-space dynamic Wasm64 native bundles ([`ArenaPurpose::NativeBundle`])
//! - Bounded IPC transfer rings ([`ArenaPurpose::IpcRing`])
//! - Short-lived per-cell scratch regions ([`ArenaPurpose::Scratch`])
//!
//! Safety and isolation guarantees:
//! - Every [`L4ArenaAllocator`] handle is bound to an exact arena generation;
//!   compartment reset increments the generation and invalidates stale handles
//!   fail-closed without ever causing use-after-free or double-free.
//! - Live Rust allocations backed by `std::alloc::Global` are tracked in an
//!   exact O(1) pointer/layout ledger; `reset()` and `destroy_arena()` refuse
//!   to drop backing quotas while Rust `Box`/`Vec` allocations remain live,
//!   guaranteeing zero memory leaks and zero quota bypass.
//! - Wasm64 linear-memory guest allocations (`guest_alloc` / `guest_dealloc`) are
//!   served from an O(1) unfragmented fast-path + O(log F) dual-indexed
//!   coalescing free-extent allocator inside a dedicated non-overlapping
//!   64 KiB-aligned virtual range (`>= 0x10000`, preserving page zero as a
//!   null-pointer guard) and are deterministically reclaimed on compartment reset.

use std::alloc::{AllocError, Allocator, Global, Layout};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::fmt;
use std::num::NonZeroUsize;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::hash::FastHashMap;

/// Wasm64 linear-memory page size (64 KiB) used to align arena virtual bases
/// and guard page zero against null-offset allocations.
pub const WASM64_PAGE_BYTES: u64 = 65_536;

/// Maximum alignment accepted for guest linear-memory allocations (1 GiB).
pub const MAX_GUEST_ALIGN: u64 = 1 << 30;

#[inline]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[inline]
fn align_up_u64(value: u64, align: u64) -> Option<u64> {
    if !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    value.checked_add(mask).map(|rounded| rounded & !mask)
}

/// Capability-scoped arena identifier matching `parru:l4/os.arena-id`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ArenaId(u32);

impl ArenaId {
    /// Construct an [`ArenaId`] from a non-zero raw identifier.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Return the underlying WIT `u32` identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ArenaId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "arena-{}", self.0)
    }
}

/// Memory partitioning class for deterministic L4-OS arena quotas.
///
/// Mirrors `parru:l4/os.arena-purpose` plus [`Self::Kernel`] for privileged
/// L4-OS internal structures.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArenaPurpose {
    /// Privileged L4-OS microkernel internal tables and scheduler metadata.
    Kernel,
    /// Freestanding CPython 3.15 object/pymalloc heap arena (`cpython-heap`).
    CpythonHeap,
    /// Shared user-space linear memory for dynamic Wasm64 bundles (`native-bundle`).
    NativeBundle,
    /// Bounded IPC transfer ring between user-space and L4-OS (`ipc-ring`).
    IpcRing,
    /// Short-lived per-cell scratch arena reclaimable on cell completion/reset (`scratch`).
    Scratch,
}

impl ArenaPurpose {
    /// Returns true if this purpose belongs to the unprivileged user-space
    /// compartment (`parru:l4/os.arena-purpose`).
    pub const fn is_user_space(self) -> bool {
        !matches!(self, Self::Kernel)
    }

    /// Stable human/telemetry identifier matching WIT kebab-case names.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::CpythonHeap => "cpython-heap",
            Self::NativeBundle => "native-bundle",
            Self::IpcRing => "ipc-ring",
            Self::Scratch => "scratch",
        }
    }
}

impl fmt::Display for ArenaPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Accounting snapshot for a single L4-OS allocator arena matching
/// `parru:l4/os.arena-quota`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArenaQuota {
    pub arena: ArenaId,
    pub purpose: ArenaPurpose,
    pub allocated_bytes: u64,
    pub limit_bytes: u64,
    pub peak_bytes: u64,
    pub live_allocations: u64,
}

impl ArenaQuota {
    /// Remaining unallocated bytes within this arena's quota.
    pub const fn remaining_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.allocated_bytes)
    }
}

/// Detailed diagnostic counters for an [`L4Arena`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArenaDiagnostics {
    pub quota: ArenaQuota,
    pub generation: u64,
    pub base_offset: u64,
    pub rust_live_allocations: u64,
    pub guest_live_allocations: u64,
    pub total_allocations: u64,
    pub total_deallocations: u64,
    pub total_growths: u64,
    pub total_shrinks: u64,
    pub oom_failures: u64,
    pub destroyed: bool,
}

/// Summary returned by [`L4Arena::reset`] confirming deterministic reclamation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArenaReclaimReport {
    pub arena: ArenaId,
    pub reclaimed_guest_allocations: u64,
    pub reclaimed_guest_bytes: u64,
    pub new_generation: u64,
}

/// Errors produced by L4 arena creation, guest linear allocation, or reclamation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArenaError {
    InvalidLimit,
    InvalidAlignment {
        align: u64,
    },
    UnknownArena(ArenaId),
    ArenaDestroyed(ArenaId),
    QuotaExceeded {
        requested: u64,
        available: u64,
    },
    OutOfMemory {
        arena: ArenaId,
        requested: u64,
        available: u64,
    },
    InvalidAllocation {
        arena: ArenaId,
        ptr: u64,
    },
    LiveRustAllocations {
        arena: ArenaId,
        count: u64,
        bytes: u64,
    },
    ArenaTableExhausted,
}

impl fmt::Display for ArenaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit => formatter.write_str("arena limit_bytes must be non-zero"),
            Self::InvalidAlignment { align } => {
                write!(
                    formatter,
                    "invalid arena alignment {align}: must be a power of two <= {MAX_GUEST_ALIGN}"
                )
            }
            Self::UnknownArena(id) => write!(formatter, "unknown arena {id}"),
            Self::ArenaDestroyed(id) => write!(formatter, "arena {id} has been destroyed"),
            Self::QuotaExceeded {
                requested,
                available,
            } => write!(
                formatter,
                "arena pool quota exceeded: requested {requested} bytes with {available} bytes available"
            ),
            Self::OutOfMemory {
                arena,
                requested,
                available,
            } => write!(
                formatter,
                "arena {arena} out of memory: requested {requested} bytes with {available} bytes available"
            ),
            Self::InvalidAllocation { arena, ptr } => {
                write!(
                    formatter,
                    "invalid or stale guest allocation 0x{ptr:x} in {arena}"
                )
            }
            Self::LiveRustAllocations {
                arena,
                count,
                bytes,
            } => write!(
                formatter,
                "cannot reset or destroy {arena}: {count} live Rust allocations ({bytes} bytes) remain"
            ),
            Self::ArenaTableExhausted => {
                formatter.write_str("arena identifier space or pool limit exhausted")
            }
        }
    }
}

impl StdError for ArenaError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RustAllocEntry {
    size: usize,
    align: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GuestAllocEntry {
    len: u64,
    align: u64,
}

/// Hybrid free-extent manager:
/// - Unfragmented fast path (`fragmented_by_start.is_empty()`): keeps at most
///   one contiguous `(start, end)` extent inline for zero-allocation O(1)
///   bump-alloc, LIFO dealloc, and instant reset.
/// - Fragmented general path: maintains `start -> end` and `(len, start)` trees
///   for O(log F) neighbor coalescing and O(log F) best-fit extent selection,
///   automatically collapsing back to the inline fast path whenever all extents
///   coalesce back into one.
struct FreeExtents {
    primary: Option<(u64, u64)>,
    by_start: BTreeMap<u64, u64>,
    by_size: BTreeSet<(u64, u64)>,
}

impl FreeExtents {
    fn new(start: u64, end: u64) -> Self {
        Self {
            primary: (start < end).then_some((start, end)),
            by_start: BTreeMap::new(),
            by_size: BTreeSet::new(),
        }
    }

    #[inline]
    fn reset(&mut self, start: u64, end: u64) {
        self.by_start.clear();
        self.by_size.clear();
        self.primary = (start < end).then_some((start, end));
    }

    #[inline]
    fn clear(&mut self) {
        self.primary = None;
        self.by_start.clear();
        self.by_size.clear();
    }

    #[inline]
    fn alloc(&mut self, byte_len: u64, align: u64) -> Option<u64> {
        if self.by_start.is_empty() {
            let (ext_start, ext_end) = self.primary?;
            let aligned = align_up_u64(ext_start, align)?;
            let alloc_end = aligned.checked_add(byte_len)?;
            if alloc_end > ext_end {
                return None;
            }
            if aligned == ext_start {
                self.primary = (alloc_end < ext_end).then_some((alloc_end, ext_end));
            } else if alloc_end == ext_end {
                self.primary = Some((ext_start, aligned));
            } else {
                // Split into two extents: promote to indexed trees.
                self.primary = None;
                self.insert_tree_extent(ext_start, aligned);
                self.insert_tree_extent(alloc_end, ext_end);
            }
            return Some(aligned);
        }

        // Best-fit search over extents with `len >= byte_len` in O(log F).
        let mut chosen: Option<(u64, u64, u64, u64, u64)> = None;
        for &(ext_len, ext_start) in self.by_size.range((byte_len, 0)..) {
            let ext_end = ext_start.saturating_add(ext_len);
            let Some(aligned) = align_up_u64(ext_start, align) else {
                continue;
            };
            let Some(alloc_end) = aligned.checked_add(byte_len) else {
                continue;
            };
            if alloc_end <= ext_end {
                chosen = Some((ext_len, ext_start, aligned, alloc_end, ext_end));
                break;
            }
        }

        let (ext_len, ext_start, aligned, alloc_end, ext_end) = chosen?;
        self.by_size.remove(&(ext_len, ext_start));
        self.by_start.remove(&ext_start);
        if aligned > ext_start {
            self.insert_tree_extent(ext_start, aligned);
        }
        if alloc_end < ext_end {
            self.insert_tree_extent(alloc_end, ext_end);
        }
        self.maybe_collapse_to_primary();
        Some(aligned)
    }

    #[inline]
    fn free_and_coalesce(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if self.by_start.is_empty() {
            match self.primary {
                None => {
                    self.primary = Some((start, end));
                    return;
                }
                Some((p_start, p_end)) => {
                    if end == p_start {
                        self.primary = Some((start, p_end));
                        return;
                    }
                    if p_end == start {
                        self.primary = Some((p_start, end));
                        return;
                    }
                    // Disjoint from inline primary extent: promote both to indexed trees.
                    self.primary = None;
                    self.insert_tree_extent(p_start, p_end);
                    self.insert_tree_extent(start, end);
                    return;
                }
            }
        }

        // Coalesce with immediate predecessor if contiguous.
        if let Some((&pred_start, &pred_end)) = self.by_start.range(..start).next_back()
            && pred_end == start
        {
            self.by_start.remove(&pred_start);
            self.by_size.remove(&(pred_end - pred_start, pred_start));
            start = pred_start;
        }

        // Coalesce with immediate successor if contiguous.
        if let Some(succ_end) = self.by_start.remove(&end) {
            self.by_size.remove(&(succ_end - end, end));
            end = succ_end;
        }

        if self.by_start.is_empty() {
            // Everything coalesced back into a single contiguous extent.
            self.primary = Some((start, end));
        } else {
            self.insert_tree_extent(start, end);
        }
    }

    #[inline]
    fn insert_tree_extent(&mut self, start: u64, end: u64) {
        let len = end - start;
        self.by_start.insert(start, end);
        self.by_size.insert((len, start));
    }

    #[inline]
    fn maybe_collapse_to_primary(&mut self) {
        if self.by_start.len() == 1
            && let Some((&s, &e)) = self.by_start.iter().next()
        {
            self.by_start.clear();
            self.by_size.clear();
            self.primary = Some((s, e));
        }
    }
}

struct ArenaShared {
    id: ArenaId,
    purpose: ArenaPurpose,
    limit_bytes: u64,
    base_offset: u64,
    va_span: u64,
    state: Mutex<ArenaState>,
}

struct ArenaState {
    generation: u64,
    destroyed: bool,
    allocated_bytes: u64,
    rust_allocated_bytes: u64,
    guest_allocated_bytes: u64,
    peak_bytes: u64,
    rust_allocs: FastHashMap<NonZeroUsize, RustAllocEntry>,
    guest_allocs: FastHashMap<u64, GuestAllocEntry>,
    free_extents: FreeExtents,
    total_allocations: u64,
    total_deallocations: u64,
    total_growths: u64,
    total_shrinks: u64,
    oom_failures: u64,
}

impl ArenaShared {
    fn new(
        id: ArenaId,
        purpose: ArenaPurpose,
        limit_bytes: u64,
        base_offset: u64,
        va_span: u64,
    ) -> Self {
        let end_offset = base_offset.saturating_add(limit_bytes);
        Self {
            id,
            purpose,
            limit_bytes,
            base_offset,
            va_span,
            state: Mutex::new(ArenaState {
                generation: 1,
                destroyed: false,
                allocated_bytes: 0,
                rust_allocated_bytes: 0,
                guest_allocated_bytes: 0,
                peak_bytes: 0,
                rust_allocs: FastHashMap::default(),
                guest_allocs: FastHashMap::default(),
                free_extents: FreeExtents::new(base_offset, end_offset),
                total_allocations: 0,
                total_deallocations: 0,
                total_growths: 0,
                total_shrinks: 0,
                oom_failures: 0,
            }),
        }
    }

    #[inline]
    fn quota_from_state(&self, state: &ArenaState) -> ArenaQuota {
        ArenaQuota {
            arena: self.id,
            purpose: self.purpose,
            allocated_bytes: state.allocated_bytes,
            limit_bytes: self.limit_bytes,
            peak_bytes: state.peak_bytes,
            live_allocations: (state.rust_allocs.len() as u64)
                .saturating_add(state.guest_allocs.len() as u64),
        }
    }

    fn diagnostics_from_state(&self, state: &ArenaState) -> ArenaDiagnostics {
        ArenaDiagnostics {
            quota: self.quota_from_state(state),
            generation: state.generation,
            base_offset: self.base_offset,
            rust_live_allocations: state.rust_allocs.len() as u64,
            guest_live_allocations: state.guest_allocs.len() as u64,
            total_allocations: state.total_allocations,
            total_deallocations: state.total_deallocations,
            total_growths: state.total_growths,
            total_shrinks: state.total_shrinks,
            oom_failures: state.oom_failures,
            destroyed: state.destroyed,
        }
    }
}

/// Capability-scoped memory arena with deterministic byte quota, peak tracking,
/// guest Wasm64 linear-offset allocation, and Rust [`std::alloc::Allocator`]
/// handles.
#[derive(Clone)]
pub struct L4Arena {
    shared: Arc<ArenaShared>,
}

impl fmt::Debug for L4Arena {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let diag = self.diagnostics();
        formatter
            .debug_struct("L4Arena")
            .field("id", &diag.quota.arena)
            .field("purpose", &diag.quota.purpose)
            .field("allocated_bytes", &diag.quota.allocated_bytes)
            .field("limit_bytes", &diag.quota.limit_bytes)
            .field("peak_bytes", &diag.quota.peak_bytes)
            .field("live_allocations", &diag.quota.live_allocations)
            .field("generation", &diag.generation)
            .field("destroyed", &diag.destroyed)
            .finish()
    }
}

impl L4Arena {
    /// Create a standalone capability-scoped arena with a bounded byte quota.
    pub fn new(id: ArenaId, purpose: ArenaPurpose, limit_bytes: u64) -> Result<Self, ArenaError> {
        if limit_bytes == 0 {
            return Err(ArenaError::InvalidLimit);
        }
        let va_span =
            align_up_u64(limit_bytes, WASM64_PAGE_BYTES).ok_or(ArenaError::InvalidLimit)?;
        if WASM64_PAGE_BYTES.checked_add(va_span).is_none() {
            return Err(ArenaError::InvalidLimit);
        }
        Ok(Self::from_pool_slice(
            id,
            purpose,
            limit_bytes,
            WASM64_PAGE_BYTES,
            va_span,
        ))
    }

    fn from_pool_slice(
        id: ArenaId,
        purpose: ArenaPurpose,
        limit_bytes: u64,
        base_offset: u64,
        va_span: u64,
    ) -> Self {
        Self {
            shared: Arc::new(ArenaShared::new(
                id,
                purpose,
                limit_bytes,
                base_offset,
                va_span,
            )),
        }
    }

    /// Arena identifier (lock-free).
    #[inline]
    pub fn id(&self) -> ArenaId {
        self.shared.id
    }

    /// Arena partitioning purpose (lock-free).
    #[inline]
    pub fn purpose(&self) -> ArenaPurpose {
        self.shared.purpose
    }

    /// Current generation counter (incremented on every [`Self::reset`]).
    #[inline]
    pub fn generation(&self) -> u64 {
        lock(&self.shared.state).generation
    }

    /// Snapshot live quota counters matching `parru:l4/os.arena-quota`.
    #[inline]
    pub fn quota(&self) -> ArenaQuota {
        let state = lock(&self.shared.state);
        self.shared.quota_from_state(&state)
    }

    /// Snapshot full diagnostic counters.
    pub fn diagnostics(&self) -> ArenaDiagnostics {
        let state = lock(&self.shared.state);
        self.shared.diagnostics_from_state(&state)
    }

    /// Mint a capability-scoped [`L4ArenaAllocator`] bound to the arena's
    /// current generation.
    ///
    /// Once [`Self::reset`] or [`ArenaPool::destroy_arena`] runs, previously
    /// minted handles fail closed with [`AllocError`] on new allocations while
    /// still safely deallocating any memory they already owned.
    pub fn allocator(&self) -> L4ArenaAllocator {
        let generation = lock(&self.shared.state).generation;
        L4ArenaAllocator {
            shared: Arc::clone(&self.shared),
            generation,
        }
    }

    /// Allocate `byte_len` bytes aligned to `align` (power of two) within this
    /// arena's Wasm64 linear-memory offset range, matching `parru:l4/os.arena-alloc`.
    pub fn guest_alloc(&self, byte_len: u64, align: u64) -> Result<u64, ArenaError> {
        if align == 0 || !align.is_power_of_two() || align > MAX_GUEST_ALIGN {
            return Err(ArenaError::InvalidAlignment { align });
        }
        let mut state = lock(&self.shared.state);
        if state.destroyed {
            return Err(ArenaError::ArenaDestroyed(self.shared.id));
        }
        if byte_len == 0 {
            let sentinel = align_up_u64(self.shared.base_offset, align)
                .ok_or(ArenaError::InvalidAlignment { align })?;
            let end_limit = self
                .shared
                .base_offset
                .saturating_add(self.shared.limit_bytes);
            if sentinel > end_limit {
                state.oom_failures = state.oom_failures.saturating_add(1);
                return Err(ArenaError::OutOfMemory {
                    arena: self.shared.id,
                    requested: 0,
                    available: self
                        .shared
                        .limit_bytes
                        .saturating_sub(state.allocated_bytes),
                });
            }
            return Ok(sentinel);
        }

        let available = self
            .shared
            .limit_bytes
            .saturating_sub(state.allocated_bytes);
        let Some(new_allocated) = state.allocated_bytes.checked_add(byte_len) else {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(ArenaError::OutOfMemory {
                arena: self.shared.id,
                requested: byte_len,
                available,
            });
        };
        if new_allocated > self.shared.limit_bytes {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(ArenaError::OutOfMemory {
                arena: self.shared.id,
                requested: byte_len,
                available,
            });
        }

        let Some(aligned) = state.free_extents.alloc(byte_len, align) else {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(ArenaError::OutOfMemory {
                arena: self.shared.id,
                requested: byte_len,
                available,
            });
        };

        state.guest_allocs.insert(
            aligned,
            GuestAllocEntry {
                len: byte_len,
                align,
            },
        );
        state.allocated_bytes = new_allocated;
        state.guest_allocated_bytes = state.guest_allocated_bytes.saturating_add(byte_len);
        state.peak_bytes = state.peak_bytes.max(new_allocated);
        state.total_allocations = state.total_allocations.saturating_add(1);
        Ok(aligned)
    }

    /// Release a guest Wasm64 linear-memory allocation previously returned by
    /// [`Self::guest_alloc`], matching `parru:l4/os.arena-dealloc`.
    ///
    /// Rejects unknown, double-freed, or layout-mismatched pointers fail-closed.
    pub fn guest_dealloc(&self, ptr: u64, byte_len: u64, align: u64) -> Result<(), ArenaError> {
        if align == 0 || !align.is_power_of_two() || align > MAX_GUEST_ALIGN {
            return Err(ArenaError::InvalidAlignment { align });
        }
        let mut state = lock(&self.shared.state);
        if state.destroyed {
            return Err(ArenaError::ArenaDestroyed(self.shared.id));
        }
        if byte_len == 0 {
            let expected = align_up_u64(self.shared.base_offset, align)
                .ok_or(ArenaError::InvalidAlignment { align })?;
            if ptr != expected {
                return Err(ArenaError::InvalidAllocation {
                    arena: self.shared.id,
                    ptr,
                });
            }
            return Ok(());
        }

        match state.guest_allocs.entry(ptr) {
            Entry::Occupied(occupied) => {
                let entry = *occupied.get();
                if entry.len != byte_len || entry.align != align {
                    return Err(ArenaError::InvalidAllocation {
                        arena: self.shared.id,
                        ptr,
                    });
                }
                occupied.remove();
            }
            Entry::Vacant(_) => {
                return Err(ArenaError::InvalidAllocation {
                    arena: self.shared.id,
                    ptr,
                });
            }
        }
        state
            .free_extents
            .free_and_coalesce(ptr, ptr.saturating_add(byte_len));
        state.allocated_bytes = state.allocated_bytes.saturating_sub(byte_len);
        state.guest_allocated_bytes = state.guest_allocated_bytes.saturating_sub(byte_len);
        state.total_deallocations = state.total_deallocations.saturating_add(1);
        Ok(())
    }

    /// Deterministically reset the arena on compartment reset.
    ///
    /// - Reclaims all guest Wasm64 linear-memory allocations immediately.
    /// - Refuses to proceed if Rust [`L4ArenaAllocator`] allocations remain live
    ///   (preserving strict Rust memory safety and preventing quota bypass).
    /// - Resets `allocated_bytes` and `peak_bytes` to zero and bumps the arena
    ///   generation so stale [`L4ArenaAllocator`] handles fail closed.
    pub fn reset(&self) -> Result<ArenaReclaimReport, ArenaError> {
        let mut state = lock(&self.shared.state);
        if state.destroyed {
            return Err(ArenaError::ArenaDestroyed(self.shared.id));
        }
        if !state.rust_allocs.is_empty() {
            return Err(ArenaError::LiveRustAllocations {
                arena: self.shared.id,
                count: state.rust_allocs.len() as u64,
                bytes: state.rust_allocated_bytes,
            });
        }

        let reclaimed_guest_allocations = state.guest_allocs.len() as u64;
        let reclaimed_guest_bytes = state.guest_allocated_bytes;
        let start = self.shared.base_offset;
        let end = self
            .shared
            .base_offset
            .saturating_add(self.shared.limit_bytes);

        state.guest_allocs.clear();
        state.free_extents.reset(start, end);
        state.allocated_bytes = 0;
        state.guest_allocated_bytes = 0;
        state.peak_bytes = 0;
        state.generation = state.generation.saturating_add(1);

        Ok(ArenaReclaimReport {
            arena: self.shared.id,
            reclaimed_guest_allocations,
            reclaimed_guest_bytes,
            new_generation: state.generation,
        })
    }
}

/// Capability-scoped allocator handle implementing stabilized
/// [`std::alloc::Allocator`] over an [`L4Arena`]'s bounded byte quota.
#[derive(Clone)]
pub struct L4ArenaAllocator {
    shared: Arc<ArenaShared>,
    generation: u64,
}

impl fmt::Debug for L4ArenaAllocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let quota = self.quota();
        formatter
            .debug_struct("L4ArenaAllocator")
            .field("arena", &quota.arena)
            .field("purpose", &quota.purpose)
            .field("generation", &self.generation)
            .field("allocated_bytes", &quota.allocated_bytes)
            .field("limit_bytes", &quota.limit_bytes)
            .finish()
    }
}

impl L4ArenaAllocator {
    /// Arena identifier bound to this allocator capability (lock-free).
    #[inline]
    pub fn arena_id(&self) -> ArenaId {
        self.shared.id
    }

    /// Arena generation captured when this handle was minted.
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Live quota snapshot for the backing arena.
    #[inline]
    pub fn quota(&self) -> ArenaQuota {
        let state = lock(&self.shared.state);
        self.shared.quota_from_state(&state)
    }

    fn allocate_impl(&self, layout: Layout, zeroed: bool) -> Result<NonNull<[u8]>, AllocError> {
        let mut state = lock(&self.shared.state);
        if state.destroyed || state.generation != self.generation {
            return Err(AllocError);
        }
        if layout.size() == 0 {
            drop(state);
            return if zeroed {
                Global.allocate_zeroed(layout)
            } else {
                Global.allocate(layout)
            };
        }

        let size_u64 = u64::try_from(layout.size()).map_err(|_| AllocError)?;
        let Some(new_allocated) = state.allocated_bytes.checked_add(size_u64) else {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(AllocError);
        };
        if new_allocated > self.shared.limit_bytes {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(AllocError);
        }

        let block = if zeroed {
            Global.allocate_zeroed(layout)?
        } else {
            Global.allocate(layout)?
        };
        let ptr = block.cast::<u8>();
        let prev = state.rust_allocs.insert(
            ptr.addr(),
            RustAllocEntry {
                size: layout.size(),
                align: layout.align(),
            },
        );
        debug_assert!(
            prev.is_none(),
            "Global returned an address already tracked as live"
        );
        state.allocated_bytes = new_allocated;
        state.rust_allocated_bytes = state.rust_allocated_bytes.saturating_add(size_u64);
        state.peak_bytes = state.peak_bytes.max(new_allocated);
        state.total_allocations = state.total_allocations.saturating_add(1);

        // Publish exact `layout.size()` so any subsequent fitting layout passed
        // back to `deallocate`/`grow`/`shrink` matches `Global`'s exact layout.
        Ok(NonNull::slice_from_raw_parts(ptr, layout.size()))
    }

    // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Validates tracked `rust_allocs` entry, exact layout match, and checked quota delta before calling `Global::grow*`.
    unsafe fn grow_impl(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
        zeroed: bool,
    ) -> Result<NonNull<[u8]>, AllocError> {
        if new_layout.size() < old_layout.size() {
            return Err(AllocError);
        }
        if old_layout.size() == 0 {
            return self.allocate_impl(new_layout, zeroed);
        }

        let mut state = lock(&self.shared.state);
        if state.destroyed || state.generation != self.generation {
            return Err(AllocError);
        }
        let Some(&entry) = state.rust_allocs.get(&ptr.addr()) else {
            return Err(AllocError);
        };
        if entry.size != old_layout.size() || entry.align != old_layout.align() {
            return Err(AllocError);
        }
        if new_layout.size() == old_layout.size() && new_layout.align() == old_layout.align() {
            return Ok(NonNull::slice_from_raw_parts(ptr, new_layout.size()));
        }

        let delta = u64::try_from(new_layout.size() - old_layout.size()).map_err(|_| AllocError)?;
        let Some(new_allocated) = state.allocated_bytes.checked_add(delta) else {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(AllocError);
        };
        if new_allocated > self.shared.limit_bytes {
            state.oom_failures = state.oom_failures.saturating_add(1);
            return Err(AllocError);
        }

        // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Verified live `Global` allocation with exact `old_layout`; rollback leaves entry intact on error.
        // SAFETY: `ptr` was allocated by `Global` with exact `old_layout` (verified
        // in `rust_allocs` above), and the caller upholds `Allocator::grow`'s
        // ownership contract. On error, `ptr` remains live and untouched.
        let grown = unsafe {
            if zeroed {
                Global.grow_zeroed(ptr, old_layout, new_layout)?
            } else {
                Global.grow(ptr, old_layout, new_layout)?
            }
        };
        let new_ptr = grown.cast::<u8>();
        let updated = RustAllocEntry {
            size: new_layout.size(),
            align: new_layout.align(),
        };
        if new_ptr.addr() == ptr.addr() {
            if let Some(slot) = state.rust_allocs.get_mut(&ptr.addr()) {
                *slot = updated;
            }
        } else {
            state.rust_allocs.remove(&ptr.addr());
            state.rust_allocs.insert(new_ptr.addr(), updated);
        }
        state.allocated_bytes = new_allocated;
        state.rust_allocated_bytes = state.rust_allocated_bytes.saturating_add(delta);
        state.peak_bytes = state.peak_bytes.max(new_allocated);
        state.total_growths = state.total_growths.saturating_add(1);
        Ok(NonNull::slice_from_raw_parts(new_ptr, new_layout.size()))
    }
}

// SAFETY:
// - All non-zero memory blocks come from `std::alloc::Global` and are returned
//   with exact length `layout.size()`, ensuring every fitting layout supplied
//   later to `deallocate`/`grow`/`shrink` has identical size and alignment.
// - Clones of `L4ArenaAllocator` share the same `Arc<ArenaShared>` and
//   `generation`, so allocations remain valid across clones and can be grown,
//   shrunk, or deallocated through any clone.
// - Failed `grow`/`grow_zeroed`/`shrink` calls leave the original block and
//   ledger entry completely untouched.
// - `deallocate` always frees live tracked blocks even if the arena was marked
//   destroyed, preventing leaks while never double-freeing untracked pointers.
// SAFETY-OBLIGATION [U-L4OS-ARENA-01]: `Global` blocks track exact layout in `rust_allocs`, clones share `Arc<ArenaShared>`, failed resize preserves entry, `deallocate` never double-frees.
unsafe impl Allocator for L4ArenaAllocator {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.allocate_impl(layout, false)
    }

    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.allocate_impl(layout, true)
    }

    // SAFETY-OBLIGATION [U-L4OS-ARENA-03]: Verifies exact tracked entry and removes it under lock before freeing outside mutex.
    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() == 0 {
            return;
        }
        {
            let mut state = lock(&self.shared.state);
            match state.rust_allocs.entry(ptr.addr()) {
                Entry::Occupied(occupied) => {
                    let entry = *occupied.get();
                    if entry.size != layout.size() || entry.align != layout.align() {
                        debug_assert!(
                            false,
                            "deallocate called with mismatched layout for tracked allocation"
                        );
                        return;
                    }
                    occupied.remove();
                }
                Entry::Vacant(_) => {
                    debug_assert!(false, "deallocate called with untracked pointer");
                    return;
                }
            }
            let size_u64 = layout.size() as u64;
            state.allocated_bytes = state.allocated_bytes.saturating_sub(size_u64);
            state.rust_allocated_bytes = state.rust_allocated_bytes.saturating_sub(size_u64);
            state.total_deallocations = state.total_deallocations.saturating_add(1);
        }
        // SAFETY-OBLIGATION [U-L4OS-ARENA-03]: Removed from `rust_allocs` under lock; exact `layout` forwarded to `Global::deallocate`.
        // SAFETY: `ptr` was allocated by `Global` with exact `layout` and has
        // just been removed from `rust_allocs` under lock so it cannot be freed twice.
        // Releasing outside the arena mutex minimizes critical-section duration.
        unsafe { Global.deallocate(ptr, layout) };
    }

    // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Forwards validated growth to `grow_impl`.
    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Preconditions forwarded to `grow_impl`.
        // SAFETY: Preconditions forwarded directly from `Allocator::grow`.
        unsafe { self.grow_impl(ptr, old_layout, new_layout, false) }
    }

    // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Forwards validated zeroed growth to `grow_impl`.
    unsafe fn grow_zeroed(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Preconditions forwarded to `grow_impl`.
        // SAFETY: Preconditions forwarded directly from `Allocator::grow_zeroed`.
        unsafe { self.grow_impl(ptr, old_layout, new_layout, true) }
    }

    // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Validates tracked entry and `new_layout.size() <= old_layout.size()` before calling `Global::shrink`/`deallocate`.
    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        if new_layout.size() > old_layout.size() {
            return Err(AllocError);
        }
        let mut state = lock(&self.shared.state);
        if state.destroyed || state.generation != self.generation {
            return Err(AllocError);
        }
        if old_layout.size() == 0 {
            drop(state);
            return Global.allocate(new_layout);
        }
        let Some(&entry) = state.rust_allocs.get(&ptr.addr()) else {
            return Err(AllocError);
        };
        if entry.size != old_layout.size() || entry.align != old_layout.align() {
            return Err(AllocError);
        }
        if new_layout.size() == 0 {
            let zst = Global.allocate(new_layout)?;
            state.rust_allocs.remove(&ptr.addr());
            let old_size_u64 = old_layout.size() as u64;
            state.allocated_bytes = state.allocated_bytes.saturating_sub(old_size_u64);
            state.rust_allocated_bytes = state.rust_allocated_bytes.saturating_sub(old_size_u64);
            state.total_deallocations = state.total_deallocations.saturating_add(1);
            state.total_shrinks = state.total_shrinks.saturating_add(1);
            drop(state);
            // SAFETY-OBLIGATION [U-L4OS-ARENA-03]: Exact tracked `old_layout` removed before calling `Global::deallocate`.
            // SAFETY: `ptr` was allocated by `Global` with exact `old_layout`.
            unsafe { Global.deallocate(ptr, old_layout) };
            return Ok(zst);
        }
        if new_layout.size() == old_layout.size() && new_layout.align() == old_layout.align() {
            return Ok(NonNull::slice_from_raw_parts(ptr, new_layout.size()));
        }

        // SAFETY-OBLIGATION [U-L4OS-ARENA-02]: Verified live `Global` allocation with `new_layout.size() <= old_layout.size()`.
        // SAFETY: `ptr` was allocated by `Global` with exact `old_layout` and
        // `new_layout.size() <= old_layout.size()`.
        let shrunk = unsafe { Global.shrink(ptr, old_layout, new_layout)? };
        let new_ptr = shrunk.cast::<u8>();
        let freed = (old_layout.size() - new_layout.size()) as u64;
        let updated = RustAllocEntry {
            size: new_layout.size(),
            align: new_layout.align(),
        };
        if new_ptr.addr() == ptr.addr() {
            if let Some(slot) = state.rust_allocs.get_mut(&ptr.addr()) {
                *slot = updated;
            }
        } else {
            state.rust_allocs.remove(&ptr.addr());
            state.rust_allocs.insert(new_ptr.addr(), updated);
        }
        state.allocated_bytes = state.allocated_bytes.saturating_sub(freed);
        state.rust_allocated_bytes = state.rust_allocated_bytes.saturating_sub(freed);
        state.total_shrinks = state.total_shrinks.saturating_add(1);
        Ok(NonNull::slice_from_raw_parts(new_ptr, new_layout.size()))
    }
}

/// Deterministic pool partitioning a bounded Wasm64 linear-memory ceiling into
/// isolated, non-overlapping [`L4Arena`] compartments.
///
/// The sum of active arena `limit_bytes` never exceeds `total_limit_bytes`,
/// guaranteeing that one compartment (e.g., user-space scratch or dynamic native
/// bundles) can never starve the privileged kernel or IPC rings.
#[derive(Debug)]
pub struct ArenaPool {
    total_limit_bytes: u64,
    reserved_limit_bytes: u64,
    max_arenas: usize,
    next_id: u32,
    next_va_offset: u64,
    free_va_ranges: Vec<(u64, u64)>,
    /// Sorted by `ArenaId` (monotonically increasing on insert) for cache-local
    /// binary search and deterministic iteration order without BTree indirection.
    arenas: Vec<(ArenaId, L4Arena)>,
}

impl ArenaPool {
    /// Create a bounded arena pool with `total_limit_bytes` capacity and a
    /// maximum active arena count.
    pub fn new(total_limit_bytes: u64, max_arenas: usize) -> Result<Self, ArenaError> {
        if total_limit_bytes == 0 || max_arenas == 0 {
            return Err(ArenaError::InvalidLimit);
        }
        Ok(Self {
            total_limit_bytes,
            reserved_limit_bytes: 0,
            max_arenas,
            next_id: 1,
            next_va_offset: WASM64_PAGE_BYTES,
            free_va_ranges: Vec::new(),
            arenas: Vec::with_capacity(max_arenas.min(16)),
        })
    }

    #[inline]
    fn arena_ref(&self, id: ArenaId) -> Result<&L4Arena, ArenaError> {
        self.arenas
            .binary_search_by_key(&id, |&(entry_id, _)| entry_id)
            .map(|idx| &self.arenas[idx].1)
            .map_err(|_| ArenaError::UnknownArena(id))
    }

    /// Global memory limit across all partitioned arenas.
    pub const fn total_limit_bytes(&self) -> u64 {
        self.total_limit_bytes
    }

    /// Sum of `limit_bytes` currently reserved by active arenas.
    pub const fn reserved_limit_bytes(&self) -> u64 {
        self.reserved_limit_bytes
    }

    /// Unreserved quota available for creating additional arenas.
    pub const fn available_limit_bytes(&self) -> u64 {
        self.total_limit_bytes
            .saturating_sub(self.reserved_limit_bytes)
    }

    /// Sum of currently live `allocated_bytes` across all active arenas.
    pub fn total_allocated_bytes(&self) -> u64 {
        self.arenas.iter().fold(0u64, |acc, (_, arena)| {
            acc.saturating_add(arena.quota().allocated_bytes)
        })
    }

    /// Partition a new bounded arena out of the pool.
    pub fn create_arena(
        &mut self,
        purpose: ArenaPurpose,
        limit_bytes: u64,
    ) -> Result<ArenaId, ArenaError> {
        if limit_bytes == 0 {
            return Err(ArenaError::InvalidLimit);
        }
        if self.arenas.len() >= self.max_arenas {
            return Err(ArenaError::ArenaTableExhausted);
        }
        let available = self.available_limit_bytes();
        let Some(new_reserved) = self.reserved_limit_bytes.checked_add(limit_bytes) else {
            return Err(ArenaError::QuotaExceeded {
                requested: limit_bytes,
                available,
            });
        };
        if new_reserved > self.total_limit_bytes {
            return Err(ArenaError::QuotaExceeded {
                requested: limit_bytes,
                available,
            });
        }

        let va_span =
            align_up_u64(limit_bytes, WASM64_PAGE_BYTES).ok_or(ArenaError::InvalidLimit)?;
        let base_offset = self.reserve_va_range(va_span)?;
        let Some(id) = ArenaId::new(self.next_id) else {
            self.release_va_range(base_offset, va_span);
            return Err(ArenaError::ArenaTableExhausted);
        };
        let Some(next_id) = self.next_id.checked_add(1) else {
            self.release_va_range(base_offset, va_span);
            return Err(ArenaError::ArenaTableExhausted);
        };
        self.next_id = next_id;
        self.reserved_limit_bytes = new_reserved;

        let arena = L4Arena::from_pool_slice(id, purpose, limit_bytes, base_offset, va_span);
        // `id` is strictly monotonically increasing, so pushing preserves sorted order in O(1).
        self.arenas.push((id, arena));
        Ok(id)
    }

    /// Borrow a handle to an active arena by ID.
    pub fn arena(&self, id: ArenaId) -> Result<L4Arena, ArenaError> {
        self.arena_ref(id).cloned()
    }

    /// Mint a generation-bound [`L4ArenaAllocator`] for an active arena.
    pub fn allocator(&self, id: ArenaId) -> Result<L4ArenaAllocator, ArenaError> {
        Ok(self.arena_ref(id)?.allocator())
    }

    /// Allocate `byte_len` bytes aligned to `align` from a guest arena's Wasm64
    /// linear-memory address space (zero `Arc` refcount traffic).
    #[inline]
    pub fn guest_alloc(&self, id: ArenaId, byte_len: u64, align: u64) -> Result<u64, ArenaError> {
        self.arena_ref(id)?.guest_alloc(byte_len, align)
    }

    /// Release a guest Wasm64 linear-memory allocation (zero `Arc` refcount traffic).
    #[inline]
    pub fn guest_dealloc(
        &self,
        id: ArenaId,
        ptr: u64,
        byte_len: u64,
        align: u64,
    ) -> Result<(), ArenaError> {
        self.arena_ref(id)?.guest_dealloc(ptr, byte_len, align)
    }

    /// Inspect live quota counters for a specific arena.
    #[inline]
    pub fn arena_stats(&self, id: ArenaId) -> Result<ArenaQuota, ArenaError> {
        Ok(self.arena_ref(id)?.quota())
    }

    /// Seal a continuation arena before dropping its sole Rust buffer. The
    /// same lock protects allocation, so a retained allocator cannot race
    /// the last deallocation and make the subsequent destroy fail.
    pub(crate) fn seal_for_destroy(
        &mut self,
        id: ArenaId,
        buffer: &[u8],
    ) -> Result<(), ArenaError> {
        let mut state = lock(&self.arena_ref(id)?.shared.state);
        if state.destroyed {
            return Err(ArenaError::ArenaDestroyed(id));
        }
        let owned = NonNull::from(buffer).cast::<u8>().addr();
        if state.rust_allocs.len() != 1 || !state.rust_allocs.contains_key(&owned) {
            return Err(ArenaError::LiveRustAllocations {
                arena: id,
                count: state.rust_allocs.len() as u64,
                bytes: state.rust_allocated_bytes,
            });
        }
        state.destroyed = true;
        Ok(())
    }

    /// List accounting snapshots for all active arenas in deterministic ID order.
    pub fn list_arenas(&self) -> Vec<ArenaQuota> {
        self.arenas.iter().map(|(_, arena)| arena.quota()).collect()
    }

    /// Deterministically reset an active arena, reclaiming all guest allocations
    /// and advancing its generation.
    #[inline]
    pub fn reset_arena(&self, id: ArenaId) -> Result<ArenaReclaimReport, ArenaError> {
        self.arena_ref(id)?.reset()
    }

    /// Destroy an active arena and return its quota and Wasm64 virtual address
    /// range to the pool.
    ///
    /// Fails closed with [`ArenaError::LiveRustAllocations`] if Rust objects
    /// backed by its [`L4ArenaAllocator`] have not yet been dropped.
    pub fn destroy_arena(&mut self, id: ArenaId) -> Result<ArenaReclaimReport, ArenaError> {
        let idx = self
            .arenas
            .binary_search_by_key(&id, |&(entry_id, _)| entry_id)
            .map_err(|_| ArenaError::UnknownArena(id))?;
        let shared = &self.arenas[idx].1.shared;
        let reclaim = {
            let mut state = lock(&shared.state);
            if !state.rust_allocs.is_empty() {
                return Err(ArenaError::LiveRustAllocations {
                    arena: id,
                    count: state.rust_allocs.len() as u64,
                    bytes: state.rust_allocated_bytes,
                });
            }
            let reclaimed_guest_allocations = state.guest_allocs.len() as u64;
            let reclaimed_guest_bytes = state.guest_allocated_bytes;
            state.guest_allocs.clear();
            state.free_extents.clear();
            state.allocated_bytes = 0;
            state.guest_allocated_bytes = 0;
            state.destroyed = true;
            state.generation = state.generation.saturating_add(1);
            ArenaReclaimReport {
                arena: id,
                reclaimed_guest_allocations,
                reclaimed_guest_bytes,
                new_generation: state.generation,
            }
        };
        let limit_bytes = shared.limit_bytes;
        let base_offset = shared.base_offset;
        let va_span = shared.va_span;

        self.arenas.remove(idx);
        self.reserved_limit_bytes = self.reserved_limit_bytes.saturating_sub(limit_bytes);
        self.release_va_range(base_offset, va_span);
        Ok(reclaim)
    }

    fn reserve_va_range(&mut self, va_span: u64) -> Result<u64, ArenaError> {
        for idx in 0..self.free_va_ranges.len() {
            let (start, end) = self.free_va_ranges[idx];
            if end.saturating_sub(start) >= va_span {
                let new_start = start + va_span;
                if new_start == end {
                    self.free_va_ranges.remove(idx);
                } else {
                    self.free_va_ranges[idx].0 = new_start;
                }
                return Ok(start);
            }
        }
        let base = self.next_va_offset;
        let next = base
            .checked_add(va_span)
            .ok_or(ArenaError::ArenaTableExhausted)?;
        self.next_va_offset = next;
        Ok(base)
    }

    fn release_va_range(&mut self, base_offset: u64, va_span: u64) {
        let end = base_offset.saturating_add(va_span);
        let pos = self
            .free_va_ranges
            .partition_point(|&(start, _)| start < base_offset);
        self.free_va_ranges.insert(pos, (base_offset, end));
        if pos + 1 < self.free_va_ranges.len()
            && self.free_va_ranges[pos].1 == self.free_va_ranges[pos + 1].0
        {
            self.free_va_ranges[pos].1 = self.free_va_ranges[pos + 1].1;
            self.free_va_ranges.remove(pos + 1);
        }
        if pos > 0 && self.free_va_ranges[pos - 1].1 == self.free_va_ranges[pos].0 {
            self.free_va_ranges[pos - 1].1 = self.free_va_ranges[pos].1;
            self.free_va_ranges.remove(pos);
        }
    }
}
