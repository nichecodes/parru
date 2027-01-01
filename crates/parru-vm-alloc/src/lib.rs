//! Fixed-base, guarded memory64 backing (isolated TCB crate `parru-vm-alloc`).
//! The allocator owns virtual address space; the Store limiter independently
//! accounts guest-visible linear memory.
//!
//! Primary alpha target is macOS `arm64` (`16 KiB` pages); Linux `x86_64` and
//! `aarch64` are supported for CI and devbox verification. OS page protection,
//! Wasmtime's non-shared memory ownership protocol, and Rust's mapping/pointer
//! guarantees are trusted boundaries, not claims established by tests alone.

use std::alloc::{AllocError, Allocator, Layout};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rustix::mm::{MapFlags, MprotectFlags, ProtFlags, mmap_anonymous, mprotect, munmap};
use wasmtime::{
    Config, InstanceAllocationStrategy, LinearMemory, MemoryCreator, MemoryKind, MemoryRequest,
    MemoryType,
};

const WASM_PAGE: usize = 65_536;
const GUARD_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_CAPACITY: usize = 16 * 1024 * 1024 * 1024;

/// Engine construction policy, not a per-run memory allowance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryBackingConfig {
    pub capacity_bytes: usize,
}

impl Default for MemoryBackingConfig {
    fn default() -> Self {
        Self {
            capacity_bytes: DEFAULT_CAPACITY,
        }
    }
}

impl MemoryBackingConfig {
    pub fn validate(&self) -> wasmtime::Result<()> {
        validate_policy(*self)
            .map(|_| ())
            .map_err(|failure| wasmtime::Error::msg(failure.message()))
    }
}

/// Mapping accounting, not resident memory or total process memory. Reserved
/// bytes include both guards. Event counters saturate; live ledgers do not.
/// `allocations` counts successful OS reservations, including reservations whose
/// initial protection change subsequently failed. Failed unmaps remain live in
/// these counters and increment failures, honestly reporting leaked mappings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryBackingStats {
    pub live_regions: usize,
    pub reserved_bytes: usize,
    pub accessible_bytes: usize,
    pub allocations: usize,
    pub growths: usize,
    pub releases: usize,
    pub failures: usize,
    pub unmap_failures: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Failure {
    None,
    Platform,
    Policy,
    Layout,
    Occupied,
    Capacity,
    Reserve,
    Protect,
    Release,
    Accounting,
    Protocol,
}

impl Failure {
    fn message(self) -> &'static str {
        match self {
            Self::None => "no allocator error",
            Self::Platform => {
                "Wasm region allocator requires 64-bit macOS arm64 or Linux x86_64/aarch64"
            }
            Self::Policy => "invalid Wasm backing capacity or host page geometry",
            Self::Layout => "unsupported Wasm region allocation layout",
            Self::Occupied => "Wasm region allocator already owns an allocation",
            Self::Capacity => "Wasm memory exceeds fixed region capacity",
            Self::Reserve => "Wasm virtual-memory reservation failed",
            Self::Protect => "Wasm virtual-memory protection change failed",
            Self::Release => "Wasm virtual-memory release failed; mapping leaked",
            Self::Accounting => "Wasm backing accounting overflow",
            Self::Protocol => "invalid Wasmtime memory backing request",
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn round_up(size: usize, alignment: usize) -> Option<usize> {
    size.checked_add(alignment.checked_sub(1)?)
        .map(|value| value & !(alignment - 1))
}

fn validate_policy(policy: MemoryBackingConfig) -> Result<usize, Failure> {
    if !cfg!(all(
        target_pointer_width = "64",
        any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    )) {
        return Err(Failure::Platform);
    }
    let page = rustix::param::page_size();
    validate_geometry(policy, page)
}

fn validate_geometry(policy: MemoryBackingConfig, page: usize) -> Result<usize, Failure> {
    let total = policy
        .capacity_bytes
        .checked_add(GUARD_BYTES.checked_mul(2).ok_or(Failure::Policy)?)
        .ok_or(Failure::Policy)?;
    if !page.is_power_of_two()
        || !WASM_PAGE.is_multiple_of(page)
        || !GUARD_BYTES.is_multiple_of(page)
        || policy.capacity_bytes < WASM_PAGE
        || !policy.capacity_bytes.is_multiple_of(WASM_PAGE)
        || total > isize::MAX as usize
    {
        return Err(Failure::Policy);
    }
    Ok(page)
}

pub struct MemoryProvider {
    policy: MemoryBackingConfig,
    stats: Arc<Mutex<MemoryBackingStats>>,
}

impl MemoryProvider {
    pub fn new(policy: MemoryBackingConfig) -> Self {
        Self {
            policy,
            stats: Arc::new(Mutex::new(MemoryBackingStats::default())),
        }
    }

    pub fn configure(self: &Arc<Self>, config: &mut Config) {
        config
            .allocation_strategy(InstanceAllocationStrategy::OnDemand)
            .with_host_memory(self.clone())
            .memory_reservation(u64::try_from(self.policy.capacity_bytes).unwrap_or(u64::MAX))
            .memory_guard_size(GUARD_BYTES as u64)
            .guard_before_linear_memory(true)
            .memory_reservation_for_growth(0)
            .memory_may_move(false)
            .memory_init_cow(false)
            .shared_memory(false);
    }

    pub fn snapshot(&self) -> MemoryBackingStats {
        *lock(&self.stats)
    }

    fn create_memory(
        &self,
        ty: MemoryType,
        minimum: usize,
        maximum: Option<usize>,
        reserved_size_in_bytes: usize,
        guard_size_in_bytes: usize,
        kind: MemoryKind,
    ) -> wasmtime::Result<Box<dyn LinearMemory>> {
        let page =
            validate_policy(self.policy).map_err(|error| wasmtime::Error::msg(error.message()))?;
        if kind != MemoryKind::LinearMemory
            || !ty.is_64()
            || ty.is_shared()
            || ty.page_size() != WASM_PAGE as u64
            || !minimum.is_multiple_of(WASM_PAGE)
            || minimum > self.policy.capacity_bytes
            || reserved_size_in_bytes != self.policy.capacity_bytes
            || guard_size_in_bytes != GUARD_BYTES
            || maximum.is_some_and(|max| max < minimum || max % WASM_PAGE != 0)
        {
            let mut stats = lock(&self.stats);
            stats.failures = stats.failures.saturating_add(1);
            return Err(wasmtime::Error::msg(Failure::Protocol.message()));
        }
        let allocator =
            VmRegionAllocator::new(self.policy.capacity_bytes, page, self.stats.clone());
        let layout = Layout::from_size_align(minimum, page)
            .map_err(|_| wasmtime::Error::msg(Failure::Layout.message()))?;
        let block = allocator
            .allocate_zeroed(layout)
            .map_err(|_| wasmtime::Error::msg(allocator.failure_message()))?;
        Ok(Box::new(RegionMemory {
            allocator,
            block,
            layout,
            logical: minimum,
            maximum,
        }))
    }
}

// SAFETY-OBLIGATION [U-VMALLOC-01]: Creates disjoint exclusively owned guarded mappings validated against engine reservation/guard policy.
// SAFETY: The provider creates independent, exclusively owned guarded mappings.
// It checks the engine's reservation/guard contract before publishing a pointer.
// No memory contents or protection are changed outside Wasmtime's callbacks.
unsafe impl MemoryCreator for MemoryProvider {
    fn new_memory(&self, request: &MemoryRequest<'_>) -> wasmtime::Result<Box<dyn LinearMemory>> {
        self.create_memory(
            request.ty(),
            request.minimum(),
            request.maximum(),
            request.reserved_size_in_bytes(),
            request.guard_size_in_bytes(),
            request.kind(),
        )
    }
}

struct Mapping {
    reservation: NonNull<u8>,
    base: NonNull<u8>,
    reserved_len: usize,
    accessible: usize,
    requested: usize,
    alignment: usize,
    leaked: bool,
}

// SAFETY-OBLIGATION [U-VMALLOC-01]: Owning allocator mutex serializes metadata and protection transitions; exposed pointers follow non-shared LinearMemory ownership.
// SAFETY: The owning allocator serializes metadata and protection changes. The
// only exposed pointers have the ownership/exclusion rules of Allocator and
// Wasmtime's non-shared LinearMemory. Moving metadata cannot move the mapping.
unsafe impl Send for Mapping {}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
struct Faults {
    reserve: bool,
    protect: bool,
    partial_protect: bool,
    rollback: bool,
    rollback_calls: usize,
    release: bool,
}

struct VmRegionAllocator {
    capacity: usize,
    page: usize,
    mapping: Mutex<Option<Mapping>>,
    stats: Arc<Mutex<MemoryBackingStats>>,
    failure: AtomicU8,
    #[cfg(test)]
    faults: Mutex<Faults>,
}

impl VmRegionAllocator {
    fn new(capacity: usize, page: usize, stats: Arc<Mutex<MemoryBackingStats>>) -> Self {
        Self {
            capacity,
            page,
            mapping: Mutex::new(None),
            stats,
            failure: AtomicU8::new(Failure::None as u8),
            #[cfg(test)]
            faults: Mutex::new(Faults::default()),
        }
    }

    fn failure_message(&self) -> &'static str {
        let value = self.failure.load(Ordering::Relaxed);
        match value {
            x if x == Failure::Layout as u8 => Failure::Layout.message(),
            x if x == Failure::Occupied as u8 => Failure::Occupied.message(),
            x if x == Failure::Capacity as u8 => Failure::Capacity.message(),
            x if x == Failure::Reserve as u8 => Failure::Reserve.message(),
            x if x == Failure::Protect as u8 => Failure::Protect.message(),
            x if x == Failure::Release as u8 => Failure::Release.message(),
            x if x == Failure::Accounting as u8 => Failure::Accounting.message(),
            _ => Failure::Protocol.message(),
        }
    }

    fn fail(&self, failure: Failure, stats: &mut MemoryBackingStats) -> AllocError {
        self.failure.store(failure as u8, Ordering::Relaxed);
        stats.failures = stats.failures.saturating_add(1);
        AllocError
    }

    fn layout_len(&self, layout: Layout) -> Result<usize, Failure> {
        if layout.align() > self.page || !self.page.is_multiple_of(layout.align()) {
            return Err(Failure::Layout);
        }
        let accessible = round_up(layout.size(), self.page).ok_or(Failure::Layout)?;
        if accessible > self.capacity || accessible > isize::MAX as usize {
            return Err(Failure::Capacity);
        }
        Ok(accessible)
    }

    fn fits(mapping: &Mapping, ptr: NonNull<u8>, layout: Layout) -> bool {
        !mapping.leaked
            && ptr == mapping.base
            && layout.align() == mapping.alignment
            && (mapping.requested..=mapping.accessible).contains(&layout.size())
    }

    fn protect(&self, ptr: *mut u8, len: usize, writable: bool) -> Result<(), ()> {
        if len == 0 {
            return Ok(());
        }
        #[cfg(test)]
        {
            let mut faults = lock(&self.faults);
            if writable && std::mem::take(&mut faults.partial_protect) {
                drop(faults);
                // SAFETY-OBLIGATION [U-VMALLOC-02]: Test fault-injection partial mprotect strictly inside unpublished tail.
                // SAFETY: This is a page-aligned subset of the same unpublished
                // tail. Simulate a backend that fails after changing some pages.
                let _ = unsafe {
                    mprotect(
                        ptr.cast(),
                        len.min(self.page),
                        MprotectFlags::READ | MprotectFlags::WRITE,
                    )
                };
                return Err(());
            }
            if !writable {
                faults.rollback_calls = faults.rollback_calls.saturating_add(1);
            }
            let injected = if writable {
                &mut faults.protect
            } else {
                &mut faults.rollback
            };
            if *injected {
                *injected = false;
                return Err(());
            }
        }
        let flags = if writable {
            MprotectFlags::READ | MprotectFlags::WRITE
        } else {
            MprotectFlags::empty()
        };
        // SAFETY-OBLIGATION [U-VMALLOC-02]: Page-aligned subrange strictly within `[base, base + capacity)`, never touching guards.
        // SAFETY: Callers supply a page-aligned subrange of this allocator's
        // live reservation. No Rust references cover newly committed tail pages.
        unsafe { mprotect(ptr.cast(), len, flags) }.map_err(|_| ())
    }

    fn commit(&self, mapping: &Mapping, accessible: usize) -> Result<(), ()> {
        let additional = accessible.checked_sub(mapping.accessible).ok_or(())?;
        // SAFETY-OBLIGATION [U-VMALLOC-04]: `mapping.accessible <= accessible <= capacity` preserves provenance inside original mmap reservation.
        // SAFETY: Both offsets lie within the original mapping, whose pointer
        // provenance is retained; subtraction is checked by the caller.
        let tail = unsafe { mapping.base.as_ptr().add(mapping.accessible) };
        if self.protect(tail, additional, true).is_err() {
            // A failed OS call need not promise it changed no pages. Restore the
            // entire attempted tail before preserving the old allocation.
            if self.protect(tail, additional, false).is_err() {
                std::process::abort();
            }
            return Err(());
        }
        Ok(())
    }

    fn release(&self, mapping: &mut Mapping, stats: &mut MemoryBackingStats) {
        if mapping.leaked {
            return;
        }
        let Some(live_regions) = stats.live_regions.checked_sub(1) else {
            std::process::abort();
        };
        let Some(reserved_bytes) = stats.reserved_bytes.checked_sub(mapping.reserved_len) else {
            std::process::abort();
        };
        let Some(accessible_bytes) = stats.accessible_bytes.checked_sub(mapping.accessible) else {
            std::process::abort();
        };
        #[cfg(test)]
        let injected = {
            let mut faults = lock(&self.faults);
            std::mem::take(&mut faults.release)
        };
        #[cfg(not(test))]
        let injected = false;
        // SAFETY-OBLIGATION [U-VMALLOC-03]: Single-owner unmap of exact `[reservation, reserved_len)` with atomic ledger update and no double-unmap.
        // SAFETY: The owning allocation is being deallocated, or unpublished
        // initialization is being rolled back. No valid references remain.
        let result = if injected {
            Err(())
        } else {
            // SAFETY-OBLIGATION [U-VMALLOC-03]: Single-owner unmap of exact `[reservation, reserved_len)`.
            unsafe { munmap(mapping.reservation.as_ptr().cast(), mapping.reserved_len) }
                .map_err(|_| ())
        };
        if result.is_err() {
            mapping.leaked = true;
            stats.unmap_failures = stats.unmap_failures.saturating_add(1);
            self.fail(Failure::Release, stats);
        } else {
            stats.live_regions = live_regions;
            stats.reserved_bytes = reserved_bytes;
            stats.accessible_bytes = accessible_bytes;
            stats.releases = stats.releases.saturating_add(1);
        }
    }

    fn resize(
        &self,
        ptr: NonNull<u8>,
        old: Layout,
        new: Layout,
        zeroed: bool,
    ) -> Result<NonNull<[u8]>, AllocError> {
        let mut slot = lock(&self.mapping);
        let mut stats = lock(&self.stats);
        let accessible = self
            .layout_len(new)
            .map_err(|failure| self.fail(failure, &mut stats))?;
        let Some(mapping) = slot.as_mut() else {
            return Err(self.fail(Failure::Protocol, &mut stats));
        };
        if !Self::fits(mapping, ptr, old)
            || new.size() < old.size()
            || new.align() > self.page
            || !self.page.is_multiple_of(new.align())
        {
            return Err(self.fail(Failure::Layout, &mut stats));
        }
        let additional = accessible
            .checked_sub(mapping.accessible)
            .ok_or_else(|| self.fail(Failure::Layout, &mut stats))?;
        let updated = stats
            .accessible_bytes
            .checked_add(additional)
            .ok_or_else(|| self.fail(Failure::Accounting, &mut stats))?;
        if self.commit(mapping, accessible).is_err() {
            return Err(self.fail(Failure::Protect, &mut stats));
        }
        if zeroed {
            // SAFETY: The old page-rounded slack can have caller-written data;
            // clear that slack, preserving exactly the old layout's prefix.
            // Fresh anonymous tail pages were never exposed to the caller and
            // remain demand-zero: do not force them into resident memory.
            // SAFETY-OBLIGATION [U-VMALLOC-05]: Zeroes caller slack strictly inside committed `[old.size(), mapping.accessible)`.
            unsafe {
                mapping
                    .base
                    .as_ptr()
                    .add(old.size())
                    .write_bytes(0, mapping.accessible - old.size())
            };
        }
        mapping.accessible = accessible;
        mapping.requested = new.size();
        mapping.alignment = new.align();
        stats.accessible_bytes = updated;
        stats.growths = stats.growths.saturating_add(1);
        self.failure.store(Failure::None as u8, Ordering::Relaxed);
        Ok(NonNull::slice_from_raw_parts(mapping.base, accessible))
    }
}

// SAFETY: Every returned allocation is a single exclusively owned mapping's
// writable prefix, never the inaccessible reservation or guards. The mapping
// stays at a fixed base and returned lengths fit isize. Fitting layouts are
// accepted for deallocation/growth, and failed growth retains the old block.
// SAFETY-OBLIGATION [U-VMALLOC-06]: Fixed-base writable prefix with inaccessible guards, checked layouts, monotonic commit, and rollback.
unsafe impl Allocator for VmRegionAllocator {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let mut slot = lock(&self.mapping);
        let mut stats = lock(&self.stats);
        if slot.is_some() {
            return Err(self.fail(Failure::Occupied, &mut stats));
        }
        let accessible = self
            .layout_len(layout)
            .map_err(|failure| self.fail(failure, &mut stats))?;
        let reserved_len = self
            .capacity
            .checked_add(GUARD_BYTES * 2)
            .filter(|&len| len <= isize::MAX as usize)
            .ok_or_else(|| self.fail(Failure::Layout, &mut stats))?;
        let live = stats
            .live_regions
            .checked_add(1)
            .ok_or_else(|| self.fail(Failure::Accounting, &mut stats))?;
        let reserved = stats
            .reserved_bytes
            .checked_add(reserved_len)
            .ok_or_else(|| self.fail(Failure::Accounting, &mut stats))?;
        let total_accessible = stats
            .accessible_bytes
            .checked_add(accessible)
            .ok_or_else(|| self.fail(Failure::Accounting, &mut stats))?;
        #[cfg(test)]
        if std::mem::take(&mut lock(&self.faults).reserve) {
            return Err(self.fail(Failure::Reserve, &mut stats));
        }
        // SAFETY-OBLIGATION [U-VMALLOC-04]: Fresh `PROT_NONE | MAP_PRIVATE` anonymous reservation of overflow-checked `capacity + 2*GUARD_BYTES`.
        // SAFETY: Null requests a fresh anonymous mapping with no preexisting
        // Rust references. No execution or shared access is requested.
        let raw = unsafe {
            mmap_anonymous(
                std::ptr::null_mut(),
                reserved_len,
                ProtFlags::empty(),
                MapFlags::PRIVATE,
            )
        }
        .map_err(|_| self.fail(Failure::Reserve, &mut stats))?;
        let Some(reservation) = NonNull::new(raw.cast::<u8>()) else {
            // A null mapping cannot satisfy Allocator. It is not dereferenced.
            // SAFETY-OBLIGATION [U-VMALLOC-03]: Unmaps unpublished null-address reservation returned by `mmap_anonymous`.
            // SAFETY: raw is the unpublished mapping returned by mmap.
            if unsafe { munmap(raw, reserved_len) }.is_err() {
                stats.live_regions = live;
                stats.reserved_bytes = reserved;
                stats.allocations = stats.allocations.saturating_add(1);
                stats.unmap_failures = stats.unmap_failures.saturating_add(1);
                return Err(self.fail(Failure::Release, &mut stats));
            }
            return Err(self.fail(Failure::Reserve, &mut stats));
        };
        // SAFETY-OBLIGATION [U-VMALLOC-04]: Leading guard offset `GUARD_BYTES < reserved_len` preserves provenance within reservation.
        // SAFETY: The guard offset is inside this fresh mapping. Retain OS
        // mapping provenance instead of round-tripping an integer address.
        let base = unsafe { NonNull::new_unchecked(reservation.as_ptr().add(GUARD_BYTES)) };
        let mut mapping = Mapping {
            reservation,
            base,
            reserved_len,
            accessible: 0,
            requested: layout.size(),
            alignment: layout.align(),
            leaked: false,
        };
        stats.live_regions = live;
        stats.reserved_bytes = reserved;
        stats.allocations = stats.allocations.saturating_add(1);
        if self.commit(&mapping, accessible).is_err() {
            self.fail(Failure::Protect, &mut stats);
            self.release(&mut mapping, &mut stats);
            if mapping.leaked {
                *slot = Some(mapping);
            }
            return Err(AllocError);
        }
        mapping.accessible = accessible;
        stats.accessible_bytes = total_accessible;
        self.failure.store(Failure::None as u8, Ordering::Relaxed);
        let block = NonNull::slice_from_raw_parts(base, accessible);
        *slot = Some(mapping);
        Ok(block)
    }

    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        // Fresh private anonymous pages are zero-filled by the OS; do not touch
        // them merely to instantiate memory and thereby force physical residency.
        self.allocate(layout)
    }

    // SAFETY-OBLIGATION [U-VMALLOC-06]: Validates exact `fits(mapping, ptr, layout)` before releasing reservation.
    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        let mut slot = lock(&self.mapping);
        let mut stats = lock(&self.stats);
        if let Some(mapping) = slot.as_mut() {
            if !Self::fits(mapping, ptr, layout) {
                self.fail(Failure::Protocol, &mut stats);
                return;
            }
            self.release(mapping, &mut stats);
            if !mapping.leaked {
                *slot = None;
            }
        }
    }

    // SAFETY-OBLIGATION [U-VMALLOC-06]: Delegates validated non-shrinking growth to `resize`.
    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old: Layout,
        new: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        self.resize(ptr, old, new, false)
    }

    // SAFETY-OBLIGATION [U-VMALLOC-06]: Delegates validated zeroed growth (slack wiped) to `resize`.
    unsafe fn grow_zeroed(
        &self,
        ptr: NonNull<u8>,
        old: Layout,
        new: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        self.resize(ptr, old, new, true)
    }

    // SAFETY-OBLIGATION [U-VMALLOC-06]: Rejects shrink fail-closed to preserve fixed-base monotonic commit invariant.
    unsafe fn shrink(
        &self,
        _ptr: NonNull<u8>,
        _old: Layout,
        _new: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        Err(self.fail(Failure::Layout, &mut lock(&self.stats)))
    }
}

impl Drop for VmRegionAllocator {
    fn drop(&mut self) {
        let mut slot = lock(&self.mapping);
        if let Some(mapping) = slot.as_mut() {
            self.release(mapping, &mut lock(&self.stats));
        }
    }
}

struct RegionMemory {
    allocator: VmRegionAllocator,
    block: NonNull<[u8]>,
    layout: Layout,
    logical: usize,
    maximum: Option<usize>,
}

// SAFETY-OBLIGATION [U-VMALLOC-01]: Exclusive ownership of non-shared linear memory; metadata mutations require `&mut self`.
// SAFETY: The pointer refers to an exclusively owned non-shared Wasmtime
// memory. Moving the owner never moves the mapping; metadata changes require
// &mut self, and all allocator metadata is synchronized.
unsafe impl Send for RegionMemory {}
// SAFETY-OBLIGATION [U-VMALLOC-01]: Shared references expose only immutable metadata and raw base pointer.
// SAFETY: Shared references only expose immutable metadata/raw pointers. Guest
// access synchronization remains Wasmtime's responsibility for non-shared memory.
unsafe impl Sync for RegionMemory {}

// SAFETY-OBLIGATION [U-VMALLOC-06]: Stable fixed base with leading/trailing guards; only committed zeroed logical prefix is published.
// SAFETY: The full fixed capacity and both guards remain reserved at a stable
// base, only the logical prefix is published, and every newly exposed byte is
// zeroed. Growth publishes metadata only after allocation succeeds.
unsafe impl LinearMemory for RegionMemory {
    fn byte_size(&self) -> usize {
        self.logical
    }
    fn byte_capacity(&self) -> usize {
        self.allocator.capacity
    }
    fn as_ptr(&self) -> *mut u8 {
        self.block.as_ptr().cast::<u8>()
    }

    fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
        if new_size < self.logical
            || !new_size.is_multiple_of(WASM_PAGE)
            || self.maximum.is_some_and(|maximum| new_size > maximum)
        {
            return Err(wasmtime::Error::msg(Failure::Protocol.message()));
        }
        if new_size == self.logical {
            return Ok(());
        }
        let new_layout = Layout::from_size_align(new_size, self.layout.align())
            .map_err(|_| wasmtime::Error::msg(Failure::Layout.message()))?;
        // SAFETY-OBLIGATION [U-VMALLOC-06]: Exclusively owned `&mut self` calls `grow_zeroed` with current `block`/`layout`.
        // SAFETY: block/layout identify the allocator's current allocation; only
        // the owning Wasmtime callback holds &mut self during this transition.
        let block = unsafe {
            self.allocator
                .grow_zeroed(self.block.cast(), self.layout, new_layout)
        }
        .map_err(|_| wasmtime::Error::msg(self.allocator.failure_message()))?;
        self.block = block;
        self.layout = new_layout;
        self.logical = new_size;
        Ok(())
    }
}

impl Drop for RegionMemory {
    fn drop(&mut self) {
        // SAFETY-OBLIGATION [U-VMALLOC-03]: Single-owner drop deallocates matching live mapping after Wasmtime releases references.
        // SAFETY: Wasmtime has relinquished all memory accesses before dropping
        // the exclusively owned backing. The matching allocation is still live.
        unsafe { self.allocator.deallocate(self.block.cast(), self.layout) };
    }
}

#[cfg(all(
    test,
    target_pointer_width = "64",
    any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod tests {
    use super::*;

    fn allocator() -> VmRegionAllocator {
        let policy = MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 4,
        };
        let page = validate_policy(policy).expect("supported test platform");
        VmRegionAllocator::new(policy.capacity_bytes, page, Arc::new(Mutex::default()))
    }

    fn layout(allocator: &VmRegionAllocator, size: usize) -> Layout {
        Layout::from_size_align(size, allocator.page).expect("bounded test layout")
    }

    #[test]
    fn validates_geometry_and_rounding_without_wrapping() {
        assert!(MemoryBackingConfig::default().validate().is_ok());
        for capacity_bytes in [0, 1, WASM_PAGE - 1, WASM_PAGE + 1, usize::MAX] {
            assert!(MemoryBackingConfig { capacity_bytes }.validate().is_err());
        }
        assert_eq!(round_up(usize::MAX, 16_384), None);
        assert_eq!(round_up(0, 16_384), Some(0));
        assert_eq!(round_up(16_385, 16_384), Some(32_768));
    }

    #[test]
    fn zero_length_is_owned_aligned_and_released_exactly_once() {
        let allocator = allocator();
        let stats = allocator.stats.clone();
        let zero = layout(&allocator, 0);
        let block = allocator.allocate_zeroed(zero).expect("zero allocation");
        assert_eq!(block.len(), 0);
        assert_eq!(block.cast::<u8>().as_ptr().addr() % allocator.page, 0);
        assert!(allocator.allocate(zero).is_err());
        assert_eq!(lock(&stats).live_regions, 1);
        assert_eq!(lock(&stats).accessible_bytes, 0);
        // SAFETY: This is the allocator's live zero-length block and layout.
        unsafe { allocator.deallocate(block.cast(), zero) };
        assert_eq!(lock(&stats).releases, 1);
        drop(allocator);
        let result = *lock(&stats);
        assert_eq!(result.releases, 1);
        assert_eq!(result.live_regions, 0);
        assert_eq!(result.reserved_bytes, 0);
        assert_eq!(result.accessible_bytes, 0);
    }

    #[test]
    fn zeroed_growth_stays_put_preserves_prefix_and_zeros_padding() {
        let allocator = allocator();
        let old = layout(&allocator, 19);
        let block = allocator.allocate_zeroed(old).expect("allocation");
        assert_eq!(block.len(), allocator.page);
        let ptr = block.cast::<u8>();
        // SAFETY: The entire returned prefix is writable. No aliasing slices
        // survive a grow call.
        unsafe { ptr.as_ptr().write_bytes(0x7a, block.len()) };
        let new = layout(&allocator, allocator.page + 7);
        // SAFETY: ptr/old are the live block and original fitting layout.
        let grown = unsafe { allocator.grow_zeroed(ptr, old, new) }.expect("growth");
        assert_eq!(grown.cast::<u8>(), ptr);
        assert_eq!(grown.len(), allocator.page * 2);
        // SAFETY: The returned allocation is readable for its full length.
        let data = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), grown.len()) };
        assert!(data[..old.size()].iter().all(|&byte| byte == 0x7a));
        assert!(data[old.size()..].iter().all(|&byte| byte == 0));
        assert_eq!(lock(&allocator.stats).growths, 1);
        // SAFETY: The old allocation was replaced by grown/new.
        unsafe { allocator.deallocate(ptr, new) };
    }

    #[test]
    fn fitting_layouts_are_accepted_and_shrink_is_rejected() {
        let allocator = allocator();
        let original = layout(&allocator, 1);
        let block = allocator.allocate(original).expect("allocation");
        let fitting = layout(&allocator, block.len());
        let larger = layout(&allocator, block.len() * 2);
        // SAFETY: A fitting old layout is permitted by Allocator, even if not
        // identical to the originally requested layout.
        let grown = unsafe { allocator.grow(block.cast(), fitting, larger) }.expect("growth");
        // SAFETY: This valid shrink request leaves the old allocation intact
        // when rejected; it does not create an invalid allocator invocation.
        assert!(unsafe { allocator.shrink(grown.cast(), larger, original) }.is_err());
        // SAFETY: grown/larger remain current after unsuccessful shrink.
        unsafe { allocator.deallocate(grown.cast(), larger) };
    }

    #[test]
    fn unsupported_alignment_and_over_capacity_do_not_reserve() {
        let allocator = allocator();
        let alignment = Layout::from_size_align(1, allocator.page * 2).expect("test alignment");
        assert!(allocator.allocate(alignment).is_err());
        assert!(
            allocator
                .allocate(layout(&allocator, allocator.capacity + 1))
                .is_err()
        );
        assert_eq!(lock(&allocator.stats).allocations, 0);
    }

    #[test]
    fn accounting_overflow_denies_before_os_reservation() {
        for field in 0..3 {
            let allocator = allocator();
            {
                let mut stats = lock(&allocator.stats);
                match field {
                    0 => stats.live_regions = usize::MAX,
                    1 => stats.reserved_bytes = usize::MAX,
                    _ => stats.accessible_bytes = usize::MAX,
                }
            }
            assert!(allocator.allocate(layout(&allocator, WASM_PAGE)).is_err());
            assert_eq!(lock(&allocator.stats).allocations, 0);
            assert_eq!(lock(&allocator.stats).failures, 1);
            assert!(lock(&allocator.mapping).is_none());
        }
    }

    #[test]
    fn injected_reservation_and_initial_commit_failures_do_not_leak() {
        let allocator = allocator();
        lock(&allocator.faults).reserve = true;
        assert!(allocator.allocate(layout(&allocator, WASM_PAGE)).is_err());
        assert_eq!(lock(&allocator.stats).allocations, 0);
        lock(&allocator.faults).protect = true;
        assert!(allocator.allocate(layout(&allocator, WASM_PAGE)).is_err());
        let stats = *lock(&allocator.stats);
        assert_eq!(stats.allocations, 1);
        assert_eq!(stats.releases, 1);
        assert_eq!(stats.live_regions, 0);
        assert_eq!(stats.reserved_bytes, 0);
        assert_eq!(stats.accessible_bytes, 0);
        assert_eq!(stats.unmap_failures, 0);
        assert!(allocator.allocate(layout(&allocator, WASM_PAGE)).is_ok());
    }

    #[test]
    fn growth_failure_keeps_pointer_bytes_and_ledger_then_can_retry() {
        let allocator = allocator();
        let old = layout(&allocator, WASM_PAGE);
        let block = allocator.allocate(old).expect("allocation");
        // SAFETY: The live returned allocation has WASM_PAGE writable bytes.
        unsafe { block.cast::<u8>().as_ptr().write_bytes(0x6b, WASM_PAGE) };
        let before = *lock(&allocator.stats);
        lock(&allocator.faults).partial_protect = true;
        let new = layout(&allocator, WASM_PAGE * 2);
        // SAFETY: A failed grow retains the original live allocation.
        assert!(unsafe { allocator.grow_zeroed(block.cast(), old, new) }.is_err());
        let after = *lock(&allocator.stats);
        assert_eq!(after.live_regions, before.live_regions);
        assert_eq!(after.reserved_bytes, before.reserved_bytes);
        assert_eq!(after.accessible_bytes, before.accessible_bytes);
        assert_eq!(after.growths, before.growths);
        assert_eq!(lock(&allocator.faults).rollback_calls, 1);
        // SAFETY: Old prefix remains accessible after failed growth.
        assert!(
            unsafe { std::slice::from_raw_parts(block.cast::<u8>().as_ptr(), WASM_PAGE) }
                .iter()
                .all(|&byte| byte == 0x6b)
        );
        // SAFETY: Retry uses the unchanged original block/layout.
        let grown = unsafe { allocator.grow_zeroed(block.cast(), old, new) }.expect("retry");
        assert_eq!(grown.cast::<u8>(), block.cast::<u8>());
        // SAFETY: This is the successfully replaced current allocation.
        unsafe { allocator.deallocate(grown.cast(), new) };
    }

    #[test]
    fn two_regions_are_disjoint_and_release_on_owner_drop() {
        let first = allocator();
        let second = VmRegionAllocator::new(first.capacity, first.page, first.stats.clone());
        let a = first
            .allocate(layout(&first, WASM_PAGE))
            .expect("first mapping");
        let b = second
            .allocate(layout(&second, WASM_PAGE))
            .expect("second mapping");
        let a_start = a.cast::<u8>().as_ptr().addr() - GUARD_BYTES;
        let b_start = b.cast::<u8>().as_ptr().addr() - GUARD_BYTES;
        let total = first.capacity + GUARD_BYTES * 2;
        assert!(a_start + total <= b_start || b_start + total <= a_start);
        let stats = first.stats.clone();
        assert_eq!(lock(&stats).live_regions, 2);
        drop(first);
        assert_eq!(lock(&stats).live_regions, 1);
        drop(second);
        assert_eq!(lock(&stats).live_regions, 0);
        assert_eq!(lock(&stats).releases, 2);
    }

    #[test]
    fn unmap_failure_is_explicit_and_does_not_unwind_or_double_release() {
        let allocator = allocator();
        let block_layout = layout(&allocator, WASM_PAGE);
        let block = allocator.allocate(block_layout).expect("allocation");
        let stats = allocator.stats.clone();
        let (raw, len) = {
            let slot = lock(&allocator.mapping);
            let mapping = slot.as_ref().expect("live mapping");
            (mapping.reservation, mapping.reserved_len)
        };
        // Copy only the raw identity for explicit test cleanup after deliberately
        // simulating a failed munmap. No Rust references to memory are created.
        lock(&allocator.faults).release = true;
        // SAFETY: block/layout are current; the backend failure is injected.
        unsafe { allocator.deallocate(block.cast(), block_layout) };
        assert_eq!(lock(&stats).unmap_failures, 1);
        assert_eq!(lock(&stats).live_regions, 1);
        assert_eq!(lock(&stats).releases, 0);
        drop(allocator);
        assert_eq!(lock(&stats).unmap_failures, 1);
        // SAFETY: The injected syscall failure left this complete mapping live,
        // and its owner is now gone with no remaining references.
        unsafe { munmap(raw.as_ptr().cast(), len) }.expect("cleanup injected leak");
    }

    #[test]
    fn provider_enforces_memory64_guard_and_capacity_contract() {
        let provider = MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 2,
        });
        let memory64 = MemoryType::new64(1, None).expect("valid memory64 type");
        let memory = provider
            .create_memory(
                memory64.clone(),
                WASM_PAGE,
                None,
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            )
            .expect("memory64");
        assert_eq!(memory.byte_size(), WASM_PAGE);
        assert_eq!(memory.byte_capacity(), WASM_PAGE * 2);
        assert!(
            provider
                .create_memory(
                    memory64.clone(),
                    WASM_PAGE,
                    None,
                    WASM_PAGE,
                    GUARD_BYTES,
                    MemoryKind::LinearMemory,
                )
                .is_err()
        );
        assert!(
            provider
                .create_memory(
                    memory64.clone(),
                    WASM_PAGE,
                    None,
                    WASM_PAGE * 2,
                    0,
                    MemoryKind::LinearMemory,
                )
                .is_err()
        );
        assert!(
            provider
                .create_memory(
                    memory64,
                    WASM_PAGE,
                    None,
                    WASM_PAGE * 2,
                    GUARD_BYTES,
                    MemoryKind::GcHeap,
                )
                .is_err()
        );
        let memory32 = MemoryType::new(1, Some(1)).expect("valid memory32 type");
        assert!(
            provider
                .create_memory(
                    memory32,
                    WASM_PAGE,
                    Some(WASM_PAGE),
                    WASM_PAGE * 2,
                    GUARD_BYTES,
                    MemoryKind::LinearMemory,
                )
                .is_err()
        );
        drop(memory);
        assert_eq!(provider.snapshot().live_regions, 0);
    }

    #[test]
    fn rollback_failure_aborts_instead_of_returning_unsafe_memory() {
        const CHILD_FLAG: &str = "PARRU_TEST_ABORT_ROLLBACK";
        if std::env::var_os(CHILD_FLAG).as_deref() == Some(std::ffi::OsStr::new("1")) {
            let allocator = allocator();
            {
                let mut faults = lock(&allocator.faults);
                faults.partial_protect = true;
                faults.rollback = true;
            }
            let _ = allocator.allocate(layout(&allocator, WASM_PAGE));
            panic!("unrecoverable protection rollback returned to caller");
        }
        let result = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "tests::rollback_failure_aborts_instead_of_returning_unsafe_memory",
                "--nocapture",
            ])
            .env(CHILD_FLAG, "1")
            .output()
            .expect("spawn isolated rollback failure");
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            result.status.signal(),
            Some(6),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn round_up_4k_and_16k_apple_silicon_boundaries_and_overflow() {
        const PAGE_4K: usize = 4 * 1024;
        const PAGE_16K: usize = 16 * 1024;

        // ACL2 vmalloc-wasm-page-multiple-of-host-page: both 4 KiB and 16 KiB divide
        // WASM_PAGE (64 KiB) and GUARD_BYTES (32 MiB) evenly.
        for page in [PAGE_4K, PAGE_16K] {
            assert!(page.is_power_of_two());
            assert!(WASM_PAGE.is_multiple_of(page));
            assert!(GUARD_BYTES.is_multiple_of(page));

            // Boundary sizes around 0, 1, page, 2*page, WASM_PAGE, and near isize::MAX.
            let samples = [
                0usize,
                1,
                2,
                page - 1,
                page,
                page + 1,
                page * 2 - 1,
                page * 2,
                page * 2 + 1,
                WASM_PAGE - 1,
                WASM_PAGE,
                WASM_PAGE + 1,
                (isize::MAX as usize) - page + 1,
            ];
            for size in samples {
                let aligned = round_up(size, page).expect("non-overflowing round_up");
                assert_eq!(aligned % page, 0);
                assert!(aligned >= size);
                assert!(aligned < size + page);
            }

            // Overflow threshold: largest multiple of `page` <= usize::MAX succeeds; +1 wraps -> None.
            let max_aligned = usize::MAX & !(page - 1);
            assert_eq!(round_up(max_aligned, page), Some(max_aligned));
            assert_eq!(round_up(max_aligned + 1, page), None);
            assert_eq!(round_up(usize::MAX, page), None);
        }

        // Degenerate zero alignment fails closed instead of underflowing `alignment - 1`.
        assert_eq!(round_up(0, 0), None);
        assert_eq!(round_up(1, 0), None);
    }

    #[test]
    fn policy_validation_rejects_isize_max_and_guard_overflow_boundaries() {
        let max_total = isize::MAX as usize;
        let max_cap_raw = max_total - GUARD_BYTES * 2;
        let max_valid_cap = max_cap_raw & !(WASM_PAGE - 1);
        assert!(max_valid_cap >= WASM_PAGE);
        assert!(
            MemoryBackingConfig {
                capacity_bytes: max_valid_cap
            }
            .validate()
            .is_ok()
        );

        // One more Wasm page pushes `capacity + 2*GUARD_BYTES > isize::MAX`.
        let one_over = max_valid_cap + WASM_PAGE;
        assert_eq!(
            validate_policy(MemoryBackingConfig {
                capacity_bytes: one_over
            }),
            Err(Failure::Policy)
        );

        for invalid_cap in [
            0usize,
            1,
            4096,
            16_384,
            WASM_PAGE - 1,
            WASM_PAGE + 1,
            WASM_PAGE * 2 - 1,
            isize::MAX as usize,
            usize::MAX - GUARD_BYTES * 2 + 1,
            usize::MAX - GUARD_BYTES,
            usize::MAX,
        ] {
            assert_eq!(
                validate_policy(MemoryBackingConfig {
                    capacity_bytes: invalid_cap
                }),
                Err(Failure::Policy),
                "expected capacity {invalid_cap} to be rejected"
            );
        }
    }

    #[test]
    fn layout_len_enforces_all_supported_page_and_isize_capacity_bounds() {
        let policy = MemoryBackingConfig {
            capacity_bytes: 64 << 30,
        };
        for page in 0..=2 * WASM_PAGE {
            let accepted = page != 0 && WASM_PAGE.is_multiple_of(page);
            let expected = if accepted {
                Ok(page)
            } else {
                Err(Failure::Policy)
            };
            assert_eq!(validate_geometry(policy, page), expected);
            if !accepted {
                continue;
            }
            let alloc = VmRegionAllocator::new(WASM_PAGE * 4, page, Arc::new(Mutex::default()));
            // Every power-of-two alignment <= host page is accepted and rounded up to host page.
            let mut align = 1usize;
            while align <= page {
                let l0 = Layout::from_size_align(0, align).expect("zero layout");
                assert_eq!(alloc.layout_len(l0), Ok(0));
                let l1 = Layout::from_size_align(1, align).expect("1-byte layout");
                assert_eq!(alloc.layout_len(l1), Ok(page));
                let l_exact = Layout::from_size_align(page, align).expect("page layout");
                assert_eq!(alloc.layout_len(l_exact), Ok(page));
                let l_next = Layout::from_size_align(page + 1, align).expect("next page layout");
                assert_eq!(alloc.layout_len(l_next), Ok(page * 2));
                align *= 2;
            }

            // Alignment > host page fails with Failure::Layout.
            let too_aligned = Layout::from_size_align(page, page * 2).expect("over-aligned");
            assert_eq!(alloc.layout_len(too_aligned), Err(Failure::Layout));
            let wasm_aligned = Layout::from_size_align(WASM_PAGE, WASM_PAGE).expect("wasm align");
            if page == WASM_PAGE {
                assert_eq!(alloc.layout_len(wasm_aligned), Ok(WASM_PAGE));
            } else {
                assert_eq!(alloc.layout_len(wasm_aligned), Err(Failure::Layout));
            }

            // Capacity boundary: exact capacity ok, capacity + 1 fails with Failure::Capacity.
            let at_cap = Layout::from_size_align(WASM_PAGE * 4, page).expect("at cap");
            assert_eq!(alloc.layout_len(at_cap), Ok(WASM_PAGE * 4));
            let over_cap = Layout::from_size_align(WASM_PAGE * 4 + 1, page).expect("over cap");
            assert_eq!(alloc.layout_len(over_cap), Err(Failure::Capacity));

            // Even with a huge synthetic capacity, exact max page-aligned <= isize::MAX succeeds,
            // while +1 byte (valid Layout at align=1) rounds up to isize::MAX + 1 -> Failure::Capacity!
            let huge = VmRegionAllocator::new(usize::MAX, page, Arc::new(Mutex::default()));
            let max_aligned_isize = (isize::MAX as usize) & !(page - 1);
            let at_isize_cliff =
                Layout::from_size_align(max_aligned_isize, page).expect("max aligned layout");
            assert_eq!(huge.layout_len(at_isize_cliff), Ok(max_aligned_isize));
            let past_isize_cliff = Layout::from_size_align(max_aligned_isize + 1, 1);
            if page == 1 {
                assert!(past_isize_cliff.is_err());
            } else {
                let past = past_isize_cliff.expect("past cliff layout");
                assert_eq!(huge.layout_len(past), Err(Failure::Capacity));
            }
        }
    }

    #[test]
    fn guard_pages_are_strictly_disjoint_from_committed_prefix_across_growth() {
        let alloc = allocator();
        let initial = layout(&alloc, WASM_PAGE);
        let block = alloc.allocate_zeroed(initial).expect("initial alloc");
        let base_ptr = block.cast::<u8>();

        let check_disjoint = |expected_acc: usize| {
            let slot = lock(&alloc.mapping);
            let m = slot.as_ref().expect("live mapping");
            let res_start = m.reservation.as_ptr().addr();
            let lin_base = m.base.as_ptr().addr();
            let trail_start = lin_base + alloc.capacity;
            let res_end = res_start + m.reserved_len;

            assert_eq!(lin_base, res_start + GUARD_BYTES);
            assert_eq!(m.reserved_len, alloc.capacity + GUARD_BYTES * 2);
            assert_eq!(res_end, trail_start + GUARD_BYTES);
            assert_eq!(m.accessible, expected_acc);
            assert!(m.accessible <= alloc.capacity);
            // Leading guard [res_start, lin_base) strictly precedes committed [lin_base, lin_base + acc).
            assert!(res_start + GUARD_BYTES <= lin_base);
            // Committed prefix [lin_base, lin_base + acc) strictly precedes trailing guard [trail_start, res_end).
            assert!(lin_base + m.accessible <= trail_start);
        };

        check_disjoint(WASM_PAGE);
        let step2 = layout(&alloc, WASM_PAGE * 2);
        let grown2 = alloc
            .resize(base_ptr, initial, step2, true)
            .expect("grow to 2 pages");
        assert_eq!(grown2.cast::<u8>(), base_ptr);
        check_disjoint(WASM_PAGE * 2);

        let step4 = layout(&alloc, WASM_PAGE * 4);
        let grown4 = alloc
            .resize(base_ptr, step2, step4, true)
            .expect("grow to 4 pages");
        assert_eq!(grown4.cast::<u8>(), base_ptr);
        check_disjoint(WASM_PAGE * 4);
    }

    #[test]
    fn wasmtime_memory64_multi_step_grow_preserves_prefix_and_zeros_tail() {
        let provider = Arc::new(MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 8,
        }));
        let mut config = Config::new();
        provider.configure(&mut config);
        let engine = wasmtime::Engine::new(&config).expect("configure engine");
        let mut store = wasmtime::Store::new(&engine, ());

        let mem_ty = MemoryType::new64(1, Some(6)).expect("memory64 type");
        let mem = wasmtime::Memory::new(&mut store, mem_ty).expect("create memory64");
        let base_addr = mem.data_ptr(&store).addr();
        assert_eq!(base_addr % rustix::param::page_size(), 0);
        assert!(mem.data(&store).iter().all(|&b| b == 0));

        // Fill page 0 with a deterministic non-zero pattern.
        let page0: Vec<u8> = (0..WASM_PAGE)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 8)) as u8) | 1)
            .collect();
        mem.data_mut(&mut store).copy_from_slice(&page0);

        // Multi-step grow: 1 -> 2 -> 4 -> 6 Wasm pages.
        let mut expected = page0;
        for (step_idx, delta) in [(1u8, 1u64), (2u8, 2u64), (3u8, 2u64)] {
            let old_pages = mem.size(&store);
            let prev = mem.grow(&mut store, delta).expect("memory64 grow");
            assert_eq!(prev, old_pages);
            assert_eq!(mem.data_ptr(&store).addr(), base_addr);

            let old_len = expected.len();
            let new_len = old_len + (delta as usize) * WASM_PAGE;
            let view = mem.data(&store);
            assert_eq!(view.len(), new_len);
            // Prefix preserved bit-for-bit; newly committed pages strictly zeroed.
            assert_eq!(&view[..old_len], expected.as_slice());
            assert!(view[old_len..].iter().all(|&b| b == 0));

            let stats = provider.snapshot();
            assert_eq!(stats.live_regions, 1);
            assert_eq!(stats.accessible_bytes, new_len);
            assert_eq!(stats.growths, usize::from(step_idx));

            // Write distinct non-zero marker pattern into newly grown pages.
            let fill = 0x30u8.wrapping_add(step_idx * 17);
            mem.data_mut(&mut store)[old_len..].fill(fill);
            expected.resize(new_len, fill);
        }

        // Exceeding declared max (6 pages) fails cleanly and preserves exact bytes & gauges.
        let snap_before = provider.snapshot();
        assert!(mem.grow(&mut store, 1).is_err());
        assert_eq!(mem.data_ptr(&store).addr(), base_addr);
        assert_eq!(mem.data(&store), expected.as_slice());
        assert_eq!(
            provider.snapshot().accessible_bytes,
            snap_before.accessible_bytes
        );
        assert_eq!(provider.snapshot().growths, snap_before.growths);

        drop(store);
        let final_stats = provider.snapshot();
        assert_eq!(final_stats.live_regions, 0);
        assert_eq!(final_stats.reserved_bytes, 0);
        assert_eq!(final_stats.accessible_bytes, 0);
        assert_eq!(final_stats.allocations, 1);
        assert_eq!(final_stats.releases, 1);
        assert_eq!(final_stats.unmap_failures, 0);
    }

    #[test]
    fn safe_vec_in_vm_region_allocator_multi_step_grow_and_drop() {
        let alloc = allocator();
        let stats = alloc.stats.clone();
        let mut buf: Vec<u8, &VmRegionAllocator> = Vec::new_in(&alloc);

        let chunk1: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        buf.try_reserve_exact(chunk1.len())
            .expect("initial reserve");
        buf.extend_from_slice(&chunk1);
        let base_addr = buf.as_ptr().addr();
        assert_eq!(base_addr % alloc.page, 0);
        assert_eq!(lock(&stats).live_regions, 1);
        assert_eq!(lock(&stats).accessible_bytes, alloc.page);

        // Grow across multiple host pages up to 3 Wasm pages while keeping fixed base.
        let target_len = WASM_PAGE * 2 + 123;
        buf.try_reserve_exact(target_len - buf.len())
            .expect("multi-page grow");
        while buf.len() < target_len {
            buf.push((buf.len() % 239) as u8);
        }
        assert_eq!(buf.as_ptr().addr(), base_addr);
        assert_eq!(&buf[..chunk1.len()], chunk1.as_slice());
        assert!(lock(&stats).growths >= 1);
        assert_eq!(
            lock(&stats).accessible_bytes,
            round_up(buf.capacity(), alloc.page).unwrap()
        );

        // Over-capacity reserve fails closed without mutating existing bytes or base pointer.
        let bytes_before: Vec<u8> = buf.to_vec();
        let acc_before = lock(&stats).accessible_bytes;
        assert!(buf.try_reserve_exact(WASM_PAGE * 10).is_err());
        assert_eq!(buf.as_ptr().addr(), base_addr);
        assert_eq!(buf.as_slice(), bytes_before.as_slice());
        assert_eq!(lock(&stats).accessible_bytes, acc_before);

        drop(buf);
        let after = *lock(&stats);
        assert_eq!(after.live_regions, 0);
        assert_eq!(after.reserved_bytes, 0);
        assert_eq!(after.accessible_bytes, 0);
        assert_eq!(after.releases, 1);
    }

    #[test]
    fn multi_region_interleaved_alloc_grow_free_conserves_shared_ledger() {
        let provider = Arc::new(MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 4,
        }));
        let mut config = Config::new();
        provider.configure(&mut config);
        let engine = wasmtime::Engine::new(&config).expect("engine");
        let per_region_reserved = WASM_PAGE * 4 + GUARD_BYTES * 2;

        let mut live: Vec<(wasmtime::Store<()>, wasmtime::Memory, u8, usize)> = Vec::new();
        let mut expected_allocs = 0usize;
        let mut expected_releases = 0usize;

        let check_invariants = |live: &[(wasmtime::Store<()>, wasmtime::Memory, u8, usize)],
                                expected_allocs: usize,
                                expected_releases: usize| {
            let snap = provider.snapshot();
            let expected_acc: usize = live.iter().map(|(_, _, _, acc)| *acc).sum();
            assert_eq!(snap.live_regions, live.len());
            assert_eq!(snap.reserved_bytes, live.len() * per_region_reserved);
            assert_eq!(snap.accessible_bytes, expected_acc);
            assert_eq!(snap.allocations, expected_allocs);
            assert_eq!(snap.releases, expected_releases);
            assert_eq!(snap.allocations - snap.releases, snap.live_regions);
            assert_eq!(snap.unmap_failures, 0);

            // Verify all live guarded regions are pairwise disjoint and retain distinct patterns.
            let spans: Vec<(usize, usize)> = live
                .iter()
                .map(|(st, m, tag, acc)| {
                    let data = m.data(st);
                    assert_eq!(data.len(), *acc);
                    assert_eq!(data[0], *tag);
                    assert_eq!(data[*acc - 1], *tag);
                    let start = m.data_ptr(st).addr() - GUARD_BYTES;
                    (start, start + per_region_reserved)
                })
                .collect();
            for i in 0..spans.len() {
                for j in (i + 1)..spans.len() {
                    assert!(
                        spans[i].1 <= spans[j].0 || spans[j].1 <= spans[i].0,
                        "regions {i} and {j} overlap"
                    );
                }
            }
        };

        // Phase 1: allocate 6 regions with distinct tags.
        for i in 0..6u8 {
            let mut store = wasmtime::Store::new(&engine, ());
            let mem = wasmtime::Memory::new(&mut store, MemoryType::new64(1, Some(4)).unwrap())
                .expect("alloc region");
            let tag = 0xA0u8 + i;
            mem.data_mut(&mut store).fill(tag);
            live.push((store, mem, tag, WASM_PAGE));
            expected_allocs += 1;
            check_invariants(&live, expected_allocs, expected_releases);
        }

        // Phase 2: grow odd-indexed regions to 3 pages.
        for idx in [1usize, 3, 5] {
            let (store, mem, tag, acc) = &mut live[idx];
            mem.grow(&mut *store, 2).expect("grow odd region");
            assert!(mem.data(&*store)[WASM_PAGE..].iter().all(|&b| b == 0));
            mem.data_mut(&mut *store)[WASM_PAGE..].fill(*tag);
            *acc = WASM_PAGE * 3;
        }
        check_invariants(&live, expected_allocs, expected_releases);

        // Phase 3: release even-indexed regions out of order (4, 2, 0).
        for idx in [4usize, 2, 0] {
            live.remove(idx);
            expected_releases += 1;
            check_invariants(&live, expected_allocs, expected_releases);
        }

        // Phase 4: allocate 2 new regions (2 pages each) and grow an existing survivor to 4 pages.
        for i in 0..2u8 {
            let mut store = wasmtime::Store::new(&engine, ());
            let mem = wasmtime::Memory::new(&mut store, MemoryType::new64(2, Some(4)).unwrap())
                .expect("alloc replacement");
            let tag = 0x50u8 + i;
            mem.data_mut(&mut store).fill(tag);
            live.push((store, mem, tag, WASM_PAGE * 2));
            expected_allocs += 1;
            check_invariants(&live, expected_allocs, expected_releases);
        }
        {
            let (store, mem, tag, acc) = &mut live[0];
            mem.grow(&mut *store, 1).expect("grow survivor to 4");
            mem.data_mut(&mut *store)[*acc..].fill(*tag);
            *acc = WASM_PAGE * 4;
        }
        check_invariants(&live, expected_allocs, expected_releases);

        // Phase 5: release all remaining regions and confirm exact zero ledger.
        while !live.is_empty() {
            live.pop();
            expected_releases += 1;
            check_invariants(&live, expected_allocs, expected_releases);
        }
        assert_eq!(provider.snapshot().live_regions, 0);
        assert_eq!(provider.snapshot().reserved_bytes, 0);
        assert_eq!(provider.snapshot().accessible_bytes, 0);
    }

    #[test]
    fn failed_resize_all_error_modes_preserve_exact_state_and_gauges() {
        let alloc = allocator();
        let page = alloc.page;
        let init_layout = layout(&alloc, 100);

        // Resize with no live mapping fails with Failure::Protocol.
        assert!(
            alloc
                .resize(
                    NonNull::dangling(),
                    init_layout,
                    layout(&alloc, page),
                    false
                )
                .is_err()
        );
        assert_eq!(alloc.failure_message(), Failure::Protocol.message());
        assert_eq!(lock(&alloc.stats).failures, 1);

        let block = alloc.allocate_zeroed(init_layout).expect("allocate");
        let base = block.cast::<u8>();
        let snap_ok = *lock(&alloc.stats);

        // Wrong pointer -> Failure::Layout.
        assert!(
            alloc
                .resize(
                    NonNull::dangling(),
                    init_layout,
                    layout(&alloc, page * 2),
                    false
                )
                .is_err()
        );
        assert_eq!(alloc.failure_message(), Failure::Layout.message());

        // Old size below requested (< 100) -> Failure::Layout.
        assert!(
            alloc
                .resize(base, layout(&alloc, 99), layout(&alloc, page * 2), false)
                .is_err()
        );
        // Old size above accessible (> page) -> Failure::Layout.
        assert!(
            alloc
                .resize(
                    base,
                    layout(&alloc, page + 1),
                    layout(&alloc, page * 2),
                    false
                )
                .is_err()
        );
        // Old alignment mismatch -> Failure::Layout.
        assert!(
            alloc
                .resize(
                    base,
                    Layout::from_size_align(100, page / 2).unwrap(),
                    layout(&alloc, page * 2),
                    false,
                )
                .is_err()
        );
        // Shrinking new.size() < old.size() -> Failure::Layout.
        assert!(
            alloc
                .resize(base, layout(&alloc, 200), layout(&alloc, 150), false)
                .is_err()
        );
        // Over-aligned new layout -> Failure::Layout.
        assert!(
            alloc
                .resize(
                    base,
                    init_layout,
                    Layout::from_size_align(page * 2, page * 2).unwrap(),
                    false,
                )
                .is_err()
        );
        // Over-capacity new layout -> Failure::Capacity.
        assert!(
            alloc
                .resize(base, init_layout, layout(&alloc, alloc.capacity + 1), false)
                .is_err()
        );
        assert_eq!(alloc.failure_message(), Failure::Capacity.message());

        // Verify gauges & mapping metadata remained strictly unchanged through all 7 rejected resizes.
        let snap_after = *lock(&alloc.stats);
        assert_eq!(snap_after.live_regions, snap_ok.live_regions);
        assert_eq!(snap_after.reserved_bytes, snap_ok.reserved_bytes);
        assert_eq!(snap_after.accessible_bytes, snap_ok.accessible_bytes);
        assert_eq!(snap_after.growths, snap_ok.growths);
        assert_eq!(snap_after.failures, snap_ok.failures + 7);
        {
            let slot = lock(&alloc.mapping);
            let m = slot.as_ref().expect("mapping preserved");
            assert_eq!(m.base, base);
            assert_eq!(m.accessible, page);
            assert_eq!(m.requested, 100);
            assert_eq!(m.alignment, page);
        }

        // Accounting overflow during resize -> Failure::Accounting, mapping still untouched.
        let saved_acc = lock(&alloc.stats).accessible_bytes;
        lock(&alloc.stats).accessible_bytes = usize::MAX;
        assert!(
            alloc
                .resize(base, init_layout, layout(&alloc, page * 2), false)
                .is_err()
        );
        assert_eq!(alloc.failure_message(), Failure::Accounting.message());
        lock(&alloc.stats).accessible_bytes = saved_acc;

        // Injected protect fault -> Failure::Protect + rollback called once; retry succeeds!
        lock(&alloc.faults).protect = true;
        assert!(
            alloc
                .resize(base, init_layout, layout(&alloc, page * 2), true)
                .is_err()
        );
        assert_eq!(alloc.failure_message(), Failure::Protect.message());
        assert_eq!(lock(&alloc.faults).rollback_calls, 1);
        assert_eq!(lock(&alloc.stats).accessible_bytes, page);

        let grown = alloc
            .resize(base, init_layout, layout(&alloc, page * 2), true)
            .expect("retry after failures");
        assert_eq!(grown.cast::<u8>(), base);
        assert_eq!(grown.len(), page * 2);
        assert_eq!(lock(&alloc.stats).accessible_bytes, page * 2);
        assert_eq!(lock(&alloc.stats).growths, 1);
    }

    #[test]
    fn release_is_idempotent_on_leaked_mapping_and_rejects_further_resize() {
        let alloc = allocator();
        let stats = alloc.stats.clone();
        let req = layout(&alloc, WASM_PAGE);
        let block = alloc.allocate_zeroed(req).expect("alloc");
        let base = block.cast::<u8>();

        // Inject munmap failure and trigger release directly.
        lock(&alloc.faults).release = true;
        {
            let mut slot = lock(&alloc.mapping);
            let m = slot.as_mut().expect("live mapping");
            alloc.release(m, &mut lock(&stats));
            assert!(m.leaked);
            assert!(!VmRegionAllocator::fits(m, base, req));
        }
        let after_first = *lock(&stats);
        assert_eq!(after_first.unmap_failures, 1);
        assert_eq!(after_first.failures, 1);
        assert_eq!(after_first.live_regions, 1);
        assert_eq!(after_first.releases, 0);

        // Second release on already-leaked mapping is a strict no-op (idempotent).
        {
            let mut slot = lock(&alloc.mapping);
            let m = slot.as_mut().expect("leaked mapping");
            alloc.release(m, &mut lock(&stats));
        }
        assert_eq!(*lock(&stats), after_first);

        // Attempting resize on a leaked mapping fails closed.
        assert!(
            alloc
                .resize(base, req, layout(&alloc, WASM_PAGE * 2), false)
                .is_err()
        );

        // Clean up the OS mapping safely via Drop by clearing the simulated leak flag.
        {
            let mut slot = lock(&alloc.mapping);
            slot.as_mut().expect("mapping").leaked = false;
        }
        drop(alloc);
        let cleaned = *lock(&stats);
        assert_eq!(cleaned.live_regions, 0);
        assert_eq!(cleaned.reserved_bytes, 0);
        assert_eq!(cleaned.accessible_bytes, 0);
        assert_eq!(cleaned.releases, 1);
    }

    #[test]
    fn empty_allocator_drop_and_region_memory_single_release_idempotence() {
        // Dropping an allocator that never allocated is a clean no-op.
        let unused = allocator();
        let unused_stats = unused.stats.clone();
        drop(unused);
        assert_eq!(*lock(&unused_stats), MemoryBackingStats::default());

        // RegionMemory::drop releases once, and the subsequent VmRegionAllocator::drop sees None.
        let provider = MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 2,
        });
        let ty = MemoryType::new64(1, Some(2)).expect("mem64");
        let mem = provider
            .create_memory(
                ty,
                WASM_PAGE,
                Some(WASM_PAGE * 2),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            )
            .expect("create");
        assert_eq!(provider.snapshot().live_regions, 1);
        drop(mem);
        let snap = provider.snapshot();
        assert_eq!(snap.live_regions, 0);
        assert_eq!(snap.releases, 1);
        assert_eq!(snap.unmap_failures, 0);
        assert_eq!(snap.failures, 0);
    }

    #[test]
    fn occupied_allocator_rejects_second_allocation_without_disturbing_live_mapping() {
        let alloc = allocator();
        let req = layout(&alloc, WASM_PAGE);
        let first = alloc.allocate_zeroed(req).expect("first alloc");
        let before = *lock(&alloc.stats);

        assert!(alloc.allocate(req).is_err());
        assert_eq!(alloc.failure_message(), Failure::Occupied.message());
        assert!(alloc.allocate_zeroed(layout(&alloc, 0)).is_err());
        assert_eq!(alloc.failure_message(), Failure::Occupied.message());

        let after = *lock(&alloc.stats);
        assert_eq!(after.live_regions, 1);
        assert_eq!(after.allocations, before.allocations);
        assert_eq!(after.reserved_bytes, before.reserved_bytes);
        assert_eq!(after.accessible_bytes, before.accessible_bytes);
        assert_eq!(after.failures, before.failures + 2);
        assert_eq!(
            lock(&alloc.mapping).as_ref().unwrap().base,
            first.cast::<u8>()
        );
    }

    #[test]
    fn sub_page_same_page_growth_skips_mprotect_and_next_page_triggers_commit() {
        let alloc = allocator();
        let page = alloc.page;
        let l1 = layout(&alloc, 1);
        let block = alloc.allocate_zeroed(l1).expect("1-byte alloc");
        let base = block.cast::<u8>();
        assert_eq!(block.len(), page);

        // Arm protect fault; growing within the same already-committed page requires 0 new pages
        // so `protect(_, 0, true)` returns early without touching the fault latch.
        lock(&alloc.faults).protect = true;
        let l_full = layout(&alloc, page);
        let same_page = alloc
            .resize(base, l1, l_full, true)
            .expect("same-page grow");
        assert_eq!(same_page.cast::<u8>(), base);
        assert_eq!(same_page.len(), page);
        assert!(lock(&alloc.faults).protect);
        assert_eq!(lock(&alloc.stats).growths, 1);
        assert_eq!(lock(&alloc.stats).accessible_bytes, page);

        // Growing to `page + 1` requires a real mprotect commit and trips the armed fault.
        let l_next = layout(&alloc, page + 1);
        assert!(alloc.resize(base, l_full, l_next, true).is_err());
        assert!(!lock(&alloc.faults).protect);
        assert_eq!(alloc.failure_message(), Failure::Protect.message());
        assert_eq!(lock(&alloc.stats).accessible_bytes, page);

        // Retrying now commits page 2 cleanly.
        let grown = alloc
            .resize(base, l_full, l_next, true)
            .expect("second page commit");
        assert_eq!(grown.len(), page * 2);
        assert_eq!(lock(&alloc.stats).accessible_bytes, page * 2);
        assert_eq!(lock(&alloc.stats).growths, 2);
    }

    #[test]
    fn zero_length_allocation_grows_smoothly_across_multiple_pages() {
        let alloc = allocator();
        let page = alloc.page;
        let l0 = layout(&alloc, 0);
        let block = alloc.allocate_zeroed(l0).expect("zero alloc");
        let base = block.cast::<u8>();
        assert_eq!(block.len(), 0);
        assert_eq!(lock(&alloc.stats).accessible_bytes, 0);

        let l1 = layout(&alloc, 1);
        let g1 = alloc.resize(base, l0, l1, true).expect("0 -> 1 byte");
        assert_eq!(g1.cast::<u8>(), base);
        assert_eq!(g1.len(), page);
        assert_eq!(lock(&alloc.stats).accessible_bytes, page);

        let l2 = layout(&alloc, WASM_PAGE * 2);
        let g2 = alloc.resize(base, l1, l2, true).expect("1 -> 2 wasm pages");
        assert_eq!(g2.cast::<u8>(), base);
        assert_eq!(g2.len(), WASM_PAGE * 2);
        assert_eq!(lock(&alloc.stats).accessible_bytes, WASM_PAGE * 2);
        assert_eq!(lock(&alloc.stats).growths, 2);
    }

    #[test]
    fn region_memory_grow_to_enforces_monotonic_alignment_idempotence_and_maximum() {
        let provider = MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 4,
        });
        let ty = MemoryType::new64(1, Some(3)).expect("mem64");
        let mut mem = provider
            .create_memory(
                ty,
                WASM_PAGE,
                Some(WASM_PAGE * 3),
                WASM_PAGE * 4,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            )
            .expect("create RegionMemory");
        let base_ptr = mem.as_ptr();

        // Idempotent grow_to(current) succeeds without bumping growths.
        mem.grow_to(WASM_PAGE).expect("noop grow_to");
        assert_eq!(mem.byte_size(), WASM_PAGE);
        assert_eq!(provider.snapshot().growths, 0);

        // Shrink rejected.
        assert!(mem.grow_to(0).is_err());
        // Unaligned target rejected.
        assert!(mem.grow_to(WASM_PAGE + 1).is_err());
        assert!(mem.grow_to(WASM_PAGE + 4096).is_err());
        // Exceeding declared maximum (3 pages) rejected even though <= capacity (4 pages).
        assert!(mem.grow_to(WASM_PAGE * 4).is_err());
        assert_eq!(mem.byte_size(), WASM_PAGE);
        assert_eq!(provider.snapshot().growths, 0);

        // Valid growth steps keep fixed base pointer and update logical size & gauges.
        mem.grow_to(WASM_PAGE * 2).expect("grow to 2 pages");
        assert_eq!(mem.as_ptr(), base_ptr);
        assert_eq!(mem.byte_size(), WASM_PAGE * 2);
        assert_eq!(provider.snapshot().accessible_bytes, WASM_PAGE * 2);
        assert_eq!(provider.snapshot().growths, 1);

        mem.grow_to(WASM_PAGE * 3).expect("grow to max 3 pages");
        assert_eq!(mem.as_ptr(), base_ptr);
        assert_eq!(mem.byte_size(), WASM_PAGE * 3);
        assert_eq!(provider.snapshot().accessible_bytes, WASM_PAGE * 3);
        assert_eq!(provider.snapshot().growths, 2);

        drop(mem);
        assert_eq!(provider.snapshot().live_regions, 0);
        assert_eq!(provider.snapshot().accessible_bytes, 0);
    }

    #[test]
    fn provider_rejects_every_protocol_violation_and_tallies_failures() {
        let provider = MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 2,
        });
        let mem64 = MemoryType::new64(1, None).expect("mem64");
        let mem32 = MemoryType::new(1, Some(1)).expect("mem32");
        let custom_page = MemoryType::builder()
            .memory64(true)
            .page_size_log2(0)
            .min(1)
            .max(Some(2))
            .build()
            .expect("custom page");
        let shared64 = MemoryType::builder()
            .memory64(true)
            .shared(true)
            .min(1)
            .max(Some(2))
            .build()
            .expect("shared memory64");

        let cases: Vec<(MemoryType, usize, Option<usize>, usize, usize, MemoryKind)> = vec![
            // Non-LinearMemory kind
            (
                mem64.clone(),
                WASM_PAGE,
                None,
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::GcHeap,
            ),
            // 32-bit memory
            (
                mem32,
                WASM_PAGE,
                Some(WASM_PAGE),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Shared memory64
            (
                shared64,
                WASM_PAGE,
                Some(WASM_PAGE * 2),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Non-64KiB Wasm custom page size
            (
                custom_page,
                WASM_PAGE,
                Some(WASM_PAGE * 2),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Unaligned minimum
            (
                mem64.clone(),
                WASM_PAGE + 1,
                None,
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Minimum > capacity
            (
                mem64.clone(),
                WASM_PAGE * 3,
                None,
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Reserved size mismatch
            (
                mem64.clone(),
                WASM_PAGE,
                None,
                WASM_PAGE,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Guard size mismatch
            (
                mem64.clone(),
                WASM_PAGE,
                None,
                WASM_PAGE * 2,
                GUARD_BYTES / 2,
                MemoryKind::LinearMemory,
            ),
            // maximum < minimum
            (
                mem64.clone(),
                WASM_PAGE * 2,
                Some(WASM_PAGE),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
            // Unaligned maximum
            (
                mem64,
                WASM_PAGE,
                Some(WASM_PAGE + 1),
                WASM_PAGE * 2,
                GUARD_BYTES,
                MemoryKind::LinearMemory,
            ),
        ];

        for (idx, (ty, min, max, reserved, guard, kind)) in cases.into_iter().enumerate() {
            assert!(
                provider
                    .create_memory(ty, min, max, reserved, guard, kind)
                    .is_err(),
                "protocol violation case {idx} should fail"
            );
            let snap = provider.snapshot();
            assert_eq!(snap.failures, idx + 1);
            assert_eq!(snap.allocations, 0);
            assert_eq!(snap.live_regions, 0);
        }

        // Invalid provider policy also rejects create_memory before reserving.
        let bad_provider = MemoryProvider::new(MemoryBackingConfig { capacity_bytes: 0 });
        assert!(
            bad_provider
                .create_memory(
                    MemoryType::new64(1, None).unwrap(),
                    0,
                    None,
                    0,
                    GUARD_BYTES,
                    MemoryKind::LinearMemory,
                )
                .is_err()
        );
        assert_eq!(bad_provider.snapshot().allocations, 0);
    }

    #[test]
    fn initial_commit_failure_coupled_with_unmap_failure_records_leaked_mapping() {
        let alloc = allocator();
        let stats = alloc.stats.clone();
        {
            let mut f = lock(&alloc.faults);
            f.protect = true;
            f.release = true;
        }
        assert!(alloc.allocate(layout(&alloc, WASM_PAGE)).is_err());

        let snap = *lock(&stats);
        assert_eq!(snap.allocations, 1);
        assert_eq!(snap.live_regions, 1);
        assert_eq!(snap.accessible_bytes, 0);
        assert_eq!(snap.releases, 0);
        assert_eq!(snap.unmap_failures, 1);
        assert!(lock(&alloc.mapping).as_ref().is_some_and(|m| m.leaked));

        // Clean up the real reservation safely without leaking into the test process.
        lock(&alloc.mapping).as_mut().unwrap().leaked = false;
        drop(alloc);
        let final_snap = *lock(&stats);
        assert_eq!(final_snap.live_regions, 0);
        assert_eq!(final_snap.reserved_bytes, 0);
        assert_eq!(final_snap.releases, 1);
    }

    #[test]
    fn fits_validates_every_precondition_independently() {
        let alloc = allocator();
        let page = alloc.page;
        let req = layout(&alloc, 100);
        let block = alloc.allocate_zeroed(req).expect("alloc");
        let base = block.cast::<u8>();

        let slot = lock(&alloc.mapping);
        let m = slot.as_ref().expect("mapping");

        // Exact requested, interior fitting, and upper accessible boundary all fit.
        assert!(VmRegionAllocator::fits(m, base, layout(&alloc, 100)));
        assert!(VmRegionAllocator::fits(m, base, layout(&alloc, 256)));
        assert!(VmRegionAllocator::fits(m, base, layout(&alloc, page)));

        // Below requested, above accessible, wrong alignment, wrong ptr all fail.
        assert!(!VmRegionAllocator::fits(m, base, layout(&alloc, 99)));
        assert!(!VmRegionAllocator::fits(m, base, layout(&alloc, page + 1)));
        assert!(!VmRegionAllocator::fits(
            m,
            base,
            Layout::from_size_align(100, page / 2).unwrap()
        ));
        assert!(!VmRegionAllocator::fits(
            m,
            NonNull::dangling(),
            layout(&alloc, 100)
        ));
    }

    #[test]
    fn failure_messages_cover_all_variants_and_failure_counter_saturates() {
        let alloc = allocator();
        let variants = [
            Failure::Layout,
            Failure::Occupied,
            Failure::Capacity,
            Failure::Reserve,
            Failure::Protect,
            Failure::Release,
            Failure::Accounting,
            Failure::Protocol,
        ];
        for v in variants {
            alloc.failure.store(v as u8, Ordering::Relaxed);
            assert_eq!(alloc.failure_message(), v.message());
            assert!(!v.message().is_empty());
        }
        assert!(!Failure::None.message().is_empty());
        assert!(!Failure::Platform.message().is_empty());
        assert!(!Failure::Policy.message().is_empty());

        // Saturating failure counter must not wrap at usize::MAX.
        lock(&alloc.stats).failures = usize::MAX;
        assert!(alloc.allocate(layout(&alloc, alloc.capacity + 1)).is_err());
        assert_eq!(lock(&alloc.stats).failures, usize::MAX);
    }

    #[test]
    fn wasmtime_two_isolated_stores_share_provider_without_cross_contamination() {
        let provider = Arc::new(MemoryProvider::new(MemoryBackingConfig {
            capacity_bytes: WASM_PAGE * 4,
        }));
        let mut config = Config::new();
        provider.configure(&mut config);
        let engine = wasmtime::Engine::new(&config).expect("engine");

        let mut store_a = wasmtime::Store::new(&engine, ());
        let mut store_b = wasmtime::Store::new(&engine, ());
        let mem_a = wasmtime::Memory::new(&mut store_a, MemoryType::new64(1, Some(4)).unwrap())
            .expect("mem A");
        let mem_b = wasmtime::Memory::new(&mut store_b, MemoryType::new64(1, Some(4)).unwrap())
            .expect("mem B");

        mem_a.data_mut(&mut store_a).fill(0x11);
        mem_b.data_mut(&mut store_b).fill(0x22);
        mem_a.grow(&mut store_a, 2).expect("grow A");
        mem_b.grow(&mut store_b, 1).expect("grow B");

        assert!(mem_a.data(&store_a)[..WASM_PAGE].iter().all(|&b| b == 0x11));
        assert!(mem_a.data(&store_a)[WASM_PAGE..].iter().all(|&b| b == 0x00));
        assert!(mem_b.data(&store_b)[..WASM_PAGE].iter().all(|&b| b == 0x22));
        assert!(mem_b.data(&store_b)[WASM_PAGE..].iter().all(|&b| b == 0x00));

        let snap = provider.snapshot();
        assert_eq!(snap.live_regions, 2);
        assert_eq!(snap.accessible_bytes, WASM_PAGE * 5);
        assert_eq!(snap.growths, 2);

        drop(store_a);
        assert_eq!(provider.snapshot().live_regions, 1);
        assert_eq!(provider.snapshot().accessible_bytes, WASM_PAGE * 2);
        assert!(mem_b.data(&store_b)[..WASM_PAGE].iter().all(|&b| b == 0x22));

        drop(store_b);
        assert_eq!(provider.snapshot().live_regions, 0);
        assert_eq!(provider.snapshot().accessible_bytes, 0);
        assert_eq!(provider.snapshot().releases, 2);
    }

    #[test]
    fn default_16gib_backing_grows_past_4gib_sparsely_and_caps_at_capacity() {
        const GIB: usize = 1024 * 1024 * 1024;
        const MIB: usize = 1024 * 1024;
        const DEFAULT_16_GIB: usize = 16 * GIB;
        const FOUR_GIB: usize = 4 * GIB;
        const TARGET_BYTES: usize = FOUR_GIB + 64 * MIB;
        const TARGET_PAGES: u64 = (TARGET_BYTES / WASM_PAGE) as u64; // 66_560 pages
        const INIT_PAGES: u64 = 512; // 32 MiB, matching Wasm64 guest initial_pages
        const PROBE_OFFSET: usize = FOUR_GIB + 4096;
        const PROBE_WORD: u64 = 0xD15E_A5E5_C0DE_461Bu64;

        // (a) Default virtual backing ceiling is 16 GiB; higher caller-configured
        // ceilings (e.g. 32 GiB / 64 GiB) remain valid.
        let default_cfg = MemoryBackingConfig::default();
        assert_eq!(default_cfg.capacity_bytes, DEFAULT_16_GIB);
        assert!(default_cfg.validate().is_ok());
        for higher_gib in [32usize, 64usize] {
            assert!(
                MemoryBackingConfig {
                    capacity_bytes: higher_gib * GIB,
                }
                .validate()
                .is_ok()
            );
        }

        #[cfg(target_os = "linux")]
        let read_rss_bytes = || -> Option<usize> {
            let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
            let resident_pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
            resident_pages.checked_mul(rustix::param::page_size())
        };

        #[cfg(target_os = "linux")]
        let rss_before = read_rss_bytes();

        // (b) Create a 16 GiB MemoryProvider backing and grow an unbounded memory64
        // region past 4 GiB (to 4 GiB + 64 MiB = 66,560 pages) without touching
        // the intervening sparse pages.
        let provider = Arc::new(MemoryProvider::new(default_cfg));
        let mut config = Config::new();
        provider.configure(&mut config);
        let engine = wasmtime::Engine::new(&config).expect("configure 16 GiB memory64 engine");
        let mut store = wasmtime::Store::new(&engine, ());

        let mem_ty = MemoryType::new64(INIT_PAGES, None).expect("unbounded memory64 type");
        let mem = wasmtime::Memory::new(&mut store, mem_ty).expect("instantiate 16 GiB backing");
        let base_addr = mem.data_ptr(&store).addr();
        assert_eq!(mem.size(&store), INIT_PAGES);
        assert_eq!(mem.data_size(&store), (INIT_PAGES as usize) * WASM_PAGE);

        let prev_pages = mem
            .grow(&mut store, TARGET_PAGES - INIT_PAGES)
            .expect("grow unbounded memory64 past 4 GiB");
        assert_eq!(prev_pages, INIT_PAGES);
        assert_eq!(mem.size(&store), TARGET_PAGES);
        assert_eq!(mem.data_size(&store), TARGET_BYTES);
        assert_eq!(mem.data_ptr(&store).addr(), base_addr);

        let probe_bytes = PROBE_WORD.to_le_bytes();
        {
            let slice = mem.data_mut(&mut store);
            assert_eq!(&slice[PROBE_OFFSET..PROBE_OFFSET + 8], &[0u8; 8]);
            slice[PROBE_OFFSET..PROBE_OFFSET + 8].copy_from_slice(&probe_bytes);
        }
        assert_eq!(
            &mem.data(&store)[PROBE_OFFSET..PROBE_OFFSET + 8],
            &probe_bytes
        );

        let snap_grown = provider.snapshot();
        assert_eq!(snap_grown.live_regions, 1);
        assert_eq!(snap_grown.reserved_bytes, DEFAULT_16_GIB + GUARD_BYTES * 2);
        assert_eq!(snap_grown.accessible_bytes, TARGET_BYTES);
        assert_eq!(snap_grown.growths, 1);

        #[cfg(target_os = "linux")]
        if let (Some(before), Some(after)) = (rss_before, read_rss_bytes()) {
            let delta = after.saturating_sub(before);
            assert!(
                delta < 64 * MIB,
                "sparse >4 GiB memory64 growth unexpectedly increased RSS by {delta} bytes \
                 (before={before}, after={after})"
            );
        }

        // (c) Growing beyond capacity_bytes (16 GiB) still fails cleanly and preserves
        // base pointer, probe bytes, and accounting gauges.
        let cap_pages = (DEFAULT_16_GIB / WASM_PAGE) as u64;
        let over_cap_delta = (cap_pages - TARGET_PAGES) + 1;
        assert!(mem.grow(&mut store, over_cap_delta).is_err());
        assert_eq!(mem.size(&store), TARGET_PAGES);
        assert_eq!(mem.data_size(&store), TARGET_BYTES);
        assert_eq!(mem.data_ptr(&store).addr(), base_addr);
        assert_eq!(
            &mem.data(&store)[PROBE_OFFSET..PROBE_OFFSET + 8],
            &probe_bytes
        );
        assert_eq!(provider.snapshot().accessible_bytes, TARGET_BYTES);
        assert_eq!(provider.snapshot().growths, 1);

        drop(store);
        let final_stats = provider.snapshot();
        assert_eq!(final_stats.live_regions, 0);
        assert_eq!(final_stats.reserved_bytes, 0);
        assert_eq!(final_stats.accessible_bytes, 0);
        assert_eq!(final_stats.allocations, 1);
        assert_eq!(final_stats.releases, 1);
        assert_eq!(final_stats.unmap_failures, 0);
    }
}
