//! Lock-free Clements O(1) bitset slab allocator, quota-bounded bump arena,
//! and 128-byte-aligned zeroizing secret allocator for Parru.
//!
//! Transplanted and hardened from `wasmos-bench`'s `os_w64_alloc_core` for
//! Apple Silicon (`128 B` cache lines, `16 KiB` hardware pages) and portable
//! zero-SIMD `wasm64` execution. Zero `v128` or WasmGC assumptions.
//!
//! Every remaining `unsafe` site is tagged with `// SAFETY-OBLIGATION [U-L4OS-SLAB-...]`.

use core::alloc::{AllocError, Allocator, Layout};
use core::cell::{Cell, UnsafeCell};
use core::hint::{cold_path, select_unpredictable};
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};

/// Apple Silicon (M1–M4+) L1/L2 cache-line size (128 bytes).
pub const APPLE_CACHE_LINE: usize = 128;

/// Apple Silicon native hardware page size (16 KiB).
pub const APPLE_PAGE_BYTES: usize = 16 * 1024;

/// Number of size classes in [`ClementsSlabPool`].
pub const SLAB_CLASS_COUNT: usize = 6;

/// Size classes served by [`ClementsSlabPool`] (bytes).
pub const SLAB_CLASS_BYTES: [usize; SLAB_CLASS_COUNT] = [64, 128, 256, 512, 1024, 4096];

/// Slots per size class (single `u64` bitmap word for O(1) `lowest_one()`).
pub const SLAB_SLOTS_PER_CLASS: usize = 64;

/// Errors returned by [`ClementsSlab`] and [`ClementsSlabPool`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlabError {
    OutOfMemory,
    InvalidSlot,
    DoubleFree,
    OutOfBounds,
    Misaligned,
    SizeTooLarge { requested: usize, max_slot: usize },
    StaleGeneration,
}

impl core::fmt::Display for SlabError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutOfMemory => f.write_str("Clements slab exhausted"),
            Self::InvalidSlot => f.write_str("invalid Clements slab slot index"),
            Self::DoubleFree => f.write_str("double-free rejected by Clements slab bitmap"),
            Self::OutOfBounds => f.write_str("pointer outside Clements slab backing storage"),
            Self::Misaligned => f.write_str("pointer not aligned to Clements slab stride"),
            Self::SizeTooLarge {
                requested,
                max_slot,
            } => write!(
                f,
                "allocation size {requested} exceeds max slab slot {max_slot}"
            ),
            Self::StaleGeneration => f.write_str("stale Clements slab slot generation"),
        }
    }
}

/// Snapshot counters for a single [`ClementsSlab`] or aggregate [`ClementsSlabPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClementsSlabStats {
    pub capacity_slots: usize,
    pub allocated_slots: usize,
    pub peak_slots: usize,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub rejected_frees: u64,
    pub slot_bytes: usize,
}

/// Handle returned by [`ClementsSlab::alloc_slot`] pairing slot index with a
/// monotonic per-slot generation counter for stale-handle rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlabSlotHandle {
    pub slot_index: usize,
    pub generation: NonZeroU32,
}

/// 128-byte Apple Silicon cache-line-aligned backing array for [`ClementsSlab`].
#[repr(C, align(128))]
pub struct AlignedSlabBuffer<const SLOTS: usize, const SLOT_BYTES: usize>(
    UnsafeCell<[[u8; SLOT_BYTES]; SLOTS]>,
);

// SAFETY-OBLIGATION [U-L4OS-SLAB-01]: Individual slots are pairwise disjoint and exclusively owned while their bit is cleared in `ClementsSlab::free_mask`.
unsafe impl<const SLOTS: usize, const SLOT_BYTES: usize> Sync
    for AlignedSlabBuffer<SLOTS, SLOT_BYTES>
{
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> AlignedSlabBuffer<SLOTS, SLOT_BYTES> {
    /// Create a zero-initialized cache-line-aligned slab buffer.
    pub const fn new_zeroed() -> Self {
        Self(UnsafeCell::new([[0u8; SLOT_BYTES]; SLOTS]))
    }

    #[inline(always)]
    fn base_ptr(&self) -> *mut u8 {
        self.0.get() as *mut u8
    }
}

/// Lock-free O(1) Clements bitset slab allocator supporting up to 64 slots per
/// bitmap word, per-slot `NonZeroU32` generations, and strict double-free /
/// bounds / alignment rejection.
pub struct ClementsSlab<const SLOTS: usize, const SLOT_BYTES: usize> {
    storage: alloc::boxed::Box<AlignedSlabBuffer<SLOTS, SLOT_BYTES>>,
    free_mask: AtomicU64,
    generations: [AtomicU64; SLOTS],
    peak_slots: AtomicU64,
    total_allocs: AtomicU64,
    total_frees: AtomicU64,
    rejected_frees: AtomicU64,
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> ClementsSlab<SLOTS, SLOT_BYTES> {
    const INIT_MASK: u64 = {
        assert!(SLOTS > 0 && SLOTS <= 64);
        assert!(SLOT_BYTES > 0);
        if SLOTS == 64 {
            u64::MAX
        } else {
            (1u64 << SLOTS) - 1
        }
    };

    /// Allocate a new zero-initialized slab on the backing heap (no global
    /// ambient allocations occur during `alloc_slot` / `free_slot`).
    pub fn new() -> Self {
        Self {
            storage: alloc::boxed::Box::new(AlignedSlabBuffer::new_zeroed()),
            free_mask: AtomicU64::new(Self::INIT_MASK),
            generations: core::array::from_fn(|_| AtomicU64::new(1)),
            peak_slots: AtomicU64::new(0),
            total_allocs: AtomicU64::new(0),
            total_frees: AtomicU64::new(0),
            rejected_frees: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub const fn capacity_slots(&self) -> usize {
        SLOTS
    }

    #[inline(always)]
    pub const fn slot_bytes(&self) -> usize {
        SLOT_BYTES
    }

    #[inline(always)]
    pub fn free_slots(&self) -> usize {
        (self.free_mask.load(Ordering::Acquire) & Self::INIT_MASK).count_ones() as usize
    }

    #[inline(always)]
    pub fn allocated_slots(&self) -> usize {
        SLOTS.saturating_sub(self.free_slots())
    }

    /// O(1) lock-free slot allocation using `lowest_one()` (`trailing_zeros`).
    #[inline]
    pub fn alloc_slot(&self) -> Result<SlabSlotHandle, SlabError> {
        let mut chosen = SLOTS;
        let res = self
            .free_mask
            .try_update(Ordering::AcqRel, Ordering::Acquire, |mask| {
                let live = mask & Self::INIT_MASK;
                let bit = live.lowest_one()?;
                chosen = bit as usize;
                Some(live & !live.isolate_lowest_one())
            });
        if res.is_err() || chosen >= SLOTS {
            cold_path();
            return Err(SlabError::OutOfMemory);
        }
        let gen_raw = (self.generations[chosen].load(Ordering::Acquire) as u32).max(1);
        let generation = NonZeroU32::new(gen_raw).unwrap_or(NonZeroU32::MIN);
        let used = self.allocated_slots() as u64;
        let _ = self
            .peak_slots
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |prev| {
                if used > prev { Some(used) } else { None }
            });
        self.total_allocs.fetch_add(1, Ordering::Relaxed);
        Ok(SlabSlotHandle {
            slot_index: chosen,
            generation,
        })
    }

    /// O(1) lock-free slot release rejecting out-of-bounds indices, stale
    /// generations, and double-frees. Zeroizes slot payload before returning
    /// the bit to `free_mask`.
    pub fn free_slot(&self, handle: SlabSlotHandle) -> Result<(), SlabError> {
        let idx = handle.slot_index;
        if idx >= SLOTS {
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::InvalidSlot);
        }
        let bit = 1u64 << idx;
        if (self.free_mask.load(Ordering::Acquire) & bit) != 0 {
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::DoubleFree);
        }
        let cur_gen = (self.generations[idx].load(Ordering::Acquire) as u32).max(1);
        if cur_gen != handle.generation.get() {
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::StaleGeneration);
        }
        self.zeroize_slot(idx);
        let next_gen = cur_gen.checked_add(1).unwrap_or(1) as u64;
        self.generations[idx].store(next_gen, Ordering::Release);
        let prev = self.free_mask.fetch_or(bit, Ordering::AcqRel);
        if (prev & bit) != 0 {
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::DoubleFree);
        }
        self.total_frees.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Copy `src` into an owned slot, zero-padding the tail up to `SLOT_BYTES`.
    pub fn write_slot(&self, handle: SlabSlotHandle, src: &[u8]) -> Result<(), SlabError> {
        if src.len() > SLOT_BYTES {
            return Err(SlabError::SizeTooLarge {
                requested: src.len(),
                max_slot: SLOT_BYTES,
            });
        }
        let idx = self.validate_live_handle(handle)?;
        let ptr = self.slot_ptr(idx);
        // SAFETY-OBLIGATION [U-L4OS-SLAB-02]: `validate_live_handle` verified `idx < SLOTS`, slot bit is cleared (live), and generation matches. `src.len() <= SLOT_BYTES`.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len());
            if src.len() < SLOT_BYTES {
                ptr::write_bytes(ptr.add(src.len()), 0, SLOT_BYTES - src.len());
            }
        }
        Ok(())
    }

    /// Copy `len` bytes from an owned slot into `dst`.
    pub fn read_slot(&self, handle: SlabSlotHandle, dst: &mut [u8]) -> Result<(), SlabError> {
        if dst.len() > SLOT_BYTES {
            return Err(SlabError::SizeTooLarge {
                requested: dst.len(),
                max_slot: SLOT_BYTES,
            });
        }
        let idx = self.validate_live_handle(handle)?;
        let ptr = self.slot_ptr(idx);
        // SAFETY-OBLIGATION [U-L4OS-SLAB-02]: `validate_live_handle` verified `idx < SLOTS`, slot bit is cleared (live), and generation matches. `dst.len() <= SLOT_BYTES`.
        unsafe {
            ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    /// Reset all slots to free, zeroize every slot byte, and bump every live
    /// slot's generation counter so stale handles fail closed.
    pub fn zeroize_all(&self) {
        for idx in 0..SLOTS {
            self.zeroize_slot(idx);
            let cur = (self.generations[idx].load(Ordering::Acquire) as u32).max(1);
            let next = cur.checked_add(1).unwrap_or(1) as u64;
            self.generations[idx].store(next, Ordering::Release);
        }
        self.free_mask.store(Self::INIT_MASK, Ordering::Release);
    }

    pub fn stats(&self) -> ClementsSlabStats {
        ClementsSlabStats {
            capacity_slots: SLOTS,
            allocated_slots: self.allocated_slots(),
            peak_slots: self.peak_slots.load(Ordering::Relaxed) as usize,
            total_allocs: self.total_allocs.load(Ordering::Relaxed),
            total_frees: self.total_frees.load(Ordering::Relaxed),
            rejected_frees: self.rejected_frees.load(Ordering::Relaxed),
            slot_bytes: SLOT_BYTES,
        }
    }

    #[inline(always)]
    fn slot_ptr(&self, idx: usize) -> *mut u8 {
        self.storage.base_ptr().wrapping_add(idx * SLOT_BYTES)
    }

    fn validate_live_handle(&self, handle: SlabSlotHandle) -> Result<usize, SlabError> {
        let idx = handle.slot_index;
        if idx >= SLOTS {
            return Err(SlabError::InvalidSlot);
        }
        if (self.free_mask.load(Ordering::Acquire) & (1u64 << idx)) != 0 {
            return Err(SlabError::StaleGeneration);
        }
        let cur_gen = (self.generations[idx].load(Ordering::Acquire) as u32).max(1);
        if cur_gen != handle.generation.get() {
            return Err(SlabError::StaleGeneration);
        }
        Ok(idx)
    }

    fn zeroize_slot(&self, idx: usize) {
        let ptr = self.slot_ptr(idx);
        let align = core::mem::align_of::<u64>();
        let prefix = ptr.align_offset(align).min(SLOT_BYTES);
        let aligned_bytes = SLOT_BYTES - prefix;
        let words = aligned_bytes >> 3;
        let rem = aligned_bytes & 7;
        let tail_start = prefix + (words << 3);
        // SAFETY-OBLIGATION [U-L4OS-SLAB-03]: `idx < SLOTS`, `ptr` spans `SLOT_BYTES`, `[0, prefix)` and `[tail_start, SLOT_BYTES)` use byte-aligned `*mut u8`, and when `words > 0` `ptr.add(prefix)` is 8-byte aligned with `prefix + words * 8 <= SLOT_BYTES`.
        unsafe {
            for j in 0..prefix {
                ptr::write_volatile(ptr.add(j), 0);
            }
            if words > 0 {
                let word_ptr = ptr.add(prefix) as *mut u64;
                for i in 0..words {
                    ptr::write_volatile(word_ptr.add(i), 0);
                }
            }
            for j in tail_start..(tail_start + rem) {
                ptr::write_volatile(ptr.add(j), 0);
            }
        }
    }

    /// Raw pointer allocation path used by `Allocator`.
    fn alloc_raw_ptr(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        if layout.size() > SLOT_BYTES || layout.align() > APPLE_CACHE_LINE {
            cold_path();
            return Err(AllocError);
        }
        let handle = self.alloc_slot().map_err(|_| AllocError)?;
        let off = handle.slot_index.strict_mul(SLOT_BYTES);
        let ptr = NonNull::new(self.storage.base_ptr().wrapping_add(off)).ok_or(AllocError)?;
        Ok(NonNull::slice_from_raw_parts(ptr, SLOT_BYTES))
    }

    /// Bounds-checked deallocation inverse used by `Allocator`.
    fn dealloc_raw_ptr(&self, ptr: NonNull<u8>) {
        let Some(off) = (ptr.as_ptr() as usize).checked_sub(self.storage.base_ptr() as usize)
        else {
            cold_path();
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let idx = off / SLOT_BYTES;
        let valid = idx < SLOTS && off.is_multiple_of(SLOT_BYTES);
        if select_unpredictable(valid, 1u32, 0u32) == 0 {
            cold_path();
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let bit = 1u64 << idx;
        if (self.free_mask.load(Ordering::Acquire) & bit) != 0 {
            cold_path();
            self.rejected_frees.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.zeroize_slot(idx);
        let cur_gen = (self.generations[idx].load(Ordering::Acquire) as u32).max(1);
        let next_gen = cur_gen.checked_add(1).unwrap_or(1) as u64;
        self.generations[idx].store(next_gen, Ordering::Release);
        self.free_mask.fetch_or(bit, Ordering::AcqRel);
        self.total_frees.fetch_add(1, Ordering::Relaxed);
    }
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> Default for ClementsSlab<SLOTS, SLOT_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> Drop for ClementsSlab<SLOTS, SLOT_BYTES> {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

// SAFETY-OBLIGATION [U-L4OS-SLAB-04]: Bitset clearing guarantees pairwise disjoint slots of `SLOT_BYTES`; `deallocate` validates base offset, alignment, and double-free.
unsafe impl<const SLOTS: usize, const SLOT_BYTES: usize> Allocator
    for ClementsSlab<SLOTS, SLOT_BYTES>
{
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.alloc_raw_ptr(layout)
    }

    // SAFETY-OBLIGATION [U-L4OS-SLAB-04]: Delegates to bounds/alignment/double-free-checked `dealloc_raw_ptr`.
    unsafe fn deallocate(&self, ptr: NonNull<u8>, _layout: Layout) {
        self.dealloc_raw_ptr(ptr);
    }
}

/// Handle identifying an allocation within [`ClementsSlabPool`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolSlotHandle {
    pub class_index: usize,
    pub slot: SlabSlotHandle,
}

/// Multi-class O(1) Clements bitset slab pool covering `64`, `128`, `256`,
/// `512`, `1024`, and `4096` byte slots (`64` slots per class = `384` slots).
pub struct ClementsSlabPool {
    s64: ClementsSlab<SLAB_SLOTS_PER_CLASS, 64>,
    s128: ClementsSlab<SLAB_SLOTS_PER_CLASS, 128>,
    s256: ClementsSlab<SLAB_SLOTS_PER_CLASS, 256>,
    s512: ClementsSlab<SLAB_SLOTS_PER_CLASS, 512>,
    s1024: ClementsSlab<SLAB_SLOTS_PER_CLASS, 1024>,
    s4096: ClementsSlab<SLAB_SLOTS_PER_CLASS, 4096>,
}

impl ClementsSlabPool {
    pub fn new() -> Self {
        Self {
            s64: ClementsSlab::new(),
            s128: ClementsSlab::new(),
            s256: ClementsSlab::new(),
            s512: ClementsSlab::new(),
            s1024: ClementsSlab::new(),
            s4096: ClementsSlab::new(),
        }
    }

    /// Select the smallest size class fitting `size` bytes.
    pub const fn class_for_size(size: usize) -> Option<usize> {
        if size <= 64 {
            Some(0)
        } else if size <= 128 {
            Some(1)
        } else if size <= 256 {
            Some(2)
        } else if size <= 512 {
            Some(3)
        } else if size <= 1024 {
            Some(4)
        } else if size <= 4096 {
            Some(5)
        } else {
            None
        }
    }

    /// Allocate a slot from the smallest fitting size class.
    pub fn alloc_for_size(&self, size: usize) -> Result<PoolSlotHandle, SlabError> {
        let Some(class_index) = Self::class_for_size(size) else {
            return Err(SlabError::SizeTooLarge {
                requested: size,
                max_slot: 4096,
            });
        };
        let slot = match class_index {
            0 => self.s64.alloc_slot()?,
            1 => self.s128.alloc_slot()?,
            2 => self.s256.alloc_slot()?,
            3 => self.s512.alloc_slot()?,
            4 => self.s1024.alloc_slot()?,
            _ => self.s4096.alloc_slot()?,
        };
        Ok(PoolSlotHandle { class_index, slot })
    }

    /// Free a previously allocated pool slot (zeroizing its payload).
    pub fn free_slot(&self, handle: PoolSlotHandle) -> Result<(), SlabError> {
        match handle.class_index {
            0 => self.s64.free_slot(handle.slot),
            1 => self.s128.free_slot(handle.slot),
            2 => self.s256.free_slot(handle.slot),
            3 => self.s512.free_slot(handle.slot),
            4 => self.s1024.free_slot(handle.slot),
            5 => self.s4096.free_slot(handle.slot),
            _ => Err(SlabError::InvalidSlot),
        }
    }

    /// Write bytes into an owned pool slot.
    pub fn write_slot(&self, handle: PoolSlotHandle, src: &[u8]) -> Result<(), SlabError> {
        match handle.class_index {
            0 => self.s64.write_slot(handle.slot, src),
            1 => self.s128.write_slot(handle.slot, src),
            2 => self.s256.write_slot(handle.slot, src),
            3 => self.s512.write_slot(handle.slot, src),
            4 => self.s1024.write_slot(handle.slot, src),
            5 => self.s4096.write_slot(handle.slot, src),
            _ => Err(SlabError::InvalidSlot),
        }
    }

    /// Read bytes from an owned pool slot.
    pub fn read_slot(&self, handle: PoolSlotHandle, dst: &mut [u8]) -> Result<(), SlabError> {
        match handle.class_index {
            0 => self.s64.read_slot(handle.slot, dst),
            1 => self.s128.read_slot(handle.slot, dst),
            2 => self.s256.read_slot(handle.slot, dst),
            3 => self.s512.read_slot(handle.slot, dst),
            4 => self.s1024.read_slot(handle.slot, dst),
            5 => self.s4096.read_slot(handle.slot, dst),
            _ => Err(SlabError::InvalidSlot),
        }
    }

    /// Zeroize and release all slots across all 6 size classes.
    pub fn zeroize_all(&self) {
        self.s64.zeroize_all();
        self.s128.zeroize_all();
        self.s256.zeroize_all();
        self.s512.zeroize_all();
        self.s1024.zeroize_all();
        self.s4096.zeroize_all();
    }

    /// Return per-class statistics for all 6 size classes.
    pub fn class_stats(&self) -> [ClementsSlabStats; SLAB_CLASS_COUNT] {
        [
            self.s64.stats(),
            self.s128.stats(),
            self.s256.stats(),
            self.s512.stats(),
            self.s1024.stats(),
            self.s4096.stats(),
        ]
    }

    /// Return aggregate statistics across all 6 size classes.
    pub fn aggregate_stats(&self) -> ClementsSlabStats {
        let classes = self.class_stats();
        let mut out = ClementsSlabStats::default();
        for c in classes {
            out.capacity_slots += c.capacity_slots;
            out.allocated_slots += c.allocated_slots;
            out.peak_slots += c.peak_slots;
            out.total_allocs = out.total_allocs.saturating_add(c.total_allocs);
            out.total_frees = out.total_frees.saturating_add(c.total_frees);
            out.rejected_frees = out.rejected_frees.saturating_add(c.rejected_frees);
        }
        out
    }
}

impl Default for ClementsSlabPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Strictly aligned, quota-bounded bump arena with O(1) in-place grow for the
/// most recent allocation and wholesale `reset()`.
pub struct QuotaBumpArena<'a> {
    buf: &'a UnsafeCell<[u8]>,
    offset: Cell<usize>,
    quota_bytes: usize,
    last_ptr: Cell<usize>,
}

impl<'a> QuotaBumpArena<'a> {
    pub const fn new(buf: &'a UnsafeCell<[u8]>, quota_bytes: usize) -> Self {
        Self {
            buf,
            offset: Cell::new(0),
            quota_bytes,
            last_ptr: Cell::new(0),
        }
    }

    #[inline(always)]
    pub fn reset(&self) {
        self.offset.set(0);
        self.last_ptr.set(0);
    }

    #[inline(always)]
    pub fn used_bytes(&self) -> usize {
        self.offset.get()
    }

    #[inline(always)]
    pub fn remaining_bytes(&self) -> usize {
        self.quota_bytes.saturating_sub(self.used_bytes())
    }

    #[inline(always)]
    pub fn alloc_raw(&self, align: usize, size: usize) -> Option<NonNull<u8>> {
        let a = align.max(1).next_power_of_two();
        let base_ptr = self.buf.get() as *mut u8;
        let base_addr = base_ptr as usize;
        let cur = self.offset.get();
        let cur_addr = base_addr.checked_add(cur)?;
        let aligned_addr = cur_addr.checked_add(a - 1)? & !(a - 1);
        let aligned = aligned_addr.checked_sub(base_addr)?;
        let end = aligned.checked_add(size)?;
        if end > self.quota_bytes {
            cold_path();
            return None;
        }
        let ptr = base_ptr.wrapping_add(aligned);
        self.offset.set(end);
        self.last_ptr.set(ptr as usize);
        NonNull::new(ptr)
    }
}

// SAFETY-OBLIGATION [U-L4OS-SLAB-05]: Monotonic aligned bump bounds within `quota_bytes`; in-place grow only extends `last_ptr`; fallback copy targets disjoint newly bumped region >= prior offset.
unsafe impl<'a> Allocator for QuotaBumpArena<'a> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        if layout.size() == 0 {
            return Ok(NonNull::slice_from_raw_parts(layout.dangling_ptr(), 0));
        }
        let padded = layout.pad_to_align();
        let ptr = self
            .alloc_raw(padded.align(), padded.size())
            .ok_or(AllocError)?;
        Ok(NonNull::slice_from_raw_parts(ptr, padded.size()))
    }

    // SAFETY-OBLIGATION [U-L4OS-SLAB-05]: In-place grow only extends `last_ptr` within `quota_bytes`; fallback copies to disjoint region >= old offset.
    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        let old_sz = old_layout.size();
        let new_sz = new_layout.size();
        if new_sz <= old_sz && (ptr.as_ptr() as usize).is_multiple_of(new_layout.align()) {
            return Ok(NonNull::slice_from_raw_parts(ptr, old_sz));
        }
        let base_ptr = self.buf.get() as *mut u8 as usize;
        if ptr.as_ptr() as usize == self.last_ptr.get()
            && (ptr.as_ptr() as usize).is_multiple_of(new_layout.align())
            && let Some(start_off) = (ptr.as_ptr() as usize).checked_sub(base_ptr)
        {
            let end_off = start_off.checked_add(new_sz).ok_or(AllocError)?;
            if end_off <= self.quota_bytes {
                self.offset.set(end_off);
                return Ok(NonNull::slice_from_raw_parts(ptr, new_sz));
            }
        }
        let new_mem = self.allocate(new_layout)?;
        // SAFETY-OBLIGATION [U-L4OS-SLAB-05]: `new_mem` starts at aligned offset >= prior `offset` >= old end, strictly disjoint from `ptr[0..old_sz]`.
        unsafe {
            ptr::copy_nonoverlapping(ptr.as_ptr(), new_mem.as_ptr() as *mut u8, old_sz);
        }
        Ok(new_mem)
    }

    // SAFETY-OBLIGATION [U-L4OS-SLAB-05]: Monotonic bump shrink narrows slice length without moving or freeing backing memory.
    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        _old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        Ok(NonNull::slice_from_raw_parts(ptr, new_layout.size()))
    }

    // SAFETY-OBLIGATION [U-L4OS-SLAB-05]: Bump arena reclaims memory wholesale on `reset()`.
    unsafe fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {}
}

/// Wrapper allocator aligning every allocation to `128 B` Apple Silicon cache
/// lines and volatile-zeroizing every byte in `[0, layout.size())` before
/// forwarding deallocation.
pub struct ZeroizingSecretAllocator<A: Allocator> {
    inner: A,
}

impl<A: Allocator> ZeroizingSecretAllocator<A> {
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }

    #[inline(always)]
    pub fn inner(&self) -> &A {
        &self.inner
    }
}

// SAFETY-OBLIGATION [U-L4OS-SLAB-06]: Enforces >= 128 B alignment on allocate and identical layout on deallocate after volatile-wiping every byte in [0, layout.size()).
unsafe impl<A: Allocator> Allocator for ZeroizingSecretAllocator<A> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let aligned = layout.align_to(APPLE_CACHE_LINE).map_err(|_| AllocError)?;
        self.inner.allocate(aligned)
    }

    // SAFETY-OBLIGATION [U-L4OS-SLAB-06]: Volatile-zeroizes every byte in `[0, layout.size())` before forwarding exact aligned deallocation.
    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        let p = ptr.as_ptr();
        let words = layout.size() >> 3;
        let rem = layout.size() & 7;
        for i in 0..words {
            // SAFETY-OBLIGATION [U-L4OS-SLAB-06]: `ptr` is 128 B aligned and `i * 8 < layout.size()`.
            unsafe { ptr::write_volatile((p as *mut u64).add(i), 0) };
        }
        let tail_start = words << 3;
        for j in tail_start..(tail_start + rem) {
            // SAFETY-OBLIGATION [U-L4OS-SLAB-06]: `j` spans exact remaining tail bytes `[8*floor(size/8), size)`.
            unsafe { ptr::write_volatile(p.add(j), 0) };
        }
        let aligned = layout.align_to(APPLE_CACHE_LINE).unwrap_or(layout);
        // SAFETY-OBLIGATION [U-L4OS-SLAB-06]: Forwards the exact `aligned` layout originally allocated from `self.inner`.
        unsafe { self.inner.deallocate(ptr, aligned) };
    }
}

#[cfg(test)]
mod slab_alignment_tests {
    use super::ClementsSlab;

    fn assert_all_slots_zeroize_cleanly<const SLOTS: usize, const SLOT_BYTES: usize>() {
        let slab = ClementsSlab::<SLOTS, SLOT_BYTES>::new();
        let pattern = [0xA5u8; SLOT_BYTES];
        let zeros = [0u8; SLOT_BYTES];
        let mut handles = alloc::vec::Vec::with_capacity(SLOTS);
        for _ in 0..SLOTS {
            let h = slab.alloc_slot().expect("alloc");
            slab.write_slot(h, &pattern).expect("write");
            handles.push(h);
        }
        // Free slots in reverse order so odd/unaligned indices are zeroized first.
        for h in handles.into_iter().rev() {
            slab.free_slot(h).expect("free");
        }
        // Re-allocate every slot and verify every byte was zeroized without UB.
        let mut buf = [0xFFu8; SLOT_BYTES];
        for _ in 0..SLOTS {
            let h = slab.alloc_slot().expect("realloc");
            slab.read_slot(h, &mut buf).expect("read");
            assert_eq!(
                buf, zeros,
                "slot bytes not fully zeroized for SLOT_BYTES={SLOT_BYTES}"
            );
        }
        slab.zeroize_all();
    }

    #[test]
    fn zeroize_slot_handles_all_unaligned_strides_and_residues() {
        assert_all_slots_zeroize_cleanly::<9, 1>();
        assert_all_slots_zeroize_cleanly::<9, 3>();
        assert_all_slots_zeroize_cleanly::<9, 7>();
        assert_all_slots_zeroize_cleanly::<9, 13>();
        assert_all_slots_zeroize_cleanly::<9, 19>();
        assert_all_slots_zeroize_cleanly::<9, 24>();
    }
}
