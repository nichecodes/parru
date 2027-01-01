//! In-runtime L4-OS cooperative continuation, `setjmp`/`longjmp`, and Itanium
//! C++ exception-handling state machine (`#![forbid(unsafe_code)]`, `#![no_std]`
//! core with `std`-gated [`L4ArenaContScheduler`]).
//!
//! Composes Parru's verified Rust 1.102 `core::alloc::Allocator` primitives:
//! - [`ClementsSlabPool`] backs bounded C++ exception slots plus a pre-reserved
//!   emergency `std::bad_alloc` slot so OOM-during-unwind cannot trap.
//! - [`L4ArenaAllocator`] (under `feature = "std"`) backs each continuation's
//!   linear shadow stack and disjoint C stack slice with generation-guarded
//!   ABA immunity and O(1) quota reclamation on destroy.
//!
//! Zero Wasmtime `wasm_exceptions`, zero WasmGC, zero POSIX `ucontext`/threads.

use alloc::vec::Vec;
use core::fmt;

use crate::slab::{APPLE_CACHE_LINE, ClementsSlabPool, PoolSlotHandle, SlabError};

/// Maximum simultaneously live cooperative continuations per runtime instance.
pub const MAX_L4_CONTINUATIONS: usize = 64;

/// Maximum live C++ exception objects in the regular [`ClementsSlabPool`] ring
/// before falling back to the pre-reserved emergency `std::bad_alloc` slot.
pub const MAX_L4_EXN_SLOTS: usize = 64;

/// Maximum nested active catch frames (`__cxa_begin_catch` / `__cxa_end_catch`).
pub const MAX_L4_CATCH_DEPTH: usize = 32;

/// Sentinel slot id reserved for the emergency `std::bad_alloc` exception.
pub const EMERGENCY_BAD_ALLOC_SLOT: u32 = u32::MAX;

/// Reserved root continuation handle representing the main guest stack.
pub const ROOT_CONT_SLOT: u32 = 0;

/// Canonical generation for the immutable root continuation (matching ACL2
/// `*parru-root-cont-gen*` and guest C `pack_handle(0, 1)`).
pub const ROOT_CONT_GEN: u32 = 1;

/// Maximum valid continuation generation before fail-closed exhaustion (matching
/// ACL2 `*u32-max*` and guest C `UINT32_MAX` in `g_cont_gens`).
pub const MAX_CONT_GENERATION: u32 = u32::MAX;

/// Cooperative continuation & exception state stored in shared linear memory
/// (`__parru_cont_mode`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ContMode {
    #[default]
    Normal = 0,
    UnwindingCppExn = 1,
    UnwindingLongjmp = 2,
    Suspending = 3,
    Rewinding = 4,
}

impl ContMode {
    pub const fn from_i32(raw: i32) -> Option<Self> {
        match raw {
            0 => Some(Self::Normal),
            1 => Some(Self::UnwindingCppExn),
            2 => Some(Self::UnwindingLongjmp),
            3 => Some(Self::Suspending),
            4 => Some(Self::Rewinding),
            _ => None,
        }
    }

    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    pub const fn is_unwinding(self) -> bool {
        matches!(self, Self::UnwindingCppExn | Self::UnwindingLongjmp)
    }
}

/// ABA-immune continuation identifier carrying a monotonically increasing 32-bit
/// non-zero generation matching the canonical 64-bit wire layout `(gen << 32) | slot`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContHandle {
    pub slot: u32,
    pub generation: u32,
}

impl ContHandle {
    pub const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Pack into the canonical 64-bit `(generation << 32) | slot` guest/ACL2 handle.
    pub const fn pack_u64(self) -> u64 {
        ((self.generation as u64) << 32) | (self.slot as u64)
    }

    /// Unpack from the canonical 64-bit `(generation << 32) | slot` guest/ACL2 handle.
    pub const fn unpack_u64(raw: u64) -> Self {
        Self {
            slot: (raw & 0xFFFF_FFFF) as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

/// Errors produced by [`L4ContShadowStack`], [`L4ExnSlab`], and schedulers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum L4ContError {
    ShadowOverflow {
        requested: usize,
        remaining: usize,
    },
    ShadowUnderflow {
        requested: usize,
        used: usize,
    },
    StackBoundsViolation,
    InvalidHandle(ContHandle),
    CannotDestroyActive(ContHandle),
    CannotDestroyRoot,
    TableExhausted,
    GenerationExhausted {
        slot: u32,
    },
    InvalidStackSize,
    InvalidModeTransition {
        from: ContMode,
        to: ContMode,
    },
    QuotaExceeded {
        requested: u64,
        available: u64,
    },
    ExnTableFull,
    ExnNotFound(u64),
    ExnNoFreeReference(u64),
    ExnNotPending(u64),
    ExnRefcountOverflow,
    ExnPinnedByCatchStack {
        exn_id: u64,
        refcount: u32,
        catch_refs: usize,
    },
    CatchDepthExhausted,
    CatchStackEmpty,
    Slab(SlabError),
    #[cfg(feature = "std")]
    Arena(crate::arena::ArenaError),
}

impl fmt::Display for L4ContError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShadowOverflow {
                requested,
                remaining,
            } => write!(
                f,
                "continuation shadow stack overflow: requested {requested} B, remaining {remaining} B"
            ),
            Self::ShadowUnderflow { requested, used } => write!(
                f,
                "continuation shadow stack underflow: requested {requested} B, used {used} B"
            ),
            Self::StackBoundsViolation => {
                f.write_str("continuation C stack bounds invariant violated")
            }
            Self::InvalidHandle(h) => {
                write!(
                    f,
                    "invalid or stale continuation handle ({}, gen={})",
                    h.slot, h.generation
                )
            }
            Self::CannotDestroyActive(h) => {
                write!(
                    f,
                    "cannot destroy active continuation ({}, gen={})",
                    h.slot, h.generation
                )
            }
            Self::CannotDestroyRoot => f.write_str("cannot destroy root continuation"),
            Self::TableExhausted => {
                write!(
                    f,
                    "continuation table exhausted (max {MAX_L4_CONTINUATIONS})"
                )
            }
            Self::GenerationExhausted { slot } => {
                write!(
                    f,
                    "continuation slot {slot} generation counter exhausted (max {MAX_CONT_GENERATION})"
                )
            }
            Self::InvalidStackSize => f.write_str("continuation stack sizes must be non-zero"),
            Self::InvalidModeTransition { from, to } => {
                write!(f, "invalid continuation mode transition {from:?} -> {to:?}")
            }
            Self::QuotaExceeded {
                requested,
                available,
            } => write!(
                f,
                "continuation arena quota exceeded: requested {requested} B, available {available} B"
            ),
            Self::ExnTableFull => f.write_str("exception metadata table full"),
            Self::ExnNotFound(id) => write!(f, "unknown exception id {id}"),
            Self::ExnNoFreeReference(id) => {
                write!(f, "exception {id} has no unclaimed reference to throw")
            }
            Self::ExnNotPending(id) => write!(f, "exception {id} has no pending throw to catch"),
            Self::ExnRefcountOverflow => f.write_str("exception reference count overflow"),
            Self::ExnPinnedByCatchStack {
                exn_id,
                refcount,
                catch_refs,
            } => write!(
                f,
                "exception {exn_id} refcount {refcount} is pinned by {catch_refs} active catch frame(s)"
            ),
            Self::CatchDepthExhausted => {
                write!(f, "catch stack depth exhausted (max {MAX_L4_CATCH_DEPTH})")
            }
            Self::CatchStackEmpty => f.write_str("catch stack is empty"),
            Self::Slab(err) => write!(f, "exception slab error: {err}"),
            #[cfg(feature = "std")]
            Self::Arena(err) => write!(f, "continuation arena reclamation failed: {err}"),
        }
    }
}

impl From<SlabError> for L4ContError {
    fn from(value: SlabError) -> Self {
        Self::Slab(value)
    }
}

/// Bounds-checked shadow-stack frame cursor paired with a disjoint C stack slice.
///
/// The C stack grows downward (`c_stack_base <= sp <= c_stack_top`), while the
/// cooperative shadow stack grows upward (`base <= cursor <= limit`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct L4ContShadowStack {
    base: usize,
    cursor: usize,
    limit: usize,
    c_stack_base: u64,
    c_stack_top: u64,
    bytes: Vec<u8>,
}

impl L4ContShadowStack {
    pub fn new(
        shadow_bytes: usize,
        c_stack_base: u64,
        c_stack_size: u64,
    ) -> Result<Self, L4ContError> {
        if shadow_bytes == 0 || c_stack_size == 0 {
            return Err(L4ContError::InvalidStackSize);
        }
        let c_stack_top = c_stack_base
            .checked_add(c_stack_size)
            .ok_or(L4ContError::StackBoundsViolation)?;
        if !c_stack_base.is_multiple_of(APPLE_CACHE_LINE as u64) || !c_stack_top.is_multiple_of(16)
        {
            return Err(L4ContError::StackBoundsViolation);
        }
        Ok(Self {
            base: 0,
            cursor: 0,
            limit: shadow_bytes,
            c_stack_base,
            c_stack_top,
            bytes: alloc::vec![0u8; shadow_bytes],
        })
    }

    pub const fn base(&self) -> usize {
        self.base
    }

    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub const fn used(&self) -> usize {
        self.cursor.saturating_sub(self.base)
    }

    pub const fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.cursor)
    }

    pub const fn c_stack_base(&self) -> u64 {
        self.c_stack_base
    }

    pub const fn c_stack_top(&self) -> u64 {
        self.c_stack_top
    }

    pub fn push(&mut self, data: &[u8]) -> Result<usize, L4ContError> {
        let len = data.len();
        let next = self
            .cursor
            .checked_add(len)
            .ok_or(L4ContError::ShadowOverflow {
                requested: len,
                remaining: self.remaining(),
            })?;
        if next > self.limit {
            return Err(L4ContError::ShadowOverflow {
                requested: len,
                remaining: self.remaining(),
            });
        }
        self.bytes[self.cursor..next].copy_from_slice(data);
        self.cursor = next;
        Ok(self.cursor)
    }

    pub fn pop(&mut self, out: &mut [u8]) -> Result<usize, L4ContError> {
        let len = out.len();
        if len > self.used() {
            return Err(L4ContError::ShadowUnderflow {
                requested: len,
                used: self.used(),
            });
        }
        let start = self.cursor - len;
        out.copy_from_slice(&self.bytes[start..self.cursor]);
        self.bytes[start..self.cursor].fill(0);
        self.cursor = start;
        Ok(self.cursor)
    }

    pub fn push_frame(&mut self, site_id: u32, payload: &[u8]) -> Result<usize, L4ContError> {
        let len = u32::try_from(payload.len()).map_err(|_| L4ContError::InvalidStackSize)?;
        let total = payload
            .len()
            .checked_add(8)
            .ok_or(L4ContError::ShadowOverflow {
                requested: payload.len(),
                remaining: self.remaining(),
            })?;
        if total > self.remaining() {
            return Err(L4ContError::ShadowOverflow {
                requested: total,
                remaining: self.remaining(),
            });
        }
        self.push(payload)?;
        self.push(&len.to_le_bytes())?;
        self.push(&site_id.to_le_bytes())
    }

    pub fn pop_frame(&mut self) -> Result<(u32, Vec<u8>), L4ContError> {
        if self.used() < 8 {
            return Err(L4ContError::ShadowUnderflow {
                requested: 8,
                used: self.used(),
            });
        }
        // Peek first so malformed frames and allocation failures leave the stack intact.
        let header = self.cursor - 8;
        let len = u32::from_le_bytes(self.bytes[header..header + 4].try_into().unwrap());
        let site_id = u32::from_le_bytes(self.bytes[header + 4..self.cursor].try_into().unwrap());
        let payload_len = usize::try_from(len).map_err(|_| L4ContError::InvalidStackSize)?;
        let remaining_bytes = self.used() - 8;
        if payload_len > remaining_bytes {
            return Err(L4ContError::ShadowUnderflow {
                requested: payload_len,
                used: remaining_bytes,
            });
        }
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(payload_len)
            .map_err(|_| L4ContError::QuotaExceeded {
                requested: u64::from(len),
                available: 0,
            })?;
        let start = header - payload_len;
        payload.extend_from_slice(&self.bytes[start..header]);
        self.rewind_to(start)?;
        Ok((site_id, payload))
    }

    pub fn rewind_to(&mut self, saved_cursor: usize) -> Result<(), L4ContError> {
        if saved_cursor < self.base || saved_cursor > self.cursor {
            return Err(L4ContError::ShadowUnderflow {
                requested: saved_cursor,
                used: self.used(),
            });
        }
        self.bytes[saved_cursor..self.cursor].fill(0);
        self.cursor = saved_cursor;
        Ok(())
    }

    pub fn reset(&mut self) {
        self.bytes[self.base..self.cursor].fill(0);
        self.cursor = self.base;
    }
}

/// Metadata for a single live Itanium C++ exception allocated in [`L4ExnSlab`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L4ExnMeta {
    pub id: u64,
    pub type_info_id: u64,
    pub payload_size: usize,
    pub refcount: u32,
    /// References currently in flight, excluding the ones held by catch frames.
    pub pending_throws: u32,
    pub is_emergency: bool,
    pub slot: Option<PoolSlotHandle>,
}

/// Conservation telemetry for [`L4ExnSlab`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct L4ExnStats {
    pub live_exceptions: usize,
    pub total_allocated: u64,
    pub total_freed: u64,
    pub total_refcount: u64,
    pub emergency_active: bool,
    pub emergency_uses: u64,
    pub uncaught_exceptions: u32,
    pub caught_depth: usize,
}

/// Bounded C++ exception object pool backed by [`ClementsSlabPool`] plus a
/// pre-reserved emergency `std::bad_alloc` slot.
pub struct L4ExnSlab {
    pool: ClementsSlabPool,
    slots: [Option<L4ExnMeta>; MAX_L4_EXN_SLOTS],
    emergency_meta: Option<L4ExnMeta>,
    emergency_payload: [u8; 64],
    catch_stack: [u64; MAX_L4_CATCH_DEPTH],
    caught_depth: usize,
    uncaught_exceptions: u32,
    next_id: u64,
    total_allocated: u64,
    total_freed: u64,
    emergency_uses: u64,
}

impl Default for L4ExnSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl L4ExnSlab {
    pub fn new() -> Self {
        Self {
            pool: ClementsSlabPool::new(),
            slots: [None; MAX_L4_EXN_SLOTS],
            emergency_meta: None,
            emergency_payload: [0u8; 64],
            catch_stack: [0u64; MAX_L4_CATCH_DEPTH],
            caught_depth: 0,
            uncaught_exceptions: 0,
            next_id: 1,
            total_allocated: 0,
            total_freed: 0,
            emergency_uses: 0,
        }
    }

    pub fn alloc_exception(
        &mut self,
        type_info_id: u64,
        payload: &[u8],
    ) -> Result<u64, L4ContError> {
        let Some(empty_idx) = self.slots.iter().position(Option::is_none) else {
            return Err(L4ContError::ExnTableFull);
        };
        let handle = self.pool.alloc_for_size(payload.len().max(1))?;
        if !payload.is_empty()
            && let Err(err) = self.pool.write_slot(handle, payload)
        {
            let _ = self.pool.free_slot(handle);
            return Err(err.into());
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.slots[empty_idx] = Some(L4ExnMeta {
            id,
            type_info_id,
            payload_size: payload.len(),
            refcount: 1,
            pending_throws: 0,
            is_emergency: false,
            slot: Some(handle),
        });
        self.total_allocated = self.total_allocated.saturating_add(1);
        Ok(id)
    }

    /// Acquire the pre-reserved emergency `std::bad_alloc` exception slot.
    /// Succeeds even when all regular [`ClementsSlabPool`] slots are full.
    pub fn alloc_emergency_bad_alloc(
        &mut self,
        bad_alloc_type_id: u64,
    ) -> Result<u64, L4ContError> {
        if let Some(meta) = self.emergency_meta.as_mut() {
            meta.refcount = meta
                .refcount
                .checked_add(1)
                .ok_or(L4ContError::ExnRefcountOverflow)?;
            return Ok(meta.id);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.emergency_payload.fill(0);
        let msg = b"std::bad_alloc";
        self.emergency_payload[..msg.len()].copy_from_slice(msg);
        self.emergency_meta = Some(L4ExnMeta {
            id,
            type_info_id: bad_alloc_type_id,
            payload_size: msg.len(),
            refcount: 1,
            pending_throws: 0,
            is_emergency: true,
            slot: None,
        });
        self.total_allocated = self.total_allocated.saturating_add(1);
        self.emergency_uses = self.emergency_uses.saturating_add(1);
        Ok(id)
    }

    pub fn read_payload(&self, exn_id: u64, dst: &mut [u8]) -> Result<usize, L4ContError> {
        if let Some(meta) = self.emergency_meta
            && meta.id == exn_id
        {
            let n = meta.payload_size.min(dst.len());
            dst[..n].copy_from_slice(&self.emergency_payload[..n]);
            return Ok(n);
        }
        let meta = self
            .slots
            .iter()
            .flatten()
            .find(|m| m.id == exn_id)
            .ok_or(L4ContError::ExnNotFound(exn_id))?;
        let handle = meta.slot.ok_or(L4ContError::ExnNotFound(exn_id))?;
        let n = meta.payload_size.min(dst.len());
        if n > 0 {
            self.pool.read_slot(handle, &mut dst[..n])?;
        }
        Ok(n)
    }

    fn meta_mut(&mut self, exn_id: u64) -> Result<&mut L4ExnMeta, L4ContError> {
        self.emergency_meta
            .iter_mut()
            .chain(self.slots.iter_mut().flatten())
            .find(|m| m.id == exn_id)
            .ok_or(L4ContError::ExnNotFound(exn_id))
    }

    pub fn increment_refcount(&mut self, exn_id: u64) -> Result<u32, L4ContError> {
        let meta = self.meta_mut(exn_id)?;
        meta.refcount = meta
            .refcount
            .checked_add(1)
            .ok_or(L4ContError::ExnRefcountOverflow)?;
        Ok(meta.refcount)
    }

    /// Number of active catch-stack frames currently pinning `exn_id`
    /// (matching ACL2 `catch-stack-count`).
    pub fn catch_stack_count(&self, exn_id: u64) -> usize {
        self.catch_stack[..self.caught_depth]
            .iter()
            .filter(|&&id| id == exn_id)
            .count()
    }

    fn decrement_refcount_unchecked(&mut self, exn_id: u64) -> Result<bool, L4ContError> {
        if let Some(meta) = self.emergency_meta.as_mut()
            && meta.id == exn_id
        {
            if meta.refcount <= 1 {
                self.emergency_meta = None;
                self.emergency_payload.fill(0);
                self.total_freed = self.total_freed.saturating_add(1);
                return Ok(true);
            }
            meta.refcount -= 1;
            return Ok(false);
        }
        let pos = self
            .slots
            .iter()
            .position(|entry| entry.is_some_and(|m| m.id == exn_id))
            .ok_or(L4ContError::ExnNotFound(exn_id))?;
        let meta = self.slots[pos]
            .as_mut()
            .ok_or(L4ContError::ExnNotFound(exn_id))?;
        if meta.refcount <= 1 {
            let handle = meta.slot;
            self.slots[pos] = None;
            if let Some(h) = handle {
                let _ = self.pool.free_slot(h);
            }
            self.total_freed = self.total_freed.saturating_add(1);
            return Ok(true);
        }
        meta.refcount -= 1;
        Ok(false)
    }

    /// Decrement an exception's reference count while preserving catch-stack
    /// ownership (`refcount > catch_stack_count`, matching ACL2 `step-exn-dec-ref`, `X1-12`).
    /// Release ordinary references first. If only pending throws remain outside
    /// catch frames, this abandons one throw (e.g. after a rejected catch).
    pub fn decrement_refcount(&mut self, exn_id: u64) -> Result<bool, L4ContError> {
        let meta = self.meta(exn_id).ok_or(L4ContError::ExnNotFound(exn_id))?;
        let catch_refs = self.catch_stack_count(exn_id);
        if meta.refcount == 0 || (meta.refcount as usize) <= catch_refs {
            return Err(L4ContError::ExnPinnedByCatchStack {
                exn_id,
                refcount: meta.refcount,
                catch_refs,
            });
        }
        if meta.refcount - catch_refs as u32 == meta.pending_throws {
            self.meta_mut(exn_id)?.pending_throws -= 1;
            self.uncaught_exceptions -= 1;
        }
        self.decrement_refcount_unchecked(exn_id)
    }

    pub fn mark_thrown(&mut self, exn_id: u64) -> Result<(), L4ContError> {
        let catch_refs = self.catch_stack_count(exn_id) as u32;
        let uncaught = self.uncaught_exceptions;
        let meta = self.meta_mut(exn_id)?;
        if meta.refcount.saturating_sub(catch_refs) <= meta.pending_throws {
            return Err(L4ContError::ExnNoFreeReference(exn_id));
        }
        let next = uncaught
            .checked_add(1)
            .ok_or(L4ContError::ExnRefcountOverflow)?;
        meta.pending_throws += 1;
        self.uncaught_exceptions = next;
        Ok(())
    }

    /// Enter a catch handler for `exn_id`, requiring an unpinned reference
    /// (`refcount > catch_stack_count`, matching ACL2 `step-begin-catch`, `X1-12`).
    pub fn begin_catch(&mut self, exn_id: u64) -> Result<(), L4ContError> {
        let meta = self.meta(exn_id).ok_or(L4ContError::ExnNotFound(exn_id))?;
        if self.caught_depth >= MAX_L4_CATCH_DEPTH {
            return Err(L4ContError::CatchDepthExhausted);
        }
        let catch_refs = self.catch_stack_count(exn_id);
        if (meta.refcount as usize) <= catch_refs {
            return Err(L4ContError::ExnPinnedByCatchStack {
                exn_id,
                refcount: meta.refcount,
                catch_refs,
            });
        }
        if meta.pending_throws == 0 {
            return Err(L4ContError::ExnNotPending(exn_id));
        }
        self.meta_mut(exn_id)?.pending_throws -= 1;
        self.catch_stack[self.caught_depth] = exn_id;
        self.caught_depth += 1;
        self.uncaught_exceptions -= 1;
        Ok(())
    }

    pub fn current_caught(&self) -> Option<u64> {
        if self.caught_depth == 0 {
            None
        } else {
            Some(self.catch_stack[self.caught_depth - 1])
        }
    }

    pub fn rethrow_current(&mut self) -> Result<u64, L4ContError> {
        let exn_id = self.current_caught().ok_or(L4ContError::CatchStackEmpty)?;
        let next = self
            .uncaught_exceptions
            .checked_add(1)
            .ok_or(L4ContError::ExnRefcountOverflow)?;
        let meta = self.meta_mut(exn_id)?;
        meta.refcount = meta
            .refcount
            .checked_add(1)
            .ok_or(L4ContError::ExnRefcountOverflow)?;
        meta.pending_throws += 1;
        self.uncaught_exceptions = next;
        Ok(exn_id)
    }

    /// Complete the innermost active catch handler atomically: validates the
    /// live exception and remaining catch ownership BEFORE popping the catch
    /// stack so failed completion preserves catch state (`X1-12`, matching ACL2 `step-end-catch`).
    pub fn end_catch(&mut self) -> Result<(u64, bool), L4ContError> {
        if self.caught_depth == 0 {
            return Err(L4ContError::CatchStackEmpty);
        }
        let top_idx = self.caught_depth - 1;
        let exn_id = self.catch_stack[top_idx];
        let meta = self.meta(exn_id).ok_or(L4ContError::ExnNotFound(exn_id))?;
        let remaining_catch_refs = self.catch_stack[..top_idx]
            .iter()
            .filter(|&&id| id == exn_id)
            .count();
        if meta.refcount == 0 || (meta.refcount as usize) <= remaining_catch_refs {
            return Err(L4ContError::ExnPinnedByCatchStack {
                exn_id,
                refcount: meta.refcount,
                catch_refs: remaining_catch_refs,
            });
        }
        self.caught_depth = top_idx;
        self.catch_stack[top_idx] = 0;
        let freed = self.decrement_refcount_unchecked(exn_id)?;
        Ok((exn_id, freed))
    }

    pub fn contains(&self, exn_id: u64) -> bool {
        self.emergency_meta.is_some_and(|m| m.id == exn_id)
            || self.slots.iter().flatten().any(|m| m.id == exn_id)
    }

    pub fn meta(&self, exn_id: u64) -> Option<L4ExnMeta> {
        if let Some(m) = self.emergency_meta
            && m.id == exn_id
        {
            return Some(m);
        }
        self.slots
            .iter()
            .flatten()
            .find(|m| m.id == exn_id)
            .copied()
    }

    pub fn stats(&self) -> L4ExnStats {
        let mut live = 0usize;
        let mut total_ref = 0u64;
        for m in self.slots.iter().flatten() {
            live += 1;
            total_ref = total_ref.saturating_add(m.refcount as u64);
        }
        if let Some(m) = self.emergency_meta {
            live += 1;
            total_ref = total_ref.saturating_add(m.refcount as u64);
        }
        L4ExnStats {
            live_exceptions: live,
            total_allocated: self.total_allocated,
            total_freed: self.total_freed,
            total_refcount: total_ref,
            emergency_active: self.emergency_meta.is_some(),
            emergency_uses: self.emergency_uses,
            uncaught_exceptions: self.uncaught_exceptions,
            caught_depth: self.caught_depth,
        }
    }
}

/// Slot entry inside [`L4ContScheduler`].
struct ContEntry {
    generation: u32,
    active: bool,
    parent: Option<ContHandle>,
    stack: L4ContShadowStack,
    saved_sp: u64,
}

/// Cooperative `#![no_std]` continuation scheduler managing up to `64` live
/// continuations with ABA-immune 32-bit generation handles and disjoint C stack ranges.
pub struct L4ContScheduler {
    entries: Vec<Option<ContEntry>>,
    generations: [u32; MAX_L4_CONTINUATIONS],
    current: ContHandle,
    mode: ContMode,
    next_c_stack_cursor: u64,
    default_c_stack_size: u64,
    exn_slab: L4ExnSlab,
}

impl L4ContScheduler {
    pub fn new(c_stack_region_base: u64, default_c_stack_size: u64) -> Result<Self, L4ContError> {
        if default_c_stack_size == 0 || !c_stack_region_base.is_multiple_of(APPLE_CACHE_LINE as u64)
        {
            return Err(L4ContError::InvalidStackSize);
        }
        let aligned_size = default_c_stack_size
            .checked_add(APPLE_CACHE_LINE as u64 - 1)
            .ok_or(L4ContError::InvalidStackSize)?
            & !(APPLE_CACHE_LINE as u64 - 1);
        let root_stack = L4ContShadowStack::new(4096, c_stack_region_base, aligned_size)?;
        let mut entries: Vec<Option<ContEntry>> = Vec::with_capacity(MAX_L4_CONTINUATIONS);
        for _ in 0..MAX_L4_CONTINUATIONS {
            entries.push(None);
        }
        let mut generations = [0u32; MAX_L4_CONTINUATIONS];
        generations[ROOT_CONT_SLOT as usize] = ROOT_CONT_GEN;
        let root_top = root_stack.c_stack_top();
        entries[ROOT_CONT_SLOT as usize] = Some(ContEntry {
            generation: ROOT_CONT_GEN,
            active: true,
            parent: None,
            stack: root_stack,
            saved_sp: root_top,
        });
        Ok(Self {
            entries,
            generations,
            current: ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN),
            mode: ContMode::Normal,
            next_c_stack_cursor: root_top,
            default_c_stack_size: aligned_size,
            exn_slab: L4ExnSlab::new(),
        })
    }

    pub const fn mode(&self) -> ContMode {
        self.mode
    }

    pub const fn current(&self) -> ContHandle {
        self.current
    }

    pub fn exn_slab(&self) -> &L4ExnSlab {
        &self.exn_slab
    }

    pub fn exn_slab_mut(&mut self) -> &mut L4ExnSlab {
        &mut self.exn_slab
    }

    pub fn set_mode(&mut self, mode: ContMode) {
        self.mode = mode;
    }

    /// Return the parent handle of a valid live continuation (`None` for root).
    pub fn parent(&self, handle: ContHandle) -> Result<Option<ContHandle>, L4ContError> {
        Ok(self.validate_entry(handle)?.parent)
    }

    /// Return the saved stack pointer of a valid live continuation.
    pub fn saved_sp(&self, handle: ContHandle) -> Result<u64, L4ContError> {
        Ok(self.validate_entry(handle)?.saved_sp)
    }

    /// Return whether a valid live continuation is marked active.
    pub fn is_active(&self, handle: ContHandle) -> Result<bool, L4ContError> {
        Ok(self.validate_entry(handle)?.active)
    }

    /// Verify the formal root continuation invariant (`root-cont-wf-p` in ACL2
    /// `cont_eh_operational.lisp`: live, generation == `ROOT_CONT_GEN`, `parent == None`).
    pub fn is_root_invariant_preserved(&self) -> bool {
        let Some(Some(root)) = self.entries.get(ROOT_CONT_SLOT as usize) else {
            return false;
        };
        let canonical_root = ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN);
        root.generation == ROOT_CONT_GEN
            && self.generations[ROOT_CONT_SLOT as usize] == ROOT_CONT_GEN
            && root.parent.is_none()
            && root.active == (self.current == canonical_root)
    }

    pub fn alloc_cont(
        &mut self,
        shadow_bytes: usize,
        c_stack_size: u64,
    ) -> Result<ContHandle, L4ContError> {
        let slot_idx = self
            .entries
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(idx, e)| if e.is_none() { Some(idx) } else { None })
            .ok_or(L4ContError::TableExhausted)?;
        // X1-11: Fail closed on 32-bit generation exhaustion BEFORE mutating
        // cursor or allocating stack state (matches ACL2 `step-alloc-cont` & C).
        let next_gen =
            self.generations[slot_idx]
                .checked_add(1)
                .ok_or(L4ContError::GenerationExhausted {
                    slot: slot_idx as u32,
                })?;
        let raw_size = if c_stack_size == 0 {
            self.default_c_stack_size
        } else {
            c_stack_size
        };
        let aligned_size = raw_size
            .checked_add(APPLE_CACHE_LINE as u64 - 1)
            .ok_or(L4ContError::InvalidStackSize)?
            & !(APPLE_CACHE_LINE as u64 - 1);
        let c_base = self.next_c_stack_cursor;
        let next_cursor = c_base
            .checked_add(aligned_size)
            .ok_or(L4ContError::StackBoundsViolation)?;
        let stack = L4ContShadowStack::new(shadow_bytes, c_base, aligned_size)?;
        let sp = stack.c_stack_top();
        self.generations[slot_idx] = next_gen;
        self.next_c_stack_cursor = next_cursor;
        self.entries[slot_idx] = Some(ContEntry {
            generation: next_gen,
            active: false,
            parent: Some(self.current),
            stack,
            saved_sp: sp,
        });
        Ok(ContHandle::new(slot_idx as u32, next_gen))
    }

    fn validate_entry_mut(&mut self, handle: ContHandle) -> Result<&mut ContEntry, L4ContError> {
        if handle.generation == 0 {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let idx = handle.slot as usize;
        if idx >= self.entries.len() {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let entry = self.entries[idx]
            .as_mut()
            .ok_or(L4ContError::InvalidHandle(handle))?;
        if entry.generation != handle.generation {
            return Err(L4ContError::InvalidHandle(handle));
        }
        Ok(entry)
    }

    fn validate_entry(&self, handle: ContHandle) -> Result<&ContEntry, L4ContError> {
        if handle.generation == 0 {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let idx = handle.slot as usize;
        if idx >= self.entries.len() {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let entry = self.entries[idx]
            .as_ref()
            .ok_or(L4ContError::InvalidHandle(handle))?;
        if entry.generation != handle.generation {
            return Err(L4ContError::InvalidHandle(handle));
        }
        Ok(entry)
    }

    pub fn stack_mut(&mut self, handle: ContHandle) -> Result<&mut L4ContShadowStack, L4ContError> {
        Ok(&mut self.validate_entry_mut(handle)?.stack)
    }

    pub fn stack(&self, handle: ContHandle) -> Result<&L4ContShadowStack, L4ContError> {
        Ok(&self.validate_entry(handle)?.stack)
    }

    /// Suspend the active non-root continuation back to its parent atomically.
    ///
    /// X1-08: Validates `cur`, `saved_sp` bounds, AND `parent` handle BEFORE
    /// mutating `saved_sp`, `active`, `current`, or `mode` (matching ACL2
    /// `cont_eh_operational.lisp:step-suspend`).
    pub fn suspend_current(&mut self, saved_sp: u64) -> Result<ContHandle, L4ContError> {
        let cur = self.current;
        if cur.slot == ROOT_CONT_SLOT {
            return Err(L4ContError::CannotDestroyRoot);
        }
        let parent = {
            let entry = self.validate_entry(cur)?;
            if saved_sp < entry.stack.c_stack_base() || saved_sp > entry.stack.c_stack_top() {
                return Err(L4ContError::StackBoundsViolation);
            }
            entry
                .parent
                .unwrap_or(ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN))
        };
        let _ = self.validate_entry(parent)?;
        {
            let entry = self.validate_entry_mut(cur)?;
            entry.saved_sp = saved_sp;
            entry.active = false;
        }
        self.validate_entry_mut(parent)?.active = true;
        self.current = parent;
        self.mode = ContMode::Suspending;
        Ok(parent)
    }

    /// Resume a runnable continuation.
    ///
    /// X1-10: Preserves `ROOT_CONT_SLOT`'s `parent == None` invariant whenever
    /// `target.slot == ROOT_CONT_SLOT` (matching ACL2 `step-resume`).
    pub fn resume_cont(&mut self, target: ContHandle) -> Result<u64, L4ContError> {
        let prev = self.current;
        let _ = self.validate_entry(target)?;
        if prev != target {
            let _ = self.validate_entry(prev)?;
            self.validate_entry_mut(prev)?.active = false;
        }
        let target_sp = {
            let entry = self.validate_entry_mut(target)?;
            entry.active = true;
            if prev != target && target.slot != ROOT_CONT_SLOT {
                entry.parent = Some(prev);
            }
            entry.saved_sp
        };
        self.current = target;
        self.mode = ContMode::Rewinding;
        Ok(target_sp)
    }

    pub fn switch_cont(&mut self, target: ContHandle, saved_sp: u64) -> Result<u64, L4ContError> {
        let prev = self.current;
        let _ = self.validate_entry(target)?;
        if prev == target {
            return Ok(saved_sp);
        }
        {
            let cur_entry = self.validate_entry_mut(prev)?;
            if saved_sp < cur_entry.stack.c_stack_base() || saved_sp > cur_entry.stack.c_stack_top()
            {
                return Err(L4ContError::StackBoundsViolation);
            }
            cur_entry.saved_sp = saved_sp;
            cur_entry.active = false;
        }
        let target_sp = {
            let tgt_entry = self.validate_entry_mut(target)?;
            tgt_entry.active = true;
            tgt_entry.saved_sp
        };
        self.current = target;
        self.mode = ContMode::Rewinding;
        Ok(target_sp)
    }

    pub fn destroy_cont(&mut self, handle: ContHandle) -> Result<(), L4ContError> {
        if handle.slot == ROOT_CONT_SLOT {
            return Err(L4ContError::CannotDestroyRoot);
        }
        if handle == self.current {
            return Err(L4ContError::CannotDestroyActive(handle));
        }
        let _ = self.validate_entry(handle)?;
        self.entries[handle.slot as usize] = None;
        for child in self.entries.iter_mut().flatten() {
            if child.parent == Some(handle) {
                child.parent = Some(ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN));
            }
        }
        Ok(())
    }

    pub fn live_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }
}

/// Host-side `std` continuation arena scheduler backed directly by stabilized
/// Rust 1.102 [`std::alloc::Allocator`] (`L4ArenaAllocator`) inside an
/// [`ArenaPool`]. Every continuation gets its own generation-bound quota arena
/// and O(1) deterministic reclamation on destroy.
#[cfg(feature = "std")]
pub struct L4ArenaContScheduler {
    pool: crate::arena::ArenaPool,
    entries: Vec<Option<ArenaContEntry>>,
    generations: [u32; MAX_L4_CONTINUATIONS],
    current: ContHandle,
    mode: ContMode,
    exn_slab: L4ExnSlab,
}

#[cfg(feature = "std")]
struct ArenaContEntry {
    generation: u32,
    arena_id: crate::arena::ArenaId,
    shadow_bytes: Vec<u8, crate::arena::L4ArenaAllocator>,
    shadow_cursor: usize,
    shadow_limit: usize,
    c_stack_base: u64,
    c_stack_top: u64,
    saved_sp: u64,
    parent: Option<ContHandle>,
}

#[cfg(feature = "std")]
impl L4ArenaContScheduler {
    pub fn new(total_quota_bytes: u64) -> Result<Self, L4ContError> {
        let pool = crate::arena::ArenaPool::new(total_quota_bytes, MAX_L4_CONTINUATIONS + 4)
            .map_err(|e| match e {
                crate::arena::ArenaError::QuotaExceeded {
                    requested,
                    available,
                } => L4ContError::QuotaExceeded {
                    requested,
                    available,
                },
                _ => L4ContError::InvalidStackSize,
            })?;
        let mut entries: Vec<Option<ArenaContEntry>> = Vec::with_capacity(MAX_L4_CONTINUATIONS);
        for _ in 0..MAX_L4_CONTINUATIONS {
            entries.push(None);
        }
        let mut generations = [0u32; MAX_L4_CONTINUATIONS];
        generations[ROOT_CONT_SLOT as usize] = ROOT_CONT_GEN;
        Ok(Self {
            pool,
            entries,
            generations,
            current: ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN),
            mode: ContMode::Normal,
            exn_slab: L4ExnSlab::new(),
        })
    }

    pub const fn mode(&self) -> ContMode {
        self.mode
    }

    pub const fn current(&self) -> ContHandle {
        self.current
    }

    pub fn set_mode(&mut self, mode: ContMode) {
        self.mode = mode;
    }

    pub fn exn_slab(&self) -> &L4ExnSlab {
        &self.exn_slab
    }

    pub fn exn_slab_mut(&mut self) -> &mut L4ExnSlab {
        &mut self.exn_slab
    }

    pub fn pool(&self) -> &crate::arena::ArenaPool {
        &self.pool
    }

    /// Return the saved stack pointer of a live non-root continuation.
    pub fn saved_sp(&self, handle: ContHandle) -> Result<u64, L4ContError> {
        if handle.generation == 0 || handle.slot == ROOT_CONT_SLOT {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let entry = self
            .entries
            .get(handle.slot as usize)
            .and_then(Option::as_ref)
            .ok_or(L4ContError::InvalidHandle(handle))?;
        if entry.generation != handle.generation {
            return Err(L4ContError::InvalidHandle(handle));
        }
        Ok(entry.saved_sp)
    }

    /// Verify canonical root generation invariant (`ROOT_CONT_GEN`) on the arena scheduler.
    pub fn is_root_invariant_preserved(&self) -> bool {
        self.generations[ROOT_CONT_SLOT as usize] == ROOT_CONT_GEN
            && self
                .entries
                .get(ROOT_CONT_SLOT as usize)
                .is_some_and(Option::is_none)
            && (self.current.slot != ROOT_CONT_SLOT || self.current.generation == ROOT_CONT_GEN)
    }

    /// Allocate a continuation backed by a dedicated [`crate::arena::L4Arena`]
    /// and a `Vec<u8, L4ArenaAllocator>` shadow-stack buffer.
    pub fn alloc_cont(
        &mut self,
        shadow_bytes_cap: usize,
        c_stack_size: u64,
    ) -> Result<ContHandle, L4ContError> {
        if shadow_bytes_cap == 0 || c_stack_size == 0 {
            return Err(L4ContError::InvalidStackSize);
        }
        let slot_idx = self
            .entries
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(idx, e)| if e.is_none() { Some(idx) } else { None })
            .ok_or(L4ContError::TableExhausted)?;

        // X1-11: Fail closed on 32-bit generation exhaustion BEFORE creating
        // any arena or allocating backing buffers.
        let next_gen =
            self.generations[slot_idx]
                .checked_add(1)
                .ok_or(L4ContError::GenerationExhausted {
                    slot: slot_idx as u32,
                })?;

        let aligned_c = c_stack_size
            .checked_add(APPLE_CACHE_LINE as u64 - 1)
            .ok_or(L4ContError::InvalidStackSize)?
            & !(APPLE_CACHE_LINE as u64 - 1);
        let limit = (shadow_bytes_cap as u64)
            .checked_add(aligned_c)
            .ok_or(L4ContError::InvalidStackSize)?;
        let arena_id = self
            .pool
            .create_arena(crate::arena::ArenaPurpose::Scratch, limit)
            .map_err(|e| match e {
                crate::arena::ArenaError::QuotaExceeded {
                    requested,
                    available,
                } => L4ContError::QuotaExceeded {
                    requested,
                    available,
                },
                _ => L4ContError::TableExhausted,
            })?;
        let alloc = match self.pool.allocator(arena_id) {
            Ok(a) => a,
            Err(_) => {
                let _ = self.pool.destroy_arena(arena_id);
                return Err(L4ContError::TableExhausted);
            }
        };
        let mut buf: Vec<u8, crate::arena::L4ArenaAllocator> = Vec::new_in(alloc);
        if buf.try_reserve_exact(shadow_bytes_cap).is_err() {
            drop(buf);
            let _ = self.pool.destroy_arena(arena_id);
            return Err(L4ContError::QuotaExceeded {
                requested: shadow_bytes_cap as u64,
                available: self.pool.available_limit_bytes(),
            });
        }
        buf.resize(shadow_bytes_cap, 0u8);
        let c_stack_base = match self
            .pool
            .guest_alloc(arena_id, aligned_c, APPLE_CACHE_LINE as u64)
        {
            Ok(base) => base,
            Err(_) => {
                drop(buf);
                let _ = self.pool.destroy_arena(arena_id);
                return Err(L4ContError::StackBoundsViolation);
            }
        };
        let Some(c_stack_top) = c_stack_base.checked_add(aligned_c) else {
            drop(buf);
            let _ = self.pool.destroy_arena(arena_id);
            return Err(L4ContError::StackBoundsViolation);
        };
        self.generations[slot_idx] = next_gen;
        self.entries[slot_idx] = Some(ArenaContEntry {
            generation: next_gen,
            arena_id,
            shadow_bytes: buf,
            shadow_cursor: 0,
            shadow_limit: shadow_bytes_cap,
            c_stack_base,
            c_stack_top,
            saved_sp: c_stack_top,
            parent: Some(self.current),
        });
        Ok(ContHandle::new(slot_idx as u32, next_gen))
    }

    pub fn push_shadow(&mut self, handle: ContHandle, data: &[u8]) -> Result<usize, L4ContError> {
        if handle.generation == 0 {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let idx = handle.slot as usize;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(L4ContError::InvalidHandle(handle))?;
        if entry.generation != handle.generation {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let next =
            entry
                .shadow_cursor
                .checked_add(data.len())
                .ok_or(L4ContError::ShadowOverflow {
                    requested: data.len(),
                    remaining: entry.shadow_limit.saturating_sub(entry.shadow_cursor),
                })?;
        if next > entry.shadow_limit {
            return Err(L4ContError::ShadowOverflow {
                requested: data.len(),
                remaining: entry.shadow_limit.saturating_sub(entry.shadow_cursor),
            });
        }
        entry.shadow_bytes[entry.shadow_cursor..next].copy_from_slice(data);
        entry.shadow_cursor = next;
        Ok(next)
    }

    pub fn pop_shadow(&mut self, handle: ContHandle, out: &mut [u8]) -> Result<usize, L4ContError> {
        if handle.generation == 0 {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let idx = handle.slot as usize;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(L4ContError::InvalidHandle(handle))?;
        if entry.generation != handle.generation {
            return Err(L4ContError::InvalidHandle(handle));
        }
        if out.len() > entry.shadow_cursor {
            return Err(L4ContError::ShadowUnderflow {
                requested: out.len(),
                used: entry.shadow_cursor,
            });
        }
        let start = entry.shadow_cursor - out.len();
        out.copy_from_slice(&entry.shadow_bytes[start..entry.shadow_cursor]);
        entry.shadow_bytes[start..entry.shadow_cursor].fill(0);
        entry.shadow_cursor = start;
        Ok(start)
    }

    /// Switch the arena scheduler to `target` atomically.
    ///
    /// X1-09: Validates BOTH `target` (requiring canonical `ROOT_CONT_GEN` when
    /// `target.slot == ROOT_CONT_SLOT`, or matching live `t_entry.generation`
    /// otherwise) AND `prev` + `saved_sp` bounds BEFORE mutating `saved_sp`,
    /// `self.current`, or `self.mode` (matching ACL2 `cont_eh_operational.lisp`).
    pub fn switch_to(&mut self, target: ContHandle, saved_sp: u64) -> Result<u64, L4ContError> {
        let prev = self.current;

        // 1. Validate target handle BEFORE any state mutation.
        if target.slot == ROOT_CONT_SLOT {
            if target.generation != ROOT_CONT_GEN
                || self.generations[ROOT_CONT_SLOT as usize] != target.generation
            {
                return Err(L4ContError::InvalidHandle(target));
            }
        } else {
            if target.generation == 0 {
                return Err(L4ContError::InvalidHandle(target));
            }
            let t_entry = self
                .entries
                .get(target.slot as usize)
                .and_then(Option::as_ref)
                .ok_or(L4ContError::InvalidHandle(target))?;
            if t_entry.generation != target.generation {
                return Err(L4ContError::InvalidHandle(target));
            }
        }

        // 2. Validate previous handle and saved_sp bounds BEFORE any state mutation.
        if prev.slot == ROOT_CONT_SLOT {
            if prev.generation != ROOT_CONT_GEN
                || self.generations[ROOT_CONT_SLOT as usize] != prev.generation
            {
                return Err(L4ContError::InvalidHandle(prev));
            }
        } else {
            let p_entry = self
                .entries
                .get(prev.slot as usize)
                .and_then(Option::as_ref)
                .ok_or(L4ContError::InvalidHandle(prev))?;
            if p_entry.generation != prev.generation {
                return Err(L4ContError::InvalidHandle(prev));
            }
            if saved_sp < p_entry.c_stack_base || saved_sp > p_entry.c_stack_top {
                return Err(L4ContError::StackBoundsViolation);
            }
        }

        // 3. Commit validated transition atomically.
        if prev.slot != ROOT_CONT_SLOT {
            let p_entry = self
                .entries
                .get_mut(prev.slot as usize)
                .and_then(Option::as_mut)
                .ok_or(L4ContError::InvalidHandle(prev))?;
            p_entry.saved_sp = saved_sp;
        }
        if target.slot == ROOT_CONT_SLOT {
            self.current = target;
            self.mode = ContMode::Suspending;
            return Ok(0);
        }
        let t_entry = self
            .entries
            .get_mut(target.slot as usize)
            .and_then(Option::as_mut)
            .ok_or(L4ContError::InvalidHandle(target))?;
        if prev != target {
            t_entry.parent = Some(prev);
        }
        let sp = t_entry.saved_sp;
        self.current = target;
        self.mode = ContMode::Rewinding;
        Ok(sp)
    }

    /// Destroy a continuation, dropping its `Vec<u8, L4ArenaAllocator>` and
    /// reclaiming its arena quota in O(1), then reparenting any surviving
    /// children in one bounded scan of the continuation table.
    pub fn destroy_cont(&mut self, handle: ContHandle) -> Result<(), L4ContError> {
        if handle.slot == ROOT_CONT_SLOT {
            return Err(L4ContError::CannotDestroyRoot);
        }
        if handle == self.current {
            return Err(L4ContError::CannotDestroyActive(handle));
        }
        if handle.generation == 0 {
            return Err(L4ContError::InvalidHandle(handle));
        }
        let idx = handle.slot as usize;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .filter(|e| e.generation == handle.generation)
            .ok_or(L4ContError::InvalidHandle(handle))?;
        let arena_id = entry.arena_id;
        self.pool
            .seal_for_destroy(arena_id, &entry.shadow_bytes)
            .map_err(L4ContError::Arena)?;
        drop(self.entries[idx].take());
        self.pool
            .destroy_arena(arena_id)
            .map_err(L4ContError::Arena)?;
        for child in self.entries.iter_mut().flatten() {
            if child.parent == Some(handle) {
                child.parent = Some(ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN));
            }
        }
        Ok(())
    }

    pub fn live_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_frame_rejects_huge_length_without_consuming_header() {
        let mut stack = L4ContShadowStack::new(32, 0x10_0000, 4096).unwrap();
        stack.push(&u32::MAX.to_le_bytes()).unwrap();
        stack.push(&42u32.to_le_bytes()).unwrap();
        assert_eq!(
            stack.pop_frame(),
            Err(L4ContError::ShadowUnderflow {
                requested: u32::MAX as usize,
                used: 0,
            })
        );
        assert_eq!(stack.used(), 8);
        let mut header = [0; 8];
        stack.pop(&mut header).unwrap();
        assert_eq!(header, [255, 255, 255, 255, 42, 0, 0, 0]);
    }

    #[test]
    fn deleting_parent_reparents_live_children_to_root_before_slot_reuse() {
        let mut s = L4ContScheduler::new(0x10_0000, 4096).unwrap();
        let root = s.current();
        let parent = s.alloc_cont(128, 4096).unwrap();
        s.resume_cont(parent).unwrap();
        let a = s.alloc_cont(128, 4096).unwrap();
        let b = s.alloc_cont(128, 4096).unwrap();
        let sp = s.resume_cont(a).unwrap();
        s.destroy_cont(parent).unwrap();
        let next = s.alloc_cont(128, 4096).unwrap();
        assert_eq!(next.slot, parent.slot);
        assert_ne!(next.generation, parent.generation);
        assert_eq!(s.parent(a), Ok(Some(root)));
        assert_eq!(s.parent(b), Ok(Some(root)));
        assert_eq!(s.parent(next), Ok(Some(a)));
        assert_eq!(s.suspend_current(sp - 16), Ok(root));
        assert!(s.is_root_invariant_preserved());
    }

    #[cfg(feature = "std")]
    #[test]
    fn deleting_arena_parent_reparents_surviving_children() {
        let mut s = L4ArenaContScheduler::new(32 * 1024).unwrap();
        let root = s.current();
        let parent = s.alloc_cont(4096, 4096).unwrap();
        let sp = s.switch_to(parent, 0).unwrap();
        let child = s.alloc_cont(4096, 4096).unwrap();
        s.switch_to(child, sp).unwrap();
        s.destroy_cont(parent).unwrap();
        assert_eq!(
            s.entries[child.slot as usize].as_ref().unwrap().parent,
            Some(root)
        );
    }

    #[test]
    fn pending_throws_are_specific_to_their_exception_and_reference() {
        let mut s = L4ExnSlab::new();
        let a = s.alloc_exception(1, b"a").unwrap();
        let b = s.alloc_exception(2, b"b").unwrap();
        s.mark_thrown(a).unwrap();
        let before = s.stats();
        assert_eq!(s.begin_catch(b), Err(L4ContError::ExnNotPending(b)));
        assert_eq!(s.mark_thrown(a), Err(L4ContError::ExnNoFreeReference(a)));
        assert_eq!(s.stats(), before);
        s.increment_refcount(a).unwrap();
        assert!(!s.decrement_refcount(a).unwrap());
        assert_eq!(s.stats().uncaught_exceptions, 1);
        s.begin_catch(a).unwrap();
        s.rethrow_current().unwrap();
        assert_eq!(s.end_catch(), Ok((a, false)));
        assert_eq!(s.stats().uncaught_exceptions, 1);
        assert!(s.decrement_refcount(a).unwrap());
        assert_eq!(s.stats().uncaught_exceptions, 0);
        assert!(s.decrement_refcount(b).unwrap());
        assert_eq!(s.stats().live_exceptions, 0);
    }

    #[test]
    fn emergency_refcount_and_uncaught_limits_fail_before_mutation() {
        let mut s = L4ExnSlab::new();
        let id = s.alloc_emergency_bad_alloc(1).unwrap();
        s.mark_thrown(id).unwrap();
        s.begin_catch(id).unwrap();
        assert_eq!(s.mark_thrown(id), Err(L4ContError::ExnNoFreeReference(id)));
        s.meta_mut(id).unwrap().refcount = u32::MAX;
        let before = s.stats();
        assert_eq!(s.rethrow_current(), Err(L4ContError::ExnRefcountOverflow));
        assert_eq!(s.stats(), before);
        s.meta_mut(id).unwrap().pending_throws = u32::MAX - 1;
        s.uncaught_exceptions = u32::MAX - 1;
        let other = s.alloc_exception(2, b"other").unwrap();
        s.mark_thrown(other).unwrap();
        s.increment_refcount(other).unwrap();
        s.begin_catch(other).unwrap();
        s.mark_thrown(other).unwrap();
        s.increment_refcount(other).unwrap();
        let before = s.stats();
        assert_eq!(s.mark_thrown(other), Err(L4ContError::ExnRefcountOverflow));
        assert_eq!(s.rethrow_current(), Err(L4ContError::ExnRefcountOverflow));
        assert_eq!(s.stats(), before);
        assert_eq!(s.meta(other).unwrap().pending_throws, 1);
        assert_eq!(s.end_catch(), Ok((other, false)));
        assert!(!s.decrement_refcount(other).unwrap());
        assert!(s.decrement_refcount(other).unwrap());
        assert_eq!(s.stats().uncaught_exceptions, u32::MAX - 1);
        assert!(!s.decrement_refcount(id).unwrap());
        assert_eq!(s.stats().uncaught_exceptions, u32::MAX - 2);
    }

    #[cfg(feature = "std")]
    #[test]
    fn failed_arena_reclamation_preserves_the_continuation_for_retry() {
        let mut scheduler = L4ArenaContScheduler::new(16 * 1024).unwrap();
        let handle = scheduler.alloc_cont(4096, 4096).unwrap();
        let entry = scheduler.entries[handle.slot as usize].as_ref().unwrap();
        let id = entry.arena_id;
        let saved = entry.saved_sp;
        // Transfer part of the guest quota to a live external Rust vector.
        scheduler
            .pool
            .guest_dealloc(id, entry.c_stack_base, 4096, APPLE_CACHE_LINE as u64)
            .unwrap();
        let alloc = scheduler.pool.allocator(id).unwrap();
        let mut held = Vec::new_in(alloc.clone());
        held.try_reserve_exact(128).unwrap();
        held.push(123u8);
        assert!(scheduler.destroy_cont(handle).is_err());
        assert_eq!(scheduler.saved_sp(handle), Ok(saved));
        assert_eq!(held[0], 123);
        drop(held);
        scheduler.destroy_cont(handle).unwrap();
        assert_eq!(scheduler.pool.available_limit_bytes(), 16 * 1024);
        let mut stale: Vec<u8, _> = Vec::new_in(alloc);
        assert!(stale.try_reserve_exact(8).is_err());
    }

    #[test]
    fn x1_08_failed_suspend_preserves_complete_scheduler_state() {
        let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("init sched");
        let root = sched.current();
        let c1 = sched.alloc_cont(128, 4096).expect("c1");
        let sp1 = sched.resume_cont(c1).expect("resume c1");
        let c2 = sched.alloc_cont(128, 4096).expect("c2 (parent = c1)");
        let sp2 = sched.resume_cont(c2).expect("resume c2");
        assert_eq!(sched.parent(c2), Ok(Some(c1)));

        // Destruction reparents c2. Inject the stale handle independently to
        // exercise the validation failure even though destruction now repairs it.
        sched.destroy_cont(c1).expect("destroy inactive parent c1");
        assert_eq!(sched.parent(c2), Ok(Some(root)));
        sched.validate_entry_mut(c2).unwrap().parent = Some(c1);
        let mode_before = sched.mode();
        let sp_before = sched.saved_sp(c2).expect("c2 saved_sp");
        assert!(sched.is_active(c2).expect("c2 active"));

        // Suspending c2 MUST fail closed on stale parent WITHOUT mutating
        // c2.saved_sp, c2.active, current, or mode.
        assert_eq!(
            sched.suspend_current(sp2 - 64),
            Err(L4ContError::InvalidHandle(c1))
        );
        assert_eq!(sched.current(), c2);
        assert_eq!(sched.mode(), mode_before);
        assert_eq!(sched.saved_sp(c2), Ok(sp_before));
        assert!(
            sched
                .is_active(c2)
                .expect("c2 still active after failed suspend")
        );
        assert!(sched.is_root_invariant_preserved());

        // Switching back to root and verifying root was undisturbed.
        sched.switch_cont(root, sp2 - 32).expect("switch to root");
        assert_eq!(sched.current(), root);
        assert!(sched.is_root_invariant_preserved());
        let _ = sp1;
    }

    #[cfg(feature = "std")]
    #[test]
    fn x1_09_arena_switch_to_requires_canonical_root_gen_before_mutation() {
        let mut sched = L4ArenaContScheduler::new(64 * 1024).expect("init arena sched");
        let root = sched.current();
        assert_eq!(root, ContHandle::new(ROOT_CONT_SLOT, ROOT_CONT_GEN));

        let a1 = sched.alloc_cont(256, 1024).expect("a1");
        let sp_a1 = sched.switch_to(a1, 0).expect("switch to a1");
        assert_eq!(sched.current(), a1);
        assert_eq!(sched.saved_sp(a1), Ok(sp_a1));
        let mode_before = sched.mode();

        // Non-canonical root handles (gen 0, gen 2, gen u32::MAX) MUST fail
        // closed BEFORE mutating a1.saved_sp, current, or mode.
        for bad_gen in [0u32, 2, 99, u32::MAX] {
            let bad_root = ContHandle::new(ROOT_CONT_SLOT, bad_gen);
            assert_eq!(
                sched.switch_to(bad_root, sp_a1 - 64),
                Err(L4ContError::InvalidHandle(bad_root))
            );
            assert_eq!(sched.current(), a1);
            assert_eq!(sched.mode(), mode_before);
            assert_eq!(sched.saved_sp(a1), Ok(sp_a1));
            assert!(sched.is_root_invariant_preserved());
        }

        // Switching to a stale non-root handle MUST also preserve a1.saved_sp.
        let stale = ContHandle::new(2, 1);
        assert_eq!(
            sched.switch_to(stale, sp_a1 - 128),
            Err(L4ContError::InvalidHandle(stale))
        );
        assert_eq!(sched.saved_sp(a1), Ok(sp_a1));
        assert_eq!(sched.current(), a1);

        // Switching back to canonical root (slot 0, gen 1) succeeds and saves sp.
        assert_eq!(sched.switch_to(root, sp_a1 - 32), Ok(0));
        assert_eq!(sched.current(), root);
        assert_eq!(sched.saved_sp(a1), Ok(sp_a1 - 32));
        assert!(sched.is_root_invariant_preserved());
    }

    #[test]
    fn x1_10_resume_root_preserves_root_parent_none_across_all_ops() {
        let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("init sched");
        let root = sched.current();
        assert_eq!(sched.parent(root), Ok(None));
        assert!(sched.is_root_invariant_preserved());

        let c1 = sched.alloc_cont(128, 4096).expect("c1");
        assert!(sched.is_root_invariant_preserved());

        let c2 = sched.alloc_cont(128, 4096).expect("c2");
        assert!(sched.is_root_invariant_preserved());

        let sp1 = sched.resume_cont(c1).expect("resume c1");
        assert_eq!(sched.parent(c1), Ok(Some(root)));
        assert_eq!(sched.parent(root), Ok(None));
        assert!(sched.is_root_invariant_preserved());

        // Resuming root directly from c1 MUST keep root.parent == None!
        let root_top = sched.stack(root).unwrap().c_stack_top();
        assert_eq!(sched.resume_cont(root), Ok(root_top));
        assert_eq!(sched.current(), root);
        assert_eq!(sched.parent(root), Ok(None));
        assert!(sched.is_root_invariant_preserved());

        // Switch root -> c2 -> c1 -> suspend -> root -> destroy all.
        let sp2 = sched.resume_cont(c2).expect("resume c2");
        assert!(sched.is_root_invariant_preserved());
        sched.switch_cont(c1, sp2 - 16).expect("switch c2 -> c1");
        assert!(sched.is_root_invariant_preserved());
        sched.suspend_current(sp1 - 16).expect("suspend c1 -> root");
        assert_eq!(sched.current(), root);
        assert_eq!(sched.parent(root), Ok(None));
        assert!(sched.is_root_invariant_preserved());

        sched.destroy_cont(c1).expect("destroy c1");
        sched.destroy_cont(c2).expect("destroy c2");
        assert_eq!(sched.parent(root), Ok(None));
        assert!(sched.is_root_invariant_preserved());
    }

    #[test]
    fn x1_11_u32_generation_exhaustion_fails_closed_without_wrap() {
        // Verify canonical 64-bit handle packing matches ACL2 & guest C ABI.
        let max_handle = ContHandle::new(1, MAX_CONT_GENERATION);
        let packed = max_handle.pack_u64();
        assert_eq!(packed, ((u32::MAX as u64) << 32) | 1u64);
        assert_eq!(ContHandle::unpack_u64(packed), max_handle);

        // L4ContScheduler: exhaust slot 1 generation to u32::MAX; next alloc MUST fail closed.
        let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("init sched");
        sched.generations[1] = MAX_CONT_GENERATION;
        let cursor_before = sched.next_c_stack_cursor;
        let live_before = sched.live_count();

        assert_eq!(
            sched.alloc_cont(128, 4096),
            Err(L4ContError::GenerationExhausted { slot: 1 })
        );
        assert_eq!(sched.generations[1], MAX_CONT_GENERATION);
        assert_eq!(sched.next_c_stack_cursor, cursor_before);
        assert_eq!(sched.live_count(), live_before);

        // Generation 0 handles are always rejected fail-closed.
        let gen0 = ContHandle::new(1, 0);
        assert_eq!(sched.stack(gen0), Err(L4ContError::InvalidHandle(gen0)));
    }

    #[cfg(feature = "std")]
    #[test]
    fn x1_11_arena_scheduler_generation_exhaustion_fails_closed_without_quota_leak() {
        let mut sched = L4ArenaContScheduler::new(64 * 1024).expect("init arena sched");
        let avail_before = sched.pool().available_limit_bytes();
        sched.generations[1] = MAX_CONT_GENERATION;

        assert_eq!(
            sched.alloc_cont(256, 1024),
            Err(L4ContError::GenerationExhausted { slot: 1 })
        );
        assert_eq!(sched.generations[1], MAX_CONT_GENERATION);
        assert_eq!(sched.live_count(), 0);
        assert_eq!(sched.pool().available_limit_bytes(), avail_before);
    }

    #[test]
    fn x1_12_exn_slab_enforces_catch_stack_ownership_and_atomic_end_catch() {
        let mut slab = L4ExnSlab::new();
        let exn = slab.alloc_exception(42, b"payload").expect("alloc exn");
        let em = slab.alloc_emergency_bad_alloc(99).expect("alloc emergency");

        // Enter catch on regular exception (rc = 1, catch_refs = 0 -> 1).
        slab.mark_thrown(exn).expect("mark thrown");
        slab.begin_catch(exn).expect("begin catch");
        assert_eq!(slab.catch_stack_count(exn), 1);

        // Independent decrement while pinned by active catch MUST fail closed!
        assert_eq!(
            slab.decrement_refcount(exn),
            Err(L4ContError::ExnPinnedByCatchStack {
                exn_id: exn,
                refcount: 1,
                catch_refs: 1,
            })
        );
        assert!(slab.contains(exn));
        assert_eq!(slab.meta(exn).unwrap().refcount, 1);

        // Nested begin_catch without rethrow/increment (rc == catch_refs) MUST fail closed!
        assert_eq!(
            slab.begin_catch(exn),
            Err(L4ContError::ExnPinnedByCatchStack {
                exn_id: exn,
                refcount: 1,
                catch_refs: 1,
            })
        );
        assert_eq!(slab.stats().caught_depth, 1);

        // Same catch-stack ownership invariant holds for the emergency bad_alloc slot!
        slab.mark_thrown(em).expect("mark emerg thrown");
        slab.begin_catch(em).expect("begin emerg catch");
        assert_eq!(
            slab.decrement_refcount(em),
            Err(L4ContError::ExnPinnedByCatchStack {
                exn_id: em,
                refcount: 1,
                catch_refs: 1,
            })
        );
        assert!(slab.stats().emergency_active);

        // Incrementing refcount allows one independent release (rc 2 -> 1) but still
        // blocks dropping below active catch count (1).
        assert_eq!(slab.increment_refcount(em), Ok(2));
        assert_eq!(slab.decrement_refcount(em), Ok(false));
        assert!(matches!(
            slab.decrement_refcount(em),
            Err(L4ContError::ExnPinnedByCatchStack { .. })
        ));

        // Corrupt catch_stack top to a nonexistent id to verify end_catch preserves
        // catch_stack depth & entry when completion fails!
        slab.catch_stack[slab.caught_depth] = 0xDEAD_BEEF;
        slab.caught_depth += 1;
        let depth_before = slab.stats().caught_depth;
        assert_eq!(slab.end_catch(), Err(L4ContError::ExnNotFound(0xDEAD_BEEF)));
        assert_eq!(slab.stats().caught_depth, depth_before);
        assert_eq!(slab.current_caught(), Some(0xDEAD_BEEF));

        // Restore synthetic test entry and unwind valid catches cleanly.
        slab.caught_depth -= 1;
        slab.catch_stack[slab.caught_depth] = 0;
        assert_eq!(slab.end_catch(), Ok((em, true)));
        assert_eq!(slab.end_catch(), Ok((exn, true)));
        assert_eq!(slab.stats().live_exceptions, 0);
        assert_eq!(slab.stats().caught_depth, 0);
    }
}
