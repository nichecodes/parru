//! Zero-`unsafe`, 128-byte Apple Silicon cache-line-aligned sealed exchange
//! slab (`ExchangeSlab`) for cross-compartment IPC inside `parru-l4os`.
//!
//! Transplanted from `wasmos-bench`'s `os_w64_exchange_slab` with `#![forbid(unsafe_code)]`
//! semantics (enforced on this module in `lib.rs`): ZERO `unsafe` blocks,
//! `unsafe fn`, `unsafe impl`, or `static mut`.

use core::num::NonZeroU32;
use zeroize::Zeroize;

/// Number of exchange slots in [`ExchangeSlab`].
pub const EXCHANGE_SLOTS: usize = 64;

/// Payload capacity of each exchange slot in bytes.
pub const EXCHANGE_SLOT_BYTES: usize = 4096;

/// Opaque MAC-sealed handle identifying a single slot inside [`ExchangeSlab`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExchangeHandle {
    pub slot_index: u32,
    pub epoch: NonZeroU32,
    pub len: u32,
    pub type_tag: u64,
    pub seal: u64,
}

/// Telemetry snapshot for [`ExchangeSlab`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExchangeSlabStats {
    pub capacity_slots: usize,
    pub slot_bytes: usize,
    pub active_slots: usize,
    pub current_epoch: u32,
    pub total_writes: u64,
    pub total_reads: u64,
    pub total_releases: u64,
    pub total_revocations: u64,
    pub rejected_ops: u64,
}

/// Errors returned by [`ExchangeSlab`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    OutOfSlots,
    PayloadTooLarge { len: usize, max: usize },
    InvalidSlot,
    StaleEpoch { expected: u32, actual: u32 },
    SealMismatch,
    SlotNotOccupied,
}

impl core::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutOfSlots => f.write_str("exchange slab exhausted"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "exchange payload {len} exceeds slot capacity {max}")
            }
            Self::InvalidSlot => f.write_str("invalid exchange slab slot index"),
            Self::StaleEpoch { expected, actual } => {
                write!(
                    f,
                    "stale exchange slab epoch (expected {expected}, got {actual})"
                )
            }
            Self::SealMismatch => f.write_str("exchange slab MAC seal mismatch"),
            Self::SlotNotOccupied => f.write_str("exchange slab slot is not occupied"),
        }
    }
}

/// 128-byte Apple Silicon cache-line-aligned descriptor for one exchange slot.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug)]
struct SealedSlotDesc {
    occupied: bool,
    epoch: u32,
    len: u32,
    type_tag: u64,
    seal: u64,
}

impl SealedSlotDesc {
    const EMPTY: Self = Self {
        occupied: false,
        epoch: 0,
        len: 0,
        type_tag: 0,
        seal: 0,
    };
}

/// 128-byte-aligned payload backing for one exchange slot.
#[repr(C, align(128))]
struct ExchangeSlotBuf([u8; EXCHANGE_SLOT_BYTES]);

/// 128-bit folded hardware MAC (`carrying_mul_add`, zero `v128`, portable
/// across Apple Silicon ARM64 `MUL`+`UMULH` and Wasm64 `+wide-arithmetic`).
#[inline]
pub fn wide_mac_seal64(slot_idx: u64, epoch: u64, len: u64, type_tag: u64, seed: u64) -> u64 {
    let k1: u64 = 0x9E37_79B9_7F4A_7C15;
    let k2: u64 = 0xBF58_476D_1CE4_E5B9;
    let x = (slot_idx ^ epoch).wrapping_add(epoch.rotate_left(13));
    let (lo0, hi0) = x.carrying_mul_add(k1, seed ^ type_tag, 0);
    let (lo1, hi1) = lo0.carrying_mul_add(k2, len, hi0);
    lo1 ^ hi1.rotate_left(17)
}

#[inline]
fn fnv1a_u64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h = (h ^ word).wrapping_mul(0x0100_0000_01b3);
    }
    for &b in rem {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Zero-`unsafe`, epoch-revocable, MAC-sealed exchange slab (`64 × 4096 B`).
pub struct ExchangeSlab {
    seal_seed: u64,
    epoch: NonZeroU32,
    free_mask: u64,
    descs: [SealedSlotDesc; EXCHANGE_SLOTS],
    slots: alloc::vec::Vec<ExchangeSlotBuf>,
    total_writes: u64,
    total_reads: u64,
    total_releases: u64,
    total_revocations: u64,
    rejected_ops: u64,
}

impl ExchangeSlab {
    /// Construct a fresh [`ExchangeSlab`] keyed by `seal_seed`.
    pub fn new(seal_seed: u64) -> Self {
        let mut slots = alloc::vec::Vec::with_capacity(EXCHANGE_SLOTS);
        for _ in 0..EXCHANGE_SLOTS {
            slots.push(ExchangeSlotBuf([0u8; EXCHANGE_SLOT_BYTES]));
        }
        Self {
            seal_seed,
            epoch: NonZeroU32::MIN,
            free_mask: u64::MAX,
            descs: [SealedSlotDesc::EMPTY; EXCHANGE_SLOTS],
            slots,
            total_writes: 0,
            total_reads: 0,
            total_releases: 0,
            total_revocations: 0,
            rejected_ops: 0,
        }
    }

    #[inline]
    pub fn epoch(&self) -> NonZeroU32 {
        self.epoch
    }

    /// Allocate a free slot index in O(1) via `trailing_zeros()`.
    pub fn alloc_slot(&mut self) -> Result<u32, ExchangeError> {
        if self.free_mask == 0 {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::OutOfSlots);
        }
        let idx = self.free_mask.trailing_zeros();
        self.free_mask &= !(1u64 << idx);
        Ok(idx)
    }

    /// Allocate, copy, and MAC-seal `payload` into a fresh exchange slot.
    pub fn write_and_seal(
        &mut self,
        payload: &[u8],
        type_tag: u64,
    ) -> Result<ExchangeHandle, ExchangeError> {
        if payload.len() > EXCHANGE_SLOT_BYTES {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::PayloadTooLarge {
                len: payload.len(),
                max: EXCHANGE_SLOT_BYTES,
            });
        }
        let idx = self.alloc_slot()?;
        let i = idx as usize;
        self.slots[i].0[..payload.len()].copy_from_slice(payload);
        if payload.len() < EXCHANGE_SLOT_BYTES {
            self.slots[i].0[payload.len()..].fill(0);
        }
        let content_digest = fnv1a_u64(payload);
        let seal = wide_mac_seal64(
            u64::from(idx),
            u64::from(self.epoch.get()),
            payload.len() as u64,
            type_tag ^ content_digest,
            self.seal_seed,
        );
        self.descs[i] = SealedSlotDesc {
            occupied: true,
            epoch: self.epoch.get(),
            len: payload.len() as u32,
            type_tag,
            seal,
        };
        self.total_writes = self.total_writes.saturating_add(1);
        Ok(ExchangeHandle {
            slot_index: idx,
            epoch: self.epoch,
            len: payload.len() as u32,
            type_tag,
            seal,
        })
    }

    /// Verify slot occupancy, epoch, descriptor fields, AND payload MAC before
    /// returning a borrowed slice to the sealed payload bytes.
    pub fn verify_and_read(&mut self, handle: ExchangeHandle) -> Result<&[u8], ExchangeError> {
        let i = handle.slot_index as usize;
        if i >= EXCHANGE_SLOTS {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::InvalidSlot);
        }
        if handle.epoch != self.epoch {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::StaleEpoch {
                expected: self.epoch.get(),
                actual: handle.epoch.get(),
            });
        }
        let desc = self.descs[i];
        if !desc.occupied {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::SlotNotOccupied);
        }
        if desc.epoch != handle.epoch.get()
            || desc.len != handle.len
            || desc.type_tag != handle.type_tag
            || desc.seal != handle.seal
        {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::SealMismatch);
        }
        let len = desc.len as usize;
        let payload = &self.slots[i].0[..len];
        let content_digest = fnv1a_u64(payload);
        let expected_seal = wide_mac_seal64(
            u64::from(handle.slot_index),
            u64::from(desc.epoch),
            len as u64,
            desc.type_tag ^ content_digest,
            self.seal_seed,
        );
        if expected_seal != handle.seal {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::SealMismatch);
        }
        self.total_reads = self.total_reads.saturating_add(1);
        Ok(payload)
    }

    /// Release an occupied slot, zeroizing its payload bytes via `zeroize`.
    pub fn release_slot(&mut self, handle: ExchangeHandle) -> Result<(), ExchangeError> {
        let i = handle.slot_index as usize;
        if i >= EXCHANGE_SLOTS {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::InvalidSlot);
        }
        if handle.epoch != self.epoch {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::StaleEpoch {
                expected: self.epoch.get(),
                actual: handle.epoch.get(),
            });
        }
        let desc = self.descs[i];
        if !desc.occupied {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::SlotNotOccupied);
        }
        if desc.seal != handle.seal || desc.type_tag != handle.type_tag {
            self.rejected_ops = self.rejected_ops.saturating_add(1);
            return Err(ExchangeError::SealMismatch);
        }
        self.slots[i].0.zeroize();
        self.descs[i] = SealedSlotDesc::EMPTY;
        self.free_mask |= 1u64 << i;
        self.total_releases = self.total_releases.saturating_add(1);
        Ok(())
    }

    /// O(1) epoch revocation: bumps `epoch` (invalidating every prior handle
    /// instantly), zeroizes all occupied slots, and resets `free_mask`.
    pub fn revoke_epoch(&mut self) -> NonZeroU32 {
        for i in 0..EXCHANGE_SLOTS {
            if self.descs[i].occupied {
                self.slots[i].0.zeroize();
                self.descs[i] = SealedSlotDesc::EMPTY;
            }
        }
        self.free_mask = u64::MAX;
        self.epoch = self.epoch.checked_add(1).unwrap_or(NonZeroU32::MIN);
        self.total_revocations = self.total_revocations.saturating_add(1);
        self.epoch
    }

    /// Unconditionally zeroize all slot payloads and clear descriptors.
    pub fn zeroize_all(&mut self) {
        for slot in &mut self.slots {
            slot.0.zeroize();
        }
        self.descs = [SealedSlotDesc::EMPTY; EXCHANGE_SLOTS];
        self.free_mask = u64::MAX;
    }

    /// Return current telemetry counters.
    pub fn stats(&self) -> ExchangeSlabStats {
        let active_slots = EXCHANGE_SLOTS.saturating_sub(self.free_mask.count_ones() as usize);
        ExchangeSlabStats {
            capacity_slots: EXCHANGE_SLOTS,
            slot_bytes: EXCHANGE_SLOT_BYTES,
            active_slots,
            current_epoch: self.epoch.get(),
            total_writes: self.total_writes,
            total_reads: self.total_reads,
            total_releases: self.total_releases,
            total_revocations: self.total_revocations,
            rejected_ops: self.rejected_ops,
        }
    }
}

impl Default for ExchangeSlab {
    fn default() -> Self {
        Self::new(0x517C_C1B7_2722_0A95)
    }
}

impl Drop for ExchangeSlab {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}
