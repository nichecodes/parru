//! Zero-syscall deterministic fast integer hasher for L4-OS internal tables.
//!
//! Avoids `std::collections::hash_map::RandomState` so `crates/parru-l4os`
//! preserves its strict zero-POSIX / zero-ambient-OS-randomness invariant while
//! delivering O(1) hash lookups for internal microkernel identifiers
//! (`ArenaId`, `TaskId`, `WaitableId`, `CompartmentId`, pointer addresses).

use std::hash::{BuildHasherDefault, Hasher};

const GOLDEN_RATIO_64: u64 = 0x9e37_79b9_7f4a_7c15;

/// Fast avalanche hasher based on the SplitMix64 mixing polynomial.
#[derive(Default)]
pub(crate) struct FastIntHasher {
    state: u64,
}

impl FastIntHasher {
    #[inline]
    fn mix_word(&mut self, word: u64) {
        let mut z = self.state.wrapping_add(word).wrapping_add(GOLDEN_RATIO_64);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        self.state = z ^ (z >> 31);
    }
}

impl Hasher for FastIntHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix_word(u64::from_le_bytes(*chunk));
        }
        if !rem.is_empty() {
            let mut tail = 0u64;
            for (idx, &byte) in rem.iter().enumerate() {
                tail |= u64::from(byte) << (idx * 8);
            }
            self.mix_word(tail ^ ((rem.len() as u64) << 56));
        }
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.mix_word(u64::from(value));
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.mix_word(u64::from(value));
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.mix_word(u64::from(value));
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.mix_word(value);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.mix_word(value as u64);
    }
}

pub(crate) type FastBuildHasher = BuildHasherDefault<FastIntHasher>;
pub(crate) type FastHashMap<K, V> = std::collections::HashMap<K, V, FastBuildHasher>;
