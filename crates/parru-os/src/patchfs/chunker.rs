//! Pure-Rust deterministic FastCDC (Fast Content-Defined Chunking) over
//! arbitrary uniform byte streams.
//!
//! Uses a deterministic 256-entry compile-time Gear table and normalized
//! dual-mask chunking (`mask_s` below `normal_size`, `mask_l` at/above
//! `normal_size`, default NC-2) with zero line-boundary or UTF-8 assumptions.

use crate::patchfs::types::{FastCdcConfig, PatchResult};

/// Deterministic 256-entry Gear-hash lookup table derived at compile time via
/// SplitMix64 with a fixed domain seed.
const GEAR_TABLE: [u64; 256] = build_gear_table();

const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x5441_414C_4141_5632; // "PARRU"
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// Computes the high-bit FastCDC mask with `bit_count` leading 1-bits
/// (`1 <= bit_count <= 63`). Using high bits ensures every tested bit depends
/// on a bounded 64-byte sliding window for strong shift-resistance.
const fn high_bit_mask(bit_count: u32) -> u64 {
    let clamped = if bit_count == 0 {
        1
    } else if bit_count > 63 {
        63
    } else {
        bit_count
    };
    u64::MAX << (64 - clamped)
}

/// Computes `round(log2(avg_size))` in pure integer arithmetic.
const fn avg_bits(avg_size: usize) -> u32 {
    let floor_bits = avg_size.ilog2();
    let lower = 1usize << floor_bits;
    // Compare against geometric midpoint sqrt(2) * lower (~1.4142 * lower).
    // Checking `avg_size * avg_size >= 2 * lower * lower` via u128 avoids floats
    // and overflow.
    let avg_u128 = avg_size as u128;
    let lower_u128 = lower as u128;
    if avg_u128 * avg_u128 >= 2 * lower_u128 * lower_u128 {
        floor_bits + 1
    } else {
        floor_bits
    }
}

/// One deterministic FastCDC chunk slice referencing the original input buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastCdcChunk<'a> {
    /// Byte offset of this chunk within the input slice.
    pub offset: usize,
    /// Exact immutable byte slice of this chunk (always non-empty).
    pub bytes: &'a [u8],
}

/// Streaming zero-copy iterator yielding deterministic FastCDC chunks over `&[u8]`.
#[derive(Clone, Debug)]
pub struct FastCdcChunker<'a> {
    data: &'a [u8],
    offset: usize,
    min_size: usize,
    normal_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
}

impl<'a> FastCdcChunker<'a> {
    pub fn new(data: &'a [u8], config: FastCdcConfig) -> PatchResult<Self> {
        config.validate()?;
        let bits = avg_bits(config.avg_size);
        let mask_s = high_bit_mask(bits.saturating_add(config.normalization_level));
        let mask_l = high_bit_mask(bits.saturating_sub(config.normalization_level).max(1));
        Ok(Self {
            data,
            offset: 0,
            min_size: config.min_size,
            normal_size: config.avg_size,
            max_size: config.max_size,
            mask_s,
            mask_l,
        })
    }

    #[inline]
    fn next_cut_len(&self, remaining: &[u8]) -> usize {
        let len = remaining.len();
        if len <= self.min_size {
            return len;
        }
        let limit = len.min(self.max_size);
        let normal = self.normal_size.clamp(self.min_size, limit);

        // Warm up the 64-byte sliding Gear window immediately preceding `min_size`
        // so the rolling fingerprint at position `p >= min_size` depends strictly
        // on `remaining[p - 64 .. p]` (maximizing shift resistance after inserts).
        let warmup_start = self.min_size.saturating_sub(64);
        let mut fp = warmup_gear(&remaining[warmup_start..self.min_size]);

        // Phase 1: [min_size, normal) with stricter mask `mask_s`.
        if let Some(rel) = scan_for_cut(&remaining[self.min_size..normal], &mut fp, self.mask_s) {
            return self.min_size + rel;
        }

        // Phase 2: [normal, limit) with looser mask `mask_l`.
        if let Some(rel) = scan_for_cut(&remaining[normal..limit], &mut fp, self.mask_l) {
            return normal + rel;
        }

        limit
    }
}

#[inline(always)]
fn warmup_gear(slice: &[u8]) -> u64 {
    let mut fp: u64 = 0;
    let (chunks, remainder) = slice.as_chunks::<4>();
    for &[b0, b1, b2, b3] in chunks {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(b0)]);
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(b1)]);
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(b2)]);
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(b3)]);
    }
    for &byte in remainder {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(byte)]);
    }
    fp
}

#[inline(always)]
fn scan_for_cut(slice: &[u8], fp: &mut u64, mask: u64) -> Option<usize> {
    let mut hash = *fp;
    let mut pos = 0usize;
    let (chunks, remainder) = slice.as_chunks::<4>();
    for &[b0, b1, b2, b3] in chunks {
        let g0 = GEAR_TABLE[usize::from(b0)];
        let g1 = GEAR_TABLE[usize::from(b1)];
        let g2 = GEAR_TABLE[usize::from(b2)];
        let g3 = GEAR_TABLE[usize::from(b3)];

        hash = (hash << 1).wrapping_add(g0);
        if (hash & mask) == 0 {
            *fp = hash;
            return Some(pos + 1);
        }
        hash = (hash << 1).wrapping_add(g1);
        if (hash & mask) == 0 {
            *fp = hash;
            return Some(pos + 2);
        }
        hash = (hash << 1).wrapping_add(g2);
        if (hash & mask) == 0 {
            *fp = hash;
            return Some(pos + 3);
        }
        hash = (hash << 1).wrapping_add(g3);
        if (hash & mask) == 0 {
            *fp = hash;
            return Some(pos + 4);
        }
        pos += 4;
    }
    for &byte in remainder {
        hash = (hash << 1).wrapping_add(GEAR_TABLE[usize::from(byte)]);
        pos += 1;
        if (hash & mask) == 0 {
            *fp = hash;
            return Some(pos);
        }
    }
    *fp = hash;
    None
}

impl<'a> Iterator for FastCdcChunker<'a> {
    type Item = FastCdcChunk<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.data.len() {
            return None;
        }
        let remaining = &self.data[self.offset..];
        let cut = self.next_cut_len(remaining);
        debug_assert!(cut > 0 && cut <= remaining.len());
        let start = self.offset;
        self.offset += cut;
        Some(FastCdcChunk {
            offset: start,
            bytes: &remaining[..cut],
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.data.len().saturating_sub(self.offset);
        if remaining == 0 {
            return (0, Some(0));
        }
        let lower = remaining.div_ceil(self.max_size);
        let upper = remaining.div_ceil(self.min_size);
        (lower, Some(upper))
    }
}

/// Splits an arbitrary byte slice into deterministic FastCDC chunks.
/// Returns an empty `Vec` when `data` is empty.
pub fn chunk_bytes(data: &[u8], config: FastCdcConfig) -> PatchResult<Vec<FastCdcChunk<'_>>> {
    let iter = FastCdcChunker::new(data, config)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(data.len() / config.avg_size + 1);
    out.extend(iter);
    Ok(out)
}

/// Reassembles an ordered list of FastCDC chunk slices into an exact byte buffer.
pub fn reassemble_chunks(chunks: &[FastCdcChunk<'_>]) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.bytes.len()).sum();
    let mut out = Vec::with_capacity(total);
    for chunk in chunks {
        out.extend_from_slice(chunk.bytes);
    }
    out
}

/// Exposes the deterministic 256-entry Gear table for diagnostics and auditing.
pub const fn gear_table() -> &'static [u64; 256] {
    &GEAR_TABLE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patchfs::types::PatchErrorCode;

    fn splitmix_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let w = (z ^ (z >> 31)).to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&w[..take]);
        }
        out
    }

    #[test]
    fn fastcdc_empty_1byte_boundaries_and_large_dataset_lossless_roundtrip() {
        for cfg in [
            FastCdcConfig::new(16, 64, 256),
            FastCdcConfig::new(64, 256, 1024),
            FastCdcConfig::large_dataset(),
        ] {
            assert!(chunk_bytes(&[], cfg).unwrap().is_empty());
            let sizes = [
                1usize,
                15,
                16,
                cfg.min_size - 1,
                cfg.min_size,
                cfg.min_size + 1,
                cfg.avg_size - 1,
                cfg.avg_size,
                cfg.avg_size + 1,
                cfg.max_size - 1,
                cfg.max_size,
                cfg.max_size + 1,
                cfg.max_size * 2 + 37,
            ];
            for &sz in &sizes {
                let data = splitmix_bytes(0xFA57_CDC0 ^ (sz as u64), sz);
                let c1 = chunk_bytes(&data, cfg).expect("chunk 1");
                let c2 = chunk_bytes(&data, cfg).expect("chunk 2");
                assert_eq!(c1, c2, "FastCDC must be bit-deterministic");
                assert_eq!(reassemble_chunks(&c1), data);

                let mut off = 0usize;
                for (i, ch) in c1.iter().enumerate() {
                    assert_eq!(ch.offset, off);
                    assert!(!ch.bytes.is_empty());
                    assert!(ch.bytes.len() <= cfg.max_size);
                    if i + 1 < c1.len() {
                        assert!(ch.bytes.len() >= cfg.min_size);
                    }
                    off += ch.bytes.len();
                }
                assert_eq!(off, data.len());
            }
        }
    }

    #[test]
    fn fastcdc_size_hint_brackets_remaining_chunks_at_every_step() {
        let cfg = FastCdcConfig::new(32, 128, 512);
        let data = splitmix_bytes(0x512E_41A7, 16_384);
        let total_chunks = chunk_bytes(&data, cfg).unwrap().len();
        assert!(total_chunks > 10);

        let mut iter = FastCdcChunker::new(&data, cfg).unwrap();
        let mut yielded = 0usize;
        loop {
            let (lo, hi) = iter.size_hint();
            let remaining = total_chunks - yielded;
            assert!(lo <= remaining, "lower bound {lo} > remaining {remaining}");
            let hi = hi.expect("upper bound present");
            assert!(remaining <= hi, "remaining {remaining} > upper bound {hi}");
            if iter.next().is_none() {
                assert_eq!(yielded, total_chunks);
                assert_eq!(iter.size_hint(), (0, Some(0)));
                break;
            }
            yielded += 1;
        }
    }

    #[test]
    fn fastcdc_normalization_levels_0_through_3_deterministic_and_bounded() {
        let data = splitmix_bytes(0x0C_1234_5678, 64 * 1024);
        for nc in 0u32..=3 {
            let cfg = FastCdcConfig {
                min_size: 128,
                avg_size: 512,
                max_size: 2048,
                normalization_level: nc,
            };
            let chunks = chunk_bytes(&data, cfg).expect("chunk nc");
            assert_eq!(chunks, chunk_bytes(&data, cfg).unwrap());
            assert_eq!(reassemble_chunks(&chunks), data);
            assert!(chunks.len() >= data.len() / cfg.max_size);
            for (idx, c) in chunks.iter().enumerate() {
                assert!(c.bytes.len() <= cfg.max_size);
                if idx + 1 < chunks.len() {
                    assert!(c.bytes.len() >= cfg.min_size);
                }
            }
        }
    }

    #[test]
    fn fastcdc_large_multi_chunk_lossless_across_adversarial_byte_patterns() {
        let cfg = FastCdcConfig::new(256, 1024, 4096);
        let len = 128 * 1024;
        let patterns: Vec<(&str, Vec<u8>)> = vec![
            ("all-zero", vec![0x00; len]),
            ("all-ff", vec![0xFF; len]),
            ("ramp", (0..len).map(|i| (i & 0xFF) as u8).collect()),
            (
                "periodic-7",
                (0..len)
                    .map(|i| [0, 1, 255, 10, 13, 128, 42][i % 7])
                    .collect(),
            ),
            ("prng", splitmix_bytes(0xA0B1_C2D3_E4F5, len)),
        ];
        for (name, buf) in patterns {
            let chunks = chunk_bytes(&buf, cfg).expect("chunk pattern");
            assert!(chunks.len() >= len / cfg.max_size, "pattern {name}");
            assert_eq!(reassemble_chunks(&chunks), buf, "pattern {name} lossless");
            for (idx, ch) in chunks.iter().enumerate() {
                assert!(ch.bytes.len() <= cfg.max_size);
                if idx + 1 < chunks.len() {
                    assert!(ch.bytes.len() >= cfg.min_size);
                }
            }
        }
    }

    #[test]
    fn fastcdc_config_validation_boundaries() {
        // Exact equal min == avg == max == 16 is valid.
        let fixed16 = FastCdcConfig::new(16, 16, 16);
        assert!(fixed16.validate().is_ok());
        let data = splitmix_bytes(0x1616, 100);
        let chunks = chunk_bytes(&data, fixed16).unwrap();
        assert_eq!(chunks.len(), 7); // 6*16 + 4
        assert_eq!(reassemble_chunks(&chunks), data);

        for bad in [
            FastCdcConfig::new(0, 64, 128),
            FastCdcConfig::new(15, 64, 128),
            FastCdcConfig::new(128, 64, 256),
            FastCdcConfig::new(64, 512, 256),
            FastCdcConfig {
                normalization_level: 4,
                ..FastCdcConfig::default()
            },
            FastCdcConfig {
                normalization_level: u32::MAX,
                ..FastCdcConfig::default()
            },
        ] {
            assert_eq!(
                FastCdcChunker::new(b"abc", bad).unwrap_err().code(),
                PatchErrorCode::InvalidInput
            );
        }
    }
}
