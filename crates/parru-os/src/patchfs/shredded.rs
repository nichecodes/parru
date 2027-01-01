//! Pervasive RFC 9562 UUIDv7 identities, content-agnostic 8-D structural
//! fingerprints, shredded change-metadata parsing (zero DuckDB `VARIANT`), and
//! compact `fjall v4` object-head / graggle-span codecs for PatchFS-W64.

use crate::patchfs::types::{ChunkHash, PatchError, PatchErrorCode, PatchResult};
use std::sync::Mutex;
use uuid::{ContextV7, Timestamp, Uuid, Variant};

/// Thread-safe, strictly monotonic RFC 9562 UUIDv7 generator using
/// `ContextV7::new().with_additional_precision()`.
pub struct UuidV7Clock {
    ctx: Mutex<ContextV7>,
}

impl Default for UuidV7Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl UuidV7Clock {
    pub fn new() -> Self {
        Self {
            ctx: Mutex::new(ContextV7::new().with_additional_precision()),
        }
    }

    pub fn next(&self) -> Uuid {
        let ctx = self.ctx.lock().unwrap_or_else(|e| e.into_inner());
        Uuid::new_v7(Timestamp::now(&*ctx))
    }

    /// Validates that `u` is a canonical RFC 4122/9562 UUID version 7 value.
    pub fn verify_v7(u: Uuid) -> PatchResult<Uuid> {
        if u.get_version_num() != 7 || u.get_variant() != Variant::RFC4122 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "expected RFC 9562 UUIDv7, got version {}",
                    u.get_version_num()
                ),
            ));
        }
        Ok(u)
    }
}

/// Content-agnostic, L2-normalized 8-D byte-histogram fingerprint folded mod 8
/// for DuckDB `2.0.1` `APPROX NEAREST` similarity joins (zero text/binary split).
pub fn compute_structural_vec8(data: &[u8]) -> [f32; 8] {
    let mut bins = [0.0f32; 8];
    for &b in data {
        bins[(b as usize) & 7] += 1.0;
    }
    let norm = bins.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    for x in &mut bins {
        *x /= norm;
    }
    bins
}

/// Formats an 8-element `f32` vector as a DuckDB `FLOAT[8]` literal.
pub fn format_vec8_sql(v: &[f32; 8]) -> String {
    format!(
        "[{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6}]::FLOAT[8]",
        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
    )
}

/// Shredded scalar attribute stored in `change_metadata_attrs` (zero `VARIANT`).
#[derive(Clone, Debug, PartialEq)]
pub enum ShreddedAttrValue {
    Str(String),
    I64(i64),
    F64(f64),
    Bool(bool),
    Null,
}

impl ShreddedAttrValue {
    pub fn kind_tag(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Str(_) => 1,
            Self::I64(_) => 2,
            Self::F64(_) => 3,
            Self::Bool(_) => 4,
        }
    }
}

/// Strongly-typed shredded representation of `ChangeMetadata::metadata_json`
/// mapped directly onto typed columnar DuckDB `2.0.1` columns and
/// `change_metadata_attrs` (zero DuckDB `VARIANT`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShreddedChangeMetadata {
    pub cell_id: Option<String>,
    pub session_id: Option<String>,
    pub bundle_digests: Vec<String>,
    pub extra_attrs: Vec<(String, ShreddedAttrValue)>,
}

/// Parses an optional JSON object string into typed shredded metadata.
/// Rejects malformed JSON or non-object top-level JSON with `PatchErrorCode::InvalidInput`.
pub fn parse_shredded_metadata(metadata_json: Option<&str>) -> PatchResult<ShreddedChangeMetadata> {
    let Some(raw) = metadata_json else {
        return Ok(ShreddedChangeMetadata::default());
    };
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::InvalidInput,
            "invalid JSON in change metadata_json for shredded metadata ingestion",
            err,
        )
    })?;
    let serde_json::Value::Object(map) = value else {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "change metadata_json must be a JSON object",
        ));
    };

    let mut out = ShreddedChangeMetadata::default();
    for (k, v) in map {
        match (k.as_str(), v) {
            ("cell_id", serde_json::Value::String(s)) => out.cell_id = Some(s),
            ("cell_id", serde_json::Value::Null) => out.cell_id = None,
            ("session_id", serde_json::Value::String(s)) => out.session_id = Some(s),
            ("session_id", serde_json::Value::Null) => out.session_id = None,
            ("bundle_digests", serde_json::Value::Array(items)) => {
                for item in items {
                    match item {
                        serde_json::Value::String(s) => out.bundle_digests.push(s),
                        other => out.bundle_digests.push(other.to_string()),
                    }
                }
            }
            (other_key, val) => {
                let shredded = match val {
                    serde_json::Value::Null => ShreddedAttrValue::Null,
                    serde_json::Value::Bool(b) => ShreddedAttrValue::Bool(b),
                    serde_json::Value::Number(n) => {
                        if let Some(i) = n.as_i64() {
                            ShreddedAttrValue::I64(i)
                        } else if let Some(f) = n.as_f64() {
                            ShreddedAttrValue::F64(f)
                        } else {
                            ShreddedAttrValue::Str(n.to_string())
                        }
                    }
                    serde_json::Value::String(s) => ShreddedAttrValue::Str(s),
                    arr @ serde_json::Value::Array(_) | arr @ serde_json::Value::Object(_) => {
                        ShreddedAttrValue::Str(arr.to_string())
                    }
                };
                out.extra_attrs.push((other_key.to_owned(), shredded));
            }
        }
    }
    Ok(out)
}

/// 44-byte authoritative object head record persisted in `fjall v4` `KS_OBJECT_HEADS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectHeadRecord {
    pub epoch: u32,
    pub live_bytes: u64,
    pub head_patch_uuid: Uuid,
    pub tag_epoch_uuid: Uuid,
}

impl ObjectHeadRecord {
    pub const ENC_LEN: usize = 44;

    pub fn encode(&self) -> [u8; Self::ENC_LEN] {
        let mut buf = [0u8; Self::ENC_LEN];
        buf[0..4].copy_from_slice(&self.epoch.to_le_bytes());
        buf[4..12].copy_from_slice(&self.live_bytes.to_le_bytes());
        buf[12..28].copy_from_slice(self.head_patch_uuid.as_bytes());
        buf[28..44].copy_from_slice(self.tag_epoch_uuid.as_bytes());
        buf
    }

    pub fn decode(raw: &[u8]) -> PatchResult<Self> {
        if raw.len() != Self::ENC_LEN {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "ObjectHeadRecord must be {} bytes, got {}",
                    Self::ENC_LEN,
                    raw.len()
                ),
            ));
        }
        let epoch = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let live_bytes = u64::from_le_bytes(raw[4..12].try_into().unwrap());
        let head_patch_uuid = Uuid::from_bytes(raw[12..28].try_into().unwrap());
        let tag_epoch_uuid = Uuid::from_bytes(raw[28..44].try_into().unwrap());
        Ok(Self {
            epoch,
            live_bytes,
            head_patch_uuid,
            tag_epoch_uuid,
        })
    }
}

/// Compact live vertex-span adjacency record persisted in `fjall v4` `KS_GRAGGLE_ADJ`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraggleSpanEntry {
    pub vertex_uuid: Uuid,
    pub chunk_hash: ChunkHash,
    pub chunk_off: u64,
    pub len: u64,
    pub flags: u8,
    pub patch_uuid: Uuid,
}

impl GraggleSpanEntry {
    pub const FLAG_ALIVE: u8 = 0x01;
    pub const FLAG_CONFLICT: u8 = 0x02;
    pub const ENC_LEN: usize = 81;

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.vertex_uuid.as_bytes());
        out.extend_from_slice(self.chunk_hash.as_bytes());
        out.extend_from_slice(&self.chunk_off.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.push(self.flags);
        out.extend_from_slice(self.patch_uuid.as_bytes());
    }

    pub fn encode_list(entries: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(entries.len() * Self::ENC_LEN);
        for e in entries {
            e.encode_into(&mut out);
        }
        out
    }

    pub fn decode_list(raw: &[u8]) -> PatchResult<Vec<Self>> {
        if !raw.len().is_multiple_of(Self::ENC_LEN) {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "graggle_adj payload length {} is not a multiple of {}",
                    raw.len(),
                    Self::ENC_LEN
                ),
            ));
        }
        let mut out = Vec::with_capacity(raw.len() / Self::ENC_LEN);
        for chunk in raw.as_chunks::<{ Self::ENC_LEN }>().0 {
            let vertex_uuid = Uuid::from_bytes(chunk[0..16].try_into().unwrap());
            let chunk_hash = ChunkHash::try_from_slice(&chunk[16..48])?;
            let chunk_off = u64::from_le_bytes(chunk[48..56].try_into().unwrap());
            let len = u64::from_le_bytes(chunk[56..64].try_into().unwrap());
            let flags = chunk[64];
            let patch_uuid = Uuid::from_bytes(chunk[65..81].try_into().unwrap());
            out.push(Self {
                vertex_uuid,
                chunk_hash,
                chunk_off,
                len,
                flags,
                patch_uuid,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    #[test]
    fn uuidv7_rfc9562_version_and_variant_bits_and_rejections() {
        let clock = UuidV7Clock::default();
        for _ in 0..1000 {
            let u = clock.next();
            let b = u.as_bytes();
            // RFC 9562: octet 6 high nibble == 0x7 (version 7), octet 8 top two bits == 0b10 (RFC 4122).
            assert_eq!(b[6] >> 4, 0x7);
            assert_eq!(b[8] >> 6, 0b10);
            assert_eq!(u.get_version_num(), 7);
            assert_eq!(u.get_variant(), Variant::RFC4122);
            assert_eq!(UuidV7Clock::verify_v7(u).unwrap(), u);
        }

        // Reject Nil, Max, UUIDv4, UUIDv1, and non-RFC4122 variants.
        let mut wrong_var_ncs = *clock.next().as_bytes();
        wrong_var_ncs[8] &= 0x3F; // 0b00xxxxxx -> NCS variant
        let mut wrong_var_ms = *clock.next().as_bytes();
        wrong_var_ms[8] = (wrong_var_ms[8] & 0x3F) | 0xC0; // 0b11xxxxxx -> Microsoft/Future

        let mut v1_bytes = *clock.next().as_bytes();
        v1_bytes[6] = (v1_bytes[6] & 0x0F) | 0x10; // version 1
        let mut v4_bytes = *clock.next().as_bytes();
        v4_bytes[6] = (v4_bytes[6] & 0x0F) | 0x40; // version 4

        for bad in [
            Uuid::nil(),
            Uuid::max(),
            Uuid::from_bytes(v1_bytes),
            Uuid::from_bytes(v4_bytes),
            Uuid::from_bytes(wrong_var_ncs),
            Uuid::from_bytes(wrong_var_ms),
        ] {
            assert_eq!(
                UuidV7Clock::verify_v7(bad).unwrap_err().code(),
                PatchErrorCode::InvalidInput,
                "expected InvalidInput for non-v7 UUID {bad}"
            );
        }
    }

    #[test]
    fn uuidv7_same_ms_burst_monotonic_sequence_and_lexicographical_order() {
        let clock = UuidV7Clock::new();
        let mut prev = clock.next();
        let mut same_ms_pairs = 0usize;

        for _ in 0..2048 {
            let cur = clock.next();
            let prev_ms = u64::from_be_bytes([
                0,
                0,
                prev.as_bytes()[0],
                prev.as_bytes()[1],
                prev.as_bytes()[2],
                prev.as_bytes()[3],
                prev.as_bytes()[4],
                prev.as_bytes()[5],
            ]);
            let cur_ms = u64::from_be_bytes([
                0,
                0,
                cur.as_bytes()[0],
                cur.as_bytes()[1],
                cur.as_bytes()[2],
                cur.as_bytes()[3],
                cur.as_bytes()[4],
                cur.as_bytes()[5],
            ]);
            assert!(cur_ms >= prev_ms, "UUIDv7 timestamp regressed");
            if cur_ms == prev_ms {
                same_ms_pairs += 1;
            }
            // Strict monotonicity in Uuid, raw 16-byte array, and canonical string order.
            assert!(cur > prev);
            assert!(cur.as_bytes() > prev.as_bytes());
            assert!(cur.to_string() > prev.to_string());
            prev = cur;
        }
        assert!(
            same_ms_pairs > 0,
            "tight 2048-UUID burst should exercise same-ms monotonic sub-ms sequencing"
        );
    }

    #[test]
    fn uuidv7_multi_thread_clock_strictly_unique_and_v7() {
        let clock = Arc::new(UuidV7Clock::new());
        let mut all = BTreeSet::new();
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let clk = Arc::clone(&clock);
                    scope.spawn(move || (0..250).map(|_| clk.next()).collect::<Vec<_>>())
                })
                .collect();
            for h in handles {
                for u in h.join().expect("thread join") {
                    UuidV7Clock::verify_v7(u).expect("valid v7");
                    assert!(all.insert(u), "duplicate UUIDv7 {u}");
                }
            }
        });
        assert_eq!(all.len(), 1000);
    }

    #[test]
    fn compute_structural_vec8_norm_and_format_sql() {
        let empty = compute_structural_vec8(&[]);
        assert_eq!(empty, [0.0f32; 8]);

        let uniform: Vec<u8> = (0..=255u8).collect();
        let v = compute_structural_vec8(&uniform);
        let norm_sq: f32 = v.iter().map(|x| x * x).sum();
        assert!((norm_sq.sqrt() - 1.0).abs() < 1e-5);
        for &bin in &v {
            assert!((bin - (1.0f32 / 8.0f32.sqrt())).abs() < 1e-5);
        }

        let single = compute_structural_vec8(&[3u8; 10]);
        assert!((single[3] - 1.0).abs() < 1e-5);
        for (i, &x) in single.iter().enumerate() {
            if i != 3 {
                assert_eq!(x, 0.0);
            }
        }

        let sql = format_vec8_sql(&single);
        assert!(sql.starts_with('['));
        assert!(sql.ends_with("]::FLOAT[8]"));
        assert_eq!(sql.matches(',').count(), 7);
    }

    #[test]
    fn parse_shredded_metadata_all_scalar_types_and_invalid_json_rejections() {
        assert_eq!(
            parse_shredded_metadata(None).unwrap(),
            ShreddedChangeMetadata::default()
        );

        let raw = r#"{
            "cell_id": "cell-7",
            "session_id": "sess-42",
            "bundle_digests": ["abc123", 99],
            "k_str": "hello",
            "k_int": -12345,
            "k_float": 3.5,
            "k_bool": true,
            "k_null": null,
            "k_nested": {"a": [1, 2]}
        }"#;
        let parsed = parse_shredded_metadata(Some(raw)).expect("parse shredded");
        assert_eq!(parsed.cell_id.as_deref(), Some("cell-7"));
        assert_eq!(parsed.session_id.as_deref(), Some("sess-42"));
        assert_eq!(parsed.bundle_digests, vec!["abc123", "99"]);

        let attrs: std::collections::BTreeMap<String, ShreddedAttrValue> =
            parsed.extra_attrs.into_iter().collect();
        assert_eq!(attrs["k_str"], ShreddedAttrValue::Str("hello".to_owned()));
        assert_eq!(attrs["k_int"], ShreddedAttrValue::I64(-12345));
        assert_eq!(attrs["k_float"], ShreddedAttrValue::F64(3.5));
        assert_eq!(attrs["k_bool"], ShreddedAttrValue::Bool(true));
        assert_eq!(attrs["k_null"], ShreddedAttrValue::Null);
        assert!(matches!(attrs["k_nested"], ShreddedAttrValue::Str(_)));

        assert_eq!(ShreddedAttrValue::Null.kind_tag(), 0);
        assert_eq!(ShreddedAttrValue::Str(String::new()).kind_tag(), 1);
        assert_eq!(ShreddedAttrValue::I64(0).kind_tag(), 2);
        assert_eq!(ShreddedAttrValue::F64(0.0).kind_tag(), 3);
        assert_eq!(ShreddedAttrValue::Bool(false).kind_tag(), 4);

        // Null cell_id/session_id yield None.
        let nulls = parse_shredded_metadata(Some(r#"{"cell_id":null,"session_id":null}"#)).unwrap();
        assert_eq!(nulls.cell_id, None);
        assert_eq!(nulls.session_id, None);

        // Non-object or malformed JSON rejected with InvalidInput.
        for bad in ["{bad", "[]", "[1,2]", "\"str\"", "42", "true", "null"] {
            assert_eq!(
                parse_shredded_metadata(Some(bad)).unwrap_err().code(),
                PatchErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn object_head_record_encode_decode_roundtrip_and_corruption() {
        let clock = UuidV7Clock::new();
        let rec = ObjectHeadRecord {
            epoch: u32::MAX,
            live_bytes: (1u64 << 40) + 12345,
            head_patch_uuid: clock.next(),
            tag_epoch_uuid: clock.next(),
        };
        let encoded = rec.encode();
        assert_eq!(encoded.len(), ObjectHeadRecord::ENC_LEN);
        assert_eq!(ObjectHeadRecord::decode(&encoded).unwrap(), rec);

        for bad_len in [0usize, 1, 43, 45, 88] {
            assert_eq!(
                ObjectHeadRecord::decode(&vec![0u8; bad_len])
                    .unwrap_err()
                    .code(),
                PatchErrorCode::Corrupt
            );
        }
    }

    #[test]
    fn graggle_span_entry_encode_decode_list_and_corruption() {
        let clock = UuidV7Clock::new();
        assert!(GraggleSpanEntry::decode_list(&[]).unwrap().is_empty());

        let entries = vec![
            GraggleSpanEntry {
                vertex_uuid: clock.next(),
                chunk_hash: ChunkHash::compute(b"chunk-a"),
                chunk_off: 0,
                len: 1024,
                flags: GraggleSpanEntry::FLAG_ALIVE,
                patch_uuid: clock.next(),
            },
            GraggleSpanEntry {
                vertex_uuid: clock.next(),
                chunk_hash: ChunkHash::compute(b"chunk-b"),
                chunk_off: 512,
                len: 2048,
                flags: GraggleSpanEntry::FLAG_ALIVE | GraggleSpanEntry::FLAG_CONFLICT,
                patch_uuid: clock.next(),
            },
        ];
        let raw = GraggleSpanEntry::encode_list(&entries);
        assert_eq!(raw.len(), entries.len() * GraggleSpanEntry::ENC_LEN);
        assert_eq!(GraggleSpanEntry::decode_list(&raw).unwrap(), entries);

        for bad_len in [1usize, 80, 82, 161] {
            assert_eq!(
                GraggleSpanEntry::decode_list(&vec![0u8; bad_len])
                    .unwrap_err()
                    .code(),
                PatchErrorCode::Corrupt
            );
        }
    }
}
