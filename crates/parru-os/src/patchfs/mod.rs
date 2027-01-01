//! Parru non-POSIX, non-FUSE byte-span patch filesystem (`patchfs`).
//!
//! Implements PatchFS-W64 split sovereignty aligned with the Parru spec:
//! - Pure-Rust deterministic FastCDC chunker (`chunker`)
//! - `fjall >= 4.0` 7-keyspace authoritative store (`chunk_store`): `chunks`,
//!   `patch_wal`, `change_index`, `object_heads`, `graggle_adj`, `coord_fence`, `wal_staging`
//! - RFC 9562 UUIDv7 clock, shredded metadata parsing (zero `VARIANT`), and
//!   compact binary codecs (`shredded`)
//! - [`PatchGraphStore`] seam, audited [`InMemoryPatchGraph`] reference engine,
//!   [`DuckDbPatchGraph`], and [`PatchFsEngine`] facade (`graph`, `duckdb_graph`)
//! - Embedded DuckDB `2.0.1 LTS` shredded schema DDL (`PATCHFS_SCHEMA_SQL`)

pub mod acl;
pub mod chunk_store;
pub mod chunker;
pub mod duckdb_graph;
pub mod graph;
pub mod shredded;
pub mod types;

#[cfg(test)]
mod tests;

/// DuckDB `2.0.1 LTS` shredded PatchFS-W64 schema DDL (zero triggers, zero `VARIANT`).
pub const PATCHFS_SCHEMA_SQL: &str = include_str!("../../sql/patchfs_schema.sql");

pub use acl::{
    DEFAULT_ACL_MAX_PATH_BYTES, DEFAULT_ACL_MAX_PATH_DEPTH, MAX_ACL_PATTERN_BYTES, MAX_ACL_RULES,
    PatchFsAclDescription, PatchFsAclMut, PatchFsAclRef, PatchFsAclRule, PatchFsAclRuleDescription,
    PatchFsPathAcl, PatchFsPatternKind, PathAccessMode, canonicalize_path,
    canonicalize_path_with_quota, is_immutable_lib_path,
};
pub use chunk_store::{
    BackupId, BackupMode, ChunkStoreStats, FENCE_COMMITTED, FENCE_PREPARED, FENCE_ROLLED_BACK,
    KS_CHANGE_INDEX, KS_CHUNKS, KS_COORD_FENCE, KS_GRAGGLE_ADJ, KS_OBJECT_HEADS, KS_PATCH_WAL,
    KS_WAL_STAGING, PatchChunkStore, PreparedFenceMeta, StagingTxn,
};
pub use chunker::{FastCdcChunk, FastCdcChunker, chunk_bytes, gear_table, reassemble_chunks};
pub use duckdb_graph::DuckDbPatchGraph;
pub use graph::{InMemoryPatchGraph, PatchFsEngine, PatchGraphStore};
pub use shredded::{
    GraggleSpanEntry, ObjectHeadRecord, ShreddedAttrValue, ShreddedChangeMetadata, UuidV7Clock,
    compute_structural_vec8, format_vec8_sql, parse_shredded_metadata,
};
pub use types::{
    ApplyOutcome, ByteSplice, ChangeId, ChangeMetadata, ChangeRecord, ChannelDiffEntry,
    ChannelDiffKind, ChannelId, ChannelInfo, ChunkHash, ChunkSlice, ConflictKind, ConflictRecord,
    ConflictResolution, ConflictResolutionAction, ConflictSide, ContextAnchor,
    DEFAULT_MAX_WORKSPACE_BYTES, DuckDbSchemaAudit, DurabilityPolicy, END_SENTINEL_OFF, EdgeFlags,
    EdgeRecord, FastCdcConfig, FjallV4Stats, ListDirPage, NodeKind, NodeStat, PatchError,
    PatchErrorCode, PatchFsBatch, PatchFsBatchOp, PatchFsConfig, PatchFsDurability,
    PatchFsDurabilityStats, PatchFsHandleId, PatchOp, PatchReceipt, PatchResult, ROOT_SENTINEL_OFF,
    RestoreSnapshotReport, SnapshotEntry, SnapshotInfo, StateHash, TreeEntry, UnapplyOutcome,
    VertexAnchor, VertexId, VertexRecord, decode_byte_path, decode_chunk_slices, encode_byte_path,
    encode_chunk_slices, format_canonical_byte_path, parent_byte_path, path_matches_prefix,
    rebase_byte_path,
};
