//! Real DuckDB `2.0.1 LTS` implementation of [`PatchGraphStore`] (`DuckDbPatchGraph`).
//!
//! Executes `crates/parru-os/sql/patchfs_schema.sql` (`PATCHFS_SCHEMA_SQL`)
//! verbatim at bootstrap, verifies `SELECT version()` is DuckDB `>= 2.0.1`,
//! shreds change metadata into typed columnar fields (zero `VARIANT`, zero
//! `CREATE TRIGGER`, zero `patchfs_aux_change_blobs`), and backs every
//! [`PatchGraphStore`] operation with per-object lazy CoW overlays and
//! parameterized, transaction-atomic SQL:
//! - Template 1: O(1) per-object lazy CoW channel fork
//! - Template 2: O(log N) structured conflict inspection via `(edge_flag & 56) <> 0`
//! - Template 3: CTE-scoped `FULL OUTER JOIN` cross-channel metadata diff
//! - Template 4a/4b: Scoped node-graph load for shared host 2-pass exit-rank
//!   reverse-postorder DFS linearization + SQL reachability audit query
//! - Template 5: `snapshot_chunks`-pinned `ANTI JOIN` chunk GC
//! - Template 6: `_split_target`-guarded zero-copy vertex split with `BLOCK` propagation
//! - DuckDB 2.0.1 LTS `USING KEY` recursive CTE, `APPROX NEAREST`, `CREATE SECURE VIEW`,
//!   sorted `PARTITION_PATH` Parquet archival, and pooled `try_clone()` readers.

use crate::{
    AccessMode, BytePath, CancellationToken,
    patchfs::{
        PATCHFS_SCHEMA_SQL,
        chunk_store::PatchChunkStore,
        graph::{
            GraphAncestryLookup, NodeAnalysis, NodeGraphState, PatchFsEngine, PatchGraphStore,
            Phase3Updates, TreeDivergenceState, change_structurally_depends_on,
            checked_vertex_bytes, collect_change_record_chunks, compute_path_content_digest_with,
            detect_node_conflicts_with, detect_tree_divergence_conflict_with, make_channel_token,
            mark_deleted_spans, sync_node_conflict_edge_flags_analyzed,
            validate_channel_name_format, validate_list_dir_cursor, wire_inserted_chain,
        },
        shredded::{
            GraggleSpanEntry, ObjectHeadRecord, ShreddedAttrValue, UuidV7Clock,
            compute_structural_vec8, format_vec8_sql, parse_shredded_metadata,
        },
        types::{
            ApplyOutcome, ChangeId, ChangeRecord, ChannelDiffEntry, ChannelDiffKind, ChannelId,
            ChannelInfo, ChunkHash, ChunkSlice, ConflictKind, ConflictRecord,
            ConflictResolutionAction, ConflictSide, ContextAnchor, DuckDbSchemaAudit, EdgeFlags,
            EdgeRecord, ListDirPage, NodeKind, NodeStat, PatchError, PatchErrorCode, PatchFsConfig,
            PatchFsDurability, PatchOp, PatchResult, SnapshotEntry, SnapshotInfo, StateHash,
            TreeEntry, UnapplyOutcome, VertexAnchor, VertexId, VertexRecord, decode_byte_path,
            decode_chunk_slices, encode_byte_path, encode_chunk_slices, parent_byte_path,
            path_matches_prefix, rebase_byte_path,
        },
    },
};
use duckdb::{
    Config, Connection, OptionalExt, params,
    types::{Type, Value, ValueRef},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

/// Row tuple returned by `DuckDbPatchGraph::query_secure_view_objects`:
/// `(object_uuid, path_bytes, logical_len)`.
pub type SecureViewObjectRow = (Uuid, Vec<u8>, u64);

/// Auxiliary persistence tables created idempotently alongside the verbatim
/// `PATCHFS_SCHEMA_SQL` tables so `DuckDbPatchGraph` keeps zero mutable
/// RAM-only state and preserves 100% parity across close/reopen & rollbacks.
/// Note: `patchfs_aux_change_blobs` is intentionally eliminated — canonical
/// `ChangeRecord` payloads live solely in `fjall v4` `KS_PATCH_WAL`.
const PATCHFS_AUX_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS patchfs_aux_node_meta (
    channel_id        UBIGINT NOT NULL,
    node_root_change  BLOB NOT NULL,
    node_root_off     UBIGINT NOT NULL,
    node_kind         UTINYINT NOT NULL,
    modified_unix_ns  BIGINT NOT NULL,
    content_digest    BLOB NOT NULL,
    PRIMARY KEY (channel_id, node_root_change, node_root_off),
    CHECK (octet_length(node_root_change) = 32),
    CHECK (octet_length(content_digest) = 32),
    CHECK (node_kind IN (1, 2))
);

CREATE TABLE IF NOT EXISTS patchfs_aux_node_touching (
    channel_id        UBIGINT NOT NULL,
    node_root_change  BLOB NOT NULL,
    node_root_off     UBIGINT NOT NULL,
    change_id         BLOB NOT NULL,
    PRIMARY KEY (channel_id, node_root_change, node_root_off, change_id),
    CHECK (octet_length(node_root_change) = 32),
    CHECK (octet_length(change_id) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_resolved_conflicts (
    channel_id        UBIGINT NOT NULL,
    node_root_change  BLOB NOT NULL,
    node_root_off     UBIGINT NOT NULL,
    conflict_id       UBIGINT NOT NULL,
    resolved_by       BLOB NOT NULL,
    PRIMARY KEY (channel_id, node_root_change, node_root_off, conflict_id),
    CHECK (octet_length(node_root_change) = 32),
    CHECK (octet_length(resolved_by) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_resolved_tree_conflicts (
    channel_id        UBIGINT NOT NULL,
    conflict_id       UBIGINT NOT NULL,
    resolved_by       BLOB NOT NULL,
    PRIMARY KEY (channel_id, conflict_id),
    CHECK (octet_length(resolved_by) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_tree_div_roots (
    channel_id        UBIGINT NOT NULL,
    path_bytes        BLOB NOT NULL,
    creator_change    BLOB NOT NULL,
    comp_root_change  BLOB NOT NULL,
    comp_root_off     UBIGINT NOT NULL,
    PRIMARY KEY (channel_id, path_bytes, creator_change),
    CHECK (octet_length(creator_change) = 32),
    CHECK (octet_length(comp_root_change) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_tree_div_deletes (
    channel_id        UBIGINT NOT NULL,
    path_bytes        BLOB NOT NULL,
    deleter_change    BLOB NOT NULL,
    PRIMARY KEY (channel_id, path_bytes, deleter_change),
    CHECK (octet_length(deleter_change) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_deleted_nodes (
    channel_id        UBIGINT NOT NULL,
    node_root_change  BLOB NOT NULL,
    node_root_off     UBIGINT NOT NULL,
    path_bytes        BLOB NOT NULL,
    deleter_change    BLOB NOT NULL,
    node_kind         UTINYINT NOT NULL,
    modified_unix_ns  BIGINT NOT NULL,
    PRIMARY KEY (channel_id, node_root_change, node_root_off),
    CHECK (octet_length(node_root_change) = 32),
    CHECK (octet_length(deleter_change) = 32),
    CHECK (node_kind IN (1, 2))
);

CREATE TABLE IF NOT EXISTS patchfs_aux_deleted_node_edges (
    channel_id        UBIGINT NOT NULL,
    node_root_change  BLOB NOT NULL,
    node_root_off     UBIGINT NOT NULL,
    from_change       BLOB NOT NULL,
    from_off          UBIGINT NOT NULL,
    to_change         BLOB NOT NULL,
    to_off            UBIGINT NOT NULL,
    edge_flag         UTINYINT NOT NULL,
    introduced_by     BLOB NOT NULL,
    PRIMARY KEY (
        channel_id,
        node_root_change,
        node_root_off,
        from_change,
        from_off,
        to_change,
        to_off,
        edge_flag,
        introduced_by
    ),
    CHECK (octet_length(node_root_change) = 32),
    CHECK (octet_length(from_change) = 32),
    CHECK (octet_length(to_change) = 32),
    CHECK (octet_length(introduced_by) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_channel_cow (
    channel_id       UBIGINT NOT NULL PRIMARY KEY,
    base_storage_id  UBIGINT NOT NULL,
    overlay_id       UBIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS patchfs_aux_path_overlay (
    overlay_id       UBIGINT NOT NULL,
    path_bytes       BLOB NOT NULL,
    tombstone        BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (overlay_id, path_bytes)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_node_overlay (
    overlay_id       UBIGINT NOT NULL,
    node_root_change BLOB NOT NULL,
    node_root_off    UBIGINT NOT NULL,
    tombstone        BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (overlay_id, node_root_change, node_root_off),
    CHECK (octet_length(node_root_change) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_channel_changes_overlay (
    overlay_id       UBIGINT NOT NULL,
    change_id        BLOB NOT NULL,
    patch_uuid       UUID NOT NULL CHECK (uuid_extract_version(patch_uuid) = 7),
    applied_seq      UBIGINT NOT NULL,
    removed          BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (overlay_id, change_id),
    CHECK (octet_length(change_id) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_meta (
    key_name            VARCHAR NOT NULL PRIMARY KEY,
    int_val             UBIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS patchfs_aux_conflicts (
    channel_id          UBIGINT NOT NULL,
    path_bytes          BLOB NOT NULL,
    node_root_change    BLOB NOT NULL,
    node_root_off       UBIGINT NOT NULL,
    conflict_id         UBIGINT NOT NULL,
    split_epoch         UBIGINT NOT NULL,
    conflict_blob       BLOB NOT NULL,
    PRIMARY KEY (channel_id, path_bytes, conflict_id),
    CHECK (octet_length(node_root_change) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_phase3_updates (
    patch_uuid          UUID NOT NULL CHECK (uuid_extract_version(patch_uuid) = 7),
    change_id           BLOB NOT NULL,
    channel_id          UBIGINT NOT NULL,
    object_uuid         UUID NOT NULL CHECK (uuid_extract_version(object_uuid) = 7),
    epoch_u32           UINTEGER NOT NULL,
    live_bytes          UBIGINT NOT NULL,
    tag_epoch_uuid      UUID NOT NULL CHECK (uuid_extract_version(tag_epoch_uuid) = 7),
    graggle_blob        BLOB NOT NULL,
    deleted             BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (patch_uuid, object_uuid),
    CHECK (octet_length(change_id) = 32)
);

CREATE TABLE IF NOT EXISTS patchfs_aux_snapshot_entries (
    snapshot_id         UBIGINT NOT NULL,
    path_bytes          BLOB NOT NULL,
    node_kind           UTINYINT NOT NULL,
    byte_length         UBIGINT NOT NULL,
    slices_blob         BLOB NOT NULL,
    PRIMARY KEY (snapshot_id, path_bytes),
    CHECK (node_kind IN (1, 2))
);

CREATE INDEX IF NOT EXISTS idx_tree_index_conflicts
    ON tree_index (channel_id, has_conflicts, path_bytes);

CREATE INDEX IF NOT EXISTS idx_edges_from_global
    ON edges (from_change, from_off);

CREATE INDEX IF NOT EXISTS idx_edges_to_global
    ON edges (to_change, to_off);
"#;

const PATCHFS_AUX_PHASE3_MIGRATION_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS patchfs_aux_phase3_updates (
    patch_uuid          UUID NOT NULL CHECK (uuid_extract_version(patch_uuid) = 7),
    change_id           BLOB NOT NULL,
    channel_id          UBIGINT NOT NULL,
    object_uuid         UUID NOT NULL CHECK (uuid_extract_version(object_uuid) = 7),
    epoch_u32           UINTEGER NOT NULL,
    live_bytes          UBIGINT NOT NULL,
    tag_epoch_uuid      UUID NOT NULL CHECK (uuid_extract_version(tag_epoch_uuid) = 7),
    graggle_blob        BLOB NOT NULL,
    deleted             BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (patch_uuid, object_uuid),
    CHECK (octet_length(change_id) = 32)
);
"#;

const PATCHFS_AUX_SNAPSHOT_ENTRIES_MIGRATION_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS patchfs_aux_snapshot_entries (
    snapshot_id         UBIGINT NOT NULL,
    path_bytes          BLOB NOT NULL,
    node_kind           UTINYINT NOT NULL,
    byte_length         UBIGINT NOT NULL,
    slices_blob         BLOB NOT NULL,
    PRIMARY KEY (snapshot_id, path_bytes),
    CHECK (node_kind IN (1, 2))
);
"#;

/// Detached CoW overlay ID namespace (`>= 2^62`) guaranteed disjoint
/// from monotonic logical `channels.channel_id` values (`1, 2, ...`).
const COW_STORAGE_ID_BASE: u64 = 1u64 << 62;
const MAX_HOT_NODES: usize = 16;
const MAX_VERTEX_POINT_CACHE: usize = 4096;

/// Single-level copy-on-write storage binding for a logical channel.
///
/// When `overlay == base`, the channel has no overlay rows (zero-overhead fast path).
/// When `overlay != base`, `base` is immutable and only mutated objects/paths/changes
/// are materialized under `overlay`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct ChannelStorage {
    base: ChannelId,
    overlay: ChannelId,
}

impl ChannelStorage {
    const fn unshared(id: ChannelId) -> Self {
        Self {
            base: id,
            overlay: id,
        }
    }

    const fn is_overlay(self) -> bool {
        self.base.get() != self.overlay.get()
    }
}

#[derive(Clone)]
struct StorageChangeTrack {
    applied: HashSet<ChangeId>,
    dep_refs: HashSet<ChangeId>,
    heads: BTreeSet<ChangeId>,
    max_seq: u64,
}

#[derive(Clone)]
struct CachedNodeEntry {
    split_epoch: u64,
    path_bytes: Vec<u8>,
    node: NodeGraphState,
    vertices: BTreeMap<VertexAnchor, VertexRecord>,
    alive: Vec<VertexRecord>,
    stat: NodeStat,
}

#[derive(Clone, Copy)]
struct SplitApplied {
    old_anchor: VertexAnchor,
    left: VertexRecord,
    right: VertexRecord,
    owner_change: ChangeId,
}

/// Rollback-safe in-process metadata and hot-node cache paired with the single
/// DuckDB writer connection inside `Mutex<DuckDbInner>`.
struct DuckDbCache {
    channels: HashMap<ChannelId, ChannelInfo>,
    channel_tokens: HashMap<String, ChannelId>,
    channel_names: HashSet<String>,
    channel_storage: HashMap<ChannelId, ChannelStorage>,
    channel_scopes: HashMap<ChannelId, u32>,
    base_refcounts: HashMap<ChannelId, usize>,
    next_channel_id: u64,
    next_storage_id: u64,
    storage_changes: HashMap<ChannelId, StorageChangeTrack>,
    storage_path_digests: HashMap<ChannelId, BTreeMap<Vec<u8>, [u8; 32]>>,
    storage_has_conflicts: HashMap<ChannelId, bool>,
    /// Immutable content-addressed change metadata (safe to populate from committed rows).
    change_parent_deps: HashMap<ChangeId, Vec<ChangeId>>,
    change_inserted_nodes: HashMap<ChangeId, HashSet<VertexAnchor>>,
    change_patch_uuids: HashMap<ChangeId, Uuid>,
    /// Fallback change-record map used ONLY when `patch_store.is_none()` (standalone tests).
    in_memory_changes: HashMap<ChangeId, ChangeRecord>,
    /// Conservative empty-table hints (`false` guarantees table is empty; monotonically set `true` on writes).
    has_any_deleted_node_edges: bool,
    has_any_tree_div: bool,
    has_any_resolved_conflicts: bool,
    has_any_resolved_tree_conflicts: bool,
    /// Persisted in `patchfs_aux_meta` and monotonically incremented whenever a global vertex split commits.
    vertex_split_epoch: u64,
    vertex_point_cache: HashMap<VertexAnchor, VertexRecord>,
    hot_nodes: HashMap<(ChannelId, VertexAnchor), CachedNodeEntry>,
    hot_path_to_root: HashMap<(ChannelId, Vec<u8>), VertexAnchor>,
}

impl DuckDbCache {
    fn channel_info(&self, channel: ChannelId) -> PatchResult<ChannelInfo> {
        self.channels.get(&channel).cloned().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel {channel} not found"),
            )
        })
    }

    fn channel_storage(&self, channel: ChannelId) -> ChannelStorage {
        self.channel_storage
            .get(&channel)
            .copied()
            .unwrap_or_else(|| ChannelStorage::unshared(channel))
    }

    fn base_refcount(&self, base_id: ChannelId) -> usize {
        self.base_refcounts.get(&base_id).copied().unwrap_or(1)
    }

    fn invalidate_hot_for_storage(&mut self, eff: ChannelId) {
        self.hot_nodes.retain(|&(ch, _), _| ch != eff);
        self.hot_path_to_root.retain(|(ch, _), _| *ch != eff);
    }

    fn bump_split_epoch(&mut self) {
        self.vertex_split_epoch = self.vertex_split_epoch.wrapping_add(1);
        self.hot_nodes.clear();
        self.hot_path_to_root.clear();
        self.vertex_point_cache.clear();
    }

    fn insert_hot_node(&mut self, eff: ChannelId, entry: CachedNodeEntry) {
        if self.hot_nodes.len() >= MAX_HOT_NODES
            && !self.hot_nodes.contains_key(&(eff, entry.node.node_root))
        {
            self.hot_nodes.clear();
            self.hot_path_to_root.clear();
        }
        let root = entry.node.node_root;
        let pb = entry.path_bytes.clone();
        if let Some(old) = self.hot_nodes.insert((eff, root), entry)
            && old.path_bytes != pb
        {
            self.hot_path_to_root.remove(&(eff, old.path_bytes));
        }
        self.hot_path_to_root.insert((eff, pb), root);
    }

    fn cache_vertex_point(&mut self, rec: VertexRecord) {
        if self.vertex_point_cache.len() >= MAX_VERTEX_POINT_CACHE {
            self.vertex_point_cache.clear();
        }
        self.vertex_point_cache.insert(rec.id.anchor(), rec);
    }
}

struct DuckDbInner {
    conn: Connection,
    cache: DuckDbCache,
}

/// DuckDB `2.0.1 LTS` implementation of [`PatchGraphStore`] with per-object
/// lazy CoW overlays, pervasive UUIDv7 identities, and pooled readers.
pub struct DuckDbPatchGraph {
    inner: Mutex<DuckDbInner>,
    duckdb_version: String,
    patch_store: Option<PatchChunkStore>,
    uuid_clock: UuidV7Clock,
    reader_pool: Vec<Mutex<Connection>>,
    reader_rr: AtomicUsize,
    is_persistent: bool,
    checkpoint_count: AtomicU64,
}

/// Indicates whether a newly opened DuckDB database was just cloned from a
/// pristine process-wide template, allowing `bootstrap` to skip redundant checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FreshTemplateKind {
    None,
    EmptySchema,
    WithMainChannel,
}

fn verified_duckdb_version(conn: &Connection) -> PatchResult<String> {
    static VERIFIED_VERSION: OnceLock<String> = OnceLock::new();
    if let Some(v) = VERIFIED_VERSION.get() {
        return Ok(v.clone());
    }
    let duckdb_version: String = conn
        .query_row("SELECT version()", [], |row| row.get(0))
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "query DuckDB version()", err)
        })?;
    verify_duckdb_version_at_least_2_0_1(&duckdb_version)?;
    let _ = VERIFIED_VERSION.set(duckdb_version.clone());
    Ok(duckdb_version)
}

fn template_duckdb_bytes() -> Option<&'static [u8]> {
    static TEMPLATE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    TEMPLATE
        .get_or_init(|| {
            let tmp_path = std::env::temp_dir().join(format!(
                "parru-patchfs-tpl-{}-{}.duckdb",
                std::process::id(),
                UuidV7Clock::new().next()
            ));
            let res = (|| -> Option<Vec<u8>> {
                let cfg = Config::default().threads(1).ok()?;
                let conn = Connection::open_with_flags(&tmp_path, cfg).ok()?;
                conn.execute_batch("BEGIN TRANSACTION;").ok()?;
                let ok1 = conn.execute_batch(PATCHFS_SCHEMA_SQL).is_ok();
                let ok2 = ok1 && conn.execute_batch(PATCHFS_AUX_SCHEMA_SQL).is_ok();
                if ok2 {
                    conn.execute_batch("COMMIT; CHECKPOINT;").ok()?;
                } else {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return None;
                }
                drop(conn);
                let bytes = fs::read(&tmp_path).ok()?;
                if bytes.is_empty() { None } else { Some(bytes) }
            })();
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(tmp_path.with_extension("duckdb.wal"));
            res
        })
        .as_deref()
}

fn template_duckdb_with_main_bytes() -> Option<&'static [u8]> {
    static TEMPLATE_MAIN: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    TEMPLATE_MAIN
        .get_or_init(|| {
            let base = template_duckdb_bytes()?;
            let tmp_path = std::env::temp_dir().join(format!(
                "parru-patchfs-tpl-main-{}-{}.duckdb",
                std::process::id(),
                UuidV7Clock::new().next()
            ));
            let res = (|| -> Option<Vec<u8>> {
                fs::write(&tmp_path, base).ok()?;
                let cfg = Config::default().threads(1).ok()?;
                let conn = Connection::open_with_flags(&tmp_path, cfg).ok()?;
                let clock = UuidV7Clock::new();
                let id = ChannelId::new(1);
                let channel_uuid = clock.next();
                let now_unix_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_nanos()).ok())
                    .unwrap_or(0);
                let token = make_channel_token(id, "main", now_unix_ns);
                let head_state = empty_channel_head_state();
                conn.execute_batch("BEGIN TRANSACTION;").ok()?;
                let ok1 = conn
                    .execute(
                        "INSERT INTO channels (
                            channel_id, channel_uuid, token, name, head_state, parent_channel_id,
                            access_mode, scope_id, head_patch_uuid, created_unix_ns
                         ) VALUES (?, ?, ?, ?, ?, NULL, ?, 0, NULL, ?)",
                        params![
                            id.get(),
                            channel_uuid,
                            token.as_str(),
                            "main",
                            head_state.as_slice(),
                            access_to_u8(AccessMode::ReadWrite),
                            now_unix_ns,
                        ],
                    )
                    .is_ok();
                let ok2 = ok1
                    && conn
                        .execute(
                            "INSERT INTO patchfs_aux_channel_cow (channel_id, base_storage_id, overlay_id)
                             VALUES (?, ?, ?)",
                            params![id.get(), id.get(), id.get()],
                        )
                        .is_ok();
                if ok2 {
                    conn.execute_batch("COMMIT; CHECKPOINT;").ok()?;
                } else {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return None;
                }
                drop(conn);
                let bytes = fs::read(&tmp_path).ok()?;
                if bytes.is_empty() { None } else { Some(bytes) }
            })();
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(tmp_path.with_extension("duckdb.wal"));
            res
        })
        .as_deref()
}

impl DuckDbPatchGraph {
    /// Opens or creates a persistent DuckDB `2.0.1 LTS` patch graph database at `path`
    /// with default standalone options (no attached `PatchChunkStore`, 1 pooled reader).
    pub fn open(path: impl AsRef<Path>) -> PatchResult<Self> {
        Self::open_with_options(path, None, 1)
    }

    /// Opens or creates a persistent DuckDB `2.0.1 LTS` patch graph database paired
    /// with an optional `PatchChunkStore` (`KS_PATCH_WAL` authority) and `reader_pool_size`
    /// cloned reader connections (`Connection::try_clone`).
    pub fn open_with_options(
        path: impl AsRef<Path>,
        patch_store: Option<PatchChunkStore>,
        reader_pool_size: usize,
    ) -> PatchResult<Self> {
        Self::open_with_options_kind(path, patch_store, reader_pool_size, FreshTemplateKind::None)
    }

    pub(crate) fn open_with_options_kind(
        path: impl AsRef<Path>,
        patch_store: Option<PatchChunkStore>,
        reader_pool_size: usize,
        requested_kind: FreshTemplateKind,
    ) -> PatchResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "create parent directory for patchfs_graph.duckdb",
                    err,
                )
            })?;
        }
        let mut applied_kind = FreshTemplateKind::None;
        if !path.exists() {
            let tpl_opt = match requested_kind {
                FreshTemplateKind::WithMainChannel => template_duckdb_with_main_bytes()
                    .map(|b| (b, FreshTemplateKind::WithMainChannel)),
                _ => template_duckdb_bytes().map(|b| (b, FreshTemplateKind::EmptySchema)),
            };
            if let Some((tpl, kind)) = tpl_opt {
                let tmp_dest = path.with_extension(format!(
                    "duckdb.init-{}-{}",
                    std::process::id(),
                    UuidV7Clock::new().next()
                ));
                if fs::write(&tmp_dest, tpl).is_ok() {
                    if fs::rename(&tmp_dest, path).is_ok() {
                        applied_kind = kind;
                    } else {
                        let _ = fs::remove_file(&tmp_dest);
                    }
                }
            }
        }
        let config = Config::default().threads(1).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "configure single-threaded embedded DuckDB connection",
                err,
            )
        })?;
        let conn = Connection::open_with_flags(path, config).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "open persistent DuckDB PatchGraph database",
                err,
            )
        })?;
        Self::bootstrap(conn, patch_store, reader_pool_size, applied_kind, true)
    }

    /// Opens an in-memory DuckDB `2.0.1 LTS` patch graph database with default options.
    pub fn open_in_memory() -> PatchResult<Self> {
        Self::open_in_memory_with_options(None, 1)
    }

    /// Opens an in-memory DuckDB `2.0.1 LTS` patch graph database with an optional
    /// `PatchChunkStore` and pooled readers.
    pub fn open_in_memory_with_options(
        patch_store: Option<PatchChunkStore>,
        reader_pool_size: usize,
    ) -> PatchResult<Self> {
        let config = Config::default().threads(1).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "configure single-threaded in-memory DuckDB connection",
                err,
            )
        })?;
        let conn = Connection::open_in_memory_with_flags(config).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "open in-memory DuckDB PatchGraph database",
                err,
            )
        })?;
        Self::bootstrap(
            conn,
            patch_store,
            reader_pool_size,
            FreshTemplateKind::None,
            false,
        )
    }

    /// Returns the verified DuckDB engine version reported by `SELECT version()`.
    pub fn duckdb_version(&self) -> &str {
        &self.duckdb_version
    }

    /// Returns the number of pooled `Connection::try_clone()` readers.
    pub fn reader_pool_len(&self) -> usize {
        self.reader_pool.len()
    }

    fn acquire_reader(&self) -> PatchResult<MutexGuard<'_, Connection>> {
        let idx = self.reader_rr.fetch_add(1, Ordering::Relaxed) % self.reader_pool.len();
        self.reader_pool[idx].lock().map_err(|_| {
            PatchError::new(
                PatchErrorCode::Storage,
                "DuckDbPatchGraph reader pool connection lock poisoned",
            )
        })
    }

    fn bootstrap(
        conn: Connection,
        patch_store: Option<PatchChunkStore>,
        reader_pool_size: usize,
        fresh_kind: FreshTemplateKind,
        is_persistent: bool,
    ) -> PatchResult<Self> {
        conn.set_prepared_statement_cache_capacity(256);
        let duckdb_version = verified_duckdb_version(&conn)?;

        if fresh_kind == FreshTemplateKind::None {
            let has_schema: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM duckdb_tables() WHERE table_name = 'meta_schema_registry')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if !has_schema {
                conn.execute_batch("BEGIN TRANSACTION;").map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "begin schema bootstrap tx",
                        err,
                    )
                })?;
                let ddl_res = conn
                    .execute_batch(PATCHFS_SCHEMA_SQL)
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "bootstrap verbatim PATCHFS_SCHEMA_SQL",
                            err,
                        )
                    })
                    .and_then(|()| {
                        conn.execute_batch(PATCHFS_AUX_SCHEMA_SQL).map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "bootstrap auxiliary PatchFS DuckDB tables",
                                err,
                            )
                        })
                    });
                match ddl_res {
                    Ok(()) => {
                        conn.execute_batch("COMMIT;").map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "commit schema bootstrap tx",
                                err,
                            )
                        })?;
                    }
                    Err(err) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        return Err(err);
                    }
                }
            } else {
                let has_phase3: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM duckdb_tables() WHERE table_name = 'patchfs_aux_phase3_updates')",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                if !has_phase3 {
                    conn.execute_batch(PATCHFS_AUX_PHASE3_MIGRATION_SQL)
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "migrate patchfs_aux_phase3_updates table",
                                err,
                            )
                        })?;
                }
                let has_snapshot_entries: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM duckdb_tables() WHERE table_name = 'patchfs_aux_snapshot_entries')",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                if !has_snapshot_entries {
                    conn.execute_batch(PATCHFS_AUX_SNAPSHOT_ENTRIES_MIGRATION_SQL)
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "migrate patchfs_aux_snapshot_entries table",
                                err,
                            )
                        })?;
                }
            }
        }

        let mut channels = HashMap::new();
        let mut channel_tokens = HashMap::new();
        let mut channel_names = HashSet::new();
        let mut channel_scopes = HashMap::new();
        let mut max_channel_id = 0u64;
        let mut channel_storage = HashMap::new();
        let mut base_refcounts: HashMap<ChannelId, usize> = HashMap::new();
        let mut max_storage_id = COW_STORAGE_ID_BASE;
        let mut storage_has_conflicts = HashMap::new();
        let (
            has_any_deleted_node_edges,
            has_any_tree_div,
            has_any_resolved_conflicts,
            has_any_resolved_tree_conflicts,
            vertex_split_epoch,
        );

        if fresh_kind == FreshTemplateKind::EmptySchema {
            has_any_deleted_node_edges = false;
            has_any_tree_div = false;
            has_any_resolved_conflicts = false;
            has_any_resolved_tree_conflicts = false;
            vertex_split_epoch = 0;
        } else {
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT channel_id, token, name, head_state, parent_channel_id, access_mode, created_unix_ns, scope_id
                         FROM channels",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare channel cache bootstrap query",
                            err,
                        )
                    })?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, u64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            row_blob32(r, 3)?,
                            r.get::<_, Option<u64>>(4)?,
                            r.get::<_, u8>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, u32>(7)?,
                        ))
                    })
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "execute channel cache bootstrap query",
                            err,
                        )
                    })?;
                for row in rows {
                    let (
                        id_raw,
                        token,
                        name,
                        head_arr,
                        parent,
                        access_raw,
                        created_unix_ns,
                        scope_id,
                    ) = row.map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read channel cache bootstrap row",
                            err,
                        )
                    })?;
                    max_channel_id = max_channel_id.max(id_raw);
                    let id = ChannelId::new(id_raw);
                    channel_tokens.insert(token.clone(), id);
                    channel_names.insert(name.clone());
                    channel_scopes.insert(id, scope_id);
                    channels.insert(
                        id,
                        ChannelInfo {
                            id,
                            token,
                            name,
                            access: access_from_u8(access_raw)?,
                            head_state: StateHash::from_bytes(head_arr),
                            parent_channel: parent.map(ChannelId::new),
                            created_unix_ns,
                        },
                    );
                }
            }

            if fresh_kind == FreshTemplateKind::WithMainChannel {
                for &cid in channels.keys() {
                    channel_storage.insert(cid, ChannelStorage::unshared(cid));
                    *base_refcounts.entry(cid).or_insert(0) += 1;
                }
                has_any_deleted_node_edges = false;
                has_any_tree_div = false;
                has_any_resolved_conflicts = false;
                has_any_resolved_tree_conflicts = false;
                vertex_split_epoch = 0;
            } else {
                if !channels.is_empty() {
                    // Backfill CoW storage identity for any pre-existing channels on reopen.
                    conn.execute_batch(
                        "INSERT OR IGNORE INTO patchfs_aux_channel_cow (channel_id, base_storage_id, overlay_id)
                         SELECT channel_id, channel_id, channel_id FROM channels;",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "backfill patchfs_aux_channel_cow for existing channels",
                            err,
                        )
                    })?;
                }

                if !channels.is_empty() {
                    let mut stmt = conn
                        .prepare(
                            "SELECT channel_id, base_storage_id, overlay_id FROM patchfs_aux_channel_cow",
                        )
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "prepare CoW cache bootstrap query",
                                err,
                            )
                        })?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, u64>(0)?,
                                r.get::<_, u64>(1)?,
                                r.get::<_, u64>(2)?,
                            ))
                        })
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "execute CoW cache bootstrap query",
                                err,
                            )
                        })?;
                    for row in rows {
                        let (cid_raw, base_raw, ov_raw) = row.map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "read CoW cache bootstrap row",
                                err,
                            )
                        })?;
                        max_storage_id = max_storage_id.max(base_raw).max(ov_raw);
                        let cid = ChannelId::new(cid_raw);
                        let base = ChannelId::new(base_raw);
                        let overlay = ChannelId::new(ov_raw);
                        channel_storage.insert(cid, ChannelStorage { base, overlay });
                        *base_refcounts.entry(base).or_insert(0) += 1;
                    }
                }

                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT DISTINCT channel_id FROM tree_index WHERE has_conflicts = TRUE",
                        )
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "prepare conflict hint bootstrap query",
                                err,
                            )
                        })?;
                    let rows = stmt.query_map([], |r| r.get::<_, u64>(0)).map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "execute conflict hint bootstrap query",
                            err,
                        )
                    })?;
                    for row in rows {
                        let sid = row.map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "read conflict hint bootstrap row",
                                err,
                            )
                        })?;
                        storage_has_conflicts.insert(ChannelId::new(sid), true);
                    }
                    // Also propagate conflict hints from base channels to overlaid channels.
                    for st in channel_storage.values() {
                        if st.is_overlay()
                            && storage_has_conflicts
                                .get(&st.base)
                                .copied()
                                .unwrap_or(false)
                        {
                            storage_has_conflicts.insert(st.overlay, true);
                        }
                    }
                }

                let table_non_empty = |sql: &str| -> PatchResult<bool> {
                    conn.query_row(sql, [], |r| r.get::<_, bool>(0))
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "probe auxiliary table non-empty hint",
                                err,
                            )
                        })
                };
                has_any_deleted_node_edges =
                    table_non_empty("SELECT EXISTS(SELECT 1 FROM patchfs_aux_deleted_node_edges)")?;
                has_any_tree_div =
                    table_non_empty("SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_roots)")?
                        || table_non_empty(
                            "SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_deletes)",
                        )?;
                has_any_resolved_conflicts =
                    table_non_empty("SELECT EXISTS(SELECT 1 FROM patchfs_aux_resolved_conflicts)")?;
                has_any_resolved_tree_conflicts = table_non_empty(
                    "SELECT EXISTS(SELECT 1 FROM patchfs_aux_resolved_tree_conflicts)",
                )?;
                vertex_split_epoch = conn
                    .query_row(
                        "SELECT int_val FROM patchfs_aux_meta WHERE key_name = 'global_split_epoch'",
                        [],
                        |r| r.get::<_, u64>(0),
                    )
                    .optional()
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "load global_split_epoch from patchfs_aux_meta",
                            err,
                        )
                    })?
                    .unwrap_or(0);
            }
        }

        let pool_target = reader_pool_size.max(1);
        let mut reader_pool = Vec::with_capacity(pool_target);
        for _ in 0..pool_target {
            let cloned = conn.try_clone().map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "clone DuckDB connection for reader pool",
                    err,
                )
            })?;
            cloned.set_prepared_statement_cache_capacity(256);
            cloned
                .execute_batch("SET VARIABLE active_scope_id = 0;")
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "initialize active_scope_id on pooled reader connection",
                        err,
                    )
                })?;
            reader_pool.push(Mutex::new(cloned));
        }

        let cache = DuckDbCache {
            channels,
            channel_tokens,
            channel_names,
            channel_storage,
            channel_scopes,
            base_refcounts,
            next_channel_id: max_channel_id.saturating_add(1),
            next_storage_id: max_storage_id.saturating_add(1),
            storage_changes: HashMap::new(),
            storage_path_digests: HashMap::new(),
            storage_has_conflicts,
            change_parent_deps: HashMap::new(),
            change_inserted_nodes: HashMap::new(),
            change_patch_uuids: HashMap::new(),
            in_memory_changes: HashMap::new(),
            has_any_deleted_node_edges,
            has_any_tree_div,
            has_any_resolved_conflicts,
            has_any_resolved_tree_conflicts,
            vertex_split_epoch,
            vertex_point_cache: HashMap::new(),
            hot_nodes: HashMap::new(),
            hot_path_to_root: HashMap::new(),
        };

        Ok(Self {
            inner: Mutex::new(DuckDbInner { conn, cache }),
            duckdb_version,
            patch_store,
            uuid_clock: UuidV7Clock::new(),
            reader_pool,
            reader_rr: AtomicUsize::new(0),
            is_persistent,
            checkpoint_count: AtomicU64::new(0),
        })
    }

    fn lock_inner(&self) -> PatchResult<MutexGuard<'_, DuckDbInner>> {
        self.inner.lock().map_err(|_| {
            PatchError::new(
                PatchErrorCode::Storage,
                "DuckDbPatchGraph connection lock poisoned",
            )
        })
    }

    /// Queries the strongly-typed shredded column `changes.cell_id` via the
    /// pooled DuckDB `2.0.1 LTS` reader connection (zero `VARIANT`).
    pub fn query_change_metadata_cell_id(
        &self,
        change_id: ChangeId,
    ) -> PatchResult<Option<String>> {
        let reader = self.acquire_reader()?;
        let val: Option<Option<String>> = reader
            .query_row(
                "SELECT cell_id FROM changes WHERE change_id = ?",
                params![change_id.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "query shredded changes.cell_id",
                    err,
                )
            })?;
        Ok(val.flatten())
    }

    /// Reads `NodeStat` for `(channel, path)` using a pooled `try_clone()` reader.
    pub fn stat_path_pooled(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        let st = {
            let inner = self.lock_inner()?;
            let _ = inner.cache.channel_info(channel)?;
            inner.cache.channel_storage(channel)
        };
        let key = encode_byte_path(path);
        let reader = self.acquire_reader()?;
        let raw_opt = stat_tree_index_row(&reader, st, &key)?;
        let Some(raw_row) = raw_opt else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                format!(
                    "path `{}` not found on channel {channel}",
                    String::from_utf8_lossy(&key)
                ),
            ));
        };
        raw_row.into_node_stat()
    }

    /// Returns `(path_overlay_rows, node_overlay_rows, overlay_tree_index_rows)` for `channel`.
    pub fn count_overlay_rows(&self, channel: ChannelId) -> PatchResult<(u64, u64, u64)> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        if !st.is_overlay() {
            return Ok((0, 0, 0));
        }
        let ov = st.overlay.get();
        let path_rows: u64 = inner
            .conn
            .query_row(
                "SELECT count(*)::UBIGINT FROM patchfs_aux_path_overlay WHERE overlay_id = ?",
                params![ov],
                |r| r.get(0),
            )
            .map_err(|e| {
                PatchError::with_source(PatchErrorCode::Storage, "count path overlay", e)
            })?;
        let node_rows: u64 = inner
            .conn
            .query_row(
                "SELECT count(*)::UBIGINT FROM patchfs_aux_node_overlay WHERE overlay_id = ?",
                params![ov],
                |r| r.get(0),
            )
            .map_err(|e| {
                PatchError::with_source(PatchErrorCode::Storage, "count node overlay", e)
            })?;
        let tree_rows: u64 = inner
            .conn
            .query_row(
                "SELECT count(*)::UBIGINT FROM tree_index WHERE channel_id = ?",
                params![ov],
                |r| r.get(0),
            )
            .map_err(|e| {
                PatchError::with_source(PatchErrorCode::Storage, "count overlay tree_index", e)
            })?;
        Ok((path_rows, node_rows, tree_rows))
    }

    /// Updates a channel's tenant `scope_id` (used by `CREATE SECURE VIEW` isolation).
    pub fn set_channel_scope(&mut self, channel: ChannelId, scope_id: u32) -> PatchResult<()> {
        let mut inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        inner
            .conn
            .execute(
                "UPDATE channels SET scope_id = ? WHERE channel_id = ?",
                params![scope_id, channel.get()],
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "update channels.scope_id", err)
            })?;
        inner.cache.channel_scopes.insert(channel, scope_id);
        Ok(())
    }

    /// DuckDB `2.0.1 LTS` `USING KEY` recursive CTE causal ancestry walk over `patch_deps`.
    pub fn query_causal_ancestry_using_key(
        &self,
        patch_uuid: Uuid,
    ) -> PatchResult<Vec<(Uuid, i32)>> {
        let reader = self.acquire_reader()?;
        let mut stmt = reader
            .prepare(
                "WITH RECURSIVE dep_cone(pu, depth) USING KEY (pu) AS (
                    SELECT ?::UUID, 0::INTEGER
                    UNION
                    SELECT d.parent_patch_uuid, c.depth + 1
                    FROM dep_cone c
                    JOIN patch_deps d ON d.child_patch_uuid = c.pu
                )
                SELECT pu, depth FROM dep_cone ORDER BY depth ASC, pu ASC",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare USING KEY causal ancestry CTE",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![patch_uuid], |r| {
                Ok((r.get::<_, Uuid>(0)?, r.get::<_, i32>(1)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute USING KEY causal ancestry CTE",
                    err,
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read USING KEY causal ancestry row",
                    err,
                )
            })?);
        }
        Ok(out)
    }

    /// DuckDB `2.0.1 LTS` `APPROX NEAREST k BY SIMILARITY` over shredded `FLOAT[8]` vectors.
    pub fn query_nearest_similar_patches(
        &self,
        query_vec: [f32; 8],
        k: usize,
    ) -> PatchResult<Vec<(Uuid, ChangeId)>> {
        let k = k.max(1);
        let vec_sql = format_vec8_sql(&query_vec);
        let sql = format!(
            "SELECT t.patch_uuid, t.change_id
             FROM (SELECT {vec_sql} AS qv) q
             INNER JOIN changes t
             APPROX NEAREST {k} BY SIMILARITY array_cosine_similarity(q.qv, t.structural_vec)"
        );
        let reader = self.acquire_reader()?;
        let mut stmt = reader.prepare(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare APPROX NEAREST similarity query",
                err,
            )
        })?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Uuid>(0)?, row_blob32(r, 1)?)))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute APPROX NEAREST similarity query",
                    err,
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let (pu, cid) = row.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read APPROX NEAREST row", err)
            })?;
            out.push((pu, ChangeId::from_bytes(cid)));
        }
        Ok(out)
    }

    /// Queries `v_tenant_visible_objects` after binding `SET VARIABLE active_scope_id = scope_id`
    /// and returns `(rows, explain_text)` proving `CREATE SECURE VIEW` enforcement.
    pub fn query_secure_view_objects(
        &self,
        scope_id: u32,
    ) -> PatchResult<(Vec<SecureViewObjectRow>, String)> {
        let reader = self.acquire_reader()?;
        reader
            .execute_batch(&format!("SET VARIABLE active_scope_id = {scope_id};"))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "set active_scope_id variable for SECURE VIEW",
                    err,
                )
            })?;
        let explain_txt: String = reader
            .query_row("EXPLAIN SELECT * FROM v_tenant_visible_objects", [], |r| {
                r.get(1)
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "EXPLAIN v_tenant_visible_objects",
                    err,
                )
            })?;
        let mut stmt = reader
            .prepare(
                "SELECT object_uuid, path_bytes, byte_length
                 FROM v_tenant_visible_objects
                 WHERE created_at IS NOT NULL
                 ORDER BY path_bytes ASC",
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "prepare SECURE VIEW query", err)
            })?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Uuid>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "execute SECURE VIEW query", err)
            })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read SECURE VIEW row", err)
            })?);
        }
        Ok((out, explain_txt))
    }

    /// Exports shredded `changes` rows using DuckDB `2.0.1 LTS` custom
    /// `PARTITION_PATH` + `ORDER_BY (patch_uuid)` Parquet archival.
    pub fn export_changes_parquet(&self, out_dir: &Path) -> PatchResult<Vec<PathBuf>> {
        if out_dir.exists() {
            fs::remove_dir_all(out_dir).map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "clear existing parquet archive directory",
                    err,
                )
            })?;
        }
        let escaped = out_dir.to_string_lossy().replace('\'', "''");
        let sql = format!(
            "COPY (
                SELECT patch_uuid, change_id, author, run_id, cell_id, scope_id, timestamp_unix_ns
                FROM changes
            ) TO '{escaped}' (
                FORMAT parquet,
                PARTITION_BY (scope_id),
                PARTITION_PATH 'scope_' || scope_id,
                ORDER_BY (patch_uuid)
            );"
        );
        let reader = self.acquire_reader()?;
        reader.execute_batch(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "export shredded changes Parquet archive with PARTITION_PATH",
                err,
            )
        })?;
        let mut files = Vec::new();
        if let Ok(rd) = fs::read_dir(out_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    if let Ok(sub) = fs::read_dir(&p) {
                        for item in sub.flatten() {
                            let sp = item.path();
                            if sp.extension().and_then(|s| s.to_str()) == Some("parquet") {
                                files.push(sp);
                            }
                        }
                    }
                } else if p.extension().and_then(|s| s.to_str()) == Some("parquet") {
                    files.push(p);
                }
            }
        }
        files.sort();
        Ok(files)
    }

    /// Runs live DuckDB `2.0.1 LTS` schema introspection verifying zero triggers,
    /// zero `VARIANT` columns, absence of `patchfs_aux_change_blobs`, pervasive
    /// UUIDv7 enforcement, and split-sovereignty authority rows.
    pub fn audit_schema_invariants(&self) -> PatchResult<DuckDbSchemaAudit> {
        let reader = self.acquire_reader()?;
        let q_i64 = |sql: &str, ctx: &str| -> PatchResult<i64> {
            reader
                .query_row(sql, [], |r| r.get(0))
                .map_err(|e| PatchError::with_source(PatchErrorCode::Storage, ctx, e))
        };
        let triggers_count = q_i64(
            "SELECT count(*)::BIGINT FROM duckdb_triggers()",
            "count triggers",
        )?;
        let variant_columns_count = q_i64(
            "SELECT count(*)::BIGINT FROM duckdb_columns() WHERE data_type ILIKE '%VARIANT%'",
            "count VARIANT columns",
        )?;
        let blob_tbl_cnt = q_i64(
            "SELECT count(*)::BIGINT FROM duckdb_tables() WHERE table_name = 'patchfs_aux_change_blobs'",
            "check patchfs_aux_change_blobs absent",
        )?;
        let uuidv7_columns_count = q_i64(
            "SELECT count(*)::BIGINT FROM duckdb_columns() WHERE data_type = 'UUID'",
            "count UUID columns",
        )?;
        let bad_v7_cnt = q_i64(
            "SELECT (
                (SELECT count(*) FROM meta_schema_registry WHERE uuid_extract_version(registry_uuid) != 7) +
                (SELECT count(*) FROM meta_cdc_profiles WHERE uuid_extract_version(profile_uuid) != 7) +
                (SELECT count(*) FROM meta_commit_watermark WHERE (last_patch_uuid IS NOT NULL AND uuid_extract_version(last_patch_uuid) != 7) OR uuid_extract_version(tag_epoch_uuid) != 7) +
                (SELECT count(*) FROM changes WHERE uuid_extract_version(patch_uuid) != 7) +
                (SELECT count(*) FROM patch_deps WHERE uuid_extract_version(child_patch_uuid) != 7 OR uuid_extract_version(parent_patch_uuid) != 7) +
                (SELECT count(*) FROM vertices WHERE uuid_extract_version(vertex_uuid) != 7) +
                (SELECT count(*) FROM channels WHERE uuid_extract_version(channel_uuid) != 7 OR (head_patch_uuid IS NOT NULL AND uuid_extract_version(head_patch_uuid) != 7)) +
                (SELECT count(*) FROM tree_index WHERE uuid_extract_version(object_uuid) != 7 OR (head_patch_uuid IS NOT NULL AND uuid_extract_version(head_patch_uuid) != 7) OR uuid_extract_version(tag_epoch_uuid) != 7) +
                (SELECT count(*) FROM channel_changes WHERE uuid_extract_version(patch_uuid) != 7) +
                (SELECT count(*) FROM channel_snapshots WHERE uuid_extract_version(snapshot_uuid) != 7) +
                (SELECT count(*) FROM dual_commit_log WHERE uuid_extract_version(patch_uuid) != 7) +
                (SELECT count(*) FROM conflict_witnesses WHERE uuid_extract_version(witness_uuid) != 7) +
                (SELECT count(*) FROM resolution_morphisms WHERE uuid_extract_version(resolution_uuid) != 7 OR uuid_extract_version(resolver_patch_uuid) != 7) +
                (SELECT count(*) FROM patchfs_aux_channel_changes_overlay WHERE uuid_extract_version(patch_uuid) != 7) +
                (SELECT count(*) FROM patchfs_aux_phase3_updates WHERE uuid_extract_version(patch_uuid) != 7 OR uuid_extract_version(object_uuid) != 7 OR uuid_extract_version(tag_epoch_uuid) != 7)
            )::BIGINT",
            "verify all UUID rows are version 7",
        )?;
        let authority_rows_fjall = q_i64(
            "SELECT count(*)::BIGINT FROM meta_storage_authority_map WHERE owner_engine = 'FJALL_AUTHORITATIVE'",
            "count FJALL_AUTHORITATIVE rows",
        )?;
        let authority_rows_duckdb = q_i64(
            "SELECT count(*)::BIGINT FROM meta_storage_authority_map WHERE owner_engine = 'DUCKDB_AUTHORITATIVE'",
            "count DUCKDB_AUTHORITATIVE rows",
        )?;
        let authority_rows_dual = q_i64(
            "SELECT count(*)::BIGINT FROM meta_storage_authority_map WHERE owner_engine = 'DUAL_COORDINATED'",
            "count DUAL_COORDINATED rows",
        )?;
        let unrecoverable_without_peer_count = q_i64(
            "SELECT count(*)::BIGINT FROM meta_storage_authority_map WHERE recoverable_without_peer = false",
            "count unrecoverable_without_peer rows",
        )?;
        Ok(DuckDbSchemaAudit {
            triggers_count,
            variant_columns_count,
            change_blobs_table_absent: blob_tbl_cnt == 0,
            uuidv7_columns_count,
            all_uuids_v7_ok: bad_v7_cnt == 0,
            authority_rows_fjall,
            authority_rows_duckdb,
            authority_rows_dual,
            unrecoverable_without_peer_count,
        })
    }

    /// Reconciles orphaned `PREPARED` 2PC fences in `fjall v4` `KS_COORD_FENCE`
    /// against committed rows in DuckDB `changes`, idempotently reconstructing
    /// identical Phase-3 `KS_OBJECT_HEADS` and `KS_GRAGGLE_ADJ` records for
    /// DuckDB-committed changes or cleaning up unreferenced orphan chunks for
    /// uncommitted prepares, recording every transition in `dual_commit_log`
    /// (`D02-01` / `X1-06`).
    pub fn reconcile_orphan_fences(&mut self) -> PatchResult<usize> {
        let Some(store) = self.patch_store.clone() else {
            return Ok(0);
        };
        let orphans = store.list_prepared_fences_with_meta()?;
        if orphans.is_empty() {
            return Ok(0);
        }

        let mut committed_orphans: Vec<(Uuid, ChangeId, Option<ChangeRecord>)> = Vec::new();
        let mut uncommitted_orphans: Vec<(
            Uuid,
            ChangeId,
            Option<crate::patchfs::PreparedFenceMeta>,
            Option<ChangeRecord>,
        )> = Vec::new();

        {
            let inner = self.lock_inner()?;
            for (patch_uuid, meta_opt, opt_change) in orphans {
                let expected_cid = opt_change
                    .as_ref()
                    .map(|c| c.id)
                    .or_else(|| meta_opt.as_ref().map(|m| m.change_id));
                let db_cid_opt: Option<Vec<u8>> = inner
                    .conn
                    .query_row(
                        "SELECT change_id FROM changes WHERE patch_uuid = ?",
                        params![patch_uuid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check committed patch_uuid during orphan fence recovery",
                            e,
                        )
                    })?;

                match db_cid_opt {
                    Some(db_cid_raw) => {
                        let db_cid = ChangeId::try_from_slice(&db_cid_raw)?;
                        if let Some(exp) = expected_cid
                            && exp != db_cid
                        {
                            return Err(PatchError::new(
                                PatchErrorCode::Corrupt,
                                format!(
                                    "2PC fence {patch_uuid} change_id mismatch: fjall has {exp}, DuckDB has {db_cid}"
                                ),
                            ));
                        }
                        committed_orphans.push((patch_uuid, db_cid, opt_change));
                    }
                    None => {
                        let cid = expected_cid.unwrap_or(ChangeId::ZERO);
                        uncommitted_orphans.push((patch_uuid, cid, meta_opt, opt_change));
                    }
                }
            }

            let mut reconciled = 0usize;
            let now_ns = || -> i64 {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_nanos()).ok())
                    .unwrap_or(0)
            };

            // 1. Reconcile DuckDB-committed fences forward in ascending UUIDv7 order,
            //    reconstructing complete, bit-exact Phase-3 object_heads & graggle_adj!
            let mut protected_from_committed_orphans: BTreeSet<ChunkHash> = BTreeSet::new();
            for (patch_uuid, change_id, opt_change) in &committed_orphans {
                if let Some(ch) = opt_change {
                    collect_change_record_chunks(ch, &mut protected_from_committed_orphans);
                }
                let (heads, graggles, deleted_objs) =
                    match load_phase3_updates_conn(&inner.conn, *patch_uuid)? {
                        Some((h, g, d)) if !h.is_empty() || !g.is_empty() || !d.is_empty() => {
                            (h, g, d)
                        }
                        _ => reconstruct_legacy_phase3_updates_conn(
                            &inner.conn,
                            &inner.cache,
                            *patch_uuid,
                            *change_id,
                            opt_change.as_ref(),
                        )?,
                    };
                store.commit_fence_with_metadata_durable(
                    *patch_uuid,
                    &heads,
                    &graggles,
                    &deleted_objs,
                )?;
                inner
                    .conn
                    .execute(
                        "INSERT OR REPLACE INTO dual_commit_log (
                            patch_uuid, change_id, fjall_fence_state, duckdb_committed,
                            recovered_from_orphan, reconciled_at_ns
                         ) VALUES (?, ?, 'COMMITTED', TRUE, TRUE, ?)",
                        params![patch_uuid, change_id.as_slice(), now_ns()],
                    )
                    .map_err(|e| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "record committed orphan fence reconciliation in dual_commit_log",
                            e,
                        )
                    })?;
                reconciled += 1;
            }

            // 2. Reconcile uncommitted Phase-1 orphans backward to ROLLED_BACK,
            //    safely reclaiming exclusively-unreferenced orphan prepared chunks
            //    without ever deleting chunks referenced by DuckDB or committed changes!
            if !uncommitted_orphans.is_empty() {
                let mut protected_chunks = referenced_chunk_hashes_conn(&inner.conn)?;
                protected_chunks.extend(protected_from_committed_orphans);

                for (patch_uuid, change_id, meta_opt, opt_change) in uncommitted_orphans {
                    let mut candidates: BTreeSet<ChunkHash> = BTreeSet::new();
                    if let Some(ref m) = meta_opt {
                        candidates.extend(m.owned_new_chunks.iter().copied());
                    }
                    if let Some(ref ch) = opt_change {
                        collect_change_record_chunks(ch, &mut candidates);
                    }
                    let safe_orphans: Vec<ChunkHash> = candidates
                        .into_iter()
                        .filter(|h| !protected_chunks.contains(h))
                        .collect();

                    let change_in_duckdb: bool = if change_id != ChangeId::ZERO {
                        inner
                            .conn
                            .query_row(
                                "SELECT EXISTS(SELECT 1 FROM changes WHERE change_id = ?)",
                                params![change_id.as_slice()],
                                |r| r.get(0),
                            )
                            .map_err(|e| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "check change_id presence during orphan rollback",
                                    e,
                                )
                            })?
                    } else {
                        false
                    };
                    let remove_wal = if !change_in_duckdb
                        && change_id != ChangeId::ZERO
                        && meta_opt.as_ref().is_none_or(|m| m.inserted_new_patch)
                    {
                        Some(change_id)
                    } else {
                        None
                    };

                    let _ = store.rollback_fence_and_cleanup_durable(
                        patch_uuid,
                        &safe_orphans,
                        remove_wal,
                    )?;
                    inner
                        .conn
                        .execute(
                            "INSERT OR REPLACE INTO dual_commit_log (
                                patch_uuid, change_id, fjall_fence_state, duckdb_committed,
                                recovered_from_orphan, reconciled_at_ns
                             ) VALUES (?, ?, 'ROLLED_BACK', FALSE, TRUE, ?)",
                            params![patch_uuid, change_id.as_slice(), now_ns()],
                        )
                        .map_err(|e| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "record rolled-back orphan fence reconciliation in dual_commit_log",
                                e,
                            )
                        })?;
                    reconciled += 1;
                }
            }

            if reconciled > 0 && self.is_persistent {
                inner.conn.execute_batch("CHECKPOINT;").map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "checkpoint DuckDB after orphan fence reconciliation",
                        err,
                    )
                })?;
                self.checkpoint_count.fetch_add(1, Ordering::Relaxed);
            }
            Ok(reconciled)
        }
    }

    /// Runs `patchfs_schema.sql` Template 5 (`ANTI JOIN` against
    /// `snapshot_chunks` + active channel retained history vertices, bounded by `LIMIT $gc_limit`).
    pub fn discover_unreferenced_chunk_hashes(
        &self,
        gc_limit: usize,
    ) -> PatchResult<Vec<ChunkHash>> {
        let inner = self.lock_inner()?;
        let conn = &inner.conn;
        let limit_i64 = i64::try_from(gc_limit).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "gc_limit overflows DuckDB BIGINT")
        })?;
        let retained_cte = active_channels_retained_vertices_cte_sql();
        let sql = format!(
            "WITH {retained_cte},
                referenced_chunks AS (
                    SELECT DISTINCT v.chunk_hash
                    FROM vertices v
                    JOIN retained_vertices rv
                      ON rv.change_id = v.change_id
                     AND rv.start_off = v.start_off
                    WHERE v.end_off > v.start_off
                      AND v.chunk_hash <> ?
                    UNION
                    SELECT DISTINCT v.chunk_hash
                    FROM vertices v
                    JOIN active_applied_changes ac
                      ON ac.change_id = v.change_id
                    WHERE v.end_off > v.start_off
                      AND v.chunk_hash <> ?
                )
                SELECT DISTINCT v.chunk_hash
                FROM vertices v
                ANTI JOIN referenced_chunks rc
                  ON rc.chunk_hash = v.chunk_hash
                WHERE v.end_off > v.start_off
                  AND v.chunk_hash <> ?
                  AND NOT EXISTS (
                      SELECT 1
                      FROM snapshot_chunks sc
                      WHERE sc.chunk_hash = v.chunk_hash
                  )
                ORDER BY v.chunk_hash
                LIMIT ?"
        );
        let mut stmt = conn.prepare(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare Template 5 unreferenced chunk GC query",
                err,
            )
        })?;
        let zero = ChunkHash::ZERO.as_slice();
        let rows = stmt
            .query_map(params![zero, zero, zero, limit_i64], |row| {
                let raw: Vec<u8> = row.get(0)?;
                Ok(raw)
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute Template 5 unreferenced chunk GC query",
                    err,
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read Template 5 unreferenced chunk row",
                    err,
                )
            })?;
            out.push(ChunkHash::try_from_slice(&raw)?);
        }
        Ok(out)
    }

    /// Runs Template 4b (pure-SQL `WITH RECURSIVE` reachable alive vertex set)
    /// transparently across per-object lazy CoW overlays.
    pub fn query_reachable_alive_vertices_sql(
        &self,
        channel: ChannelId,
        path: &BytePath,
    ) -> PatchResult<Vec<VertexRecord>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let conn = &inner.conn;
        let path_bytes = encode_byte_path(path);
        let Some(root) = lookup_tree_index_root(conn, st, &path_bytes)? else {
            return Ok(Vec::new());
        };
        let Some(edge_ch) = effective_node_channel(conn, st, root)? else {
            return Ok(Vec::new());
        };
        let mut stmt = conn
            .prepare_cached(
                "WITH RECURSIVE target_node AS (
                    SELECT ?::UBIGINT AS channel_id, ?::BLOB AS root_change, ?::UBIGINT AS root_off
                ),
                node_edges AS (
                    SELECT e.from_change, e.from_off, e.to_change, e.to_off, e.edge_flag
                    FROM target_node t
                    JOIN edges e
                      ON e.channel_id       = t.channel_id
                     AND e.node_root_change = t.root_change
                     AND e.node_root_off    = t.root_off
                    WHERE (e.edge_flag & 32) = 0
                ),
                deleted_vertices AS (
                    SELECT DISTINCT to_change AS change_id, to_off AS start_off
                    FROM node_edges
                    WHERE (edge_flag & 2) <> 0
                ),
                walk(change_id, start_off, visited) AS (
                    SELECT
                        t.root_change,
                        t.root_off,
                        [struct_pack(c := t.root_change, o := t.root_off)]
                    FROM target_node t

                    UNION ALL

                    SELECT
                        e.to_change,
                        e.to_off,
                        list_append(w.visited, struct_pack(c := e.to_change, o := e.to_off))
                    FROM walk w
                    JOIN node_edges e
                      ON e.from_change = w.change_id
                     AND e.from_off    = w.start_off
                    WHERE (e.edge_flag & 1) <> 0
                      AND NOT list_contains(
                          w.visited,
                          struct_pack(c := e.to_change, o := e.to_off)
                      )
                ),
                reachable_alive AS (
                    SELECT DISTINCT w.change_id, w.start_off
                    FROM walk w
                    LEFT JOIN deleted_vertices d
                      ON d.change_id = w.change_id
                     AND d.start_off = w.start_off
                    WHERE d.change_id IS NULL
                )
                SELECT v.change_id, v.start_off, v.end_off, v.chunk_hash, v.chunk_off
                FROM reachable_alive r
                JOIN vertices v
                  ON v.change_id = r.change_id
                 AND v.start_off = r.start_off
                WHERE v.end_off > v.start_off
                ORDER BY v.change_id, v.start_off",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare Template 4b reachable alive vertices query",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(
                params![edge_ch.get(), root.change_id.as_slice(), root.start_off],
                |row| {
                    Ok((
                        row_blob32(row, 0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, u64>(2)?,
                        row_blob32(row, 3)?,
                        row.get::<_, u64>(4)?,
                    ))
                },
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute Template 4b reachable alive vertices query",
                    err,
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let (cid_arr, start_off, end_off, hash_arr, chunk_off) = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read Template 4b reachable alive vertex row",
                    err,
                )
            })?;
            let id = VertexId::new(ChangeId::from_bytes(cid_arr), start_off, end_off)?;
            let chunk = ChunkSlice {
                chunk_hash: ChunkHash::from_bytes(hash_arr),
                chunk_off,
                len: id.len(),
            };
            out.push(VertexRecord::new(id, chunk)?);
        }
        Ok(out)
    }
}

impl PatchFsEngine<DuckDbPatchGraph> {
    /// Opens a persistent PatchFS engine (defaults to [`PatchFsDurability::Strict`]).
    pub fn open(config: PatchFsConfig) -> PatchResult<Self> {
        Self::open_duckdb(config)
    }

    /// Opens a persistent PatchFS engine with an explicit [`PatchFsDurability`]
    /// mode (`Strict` by default, or opt-in `Ephemeral` strictly for throwaway
    /// offline sandboxes).
    pub fn open_with_durability(
        config: PatchFsConfig,
        durability: PatchFsDurability,
    ) -> PatchResult<Self> {
        Self::open_duckdb(config.with_durability_mode(durability))
    }

    /// Opens a persistent `fjall v4` store paired with a file-backed DuckDB
    /// `2.0.1 LTS` patch graph at `config.root.join("patchfs_graph.duckdb")` and
    /// immediately reconciles any orphaned `PREPARED` 2PC fences.
    pub fn open_duckdb(config: PatchFsConfig) -> PatchResult<Self> {
        let db_path = config.root.join("patchfs_graph.duckdb");
        let pool_size = config.duckdb_reader_pool_size;
        let (chunks, fjall_fresh) = PatchChunkStore::open_with_freshness(config)?;
        let mut graph =
            DuckDbPatchGraph::open_with_options(db_path, Some(chunks.clone()), pool_size)?;
        if !fjall_fresh {
            let _ = graph.reconcile_orphan_fences()?;
        }
        Ok(Self::new(chunks, graph))
    }

    /// Opens a persistent `fjall v4` + file-backed DuckDB PatchFS engine with
    /// an explicit [`PatchFsDurability`] mode.
    pub fn open_duckdb_with_durability(
        config: PatchFsConfig,
        durability: PatchFsDurability,
    ) -> PatchResult<Self> {
        Self::open_duckdb(config.with_durability_mode(durability))
    }

    /// Opens a persistent PatchFS store and returns the requested RW channel,
    /// using the pre-seeded `"main"` template on brand-new workspaces so session
    /// startup executes zero DuckDB write `fsync`s.
    pub fn open_duckdb_with_channel(
        config: PatchFsConfig,
        channel_name: &str,
    ) -> PatchResult<(Self, ChannelInfo)> {
        let db_path = config.root.join("patchfs_graph.duckdb");
        let pool_size = config.duckdb_reader_pool_size;
        let is_fresh_main = !db_path.exists() && channel_name == "main";
        let (chunks, fjall_fresh) = PatchChunkStore::open_with_freshness(config)?;
        let requested_kind = if is_fresh_main {
            FreshTemplateKind::WithMainChannel
        } else {
            FreshTemplateKind::None
        };
        let mut graph = DuckDbPatchGraph::open_with_options_kind(
            db_path,
            Some(chunks.clone()),
            pool_size,
            requested_kind,
        )?;
        if !fjall_fresh {
            let _ = graph.reconcile_orphan_fences()?;
        }
        let mut engine = Self::new(chunks, graph);
        let existing = engine
            .list_channels()?
            .into_iter()
            .find(|c| c.name == channel_name);
        let ch = match existing {
            Some(info) => info,
            None => engine.create_channel(channel_name, AccessMode::ReadWrite)?,
        };
        Ok((engine, ch))
    }

    /// Opens a persistent PatchFS store with an explicit [`PatchFsDurability`]
    /// mode and returns the requested RW channel.
    pub fn open_duckdb_with_channel_and_durability(
        config: PatchFsConfig,
        channel_name: &str,
        durability: PatchFsDurability,
    ) -> PatchResult<(Self, ChannelInfo)> {
        Self::open_duckdb_with_channel(config.with_durability_mode(durability), channel_name)
    }

    /// Opens a persistent `fjall v4` store paired with an in-memory DuckDB
    /// `2.0.1 LTS` patch graph.
    pub fn open_duckdb_in_memory(config: PatchFsConfig) -> PatchResult<Self> {
        let pool_size = config.duckdb_reader_pool_size;
        let chunks = PatchChunkStore::open(config)?;
        let graph = DuckDbPatchGraph::open_in_memory_with_options(Some(chunks.clone()), pool_size)?;
        Ok(Self::new(chunks, graph))
    }

    /// Flushes `fjall v4` memtables and executes `DurabilityLevel::SyncData`.
    pub fn seal_epoch(&self) -> PatchResult<()> {
        self.chunk_store().seal_epoch()
    }

    /// Creates an incremental `fjall v4` backup into `backup_dir`.
    pub fn create_backup(
        &self,
        backup_dir: &Path,
        mode: crate::patchfs::BackupMode,
    ) -> PatchResult<crate::patchfs::BackupId> {
        self.chunk_store().create_backup(backup_dir, mode)
    }

    /// Flushes and runs last-level major compaction on `coord_fence`.
    pub fn compact_coord_fences(&self) -> PatchResult<()> {
        self.chunk_store().compact_coord_fences()
    }

    /// Reconciles any orphaned `PREPARED` 2PC fences in `fjall v4` against DuckDB.
    pub fn reconcile_orphan_fences(&mut self) -> PatchResult<usize> {
        self.graph_mut().reconcile_orphan_fences()
    }

    /// Runs live DuckDB `2.0.1 LTS` schema invariant verification.
    pub fn audit_schema_invariants(&self) -> PatchResult<DuckDbSchemaAudit> {
        self.graph().audit_schema_invariants()
    }

    /// Returns native `fjall v4` format marker, layout check, and `DatabaseStats`.
    pub fn fjall_v4_stats(&self) -> PatchResult<crate::patchfs::FjallV4Stats> {
        self.chunk_store().fjall_v4_stats()
    }

    /// Vectorized batch read of all `ByteStream` files under `prefix` using at most
    /// two DuckDB queries (`list_paths` + single `edges LEFT JOIN vertices` scan)
    /// rather than N sequential per-file vertex queries.
    pub fn read_bytes_under_prefix(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<(NodeStat, Vec<u8>)>> {
        if cancel.is_cancelled() {
            return Err(PatchError::new(
                PatchErrorCode::Cancelled,
                "operation cancelled",
            ));
        }
        let stats: Vec<NodeStat> = self
            .list_paths(channel, prefix)?
            .into_iter()
            .filter(|st| st.kind == NodeKind::ByteStream)
            .collect();
        if stats.is_empty() {
            return Ok(Vec::new());
        }
        let roots: Vec<VertexAnchor> = stats
            .iter()
            .map(|st| VertexAnchor::new(st.root_vertex.change_id, st.root_vertex.start_off))
            .collect();
        let alive_by_root = self
            .graph()
            .read_alive_vertices_for_roots(channel, &roots)?;
        let mut planned_total_bytes: u64 = 0;
        let mut per_file_lens: Vec<usize> = Vec::with_capacity(stats.len());
        for st in &stats {
            let anchor = VertexAnchor::new(st.root_vertex.change_id, st.root_vertex.start_off);
            let alive = alive_by_root.get(&anchor).map(Vec::as_slice).unwrap_or(&[]);
            let total_u64 = checked_vertex_bytes(alive)?;
            planned_total_bytes = planned_total_bytes.checked_add(total_u64).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "prefix read byte total overflows u64",
                )
            })?;
            let total = usize::try_from(total_u64).map_err(|_| {
                PatchError::new(PatchErrorCode::Overflow, "stream length does not fit usize")
            })?;
            per_file_lens.push(total);
        }
        self.check_read_op_quota(planned_total_bytes)?;

        let mut out = Vec::with_capacity(stats.len());
        let mut actual_read_bytes: u64 = 0;
        for (st, total) in stats.into_iter().zip(per_file_lens) {
            if cancel.is_cancelled() {
                return Err(PatchError::new(
                    PatchErrorCode::Cancelled,
                    "operation cancelled",
                ));
            }
            let anchor = VertexAnchor::new(st.root_vertex.change_id, st.root_vertex.start_off);
            let alive = alive_by_root.get(&anchor).map(Vec::as_slice).unwrap_or(&[]);
            let mut buf = Vec::with_capacity(total);
            for v in alive {
                self.chunk_store()
                    .read_slice_into(v.chunk, &mut buf, cancel)?;
            }
            actual_read_bytes = actual_read_bytes.saturating_add(buf.len() as u64);
            out.push((st, buf));
        }
        self.commit_read_quota(actual_read_bytes)?;
        Ok(out)
    }
}

impl DuckDbPatchGraph {
    /// Vectorized batch load and linearization of alive vertices for multiple
    /// `node_root` anchors on `channel` (matching `read_alive_vertices` semantics
    /// identically for both base and CoW overlay channels in one SQL scan).
    pub fn read_alive_vertices_for_roots(
        &self,
        channel: ChannelId,
        roots: &[VertexAnchor],
    ) -> PatchResult<BTreeMap<VertexAnchor, Vec<VertexRecord>>> {
        let mut result: BTreeMap<VertexAnchor, Vec<VertexRecord>> = BTreeMap::new();
        if roots.is_empty() {
            return Ok(result);
        }
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);

        let mut needed: HashSet<VertexAnchor> = HashSet::with_capacity(roots.len());
        for &root in roots {
            if let Some(entry) = inner.cache.hot_nodes.get(&(st.overlay, root))
                && entry.split_epoch == inner.cache.vertex_split_epoch
            {
                if entry.stat.kind == NodeKind::ByteStream {
                    result.insert(root, entry.alive.clone());
                }
            } else {
                needed.insert(root);
            }
        }
        if needed.is_empty() {
            return Ok(result);
        }

        let conn = &inner.conn;
        let overlay_state: HashMap<VertexAnchor, bool> = if st.is_overlay() {
            let mut map = HashMap::new();
            let mut stmt = conn
                .prepare_cached(
                    "SELECT node_root_change, node_root_off, tombstone
                     FROM patchfs_aux_node_overlay
                     WHERE overlay_id = ?",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare batch node overlay load",
                        err,
                    )
                })?;
            let rows = stmt
                .query_map(params![st.overlay.get()], |r| {
                    Ok((row_blob32(r, 0)?, r.get::<_, u64>(1)?, r.get::<_, bool>(2)?))
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute batch node overlay load",
                        err,
                    )
                })?;
            for row in rows {
                let (rc, ro, tomb) = row.map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "read batch node overlay row",
                        err,
                    )
                })?;
                map.insert(VertexAnchor::new(ChangeId::from_bytes(rc), ro), tomb);
            }
            map
        } else {
            HashMap::new()
        };

        type NodeGraphParts = (BTreeSet<EdgeRecord>, BTreeMap<VertexAnchor, VertexRecord>);
        let mut by_root: HashMap<VertexAnchor, NodeGraphParts> = HashMap::new();

        let sql = if st.is_overlay() {
            "SELECT
                e.channel_id,
                e.node_root_change,
                e.node_root_off,
                e.from_change,
                e.from_off,
                e.to_change,
                e.to_off,
                e.edge_flag,
                e.introduced_by,
                v.end_off      AS to_end_off,
                v.chunk_hash   AS to_chunk_hash,
                v.chunk_off    AS to_chunk_off
             FROM edges e
             LEFT JOIN vertices v
               ON v.change_id = e.to_change
              AND v.start_off = e.to_off
             WHERE e.channel_id IN (?, ?)
               AND (e.edge_flag & 32) = 0"
        } else {
            "SELECT
                e.channel_id,
                e.node_root_change,
                e.node_root_off,
                e.from_change,
                e.from_off,
                e.to_change,
                e.to_off,
                e.edge_flag,
                e.introduced_by,
                v.end_off      AS to_end_off,
                v.chunk_hash   AS to_chunk_hash,
                v.chunk_off    AS to_chunk_off
             FROM edges e
             LEFT JOIN vertices v
               ON v.change_id = e.to_change
              AND v.start_off = e.to_off
             WHERE e.channel_id = ?
               AND (e.edge_flag & 32) = 0"
        };

        let mut stmt = conn.prepare_cached(sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare batch scoped node graph load",
                err,
            )
        })?;

        let map_row = |r: &duckdb::Row<'_>| {
            Ok((
                r.get::<_, u64>(0)?,
                row_blob32(r, 1)?,
                r.get::<_, u64>(2)?,
                row_blob32(r, 3)?,
                r.get::<_, u64>(4)?,
                row_blob32(r, 5)?,
                r.get::<_, u64>(6)?,
                r.get::<_, u8>(7)?,
                row_blob32(r, 8)?,
                r.get::<_, Option<u64>>(9)?,
                row_opt_blob32(r, 10)?,
                r.get::<_, Option<u64>>(11)?,
            ))
        };

        let mut ingest = |rows: duckdb::MappedRows<'_, _>| -> PatchResult<()> {
            for row in rows {
                let (ech, rc, ro, fc, fo, tc, to, flags_raw, ib, end_opt, hash_opt, coff_opt) = row
                    .map_err(|err| {
                        PatchError::with_source(PatchErrorCode::Storage, "read batch edge row", err)
                    })?;
                let node_root = VertexAnchor::new(ChangeId::from_bytes(rc), ro);
                if !needed.contains(&node_root) {
                    continue;
                }
                if st.is_overlay() {
                    let effective_ch = match overlay_state.get(&node_root) {
                        Some(true) => continue,
                        Some(false) => st.overlay.get(),
                        None => st.base.get(),
                    };
                    if ech != effective_ch {
                        continue;
                    }
                }
                let (edges, vertices) = by_root.entry(node_root).or_default();
                let from = VertexAnchor::new(ChangeId::from_bytes(fc), fo);
                let to_anchor = VertexAnchor::new(ChangeId::from_bytes(tc), to);
                edges.insert(EdgeRecord {
                    node_root,
                    from,
                    to: to_anchor,
                    flags: EdgeFlags::from_bits(flags_raw),
                    introduced_by: ChangeId::from_bytes(ib),
                });
                if let (Some(end_off), Some(hash_arr), Some(chunk_off)) =
                    (end_opt, hash_opt, coff_opt)
                {
                    let id = VertexId::new(to_anchor.change_id, to_anchor.start_off, end_off)?;
                    let chunk = ChunkSlice {
                        chunk_hash: ChunkHash::from_bytes(hash_arr),
                        chunk_off,
                        len: id.len(),
                    };
                    vertices.insert(to_anchor, VertexRecord::new(id, chunk)?);
                }
            }
            Ok(())
        };

        if st.is_overlay() {
            let rows = stmt
                .query_map(params![st.base.get(), st.overlay.get()], map_row)
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute batch overlay node graph load",
                        err,
                    )
                })?;
            ingest(rows)?;
        } else {
            let rows = stmt
                .query_map(params![st.base.get()], map_row)
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute batch base node graph load",
                        err,
                    )
                })?;
            ingest(rows)?;
        }

        for node_root in needed {
            let (edges, vertices) = by_root.remove(&node_root).unwrap_or_default();
            let node_end = node_root.paired_node_end()?;
            let node = NodeGraphState {
                node_root,
                node_end,
                kind: NodeKind::ByteStream,
                edges,
                resolved_conflicts: BTreeMap::new(),
                modified_unix_ns: 0,
                touching_changes: BTreeSet::new(),
            };
            result.insert(node_root, node.linearize_alive_vertices(&vertices)?);
        }
        Ok(result)
    }
}

/// Retained-history GC CTE covering:
/// 1. ALL edges (ALIVE, DELETED, CONFLICT, ZOMBIE, etc.) of active channels (base + CoW overlays)
/// 2. ALL archived deleted-node edges (`patchfs_aux_deleted_node_edges`) of active channels
/// 3. ALL currently applied change IDs across active channels (`active_applied_changes`)
///
/// Guarantees GC NEVER reclaims chunks reachable from retained undo/change history (`D02-04`).
fn active_channels_retained_vertices_cte_sql() -> &'static str {
    "active_edges AS (
        SELECT e.from_change, e.from_off, e.to_change, e.to_off
        FROM patchfs_aux_channel_cow c
        JOIN edges e ON e.channel_id = c.base_storage_id
        WHERE c.base_storage_id = c.overlay_id
           OR NOT EXISTS (
               SELECT 1 FROM patchfs_aux_node_overlay no
               WHERE no.overlay_id = c.overlay_id
                 AND no.node_root_change = e.node_root_change
                 AND no.node_root_off = e.node_root_off
           )
        UNION ALL
        SELECT e.from_change, e.from_off, e.to_change, e.to_off
        FROM patchfs_aux_channel_cow c
        JOIN edges e ON e.channel_id = c.overlay_id
        WHERE c.base_storage_id <> c.overlay_id
    ),
    active_deleted_edges AS (
        SELECT d.from_change, d.from_off, d.to_change, d.to_off
        FROM patchfs_aux_channel_cow c
        JOIN patchfs_aux_deleted_node_edges d ON d.channel_id = c.base_storage_id
        WHERE c.base_storage_id = c.overlay_id
           OR NOT EXISTS (
               SELECT 1 FROM patchfs_aux_node_overlay no
               WHERE no.overlay_id = c.overlay_id
                 AND no.node_root_change = d.node_root_change
                 AND no.node_root_off = d.node_root_off
                 AND no.tombstone = FALSE
           )
        UNION ALL
        SELECT d.from_change, d.from_off, d.to_change, d.to_off
        FROM patchfs_aux_channel_cow c
        JOIN patchfs_aux_deleted_node_edges d ON d.channel_id = c.overlay_id
        WHERE c.base_storage_id <> c.overlay_id
    ),
    retained_vertices AS (
        SELECT DISTINCT to_change AS change_id, to_off AS start_off FROM active_edges
        UNION
        SELECT DISTINCT from_change AS change_id, from_off AS start_off FROM active_edges
        UNION
        SELECT DISTINCT to_change AS change_id, to_off AS start_off FROM active_deleted_edges
        UNION
        SELECT DISTINCT from_change AS change_id, from_off AS start_off FROM active_deleted_edges
    ),
    active_applied_changes AS (
        SELECT DISTINCT cc.change_id
        FROM patchfs_aux_channel_cow c
        JOIN channel_changes cc ON cc.channel_id = c.base_storage_id
        WHERE c.base_storage_id = c.overlay_id
           OR NOT EXISTS (
               SELECT 1 FROM patchfs_aux_channel_changes_overlay o
               WHERE o.overlay_id = c.overlay_id
                 AND o.change_id = cc.change_id
                 AND o.removed = TRUE
           )
        UNION
        SELECT DISTINCT o.change_id
        FROM patchfs_aux_channel_cow c
        JOIN patchfs_aux_channel_changes_overlay o ON o.overlay_id = c.overlay_id
        WHERE c.base_storage_id <> c.overlay_id
          AND o.removed = FALSE
    )"
}

fn referenced_chunk_hashes_conn(conn: &Connection) -> PatchResult<BTreeSet<ChunkHash>> {
    let zero = ChunkHash::ZERO.as_slice();
    let retained_cte = active_channels_retained_vertices_cte_sql();
    let sql = format!(
        "WITH {retained_cte}
         SELECT DISTINCT v.chunk_hash
         FROM vertices v
         JOIN retained_vertices rv
           ON rv.change_id = v.change_id
          AND rv.start_off = v.start_off
         WHERE v.end_off > v.start_off
           AND v.chunk_hash <> ?
         UNION
         SELECT DISTINCT v.chunk_hash
         FROM vertices v
         JOIN active_applied_changes ac
           ON ac.change_id = v.change_id
         WHERE v.end_off > v.start_off
           AND v.chunk_hash <> ?
         UNION
         SELECT DISTINCT sc.chunk_hash
         FROM snapshot_chunks sc
         WHERE sc.chunk_hash <> ?"
    );
    let mut stmt = conn.prepare(&sql).map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "prepare referenced_chunk_hashes query",
            err,
        )
    })?;
    let rows = stmt
        .query_map(params![zero, zero, zero], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute referenced_chunk_hashes query",
                err,
            )
        })?;
    let mut out = BTreeSet::new();
    for row in rows {
        let raw = row.map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read referenced_chunk_hashes row",
                err,
            )
        })?;
        out.insert(ChunkHash::try_from_slice(&raw)?);
    }
    Ok(out)
}

fn lookup_vertex_uuid_cached(
    conn: &Connection,
    anchor: VertexAnchor,
    cache: &mut HashMap<VertexAnchor, Uuid>,
) -> PatchResult<Uuid> {
    if let Some(&u) = cache.get(&anchor) {
        return Ok(u);
    }
    let u: Uuid = conn
        .prepare_cached("SELECT vertex_uuid FROM vertices WHERE change_id = ? AND start_off = ?")
        .and_then(|mut s| {
            s.query_row(
                params![anchor.change_id.as_slice(), anchor.start_off],
                |r| r.get(0),
            )
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "lookup authoritative vertices.vertex_uuid for Phase-3 graggle",
                err,
            )
        })?;
    cache.insert(anchor, u);
    Ok(u)
}

fn persist_phase3_updates_tx(
    tx: &Connection,
    patch_uuid: Uuid,
    change: &ChangeRecord,
    channel: ChannelId,
    stream_heads: &[(Uuid, u64, Vec<VertexRecord>)],
    deleted_objects: &[Uuid],
) -> PatchResult<()> {
    let epoch_u32 = u32::try_from((change.timestamp_unix_ns.unsigned_abs()) & 0xFFFF_FFFF)
        .unwrap_or(1)
        .max(1);
    let mut seen_objs: BTreeSet<Uuid> = BTreeSet::new();
    let mut vu_cache: HashMap<VertexAnchor, Uuid> = HashMap::new();
    let mut stmt = tx
        .prepare_cached(
            "INSERT OR REPLACE INTO patchfs_aux_phase3_updates (
                patch_uuid, change_id, channel_id, object_uuid, epoch_u32,
                live_bytes, tag_epoch_uuid, graggle_blob, deleted
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare insert patchfs_aux_phase3_updates",
                err,
            )
        })?;
    for (obj_uuid, live_bytes, alive) in stream_heads {
        if !seen_objs.insert(*obj_uuid) {
            continue;
        }
        let mut spans = Vec::with_capacity(alive.len());
        for v in alive {
            let vertex_uuid = lookup_vertex_uuid_cached(tx, v.id.anchor(), &mut vu_cache)?;
            spans.push(GraggleSpanEntry {
                vertex_uuid,
                chunk_hash: v.chunk.chunk_hash,
                chunk_off: v.chunk.chunk_off,
                len: v.chunk.len,
                flags: GraggleSpanEntry::FLAG_ALIVE,
                patch_uuid,
            });
        }
        let graggle_blob = GraggleSpanEntry::encode_list(&spans);
        stmt.execute(params![
            patch_uuid,
            change.id.as_slice(),
            channel.get(),
            obj_uuid,
            epoch_u32,
            *live_bytes,
            patch_uuid,
            graggle_blob.as_slice(),
            false,
        ])
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "insert Phase-3 update into patchfs_aux_phase3_updates",
                err,
            )
        })?;
    }
    for &del_uuid in deleted_objects {
        if !seen_objs.insert(del_uuid) {
            continue;
        }
        stmt.execute(params![
            patch_uuid,
            change.id.as_slice(),
            channel.get(),
            del_uuid,
            epoch_u32,
            0u64,
            patch_uuid,
            &[][..],
            true,
        ])
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "insert Phase-3 delete update into patchfs_aux_phase3_updates",
                err,
            )
        })?;
    }
    Ok(())
}

fn load_phase3_updates_conn(
    conn: &Connection,
    patch_uuid: Uuid,
) -> PatchResult<Option<Phase3Updates>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT object_uuid, epoch_u32, live_bytes, tag_epoch_uuid, graggle_blob, deleted
             FROM patchfs_aux_phase3_updates
             WHERE patch_uuid = ?
             ORDER BY object_uuid ASC",
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare load patchfs_aux_phase3_updates",
                err,
            )
        })?;
    let rows = stmt
        .query_map(params![patch_uuid], |r| {
            Ok((
                r.get::<_, Uuid>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, Uuid>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, bool>(5)?,
            ))
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute load patchfs_aux_phase3_updates",
                err,
            )
        })?;
    let mut heads: Vec<(Uuid, ObjectHeadRecord)> = Vec::new();
    let mut graggles: Vec<(Uuid, Vec<GraggleSpanEntry>)> = Vec::new();
    let mut deleted: Vec<Uuid> = Vec::new();
    let mut row_count = 0usize;
    for row in rows {
        let (obj_uuid, epoch, live_bytes, tag_epoch_uuid, graggle_blob, is_deleted) =
            row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read patchfs_aux_phase3_updates row",
                    err,
                )
            })?;
        row_count += 1;
        if is_deleted {
            deleted.push(obj_uuid);
        } else {
            let spans = GraggleSpanEntry::decode_list(&graggle_blob)?;
            heads.push((
                obj_uuid,
                ObjectHeadRecord {
                    epoch,
                    live_bytes,
                    head_patch_uuid: patch_uuid,
                    tag_epoch_uuid,
                },
            ));
            graggles.push((obj_uuid, spans));
        }
    }
    if row_count > 0 {
        return Ok(Some((heads, graggles, deleted)));
    }
    let change_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM changes WHERE patch_uuid = ?)",
            params![patch_uuid],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if change_exists {
        Ok(Some((Vec::new(), Vec::new(), Vec::new())))
    } else {
        Ok(None)
    }
}

fn lookup_effective_object_uuid(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
) -> PatchResult<Option<Uuid>> {
    let target_ch = if st.is_overlay() {
        match path_overlay_state(conn, st.overlay, path_bytes)? {
            Some(true) => return Ok(None),
            Some(false) => st.overlay,
            None => st.base,
        }
    } else {
        st.base
    };
    conn.prepare_cached(
        "SELECT object_uuid FROM tree_index WHERE channel_id = ? AND path_bytes = ?",
    )
    .and_then(|mut s| {
        s.query_row(params![target_ch.get(), path_bytes], |r| r.get(0))
            .optional()
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "lookup effective tree_index.object_uuid",
            err,
        )
    })
}

fn reconstruct_legacy_phase3_updates_conn(
    conn: &Connection,
    cache: &DuckDbCache,
    patch_uuid: Uuid,
    change_id: ChangeId,
    opt_change: Option<&ChangeRecord>,
) -> PatchResult<Phase3Updates> {
    let Some(change) = opt_change else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let epoch_u32 = u32::try_from((change.timestamp_unix_ns.unsigned_abs()) & 0xFFFF_FFFF)
        .unwrap_or(1)
        .max(1);
    let mut heads: Vec<(Uuid, ObjectHeadRecord)> = Vec::new();
    let mut graggles: Vec<(Uuid, Vec<GraggleSpanEntry>)> = Vec::new();
    let mut seen_objs: BTreeSet<Uuid> = BTreeSet::new();
    let mut vu_cache: HashMap<VertexAnchor, Uuid> = HashMap::new();

    for (&ch_id, &st) in &cache.channel_storage {
        let applied_here: bool = if st.is_overlay() {
            let in_ov_added: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM patchfs_aux_channel_changes_overlay
                     WHERE overlay_id = ? AND change_id = ? AND removed = FALSE)",
                    params![st.overlay.get(), change_id.as_slice()],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if in_ov_added {
                true
            } else {
                let in_ov_removed: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM patchfs_aux_channel_changes_overlay
                         WHERE overlay_id = ? AND change_id = ? AND removed = TRUE)",
                        params![st.overlay.get(), change_id.as_slice()],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                !in_ov_removed
                    && conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM channel_changes WHERE channel_id = ? AND change_id = ?)",
                            params![st.base.get(), change_id.as_slice()],
                            |r| r.get(0),
                        )
                        .unwrap_or(false)
            }
        } else {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_changes WHERE channel_id = ? AND change_id = ?)",
                params![st.base.get(), change_id.as_slice()],
                |r| r.get(0),
            )
            .unwrap_or(false)
        };
        if !applied_here {
            let _ = ch_id;
            continue;
        }

        for op in &change.ops {
            let path = match op {
                PatchOp::CreatePath {
                    path,
                    kind: NodeKind::ByteStream,
                    ..
                }
                | PatchOp::Splice { path, .. }
                | PatchOp::ResolveConflict { path, .. } => path,
                _ => continue,
            };
            let pb = encode_byte_path(path);
            let Some(raw_row) = stat_tree_index_row(conn, st, &pb)? else {
                continue;
            };
            if NodeKind::from_u8(raw_row.kind_raw)? != NodeKind::ByteStream {
                continue;
            }
            let Some(obj_uuid) = lookup_effective_object_uuid(conn, st, &pb)? else {
                continue;
            };
            if !seen_objs.insert(obj_uuid) {
                continue;
            }
            let root =
                VertexAnchor::new(ChangeId::from_bytes(raw_row.root_change), raw_row.root_off);
            let Some(node) = load_node_state(conn, st, root)? else {
                continue;
            };
            let mut cids = BTreeSet::new();
            collect_edge_change_ids(&node, &mut cids);
            let mut vcache = HashMap::new();
            let vertices = load_vertices_for_change_ids_cached(conn, &cids, &mut vcache)?;
            let alive = node.linearize_alive_vertices(&vertices)?;
            let live_bytes = checked_vertex_bytes(&alive)?;
            let mut spans = Vec::with_capacity(alive.len());
            for v in &alive {
                let vertex_uuid = lookup_vertex_uuid_cached(conn, v.id.anchor(), &mut vu_cache)?;
                spans.push(GraggleSpanEntry {
                    vertex_uuid,
                    chunk_hash: v.chunk.chunk_hash,
                    chunk_off: v.chunk.chunk_off,
                    len: v.chunk.len,
                    flags: GraggleSpanEntry::FLAG_ALIVE,
                    patch_uuid,
                });
            }
            heads.push((
                obj_uuid,
                ObjectHeadRecord {
                    epoch: epoch_u32,
                    live_bytes,
                    head_patch_uuid: patch_uuid,
                    tag_epoch_uuid: patch_uuid,
                },
            ));
            graggles.push((obj_uuid, spans));
        }
    }
    Ok((heads, graggles, Vec::new()))
}

// =============================================================================
// RAII DuckDB Transaction Guard & Version Verification
// =============================================================================

struct TxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> TxGuard<'a> {
    fn begin(conn: &'a Connection) -> PatchResult<Self> {
        conn.execute_batch("BEGIN TRANSACTION").map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "begin DuckDB transaction", err)
        })?;
        Ok(Self { conn, active: true })
    }

    fn commit(mut self) -> PatchResult<()> {
        self.active = false;
        if let Err(err) = self.conn.execute_batch("COMMIT") {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Err(PatchError::with_source(
                PatchErrorCode::Storage,
                "commit DuckDB transaction",
                err,
            ));
        }
        Ok(())
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

fn with_transaction<T, F>(conn: &Connection, f: F) -> PatchResult<T>
where
    F: FnOnce(&Connection) -> PatchResult<T>,
{
    let tx = TxGuard::begin(conn)?;
    let val = f(conn)?;
    tx.commit()?;
    Ok(val)
}

fn verify_duckdb_version_at_least_2_0_1(raw: &str) -> PatchResult<()> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+', ' ']).next().unwrap_or("");
    let mut parts = core.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
        PatchError::new(
            PatchErrorCode::Unsupported,
            format!("unable to parse DuckDB version `{raw}`"),
        )
    })?;
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if (major, minor, patch) < (2, 0, 1) {
        return Err(PatchError::new(
            PatchErrorCode::Unsupported,
            format!("PatchFS requires DuckDB >= 2.0.1 LTS, found `{raw}`"),
        ));
    }
    Ok(())
}

// =============================================================================
// DuckDB Ancestry & Scoped Table Helpers
// =============================================================================

#[inline]
fn row_blob32(r: &duckdb::Row<'_>, idx: usize) -> duckdb::Result<[u8; 32]> {
    let slice = r.get_ref(idx)?.as_blob()?;
    slice.try_into().map_err(|_| {
        duckdb::Error::FromSqlConversionFailure(
            idx,
            Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected 32-byte blob, got {}", slice.len()),
            )),
        )
    })
}

#[inline]
fn row_opt_blob32(r: &duckdb::Row<'_>, idx: usize) -> duckdb::Result<Option<[u8; 32]>> {
    match r.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        val => {
            let slice = val.as_blob()?;
            let arr: [u8; 32] = slice.try_into().map_err(|_| {
                duckdb::Error::FromSqlConversionFailure(
                    idx,
                    Type::Blob,
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("expected 32-byte blob, got {}", slice.len()),
                    )),
                )
            })?;
            Ok(Some(arr))
        }
    }
}

fn extract_inserted_nodes(rec: &ChangeRecord) -> HashSet<VertexAnchor> {
    let mut set = HashSet::new();
    for op in &rec.ops {
        match op {
            PatchOp::CreatePath {
                node_root,
                inserted_vertices,
                ..
            }
            | PatchOp::Splice {
                node_root,
                inserted_vertices,
                ..
            } => {
                if inserted_vertices.iter().any(|v| !v.id.is_empty()) {
                    set.insert(*node_root);
                }
            }
            PatchOp::ResolveConflict {
                node_root,
                action:
                    ConflictResolutionAction::ReplaceWithVertices {
                        replacement_vertices,
                        ..
                    },
                ..
            } if replacement_vertices.iter().any(|v| !v.id.is_empty()) => {
                set.insert(*node_root);
            }
            _ => {}
        }
    }
    set
}

fn ensure_storage_change_track<'a>(
    conn: &Connection,
    cache: &'a mut DuckDbCache,
    st: ChannelStorage,
) -> PatchResult<&'a StorageChangeTrack> {
    let key = st.overlay;
    if !cache.storage_changes.contains_key(&key) {
        let mut applied = HashSet::new();
        let mut dep_refs = HashSet::new();
        let mut max_seq = 0u64;
        let sql = if st.is_overlay() {
            "WITH eff_cc AS (
                SELECT cc.change_id, cc.applied_seq
                FROM channel_changes cc
                WHERE cc.channel_id = ?
                  AND NOT EXISTS (
                      SELECT 1 FROM patchfs_aux_channel_changes_overlay co
                      WHERE co.overlay_id = ? AND co.change_id = cc.change_id
                  )
                UNION ALL
                SELECT co.change_id, co.applied_seq
                FROM patchfs_aux_channel_changes_overlay co
                WHERE co.overlay_id = ? AND co.removed = FALSE
             )
             SELECT eff_cc.change_id, eff_cc.applied_seq, c.parent_deps
             FROM eff_cc
             JOIN changes c ON c.change_id = eff_cc.change_id"
        } else {
            "SELECT cc.change_id, cc.applied_seq, c.parent_deps
             FROM channel_changes cc
             JOIN changes c ON c.change_id = cc.change_id
             WHERE cc.channel_id = ?"
        };
        let mut stmt = conn.prepare_cached(sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare storage change track load",
                err,
            )
        })?;
        let map_row = |r: &duckdb::Row<'_>| {
            Ok((
                row_blob32(r, 0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, Value>(2)?,
            ))
        };
        let collected: Vec<([u8; 32], u64, Value)> = if st.is_overlay() {
            let rows = stmt
                .query_map(
                    params![st.base.get(), st.overlay.get(), st.overlay.get()],
                    map_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute overlay storage change track load",
                        err,
                    )
                })?;
            let mut v = Vec::new();
            for row in rows {
                v.push(row.map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "read overlay storage change track row",
                        err,
                    )
                })?);
            }
            v
        } else {
            let rows = stmt
                .query_map(params![st.base.get()], map_row)
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute storage change track load",
                        err,
                    )
                })?;
            let mut v = Vec::new();
            for row in rows {
                v.push(row.map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "read storage change track row",
                        err,
                    )
                })?);
            }
            v
        };
        for (cid_arr, seq, deps_val) in collected {
            let cid = ChangeId::from_bytes(cid_arr);
            applied.insert(cid);
            max_seq = max_seq.max(seq);
            let mut parents = Vec::new();
            if let Value::List(items) = deps_val {
                parents.reserve(items.len());
                for item in items {
                    if let Value::Blob(bytes) = item {
                        let dep = ChangeId::try_from_slice(&bytes)?;
                        dep_refs.insert(dep);
                        parents.push(dep);
                    }
                }
            }
            cache.change_parent_deps.entry(cid).or_insert(parents);
        }
        let heads: BTreeSet<ChangeId> = applied
            .iter()
            .copied()
            .filter(|cid| !dep_refs.contains(cid))
            .collect();
        cache.storage_changes.insert(
            key,
            StorageChangeTrack {
                applied,
                dep_refs,
                heads,
                max_seq,
            },
        );
    }
    Ok(cache
        .storage_changes
        .get(&key)
        .expect("storage change track just populated"))
}

fn path_overlay_state(
    conn: &Connection,
    overlay: ChannelId,
    path_bytes: &[u8],
) -> PatchResult<Option<bool>> {
    conn.prepare_cached(
        "SELECT tombstone FROM patchfs_aux_path_overlay WHERE overlay_id = ? AND path_bytes = ?",
    )
    .and_then(|mut s| {
        s.query_row(params![overlay.get(), path_bytes], |r| r.get::<_, bool>(0))
            .optional()
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "probe patchfs_aux_path_overlay",
            err,
        )
    })
}

fn node_overlay_state(
    conn: &Connection,
    overlay: ChannelId,
    node_root: VertexAnchor,
) -> PatchResult<Option<bool>> {
    conn.prepare_cached(
        "SELECT tombstone FROM patchfs_aux_node_overlay
         WHERE overlay_id = ? AND node_root_change = ? AND node_root_off = ?",
    )
    .and_then(|mut s| {
        s.query_row(
            params![
                overlay.get(),
                node_root.change_id.as_slice(),
                node_root.start_off
            ],
            |r| r.get::<_, bool>(0),
        )
        .optional()
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "probe patchfs_aux_node_overlay",
            err,
        )
    })
}

fn effective_node_channel(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
) -> PatchResult<Option<ChannelId>> {
    if !st.is_overlay() {
        return Ok(Some(st.base));
    }
    match node_overlay_state(conn, st.overlay, node_root)? {
        None => Ok(Some(st.base)),
        Some(false) => Ok(Some(st.overlay)),
        Some(true) => Ok(None),
    }
}

fn mark_path_overlay(
    conn: &Connection,
    overlay: ChannelId,
    path_bytes: &[u8],
    tombstone: bool,
) -> PatchResult<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO patchfs_aux_path_overlay (overlay_id, path_bytes, tombstone)
         VALUES (?, ?, ?)",
    )
    .and_then(|mut s| s.execute(params![overlay.get(), path_bytes, tombstone]))
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "update patchfs_aux_path_overlay",
            err,
        )
    })?;
    Ok(())
}

fn mark_node_overlay(
    conn: &Connection,
    overlay: ChannelId,
    node_root: VertexAnchor,
    tombstone: bool,
) -> PatchResult<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO patchfs_aux_node_overlay (
            overlay_id, node_root_change, node_root_off, tombstone
         ) VALUES (?, ?, ?, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            overlay.get(),
            node_root.change_id.as_slice(),
            node_root.start_off,
            tombstone,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "update patchfs_aux_node_overlay",
            err,
        )
    })?;
    Ok(())
}

fn record_channel_change_membership(
    conn: &Connection,
    st: ChannelStorage,
    change_id: ChangeId,
    patch_uuid: Uuid,
    seq: u64,
) -> PatchResult<()> {
    if st.is_overlay() {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO patchfs_aux_channel_changes_overlay (
                overlay_id, change_id, patch_uuid, applied_seq, removed
             ) VALUES (?, ?, ?, ?, FALSE)",
        )
        .and_then(|mut s| {
            s.execute(params![
                st.overlay.get(),
                change_id.as_slice(),
                patch_uuid,
                seq,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "insert patchfs_aux_channel_changes_overlay membership",
                err,
            )
        })?;
    } else {
        conn.prepare_cached(
            "INSERT INTO channel_changes (channel_id, change_id, patch_uuid, applied_seq)
             VALUES (?, ?, ?, ?)",
        )
        .and_then(|mut s| {
            s.execute(params![
                st.base.get(),
                change_id.as_slice(),
                patch_uuid,
                seq
            ])
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "insert channel_changes membership",
                err,
            )
        })?;
    }
    Ok(())
}

fn remove_channel_change_membership(
    conn: &Connection,
    st: ChannelStorage,
    change_id: ChangeId,
    patch_uuid: Uuid,
) -> PatchResult<()> {
    if st.is_overlay() {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO patchfs_aux_channel_changes_overlay (
                overlay_id, change_id, patch_uuid, applied_seq, removed
             ) VALUES (?, ?, ?, 0, TRUE)",
        )
        .and_then(|mut s| s.execute(params![st.overlay.get(), change_id.as_slice(), patch_uuid]))
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "tombstone patchfs_aux_channel_changes_overlay membership",
                err,
            )
        })?;
    } else {
        conn.prepare_cached("DELETE FROM channel_changes WHERE channel_id = ? AND change_id = ?")
            .and_then(|mut s| s.execute(params![st.base.get(), change_id.as_slice()]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "delete channel_changes membership",
                    err,
                )
            })?;
    }
    Ok(())
}

fn copy_rare_aux_tables(
    tx: &Connection,
    src_channel: ChannelId,
    dst_channel: ChannelId,
    has_any_resolved_tree_conflicts: bool,
    has_any_tree_div: bool,
) -> PatchResult<()> {
    let tables = [
        (
            has_any_resolved_tree_conflicts,
            "SELECT EXISTS(SELECT 1 FROM patchfs_aux_resolved_tree_conflicts WHERE channel_id = ?)",
            "INSERT INTO patchfs_aux_resolved_tree_conflicts (channel_id, conflict_id, resolved_by)
             SELECT ?, conflict_id, resolved_by
             FROM patchfs_aux_resolved_tree_conflicts WHERE channel_id = ?",
        ),
        (
            has_any_tree_div,
            "SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_roots WHERE channel_id = ?)",
            "INSERT INTO patchfs_aux_tree_div_roots (channel_id, path_bytes, creator_change, comp_root_change, comp_root_off)
             SELECT ?, path_bytes, creator_change, comp_root_change, comp_root_off
             FROM patchfs_aux_tree_div_roots WHERE channel_id = ?",
        ),
        (
            has_any_tree_div,
            "SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_deletes WHERE channel_id = ?)",
            "INSERT INTO patchfs_aux_tree_div_deletes (channel_id, path_bytes, deleter_change)
             SELECT ?, path_bytes, deleter_change
             FROM patchfs_aux_tree_div_deletes WHERE channel_id = ?",
        ),
    ];
    for (hint, exists_sql, copy_sql) in tables {
        if !hint {
            continue;
        }
        let has_rows: bool = tx
            .prepare_cached(exists_sql)
            .and_then(|mut s| s.query_row(params![src_channel.get()], |r| r.get(0)))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check rare aux table before CoW overlay copy",
                    err,
                )
            })?;
        if has_rows {
            tx.prepare_cached(copy_sql)
                .and_then(|mut s| s.execute(params![dst_channel.get(), src_channel.get()]))
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "copy rare aux table for CoW overlay isolation",
                        err,
                    )
                })?;
        }
    }
    Ok(())
}

/// Copies ONLY an existing parent overlay's already-diverged rows into a fresh
/// child overlay so every channel lookup remains strictly 1-level O(1).
#[allow(clippy::too_many_arguments)]
fn copy_overlay_from_parent(
    tx: &Connection,
    src_ov: ChannelId,
    dst_ov: ChannelId,
    has_any_resolved_conflicts: bool,
    has_any_resolved_tree_conflicts: bool,
    has_any_tree_div: bool,
    has_any_deleted_node_edges: bool,
    has_any_conflicts: bool,
) -> PatchResult<()> {
    for sql in [
        "INSERT INTO patchfs_aux_path_overlay (overlay_id, path_bytes, tombstone)
         SELECT ?, path_bytes, tombstone FROM patchfs_aux_path_overlay WHERE overlay_id = ?",
        "INSERT INTO patchfs_aux_node_overlay (overlay_id, node_root_change, node_root_off, tombstone)
         SELECT ?, node_root_change, node_root_off, tombstone FROM patchfs_aux_node_overlay WHERE overlay_id = ?",
        "INSERT INTO patchfs_aux_channel_changes_overlay (overlay_id, change_id, patch_uuid, applied_seq, removed)
         SELECT ?, change_id, patch_uuid, applied_seq, removed FROM patchfs_aux_channel_changes_overlay WHERE overlay_id = ?",
        "INSERT INTO tree_index (
            channel_id, path_bytes, parent_path_bytes, node_kind,
            root_change, root_off, byte_length, latest_change,
            modified_unix_ns, has_conflicts, object_uuid, head_patch_uuid, tag_epoch_uuid
         )
         SELECT
            ?, path_bytes, parent_path_bytes, node_kind,
            root_change, root_off, byte_length, latest_change,
            modified_unix_ns, has_conflicts, object_uuid, head_patch_uuid, tag_epoch_uuid
         FROM tree_index WHERE channel_id = ?",
        "INSERT INTO edges (
            channel_id, node_root_change, node_root_off,
            from_change, from_off, to_change, to_off,
            edge_flag, introduced_by
         )
         SELECT
            ?, node_root_change, node_root_off,
            from_change, from_off, to_change, to_off,
            edge_flag, introduced_by
         FROM edges WHERE channel_id = ?",
        "INSERT INTO patchfs_aux_node_meta (
            channel_id, node_root_change, node_root_off,
            node_kind, modified_unix_ns, content_digest
         )
         SELECT
            ?, node_root_change, node_root_off,
            node_kind, modified_unix_ns, content_digest
         FROM patchfs_aux_node_meta WHERE channel_id = ?",
        "INSERT INTO patchfs_aux_node_touching (
            channel_id, node_root_change, node_root_off, change_id
         )
         SELECT ?, node_root_change, node_root_off, change_id
         FROM patchfs_aux_node_touching WHERE channel_id = ?",
    ] {
        tx.prepare_cached(sql)
            .and_then(|mut s| s.execute(params![dst_ov.get(), src_ov.get()]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "copy parent CoW overlay rows for 1-level fork",
                    err,
                )
            })?;
    }
    copy_rare_aux_tables(
        tx,
        src_ov,
        dst_ov,
        has_any_resolved_tree_conflicts,
        has_any_tree_div,
    )?;
    for (hint, sql) in [
        (
            has_any_resolved_conflicts,
            "INSERT INTO patchfs_aux_resolved_conflicts (channel_id, node_root_change, node_root_off, conflict_id, resolved_by)
             SELECT ?, node_root_change, node_root_off, conflict_id, resolved_by
             FROM patchfs_aux_resolved_conflicts WHERE channel_id = ?",
        ),
        (
            has_any_deleted_node_edges,
            "INSERT INTO patchfs_aux_deleted_nodes (channel_id, node_root_change, node_root_off, path_bytes, deleter_change, node_kind, modified_unix_ns)
             SELECT ?, node_root_change, node_root_off, path_bytes, deleter_change, node_kind, modified_unix_ns
             FROM patchfs_aux_deleted_nodes WHERE channel_id = ?",
        ),
        (
            has_any_deleted_node_edges,
            "INSERT INTO patchfs_aux_deleted_node_edges (channel_id, node_root_change, node_root_off, from_change, from_off, to_change, to_off, edge_flag, introduced_by)
             SELECT ?, node_root_change, node_root_off, from_change, from_off, to_change, to_off, edge_flag, introduced_by
             FROM patchfs_aux_deleted_node_edges WHERE channel_id = ?",
        ),
        (
            has_any_conflicts,
            "INSERT INTO patchfs_aux_conflicts (channel_id, path_bytes, node_root_change, node_root_off, conflict_id, split_epoch, conflict_blob)
             SELECT ?, path_bytes, node_root_change, node_root_off, conflict_id, split_epoch, conflict_blob
             FROM patchfs_aux_conflicts WHERE channel_id = ?",
        ),
    ] {
        if hint {
            tx.prepare_cached(sql)
                .and_then(|mut s| s.execute(params![dst_ov.get(), src_ov.get()]))
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "copy parent CoW overlay aux rows",
                        err,
                    )
                })?;
        }
    }
    Ok(())
}

/// Ensures `logical_channel` can mutate without modifying a shared `base` channel.
///
/// TRUE O(1) PER-OBJECT LAZY CoW: allocates a fresh `overlay_id` ONLY on first
/// write when `base_refcount > 1`, copying ZERO rows from `tree_index`, `edges`,
/// `channel_changes`, `patchfs_aux_node_meta`, or `patchfs_aux_node_touching`.
fn ensure_writable_overlay(
    tx: &Connection,
    logical_channel: ChannelId,
    st: ChannelStorage,
    base_refcount: usize,
    next_storage_id: u64,
    has_any_resolved_tree_conflicts: bool,
    has_any_tree_div: bool,
) -> PatchResult<(ChannelStorage, bool)> {
    if st.is_overlay() || base_refcount <= 1 {
        return Ok((st, false));
    }

    let new_ov = ChannelId::new(next_storage_id);
    copy_rare_aux_tables(
        tx,
        st.base,
        new_ov,
        has_any_resolved_tree_conflicts,
        has_any_tree_div,
    )?;

    tx.prepare_cached("UPDATE patchfs_aux_channel_cow SET overlay_id = ? WHERE channel_id = ?")
        .and_then(|mut s| s.execute(params![new_ov.get(), logical_channel.get()]))
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "assign per-object CoW overlay_id in patchfs_aux_channel_cow",
                err,
            )
        })?;

    Ok((
        ChannelStorage {
            base: st.base,
            overlay: new_ov,
        },
        true,
    ))
}

struct DuckDbAncestry<'a> {
    conn: &'a Connection,
    cache: RefCell<&'a mut DuckDbCache>,
    patch_store: Option<&'a PatchChunkStore>,
    pending_change_id: Option<ChangeId>,
    pending_parent_deps: Vec<ChangeId>,
    pending_inserted_nodes: HashSet<VertexAnchor>,
}

impl<'a> DuckDbAncestry<'a> {
    fn new(
        conn: &'a Connection,
        cache: &'a mut DuckDbCache,
        patch_store: Option<&'a PatchChunkStore>,
        pending: Option<&ChangeRecord>,
    ) -> Self {
        let (pending_change_id, pending_parent_deps, pending_inserted_nodes) = match pending {
            Some(rec) => (
                Some(rec.id),
                rec.parent_deps.clone(),
                extract_inserted_nodes(rec),
            ),
            None => (None, Vec::new(), HashSet::new()),
        };
        Self {
            conn,
            cache: RefCell::new(cache),
            patch_store,
            pending_change_id,
            pending_parent_deps,
            pending_inserted_nodes,
        }
    }

    fn parent_deps_of(&self, change_id: ChangeId) -> PatchResult<Vec<ChangeId>> {
        if self.pending_change_id == Some(change_id) {
            return Ok(self.pending_parent_deps.clone());
        }
        if let Some(cached) = self.cache.borrow().change_parent_deps.get(&change_id) {
            return Ok(cached.clone());
        }
        let val: Option<Value> = self
            .conn
            .prepare_cached("SELECT parent_deps FROM changes WHERE change_id = ?")
            .and_then(|mut s| {
                s.query_row(params![change_id.as_slice()], |row| row.get(0))
                    .optional()
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read parent_deps for ancestry check",
                    err,
                )
            })?;
        let mut parents = Vec::new();
        if let Some(Value::List(items)) = val {
            parents.reserve(items.len());
            for item in items {
                if let Value::Blob(bytes) = item {
                    parents.push(ChangeId::try_from_slice(&bytes)?);
                }
            }
            self.cache
                .borrow_mut()
                .change_parent_deps
                .insert(change_id, parents.clone());
        }
        Ok(parents)
    }

    fn is_ancestor(&self, ancestor: ChangeId, descendant: ChangeId) -> PatchResult<bool> {
        if ancestor == descendant {
            return Ok(true);
        }
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        seen.insert(descendant);
        queue.push_back(descendant);

        while let Some(curr) = queue.pop_front() {
            for parent in self.parent_deps_of(curr)? {
                if parent == ancestor {
                    return Ok(true);
                }
                if seen.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
        Ok(false)
    }
}

impl GraphAncestryLookup for DuckDbAncestry<'_> {
    fn are_concurrent(&self, a: ChangeId, b: ChangeId) -> PatchResult<bool> {
        if a == b {
            return Ok(false);
        }
        Ok(!self.is_ancestor(a, b)? && !self.is_ancestor(b, a)?)
    }

    fn change_inserted_bytes_on_node(
        &self,
        change_id: ChangeId,
        node_root: VertexAnchor,
    ) -> PatchResult<bool> {
        if self.pending_change_id == Some(change_id) {
            return Ok(self.pending_inserted_nodes.contains(&node_root));
        }
        if let Some(nodes) = self.cache.borrow().change_inserted_nodes.get(&change_id) {
            return Ok(nodes.contains(&node_root));
        }
        let nodes = {
            let rec_opt = load_change_record(self.patch_store, &self.cache.borrow(), change_id)?;
            match rec_opt {
                None => return Ok(false),
                Some(rec) => extract_inserted_nodes(&rec),
            }
        };
        let res = nodes.contains(&node_root);
        self.cache
            .borrow_mut()
            .change_inserted_nodes
            .insert(change_id, nodes);
        Ok(res)
    }
}

fn access_to_u8(access: AccessMode) -> u8 {
    match access {
        AccessMode::ReadOnly => 0,
        AccessMode::ReadWrite => 1,
    }
}

fn access_from_u8(raw: u8) -> PatchResult<AccessMode> {
    match raw {
        0 => Ok(AccessMode::ReadOnly),
        1 => Ok(AccessMode::ReadWrite),
        other => Err(PatchError::new(
            PatchErrorCode::Corrupt,
            format!("unknown channel access_mode tag {other}"),
        )),
    }
}

fn empty_channel_head_state() -> StateHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"parru-patchfs-channel-state-v1");
    hasher.update(&0u64.to_le_bytes());
    StateHash::from_bytes(*hasher.finalize().as_bytes())
}

/// Loads a canonical `ChangeRecord` strictly from `fjall v4` `KS_PATCH_WAL`
/// (never from DuckDB `patchfs_aux_change_blobs`). Falls back to `cache.in_memory_changes`
/// ONLY when `patch_store.is_none()` (standalone tests without `PatchChunkStore`).
fn load_change_record(
    patch_store: Option<&PatchChunkStore>,
    cache: &DuckDbCache,
    change_id: ChangeId,
) -> PatchResult<Option<ChangeRecord>> {
    if let Some(store) = patch_store {
        store.get_change_record(change_id, &CancellationToken::default())
    } else {
        Ok(cache.in_memory_changes.get(&change_id).cloned())
    }
}

/// Inserts a shredded change header (zero `VARIANT`), extra typed attrs in
/// `change_metadata_attrs`, UUIDv7 causal edges in `patch_deps`, watermark in
/// `meta_commit_watermark`, and a 2PC row in `dual_commit_log`.
#[allow(clippy::too_many_arguments)]
fn insert_change_record(
    conn: &Connection,
    change: &ChangeRecord,
    patch_uuid: Uuid,
    scope_id: u32,
    fjall_write_us: f64,
    duckdb_commit_us: f64,
    patch_uuid_cache: &HashMap<ChangeId, Uuid>,
) -> PatchResult<(bool, Uuid)> {
    let existing_uuid: Option<Uuid> = match patch_uuid_cache.get(&change.id).copied() {
        Some(u) => Some(u),
        None => conn
            .prepare_cached("SELECT patch_uuid FROM changes WHERE change_id = ?")
            .and_then(|mut s| {
                s.query_row(params![change.id.as_slice()], |r| r.get(0))
                    .optional()
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "check existing change row", err)
            })?,
    };
    if let Some(pu) = existing_uuid {
        return Ok((false, pu));
    }

    // Validate & shred JSON metadata BEFORE issuing any INSERT (preserves rollback semantics).
    let shredded = parse_shredded_metadata(change.metadata_json.as_deref())?;
    let canonical = change.encode_canonical();
    let vec8 = compute_structural_vec8(&canonical);
    let bundle_val = if shredded.bundle_digests.is_empty() {
        None
    } else {
        Some(Value::List(
            shredded
                .bundle_digests
                .iter()
                .cloned()
                .map(Value::Text)
                .collect(),
        ))
    };

    let deps_val = if change.parent_deps.is_empty() {
        None
    } else {
        Some(Value::List(
            change
                .parent_deps
                .iter()
                .map(|dep| Value::Blob(dep.as_bytes().to_vec()))
                .collect(),
        ))
    };

    const INSERT_CHANGE_SQL: &str = "INSERT INTO changes (
            change_id, patch_uuid, parent_deps, timestamp_unix_ns, author, run_id,
            commit_message, cell_id, session_id, bundle_digests, structural_vec,
            scope_id, secretspec_verified, fjall_write_us, duckdb_commit_us
         ) VALUES (
            ?, ?, COALESCE(?, []::BLOB[]), ?, ?, ?, ?, ?, ?, COALESCE(?, []::VARCHAR[]),
            [?, ?, ?, ?, ?, ?, ?, ?]::FLOAT[8], ?, FALSE, ?, ?
         )";
    conn.prepare_cached(INSERT_CHANGE_SQL)
        .and_then(|mut s| {
            s.execute(params![
                change.id.as_slice(),
                patch_uuid,
                deps_val,
                change.timestamp_unix_ns,
                change.author.as_str(),
                change.run_id.as_str(),
                change.commit_message.as_deref(),
                shredded.cell_id.as_deref(),
                shredded.session_id.as_deref(),
                bundle_val,
                vec8[0],
                vec8[1],
                vec8[2],
                vec8[3],
                vec8[4],
                vec8[5],
                vec8[6],
                vec8[7],
                scope_id,
                fjall_write_us,
                duckdb_commit_us,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "insert shredded change header into DuckDB changes table",
                err,
            )
        })?;

    if !shredded.extra_attrs.is_empty() {
        let mut stmt = conn
            .prepare_cached(
                "INSERT OR REPLACE INTO change_metadata_attrs (
                    change_id, attr_key, kind_tag, val_str, val_i64, val_f64, val_bool
                 ) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare change_metadata_attrs insert",
                    err,
                )
            })?;
        for (attr_key, val) in shredded.extra_attrs {
            let tag = val.kind_tag();
            let (vs, vi, vf, vb) = match val {
                ShreddedAttrValue::Null => (None, None, None, None),
                ShreddedAttrValue::Str(s) => (Some(s), None, None, None),
                ShreddedAttrValue::I64(i) => (None, Some(i), None, None),
                ShreddedAttrValue::F64(f) => (None, None, Some(f), None),
                ShreddedAttrValue::Bool(b) => (None, None, None, Some(b)),
            };
            stmt.execute(params![change.id.as_slice(), attr_key, tag, vs, vi, vf, vb])
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "insert shredded change_metadata_attrs row",
                        err,
                    )
                })?;
        }
    }

    for &parent_cid in &change.parent_deps {
        let parent_pu: Option<Uuid> = match patch_uuid_cache.get(&parent_cid).copied() {
            Some(u) => Some(u),
            None => conn
                .prepare_cached("SELECT patch_uuid FROM changes WHERE change_id = ?")
                .and_then(|mut s| {
                    s.query_row(params![parent_cid.as_slice()], |r| r.get(0))
                        .optional()
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "resolve parent patch_uuid for patch_deps",
                        err,
                    )
                })?,
        };
        if let Some(ppu) = parent_pu {
            conn.prepare_cached(
                "INSERT OR IGNORE INTO patch_deps (
                    child_patch_uuid, parent_patch_uuid, child_change_id, parent_change_id
                 ) VALUES (?, ?, ?, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    patch_uuid,
                    ppu,
                    change.id.as_slice(),
                    parent_cid.as_slice(),
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "insert UUIDv7 causal edge into patch_deps",
                    err,
                )
            })?;
        }
    }

    conn.prepare_cached(
        "UPDATE meta_commit_watermark
         SET committed_seq = committed_seq + 1,
             last_patch_uuid = ?,
             updated_at_ns = ?
         WHERE watermark_id = 1",
    )
    .and_then(|mut s| s.execute(params![patch_uuid, change.timestamp_unix_ns]))
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "update meta_commit_watermark", err)
    })?;

    conn.prepare_cached(
        "INSERT OR REPLACE INTO dual_commit_log (
            patch_uuid, change_id, fjall_fence_state, duckdb_committed,
            recovered_from_orphan, reconciled_at_ns
         ) VALUES (?, ?, 'COMMITTED', TRUE, FALSE, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            patch_uuid,
            change.id.as_slice(),
            change.timestamp_unix_ns
        ])
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "record commit in dual_commit_log",
            err,
        )
    })?;

    Ok((true, patch_uuid))
}

fn get_vertex_on_conn(
    conn: &Connection,
    anchor: VertexAnchor,
) -> PatchResult<Option<VertexRecord>> {
    let row = conn
        .prepare_cached(
            "SELECT change_id, start_off, end_off, chunk_hash, chunk_off
             FROM vertices
             WHERE change_id = ? AND start_off = ?",
        )
        .and_then(|mut s| {
            s.query_row(
                params![anchor.change_id.as_slice(), anchor.start_off],
                |r| {
                    Ok((
                        row_blob32(r, 0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, u64>(2)?,
                        row_blob32(r, 3)?,
                        r.get::<_, u64>(4)?,
                    ))
                },
            )
            .optional()
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "lookup vertex by anchor", err)
        })?;
    match row {
        None => Ok(None),
        Some((cid_arr, start_off, end_off, hash_arr, chunk_off)) => {
            let id = VertexId::new(ChangeId::from_bytes(cid_arr), start_off, end_off)?;
            let chunk = ChunkSlice {
                chunk_hash: ChunkHash::from_bytes(hash_arr),
                chunk_off,
                len: id.len(),
            };
            Ok(Some(VertexRecord::new(id, chunk)?))
        }
    }
}

/// Direct indexed zero-copy vertex split with `BLOCK` (0x40) edge propagation
/// across EVERY channel referencing `(change_id, start_off)`.
fn ensure_split_at_on_conn(
    conn: &Connection,
    change_id: ChangeId,
    split_off: u64,
    has_any_deleted_node_edges: bool,
) -> PatchResult<Option<SplitApplied>> {
    let candidate = conn
        .prepare_cached(
            "SELECT start_off, end_off, chunk_hash, chunk_off
             FROM vertices
             WHERE change_id = ? AND start_off <= ?
             ORDER BY start_off DESC
             LIMIT 1",
        )
        .and_then(|mut s| {
            s.query_row(params![change_id.as_slice(), split_off], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    row_blob32(r, 2)?,
                    r.get::<_, u64>(3)?,
                ))
            })
            .optional()
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "find covering vertex for zero-copy split",
                err,
            )
        })?;

    let Some((start_off, end_off, chunk_hash_arr, chunk_off)) = candidate else {
        return Err(PatchError::new(
            PatchErrorCode::InvalidRevision,
            format!("no vertex covers ({change_id}, {split_off})"),
        ));
    };

    if split_off > end_off {
        return Err(PatchError::new(
            PatchErrorCode::InvalidRevision,
            format!("offset {split_off} out of range for change {change_id}"),
        ));
    }

    if split_off == start_off || split_off == end_off {
        return Ok(None);
    }

    let left_len = split_off - start_off;
    let right_len = end_off - split_off;
    let right_chunk_off = chunk_off.checked_add(left_len).ok_or_else(|| {
        PatchError::new(
            PatchErrorCode::Overflow,
            "right chunk_off overflow on vertex split",
        )
    })?;
    let chunk_hash = ChunkHash::from_bytes(chunk_hash_arr);
    let left = VertexRecord::new(
        VertexId::new(change_id, start_off, split_off)?,
        ChunkSlice {
            chunk_hash,
            chunk_off,
            len: left_len,
        },
    )?;
    let right = VertexRecord::new(
        VertexId::new(change_id, split_off, end_off)?,
        ChunkSlice {
            chunk_hash,
            chunk_off: right_chunk_off,
            len: right_len,
        },
    )?;

    let cid = change_id.as_slice();

    // Step 1: Insert right half [split_off, end_off) referencing the exact same fjall chunk.
    conn.prepare_cached(
        "INSERT INTO vertices (change_id, start_off, end_off, chunk_hash, chunk_off)
         VALUES (?, ?, ?, ?, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            cid,
            split_off,
            end_off,
            chunk_hash.as_slice(),
            right_chunk_off,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "Template 6 step 1: insert right split vertex",
            err,
        )
    })?;

    // Step 2: Shrink left half in place to [start_off, split_off).
    conn.prepare_cached(
        "UPDATE vertices
         SET end_off = ?
         WHERE change_id = ? AND start_off = ?",
    )
    .and_then(|mut s| s.execute(params![split_off, cid, start_off]))
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "Template 6 step 2: shrink left split vertex",
            err,
        )
    })?;

    // Step 3: Move outgoing edges from (cid, start_off) to (cid, split_off) across ALL channels.
    conn.prepare_cached(
        "UPDATE edges
         SET from_off = ?
         WHERE from_change = ? AND from_off = ?",
    )
    .and_then(|mut s| s.execute(params![split_off, cid, start_off]))
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "Template 6 step 3: re-anchor outgoing edges on split",
            err,
        )
    })?;

    // Steps 4 & 5 combined: single index probe of incoming edges to (cid, start_off),
    // bridging (cid, start_off) -> (cid, split_off) with ALIVE|BLOCK (0x41) and
    // propagating any DELETED|BLOCK tombstones across every channel referencing it.
    type DeletedSplitTarget = (u64, [u8; 32], u64, u8, [u8; 32]);
    let mut alive_targets: HashSet<(u64, [u8; 32], u64)> = HashSet::new();
    let mut deleted_targets: HashSet<DeletedSplitTarget> = HashSet::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT channel_id, node_root_change, node_root_off, edge_flag, introduced_by
                 FROM edges
                 WHERE to_change = ? AND to_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare incoming edges probe on split",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![cid, start_off], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    row_blob32(r, 1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u8>(3)?,
                    row_blob32(r, 4)?,
                ))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute incoming edges probe on split",
                    err,
                )
            })?;
        for row in rows {
            let (ch_id, nr_c, nr_o, flag, intro) = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read incoming edge row on split",
                    err,
                )
            })?;
            alive_targets.insert((ch_id, nr_c, nr_o));
            if (flag & 2) != 0 {
                deleted_targets.insert((ch_id, nr_c, nr_o, flag | 64, intro));
            }
        }
    }

    if !alive_targets.is_empty() {
        let mut ins_stmt = conn
            .prepare_cached(
                "INSERT INTO edges (
                    channel_id, node_root_change, node_root_off,
                    from_change, from_off, to_change, to_off,
                    edge_flag, introduced_by
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare BLOCK continuation edge insert",
                    err,
                )
            })?;
        for (ch_id, nr_c, nr_o) in alive_targets {
            ins_stmt
                .execute(params![
                    ch_id,
                    nr_c.as_slice(),
                    nr_o,
                    cid,
                    start_off,
                    cid,
                    split_off,
                    65u8,
                    cid,
                ])
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "Template 6 step 4: insert ALIVE|BLOCK continuation edge",
                        err,
                    )
                })?;
        }
        for (ch_id, nr_c, nr_o, del_flag, intro) in deleted_targets {
            ins_stmt
                .execute(params![
                    ch_id,
                    nr_c.as_slice(),
                    nr_o,
                    cid,
                    start_off,
                    cid,
                    split_off,
                    del_flag,
                    intro.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "Template 6 step 5: propagate DELETED|BLOCK edge on split",
                        err,
                    )
                })?;
        }
    }

    // Propagate the exact same split onto deleted-but-resurrectable node edges when any exist.
    if has_any_deleted_node_edges {
        let has_deleted_edges: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM patchfs_aux_deleted_node_edges
                    WHERE (from_change = ? AND from_off = ?)
                       OR (to_change = ? AND to_off = ?)
                 )",
            )
            .and_then(|mut s| s.query_row(params![cid, start_off, cid, start_off], |r| r.get(0)))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check deleted node edges before split propagation",
                    err,
                )
            })?;
        if has_deleted_edges {
            conn.prepare_cached(
                "UPDATE patchfs_aux_deleted_node_edges
                 SET from_off = ?
                 WHERE from_change = ? AND from_off = ?",
            )
            .and_then(|mut s| s.execute(params![split_off, cid, start_off]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "propagate split onto deleted node outgoing edges",
                    err,
                )
            })?;
            conn.prepare_cached(
                "INSERT OR IGNORE INTO patchfs_aux_deleted_node_edges (
                    channel_id, node_root_change, node_root_off,
                    from_change, from_off, to_change, to_off,
                    edge_flag, introduced_by
                 )
                 SELECT DISTINCT
                    channel_id, node_root_change, node_root_off,
                    ?, ?, ?, ?, 65::UTINYINT, ?
                 FROM patchfs_aux_deleted_node_edges
                 WHERE to_change = ? AND to_off = ?",
            )
            .and_then(|mut s| {
                s.execute(params![cid, start_off, cid, split_off, cid, cid, start_off])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "propagate ALIVE|BLOCK onto deleted node edges",
                    err,
                )
            })?;
            conn.prepare_cached(
                "INSERT OR IGNORE INTO patchfs_aux_deleted_node_edges (
                    channel_id, node_root_change, node_root_off,
                    from_change, from_off, to_change, to_off,
                    edge_flag, introduced_by
                 )
                 SELECT DISTINCT
                    channel_id, node_root_change, node_root_off,
                    ?, ?, ?, ?, (edge_flag | 64)::UTINYINT, introduced_by
                 FROM patchfs_aux_deleted_node_edges
                 WHERE to_change = ? AND to_off = ? AND (edge_flag & 2) <> 0",
            )
            .and_then(|mut s| s.execute(params![cid, start_off, cid, split_off, cid, start_off]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "propagate DELETED|BLOCK onto deleted node edges",
                    err,
                )
            })?;
        }
    }

    Ok(Some(SplitApplied {
        old_anchor: VertexAnchor::new(change_id, start_off),
        left,
        right,
        owner_change: change_id,
    }))
}

/// Fast-path combined double-split when an interior splice `[split1, split2)`
/// falls strictly inside ONE covering vertex `[start_off, end_off)` (`start_off < split1 < split2 < end_off`).
///
/// Updates `vertices` and `edges` across all channels in half the SQL round-trips
/// (single `UPDATE edges` from `start_off` straight to `split2`, single multi-row
/// `INSERT INTO vertices`, single incoming-edge probe + plain `INSERT INTO edges`),
/// producing 100% bit-for-bit identical rows to two sequential calls to `ensure_split_at_on_conn`.
#[allow(clippy::too_many_arguments)]
fn ensure_double_split_interior_on_conn(
    conn: &Connection,
    covering: VertexRecord,
    split1: u64,
    split2: u64,
    has_any_deleted_node_edges: bool,
) -> PatchResult<(VertexRecord, [SplitApplied; 2])> {
    let change_id = covering.id.change_id;
    let start_off = covering.id.start_off;
    let end_off = covering.id.end_off;
    let chunk_hash = covering.chunk.chunk_hash;
    let chunk_off = covering.chunk.chunk_off;
    debug_assert!(start_off < split1 && split1 < split2 && split2 < end_off);

    let left_len = split1 - start_off;
    let mid_len = split2 - split1;
    let right_len = end_off - split2;
    let mid_chunk_off = chunk_off.checked_add(left_len).ok_or_else(|| {
        PatchError::new(
            PatchErrorCode::Overflow,
            "mid chunk_off overflow on double vertex split",
        )
    })?;
    let right_chunk_off = mid_chunk_off.checked_add(mid_len).ok_or_else(|| {
        PatchError::new(
            PatchErrorCode::Overflow,
            "right chunk_off overflow on double vertex split",
        )
    })?;

    let left = VertexRecord::new(
        VertexId::new(change_id, start_off, split1)?,
        ChunkSlice {
            chunk_hash,
            chunk_off,
            len: left_len,
        },
    )?;
    let mid = VertexRecord::new(
        VertexId::new(change_id, split1, split2)?,
        ChunkSlice {
            chunk_hash,
            chunk_off: mid_chunk_off,
            len: mid_len,
        },
    )?;
    let right = VertexRecord::new(
        VertexId::new(change_id, split2, end_off)?,
        ChunkSlice {
            chunk_hash,
            chunk_off: right_chunk_off,
            len: right_len,
        },
    )?;
    let mid_plus_right = VertexRecord::new(
        VertexId::new(change_id, split1, end_off)?,
        ChunkSlice {
            chunk_hash,
            chunk_off: mid_chunk_off,
            len: mid_len + right_len,
        },
    )?;

    let cid = change_id.as_slice();
    let chash = chunk_hash.as_slice();

    // 1. Insert BOTH new pieces `[split1, split2)` and `[split2, end_off)` in one SQL statement.
    conn.prepare_cached(
        "INSERT INTO vertices (change_id, start_off, end_off, chunk_hash, chunk_off)
         VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            cid,
            split1,
            split2,
            chash,
            mid_chunk_off,
            cid,
            split2,
            end_off,
            chash,
            right_chunk_off,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "double-split insert mid+right vertices",
            err,
        )
    })?;

    // 2. Shrink left piece in place to `[start_off, split1)`.
    conn.prepare_cached("UPDATE vertices SET end_off = ? WHERE change_id = ? AND start_off = ?")
        .and_then(|mut s| s.execute(params![split1, cid, start_off]))
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "double-split shrink left vertex",
                err,
            )
        })?;

    // 3. Re-anchor outgoing edges ONCE directly from `start_off` to `split2` across ALL channels.
    conn.prepare_cached("UPDATE edges SET from_off = ? WHERE from_change = ? AND from_off = ?")
        .and_then(|mut s| s.execute(params![split2, cid, start_off]))
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "double-split re-anchor outgoing edges",
                err,
            )
        })?;

    // 4. Probe incoming edges to `(cid, start_off)` once and bridge `start_off -> split1 -> split2`.
    type DeletedSplitTarget = (u64, [u8; 32], u64, u8, [u8; 32]);
    let mut alive_targets: HashSet<(u64, [u8; 32], u64)> = HashSet::new();
    let mut deleted_targets: HashSet<DeletedSplitTarget> = HashSet::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT channel_id, node_root_change, node_root_off, edge_flag, introduced_by
                 FROM edges
                 WHERE to_change = ? AND to_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare double-split incoming edges probe",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![cid, start_off], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    row_blob32(r, 1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u8>(3)?,
                    row_blob32(r, 4)?,
                ))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute double-split incoming edges probe",
                    err,
                )
            })?;
        for row in rows {
            let (ch_id, nr_c, nr_o, flag, intro) = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read double-split incoming edge row",
                    err,
                )
            })?;
            alive_targets.insert((ch_id, nr_c, nr_o));
            if (flag & 2) != 0 {
                deleted_targets.insert((ch_id, nr_c, nr_o, flag | 64, intro));
            }
        }
    }

    if !alive_targets.is_empty() {
        let mut ins2 = conn
            .prepare_cached(
                "INSERT INTO edges (
                    channel_id, node_root_change, node_root_off,
                    from_change, from_off, to_change, to_off,
                    edge_flag, introduced_by
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare double-split BLOCK continuation insert",
                    err,
                )
            })?;
        for (ch_id, nr_c, nr_o) in alive_targets {
            ins2.execute(params![
                ch_id,
                nr_c.as_slice(),
                nr_o,
                cid,
                start_off,
                cid,
                split1,
                65u8,
                cid,
                ch_id,
                nr_c.as_slice(),
                nr_o,
                cid,
                split1,
                cid,
                split2,
                65u8,
                cid,
            ])
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "double-split insert ALIVE|BLOCK continuation edges",
                    err,
                )
            })?;
        }
        for (ch_id, nr_c, nr_o, del_flag, intro) in deleted_targets {
            ins2.execute(params![
                ch_id,
                nr_c.as_slice(),
                nr_o,
                cid,
                start_off,
                cid,
                split1,
                del_flag,
                intro.as_slice(),
                ch_id,
                nr_c.as_slice(),
                nr_o,
                cid,
                split1,
                cid,
                split2,
                del_flag,
                intro.as_slice(),
            ])
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "double-split insert DELETED|BLOCK continuation edges",
                    err,
                )
            })?;
        }
    }

    if has_any_deleted_node_edges {
        let has_deleted_edges: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM patchfs_aux_deleted_node_edges
                    WHERE (from_change = ? AND from_off = ?)
                       OR (to_change = ? AND to_off = ?)
                 )",
            )
            .and_then(|mut s| s.query_row(params![cid, start_off, cid, start_off], |r| r.get(0)))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check deleted node edges before double-split propagation",
                    err,
                )
            })?;
        if has_deleted_edges {
            conn.prepare_cached(
                "UPDATE patchfs_aux_deleted_node_edges
                 SET from_off = ?
                 WHERE from_change = ? AND from_off = ?",
            )
            .and_then(|mut s| s.execute(params![split2, cid, start_off]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "double-split deleted node outgoing edges",
                    err,
                )
            })?;
            for (f_off, t_off) in [(start_off, split1), (split1, split2)] {
                conn.prepare_cached(
                    "INSERT OR IGNORE INTO patchfs_aux_deleted_node_edges (
                        channel_id, node_root_change, node_root_off,
                        from_change, from_off, to_change, to_off,
                        edge_flag, introduced_by
                     )
                     SELECT DISTINCT
                        channel_id, node_root_change, node_root_off,
                        ?, ?, ?, ?, 65::UTINYINT, ?
                     FROM patchfs_aux_deleted_node_edges
                     WHERE to_change = ? AND to_off = ?",
                )
                .and_then(|mut s| s.execute(params![cid, f_off, cid, t_off, cid, cid, f_off]))
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "double-split ALIVE|BLOCK on deleted node edges",
                        err,
                    )
                })?;
                conn.prepare_cached(
                    "INSERT OR IGNORE INTO patchfs_aux_deleted_node_edges (
                        channel_id, node_root_change, node_root_off,
                        from_change, from_off, to_change, to_off,
                        edge_flag, introduced_by
                     )
                     SELECT DISTINCT
                        channel_id, node_root_change, node_root_off,
                        ?, ?, ?, ?, (edge_flag | 64)::UTINYINT, introduced_by
                     FROM patchfs_aux_deleted_node_edges
                     WHERE to_change = ? AND to_off = ? AND (edge_flag & 2) <> 0",
                )
                .and_then(|mut s| s.execute(params![cid, f_off, cid, t_off, cid, f_off]))
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "double-split DELETED|BLOCK on deleted node edges",
                        err,
                    )
                })?;
            }
        }
    }

    Ok((
        mid,
        [
            SplitApplied {
                old_anchor: VertexAnchor::new(change_id, start_off),
                left,
                right: mid_plus_right,
                owner_change: change_id,
            },
            SplitApplied {
                old_anchor: VertexAnchor::new(change_id, split1),
                left: mid,
                right,
                owner_change: change_id,
            },
        ],
    ))
}

fn collect_span_vertices_on_conn(
    conn: &Connection,
    span: VertexId,
    already_split: bool,
    has_any_deleted_node_edges: bool,
    applied_splits: &mut Vec<SplitApplied>,
) -> PatchResult<Vec<VertexRecord>> {
    if span.is_empty() {
        return Ok(Vec::new());
    }
    if !already_split {
        if let Some(sp) = ensure_split_at_on_conn(
            conn,
            span.change_id,
            span.start_off,
            has_any_deleted_node_edges,
        )? {
            applied_splits.push(sp);
        }
        if let Some(sp) = ensure_split_at_on_conn(
            conn,
            span.change_id,
            span.end_off,
            has_any_deleted_node_edges,
        )? {
            applied_splits.push(sp);
        }
    }

    let mut stmt = conn
        .prepare_cached(
            "SELECT change_id, start_off, end_off, chunk_hash, chunk_off
             FROM vertices
             WHERE change_id = ? AND start_off >= ? AND start_off < ?
             ORDER BY start_off ASC",
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare collect_span_vertices query",
                err,
            )
        })?;
    let rows = stmt
        .query_map(
            params![span.change_id.as_slice(), span.start_off, span.end_off],
            |r| {
                Ok((
                    row_blob32(r, 0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    row_blob32(r, 3)?,
                    r.get::<_, u64>(4)?,
                ))
            },
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute collect_span_vertices query",
                err,
            )
        })?;

    let mut verts = Vec::new();
    let mut cursor = span.start_off;
    for row in rows {
        let (cid_arr, start_off, end_off, hash_arr, chunk_off) = row.map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "read span vertex row", err)
        })?;
        let id = VertexId::new(ChangeId::from_bytes(cid_arr), start_off, end_off)?;
        let chunk = ChunkSlice {
            chunk_hash: ChunkHash::from_bytes(hash_arr),
            chunk_off,
            len: id.len(),
        };
        let rec = VertexRecord::new(id, chunk)?;
        if rec.id.start_off != cursor {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "non-contiguous vertex partition in change {} at offset {cursor}",
                    span.change_id
                ),
            ));
        }
        cursor = rec.id.end_off;
        verts.push(rec);
    }

    if cursor != span.end_off {
        return Err(PatchError::new(
            PatchErrorCode::InvalidRevision,
            format!(
                "vertex span [{}, {}) incomplete in change {} (reached {cursor})",
                span.start_off, span.end_off, span.change_id
            ),
        ));
    }
    Ok(verts)
}

fn collect_span_vertices_if_present_on_conn(
    conn: &Connection,
    span: VertexId,
    has_any_deleted_node_edges: bool,
    applied_splits: &mut Vec<SplitApplied>,
) -> PatchResult<Vec<VertexRecord>> {
    if span.is_empty() {
        return Ok(Vec::new());
    }
    let covers_start: bool = conn
        .prepare_cached(
            "SELECT EXISTS(
                SELECT 1 FROM vertices
                WHERE change_id = ? AND start_off <= ? AND end_off > ?
             )",
        )
        .and_then(|mut s| {
            s.query_row(
                params![span.change_id.as_slice(), span.start_off, span.start_off],
                |r| r.get(0),
            )
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "check whether vertex span already exists",
                err,
            )
        })?;
    if !covers_start {
        return Ok(Vec::new());
    }
    collect_span_vertices_on_conn(
        conn,
        span,
        false,
        has_any_deleted_node_edges,
        applied_splits,
    )
}

fn ensure_registered_vertices_on_conn(
    conn: &Connection,
    inserted: &[VertexRecord],
    has_any_deleted_node_edges: bool,
    brand_new_change_id: Option<ChangeId>,
    applied_splits: &mut Vec<SplitApplied>,
) -> PatchResult<Vec<VertexRecord>> {
    if inserted.is_empty() {
        return Ok(Vec::new());
    }

    // Fast path for brand-new changes (99.9% of CreatePath / Splice calls):
    // when all non-empty vertices share one `change_id` and no overlapping span
    // exists in `vertices`, bulk-insert via DuckDB's Appender (or cached INSERT)
    // in a single pass instead of N per-vertex existence probes.
    let mut non_empty: Vec<VertexRecord> = Vec::with_capacity(inserted.len());
    let mut single_cid: Option<ChangeId> = None;
    let mut same_cid = true;
    let mut min_start = u64::MAX;
    let mut max_end = 0u64;
    for &v in inserted {
        if v.id.is_empty() {
            continue;
        }
        match single_cid {
            None => single_cid = Some(v.id.change_id),
            Some(prev) if prev != v.id.change_id => same_cid = false,
            _ => {}
        }
        min_start = min_start.min(v.id.start_off);
        max_end = max_end.max(v.id.end_off);
        non_empty.push(v);
    }
    if non_empty.is_empty() {
        return Ok(Vec::new());
    }

    if same_cid && let Some(cid) = single_cid {
        let overlaps_existing: bool = if brand_new_change_id == Some(cid) {
            false
        } else {
            conn.prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM vertices
                    WHERE change_id = ? AND end_off > ? AND start_off < ?
                 )",
            )
            .and_then(|mut s| {
                s.query_row(params![cid.as_slice(), min_start, max_end], |r| r.get(0))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check overlapping vertices for bulk registration",
                    err,
                )
            })?
        };
        if !overlaps_existing {
            if non_empty.len() >= 16 {
                let mut app = conn.appender("vertices").map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "open DuckDB Appender for vertices",
                        err,
                    )
                })?;
                for v in &non_empty {
                    app.append_row(params![
                        v.id.change_id.as_slice(),
                        v.id.start_off,
                        v.id.end_off,
                        v.chunk.chunk_hash.as_slice(),
                        v.chunk.chunk_off,
                        uuid::Uuid::now_v7(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "append byte-span vertex into DuckDB",
                            err,
                        )
                    })?;
                }
                app.flush().map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "flush DuckDB vertices Appender",
                        err,
                    )
                })?;
            } else {
                let mut stmt = conn
                    .prepare_cached(
                        "INSERT INTO vertices (change_id, start_off, end_off, chunk_hash, chunk_off)
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare insert byte-span vertex",
                            err,
                        )
                    })?;
                for v in &non_empty {
                    stmt.execute(params![
                        v.id.change_id.as_slice(),
                        v.id.start_off,
                        v.id.end_off,
                        v.chunk.chunk_hash.as_slice(),
                        v.chunk.chunk_off,
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert new byte-span vertex into DuckDB",
                            err,
                        )
                    })?;
                }
            }
            return Ok(non_empty);
        }
    }

    let mut out = Vec::with_capacity(non_empty.len());
    for v in non_empty {
        let existing = collect_span_vertices_if_present_on_conn(
            conn,
            v.id,
            has_any_deleted_node_edges,
            applied_splits,
        )?;
        if existing.is_empty() {
            conn.prepare_cached(
                "INSERT INTO vertices (change_id, start_off, end_off, chunk_hash, chunk_off)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    v.id.change_id.as_slice(),
                    v.id.start_off,
                    v.id.end_off,
                    v.chunk.chunk_hash.as_slice(),
                    v.chunk.chunk_off,
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "insert new byte-span vertex into DuckDB",
                    err,
                )
            })?;
            out.push(v);
        } else {
            out.extend(existing);
        }
    }
    Ok(out)
}

fn ensure_context_split_on_conn(
    conn: &Connection,
    ctx: ContextAnchor,
    split_cache: &mut HashSet<(ChangeId, u64)>,
    has_any_deleted_node_edges: bool,
    applied_splits: &mut Vec<SplitApplied>,
) -> PatchResult<()> {
    match ctx {
        ContextAnchor::NodeRoot(_) | ContextAnchor::NodeEnd(_) => Ok(()),
        ContextAnchor::BeforeSpanStart {
            change_id,
            start_off,
        } => {
            if split_cache.insert((change_id, start_off))
                && let Some(sp) =
                    ensure_split_at_on_conn(conn, change_id, start_off, has_any_deleted_node_edges)?
            {
                applied_splits.push(sp);
            }
            Ok(())
        }
        ContextAnchor::AfterSpanEnd { change_id, end_off } => {
            if split_cache.insert((change_id, end_off))
                && let Some(sp) =
                    ensure_split_at_on_conn(conn, change_id, end_off, has_any_deleted_node_edges)?
            {
                applied_splits.push(sp);
            }
            Ok(())
        }
    }
}

fn resolve_context_anchor_on_conn(
    conn: &Connection,
    ctx: ContextAnchor,
) -> PatchResult<VertexAnchor> {
    match ctx {
        ContextAnchor::NodeRoot(root) => Ok(root),
        ContextAnchor::NodeEnd(root) => root.paired_node_end(),
        ContextAnchor::BeforeSpanStart {
            change_id,
            start_off,
        } => {
            let anchor = VertexAnchor::new(change_id, start_off);
            let exists: bool = conn
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM vertices WHERE change_id = ? AND start_off = ?)",
                )
                .and_then(|mut s| {
                    s.query_row(params![change_id.as_slice(), start_off], |r| r.get(0))
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "verify BeforeSpanStart context vertex",
                        err,
                    )
                })?;
            if !exists {
                return Err(PatchError::new(
                    PatchErrorCode::InvalidRevision,
                    format!("missing vertex starting at ({change_id}, {start_off})"),
                ));
            }
            Ok(anchor)
        }
        ContextAnchor::AfterSpanEnd { change_id, end_off } => {
            let found = conn
                .prepare_cached(
                    "SELECT start_off
                     FROM vertices
                     WHERE change_id = ? AND end_off = ? AND start_off < ?
                     ORDER BY start_off DESC
                     LIMIT 1",
                )
                .and_then(|mut s| {
                    s.query_row(params![change_id.as_slice(), end_off, end_off], |r| {
                        r.get::<_, u64>(0)
                    })
                    .optional()
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "resolve AfterSpanEnd context vertex",
                        err,
                    )
                })?;
            match found {
                Some(start_off) => Ok(VertexAnchor::new(change_id, start_off)),
                None => Err(PatchError::new(
                    PatchErrorCode::InvalidRevision,
                    format!("missing vertex ending at ({change_id}, {end_off})"),
                )),
            }
        }
    }
}

fn load_vertices_for_change_ids_cached(
    conn: &Connection,
    change_ids: &BTreeSet<ChangeId>,
    cache: &mut HashMap<ChangeId, Vec<VertexRecord>>,
) -> PatchResult<BTreeMap<VertexAnchor, VertexRecord>> {
    let mut map = BTreeMap::new();
    if change_ids.is_empty() {
        return Ok(map);
    }
    let mut stmt = None;
    for &cid in change_ids {
        let recs = match cache.entry(cid) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let s = match stmt.as_mut() {
                    Some(s) => s,
                    None => stmt.insert(
                        conn.prepare_cached(
                            "SELECT start_off, end_off, chunk_hash, chunk_off
                             FROM vertices
                             WHERE change_id = ?",
                        )
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "prepare vertices load by change_id",
                                err,
                            )
                        })?,
                    ),
                };
                let rows = s
                    .query_map(params![cid.as_slice()], |r| {
                        Ok((
                            r.get::<_, u64>(0)?,
                            r.get::<_, u64>(1)?,
                            row_blob32(r, 2)?,
                            r.get::<_, u64>(3)?,
                        ))
                    })
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "execute vertices load by change_id",
                            err,
                        )
                    })?;
                let mut loaded = Vec::new();
                for row in rows {
                    let (start_off, end_off, hash_arr, chunk_off) = row.map_err(|err| {
                        PatchError::with_source(PatchErrorCode::Storage, "read vertex row", err)
                    })?;
                    let id = VertexId::new(cid, start_off, end_off)?;
                    let chunk = ChunkSlice {
                        chunk_hash: ChunkHash::from_bytes(hash_arr),
                        chunk_off,
                        len: id.len(),
                    };
                    loaded.push(VertexRecord::new(id, chunk)?);
                }
                e.insert(loaded)
            }
        };
        for &rec in recs.iter() {
            map.insert(rec.id.anchor(), rec);
        }
    }
    Ok(map)
}

fn load_vertices_for_change_ids(
    conn: &Connection,
    change_ids: &BTreeSet<ChangeId>,
) -> PatchResult<BTreeMap<VertexAnchor, VertexRecord>> {
    let mut cache = HashMap::new();
    load_vertices_for_change_ids_cached(conn, change_ids, &mut cache)
}

fn collect_edge_change_ids(node: &NodeGraphState, out: &mut BTreeSet<ChangeId>) {
    out.insert(node.node_root.change_id);
    for edge in &node.edges {
        out.insert(edge.from.change_id);
        out.insert(edge.to.change_id);
    }
}

fn load_node_state(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
) -> PatchResult<Option<NodeGraphState>> {
    let Some(channel) = effective_node_channel(conn, st, node_root)? else {
        return Ok(None);
    };
    load_node_state_from_channel(conn, channel, node_root)
}

fn load_node_state_from_channel(
    conn: &Connection,
    channel: ChannelId,
    node_root: VertexAnchor,
) -> PatchResult<Option<NodeGraphState>> {
    let meta = conn
        .prepare_cached(
            "SELECT node_kind, modified_unix_ns
             FROM patchfs_aux_node_meta
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        )
        .and_then(|mut s| {
            s.query_row(
                params![
                    channel.get(),
                    node_root.change_id.as_slice(),
                    node_root.start_off
                ],
                |r| Ok((r.get::<_, u8>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "load node metadata", err)
        })?;
    let Some((kind_raw, modified_unix_ns)) = meta else {
        return Ok(None);
    };
    let kind = NodeKind::from_u8(kind_raw)?;
    let node_end = node_root.paired_node_end()?;

    let mut edges = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT from_change, from_off, to_change, to_off, edge_flag, introduced_by
                 FROM edges
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "prepare load node edges", err)
            })?;
        let rows = stmt
            .query_map(
                params![
                    channel.get(),
                    node_root.change_id.as_slice(),
                    node_root.start_off
                ],
                |r| {
                    Ok((
                        row_blob32(r, 0)?,
                        r.get::<_, u64>(1)?,
                        row_blob32(r, 2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, u8>(4)?,
                        row_blob32(r, 5)?,
                    ))
                },
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "execute load node edges", err)
            })?;
        for row in rows {
            let (fc, fo, tc, to, flags_raw, ib) = row.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read node edge row", err)
            })?;
            edges.insert(EdgeRecord {
                node_root,
                from: VertexAnchor::new(ChangeId::from_bytes(fc), fo),
                to: VertexAnchor::new(ChangeId::from_bytes(tc), to),
                flags: EdgeFlags::from_bits(flags_raw),
                introduced_by: ChangeId::from_bytes(ib),
            });
        }
    }

    let mut touching_changes = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT change_id
                 FROM patchfs_aux_node_touching
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load node touching_changes",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(
                params![
                    channel.get(),
                    node_root.change_id.as_slice(),
                    node_root.start_off
                ],
                |r| row_blob32(r, 0),
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load node touching_changes",
                    err,
                )
            })?;
        for row in rows {
            let arr = row.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read touching change row", err)
            })?;
            touching_changes.insert(ChangeId::from_bytes(arr));
        }
    }

    let mut resolved_conflicts = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT conflict_id, resolved_by
                 FROM patchfs_aux_resolved_conflicts
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load node resolved conflicts",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(
                params![
                    channel.get(),
                    node_root.change_id.as_slice(),
                    node_root.start_off
                ],
                |r| Ok((r.get::<_, u64>(0)?, row_blob32(r, 1)?)),
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load node resolved conflicts",
                    err,
                )
            })?;
        for row in rows {
            let (cid, by_arr) = row.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read resolved conflict row", err)
            })?;
            resolved_conflicts.insert(cid, ChangeId::from_bytes(by_arr));
        }
    }

    Ok(Some(NodeGraphState {
        node_root,
        node_end,
        kind,
        edges,
        resolved_conflicts,
        modified_unix_ns,
        touching_changes,
    }))
}

struct StagedNode {
    node: NodeGraphState,
    persisted_edges: BTreeSet<EdgeRecord>,
    preloaded_vertices: Option<BTreeMap<VertexAnchor, VertexRecord>>,
    is_new: bool,
    new_touching: Vec<ChangeId>,
    new_resolved: Vec<(u64, ChangeId)>,
    dirty: bool,
}

#[derive(Default)]
struct TxNodeCache {
    entries: BTreeMap<VertexAnchor, StagedNode>,
}

impl TxNodeCache {
    fn seed_from_hot(&mut self, entry: &CachedNodeEntry, applied_splits: &[SplitApplied]) {
        let root = entry.node.node_root;
        if self.entries.contains_key(&root) {
            return;
        }
        let mut node = entry.node.clone();
        let mut vertices = entry.vertices.clone();
        for sp in applied_splits {
            node.propagate_vertex_split(sp.old_anchor, sp.right.id.anchor(), sp.owner_change);
            if vertices.contains_key(&sp.old_anchor) {
                vertices.insert(sp.left.id.anchor(), sp.left);
                vertices.insert(sp.right.id.anchor(), sp.right);
            }
        }
        let persisted_edges = node.edges.clone();
        self.entries.insert(
            root,
            StagedNode {
                node,
                persisted_edges,
                preloaded_vertices: Some(vertices),
                is_new: false,
                new_touching: Vec::new(),
                new_resolved: Vec::new(),
                dirty: false,
            },
        );
    }

    fn load(
        &mut self,
        conn: &Connection,
        st: ChannelStorage,
        root: VertexAnchor,
    ) -> PatchResult<Option<&mut StagedNode>> {
        if let std::collections::btree_map::Entry::Vacant(e) = self.entries.entry(root) {
            if st.is_overlay() {
                match node_overlay_state(conn, st.overlay, root)? {
                    Some(true) => return Ok(None),
                    Some(false) => {
                        let Some(node) = load_node_state_from_channel(conn, st.overlay, root)?
                        else {
                            return Ok(None);
                        };
                        let persisted_edges = node.edges.clone();
                        e.insert(StagedNode {
                            node,
                            persisted_edges,
                            preloaded_vertices: None,
                            is_new: false,
                            new_touching: Vec::new(),
                            new_resolved: Vec::new(),
                            dirty: false,
                        });
                    }
                    None => {
                        // Inherited from immutable base: stage as `is_new` so flushing
                        // materializes ONLY this single touched node into `st.overlay`.
                        let Some(node) = load_node_state_from_channel(conn, st.base, root)? else {
                            return Ok(None);
                        };
                        let new_touching: Vec<ChangeId> =
                            node.touching_changes.iter().copied().collect();
                        let new_resolved: Vec<(u64, ChangeId)> = node
                            .resolved_conflicts
                            .iter()
                            .map(|(&k, &v)| (k, v))
                            .collect();
                        e.insert(StagedNode {
                            node,
                            persisted_edges: BTreeSet::new(),
                            preloaded_vertices: None,
                            is_new: true,
                            new_touching,
                            new_resolved,
                            dirty: false,
                        });
                    }
                }
            } else {
                let Some(node) = load_node_state_from_channel(conn, st.base, root)? else {
                    return Ok(None);
                };
                let persisted_edges = node.edges.clone();
                e.insert(StagedNode {
                    node,
                    persisted_edges,
                    preloaded_vertices: None,
                    is_new: false,
                    new_touching: Vec::new(),
                    new_resolved: Vec::new(),
                    dirty: false,
                });
            }
        }
        Ok(self.entries.get_mut(&root))
    }

    fn insert_new(
        &mut self,
        node: NodeGraphState,
        preloaded_vertices: Option<BTreeMap<VertexAnchor, VertexRecord>>,
    ) {
        let root = node.node_root;
        let new_touching: Vec<ChangeId> = node.touching_changes.iter().copied().collect();
        let new_resolved: Vec<(u64, ChangeId)> = node
            .resolved_conflicts
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        self.entries.insert(
            root,
            StagedNode {
                node,
                persisted_edges: BTreeSet::new(),
                preloaded_vertices,
                is_new: true,
                new_touching,
                new_resolved,
                dirty: true,
            },
        );
    }

    fn insert_resurrected(&mut self, node: NodeGraphState) {
        let root = node.node_root;
        let new_touching: Vec<ChangeId> = node.touching_changes.iter().copied().collect();
        let new_resolved: Vec<(u64, ChangeId)> = node
            .resolved_conflicts
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        self.entries.insert(
            root,
            StagedNode {
                node,
                persisted_edges: BTreeSet::new(),
                preloaded_vertices: None,
                is_new: true,
                new_touching,
                new_resolved,
                dirty: true,
            },
        );
    }

    fn flush_one(
        &mut self,
        conn: &Connection,
        st: ChannelStorage,
        root: VertexAnchor,
        content_digest: [u8; 32],
        final_flush: bool,
    ) -> PatchResult<()> {
        if let Some(staged) = self.entries.get_mut(&root) {
            let was_new = staged.is_new;
            save_node_state_diff(
                conn,
                st.overlay,
                &staged.node,
                if was_new {
                    None
                } else {
                    Some(&staged.persisted_edges)
                },
                was_new,
                Some(&staged.new_touching),
                Some(&staged.new_resolved),
                content_digest,
            )?;
            if st.is_overlay() && was_new {
                mark_node_overlay(conn, st.overlay, root, false)?;
            }
            if !final_flush {
                staged.persisted_edges = staged.node.edges.clone();
            }
            staged.is_new = false;
            staged.new_touching.clear();
            staged.new_resolved.clear();
            staged.dirty = false;
        }
        Ok(())
    }

    fn flush_remaining_dirty(&mut self, conn: &Connection, st: ChannelStorage) -> PatchResult<()> {
        let dirty_roots: Vec<VertexAnchor> = self
            .entries
            .iter()
            .filter_map(|(&root, s)| if s.dirty { Some(root) } else { None })
            .collect();
        for root in dirty_roots {
            self.flush_one(conn, st, root, [0u8; 32], false)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn save_node_state_diff(
    conn: &Connection,
    channel: ChannelId,
    node: &NodeGraphState,
    previous_edges: Option<&BTreeSet<EdgeRecord>>,
    is_new_node: bool,
    new_touching_only: Option<&[ChangeId]>,
    new_resolved_only: Option<&[(u64, ChangeId)]>,
    content_digest: [u8; 32],
) -> PatchResult<()> {
    if is_new_node {
        conn.prepare_cached(
            "INSERT INTO patchfs_aux_node_meta (
                channel_id, node_root_change, node_root_off, node_kind, modified_unix_ns, content_digest
             ) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .and_then(|mut s| {
            s.execute(params![
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
                node.kind as u8,
                node.modified_unix_ns,
                content_digest.as_slice(),
            ])
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "insert patchfs_aux_node_meta", err)
        })?;
    } else if previous_edges.is_some() {
        conn.prepare_cached(
            "UPDATE patchfs_aux_node_meta
             SET node_kind = ?, modified_unix_ns = ?, content_digest = ?
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        )
        .and_then(|mut s| {
            s.execute(params![
                node.kind as u8,
                node.modified_unix_ns,
                content_digest.as_slice(),
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "update patchfs_aux_node_meta", err)
        })?;
    } else {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO patchfs_aux_node_meta (
                channel_id, node_root_change, node_root_off, node_kind, modified_unix_ns, content_digest
             ) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .and_then(|mut s| {
            s.execute(params![
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
                node.kind as u8,
                node.modified_unix_ns,
                content_digest.as_slice(),
            ])
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "upsert patchfs_aux_node_meta", err)
        })?;
    }

    if is_new_node {
        // Brand-new node: no prior edges to delete; use DuckDB Appender for bulk batches.
        if node.edges.len() >= 16 {
            let mut app = conn.appender("edges").map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "open DuckDB Appender for edges",
                    err,
                )
            })?;
            for edge in &node.edges {
                app.append_row(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "append node edge", err)
                })?;
            }
            app.flush().map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "flush DuckDB edges Appender", err)
            })?;
        } else if !node.edges.is_empty() {
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO edges (
                        channel_id, node_root_change, node_root_off,
                        from_change, from_off, to_change, to_off,
                        edge_flag, introduced_by
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare insert node edge",
                        err,
                    )
                })?;
            for edge in &node.edges {
                stmt.execute(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "insert node edge", err)
                })?;
            }
        }
    } else if let Some(prev) = previous_edges {
        // Incremental delta persistence: delete ONLY removed edges and insert ONLY added edges!
        let mut del_stmt = None;
        for edge in prev.difference(&node.edges) {
            let stmt = match del_stmt.as_mut() {
                Some(s) => s,
                None => del_stmt.insert(
                    conn.prepare_cached(
                        "DELETE FROM edges
                         WHERE channel_id = ?
                           AND node_root_change = ?
                           AND node_root_off = ?
                           AND from_change = ?
                           AND from_off = ?
                           AND to_change = ?
                           AND to_off = ?
                           AND edge_flag = ?
                           AND introduced_by = ?",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare delta delete node edge",
                            err,
                        )
                    })?,
                ),
            };
            stmt.execute(params![
                channel.get(),
                edge.node_root.change_id.as_slice(),
                edge.node_root.start_off,
                edge.from.change_id.as_slice(),
                edge.from.start_off,
                edge.to.change_id.as_slice(),
                edge.to.start_off,
                edge.flags.bits(),
                edge.introduced_by.as_slice(),
            ])
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "delta delete node edge", err)
            })?;
        }
        drop(del_stmt);

        let added: Vec<&EdgeRecord> = node.edges.difference(prev).collect();
        if added.len() == 3 {
            let (e0, e1, e2) = (added[0], added[1], added[2]);
            conn.prepare_cached(
                "INSERT INTO edges (
                    channel_id, node_root_change, node_root_off,
                    from_change, from_off, to_change, to_off,
                    edge_flag, introduced_by
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    channel.get(),
                    e0.node_root.change_id.as_slice(),
                    e0.node_root.start_off,
                    e0.from.change_id.as_slice(),
                    e0.from.start_off,
                    e0.to.change_id.as_slice(),
                    e0.to.start_off,
                    e0.flags.bits(),
                    e0.introduced_by.as_slice(),
                    channel.get(),
                    e1.node_root.change_id.as_slice(),
                    e1.node_root.start_off,
                    e1.from.change_id.as_slice(),
                    e1.from.start_off,
                    e1.to.change_id.as_slice(),
                    e1.to.start_off,
                    e1.flags.bits(),
                    e1.introduced_by.as_slice(),
                    channel.get(),
                    e2.node_root.change_id.as_slice(),
                    e2.node_root.start_off,
                    e2.from.change_id.as_slice(),
                    e2.from.start_off,
                    e2.to.change_id.as_slice(),
                    e2.to.start_off,
                    e2.flags.bits(),
                    e2.introduced_by.as_slice(),
                ])
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "delta batch insert 3 edges", err)
            })?;
        } else if added.len() >= 16 {
            let mut app = conn.appender("edges").map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "open DuckDB Appender for delta edges",
                    err,
                )
            })?;
            for edge in added {
                app.append_row(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "append delta edge", err)
                })?;
            }
            app.flush().map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "flush DuckDB Appender for delta edges",
                    err,
                )
            })?;
        } else if !added.is_empty() {
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO edges (
                        channel_id, node_root_change, node_root_off,
                        from_change, from_off, to_change, to_off,
                        edge_flag, introduced_by
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare delta insert node edge",
                        err,
                    )
                })?;
            for edge in added {
                stmt.execute(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "delta insert node edge", err)
                })?;
            }
        }
    } else {
        conn.prepare_cached(
            "DELETE FROM edges
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        )
        .and_then(|mut s| {
            s.execute(params![
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "clear node edges for rewrite", err)
        })?;

        if node.edges.len() >= 16 {
            let mut app = conn.appender("edges").map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "open DuckDB Appender for edges rewrite",
                    err,
                )
            })?;
            for edge in &node.edges {
                app.append_row(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "append node edge on rewrite",
                        err,
                    )
                })?;
            }
            app.flush().map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "flush DuckDB edges Appender on rewrite",
                    err,
                )
            })?;
        } else if !node.edges.is_empty() {
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO edges (
                        channel_id, node_root_change, node_root_off,
                        from_change, from_off, to_change, to_off,
                        edge_flag, introduced_by
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare insert node edge",
                        err,
                    )
                })?;
            for edge in &node.edges {
                stmt.execute(params![
                    channel.get(),
                    edge.node_root.change_id.as_slice(),
                    edge.node_root.start_off,
                    edge.from.change_id.as_slice(),
                    edge.from.start_off,
                    edge.to.change_id.as_slice(),
                    edge.to.start_off,
                    edge.flags.bits(),
                    edge.introduced_by.as_slice(),
                ])
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "insert node edge", err)
                })?;
            }
        }
    }

    if new_touching_only.is_none() && !is_new_node {
        conn.prepare_cached(
            "DELETE FROM patchfs_aux_node_touching
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        )
        .and_then(|mut s| {
            s.execute(params![
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "delete obsolete touching changes on full node rewrite",
                err,
            )
        })?;
    }

    let touching_iter_needed = match new_touching_only {
        Some(list) => !list.is_empty(),
        None => !node.touching_changes.is_empty(),
    };
    if touching_iter_needed {
        match new_touching_only {
            Some(list) => {
                let mut stmt = conn
                    .prepare_cached(
                        "INSERT OR IGNORE INTO patchfs_aux_node_touching (
                            channel_id, node_root_change, node_root_off, change_id
                         ) VALUES (?, ?, ?, ?)",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare insert new touching change",
                            err,
                        )
                    })?;
                for cid in list {
                    stmt.execute(params![
                        channel.get(),
                        node.node_root.change_id.as_slice(),
                        node.node_root.start_off,
                        cid.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert touching change",
                            err,
                        )
                    })?;
                }
            }
            None => {
                let mut stmt = conn
                    .prepare_cached(
                        "INSERT OR IGNORE INTO patchfs_aux_node_touching (
                            channel_id, node_root_change, node_root_off, change_id
                         ) VALUES (?, ?, ?, ?)",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare insert touching change",
                            err,
                        )
                    })?;
                for cid in &node.touching_changes {
                    stmt.execute(params![
                        channel.get(),
                        node.node_root.change_id.as_slice(),
                        node.node_root.start_off,
                        cid.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert touching change",
                            err,
                        )
                    })?;
                }
            }
        }
    }

    if new_resolved_only.is_none() && !is_new_node {
        conn.prepare_cached(
            "DELETE FROM patchfs_aux_resolved_conflicts
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        )
        .and_then(|mut s| {
            s.execute(params![
                channel.get(),
                node.node_root.change_id.as_slice(),
                node.node_root.start_off,
            ])
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "delete obsolete resolved conflicts on full node rewrite",
                err,
            )
        })?;
    }

    let resolved_iter_needed = match new_resolved_only {
        Some(list) => !list.is_empty(),
        None => !node.resolved_conflicts.is_empty(),
    };
    if resolved_iter_needed {
        let mut stmt = conn
            .prepare_cached(
                "INSERT OR REPLACE INTO patchfs_aux_resolved_conflicts (
                    channel_id, node_root_change, node_root_off, conflict_id, resolved_by
                 ) VALUES (?, ?, ?, ?, ?)",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare insert resolved conflict",
                    err,
                )
            })?;
        match new_resolved_only {
            Some(list) => {
                for &(cid, by) in list {
                    stmt.execute(params![
                        channel.get(),
                        node.node_root.change_id.as_slice(),
                        node.node_root.start_off,
                        cid,
                        by.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert resolved conflict",
                            err,
                        )
                    })?;
                }
            }
            None => {
                for (&cid, &by) in &node.resolved_conflicts {
                    stmt.execute(params![
                        channel.get(),
                        node.node_root.change_id.as_slice(),
                        node.node_root.start_off,
                        cid,
                        by.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert resolved conflict",
                            err,
                        )
                    })?;
                }
            }
        }
    }

    Ok(())
}

fn save_node_state(
    conn: &Connection,
    st: ChannelStorage,
    node: &NodeGraphState,
    content_digest: [u8; 32],
) -> PatchResult<()> {
    let is_new_in_ov =
        st.is_overlay() && node_overlay_state(conn, st.overlay, node.node_root)? != Some(false);
    save_node_state_diff(
        conn,
        st.overlay,
        node,
        None,
        is_new_in_ov,
        None,
        None,
        content_digest,
    )?;
    if st.is_overlay() {
        mark_node_overlay(conn, st.overlay, node.node_root, false)?;
    }
    Ok(())
}

fn delete_live_node(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
    drop_aux_history: bool,
) -> PatchResult<()> {
    let ch = st.overlay.get();
    let rc = node_root.change_id.as_slice();
    let ro = node_root.start_off;
    conn.execute(
        "DELETE FROM edges WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "delete live node edges", err)
    })?;
    conn.execute(
        "DELETE FROM patchfs_aux_node_meta WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "delete live node meta", err)
    })?;
    if drop_aux_history {
        conn.execute(
            "DELETE FROM patchfs_aux_node_touching WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            params![ch, rc, ro],
        )
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "delete live node touching", err)
        })?;
        conn.execute(
            "DELETE FROM patchfs_aux_resolved_conflicts WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            params![ch, rc, ro],
        )
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "delete live node resolved", err)
        })?;
    }
    if st.is_overlay() {
        mark_node_overlay(conn, st.overlay, node_root, true)?;
    }
    Ok(())
}

fn move_live_node_to_deleted(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
    deleter: ChangeId,
    node: &NodeGraphState,
) -> PatchResult<()> {
    let dst_ch = st.overlay.get();
    let src_ch = effective_node_channel(conn, st, node.node_root)?
        .unwrap_or(st.overlay)
        .get();
    let rc = node.node_root.change_id.as_slice();
    let ro = node.node_root.start_off;
    conn.execute(
        "INSERT OR REPLACE INTO patchfs_aux_deleted_nodes (
            channel_id, node_root_change, node_root_off,
            path_bytes, deleter_change, node_kind, modified_unix_ns
         ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![
            dst_ch,
            rc,
            ro,
            path_bytes,
            deleter.as_slice(),
            node.kind as u8,
            node.modified_unix_ns,
        ],
    )
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "archive deleted node metadata",
            err,
        )
    })?;
    conn.execute(
        "DELETE FROM patchfs_aux_deleted_node_edges
         WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![dst_ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "clear prior deleted node edges",
            err,
        )
    })?;
    conn.execute(
        "INSERT INTO patchfs_aux_deleted_node_edges (
            channel_id, node_root_change, node_root_off,
            from_change, from_off, to_change, to_off,
            edge_flag, introduced_by
         )
         SELECT
            ?, node_root_change, node_root_off,
            from_change, from_off, to_change, to_off,
            edge_flag, introduced_by
         FROM edges
         WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![dst_ch, src_ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "archive deleted node edges", err)
    })?;
    if st.is_overlay() && src_ch != dst_ch {
        // Preserve historical touching_changes and resolved_conflicts inside `dst_ch`.
        conn.execute(
            "INSERT OR IGNORE INTO patchfs_aux_node_touching (channel_id, node_root_change, node_root_off, change_id)
             SELECT ?, node_root_change, node_root_off, change_id
             FROM patchfs_aux_node_touching
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            params![dst_ch, src_ch, rc, ro],
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "archive touching_changes into overlay on delete",
                err,
            )
        })?;
        conn.execute(
            "INSERT OR IGNORE INTO patchfs_aux_resolved_conflicts (channel_id, node_root_change, node_root_off, conflict_id, resolved_by)
             SELECT ?, node_root_change, node_root_off, conflict_id, resolved_by
             FROM patchfs_aux_resolved_conflicts
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            params![dst_ch, src_ch, rc, ro],
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "archive resolved_conflicts into overlay on delete",
                err,
            )
        })?;
    }
    delete_live_node(conn, st, node.node_root, false)
}

fn load_deleted_node(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
) -> PatchResult<Option<(BytePath, ChangeId, NodeGraphState)>> {
    if st.is_overlay() {
        match node_overlay_state(conn, st.overlay, node_root)? {
            Some(false) => return Ok(None), // resurrected/live in overlay
            Some(true) => {
                if let Some(res) = load_deleted_node_from_channel(conn, st.overlay, node_root)? {
                    return Ok(Some(res));
                }
                return load_deleted_node_from_channel(conn, st.base, node_root);
            }
            None => return load_deleted_node_from_channel(conn, st.base, node_root),
        }
    }
    load_deleted_node_from_channel(conn, st.base, node_root)
}

fn load_deleted_node_from_channel(
    conn: &Connection,
    channel: ChannelId,
    node_root: VertexAnchor,
) -> PatchResult<Option<(BytePath, ChangeId, NodeGraphState)>> {
    let ch = channel.get();
    let rc = node_root.change_id.as_slice();
    let ro = node_root.start_off;
    let row = conn
        .query_row(
            "SELECT path_bytes, deleter_change, node_kind, modified_unix_ns
             FROM patchfs_aux_deleted_nodes
             WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            params![ch, rc, ro],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "lookup deleted node", err)
        })?;
    let Some((path_raw, del_raw, kind_raw, modified_unix_ns)) = row else {
        return Ok(None);
    };
    let path = decode_byte_path(&path_raw)?;
    let deleter = ChangeId::try_from_slice(&del_raw)?;
    let kind = NodeKind::from_u8(kind_raw)?;
    let node_end = node_root.paired_node_end()?;

    let mut edges = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT from_change, from_off, to_change, to_off, edge_flag, introduced_by
                 FROM patchfs_aux_deleted_node_edges
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load deleted node edges",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![ch, rc, ro], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, u8>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load deleted node edges",
                    err,
                )
            })?;
        for r in rows {
            let (fc, fo, tc, to, flags_raw, ib) = r.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read deleted node edge", err)
            })?;
            edges.insert(EdgeRecord {
                node_root,
                from: VertexAnchor::new(ChangeId::try_from_slice(&fc)?, fo),
                to: VertexAnchor::new(ChangeId::try_from_slice(&tc)?, to),
                flags: EdgeFlags::from_bits(flags_raw),
                introduced_by: ChangeId::try_from_slice(&ib)?,
            });
        }
    }

    let mut touching_changes = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT change_id FROM patchfs_aux_node_touching
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load deleted node touching",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![ch, rc, ro], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load deleted node touching",
                    err,
                )
            })?;
        for r in rows {
            let raw = r.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read deleted node touching", err)
            })?;
            touching_changes.insert(ChangeId::try_from_slice(&raw)?);
        }
    }

    let mut resolved_conflicts = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT conflict_id, resolved_by FROM patchfs_aux_resolved_conflicts
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load deleted node resolved",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![ch, rc, ro], |r| {
                Ok((r.get::<_, u64>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load deleted node resolved",
                    err,
                )
            })?;
        for r in rows {
            let (cid, by_raw) = r.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read deleted node resolved", err)
            })?;
            resolved_conflicts.insert(cid, ChangeId::try_from_slice(&by_raw)?);
        }
    }

    Ok(Some((
        path,
        deleter,
        NodeGraphState {
            node_root,
            node_end,
            kind,
            edges,
            resolved_conflicts,
            modified_unix_ns,
            touching_changes,
        },
    )))
}

fn remove_deleted_node_record(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
) -> PatchResult<()> {
    let ch = st.overlay.get();
    let rc = node_root.change_id.as_slice();
    let ro = node_root.start_off;
    conn.execute(
        "DELETE FROM patchfs_aux_deleted_nodes
         WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "remove deleted node record", err)
    })?;
    conn.execute(
        "DELETE FROM patchfs_aux_deleted_node_edges
         WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
        params![ch, rc, ro],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "remove deleted node edges", err)
    })?;
    Ok(())
}

fn load_tree_divergence(
    conn: &Connection,
    channel: ChannelId,
    path_bytes: &[u8],
) -> PatchResult<Option<TreeDivergenceState>> {
    let mut competing_roots = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT creator_change, comp_root_change, comp_root_off
                 FROM patchfs_aux_tree_div_roots
                 WHERE channel_id = ? AND path_bytes = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load tree divergence roots",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![channel.get(), path_bytes], |r| {
                Ok((row_blob32(r, 0)?, row_blob32(r, 1)?, r.get::<_, u64>(2)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load tree divergence roots",
                    err,
                )
            })?;
        for r in rows {
            let (creator_arr, root_arr, off) = r.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read tree divergence root row",
                    err,
                )
            })?;
            competing_roots.insert(
                ChangeId::from_bytes(creator_arr),
                VertexAnchor::new(ChangeId::from_bytes(root_arr), off),
            );
        }
    }

    let mut concurrent_deletes = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT deleter_change
                 FROM patchfs_aux_tree_div_deletes
                 WHERE channel_id = ? AND path_bytes = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load tree divergence deletes",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![channel.get(), path_bytes], |r| row_blob32(r, 0))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load tree divergence deletes",
                    err,
                )
            })?;
        for r in rows {
            let arr = r.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read tree divergence delete row",
                    err,
                )
            })?;
            concurrent_deletes.insert(ChangeId::from_bytes(arr));
        }
    }

    if competing_roots.is_empty() && concurrent_deletes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(TreeDivergenceState {
            competing_roots,
            concurrent_deletes,
        }))
    }
}

fn save_tree_divergence(
    conn: &Connection,
    channel: ChannelId,
    path_bytes: &[u8],
    div: Option<&TreeDivergenceState>,
) -> PatchResult<()> {
    conn.execute(
        "DELETE FROM patchfs_aux_tree_div_roots WHERE channel_id = ? AND path_bytes = ?",
        params![channel.get(), path_bytes],
    )
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "clear tree divergence roots", err)
    })?;
    conn.execute(
        "DELETE FROM patchfs_aux_tree_div_deletes WHERE channel_id = ? AND path_bytes = ?",
        params![channel.get(), path_bytes],
    )
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "clear tree divergence deletes",
            err,
        )
    })?;
    if let Some(d) = div {
        if !d.competing_roots.is_empty() {
            let mut stmt = conn
                .prepare(
                    "INSERT INTO patchfs_aux_tree_div_roots (
                        channel_id, path_bytes, creator_change, comp_root_change, comp_root_off
                     ) VALUES (?, ?, ?, ?, ?)",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare insert tree divergence root",
                        err,
                    )
                })?;
            for (&creator, &anchor) in &d.competing_roots {
                stmt.execute(params![
                    channel.get(),
                    path_bytes,
                    creator.as_slice(),
                    anchor.change_id.as_slice(),
                    anchor.start_off,
                ])
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "insert tree divergence root",
                        err,
                    )
                })?;
            }
        }
        if !d.concurrent_deletes.is_empty() {
            let mut stmt = conn
                .prepare(
                    "INSERT INTO patchfs_aux_tree_div_deletes (
                        channel_id, path_bytes, deleter_change
                     ) VALUES (?, ?, ?)",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare insert tree divergence delete",
                        err,
                    )
                })?;
            for &del in &d.concurrent_deletes {
                stmt.execute(params![channel.get(), path_bytes, del.as_slice()])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert tree divergence delete",
                            err,
                        )
                    })?;
            }
        }
    }
    Ok(())
}

fn load_resolved_tree_conflicts(
    conn: &Connection,
    channel: ChannelId,
) -> PatchResult<BTreeMap<u64, ChangeId>> {
    let mut map = BTreeMap::new();
    let mut stmt = conn
        .prepare_cached(
            "SELECT conflict_id, resolved_by
             FROM patchfs_aux_resolved_tree_conflicts
             WHERE channel_id = ?",
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare load resolved tree conflicts",
                err,
            )
        })?;
    let rows = stmt
        .query_map(params![channel.get()], |r| {
            Ok((r.get::<_, u64>(0)?, row_blob32(r, 1)?))
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute load resolved tree conflicts",
                err,
            )
        })?;
    for r in rows {
        let (cid, by_arr) = r.map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read resolved tree conflict row",
                err,
            )
        })?;
        map.insert(cid, ChangeId::from_bytes(by_arr));
    }
    Ok(map)
}

fn stat_tree_index_row(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
) -> PatchResult<Option<RawTreeIndexRow>> {
    let target_ch = if st.is_overlay() {
        match path_overlay_state(conn, st.overlay, path_bytes)? {
            Some(true) => return Ok(None),
            Some(false) => st.overlay,
            None => st.base,
        }
    } else {
        st.base
    };
    conn.prepare_cached(
        "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                latest_change, modified_unix_ns, has_conflicts
         FROM tree_index
         WHERE channel_id = ? AND path_bytes = ?",
    )
    .and_then(|mut s| {
        s.query_row(
            params![target_ch.get(), path_bytes],
            RawTreeIndexRow::from_duckdb_row,
        )
        .optional()
    })
    .map_err(|err| PatchError::with_source(PatchErrorCode::Storage, "stat_path in tree_index", err))
}

fn delete_tree_index_row(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
) -> PatchResult<()> {
    conn.prepare_cached("DELETE FROM tree_index WHERE channel_id = ? AND path_bytes = ?")
        .and_then(|mut s| s.execute(params![st.overlay.get(), path_bytes]))
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "delete path from tree_index", err)
        })?;
    if st.is_overlay() {
        mark_path_overlay(conn, st.overlay, path_bytes, true)?;
    }
    Ok(())
}

fn lookup_tree_index_root(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
) -> PatchResult<Option<VertexAnchor>> {
    let target_ch = if st.is_overlay() {
        match path_overlay_state(conn, st.overlay, path_bytes)? {
            Some(true) => return Ok(None),
            Some(false) => st.overlay,
            None => st.base,
        }
    } else {
        st.base
    };
    let row = conn
        .prepare_cached(
            "SELECT root_change, root_off
             FROM tree_index
             WHERE channel_id = ? AND path_bytes = ?",
        )
        .and_then(|mut s| {
            s.query_row(params![target_ch.get(), path_bytes], |r| {
                Ok((row_blob32(r, 0)?, r.get::<_, u64>(1)?))
            })
            .optional()
        })
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "lookup tree_index root", err)
        })?;
    match row {
        None => Ok(None),
        Some((rc, ro)) => Ok(Some(VertexAnchor::new(ChangeId::from_bytes(rc), ro))),
    }
}

struct TreeIndexWrite<'a> {
    path: &'a BytePath,
    node_kind: NodeKind,
    root: VertexAnchor,
    byte_length: u64,
    latest_change: ChangeId,
    modified_unix_ns: i64,
    has_conflicts: bool,
}

fn insert_new_tree_index_row(
    conn: &Connection,
    st: ChannelStorage,
    row: TreeIndexWrite<'_>,
    object_uuid: Uuid,
) -> PatchResult<()> {
    let path_bytes = encode_byte_path(row.path);
    let parent_bytes = encode_byte_path(&parent_byte_path(row.path));
    conn.prepare_cached(
        "INSERT OR REPLACE INTO tree_index (
            channel_id, path_bytes, parent_path_bytes, node_kind,
            root_change, root_off, byte_length, latest_change,
            modified_unix_ns, has_conflicts, object_uuid
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            st.overlay.get(),
            path_bytes.as_slice(),
            parent_bytes.as_slice(),
            row.node_kind as u8,
            row.root.change_id.as_slice(),
            row.root.start_off,
            row.byte_length,
            row.latest_change.as_slice(),
            row.modified_unix_ns,
            row.has_conflicts,
            object_uuid,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "insert tree_index row", err)
    })?;
    if st.is_overlay() {
        mark_path_overlay(conn, st.overlay, &path_bytes, false)?;
    }
    Ok(())
}

fn update_existing_tree_index_row(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
    row: TreeIndexWrite<'_>,
) -> PatchResult<()> {
    if st.is_overlay() {
        return upsert_tree_index_row(conn, st, row);
    }
    conn.prepare_cached(
        "UPDATE tree_index
         SET node_kind = ?,
             root_change = ?,
             root_off = ?,
             byte_length = ?,
             latest_change = ?,
             modified_unix_ns = ?,
             has_conflicts = ?
         WHERE channel_id = ? AND path_bytes = ?",
    )
    .and_then(|mut s| {
        s.execute(params![
            row.node_kind as u8,
            row.root.change_id.as_slice(),
            row.root.start_off,
            row.byte_length,
            row.latest_change.as_slice(),
            row.modified_unix_ns,
            row.has_conflicts,
            st.overlay.get(),
            path_bytes,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "update tree_index row", err)
    })?;
    Ok(())
}

fn upsert_tree_index_row(
    conn: &Connection,
    st: ChannelStorage,
    row: TreeIndexWrite<'_>,
) -> PatchResult<()> {
    let path_bytes = encode_byte_path(row.path);
    let parent_bytes = encode_byte_path(&parent_byte_path(row.path));
    conn.prepare_cached(
        "INSERT OR REPLACE INTO tree_index (
            channel_id, path_bytes, parent_path_bytes, node_kind,
            root_change, root_off, byte_length, latest_change,
            modified_unix_ns, has_conflicts
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .and_then(|mut s| {
        s.execute(params![
            st.overlay.get(),
            path_bytes.as_slice(),
            parent_bytes.as_slice(),
            row.node_kind as u8,
            row.root.change_id.as_slice(),
            row.root.start_off,
            row.byte_length,
            row.latest_change.as_slice(),
            row.modified_unix_ns,
            row.has_conflicts,
        ])
    })
    .map_err(|err| {
        PatchError::with_source(PatchErrorCode::Storage, "upsert tree_index row", err)
    })?;
    if st.is_overlay() {
        mark_path_overlay(conn, st.overlay, &path_bytes, false)?;
    }
    Ok(())
}

fn load_dir_descendants_sql(
    conn: &Connection,
    st: ChannelStorage,
    dir_key: &[u8],
) -> PatchResult<Vec<(Vec<u8>, BytePath, VertexAnchor)>> {
    let sql = if st.is_overlay() {
        "SELECT path_bytes, root_change, root_off
         FROM (
             SELECT path_bytes, root_change, root_off
             FROM tree_index tb
             WHERE tb.channel_id = ?
               AND NOT EXISTS (
                   SELECT 1 FROM patchfs_aux_path_overlay o
                   WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
               )
             UNION ALL
             SELECT path_bytes, root_change, root_off
             FROM tree_index tov
             WHERE tov.channel_id = ?
         ) t
         WHERE octet_length(path_bytes) > octet_length(?)
           AND path_bytes[1 : octet_length(?) + 1] = (? || '/'::BLOB)
         ORDER BY path_bytes ASC"
    } else {
        "SELECT path_bytes, root_change, root_off
         FROM tree_index
         WHERE channel_id = ?
           AND octet_length(path_bytes) > octet_length(?)
           AND path_bytes[1 : octet_length(?) + 1] = (? || '/'::BLOB)
         ORDER BY path_bytes ASC"
    };
    let mut stmt = conn.prepare(sql).map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "prepare directory descendants query for MovePath",
            err,
        )
    })?;
    let collected: Vec<(Vec<u8>, Vec<u8>, u64)> = if st.is_overlay() {
        stmt.query_map(
            params![
                st.base.get(),
                st.overlay.get(),
                st.overlay.get(),
                dir_key,
                dir_key,
                dir_key
            ],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            },
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute overlay directory descendants query for MovePath",
                err,
            )
        })?
        .collect::<duckdb::Result<Vec<_>>>()
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read descendant row for MovePath",
                err,
            )
        })?
    } else {
        stmt.query_map(params![st.base.get(), dir_key, dir_key, dir_key], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, u64>(2)?,
            ))
        })
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute directory descendants query for MovePath",
                err,
            )
        })?
        .collect::<duckdb::Result<Vec<_>>>()
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read descendant row for MovePath",
                err,
            )
        })?
    };
    let mut descendants = Vec::new();
    for (pb, rc, ro) in collected {
        let dp = decode_byte_path(&pb)?;
        descendants.push((
            pb,
            dp,
            VertexAnchor::new(ChangeId::try_from_slice(&rc)?, ro),
        ));
    }
    Ok(descendants)
}

fn locate_node_path_sql(
    conn: &Connection,
    st: ChannelStorage,
    node_root: VertexAnchor,
) -> PatchResult<Option<(Vec<u8>, VertexAnchor)>> {
    let direct: Option<Vec<u8>> = if st.is_overlay() {
        conn.query_row(
            "SELECT path_bytes FROM (
                 SELECT path_bytes, root_change, root_off FROM tree_index tb
                 WHERE tb.channel_id = ?
                   AND NOT EXISTS (
                       SELECT 1 FROM patchfs_aux_path_overlay o
                       WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                   )
                 UNION ALL
                 SELECT path_bytes, root_change, root_off FROM tree_index tov
                 WHERE tov.channel_id = ?
             ) t
             WHERE root_change = ? AND root_off = ?
             LIMIT 1",
            params![
                st.base.get(),
                st.overlay.get(),
                st.overlay.get(),
                node_root.change_id.as_slice(),
                node_root.start_off,
            ],
            |r| r.get(0),
        )
    } else {
        conn.query_row(
            "SELECT path_bytes FROM tree_index
             WHERE channel_id = ? AND root_change = ? AND root_off = ?
             LIMIT 1",
            params![
                st.base.get(),
                node_root.change_id.as_slice(),
                node_root.start_off,
            ],
            |r| r.get(0),
        )
    }
    .optional()
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "locate active node path in tree_index",
            err,
        )
    })?;
    if let Some(pb) = direct {
        return Ok(Some((pb, node_root)));
    }
    let competing_pb: Option<Vec<u8>> = conn
        .query_row(
            "SELECT path_bytes FROM patchfs_aux_tree_div_roots
             WHERE channel_id = ? AND comp_root_change = ? AND comp_root_off = ?
             ORDER BY path_bytes ASC
             LIMIT 1",
            params![
                st.overlay.get(),
                node_root.change_id.as_slice(),
                node_root.start_off,
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "locate competing node path in patchfs_aux_tree_div_roots",
                err,
            )
        })?;
    if let Some(pb) = competing_pb
        && let Some(active_root) = lookup_tree_index_root(conn, st, &pb)?
    {
        return Ok(Some((pb, active_root)));
    }
    Ok(None)
}

fn touch_dir_descendants_sql(
    conn: &Connection,
    st: ChannelStorage,
    dir_key: &[u8],
    change: &ChangeRecord,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) -> PatchResult<()> {
    let descendants = load_dir_descendants_sql(conn, st, dir_key)?;
    for (desc_key, _, desc_root) in descendants {
        if let Some(mut desc_node) = load_node_state(conn, st, desc_root)? {
            desc_node.touching_changes.insert(change.id);
            desc_node.modified_unix_ns = desc_node.modified_unix_ns.max(change.timestamp_unix_ns);
            save_node_state(conn, st, &desc_node, [0u8; 32])?;
        }
        touched_paths.insert(desc_key);
    }
    Ok(())
}

fn relocate_dir_descendants_sql(
    conn: &Connection,
    st: ChannelStorage,
    old_prefix: &BytePath,
    new_prefix: &BytePath,
    descendants: Vec<(Vec<u8>, BytePath, VertexAnchor)>,
    change: &ChangeRecord,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) -> PatchResult<()> {
    for (desc_key, desc_path, desc_root) in descendants {
        let new_desc_path = rebase_byte_path(&desc_path, old_prefix, new_prefix)?;
        let new_desc_key = encode_byte_path(&new_desc_path);
        let desc_deletes =
            detach_node_from_path_sql(conn, st, &desc_key, &desc_path, desc_root, touched_paths)?;
        if let Some(mut desc_node) = load_node_state(conn, st, desc_root)? {
            desc_node.touching_changes.insert(change.id);
            desc_node.modified_unix_ns = desc_node.modified_unix_ns.max(change.timestamp_unix_ns);
            save_node_state(conn, st, &desc_node, [0u8; 32])?;
            place_node_at_path_sql(
                conn,
                st,
                &new_desc_key,
                &new_desc_path,
                desc_root,
                &desc_node,
            )?;
            if !desc_deletes.is_empty() {
                let mut div =
                    load_tree_divergence(conn, st.overlay, &new_desc_key)?.unwrap_or_default();
                div.concurrent_deletes.extend(desc_deletes);
                save_tree_divergence(conn, st.overlay, &new_desc_key, Some(&div))?;
            }
            touched_paths.insert(new_desc_key);
        }
    }
    Ok(())
}

fn place_node_at_path_sql(
    conn: &Connection,
    st: ChannelStorage,
    to_key: &[u8],
    to_path: &BytePath,
    node_root: VertexAnchor,
    node: &NodeGraphState,
) -> PatchResult<()> {
    if let Some(existing_root) = lookup_tree_index_root(conn, st, to_key)? {
        if existing_root != node_root {
            if load_node_state(conn, st, existing_root)?.is_none() {
                return Err(PatchError::new(
                    PatchErrorCode::Corrupt,
                    "existing tree_index anchor missing from DuckDB node_meta",
                ));
            }
            let mut div = load_tree_divergence(conn, st.overlay, to_key)?.unwrap_or_default();
            div.competing_roots
                .entry(existing_root.change_id)
                .or_insert(existing_root);
            div.competing_roots.insert(node_root.change_id, node_root);
            save_tree_divergence(conn, st.overlay, to_key, Some(&div))?;
            if let Some((_, &winner_root)) = div.competing_roots.iter().next() {
                let winner = load_node_state(conn, st, winner_root)?.ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Corrupt, "missing winning divergence root")
                })?;
                upsert_tree_index_row(
                    conn,
                    st,
                    TreeIndexWrite {
                        path: to_path,
                        node_kind: winner.kind,
                        root: winner_root,
                        byte_length: 0,
                        latest_change: winner.deterministic_latest_change(),
                        modified_unix_ns: winner.modified_unix_ns,
                        has_conflicts: true,
                    },
                )?;
            }
        }
    } else {
        upsert_tree_index_row(
            conn,
            st,
            TreeIndexWrite {
                path: to_path,
                node_kind: node.kind,
                root: node_root,
                byte_length: 0,
                latest_change: node.deterministic_latest_change(),
                modified_unix_ns: node.modified_unix_ns,
                has_conflicts: false,
            },
        )?;
    }
    Ok(())
}

fn detach_node_from_path_sql(
    conn: &Connection,
    st: ChannelStorage,
    from_key: &[u8],
    from_path: &BytePath,
    node_root: VertexAnchor,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) -> PatchResult<BTreeSet<ChangeId>> {
    let mut carried_deletes = BTreeSet::new();
    let mut keep_path = false;
    if let Some(mut div) = load_tree_divergence(conn, st.overlay, from_key)? {
        div.competing_roots.retain(|_, r| *r != node_root);
        if let Some((_, &surviving_root)) = div.competing_roots.iter().next() {
            if let Some(surviving_node) = load_node_state(conn, st, surviving_root)? {
                upsert_tree_index_row(
                    conn,
                    st,
                    TreeIndexWrite {
                        path: from_path,
                        node_kind: surviving_node.kind,
                        root: surviving_root,
                        byte_length: 0,
                        latest_change: surviving_node.deterministic_latest_change(),
                        modified_unix_ns: surviving_node.modified_unix_ns,
                        has_conflicts: div.is_active(),
                    },
                )?;
                keep_path = true;
                touched_paths.insert(from_key.to_vec());
            }
            if div.is_active() {
                save_tree_divergence(conn, st.overlay, from_key, Some(&div))?;
            } else {
                save_tree_divergence(conn, st.overlay, from_key, None)?;
            }
        } else {
            carried_deletes = std::mem::take(&mut div.concurrent_deletes);
            save_tree_divergence(conn, st.overlay, from_key, None)?;
        }
    }
    if !keep_path && lookup_tree_index_root(conn, st, from_key)?.is_some_and(|r| r == node_root) {
        delete_tree_index_row(conn, st, from_key)?;
        delete_path_conflicts_sql(conn, st.overlay, from_key)?;
    }
    Ok(carried_deletes)
}

fn encode_conflict_record(
    rec: &ConflictRecord,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
) -> Vec<u8> {
    let path_bytes = encode_byte_path(&rec.path);
    let mut out = Vec::with_capacity(128 + path_bytes.len() + rec.sides.len() * 128);
    out.extend_from_slice(&rec.conflict_id.to_le_bytes());
    out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&path_bytes);
    out.extend_from_slice(rec.node_root.change_id.as_bytes());
    out.extend_from_slice(&rec.node_root.start_off.to_le_bytes());
    out.push(match rec.kind {
        ConflictKind::ConcurrentEdit => 1,
        ConflictKind::OrderCycle => 2,
        ConflictKind::ZombieResurrection => 3,
        ConflictKind::TreeDivergence => 4,
    });
    out.extend_from_slice(&rec.byte_offset.to_le_bytes());
    out.extend_from_slice(&(rec.sides.len() as u32).to_le_bytes());
    for side in &rec.sides {
        out.extend_from_slice(side.change_id.as_bytes());
        out.extend_from_slice(side.vertex.change_id.as_bytes());
        out.extend_from_slice(&side.vertex.start_off.to_le_bytes());
        out.extend_from_slice(&side.vertex.end_off.to_le_bytes());
        out.extend_from_slice(&side.total_bytes.to_le_bytes());
        out.extend_from_slice(&(side.vertices.len() as u32).to_le_bytes());
        for vid in &side.vertices {
            out.extend_from_slice(vid.change_id.as_bytes());
            out.extend_from_slice(&vid.start_off.to_le_bytes());
            out.extend_from_slice(&vid.end_off.to_le_bytes());
            if let Some(vrec) = vertices.get(&vid.anchor()) {
                out.push(1);
                out.extend_from_slice(vrec.chunk.chunk_hash.as_bytes());
                out.extend_from_slice(&vrec.chunk.chunk_off.to_le_bytes());
            } else {
                out.push(0);
            }
        }
    }
    out
}

fn decode_conflict_record(raw: &[u8]) -> PatchResult<(ConflictRecord, Vec<VertexRecord>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> PatchResult<&[u8]> {
        let end = pos.checked_add(n).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Corrupt, "conflict blob offset overflow")
        })?;
        if end > raw.len() {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                "truncated conflict blob",
            ));
        }
        let slice = &raw[*pos..end];
        *pos = end;
        Ok(slice)
    };
    let read_u64 = |pos: &mut usize| -> PatchResult<u64> {
        let b: [u8; 8] = take(pos, 8)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
    };
    let read_u32 = |pos: &mut usize| -> PatchResult<u32> {
        let b: [u8; 4] = take(pos, 4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    };
    let read_32 =
        |pos: &mut usize| -> PatchResult<[u8; 32]> { Ok(take(pos, 32)?.try_into().unwrap()) };

    let conflict_id = read_u64(&mut pos)?;
    let path_len = read_u32(&mut pos)? as usize;
    let path = decode_byte_path(take(&mut pos, path_len)?)?;
    let node_root = VertexAnchor::new(
        ChangeId::from_bytes(read_32(&mut pos)?),
        read_u64(&mut pos)?,
    );
    let kind = match take(&mut pos, 1)?[0] {
        1 => ConflictKind::ConcurrentEdit,
        2 => ConflictKind::OrderCycle,
        3 => ConflictKind::ZombieResurrection,
        4 => ConflictKind::TreeDivergence,
        other => {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("unknown encoded conflict kind {other}"),
            ));
        }
    };
    let byte_offset = read_u64(&mut pos)?;
    let sides_len = read_u32(&mut pos)? as usize;
    let mut sides = Vec::with_capacity(sides_len);
    let mut cached_verts = Vec::new();
    for _ in 0..sides_len {
        let change_id = ChangeId::from_bytes(read_32(&mut pos)?);
        let v_cid = ChangeId::from_bytes(read_32(&mut pos)?);
        let v_start = read_u64(&mut pos)?;
        let v_end = read_u64(&mut pos)?;
        let vertex = VertexId::new(v_cid, v_start, v_end)?;
        let total_bytes = read_u64(&mut pos)?;
        let verts_len = read_u32(&mut pos)? as usize;
        let mut vids = Vec::with_capacity(verts_len);
        for _ in 0..verts_len {
            let cid = ChangeId::from_bytes(read_32(&mut pos)?);
            let s_off = read_u64(&mut pos)?;
            let e_off = read_u64(&mut pos)?;
            let vid = VertexId::new(cid, s_off, e_off)?;
            let has_chunk = take(&mut pos, 1)?[0];
            if has_chunk == 1 {
                let chunk_hash = ChunkHash::from_bytes(read_32(&mut pos)?);
                let chunk_off = read_u64(&mut pos)?;
                let vrec = VertexRecord::new(
                    vid,
                    ChunkSlice {
                        chunk_hash,
                        chunk_off,
                        len: vid.len(),
                    },
                )?;
                cached_verts.push(vrec);
            }
            vids.push(vid);
        }
        sides.push(ConflictSide {
            change_id,
            vertex,
            vertices: vids,
            preview_bytes: Vec::new(),
            total_bytes,
        });
    }
    Ok((
        ConflictRecord {
            conflict_id,
            path,
            node_root,
            kind,
            byte_offset,
            sides,
        },
        cached_verts,
    ))
}

fn delete_path_conflicts_sql(
    conn: &Connection,
    channel: ChannelId,
    path_bytes: &[u8],
) -> PatchResult<()> {
    conn.prepare_cached(
        "DELETE FROM patchfs_aux_conflicts WHERE channel_id = ? AND path_bytes = ?",
    )
    .and_then(|mut s| s.execute(params![channel.get(), path_bytes]))
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "delete materialized path conflicts",
            err,
        )
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_path_conflicts_sql(
    conn: &Connection,
    channel: ChannelId,
    path_bytes: &[u8],
    node_root: VertexAnchor,
    split_epoch: u64,
    tree_conflict: Option<&ConflictRecord>,
    node_conflicts: &[ConflictRecord],
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
) -> PatchResult<()> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO patchfs_aux_conflicts (
                channel_id, path_bytes, node_root_change, node_root_off,
                conflict_id, split_epoch, conflict_blob
             ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare insert materialized conflict",
                err,
            )
        })?;
    for rec in tree_conflict.into_iter().chain(node_conflicts.iter()) {
        let blob = encode_conflict_record(rec, vertices);
        stmt.execute(params![
            channel.get(),
            path_bytes,
            node_root.change_id.as_slice(),
            node_root.start_off,
            rec.conflict_id,
            split_epoch,
            blob.as_slice(),
        ])
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "insert materialized conflict", err)
        })?;
    }
    Ok(())
}

fn channel_has_any_tree_divergence(conn: &Connection, channel: ChannelId) -> PatchResult<bool> {
    let has_roots: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_roots WHERE channel_id = ?)",
        )
        .and_then(|mut s| s.query_row(params![channel.get()], |r| r.get(0)))
        .map_err(|err| {
            PatchError::with_source(PatchErrorCode::Storage, "check channel tree_div_roots", err)
        })?;
    if has_roots {
        return Ok(true);
    }
    conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM patchfs_aux_tree_div_deletes WHERE channel_id = ?)",
    )
    .and_then(|mut s| s.query_row(params![channel.get()], |r| r.get(0)))
    .map_err(|err| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            "check channel tree_div_deletes",
            err,
        )
    })
}

struct SyncedPathInfo {
    has_conflicts: bool,
    content_digest: Option<[u8; 32]>,
    hot_candidate: Option<CachedNodeEntry>,
    stream_head: Option<(Uuid, u64, Vec<VertexRecord>)>,
}

#[allow(clippy::too_many_arguments)]
fn sync_and_materialize_path(
    conn: &Connection,
    st: ChannelStorage,
    path_bytes: &[u8],
    known_active_root: Option<VertexAnchor>,
    resolved_tree_conflicts: &BTreeMap<u64, ChangeId>,
    has_any_tree_div: bool,
    had_prior_conflicts: bool,
    tx_split_epoch: u64,
    capture_hot: bool,
    freshly_inserted: Option<&HashMap<Vec<u8>, (Uuid, u64)>>,
    collect_heads: bool,
    lookup: &DuckDbAncestry<'_>,
    node_cache: &mut TxNodeCache,
    vertex_cache: &mut HashMap<ChangeId, Vec<VertexRecord>>,
) -> PatchResult<SyncedPathInfo> {
    let active_root = match known_active_root {
        Some(r) => r,
        None => match lookup_tree_index_root(conn, st, path_bytes)? {
            Some(r) => r,
            None => {
                if had_prior_conflicts {
                    delete_path_conflicts_sql(conn, st.overlay, path_bytes)?;
                }
                return Ok(SyncedPathInfo {
                    has_conflicts: false,
                    content_digest: None,
                    hot_candidate: None,
                    stream_head: None,
                });
            }
        },
    };
    let path = decode_byte_path(path_bytes)?;
    let Some(staged_active) = node_cache.load(conn, st, active_root)? else {
        return Err(PatchError::new(
            PatchErrorCode::Corrupt,
            "tree_index references missing node in DuckDB",
        ));
    };

    let div = if has_any_tree_div {
        load_tree_divergence(conn, st.overlay, path_bytes)?
    } else {
        None
    };

    let preloaded_complete = div.is_none()
        && staged_active.preloaded_vertices.as_ref().is_some_and(|pv| {
            let root = staged_active.node.node_root;
            let end = staged_active.node.node_end;
            staged_active
                .node
                .edges
                .iter()
                .all(|e| e.to == root || e.to == end || pv.contains_key(&e.to))
        });

    let mut nodes_map: BTreeMap<VertexAnchor, NodeGraphState> = BTreeMap::new();
    let vertices: BTreeMap<VertexAnchor, VertexRecord> = if preloaded_complete {
        staged_active
            .preloaded_vertices
            .take()
            .expect("verified preloaded_vertices present")
    } else {
        let mut change_ids = BTreeSet::new();
        collect_edge_change_ids(&staged_active.node, &mut change_ids);
        if let Some(d) = &div {
            nodes_map.insert(active_root, staged_active.node.clone());
            let comp_roots: Vec<VertexAnchor> = d
                .competing_roots
                .values()
                .copied()
                .filter(|&r| r != active_root)
                .collect();
            for comp_root in comp_roots {
                if let Some(comp_staged) = node_cache.load(conn, st, comp_root)? {
                    collect_edge_change_ids(&comp_staged.node, &mut change_ids);
                    nodes_map.insert(comp_root, comp_staged.node.clone());
                }
            }
        }
        load_vertices_for_change_ids_cached(conn, &change_ids, vertex_cache)?
    };

    let tree_conflict = match &div {
        Some(d) => detect_tree_divergence_conflict_with(
            lookup,
            &vertices,
            &path,
            active_root,
            nodes_map.get(&active_root),
            d,
            resolved_tree_conflicts,
            &nodes_map,
        )?,
        None => None,
    };

    let staged_active = node_cache.entries.get_mut(&active_root).ok_or_else(|| {
        PatchError::new(
            PatchErrorCode::Corrupt,
            "staged active node unexpectedly missing",
        )
    })?;
    let analysis: NodeAnalysis = sync_node_conflict_edge_flags_analyzed(
        lookup,
        &vertices,
        &path,
        &mut staged_active.node,
        tree_conflict.is_some(),
    )?;

    let byte_length = checked_vertex_bytes(&analysis.alive)?;
    let latest_change = staged_active.node.deterministic_latest_change();
    let has_conflicts = !analysis.conflicts.is_empty() || tree_conflict.is_some();
    let node_kind = staged_active.node.kind;
    let modified_unix_ns = staged_active.node.modified_unix_ns;

    let content_digest = compute_path_content_digest_with(
        lookup,
        &vertices,
        &path,
        active_root,
        &staged_active.node,
        Some(&analysis),
        div.as_ref(),
        tree_conflict.as_ref(),
        &nodes_map,
    )?;

    if had_prior_conflicts {
        delete_path_conflicts_sql(conn, st.overlay, path_bytes)?;
    }
    if has_conflicts {
        write_path_conflicts_sql(
            conn,
            st.overlay,
            path_bytes,
            active_root,
            tx_split_epoch,
            tree_conflict.as_ref(),
            &analysis.conflicts,
            &vertices,
        )?;
    }

    let fresh_entry = freshly_inserted.and_then(|m| m.get(path_bytes).copied());
    let alive_for_head = if collect_heads && node_kind == NodeKind::ByteStream {
        Some(analysis.alive.clone())
    } else {
        None
    };

    let hot_candidate = if capture_hot && div.is_none() && node_kind == NodeKind::ByteStream {
        Some(CachedNodeEntry {
            split_epoch: tx_split_epoch,
            path_bytes: path_bytes.to_vec(),
            node: staged_active.node.clone(),
            vertices,
            alive: analysis.alive,
            stat: NodeStat {
                path: path.clone(),
                kind: node_kind,
                byte_length,
                root_vertex: VertexId::zero_len(active_root),
                latest_change,
                modified_unix_ns,
                has_conflicts,
            },
        })
    } else {
        None
    };

    node_cache.flush_one(conn, st, active_root, content_digest, true)?;
    let skip_tree_update =
        !has_conflicts && fresh_entry.is_some_and(|(_, inserted_len)| inserted_len == byte_length);
    if !skip_tree_update {
        update_existing_tree_index_row(
            conn,
            st,
            path_bytes,
            TreeIndexWrite {
                path: &path,
                node_kind,
                root: active_root,
                byte_length,
                latest_change,
                modified_unix_ns,
                has_conflicts,
            },
        )?;
    }
    let stream_head = match alive_for_head {
        Some(alive) => {
            let obj_uuid = match fresh_entry {
                Some((u, _)) => Some(u),
                None => conn
                    .prepare_cached(
                        "SELECT object_uuid FROM tree_index WHERE channel_id = ? AND path_bytes = ?",
                    )
                    .and_then(|mut s| {
                        s.query_row(params![st.overlay.get(), path_bytes], |r| r.get(0))
                            .optional()
                    })
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "lookup tree_index.object_uuid in sync",
                            err,
                        )
                    })?,
            };
            obj_uuid.map(|u| (u, byte_length, alive))
        }
        None => None,
    };
    Ok(SyncedPathInfo {
        has_conflicts,
        content_digest: Some(content_digest),
        hot_candidate,
        stream_head,
    })
}

fn ensure_storage_path_digests<'a>(
    conn: &Connection,
    cache: &'a mut DuckDbCache,
    st: ChannelStorage,
) -> PatchResult<&'a BTreeMap<Vec<u8>, [u8; 32]>> {
    let cache_key = st.overlay;
    if let std::collections::hash_map::Entry::Vacant(e) =
        cache.storage_path_digests.entry(cache_key)
    {
        let mut map = BTreeMap::new();
        let cte = channel_digest_cte_sql("digs", st);
        let sql = format!("WITH {cte} SELECT path_bytes, content_digest FROM digs");
        let mut stmt = conn.prepare(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare storage path digests bootstrap",
                err,
            )
        })?;
        let mut bind = Vec::new();
        push_digest_cte_params(st, &mut bind);
        let refs: Vec<&dyn duckdb::ToSql> = bind.iter().map(|v| v as &dyn duckdb::ToSql).collect();
        let rows = stmt
            .query_map(refs.as_slice(), |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, row_blob32(r, 1)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute storage path digests bootstrap",
                    err,
                )
            })?;
        for r in rows {
            let (pb, digest) = r.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read storage path digest row",
                    err,
                )
            })?;
            map.insert(pb, digest);
        }
        e.insert(map);
    }
    Ok(cache
        .storage_path_digests
        .get(&cache_key)
        .expect("storage path digests just populated"))
}

/// Computes the exact split-invariant `StateHash` in pure Rust by merging
/// `base_digests` with transaction-local `updates` without mutating `base_digests`.
fn compute_channel_head_state_from_digests(
    applied_changes_sorted: &[ChangeId],
    base_digests: &BTreeMap<Vec<u8>, [u8; 32]>,
    updates: &BTreeMap<Vec<u8>, [u8; 32]>,
) -> StateHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"parru-patchfs-channel-state-v1");
    for cid in applied_changes_sorted {
        hasher.update(cid.as_bytes());
    }

    let mut total_paths = base_digests.len();
    for k in updates.keys() {
        if !base_digests.contains_key(k) {
            total_paths += 1;
        }
    }
    hasher.update(&(total_paths as u64).to_le_bytes());

    let mut base_it = base_digests.iter().peekable();
    let mut upd_it = updates.iter().peekable();
    loop {
        match (base_it.peek(), upd_it.peek()) {
            (Some(&(bk, bv)), Some(&(uk, uv))) => match bk.cmp(uk) {
                std::cmp::Ordering::Less => {
                    hasher.update(&(bk.len() as u64).to_le_bytes());
                    hasher.update(bk);
                    hasher.update(bv);
                    base_it.next();
                }
                std::cmp::Ordering::Equal => {
                    hasher.update(&(uk.len() as u64).to_le_bytes());
                    hasher.update(uk);
                    hasher.update(uv);
                    base_it.next();
                    upd_it.next();
                }
                std::cmp::Ordering::Greater => {
                    hasher.update(&(uk.len() as u64).to_le_bytes());
                    hasher.update(uk);
                    hasher.update(uv);
                    upd_it.next();
                }
            },
            (Some(&(bk, bv)), None) => {
                hasher.update(&(bk.len() as u64).to_le_bytes());
                hasher.update(bk);
                hasher.update(bv);
                base_it.next();
            }
            (None, Some(&(uk, uv))) => {
                hasher.update(&(uk.len() as u64).to_le_bytes());
                hasher.update(uk);
                hasher.update(uv);
                upd_it.next();
            }
            (None, None) => break,
        }
    }

    StateHash::from_bytes(*hasher.finalize().as_bytes())
}

/// Computes the exact deterministic, split-invariant channel `StateHash` matching
/// `InMemoryPatchGraph::compute_channel_head_state` bit-for-bit using materialized
/// per-path 32-byte Merkle `content_digest` values.
fn compute_channel_head_state_sql(
    conn: &Connection,
    st: ChannelStorage,
    applied_changes_sorted: &[ChangeId],
) -> PatchResult<StateHash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"parru-patchfs-channel-state-v1");

    for cid in applied_changes_sorted {
        hasher.update(cid.as_bytes());
    }

    let mut path_entries: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    {
        let cte = channel_digest_cte_sql("digs", st);
        let sql = format!(
            "WITH {cte} SELECT path_bytes, content_digest FROM digs ORDER BY path_bytes ASC"
        );
        let mut stmt = conn.prepare(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare tree_index digest scan for head_state",
                err,
            )
        })?;
        let mut bind = Vec::new();
        push_digest_cte_params(st, &mut bind);
        let refs: Vec<&dyn duckdb::ToSql> = bind.iter().map(|v| v as &dyn duckdb::ToSql).collect();
        let rows = stmt
            .query_map(refs.as_slice(), |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, row_blob32(r, 1)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute tree_index digest scan for head_state",
                    err,
                )
            })?;
        for r in rows {
            let (pb, digest) = r.map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read tree_index digest row", err)
            })?;
            path_entries.push((pb, digest));
        }
    }

    hasher.update(&(path_entries.len() as u64).to_le_bytes());
    for (path_bytes, digest) in path_entries {
        hasher.update(&(path_bytes.len() as u64).to_le_bytes());
        hasher.update(&path_bytes);
        hasher.update(&digest);
    }

    Ok(StateHash::from_bytes(*hasher.finalize().as_bytes()))
}

#[allow(clippy::too_many_arguments)]
fn list_conflicts_on_storage_channel(
    conn: &Connection,
    cache: &mut DuckDbCache,
    patch_store: Option<&PatchChunkStore>,
    st: ChannelStorage,
    path_prefix: Option<&BytePath>,
    pending_change: Option<&ChangeRecord>,
    has_any_tree_div: bool,
    has_any_resolved_conflicts: bool,
    has_any_resolved_tree_conflicts: bool,
    expected_split_epoch: u64,
) -> PatchResult<Vec<ConflictRecord>> {
    if st.is_overlay() {
        return list_conflicts_live_recompute(
            conn,
            cache,
            patch_store,
            st,
            path_prefix,
            pending_change,
            has_any_tree_div,
            has_any_resolved_conflicts,
            has_any_resolved_tree_conflicts,
        );
    }
    let eff = st.base;
    let mut needs_live_fallback = false;
    let mut decoded: Vec<ConflictRecord> = Vec::new();
    let mut decoded_verts: Vec<VertexRecord> = Vec::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "WITH flagged_nodes AS (
                    SELECT DISTINCT node_root_change, node_root_off
                    FROM edges
                    WHERE channel_id = ?
                      AND (edge_flag & 56) <> 0
                 )
                 SELECT c.split_epoch, c.conflict_blob
                 FROM flagged_nodes f
                 LEFT JOIN patchfs_aux_conflicts c
                   ON c.channel_id       = ?
                  AND c.node_root_change = f.node_root_change
                  AND c.node_root_off    = f.node_root_off",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare Template 2 fast conflict query",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![eff.get(), eff.get()], |r| {
                Ok((r.get::<_, Option<u64>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute Template 2 fast conflict query",
                    err,
                )
            })?;
        for row in rows {
            let (epoch_opt, blob_opt) = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read Template 2 fast conflict row",
                    err,
                )
            })?;
            match (epoch_opt, blob_opt) {
                (Some(ep), Some(blob)) if ep == expected_split_epoch => {
                    let (rec, verts) = decode_conflict_record(&blob)?;
                    if let Some(pre) = path_prefix
                        && !path_matches_prefix(&rec.path, pre)
                    {
                        continue;
                    }
                    decoded.push(rec);
                    decoded_verts.extend(verts);
                }
                _ => {
                    needs_live_fallback = true;
                    break;
                }
            }
        }
    }

    if !needs_live_fallback {
        if pending_change.is_none() {
            for vrec in decoded_verts {
                cache.cache_vertex_point(vrec);
            }
        }
        decoded.sort_by(|a, b| {
            encode_byte_path(&a.path)
                .cmp(&encode_byte_path(&b.path))
                .then_with(|| a.byte_offset.cmp(&b.byte_offset))
                .then_with(|| a.conflict_id.cmp(&b.conflict_id))
        });
        return Ok(decoded);
    }

    list_conflicts_live_recompute(
        conn,
        cache,
        patch_store,
        st,
        path_prefix,
        pending_change,
        has_any_tree_div,
        has_any_resolved_conflicts,
        has_any_resolved_tree_conflicts,
    )
}

#[allow(clippy::too_many_arguments)]
fn list_conflicts_live_recompute(
    conn: &Connection,
    cache: &mut DuckDbCache,
    patch_store: Option<&PatchChunkStore>,
    st: ChannelStorage,
    path_prefix: Option<&BytePath>,
    pending_change: Option<&ChangeRecord>,
    has_any_tree_div: bool,
    has_any_resolved_conflicts: bool,
    has_any_resolved_tree_conflicts: bool,
) -> PatchResult<Vec<ConflictRecord>> {
    let prefix_bytes = path_prefix.map(encode_byte_path).filter(|b| !b.is_empty());

    struct LoadedConflictNode {
        path_bytes: Vec<u8>,
        node: NodeGraphState,
        vertices: BTreeMap<VertexAnchor, VertexRecord>,
    }

    let mut nodes_in_order: Vec<LoadedConflictNode> = Vec::new();
    let mut node_idx_by_key: HashMap<(Vec<u8>, VertexAnchor), usize> = HashMap::new();

    type LiveConflictRow = (
        Vec<u8>,
        [u8; 32],
        u64,
        u8,
        i64,
        [u8; 32],
        u64,
        [u8; 32],
        u64,
        u8,
        [u8; 32],
        Option<u64>,
        Option<[u8; 32]>,
        Option<u64>,
    );

    let mut collect_row = |row_tuple: LiveConflictRow| -> PatchResult<()> {
        let (
            pb,
            rc,
            ro,
            kind_raw,
            modified_unix_ns,
            fc,
            fo,
            tc,
            to,
            flags_raw,
            ib,
            end_opt,
            hash_opt,
            coff_opt,
        ) = row_tuple;
        let node_root = VertexAnchor::new(ChangeId::from_bytes(rc), ro);
        let idx = match node_idx_by_key.get(&(pb.clone(), node_root)) {
            Some(&i) => i,
            None => {
                let kind = NodeKind::from_u8(kind_raw)?;
                let node_end = node_root.paired_node_end()?;
                let i = nodes_in_order.len();
                node_idx_by_key.insert((pb.clone(), node_root), i);
                nodes_in_order.push(LoadedConflictNode {
                    path_bytes: pb,
                    node: NodeGraphState {
                        node_root,
                        node_end,
                        kind,
                        edges: BTreeSet::new(),
                        resolved_conflicts: BTreeMap::new(),
                        modified_unix_ns,
                        touching_changes: BTreeSet::new(),
                    },
                    vertices: BTreeMap::new(),
                });
                i
            }
        };
        let entry = &mut nodes_in_order[idx];
        let to_anchor = VertexAnchor::new(ChangeId::from_bytes(tc), to);
        entry.node.edges.insert(EdgeRecord {
            node_root,
            from: VertexAnchor::new(ChangeId::from_bytes(fc), fo),
            to: to_anchor,
            flags: EdgeFlags::from_bits(flags_raw),
            introduced_by: ChangeId::from_bytes(ib),
        });
        if let (Some(end_off), Some(hash_arr), Some(chunk_off)) = (end_opt, hash_opt, coff_opt) {
            let id = VertexId::new(to_anchor.change_id, to_anchor.start_off, end_off)?;
            let chunk = ChunkSlice {
                chunk_hash: ChunkHash::from_bytes(hash_arr),
                chunk_off,
                len: id.len(),
            };
            let rec = VertexRecord::new(id, chunk)?;
            entry.vertices.insert(to_anchor, rec);
        }
        Ok(())
    };

    let map_live_row = |r: &duckdb::Row<'_>| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            row_blob32(r, 1)?,
            r.get::<_, u64>(2)?,
            r.get::<_, u8>(3)?,
            r.get::<_, i64>(4)?,
            row_blob32(r, 5)?,
            r.get::<_, u64>(6)?,
            row_blob32(r, 7)?,
            r.get::<_, u64>(8)?,
            r.get::<_, u8>(9)?,
            row_blob32(r, 10)?,
            r.get::<_, Option<u64>>(11)?,
            row_opt_blob32(r, 12)?,
            r.get::<_, Option<u64>>(13)?,
        ))
    };

    if st.is_overlay() {
        // Overlay-aware path: materialize candidate conflicting rows cleanly via effective CTEs.
        let sql = "WITH eff_tree AS (
            SELECT path_bytes, root_change, root_off, has_conflicts FROM tree_index tb
            WHERE tb.channel_id = ?
              AND NOT EXISTS (
                  SELECT 1 FROM patchfs_aux_path_overlay o
                  WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
              )
            UNION ALL
            SELECT path_bytes, root_change, root_off, has_conflicts FROM tree_index tov
            WHERE tov.channel_id = ?
        ),
        eff_edges AS (
            SELECT node_root_change, node_root_off, from_change, from_off,
                   to_change, to_off, edge_flag, introduced_by
            FROM edges eb
            WHERE eb.channel_id = ?
              AND NOT EXISTS (
                  SELECT 1 FROM patchfs_aux_node_overlay no
                  WHERE no.overlay_id = ?
                    AND no.node_root_change = eb.node_root_change
                    AND no.node_root_off = eb.node_root_off
              )
            UNION ALL
            SELECT node_root_change, node_root_off, from_change, from_off,
                   to_change, to_off, edge_flag, introduced_by
            FROM edges eov
            WHERE eov.channel_id = ?
        ),
        conflicting_nodes AS (
            SELECT t.path_bytes, t.root_change, t.root_off,
                   COALESCE(m_ov.node_kind, m_base.node_kind) AS node_kind,
                   COALESCE(m_ov.modified_unix_ns, m_base.modified_unix_ns) AS modified_unix_ns
            FROM eff_tree t
            LEFT JOIN patchfs_aux_node_meta m_ov
              ON m_ov.channel_id = ? AND m_ov.node_root_change = t.root_change AND m_ov.node_root_off = t.root_off
            LEFT JOIN patchfs_aux_node_meta m_base
              ON m_base.channel_id = ? AND m_base.node_root_change = t.root_change AND m_base.node_root_off = t.root_off
            WHERE t.has_conflicts = TRUE
              AND EXISTS (
                  SELECT 1 FROM eff_edges e
                  WHERE e.node_root_change = t.root_change
                    AND e.node_root_off = t.root_off
                    AND (e.edge_flag & 56) <> 0
              )
        )
        SELECT c.path_bytes, c.root_change, c.root_off, c.node_kind, c.modified_unix_ns,
               e.from_change, e.from_off, e.to_change, e.to_off, e.edge_flag, e.introduced_by,
               v.end_off, v.chunk_hash, v.chunk_off
        FROM conflicting_nodes c
        JOIN eff_edges e
          ON e.node_root_change = c.root_change
         AND e.node_root_off = c.root_off
        LEFT JOIN vertices v
          ON v.change_id = e.to_change
         AND v.start_off = e.to_off
        ORDER BY c.path_bytes ASC";
        let b = st.base.get();
        let ov = st.overlay.get();
        let mut stmt = conn.prepare(sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare overlay structured conflict query",
                err,
            )
        })?;
        let collected = stmt
            .query_map(params![b, ov, ov, b, ov, ov, ov, b], map_live_row)
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute overlay structured conflict query",
                    err,
                )
            })?
            .collect::<duckdb::Result<Vec<_>>>()
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read overlay structured conflict row",
                    err,
                )
            })?;
        for tup in collected {
            if let Some(ref pre) = prefix_bytes {
                let pb = &tup.0;
                if pb != pre
                    && !(pb.len() > pre.len() && pb.starts_with(pre) && pb[pre.len()] == b'/')
                {
                    continue;
                }
            }
            collect_row(tup)?;
        }
    } else if let Some(pre) = prefix_bytes {
        let eff = st.base;
        let mut stmt = conn
            .prepare_cached(
                "WITH conflicting_nodes AS (
                    SELECT
                        t.path_bytes,
                        t.root_change,
                        t.root_off,
                        m.node_kind,
                        m.modified_unix_ns
                    FROM tree_index t
                    JOIN patchfs_aux_node_meta m
                      ON m.channel_id       = t.channel_id
                     AND m.node_root_change = t.root_change
                     AND m.node_root_off    = t.root_off
                    WHERE t.channel_id = ?
                      AND t.has_conflicts = TRUE
                      AND (
                          t.path_bytes = ?
                          OR (
                              octet_length(t.path_bytes) > octet_length(?)
                              AND t.path_bytes[1 : octet_length(?) + 1] = (? || '/'::BLOB)
                          )
                      )
                      AND EXISTS (
                          SELECT 1
                          FROM edges e
                          WHERE e.channel_id       = t.channel_id
                            AND e.node_root_change = t.root_change
                            AND e.node_root_off    = t.root_off
                            AND (e.edge_flag & 56) <> 0
                      )
                )
                SELECT
                    c.path_bytes,
                    c.root_change,
                    c.root_off,
                    c.node_kind,
                    c.modified_unix_ns,
                    e.from_change,
                    e.from_off,
                    e.to_change,
                    e.to_off,
                    e.edge_flag,
                    e.introduced_by,
                    v.end_off,
                    v.chunk_hash,
                    v.chunk_off
                FROM conflicting_nodes c
                JOIN edges e
                  ON e.channel_id       = ?
                 AND e.node_root_change = c.root_change
                 AND e.node_root_off    = c.root_off
                LEFT JOIN vertices v
                  ON v.change_id = e.to_change
                 AND v.start_off = e.to_off
                ORDER BY c.path_bytes ASC",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare prefixed Template 2 structured conflict query",
                    err,
                )
            })?;
        let pre_s = pre.as_slice();
        let rows = stmt
            .query_map(
                params![eff.get(), pre_s, pre_s, pre_s, pre_s, eff.get()],
                map_live_row,
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute prefixed Template 2 structured conflict query",
                    err,
                )
            })?;
        for row in rows {
            let tup = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read prefixed Template 2 conflict row",
                    err,
                )
            })?;
            collect_row(tup)?;
        }
    } else {
        let eff = st.base;
        let mut stmt = conn
            .prepare_cached(
                "WITH conflicting_nodes AS (
                    SELECT
                        t.path_bytes,
                        t.root_change,
                        t.root_off,
                        m.node_kind,
                        m.modified_unix_ns
                    FROM tree_index t
                    JOIN patchfs_aux_node_meta m
                      ON m.channel_id       = t.channel_id
                     AND m.node_root_change = t.root_change
                     AND m.node_root_off    = t.root_off
                    WHERE t.channel_id = ?
                      AND t.has_conflicts = TRUE
                      AND EXISTS (
                          SELECT 1
                          FROM edges e
                          WHERE e.channel_id       = t.channel_id
                            AND e.node_root_change = t.root_change
                            AND e.node_root_off    = t.root_off
                            AND (e.edge_flag & 56) <> 0
                      )
                )
                SELECT
                    c.path_bytes,
                    c.root_change,
                    c.root_off,
                    c.node_kind,
                    c.modified_unix_ns,
                    e.from_change,
                    e.from_off,
                    e.to_change,
                    e.to_off,
                    e.edge_flag,
                    e.introduced_by,
                    v.end_off,
                    v.chunk_hash,
                    v.chunk_off
                FROM conflicting_nodes c
                JOIN edges e
                  ON e.channel_id       = ?
                 AND e.node_root_change = c.root_change
                 AND e.node_root_off    = c.root_off
                LEFT JOIN vertices v
                  ON v.change_id = e.to_change
                 AND v.start_off = e.to_off
                ORDER BY c.path_bytes ASC",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare Template 2 structured conflict query",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![eff.get(), eff.get()], map_live_row)
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute Template 2 structured conflict query",
                    err,
                )
            })?;
        for row in rows {
            let tup = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read Template 2 conflict row",
                    err,
                )
            })?;
            collect_row(tup)?;
        }
    }

    if nodes_in_order.is_empty() {
        return Ok(Vec::new());
    }

    if has_any_resolved_conflicts {
        let mut stmt = conn
            .prepare_cached(
                "SELECT conflict_id, resolved_by
                 FROM patchfs_aux_resolved_conflicts
                 WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load resolved conflicts for conflicting node",
                    err,
                )
            })?;
        for entry in &mut nodes_in_order {
            let node_ch =
                effective_node_channel(conn, st, entry.node.node_root)?.unwrap_or(st.overlay);
            let rows = stmt
                .query_map(
                    params![
                        node_ch.get(),
                        entry.node.node_root.change_id.as_slice(),
                        entry.node.node_root.start_off,
                    ],
                    |r| Ok((r.get::<_, u64>(0)?, row_blob32(r, 1)?)),
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute load resolved conflicts for conflicting node",
                        err,
                    )
                })?;
            for r in rows {
                let (cid, by_arr) = r.map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "read resolved conflict row",
                        err,
                    )
                })?;
                entry
                    .node
                    .resolved_conflicts
                    .insert(cid, ChangeId::from_bytes(by_arr));
            }
        }
    }

    let resolved_tree_conflicts = if has_any_resolved_tree_conflicts {
        load_resolved_tree_conflicts(conn, st.overlay)?
    } else {
        BTreeMap::new()
    };

    if pending_change.is_none() {
        for entry in &nodes_in_order {
            for &rec in entry.vertices.values() {
                if !rec.id.is_empty() {
                    cache.cache_vertex_point(rec);
                }
            }
        }
    }

    let lookup = DuckDbAncestry::new(conn, cache, patch_store, pending_change);
    let mut all = Vec::new();

    for mut entry in nodes_in_order {
        let path = decode_byte_path(&entry.path_bytes)?;
        let active_root = entry.node.node_root;

        if has_any_tree_div
            && let Some(d) = load_tree_divergence(conn, st.overlay, &entry.path_bytes)?
        {
            if !d.concurrent_deletes.is_empty() {
                let node_ch = effective_node_channel(conn, st, active_root)?.unwrap_or(st.overlay);
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT change_id
                         FROM patchfs_aux_node_touching
                         WHERE channel_id = ? AND node_root_change = ? AND node_root_off = ?",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare load touching_changes for tree divergence",
                            err,
                        )
                    })?;
                let rows = stmt
                    .query_map(
                        params![
                            node_ch.get(),
                            active_root.change_id.as_slice(),
                            active_root.start_off,
                        ],
                        |r| row_blob32(r, 0),
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "execute load touching_changes for tree divergence",
                            err,
                        )
                    })?;
                for r in rows {
                    let arr = r.map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read touching_changes row for tree divergence",
                            err,
                        )
                    })?;
                    entry
                        .node
                        .touching_changes
                        .insert(ChangeId::from_bytes(arr));
                }
            }

            let mut nodes_map = BTreeMap::new();
            nodes_map.insert(active_root, entry.node.clone());
            let mut extra_change_ids = BTreeSet::new();
            for &comp_root in d.competing_roots.values() {
                if !nodes_map.contains_key(&comp_root)
                    && let Some(comp_node) = load_node_state(conn, st, comp_root)?
                {
                    collect_edge_change_ids(&comp_node, &mut extra_change_ids);
                    nodes_map.insert(comp_root, comp_node);
                }
            }
            if !extra_change_ids.is_empty() {
                let extra_verts = load_vertices_for_change_ids(conn, &extra_change_ids)?;
                entry.vertices.extend(extra_verts);
            }
            if let Some(tree_c) = detect_tree_divergence_conflict_with(
                &lookup,
                &entry.vertices,
                &path,
                active_root,
                nodes_map.get(&active_root),
                &d,
                &resolved_tree_conflicts,
                &nodes_map,
            )? {
                all.push(tree_c);
            }
        }

        let (node_conflicts, _) =
            detect_node_conflicts_with(&lookup, &entry.vertices, &path, &entry.node)?;
        all.extend(node_conflicts);
    }

    all.sort_by(|a, b| {
        encode_byte_path(&a.path)
            .cmp(&encode_byte_path(&b.path))
            .then_with(|| a.byte_offset.cmp(&b.byte_offset))
            .then_with(|| a.conflict_id.cmp(&b.conflict_id))
    });
    Ok(all)
}

struct RawTreeIndexRow {
    path_raw: Vec<u8>,
    kind_raw: u8,
    root_change: [u8; 32],
    root_off: u64,
    byte_length: u64,
    latest_change: [u8; 32],
    modified_unix_ns: i64,
    has_conflicts: bool,
}

impl RawTreeIndexRow {
    fn from_duckdb_row(r: &duckdb::Row<'_>) -> duckdb::Result<Self> {
        Ok(Self {
            path_raw: r.get(0)?,
            kind_raw: r.get(1)?,
            root_change: row_blob32(r, 2)?,
            root_off: r.get(3)?,
            byte_length: r.get(4)?,
            latest_change: row_blob32(r, 5)?,
            modified_unix_ns: r.get(6)?,
            has_conflicts: r.get(7)?,
        })
    }

    fn into_node_stat(self) -> PatchResult<NodeStat> {
        let path = decode_byte_path(&self.path_raw)?;
        let kind = NodeKind::from_u8(self.kind_raw)?;
        let root_anchor = VertexAnchor::new(ChangeId::from_bytes(self.root_change), self.root_off);
        let latest_change = ChangeId::from_bytes(self.latest_change);
        Ok(NodeStat {
            path,
            kind,
            byte_length: self.byte_length,
            root_vertex: VertexId::zero_len(root_anchor),
            latest_change,
            modified_unix_ns: self.modified_unix_ns,
            has_conflicts: self.has_conflicts,
        })
    }
}

// =============================================================================
// PatchGraphStore Implementation for DuckDbPatchGraph
// =============================================================================

impl PatchGraphStore for DuckDbPatchGraph {
    fn create_channel(
        &mut self,
        name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo> {
        validate_channel_name_format(name)?;
        let mut inner = self.lock_inner()?;
        if inner.cache.channel_names.contains(name) {
            return Err(PatchError::new(
                PatchErrorCode::AlreadyExists,
                format!("channel `{name}` already exists"),
            ));
        }
        let id = ChannelId::new(inner.cache.next_channel_id);
        let channel_uuid = self.uuid_clock.next();
        let token = make_channel_token(id, name, now_unix_ns);
        let head_state = empty_channel_head_state();

        let info = with_transaction(&inner.conn, |tx| {
            tx.prepare_cached(
                "INSERT INTO channels (
                    channel_id, channel_uuid, token, name, head_state, parent_channel_id,
                    access_mode, scope_id, head_patch_uuid, created_unix_ns
                 ) VALUES (?, ?, ?, ?, ?, NULL, ?, 0, NULL, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    id.get(),
                    channel_uuid,
                    token.as_str(),
                    name,
                    head_state.as_slice(),
                    access_to_u8(access),
                    now_unix_ns,
                ])
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "insert new channel", err)
            })?;

            tx.prepare_cached(
                "INSERT INTO patchfs_aux_channel_cow (channel_id, base_storage_id, overlay_id)
                 VALUES (?, ?, ?)",
            )
            .and_then(|mut s| s.execute(params![id.get(), id.get(), id.get()]))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "register CoW storage identity for new channel",
                    err,
                )
            })?;

            Ok(ChannelInfo {
                id,
                token,
                name: name.to_string(),
                access,
                head_state,
                parent_channel: None,
                created_unix_ns: now_unix_ns,
            })
        })?;

        inner.cache.next_channel_id = id.get().saturating_add(1);
        inner.cache.channel_names.insert(info.name.clone());
        inner.cache.channel_tokens.insert(info.token.clone(), id);
        inner.cache.channels.insert(id, info.clone());
        inner
            .cache
            .channel_storage
            .insert(id, ChannelStorage::unshared(id));
        inner.cache.channel_scopes.insert(id, 0);
        inner.cache.base_refcounts.insert(id, 1);
        inner.cache.storage_has_conflicts.insert(id, false);
        inner.cache.storage_path_digests.insert(id, BTreeMap::new());
        inner.cache.storage_changes.insert(
            id,
            StorageChangeTrack {
                applied: HashSet::new(),
                dep_refs: HashSet::new(),
                heads: BTreeSet::new(),
                max_seq: 0,
            },
        );
        Ok(info)
    }

    fn fork_channel(
        &mut self,
        parent: ChannelId,
        new_name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo> {
        validate_channel_name_format(new_name)?;
        let mut inner = self.lock_inner()?;
        let parent_info = inner.cache.channel_info(parent)?;
        if inner.cache.channel_names.contains(new_name) {
            return Err(PatchError::new(
                PatchErrorCode::AlreadyExists,
                format!("channel `{new_name}` already exists"),
            ));
        }
        let id = ChannelId::new(inner.cache.next_channel_id);
        let channel_uuid = self.uuid_clock.next();
        let token = make_channel_token(id, new_name, now_unix_ns);
        let parent_st = inner.cache.channel_storage(parent);
        let has_res_c = inner.cache.has_any_resolved_conflicts;
        let has_res_t = inner.cache.has_any_resolved_tree_conflicts;
        let has_tdiv = inner.cache.has_any_tree_div;
        let has_del_e = inner.cache.has_any_deleted_node_edges;
        let parent_has_c = inner
            .cache
            .storage_has_conflicts
            .get(&parent_st.overlay)
            .copied()
            .unwrap_or(false)
            || inner
                .cache
                .storage_has_conflicts
                .get(&parent_st.base)
                .copied()
                .unwrap_or(false);
        let next_sid = inner.cache.next_storage_id;

        let parent_scope = inner
            .cache
            .channel_scopes
            .get(&parent)
            .copied()
            .unwrap_or(0);
        let (info, child_st, allocated_overlay) = with_transaction(&inner.conn, |tx| {
            let parent_head_pu: Option<Uuid> = tx
                .query_row(
                    "SELECT head_patch_uuid FROM channels WHERE channel_id = ?",
                    params![parent.get()],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten()
                .flatten();
            tx.prepare_cached(
                "INSERT INTO channels (
                    channel_id, channel_uuid, token, name, head_state, parent_channel_id,
                    access_mode, scope_id, head_patch_uuid, created_unix_ns
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    id.get(),
                    channel_uuid,
                    token.as_str(),
                    new_name,
                    parent_info.head_state.as_slice(),
                    parent.get(),
                    access_to_u8(access),
                    parent_scope,
                    parent_head_pu,
                    now_unix_ns,
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "Template 1: insert forked channel row",
                    err,
                )
            })?;

            // True O(1) fork when parent has no overlay (zero rows copied!).
            // If parent already has an overlay, copy ONLY its already-diverged overlay rows
            // so reads remain strictly 1-level O(1).
            let (child_st, allocated_overlay) = if parent_st.is_overlay() {
                let child_ov = ChannelId::new(next_sid);
                copy_overlay_from_parent(
                    tx,
                    parent_st.overlay,
                    child_ov,
                    has_res_c,
                    has_res_t,
                    has_tdiv,
                    has_del_e,
                    parent_has_c,
                )?;
                (
                    ChannelStorage {
                        base: parent_st.base,
                        overlay: child_ov,
                    },
                    true,
                )
            } else {
                (
                    ChannelStorage {
                        base: parent_st.base,
                        overlay: parent_st.base,
                    },
                    false,
                )
            };

            tx.prepare_cached(
                "INSERT INTO patchfs_aux_channel_cow (channel_id, base_storage_id, overlay_id)
                 VALUES (?, ?, ?)",
            )
            .and_then(|mut s| {
                s.execute(params![
                    id.get(),
                    child_st.base.get(),
                    child_st.overlay.get()
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "Template 1: register per-object CoW storage mapping for forked channel",
                    err,
                )
            })?;

            Ok((
                ChannelInfo {
                    id,
                    token,
                    name: new_name.to_string(),
                    access,
                    head_state: parent_info.head_state,
                    parent_channel: Some(parent),
                    created_unix_ns: now_unix_ns,
                },
                child_st,
                allocated_overlay,
            ))
        })?;

        inner.cache.next_channel_id = id.get().saturating_add(1);
        if allocated_overlay {
            inner.cache.next_storage_id = child_st.overlay.get().saturating_add(1);
            if let Some(track) = inner.cache.storage_changes.get(&parent_st.overlay).cloned() {
                inner.cache.storage_changes.insert(child_st.overlay, track);
            }
            if let Some(dig) = inner
                .cache
                .storage_path_digests
                .get(&parent_st.overlay)
                .cloned()
            {
                inner
                    .cache
                    .storage_path_digests
                    .insert(child_st.overlay, dig);
            }
            inner
                .cache
                .storage_has_conflicts
                .insert(child_st.overlay, parent_has_c);
        }
        inner.cache.channel_names.insert(info.name.clone());
        inner.cache.channel_tokens.insert(info.token.clone(), id);
        inner.cache.channels.insert(id, info.clone());
        inner.cache.channel_storage.insert(id, child_st);
        inner.cache.channel_scopes.insert(id, parent_scope);
        *inner.cache.base_refcounts.entry(child_st.base).or_insert(0) += 1;
        Ok(info)
    }

    fn get_channel(&self, channel: ChannelId) -> PatchResult<ChannelInfo> {
        let inner = self.lock_inner()?;
        inner.cache.channel_info(channel)
    }

    fn get_channel_by_name(&self, name: &str) -> PatchResult<ChannelInfo> {
        let inner = self.lock_inner()?;
        inner
            .cache
            .channels
            .values()
            .find(|c| c.name == name)
            .cloned()
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("channel `{name}` not found"),
                )
            })
    }

    fn get_channel_by_token(&self, token: &str) -> PatchResult<ChannelInfo> {
        let inner = self.lock_inner()?;
        let &id = inner.cache.channel_tokens.get(token).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel token `{token}` not found"),
            )
        })?;
        inner.cache.channel_info(id)
    }

    fn list_channels(&self) -> PatchResult<Vec<ChannelInfo>> {
        let inner = self.lock_inner()?;
        let mut out: Vec<ChannelInfo> = inner.cache.channels.values().cloned().collect();
        out.sort_by_key(|c| c.id);
        Ok(out)
    }

    fn create_snapshot(
        &mut self,
        channel: ChannelId,
        label: Option<String>,
        now_unix_ns: i64,
    ) -> PatchResult<SnapshotInfo> {
        self.create_snapshot_bounded(channel, label, now_unix_ns, usize::MAX)
    }

    fn create_snapshot_bounded(
        &mut self,
        channel: ChannelId,
        label: Option<String>,
        now_unix_ns: i64,
        max_snapshot_entries: usize,
    ) -> PatchResult<SnapshotInfo> {
        // Capture the linearized point-in-time tree manifest before beginning the
        // atomic DuckDB insert transaction (`&mut self` guarantees zero concurrent writers).
        let live_stats = self.list_paths(channel, None)?;
        let stream_roots: Vec<VertexAnchor> = live_stats
            .iter()
            .filter(|st| st.kind == NodeKind::ByteStream)
            .map(|st| st.root_vertex.anchor())
            .collect();
        let alive_by_root = self.read_alive_vertices_for_roots(channel, &stream_roots)?;
        let mut manifest_rows: Vec<(Vec<u8>, u8, u64, Vec<u8>)> =
            Vec::with_capacity(live_stats.len());
        for stat in live_stats {
            let path_bytes = encode_byte_path(&stat.path);
            let (byte_length, slices_blob) = if stat.kind == NodeKind::ByteStream {
                let anchor = stat.root_vertex.anchor();
                let alive = alive_by_root.get(&anchor).map(Vec::as_slice).unwrap_or(&[]);
                let len = checked_vertex_bytes(alive)?;
                let slices: Vec<ChunkSlice> = alive.iter().map(|v| v.chunk).collect();
                (len, encode_chunk_slices(&slices))
            } else {
                (0u64, Vec::new())
            };
            manifest_rows.push((path_bytes, stat.kind as u8, byte_length, slices_blob));
        }

        let inner = self.lock_inner()?;
        let ch_info = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let snap_uuid = self.uuid_clock.next();
        let max_entries_u64 = u64::try_from(max_snapshot_entries).unwrap_or(u64::MAX);
        with_transaction(&inner.conn, |tx| {
            let existing_snapshots: u64 = tx
                .query_row("SELECT COUNT(*)::UBIGINT FROM channel_snapshots", [], |r| {
                    r.get(0)
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "count channel_snapshots for quota check",
                        err,
                    )
                })?;
            let projected_snapshots = existing_snapshots.checked_add(1).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "snapshot count overflows u64")
            })?;
            if projected_snapshots > max_entries_u64 {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    format!(
                        "snapshot count ({projected_snapshots}) exceeds max_snapshot_entries quota ({max_snapshot_entries})"
                    ),
                ));
            }
            let snapshot_id: u64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(snapshot_id), 0::UBIGINT) + 1::UBIGINT FROM channel_snapshots",
                    [],
                    |r| r.get(0),
                )
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "allocate snapshot_id", err)
                })?;
            tx.execute(
                "INSERT INTO channel_snapshots (snapshot_id, snapshot_uuid, channel_id, state_hash, label, created_unix_ns)
                 VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    snapshot_id,
                    snap_uuid,
                    channel.get(),
                    ch_info.head_state.as_slice(),
                    label.as_deref(),
                    now_unix_ns,
                ],
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "insert channel_snapshot row", err)
            })?;

            if st.is_overlay() {
                tx.prepare_cached(
                    "WITH eff_edges AS (
                        SELECT node_root_change, node_root_off, to_change, to_off, edge_flag
                        FROM edges eb
                        WHERE eb.channel_id = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM patchfs_aux_node_overlay no
                              WHERE no.overlay_id = ?
                                AND no.node_root_change = eb.node_root_change
                                AND no.node_root_off = eb.node_root_off
                          )
                        UNION ALL
                        SELECT node_root_change, node_root_off, to_change, to_off, edge_flag
                        FROM edges eov
                        WHERE eov.channel_id = ?
                     )
                     INSERT OR IGNORE INTO snapshot_chunks (snapshot_id, chunk_hash)
                     SELECT DISTINCT ?, v.chunk_hash
                     FROM eff_edges e
                     JOIN vertices v
                       ON v.change_id = e.to_change
                      AND v.start_off = e.to_off
                     WHERE (e.edge_flag & 1) <> 0
                       AND v.end_off > v.start_off
                       AND v.chunk_hash <> ?
                       AND NOT EXISTS (
                           SELECT 1
                           FROM eff_edges d
                           WHERE d.node_root_change = e.node_root_change
                             AND d.node_root_off    = e.node_root_off
                             AND d.to_change        = e.to_change
                             AND d.to_off           = e.to_off
                             AND (d.edge_flag & 2) <> 0
                       )",
                )
                .and_then(|mut s| {
                    s.execute(params![
                        st.base.get(),
                        st.overlay.get(),
                        st.overlay.get(),
                        snapshot_id,
                        ChunkHash::ZERO.as_slice()
                    ])
                })
            } else {
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO snapshot_chunks (snapshot_id, chunk_hash)
                     SELECT DISTINCT ?, v.chunk_hash
                     FROM edges e
                     JOIN vertices v
                       ON v.change_id = e.to_change
                      AND v.start_off = e.to_off
                     WHERE e.channel_id = ?
                       AND (e.edge_flag & 1) <> 0
                       AND v.end_off > v.start_off
                       AND v.chunk_hash <> ?
                       AND NOT EXISTS (
                           SELECT 1
                           FROM edges d
                           WHERE d.channel_id       = e.channel_id
                             AND d.node_root_change = e.node_root_change
                             AND d.node_root_off    = e.node_root_off
                             AND d.to_change        = e.to_change
                             AND d.to_off           = e.to_off
                             AND (d.edge_flag & 2) <> 0
                       )",
                )
                .and_then(|mut s| {
                    s.execute(params![
                        snapshot_id,
                        st.base.get(),
                        ChunkHash::ZERO.as_slice()
                    ])
                })
            }
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "pin live chunks in snapshot_chunks",
                    err,
                )
            })?;

            let total_pin_entries: u64 = tx
                .query_row("SELECT COUNT(*)::UBIGINT FROM snapshot_chunks", [], |r| {
                    r.get(0)
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "count snapshot_chunks for quota check",
                        err,
                    )
                })?;
            if total_pin_entries > max_entries_u64 {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    format!(
                        "snapshot pin entries ({total_pin_entries}) exceed max_snapshot_entries quota ({max_snapshot_entries})"
                    ),
                ));
            }

            if manifest_rows.len() >= 16 {
                let mut app = tx.appender("patchfs_aux_snapshot_entries").map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "open DuckDB Appender for patchfs_aux_snapshot_entries",
                        err,
                    )
                })?;
                for (path_bytes, kind_raw, byte_length, slices_blob) in &manifest_rows {
                    app.append_row(params![
                        snapshot_id,
                        path_bytes.as_slice(),
                        *kind_raw,
                        *byte_length,
                        slices_blob.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "append patchfs_aux_snapshot_entries row",
                            err,
                        )
                    })?;
                }
                app.flush().map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "flush patchfs_aux_snapshot_entries appender",
                        err,
                    )
                })?;
            } else if !manifest_rows.is_empty() {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO patchfs_aux_snapshot_entries (
                            snapshot_id, path_bytes, node_kind, byte_length, slices_blob
                         ) VALUES (?, ?, ?, ?, ?)",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare insert patchfs_aux_snapshot_entries",
                            err,
                        )
                    })?;
                for (path_bytes, kind_raw, byte_length, slices_blob) in &manifest_rows {
                    stmt.execute(params![
                        snapshot_id,
                        path_bytes.as_slice(),
                        *kind_raw,
                        *byte_length,
                        slices_blob.as_slice(),
                    ])
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "insert patchfs_aux_snapshot_entries row",
                            err,
                        )
                    })?;
                }
            }

            Ok(SnapshotInfo {
                snapshot_id,
                snapshot_uuid: snap_uuid,
                channel_id: channel,
                state_hash: ch_info.head_state,
                label,
                created_unix_ns: now_unix_ns,
            })
        })
    }

    fn snapshot_quota_usage(&self) -> PatchResult<(usize, usize)> {
        let inner = self.lock_inner()?;
        let existing_snapshots: u64 = inner
            .conn
            .query_row("SELECT COUNT(*)::UBIGINT FROM channel_snapshots", [], |r| {
                r.get(0)
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "count channel_snapshots for restore preflight",
                    err,
                )
            })?;
        let existing_pins: u64 = inner
            .conn
            .query_row("SELECT COUNT(*)::UBIGINT FROM snapshot_chunks", [], |r| {
                r.get(0)
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "count snapshot_chunks for restore preflight",
                    err,
                )
            })?;
        Ok((
            usize::try_from(existing_snapshots).unwrap_or(usize::MAX),
            usize::try_from(existing_pins).unwrap_or(usize::MAX),
        ))
    }

    fn get_snapshot(&self, snapshot_id: u64) -> PatchResult<SnapshotInfo> {
        let inner = self.lock_inner()?;
        let row = inner
            .conn
            .prepare_cached(
                "SELECT snapshot_id, snapshot_uuid, channel_id, state_hash, label, created_unix_ns
                 FROM channel_snapshots
                 WHERE snapshot_id = ?",
            )
            .and_then(|mut s| {
                s.query_row(params![snapshot_id], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, Uuid>(1)?,
                        r.get::<_, u64>(2)?,
                        row_blob32(r, 3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .optional()
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "query snapshot by id", err)
            })?;
        let Some((id, snapshot_uuid, ch_id, hash_bytes, label, created_unix_ns)) = row else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                format!("snapshot {snapshot_id} not found"),
            ));
        };
        Ok(SnapshotInfo {
            snapshot_id: id,
            snapshot_uuid,
            channel_id: ChannelId::new(ch_id),
            state_hash: StateHash::from_bytes(hash_bytes),
            label,
            created_unix_ns,
        })
    }

    fn get_snapshot_by_uuid(&self, snapshot_uuid: Uuid) -> PatchResult<SnapshotInfo> {
        let inner = self.lock_inner()?;
        let row = inner
            .conn
            .prepare_cached(
                "SELECT snapshot_id, snapshot_uuid, channel_id, state_hash, label, created_unix_ns
                 FROM channel_snapshots
                 WHERE snapshot_uuid = ?",
            )
            .and_then(|mut s| {
                s.query_row(params![snapshot_uuid], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, Uuid>(1)?,
                        r.get::<_, u64>(2)?,
                        row_blob32(r, 3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .optional()
            })
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "query snapshot by uuid", err)
            })?;
        let Some((id, snap_uuid, ch_id, hash_bytes, label, created_unix_ns)) = row else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                format!("snapshot {snapshot_uuid} not found"),
            ));
        };
        Ok(SnapshotInfo {
            snapshot_id: id,
            snapshot_uuid: snap_uuid,
            channel_id: ChannelId::new(ch_id),
            state_hash: StateHash::from_bytes(hash_bytes),
            label,
            created_unix_ns,
        })
    }

    fn list_snapshots(&self, channel: Option<ChannelId>) -> PatchResult<Vec<SnapshotInfo>> {
        let inner = self.lock_inner()?;
        if let Some(ch) = channel {
            let _ = inner.cache.channel_info(ch)?;
        }
        let mut out = Vec::new();
        let map_row = |r: &duckdb::Row<'_>| {
            Ok((
                r.get::<_, u64>(0)?,
                r.get::<_, Uuid>(1)?,
                r.get::<_, u64>(2)?,
                row_blob32(r, 3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
            ))
        };
        if let Some(ch) = channel {
            let mut stmt = inner
                .conn
                .prepare_cached(
                    "SELECT snapshot_id, snapshot_uuid, channel_id, state_hash, label, created_unix_ns
                     FROM channel_snapshots
                     WHERE channel_id = ?
                     ORDER BY snapshot_id ASC",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare list_snapshots by channel",
                        err,
                    )
                })?;
            let rows = stmt.query_map(params![ch.get()], map_row).map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute list_snapshots by channel",
                    err,
                )
            })?;
            for row in rows {
                let (id, snap_uuid, ch_id, hash_bytes, label, created_unix_ns) =
                    row.map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read list_snapshots row",
                            err,
                        )
                    })?;
                out.push(SnapshotInfo {
                    snapshot_id: id,
                    snapshot_uuid: snap_uuid,
                    channel_id: ChannelId::new(ch_id),
                    state_hash: StateHash::from_bytes(hash_bytes),
                    label,
                    created_unix_ns,
                });
            }
        } else {
            let mut stmt = inner
                .conn
                .prepare_cached(
                    "SELECT snapshot_id, snapshot_uuid, channel_id, state_hash, label, created_unix_ns
                     FROM channel_snapshots
                     ORDER BY snapshot_id ASC",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare list_snapshots all",
                        err,
                    )
                })?;
            let rows = stmt.query_map([], map_row).map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "execute list_snapshots all", err)
            })?;
            for row in rows {
                let (id, snap_uuid, ch_id, hash_bytes, label, created_unix_ns) =
                    row.map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read list_snapshots row",
                            err,
                        )
                    })?;
                out.push(SnapshotInfo {
                    snapshot_id: id,
                    snapshot_uuid: snap_uuid,
                    channel_id: ChannelId::new(ch_id),
                    state_hash: StateHash::from_bytes(hash_bytes),
                    label,
                    created_unix_ns,
                });
            }
        }
        Ok(out)
    }

    fn load_snapshot_entries(&self, snapshot_id: u64) -> PatchResult<Vec<SnapshotEntry>> {
        let snap = self.get_snapshot(snapshot_id)?;
        let inner = self.lock_inner()?;
        let mut stmt = inner
            .conn
            .prepare_cached(
                "SELECT path_bytes, node_kind, byte_length, slices_blob
                 FROM patchfs_aux_snapshot_entries
                 WHERE snapshot_id = ?
                 ORDER BY path_bytes ASC",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare load_snapshot_entries",
                    err,
                )
            })?;
        let rows = stmt
            .query_map(params![snapshot_id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u8>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute load_snapshot_entries",
                    err,
                )
            })?;
        let mut entries = Vec::new();
        for row in rows {
            let (path_bytes, kind_raw, byte_length, slices_blob) = row.map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read patchfs_aux_snapshot_entries row",
                    err,
                )
            })?;
            entries.push(SnapshotEntry {
                path: decode_byte_path(&path_bytes)?,
                kind: NodeKind::from_u8(kind_raw)?,
                byte_length,
                slices: decode_chunk_slices(&slices_blob)?,
            });
        }
        if entries.is_empty() && snap.state_hash != empty_channel_head_state() {
            return Err(PatchError::new(
                PatchErrorCode::InvalidRevision,
                format!(
                    "snapshot {snapshot_id} ({}) predates snapshot manifest capture and cannot be restored",
                    snap.snapshot_uuid
                ),
            ));
        }
        Ok(entries)
    }

    fn list_channel_changes(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let _ = cache.channel_info(channel)?;
        let st = cache.channel_storage(channel);
        let track = ensure_storage_change_track(conn, cache, st)?;
        let mut out: Vec<ChangeId> = track.applied.iter().copied().collect();
        out.sort_unstable();
        Ok(out)
    }

    fn count_changes(&self) -> PatchResult<u64> {
        let inner = self.lock_inner()?;
        inner
            .conn
            .query_row("SELECT COUNT(*)::UBIGINT FROM changes", [], |r| r.get(0))
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "count changes rows", err)
            })
    }

    fn count_snapshots(&self) -> PatchResult<u64> {
        let inner = self.lock_inner()?;
        inner
            .conn
            .query_row("SELECT COUNT(*)::UBIGINT FROM channel_snapshots", [], |r| {
                r.get(0)
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "count channel_snapshots rows",
                    err,
                )
            })
    }

    fn count_directory_entries(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
    ) -> PatchResult<usize> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let dir_bytes = encode_byte_path(dir_path);
        let count: u64 = if st.is_overlay() {
            inner
                .conn
                .prepare_cached(
                    "SELECT COUNT(*)::UBIGINT
                     FROM (
                         SELECT tb.path_bytes
                         FROM tree_index tb
                         WHERE tb.channel_id = ?
                           AND tb.parent_path_bytes = ?
                           AND NOT EXISTS (
                               SELECT 1 FROM patchfs_aux_path_overlay o
                               WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                           )
                         UNION ALL
                         SELECT tov.path_bytes
                         FROM tree_index tov
                         WHERE tov.channel_id = ?
                           AND tov.parent_path_bytes = ?
                     ) t",
                )
                .and_then(|mut s| {
                    s.query_row(
                        params![
                            st.base.get(),
                            dir_bytes.as_slice(),
                            st.overlay.get(),
                            st.overlay.get(),
                            dir_bytes.as_slice(),
                        ],
                        |r| r.get(0),
                    )
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "count overlay directory entries",
                        err,
                    )
                })?
        } else {
            inner
                .conn
                .prepare_cached(
                    "SELECT COUNT(*)::UBIGINT
                     FROM tree_index
                     WHERE channel_id = ? AND parent_path_bytes = ?",
                )
                .and_then(|mut s| {
                    s.query_row(params![st.base.get(), dir_bytes.as_slice()], |r| r.get(0))
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "count base directory entries",
                        err,
                    )
                })?
        };
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let key = encode_byte_path(path);
        if let Some(&root) = inner.cache.hot_path_to_root.get(&(st.overlay, key.clone()))
            && let Some(entry) = inner.cache.hot_nodes.get(&(st.overlay, root))
            && entry.split_epoch == inner.cache.vertex_split_epoch
        {
            return Ok(entry.stat.clone());
        }
        let Some(raw_row) = stat_tree_index_row(&inner.conn, st, &key)? else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                format!(
                    "path `{}` not found on channel {channel}",
                    String::from_utf8_lossy(&key)
                ),
            ));
        };
        raw_row.into_node_stat()
    }

    fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let conn = &inner.conn;
        let prefix_bytes = prefix.map(encode_byte_path).filter(|b| !b.is_empty());

        let mut out = Vec::new();
        if let Some(pre) = prefix_bytes {
            let pre_s = pre.as_slice();
            let sql = if st.is_overlay() {
                "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                        latest_change, modified_unix_ns, has_conflicts
                 FROM (
                     SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM tree_index tb
                     WHERE tb.channel_id = ?
                       AND NOT EXISTS (
                           SELECT 1 FROM patchfs_aux_path_overlay o
                           WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                       )
                     UNION ALL
                     SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM tree_index tov
                     WHERE tov.channel_id = ?
                 ) t
                 WHERE (
                     path_bytes = ?
                     OR (
                         octet_length(path_bytes) > octet_length(?)
                         AND path_bytes[1 : octet_length(?) + 1] = (? || '/'::BLOB)
                     )
                 )
                 ORDER BY path_bytes ASC"
            } else {
                "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                        latest_change, modified_unix_ns, has_conflicts
                 FROM tree_index
                 WHERE channel_id = ?
                   AND (
                       path_bytes = ?
                       OR (
                           octet_length(path_bytes) > octet_length(?)
                           AND path_bytes[1 : octet_length(?) + 1] = (? || '/'::BLOB)
                       )
                   )
                 ORDER BY path_bytes ASC"
            };
            let mut stmt = conn.prepare_cached(sql).map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "prepare prefixed list_paths", err)
            })?;
            let collected: Vec<RawTreeIndexRow> = if st.is_overlay() {
                stmt.query_map(
                    params![
                        st.base.get(),
                        st.overlay.get(),
                        st.overlay.get(),
                        pre_s,
                        pre_s,
                        pre_s,
                        pre_s
                    ],
                    RawTreeIndexRow::from_duckdb_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute overlay prefixed list_paths",
                        err,
                    )
                })?
                .collect::<duckdb::Result<Vec<_>>>()
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "read list_paths row", err)
                })?
            } else {
                stmt.query_map(
                    params![st.base.get(), pre_s, pre_s, pre_s, pre_s],
                    RawTreeIndexRow::from_duckdb_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute prefixed list_paths",
                        err,
                    )
                })?
                .collect::<duckdb::Result<Vec<_>>>()
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "read list_paths row", err)
                })?
            };
            for raw_row in collected {
                out.push(raw_row.into_node_stat()?);
            }
        } else {
            let sql = if st.is_overlay() {
                "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                        latest_change, modified_unix_ns, has_conflicts
                 FROM (
                     SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM tree_index tb
                     WHERE tb.channel_id = ?
                       AND NOT EXISTS (
                           SELECT 1 FROM patchfs_aux_path_overlay o
                           WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                       )
                     UNION ALL
                     SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM tree_index tov
                     WHERE tov.channel_id = ?
                 ) t
                 ORDER BY path_bytes ASC"
            } else {
                "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                        latest_change, modified_unix_ns, has_conflicts
                 FROM tree_index
                 WHERE channel_id = ?
                 ORDER BY path_bytes ASC"
            };
            let mut stmt = conn.prepare_cached(sql).map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "prepare list_paths", err)
            })?;
            let collected: Vec<RawTreeIndexRow> = if st.is_overlay() {
                stmt.query_map(
                    params![st.base.get(), st.overlay.get(), st.overlay.get()],
                    RawTreeIndexRow::from_duckdb_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute overlay list_paths",
                        err,
                    )
                })?
                .collect::<duckdb::Result<Vec<_>>>()
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "read list_paths row", err)
                })?
            } else {
                stmt.query_map(params![st.base.get()], RawTreeIndexRow::from_duckdb_row)
                    .map_err(|err| {
                        PatchError::with_source(PatchErrorCode::Storage, "execute list_paths", err)
                    })?
                    .collect::<duckdb::Result<Vec<_>>>()
                    .map_err(|err| {
                        PatchError::with_source(PatchErrorCode::Storage, "read list_paths row", err)
                    })?
            };
            for raw_row in collected {
                out.push(raw_row.into_node_stat()?);
            }
        }
        Ok(out)
    }

    fn list_dir(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> PatchResult<ListDirPage> {
        if limit == 0 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "list_dir limit must be >= 1",
            ));
        }
        if let Some(c) = cursor {
            validate_list_dir_cursor(c)?;
        }
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let conn = &inner.conn;
        let dir_bytes = encode_byte_path(dir_path);

        let mut dir_explicit = dir_path.is_root();
        if !dir_path.is_root()
            && let Some(raw_dir) = stat_tree_index_row(conn, st, &dir_bytes)?
        {
            if NodeKind::from_u8(raw_dir.kind_raw)? != NodeKind::Directory {
                return Err(PatchError::new(
                    PatchErrorCode::NotDirectory,
                    "list_dir target is not a directory",
                ));
            }
            dir_explicit = true;
        }

        let limit_plus_one = i64::from(limit) + 1;
        let mut entries = Vec::with_capacity((limit as usize).min(1024) + 1);
        let collected: Vec<RawTreeIndexRow> = if let Some(cur) = cursor {
            let cursor_path_bytes: Vec<u8> = if dir_bytes.is_empty() {
                cur.to_vec()
            } else {
                let mut buf = Vec::with_capacity(dir_bytes.len() + 1 + cur.len());
                buf.extend_from_slice(&dir_bytes);
                buf.push(b'/');
                buf.extend_from_slice(cur);
                buf
            };
            if st.is_overlay() {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                                latest_change, modified_unix_ns, has_conflicts
                         FROM (
                             SELECT path_bytes, parent_path_bytes, node_kind, root_change, root_off,
                                    byte_length, latest_change, modified_unix_ns, has_conflicts
                             FROM tree_index tb
                             WHERE tb.channel_id = ?
                               AND NOT EXISTS (
                                   SELECT 1 FROM patchfs_aux_path_overlay o
                                   WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                               )
                             UNION ALL
                             SELECT path_bytes, parent_path_bytes, node_kind, root_change, root_off,
                                    byte_length, latest_change, modified_unix_ns, has_conflicts
                             FROM tree_index tov
                             WHERE tov.channel_id = ?
                         ) t
                         WHERE parent_path_bytes = ?
                           AND path_bytes > ?
                         ORDER BY path_bytes ASC
                         LIMIT ?",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare overlay cursor-paginated list_dir",
                            err,
                        )
                    })?;
                stmt.query_map(
                    params![
                        st.base.get(),
                        st.overlay.get(),
                        st.overlay.get(),
                        dir_bytes.as_slice(),
                        cursor_path_bytes.as_slice(),
                        limit_plus_one,
                    ],
                    RawTreeIndexRow::from_duckdb_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute overlay cursor-paginated list_dir",
                        err,
                    )
                })?
                .collect::<duckdb::Result<Vec<_>>>()
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "read list_dir row", err)
                })?
            } else {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                                latest_change, modified_unix_ns, has_conflicts
                         FROM tree_index
                         WHERE channel_id = ?
                           AND parent_path_bytes = ?
                           AND path_bytes > ?
                         ORDER BY path_bytes ASC
                         LIMIT ?",
                    )
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "prepare cursor-paginated list_dir",
                            err,
                        )
                    })?;
                stmt.query_map(
                    params![
                        st.base.get(),
                        dir_bytes.as_slice(),
                        cursor_path_bytes.as_slice(),
                        limit_plus_one,
                    ],
                    RawTreeIndexRow::from_duckdb_row,
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute cursor-paginated list_dir",
                        err,
                    )
                })?
                .collect::<duckdb::Result<Vec<_>>>()
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "read list_dir row", err)
                })?
            }
        } else if st.is_overlay() {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM (
                         SELECT path_bytes, parent_path_bytes, node_kind, root_change, root_off,
                                byte_length, latest_change, modified_unix_ns, has_conflicts
                         FROM tree_index tb
                         WHERE tb.channel_id = ?
                           AND NOT EXISTS (
                               SELECT 1 FROM patchfs_aux_path_overlay o
                               WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                           )
                         UNION ALL
                         SELECT path_bytes, parent_path_bytes, node_kind, root_change, root_off,
                                byte_length, latest_change, modified_unix_ns, has_conflicts
                         FROM tree_index tov
                         WHERE tov.channel_id = ?
                     ) t
                     WHERE parent_path_bytes = ?
                     ORDER BY path_bytes ASC
                     LIMIT ?",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare overlay list_dir",
                        err,
                    )
                })?;
            stmt.query_map(
                params![
                    st.base.get(),
                    st.overlay.get(),
                    st.overlay.get(),
                    dir_bytes.as_slice(),
                    limit_plus_one,
                ],
                RawTreeIndexRow::from_duckdb_row,
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "execute overlay list_dir", err)
            })?
            .collect::<duckdb::Result<Vec<_>>>()
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read list_dir row", err)
            })?
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT path_bytes, node_kind, root_change, root_off, byte_length,
                            latest_change, modified_unix_ns, has_conflicts
                     FROM tree_index
                     WHERE channel_id = ?
                       AND parent_path_bytes = ?
                     ORDER BY path_bytes ASC
                     LIMIT ?",
                )
                .map_err(|err| {
                    PatchError::with_source(PatchErrorCode::Storage, "prepare list_dir", err)
                })?;
            stmt.query_map(
                params![st.base.get(), dir_bytes.as_slice(), limit_plus_one],
                RawTreeIndexRow::from_duckdb_row,
            )
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "execute list_dir", err)
            })?
            .collect::<duckdb::Result<Vec<_>>>()
            .map_err(|err| {
                PatchError::with_source(PatchErrorCode::Storage, "read list_dir row", err)
            })?
        };
        for raw_row in collected {
            let stat = raw_row.into_node_stat()?;
            let name = stat.path.parts().last().cloned().unwrap_or_default();
            let path = stat.path.clone();
            entries.push(TreeEntry { name, path, stat });
        }

        if !dir_explicit && entries.is_empty() {
            let has_children = if cursor.is_none() {
                false
            } else if st.is_overlay() {
                conn.prepare_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM tree_index tb
                        WHERE tb.channel_id = ? AND tb.parent_path_bytes = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM patchfs_aux_path_overlay o
                              WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                          )
                        UNION ALL
                        SELECT 1 FROM tree_index tov
                        WHERE tov.channel_id = ? AND tov.parent_path_bytes = ?
                     )",
                )
                .and_then(|mut s| {
                    s.query_row(
                        params![
                            st.base.get(),
                            dir_bytes.as_slice(),
                            st.overlay.get(),
                            st.overlay.get(),
                            dir_bytes.as_slice()
                        ],
                        |r| r.get(0),
                    )
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "check overlay implicit directory children in list_dir",
                        err,
                    )
                })?
            } else {
                conn.prepare_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM tree_index
                        WHERE channel_id = ? AND parent_path_bytes = ?
                     )",
                )
                .and_then(|mut s| {
                    s.query_row(params![st.base.get(), dir_bytes.as_slice()], |r| r.get(0))
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "check implicit directory children in list_dir",
                        err,
                    )
                })?
            };
            if !has_children {
                return Err(PatchError::new(
                    PatchErrorCode::NotFound,
                    format!(
                        "directory `{}` not found on channel {channel}",
                        String::from_utf8_lossy(&dir_bytes)
                    ),
                ));
            }
        }

        let limit_usize = limit as usize;
        let has_more = entries.len() > limit_usize;
        if has_more {
            entries.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            entries.last().map(|e| e.name.clone())
        } else {
            None
        };
        Ok(ListDirPage {
            entries,
            next_cursor,
        })
    }

    fn read_alive_vertices(
        &self,
        channel: ChannelId,
        path: &BytePath,
    ) -> PatchResult<Vec<VertexRecord>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let path_bytes = encode_byte_path(path);

        if let Some(&root) = inner
            .cache
            .hot_path_to_root
            .get(&(st.overlay, path_bytes.clone()))
            && let Some(entry) = inner.cache.hot_nodes.get(&(st.overlay, root))
            && entry.split_epoch == inner.cache.vertex_split_epoch
        {
            if entry.stat.kind == NodeKind::Directory {
                return Err(PatchError::new(
                    PatchErrorCode::IsDirectory,
                    "cannot read byte stream from directory node",
                ));
            }
            return Ok(entry.alive.clone());
        }

        let conn = &inner.conn;
        let Some(raw_row) = stat_tree_index_row(conn, st, &path_bytes)? else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                "path not found on channel",
            ));
        };
        if NodeKind::from_u8(raw_row.kind_raw)? == NodeKind::Directory {
            return Err(PatchError::new(
                PatchErrorCode::IsDirectory,
                "cannot read byte stream from directory node",
            ));
        }
        let node_root =
            VertexAnchor::new(ChangeId::from_bytes(raw_row.root_change), raw_row.root_off);
        let node_end = node_root.paired_node_end()?;
        let edge_ch = effective_node_channel(conn, st, node_root)?.ok_or_else(|| {
            PatchError::new(PatchErrorCode::NotFound, "node deleted in channel overlay")
        })?;

        let mut edges = BTreeSet::new();
        let mut vertices = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT
                        e.from_change,
                        e.from_off,
                        e.to_change,
                        e.to_off,
                        e.edge_flag,
                        e.introduced_by,
                        v.end_off      AS to_end_off,
                        v.chunk_hash   AS to_chunk_hash,
                        v.chunk_off    AS to_chunk_off
                     FROM edges e
                     LEFT JOIN vertices v
                       ON v.change_id        = e.to_change
                      AND v.start_off        = e.to_off
                     WHERE e.channel_id       = ?
                       AND e.node_root_change = ?
                       AND e.node_root_off    = ?
                       AND (e.edge_flag & 32) = 0",
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "prepare Template 4a scoped node graph load",
                        err,
                    )
                })?;
            let rows = stmt
                .query_map(
                    params![
                        edge_ch.get(),
                        node_root.change_id.as_slice(),
                        node_root.start_off
                    ],
                    |r| {
                        Ok((
                            row_blob32(r, 0)?,
                            r.get::<_, u64>(1)?,
                            row_blob32(r, 2)?,
                            r.get::<_, u64>(3)?,
                            r.get::<_, u8>(4)?,
                            row_blob32(r, 5)?,
                            r.get::<_, Option<u64>>(6)?,
                            row_opt_blob32(r, 7)?,
                            r.get::<_, Option<u64>>(8)?,
                        ))
                    },
                )
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "execute Template 4a scoped node graph load",
                        err,
                    )
                })?;
            for row in rows {
                let (fc, fo, tc, to, flags_raw, ib, end_opt, hash_opt, coff_opt) =
                    row.map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read Template 4a row",
                            err,
                        )
                    })?;
                let from = VertexAnchor::new(ChangeId::from_bytes(fc), fo);
                let to_anchor = VertexAnchor::new(ChangeId::from_bytes(tc), to);
                edges.insert(EdgeRecord {
                    node_root,
                    from,
                    to: to_anchor,
                    flags: EdgeFlags::from_bits(flags_raw),
                    introduced_by: ChangeId::from_bytes(ib),
                });
                if let (Some(end_off), Some(hash_arr), Some(chunk_off)) =
                    (end_opt, hash_opt, coff_opt)
                {
                    let id = VertexId::new(to_anchor.change_id, to_anchor.start_off, end_off)?;
                    let chunk = ChunkSlice {
                        chunk_hash: ChunkHash::from_bytes(hash_arr),
                        chunk_off,
                        len: id.len(),
                    };
                    vertices.insert(to_anchor, VertexRecord::new(id, chunk)?);
                }
            }
        }

        let node = NodeGraphState {
            node_root,
            node_end,
            kind: NodeKind::ByteStream,
            edges,
            resolved_conflicts: BTreeMap::new(),
            modified_unix_ns: 0,
            touching_changes: BTreeSet::new(),
        };
        node.linearize_alive_vertices(&vertices)
    }

    fn channel_heads(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let _ = cache.channel_info(channel)?;
        let st = cache.channel_storage(channel);
        let track = ensure_storage_change_track(conn, cache, st)?;
        Ok(track.heads.iter().copied().collect())
    }

    fn get_change(&self, change_id: ChangeId) -> PatchResult<Option<ChangeRecord>> {
        let inner = self.lock_inner()?;
        let committed: bool = inner
            .conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM changes WHERE change_id = ?)")
            .and_then(|mut s| s.query_row(params![change_id.as_slice()], |r| r.get(0)))
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "verify committed change_id in DuckDB changes",
                    err,
                )
            })?;
        if !committed {
            return Ok(None);
        }
        load_change_record(self.patch_store.as_ref(), &inner.cache, change_id)
    }

    fn get_vertex(&self, anchor: VertexAnchor) -> PatchResult<Option<VertexRecord>> {
        let mut inner = self.lock_inner()?;
        if let Some(&rec) = inner.cache.vertex_point_cache.get(&anchor) {
            return Ok(Some(rec));
        }
        let rec = get_vertex_on_conn(&inner.conn, anchor)?;
        if let Some(v) = rec {
            inner.cache.cache_vertex_point(v);
        }
        Ok(rec)
    }

    fn list_node_edges(&self, channel: ChannelId, path: &BytePath) -> PatchResult<Vec<EdgeRecord>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let key = encode_byte_path(path);
        let Some(root) = lookup_tree_index_root(&inner.conn, st, &key)? else {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                "path not found on channel",
            ));
        };
        let node = load_node_state(&inner.conn, st, root)?.ok_or_else(|| {
            PatchError::new(PatchErrorCode::Corrupt, "missing node graph for path")
        })?;
        Ok(node.edges.into_iter().collect())
    }

    fn apply_change(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
    ) -> PatchResult<ApplyOutcome> {
        Ok(self.apply_change_with_heads(target_channel, change)?.0)
    }

    fn apply_change_with_heads(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
    ) -> PatchResult<(ApplyOutcome, Option<Vec<(Uuid, u64, Vec<VertexRecord>)>>)> {
        self.apply_change_with_heads_and_limit(target_channel, change, None)
    }

    fn apply_change_with_heads_and_limit(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
        max_logical_file_size: Option<u64>,
    ) -> PatchResult<(ApplyOutcome, Option<Vec<(Uuid, u64, Vec<VertexRecord>)>>)> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let ch_info = cache.channel_info(target_channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {target_channel} is read-only"),
            ));
        }
        let initial_st = cache.channel_storage(target_channel);
        let initial_base_refcount = cache.base_refcount(initial_st.base);
        let (already_applied, next_seq, mut applied_sorted) = {
            let track = ensure_storage_change_track(conn, cache, initial_st)?;
            if track.applied.contains(&change.id) {
                (true, 0, Vec::new())
            } else {
                let mut sorted: Vec<ChangeId> = Vec::with_capacity(track.applied.len() + 1);
                sorted.extend(track.applied.iter().copied());
                sorted.push(change.id);
                sorted.sort_unstable();
                (false, track.max_seq.saturating_add(1), sorted)
            }
        };
        if already_applied {
            return Ok((
                ApplyOutcome {
                    change_id: change.id,
                    already_applied: true,
                    new_conflicts: Vec::new(),
                    head_state: ch_info.head_state,
                },
                Some(Vec::new()),
            ));
        }
        applied_sorted.dedup();

        let next_storage_id = cache.next_storage_id;
        let had_prior_conflicts = cache
            .storage_has_conflicts
            .get(&initial_st.overlay)
            .copied()
            .unwrap_or(false)
            || cache
                .storage_has_conflicts
                .get(&initial_st.base)
                .copied()
                .unwrap_or(false);
        let init_deleted_edges = cache.has_any_deleted_node_edges;
        let init_tree_div = cache.has_any_tree_div;
        let init_resolved_conflicts = cache.has_any_resolved_conflicts;
        let init_resolved_tree_conflicts = cache.has_any_resolved_tree_conflicts;
        let current_split_epoch = cache.vertex_split_epoch;

        let has_complex_op_upfront = change.ops.iter().any(|op| {
            matches!(
                op,
                PatchOp::DeletePath { .. }
                    | PatchOp::MovePath { .. }
                    | PatchOp::ResolveConflict { .. }
            )
        });
        if !has_complex_op_upfront {
            let _ = ensure_storage_path_digests(conn, cache, initial_st)?;
        }

        // Pre-clone any hot cached nodes referenced by Splice ops BEFORE entering tx
        // ONLY when `target_channel` already has an exclusive overlay or unshared base,
        // guaranteeing we never seed `TxNodeCache` with `is_new = false` across a fresh CoW overlay.
        let mut hot_snapshots: HashMap<VertexAnchor, CachedNodeEntry> = HashMap::new();
        if initial_st.is_overlay() || initial_base_refcount <= 1 {
            for op in &change.ops {
                if let PatchOp::Splice { node_root, .. } = op
                    && let Some(entry) = cache.hot_nodes.get(&(initial_st.overlay, *node_root))
                    && entry.split_epoch == current_split_epoch
                {
                    hot_snapshots.insert(*node_root, entry.clone());
                }
            }
        }

        let preferred_patch_uuid = self
            .patch_store
            .as_ref()
            .and_then(|s| s.get_patch_uuid_for_change(change.id).ok().flatten())
            .unwrap_or_else(|| self.uuid_clock.next());

        struct TxApplyResult {
            st: ChannelStorage,
            cow_detached: bool,
            patch_uuid: Uuid,
            stream_heads: Vec<(Uuid, u64, Vec<VertexRecord>)>,
            outcome: ApplyOutcome,
            applied_splits: Vec<SplitApplied>,
            wrote_deleted_edges: bool,
            wrote_tree_div: bool,
            wrote_resolved_conflicts: bool,
            wrote_resolved_tree_conflicts: bool,
            has_any_conflicts_after: bool,
            hot_candidate: Option<CachedNodeEntry>,
            invalidate_eff_hot: bool,
            had_complex_tree_op: bool,
            digest_updates: BTreeMap<Vec<u8>, [u8; 32]>,
        }

        let cached_scope_id = cache
            .channel_scopes
            .get(&target_channel)
            .copied()
            .unwrap_or(0);
        let tx_guard = TxGuard::begin(conn)?;
        let tx = tx_guard.conn;

        let tx_res: TxApplyResult = (|| -> PatchResult<TxApplyResult> {
            let prior_conflict_ids: BTreeSet<u64> = if had_prior_conflicts {
                list_conflicts_on_storage_channel(
                    tx,
                    cache,
                    self.patch_store.as_ref(),
                    initial_st,
                    None,
                    None,
                    init_tree_div,
                    init_resolved_conflicts,
                    init_resolved_tree_conflicts,
                    current_split_epoch,
                )?
                .into_iter()
                .map(|c| c.conflict_id)
                .collect()
            } else {
                BTreeSet::new()
            };

            // True O(1) per-object lazy CoW overlay allocation: copies ZERO rows from base.
            let (st, cow_detached) = ensure_writable_overlay(
                tx,
                target_channel,
                initial_st,
                initial_base_refcount,
                next_storage_id,
                init_resolved_tree_conflicts,
                init_tree_div,
            )?;

            let scope_id = cached_scope_id;

            // Insert shredded change header (zero VARIANT) + UUIDv7 causal deps + watermark.
            let (was_new_change, patch_uuid) = insert_change_record(
                tx,
                change,
                preferred_patch_uuid,
                scope_id,
                0.0,
                0.0,
                &cache.change_patch_uuids,
            )?;
            let brand_new_cid = if was_new_change {
                Some(change.id)
            } else {
                None
            };

            // Fast bulk DuckDB Appender path for large batches of brand-new CreatePath ops
            // (e.g. upsert_paths_batch): zero per-file prepared statements and zero conflicts.
            if brand_new_cid == Some(change.id)
                && change.ops.len() >= 16
                && !cow_detached
                && !st.is_overlay()
                && !had_prior_conflicts
                && !init_tree_div
                && !init_resolved_conflicts
                && !init_resolved_tree_conflicts
                && change
                    .ops
                    .iter()
                    .all(|op| matches!(op, PatchOp::CreatePath { .. }))
            {
                let mut existing_paths: HashSet<Vec<u8>> = HashSet::new();
                {
                    let mut stmt = tx
                        .prepare_cached("SELECT path_bytes FROM tree_index WHERE channel_id = ?")
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "check existing paths for bulk CreatePath",
                                err,
                            )
                        })?;
                    let rows = stmt
                        .query_map(params![st.overlay.get()], |r| r.get::<_, Vec<u8>>(0))
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "scan existing paths for bulk CreatePath",
                                err,
                            )
                        })?;
                    for row in rows {
                        existing_paths.insert(row.map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "read existing path bytes",
                                err,
                            )
                        })?);
                    }
                }
                let mut batch_seen: HashSet<Vec<u8>> = HashSet::with_capacity(change.ops.len());
                let mut all_fresh = true;
                for op in &change.ops {
                    if let PatchOp::CreatePath { path, .. } = op {
                        let k = encode_byte_path(path);
                        if existing_paths.contains(&k) || !batch_seen.insert(k) {
                            all_fresh = false;
                            break;
                        }
                    }
                }
                if all_fresh {
                    let mut v_app = tx.appender("vertices").map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "open DuckDB Appender for vertices",
                            err,
                        )
                    })?;
                    let mut e_app = tx.appender("edges").map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "open DuckDB Appender for edges",
                            err,
                        )
                    })?;
                    let mut m_app = tx.appender("patchfs_aux_node_meta").map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "open DuckDB Appender for patchfs_aux_node_meta",
                            err,
                        )
                    })?;
                    let mut nt_app = tx.appender("patchfs_aux_node_touching").map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "open DuckDB Appender for patchfs_aux_node_touching",
                            err,
                        )
                    })?;
                    let mut t_app = tx.appender("tree_index").map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "open DuckDB Appender for tree_index",
                            err,
                        )
                    })?;
                    let mut stream_heads = Vec::new();
                    let mut digest_updates: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
                    let ch_raw = st.overlay.get();
                    let cid_slice = change.id.as_slice();
                    let zero_hash = ChunkHash::ZERO.as_slice();

                    for op in &change.ops {
                        let PatchOp::CreatePath {
                            path,
                            kind,
                            node_root,
                            inserted_vertices,
                        } = op
                        else {
                            unreachable!()
                        };
                        let node_end = node_root.paired_node_end()?;
                        let root_u = self.uuid_clock.next();
                        let end_u = self.uuid_clock.next();
                        v_app
                            .append_row(params![
                                node_root.change_id.as_slice(),
                                node_root.start_off,
                                node_root.start_off,
                                zero_hash,
                                0u64,
                                root_u,
                            ])
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "append bulk root sentinel vertex",
                                    err,
                                )
                            })?;
                        v_app
                            .append_row(params![
                                node_end.change_id.as_slice(),
                                node_end.start_off,
                                node_end.start_off,
                                zero_hash,
                                0u64,
                                end_u,
                            ])
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "append bulk end sentinel vertex",
                                    err,
                                )
                            })?;
                        for v in inserted_vertices {
                            let vu = self.uuid_clock.next();
                            v_app
                                .append_row(params![
                                    v.id.change_id.as_slice(),
                                    v.id.start_off,
                                    v.id.end_off,
                                    v.chunk.chunk_hash.as_slice(),
                                    v.chunk.chunk_off,
                                    vu,
                                ])
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "append bulk data vertex",
                                        err,
                                    )
                                })?;
                        }

                        let mut new_node = NodeGraphState::new(
                            *node_root,
                            *kind,
                            change.id,
                            change.timestamp_unix_ns,
                        )?;
                        wire_inserted_chain(
                            &mut new_node,
                            *node_root,
                            node_end,
                            inserted_vertices,
                            change.id,
                        );
                        for edge in &new_node.edges {
                            e_app
                                .append_row(params![
                                    ch_raw,
                                    edge.node_root.change_id.as_slice(),
                                    edge.node_root.start_off,
                                    edge.from.change_id.as_slice(),
                                    edge.from.start_off,
                                    edge.to.change_id.as_slice(),
                                    edge.to.start_off,
                                    edge.flags.bits(),
                                    edge.introduced_by.as_slice(),
                                ])
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "append bulk edge",
                                        err,
                                    )
                                })?;
                        }
                        let mut verts_map = BTreeMap::new();
                        for &v in inserted_vertices {
                            verts_map.insert(v.id.anchor(), v);
                        }
                        let lookup =
                            DuckDbAncestry::new(tx, cache, self.patch_store.as_ref(), Some(change));
                        let digest = compute_path_content_digest_with(
                            &lookup,
                            &verts_map,
                            path,
                            *node_root,
                            &new_node,
                            None,
                            None,
                            None,
                            &BTreeMap::new(),
                        )?;
                        drop(lookup);
                        m_app
                            .append_row(params![
                                ch_raw,
                                node_root.change_id.as_slice(),
                                node_root.start_off,
                                *kind as u8,
                                change.timestamp_unix_ns,
                                digest.as_slice(),
                            ])
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "append bulk patchfs_aux_node_meta",
                                    err,
                                )
                            })?;
                        nt_app
                            .append_row(params![
                                ch_raw,
                                node_root.change_id.as_slice(),
                                node_root.start_off,
                                cid_slice,
                            ])
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "append bulk patchfs_aux_node_touching",
                                    err,
                                )
                            })?;
                        let path_bytes = encode_byte_path(path);
                        let parent_bytes = encode_byte_path(&parent_byte_path(path));
                        let byte_len = checked_vertex_bytes(inserted_vertices)?;
                        let obj_uuid = self.uuid_clock.next();
                        let tag_uuid = self.uuid_clock.next();
                        t_app
                            .append_row(params![
                                ch_raw,
                                path_bytes.as_slice(),
                                parent_bytes.as_slice(),
                                *kind as u8,
                                node_root.change_id.as_slice(),
                                node_root.start_off,
                                byte_len,
                                cid_slice,
                                change.timestamp_unix_ns,
                                false,
                                obj_uuid,
                                Option::<Uuid>::None,
                                tag_uuid,
                            ])
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "append bulk tree_index",
                                    err,
                                )
                            })?;
                        digest_updates.insert(path_bytes, digest);
                        if *kind == NodeKind::ByteStream {
                            stream_heads.push((obj_uuid, byte_len, inserted_vertices.clone()));
                        }
                    }
                    v_app.flush().map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "flush bulk vertices Appender",
                            err,
                        )
                    })?;
                    e_app.flush().map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "flush bulk edges Appender",
                            err,
                        )
                    })?;
                    m_app.flush().map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "flush bulk node_meta Appender",
                            err,
                        )
                    })?;
                    nt_app.flush().map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "flush bulk node_touching Appender",
                            err,
                        )
                    })?;
                    t_app.flush().map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "flush bulk tree_index Appender",
                            err,
                        )
                    })?;
                    drop(v_app);
                    drop(e_app);
                    drop(m_app);
                    drop(nt_app);
                    drop(t_app);

                    record_channel_change_membership(tx, st, change.id, patch_uuid, next_seq)?;
                    let head_state = if let Some(base_digests) =
                        cache.storage_path_digests.get(&initial_st.overlay)
                    {
                        compute_channel_head_state_from_digests(
                            &applied_sorted,
                            base_digests,
                            &digest_updates,
                        )
                    } else {
                        compute_channel_head_state_sql(tx, st, &applied_sorted)?
                    };
                    tx.prepare_cached(
                        "UPDATE channels SET head_state = ?, head_patch_uuid = ? WHERE channel_id = ?",
                    )
                    .and_then(|mut s| {
                        s.execute(params![
                            head_state.as_slice(),
                            patch_uuid,
                            target_channel.get()
                        ])
                    })
                    .map_err(|err| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "update channels.head_state on bulk CreatePath",
                            err,
                        )
                    })?;
                    return Ok(TxApplyResult {
                        st,
                        cow_detached,
                        patch_uuid,
                        stream_heads,
                        outcome: ApplyOutcome {
                            change_id: change.id,
                            already_applied: false,
                            new_conflicts: Vec::new(),
                            head_state,
                        },
                        applied_splits: Vec::new(),
                        wrote_deleted_edges: false,
                        wrote_tree_div: false,
                        wrote_resolved_conflicts: false,
                        wrote_resolved_tree_conflicts: false,
                        has_any_conflicts_after: false,
                        hot_candidate: None,
                        invalidate_eff_hot: true,
                        had_complex_tree_op: false,
                        digest_updates,
                    });
                }
            }

            enum PreparedOp {
                CreatePath {
                    path: BytePath,
                    kind: NodeKind,
                    node_root: VertexAnchor,
                    chain: Vec<VertexRecord>,
                },
                Splice {
                    path: BytePath,
                    node_root: VertexAnchor,
                    left_anchor: VertexAnchor,
                    right_anchor: VertexAnchor,
                    deleted_groups: Vec<Vec<VertexRecord>>,
                    chain: Vec<VertexRecord>,
                },
                DeletePath {
                    path: BytePath,
                    node_root: VertexAnchor,
                },
                MovePath {
                    from_path: BytePath,
                    to_path: BytePath,
                    node_root: VertexAnchor,
                },
                ResolveConflict {
                    conflict_id: u64,
                    path: BytePath,
                    node_root: VertexAnchor,
                    action: PreparedResolution,
                },
            }

            enum PreparedResolution {
                KeepSide {
                    discard_groups: Vec<Vec<VertexRecord>>,
                    adopt_node_root: Option<VertexAnchor>,
                    delete_path: bool,
                },
                KeepBoth,
                ReplaceWithVertices {
                    discard_groups: Vec<Vec<VertexRecord>>,
                    left_anchor: VertexAnchor,
                    right_anchor: VertexAnchor,
                    chain: Vec<VertexRecord>,
                },
            }

            // Phase 1: prepare global vertices & run zero-copy splits across all ops.
            let mut prepared = Vec::with_capacity(change.ops.len());
            let mut split_cache: HashSet<(ChangeId, u64)> = HashSet::new();
            let mut applied_splits: Vec<SplitApplied> = Vec::new();
            for op in &change.ops {
                match op {
                    PatchOp::CreatePath {
                        path,
                        kind,
                        node_root,
                        inserted_vertices,
                    } => {
                        let node_end = node_root.paired_node_end()?;
                        if brand_new_cid == Some(node_root.change_id)
                            && brand_new_cid == Some(node_end.change_id)
                        {
                            tx.prepare_cached(
                                "INSERT INTO vertices (
                                    change_id, start_off, end_off, chunk_hash, chunk_off
                                 ) VALUES (?, ?, ?, ?, 0::UBIGINT), (?, ?, ?, ?, 0::UBIGINT)",
                            )
                            .and_then(|mut s| {
                                s.execute(params![
                                    node_root.change_id.as_slice(),
                                    node_root.start_off,
                                    node_root.start_off,
                                    ChunkHash::ZERO.as_slice(),
                                    node_end.change_id.as_slice(),
                                    node_end.start_off,
                                    node_end.start_off,
                                    ChunkHash::ZERO.as_slice(),
                                ])
                            })
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "insert zero-length sentinel vertices",
                                    err,
                                )
                            })?;
                        } else {
                            let mut sentinel_stmt = tx
                                .prepare_cached(
                                    "INSERT OR IGNORE INTO vertices (
                                        change_id, start_off, end_off, chunk_hash, chunk_off
                                     ) VALUES (?, ?, ?, ?, 0::UBIGINT)",
                                )
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "prepare insert zero-length sentinel vertex",
                                        err,
                                    )
                                })?;
                            for sentinel in [*node_root, node_end] {
                                sentinel_stmt
                                    .execute(params![
                                        sentinel.change_id.as_slice(),
                                        sentinel.start_off,
                                        sentinel.start_off,
                                        ChunkHash::ZERO.as_slice(),
                                    ])
                                    .map_err(|err| {
                                        PatchError::with_source(
                                            PatchErrorCode::Storage,
                                            "insert zero-length sentinel vertex",
                                            err,
                                        )
                                    })?;
                            }
                        }
                        let chain = ensure_registered_vertices_on_conn(
                            tx,
                            inserted_vertices,
                            init_deleted_edges,
                            brand_new_cid,
                            &mut applied_splits,
                        )?;
                        prepared.push(PreparedOp::CreatePath {
                            path: path.clone(),
                            kind: *kind,
                            node_root: *node_root,
                            chain,
                        });
                    }
                    PatchOp::Splice {
                        path,
                        node_root,
                        left_context,
                        right_context,
                        deleted_spans,
                        inserted_vertices,
                    } => {
                        // Fast path: interior splice `[B, C)` strictly inside ONE hot covering
                        // vertex `[A, D)` (`A < B < C < D`) performs a combined double-split
                        // in half the SQL statements and zero redundant anchor/span probes.
                        let fast_covering = if applied_splits.is_empty()
                            && deleted_spans.len() == 1
                            && !deleted_spans[0].is_empty()
                            && (*left_context
                                == ContextAnchor::AfterSpanEnd {
                                    change_id: deleted_spans[0].change_id,
                                    end_off: deleted_spans[0].start_off,
                                })
                            && (*right_context
                                == ContextAnchor::BeforeSpanStart {
                                    change_id: deleted_spans[0].change_id,
                                    start_off: deleted_spans[0].end_off,
                                }) {
                            let span = deleted_spans[0];
                            hot_snapshots.get(node_root).and_then(|entry| {
                                let probe = VertexAnchor::new(span.change_id, span.start_off);
                                entry
                                    .vertices
                                    .range(..=probe)
                                    .next_back()
                                    .map(|(_, &rec)| rec)
                                    .filter(|rec| {
                                        rec.id.change_id == span.change_id
                                            && rec.id.start_off < span.start_off
                                            && span.end_off < rec.id.end_off
                                    })
                            })
                        } else {
                            None
                        };

                        if let Some(covering) = fast_covering {
                            let span = deleted_spans[0];
                            let (mid_rec, two_splits) = ensure_double_split_interior_on_conn(
                                tx,
                                covering,
                                span.start_off,
                                span.end_off,
                                init_deleted_edges,
                            )?;
                            split_cache.insert((span.change_id, span.start_off));
                            split_cache.insert((span.change_id, span.end_off));
                            applied_splits.extend_from_slice(&two_splits);

                            let left_anchor = covering.id.anchor();
                            let right_anchor = VertexAnchor::new(span.change_id, span.end_off);
                            let chain = ensure_registered_vertices_on_conn(
                                tx,
                                inserted_vertices,
                                init_deleted_edges,
                                brand_new_cid,
                                &mut applied_splits,
                            )?;
                            prepared.push(PreparedOp::Splice {
                                path: path.clone(),
                                node_root: *node_root,
                                left_anchor,
                                right_anchor,
                                deleted_groups: vec![vec![mid_rec]],
                                chain,
                            });
                        } else {
                            for &span in deleted_spans {
                                if !span.is_empty() {
                                    if split_cache.insert((span.change_id, span.start_off))
                                        && let Some(sp) = ensure_split_at_on_conn(
                                            tx,
                                            span.change_id,
                                            span.start_off,
                                            init_deleted_edges,
                                        )?
                                    {
                                        applied_splits.push(sp);
                                    }
                                    if split_cache.insert((span.change_id, span.end_off))
                                        && let Some(sp) = ensure_split_at_on_conn(
                                            tx,
                                            span.change_id,
                                            span.end_off,
                                            init_deleted_edges,
                                        )?
                                    {
                                        applied_splits.push(sp);
                                    }
                                }
                            }
                            ensure_context_split_on_conn(
                                tx,
                                *left_context,
                                &mut split_cache,
                                init_deleted_edges,
                                &mut applied_splits,
                            )?;
                            ensure_context_split_on_conn(
                                tx,
                                *right_context,
                                &mut split_cache,
                                init_deleted_edges,
                                &mut applied_splits,
                            )?;

                            let left_anchor = resolve_context_anchor_on_conn(tx, *left_context)?;
                            let right_anchor = resolve_context_anchor_on_conn(tx, *right_context)?;
                            let chain = ensure_registered_vertices_on_conn(
                                tx,
                                inserted_vertices,
                                init_deleted_edges,
                                brand_new_cid,
                                &mut applied_splits,
                            )?;
                            let mut deleted_groups = Vec::with_capacity(deleted_spans.len());
                            for &span in deleted_spans {
                                deleted_groups.push(collect_span_vertices_on_conn(
                                    tx,
                                    span,
                                    true,
                                    init_deleted_edges,
                                    &mut applied_splits,
                                )?);
                            }
                            prepared.push(PreparedOp::Splice {
                                path: path.clone(),
                                node_root: *node_root,
                                left_anchor,
                                right_anchor,
                                deleted_groups,
                                chain,
                            });
                        }
                    }
                    PatchOp::DeletePath { path, node_root } => {
                        prepared.push(PreparedOp::DeletePath {
                            path: path.clone(),
                            node_root: *node_root,
                        });
                    }
                    PatchOp::MovePath {
                        from_path,
                        to_path,
                        node_root,
                    } => {
                        if from_path == to_path || path_matches_prefix(to_path, from_path) {
                            return Err(PatchError::new(
                                PatchErrorCode::InvalidInput,
                                "invalid MovePath: source and destination must differ and destination must not be inside source",
                            ));
                        }
                        prepared.push(PreparedOp::MovePath {
                            from_path: from_path.clone(),
                            to_path: to_path.clone(),
                            node_root: *node_root,
                        });
                    }
                    PatchOp::ResolveConflict {
                        conflict_id,
                        path,
                        node_root,
                        action,
                        ..
                    } => {
                        let prep_action = match action {
                            ConflictResolutionAction::KeepSide {
                                discard_spans,
                                adopt_node_root,
                                delete_path,
                                ..
                            } => {
                                let mut discard_groups = Vec::with_capacity(discard_spans.len());
                                for &span in discard_spans {
                                    discard_groups.push(collect_span_vertices_on_conn(
                                        tx,
                                        span,
                                        false,
                                        init_deleted_edges,
                                        &mut applied_splits,
                                    )?);
                                }
                                PreparedResolution::KeepSide {
                                    discard_groups,
                                    adopt_node_root: *adopt_node_root,
                                    delete_path: *delete_path,
                                }
                            }
                            ConflictResolutionAction::KeepBoth => PreparedResolution::KeepBoth,
                            ConflictResolutionAction::ReplaceWithVertices {
                                discard_spans,
                                left_context,
                                right_context,
                                replacement_vertices,
                            } => {
                                for &span in discard_spans {
                                    if !span.is_empty() {
                                        if split_cache.insert((span.change_id, span.start_off))
                                            && let Some(sp) = ensure_split_at_on_conn(
                                                tx,
                                                span.change_id,
                                                span.start_off,
                                                init_deleted_edges,
                                            )?
                                        {
                                            applied_splits.push(sp);
                                        }
                                        if split_cache.insert((span.change_id, span.end_off))
                                            && let Some(sp) = ensure_split_at_on_conn(
                                                tx,
                                                span.change_id,
                                                span.end_off,
                                                init_deleted_edges,
                                            )?
                                        {
                                            applied_splits.push(sp);
                                        }
                                    }
                                }
                                ensure_context_split_on_conn(
                                    tx,
                                    *left_context,
                                    &mut split_cache,
                                    init_deleted_edges,
                                    &mut applied_splits,
                                )?;
                                ensure_context_split_on_conn(
                                    tx,
                                    *right_context,
                                    &mut split_cache,
                                    init_deleted_edges,
                                    &mut applied_splits,
                                )?;
                                let left_anchor =
                                    resolve_context_anchor_on_conn(tx, *left_context)?;
                                let right_anchor =
                                    resolve_context_anchor_on_conn(tx, *right_context)?;
                                let chain = ensure_registered_vertices_on_conn(
                                    tx,
                                    replacement_vertices,
                                    init_deleted_edges,
                                    brand_new_cid,
                                    &mut applied_splits,
                                )?;
                                let mut discard_groups = Vec::with_capacity(discard_spans.len());
                                for &span in discard_spans {
                                    discard_groups.push(collect_span_vertices_on_conn(
                                        tx,
                                        span,
                                        true,
                                        init_deleted_edges,
                                        &mut applied_splits,
                                    )?);
                                }
                                PreparedResolution::ReplaceWithVertices {
                                    discard_groups,
                                    left_anchor,
                                    right_anchor,
                                    chain,
                                }
                            }
                        };
                        prepared.push(PreparedOp::ResolveConflict {
                            conflict_id: *conflict_id,
                            path: path.clone(),
                            node_root: *node_root,
                            action: prep_action,
                        });
                    }
                }
            }
            // Phase 2: apply prepared ops onto `st` inside this transaction.
            let mut node_cache = TxNodeCache::default();
            if !cow_detached {
                for entry in hot_snapshots.values() {
                    node_cache.seed_from_hot(entry, &applied_splits);
                }
            }
            let mut touched_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut deleted_object_uuids: Vec<Uuid> = Vec::new();
            let mut known_active_roots: HashMap<Vec<u8>, VertexAnchor> = HashMap::new();
            let mut freshly_inserted: HashMap<Vec<u8>, (Uuid, u64)> = HashMap::new();
            let mut wrote_deleted_edges = false;
            let mut wrote_tree_div = false;
            let mut wrote_resolved_conflicts = false;
            let mut wrote_resolved_tree_conflicts = false;
            let mut had_complex_tree_op = false;

            let lookup = DuckDbAncestry::new(tx, cache, self.patch_store.as_ref(), Some(change));
            for op in prepared {
                match op {
                    PreparedOp::CreatePath {
                        path,
                        kind,
                        node_root,
                        chain,
                    } => {
                        let key = encode_byte_path(&path);
                        let mut new_node = NodeGraphState::new(
                            node_root,
                            kind,
                            change.id,
                            change.timestamp_unix_ns,
                        )?;
                        let node_end = new_node.node_end;
                        wire_inserted_chain(&mut new_node, node_root, node_end, &chain, change.id);
                        let mut preloaded = BTreeMap::new();
                        for &v in &chain {
                            preloaded.insert(v.id.anchor(), v);
                        }

                        if let Some(existing_root) = lookup_tree_index_root(tx, st, &key)? {
                            if existing_root != node_root {
                                if node_cache.load(tx, st, existing_root)?.is_none() {
                                    return Err(PatchError::new(
                                        PatchErrorCode::Corrupt,
                                        "existing tree_index anchor missing from DuckDB nodes",
                                    ));
                                }
                                node_cache.insert_new(new_node, Some(preloaded));
                                let mut div =
                                    load_tree_divergence(tx, st.overlay, &key)?.unwrap_or_default();
                                div.competing_roots
                                    .entry(existing_root.change_id)
                                    .or_insert(existing_root);
                                div.competing_roots.insert(node_root.change_id, node_root);
                                save_tree_divergence(tx, st.overlay, &key, Some(&div))?;
                                wrote_tree_div = true;
                                if let Some((_, &winner_root)) = div.competing_roots.iter().next() {
                                    let winner =
                                        node_cache.load(tx, st, winner_root)?.ok_or_else(|| {
                                            PatchError::new(
                                                PatchErrorCode::Corrupt,
                                                "missing winning divergence root",
                                            )
                                        })?;
                                    upsert_tree_index_row(
                                        tx,
                                        st,
                                        TreeIndexWrite {
                                            path: &path,
                                            node_kind: winner.node.kind,
                                            root: winner_root,
                                            byte_length: 0,
                                            latest_change: winner
                                                .node
                                                .deterministic_latest_change(),
                                            modified_unix_ns: winner.node.modified_unix_ns,
                                            has_conflicts: true,
                                        },
                                    )?;
                                }
                            }
                        } else {
                            let new_kind = new_node.kind;
                            let new_latest = new_node.deterministic_latest_change();
                            let new_mtime = new_node.modified_unix_ns;
                            let byte_len = checked_vertex_bytes(&chain)?;
                            let obj_uuid = self.uuid_clock.next();
                            node_cache.insert_new(new_node, Some(preloaded));
                            insert_new_tree_index_row(
                                tx,
                                st,
                                TreeIndexWrite {
                                    path: &path,
                                    node_kind: new_kind,
                                    root: node_root,
                                    byte_length: byte_len,
                                    latest_change: new_latest,
                                    modified_unix_ns: new_mtime,
                                    has_conflicts: false,
                                },
                                obj_uuid,
                            )?;
                            freshly_inserted.insert(key.clone(), (obj_uuid, byte_len));
                            known_active_roots.insert(key.clone(), node_root);
                        }
                        touched_paths.insert(key);
                    }

                    PreparedOp::Splice {
                        path,
                        node_root,
                        left_anchor,
                        right_anchor,
                        deleted_groups,
                        chain,
                    } => {
                        let key = encode_byte_path(&path);
                        let present = node_cache.load(tx, st, node_root)?.is_some();
                        if !present
                            && let Some((del_path, deleter_cid, resurrected_node)) =
                                load_deleted_node(tx, st, node_root)?
                        {
                            if lookup.are_concurrent(deleter_cid, change.id)? {
                                let del_key = encode_byte_path(&del_path);
                                remove_deleted_node_record(tx, st, node_root)?;
                                let res_kind = resurrected_node.kind;
                                let res_latest = resurrected_node.deterministic_latest_change();
                                let res_mtime = resurrected_node.modified_unix_ns;
                                node_cache.insert_resurrected(resurrected_node);
                                upsert_tree_index_row(
                                    tx,
                                    st,
                                    TreeIndexWrite {
                                        path: &del_path,
                                        node_kind: res_kind,
                                        root: node_root,
                                        byte_length: 0,
                                        latest_change: res_latest,
                                        modified_unix_ns: res_mtime,
                                        has_conflicts: true,
                                    },
                                )?;
                                let mut div = load_tree_divergence(tx, st.overlay, &del_key)?
                                    .unwrap_or_default();
                                div.concurrent_deletes.insert(deleter_cid);
                                save_tree_divergence(tx, st.overlay, &del_key, Some(&div))?;
                                wrote_tree_div = true;
                                touched_paths.insert(del_key);
                            } else {
                                return Err(PatchError::new(
                                    PatchErrorCode::NotFound,
                                    "cannot splice deleted path",
                                ));
                            }
                        }

                        let staged = node_cache.load(tx, st, node_root)?.ok_or_else(|| {
                            PatchError::new(
                                PatchErrorCode::InvalidRevision,
                                format!(
                                    "target node root ({}, {}) absent on channel {target_channel}",
                                    node_root.change_id, node_root.start_off
                                ),
                            )
                        })?;
                        if staged.node.kind == NodeKind::Directory {
                            return Err(PatchError::new(
                                PatchErrorCode::IsDirectory,
                                "cannot splice byte spans on directory node",
                            ));
                        }

                        for ctx_anchor in [left_anchor, right_anchor] {
                            if ctx_anchor != staged.node.node_root
                                && ctx_anchor != staged.node.node_end
                                && !staged.node.has_active_incoming_edge(ctx_anchor)
                            {
                                return Err(PatchError::new(
                                    PatchErrorCode::InvalidRevision,
                                    format!(
                                        "context anchor ({}, {}) not present in node graph on channel {target_channel}",
                                        ctx_anchor.change_id, ctx_anchor.start_off
                                    ),
                                ));
                            }
                        }

                        mark_deleted_spans(
                            &mut staged.node,
                            left_anchor,
                            &deleted_groups,
                            change.id,
                        );
                        wire_inserted_chain(
                            &mut staged.node,
                            left_anchor,
                            right_anchor,
                            &chain,
                            change.id,
                        );
                        if let Some(pv) = staged.preloaded_vertices.as_mut() {
                            for &v in &chain {
                                pv.insert(v.id.anchor(), v);
                            }
                            for grp in &deleted_groups {
                                for &v in grp {
                                    pv.insert(v.id.anchor(), v);
                                }
                            }
                        }
                        if staged.node.touching_changes.insert(change.id) {
                            staged.new_touching.push(change.id);
                        }
                        staged.node.modified_unix_ns =
                            staged.node.modified_unix_ns.max(change.timestamp_unix_ns);
                        staged.dirty = true;

                        // Fast path: when hot_snapshots already proves `(st.overlay, key) -> node_root`
                        // and no complex tree op ran earlier, skip `tree_index` lookup completely!
                        let mut found_owner = false;
                        let direct_owner_match = (!cow_detached
                            && !had_complex_tree_op
                            && hot_snapshots
                                .get(&node_root)
                                .is_some_and(|e| e.path_bytes == key))
                            || lookup_tree_index_root(tx, st, &key)? == Some(node_root);
                        if direct_owner_match {
                            known_active_roots.insert(key.clone(), node_root);
                            touched_paths.insert(key.clone());
                            found_owner = true;
                        } else if st.is_overlay() {
                            let mut stmt = tx
                                .prepare_cached(
                                    "SELECT path_bytes FROM tree_index tb
                                     WHERE tb.channel_id = ? AND tb.root_change = ? AND tb.root_off = ?
                                       AND NOT EXISTS (
                                           SELECT 1 FROM patchfs_aux_path_overlay o
                                           WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                                       )
                                     UNION
                                     SELECT path_bytes FROM tree_index tov
                                     WHERE tov.channel_id = ? AND tov.root_change = ? AND tov.root_off = ?
                                     UNION
                                     SELECT path_bytes FROM patchfs_aux_tree_div_roots
                                     WHERE channel_id = ? AND comp_root_change = ? AND comp_root_off = ?",
                                )
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "prepare overlay owner path lookup for splice",
                                        err,
                                    )
                                })?;
                            let rows = stmt
                                .query_map(
                                    params![
                                        st.base.get(),
                                        node_root.change_id.as_slice(),
                                        node_root.start_off,
                                        st.overlay.get(),
                                        st.overlay.get(),
                                        node_root.change_id.as_slice(),
                                        node_root.start_off,
                                        st.overlay.get(),
                                        node_root.change_id.as_slice(),
                                        node_root.start_off,
                                    ],
                                    |r| r.get::<_, Vec<u8>>(0),
                                )
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "execute overlay owner path lookup for splice",
                                        err,
                                    )
                                })?;
                            for r in rows {
                                let pb = r.map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "read overlay owner path row for splice",
                                        err,
                                    )
                                })?;
                                touched_paths.insert(pb);
                                found_owner = true;
                            }
                        } else {
                            let mut stmt = tx
                                .prepare_cached(
                                    "SELECT path_bytes FROM tree_index
                                     WHERE channel_id = ? AND root_change = ? AND root_off = ?
                                     UNION
                                     SELECT path_bytes FROM patchfs_aux_tree_div_roots
                                     WHERE channel_id = ? AND comp_root_change = ? AND comp_root_off = ?",
                                )
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "prepare owner path lookup for splice",
                                        err,
                                    )
                                })?;
                            let rows = stmt
                                .query_map(
                                    params![
                                        st.base.get(),
                                        node_root.change_id.as_slice(),
                                        node_root.start_off,
                                        st.base.get(),
                                        node_root.change_id.as_slice(),
                                        node_root.start_off,
                                    ],
                                    |r| r.get::<_, Vec<u8>>(0),
                                )
                                .map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "execute owner path lookup for splice",
                                        err,
                                    )
                                })?;
                            for r in rows {
                                let pb = r.map_err(|err| {
                                    PatchError::with_source(
                                        PatchErrorCode::Storage,
                                        "read owner path row for splice",
                                        err,
                                    )
                                })?;
                                touched_paths.insert(pb);
                                found_owner = true;
                            }
                        }
                        if !found_owner {
                            touched_paths.insert(key);
                        }
                    }

                    PreparedOp::DeletePath { path, node_root } => {
                        had_complex_tree_op = true;
                        node_cache.flush_remaining_dirty(tx, st)?;
                        node_cache.entries.clear();
                        let requested_key = encode_byte_path(&path);
                        let resolved_loc: Option<(Vec<u8>, VertexAnchor)> =
                            if let Some(active_root) =
                                lookup_tree_index_root(tx, st, &requested_key)?
                            {
                                Some((requested_key, active_root))
                            } else {
                                locate_node_path_sql(tx, st, node_root)?
                            };

                        let Some((key, active_root)) = resolved_loc else {
                            continue;
                        };
                        if active_root != node_root {
                            let mut div =
                                load_tree_divergence(tx, st.overlay, &key)?.unwrap_or_default();
                            div.concurrent_deletes.insert(change.id);
                            save_tree_divergence(tx, st.overlay, &key, Some(&div))?;
                            wrote_tree_div = true;
                            touched_paths.insert(key);
                            continue;
                        }
                        let node = load_node_state(tx, st, node_root)?.ok_or_else(|| {
                            PatchError::new(PatchErrorCode::Corrupt, "missing node for DeletePath")
                        })?;
                        let mut has_concurrent_edit = false;
                        for &tc in &node.touching_changes {
                            if lookup.are_concurrent(tc, change.id)? {
                                has_concurrent_edit = true;
                                break;
                            }
                        }
                        if has_concurrent_edit {
                            let mut div =
                                load_tree_divergence(tx, st.overlay, &key)?.unwrap_or_default();
                            div.concurrent_deletes.insert(change.id);
                            save_tree_divergence(tx, st.overlay, &key, Some(&div))?;
                            wrote_tree_div = true;
                            touched_paths.insert(key);
                        } else {
                            if node.kind == NodeKind::ByteStream
                                && let Some(del_uuid) = lookup_effective_object_uuid(tx, st, &key)?
                            {
                                deleted_object_uuids.push(del_uuid);
                            }
                            delete_tree_index_row(tx, st, &key)?;
                            move_live_node_to_deleted(tx, st, &key, change.id, &node)?;
                            wrote_deleted_edges = true;
                            save_tree_divergence(tx, st.overlay, &key, None)?;
                            delete_path_conflicts_sql(tx, st.overlay, &key)?;
                        }
                    }

                    PreparedOp::MovePath {
                        from_path,
                        to_path,
                        node_root,
                    } => {
                        had_complex_tree_op = true;
                        node_cache.flush_remaining_dirty(tx, st)?;
                        node_cache.entries.clear();
                        let from_key = encode_byte_path(&from_path);
                        let to_key = encode_byte_path(&to_path);

                        let node_opt = load_node_state(tx, st, node_root)?;
                        if node_opt.is_none()
                            && let Some((del_path, deleter_cid, mut resurrected_node)) =
                                load_deleted_node(tx, st, node_root)?
                        {
                            if lookup.are_concurrent(deleter_cid, change.id)? {
                                let del_key = encode_byte_path(&del_path);
                                let descendants = if resurrected_node.kind == NodeKind::Directory {
                                    load_dir_descendants_sql(tx, st, &del_key)?
                                } else {
                                    Vec::new()
                                };
                                remove_deleted_node_record(tx, st, node_root)?;
                                let node_end = resurrected_node.node_end;
                                resurrected_node.edges.insert(EdgeRecord {
                                    node_root,
                                    from: node_root,
                                    to: node_end,
                                    flags: EdgeFlags::ALIVE | EdgeFlags::FOLDER,
                                    introduced_by: change.id,
                                });
                                resurrected_node.touching_changes.insert(change.id);
                                resurrected_node.modified_unix_ns = resurrected_node
                                    .modified_unix_ns
                                    .max(change.timestamp_unix_ns);
                                save_node_state(tx, st, &resurrected_node, [0u8; 32])?;
                                place_node_at_path_sql(
                                    tx,
                                    st,
                                    &to_key,
                                    &to_path,
                                    node_root,
                                    &resurrected_node,
                                )?;
                                let mut div = load_tree_divergence(tx, st.overlay, &to_key)?
                                    .unwrap_or_default();
                                div.concurrent_deletes.insert(deleter_cid);
                                save_tree_divergence(tx, st.overlay, &to_key, Some(&div))?;
                                wrote_tree_div = true;
                                touched_paths.insert(to_key);
                                relocate_dir_descendants_sql(
                                    tx,
                                    st,
                                    &del_path,
                                    &to_path,
                                    descendants,
                                    change,
                                    &mut touched_paths,
                                )?;
                                continue;
                            } else {
                                return Err(PatchError::new(
                                    PatchErrorCode::NotFound,
                                    "cannot move deleted path",
                                ));
                            }
                        }

                        let mut node = node_opt.ok_or_else(|| {
                            PatchError::new(
                                PatchErrorCode::InvalidRevision,
                                format!(
                                    "target node root ({}, {}) absent on channel {target_channel}",
                                    node_root.change_id, node_root.start_off
                                ),
                            )
                        })?;

                        let active_loc: Option<Vec<u8>> =
                            locate_node_path_sql(tx, st, node_root)?.map(|(pb, _)| pb);

                        let (actual_from_key, actual_from_path) = match active_loc {
                            Some(cur_key) => {
                                if cur_key == to_key || (cur_key != from_key && to_key > cur_key) {
                                    let node_end = node.node_end;
                                    node.edges.insert(EdgeRecord {
                                        node_root,
                                        from: node_root,
                                        to: node_end,
                                        flags: EdgeFlags::ALIVE | EdgeFlags::FOLDER,
                                        introduced_by: change.id,
                                    });
                                    node.touching_changes.insert(change.id);
                                    node.modified_unix_ns =
                                        node.modified_unix_ns.max(change.timestamp_unix_ns);
                                    save_node_state(tx, st, &node, [0u8; 32])?;
                                    touched_paths.insert(cur_key.clone());
                                    if node.kind == NodeKind::Directory {
                                        touch_dir_descendants_sql(
                                            tx,
                                            st,
                                            &cur_key,
                                            change,
                                            &mut touched_paths,
                                        )?;
                                    }
                                    continue;
                                }
                                let cur_path = decode_byte_path(&cur_key)?;
                                (cur_key, cur_path)
                            }
                            None => (from_key.clone(), from_path.clone()),
                        };

                        let descendants = if node.kind == NodeKind::Directory {
                            load_dir_descendants_sql(tx, st, &actual_from_key)?
                        } else {
                            Vec::new()
                        };

                        let carried_deletes = detach_node_from_path_sql(
                            tx,
                            st,
                            &actual_from_key,
                            &actual_from_path,
                            node_root,
                            &mut touched_paths,
                        )?;

                        let node_end = node.node_end;
                        node.edges.insert(EdgeRecord {
                            node_root,
                            from: node_root,
                            to: node_end,
                            flags: EdgeFlags::ALIVE | EdgeFlags::FOLDER,
                            introduced_by: change.id,
                        });
                        node.touching_changes.insert(change.id);
                        node.modified_unix_ns = node.modified_unix_ns.max(change.timestamp_unix_ns);
                        save_node_state(tx, st, &node, [0u8; 32])?;

                        place_node_at_path_sql(tx, st, &to_key, &to_path, node_root, &node)?;
                        wrote_tree_div = true;
                        if !carried_deletes.is_empty() {
                            let mut div =
                                load_tree_divergence(tx, st.overlay, &to_key)?.unwrap_or_default();
                            div.concurrent_deletes.extend(carried_deletes);
                            save_tree_divergence(tx, st.overlay, &to_key, Some(&div))?;
                        }
                        touched_paths.insert(to_key);

                        relocate_dir_descendants_sql(
                            tx,
                            st,
                            &actual_from_path,
                            &to_path,
                            descendants,
                            change,
                            &mut touched_paths,
                        )?;
                    }

                    PreparedOp::ResolveConflict {
                        conflict_id,
                        path,
                        node_root,
                        action,
                    } => {
                        had_complex_tree_op = true;
                        node_cache.flush_remaining_dirty(tx, st)?;
                        node_cache.entries.clear();
                        let key = encode_byte_path(&path);
                        let resolved_tree_before = load_resolved_tree_conflicts(tx, st.overlay)?;
                        let active_root_before =
                            lookup_tree_index_root(tx, st, &key)?.unwrap_or(node_root);

                        // Determine whether `conflict_id` targets a TreeDivergence or OrderCycle.
                        let is_this_tree_conflict = {
                            if let Some(div) = load_tree_divergence(tx, st.overlay, &key)? {
                                let mut nodes_map = BTreeMap::new();
                                let mut cids = BTreeSet::new();
                                if let Some(n) = load_node_state(tx, st, active_root_before)? {
                                    collect_edge_change_ids(&n, &mut cids);
                                    nodes_map.insert(active_root_before, n);
                                }
                                for &cr in div.competing_roots.values() {
                                    if !nodes_map.contains_key(&cr)
                                        && let Some(cn) = load_node_state(tx, st, cr)?
                                    {
                                        collect_edge_change_ids(&cn, &mut cids);
                                        nodes_map.insert(cr, cn);
                                    }
                                }
                                let verts = load_vertices_for_change_ids(tx, &cids)?;
                                detect_tree_divergence_conflict_with(
                                    &lookup,
                                    &verts,
                                    &path,
                                    active_root_before,
                                    nodes_map.get(&active_root_before),
                                    &div,
                                    &resolved_tree_before,
                                    &nodes_map,
                                )?
                                .is_some_and(|tc| tc.conflict_id == conflict_id)
                            } else {
                                false
                            }
                        };

                        let is_this_order_cycle = {
                            if let Some(n) = load_node_state(tx, st, active_root_before)? {
                                let mut cids = BTreeSet::new();
                                collect_edge_change_ids(&n, &mut cids);
                                let verts = load_vertices_for_change_ids(tx, &cids)?;
                                let (cs, _) =
                                    detect_node_conflicts_with(&lookup, &verts, &path, &n)?;
                                cs.iter().any(|c| {
                                    c.conflict_id == conflict_id
                                        && c.kind == ConflictKind::OrderCycle
                                })
                            } else {
                                false
                            }
                        };

                        if is_this_tree_conflict {
                            if matches!(action, PreparedResolution::KeepBoth) {
                                return Err(PatchError::new(
                                    PatchErrorCode::InvalidInput,
                                    "KeepBoth is invalid for TreeDivergence; choose KeepSide or ReplaceWithBytes",
                                ));
                            }
                            tx.prepare_cached(
                                "INSERT OR REPLACE INTO patchfs_aux_resolved_tree_conflicts (
                                    channel_id, conflict_id, resolved_by
                                 ) VALUES (?, ?, ?)",
                            )
                            .and_then(|mut s| {
                                s.execute(params![
                                    st.overlay.get(),
                                    conflict_id,
                                    change.id.as_slice()
                                ])
                            })
                            .map_err(|err| {
                                PatchError::with_source(
                                    PatchErrorCode::Storage,
                                    "record resolved tree conflict",
                                    err,
                                )
                            })?;
                            wrote_resolved_tree_conflicts = true;
                        }

                        match action {
                            PreparedResolution::KeepSide {
                                discard_groups,
                                adopt_node_root,
                                delete_path,
                            } => {
                                if delete_path {
                                    if is_this_tree_conflict
                                        && let Some(div) =
                                            load_tree_divergence(tx, st.overlay, &key)?
                                    {
                                        save_tree_divergence(tx, st.overlay, &key, None)?;
                                        for &comp_root in div.competing_roots.values() {
                                            if comp_root != active_root_before {
                                                delete_live_node(tx, st, comp_root, true)?;
                                            }
                                        }
                                    }
                                    if let Some(active_root) = lookup_tree_index_root(tx, st, &key)?
                                    {
                                        delete_tree_index_row(tx, st, &key)?;
                                        if let Some(removed_node) =
                                            load_node_state(tx, st, active_root)?
                                        {
                                            move_live_node_to_deleted(
                                                tx,
                                                st,
                                                &key,
                                                change.id,
                                                &removed_node,
                                            )?;
                                            wrote_deleted_edges = true;
                                        }
                                        delete_path_conflicts_sql(tx, st.overlay, &key)?;
                                    }
                                } else {
                                    if is_this_tree_conflict
                                        && let Some(div) =
                                            load_tree_divergence(tx, st.overlay, &key)?
                                    {
                                        save_tree_divergence(tx, st.overlay, &key, None)?;
                                        let chosen_root =
                                            adopt_node_root.unwrap_or(active_root_before);
                                        for &comp_root in div.competing_roots.values() {
                                            if comp_root != chosen_root {
                                                delete_live_node(tx, st, comp_root, true)?;
                                            }
                                        }
                                        if let Some(chosen_node) =
                                            load_node_state(tx, st, chosen_root)?
                                        {
                                            upsert_tree_index_row(
                                                tx,
                                                st,
                                                TreeIndexWrite {
                                                    path: &path,
                                                    node_kind: chosen_node.kind,
                                                    root: chosen_root,
                                                    byte_length: 0,
                                                    latest_change: chosen_node
                                                        .deterministic_latest_change(),
                                                    modified_unix_ns: chosen_node.modified_unix_ns,
                                                    has_conflicts: false,
                                                },
                                            )?;
                                        }
                                    }

                                    let active_root =
                                        lookup_tree_index_root(tx, st, &key)?.unwrap_or(node_root);
                                    if let Some(mut node) = load_node_state(tx, st, active_root)? {
                                        if !is_this_tree_conflict {
                                            node.resolved_conflicts.insert(conflict_id, change.id);
                                            wrote_resolved_conflicts = true;
                                        }
                                        if is_this_order_cycle {
                                            node.edges.retain(|e| {
                                                !e.flags.contains(EdgeFlags::ORDER_CYCLE)
                                            });
                                        }
                                        mark_deleted_spans(
                                            &mut node,
                                            active_root,
                                            &discard_groups,
                                            change.id,
                                        );
                                        node.touching_changes.insert(change.id);
                                        node.modified_unix_ns =
                                            node.modified_unix_ns.max(change.timestamp_unix_ns);
                                        save_node_state(tx, st, &node, [0u8; 32])?;
                                    }
                                    touched_paths.insert(key);
                                }
                            }

                            PreparedResolution::KeepBoth => {
                                if let Some(mut node) = load_node_state(tx, st, active_root_before)?
                                {
                                    node.resolved_conflicts.insert(conflict_id, change.id);
                                    wrote_resolved_conflicts = true;
                                    if is_this_order_cycle {
                                        node.edges
                                            .retain(|e| !e.flags.contains(EdgeFlags::ORDER_CYCLE));
                                    }
                                    node.touching_changes.insert(change.id);
                                    node.modified_unix_ns =
                                        node.modified_unix_ns.max(change.timestamp_unix_ns);
                                    save_node_state(tx, st, &node, [0u8; 32])?;
                                }
                                touched_paths.insert(key);
                            }

                            PreparedResolution::ReplaceWithVertices {
                                discard_groups,
                                left_anchor,
                                right_anchor,
                                chain,
                            } => {
                                let active_root = active_root_before;
                                if is_this_tree_conflict
                                    && let Some(div) = load_tree_divergence(tx, st.overlay, &key)?
                                {
                                    save_tree_divergence(tx, st.overlay, &key, None)?;
                                    for &comp_root in div.competing_roots.values() {
                                        if comp_root != active_root {
                                            delete_live_node(tx, st, comp_root, true)?;
                                        }
                                    }
                                }
                                if let Some(mut node) = load_node_state(tx, st, active_root)? {
                                    if !is_this_tree_conflict {
                                        node.resolved_conflicts.insert(conflict_id, change.id);
                                        wrote_resolved_conflicts = true;
                                    } else if node.kind == NodeKind::Directory {
                                        node.kind = NodeKind::ByteStream;
                                        node.edges = node
                                            .edges
                                            .iter()
                                            .map(|&e| EdgeRecord {
                                                flags: e.flags.difference(EdgeFlags::FOLDER),
                                                ..e
                                            })
                                            .collect();
                                    }
                                    if is_this_order_cycle {
                                        node.edges
                                            .retain(|e| !e.flags.contains(EdgeFlags::ORDER_CYCLE));
                                    }
                                    mark_deleted_spans(
                                        &mut node,
                                        left_anchor,
                                        &discard_groups,
                                        change.id,
                                    );
                                    wire_inserted_chain(
                                        &mut node,
                                        left_anchor,
                                        right_anchor,
                                        &chain,
                                        change.id,
                                    );
                                    node.touching_changes.insert(change.id);
                                    node.modified_unix_ns =
                                        node.modified_unix_ns.max(change.timestamp_unix_ns);
                                    save_node_state(tx, st, &node, [0u8; 32])?;
                                }
                                touched_paths.insert(key);
                            }
                        }
                    }
                }
            }
            // Record applied change membership with cached monotonic per-channel `applied_seq`.
            record_channel_change_membership(tx, st, change.id, patch_uuid, next_seq)?;

            // Persist global split epoch monotonically when any vertex split occurred.
            let tx_split_epoch = if applied_splits.is_empty() {
                current_split_epoch
            } else {
                let next_ep = current_split_epoch.wrapping_add(1);
                if current_split_epoch == 0 {
                    tx.prepare_cached(
                        "INSERT INTO patchfs_aux_meta (key_name, int_val)
                         VALUES ('global_split_epoch', ?)",
                    )
                    .and_then(|mut s| s.execute(params![next_ep]))
                } else {
                    tx.prepare_cached(
                        "UPDATE patchfs_aux_meta
                         SET int_val = ?
                         WHERE key_name = 'global_split_epoch'",
                    )
                    .and_then(|mut s| s.execute(params![next_ep]))
                }
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "persist global_split_epoch in patchfs_aux_meta",
                        err,
                    )
                })?;
                next_ep
            };

            // Synchronize conflict edge flags and materialize `tree_index` + `content_digest`
            // directly from `node_cache` (zero redundant DuckDB edge/vertex reloads).
            let tx_has_resolved_tree =
                init_resolved_tree_conflicts || wrote_resolved_tree_conflicts;
            let resolved_tree = if tx_has_resolved_tree {
                load_resolved_tree_conflicts(tx, st.overlay)?
            } else {
                BTreeMap::new()
            };
            let tx_has_tree_div = init_tree_div || wrote_tree_div;
            let has_any_tree_div = if tx_has_tree_div {
                channel_has_any_tree_divergence(tx, st.overlay)?
            } else {
                false
            };
            let capture_hot = touched_paths.len() == 1 && !had_complex_tree_op && !has_any_tree_div;
            let mut vertex_cache: HashMap<ChangeId, Vec<VertexRecord>> = HashMap::new();
            let mut any_touched_conflicts = false;
            let mut hot_candidate: Option<CachedNodeEntry> = None;
            let mut digest_updates: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
            let mut stream_heads: Vec<(Uuid, u64, Vec<VertexRecord>)> = Vec::new();
            for key in &touched_paths {
                let known_root = if !had_complex_tree_op && !has_any_tree_div {
                    known_active_roots.get(key).copied()
                } else {
                    None
                };
                let info = sync_and_materialize_path(
                    tx,
                    st,
                    key,
                    known_root,
                    &resolved_tree,
                    has_any_tree_div,
                    had_prior_conflicts,
                    tx_split_epoch,
                    capture_hot,
                    Some(&freshly_inserted),
                    true,
                    &lookup,
                    &mut node_cache,
                    &mut vertex_cache,
                )?;
                any_touched_conflicts |= info.has_conflicts;
                if let Some(d) = info.content_digest {
                    digest_updates.insert(key.clone(), d);
                }
                if info.hot_candidate.is_some() {
                    hot_candidate = info.hot_candidate;
                }
                if let Some(h) = info.stream_head {
                    if let Some(limit) = max_logical_file_size
                        && h.1 > limit
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::QuotaExceeded,
                            format!(
                                "materialized stream length ({} bytes) exceeds max_logical_file_size quota ({limit} bytes)",
                                h.1
                            ),
                        ));
                    }
                    stream_heads.push(h);
                }
            }
            node_cache.flush_remaining_dirty(tx, st)?;
            drop(lookup);

            persist_phase3_updates_tx(
                tx,
                patch_uuid,
                change,
                target_channel,
                &stream_heads,
                &deleted_object_uuids,
            )?;

            let head_state = if !had_complex_tree_op
                && let Some(base_digests) = cache.storage_path_digests.get(&initial_st.overlay)
            {
                compute_channel_head_state_from_digests(
                    &applied_sorted,
                    base_digests,
                    &digest_updates,
                )
            } else {
                compute_channel_head_state_sql(tx, st, &applied_sorted)?
            };
            tx.prepare_cached(
                "UPDATE channels SET head_state = ?, head_patch_uuid = ? WHERE channel_id = ?",
            )
            .and_then(|mut s| {
                s.execute(params![
                    head_state.as_slice(),
                    patch_uuid,
                    target_channel.get()
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "update channels.head_state and head_patch_uuid",
                    err,
                )
            })?;

            let (new_conflicts, has_any_conflicts_after) =
                if had_prior_conflicts || any_touched_conflicts {
                    let all_conflicts = list_conflicts_on_storage_channel(
                        tx,
                        cache,
                        self.patch_store.as_ref(),
                        st,
                        None,
                        Some(change),
                        tx_has_tree_div,
                        init_resolved_conflicts || wrote_resolved_conflicts,
                        tx_has_resolved_tree,
                        tx_split_epoch,
                    )?;
                    let any_left = !all_conflicts.is_empty();
                    let newly_added: Vec<ConflictRecord> = all_conflicts
                        .into_iter()
                        .filter(|c| !prior_conflict_ids.contains(&c.conflict_id))
                        .collect();
                    (newly_added, any_left)
                } else {
                    (Vec::new(), false)
                };
            let invalidate_eff_hot = had_complex_tree_op || hot_candidate.is_none();
            Ok(TxApplyResult {
                st,
                cow_detached,
                patch_uuid,
                stream_heads,
                outcome: ApplyOutcome {
                    change_id: change.id,
                    already_applied: false,
                    new_conflicts,
                    head_state,
                },
                applied_splits,
                wrote_deleted_edges,
                wrote_tree_div,
                wrote_resolved_conflicts,
                wrote_resolved_tree_conflicts,
                has_any_conflicts_after,
                hot_candidate,
                invalidate_eff_hot,
                had_complex_tree_op,
                digest_updates,
            })
        })()?;

        tx_guard.commit()?;

        // Transaction COMMIT succeeded: update rollback-safe in-process cache.
        cache
            .change_patch_uuids
            .entry(change.id)
            .or_insert(tx_res.patch_uuid);
        if self.patch_store.is_none() {
            cache
                .in_memory_changes
                .entry(change.id)
                .or_insert_with(|| change.clone());
        }
        cache
            .change_parent_deps
            .entry(change.id)
            .or_insert_with(|| change.parent_deps.clone());
        cache
            .change_inserted_nodes
            .entry(change.id)
            .or_insert_with(|| extract_inserted_nodes(change));
        if tx_res.wrote_deleted_edges {
            cache.has_any_deleted_node_edges = true;
        }
        if tx_res.wrote_tree_div {
            cache.has_any_tree_div = true;
        }
        if tx_res.wrote_resolved_conflicts {
            cache.has_any_resolved_conflicts = true;
        }
        if tx_res.wrote_resolved_tree_conflicts {
            cache.has_any_resolved_tree_conflicts = true;
        }
        if tx_res.cow_detached {
            // Do NOT decrement `base_refcounts[initial_st.base]`: `target_channel`
            // still references `initial_st.base` as its immutable base layer.
            cache.channel_storage.insert(target_channel, tx_res.st);
            cache.next_storage_id = tx_res.st.overlay.get().saturating_add(1);
            if let Some(cloned_track) = cache.storage_changes.get(&initial_st.overlay).cloned() {
                cache
                    .storage_changes
                    .insert(tx_res.st.overlay, cloned_track);
            }
            if let Some(cloned_digests) =
                cache.storage_path_digests.get(&initial_st.overlay).cloned()
            {
                cache
                    .storage_path_digests
                    .insert(tx_res.st.overlay, cloned_digests);
            }
        }
        if tx_res.had_complex_tree_op {
            cache.storage_path_digests.remove(&tx_res.st.overlay);
        } else if let Some(digests) = cache.storage_path_digests.get_mut(&tx_res.st.overlay) {
            digests.extend(tx_res.digest_updates);
        }
        if let Some(track) = cache.storage_changes.get_mut(&tx_res.st.overlay) {
            track.applied.insert(change.id);
            for &dep in &change.parent_deps {
                track.dep_refs.insert(dep);
                track.heads.remove(&dep);
            }
            if !track.dep_refs.contains(&change.id) {
                track.heads.insert(change.id);
            }
            track.max_seq = track.max_seq.max(next_seq);
        }
        if let Some(ch) = cache.channels.get_mut(&target_channel) {
            ch.head_state = tx_res.outcome.head_state;
        }
        cache
            .storage_has_conflicts
            .insert(tx_res.st.overlay, tx_res.has_any_conflicts_after);

        if !tx_res.applied_splits.is_empty() {
            cache.bump_split_epoch();
        } else if tx_res.invalidate_eff_hot {
            cache.invalidate_hot_for_storage(tx_res.st.overlay);
        }
        if let Some(mut hot) = tx_res.hot_candidate {
            hot.split_epoch = cache.vertex_split_epoch;
            cache.insert_hot_node(tx_res.st.overlay, hot);
        }

        Ok((tx_res.outcome, Some(tx_res.stream_heads)))
    }

    fn unapply_change(
        &mut self,
        channel: ChannelId,
        change_id: ChangeId,
    ) -> PatchResult<UnapplyOutcome> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let ch_info = cache.channel_info(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }

        let initial_st = cache.channel_storage(channel);
        let initial_base_refcount = cache.base_refcount(initial_st.base);
        let (other_ids, remaining_sorted) = {
            let track = ensure_storage_change_track(conn, cache, initial_st)?;
            if !track.applied.contains(&change_id) {
                return Err(PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("change {change_id} is not applied on channel {channel}"),
                ));
            }
            let others: Vec<ChangeId> = track
                .applied
                .iter()
                .copied()
                .filter(|&cid| cid != change_id)
                .collect();
            let mut sorted = others.clone();
            sorted.sort_unstable();
            sorted.dedup();
            (others, sorted)
        };

        let target =
            load_change_record(self.patch_store.as_ref(), cache, change_id)?.ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!("applied change {change_id} missing from change store"),
                )
            })?;

        // Structural patch-algebra dependency guard (zero overlay or row mutation on failure).
        for other_id in &other_ids {
            if let Some(other) = load_change_record(self.patch_store.as_ref(), cache, *other_id)?
                && change_structurally_depends_on(&other, change_id)
            {
                return Err(PatchError::new(
                    PatchErrorCode::Conflict,
                    format!(
                        "cannot unapply change {change_id}: change {other_id} structurally depends on it"
                    ),
                ));
            }
        }

        // Pre-mutation reversible-history safety guards (D02-12, D02-13, D02-16):
        // Verify before beginning the transaction or detaching CoW overlays so any
        // violation leaves both DuckDB and cache completely untouched.
        let cur_resolved_tree = if cache.has_any_resolved_tree_conflicts {
            load_resolved_tree_conflicts(conn, initial_st.overlay)?
        } else {
            BTreeMap::new()
        };
        for op in target.ops.iter().rev() {
            match op {
                PatchOp::Splice { node_root, .. } => {
                    if load_deleted_node(conn, initial_st, *node_root)?.is_some()
                        || load_node_state(conn, initial_st, *node_root)?.is_none()
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply splice in {change_id}: node is deleted or absent due to a later change"
                            ),
                        ));
                    }
                }
                PatchOp::DeletePath { node_root, .. } => {
                    if let Some((del_path, deleter_cid, _)) =
                        load_deleted_node(conn, initial_st, *node_root)?
                        && deleter_cid == change_id
                    {
                        let del_key = encode_byte_path(&del_path);
                        if lookup_tree_index_root(conn, initial_st, &del_key)?
                            .is_some_and(|existing_root| existing_root != *node_root)
                        {
                            return Err(PatchError::new(
                                PatchErrorCode::Conflict,
                                format!(
                                    "cannot unapply delete in {change_id}: path is now occupied by a later change"
                                ),
                            ));
                        }
                    }
                }
                PatchOp::MovePath {
                    from_path,
                    to_path,
                    node_root,
                } => {
                    if load_deleted_node(conn, initial_st, *node_root)?.is_some() {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: moved node was subsequently deleted"
                            ),
                        ));
                    }
                    let from_key = encode_byte_path(from_path);
                    let to_key = encode_byte_path(to_path);
                    let Some((cur_key, _)) = locate_node_path_sql(conn, initial_st, *node_root)?
                    else {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: moved node is no longer live"
                            ),
                        ));
                    };
                    if cur_key != to_key {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: node was subsequently relocated by a later move"
                            ),
                        ));
                    }
                    if lookup_tree_index_root(conn, initial_st, &from_key)?
                        .is_some_and(|existing_root| existing_root != *node_root)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: original source path is now occupied by a later change"
                            ),
                        ));
                    }
                    if load_node_state(conn, initial_st, *node_root)?
                        .is_some_and(|n| n.kind == NodeKind::Directory)
                    {
                        let cur_path = decode_byte_path(&cur_key)?;
                        for (_, desc_path, desc_root) in
                            load_dir_descendants_sql(conn, initial_st, &cur_key)?
                        {
                            let orig_desc_path =
                                rebase_byte_path(&desc_path, &cur_path, from_path)?;
                            let orig_desc_key = encode_byte_path(&orig_desc_path);
                            if lookup_tree_index_root(conn, initial_st, &orig_desc_key)?
                                .is_some_and(|existing_root| existing_root != desc_root)
                            {
                                return Err(PatchError::new(
                                    PatchErrorCode::Conflict,
                                    format!(
                                        "cannot unapply directory move in {change_id}: original descendant path is now occupied"
                                    ),
                                ));
                            }
                        }
                    }
                }
                PatchOp::ResolveConflict {
                    conflict_id,
                    node_root,
                    action,
                    ..
                } => {
                    let is_tree_res = cur_resolved_tree.get(conflict_id) == Some(&change_id);
                    if is_tree_res
                        && !matches!(
                            action,
                            ConflictResolutionAction::KeepSide {
                                delete_path: true,
                                ..
                            }
                        )
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply destructive tree conflict resolution {change_id}"
                            ),
                        ));
                    }
                    if matches!(
                        action,
                        ConflictResolutionAction::KeepSide {
                            delete_path: true,
                            ..
                        }
                    ) {
                        if let Some((del_path, deleter_cid, _)) =
                            load_deleted_node(conn, initial_st, *node_root)?
                            && deleter_cid == change_id
                        {
                            let del_key = encode_byte_path(&del_path);
                            if lookup_tree_index_root(conn, initial_st, &del_key)?
                                .is_some_and(|existing_root| existing_root != *node_root)
                            {
                                return Err(PatchError::new(
                                    PatchErrorCode::Conflict,
                                    format!(
                                        "cannot unapply delete conflict resolution {change_id}: path is now occupied"
                                    ),
                                ));
                            }
                        }
                    } else if load_deleted_node(conn, initial_st, *node_root)?.is_some() {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply conflict resolution {change_id}: node was subsequently deleted"
                            ),
                        ));
                    }
                }
                PatchOp::CreatePath { .. } => {}
            }
        }

        let next_storage_id = cache.next_storage_id;
        let had_prior_conflicts = cache
            .storage_has_conflicts
            .get(&initial_st.overlay)
            .copied()
            .unwrap_or(false)
            || cache
                .storage_has_conflicts
                .get(&initial_st.base)
                .copied()
                .unwrap_or(false);
        let init_tree_div = cache.has_any_tree_div;
        let init_resolved_conflicts = cache.has_any_resolved_conflicts;
        let init_resolved_tree_conflicts = cache.has_any_resolved_tree_conflicts;
        let current_split_epoch = cache.vertex_split_epoch;

        let tx_guard = TxGuard::begin(conn)?;
        let tx = tx_guard.conn;

        let tx_res = (|| -> PatchResult<(ChannelStorage, bool, UnapplyOutcome, bool)> {
            let (st, cow_detached) = ensure_writable_overlay(
                tx,
                channel,
                initial_st,
                initial_base_refcount,
                next_storage_id,
                init_resolved_tree_conflicts,
                init_tree_div,
            )?;

            let patch_uuid: Uuid = tx
                .prepare_cached("SELECT patch_uuid FROM changes WHERE change_id = ?")
                .and_then(|mut s| s.query_row(params![change_id.as_slice()], |r| r.get(0)))
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "lookup patch_uuid for unapply_change",
                        err,
                    )
                })?;

            let mut touched_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut reverted_paths: Vec<BytePath> = Vec::new();
            let mut wrote_tree_div = false;

            for op in target.ops.iter().rev() {
                match op {
                    PatchOp::Splice {
                        path, node_root, ..
                    } => {
                        if let Some(mut node) = load_node_state(tx, st, *node_root)? {
                            node.edges.retain(|e| e.introduced_by != change_id);
                            node.touching_changes.remove(&change_id);
                            save_node_state(tx, st, &node, [0u8; 32])?;
                        }
                        let mut found_owner = false;
                        if let Some((owner_pb, _)) = locate_node_path_sql(tx, st, *node_root)? {
                            touched_paths.insert(owner_pb);
                            found_owner = true;
                        }
                        if !found_owner {
                            touched_paths.insert(encode_byte_path(path));
                        }
                        reverted_paths.push(path.clone());
                    }
                    PatchOp::CreatePath {
                        path, node_root, ..
                    } => {
                        let key = encode_byte_path(path);
                        delete_live_node(tx, st, *node_root, true)?;
                        let mut promoted = None;
                        if let Some(mut div) = load_tree_divergence(tx, st.overlay, &key)? {
                            div.competing_roots.remove(&node_root.change_id);
                            promoted = div.competing_roots.values().next().copied();
                            if div.is_active() {
                                save_tree_divergence(tx, st.overlay, &key, Some(&div))?;
                                wrote_tree_div = true;
                            } else {
                                save_tree_divergence(tx, st.overlay, &key, None)?;
                            }
                        }
                        if let Some(winner_root) = promoted {
                            if let Some(winner) = load_node_state(tx, st, winner_root)? {
                                upsert_tree_index_row(
                                    tx,
                                    st,
                                    TreeIndexWrite {
                                        path,
                                        node_kind: winner.kind,
                                        root: winner_root,
                                        byte_length: 0,
                                        latest_change: winner.deterministic_latest_change(),
                                        modified_unix_ns: winner.modified_unix_ns,
                                        has_conflicts: false,
                                    },
                                )?;
                            }
                            touched_paths.insert(key);
                        } else if lookup_tree_index_root(tx, st, &key)? == Some(*node_root) {
                            delete_tree_index_row(tx, st, &key)?;
                            delete_path_conflicts_sql(tx, st.overlay, &key)?;
                        }
                        reverted_paths.push(path.clone());
                    }
                    PatchOp::DeletePath { path, node_root } => {
                        let key = encode_byte_path(path);
                        if let Some((del_path, deleter_cid, resurrected_node)) =
                            load_deleted_node(tx, st, *node_root)?
                            && deleter_cid == change_id
                        {
                            let del_key = encode_byte_path(&del_path);
                            remove_deleted_node_record(tx, st, *node_root)?;
                            save_node_state(tx, st, &resurrected_node, [0u8; 32])?;
                            upsert_tree_index_row(
                                tx,
                                st,
                                TreeIndexWrite {
                                    path: &del_path,
                                    node_kind: resurrected_node.kind,
                                    root: *node_root,
                                    byte_length: 0,
                                    latest_change: resurrected_node.deterministic_latest_change(),
                                    modified_unix_ns: resurrected_node.modified_unix_ns,
                                    has_conflicts: false,
                                },
                            )?;
                            touched_paths.insert(del_key);
                            reverted_paths.push(del_path);
                        } else {
                            if let Some(mut div) = load_tree_divergence(tx, st.overlay, &key)? {
                                div.concurrent_deletes.remove(&change_id);
                                if div.is_active() {
                                    save_tree_divergence(tx, st.overlay, &key, Some(&div))?;
                                    wrote_tree_div = true;
                                } else {
                                    save_tree_divergence(tx, st.overlay, &key, None)?;
                                }
                                touched_paths.insert(key);
                            }
                            reverted_paths.push(path.clone());
                        }
                    }
                    PatchOp::MovePath {
                        from_path,
                        to_path,
                        node_root,
                    } => {
                        let from_key = encode_byte_path(from_path);
                        let to_key = encode_byte_path(to_path);
                        if let Some((cur_key, _)) = locate_node_path_sql(tx, st, *node_root)? {
                            let cur_path = decode_byte_path(&cur_key)?;
                            let is_dir = load_node_state(tx, st, *node_root)?
                                .is_some_and(|n| n.kind == NodeKind::Directory);
                            let descendants = if is_dir {
                                load_dir_descendants_sql(tx, st, &cur_key)?
                            } else {
                                Vec::new()
                            };
                            let carried = detach_node_from_path_sql(
                                tx,
                                st,
                                &cur_key,
                                &cur_path,
                                *node_root,
                                &mut touched_paths,
                            )?;
                            if let Some(mut node) = load_node_state(tx, st, *node_root)? {
                                node.edges.retain(|e| e.introduced_by != change_id);
                                node.touching_changes.remove(&change_id);
                                save_node_state(tx, st, &node, [0u8; 32])?;
                                place_node_at_path_sql(
                                    tx, st, &from_key, from_path, *node_root, &node,
                                )?;
                            }
                            if !carried.is_empty() {
                                let mut div = load_tree_divergence(tx, st.overlay, &from_key)?
                                    .unwrap_or_default();
                                div.concurrent_deletes.extend(carried);
                                save_tree_divergence(tx, st.overlay, &from_key, Some(&div))?;
                                wrote_tree_div = true;
                            }
                            for (desc_key, desc_path, desc_root) in descendants {
                                let orig_desc_path =
                                    rebase_byte_path(&desc_path, &cur_path, from_path)?;
                                let orig_desc_key = encode_byte_path(&orig_desc_path);
                                let desc_carried = detach_node_from_path_sql(
                                    tx,
                                    st,
                                    &desc_key,
                                    &desc_path,
                                    desc_root,
                                    &mut touched_paths,
                                )?;
                                if let Some(mut dn) = load_node_state(tx, st, desc_root)? {
                                    dn.touching_changes.remove(&change_id);
                                    save_node_state(tx, st, &dn, [0u8; 32])?;
                                    place_node_at_path_sql(
                                        tx,
                                        st,
                                        &orig_desc_key,
                                        &orig_desc_path,
                                        desc_root,
                                        &dn,
                                    )?;
                                }
                                if !desc_carried.is_empty() {
                                    let mut div =
                                        load_tree_divergence(tx, st.overlay, &orig_desc_key)?
                                            .unwrap_or_default();
                                    div.concurrent_deletes.extend(desc_carried);
                                    save_tree_divergence(
                                        tx,
                                        st.overlay,
                                        &orig_desc_key,
                                        Some(&div),
                                    )?;
                                    wrote_tree_div = true;
                                }
                                touched_paths.insert(orig_desc_key);
                                reverted_paths.push(orig_desc_path);
                            }
                            touched_paths.insert(from_key);
                            touched_paths.insert(to_key);
                        }
                        reverted_paths.push(from_path.clone());
                        reverted_paths.push(to_path.clone());
                    }
                    PatchOp::ResolveConflict {
                        path,
                        node_root,
                        action,
                        ..
                    } => {
                        let key = encode_byte_path(path);
                        tx.prepare_cached(
                            "DELETE FROM patchfs_aux_resolved_tree_conflicts
                             WHERE channel_id = ? AND resolved_by = ?",
                        )
                        .and_then(|mut s| {
                            s.execute(params![st.overlay.get(), change_id.as_slice()])
                        })
                        .map_err(|err| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "delete resolved tree conflict on unapply",
                                err,
                            )
                        })?;
                        if matches!(
                            action,
                            ConflictResolutionAction::KeepSide {
                                delete_path: true,
                                ..
                            }
                        ) && let Some((del_path, deleter_cid, resurrected_node)) =
                            load_deleted_node(tx, st, *node_root)?
                            && deleter_cid == change_id
                        {
                            let del_key = encode_byte_path(&del_path);
                            remove_deleted_node_record(tx, st, *node_root)?;
                            save_node_state(tx, st, &resurrected_node, [0u8; 32])?;
                            upsert_tree_index_row(
                                tx,
                                st,
                                TreeIndexWrite {
                                    path: &del_path,
                                    node_kind: resurrected_node.kind,
                                    root: *node_root,
                                    byte_length: 0,
                                    latest_change: resurrected_node.deterministic_latest_change(),
                                    modified_unix_ns: resurrected_node.modified_unix_ns,
                                    has_conflicts: false,
                                },
                            )?;
                            touched_paths.insert(del_key);
                        }
                        if let Some(mut node) = load_node_state(tx, st, *node_root)? {
                            node.edges.retain(|e| e.introduced_by != change_id);
                            node.resolved_conflicts.retain(|_, &mut v| v != change_id);
                            node.touching_changes.remove(&change_id);
                            save_node_state(tx, st, &node, [0u8; 32])?;
                        }
                        touched_paths.insert(key);
                        reverted_paths.push(path.clone());
                    }
                }
            }

            remove_channel_change_membership(tx, st, change_id, patch_uuid)?;

            let resolved_tree = if init_resolved_tree_conflicts {
                load_resolved_tree_conflicts(tx, st.overlay)?
            } else {
                BTreeMap::new()
            };
            let tx_has_tree_div = init_tree_div || wrote_tree_div;
            let has_any_tree_div = if tx_has_tree_div {
                channel_has_any_tree_divergence(tx, st.overlay)?
            } else {
                false
            };

            let lookup = DuckDbAncestry::new(tx, cache, self.patch_store.as_ref(), None);
            let mut node_cache = TxNodeCache::default();
            let mut vertex_cache: HashMap<ChangeId, Vec<VertexRecord>> = HashMap::new();
            let mut any_touched_conflicts = false;
            for key in &touched_paths {
                let info = sync_and_materialize_path(
                    tx,
                    st,
                    key,
                    None,
                    &resolved_tree,
                    has_any_tree_div,
                    true,
                    current_split_epoch,
                    false,
                    None,
                    false,
                    &lookup,
                    &mut node_cache,
                    &mut vertex_cache,
                )?;
                any_touched_conflicts |= info.has_conflicts;
            }
            node_cache.flush_remaining_dirty(tx, st)?;
            drop(lookup);

            let head_state = compute_channel_head_state_sql(tx, st, &remaining_sorted)?;
            let new_head_patch_uuid: Option<Uuid> = if st.is_overlay() {
                tx.prepare_cached(
                    "SELECT MAX(patch_uuid) FROM (
                        SELECT cc.patch_uuid
                        FROM channel_changes cc
                        WHERE cc.channel_id = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM patchfs_aux_channel_changes_overlay o
                              WHERE o.overlay_id = ?
                                AND o.change_id = cc.change_id
                                AND o.removed = TRUE
                          )
                        UNION ALL
                        SELECT o.patch_uuid
                        FROM patchfs_aux_channel_changes_overlay o
                        WHERE o.overlay_id = ?
                          AND o.removed = FALSE
                     ) eff",
                )
                .and_then(|mut s| {
                    s.query_row(
                        params![st.base.get(), st.overlay.get(), st.overlay.get()],
                        |r| r.get::<_, Option<Uuid>>(0),
                    )
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "compute overlay head_patch_uuid on unapply_change",
                        err,
                    )
                })?
            } else {
                tx.prepare_cached(
                    "SELECT MAX(patch_uuid) FROM channel_changes WHERE channel_id = ?",
                )
                .and_then(|mut s| {
                    s.query_row(params![st.base.get()], |r| r.get::<_, Option<Uuid>>(0))
                })
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "compute base head_patch_uuid on unapply_change",
                        err,
                    )
                })?
            };
            tx.prepare_cached(
                "UPDATE channels SET head_state = ?, head_patch_uuid = ? WHERE channel_id = ?",
            )
            .and_then(|mut s| {
                s.execute(params![
                    head_state.as_slice(),
                    new_head_patch_uuid,
                    channel.get()
                ])
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "update channels.head_state and head_patch_uuid on unapply_change",
                    err,
                )
            })?;

            let has_any_conflicts_after =
                if had_prior_conflicts || any_touched_conflicts || init_tree_div {
                    !list_conflicts_on_storage_channel(
                        tx,
                        cache,
                        self.patch_store.as_ref(),
                        st,
                        None,
                        None,
                        tx_has_tree_div,
                        init_resolved_conflicts,
                        init_resolved_tree_conflicts,
                        current_split_epoch,
                    )?
                    .is_empty()
                } else {
                    false
                };

            reverted_paths.sort_by_key(encode_byte_path);
            reverted_paths.dedup();
            Ok((
                st,
                cow_detached,
                UnapplyOutcome {
                    change_id,
                    reverted_paths,
                    head_state,
                    unapplied_patch_uuid: patch_uuid,
                },
                has_any_conflicts_after,
            ))
        })()?;

        tx_guard.commit()?;

        let (st, cow_detached, outcome, has_any_conflicts_after) = tx_res;
        if cow_detached {
            // Do NOT decrement `base_refcounts`: `channel` still layers over `initial_st.base`.
            cache.channel_storage.insert(channel, st);
            cache.next_storage_id = st.overlay.get().saturating_add(1);
        }
        cache.storage_changes.remove(&st.overlay);
        cache.storage_path_digests.remove(&st.overlay);
        cache.invalidate_hot_for_storage(st.overlay);
        if let Some(ch) = cache.channels.get_mut(&channel) {
            ch.head_state = outcome.head_state;
        }
        cache
            .storage_has_conflicts
            .insert(st.overlay, has_any_conflicts_after);

        Ok(outcome)
    }

    fn path_object_uuid(&self, channel: ChannelId, path: &BytePath) -> PatchResult<Option<Uuid>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let key = encode_byte_path(path);
        let target_ch = if st.is_overlay() {
            match path_overlay_state(&inner.conn, st.overlay, &key)? {
                Some(true) => return Ok(None),
                Some(false) => st.overlay,
                None => st.base,
            }
        } else {
            st.base
        };
        inner
            .conn
            .prepare_cached(
                "SELECT object_uuid FROM tree_index WHERE channel_id = ? AND path_bytes = ?",
            )
            .and_then(|mut s| {
                s.query_row(params![target_ch.get(), key.as_slice()], |r| r.get(0))
                    .optional()
            })
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "lookup tree_index.object_uuid",
                    err,
                )
            })
    }

    fn list_conflicts(
        &self,
        channel: ChannelId,
        path_prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<ConflictRecord>> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let _ = cache.channel_info(channel)?;
        let st = cache.channel_storage(channel);
        if !cache
            .storage_has_conflicts
            .get(&st.overlay)
            .copied()
            .unwrap_or(false)
            && !cache
                .storage_has_conflicts
                .get(&st.base)
                .copied()
                .unwrap_or(false)
        {
            return Ok(Vec::new());
        }
        let has_tree_div = cache.has_any_tree_div;
        let has_res = cache.has_any_resolved_conflicts;
        let has_res_tree = cache.has_any_resolved_tree_conflicts;
        let split_epoch = cache.vertex_split_epoch;
        list_conflicts_on_storage_channel(
            conn,
            cache,
            self.patch_store.as_ref(),
            st,
            path_prefix,
            None,
            has_tree_div,
            has_res,
            has_res_tree,
            split_epoch,
        )
    }

    fn diff_channels(
        &self,
        base: ChannelId,
        branch: ChannelId,
    ) -> PatchResult<Vec<ChannelDiffEntry>> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(base)?;
        let _ = inner.cache.channel_info(branch)?;
        let st_base = inner.cache.channel_storage(base);
        let st_branch = inner.cache.channel_storage(branch);
        if st_base == st_branch {
            return Ok(Vec::new());
        }
        let conn = &inner.conn;

        let base_cte = channel_digest_cte_sql("base", st_base);
        let branch_cte = channel_digest_cte_sql("branch", st_branch);
        let sql = format!(
            "WITH {base_cte},
            {branch_cte}
            SELECT
                COALESCE(a.path_bytes, b.path_bytes) AS path_bytes,
                CASE
                    WHEN a.path_bytes IS NULL THEN 'added'
                    WHEN b.path_bytes IS NULL THEN 'deleted'
                    ELSE 'modified'
                END AS diff_kind,
                a.latest_change AS base_change,
                b.latest_change AS branch_change,
                a.byte_length   AS base_bytes,
                b.byte_length   AS branch_bytes
            FROM base a
            FULL OUTER JOIN branch b
              ON a.path_bytes = b.path_bytes
            WHERE a.path_bytes IS NULL
               OR b.path_bytes IS NULL
               OR a.content_digest IS DISTINCT FROM b.content_digest
            ORDER BY path_bytes ASC"
        );
        let mut stmt = conn.prepare(&sql).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "prepare Template 3 FULL OUTER JOIN diff_channels",
                err,
            )
        })?;

        let mut bind: Vec<u64> = Vec::new();
        push_digest_cte_params(st_base, &mut bind);
        push_digest_cte_params(st_branch, &mut bind);
        let map_row = |r: &duckdb::Row<'_>| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                row_opt_blob32(r, 2)?,
                row_opt_blob32(r, 3)?,
                r.get::<_, Option<u64>>(4)?,
                r.get::<_, Option<u64>>(5)?,
            ))
        };
        let params_refs: Vec<&dyn duckdb::ToSql> =
            bind.iter().map(|v| v as &dyn duckdb::ToSql).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), map_row)
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "execute Template 3 FULL OUTER JOIN diff_channels",
                    err,
                )
            })?;

        let mut entries = Vec::new();
        for row in rows {
            let (pb, kind_str, base_ch_arr, branch_ch_arr, base_bytes, branch_bytes) = row
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "read Template 3 diff_channels row",
                        err,
                    )
                })?;
            let path = decode_byte_path(&pb)?;
            let kind = match kind_str.as_str() {
                "added" => ChannelDiffKind::Added,
                "deleted" => ChannelDiffKind::Deleted,
                "modified" => ChannelDiffKind::Modified,
                other => {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!("unexpected diff_kind `{other}`"),
                    ));
                }
            };
            let base_change = base_ch_arr.map(ChangeId::from_bytes);
            let branch_change = branch_ch_arr.map(ChangeId::from_bytes);
            entries.push(ChannelDiffEntry {
                path,
                kind,
                base_change,
                branch_change,
                base_bytes,
                branch_bytes,
            });
        }
        Ok(entries)
    }

    fn referenced_chunk_hashes(&self) -> PatchResult<BTreeSet<ChunkHash>> {
        let inner = self.lock_inner()?;
        referenced_chunk_hashes_conn(&inner.conn)
    }

    fn load_phase3_updates(&self, patch_uuid: Uuid) -> PatchResult<Option<Phase3Updates>> {
        let inner = self.lock_inner()?;
        load_phase3_updates_conn(&inner.conn, patch_uuid)
    }

    fn load_unapply_phase3_updates(
        &self,
        channel: ChannelId,
        reverted_paths: &[BytePath],
    ) -> PatchResult<Option<Phase3Updates>> {
        if reverted_paths.is_empty() {
            return Ok(None);
        }
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let conn = &inner.conn;

        let mut heads: Vec<(Uuid, ObjectHeadRecord)> = Vec::new();
        let mut graggles: Vec<(Uuid, Vec<GraggleSpanEntry>)> = Vec::new();
        let mut seen_objs: BTreeSet<Uuid> = BTreeSet::new();
        let mut vu_cache: HashMap<VertexAnchor, Uuid> = HashMap::new();

        for path in reverted_paths {
            let pb = encode_byte_path(path);
            let Some(raw_row) = stat_tree_index_row(conn, st, &pb)? else {
                continue;
            };
            if NodeKind::from_u8(raw_row.kind_raw)? != NodeKind::ByteStream {
                continue;
            }
            let Some(obj_uuid) = lookup_effective_object_uuid(conn, st, &pb)? else {
                continue;
            };
            if !seen_objs.insert(obj_uuid) {
                continue;
            }
            let latest_cid = ChangeId::from_bytes(raw_row.latest_change);
            let head_patch_uuid: Uuid = conn
                .prepare_cached("SELECT patch_uuid FROM changes WHERE change_id = ?")
                .and_then(|mut s| s.query_row(params![latest_cid.as_slice()], |r| r.get(0)))
                .optional()
                .map_err(|err| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "lookup latest change patch_uuid for unapply object head sync",
                        err,
                    )
                })?
                .unwrap_or_else(|| self.uuid_clock.next());
            let root =
                VertexAnchor::new(ChangeId::from_bytes(raw_row.root_change), raw_row.root_off);
            let Some(node) = load_node_state(conn, st, root)? else {
                continue;
            };
            let mut cids = BTreeSet::new();
            collect_edge_change_ids(&node, &mut cids);
            let mut vcache = HashMap::new();
            let vertices = load_vertices_for_change_ids_cached(conn, &cids, &mut vcache)?;
            let alive = node.linearize_alive_vertices(&vertices)?;
            let live_bytes = checked_vertex_bytes(&alive)?;
            let epoch_u32 = u32::try_from((raw_row.modified_unix_ns.unsigned_abs()) & 0xFFFF_FFFF)
                .unwrap_or(1)
                .max(1);
            let mut spans = Vec::with_capacity(alive.len());
            for v in &alive {
                let vertex_uuid = lookup_vertex_uuid_cached(conn, v.id.anchor(), &mut vu_cache)?;
                spans.push(GraggleSpanEntry {
                    vertex_uuid,
                    chunk_hash: v.chunk.chunk_hash,
                    chunk_off: v.chunk.chunk_off,
                    len: v.chunk.len,
                    flags: GraggleSpanEntry::FLAG_ALIVE,
                    patch_uuid: head_patch_uuid,
                });
            }
            heads.push((
                obj_uuid,
                ObjectHeadRecord {
                    epoch: epoch_u32,
                    live_bytes,
                    head_patch_uuid,
                    tag_epoch_uuid: head_patch_uuid,
                },
            ));
            graggles.push((obj_uuid, spans));
        }
        Ok(Some((heads, graggles, Vec::new())))
    }

    fn is_ephemeral_graph(&self) -> bool {
        !self.is_persistent
    }

    fn checkpoint(&mut self) -> PatchResult<()> {
        if !self.is_persistent {
            return Ok(());
        }
        let inner = self.lock_inner()?;
        inner.conn.execute_batch("CHECKPOINT;").map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "checkpoint persistent DuckDB PatchGraph database",
                err,
            )
        })?;
        self.checkpoint_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn checkpoint_count(&self) -> u64 {
        self.checkpoint_count.load(Ordering::Relaxed)
    }

    fn workspace_logical_bytes(&self) -> PatchResult<u64> {
        let inner = self.lock_inner()?;
        let mut stmt = inner
            .conn
            .prepare_cached(
                "SELECT CAST(COALESCE(SUM(byte_length), 0) AS UBIGINT)
                 FROM tree_index
                 WHERE node_kind = 1",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare workspace_logical_bytes query",
                    err,
                )
            })?;
        stmt.query_row([], |r| r.get::<_, u64>(0)).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute workspace_logical_bytes query",
                err,
            )
        })
    }

    fn replaceable_path_bytes(&self, channel: ChannelId, path: &BytePath) -> PatchResult<u64> {
        let inner = self.lock_inner()?;
        let _ = inner.cache.channel_info(channel)?;
        let st = inner.cache.channel_storage(channel);
        let base_refcount = inner.cache.base_refcount(st.base);
        if !st.is_overlay() && base_refcount > 1 {
            // Writing on a shared base allocates a new CoW overlay while leaving
            // base rows intact for peer forked channels.
            return Ok(0);
        }
        let path_bytes = encode_byte_path(path);
        let mut stmt = inner
            .conn
            .prepare_cached(
                "SELECT byte_length
                 FROM tree_index
                 WHERE channel_id = ? AND path_bytes = ? AND node_kind = 1",
            )
            .map_err(|err| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "prepare replaceable_path_bytes query",
                    err,
                )
            })?;
        stmt.query_row(params![st.overlay.get(), path_bytes.as_slice()], |r| {
            r.get::<_, u64>(0)
        })
        .optional()
        .map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "execute replaceable_path_bytes query",
                err,
            )
        })
        .map(|opt| opt.unwrap_or(0))
    }

    fn is_change_applied(&self, channel: ChannelId, change_id: ChangeId) -> PatchResult<bool> {
        let mut inner = self.lock_inner()?;
        let DuckDbInner { conn, cache } = &mut *inner;
        let _ = cache.channel_info(channel)?;
        let st = cache.channel_storage(channel);
        let track = ensure_storage_change_track(conn, cache, st)?;
        Ok(track.applied.contains(&change_id))
    }
}

fn channel_digest_cte_sql(cte_name: &str, st: ChannelStorage) -> String {
    if st.is_overlay() {
        format!(
            "{cte_name} AS (
                SELECT t.path_bytes, t.latest_change, t.byte_length,
                       COALESCE(m_ov.content_digest, m_base.content_digest) AS content_digest
                FROM (
                    SELECT path_bytes, root_change, root_off, latest_change, byte_length
                    FROM tree_index tb
                    WHERE tb.channel_id = ?
                      AND NOT EXISTS (
                          SELECT 1 FROM patchfs_aux_path_overlay o
                          WHERE o.overlay_id = ? AND o.path_bytes = tb.path_bytes
                      )
                    UNION ALL
                    SELECT path_bytes, root_change, root_off, latest_change, byte_length
                    FROM tree_index tov
                    WHERE tov.channel_id = ?
                ) t
                LEFT JOIN patchfs_aux_node_meta m_ov
                  ON m_ov.channel_id = ?
                 AND m_ov.node_root_change = t.root_change
                 AND m_ov.node_root_off = t.root_off
                LEFT JOIN patchfs_aux_node_meta m_base
                  ON m_base.channel_id = ?
                 AND m_base.node_root_change = t.root_change
                 AND m_base.node_root_off = t.root_off
            )"
        )
    } else {
        format!(
            "{cte_name} AS (
                SELECT t.path_bytes, t.latest_change, t.byte_length, m.content_digest
                FROM tree_index t
                JOIN patchfs_aux_node_meta m
                  ON m.channel_id       = t.channel_id
                 AND m.node_root_change = t.root_change
                 AND m.node_root_off    = t.root_off
                WHERE t.channel_id = ?
            )"
        )
    }
}

fn push_digest_cte_params(st: ChannelStorage, out: &mut Vec<u64>) {
    if st.is_overlay() {
        out.push(st.base.get());
        out.push(st.overlay.get());
        out.push(st.overlay.get());
        out.push(st.overlay.get());
        out.push(st.base.get());
    } else {
        out.push(st.base.get());
    }
}

#[cfg(test)]
mod batch_prefix_tests {
    use super::*;
    use crate::patchfs::ChangeMetadata;

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "parru-batch-prefix-{}-{}",
                std::process::id(),
                uuid::Uuid::now_v7()
            ));
            fs::create_dir_all(&p).expect("create scratch dir");
            Self(p)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_bytes_under_prefix_matches_base_and_overlay_channels() {
        let dir = ScratchDir::new();
        let mut pfs = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(
            dir.path(),
        ))
        .expect("open duckdb patchfs");
        let main_ch = pfs
            .create_channel("main", AccessMode::ReadWrite)
            .expect("create main");
        let cancel = CancellationToken::default();
        let meta = |m: &str| ChangeMetadata {
            author: String::from("test"),
            run_id: String::from("batch-prefix"),
            commit_message: Some(m.to_owned()),
            metadata_json: None,
            timestamp_unix_ns: 0,
        };
        let mk_path = |parts: &[&[u8]]| {
            BytePath::from_components(parts.iter().map(|p| p.to_vec()).collect()).unwrap()
        };
        let dir_src = mk_path(&[b"src"]);
        let p_a = mk_path(&[b"src", b"a.txt"]);
        let p_b = mk_path(&[b"src", b"b.txt"]);
        let p_c = mk_path(&[b"src", b"c.txt"]);
        let p_d = mk_path(&[b"src", b"d.txt"]);
        pfs.create_directory(main_ch.id, &dir_src, meta("dir"), &cancel)
            .unwrap();
        pfs.upsert_path(main_ch.id, &p_a, b"alpha-base\n", meta("a"), &cancel)
            .unwrap();
        pfs.upsert_path(main_ch.id, &p_b, b"beta-base\n", meta("b"), &cancel)
            .unwrap();
        pfs.upsert_path(main_ch.id, &p_c, b"gamma-base\n", meta("c"), &cancel)
            .unwrap();

        let feat_ch = pfs
            .fork_channel(main_ch.id, "feat", AccessMode::ReadWrite)
            .expect("fork");
        pfs.upsert_path(
            feat_ch.id,
            &p_b,
            b"beta-overlay-updated\n",
            meta("ub"),
            &cancel,
        )
        .unwrap();
        pfs.delete_path(feat_ch.id, &p_c, meta("dc"), &cancel)
            .unwrap();
        pfs.upsert_path(feat_ch.id, &p_d, b"delta-new\n", meta("nd"), &cancel)
            .unwrap();

        for ch in [main_ch.id, feat_ch.id] {
            let batch = pfs
                .read_bytes_under_prefix(ch, Some(&dir_src), &cancel)
                .expect("batch read");
            let single: Vec<(NodeStat, Vec<u8>)> = pfs
                .list_paths(ch, Some(&dir_src))
                .unwrap()
                .into_iter()
                .filter(|st| st.kind == NodeKind::ByteStream)
                .map(|st| {
                    let bytes = pfs.read_bytes(ch, &st.path, &cancel).unwrap();
                    (st, bytes)
                })
                .collect();
            assert_eq!(batch.len(), single.len());
            let bmap: BTreeMap<Vec<u8>, Vec<u8>> = batch
                .into_iter()
                .map(|(s, b)| (encode_byte_path(&s.path), b))
                .collect();
            let smap: BTreeMap<Vec<u8>, Vec<u8>> = single
                .into_iter()
                .map(|(s, b)| (encode_byte_path(&s.path), b))
                .collect();
            assert_eq!(bmap, smap);
        }
    }
}
