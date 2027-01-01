-- =============================================================================
-- Parru PatchFS schema and query templates for DuckDB
-- =============================================================================
--
-- Hard Architectural Invariants:
--   1. ZERO CREATE_TRIGGER / procedural triggers (all coordination via explicit
--      host 2PC fence + atomic DuckDB transactions).
--   2. ZERO untyped dynamic columns (every metadata attribute is shredded into
--      strongly-typed columnar fields and `change_metadata_attrs`).
--   3. ZERO naive binary-vs-text heuristic — uniform byte streams only.
--   4. ZERO sacred line (`\n`) unit — vertices are exact byte spans
--      `(change_id, start_off, end_off)`.
--   5. ZERO inline conflict markers — conflicts remain structured graph edges.
--   6. GENUINE SPLIT SOVEREIGNTY between `fjall >= 4.0` (`chunks`, `patch_wal`,
--      `change_index`, `object_heads`, `graggle_adj`, `coord_fence`, `wal_staging`)
--      and DuckDB 2.0.1 LTS (neither engine can reconstruct the other's state).
--   7. Pervasive RFC 9562 UUIDv7 identities enforced via `uuid_extract_version(...) = 7`.
-- =============================================================================

-- =============================================================================
-- SECTION 1: Executable Idempotent DDL & Meta-Table Seeds (DuckDB 2.0.1 LTS)
-- =============================================================================

-- Meta-Table 1: Schema invariant registry.
CREATE TABLE IF NOT EXISTS meta_schema_registry (
    schema_version    UINTEGER NOT NULL PRIMARY KEY,
    registry_uuid     UUID NOT NULL CHECK (uuid_extract_version(registry_uuid) = 7),
    engine_min_version VARCHAR NOT NULL,
    storage_format    VARCHAR NOT NULL,
    uses_triggers     BOOLEAN NOT NULL CHECK (uses_triggers = false),
    uses_variant      BOOLEAN NOT NULL CHECK (uses_variant = false),
    content_agnostic  BOOLEAN NOT NULL CHECK (content_agnostic = true),
    registered_at_ns  BIGINT NOT NULL
);

-- Meta-Table 2: Self-describing shredded table catalog.
CREATE TABLE IF NOT EXISTS meta_table_catalog (
    table_name          VARCHAR NOT NULL PRIMARY KEY,
    role_summary        VARCHAR NOT NULL,
    primary_key_cols    VARCHAR NOT NULL,
    shredded_col_count  USMALLINT NOT NULL,
    is_meta_table       BOOLEAN NOT NULL
);

-- Meta-Table 3: Split-sovereignty ownership matrix (all unrecoverable without peer).
CREATE TABLE IF NOT EXISTS meta_storage_authority_map (
    artifact_name            VARCHAR NOT NULL PRIMARY KEY,
    owner_engine             VARCHAR NOT NULL CHECK (owner_engine IN ('FJALL_AUTHORITATIVE', 'DUCKDB_AUTHORITATIVE', 'DUAL_COORDINATED')),
    peer_artifact            VARCHAR,
    authoritative_payload    VARCHAR NOT NULL,
    recoverable_without_peer BOOLEAN NOT NULL CHECK (recoverable_without_peer = false),
    consistency_protocol     VARCHAR NOT NULL
);

-- Meta-Table 4: Uniform content-agnostic CDC profile catalog.
CREATE TABLE IF NOT EXISTS meta_cdc_profiles (
    profile_id        UTINYINT NOT NULL PRIMARY KEY,
    profile_uuid      UUID NOT NULL CHECK (uuid_extract_version(profile_uuid) = 7),
    profile_name      VARCHAR NOT NULL UNIQUE,
    algorithm         VARCHAR NOT NULL,
    min_span_bytes    UINTEGER NOT NULL,
    avg_span_bytes    UINTEGER NOT NULL,
    max_span_bytes    UINTEGER NOT NULL,
    content_agnostic  BOOLEAN NOT NULL CHECK (content_agnostic = true)
);

-- Meta-Table 5: Dual-authority 2PC commit watermark.
CREATE TABLE IF NOT EXISTS meta_commit_watermark (
    watermark_id      UTINYINT NOT NULL PRIMARY KEY CHECK (watermark_id = 1),
    committed_seq     UBIGINT NOT NULL,
    fjall_epoch       UINTEGER NOT NULL,
    last_patch_uuid   UUID CHECK (last_patch_uuid IS NULL OR uuid_extract_version(last_patch_uuid) = 7),
    tag_epoch_uuid    UUID NOT NULL CHECK (uuid_extract_version(tag_epoch_uuid) = 7),
    updated_at_ns     BIGINT NOT NULL
);

-- 1. Immutable patch change headers & shredded provenance (zero dynamic blob column).
CREATE TABLE IF NOT EXISTS changes (
    change_id            BLOB NOT NULL PRIMARY KEY,
    patch_uuid           UUID NOT NULL UNIQUE CHECK (uuid_extract_version(patch_uuid) = 7),
    parent_deps          BLOB[] NOT NULL DEFAULT [],
    timestamp_unix_ns    BIGINT NOT NULL,
    author               VARCHAR NOT NULL,
    run_id               VARCHAR NOT NULL,
    commit_message       VARCHAR,
    cell_id              VARCHAR,
    session_id           VARCHAR,
    bundle_digests       VARCHAR[] NOT NULL DEFAULT [],
    structural_vec       FLOAT[8] NOT NULL DEFAULT [0.353553,0.353553,0.353553,0.353553,0.353553,0.353553,0.353553,0.353553]::FLOAT[8],
    scope_id             UINTEGER NOT NULL DEFAULT 0,
    secretspec_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    fjall_write_us       DOUBLE NOT NULL DEFAULT 0.0,
    duckdb_commit_us     DOUBLE NOT NULL DEFAULT 0.0,
    CHECK (octet_length(change_id) = 32)
);

-- 1b. Shredded extra change metadata attributes (strongly-typed scalar columns).
CREATE TABLE IF NOT EXISTS change_metadata_attrs (
    change_id  BLOB NOT NULL,
    attr_key   VARCHAR NOT NULL,
    kind_tag   UTINYINT NOT NULL,
    val_str    VARCHAR,
    val_i64    BIGINT,
    val_f64    DOUBLE,
    val_bool   BOOLEAN,
    PRIMARY KEY (change_id, attr_key),
    CHECK (octet_length(change_id) = 32)
);

-- 1c. Causal DAG edges over native 16-byte UUIDv7 patch identifiers (USING KEY CTE target).
CREATE TABLE IF NOT EXISTS patch_deps (
    child_patch_uuid   UUID NOT NULL CHECK (uuid_extract_version(child_patch_uuid) = 7),
    parent_patch_uuid  UUID NOT NULL CHECK (uuid_extract_version(parent_patch_uuid) = 7),
    child_change_id    BLOB NOT NULL,
    parent_change_id   BLOB NOT NULL,
    PRIMARY KEY (child_patch_uuid, parent_patch_uuid),
    CHECK (octet_length(child_change_id) = 32),
    CHECK (octet_length(parent_change_id) = 32)
);

-- 2. Exact byte-span vertices referencing immutable fjall v4 FastCDC chunks.
CREATE TABLE IF NOT EXISTS vertices (
    change_id         BLOB NOT NULL,
    start_off         UBIGINT NOT NULL,
    end_off           UBIGINT NOT NULL,
    chunk_hash        BLOB NOT NULL,
    chunk_off         UBIGINT NOT NULL,
    vertex_uuid       UUID NOT NULL DEFAULT uuidv7() CHECK (uuid_extract_version(vertex_uuid) = 7),
    PRIMARY KEY (change_id, start_off),
    CHECK (octet_length(change_id) = 32),
    CHECK (octet_length(chunk_hash) = 32),
    CHECK (end_off >= start_off)
);

-- 3. Directed Pijul/ojo-style pristine graph edges scoped per channel & owning node root.
--    Bitmask `edge_flag`:
--      0x01 (1)  ALIVE        0x02 (2)  DELETED      0x04 (4)  FOLDER
--      0x08 (8)  CONFLICT     0x10 (16) ZOMBIE       0x20 (32) ORDER_CYCLE
--      0x40 (64) BLOCK
--    Conflict bitmask: 0x08 | 0x10 | 0x20 = 56 (`(edge_flag & 56) <> 0`).
CREATE TABLE IF NOT EXISTS edges (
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

-- 4. Branchable channels (per-object lazy CoW forks & tenant scope isolation).
CREATE TABLE IF NOT EXISTS channels (
    channel_id        UBIGINT NOT NULL PRIMARY KEY,
    channel_uuid      UUID NOT NULL UNIQUE DEFAULT uuidv7() CHECK (uuid_extract_version(channel_uuid) = 7),
    token             VARCHAR NOT NULL UNIQUE,
    name              VARCHAR NOT NULL UNIQUE,
    head_state        BLOB NOT NULL,
    parent_channel_id UBIGINT,
    access_mode       UTINYINT NOT NULL DEFAULT 1,
    scope_id          UINTEGER NOT NULL DEFAULT 0,
    head_patch_uuid   UUID CHECK (head_patch_uuid IS NULL OR uuid_extract_version(head_patch_uuid) = 7),
    created_unix_ns   BIGINT NOT NULL,
    CHECK (octet_length(head_state) = 32),
    CHECK (access_mode IN (0, 1))
);

-- 5. Materialized per-channel path index with UUIDv7 object identities.
CREATE TABLE IF NOT EXISTS tree_index (
    channel_id        UBIGINT NOT NULL,
    path_bytes        BLOB NOT NULL,
    parent_path_bytes BLOB NOT NULL,
    node_kind         UTINYINT NOT NULL,
    root_change       BLOB NOT NULL,
    root_off          UBIGINT NOT NULL,
    byte_length       UBIGINT NOT NULL,
    latest_change     BLOB NOT NULL,
    modified_unix_ns  BIGINT NOT NULL,
    has_conflicts     BOOLEAN NOT NULL DEFAULT FALSE,
    object_uuid       UUID NOT NULL DEFAULT uuidv7() CHECK (uuid_extract_version(object_uuid) = 7),
    head_patch_uuid   UUID CHECK (head_patch_uuid IS NULL OR uuid_extract_version(head_patch_uuid) = 7),
    tag_epoch_uuid    UUID NOT NULL DEFAULT uuidv7() CHECK (uuid_extract_version(tag_epoch_uuid) = 7),
    PRIMARY KEY (channel_id, path_bytes),
    CHECK (node_kind IN (1, 2)),
    CHECK (octet_length(root_change) = 32),
    CHECK (octet_length(latest_change) = 32)
);

-- 6. Per-channel applied change membership.
CREATE TABLE IF NOT EXISTS channel_changes (
    channel_id        UBIGINT NOT NULL,
    change_id         BLOB NOT NULL,
    patch_uuid        UUID NOT NULL DEFAULT uuidv7() CHECK (uuid_extract_version(patch_uuid) = 7),
    applied_seq       UBIGINT NOT NULL,
    PRIMARY KEY (channel_id, change_id),
    CHECK (octet_length(change_id) = 32)
);

-- 7. Immutable point-in-time channel snapshots.
CREATE TABLE IF NOT EXISTS channel_snapshots (
    snapshot_id       UBIGINT NOT NULL PRIMARY KEY,
    snapshot_uuid     UUID NOT NULL UNIQUE DEFAULT uuidv7() CHECK (uuid_extract_version(snapshot_uuid) = 7),
    channel_id        UBIGINT NOT NULL,
    state_hash        BLOB NOT NULL,
    label             VARCHAR,
    created_unix_ns   BIGINT NOT NULL,
    CHECK (octet_length(state_hash) = 32)
);

-- 8. Exact `chunk_hash` set pinned at snapshot creation time.
CREATE TABLE IF NOT EXISTS snapshot_chunks (
    snapshot_id       UBIGINT NOT NULL,
    chunk_hash        BLOB NOT NULL,
    PRIMARY KEY (snapshot_id, chunk_hash),
    CHECK (octet_length(chunk_hash) = 32)
);

-- 9. Dual-authority 2PC transition & orphan-recovery ledger.
CREATE TABLE IF NOT EXISTS dual_commit_log (
    patch_uuid            UUID NOT NULL PRIMARY KEY CHECK (uuid_extract_version(patch_uuid) = 7),
    change_id             BLOB NOT NULL,
    fjall_fence_state     VARCHAR NOT NULL,
    duckdb_committed      BOOLEAN NOT NULL,
    recovered_from_orphan BOOLEAN NOT NULL,
    reconciled_at_ns      BIGINT NOT NULL,
    CHECK (octet_length(change_id) = 32)
);

-- 10. Formal conflict witness records.
CREATE TABLE IF NOT EXISTS conflict_witnesses (
    witness_uuid    UUID NOT NULL PRIMARY KEY CHECK (uuid_extract_version(witness_uuid) = 7),
    channel_id      UBIGINT NOT NULL,
    conflict_id     UBIGINT NOT NULL,
    path_bytes      BLOB NOT NULL,
    kind_tag        UTINYINT NOT NULL,
    resolved        BOOLEAN NOT NULL DEFAULT FALSE,
    detected_at_ns  BIGINT NOT NULL
);

-- 11. Explicit algebraic conflict resolution morphisms.
CREATE TABLE IF NOT EXISTS resolution_morphisms (
    resolution_uuid     UUID NOT NULL PRIMARY KEY CHECK (uuid_extract_version(resolution_uuid) = 7),
    channel_id          UBIGINT NOT NULL,
    conflict_id         UBIGINT NOT NULL,
    resolver_patch_uuid UUID NOT NULL CHECK (uuid_extract_version(resolver_patch_uuid) = 7),
    resolved_at_ns      BIGINT NOT NULL
);

-- Core indexes.
CREATE INDEX IF NOT EXISTS idx_tree_index_parent
    ON tree_index (channel_id, parent_path_bytes, path_bytes);

CREATE INDEX IF NOT EXISTS idx_edges_node_flags
    ON edges (channel_id, node_root_change, node_root_off, edge_flag);

CREATE INDEX IF NOT EXISTS idx_edges_target
    ON edges (channel_id, to_change, to_off);

CREATE INDEX IF NOT EXISTS idx_vertices_chunk_hash
    ON vertices (chunk_hash);

CREATE INDEX IF NOT EXISTS idx_channel_snapshots_channel
    ON channel_snapshots (channel_id, created_unix_ns);

CREATE INDEX IF NOT EXISTS idx_snapshot_chunks_hash
    ON snapshot_chunks (chunk_hash);

CREATE INDEX IF NOT EXISTS idx_patch_deps_parent
    ON patch_deps (parent_patch_uuid);

-- Seed meta-tables idempotently (genuine split sovereignty).
INSERT OR IGNORE INTO meta_schema_registry VALUES
    (2, uuidv7(), '2.0.1', 'v2.0.0', false, false, true, 0);

INSERT OR IGNORE INTO meta_cdc_profiles VALUES
    (1, uuidv7(), 'fastcdc_gear_v1', 'gear_hash_256_rolling', 64, 256, 1024, true);

INSERT OR IGNORE INTO meta_commit_watermark VALUES
    (1, 0, 1, NULL, uuidv7(), 0);

INSERT OR IGNORE INTO meta_storage_authority_map VALUES
    ('chunks',             'FJALL_AUTHORITATIVE',  'vertices',             'WiscKey KV-separated BLAKE3-addressed immutable FastCDC byte slabs', false, '2PC_FENCE_PREPARE_COMMIT'),
    ('patch_wal',          'FJALL_AUTHORITATIVE',  'dual_commit_log',      'Time-ordered hadrians_wal canonical ChangeRecord store keyed by UUIDv7', false, '2PC_FENCE_PREPARE_COMMIT'),
    ('change_index',       'FJALL_AUTHORITATIVE',  'changes',              'Point-read Bloom-tuned ChangeId -> UUIDv7 patch_uuid index', false, '2PC_FENCE_PREPARE_COMMIT'),
    ('object_heads',       'FJALL_AUTHORITATIVE',  'tree_index',           '44-byte authoritative object head records keyed by UUIDv7 object_uuid', false, '2PC_FENCE_PREPARE_COMMIT'),
    ('graggle_adj',        'FJALL_AUTHORITATIVE',  'edges',                'Mutable compact live graggle-span adjacency keyed by UUIDv7 object_uuid', false, '2PC_FENCE_PREPARE_COMMIT'),
    ('changes',            'DUCKDB_AUTHORITATIVE', 'patch_wal',            'Shredded patch catalog, FLOAT[8] vectors & SecretSpec telemetry', false, 'ATOMIC_TX_COMMIT'),
    ('patch_deps',         'DUCKDB_AUTHORITATIVE', NULL,                   'Causal DAG dependency edges over UUIDv7 patch_uuid for USING KEY CTE', false, 'ATOMIC_TX_COMMIT'),
    ('vertices',           'DUCKDB_AUTHORITATIVE', 'chunks',               'Exact byte-span vertices with zero-copy splitting & UUIDv7 identity', false, 'ATOMIC_TX_COMMIT'),
    ('edges',              'DUCKDB_AUTHORITATIVE', 'graggle_adj',          'Directed Pijul/ojo graph edges scoped per channel and owning node root', false, 'ATOMIC_TX_COMMIT'),
    ('tree_index',         'DUCKDB_AUTHORITATIVE', 'object_heads',         'Per-channel materialized path index with UUIDv7 object & epoch tags', false, 'ATOMIC_TX_COMMIT'),
    ('conflict_witnesses', 'DUCKDB_AUTHORITATIVE', NULL,                   'Structured conflict witnesses without inline markers', false, 'ATOMIC_TX_COMMIT'),
    ('coord_fence',        'DUAL_COORDINATED',     'meta_commit_watermark','2PC fence keyed by UUIDv7 patch_uuid with v4 compaction-filter GC', false, 'FENCE_RECONCILE_ON_OPEN');

INSERT OR IGNORE INTO meta_table_catalog VALUES
    ('meta_schema_registry',       'Schema invariants registry (zero triggers, zero dynamic blob column)', 'schema_version', 8, true),
    ('meta_table_catalog',         'Self-describing shredded table catalog', 'table_name', 5, true),
    ('meta_storage_authority_map', 'Split-sovereignty ownership matrix (fjall v4 vs DuckDB 2.0.1 LTS)', 'artifact_name', 6, true),
    ('meta_cdc_profiles',          'Uniform content-agnostic Gear-CDC profile catalog', 'profile_id', 8, true),
    ('meta_commit_watermark',      'Dual-authority 2PC commit watermark with UUIDv7 tags', 'watermark_id', 6, true),
    ('changes',                    'Shredded patch headers with FLOAT[8] structural vector', 'change_id', 15, false),
    ('change_metadata_attrs',      'Typed extra metadata attributes for shredded change provenance', 'change_id,attr_key', 7, false),
    ('patch_deps',                 'Causal DAG edges over UUIDv7 patch_uuid pairs', 'child_patch_uuid,parent_patch_uuid', 4, false),
    ('vertices',                   'Exact byte-span vertices referencing immutable fjall chunks', 'change_id,start_off', 6, false),
    ('edges',                      'Directed Pijul/ojo pristine graph edges', 'channel_id,node_root,from,to,flag,intro', 9, false),
    ('channels',                   'Branchable channels with UUIDv7 identity & tenant scope_id', 'channel_id', 10, false),
    ('tree_index',                 'Materialized per-channel BytePath index with UUIDv7 tags', 'channel_id,path_bytes', 13, false),
    ('channel_changes',            'Per-channel applied change membership with UUIDv7 patch_uuid', 'channel_id,change_id', 4, false),
    ('channel_snapshots',          'Immutable point-in-time channel snapshots', 'snapshot_id', 6, false),
    ('snapshot_chunks',            'Snapshot-pinned chunk hashes protected from GC', 'snapshot_id,chunk_hash', 2, false),
    ('dual_commit_log',            '2PC fence transition & orphan recovery ledger', 'patch_uuid', 6, false),
    ('conflict_witnesses',         'Structured conflict witness records', 'witness_uuid', 7, false),
    ('resolution_morphisms',       'Explicit algebraic conflict resolution morphisms', 'resolution_uuid', 5, false);

-- DuckDB 2.0.1 LTS SECURE VIEWs bound to session variable `active_scope_id`.
SET VARIABLE active_scope_id = 0;

CREATE OR REPLACE SECURE VIEW v_tenant_visible_objects AS
SELECT
    t.object_uuid,
    c.channel_id,
    c.channel_uuid,
    c.scope_id,
    t.path_bytes,
    t.byte_length,
    t.head_patch_uuid,
    t.tag_epoch_uuid,
    uuid_extract_timestamp(t.object_uuid) AS created_at,
    uuid_extract_timestamp(t.tag_epoch_uuid) AS updated_at
FROM tree_index t
JOIN channels c
  ON c.channel_id = t.channel_id
WHERE c.scope_id = getvariable('active_scope_id');

CREATE OR REPLACE SECURE VIEW v_channel_algebra_summary AS
SELECT
    c.channel_id,
    c.channel_uuid,
    c.scope_id,
    c.head_patch_uuid,
    uuid_extract_timestamp(c.channel_uuid) AS created_at,
    count(cc.change_id)::UBIGINT AS total_changes
FROM channels c
LEFT JOIN channel_changes cc
  ON cc.channel_id = c.channel_id
WHERE c.scope_id = getvariable('active_scope_id')
GROUP BY c.channel_id, c.channel_uuid, c.scope_id, c.head_patch_uuid;

-- =============================================================================
-- SECTION 2: Canonical DuckDB 2.0.1 LTS Query Templates
-- =============================================================================

/*
TEMPLATE 1: O(1) Per-Object Lazy CoW Fork (Zero tree_index / edges / vertex copies)
  Inserts into `channels` + `patchfs_aux_channel_cow(channel_id, base_storage_id, overlay_id)`.
  Subsequent mutations allocate a per-object overlay row only for touched objects.

TEMPLATE 2: Structured Conflict Inspection (`(e.edge_flag & 56) <> 0`)
  Joins `tree_index`, `edges`, `vertices`, and shredded `changes.cell_id` using
  native DuckDB BLOB slicing `t.path_bytes[1 : octet_length($path_prefix) + 1]`.

TEMPLATE 3: CTE-Scoped FULL OUTER JOIN Cross-Channel Metadata Diff
  Both channels are scoped inside CTEs before `FULL OUTER JOIN`.

TEMPLATE 4a/4b: Scoped node graph load + host 2-pass reverse-postorder DFS linearization.

TEMPLATE 5: Bounded Unreferenced Chunk GC Discovery (`ANTI JOIN` against `snapshot_chunks`).

TEMPLATE 6: Zero-Copy Vertex Split guarded by:
  CREATE TEMP TABLE _split_target AS ...
  WHERE EXISTS (SELECT 1 FROM _split_target)
*/
