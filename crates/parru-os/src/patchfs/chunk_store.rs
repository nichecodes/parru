//! `fjall >= 4.0`-backed authoritative payload, patch WAL, object-head,
//! graggle-adjacency, and 2PC fence store for Parru PatchFS-W64.
//!
//! Manages seven bounded keyspaces under `FormatVersion::V4` (`tables/`, `blobs/`, `*.hwal`)
//! with LZ4 `hadrians_wal` compression and a composable last-level compaction filter:
//! - `chunks`: `BLAKE3(payload) (32B) -> immutable FastCDC byte slab` (WiscKey KV-separated)
//! - `patch_wal`: `UUIDv7 patch_uuid (16B) -> canonical ChangeRecord` (sole patch record authority)
//! - `change_index`: `ChangeId (32B) -> UUIDv7 patch_uuid (16B)` (point-read Bloom tuned)
//! - `object_heads`: `UUIDv7 object_uuid (16B) -> 44B ObjectHeadRecord`
//! - `graggle_adj`: `UUIDv7 object_uuid (16B) -> encoded Vec<GraggleSpanEntry>`
//! - `coord_fence`: `UUIDv7 patch_uuid (16B) -> b"PREPARED" | b"COMMITTED" | b"ROLLED_BACK"`
//! - `wal_staging`: `(len(session_id) || session_id || txn_seq || part_seq) -> uncommitted write buffer`

use crate::{
    CancellationToken,
    patchfs::{
        chunker::FastCdcChunker,
        shredded::{GraggleSpanEntry, ObjectHeadRecord, UuidV7Clock},
        types::{
            ChangeId, ChangeRecord, ChannelId, ChunkHash, ChunkSlice, FastCdcConfig, FjallV4Stats,
            PatchError, PatchErrorCode, PatchFsConfig, PatchFsDurability, PatchResult,
        },
    },
};
use fjall::{
    Backup, CompressionType, DurabilityLevel, FormatVersion, KeyspaceCreateOptions,
    KvSeparationOptions, OptimisticTxDatabase, OptimisticTxKeyspace, Readable,
    compaction::filter::{
        CompactionFilter, CompactionFilterResult, Context as CompactionFilterContext,
        Factory as CompactionFilterFactory, ItemAccessor, Verdict,
    },
};
pub use fjall::{BackupId, BackupMode};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};
use uuid::Uuid;

/// Keyspace name storing BLAKE3-addressed immutable FastCDC payload chunks (WiscKey KV-separated).
pub const KS_CHUNKS: &str = "chunks";
/// Keyspace name storing canonical `ChangeRecord` blobs keyed by monotonic 16B UUIDv7 `patch_uuid`.
pub const KS_PATCH_WAL: &str = "patch_wal";
/// Keyspace name mapping 32B `ChangeId` to 16B UUIDv7 `patch_uuid`.
pub const KS_CHANGE_INDEX: &str = "change_index";
/// Keyspace name storing 44B authoritative object head records keyed by 16B UUIDv7 `object_uuid`.
pub const KS_OBJECT_HEADS: &str = "object_heads";
/// Keyspace name storing compact live graggle-span adjacency keyed by 16B UUIDv7 `object_uuid`.
pub const KS_GRAGGLE_ADJ: &str = "graggle_adj";
/// Keyspace name storing 2PC coordination fences keyed by 16B UUIDv7 `patch_uuid`.
pub const KS_COORD_FENCE: &str = "coord_fence";
/// Keyspace name storing uncommitted WAL staging write buffers.
pub const KS_WAL_STAGING: &str = "wal_staging";

/// Fence state persisted during 2PC Phase 1 (`PREPARED`).
pub const FENCE_PREPARED: &[u8] = b"PREPARED";
/// Prefix for Phase 1 `PREPARED` fence values carrying [`PreparedFenceMeta`] ownership metadata.
const FENCE_PREPARED_META_PREFIX: &[u8] = b"PREPARED\0";
const FENCE_PREPARED_META_VERSION: u8 = 1;
/// Fence state persisted during 2PC Phase 3 (`COMMITTED`).
pub const FENCE_COMMITTED: &[u8] = b"COMMITTED";
/// Fence state persisted on 2PC abort/recovery rollback (`ROLLED_BACK`).
pub const FENCE_ROLLED_BACK: &[u8] = b"ROLLED_BACK";

const MAX_TX_RETRIES: usize = 8;
const MIN_CHECKED_WAL_BYTES: u64 = 64 * 1024 * 1024;

/// Ownership metadata atomically persisted inside `KS_COORD_FENCE` alongside
/// `PREPARED` during 2PC Phase 1 so crash recovery and rollback know the exact
/// target channel, `ChangeId`, WAL ownership, and exclusively newly-inserted
/// chunks owned by this prepare transaction (`D02-01` / `X1-06`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedFenceMeta {
    pub channel_id: Option<ChannelId>,
    pub change_id: ChangeId,
    pub inserted_new_patch: bool,
    pub owned_new_chunks: Vec<ChunkHash>,
}

/// Decoded unresolved `PREPARED` 2PC fence entry: `(patch_uuid, ownership_meta, change_record)`.
pub type PreparedFenceEntry = (Uuid, Option<PreparedFenceMeta>, Option<ChangeRecord>);

impl PreparedFenceMeta {
    pub fn encode_fence_value(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            FENCE_PREPARED_META_PREFIX.len()
                + 1
                + 1
                + 8
                + 32
                + 1
                + 4
                + self.owned_new_chunks.len() * 32,
        );
        buf.extend_from_slice(FENCE_PREPARED_META_PREFIX);
        buf.push(FENCE_PREPARED_META_VERSION);
        match self.channel_id {
            Some(ch) => {
                buf.push(1);
                buf.extend_from_slice(&ch.get().to_le_bytes());
            }
            None => {
                buf.push(0);
                buf.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        buf.extend_from_slice(self.change_id.as_slice());
        buf.push(u8::from(self.inserted_new_patch));
        let count = u32::try_from(self.owned_new_chunks.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&count.to_le_bytes());
        for hash in self.owned_new_chunks.iter().take(count as usize) {
            buf.extend_from_slice(hash.as_slice());
        }
        buf
    }

    /// Decodes a `KS_COORD_FENCE` value.
    /// - Returns `Ok(None)` if the fence is not in the `PREPARED` state.
    /// - Returns `Ok(Some(None))` for a legacy bare `b"PREPARED"` fence.
    /// - Returns `Ok(Some(Some(meta)))` for a v1 metadata-bearing `PREPARED` fence.
    pub fn decode_fence_value(raw: &[u8]) -> PatchResult<Option<Option<Self>>> {
        if raw == FENCE_PREPARED {
            return Ok(Some(None));
        }
        let Some(body) = raw.strip_prefix(FENCE_PREPARED_META_PREFIX) else {
            return Ok(None);
        };
        const HEADER_LEN: usize = 1 + 1 + 8 + 32 + 1 + 4;
        if body.len() < HEADER_LEN {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("truncated PREPARED fence metadata ({} bytes)", body.len()),
            ));
        }
        let version = body[0];
        if version != FENCE_PREPARED_META_VERSION {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("unsupported PREPARED fence metadata version {version}"),
            ));
        }
        let has_channel = body[1];
        let raw_ch = u64::from_le_bytes(body[2..10].try_into().unwrap());
        let channel_id = match has_channel {
            0 => None,
            1 => Some(ChannelId::new(raw_ch)),
            other => {
                return Err(PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!("invalid PREPARED fence has_channel tag {other}"),
                ));
            }
        };
        let change_id = ChangeId::try_from_slice(&body[10..42])?;
        let inserted_new_patch = match body[42] {
            0 => false,
            1 => true,
            other => {
                return Err(PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!("invalid PREPARED fence inserted_new_patch tag {other}"),
                ));
            }
        };
        let chunk_count = u32::from_le_bytes(body[43..47].try_into().unwrap()) as usize;
        let expected_len = HEADER_LEN
            .checked_add(chunk_count.checked_mul(32).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    "PREPARED fence chunk count overflow",
                )
            })?)
            .ok_or_else(|| {
                PatchError::new(PatchErrorCode::Corrupt, "PREPARED fence length overflow")
            })?;
        if body.len() != expected_len {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "PREPARED fence metadata length mismatch: expected {expected_len}, got {}",
                    body.len()
                ),
            ));
        }
        let mut owned_new_chunks = Vec::with_capacity(chunk_count);
        let mut off = HEADER_LEN;
        for _ in 0..chunk_count {
            owned_new_chunks.push(ChunkHash::try_from_slice(&body[off..off + 32])?);
            off += 32;
        }
        Ok(Some(Some(Self {
            channel_id,
            change_id,
            inserted_new_patch,
            owned_new_chunks,
        })))
    }
}

fn is_prepared_fence_bytes(raw: &[u8]) -> bool {
    raw == FENCE_PREPARED || raw.starts_with(FENCE_PREPARED_META_PREFIX)
}

/// `fjall v4` composable compaction filter: prunes settled `ROLLED_BACK` 2PC
/// orphan fences during last-level LSM compaction while preserving `PREPARED`
/// and `COMMITTED` fences.
struct CoordFenceCompactionFilter;

impl CompactionFilter for CoordFenceCompactionFilter {
    fn filter_item(
        &mut self,
        item: ItemAccessor<'_>,
        ctx: &CompactionFilterContext,
    ) -> CompactionFilterResult {
        if ctx.is_last_level {
            let val = item.value()?;
            if &*val == FENCE_ROLLED_BACK {
                return Ok(Verdict::Remove);
            }
        }
        Ok(Verdict::Keep)
    }
}

struct CoordFenceCompactionFilterFactory;

impl CompactionFilterFactory for CoordFenceCompactionFilterFactory {
    fn name(&self) -> &str {
        "parru_patchfs_coord_fence_v4_gc"
    }

    fn make_filter(&self, _ctx: &CompactionFilterContext) -> Box<dyn CompactionFilter> {
        Box::new(CoordFenceCompactionFilter)
    }
}

/// Identifies a session-scoped uncommitted staging transaction in `wal_staging`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StagingTxn {
    pub session_id: String,
    pub txn_seq: u64,
}

impl StagingTxn {
    pub fn new(session_id: impl Into<String>, txn_seq: u64) -> PatchResult<Self> {
        let session_id = session_id.into();
        if session_id.is_empty() || session_id.len() > 4096 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "staging session_id must be 1..=4096 bytes",
            ));
        }
        Ok(Self {
            session_id,
            txn_seq,
        })
    }

    fn key_prefix(&self) -> PatchResult<Vec<u8>> {
        let sid_bytes = self.session_id.as_bytes();
        let sid_len = u32::try_from(sid_bytes.len()).map_err(|_| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "staging session_id length overflow",
            )
        })?;
        let mut prefix = Vec::with_capacity(4 + sid_bytes.len() + 8);
        prefix.extend_from_slice(&sid_len.to_be_bytes());
        prefix.extend_from_slice(sid_bytes);
        prefix.extend_from_slice(&self.txn_seq.to_be_bytes());
        Ok(prefix)
    }

    fn part_key(&self, part_seq: u32) -> PatchResult<Vec<u8>> {
        let mut key = self.key_prefix()?;
        key.extend_from_slice(&part_seq.to_be_bytes());
        Ok(key)
    }
}

/// Live accounting summary for `PatchChunkStore`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChunkStoreStats {
    pub stored_chunks: u64,
    pub stored_chunk_bytes: u64,
    pub stored_patches: u64,
    pub staged_entries: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct ChunkAccounting {
    stored_chunks: u64,
    stored_chunk_bytes: u64,
    stored_patches: u64,
    staged_entries: u64,
}

struct PatchChunkStoreInner {
    config: PatchFsConfig,
    db: OptimisticTxDatabase,
    chunks: OptimisticTxKeyspace,
    patch_wal: OptimisticTxKeyspace,
    change_index: OptimisticTxKeyspace,
    object_heads: OptimisticTxKeyspace,
    graggle_adj: OptimisticTxKeyspace,
    coord_fence: OptimisticTxKeyspace,
    wal_staging: OptimisticTxKeyspace,
    uuid_clock: UuidV7Clock,
    wal_replayed_count: usize,
    durability_mode: AtomicU8,
    sync_all_commits: AtomicU64,
    buffer_commits: AtomicU64,
    accounting: Mutex<ChunkAccounting>,
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push((rel, fs::read(&path)?));
        }
    }
    Ok(())
}

fn template_fjall_files() -> Option<&'static Vec<(PathBuf, Vec<u8>)>> {
    type TemplateFiles = Vec<(PathBuf, Vec<u8>)>;
    static TEMPLATE: OnceLock<Option<TemplateFiles>> = OnceLock::new();
    TEMPLATE
        .get_or_init(|| {
            let tmp_dir = std::env::temp_dir().join(format!(
                "parru-fjall-tpl-{}-{}",
                std::process::id(),
                UuidV7Clock::new().next()
            ));
            let res = (|| -> Option<Vec<(PathBuf, Vec<u8>)>> {
                let db = OptimisticTxDatabase::builder(&tmp_dir)
                    .cache_size(4 * 1024 * 1024)
                    .worker_threads(1)
                    .max_cached_files(Some(32))
                    .wal_compression(CompressionType::Lz4)
                    .max_wal_size(MIN_CHECKED_WAL_BYTES)
                    .open()
                    .ok()?;
                let memtable_bytes = 8 * 1024 * 1024;
                let _ = open_keyspace(&db, KS_CHUNKS, || {
                    KeyspaceCreateOptions::default()
                        .max_memtable_size(memtable_bytes)
                        .with_kv_separation(Some(KvSeparationOptions::default()))
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_PATCH_WAL, || {
                    KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_CHANGE_INDEX, || {
                    KeyspaceCreateOptions::default()
                        .max_memtable_size(memtable_bytes)
                        .expect_point_read_hits(true)
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_OBJECT_HEADS, || {
                    KeyspaceCreateOptions::default()
                        .max_memtable_size(memtable_bytes)
                        .expect_point_read_hits(true)
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_GRAGGLE_ADJ, || {
                    KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_COORD_FENCE, || {
                    KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
                })
                .ok()?;
                let _ = open_keyspace(&db, KS_WAL_STAGING, || {
                    KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
                })
                .ok()?;
                drop(db);
                let mut files = Vec::new();
                collect_dir_files(&tmp_dir, &tmp_dir, &mut files).ok()?;
                if files.is_empty() { None } else { Some(files) }
            })();
            let _ = fs::remove_dir_all(&tmp_dir);
            res
        })
        .as_ref()
}

fn materialize_fjall_template(fjall_root: &Path) -> bool {
    let Some(files) = template_fjall_files() else {
        return false;
    };
    let tmp_dest = fjall_root.with_extension(format!(
        "init-{}-{}",
        std::process::id(),
        UuidV7Clock::new().next()
    ));
    let ok = (|| -> std::io::Result<()> {
        fs::create_dir_all(&tmp_dest)?;
        for (rel, bytes) in files {
            let dst = tmp_dest.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, bytes)?;
        }
        Ok(())
    })()
    .is_ok();
    if ok && fs::rename(&tmp_dest, fjall_root).is_ok() {
        return true;
    }
    let _ = fs::remove_dir_all(&tmp_dest);
    false
}

/// Persistent `fjall >= 4.0` authoritative chunk, patch-WAL, object-head,
/// graggle-adjacency, 2PC-fence, and WAL-staging store.
#[derive(Clone)]
pub struct PatchChunkStore(Arc<PatchChunkStoreInner>);

impl PatchChunkStore {
    /// Opens or creates the persistent `fjall v4` store with bounded cache,
    /// memtable, worker-thread, file-handle, and LZ4 WAL limits, reconstructing
    /// live quota accounting across restarts.
    pub fn open(config: PatchFsConfig) -> PatchResult<Self> {
        let (store, _) = Self::open_with_freshness(config)?;
        Ok(store)
    }

    pub(crate) fn open_with_freshness(config: PatchFsConfig) -> PatchResult<(Self, bool)> {
        config.validate()?;
        fs::create_dir_all(&config.root).map_err(|error| {
            PatchError::with_source(PatchErrorCode::Storage, "create PatchFS root", error)
        })?;

        let fjall_root = config.root.join("patchfs_fjall");
        let is_fresh = !fjall_root.exists();
        if is_fresh {
            let _ = materialize_fjall_template(&fjall_root);
        }
        let fence_factory: Arc<dyn CompactionFilterFactory> =
            Arc::new(CoordFenceCompactionFilterFactory);
        let builder = OptimisticTxDatabase::builder(&fjall_root)
            .cache_size(config.fjall_cache_bytes)
            .worker_threads(config.fjall_worker_threads)
            .max_cached_files(Some(config.fjall_cached_files))
            .wal_compression(CompressionType::Lz4)
            .with_compaction_filters(move |name| {
                if name == KS_COORD_FENCE {
                    Some(Arc::clone(&fence_factory))
                } else {
                    None
                }
            });
        let builder = if config.fjall_max_wal_bytes >= MIN_CHECKED_WAL_BYTES {
            builder.max_wal_size(config.fjall_max_wal_bytes)
        } else {
            builder.max_wal_size_unchecked(config.fjall_max_wal_bytes)
        };
        let db = builder.open().map_err(|error| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "open fjall v4 OptimisticTxDatabase for PatchChunkStore",
                error,
            )
        })?;

        let memtable_bytes = config.fjall_memtable_bytes;
        let chunks = open_keyspace(&db, KS_CHUNKS, || {
            KeyspaceCreateOptions::default()
                .max_memtable_size(memtable_bytes)
                .with_kv_separation(Some(KvSeparationOptions::default()))
        })?;
        let patch_wal = open_keyspace(&db, KS_PATCH_WAL, || {
            KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
        })?;
        let change_index = open_keyspace(&db, KS_CHANGE_INDEX, || {
            KeyspaceCreateOptions::default()
                .max_memtable_size(memtable_bytes)
                .expect_point_read_hits(true)
        })?;
        let object_heads = open_keyspace(&db, KS_OBJECT_HEADS, || {
            KeyspaceCreateOptions::default()
                .max_memtable_size(memtable_bytes)
                .expect_point_read_hits(true)
        })?;
        let graggle_adj = open_keyspace(&db, KS_GRAGGLE_ADJ, || {
            KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
        })?;
        let coord_fence = open_keyspace(&db, KS_COORD_FENCE, || {
            KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
        })?;
        let wal_staging = open_keyspace(&db, KS_WAL_STAGING, || {
            KeyspaceCreateOptions::default().max_memtable_size(memtable_bytes)
        })?;

        let wal_replayed_count = db.stats().wal_recovery.replayed_count;

        let (mut stored_chunks, mut stored_chunk_bytes, mut stored_patches, mut staged_entries) =
            (0u64, 0u64, 0u64, 0u64);
        if !is_fresh {
            // Reconstruct live chunk/patch/staging accounting from persisted keyspaces.
            let snap = db.snapshot();
            for entry in snap.iter(&chunks) {
                let (key, val) = entry.into_inner().map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "scan persisted fjall v4 chunks for accounting",
                        error,
                    )
                })?;
                if key.len() != 32 {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!("persisted chunk key must be 32 bytes, got {}", key.len()),
                    ));
                }
                stored_chunks = stored_chunks.checked_add(1).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "stored chunk count overflow")
                })?;
                let val_len = u64::try_from(val.len()).map_err(|_| {
                    PatchError::new(
                        PatchErrorCode::Overflow,
                        "stored chunk byte length overflow",
                    )
                })?;
                stored_chunk_bytes = stored_chunk_bytes.checked_add(val_len).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "stored chunk bytes overflow")
                })?;
            }

            for entry in snap.iter(&patch_wal) {
                let (key, _) = entry.into_inner().map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "scan persisted fjall v4 patch_wal for accounting",
                        error,
                    )
                })?;
                if key.len() != 16 {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!(
                            "persisted patch_wal key must be 16-byte UUIDv7, got {}",
                            key.len()
                        ),
                    ));
                }
                stored_patches = stored_patches.saturating_add(1);
            }

            for entry in snap.iter(&wal_staging) {
                entry.into_inner().map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "scan persisted fjall v4 wal_staging for accounting",
                        error,
                    )
                })?;
                staged_entries = staged_entries.saturating_add(1);
            }
        }

        let initial_durability_mode = config.durability_mode;
        Ok((
            Self(Arc::new(PatchChunkStoreInner {
                config,
                db,
                chunks,
                patch_wal,
                change_index,
                object_heads,
                graggle_adj,
                coord_fence,
                wal_staging,
                uuid_clock: UuidV7Clock::new(),
                wal_replayed_count,
                durability_mode: AtomicU8::new(initial_durability_mode.to_u8()),
                sync_all_commits: AtomicU64::new(0),
                buffer_commits: AtomicU64::new(0),
                accounting: Mutex::new(ChunkAccounting {
                    stored_chunks,
                    stored_chunk_bytes,
                    stored_patches,
                    staged_entries,
                }),
            })),
            is_fresh,
        ))
    }

    pub fn config(&self) -> &PatchFsConfig {
        &self.0.config
    }

    pub fn chunker_config(&self) -> FastCdcConfig {
        self.0.config.chunker
    }

    /// Returns the active durability mode (`Strict` by default, or `Ephemeral`).
    pub fn durability_mode(&self) -> PatchFsDurability {
        PatchFsDurability::from_u8(self.0.durability_mode.load(Ordering::Acquire))
    }

    /// Updates the active durability mode for subsequent `fjall v4` commits.
    pub fn set_durability_mode(&self, mode: PatchFsDurability) {
        self.0
            .durability_mode
            .store(mode.to_u8(), Ordering::Release);
    }

    /// Returns `(sync_all_commits, buffer_commits)` observed on this chunk store.
    pub fn durability_commit_counts(&self) -> (u64, u64) {
        (
            self.0.sync_all_commits.load(Ordering::Relaxed),
            self.0.buffer_commits.load(Ordering::Relaxed),
        )
    }

    /// Forces an immediate `fjall v4` WAL `fsync` (`DurabilityLevel::SyncAll`).
    pub fn sync_all_wal(&self) -> PatchResult<()> {
        self.0
            .db
            .persist(DurabilityLevel::SyncAll)
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "SyncAll persist fjall v4 WAL",
                    error,
                )
            })?;
        self.0.sync_all_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Generates a monotonic RFC 9562 UUIDv7 using the store's shared clock.
    pub fn next_uuidv7(&self) -> Uuid {
        self.0.uuid_clock.next()
    }

    /// Returns whether a named keyspace exists in the underlying `fjall v4` database.
    pub fn has_keyspace(&self, name: &str) -> bool {
        self.0.db.keyspace_exists(name)
    }

    fn prepare_durability(&self) -> DurabilityLevel {
        match self.durability_mode() {
            PatchFsDurability::Strict => DurabilityLevel::SyncAll,
            PatchFsDurability::Ephemeral => DurabilityLevel::Buffer,
        }
    }

    fn commit_durability(&self) -> DurabilityLevel {
        match self.durability_mode() {
            PatchFsDurability::Strict => DurabilityLevel::SyncAll,
            PatchFsDurability::Ephemeral => DurabilityLevel::Buffer,
        }
    }

    fn record_commit_durability(&self, durability: DurabilityLevel) {
        match durability {
            DurabilityLevel::SyncAll => {
                self.0.sync_all_commits.fetch_add(1, Ordering::Relaxed);
            }
            DurabilityLevel::Buffer => {
                self.0.buffer_commits.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Segments arbitrary bytes using deterministic FastCDC and persists every
    /// chunk into `chunks` with BLAKE3 deduplication, quota enforcement, and
    /// atomic optimistic transaction commit.
    pub fn put_bytes_fastcdc(
        &self,
        data: &[u8],
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ChunkSlice>> {
        check_cancel(cancel)?;
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let slices: Vec<&[u8]> = FastCdcChunker::new(data, self.0.config.chunker)?
            .map(|chunk| chunk.bytes)
            .collect();
        self.put_chunk_slices(&slices, cancel)
    }

    /// Persists a single immutable chunk slab with BLAKE3 deduplication and
    /// quota enforcement.
    pub fn put_chunk(&self, bytes: &[u8], cancel: &CancellationToken) -> PatchResult<ChunkSlice> {
        check_cancel(cancel)?;
        if bytes.is_empty() {
            return Ok(ChunkSlice::empty());
        }
        let mut out = self.put_chunk_slices(&[bytes], cancel)?;
        Ok(out.pop().unwrap_or_else(ChunkSlice::empty))
    }

    /// Persists a batch of immutable chunks atomically with respect to quota
    /// accounting and optimistic rollback on mid-batch cancellation or I/O error.
    pub fn put_chunk_slices(
        &self,
        slabs: &[&[u8]],
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ChunkSlice>> {
        check_cancel(cancel)?;
        if slabs.is_empty() {
            return Ok(Vec::new());
        }

        let mut accounting = lock_accounting(&self.0.accounting)?;
        let durability = self.prepare_durability();
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 chunk write transaction",
                    error,
                )
            })?;
            let mut projected_chunks = accounting.stored_chunks;
            let mut projected_bytes = accounting.stored_chunk_bytes;
            let mut seen_new = HashSet::<ChunkHash>::new();
            let mut to_insert: Vec<(ChunkHash, &[u8])> = Vec::new();
            let mut result_slices = Vec::with_capacity(slabs.len());

            for &slab in slabs {
                check_cancel(cancel)?;
                if slab.is_empty() {
                    result_slices.push(ChunkSlice::empty());
                    continue;
                }
                let slab_len = u64::try_from(slab.len()).map_err(|_| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk length does not fit u64")
                })?;
                let hash = ChunkHash::compute(slab);
                result_slices.push(ChunkSlice::full(hash, slab_len));

                if seen_new.contains(&hash) {
                    continue;
                }

                if let Some(existing) =
                    tx.get(&self.0.chunks, hash.as_slice()).map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check existing fjall v4 chunk for deduplication",
                            error,
                        )
                    })?
                {
                    if existing.as_ref() != slab {
                        return Err(PatchError::new(
                            PatchErrorCode::Corrupt,
                            "BLAKE3 chunk hash collision or corrupted stored slab",
                        ));
                    }
                    continue;
                }

                projected_chunks = projected_chunks.checked_add(1).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk count quota overflow")
                })?;
                projected_bytes = projected_bytes.checked_add(slab_len).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk byte quota overflow")
                })?;
                if projected_chunks > self.0.config.max_chunks
                    || projected_bytes > self.0.config.max_stored_chunk_bytes
                {
                    return Err(PatchError::new(
                        PatchErrorCode::QuotaExceeded,
                        "PatchChunkStore quota exceeded",
                    ));
                }
                seen_new.insert(hash);
                to_insert.push((hash, slab));
            }

            if to_insert.is_empty() {
                tx.rollback();
                return Ok(result_slices);
            }

            for (hash, slab) in to_insert {
                check_cancel(cancel)?;
                tx.insert(&self.0.chunks, hash.as_slice(), slab);
            }

            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 chunk batch",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_chunks = projected_chunks;
                    accounting.stored_chunk_bytes = projected_bytes;
                    return Ok(result_slices);
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries persisting chunks",
        ))
    }

    /// 2PC Phase 1: segments `data` using deterministic FastCDC, invokes
    /// `build_change`, and atomically persists new chunks + `KS_PATCH_WAL` +
    /// `KS_CHANGE_INDEX` + `KS_COORD_FENCE = PREPARED` (with ownership metadata)
    /// in a single optimistic tx (`SyncAll` under `Strict` durability).
    ///
    /// Returns `(patch_uuid, change_record, inserted_new_patch)`.
    pub fn prepare_fastcdc_and_change<F>(
        &self,
        data: &[u8],
        cancel: &CancellationToken,
        build_change: F,
    ) -> PatchResult<(Uuid, ChangeRecord, bool)>
    where
        F: FnOnce(&[ChunkSlice]) -> PatchResult<ChangeRecord>,
    {
        let (pu, change, inserted, _, _) =
            self.prepare_fastcdc_and_change_for_channel(None, data, cancel, build_change)?;
        Ok((pu, change, inserted))
    }

    pub(crate) fn prepare_fastcdc_and_change_for_channel<F>(
        &self,
        channel_id: Option<ChannelId>,
        data: &[u8],
        cancel: &CancellationToken,
        build_change: F,
    ) -> PatchResult<(Uuid, ChangeRecord, bool, PreparedFenceMeta, bool)>
    where
        F: FnOnce(&[ChunkSlice]) -> PatchResult<ChangeRecord>,
    {
        check_cancel(cancel)?;
        let mut hashed_slabs: Vec<(ChunkHash, &[u8])> = Vec::new();
        let mut chunk_slices: Vec<ChunkSlice> = Vec::new();
        if !data.is_empty() {
            let iter = FastCdcChunker::new(data, self.0.config.chunker)?;
            let est = data.len() / self.0.config.chunker.avg_size + 1;
            hashed_slabs.reserve(est);
            chunk_slices.reserve(est);
            for chunk in iter {
                check_cancel(cancel)?;
                let slab = chunk.bytes;
                if slab.is_empty() {
                    chunk_slices.push(ChunkSlice::empty());
                    continue;
                }
                let slab_len = u64::try_from(slab.len()).map_err(|_| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk length does not fit u64")
                })?;
                let hash = ChunkHash::compute(slab);
                chunk_slices.push(ChunkSlice::full(hash, slab_len));
                hashed_slabs.push((hash, slab));
            }
        }

        let change = build_change(&chunk_slices)?;
        let change_blob = change.encode_canonical();
        let new_patch_uuid = self.next_uuidv7();
        let durability = self.prepare_durability();

        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 2PC prepare transaction",
                    error,
                )
            })?;
            let mut projected_chunks = accounting.stored_chunks;
            let mut projected_bytes = accounting.stored_chunk_bytes;
            let mut seen_new = HashSet::<ChunkHash>::with_capacity(hashed_slabs.len());
            let mut to_insert: Vec<(ChunkHash, &[u8])> = Vec::new();

            for &(hash, slab) in &hashed_slabs {
                check_cancel(cancel)?;
                if seen_new.contains(&hash) {
                    continue;
                }
                if let Some(existing) =
                    tx.get(&self.0.chunks, hash.as_slice()).map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check existing fjall v4 chunk for deduplication",
                            error,
                        )
                    })?
                {
                    if existing.as_ref() != slab {
                        return Err(PatchError::new(
                            PatchErrorCode::Corrupt,
                            "BLAKE3 chunk hash collision or corrupted stored slab",
                        ));
                    }
                    continue;
                }
                let slab_len = slab.len() as u64;
                projected_chunks = projected_chunks.checked_add(1).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk count quota overflow")
                })?;
                projected_bytes = projected_bytes.checked_add(slab_len).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk byte quota overflow")
                })?;
                if projected_chunks > self.0.config.max_chunks
                    || projected_bytes > self.0.config.max_stored_chunk_bytes
                {
                    return Err(PatchError::new(
                        PatchErrorCode::QuotaExceeded,
                        "PatchChunkStore quota exceeded",
                    ));
                }
                seen_new.insert(hash);
                to_insert.push((hash, slab));
            }

            let (patch_uuid, inserted_new_patch, need_prepare_fence, was_already_committed) =
                inspect_existing_patch(&mut tx, &self.0, change.id, &change_blob, new_patch_uuid)?;
            let force_channel_fence = channel_id.is_some();
            let write_prepare_fence = need_prepare_fence || force_channel_fence;
            let meta = PreparedFenceMeta {
                channel_id,
                change_id: change.id,
                inserted_new_patch,
                owned_new_chunks: to_insert.iter().map(|&(h, _)| h).collect(),
            };

            if to_insert.is_empty() && !inserted_new_patch && !write_prepare_fence {
                tx.rollback();
                return Ok((patch_uuid, change, false, meta, was_already_committed));
            }

            for &(hash, slab) in &to_insert {
                check_cancel(cancel)?;
                tx.insert(&self.0.chunks, hash.as_slice(), slab);
            }
            if inserted_new_patch {
                tx.insert(
                    &self.0.patch_wal,
                    patch_uuid.as_bytes(),
                    change_blob.as_slice(),
                );
                tx.insert(
                    &self.0.change_index,
                    change.id.as_slice(),
                    patch_uuid.as_bytes(),
                );
            }
            if write_prepare_fence {
                let encoded_fence = meta.encode_fence_value();
                tx.insert(
                    &self.0.coord_fence,
                    patch_uuid.as_bytes(),
                    encoded_fence.as_slice(),
                );
            }

            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 2PC prepare batch",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_chunks = projected_chunks;
                    accounting.stored_chunk_bytes = projected_bytes;
                    if inserted_new_patch {
                        accounting.stored_patches = accounting.stored_patches.saturating_add(1);
                    }
                    return Ok((
                        patch_uuid,
                        change,
                        inserted_new_patch,
                        meta,
                        was_already_committed,
                    ));
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries preparing FastCDC + change",
        ))
    }

    /// 2PC Phase 1 (batch): segments multiple payloads using deterministic FastCDC,
    /// invokes `build_change`, and atomically persists ALL deduplicated new chunks +
    /// `KS_PATCH_WAL` + `KS_CHANGE_INDEX` + `KS_COORD_FENCE = PREPARED` in ONE tx.
    pub fn prepare_fastcdc_batch_and_change<F>(
        &self,
        payloads: &[&[u8]],
        cancel: &CancellationToken,
        build_change: F,
    ) -> PatchResult<(Uuid, ChangeRecord, bool)>
    where
        F: FnOnce(&[Vec<ChunkSlice>]) -> PatchResult<ChangeRecord>,
    {
        let (pu, change, inserted, _, _) = self.prepare_fastcdc_batch_and_change_for_channel(
            None,
            payloads,
            cancel,
            build_change,
        )?;
        Ok((pu, change, inserted))
    }

    pub(crate) fn prepare_fastcdc_batch_and_change_for_channel<F>(
        &self,
        channel_id: Option<ChannelId>,
        payloads: &[&[u8]],
        cancel: &CancellationToken,
        build_change: F,
    ) -> PatchResult<(Uuid, ChangeRecord, bool, PreparedFenceMeta, bool)>
    where
        F: FnOnce(&[Vec<ChunkSlice>]) -> PatchResult<ChangeRecord>,
    {
        check_cancel(cancel)?;
        let mut hashed_slabs: Vec<(ChunkHash, &[u8])> = Vec::with_capacity(payloads.len());
        let mut per_payload_slices: Vec<Vec<ChunkSlice>> = Vec::with_capacity(payloads.len());
        for &data in payloads {
            check_cancel(cancel)?;
            if data.is_empty() {
                per_payload_slices.push(Vec::new());
                continue;
            }
            let iter = FastCdcChunker::new(data, self.0.config.chunker)?;
            let est = data.len() / self.0.config.chunker.avg_size + 1;
            let mut slices = Vec::with_capacity(est);
            for chunk in iter {
                check_cancel(cancel)?;
                let slab = chunk.bytes;
                if slab.is_empty() {
                    slices.push(ChunkSlice::empty());
                    continue;
                }
                let slab_len = u64::try_from(slab.len()).map_err(|_| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk length does not fit u64")
                })?;
                let hash = ChunkHash::compute(slab);
                slices.push(ChunkSlice::full(hash, slab_len));
                hashed_slabs.push((hash, slab));
            }
            per_payload_slices.push(slices);
        }

        let change = build_change(&per_payload_slices)?;
        let change_blob = change.encode_canonical();
        let new_patch_uuid = self.next_uuidv7();
        let durability = self.prepare_durability();

        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 2PC batch prepare transaction",
                    error,
                )
            })?;
            let mut projected_chunks = accounting.stored_chunks;
            let mut projected_bytes = accounting.stored_chunk_bytes;
            let mut seen_new = HashSet::<ChunkHash>::with_capacity(hashed_slabs.len());
            let mut to_insert: Vec<(ChunkHash, &[u8])> = Vec::with_capacity(hashed_slabs.len());

            for &(hash, slab) in &hashed_slabs {
                check_cancel(cancel)?;
                if seen_new.contains(&hash) {
                    continue;
                }
                if let Some(existing) =
                    tx.get(&self.0.chunks, hash.as_slice()).map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check existing fjall v4 chunk for batch deduplication",
                            error,
                        )
                    })?
                {
                    if existing.as_ref() != slab {
                        return Err(PatchError::new(
                            PatchErrorCode::Corrupt,
                            "BLAKE3 chunk hash collision or corrupted stored slab",
                        ));
                    }
                    continue;
                }
                let slab_len = slab.len() as u64;
                projected_chunks = projected_chunks.checked_add(1).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk count quota overflow")
                })?;
                projected_bytes = projected_bytes.checked_add(slab_len).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk byte quota overflow")
                })?;
                if projected_chunks > self.0.config.max_chunks
                    || projected_bytes > self.0.config.max_stored_chunk_bytes
                {
                    return Err(PatchError::new(
                        PatchErrorCode::QuotaExceeded,
                        "PatchChunkStore quota exceeded",
                    ));
                }
                seen_new.insert(hash);
                to_insert.push((hash, slab));
            }

            let (patch_uuid, inserted_new_patch, need_prepare_fence, was_already_committed) =
                inspect_existing_patch(&mut tx, &self.0, change.id, &change_blob, new_patch_uuid)?;
            let force_channel_fence = channel_id.is_some();
            let write_prepare_fence = need_prepare_fence || force_channel_fence;
            let meta = PreparedFenceMeta {
                channel_id,
                change_id: change.id,
                inserted_new_patch,
                owned_new_chunks: to_insert.iter().map(|&(h, _)| h).collect(),
            };

            if to_insert.is_empty() && !inserted_new_patch && !write_prepare_fence {
                tx.rollback();
                return Ok((patch_uuid, change, false, meta, was_already_committed));
            }

            for &(hash, slab) in &to_insert {
                check_cancel(cancel)?;
                tx.insert(&self.0.chunks, hash.as_slice(), slab);
            }
            if inserted_new_patch {
                tx.insert(
                    &self.0.patch_wal,
                    patch_uuid.as_bytes(),
                    change_blob.as_slice(),
                );
                tx.insert(
                    &self.0.change_index,
                    change.id.as_slice(),
                    patch_uuid.as_bytes(),
                );
            }
            if write_prepare_fence {
                let encoded_fence = meta.encode_fence_value();
                tx.insert(
                    &self.0.coord_fence,
                    patch_uuid.as_bytes(),
                    encoded_fence.as_slice(),
                );
            }

            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 2PC batch prepare",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_chunks = projected_chunks;
                    accounting.stored_chunk_bytes = projected_bytes;
                    if inserted_new_patch {
                        accounting.stored_patches = accounting.stored_patches.saturating_add(1);
                    }
                    return Ok((
                        patch_uuid,
                        change,
                        inserted_new_patch,
                        meta,
                        was_already_committed,
                    ));
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries preparing batch FastCDC + change",
        ))
    }

    /// Segments `data` using deterministic FastCDC, invokes `build_change`, and
    /// persists chunks + `patch_wal` + `change_index` + `COMMITTED` fence.
    pub fn commit_fastcdc_and_change<F>(
        &self,
        data: &[u8],
        cancel: &CancellationToken,
        build_change: F,
    ) -> PatchResult<ChangeRecord>
    where
        F: FnOnce(&[ChunkSlice]) -> PatchResult<ChangeRecord>,
    {
        let (patch_uuid, change, _) =
            self.prepare_fastcdc_and_change(data, cancel, build_change)?;
        self.commit_fence(patch_uuid, &[], &[])?;
        Ok(change)
    }

    /// 2PC Phase 1 for a pre-built `ChangeRecord` (no new payload chunks):
    /// atomically records `KS_PATCH_WAL`, `KS_CHANGE_INDEX`, and
    /// `KS_COORD_FENCE = PREPARED`.
    pub fn prepare_change_record(
        &self,
        change: &ChangeRecord,
        cancel: &CancellationToken,
    ) -> PatchResult<Uuid> {
        let (pu, _, _) = self.prepare_change_record_for_channel(None, change, cancel)?;
        Ok(pu)
    }

    pub(crate) fn prepare_change_record_for_channel(
        &self,
        channel_id: Option<ChannelId>,
        change: &ChangeRecord,
        cancel: &CancellationToken,
    ) -> PatchResult<(Uuid, PreparedFenceMeta, bool)> {
        check_cancel(cancel)?;
        let change_blob = change.encode_canonical();
        let new_patch_uuid = self.next_uuidv7();
        let durability = self.prepare_durability();

        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 prepare_change_record tx",
                    error,
                )
            })?;
            let (patch_uuid, inserted_new_patch, need_prepare_fence, was_already_committed) =
                inspect_existing_patch(&mut tx, &self.0, change.id, &change_blob, new_patch_uuid)?;
            let force_channel_fence = channel_id.is_some();
            let write_prepare_fence = need_prepare_fence || force_channel_fence;
            let meta = PreparedFenceMeta {
                channel_id,
                change_id: change.id,
                inserted_new_patch,
                owned_new_chunks: Vec::new(),
            };
            if !inserted_new_patch && !write_prepare_fence {
                tx.rollback();
                return Ok((patch_uuid, meta, was_already_committed));
            }
            if inserted_new_patch {
                tx.insert(
                    &self.0.patch_wal,
                    patch_uuid.as_bytes(),
                    change_blob.as_slice(),
                );
                tx.insert(
                    &self.0.change_index,
                    change.id.as_slice(),
                    patch_uuid.as_bytes(),
                );
            }
            if write_prepare_fence {
                let encoded_fence = meta.encode_fence_value();
                tx.insert(
                    &self.0.coord_fence,
                    patch_uuid.as_bytes(),
                    encoded_fence.as_slice(),
                );
            }
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 prepare_change_record tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    if inserted_new_patch {
                        accounting.stored_patches = accounting.stored_patches.saturating_add(1);
                    }
                    return Ok((patch_uuid, meta, was_already_committed));
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries preparing change record",
        ))
    }

    /// 2PC Phase 3: atomically advances `KS_COORD_FENCE` to `COMMITTED` and
    /// applies authoritative `KS_OBJECT_HEADS` and `KS_GRAGGLE_ADJ` updates.
    pub fn commit_fence(
        &self,
        patch_uuid: Uuid,
        object_heads: &[(Uuid, ObjectHeadRecord)],
        graggle_updates: &[(Uuid, Vec<GraggleSpanEntry>)],
    ) -> PatchResult<()> {
        self.commit_fence_inner(
            patch_uuid,
            object_heads,
            graggle_updates,
            &[],
            self.commit_durability(),
        )
    }

    /// Durably (`SyncAll`) advances `KS_COORD_FENCE` to `COMMITTED` and atomically
    /// applies complete `KS_OBJECT_HEADS`, `KS_GRAGGLE_ADJ`, and optional deleted
    /// object head removals without regressing strictly newer committed heads
    /// (`D02-01` / `X1-06`).
    pub fn commit_fence_with_metadata_durable(
        &self,
        patch_uuid: Uuid,
        object_heads: &[(Uuid, ObjectHeadRecord)],
        graggle_updates: &[(Uuid, Vec<GraggleSpanEntry>)],
        deleted_objects: &[Uuid],
    ) -> PatchResult<()> {
        self.commit_fence_inner(
            patch_uuid,
            object_heads,
            graggle_updates,
            deleted_objects,
            DurabilityLevel::SyncAll,
        )
    }

    pub(crate) fn commit_fence_with_deletes(
        &self,
        patch_uuid: Uuid,
        object_heads: &[(Uuid, ObjectHeadRecord)],
        graggle_updates: &[(Uuid, Vec<GraggleSpanEntry>)],
        deleted_objects: &[Uuid],
    ) -> PatchResult<()> {
        self.commit_fence_inner(
            patch_uuid,
            object_heads,
            graggle_updates,
            deleted_objects,
            self.commit_durability(),
        )
    }

    fn commit_fence_inner(
        &self,
        patch_uuid: Uuid,
        object_heads: &[(Uuid, ObjectHeadRecord)],
        graggle_updates: &[(Uuid, Vec<GraggleSpanEntry>)],
        deleted_objects: &[Uuid],
        durability: DurabilityLevel,
    ) -> PatchResult<()> {
        let mut graggle_map: BTreeMap<Uuid, &[GraggleSpanEntry]> = BTreeMap::new();
        for (obj_uuid, entries) in graggle_updates {
            graggle_map.insert(*obj_uuid, entries.as_slice());
        }

        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 commit_fence tx",
                    error,
                )
            })?;
            let mut skipped_newer: HashSet<Uuid> = HashSet::new();
            for (obj_uuid, head) in object_heads {
                if let Some(existing_raw) = tx
                    .get(&self.0.object_heads, obj_uuid.as_bytes())
                    .map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check existing fjall v4 object_heads during commit_fence",
                            error,
                        )
                    })?
                    && let Ok(existing_head) = ObjectHeadRecord::decode(existing_raw.as_ref())
                    && existing_head.head_patch_uuid > patch_uuid
                {
                    skipped_newer.insert(*obj_uuid);
                    continue;
                }
                tx.insert(&self.0.object_heads, obj_uuid.as_bytes(), head.encode());
                if let Some(entries) = graggle_map.get(obj_uuid) {
                    let encoded = GraggleSpanEntry::encode_list(entries);
                    tx.insert(&self.0.graggle_adj, obj_uuid.as_bytes(), encoded);
                }
            }
            for (obj_uuid, entries) in graggle_updates {
                if skipped_newer.contains(obj_uuid) {
                    continue;
                }
                if !object_heads.iter().any(|(u, _)| u == obj_uuid) {
                    let encoded = GraggleSpanEntry::encode_list(entries);
                    tx.insert(&self.0.graggle_adj, obj_uuid.as_bytes(), encoded);
                }
            }
            for obj_uuid in deleted_objects {
                if let Some(existing_raw) = tx
                    .get(&self.0.object_heads, obj_uuid.as_bytes())
                    .map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "check existing fjall v4 object_heads during delete finalization",
                            error,
                        )
                    })?
                    && let Ok(existing_head) = ObjectHeadRecord::decode(existing_raw.as_ref())
                    && existing_head.head_patch_uuid > patch_uuid
                {
                    continue;
                }
                tx.remove(&self.0.object_heads, obj_uuid.as_bytes());
                tx.remove(&self.0.graggle_adj, obj_uuid.as_bytes());
            }
            tx.insert(&self.0.coord_fence, patch_uuid.as_bytes(), FENCE_COMMITTED);
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 commit_fence tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries committing 2PC fence",
        ))
    }

    /// Atomically updates authoritative `KS_OBJECT_HEADS` and `KS_GRAGGLE_ADJ`
    /// entries after an algebraic `unapply_change` (`D02-15`).
    pub(crate) fn sync_object_heads_after_unapply(
        &self,
        object_heads: &[(Uuid, ObjectHeadRecord)],
        graggle_updates: &[(Uuid, Vec<GraggleSpanEntry>)],
        deleted_objects: &[Uuid],
    ) -> PatchResult<()> {
        if object_heads.is_empty() && graggle_updates.is_empty() && deleted_objects.is_empty() {
            return Ok(());
        }
        let durability = self.commit_durability();
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 unapply object head sync tx",
                    error,
                )
            })?;
            for (obj_uuid, head) in object_heads {
                tx.insert(&self.0.object_heads, obj_uuid.as_bytes(), head.encode());
            }
            for (obj_uuid, entries) in graggle_updates {
                let encoded = GraggleSpanEntry::encode_list(entries);
                tx.insert(&self.0.graggle_adj, obj_uuid.as_bytes(), encoded);
            }
            for obj_uuid in deleted_objects {
                tx.remove(&self.0.object_heads, obj_uuid.as_bytes());
                tx.remove(&self.0.graggle_adj, obj_uuid.as_bytes());
            }
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 unapply object head sync tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries syncing object heads after unapply",
        ))
    }

    /// Marks `patch_uuid` as `ROLLED_BACK` in `KS_COORD_FENCE` (eligible for
    /// pruning by `CoordFenceCompactionFilter` at last-level compaction).
    pub fn rollback_fence(&self, patch_uuid: Uuid) -> PatchResult<()> {
        self.write_fence_state(patch_uuid, FENCE_ROLLED_BACK, self.prepare_durability())
    }

    /// Durably (`SyncAll`) transitions a fence to `COMMITTED` during orphan reconciliation.
    pub fn commit_fence_durable(&self, patch_uuid: Uuid) -> PatchResult<()> {
        self.write_fence_state(patch_uuid, FENCE_COMMITTED, DurabilityLevel::SyncAll)
    }

    /// Durably (`SyncAll`) transitions a fence to `ROLLED_BACK` during orphan reconciliation.
    pub fn rollback_fence_durable(&self, patch_uuid: Uuid) -> PatchResult<()> {
        self.write_fence_state(patch_uuid, FENCE_ROLLED_BACK, DurabilityLevel::SyncAll)
    }

    /// Durably (`SyncAll`) marks `patch_uuid` as `ROLLED_BACK`, removes
    /// caller-verified unreferenced orphan chunks introduced by the aborted
    /// Phase-1 prepare, and optionally removes uncommitted `patch_wal` /
    /// `change_index` entries in ONE atomic `fjall v4` optimistic transaction
    /// (`D02-01` / `X1-06`).
    pub fn rollback_fence_and_cleanup_durable(
        &self,
        patch_uuid: Uuid,
        safe_orphan_chunks: &[ChunkHash],
        remove_patch_wal_for_change: Option<ChangeId>,
    ) -> PatchResult<usize> {
        self.rollback_fence_and_cleanup_inner(
            patch_uuid,
            safe_orphan_chunks,
            remove_patch_wal_for_change,
            DurabilityLevel::SyncAll,
        )
    }

    pub(crate) fn rollback_fence_and_cleanup(
        &self,
        patch_uuid: Uuid,
        safe_orphan_chunks: &[ChunkHash],
        remove_patch_wal_for_change: Option<ChangeId>,
    ) -> PatchResult<usize> {
        self.rollback_fence_and_cleanup_inner(
            patch_uuid,
            safe_orphan_chunks,
            remove_patch_wal_for_change,
            self.prepare_durability(),
        )
    }

    fn rollback_fence_and_cleanup_inner(
        &self,
        patch_uuid: Uuid,
        safe_orphan_chunks: &[ChunkHash],
        remove_patch_wal_for_change: Option<ChangeId>,
        durability: DurabilityLevel,
    ) -> PatchResult<usize> {
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 rollback_fence_and_cleanup tx",
                    error,
                )
            })?;
            tx.insert(
                &self.0.coord_fence,
                patch_uuid.as_bytes(),
                FENCE_ROLLED_BACK,
            );
            let mut removed_chunks = 0usize;
            let mut removed_bytes = 0u64;
            let mut seen = HashSet::<ChunkHash>::new();
            for &hash in safe_orphan_chunks {
                if !seen.insert(hash) {
                    continue;
                }
                if let Some(existing) =
                    tx.get(&self.0.chunks, hash.as_slice()).map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "inspect orphan prepared chunk during rollback cleanup",
                            error,
                        )
                    })?
                {
                    let len_u64 = u64::try_from(existing.len()).map_err(|_| {
                        PatchError::new(
                            PatchErrorCode::Overflow,
                            "orphan chunk length overflow during rollback cleanup",
                        )
                    })?;
                    tx.remove(&self.0.chunks, hash.as_slice());
                    removed_chunks += 1;
                    removed_bytes = removed_bytes.saturating_add(len_u64);
                }
            }
            let mut removed_patch = false;
            if let Some(change_id) = remove_patch_wal_for_change {
                if tx
                    .get(&self.0.patch_wal, patch_uuid.as_bytes())
                    .map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "inspect patch_wal during orphan rollback cleanup",
                            error,
                        )
                    })?
                    .is_some()
                {
                    tx.remove(&self.0.patch_wal, patch_uuid.as_bytes());
                    removed_patch = true;
                }
                if let Some(idx_raw) =
                    tx.get(&self.0.change_index, change_id.as_slice())
                        .map_err(|error| {
                            PatchError::with_source(
                                PatchErrorCode::Storage,
                                "inspect change_index during orphan rollback cleanup",
                                error,
                            )
                        })?
                    && idx_raw.as_ref() == patch_uuid.as_bytes()
                {
                    tx.remove(&self.0.change_index, change_id.as_slice());
                }
            }
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 rollback_fence_and_cleanup tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_chunks = accounting
                        .stored_chunks
                        .saturating_sub(removed_chunks as u64);
                    accounting.stored_chunk_bytes =
                        accounting.stored_chunk_bytes.saturating_sub(removed_bytes);
                    if removed_patch {
                        accounting.stored_patches = accounting.stored_patches.saturating_sub(1);
                    }
                    return Ok(removed_chunks);
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries during orphan rollback cleanup",
        ))
    }

    fn write_fence_state(
        &self,
        patch_uuid: Uuid,
        state: &[u8],
        durability: DurabilityLevel,
    ) -> PatchResult<()> {
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 write_fence_state tx",
                    error,
                )
            })?;
            tx.insert(&self.0.coord_fence, patch_uuid.as_bytes(), state);
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 write_fence_state tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries updating 2PC fence state",
        ))
    }

    /// Explicitly persists a `PREPARED` orphan fence together with its canonical
    /// `ChangeRecord` using `DurabilityLevel::SyncAll` (used by crash-recovery
    /// verification harnesses and strict handoffs).
    pub fn write_prepared_fence_durable(
        &self,
        patch_uuid: Uuid,
        change: &ChangeRecord,
    ) -> PatchResult<()> {
        self.write_prepared_fence_inner(patch_uuid, change, None)
    }

    /// Persists a `PREPARED` fence with explicit [`PreparedFenceMeta`] ownership
    /// metadata using `DurabilityLevel::SyncAll`.
    pub fn write_prepared_fence_with_meta_durable(
        &self,
        patch_uuid: Uuid,
        change: &ChangeRecord,
        meta: &PreparedFenceMeta,
    ) -> PatchResult<()> {
        self.write_prepared_fence_inner(patch_uuid, change, Some(meta))
    }

    fn write_prepared_fence_inner(
        &self,
        patch_uuid: Uuid,
        change: &ChangeRecord,
        meta: Option<&PreparedFenceMeta>,
    ) -> PatchResult<()> {
        UuidV7Clock::verify_v7(patch_uuid)?;
        let blob = change.encode_canonical();
        let fence_val: Vec<u8> = match meta {
            Some(m) => m.encode_fence_value(),
            None => FENCE_PREPARED.to_vec(),
        };
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 durable PREPARED fence tx",
                    error,
                )
            })?;
            let existed = tx
                .get(&self.0.patch_wal, patch_uuid.as_bytes())
                .map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "check patch_wal for durable PREPARED fence",
                        error,
                    )
                })?
                .is_some();
            tx.insert(&self.0.patch_wal, patch_uuid.as_bytes(), blob.as_slice());
            tx.insert(
                &self.0.change_index,
                change.id.as_slice(),
                patch_uuid.as_bytes(),
            );
            tx.insert(
                &self.0.coord_fence,
                patch_uuid.as_bytes(),
                fence_val.as_slice(),
            );
            match tx.commit(DurabilityLevel::SyncAll).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 durable PREPARED fence tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(DurabilityLevel::SyncAll);
                    if !existed {
                        accounting.stored_patches = accounting.stored_patches.saturating_add(1);
                    }
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic retries writing durable PREPARED fence",
        ))
    }

    #[cfg(test)]
    pub(crate) fn simulate_partial_phase3_for_test(
        &self,
        patch_uuid: Uuid,
        clear_object_heads: &[Uuid],
        clear_graggle_adj: &[Uuid],
        reset_fence_to_prepared: bool,
    ) -> PatchResult<()> {
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start test partial phase3 fault tx",
                    error,
                )
            })?;
            for obj_uuid in clear_object_heads {
                tx.remove(&self.0.object_heads, obj_uuid.as_bytes());
            }
            for obj_uuid in clear_graggle_adj {
                tx.remove(&self.0.graggle_adj, obj_uuid.as_bytes());
            }
            if reset_fence_to_prepared {
                tx.insert(&self.0.coord_fence, patch_uuid.as_bytes(), FENCE_PREPARED);
            }
            match tx.commit(DurabilityLevel::SyncAll).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit test partial phase3 fault tx",
                    error,
                )
            })? {
                Ok(()) => return Ok(()),
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted retries injecting partial phase3 fault",
        ))
    }

    /// Scans `KS_COORD_FENCE` for all unresolved `PREPARED` fences and pairs
    /// each with its `ChangeRecord` from `KS_PATCH_WAL` when present.
    pub fn list_prepared_fences(&self) -> PatchResult<Vec<(Uuid, Option<ChangeRecord>)>> {
        Ok(self
            .list_prepared_fences_with_meta()?
            .into_iter()
            .map(|(pu, _, rec)| (pu, rec))
            .collect())
    }

    /// Scans `KS_COORD_FENCE` for all unresolved `PREPARED` fences in ascending
    /// UUIDv7 order, returning `(patch_uuid, ownership_meta, change_record)`.
    pub fn list_prepared_fences_with_meta(&self) -> PatchResult<Vec<PreparedFenceEntry>> {
        let snap = self.0.db.snapshot();
        let mut out = Vec::new();
        for entry in snap.iter(&self.0.coord_fence) {
            let (key, val) = entry.into_inner().map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "scan fjall v4 coord_fence", error)
            })?;
            let Some(meta_opt) = PreparedFenceMeta::decode_fence_value(val.as_ref())? else {
                continue;
            };
            let patch_uuid = decode_uuid16(key.as_ref(), "coord_fence key")?;
            let record =
                match snap
                    .get(&self.0.patch_wal, patch_uuid.as_bytes())
                    .map_err(|error| {
                        PatchError::with_source(
                            PatchErrorCode::Storage,
                            "read patch_wal for PREPARED fence",
                            error,
                        )
                    })? {
                    Some(raw) => Some(ChangeRecord::decode_canonical(raw.as_ref())?),
                    None => None,
                };
            out.push((patch_uuid, meta_opt, record));
        }
        out.sort_by_key(|(pu, _, _)| *pu);
        Ok(out)
    }

    /// Returns the ownership metadata attached to a `PREPARED` fence if present.
    pub fn get_prepared_fence_meta(
        &self,
        patch_uuid: Uuid,
    ) -> PatchResult<Option<PreparedFenceMeta>> {
        let snap = self.0.db.snapshot();
        let Some(raw) = snap
            .get(&self.0.coord_fence, patch_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read fjall v4 coord_fence metadata",
                    error,
                )
            })?
        else {
            return Ok(None);
        };
        Ok(PreparedFenceMeta::decode_fence_value(raw.as_ref())?.flatten())
    }

    /// Returns the persisted fence state string (`"PREPARED"`, `"COMMITTED"`,
    /// `"ROLLED_BACK"`) for `patch_uuid`, or `None` if absent/compacted away.
    pub fn get_fence_state(&self, patch_uuid: Uuid) -> PatchResult<Option<String>> {
        let snap = self.0.db.snapshot();
        let raw = snap
            .get(&self.0.coord_fence, patch_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read fjall v4 coord_fence state",
                    error,
                )
            })?;
        raw.map(|v| {
            if is_prepared_fence_bytes(v.as_ref()) {
                Ok("PREPARED".to_owned())
            } else {
                String::from_utf8(v.to_vec()).map_err(|_| {
                    PatchError::new(
                        PatchErrorCode::Corrupt,
                        "non-UTF8 value in fjall v4 coord_fence",
                    )
                })
            }
        })
        .transpose()
    }

    /// Reads an exact sub-range `(chunk_hash, chunk_off, len)` from an immutable
    /// FastCDC chunk directly into `dst` without allocating an intermediate `Vec`,
    /// verifying BLAKE3 integrity and strict bounds.
    pub fn read_slice_into(
        &self,
        slice: ChunkSlice,
        dst: &mut Vec<u8>,
        cancel: &CancellationToken,
    ) -> PatchResult<()> {
        check_cancel(cancel)?;
        let end_u64 = slice.chunk_off.checked_add(slice.len).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "chunk slice range overflows u64")
        })?;
        if slice.len == 0 && slice.chunk_hash == ChunkHash::ZERO && slice.chunk_off == 0 {
            return Ok(());
        }
        let snap = self.0.db.snapshot();
        let raw = snap
            .get(&self.0.chunks, slice.chunk_hash.as_slice())
            .map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "read fjall v4 chunk", error)
            })?
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("chunk {} not found", slice.chunk_hash),
                )
            })?;

        if ChunkHash::compute(raw.as_ref()) != slice.chunk_hash {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("BLAKE3 verification failed for chunk {}", slice.chunk_hash),
            ));
        }

        let start = usize::try_from(slice.chunk_off).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "chunk_off does not fit usize")
        })?;
        let end = usize::try_from(end_u64).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "chunk end does not fit usize")
        })?;
        if end > raw.len() {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "chunk slice [{}..{}] exceeds chunk length {}",
                    start,
                    end,
                    raw.len()
                ),
            ));
        }
        dst.extend_from_slice(&raw[start..end]);
        Ok(())
    }

    /// Reads an exact sub-range `(chunk_hash, chunk_off, len)` from an immutable
    /// FastCDC chunk without touching unrelated chunks, verifying BLAKE3 integrity.
    pub fn read_slice(
        &self,
        slice: ChunkSlice,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        let cap = usize::try_from(slice.len).unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        self.read_slice_into(slice, &mut out, cancel)?;
        Ok(out)
    }

    /// Returns whether a chunk with `hash` exists in `chunks`.
    pub fn contains_chunk(&self, hash: ChunkHash) -> PatchResult<bool> {
        let snap = self.0.db.snapshot();
        snap.get(&self.0.chunks, hash.as_slice())
            .map(|opt| opt.is_some())
            .map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "check fjall v4 chunk", error)
            })
    }

    /// Lists all chunk hashes currently stored in `chunks`.
    pub fn list_chunk_hashes(&self) -> PatchResult<Vec<ChunkHash>> {
        let snap = self.0.db.snapshot();
        let mut out = Vec::new();
        for entry in snap.iter(&self.0.chunks) {
            let (key, _) = entry.into_inner().map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "scan fjall v4 chunks", error)
            })?;
            out.push(ChunkHash::try_from_slice(key.as_ref())?);
        }
        Ok(out)
    }

    /// Reclaims caller-verified unreferenced chunks from `chunks` and updates
    /// persistent quota accounting.
    pub fn delete_unreferenced_chunks(
        &self,
        hashes: &[ChunkHash],
        cancel: &CancellationToken,
    ) -> PatchResult<usize> {
        check_cancel(cancel)?;
        if hashes.is_empty() {
            return Ok(0);
        }
        let durability = self.prepare_durability();
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 chunk GC tx",
                    error,
                )
            })?;
            let mut removed = 0usize;
            let mut removed_bytes = 0u64;
            let mut seen = HashSet::<ChunkHash>::new();
            for &hash in hashes {
                check_cancel(cancel)?;
                if !seen.insert(hash) {
                    continue;
                }
                let Some(existing) = tx.get(&self.0.chunks, hash.as_slice()).map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "inspect chunk before GC removal",
                        error,
                    )
                })?
                else {
                    continue;
                };
                let existing_len = u64::try_from(existing.len()).map_err(|_| {
                    PatchError::new(PatchErrorCode::Overflow, "chunk length overflow during GC")
                })?;
                tx.remove(&self.0.chunks, hash.as_slice());
                removed += 1;
                removed_bytes = removed_bytes.saturating_add(existing_len);
            }
            if removed == 0 {
                tx.rollback();
                return Ok(0);
            }
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 chunk GC tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_chunks =
                        accounting.stored_chunks.saturating_sub(removed as u64);
                    accounting.stored_chunk_bytes =
                        accounting.stored_chunk_bytes.saturating_sub(removed_bytes);
                    return Ok(removed);
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries during chunk GC",
        ))
    }

    /// Encodes and persists a `ChangeRecord` into `patch_wal` + `change_index`
    /// without altering an existing `COMMITTED` fence.
    pub fn put_change_record(
        &self,
        change: &ChangeRecord,
        cancel: &CancellationToken,
    ) -> PatchResult<Uuid> {
        check_cancel(cancel)?;
        let blob = change.encode_canonical();
        let new_patch_uuid = self.next_uuidv7();
        let durability = self.prepare_durability();
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 put_change_record tx",
                    error,
                )
            })?;
            let (patch_uuid, inserted_new, _, _) =
                inspect_existing_patch(&mut tx, &self.0, change.id, &blob, new_patch_uuid)?;
            if !inserted_new {
                tx.rollback();
                return Ok(patch_uuid);
            }
            tx.insert(&self.0.patch_wal, patch_uuid.as_bytes(), blob.as_slice());
            tx.insert(
                &self.0.change_index,
                change.id.as_slice(),
                patch_uuid.as_bytes(),
            );
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 put_change_record tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.stored_patches = accounting.stored_patches.saturating_add(1);
                    return Ok(patch_uuid);
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic transaction retries inserting change record",
        ))
    }

    /// Looks up the monotonic UUIDv7 `patch_uuid` for a `ChangeId`.
    pub fn get_patch_uuid_for_change(&self, change_id: ChangeId) -> PatchResult<Option<Uuid>> {
        let snap = self.0.db.snapshot();
        let Some(raw) = snap
            .get(&self.0.change_index, change_id.as_slice())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read fjall v4 change_index",
                    error,
                )
            })?
        else {
            return Ok(None);
        };
        Ok(Some(decode_uuid16(raw.as_ref(), "change_index value")?))
    }

    /// Reads and decodes a `ChangeRecord` by its `patch_uuid` from `patch_wal`.
    pub fn get_change_by_uuid(
        &self,
        patch_uuid: Uuid,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        check_cancel(cancel)?;
        let snap = self.0.db.snapshot();
        let Some(raw) = snap
            .get(&self.0.patch_wal, patch_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "read fjall v4 patch_wal", error)
            })?
        else {
            return Ok(None);
        };
        Ok(Some(ChangeRecord::decode_canonical(raw.as_ref())?))
    }

    /// Reads and decodes a `ChangeRecord` via `change_index` -> `patch_wal`.
    pub fn get_change_record(
        &self,
        change_id: ChangeId,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        check_cancel(cancel)?;
        let Some(patch_uuid) = self.get_patch_uuid_for_change(change_id)? else {
            return Ok(None);
        };
        let Some(record) = self.get_change_by_uuid(patch_uuid, cancel)? else {
            return Ok(None);
        };
        if record.id != change_id {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "patch_wal record id mismatch: expected {change_id}, found {}",
                    record.id
                ),
            ));
        }
        Ok(Some(record))
    }

    /// Performs a monotonic UUIDv7 time-ordered inclusive range scan over `patch_wal`.
    pub fn scan_patch_wal_range(
        &self,
        start_uuid: Uuid,
        end_uuid: Uuid,
    ) -> PatchResult<Vec<(Uuid, ChangeRecord)>> {
        if start_uuid > end_uuid {
            return Ok(Vec::new());
        }
        let snap = self.0.db.snapshot();
        let start = *start_uuid.as_bytes();
        let end = *end_uuid.as_bytes();
        let mut out = Vec::new();
        for entry in snap.range(&self.0.patch_wal, start..=end) {
            let (key, val) = entry.into_inner().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "range-scan fjall v4 patch_wal",
                    error,
                )
            })?;
            let uuid = decode_uuid16(key.as_ref(), "patch_wal key")?;
            let record = ChangeRecord::decode_canonical(val.as_ref())?;
            out.push((uuid, record));
        }
        Ok(out)
    }

    /// Reads the authoritative 44-byte `ObjectHeadRecord` from `object_heads`.
    pub fn get_object_head(&self, object_uuid: Uuid) -> PatchResult<Option<ObjectHeadRecord>> {
        let snap = self.0.db.snapshot();
        let Some(raw) = snap
            .get(&self.0.object_heads, object_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "read fjall v4 object_heads",
                    error,
                )
            })?
        else {
            return Ok(None);
        };
        Ok(Some(ObjectHeadRecord::decode(raw.as_ref())?))
    }

    /// Reads the compact live graggle-span adjacency list from `graggle_adj`.
    pub fn get_object_graggle(
        &self,
        object_uuid: Uuid,
    ) -> PatchResult<Option<Vec<GraggleSpanEntry>>> {
        let snap = self.0.db.snapshot();
        let Some(raw) = snap
            .get(&self.0.graggle_adj, object_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(PatchErrorCode::Storage, "read fjall v4 graggle_adj", error)
            })?
        else {
            return Ok(None);
        };
        Ok(Some(GraggleSpanEntry::decode_list(raw.as_ref())?))
    }

    /// Flushes all memtables and executes `DurabilityLevel::SyncAll` (used at
    /// snapshot/checkpoint seals).
    pub fn seal_epoch(&self) -> PatchResult<()> {
        self.0.db.flush_all().map_err(|error| {
            PatchError::with_source(PatchErrorCode::Storage, "flush_all fjall v4 epoch", error)
        })?;
        self.0
            .db
            .persist(DurabilityLevel::SyncAll)
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "SyncAll persist fjall v4 epoch",
                    error,
                )
            })?;
        self.0.sync_all_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Flushes all memtables and triggers last-level major compaction on
    /// `coord_fence` so `CoordFenceCompactionFilter` prunes `ROLLED_BACK` fences.
    pub fn compact_coord_fences(&self) -> PatchResult<()> {
        self.0.db.flush_all().map_err(|error| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "flush_all before coord_fence major_compact",
                error,
            )
        })?;
        self.0.coord_fence.inner().major_compact().map_err(|error| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "major_compact fjall v4 coord_fence",
                error,
            )
        })
    }

    /// Creates an incremental `fjall v4` backup in `backup_dir`.
    pub fn create_backup(&self, backup_dir: &Path, mode: BackupMode) -> PatchResult<BackupId> {
        let mut backup = Backup::open(backup_dir).map_err(|error| {
            PatchError::with_source(PatchErrorCode::Storage, "open fjall v4 Backup", error)
        })?;
        backup
            .create_backup(self.0.db.inner(), mode)
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "create incremental fjall v4 backup",
                    error,
                )
            })
    }

    /// Restores a previously created incremental `fjall v4` backup into `restore_dir`.
    pub fn restore_backup(
        backup_dir: &Path,
        backup_id: BackupId,
        restore_dir: &Path,
    ) -> PatchResult<()> {
        let backup = Backup::open(backup_dir).map_err(|error| {
            PatchError::with_source(PatchErrorCode::Storage, "open fjall v4 Backup", error)
        })?;
        backup
            .restore_backup(backup_id, restore_dir)
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "restore incremental fjall v4 backup",
                    error,
                )
            })
    }

    /// Collects native `fjall v4` format marker, unified layout check, and `DatabaseStats`.
    pub fn fjall_v4_stats(&self) -> PatchResult<FjallV4Stats> {
        let fjall_root = self.0.config.root.join("patchfs_fjall");
        let version_path = fjall_root.join("version");
        let version_bytes = fs::read(&version_path).map_err(|error| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read fjall v4 version marker",
                error,
            )
        })?;
        let format_version = if version_bytes.len() == 4 && &version_bytes[..3] == b"FJL" {
            version_bytes[3]
        } else {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("unexpected fjall version marker: {version_bytes:?}"),
            ));
        };
        let expected_v4 = u8::from(FormatVersion::V4);
        let has_hwal = fs::read_dir(&fjall_root)
            .map(|entries| {
                entries
                    .flatten()
                    .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("hwal"))
            })
            .unwrap_or(false);
        let unified_layout_ok = format_version == expected_v4
            && fjall_root.join("tables").is_dir()
            && fjall_root.join("blobs").is_dir()
            && has_hwal;

        let stats = self.0.db.stats();
        let disk_space_bytes = stats.disk_space().map_err(|error| {
            PatchError::with_source(
                PatchErrorCode::Storage,
                "read fjall v4 disk_space stats",
                error,
            )
        })?;

        Ok(FjallV4Stats {
            format_version,
            unified_layout_ok,
            wal_count: stats.wal_count(),
            disk_space_bytes,
            write_buffer_bytes: stats.write_buffer_size(),
            wal_replayed_count: self.0.wal_replayed_count,
        })
    }

    /// Appends an uncommitted write part into `wal_staging` under `(session_id, txn_seq, part_seq)`.
    pub fn stage_write(
        &self,
        txn: &StagingTxn,
        part_seq: u32,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> PatchResult<()> {
        check_cancel(cancel)?;
        if bytes.len() > self.0.config.quota.max_write_bytes_per_operation {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "staged write part exceeds max_write_bytes_per_operation quota",
            ));
        }
        let key = txn.part_key(part_seq)?;
        let durability = self.prepare_durability();
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 stage_write tx",
                    error,
                )
            })?;
            let existed = tx
                .get(&self.0.wal_staging, &key)
                .map_err(|error| {
                    PatchError::with_source(
                        PatchErrorCode::Storage,
                        "check existing fjall v4 wal_staging key",
                        error,
                    )
                })?
                .is_some();
            tx.insert(&self.0.wal_staging, key.as_slice(), bytes);
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 wal_staging write",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    if !existed {
                        accounting.staged_entries = accounting.staged_entries.saturating_add(1);
                    }
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic retries writing wal_staging",
        ))
    }

    /// Commits a staged write transaction: reassembles all staged parts in
    /// ascending `part_seq` order, ingests them via FastCDC into `chunks`,
    /// and deletes the staged WAL entries only after chunk durability succeeds.
    pub fn commit_staging(
        &self,
        txn: &StagingTxn,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ChunkSlice>> {
        check_cancel(cancel)?;
        let prefix = txn.key_prefix()?;
        let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
        let mut payload = Vec::new();
        let mut total_bytes = 0u64;

        let snap = self.0.db.snapshot();
        for entry in snap.prefix(&self.0.wal_staging, &prefix) {
            check_cancel(cancel)?;
            let (key, value) = entry.into_inner().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "scan fjall v4 wal_staging for commit",
                    error,
                )
            })?;
            let part_len = u64::try_from(value.len()).map_err(|_| {
                PatchError::new(PatchErrorCode::Overflow, "staged part length overflows u64")
            })?;
            total_bytes = total_bytes.checked_add(part_len).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "staged payload size overflows u64",
                )
            })?;
            if total_bytes > self.0.config.quota.max_logical_file_size {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    "staged payload exceeds max_logical_file_size quota",
                ));
            }
            payload.extend_from_slice(value.as_ref());
            keys_to_remove.push(key.to_vec());
        }

        let slices = self.put_bytes_fastcdc(&payload, cancel)?;

        if !keys_to_remove.is_empty() {
            self.remove_staging_keys(&keys_to_remove)?;
        }

        Ok(slices)
    }

    /// Discards all uncommitted `wal_staging` entries for `txn` without touching `chunks`.
    pub fn abort_staging(&self, txn: &StagingTxn) -> PatchResult<usize> {
        let prefix = txn.key_prefix()?;
        let snap = self.0.db.snapshot();
        let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
        for entry in snap.prefix(&self.0.wal_staging, &prefix) {
            let (key, _) = entry.into_inner().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "scan fjall v4 wal_staging for abort",
                    error,
                )
            })?;
            keys_to_remove.push(key.to_vec());
        }
        let count = keys_to_remove.len();
        if count > 0 {
            self.remove_staging_keys(&keys_to_remove)?;
        }
        Ok(count)
    }

    /// Crash-recovery sweep: discards ALL orphaned uncommitted `wal_staging` entries
    /// across all sessions without touching `chunks` or `patch_wal`.
    pub fn discard_all_staging(&self) -> PatchResult<usize> {
        let snap = self.0.db.snapshot();
        let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
        for entry in snap.iter(&self.0.wal_staging) {
            let (key, _) = entry.into_inner().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "scan fjall v4 wal_staging for crash recovery sweep",
                    error,
                )
            })?;
            keys_to_remove.push(key.to_vec());
        }
        let count = keys_to_remove.len();
        if count > 0 {
            self.remove_staging_keys(&keys_to_remove)?;
        }
        Ok(count)
    }

    fn remove_staging_keys(&self, keys: &[Vec<u8>]) -> PatchResult<()> {
        let durability = self.prepare_durability();
        let mut accounting = lock_accounting(&self.0.accounting)?;
        for _attempt in 0..MAX_TX_RETRIES {
            let mut tx = self.0.db.write_tx().map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "start fjall v4 wal_staging cleanup tx",
                    error,
                )
            })?;
            for key in keys {
                tx.remove(&self.0.wal_staging, key.as_slice());
            }
            match tx.commit(durability).map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "commit fjall v4 wal_staging cleanup tx",
                    error,
                )
            })? {
                Ok(()) => {
                    self.record_commit_durability(durability);
                    accounting.staged_entries =
                        accounting.staged_entries.saturating_sub(keys.len() as u64);
                    return Ok(());
                }
                Err(_conflict) => continue,
            }
        }
        Err(PatchError::new(
            PatchErrorCode::Conflict,
            "exhausted optimistic retries clearing wal_staging",
        ))
    }

    /// Returns current counts across `chunks`, `patch_wal`, and `wal_staging` in O(1).
    pub fn stats(&self) -> PatchResult<ChunkStoreStats> {
        let accounting = lock_accounting(&self.0.accounting)?;
        Ok(ChunkStoreStats {
            stored_chunks: accounting.stored_chunks,
            stored_chunk_bytes: accounting.stored_chunk_bytes,
            stored_patches: accounting.stored_patches,
            staged_entries: accounting.staged_entries,
        })
    }
}

fn open_keyspace<F>(
    db: &OptimisticTxDatabase,
    name: &str,
    options: F,
) -> PatchResult<OptimisticTxKeyspace>
where
    F: FnOnce() -> KeyspaceCreateOptions,
{
    db.keyspace(name, options).map_err(|error| {
        PatchError::with_source(
            PatchErrorCode::Storage,
            format!("open fjall v4 `{name}` keyspace"),
            error,
        )
    })
}

fn inspect_existing_patch(
    tx: &mut fjall::OptimisticWriteTx,
    inner: &PatchChunkStoreInner,
    change_id: ChangeId,
    change_blob: &[u8],
    new_patch_uuid: Uuid,
) -> PatchResult<(Uuid, bool, bool, bool)> {
    if let Some(existing_uuid_raw) =
        tx.get(&inner.change_index, change_id.as_slice())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check existing fjall v4 change_index entry",
                    error,
                )
            })?
    {
        let existing_uuid = decode_uuid16(existing_uuid_raw.as_ref(), "change_index value")?;
        let existing_blob = tx
            .get(&inner.patch_wal, existing_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "verify existing fjall v4 patch_wal record",
                    error,
                )
            })?
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!("change_index points to missing patch_wal entry {existing_uuid}"),
                )
            })?;
        if existing_blob.as_ref() != change_blob {
            return Err(PatchError::new(
                PatchErrorCode::Corrupt,
                format!("conflicting patch_wal contents for {change_id}"),
            ));
        }
        let fence = tx
            .get(&inner.coord_fence, existing_uuid.as_bytes())
            .map_err(|error| {
                PatchError::with_source(
                    PatchErrorCode::Storage,
                    "check existing fjall v4 coord_fence entry",
                    error,
                )
            })?;
        let was_already_committed = matches!(fence.as_deref(), Some(FENCE_COMMITTED));
        let need_prepare_fence = !was_already_committed;
        Ok((
            existing_uuid,
            false,
            need_prepare_fence,
            was_already_committed,
        ))
    } else {
        Ok((new_patch_uuid, true, true, false))
    }
}

fn decode_uuid16(raw: &[u8], label: &str) -> PatchResult<Uuid> {
    let arr: [u8; 16] = raw.try_into().map_err(|_| {
        PatchError::new(
            PatchErrorCode::Corrupt,
            format!("{label} must be 16-byte UUIDv7, got {}", raw.len()),
        )
    })?;
    Ok(Uuid::from_bytes(arr))
}

fn check_cancel(cancel: &CancellationToken) -> PatchResult<()> {
    if cancel.is_cancelled() {
        Err(PatchError::new(
            PatchErrorCode::Cancelled,
            "patch-FS operation cancelled",
        ))
    } else {
        Ok(())
    }
}

fn lock_accounting(mutex: &Mutex<ChunkAccounting>) -> PatchResult<MutexGuard<'_, ChunkAccounting>> {
    mutex.lock().map_err(|_| {
        PatchError::new(
            PatchErrorCode::Storage,
            "PatchChunkStore accounting lock poisoned",
        )
    })
}
