//! Patch-graph storage seam (`PatchGraphStore`), audited in-memory reference
//! engine (`InMemoryPatchGraph`), and high-level `PatchFsEngine<G>` facade.
//!
//! `PatchGraphStore` is the exact Sanakirja-role boundary where `DuckDbPatchGraph`
//! plugs in once `duckdb >= 2.0.1` is fetched online.
//!
//! All algorithms operate strictly on uniform byte streams and exact byte-span
//! vertices `(change_id, start_off, end_off)` — zero plaintext/binary heuristics,
//! zero line-based splitting, and zero inline `<<<<<<<` conflict markers.

use crate::{
    AccessMode, BytePath, CancellationToken, Quota,
    patchfs::{
        acl::{PatchFsAclMut, PatchFsAclRef, PatchFsPathAcl, is_immutable_lib_path},
        chunk_store::{PatchChunkStore, PreparedFenceMeta},
        shredded::{GraggleSpanEntry, ObjectHeadRecord, UuidV7Clock},
        types::{
            ApplyOutcome, ByteSplice, ChangeId, ChangeMetadata, ChangeRecord, ChannelDiffEntry,
            ChannelDiffKind, ChannelId, ChannelInfo, ChunkHash, ChunkSlice, ConflictKind,
            ConflictRecord, ConflictResolution, ConflictResolutionAction, ConflictSide,
            ContextAnchor, EdgeFlags, EdgeRecord, ListDirPage, NodeKind, NodeStat, PatchError,
            PatchErrorCode, PatchFsBatch, PatchFsBatchOp, PatchFsConfig, PatchFsDurability,
            PatchFsDurabilityStats, PatchFsHandleId, PatchOp, PatchResult, RestoreSnapshotReport,
            SnapshotEntry, SnapshotInfo, StateHash, TreeEntry, UnapplyOutcome, VertexAnchor,
            VertexId, VertexRecord, decode_byte_path, encode_byte_path, format_canonical_byte_path,
            parent_byte_path, path_matches_prefix, rebase_byte_path,
        },
    },
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Complete Phase-3 authoritative object updates for a commit or unapply:
/// `(object_heads, graggle_adj_updates, deleted_object_uuids)`.
pub(crate) type Phase3Updates = (
    Vec<(Uuid, ObjectHeadRecord)>,
    Vec<(Uuid, Vec<GraggleSpanEntry>)>,
    Vec<Uuid>,
);

/// Maximum raw leading bytes populated into `ConflictSide::preview_bytes`.
const CONFLICT_PREVIEW_MAX_BYTES: usize = 64;

fn context_anchor_change_id(ctx: ContextAnchor) -> ChangeId {
    match ctx {
        ContextAnchor::NodeRoot(a) | ContextAnchor::NodeEnd(a) => a.change_id,
        ContextAnchor::AfterSpanEnd { change_id, .. }
        | ContextAnchor::BeforeSpanStart { change_id, .. } => change_id,
    }
}

/// Returns `true` iff `other` has a **structural patch-algebra dependency** on
/// `target` (ignoring causal `parent_deps` so disjoint or non-overlapping edits
/// can be unapplied out of order).
pub(crate) fn change_structurally_depends_on(other: &ChangeRecord, target: ChangeId) -> bool {
    other.ops.iter().any(|op| match op {
        PatchOp::CreatePath { node_root, .. } => node_root.change_id == target,
        PatchOp::Splice {
            node_root,
            left_context,
            right_context,
            deleted_spans,
            ..
        } => {
            node_root.change_id == target
                || context_anchor_change_id(*left_context) == target
                || context_anchor_change_id(*right_context) == target
                || deleted_spans.iter().any(|s| s.change_id == target)
        }
        PatchOp::DeletePath { node_root, .. } | PatchOp::MovePath { node_root, .. } => {
            node_root.change_id == target
        }
        PatchOp::ResolveConflict {
            node_root,
            resolved_changes,
            action,
            ..
        } => {
            if node_root.change_id == target || resolved_changes.contains(&target) {
                return true;
            }
            match action {
                ConflictResolutionAction::KeepSide {
                    winner,
                    discard_spans,
                    adopt_node_root,
                    ..
                } => {
                    *winner == target
                        || discard_spans.iter().any(|s| s.change_id == target)
                        || adopt_node_root.is_some_and(|r| r.change_id == target)
                }
                ConflictResolutionAction::KeepBoth => false,
                ConflictResolutionAction::ReplaceWithVertices {
                    discard_spans,
                    left_context,
                    right_context,
                    ..
                } => {
                    discard_spans.iter().any(|s| s.change_id == target)
                        || context_anchor_change_id(*left_context) == target
                        || context_anchor_change_id(*right_context) == target
                }
            }
        }
    })
}

/// Sanakirja-role patch-graph persistence seam.
///
/// Implemented in-memory by [`InMemoryPatchGraph`] for offline Phase 2
/// verification and designed 1:1 for `DuckDbPatchGraph` over
/// `crates/parru-os/sql/patchfs_schema.sql`.
pub trait PatchGraphStore {
    fn create_channel(
        &mut self,
        name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo>;

    fn fork_channel(
        &mut self,
        parent: ChannelId,
        new_name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo>;

    fn get_channel(&self, channel: ChannelId) -> PatchResult<ChannelInfo>;

    fn get_channel_by_name(&self, name: &str) -> PatchResult<ChannelInfo>;

    fn get_channel_by_token(&self, token: &str) -> PatchResult<ChannelInfo>;

    fn list_channels(&self) -> PatchResult<Vec<ChannelInfo>>;

    fn create_snapshot(
        &mut self,
        channel: ChannelId,
        label: Option<String>,
        now_unix_ns: i64,
    ) -> PatchResult<SnapshotInfo>;

    fn get_snapshot(&self, snapshot_id: u64) -> PatchResult<SnapshotInfo>;

    fn get_snapshot_by_uuid(&self, snapshot_uuid: Uuid) -> PatchResult<SnapshotInfo>;

    fn list_snapshots(&self, channel: Option<ChannelId>) -> PatchResult<Vec<SnapshotInfo>>;

    fn load_snapshot_entries(&self, snapshot_id: u64) -> PatchResult<Vec<SnapshotEntry>>;

    fn list_channel_changes(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>>;

    fn count_changes(&self) -> PatchResult<u64>;

    fn count_snapshots(&self) -> PatchResult<u64>;

    /// Returns `(existing_snapshot_count, existing_snapshot_chunk_pin_count)` for
    /// preflighting `max_snapshot_entries` before committing a restore change.
    fn snapshot_quota_usage(&self) -> PatchResult<(usize, usize)> {
        let count = usize::try_from(self.count_snapshots()?).unwrap_or(usize::MAX);
        Ok((count, 0))
    }

    fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat>;

    fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>>;

    fn list_dir(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> PatchResult<ListDirPage>;

    fn read_alive_vertices(
        &self,
        channel: ChannelId,
        path: &BytePath,
    ) -> PatchResult<Vec<VertexRecord>>;

    fn channel_heads(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>>;

    fn get_change(&self, change_id: ChangeId) -> PatchResult<Option<ChangeRecord>>;

    fn get_vertex(&self, anchor: VertexAnchor) -> PatchResult<Option<VertexRecord>>;

    fn list_node_edges(&self, channel: ChannelId, path: &BytePath) -> PatchResult<Vec<EdgeRecord>>;

    fn apply_change(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
    ) -> PatchResult<ApplyOutcome>;

    /// Applies `change` and optionally returns `(object_uuid, live_bytes, alive_vertices)`
    /// for each touched `ByteStream`, letting callers skip redundant post-commit reads.
    #[allow(clippy::type_complexity)]
    fn apply_change_with_heads(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
    ) -> PatchResult<(ApplyOutcome, Option<Vec<(Uuid, u64, Vec<VertexRecord>)>>)> {
        Ok((self.apply_change(target_channel, change)?, None))
    }

    fn unapply_change(
        &mut self,
        channel: ChannelId,
        change_id: ChangeId,
    ) -> PatchResult<UnapplyOutcome>;

    fn path_object_uuid(&self, _channel: ChannelId, _path: &BytePath) -> PatchResult<Option<Uuid>> {
        Ok(None)
    }

    fn list_conflicts(
        &self,
        channel: ChannelId,
        path_prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<ConflictRecord>>;

    fn diff_channels(
        &self,
        base: ChannelId,
        branch: ChannelId,
    ) -> PatchResult<Vec<ChannelDiffEntry>>;

    fn referenced_chunk_hashes(&self) -> PatchResult<BTreeSet<ChunkHash>>;

    /// Flushes/checkpoints the graph backend to durable disk storage (no-op for in-memory graphs).
    fn checkpoint(&mut self) -> PatchResult<()> {
        Ok(())
    }

    /// Returns the number of durable checkpoints executed by this graph backend.
    fn checkpoint_count(&self) -> u64 {
        0
    }

    /// Returns the total live logical byte size of all active `ByteStream` nodes
    /// across the workspace (counting unmodified CoW-shared nodes once).
    fn workspace_logical_bytes(&self) -> PatchResult<u64> {
        Ok(0)
    }

    /// Returns the number of live logical bytes that would be freed in workspace
    /// storage if `path` on `channel` were overwritten or deleted (`0` when
    /// absent, a directory, or CoW-shared read-only with another channel).
    fn replaceable_path_bytes(&self, channel: ChannelId, path: &BytePath) -> PatchResult<u64> {
        match self.stat_path(channel, path) {
            Ok(st) if st.kind == NodeKind::ByteStream => Ok(st.byte_length),
            Ok(_) => Ok(0),
            Err(err) if err.code() == PatchErrorCode::NotFound => Ok(0),
            Err(err) => Err(err),
        }
    }

    /// Returns whether `change_id` is already applied on `channel`.
    fn is_change_applied(&self, _channel: ChannelId, _change_id: ChangeId) -> PatchResult<bool> {
        Ok(false)
    }

    /// Creates a snapshot while transactionally enforcing `max_snapshot_entries`
    /// across both total snapshots and pinned chunk entries (`D02-07`).
    fn create_snapshot_bounded(
        &mut self,
        channel: ChannelId,
        label: Option<String>,
        now_unix_ns: i64,
        _max_snapshot_entries: usize,
    ) -> PatchResult<SnapshotInfo> {
        self.create_snapshot(channel, label, now_unix_ns)
    }

    /// Counts immediate child entries of `dir_path` on `channel` (`D02-07`).
    fn count_directory_entries(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
    ) -> PatchResult<usize> {
        let dir_bytes = encode_byte_path(dir_path);
        let prefix = if dir_path.is_root() {
            None
        } else {
            Some(dir_path)
        };
        let stats = self.list_paths(channel, prefix)?;
        Ok(stats
            .into_iter()
            .filter(|st| encode_byte_path(&parent_byte_path(&st.path)) == dir_bytes)
            .count())
    }

    /// Applies `change` while enforcing an optional final materialized
    /// `max_logical_file_size` bound transactionally before commit (`D02-08`).
    #[allow(clippy::type_complexity)]
    fn apply_change_with_heads_and_limit(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
        _max_logical_file_size: Option<u64>,
    ) -> PatchResult<(ApplyOutcome, Option<Vec<(Uuid, u64, Vec<VertexRecord>)>>)> {
        self.apply_change_with_heads(target_channel, change)
    }

    /// Loads persisted deterministic Phase-3 object head & graggle adjacency
    /// updates recorded during Phase 2 for `patch_uuid` (`D02-01` / `X1-06`).
    #[allow(clippy::type_complexity)]
    fn load_phase3_updates(&self, _patch_uuid: Uuid) -> PatchResult<Option<Phase3Updates>> {
        Ok(None)
    }

    /// Builds authoritative Phase-3 object head & graggle adjacency updates
    /// reflecting the channel state after `unapply_change` (`D02-15`).
    #[allow(clippy::type_complexity)]
    fn load_unapply_phase3_updates(
        &self,
        _channel: ChannelId,
        _reverted_paths: &[BytePath],
    ) -> PatchResult<Option<Phase3Updates>> {
        Ok(None)
    }

    /// Returns `true` when this graph store is ephemeral (in-memory) rather than
    /// backed by a persistent DuckDB file on disk (`D02-05`).
    fn is_ephemeral_graph(&self) -> bool {
        false
    }
}

// =============================================================================
// InMemoryPatchGraph — Audited Reference Patch-Graph Engine
// =============================================================================

/// Shared causal-ancestry and change-introspection lookup used by both
/// [`InMemoryPatchGraph`] and [`crate::patchfs::DuckDbPatchGraph`] so conflict
/// detection and split-invariant state hashing remain 100% identical.
pub(crate) trait GraphAncestryLookup {
    fn are_concurrent(&self, a: ChangeId, b: ChangeId) -> PatchResult<bool>;

    fn change_inserted_bytes_on_node(
        &self,
        change_id: ChangeId,
        node_root: VertexAnchor,
    ) -> PatchResult<bool>;
}

#[derive(Clone, Debug)]
pub(crate) struct NodeGraphState {
    pub(crate) node_root: VertexAnchor,
    pub(crate) node_end: VertexAnchor,
    pub(crate) kind: NodeKind,
    pub(crate) edges: BTreeSet<EdgeRecord>,
    pub(crate) resolved_conflicts: BTreeMap<u64, ChangeId>,
    pub(crate) modified_unix_ns: i64,
    pub(crate) touching_changes: BTreeSet<ChangeId>,
}

impl NodeGraphState {
    pub(crate) fn new(
        node_root: VertexAnchor,
        kind: NodeKind,
        creator: ChangeId,
        modified_unix_ns: i64,
    ) -> PatchResult<Self> {
        let node_end = node_root.paired_node_end()?;
        let mut edges = BTreeSet::new();
        let initial_flags = match kind {
            NodeKind::ByteStream => EdgeFlags::ALIVE,
            NodeKind::Directory => EdgeFlags::ALIVE | EdgeFlags::FOLDER,
        };
        edges.insert(EdgeRecord {
            node_root,
            from: node_root,
            to: node_end,
            flags: initial_flags,
            introduced_by: creator,
        });
        let mut touching_changes = BTreeSet::new();
        touching_changes.insert(creator);
        Ok(Self {
            node_root,
            node_end,
            kind,
            edges,
            resolved_conflicts: BTreeMap::new(),
            modified_unix_ns,
            touching_changes,
        })
    }

    fn references_anchor(&self, anchor: VertexAnchor) -> bool {
        self.edges
            .iter()
            .any(|e| e.from == anchor || e.to == anchor)
    }

    pub(crate) fn propagate_vertex_split(
        &mut self,
        old_anchor: VertexAnchor,
        right_anchor: VertexAnchor,
        owner_change: ChangeId,
    ) {
        if !self.references_anchor(old_anchor) {
            return;
        }
        let mut moved_edges = Vec::new();
        let mut deleted_incomers: Vec<(EdgeFlags, ChangeId)> = Vec::new();
        let mut had_incoming = false;

        for &edge in &self.edges {
            if edge.to == old_anchor {
                had_incoming = true;
                if edge.flags.contains(EdgeFlags::DELETED) {
                    deleted_incomers.push((edge.flags, edge.introduced_by));
                }
            }
            if edge.from == old_anchor {
                moved_edges.push(edge);
            }
        }

        for edge in moved_edges {
            self.edges.remove(&edge);
            self.edges.insert(EdgeRecord {
                from: right_anchor,
                ..edge
            });
        }

        if had_incoming {
            self.edges.insert(EdgeRecord {
                node_root: self.node_root,
                from: old_anchor,
                to: right_anchor,
                flags: EdgeFlags::ALIVE | EdgeFlags::BLOCK,
                introduced_by: owner_change,
            });
            for (flags, introduced_by) in deleted_incomers {
                self.edges.insert(EdgeRecord {
                    node_root: self.node_root,
                    from: old_anchor,
                    to: right_anchor,
                    flags: flags | EdgeFlags::BLOCK,
                    introduced_by,
                });
            }
        }
    }

    pub(crate) fn deleted_anchors(&self) -> BTreeSet<VertexAnchor> {
        self.edges
            .iter()
            .filter(|e| e.flags.contains(EdgeFlags::DELETED))
            .map(|e| e.to)
            .collect()
    }

    pub(crate) fn has_active_incoming_edge(&self, anchor: VertexAnchor) -> bool {
        self.edges
            .iter()
            .any(|e| e.to == anchor && e.flags.contains(EdgeFlags::ALIVE))
    }

    /// Iterative 2-pass reverse-postorder DFS linearization from `node_root`
    /// to `node_end`, returning all reachable vertex anchors (including deleted
    /// skeleton vertices) in deterministic, split-safe topological order.
    pub(crate) fn topological_order(&self) -> Vec<VertexAnchor> {
        if self.edges.is_empty() {
            return vec![self.node_root];
        }

        // Map referenced VertexAnchors to dense `u32` IDs (`0..n`) so both DFS
        // passes and the reverse-topological exit-rank DP operate on flat
        // cache-friendly slices instead of nested `BTreeMap`s.
        let est_nodes = self.edges.len().saturating_add(2);
        let mut anchors: Vec<VertexAnchor> = Vec::with_capacity(est_nodes);
        let mut anchor_to_id: HashMap<VertexAnchor, u32> = HashMap::with_capacity(est_nodes);
        let mut intern = |anchor: VertexAnchor| -> u32 {
            if let Some(&id) = anchor_to_id.get(&anchor) {
                id
            } else {
                let id = anchors.len() as u32;
                anchors.push(anchor);
                anchor_to_id.insert(anchor, id);
                id
            }
        };

        let root_id = intern(self.node_root);
        let end_id = intern(self.node_end);
        for edge in &self.edges {
            if edge.flags.contains(EdgeFlags::DELETED) {
                intern(edge.to);
            }
            if edge.flags.contains(EdgeFlags::ALIVE) && !edge.flags.contains(EdgeFlags::ORDER_CYCLE)
            {
                intern(edge.from);
                intern(edge.to);
            }
        }

        let n = anchors.len();
        let mut deleted = vec![false; n];
        for edge in &self.edges {
            if edge.flags.contains(EdgeFlags::DELETED) {
                deleted[anchor_to_id[&edge.to] as usize] = true;
            }
        }

        // Because `self.edges` is a `BTreeSet<EdgeRecord>` ordered by
        // `(node_root, from, to, flags, introduced_by)`, parallel edges sharing
        // `(from, to)` are contiguous and deduplicate in a single linear scan.
        let mut unique_edges: Vec<(u32, u32, bool, bool)> = Vec::with_capacity(self.edges.len());
        let mut out_degree: Vec<u32> = vec![0; n];
        let mut max_out_degree = 0u32;
        let mut last_pair: Option<(VertexAnchor, VertexAnchor)> = None;

        for edge in &self.edges {
            if !edge.flags.contains(EdgeFlags::ALIVE) || edge.flags.contains(EdgeFlags::ORDER_CYCLE)
            {
                continue;
            }
            let is_block = edge.flags.contains(EdgeFlags::BLOCK);
            if last_pair == Some((edge.from, edge.to)) {
                if let Some(last) = unique_edges.last_mut() {
                    last.3 |= is_block;
                }
            } else {
                let from_id = anchor_to_id[&edge.from];
                let to_id = anchor_to_id[&edge.to];
                let target_alive = !deleted[to_id as usize];
                unique_edges.push((from_id, to_id, target_alive, is_block));
                let deg = &mut out_degree[from_id as usize];
                *deg += 1;
                if *deg > max_out_degree {
                    max_out_degree = *deg;
                }
                last_pair = Some((edge.from, edge.to));
            }
        }

        // Fast path: pure linear chain (out-degree <= 1 at every vertex) has a
        // unique deterministic traversal and needs zero sorting or Pass 2 DP.
        if max_out_degree <= 1 {
            let mut next_of = vec![u32::MAX; n];
            for &(from_id, to_id, _, _) in &unique_edges {
                next_of[from_id as usize] = to_id;
            }
            let mut visited = vec![false; n];
            let mut out = Vec::with_capacity(n);
            let mut curr = root_id;
            while curr != u32::MAX && !visited[curr as usize] {
                visited[curr as usize] = true;
                out.push(anchors[curr as usize]);
                curr = next_of[curr as usize];
            }
            return out;
        }

        // Build compact CSR adjacency table `(to_id, target_alive, is_block)`.
        let mut offsets = vec![0usize; n + 1];
        for i in 0..n {
            offsets[i + 1] = offsets[i] + out_degree[i] as usize;
        }
        let mut csr = vec![(0u32, false, false); unique_edges.len()];
        let mut write_pos = offsets[..n].to_vec();
        for (from_id, to_id, target_alive, is_block) in unique_edges {
            let slot = &mut write_pos[from_id as usize];
            csr[*slot] = (to_id, target_alive, is_block);
            *slot += 1;
        }

        // Pass 1: sort branching adjacency slices and compute DAG topological ranks.
        for u in 0..n {
            let slice = &mut csr[offsets[u]..offsets[u + 1]];
            if slice.len() > 1 {
                slice.sort_by(|a, b| {
                    a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)).then_with(|| {
                        Reverse(anchors[a.0 as usize]).cmp(&Reverse(anchors[b.0 as usize]))
                    })
                });
            }
        }
        let pass1 = reverse_postorder_dfs_csr(root_id, n, &offsets, &csr);
        let mut topo_rank = vec![usize::MAX; n];
        for (rank, &u) in pass1.iter().enumerate() {
            topo_rank[u as usize] = rank;
        }

        // Compute the earliest external exit rank for each vertex chain in a single
        // O(V + E) reverse-topological DP pass so an adjacent pure insertion exiting
        // earlier (`V0 -> A -> V1`) is ALWAYS ordered strictly before a concurrent
        // replacement exiting later (`V0 -> B -> V2` where `V1 -> V2`), independent
        // of `ChangeId` hashes.
        let mut same_owner_edges: Vec<(u32, u32)> = Vec::new();
        let mut so_degree = vec![0u32; n];
        let mut external_exit_min = vec![usize::MAX; n];
        for edge in &self.edges {
            if edge.flags.contains(EdgeFlags::ALIVE)
                && !edge.flags.contains(EdgeFlags::ORDER_CYCLE)
                && edge.introduced_by == edge.from.change_id
            {
                let from_id = anchor_to_id[&edge.from];
                let to_id = anchor_to_id[&edge.to];
                if edge.to.change_id == edge.from.change_id {
                    same_owner_edges.push((from_id, to_id));
                    so_degree[from_id as usize] += 1;
                } else {
                    let rank = topo_rank[to_id as usize];
                    if rank != usize::MAX {
                        let slot = &mut external_exit_min[from_id as usize];
                        if rank < *slot {
                            *slot = rank;
                        }
                    }
                }
            }
        }
        let mut so_offsets = vec![0usize; n + 1];
        for i in 0..n {
            so_offsets[i + 1] = so_offsets[i] + so_degree[i] as usize;
        }
        let mut so_targets = vec![0u32; same_owner_edges.len()];
        let mut so_write = so_offsets[..n].to_vec();
        for (from_id, to_id) in same_owner_edges {
            let slot = &mut so_write[from_id as usize];
            so_targets[*slot] = to_id;
            *slot += 1;
        }

        let mut raw_min_exit = vec![usize::MAX; n];
        let mut exit_rank = vec![usize::MAX; n];
        for &u in pass1.iter().rev() {
            let ui = u as usize;
            if u == root_id || u == end_id {
                let r = topo_rank[ui];
                raw_min_exit[ui] = r;
                exit_rank[ui] = r;
                continue;
            }
            let mut min_exit = external_exit_min[ui];
            for &v in &so_targets[so_offsets[ui]..so_offsets[ui + 1]] {
                let child_min = raw_min_exit[v as usize];
                if child_min < min_exit {
                    min_exit = child_min;
                }
            }
            raw_min_exit[ui] = min_exit;
            exit_rank[ui] = if min_exit == usize::MAX {
                topo_rank[ui]
            } else {
                min_exit
            };
        }

        // Pass 2: sort branching slices using `(target_alive, Reverse(is_block),
        // Reverse(exit_rank), Reverse(anchor))`.
        for u in 0..n {
            let slice = &mut csr[offsets[u]..offsets[u + 1]];
            if slice.len() > 1 {
                slice.sort_by(|a, b| {
                    a.1.cmp(&b.1)
                        .then_with(|| b.2.cmp(&a.2))
                        .then_with(|| {
                            Reverse(exit_rank[a.0 as usize]).cmp(&Reverse(exit_rank[b.0 as usize]))
                        })
                        .then_with(|| {
                            Reverse(anchors[a.0 as usize]).cmp(&Reverse(anchors[b.0 as usize]))
                        })
                });
            }
        }

        let pass2 = reverse_postorder_dfs_csr(root_id, n, &offsets, &csr);
        pass2.into_iter().map(|id| anchors[id as usize]).collect()
    }

    /// Returns whether `target` is reachable from `start` via non-cycle `ALIVE` edges.
    pub(crate) fn can_reach(&self, start: VertexAnchor, target: VertexAnchor) -> bool {
        if start == target {
            return true;
        }
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        seen.insert(start);
        queue.push_back(start);
        while let Some(curr) = queue.pop_front() {
            let low = EdgeRecord {
                node_root: self.node_root,
                from: curr,
                to: VertexAnchor::new(ChangeId::ZERO, 0),
                flags: EdgeFlags::EMPTY,
                introduced_by: ChangeId::ZERO,
            };
            let high = EdgeRecord {
                node_root: self.node_root,
                from: curr,
                to: VertexAnchor::new(ChangeId::from_bytes([0xFF; 32]), u64::MAX),
                flags: EdgeFlags::from_bits(u8::MAX),
                introduced_by: ChangeId::from_bytes([0xFF; 32]),
            };
            for edge in self.edges.range(low..=high) {
                if !edge.flags.contains(EdgeFlags::ALIVE)
                    || edge.flags.contains(EdgeFlags::ORDER_CYCLE)
                {
                    continue;
                }
                if edge.to == target {
                    return true;
                }
                if seen.insert(edge.to) {
                    queue.push_back(edge.to);
                }
            }
        }
        false
    }

    pub(crate) fn linearize_alive_vertices(
        &self,
        vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    ) -> PatchResult<Vec<VertexRecord>> {
        let deleted = self.deleted_anchors();
        let order = self.topological_order();
        self.linearize_alive_from_order(vertices, &deleted, &order)
    }

    pub(crate) fn linearize_alive_from_order(
        &self,
        vertices: &BTreeMap<VertexAnchor, VertexRecord>,
        deleted: &BTreeSet<VertexAnchor>,
        order: &[VertexAnchor],
    ) -> PatchResult<Vec<VertexRecord>> {
        let mut out = Vec::with_capacity(order.len());
        for &anchor in order {
            if anchor == self.node_root || anchor == self.node_end || deleted.contains(&anchor) {
                continue;
            }
            let rec = vertices.get(&anchor).copied().ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!(
                        "missing vertex record for anchor ({}, {})",
                        anchor.change_id, anchor.start_off
                    ),
                )
            })?;
            if !rec.id.is_empty() {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub(crate) fn deterministic_latest_change(&self) -> ChangeId {
        self.touching_changes
            .iter()
            .next_back()
            .copied()
            .unwrap_or(self.node_root.change_id)
    }
}

fn reverse_postorder_dfs_csr(
    root_id: u32,
    n: usize,
    offsets: &[usize],
    csr: &[(u32, bool, bool)],
) -> Vec<u32> {
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut stack = Vec::with_capacity(n);
    visited[root_id as usize] = true;
    stack.push((root_id, offsets[root_id as usize]));

    while let Some((u, idx)) = stack.pop() {
        let end = offsets[u as usize + 1];
        if idx < end {
            stack.push((u, idx + 1));
            let next = csr[idx].0;
            if !visited[next as usize] {
                visited[next as usize] = true;
                stack.push((next, offsets[next as usize]));
            }
        } else {
            postorder.push(u);
        }
    }

    postorder.reverse();
    postorder
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TreeDivergenceState {
    /// Competing alternate node roots created concurrently at the same path
    /// (live `NodeGraphState` instances reside in `ChannelState::nodes`).
    pub(crate) competing_roots: BTreeMap<ChangeId, VertexAnchor>,
    pub(crate) concurrent_deletes: BTreeSet<ChangeId>,
}

impl TreeDivergenceState {
    pub(crate) fn is_active(&self) -> bool {
        self.competing_roots.len() > 1 || !self.concurrent_deletes.is_empty()
    }
}

#[derive(Clone, Debug)]
struct ChannelState {
    path_to_root: BTreeMap<Vec<u8>, (BytePath, VertexAnchor)>,
    path_digests: BTreeMap<Vec<u8>, [u8; 32]>,
    conflicting_paths: BTreeSet<Vec<u8>>,
    nodes: BTreeMap<VertexAnchor, NodeGraphState>,
    deleted_nodes: BTreeMap<VertexAnchor, (BytePath, ChangeId, NodeGraphState)>,
    tree_divergences: BTreeMap<Vec<u8>, TreeDivergenceState>,
    applied_changes: BTreeSet<ChangeId>,
    resolved_tree_conflicts: BTreeMap<u64, ChangeId>,
}

#[derive(Clone, Debug)]
struct ChannelEntry {
    info: ChannelInfo,
    state: Arc<ChannelState>,
}

impl ChannelState {
    fn references_anchor(&self, anchor: VertexAnchor) -> bool {
        self.nodes.values().any(|n| n.references_anchor(anchor))
            || self
                .deleted_nodes
                .values()
                .any(|(_, _, n)| n.references_anchor(anchor))
    }

    pub(crate) fn propagate_vertex_split(
        &mut self,
        old_anchor: VertexAnchor,
        right_anchor: VertexAnchor,
        owner_change: ChangeId,
    ) {
        for node in self.nodes.values_mut() {
            node.propagate_vertex_split(old_anchor, right_anchor, owner_change);
        }
        for (_, _, node) in self.deleted_nodes.values_mut() {
            node.propagate_vertex_split(old_anchor, right_anchor, owner_change);
        }
    }
}

#[derive(Clone)]
struct SharedUuidV7Clock(Arc<UuidV7Clock>);

impl Default for SharedUuidV7Clock {
    fn default() -> Self {
        Self(Arc::new(UuidV7Clock::new()))
    }
}

impl fmt::Debug for SharedUuidV7Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedUuidV7Clock")
    }
}

impl SharedUuidV7Clock {
    fn next(&self) -> Uuid {
        self.0.next()
    }
}

#[derive(Clone, Debug)]
struct InMemorySnapshot {
    info: SnapshotInfo,
    pinned_chunks: BTreeSet<ChunkHash>,
    entries: Vec<SnapshotEntry>,
}

/// Audited in-memory implementation of [`PatchGraphStore`].
///
/// Uses `Arc<ChannelState>` copy-on-write for O(1) logical channel forks while
/// keeping a globally partitioned `vertices` table matching DuckDB's
/// `PRIMARY KEY (change_id, start_off)` invariant.
#[derive(Clone, Debug, Default)]
pub struct InMemoryPatchGraph {
    next_channel_id: u64,
    next_snapshot_id: u64,
    changes: BTreeMap<ChangeId, ChangeRecord>,
    change_uuids: BTreeMap<ChangeId, Uuid>,
    vertices: BTreeMap<VertexAnchor, VertexRecord>,
    channels: BTreeMap<ChannelId, ChannelEntry>,
    channel_names: BTreeMap<String, ChannelId>,
    channel_tokens: BTreeMap<String, ChannelId>,
    snapshots: BTreeMap<u64, InMemorySnapshot>,
    snapshot_uuids: BTreeMap<Uuid, u64>,
    uuid_clock: SharedUuidV7Clock,
}

impl InMemoryPatchGraph {
    pub fn new() -> Self {
        Self {
            next_channel_id: 1,
            next_snapshot_id: 1,
            changes: BTreeMap::new(),
            change_uuids: BTreeMap::new(),
            vertices: BTreeMap::new(),
            channels: BTreeMap::new(),
            channel_names: BTreeMap::new(),
            channel_tokens: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            snapshot_uuids: BTreeMap::new(),
            uuid_clock: SharedUuidV7Clock::default(),
        }
    }

    fn allocate_channel_id(&mut self) -> PatchResult<ChannelId> {
        let id = self.next_channel_id;
        self.next_channel_id = self.next_channel_id.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "channel_id sequence overflow")
        })?;
        Ok(ChannelId::new(id))
    }

    fn allocate_snapshot_id(&mut self) -> PatchResult<u64> {
        let id = self.next_snapshot_id;
        self.next_snapshot_id = self.next_snapshot_id.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "snapshot_id sequence overflow")
        })?;
        Ok(id)
    }

    fn validate_channel_name(&self, name: &str) -> PatchResult<()> {
        validate_channel_name_format(name)?;
        if self.channel_names.contains_key(name) {
            return Err(PatchError::new(
                PatchErrorCode::AlreadyExists,
                format!("channel `{name}` already exists"),
            ));
        }
        Ok(())
    }

    fn make_channel_token(id: ChannelId, name: &str, created_unix_ns: i64) -> String {
        make_channel_token(id, name, created_unix_ns)
    }

    fn channel_entry(&self, channel: ChannelId) -> PatchResult<&ChannelEntry> {
        self.channels.get(&channel).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel {channel} not found"),
            )
        })
    }

    fn channel_ref(&self, channel: ChannelId) -> PatchResult<&ChannelState> {
        Ok(self.channel_entry(channel)?.state.as_ref())
    }

    /// Returns whether `ancestor` is a causal ancestor of `descendant` (via
    /// transitive `parent_deps` edges in `self.changes`).
    fn is_ancestor(&self, ancestor: ChangeId, descendant: ChangeId) -> bool {
        if ancestor == descendant {
            return true;
        }
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        seen.insert(descendant);
        queue.push_back(descendant);
        while let Some(curr) = queue.pop_front() {
            if let Some(record) = self.changes.get(&curr) {
                for &parent in &record.parent_deps {
                    if parent == ancestor {
                        return true;
                    }
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
        }
        false
    }

    fn are_concurrent(&self, a: ChangeId, b: ChangeId) -> bool {
        a != b && !self.is_ancestor(a, b) && !self.is_ancestor(b, a)
    }

    fn change_inserted_bytes_on_node(&self, change_id: ChangeId, node_root: VertexAnchor) -> bool {
        let Some(rec) = self.changes.get(&change_id) else {
            return false;
        };
        change_record_inserted_bytes_on_node(rec, node_root)
    }

    /// Splits a global vertex `[start_off, end_off)` at interior byte offset
    /// `split_off` without copying any `fjall` chunk bytes, propagating `BLOCK`
    /// continuation edges across every channel that references the split vertex.
    fn ensure_split_at(&mut self, change_id: ChangeId, split_off: u64) -> PatchResult<()> {
        let probe = VertexAnchor::new(change_id, split_off);
        let candidate = self
            .vertices
            .range(..=probe)
            .next_back()
            .map(|(&anchor, &rec)| (anchor, rec));

        let Some((old_anchor, rec)) = candidate else {
            return Err(PatchError::new(
                PatchErrorCode::InvalidRevision,
                format!("no vertex covers ({change_id}, {split_off})"),
            ));
        };

        if rec.id.change_id != change_id || split_off > rec.id.end_off {
            return Err(PatchError::new(
                PatchErrorCode::InvalidRevision,
                format!("offset {split_off} out of range for change {change_id}"),
            ));
        }

        if split_off == rec.id.start_off || split_off == rec.id.end_off {
            return Ok(());
        }

        let (left, right) = rec.split_at(split_off)?;
        self.vertices.insert(left.id.anchor(), left);
        self.vertices.insert(right.id.anchor(), right);

        let right_anchor = right.id.anchor();
        let affected_channels: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(&ch_id, ch_entry)| {
                if ch_entry.state.references_anchor(old_anchor) {
                    Some(ch_id)
                } else {
                    None
                }
            })
            .collect();

        for ch_id in affected_channels {
            if let Some(ch_entry) = self.channels.get_mut(&ch_id) {
                Arc::make_mut(&mut ch_entry.state).propagate_vertex_split(
                    old_anchor,
                    right_anchor,
                    change_id,
                );
            }
        }
        Ok(())
    }

    /// Registers a newly introduced vertex into the global partition (idempotent
    /// if already registered and potentially sub-split by another branch), tracks
    /// brand-new anchors for error rollback, and returns the current contiguous
    /// sub-vertices covering `vertex.id`.
    fn ensure_registered_vertices(
        &mut self,
        inserted: &[VertexRecord],
        newly_inserted: &mut Vec<VertexAnchor>,
    ) -> PatchResult<Vec<VertexRecord>> {
        let mut out = Vec::new();
        for &v in inserted {
            if v.id.is_empty() {
                continue;
            }
            let existing = self.collect_span_vertices_if_present(v.id)?;
            if existing.is_empty() {
                let anchor = v.id.anchor();
                self.vertices.insert(anchor, v);
                newly_inserted.push(anchor);
                out.push(v);
            } else {
                out.extend(existing);
            }
        }
        Ok(out)
    }

    fn collect_span_vertices_if_present(
        &mut self,
        span: VertexId,
    ) -> PatchResult<Vec<VertexRecord>> {
        if span.is_empty() {
            return Ok(Vec::new());
        }
        let probe = VertexAnchor::new(span.change_id, span.start_off);
        let covers_start = self
            .vertices
            .range(..=probe)
            .next_back()
            .is_some_and(|(_, rec)| {
                rec.id.change_id == span.change_id && span.start_off < rec.id.end_off
            });
        if !covers_start {
            return Ok(Vec::new());
        }
        self.collect_span_vertices(span)
    }

    /// Ensures exact vertex boundaries at `span.start_off` and `span.end_off`
    /// and returns the contiguous sequence of sub-vertices covering `span`.
    fn collect_span_vertices(&mut self, span: VertexId) -> PatchResult<Vec<VertexRecord>> {
        if span.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_split_at(span.change_id, span.start_off)?;
        self.ensure_split_at(span.change_id, span.end_off)?;

        let start_key = VertexAnchor::new(span.change_id, span.start_off);
        let end_key = VertexAnchor::new(span.change_id, span.end_off);
        let mut verts = Vec::new();
        let mut cursor = span.start_off;

        for (_, &rec) in self.vertices.range(start_key..end_key) {
            if rec.id.change_id != span.change_id {
                break;
            }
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

    fn ensure_context_split(&mut self, ctx: ContextAnchor) -> PatchResult<()> {
        match ctx {
            ContextAnchor::NodeRoot(_) | ContextAnchor::NodeEnd(_) => Ok(()),
            ContextAnchor::BeforeSpanStart {
                change_id,
                start_off,
            } => self.ensure_split_at(change_id, start_off),
            ContextAnchor::AfterSpanEnd { change_id, end_off } => {
                self.ensure_split_at(change_id, end_off)
            }
        }
    }

    fn resolve_context_anchor(&mut self, ctx: ContextAnchor) -> PatchResult<VertexAnchor> {
        match ctx {
            ContextAnchor::NodeRoot(root) => Ok(root),
            ContextAnchor::NodeEnd(root) => root.paired_node_end(),
            ContextAnchor::BeforeSpanStart {
                change_id,
                start_off,
            } => {
                self.ensure_split_at(change_id, start_off)?;
                let anchor = VertexAnchor::new(change_id, start_off);
                if !self.vertices.contains_key(&anchor) {
                    return Err(PatchError::new(
                        PatchErrorCode::InvalidRevision,
                        format!("missing vertex starting at ({change_id}, {start_off})"),
                    ));
                }
                Ok(anchor)
            }
            ContextAnchor::AfterSpanEnd { change_id, end_off } => {
                self.ensure_split_at(change_id, end_off)?;
                let probe = VertexAnchor::new(change_id, end_off);
                let found = self
                    .vertices
                    .range(..probe)
                    .next_back()
                    .map(|(&a, &r)| (a, r));
                match found {
                    Some((anchor, rec))
                        if rec.id.change_id == change_id && rec.id.end_off == end_off =>
                    {
                        Ok(anchor)
                    }
                    _ => Err(PatchError::new(
                        PatchErrorCode::InvalidRevision,
                        format!("missing vertex ending at ({change_id}, {end_off})"),
                    )),
                }
            }
        }
    }

    /// Deterministically detects all unresolved conflicts on a single node graph.
    fn detect_node_conflicts(
        &self,
        path: &BytePath,
        node: &NodeGraphState,
    ) -> PatchResult<(Vec<ConflictRecord>, BTreeMap<VertexAnchor, EdgeFlags>)> {
        detect_node_conflicts_with(self, &self.vertices, path, node)
    }

    fn detect_tree_divergence_conflict(
        &self,
        channel: &ChannelState,
        path_bytes: &[u8],
        path: &BytePath,
    ) -> PatchResult<Option<ConflictRecord>> {
        let Some(div) = channel.tree_divergences.get(path_bytes) else {
            return Ok(None);
        };
        let Some(&(_, active_root)) = channel.path_to_root.get(path_bytes) else {
            return Ok(None);
        };
        detect_tree_divergence_conflict_with(
            self,
            &self.vertices,
            path,
            active_root,
            channel.nodes.get(&active_root),
            div,
            &channel.resolved_tree_conflicts,
            &channel.nodes,
        )
    }

    fn channel_conflicts_for_state(
        &self,
        channel: &ChannelState,
        path_prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<ConflictRecord>> {
        let mut all = Vec::new();
        for path_bytes in &channel.conflicting_paths {
            let Some((path, root)) = channel.path_to_root.get(path_bytes) else {
                continue;
            };
            if let Some(prefix) = path_prefix
                && !path_matches_prefix(path, prefix)
            {
                continue;
            }
            if let Some(tree_conflict) =
                self.detect_tree_divergence_conflict(channel, path_bytes, path)?
            {
                all.push(tree_conflict);
            }
            if let Some(node) = channel.nodes.get(root) {
                let (node_conflicts, _) = self.detect_node_conflicts(path, node)?;
                all.extend(node_conflicts);
            }
        }
        all.sort_by(|a, b| {
            encode_byte_path(&a.path)
                .cmp(&encode_byte_path(&b.path))
                .then_with(|| a.byte_offset.cmp(&b.byte_offset))
                .then_with(|| a.conflict_id.cmp(&b.conflict_id))
        });
        Ok(all)
    }

    /// Computes a deterministic, split-invariant Merkle state hash over a
    /// channel's applied change set and per-path split-invariant content digests.
    fn compute_channel_head_state(&self, channel: &ChannelState) -> PatchResult<StateHash> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"parru-patchfs-channel-state-v1");

        for &cid in &channel.applied_changes {
            hasher.update(cid.as_bytes());
        }
        hasher.update(&(channel.path_to_root.len() as u64).to_le_bytes());

        for (path_bytes, (path, root)) in &channel.path_to_root {
            hasher.update(&(path_bytes.len() as u64).to_le_bytes());
            hasher.update(path_bytes);
            let digest = if let Some(&cached) = channel.path_digests.get(path_bytes) {
                cached
            } else {
                self.node_content_digest(channel, path_bytes, path, *root)?
            };
            hasher.update(&digest);
        }
        Ok(StateHash::from_bytes(*hasher.finalize().as_bytes()))
    }

    fn node_content_digest(
        &self,
        channel: &ChannelState,
        path_bytes: &[u8],
        path: &BytePath,
        root: VertexAnchor,
    ) -> PatchResult<[u8; 32]> {
        let node = channel.nodes.get(&root).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "missing node graph for anchor ({}, {})",
                    root.change_id, root.start_off
                ),
            )
        })?;
        let div = channel.tree_divergences.get(path_bytes);
        let tree_conflict = self.detect_tree_divergence_conflict(channel, path_bytes, path)?;
        compute_path_content_digest_with(
            self,
            &self.vertices,
            path,
            root,
            node,
            None,
            div,
            tree_conflict.as_ref(),
            &channel.nodes,
        )
    }

    fn wire_inserted_chain(
        node: &mut NodeGraphState,
        left_anchor: VertexAnchor,
        right_anchor: VertexAnchor,
        chain: &[VertexRecord],
        introduced_by: ChangeId,
    ) {
        wire_inserted_chain(node, left_anchor, right_anchor, chain, introduced_by);
    }

    fn mark_deleted_spans(
        node: &mut NodeGraphState,
        left_anchor: VertexAnchor,
        span_groups: &[Vec<VertexRecord>],
        introduced_by: ChangeId,
    ) {
        mark_deleted_spans(node, left_anchor, span_groups, introduced_by);
    }
}

impl GraphAncestryLookup for InMemoryPatchGraph {
    fn are_concurrent(&self, a: ChangeId, b: ChangeId) -> PatchResult<bool> {
        Ok(Self::are_concurrent(self, a, b))
    }

    fn change_inserted_bytes_on_node(
        &self,
        change_id: ChangeId,
        node_root: VertexAnchor,
    ) -> PatchResult<bool> {
        Ok(Self::change_inserted_bytes_on_node(
            self, change_id, node_root,
        ))
    }
}

impl PatchGraphStore for InMemoryPatchGraph {
    fn create_channel(
        &mut self,
        name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo> {
        self.validate_channel_name(name)?;
        let id = self.allocate_channel_id()?;
        let token = Self::make_channel_token(id, name, now_unix_ns);
        let mut info = ChannelInfo {
            id,
            token: token.clone(),
            name: name.to_string(),
            access,
            head_state: StateHash::ZERO,
            parent_channel: None,
            created_unix_ns: now_unix_ns,
        };
        let state = ChannelState {
            path_to_root: BTreeMap::new(),
            path_digests: BTreeMap::new(),
            conflicting_paths: BTreeSet::new(),
            nodes: BTreeMap::new(),
            deleted_nodes: BTreeMap::new(),
            tree_divergences: BTreeMap::new(),
            applied_changes: BTreeSet::new(),
            resolved_tree_conflicts: BTreeMap::new(),
        };
        info.head_state = self.compute_channel_head_state(&state)?;
        let out_info = info.clone();
        self.channel_names.insert(name.to_string(), id);
        self.channel_tokens.insert(token, id);
        self.channels.insert(
            id,
            ChannelEntry {
                info,
                state: Arc::new(state),
            },
        );
        Ok(out_info)
    }

    fn fork_channel(
        &mut self,
        parent: ChannelId,
        new_name: &str,
        access: AccessMode,
        now_unix_ns: i64,
    ) -> PatchResult<ChannelInfo> {
        self.validate_channel_name(new_name)?;
        let parent_entry = self.channels.get(&parent).cloned().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("parent channel {parent} not found"),
            )
        })?;
        let id = self.allocate_channel_id()?;
        let token = Self::make_channel_token(id, new_name, now_unix_ns);

        // True O(1) logical channel fork: shares `Arc<ChannelState>` copy-on-write
        // with zero path/edge/vertex/fjall copies until first mutation.
        let info = ChannelInfo {
            id,
            token: token.clone(),
            name: new_name.to_string(),
            access,
            head_state: parent_entry.info.head_state,
            parent_channel: Some(parent),
            created_unix_ns: now_unix_ns,
        };
        let out_info = info.clone();
        self.channel_names.insert(new_name.to_string(), id);
        self.channel_tokens.insert(token, id);
        self.channels.insert(
            id,
            ChannelEntry {
                info,
                state: Arc::clone(&parent_entry.state),
            },
        );
        Ok(out_info)
    }

    fn get_channel(&self, channel: ChannelId) -> PatchResult<ChannelInfo> {
        Ok(self.channel_entry(channel)?.info.clone())
    }

    fn get_channel_by_name(&self, name: &str) -> PatchResult<ChannelInfo> {
        let &id = self.channel_names.get(name).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel `{name}` not found"),
            )
        })?;
        self.get_channel(id)
    }

    fn get_channel_by_token(&self, token: &str) -> PatchResult<ChannelInfo> {
        let &id = self.channel_tokens.get(token).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel token `{token}` not found"),
            )
        })?;
        self.get_channel(id)
    }

    fn list_channels(&self) -> PatchResult<Vec<ChannelInfo>> {
        Ok(self.channels.values().map(|c| c.info.clone()).collect())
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
        let entry = self.channel_entry(channel)?;
        let ch = entry.state.as_ref();
        let mut pinned_chunks = BTreeSet::new();
        for node in ch.nodes.values() {
            for v in node.linearize_alive_vertices(&self.vertices)? {
                if v.chunk.chunk_hash != ChunkHash::ZERO {
                    pinned_chunks.insert(v.chunk.chunk_hash);
                }
            }
        }
        let mut snap_entries = Vec::with_capacity(ch.path_to_root.len());
        for (path, root) in ch.path_to_root.values() {
            let node = ch.nodes.get(root).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    "tree_index anchor missing from InMemoryPatchGraph nodes during snapshot",
                )
            })?;
            let (byte_length, slices) = if node.kind == NodeKind::ByteStream {
                let alive = node.linearize_alive_vertices(&self.vertices)?;
                let len = checked_vertex_bytes(&alive)?;
                let slices: Vec<ChunkSlice> = alive.into_iter().map(|v| v.chunk).collect();
                for s in &slices {
                    if s.chunk_hash != ChunkHash::ZERO && !s.is_empty() {
                        pinned_chunks.insert(s.chunk_hash);
                    }
                }
                (len, slices)
            } else {
                (0, Vec::new())
            };
            snap_entries.push(SnapshotEntry {
                path: path.clone(),
                kind: node.kind,
                byte_length,
                slices,
            });
        }
        let existing_snapshots = self.snapshots.len();
        let projected_snapshots = existing_snapshots.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "snapshot count overflows usize")
        })?;
        let existing_pin_entries: usize = self
            .snapshots
            .values()
            .try_fold(0usize, |acc, snap| {
                acc.checked_add(snap.pinned_chunks.len())
            })
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "snapshot pin entry count overflows usize",
                )
            })?;
        let projected_pin_entries = existing_pin_entries
            .checked_add(pinned_chunks.len())
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "projected snapshot pin entry count overflows usize",
                )
            })?;
        if projected_snapshots > max_snapshot_entries
            || projected_pin_entries > max_snapshot_entries
        {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "snapshot entries exceed max_snapshot_entries quota ({max_snapshot_entries})"
                ),
            ));
        }
        let state_hash = entry.info.head_state;
        let snapshot_id = self.allocate_snapshot_id()?;
        let snapshot_uuid = self.uuid_clock.next();
        let info = SnapshotInfo {
            snapshot_id,
            snapshot_uuid,
            channel_id: channel,
            state_hash,
            label,
            created_unix_ns: now_unix_ns,
        };
        self.snapshot_uuids.insert(snapshot_uuid, snapshot_id);
        self.snapshots.insert(
            snapshot_id,
            InMemorySnapshot {
                info: info.clone(),
                pinned_chunks,
                entries: snap_entries,
            },
        );
        Ok(info)
    }

    fn snapshot_quota_usage(&self) -> PatchResult<(usize, usize)> {
        let existing_snapshots = self.snapshots.len();
        let existing_pins: usize = self
            .snapshots
            .values()
            .try_fold(0usize, |acc, snap| {
                acc.checked_add(snap.pinned_chunks.len())
            })
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "snapshot pin entry count overflows usize",
                )
            })?;
        Ok((existing_snapshots, existing_pins))
    }

    fn get_snapshot(&self, snapshot_id: u64) -> PatchResult<SnapshotInfo> {
        self.snapshots
            .get(&snapshot_id)
            .map(|s| s.info.clone())
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("snapshot {snapshot_id} not found"),
                )
            })
    }

    fn get_snapshot_by_uuid(&self, snapshot_uuid: Uuid) -> PatchResult<SnapshotInfo> {
        let &snapshot_id = self.snapshot_uuids.get(&snapshot_uuid).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("snapshot {snapshot_uuid} not found"),
            )
        })?;
        self.get_snapshot(snapshot_id)
    }

    fn list_snapshots(&self, channel: Option<ChannelId>) -> PatchResult<Vec<SnapshotInfo>> {
        if let Some(ch) = channel {
            let _ = self.channel_entry(ch)?;
        }
        Ok(self
            .snapshots
            .values()
            .filter(|s| channel.is_none_or(|ch| s.info.channel_id == ch))
            .map(|s| s.info.clone())
            .collect())
    }

    fn load_snapshot_entries(&self, snapshot_id: u64) -> PatchResult<Vec<SnapshotEntry>> {
        self.snapshots
            .get(&snapshot_id)
            .map(|s| s.entries.clone())
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("snapshot {snapshot_id} not found"),
                )
            })
    }

    fn list_channel_changes(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        let ch = self.channel_ref(channel)?;
        Ok(ch.applied_changes.iter().copied().collect())
    }

    fn count_changes(&self) -> PatchResult<u64> {
        Ok(u64::try_from(self.changes.len()).unwrap_or(u64::MAX))
    }

    fn count_snapshots(&self) -> PatchResult<u64> {
        Ok(u64::try_from(self.snapshots.len()).unwrap_or(u64::MAX))
    }

    fn count_directory_entries(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
    ) -> PatchResult<usize> {
        let ch = self.channel_ref(channel)?;
        let dir_bytes = encode_byte_path(dir_path);
        Ok(ch
            .path_to_root
            .values()
            .filter(|(path, _)| encode_byte_path(&parent_byte_path(path)) == dir_bytes)
            .count())
    }

    fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        let ch = self.channel_ref(channel)?;
        let key = encode_byte_path(path);
        let (stored_path, root) = ch.path_to_root.get(&key).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!(
                    "path `{}` not found on channel {channel}",
                    String::from_utf8_lossy(&key)
                ),
            )
        })?;
        let node = ch.nodes.get(root).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Corrupt,
                "tree_index references missing node",
            )
        })?;
        let alive = node.linearize_alive_vertices(&self.vertices)?;
        let byte_length = checked_vertex_bytes(&alive)?;
        let (node_conflicts, _) = self.detect_node_conflicts(stored_path, node)?;
        let tree_conflict = self.detect_tree_divergence_conflict(ch, &key, stored_path)?;
        let has_conflicts = !node_conflicts.is_empty() || tree_conflict.is_some();

        Ok(NodeStat {
            path: stored_path.clone(),
            kind: node.kind,
            byte_length,
            root_vertex: VertexId::zero_len(*root),
            latest_change: node.deterministic_latest_change(),
            modified_unix_ns: node.modified_unix_ns,
            has_conflicts,
        })
    }

    fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>> {
        let ch = self.channel_ref(channel)?;
        let mut out = Vec::new();
        for (path, _) in ch.path_to_root.values() {
            if let Some(pre) = prefix
                && !path_matches_prefix(path, pre)
            {
                continue;
            }
            out.push(self.stat_path(channel, path)?);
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
        let ch = self.channel_ref(channel)?;
        let dir_bytes = encode_byte_path(dir_path);

        let mut dir_explicit = dir_path.is_root();
        if !dir_path.is_root()
            && let Some(&(_, root)) = ch.path_to_root.get(&dir_bytes)
        {
            let node = ch.nodes.get(&root).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    "tree_index references missing node",
                )
            })?;
            if node.kind != NodeKind::Directory {
                return Err(PatchError::new(
                    PatchErrorCode::NotDirectory,
                    "list_dir target is not a directory",
                ));
            }
            dir_explicit = true;
        }

        let mut matching: Vec<(Vec<u8>, BytePath)> = Vec::new();
        let mut has_any_child = false;
        for (path, _) in ch.path_to_root.values() {
            if encode_byte_path(&parent_byte_path(path)) == dir_bytes {
                has_any_child = true;
                let name = path.parts().last().cloned().unwrap_or_default();
                if let Some(c) = cursor
                    && name.as_slice() <= c
                {
                    continue;
                }
                matching.push((name, path.clone()));
            }
        }

        if !dir_explicit && !has_any_child {
            return Err(PatchError::new(
                PatchErrorCode::NotFound,
                format!(
                    "directory `{}` not found on channel {channel}",
                    String::from_utf8_lossy(&dir_bytes)
                ),
            ));
        }

        matching.sort_by(|a, b| a.0.cmp(&b.0));
        let limit_usize = limit as usize;
        let has_more = matching.len() > limit_usize;
        if has_more {
            matching.truncate(limit_usize);
        }

        let mut entries = Vec::with_capacity(matching.len());
        for (name, path) in matching {
            let stat = self.stat_path(channel, &path)?;
            entries.push(TreeEntry { name, path, stat });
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
        let ch = self.channel_ref(channel)?;
        let key = encode_byte_path(path);
        let (_, root) = ch.path_to_root.get(&key).ok_or_else(|| {
            PatchError::new(PatchErrorCode::NotFound, "path not found on channel")
        })?;
        let node = ch.nodes.get(root).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Corrupt, "missing node graph for path")
        })?;
        if node.kind == NodeKind::Directory {
            return Err(PatchError::new(
                PatchErrorCode::IsDirectory,
                "cannot read byte stream from directory node",
            ));
        }
        node.linearize_alive_vertices(&self.vertices)
    }

    fn channel_heads(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        let ch = self.channel_ref(channel)?;
        // Frontier = applied changes that are NOT referenced as a `parent_dep`
        // by any other change already applied on this channel.
        let mut non_heads = BTreeSet::new();
        for &cid in &ch.applied_changes {
            if let Some(rec) = self.changes.get(&cid) {
                for &dep in &rec.parent_deps {
                    non_heads.insert(dep);
                }
            }
        }
        let heads: Vec<ChangeId> = ch
            .applied_changes
            .iter()
            .copied()
            .filter(|cid| !non_heads.contains(cid))
            .collect();
        Ok(heads)
    }

    fn get_change(&self, change_id: ChangeId) -> PatchResult<Option<ChangeRecord>> {
        Ok(self.changes.get(&change_id).cloned())
    }

    fn get_vertex(&self, anchor: VertexAnchor) -> PatchResult<Option<VertexRecord>> {
        Ok(self.vertices.get(&anchor).copied())
    }

    fn list_node_edges(&self, channel: ChannelId, path: &BytePath) -> PatchResult<Vec<EdgeRecord>> {
        let ch = self.channel_ref(channel)?;
        let key = encode_byte_path(path);
        let (_, root) = ch.path_to_root.get(&key).ok_or_else(|| {
            PatchError::new(PatchErrorCode::NotFound, "path not found on channel")
        })?;
        let node = ch.nodes.get(root).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Corrupt, "missing node graph for path")
        })?;
        Ok(node.edges.iter().copied().collect())
    }

    fn apply_change(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
    ) -> PatchResult<ApplyOutcome> {
        Ok(self
            .apply_change_with_heads_and_limit(target_channel, change, None)?
            .0)
    }

    fn apply_change_with_heads_and_limit(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
        max_logical_file_size: Option<u64>,
    ) -> PatchResult<(ApplyOutcome, Option<Vec<(Uuid, u64, Vec<VertexRecord>)>>)> {
        {
            let entry = self.channel_entry(target_channel)?;
            if entry.info.access == AccessMode::ReadOnly {
                return Err(PatchError::new(
                    PatchErrorCode::ReadOnly,
                    format!("channel {target_channel} is read-only"),
                ));
            }
            if entry.state.applied_changes.contains(&change.id) {
                return Ok((
                    ApplyOutcome {
                        change_id: change.id,
                        already_applied: true,
                        new_conflicts: Vec::new(),
                        head_state: entry.info.head_state,
                    },
                    None,
                ));
            }
        }

        // Snapshot existing conflict IDs before application so `new_conflicts`
        // reports strictly newly introduced conflicts.
        let prior_conflict_ids: BTreeSet<u64> = self
            .channel_conflicts_for_state(self.channel_ref(target_channel)?, None)?
            .into_iter()
            .map(|c| c.conflict_id)
            .collect();

        // Register change in global DAG before applying ops so causal ancestry
        // checks see `change.parent_deps`. Track newly inserted global vertex
        // anchors so any failure rolls back both `self.changes` and `self.vertices`.
        let previously_registered = self.changes.contains_key(&change.id);
        if !previously_registered {
            self.changes.insert(change.id, change.clone());
        }
        let mut newly_inserted_vertices: Vec<VertexAnchor> = Vec::new();
        let result = (|| -> PatchResult<ApplyOutcome> {
            // Pre-prepare global vertices & splits for all ops BEFORE mutating the
            // channel so any split propagation updates all channels cleanly first.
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

            let mut prepared = Vec::with_capacity(change.ops.len());
            for op in &change.ops {
                match op {
                    PatchOp::CreatePath {
                        path,
                        kind,
                        node_root,
                        inserted_vertices,
                    } => {
                        let node_end = node_root.paired_node_end()?;
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            self.vertices.entry(*node_root)
                        {
                            e.insert(VertexRecord::zero_len_sentinel(*node_root));
                            newly_inserted_vertices.push(*node_root);
                        }
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            self.vertices.entry(node_end)
                        {
                            e.insert(VertexRecord::zero_len_sentinel(node_end));
                            newly_inserted_vertices.push(node_end);
                        }
                        let chain = self.ensure_registered_vertices(
                            inserted_vertices,
                            &mut newly_inserted_vertices,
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
                        // Perform ALL vertex splits across deleted_spans, left_context,
                        // and right_context BEFORE resolving any anchors so no later split
                        // can invalidate an earlier resolved `VertexAnchor`!
                        for &span in deleted_spans {
                            if !span.is_empty() {
                                self.ensure_split_at(span.change_id, span.start_off)?;
                                self.ensure_split_at(span.change_id, span.end_off)?;
                            }
                        }
                        self.ensure_context_split(*left_context)?;
                        self.ensure_context_split(*right_context)?;

                        let left_anchor = self.resolve_context_anchor(*left_context)?;
                        let right_anchor = self.resolve_context_anchor(*right_context)?;
                        let chain = self.ensure_registered_vertices(
                            inserted_vertices,
                            &mut newly_inserted_vertices,
                        )?;
                        let mut refreshed_deleted = Vec::with_capacity(deleted_spans.len());
                        for &span in deleted_spans {
                            refreshed_deleted.push(self.collect_span_vertices(span)?);
                        }
                        prepared.push(PreparedOp::Splice {
                            path: path.clone(),
                            node_root: *node_root,
                            left_anchor,
                            right_anchor,
                            deleted_groups: refreshed_deleted,
                            chain,
                        });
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
                                    discard_groups.push(self.collect_span_vertices(span)?);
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
                                        self.ensure_split_at(span.change_id, span.start_off)?;
                                        self.ensure_split_at(span.change_id, span.end_off)?;
                                    }
                                }
                                self.ensure_context_split(*left_context)?;
                                self.ensure_context_split(*right_context)?;
                                let left_anchor = self.resolve_context_anchor(*left_context)?;
                                let right_anchor = self.resolve_context_anchor(*right_context)?;
                                let chain = self.ensure_registered_vertices(
                                    replacement_vertices,
                                    &mut newly_inserted_vertices,
                                )?;
                                let mut discard_groups = Vec::with_capacity(discard_spans.len());
                                for &span in discard_spans {
                                    discard_groups.push(self.collect_span_vertices(span)?);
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

            // Now clone-on-write the target channel and apply prepared ops cleanly.
            let target_entry = self.channels.get(&target_channel).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("channel {target_channel} not found"),
                )
            })?;
            let mut ch_info = target_entry.info.clone();
            let mut ch_state: ChannelState = target_entry.state.as_ref().clone();

            let mut touched_paths: BTreeSet<Vec<u8>> = BTreeSet::new();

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
                        Self::wire_inserted_chain(
                            &mut new_node,
                            node_root,
                            node_end,
                            &chain,
                            change.id,
                        );

                        if let Some(&(_, existing_root)) = ch_state.path_to_root.get(&key) {
                            if existing_root != node_root {
                                // Concurrent CreatePath at the same path -> structured TreeDivergence.
                                // Store ONLY live `VertexAnchor` roots in `competing_roots`; all
                                // live `NodeGraphState` objects live directly in `ch_state.nodes`
                                // so subsequent splices on either competing root are never lost.
                                if !ch_state.nodes.contains_key(&existing_root) {
                                    return Err(PatchError::new(
                                        PatchErrorCode::Corrupt,
                                        "existing tree_index anchor missing from nodes",
                                    ));
                                }
                                ch_state.nodes.insert(node_root, new_node);
                                let div = ch_state.tree_divergences.entry(key.clone()).or_default();
                                div.competing_roots
                                    .entry(existing_root.change_id)
                                    .or_insert(existing_root);
                                div.competing_roots.insert(node_root.change_id, node_root);

                                // Deterministically pick the smallest creator ChangeId as the
                                // canonical active node so both application orders converge identically.
                                if let Some((_, &winner_root)) = div.competing_roots.iter().next() {
                                    ch_state
                                        .path_to_root
                                        .insert(key.clone(), (path.clone(), winner_root));
                                }
                            }
                        } else {
                            ch_state.nodes.insert(node_root, new_node);
                            ch_state
                                .path_to_root
                                .insert(key.clone(), (path.clone(), node_root));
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
                        // Check if this node was concurrently deleted on `target_channel`!
                        if !ch_state.nodes.contains_key(&node_root)
                            && let Some((del_path, deleter_cid, resurrected_node)) =
                                ch_state.deleted_nodes.remove(&node_root)
                        {
                            if self.are_concurrent(deleter_cid, change.id) {
                                let del_key = encode_byte_path(&del_path);
                                ch_state.nodes.insert(node_root, resurrected_node);
                                ch_state
                                    .path_to_root
                                    .insert(del_key.clone(), (del_path, node_root));
                                let div = ch_state
                                    .tree_divergences
                                    .entry(del_key.clone())
                                    .or_default();
                                div.concurrent_deletes.insert(deleter_cid);
                                touched_paths.insert(del_key);
                            } else {
                                // Restore deleted_nodes entry and reject non-concurrent splice on deleted path.
                                ch_state
                                    .deleted_nodes
                                    .insert(node_root, (del_path, deleter_cid, resurrected_node));
                                return Err(PatchError::new(
                                    PatchErrorCode::NotFound,
                                    "cannot splice deleted path",
                                ));
                            }
                        }

                        let node = ch_state.nodes.get_mut(&node_root).ok_or_else(|| {
                            PatchError::new(
                                PatchErrorCode::InvalidRevision,
                                format!(
                                    "target node root ({}, {}) absent on channel {target_channel}",
                                    node_root.change_id, node_root.start_off
                                ),
                            )
                        })?;
                        if node.kind == NodeKind::Directory {
                            return Err(PatchError::new(
                                PatchErrorCode::IsDirectory,
                                "cannot splice byte spans on directory node",
                            ));
                        }

                        // Validate context anchors belong to this node (root, end, or present in edges).
                        for ctx_anchor in [left_anchor, right_anchor] {
                            if ctx_anchor != node.node_root
                                && ctx_anchor != node.node_end
                                && !node.has_active_incoming_edge(ctx_anchor)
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

                        Self::mark_deleted_spans(node, left_anchor, &deleted_groups, change.id);
                        Self::wire_inserted_chain(
                            node,
                            left_anchor,
                            right_anchor,
                            &chain,
                            change.id,
                        );
                        node.touching_changes.insert(change.id);
                        node.modified_unix_ns = node.modified_unix_ns.max(change.timestamp_unix_ns);
                        // Track actual current path(s) referencing `node_root` (in case a
                        // concurrent MovePath relocated the node or it is a competing divergence root).
                        let mut found_owner = false;
                        for (p_key, (_, active_r)) in &ch_state.path_to_root {
                            if *active_r == node_root {
                                touched_paths.insert(p_key.clone());
                                found_owner = true;
                            }
                        }
                        for (p_key, div) in &ch_state.tree_divergences {
                            if div.competing_roots.values().any(|&r| r == node_root) {
                                touched_paths.insert(p_key.clone());
                                found_owner = true;
                            }
                        }
                        if !found_owner {
                            touched_paths.insert(key);
                        }
                    }

                    PreparedOp::DeletePath { path, node_root } => {
                        let requested_key = encode_byte_path(&path);
                        let resolved_loc = if let Some((stored_path, active_root)) =
                            ch_state.path_to_root.get(&requested_key).cloned()
                        {
                            Some((requested_key, stored_path, active_root))
                        } else {
                            // If a concurrent MovePath relocated `node_root` (either as the active
                            // root or as a non-winning competing divergence root), locate it so
                            // concurrent delete-vs-move converges symmetrically!
                            ch_state
                                .path_to_root
                                .iter()
                                .find(|(_, (_, r))| *r == node_root)
                                .map(|(k, (sp, r))| (k.clone(), sp.clone(), *r))
                                .or_else(|| {
                                    ch_state
                                        .tree_divergences
                                        .iter()
                                        .find(|(_, div)| {
                                            div.competing_roots.values().any(|&r| r == node_root)
                                        })
                                        .and_then(|(k, _)| {
                                            ch_state
                                                .path_to_root
                                                .get(k)
                                                .map(|(sp, r)| (k.clone(), sp.clone(), *r))
                                        })
                                })
                        };
                        let Some((key, stored_path, active_root)) = resolved_loc else {
                            // Already deleted on this channel (e.g. concurrent identical delete).
                            continue;
                        };
                        if active_root != node_root {
                            // Different node_root at same path: record tree divergence.
                            let div = ch_state.tree_divergences.entry(key.clone()).or_default();
                            div.concurrent_deletes.insert(change.id);
                            touched_paths.insert(key);
                            continue;
                        }
                        let node = ch_state.nodes.get(&node_root).ok_or_else(|| {
                            PatchError::new(PatchErrorCode::Corrupt, "missing node for DeletePath")
                        })?;
                        // Check if any change touching this node is CONCURRENT with this deletion!
                        let has_concurrent_edit = node
                            .touching_changes
                            .iter()
                            .any(|&tc| self.are_concurrent(tc, change.id));
                        if has_concurrent_edit {
                            // Symmetric delete-vs-edit TreeDivergence: preserve the edited node
                            // so zero bytes are silently lost and both orders converge identically.
                            let div = ch_state.tree_divergences.entry(key.clone()).or_default();
                            div.concurrent_deletes.insert(change.id);
                            touched_paths.insert(key);
                        } else {
                            ch_state.path_to_root.remove(&key);
                            ch_state.path_digests.remove(&key);
                            ch_state.conflicting_paths.remove(&key);
                            if let Some(removed_node) = ch_state.nodes.remove(&node_root) {
                                ch_state
                                    .deleted_nodes
                                    .insert(node_root, (stored_path, change.id, removed_node));
                            }
                            ch_state.tree_divergences.remove(&key);
                        }
                    }

                    PreparedOp::MovePath {
                        from_path,
                        to_path,
                        node_root,
                    } => {
                        let from_key = encode_byte_path(&from_path);
                        let to_key = encode_byte_path(&to_path);

                        // Handle concurrent delete-vs-move resurrection symmetrically.
                        if !ch_state.nodes.contains_key(&node_root)
                            && let Some((del_path, deleter_cid, mut resurrected_node)) =
                                ch_state.deleted_nodes.remove(&node_root)
                        {
                            if self.are_concurrent(deleter_cid, change.id) {
                                let del_key = encode_byte_path(&del_path);
                                let is_dir = resurrected_node.kind == NodeKind::Directory;
                                let descendants = if is_dir {
                                    collect_dir_descendants(&ch_state, &del_key, &del_path)
                                } else {
                                    Vec::new()
                                };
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
                                ch_state.nodes.insert(node_root, resurrected_node);
                                place_node_at_path(&mut ch_state, &to_key, &to_path, node_root)?;
                                ch_state
                                    .tree_divergences
                                    .entry(to_key.clone())
                                    .or_default()
                                    .concurrent_deletes
                                    .insert(deleter_cid);
                                touched_paths.insert(to_key);
                                relocate_dir_descendants(
                                    &mut ch_state,
                                    &del_path,
                                    &to_path,
                                    descendants,
                                    change.id,
                                    change.timestamp_unix_ns,
                                    &mut touched_paths,
                                )?;
                                continue;
                            } else {
                                ch_state
                                    .deleted_nodes
                                    .insert(node_root, (del_path, deleter_cid, resurrected_node));
                                return Err(PatchError::new(
                                    PatchErrorCode::NotFound,
                                    "cannot move deleted path",
                                ));
                            }
                        }

                        if !ch_state.nodes.contains_key(&node_root) {
                            return Err(PatchError::new(
                                PatchErrorCode::InvalidRevision,
                                format!(
                                    "target node root ({}, {}) absent on channel {target_channel}",
                                    node_root.change_id, node_root.start_off
                                ),
                            ));
                        }

                        // Locate where `node_root` is currently mapped in `path_to_root`,
                        // falling back to non-winning competing roots in `tree_divergences`.
                        let active_loc = ch_state
                            .path_to_root
                            .iter()
                            .find(|(_, (_, r))| *r == node_root)
                            .map(|(k, (p, _))| (k.clone(), p.clone()))
                            .or_else(|| {
                                ch_state
                                    .tree_divergences
                                    .iter()
                                    .find(|(_, div)| {
                                        div.competing_roots.values().any(|&r| r == node_root)
                                    })
                                    .and_then(|(k, _)| {
                                        ch_state
                                            .path_to_root
                                            .get(k)
                                            .map(|(p, _)| (k.clone(), p.clone()))
                                    })
                            });

                        let (actual_from_key, actual_from_path) = match active_loc {
                            Some((cur_key, cur_path)) => {
                                if cur_key == to_key || (cur_key != from_key && to_key > cur_key) {
                                    // Already at destination path, or concurrent move of the same
                                    // node where lexicographically smaller `cur_key` wins:
                                    // record tree-move edge AND propagate change metadata onto
                                    // directory descendants so both merge orders converge identically.
                                    let is_dir = ch_state
                                        .nodes
                                        .get(&node_root)
                                        .is_some_and(|n| n.kind == NodeKind::Directory);
                                    if let Some(node) = ch_state.nodes.get_mut(&node_root) {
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
                                    }
                                    touched_paths.insert(cur_key.clone());
                                    if is_dir {
                                        touch_dir_descendants(
                                            &mut ch_state,
                                            &cur_key,
                                            &cur_path,
                                            change.id,
                                            change.timestamp_unix_ns,
                                            &mut touched_paths,
                                        );
                                    }
                                    continue;
                                }
                                (cur_key, cur_path)
                            }
                            None => (from_key.clone(), from_path.clone()),
                        };

                        let is_dir = ch_state
                            .nodes
                            .get(&node_root)
                            .is_some_and(|n| n.kind == NodeKind::Directory);
                        let descendants = if is_dir {
                            collect_dir_descendants(&ch_state, &actual_from_key, &actual_from_path)
                        } else {
                            Vec::new()
                        };

                        // Detach `node_root` from `actual_from_key` (preserving any surviving
                        // competing divergence roots at `actual_from_key`).
                        let carried_deletes = detach_node_from_path(
                            &mut ch_state,
                            &actual_from_key,
                            node_root,
                            &mut touched_paths,
                        );

                        if let Some(node) = ch_state.nodes.get_mut(&node_root) {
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
                        }

                        place_node_at_path(&mut ch_state, &to_key, &to_path, node_root)?;
                        if !carried_deletes.is_empty() {
                            ch_state
                                .tree_divergences
                                .entry(to_key.clone())
                                .or_default()
                                .concurrent_deletes
                                .extend(carried_deletes);
                        }
                        touched_paths.insert(to_key);

                        // Atomically relocate every descendant of a moved directory.
                        relocate_dir_descendants(
                            &mut ch_state,
                            &actual_from_path,
                            &to_path,
                            descendants,
                            change.id,
                            change.timestamp_unix_ns,
                            &mut touched_paths,
                        )?;
                    }

                    PreparedOp::ResolveConflict {
                        conflict_id,
                        path,
                        node_root,
                        action,
                    } => {
                        let key = encode_byte_path(&path);
                        let is_this_tree_conflict = self
                            .detect_tree_divergence_conflict(&ch_state, &key, &path)?
                            .is_some_and(|tc| tc.conflict_id == conflict_id);
                        let active_root_before = ch_state
                            .path_to_root
                            .get(&key)
                            .map(|(_, r)| *r)
                            .unwrap_or(node_root);
                        let is_this_order_cycle = ch_state
                            .nodes
                            .get(&active_root_before)
                            .map(|n| self.detect_node_conflicts(&path, n))
                            .transpose()?
                            .is_some_and(|(cs, _)| {
                                cs.iter().any(|c| {
                                    c.conflict_id == conflict_id
                                        && c.kind == ConflictKind::OrderCycle
                                })
                            });

                        if is_this_tree_conflict {
                            if matches!(action, PreparedResolution::KeepBoth) {
                                return Err(PatchError::new(
                                    PatchErrorCode::InvalidInput,
                                    "KeepBoth is invalid for TreeDivergence; choose KeepSide or ReplaceWithBytes",
                                ));
                            }
                            ch_state
                                .resolved_tree_conflicts
                                .insert(conflict_id, change.id);
                        }

                        match action {
                            PreparedResolution::KeepSide {
                                discard_groups,
                                adopt_node_root,
                                delete_path,
                            } => {
                                if delete_path {
                                    if is_this_tree_conflict
                                        && let Some(div) = ch_state.tree_divergences.remove(&key)
                                    {
                                        for &comp_root in div.competing_roots.values() {
                                            ch_state.nodes.remove(&comp_root);
                                        }
                                    }
                                    if let Some((stored_path, active_root)) =
                                        ch_state.path_to_root.remove(&key)
                                    {
                                        ch_state.path_digests.remove(&key);
                                        ch_state.conflicting_paths.remove(&key);
                                        if let Some(removed_node) =
                                            ch_state.nodes.remove(&active_root)
                                        {
                                            ch_state.deleted_nodes.insert(
                                                active_root,
                                                (stored_path, change.id, removed_node),
                                            );
                                        }
                                    }
                                } else {
                                    if is_this_tree_conflict
                                        && let Some(div) = ch_state.tree_divergences.remove(&key)
                                    {
                                        let chosen_root =
                                            adopt_node_root.unwrap_or(active_root_before);
                                        for &comp_root in div.competing_roots.values() {
                                            if comp_root != chosen_root {
                                                ch_state.nodes.remove(&comp_root);
                                            }
                                        }
                                        if ch_state.nodes.contains_key(&chosen_root) {
                                            ch_state
                                                .path_to_root
                                                .insert(key.clone(), (path.clone(), chosen_root));
                                        }
                                    }

                                    let active_root = ch_state
                                        .path_to_root
                                        .get(&key)
                                        .map(|(_, r)| *r)
                                        .unwrap_or(node_root);
                                    if let Some(node) = ch_state.nodes.get_mut(&active_root) {
                                        if !is_this_tree_conflict {
                                            node.resolved_conflicts.insert(conflict_id, change.id);
                                        }
                                        if is_this_order_cycle {
                                            // Drop cycle-closing back-edges only when resolving an OrderCycle.
                                            node.edges.retain(|e| {
                                                !e.flags.contains(EdgeFlags::ORDER_CYCLE)
                                            });
                                        }
                                        Self::mark_deleted_spans(
                                            node,
                                            active_root,
                                            &discard_groups,
                                            change.id,
                                        );
                                        node.touching_changes.insert(change.id);
                                        node.modified_unix_ns =
                                            node.modified_unix_ns.max(change.timestamp_unix_ns);
                                    }
                                    touched_paths.insert(key);
                                }
                            }

                            PreparedResolution::KeepBoth => {
                                if let Some(node) = ch_state.nodes.get_mut(&active_root_before) {
                                    node.resolved_conflicts.insert(conflict_id, change.id);
                                    if is_this_order_cycle {
                                        node.edges
                                            .retain(|e| !e.flags.contains(EdgeFlags::ORDER_CYCLE));
                                    }
                                    node.touching_changes.insert(change.id);
                                    node.modified_unix_ns =
                                        node.modified_unix_ns.max(change.timestamp_unix_ns);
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
                                    && let Some(div) = ch_state.tree_divergences.remove(&key)
                                {
                                    for &comp_root in div.competing_roots.values() {
                                        if comp_root != active_root {
                                            ch_state.nodes.remove(&comp_root);
                                        }
                                    }
                                }
                                if let Some(node) = ch_state.nodes.get_mut(&active_root) {
                                    if !is_this_tree_conflict {
                                        node.resolved_conflicts.insert(conflict_id, change.id);
                                    } else if node.kind == NodeKind::Directory {
                                        // Replacing a divergent Directory/ByteStream path with explicit
                                        // bytes converts the resolved node cleanly into a ByteStream.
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
                                    Self::mark_deleted_spans(
                                        node,
                                        left_anchor,
                                        &discard_groups,
                                        change.id,
                                    );
                                    Self::wire_inserted_chain(
                                        node,
                                        left_anchor,
                                        right_anchor,
                                        &chain,
                                        change.id,
                                    );
                                    node.touching_changes.insert(change.id);
                                    node.modified_unix_ns =
                                        node.modified_unix_ns.max(change.timestamp_unix_ns);
                                }
                                touched_paths.insert(key);
                            }
                        }
                    }
                }
            }

            ch_state.applied_changes.insert(change.id);

            // Synchronize conflict edge flags and cached split-invariant digests on all touched nodes.
            for key in &touched_paths {
                if let Some((path, root)) = ch_state.path_to_root.get(key).cloned() {
                    let tree_conflict =
                        self.detect_tree_divergence_conflict(&ch_state, key, &path)?;
                    let extra_tree_conflict = tree_conflict.is_some();
                    let analysis = if let Some(node) = ch_state.nodes.get_mut(&root) {
                        Some(sync_node_conflict_edge_flags_analyzed(
                            self,
                            &self.vertices,
                            &path,
                            node,
                            extra_tree_conflict,
                        )?)
                    } else {
                        None
                    };
                    let has_conflicts = extra_tree_conflict
                        || analysis.as_ref().is_some_and(|a| !a.conflicts.is_empty());
                    if let Some(max_file_size) = max_logical_file_size
                        && let Some(node) = ch_state.nodes.get(&root)
                        && node.kind == NodeKind::ByteStream
                        && let Some(a) = analysis.as_ref()
                    {
                        let materialized_len = checked_vertex_bytes(&a.alive)?;
                        if materialized_len > max_file_size {
                            return Err(PatchError::new(
                                PatchErrorCode::QuotaExceeded,
                                format!(
                                    "materialized stream length ({materialized_len} bytes) exceeds max_logical_file_size quota ({max_file_size} bytes)"
                                ),
                            ));
                        }
                    }
                    if has_conflicts {
                        ch_state.conflicting_paths.insert(key.clone());
                    } else {
                        ch_state.conflicting_paths.remove(key);
                    }
                    if let Some(node) = ch_state.nodes.get(&root) {
                        let div = ch_state.tree_divergences.get(key);
                        let digest = compute_path_content_digest_with(
                            self,
                            &self.vertices,
                            &path,
                            root,
                            node,
                            analysis.as_ref(),
                            div,
                            tree_conflict.as_ref(),
                            &ch_state.nodes,
                        )?;
                        ch_state.path_digests.insert(key.clone(), digest);
                    }
                } else {
                    ch_state.path_digests.remove(key);
                    ch_state.conflicting_paths.remove(key);
                }
            }

            let head_state = self.compute_channel_head_state(&ch_state)?;
            ch_info.head_state = head_state;

            let all_conflicts = self.channel_conflicts_for_state(&ch_state, None)?;
            let new_conflicts: Vec<ConflictRecord> = all_conflicts
                .into_iter()
                .filter(|c| !prior_conflict_ids.contains(&c.conflict_id))
                .collect();

            self.channels.insert(
                target_channel,
                ChannelEntry {
                    info: ch_info,
                    state: Arc::new(ch_state),
                },
            );

            Ok(ApplyOutcome {
                change_id: change.id,
                already_applied: false,
                new_conflicts,
                head_state,
            })
        })();
        if result.is_err() {
            if !previously_registered {
                self.changes.remove(&change.id);
            }
            for anchor in newly_inserted_vertices {
                self.vertices.remove(&anchor);
            }
        }
        result.map(|outcome| (outcome, None))
    }

    fn unapply_change(
        &mut self,
        channel: ChannelId,
        change_id: ChangeId,
    ) -> PatchResult<UnapplyOutcome> {
        let (target, other_ids) = {
            let entry = self.channel_entry(channel)?;
            if entry.info.access == AccessMode::ReadOnly {
                return Err(PatchError::new(
                    PatchErrorCode::ReadOnly,
                    format!("channel {channel} is read-only"),
                ));
            }
            if !entry.state.applied_changes.contains(&change_id) {
                return Err(PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("change {change_id} is not applied on channel {channel}"),
                ));
            }
            let target = self.changes.get(&change_id).cloned().ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    format!("applied change {change_id} missing from change store"),
                )
            })?;
            let others: Vec<ChangeId> = entry
                .state
                .applied_changes
                .iter()
                .copied()
                .filter(|&cid| cid != change_id)
                .collect();
            (target, others)
        };

        // Structural patch-algebra dependency guard (zero mutation on failure).
        for other_id in &other_ids {
            if let Some(other) = self.changes.get(other_id)
                && change_structurally_depends_on(other, change_id)
            {
                return Err(PatchError::new(
                    PatchErrorCode::Conflict,
                    format!(
                        "cannot unapply change {change_id}: change {other_id} structurally depends on it"
                    ),
                ));
            }
        }

        let target_entry = self.channels.get(&channel).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::NotFound,
                format!("channel {channel} not found"),
            )
        })?;
        let cur_state = target_entry.state.as_ref();

        // Pre-mutation reversible-history safety guards (D02-12, D02-13, D02-16):
        // Reject inverses that would overwrite later namespace changes, leave
        // reverted bytes in an archived deleted node, or unapply a destructive
        // tree resolution without retained competing nodes.
        for op in target.ops.iter().rev() {
            match op {
                PatchOp::Splice { node_root, .. } => {
                    if cur_state.deleted_nodes.contains_key(node_root)
                        || !cur_state.nodes.contains_key(node_root)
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
                    if let Some((del_path, deleter, _)) = cur_state.deleted_nodes.get(node_root)
                        && *deleter == change_id
                    {
                        let del_key = encode_byte_path(del_path);
                        if cur_state
                            .path_to_root
                            .get(&del_key)
                            .is_some_and(|(_, existing_root)| existing_root != node_root)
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
                    if cur_state.deleted_nodes.contains_key(node_root) {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: moved node was subsequently deleted"
                            ),
                        ));
                    }
                    let from_key = encode_byte_path(from_path);
                    let to_key = encode_byte_path(to_path);
                    let cur_loc = cur_state
                        .path_to_root
                        .iter()
                        .find(|(_, (_, r))| r == node_root)
                        .map(|(k, (p, _))| (k.clone(), p.clone()));
                    let Some((cur_key, cur_path)) = cur_loc else {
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
                    if cur_state
                        .path_to_root
                        .get(&from_key)
                        .is_some_and(|(_, existing_root)| existing_root != node_root)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::Conflict,
                            format!(
                                "cannot unapply move in {change_id}: original source path is now occupied by a later change"
                            ),
                        ));
                    }
                    if cur_state
                        .nodes
                        .get(node_root)
                        .is_some_and(|n| n.kind == NodeKind::Directory)
                    {
                        let descendants = collect_dir_descendants(cur_state, &cur_key, &cur_path);
                        for (_, desc_path, desc_root) in descendants {
                            let orig_desc_path =
                                rebase_byte_path(&desc_path, &cur_path, from_path)?;
                            let orig_desc_key = encode_byte_path(&orig_desc_path);
                            if cur_state
                                .path_to_root
                                .get(&orig_desc_key)
                                .is_some_and(|(_, existing_root)| *existing_root != desc_root)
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
                    let is_tree_res =
                        cur_state.resolved_tree_conflicts.get(conflict_id) == Some(&change_id);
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
                        if let Some((del_path, deleter, _)) = cur_state.deleted_nodes.get(node_root)
                            && *deleter == change_id
                        {
                            let del_key = encode_byte_path(del_path);
                            if cur_state
                                .path_to_root
                                .get(&del_key)
                                .is_some_and(|(_, existing_root)| existing_root != node_root)
                            {
                                return Err(PatchError::new(
                                    PatchErrorCode::Conflict,
                                    format!(
                                        "cannot unapply delete conflict resolution {change_id}: path is now occupied"
                                    ),
                                ));
                            }
                        }
                    } else if cur_state.deleted_nodes.contains_key(node_root) {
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

        let mut ch_info = target_entry.info.clone();
        let mut ch_state: ChannelState = target_entry.state.as_ref().clone();
        let mut touched_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut reverted_paths: Vec<BytePath> = Vec::new();

        for op in target.ops.iter().rev() {
            match op {
                PatchOp::Splice {
                    path, node_root, ..
                } => {
                    if let Some(node) = ch_state.nodes.get_mut(node_root) {
                        node.edges.retain(|e| e.introduced_by != change_id);
                        node.touching_changes.remove(&change_id);
                    }
                    let mut found_owner = false;
                    for (k, (_, r)) in &ch_state.path_to_root {
                        if r == node_root {
                            touched_paths.insert(k.clone());
                            found_owner = true;
                        }
                    }
                    for (k, div) in &ch_state.tree_divergences {
                        if div.competing_roots.values().any(|r| r == node_root) {
                            touched_paths.insert(k.clone());
                            found_owner = true;
                        }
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
                    ch_state.nodes.remove(node_root);
                    let mut promoted = None;
                    let mut remove_div = false;
                    if let Some(div) = ch_state.tree_divergences.get_mut(&key) {
                        div.competing_roots.remove(&node_root.change_id);
                        if div.competing_roots.len() == 1 {
                            promoted = div.competing_roots.values().next().copied();
                        } else if let Some((_, &winner)) = div.competing_roots.iter().next() {
                            promoted = Some(winner);
                        }
                        if !div.is_active() {
                            remove_div = true;
                        }
                    }
                    if remove_div {
                        ch_state.tree_divergences.remove(&key);
                    }
                    if let Some(winner) = promoted {
                        ch_state
                            .path_to_root
                            .insert(key.clone(), (path.clone(), winner));
                        touched_paths.insert(key);
                    } else if ch_state
                        .path_to_root
                        .get(&key)
                        .is_some_and(|(_, r)| r == node_root)
                    {
                        ch_state.path_to_root.remove(&key);
                        ch_state.path_digests.remove(&key);
                        ch_state.conflicting_paths.remove(&key);
                    }
                    reverted_paths.push(path.clone());
                }
                PatchOp::DeletePath { path, node_root } => {
                    let key = encode_byte_path(path);
                    let resurrected = ch_state
                        .deleted_nodes
                        .get(node_root)
                        .is_some_and(|(_, deleter, _)| *deleter == change_id);
                    if resurrected
                        && let Some((del_path, _, node)) = ch_state.deleted_nodes.remove(node_root)
                    {
                        let del_key = encode_byte_path(&del_path);
                        ch_state.nodes.insert(*node_root, node);
                        ch_state
                            .path_to_root
                            .insert(del_key.clone(), (del_path.clone(), *node_root));
                        touched_paths.insert(del_key);
                        reverted_paths.push(del_path);
                    } else {
                        let mut remove_div = false;
                        if let Some(div) = ch_state.tree_divergences.get_mut(&key) {
                            div.concurrent_deletes.remove(&change_id);
                            if !div.is_active() {
                                remove_div = true;
                            }
                            touched_paths.insert(key.clone());
                        }
                        if remove_div {
                            ch_state.tree_divergences.remove(&key);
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
                    let is_dir = ch_state
                        .nodes
                        .get(node_root)
                        .is_some_and(|n| n.kind == NodeKind::Directory);
                    let cur_loc = ch_state
                        .path_to_root
                        .iter()
                        .find(|(_, (_, r))| r == node_root)
                        .map(|(k, (p, _))| (k.clone(), p.clone()));
                    if let Some((cur_key, cur_path)) = cur_loc {
                        let descendants = if is_dir {
                            collect_dir_descendants(&ch_state, &cur_key, &cur_path)
                        } else {
                            Vec::new()
                        };
                        let carried = detach_node_from_path(
                            &mut ch_state,
                            &cur_key,
                            *node_root,
                            &mut touched_paths,
                        );
                        if let Some(node) = ch_state.nodes.get_mut(node_root) {
                            node.edges.retain(|e| e.introduced_by != change_id);
                            node.touching_changes.remove(&change_id);
                        }
                        place_node_at_path(&mut ch_state, &from_key, from_path, *node_root)?;
                        if !carried.is_empty() {
                            ch_state
                                .tree_divergences
                                .entry(from_key.clone())
                                .or_default()
                                .concurrent_deletes
                                .extend(carried);
                        }
                        for (desc_key, desc_path, desc_root) in descendants {
                            let orig_desc_path =
                                rebase_byte_path(&desc_path, &cur_path, from_path)?;
                            let orig_desc_key = encode_byte_path(&orig_desc_path);
                            let desc_carried = detach_node_from_path(
                                &mut ch_state,
                                &desc_key,
                                desc_root,
                                &mut touched_paths,
                            );
                            if let Some(dn) = ch_state.nodes.get_mut(&desc_root) {
                                dn.touching_changes.remove(&change_id);
                            }
                            place_node_at_path(
                                &mut ch_state,
                                &orig_desc_key,
                                &orig_desc_path,
                                desc_root,
                            )?;
                            if !desc_carried.is_empty() {
                                ch_state
                                    .tree_divergences
                                    .entry(orig_desc_key.clone())
                                    .or_default()
                                    .concurrent_deletes
                                    .extend(desc_carried);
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
                    ch_state
                        .resolved_tree_conflicts
                        .retain(|_, &mut v| v != change_id);
                    if matches!(
                        action,
                        ConflictResolutionAction::KeepSide {
                            delete_path: true,
                            ..
                        }
                    ) && ch_state
                        .deleted_nodes
                        .get(node_root)
                        .is_some_and(|(_, deleter, _)| *deleter == change_id)
                        && let Some((del_path, _, node)) = ch_state.deleted_nodes.remove(node_root)
                    {
                        let del_key = encode_byte_path(&del_path);
                        ch_state.nodes.insert(*node_root, node);
                        ch_state
                            .path_to_root
                            .insert(del_key.clone(), (del_path, *node_root));
                        touched_paths.insert(del_key);
                    }
                    if let Some(node) = ch_state.nodes.get_mut(node_root) {
                        node.edges.retain(|e| e.introduced_by != change_id);
                        node.resolved_conflicts.retain(|_, &mut v| v != change_id);
                        node.touching_changes.remove(&change_id);
                    }
                    touched_paths.insert(key);
                    reverted_paths.push(path.clone());
                }
            }
        }

        ch_state.applied_changes.remove(&change_id);

        for key in &touched_paths {
            if let Some((path, root)) = ch_state.path_to_root.get(key).cloned() {
                let tree_conflict = self.detect_tree_divergence_conflict(&ch_state, key, &path)?;
                let extra_tree_conflict = tree_conflict.is_some();
                let analysis = if let Some(node) = ch_state.nodes.get_mut(&root) {
                    Some(sync_node_conflict_edge_flags_analyzed(
                        self,
                        &self.vertices,
                        &path,
                        node,
                        extra_tree_conflict,
                    )?)
                } else {
                    None
                };
                let has_conflicts = extra_tree_conflict
                    || analysis.as_ref().is_some_and(|a| !a.conflicts.is_empty());
                if has_conflicts {
                    ch_state.conflicting_paths.insert(key.clone());
                } else {
                    ch_state.conflicting_paths.remove(key);
                }
                if let Some(node) = ch_state.nodes.get(&root) {
                    let div = ch_state.tree_divergences.get(key);
                    let digest = compute_path_content_digest_with(
                        self,
                        &self.vertices,
                        &path,
                        root,
                        node,
                        analysis.as_ref(),
                        div,
                        tree_conflict.as_ref(),
                        &ch_state.nodes,
                    )?;
                    ch_state.path_digests.insert(key.clone(), digest);
                }
            } else {
                ch_state.path_digests.remove(key);
                ch_state.conflicting_paths.remove(key);
            }
        }

        let head_state = self.compute_channel_head_state(&ch_state)?;
        ch_info.head_state = head_state;
        self.channels.insert(
            channel,
            ChannelEntry {
                info: ch_info,
                state: Arc::new(ch_state),
            },
        );
        let unapplied_patch_uuid = *self
            .change_uuids
            .entry(change_id)
            .or_insert_with(Uuid::now_v7);
        reverted_paths.sort_by_key(encode_byte_path);
        reverted_paths.dedup();
        Ok(UnapplyOutcome {
            change_id,
            reverted_paths,
            head_state,
            unapplied_patch_uuid,
        })
    }

    fn list_conflicts(
        &self,
        channel: ChannelId,
        path_prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<ConflictRecord>> {
        let ch = self.channel_ref(channel)?;
        self.channel_conflicts_for_state(ch, path_prefix)
    }

    fn diff_channels(
        &self,
        base: ChannelId,
        branch: ChannelId,
    ) -> PatchResult<Vec<ChannelDiffEntry>> {
        let base_entry = self.channel_entry(base)?;
        let branch_entry = self.channel_entry(branch)?;
        if Arc::ptr_eq(&base_entry.state, &branch_entry.state) {
            return Ok(Vec::new());
        }
        let base_ch = base_entry.state.as_ref();
        let branch_ch = branch_entry.state.as_ref();

        let mut all_keys: BTreeSet<&Vec<u8>> = BTreeSet::new();
        for k in base_ch.path_to_root.keys() {
            all_keys.insert(k);
        }
        for k in branch_ch.path_to_root.keys() {
            all_keys.insert(k);
        }

        let mut entries = Vec::new();
        for key in all_keys {
            let base_entry = base_ch.path_to_root.get(key);
            let branch_entry = branch_ch.path_to_root.get(key);

            match (base_entry, branch_entry) {
                (None, Some((path, branch_root))) => {
                    let node = branch_ch.nodes.get(branch_root).ok_or_else(|| {
                        PatchError::new(PatchErrorCode::Corrupt, "missing branch node in diff")
                    })?;
                    let bytes =
                        checked_vertex_bytes(&node.linearize_alive_vertices(&self.vertices)?)?;
                    entries.push(ChannelDiffEntry {
                        path: path.clone(),
                        kind: ChannelDiffKind::Added,
                        base_change: None,
                        branch_change: Some(node.deterministic_latest_change()),
                        base_bytes: None,
                        branch_bytes: Some(bytes),
                    });
                }
                (Some((path, base_root)), None) => {
                    let node = base_ch.nodes.get(base_root).ok_or_else(|| {
                        PatchError::new(PatchErrorCode::Corrupt, "missing base node in diff")
                    })?;
                    let bytes =
                        checked_vertex_bytes(&node.linearize_alive_vertices(&self.vertices)?)?;
                    entries.push(ChannelDiffEntry {
                        path: path.clone(),
                        kind: ChannelDiffKind::Deleted,
                        base_change: Some(node.deterministic_latest_change()),
                        branch_change: None,
                        base_bytes: Some(bytes),
                        branch_bytes: None,
                    });
                }
                (Some((path, base_root)), Some((_, branch_root))) => {
                    let base_digest = match base_ch.path_digests.get(key) {
                        Some(&d) => d,
                        None => self.node_content_digest(base_ch, key, path, *base_root)?,
                    };
                    let branch_digest = match branch_ch.path_digests.get(key) {
                        Some(&d) => d,
                        None => self.node_content_digest(branch_ch, key, path, *branch_root)?,
                    };
                    if base_digest != branch_digest {
                        let base_node = base_ch.nodes.get(base_root).ok_or_else(|| {
                            PatchError::new(PatchErrorCode::Corrupt, "missing base node in diff")
                        })?;
                        let branch_node = branch_ch.nodes.get(branch_root).ok_or_else(|| {
                            PatchError::new(PatchErrorCode::Corrupt, "missing branch node in diff")
                        })?;
                        let base_bytes = checked_vertex_bytes(
                            &base_node.linearize_alive_vertices(&self.vertices)?,
                        )?;
                        let branch_bytes = checked_vertex_bytes(
                            &branch_node.linearize_alive_vertices(&self.vertices)?,
                        )?;
                        entries.push(ChannelDiffEntry {
                            path: path.clone(),
                            kind: ChannelDiffKind::Modified,
                            base_change: Some(base_node.deterministic_latest_change()),
                            branch_change: Some(branch_node.deterministic_latest_change()),
                            base_bytes: Some(base_bytes),
                            branch_bytes: Some(branch_bytes),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        Ok(entries)
    }

    fn referenced_chunk_hashes(&self) -> PatchResult<BTreeSet<ChunkHash>> {
        let mut live = BTreeSet::new();
        let mut applied_changes = BTreeSet::<ChangeId>::new();
        for ch_entry in self.channels.values() {
            let st = ch_entry.state.as_ref();
            applied_changes.extend(st.applied_changes.iter().copied());
            // Protect ALL vertices referenced by ANY edge (ALIVE, DELETED, CONFLICT,
            // ZOMBIE, etc.) of active & competing TreeDivergence nodes so unapply
            // can always restore overwritten spans byte-for-byte (D02-04).
            for node in st.nodes.values() {
                for edge in &node.edges {
                    for anchor in [edge.from, edge.to] {
                        if let Some(v) = self.vertices.get(&anchor)
                            && v.chunk.chunk_hash != ChunkHash::ZERO
                        {
                            live.insert(v.chunk.chunk_hash);
                        }
                    }
                }
            }
            // Protect ALL vertices referenced by archived deleted nodes so
            // `unapply_change(delete)` always resurrects byte-exact payloads (D02-04).
            for (_, _, deleted_node) in st.deleted_nodes.values() {
                for edge in &deleted_node.edges {
                    for anchor in [edge.from, edge.to] {
                        if let Some(v) = self.vertices.get(&anchor)
                            && v.chunk.chunk_hash != ChunkHash::ZERO
                        {
                            live.insert(v.chunk.chunk_hash);
                        }
                    }
                }
            }
        }
        // Protect ALL vertices introduced by any change still applied on any channel.
        if !applied_changes.is_empty() {
            for v in self.vertices.values() {
                if v.chunk.chunk_hash != ChunkHash::ZERO
                    && applied_changes.contains(&v.id.change_id)
                {
                    live.insert(v.chunk.chunk_hash);
                }
            }
        }
        for snap in self.snapshots.values() {
            live.extend(snap.pinned_chunks.iter().copied());
        }
        Ok(live)
    }

    fn is_ephemeral_graph(&self) -> bool {
        true
    }

    fn workspace_logical_bytes(&self) -> PatchResult<u64> {
        let mut seen: BTreeSet<(VertexAnchor, Vec<ChangeId>)> = BTreeSet::new();
        let mut total: u64 = 0;
        for ch_entry in self.channels.values() {
            for &(_, root) in ch_entry.state.path_to_root.values() {
                let Some(node) = ch_entry.state.nodes.get(&root) else {
                    continue;
                };
                if node.kind != NodeKind::ByteStream {
                    continue;
                }
                let version_key = (
                    node.node_root,
                    node.touching_changes.iter().copied().collect::<Vec<_>>(),
                );
                if !seen.insert(version_key) {
                    continue;
                }
                let alive = node.linearize_alive_vertices(&self.vertices)?;
                let len = checked_vertex_bytes(&alive)?;
                total = total.checked_add(len).ok_or_else(|| {
                    PatchError::new(
                        PatchErrorCode::Overflow,
                        "workspace logical byte total overflows u64",
                    )
                })?;
            }
        }
        Ok(total)
    }

    fn replaceable_path_bytes(&self, channel: ChannelId, path: &BytePath) -> PatchResult<u64> {
        let ch = self.channel_ref(channel)?;
        let key = encode_byte_path(path);
        let Some(&(_, root)) = ch.path_to_root.get(&key) else {
            return Ok(0);
        };
        let Some(node) = ch.nodes.get(&root) else {
            return Ok(0);
        };
        if node.kind != NodeKind::ByteStream {
            return Ok(0);
        }
        let shared_with_other = self.channels.iter().any(|(&cid, other)| {
            cid != channel
                && other.state.path_to_root.values().any(|&(_, other_root)| {
                    other_root == root
                        && other
                            .state
                            .nodes
                            .get(&other_root)
                            .is_some_and(|on| on.touching_changes == node.touching_changes)
                })
        });
        if shared_with_other {
            return Ok(0);
        }
        let alive = node.linearize_alive_vertices(&self.vertices)?;
        checked_vertex_bytes(&alive)
    }

    fn is_change_applied(&self, channel: ChannelId, change_id: ChangeId) -> PatchResult<bool> {
        Ok(self
            .channel_ref(channel)?
            .applied_changes
            .contains(&change_id))
    }
}

fn collect_dir_descendants(
    ch_state: &ChannelState,
    dir_key: &[u8],
    dir_path: &BytePath,
) -> Vec<(Vec<u8>, BytePath, VertexAnchor)> {
    ch_state
        .path_to_root
        .iter()
        .filter(|(k, (p, _))| k.as_slice() != dir_key && path_matches_prefix(p, dir_path))
        .map(|(k, (p, r))| (k.clone(), p.clone(), *r))
        .collect()
}

fn touch_dir_descendants(
    ch_state: &mut ChannelState,
    dir_key: &[u8],
    dir_path: &BytePath,
    change_id: ChangeId,
    timestamp_unix_ns: i64,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) {
    let descendants = collect_dir_descendants(ch_state, dir_key, dir_path);
    for (desc_key, _, desc_root) in descendants {
        if let Some(desc_node) = ch_state.nodes.get_mut(&desc_root) {
            desc_node.touching_changes.insert(change_id);
            desc_node.modified_unix_ns = desc_node.modified_unix_ns.max(timestamp_unix_ns);
        }
        touched_paths.insert(desc_key);
    }
}

fn relocate_dir_descendants(
    ch_state: &mut ChannelState,
    old_prefix: &BytePath,
    new_prefix: &BytePath,
    descendants: Vec<(Vec<u8>, BytePath, VertexAnchor)>,
    change_id: ChangeId,
    timestamp_unix_ns: i64,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) -> PatchResult<()> {
    for (desc_key, desc_path, desc_root) in descendants {
        let new_desc_path = rebase_byte_path(&desc_path, old_prefix, new_prefix)?;
        let new_desc_key = encode_byte_path(&new_desc_path);
        let desc_deletes = detach_node_from_path(ch_state, &desc_key, desc_root, touched_paths);
        if let Some(desc_node) = ch_state.nodes.get_mut(&desc_root) {
            desc_node.touching_changes.insert(change_id);
            desc_node.modified_unix_ns = desc_node.modified_unix_ns.max(timestamp_unix_ns);
        }
        place_node_at_path(ch_state, &new_desc_key, &new_desc_path, desc_root)?;
        if !desc_deletes.is_empty() {
            ch_state
                .tree_divergences
                .entry(new_desc_key.clone())
                .or_default()
                .concurrent_deletes
                .extend(desc_deletes);
        }
        touched_paths.insert(new_desc_key);
    }
    Ok(())
}

fn place_node_at_path(
    ch_state: &mut ChannelState,
    to_key: &[u8],
    to_path: &BytePath,
    node_root: VertexAnchor,
) -> PatchResult<()> {
    if let Some(&(_, existing_root)) = ch_state.path_to_root.get(to_key) {
        if existing_root != node_root {
            if !ch_state.nodes.contains_key(&existing_root) {
                return Err(PatchError::new(
                    PatchErrorCode::Corrupt,
                    "existing tree_index anchor missing from nodes",
                ));
            }
            let div = ch_state
                .tree_divergences
                .entry(to_key.to_vec())
                .or_default();
            div.competing_roots
                .entry(existing_root.change_id)
                .or_insert(existing_root);
            div.competing_roots.insert(node_root.change_id, node_root);
            if let Some((_, &winner_root)) = div.competing_roots.iter().next() {
                ch_state
                    .path_to_root
                    .insert(to_key.to_vec(), (to_path.clone(), winner_root));
            }
        }
    } else {
        ch_state
            .path_to_root
            .insert(to_key.to_vec(), (to_path.clone(), node_root));
    }
    Ok(())
}

fn detach_node_from_path(
    ch_state: &mut ChannelState,
    from_key: &[u8],
    node_root: VertexAnchor,
    touched_paths: &mut BTreeSet<Vec<u8>>,
) -> BTreeSet<ChangeId> {
    let mut carried_deletes = BTreeSet::new();
    let mut keep_path = false;
    if let Some(div) = ch_state.tree_divergences.get_mut(from_key) {
        div.competing_roots.retain(|_, r| *r != node_root);
        if let Some((_, &surviving_root)) = div.competing_roots.iter().next() {
            if let Some((stored_path, _)) = ch_state.path_to_root.get(from_key).cloned() {
                ch_state
                    .path_to_root
                    .insert(from_key.to_vec(), (stored_path, surviving_root));
                keep_path = true;
                touched_paths.insert(from_key.to_vec());
            }
            if !div.is_active() {
                ch_state.tree_divergences.remove(from_key);
            }
        } else {
            carried_deletes = std::mem::take(&mut div.concurrent_deletes);
            ch_state.tree_divergences.remove(from_key);
        }
    }
    if !keep_path
        && ch_state
            .path_to_root
            .get(from_key)
            .is_some_and(|(_, r)| *r == node_root)
    {
        ch_state.path_to_root.remove(from_key);
        ch_state.path_digests.remove(from_key);
        ch_state.conflicting_paths.remove(from_key);
    }
    carried_deletes
}

pub(crate) fn validate_channel_name_format(name: &str) -> PatchResult<()> {
    if name.is_empty() || name.len() > 256 || name.contains('\0') {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "channel name must be 1..=256 non-NUL bytes",
        ));
    }
    Ok(())
}

pub(crate) fn make_channel_token(id: ChannelId, name: &str, created_unix_ns: i64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"parru-patchfs-channel-token-v1");
    hasher.update(&id.get().to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(&created_unix_ns.to_le_bytes());
    let digest = hasher.finalize();
    format!("ch_{}_{}", id.get(), &digest.to_hex()[..16])
}

pub(crate) fn validate_list_dir_cursor(cursor: &[u8]) -> PatchResult<()> {
    if cursor.contains(&0) || cursor.contains(&b'/') {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "list_dir cursor must not contain NUL or '/'",
        ));
    }
    Ok(())
}

pub(crate) fn change_record_inserted_bytes_on_node(
    rec: &ChangeRecord,
    node_root: VertexAnchor,
) -> bool {
    rec.ops.iter().any(|op| match op {
        PatchOp::CreatePath {
            node_root: nr,
            inserted_vertices,
            ..
        }
        | PatchOp::Splice {
            node_root: nr,
            inserted_vertices,
            ..
        } => *nr == node_root && inserted_vertices.iter().any(|v| !v.id.is_empty()),
        PatchOp::ResolveConflict {
            node_root: nr,
            action:
                ConflictResolutionAction::ReplaceWithVertices {
                    replacement_vertices,
                    ..
                },
            ..
        } => *nr == node_root && replacement_vertices.iter().any(|v| !v.id.is_empty()),
        _ => false,
    })
}

pub(crate) fn wire_inserted_chain(
    node: &mut NodeGraphState,
    left_anchor: VertexAnchor,
    right_anchor: VertexAnchor,
    chain: &[VertexRecord],
    introduced_by: ChangeId,
) {
    if chain.is_empty() {
        return;
    }
    let first = chain[0].id.anchor();
    let last = chain[chain.len() - 1].id.anchor();
    let creates_cycle = node.can_reach(right_anchor, left_anchor);

    node.edges.insert(EdgeRecord {
        node_root: node.node_root,
        from: left_anchor,
        to: first,
        flags: EdgeFlags::ALIVE,
        introduced_by,
    });

    for pair in chain.windows(2) {
        let a = pair[0];
        let b = pair[1];
        let flags = if a.id.change_id == b.id.change_id && a.id.end_off == b.id.start_off {
            EdgeFlags::ALIVE | EdgeFlags::BLOCK
        } else {
            EdgeFlags::ALIVE
        };
        node.edges.insert(EdgeRecord {
            node_root: node.node_root,
            from: a.id.anchor(),
            to: b.id.anchor(),
            flags,
            introduced_by,
        });
    }

    let closing_flags = if creates_cycle {
        EdgeFlags::ALIVE | EdgeFlags::ORDER_CYCLE | EdgeFlags::CONFLICT
    } else {
        EdgeFlags::ALIVE
    };
    node.edges.insert(EdgeRecord {
        node_root: node.node_root,
        from: last,
        to: right_anchor,
        flags: closing_flags,
        introduced_by,
    });
}

pub(crate) fn mark_deleted_spans(
    node: &mut NodeGraphState,
    left_anchor: VertexAnchor,
    span_groups: &[Vec<VertexRecord>],
    introduced_by: ChangeId,
) {
    let mut prev = left_anchor;
    for group in span_groups {
        for (idx, rec) in group.iter().enumerate() {
            let flags = if idx > 0
                || (prev.change_id == rec.id.change_id && prev.start_off < rec.id.start_off)
            {
                EdgeFlags::DELETED | EdgeFlags::BLOCK
            } else {
                EdgeFlags::DELETED
            };
            node.edges.insert(EdgeRecord {
                node_root: node.node_root,
                from: prev,
                to: rec.id.anchor(),
                flags,
                introduced_by,
            });
            prev = rec.id.anchor();
        }
    }
}

pub(crate) struct NodeAnalysis {
    pub(crate) alive: Vec<VertexRecord>,
    pub(crate) conflicts: Vec<ConflictRecord>,
    pub(crate) edge_tags: BTreeMap<VertexAnchor, EdgeFlags>,
}

/// Performs a single topological pass over `node` to produce its linearized alive
/// vertices, deterministic unresolved conflicts, and per-vertex conflict edge flags.
pub(crate) fn analyze_node_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    node: &NodeGraphState,
) -> PatchResult<NodeAnalysis> {
    let deleted = node.deleted_anchors();
    let topo = node.topological_order();

    let mut alive = Vec::with_capacity(topo.len());
    let mut alive_by_change: BTreeMap<ChangeId, Vec<VertexRecord>> = BTreeMap::new();
    let mut byte_offsets: HashMap<VertexAnchor, u64> = HashMap::with_capacity(topo.len());
    let mut running_off = 0u64;

    for &anchor in &topo {
        byte_offsets.insert(anchor, running_off);
        if anchor == node.node_root || anchor == node.node_end || deleted.contains(&anchor) {
            continue;
        }
        let rec = vertices.get(&anchor).copied().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Corrupt,
                format!(
                    "missing vertex record for anchor ({}, {})",
                    anchor.change_id, anchor.start_off
                ),
            )
        })?;
        if !rec.id.is_empty() {
            running_off = running_off.saturating_add(rec.id.len());
            alive.push(rec);
            alive_by_change
                .entry(rec.id.change_id)
                .or_default()
                .push(rec);
        }
    }

    // Single pass over `node.edges` to gather deleters and order-cycle edges.
    let mut deleters_of: BTreeMap<VertexAnchor, BTreeSet<ChangeId>> = BTreeMap::new();
    let mut cycle_edges: Vec<EdgeRecord> = Vec::new();
    for &edge in &node.edges {
        if edge.flags.contains(EdgeFlags::DELETED) {
            deleters_of
                .entry(edge.to)
                .or_default()
                .insert(edge.introduced_by);
        }
        if edge.flags.contains(EdgeFlags::ORDER_CYCLE) {
            cycle_edges.push(edge);
        }
    }

    // Fast path: when there are no cycle edges, no deletions, and at most one
    // non-creator change contributing alive bytes, zero conflicts are possible.
    let non_creator_alive_changes = alive_by_change
        .keys()
        .filter(|&&cid| cid != node.node_root.change_id)
        .count();
    if cycle_edges.is_empty() && deleters_of.is_empty() && non_creator_alive_changes <= 1 {
        return Ok(NodeAnalysis {
            alive,
            conflicts: Vec::new(),
            edge_tags: BTreeMap::new(),
        });
    }

    let mut conflicts: Vec<ConflictRecord> = Vec::new();
    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    let mut covered_pairs: BTreeSet<(ChangeId, ChangeId)> = BTreeSet::new();
    let mut edge_tags: BTreeMap<VertexAnchor, EdgeFlags> = BTreeMap::new();

    // 1. Order-cycle edges.
    if !cycle_edges.is_empty() {
        cycle_edges.sort_by_key(|ce| (ce.to, ce.introduced_by));
        let mut side_changes: BTreeSet<ChangeId> = BTreeSet::new();
        for ce in &cycle_edges {
            side_changes.insert(ce.introduced_by);
            side_changes.insert(ce.from.change_id);
            side_changes.insert(ce.to.change_id);
        }
        let side_list: Vec<ChangeId> = side_changes.into_iter().collect();
        let cid = compute_conflict_id(
            node.node_root,
            ConflictKind::OrderCycle,
            &side_list,
            cycle_edges[0].to,
        );
        if !node.resolved_conflicts.contains_key(&cid) && seen_ids.insert(cid) {
            let mut sides = Vec::new();
            for &ch_id in &side_list {
                sides.push(build_conflict_side(
                    ch_id,
                    alive_by_change.get(&ch_id),
                    VertexId::zero_len(node.node_root),
                )?);
            }
            let byte_offset = byte_offsets.get(&cycle_edges[0].to).copied().unwrap_or(0);
            for ce in &cycle_edges {
                *edge_tags.entry(ce.to).or_insert(EdgeFlags::EMPTY) |=
                    EdgeFlags::ORDER_CYCLE | EdgeFlags::CONFLICT;
            }
            conflicts.push(ConflictRecord {
                conflict_id: cid,
                path: path.clone(),
                node_root: node.node_root,
                kind: ConflictKind::OrderCycle,
                byte_offset,
                sides,
            });
        }
    }

    // 2. Concurrent overlapping deletions / replacements / zombie replacements.
    let mut overlap_pairs: BTreeMap<(ChangeId, ChangeId), Vec<VertexRecord>> = BTreeMap::new();
    for (&anchor, deleters) in &deleters_of {
        if deleters.len() < 2 {
            continue;
        }
        let Some(&rec) = vertices.get(&anchor) else {
            continue;
        };
        let list: Vec<ChangeId> = deleters.iter().copied().collect();
        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                let a = list[i];
                let b = list[j];
                if lookup.are_concurrent(a, b)? {
                    overlap_pairs.entry((a, b)).or_default().push(rec);
                }
            }
        }
    }

    for ((a, b), mut overlapped) in overlap_pairs {
        overlapped.sort_by_key(|v| v.id.anchor());
        let a_alive = alive_by_change.get(&a);
        let b_alive = alive_by_change.get(&b);
        let a_originally_inserted = lookup.change_inserted_bytes_on_node(a, node.node_root)?;
        let b_originally_inserted = lookup.change_inserted_bytes_on_node(b, node.node_root)?;

        if !a_originally_inserted && !b_originally_inserted {
            continue;
        }

        let kind = if a_originally_inserted && b_originally_inserted {
            ConflictKind::ConcurrentEdit
        } else {
            ConflictKind::ZombieResurrection
        };
        let pair_key = if a < b { (a, b) } else { (b, a) };
        covered_pairs.insert(pair_key);
        let locus_anchor = overlapped[0].id.anchor();
        let cid = compute_conflict_id(node.node_root, kind, &[a, b], locus_anchor);
        if node.resolved_conflicts.contains_key(&cid) || !seen_ids.insert(cid) {
            continue;
        }

        let fallback_span = overlapped[0].id;
        let side_a = build_conflict_side(a, a_alive, fallback_span)?;
        let side_b = build_conflict_side(b, b_alive, fallback_span)?;
        let byte_offset = [
            byte_offsets.get(&locus_anchor).copied(),
            a_alive
                .and_then(|v| v.first())
                .and_then(|v| byte_offsets.get(&v.id.anchor()).copied()),
            b_alive
                .and_then(|v| v.first())
                .and_then(|v| byte_offsets.get(&v.id.anchor()).copied()),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(0);

        let tag = match kind {
            ConflictKind::ZombieResurrection => EdgeFlags::ZOMBIE | EdgeFlags::CONFLICT,
            _ => EdgeFlags::CONFLICT,
        };
        for rec in a_alive.into_iter().flatten() {
            *edge_tags.entry(rec.id.anchor()).or_insert(EdgeFlags::EMPTY) |= tag;
        }
        for rec in b_alive.into_iter().flatten() {
            *edge_tags.entry(rec.id.anchor()).or_insert(EdgeFlags::EMPTY) |= tag;
        }
        for rec in &overlapped {
            *edge_tags.entry(rec.id.anchor()).or_insert(EdgeFlags::EMPTY) |= tag;
        }

        conflicts.push(ConflictRecord {
            conflict_id: cid,
            path: path.clone(),
            node_root: node.node_root,
            kind,
            byte_offset,
            sides: vec![side_a, side_b],
        });
    }

    // 3. Classic zombie insertion & 4. Same-locus concurrent insertions.
    // Index incoming boundary edges for each non-creator change's first anchor
    // in a SINGLE O(E) scan instead of rescanning `node.edges` per change.
    let mut first_anchors: HashMap<(VertexAnchor, ChangeId), Vec<VertexAnchor>> = HashMap::new();
    let mut last_anchors: HashMap<(VertexAnchor, ChangeId), Vec<VertexAnchor>> = HashMap::new();
    for (&change_id, verts) in &alive_by_change {
        if change_id == node.node_root.change_id || verts.is_empty() {
            continue;
        }
        first_anchors.insert((verts[0].id.anchor(), change_id), Vec::new());
        last_anchors.insert((verts[verts.len() - 1].id.anchor(), change_id), Vec::new());
    }
    if !first_anchors.is_empty() {
        for edge in &node.edges {
            if !edge.flags.contains(EdgeFlags::ALIVE) {
                continue;
            }
            if edge.from.change_id != edge.introduced_by
                && let Some(preds) = first_anchors.get_mut(&(edge.to, edge.introduced_by))
            {
                preds.push(edge.from);
            }
            if edge.to.change_id != edge.introduced_by
                && let Some(succs) = last_anchors.get_mut(&(edge.from, edge.introduced_by))
            {
                succs.push(edge.to);
            }
        }
    }

    type LocusChainMap = BTreeMap<(VertexAnchor, VertexAnchor), Vec<(ChangeId, Vec<VertexRecord>)>>;
    let mut locus_chains: LocusChainMap = BTreeMap::new();

    for (&change_id, verts) in &alive_by_change {
        if change_id == node.node_root.change_id || verts.is_empty() {
            continue;
        }
        let first = verts[0].id.anchor();
        let last = verts[verts.len() - 1].id.anchor();
        let preds = first_anchors
            .get(&(first, change_id))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let succs = last_anchors
            .get(&(last, change_id))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        for &pred in preds {
            for &succ in succs {
                if let (Some(pred_dels), Some(succ_dels)) =
                    (deleters_of.get(&pred), deleters_of.get(&succ))
                {
                    for &deleter in pred_dels.intersection(succ_dels) {
                        if lookup.are_concurrent(deleter, change_id)? {
                            let mut pair = [deleter, change_id];
                            pair.sort();
                            if !covered_pairs.insert((pair[0], pair[1])) {
                                continue;
                            }
                            let cid = compute_conflict_id(
                                node.node_root,
                                ConflictKind::ZombieResurrection,
                                &pair,
                                first,
                            );
                            if !node.resolved_conflicts.contains_key(&cid) && seen_ids.insert(cid) {
                                let del_span = vertices
                                    .get(&pred)
                                    .map(|r| r.id)
                                    .unwrap_or_else(|| VertexId::zero_len(pred));
                                let mut sides = vec![
                                    build_conflict_side(
                                        deleter,
                                        alive_by_change.get(&deleter),
                                        del_span,
                                    )?,
                                    build_conflict_side(change_id, Some(verts), verts[0].id)?,
                                ];
                                sides.sort_by_key(|s| s.change_id);
                                let byte_offset = byte_offsets.get(&first).copied().unwrap_or(0);
                                for rec in verts {
                                    *edge_tags
                                        .entry(rec.id.anchor())
                                        .or_insert(EdgeFlags::EMPTY) |=
                                        EdgeFlags::ZOMBIE | EdgeFlags::CONFLICT;
                                }
                                conflicts.push(ConflictRecord {
                                    conflict_id: cid,
                                    path: path.clone(),
                                    node_root: node.node_root,
                                    kind: ConflictKind::ZombieResurrection,
                                    byte_offset,
                                    sides,
                                });
                            }
                        }
                    }
                }

                locus_chains
                    .entry((pred, succ))
                    .or_default()
                    .push((change_id, verts.clone()));
            }
        }
    }

    for ((pred, _succ), mut chains) in locus_chains {
        if chains.len() < 2 {
            continue;
        }
        chains.sort_by_key(|(cid, _)| *cid);
        chains.dedup_by_key(|(cid, _)| *cid);

        let mut concurrent_group: Vec<(ChangeId, Vec<VertexRecord>)> = Vec::new();
        for i in 0..chains.len() {
            let mut is_conc = false;
            for j in 0..chains.len() {
                if i != j && lookup.are_concurrent(chains[i].0, chains[j].0)? {
                    let pair_key = if chains[i].0 < chains[j].0 {
                        (chains[i].0, chains[j].0)
                    } else {
                        (chains[j].0, chains[i].0)
                    };
                    if !covered_pairs.contains(&pair_key) {
                        is_conc = true;
                        break;
                    }
                }
            }
            if is_conc {
                concurrent_group.push(chains[i].clone());
            }
        }
        if concurrent_group.len() < 2 {
            continue;
        }

        let change_ids: Vec<ChangeId> = concurrent_group.iter().map(|(c, _)| *c).collect();
        let pred_boundary_off = vertices
            .get(&pred)
            .map(|r| r.id.end_off)
            .unwrap_or(pred.start_off);
        let split_invariant_locus = VertexAnchor::new(pred.change_id, pred_boundary_off);
        let cid = compute_conflict_id(
            node.node_root,
            ConflictKind::ConcurrentEdit,
            &change_ids,
            split_invariant_locus,
        );
        if node.resolved_conflicts.contains_key(&cid) || !seen_ids.insert(cid) {
            continue;
        }

        let mut sides = Vec::with_capacity(concurrent_group.len());
        let mut min_off = u64::MAX;
        for (ch_id, verts) in &concurrent_group {
            if let Some(first) = verts.first() {
                min_off = min_off.min(byte_offsets.get(&first.id.anchor()).copied().unwrap_or(0));
            }
            for rec in verts {
                *edge_tags.entry(rec.id.anchor()).or_insert(EdgeFlags::EMPTY) |=
                    EdgeFlags::CONFLICT;
            }
            sides.push(build_conflict_side(
                *ch_id,
                Some(verts),
                VertexId::zero_len(node.node_root),
            )?);
        }
        sides.sort_by_key(|s| s.change_id);
        conflicts.push(ConflictRecord {
            conflict_id: cid,
            path: path.clone(),
            node_root: node.node_root,
            kind: ConflictKind::ConcurrentEdit,
            byte_offset: if min_off == u64::MAX { 0 } else { min_off },
            sides,
        });
    }

    conflicts.sort_by(|a, b| {
        a.byte_offset
            .cmp(&b.byte_offset)
            .then_with(|| a.conflict_id.cmp(&b.conflict_id))
    });
    Ok(NodeAnalysis {
        alive,
        conflicts,
        edge_tags,
    })
}

pub(crate) fn detect_node_conflicts_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    node: &NodeGraphState,
) -> PatchResult<(Vec<ConflictRecord>, BTreeMap<VertexAnchor, EdgeFlags>)> {
    let analysis = analyze_node_with(lookup, vertices, path, node)?;
    Ok((analysis.conflicts, analysis.edge_tags))
}

pub(crate) fn sync_node_conflict_edge_flags_analyzed<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    node: &mut NodeGraphState,
    extra_tree_conflict: bool,
) -> PatchResult<NodeAnalysis> {
    let analysis = analyze_node_with(lookup, vertices, path, node)?;
    let clear_mask = EdgeFlags::CONFLICT | EdgeFlags::ZOMBIE;

    // Only mutate edges whose flags actually change — avoids rebuilding the entire
    // `BTreeSet<EdgeRecord>` on clean non-conflicting multi-thousand-vertex files.
    let mut updates: Vec<(EdgeRecord, EdgeRecord)> = Vec::new();
    for &edge in &node.edges {
        let mut flags = edge.flags.difference(clear_mask);
        if let Some(&tag) = analysis.edge_tags.get(&edge.to) {
            flags |= tag;
        }
        if extra_tree_conflict && edge.from == node.node_root {
            flags |= EdgeFlags::CONFLICT;
        }
        if flags != edge.flags {
            updates.push((edge, EdgeRecord { flags, ..edge }));
        }
    }
    for (old_edge, new_edge) in updates {
        node.edges.remove(&old_edge);
        node.edges.insert(new_edge);
    }
    Ok(analysis)
}

#[allow(dead_code)]
pub(crate) fn sync_node_conflict_edge_flags_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    node: &mut NodeGraphState,
    extra_tree_conflict: bool,
) -> PatchResult<Vec<ConflictRecord>> {
    Ok(
        sync_node_conflict_edge_flags_analyzed(lookup, vertices, path, node, extra_tree_conflict)?
            .conflicts,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn detect_tree_divergence_conflict_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    active_root: VertexAnchor,
    active_node: Option<&NodeGraphState>,
    div: &TreeDivergenceState,
    resolved_tree_conflicts: &BTreeMap<u64, ChangeId>,
    nodes: &BTreeMap<VertexAnchor, NodeGraphState>,
) -> PatchResult<Option<ConflictRecord>> {
    if !div.is_active() {
        return Ok(None);
    }

    let mut side_ids: BTreeSet<ChangeId> = BTreeSet::new();
    for &cid in div.competing_roots.keys() {
        side_ids.insert(cid);
    }
    for &cid in &div.concurrent_deletes {
        side_ids.insert(cid);
    }
    if let Some(active_node) = active_node {
        for &cid in &active_node.touching_changes {
            for &del in &div.concurrent_deletes {
                if lookup.are_concurrent(del, cid)? {
                    side_ids.insert(cid);
                    break;
                }
            }
        }
    }

    let side_list: Vec<ChangeId> = side_ids.into_iter().collect();
    let conflict_id = compute_conflict_id(
        active_root,
        ConflictKind::TreeDivergence,
        &side_list,
        active_root,
    );
    if resolved_tree_conflicts.contains_key(&conflict_id) {
        return Ok(None);
    }

    let mut sides = Vec::with_capacity(side_list.len());
    for &cid in &side_list {
        if let Some(&comp_root) = div.competing_roots.get(&cid) {
            let comp_node = nodes.get(&comp_root).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Corrupt,
                    "competing TreeDivergence root missing from channel nodes",
                )
            })?;
            let alive = comp_node.linearize_alive_vertices(vertices)?;
            sides.push(build_conflict_side(
                cid,
                Some(&alive),
                VertexId::zero_len(comp_node.node_root),
            )?);
        } else if div.concurrent_deletes.contains(&cid) {
            sides.push(ConflictSide {
                change_id: cid,
                vertex: VertexId::zero_len(active_root),
                vertices: Vec::new(),
                preview_bytes: Vec::new(),
                total_bytes: 0,
            });
        } else if let Some(active_node) = active_node {
            let alive = active_node.linearize_alive_vertices(vertices)?;
            sides.push(build_conflict_side(
                cid,
                Some(&alive),
                VertexId::zero_len(active_root),
            )?);
        }
    }
    sides.sort_by_key(|s| s.change_id);

    Ok(Some(ConflictRecord {
        conflict_id,
        path: path.clone(),
        node_root: active_root,
        kind: ConflictKind::TreeDivergence,
        byte_offset: 0,
        sides,
    }))
}

pub(crate) fn hash_node_state_from_analysis(
    hasher: &mut blake3::Hasher,
    kind: NodeKind,
    node_root: VertexAnchor,
    alive: &[VertexRecord],
    conflicts: &[ConflictRecord],
) {
    hasher.update(&[kind as u8]);
    hasher.update(node_root.change_id.as_bytes());
    hasher.update(&node_root.start_off.to_le_bytes());
    let coalesced = coalesce_contiguous_vertices(alive);
    hasher.update(&(coalesced.len() as u64).to_le_bytes());
    for v in coalesced {
        hasher.update(v.id.change_id.as_bytes());
        hasher.update(&v.id.start_off.to_le_bytes());
        hasher.update(&v.id.end_off.to_le_bytes());
        hasher.update(v.chunk.chunk_hash.as_bytes());
        hasher.update(&v.chunk.chunk_off.to_le_bytes());
        hasher.update(&v.chunk.len.to_le_bytes());
    }
    hasher.update(&(conflicts.len() as u64).to_le_bytes());
    for c in conflicts {
        hasher.update(&c.conflict_id.to_le_bytes());
    }
}

pub(crate) fn hash_node_state_split_invariant_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    hasher: &mut blake3::Hasher,
    path: &BytePath,
    node: &NodeGraphState,
) -> PatchResult<()> {
    let analysis = analyze_node_with(lookup, vertices, path, node)?;
    hash_node_state_from_analysis(
        hasher,
        node.kind,
        node.node_root,
        &analysis.alive,
        &analysis.conflicts,
    );
    Ok(())
}

/// Computes the deterministic, split-invariant 32-byte Merkle content digest
/// shared identically by `InMemoryPatchGraph` and `DuckDbPatchGraph` for both
/// `diff_channels` and `head_state` computation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_path_content_digest_with<L: GraphAncestryLookup>(
    lookup: &L,
    vertices: &BTreeMap<VertexAnchor, VertexRecord>,
    path: &BytePath,
    active_root: VertexAnchor,
    active_node: &NodeGraphState,
    active_analysis: Option<&NodeAnalysis>,
    div: Option<&TreeDivergenceState>,
    tree_conflict: Option<&ConflictRecord>,
    nodes_map: &BTreeMap<VertexAnchor, NodeGraphState>,
) -> PatchResult<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    if let Some(a) = active_analysis {
        hash_node_state_from_analysis(
            &mut hasher,
            active_node.kind,
            active_node.node_root,
            &a.alive,
            &a.conflicts,
        );
    } else {
        hash_node_state_split_invariant_with(lookup, vertices, &mut hasher, path, active_node)?;
    }
    if let Some(d) = div {
        hasher.update(&(d.competing_roots.len() as u64).to_le_bytes());
        for (&comp_cid, &comp_root) in &d.competing_roots {
            hasher.update(comp_cid.as_bytes());
            if comp_root == active_root {
                if let Some(a) = active_analysis {
                    hash_node_state_from_analysis(
                        &mut hasher,
                        active_node.kind,
                        active_node.node_root,
                        &a.alive,
                        &a.conflicts,
                    );
                } else {
                    hash_node_state_split_invariant_with(
                        lookup,
                        vertices,
                        &mut hasher,
                        path,
                        active_node,
                    )?;
                }
            } else if let Some(comp_node) = nodes_map.get(&comp_root) {
                hash_node_state_split_invariant_with(
                    lookup,
                    vertices,
                    &mut hasher,
                    path,
                    comp_node,
                )?;
            }
        }
    }
    if let Some(tc) = tree_conflict {
        hasher.update(&tc.conflict_id.to_le_bytes());
    }
    Ok(*hasher.finalize().as_bytes())
}

pub(crate) fn checked_vertex_bytes(vertices: &[VertexRecord]) -> PatchResult<u64> {
    vertices.iter().try_fold(0u64, |acc, v| {
        acc.checked_add(v.id.len()).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "logical vertex byte length overflows u64",
            )
        })
    })
}

fn checked_vertex_id_bytes(ids: &[VertexId]) -> PatchResult<u64> {
    ids.iter().try_fold(0u64, |acc, vid| {
        acc.checked_add(vid.len()).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "conflict side byte length overflows u64",
            )
        })
    })
}

/// Coalesces adjacent contiguous sub-vertices originating from the same
/// `(change_id, chunk_hash)` so channel `head_state` and `node_content_digest`
/// remain strictly invariant to global splits performed by unrelated channels.
pub(crate) fn coalesce_contiguous_vertices(alive: &[VertexRecord]) -> Vec<VertexRecord> {
    let mut out: Vec<VertexRecord> = Vec::with_capacity(alive.len());
    for &rec in alive {
        if let Some(prev) = out.last_mut()
            && prev.id.change_id == rec.id.change_id
            && prev.id.end_off == rec.id.start_off
            && prev.chunk.chunk_hash == rec.chunk.chunk_hash
            && prev.chunk.chunk_off.checked_add(prev.chunk.len) == Some(rec.chunk.chunk_off)
            && let Some(merged_len) = prev.chunk.len.checked_add(rec.chunk.len)
        {
            prev.id.end_off = rec.id.end_off;
            prev.chunk.len = merged_len;
            continue;
        }
        out.push(rec);
    }
    out
}

pub(crate) fn compute_conflict_id(
    node_root: VertexAnchor,
    kind: ConflictKind,
    sorted_changes: &[ChangeId],
    locus: VertexAnchor,
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"parru-patchfs-conflict-id-v1");
    hasher.update(node_root.change_id.as_bytes());
    hasher.update(&node_root.start_off.to_le_bytes());
    hasher.update(&[match kind {
        ConflictKind::ConcurrentEdit => 1,
        ConflictKind::OrderCycle => 2,
        ConflictKind::ZombieResurrection => 3,
        ConflictKind::TreeDivergence => 4,
    }]);
    hasher.update(locus.change_id.as_bytes());
    hasher.update(&locus.start_off.to_le_bytes());
    for cid in sorted_changes {
        hasher.update(cid.as_bytes());
    }
    let digest = hasher.finalize();
    let bytes: [u8; 8] = digest.as_bytes()[..8].try_into().unwrap_or([0u8; 8]);
    u64::from_le_bytes(bytes)
}

pub(crate) fn build_conflict_side(
    change_id: ChangeId,
    alive_verts: Option<&Vec<VertexRecord>>,
    fallback_vertex: VertexId,
) -> PatchResult<ConflictSide> {
    let vertices: Vec<VertexId> = alive_verts
        .map(|list| list.iter().map(|v| v.id).collect())
        .unwrap_or_default();
    let total_bytes = checked_vertex_id_bytes(&vertices)?;
    let primary = vertices.first().copied().unwrap_or(fallback_vertex);
    Ok(ConflictSide {
        change_id,
        vertex: primary,
        vertices,
        preview_bytes: Vec::new(),
        total_bytes,
    })
}

// =============================================================================
// PatchFsEngine<G: PatchGraphStore> — High-Level Facade
// =============================================================================

struct OpenHandleEntry {
    channel: ChannelId,
    path: BytePath,
    #[allow(dead_code)]
    access: AccessMode,
}

#[derive(Default)]
struct HandleTable {
    next_id: u64,
    entries: BTreeMap<PatchFsHandleId, OpenHandleEntry>,
}

/// High-level Parru PatchFS facade combining a `fjall v4`
/// [`PatchChunkStore`] with any [`PatchGraphStore`] backend
/// ([`InMemoryPatchGraph`] or [`crate::patchfs::DuckDbPatchGraph`]).
pub struct PatchFsEngine<G: PatchGraphStore> {
    chunks: PatchChunkStore,
    graph: G,
    last_timestamp_ns: i64,
    max_workspace_bytes: Option<u64>,
    total_read_bytes: AtomicU64,
    total_write_bytes: AtomicU64,
    handles: Mutex<HandleTable>,
}

impl PatchFsEngine<InMemoryPatchGraph> {
    /// Opens a persistent `fjall` chunk store paired with an audited
    /// [`InMemoryPatchGraph`] reference engine (defaults to [`PatchFsDurability::Strict`]).
    pub fn open_in_memory(config: PatchFsConfig) -> PatchResult<Self> {
        let chunks = PatchChunkStore::open(config)?;
        Ok(Self::new(chunks, InMemoryPatchGraph::new()))
    }

    /// Opens an in-memory graph engine with an explicit [`PatchFsDurability`] mode.
    pub fn open_in_memory_with_durability(
        config: PatchFsConfig,
        durability: PatchFsDurability,
    ) -> PatchResult<Self> {
        Self::open_in_memory(config.with_durability_mode(durability))
    }
}

impl<G: PatchGraphStore> PatchFsEngine<G> {
    pub fn new(chunks: PatchChunkStore, graph: G) -> Self {
        let max_workspace_bytes = chunks.config().max_workspace_bytes;
        Self {
            chunks,
            graph,
            last_timestamp_ns: 0,
            max_workspace_bytes,
            total_read_bytes: AtomicU64::new(0),
            total_write_bytes: AtomicU64::new(0),
            handles: Mutex::new(HandleTable::default()),
        }
    }

    /// Returns the active [`Quota`] configured on this PatchFS engine.
    pub fn quota(&self) -> &Quota {
        &self.chunks.config().quota
    }

    /// Returns cumulative logical bytes read through this engine instance.
    pub fn total_read_bytes(&self) -> u64 {
        self.total_read_bytes.load(Ordering::Acquire)
    }

    /// Returns cumulative logical bytes written through this engine instance.
    pub fn total_write_bytes(&self) -> u64 {
        self.total_write_bytes.load(Ordering::Acquire)
    }

    /// Returns total live handle count (open channels + open stream handles).
    pub fn open_handle_count(&self) -> PatchResult<u32> {
        let channel_count = self.graph.list_channels()?.len();
        let stream_count = self
            .handles
            .lock()
            .map_err(|_| {
                PatchError::new(
                    PatchErrorCode::Storage,
                    "PatchFsEngine handle table lock poisoned",
                )
            })?
            .entries
            .len();
        let total = channel_count.saturating_add(stream_count);
        Ok(u32::try_from(total).unwrap_or(u32::MAX))
    }

    /// Opens a capability-scoped handle for `path` on `channel`, enforcing
    /// `Quota::max_open_handles` (across channels + stream handles), path
    /// bounds, and channel access mode (`D02-07`).
    pub fn open_handle(
        &self,
        channel: ChannelId,
        path: &BytePath,
        access: AccessMode,
    ) -> PatchResult<PatchFsHandleId> {
        self.validate_path(path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if access == AccessMode::ReadWrite && ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        let _ = self.graph.stat_path(channel, path)?;
        let channel_count = self.graph.list_channels()?.len();
        let limit = self.chunks.config().quota.max_open_handles as usize;
        let mut table = self.handles.lock().map_err(|_| {
            PatchError::new(
                PatchErrorCode::Storage,
                "PatchFsEngine handle table lock poisoned",
            )
        })?;
        let projected = channel_count
            .saturating_add(table.entries.len())
            .saturating_add(1);
        if projected > limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!("open handle count ({projected}) exceeds max_open_handles quota ({limit})"),
            ));
        }
        table.next_id = table.next_id.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "handle id counter overflow")
        })?;
        let id = PatchFsHandleId::new(table.next_id);
        table.entries.insert(
            id,
            OpenHandleEntry {
                channel,
                path: path.clone(),
                access,
            },
        );
        Ok(id)
    }

    /// Closes a previously opened stream handle, returning `StaleHandle` if
    /// already closed or unknown.
    pub fn close_handle(&self, handle: PatchFsHandleId) -> PatchResult<()> {
        let mut table = self.handles.lock().map_err(|_| {
            PatchError::new(
                PatchErrorCode::Storage,
                "PatchFsEngine handle table lock poisoned",
            )
        })?;
        if table.entries.remove(&handle).is_none() {
            return Err(PatchError::new(
                PatchErrorCode::StaleHandle,
                format!("handle {handle} is closed or invalid"),
            ));
        }
        Ok(())
    }

    /// Performs a bounded range read through an open [`PatchFsHandleId`],
    /// enforcing `StaleHandle`, `max_read_bytes_per_operation`, and
    /// `max_total_read_bytes`.
    pub fn read_handle_range(
        &self,
        handle: PatchFsHandleId,
        offset: u64,
        max_len: u64,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        let (channel, path) = {
            let table = self.handles.lock().map_err(|_| {
                PatchError::new(
                    PatchErrorCode::Storage,
                    "PatchFsEngine handle table lock poisoned",
                )
            })?;
            let entry = table.entries.get(&handle).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::StaleHandle,
                    format!("handle {handle} is closed or invalid"),
                )
            })?;
            (entry.channel, entry.path.clone())
        };
        self.read_range(channel, &path, offset, max_len, cancel)
    }

    pub fn chunk_store(&self) -> &PatchChunkStore {
        &self.chunks
    }

    pub fn graph(&self) -> &G {
        &self.graph
    }

    pub fn graph_mut(&mut self) -> &mut G {
        &mut self.graph
    }

    /// Returns the active durability mode (`Strict` by default, or `Ephemeral`).
    pub fn durability_mode(&self) -> PatchFsDurability {
        self.chunks.durability_mode()
    }

    /// Switches the active durability mode for subsequent committing operations.
    pub fn set_durability_mode(&mut self, mode: PatchFsDurability) {
        self.chunks.set_durability_mode(mode);
    }

    /// Returns observed durability-barrier counts (`fjall` `SyncAll` vs `Buffer`
    /// commits and DuckDB `CHECKPOINT` executions).
    pub fn durability_stats(&self) -> PatchFsDurabilityStats {
        let (fjall_sync_all_commits, fjall_buffer_commits) = self.chunks.durability_commit_counts();
        PatchFsDurabilityStats {
            mode: self.durability_mode(),
            fjall_sync_all_commits,
            fjall_buffer_commits,
            duckdb_checkpoints: self.graph.checkpoint_count(),
        }
    }

    /// Explicitly executes a full durability barrier (`DuckDB CHECKPOINT` +
    /// `fjall v4` `DurabilityLevel::SyncAll`), regardless of the current mode.
    pub fn sync_durable(&mut self) -> PatchResult<()> {
        self.graph.checkpoint()?;
        self.chunks.sync_all_wal()?;
        Ok(())
    }

    /// Returns the configured per-workspace logical byte quota (`Some(1 GiB)` by
    /// default, or `None` if unlimited).
    pub fn max_workspace_bytes(&self) -> Option<u64> {
        self.max_workspace_bytes
    }

    /// Overrides the per-workspace logical byte quota (`None` disables the cap).
    pub fn set_max_workspace_bytes(&mut self, max_bytes: Option<u64>) {
        self.max_workspace_bytes = max_bytes;
    }

    /// Returns the current live logical byte usage across the workspace (counting
    /// unmodified CoW-shared nodes once).
    pub fn workspace_used_bytes(&self) -> u64 {
        self.graph.workspace_logical_bytes().unwrap_or(0)
    }

    fn checkpoint_if_strict(&mut self) -> PatchResult<()> {
        if self.durability_mode() == PatchFsDurability::Strict {
            self.graph.checkpoint()?;
        }
        Ok(())
    }

    fn check_workspace_quota(&self, added_bytes: u64, freed_bytes: u64) -> PatchResult<()> {
        let Some(limit) = self.max_workspace_bytes else {
            return Ok(());
        };
        let current = self.graph.workspace_logical_bytes()?;
        let projected = current
            .saturating_sub(freed_bytes)
            .checked_add(added_bytes)
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "projected workspace byte count overflows u64",
                )
            })?;
        if projected > limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "ENOSPC: workspace byte quota exceeded (projected {projected} bytes > limit {limit} bytes)"
                ),
            ));
        }
        Ok(())
    }

    fn next_timestamp(&mut self, requested: i64) -> i64 {
        let candidate = if requested != 0 {
            requested
        } else {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_nanos()).ok())
                .unwrap_or(1);
            wall.max(self.last_timestamp_ns.saturating_add(1))
        };
        if candidate > self.last_timestamp_ns {
            self.last_timestamp_ns = candidate;
        }
        candidate
    }

    fn validate_path(&self, path: &BytePath) -> PatchResult<()> {
        if path.is_root() {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "path must not be the empty channel root",
            ));
        }
        let encoded = encode_byte_path(path);
        let quota = &self.chunks.config().quota;
        if encoded.len() > quota.max_path_bytes {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "path exceeds max_path_bytes quota",
            ));
        }
        if path.parts().len() > quota.max_path_depth {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "path exceeds max_path_depth quota",
            ));
        }
        Ok(())
    }

    fn check_open_handle_quota(&self, additional: usize) -> PatchResult<()> {
        let limit = self.chunks.config().quota.max_open_handles as usize;
        let current = self.open_handle_count()? as usize;
        let projected = current.checked_add(additional).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "open handle count overflow")
        })?;
        if projected > limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!("open handle count ({projected}) exceeds max_open_handles quota ({limit})"),
            ));
        }
        Ok(())
    }

    pub(crate) fn check_read_op_quota(&self, planned_bytes: u64) -> PatchResult<()> {
        let quota = &self.chunks.config().quota;
        let per_op_limit = u64::try_from(quota.max_read_bytes_per_operation).unwrap_or(u64::MAX);
        if planned_bytes > per_op_limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "read size ({planned_bytes} bytes) exceeds max_read_bytes_per_operation quota ({per_op_limit} bytes)"
                ),
            ));
        }
        let current = self.total_read_bytes.load(Ordering::Acquire);
        let projected = current.checked_add(planned_bytes).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "cumulative read byte count overflow",
            )
        })?;
        if projected > quota.max_total_read_bytes {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "cumulative read bytes ({projected}) exceeds max_total_read_bytes quota ({})",
                    quota.max_total_read_bytes
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn commit_read_quota(&self, actual_bytes: u64) -> PatchResult<()> {
        if actual_bytes == 0 {
            return Ok(());
        }
        let limit = self.chunks.config().quota.max_total_read_bytes;
        let mut cur = self.total_read_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(actual_bytes).ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "cumulative read byte count overflow",
                )
            })?;
            if next > limit {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    format!(
                        "cumulative read bytes ({next}) exceeds max_total_read_bytes quota ({limit})"
                    ),
                ));
            }
            match self.total_read_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    fn check_write_op_quota(&self, write_bytes: u64) -> PatchResult<()> {
        let quota = &self.chunks.config().quota;
        let per_op_limit = u64::try_from(quota.max_write_bytes_per_operation).unwrap_or(u64::MAX);
        if write_bytes > per_op_limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "write size ({write_bytes} bytes) exceeds max_write_bytes_per_operation quota ({per_op_limit} bytes)"
                ),
            ));
        }
        let current = self.total_write_bytes.load(Ordering::Acquire);
        let projected = current.checked_add(write_bytes).ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::Overflow,
                "cumulative write byte count overflow",
            )
        })?;
        if projected > quota.max_total_write_bytes {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "cumulative write bytes ({projected}) exceeds max_total_write_bytes quota ({})",
                    quota.max_total_write_bytes
                ),
            ));
        }
        Ok(())
    }

    fn commit_write_quota(&self, written_bytes: u64) {
        if written_bytes > 0 {
            self.total_write_bytes
                .fetch_add(written_bytes, Ordering::AcqRel);
        }
    }

    fn check_single_new_dir_entry(&self, channel: ChannelId, path: &BytePath) -> PatchResult<()> {
        let limit = self.chunks.config().quota.max_directory_entries;
        let parent = parent_byte_path(path);
        let current = self.graph.count_directory_entries(channel, &parent)?;
        let projected = current.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "directory entry count overflow")
        })?;
        if projected > limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "directory entry count ({projected}) exceeds max_directory_entries quota ({limit})"
                ),
            ));
        }
        Ok(())
    }

    fn check_directory_entry_deltas(
        &self,
        channel: ChannelId,
        deltas: &BTreeMap<Vec<u8>, isize>,
    ) -> PatchResult<()> {
        let limit = self.chunks.config().quota.max_directory_entries;
        for (parent_bytes, &delta) in deltas {
            if delta <= 0 {
                continue;
            }
            let parent = decode_byte_path(parent_bytes)?;
            let current = self.graph.count_directory_entries(channel, &parent)?;
            let projected = current.checked_add(delta as usize).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "directory entry count overflow")
            })?;
            if projected > limit {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    format!(
                        "directory entry count ({projected}) exceeds max_directory_entries quota ({limit})"
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn create_channel(&mut self, name: &str, access: AccessMode) -> PatchResult<ChannelInfo> {
        self.check_open_handle_quota(1)?;
        let ts = self.next_timestamp(0);
        let info = self.graph.create_channel(name, access, ts)?;
        self.checkpoint_if_strict()?;
        Ok(info)
    }

    pub fn fork_channel(
        &mut self,
        parent: ChannelId,
        new_name: &str,
        access: AccessMode,
    ) -> PatchResult<ChannelInfo> {
        self.check_open_handle_quota(1)?;
        let ts = self.next_timestamp(0);
        let info = self.graph.fork_channel(parent, new_name, access, ts)?;
        self.checkpoint_if_strict()?;
        Ok(info)
    }

    pub fn get_channel(&self, channel: ChannelId) -> PatchResult<ChannelInfo> {
        self.graph.get_channel(channel)
    }

    pub fn get_channel_by_name(&self, name: &str) -> PatchResult<ChannelInfo> {
        self.graph.get_channel_by_name(name)
    }

    pub fn get_channel_by_token(&self, token: &str) -> PatchResult<ChannelInfo> {
        self.graph.get_channel_by_token(token)
    }

    /// Resolves a channel by exact `name` first, falling back to channel `token`.
    pub fn resolve_channel(&self, channel: &str) -> PatchResult<ChannelInfo> {
        match self.graph.get_channel_by_name(channel) {
            Ok(info) => Ok(info),
            Err(err) if err.code() == PatchErrorCode::NotFound => {
                self.graph.get_channel_by_token(channel)
            }
            Err(err) => Err(err),
        }
    }

    pub fn list_channels(&self) -> PatchResult<Vec<ChannelInfo>> {
        self.graph.list_channels()
    }

    /// Returns a read-only session-capability wrapper enforcing `acl` on every
    /// guest read, stat, list, and handle open operation.
    pub fn with_acl<'a>(&'a self, acl: &'a PatchFsPathAcl) -> PatchFsAclRef<'a, G> {
        PatchFsAclRef::new(self, acl)
    }

    /// Returns a mutable session-capability wrapper enforcing `acl` on every
    /// guest read, write, move, delete, batch commit, and snapshot restore op.
    pub fn with_acl_mut<'a>(&'a mut self, acl: &'a PatchFsPathAcl) -> PatchFsAclMut<'a, G> {
        PatchFsAclMut::new(self, acl)
    }

    pub fn create_snapshot(
        &mut self,
        channel: ChannelId,
        label: Option<String>,
    ) -> PatchResult<SnapshotInfo> {
        let ts = self.next_timestamp(0);
        let max_entries = self.chunks.config().quota.max_snapshot_entries;
        let snap = self
            .graph
            .create_snapshot_bounded(channel, label, ts, max_entries)?;
        if self.durability_mode() == PatchFsDurability::Strict {
            self.graph.checkpoint()?;
            self.chunks.seal_epoch()?;
        }
        Ok(snap)
    }

    pub fn get_snapshot(&self, snapshot_id: u64) -> PatchResult<SnapshotInfo> {
        self.graph.get_snapshot(snapshot_id)
    }

    pub fn get_snapshot_by_uuid(&self, snapshot_uuid: Uuid) -> PatchResult<SnapshotInfo> {
        self.graph.get_snapshot_by_uuid(snapshot_uuid)
    }

    pub fn list_snapshots(&self, channel: Option<ChannelId>) -> PatchResult<Vec<SnapshotInfo>> {
        self.graph.list_snapshots(channel)
    }

    pub fn channel_heads(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        self.graph.channel_heads(channel)
    }

    pub fn get_change(&self, change_id: ChangeId) -> PatchResult<Option<ChangeRecord>> {
        self.graph.get_change(change_id)
    }

    pub fn list_channel_changes(&self, channel: ChannelId) -> PatchResult<Vec<ChangeId>> {
        self.graph.list_channel_changes(channel)
    }

    /// Returns total committed changes persisted in the graph store (audit history count).
    pub fn count_changes(&self) -> PatchResult<u64> {
        self.graph.count_changes()
    }

    /// Returns total snapshots persisted in the graph store (audit history count).
    pub fn count_snapshots(&self) -> PatchResult<u64> {
        self.graph.count_snapshots()
    }

    /// Non-destructive RW-scoped CoW snapshot restore on `channel` (by channel
    /// name or token) targeting `snapshot_id` (RFC 9562 UUIDv7).
    ///
    /// - Never deletes or truncates historical `changes` or `channel_snapshots` rows.
    /// - When `include_inputs == false` (default), restores ONLY paths writable
    ///   under `acl` (or [`PatchFsPathAcl::default_session`] when `acl` is `None`),
    ///   preserving post-snapshot host updates to `/inputs/**` and never touching `/lib/**`.
    /// - When `include_inputs == true`, restores all non-`/lib/**` paths (including
    ///   `/inputs/**`) back to `snapshot_id`, still never mutating `/lib/**`.
    /// - Commits a new audit-preserving CoW `ChangeRecord` (reusing snapshot-pinned
    ///   immutable `fjall` chunks with zero payload copies) and seals a new
    ///   post-restore audit snapshot respecting [`PatchFsDurability::Strict`].
    pub fn restore_snapshot(
        &mut self,
        channel: &str,
        snapshot_id: Uuid,
        acl: Option<&PatchFsPathAcl>,
        include_inputs: bool,
    ) -> PatchResult<RestoreSnapshotReport> {
        let ch = self.resolve_channel(channel)?;
        let metadata = ChangeMetadata {
            author: String::from("parru-host"),
            run_id: String::from("restore-snapshot"),
            commit_message: Some(format!(
                "restore snapshot {snapshot_id} (include_inputs={include_inputs})"
            )),
            metadata_json: Some(
                serde_json::json!({
                    "op": "restore_snapshot",
                    "target_snapshot_id": snapshot_id.to_string(),
                    "include_inputs": include_inputs,
                })
                .to_string(),
            ),
            timestamp_unix_ns: 0,
        };
        let cancel = CancellationToken::default();
        self.restore_snapshot_with_metadata(
            ch.id,
            snapshot_id,
            acl,
            include_inputs,
            metadata,
            &cancel,
        )
    }

    /// Convenience helper calling [`Self::restore_snapshot`] with the default
    /// session ACL ([`PatchFsPathAcl::default_session`]) and `include_inputs = false`.
    pub fn restore_snapshot_default(
        &mut self,
        channel: &str,
        snapshot_id: Uuid,
    ) -> PatchResult<RestoreSnapshotReport> {
        self.restore_snapshot(channel, snapshot_id, None, false)
    }

    /// Non-destructive CoW snapshot restore by [`ChannelId`] and RFC 9562
    /// `snapshot_uuid`, with caller-supplied [`ChangeMetadata`] and [`CancellationToken`].
    pub fn restore_snapshot_with_metadata(
        &mut self,
        channel: ChannelId,
        snapshot_uuid: Uuid,
        acl: Option<&PatchFsPathAcl>,
        include_inputs: bool,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<RestoreSnapshotReport> {
        let target_snap = self.graph.get_snapshot_by_uuid(snapshot_uuid)?;
        self.restore_snapshot_inner(channel, target_snap, acl, include_inputs, metadata, cancel)
    }

    /// Non-destructive CoW snapshot restore by [`ChannelId`] and numeric
    /// `snapshot_id` (`SnapshotInfo::snapshot_id`), with caller-supplied
    /// [`ChangeMetadata`] and [`CancellationToken`].
    pub fn restore_snapshot_by_id(
        &mut self,
        channel: ChannelId,
        snapshot_id: u64,
        acl: Option<&PatchFsPathAcl>,
        include_inputs: bool,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<RestoreSnapshotReport> {
        let target_snap = self.graph.get_snapshot(snapshot_id)?;
        self.restore_snapshot_inner(channel, target_snap, acl, include_inputs, metadata, cancel)
    }

    fn restore_snapshot_inner(
        &mut self,
        channel: ChannelId,
        target_snap: SnapshotInfo,
        acl: Option<&PatchFsPathAcl>,
        include_inputs: bool,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<RestoreSnapshotReport> {
        check_cancel(cancel)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }

        let default_acl = PatchFsPathAcl::default_session();
        let effective_acl = acl.unwrap_or(&default_acl);

        let snap_entries = self.graph.load_snapshot_entries(target_snap.snapshot_id)?;
        let head_stats = self.graph.list_paths(channel, None)?;

        let mut snap_map: BTreeMap<Vec<u8>, SnapshotEntry> = BTreeMap::new();
        for entry in snap_entries {
            snap_map.insert(encode_byte_path(&entry.path), entry);
        }
        let mut head_map: BTreeMap<Vec<u8>, NodeStat> = BTreeMap::new();
        for stat in head_stats {
            head_map.insert(encode_byte_path(&stat.path), stat);
        }

        let is_in_scope = |path: &BytePath| -> bool {
            if is_immutable_lib_path(path) {
                false
            } else if include_inputs {
                true
            } else {
                effective_acl.is_writable(path)
            }
        };

        struct PlannedRestoreSplice {
            path: BytePath,
            node_root: VertexAnchor,
            left_context: ContextAnchor,
            right_context: ContextAnchor,
            deleted_spans: Vec<VertexId>,
            slices: Vec<ChunkSlice>,
            byte_length: u64,
        }

        let mut all_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        all_keys.extend(snap_map.keys().cloned());
        all_keys.extend(head_map.keys().cloned());

        let mut surviving_paths: Vec<BytePath> = Vec::new();
        for entry in snap_map.values() {
            if is_in_scope(&entry.path) {
                surviving_paths.push(entry.path.clone());
            }
        }
        for stat in head_map.values() {
            if !is_in_scope(&stat.path) {
                surviving_paths.push(stat.path.clone());
            }
        }

        let mut kind_flip_deletes: Vec<(BytePath, VertexAnchor)> = Vec::new();
        let mut kind_flip_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut candidate_deletes: Vec<(BytePath, NodeKind, VertexAnchor)> = Vec::new();
        let mut to_create_dirs: Vec<BytePath> = Vec::new();
        let mut to_create_files: Vec<(BytePath, Vec<ChunkSlice>, u64)> = Vec::new();
        let mut to_splice_files: Vec<PlannedRestoreSplice> = Vec::new();
        let mut restored_paths: Vec<BytePath> = Vec::new();
        let mut removed_paths: Vec<BytePath> = Vec::new();
        let mut preserved_ro_paths: Vec<BytePath> = Vec::new();

        for key in all_keys {
            check_cancel(cancel)?;
            match (head_map.get(&key), snap_map.get(&key)) {
                (Some(head), Some(snap)) => {
                    let (differs, head_alive_opt) = if head.kind != snap.kind {
                        (true, None)
                    } else if head.kind == NodeKind::Directory {
                        (false, None)
                    } else {
                        let head_alive = self.graph.read_alive_vertices(channel, &head.path)?;
                        let head_slices: Vec<ChunkSlice> =
                            head_alive.iter().map(|v| v.chunk).collect();
                        if head_slices == snap.slices {
                            (false, None)
                        } else if head.byte_length != snap.byte_length {
                            (true, Some(head_alive))
                        } else {
                            let head_bytes = self.assemble_chunk_slices(&head_slices, cancel)?;
                            let snap_bytes = self.assemble_chunk_slices(&snap.slices, cancel)?;
                            if head_bytes == snap_bytes {
                                (false, None)
                            } else {
                                (true, Some(head_alive))
                            }
                        }
                    };
                    if !differs {
                        continue;
                    }
                    if !is_in_scope(&snap.path) {
                        preserved_ro_paths.push(snap.path.clone());
                        continue;
                    }
                    if head.kind != snap.kind {
                        if head.kind == NodeKind::Directory
                            && surviving_paths
                                .iter()
                                .any(|s| s != &head.path && path_matches_prefix(s, &head.path))
                        {
                            return Err(PatchError::new(
                                PatchErrorCode::AlreadyExists,
                                format!(
                                    "cannot restore byte stream at `{}` while preserved read-only descendants exist beneath it",
                                    format_canonical_byte_path(&head.path)
                                ),
                            ));
                        }
                        kind_flip_deletes.push((head.path.clone(), head.root_vertex.anchor()));
                        kind_flip_keys.insert(key.clone());
                        match snap.kind {
                            NodeKind::Directory => to_create_dirs.push(snap.path.clone()),
                            NodeKind::ByteStream => to_create_files.push((
                                snap.path.clone(),
                                snap.slices.clone(),
                                snap.byte_length,
                            )),
                        }
                        restored_paths.push(snap.path.clone());
                    } else {
                        let head_alive = match head_alive_opt {
                            Some(v) => v,
                            None => self.graph.read_alive_vertices(channel, &head.path)?,
                        };
                        let cur_len = checked_vertex_bytes(&head_alive)?;
                        let node_root = head.root_vertex.anchor();
                        let (left_context, right_context, deleted_spans) =
                            plan_splice_anchors(node_root, &head_alive, 0, cur_len)?;
                        to_splice_files.push(PlannedRestoreSplice {
                            path: snap.path.clone(),
                            node_root,
                            left_context,
                            right_context,
                            deleted_spans,
                            slices: snap.slices.clone(),
                            byte_length: snap.byte_length,
                        });
                        restored_paths.push(snap.path.clone());
                    }
                }
                (None, Some(snap)) => {
                    if !is_in_scope(&snap.path) {
                        preserved_ro_paths.push(snap.path.clone());
                        continue;
                    }
                    match snap.kind {
                        NodeKind::Directory => to_create_dirs.push(snap.path.clone()),
                        NodeKind::ByteStream => to_create_files.push((
                            snap.path.clone(),
                            snap.slices.clone(),
                            snap.byte_length,
                        )),
                    }
                    restored_paths.push(snap.path.clone());
                }
                (Some(head), None) => {
                    if !is_in_scope(&head.path) {
                        preserved_ro_paths.push(head.path.clone());
                        continue;
                    }
                    candidate_deletes.push((
                        head.path.clone(),
                        head.kind,
                        head.root_vertex.anchor(),
                    ));
                }
                (None, None) => {}
            }
        }

        // Preserve any directory scheduled for removal if it contains a surviving
        // (e.g., preserved read-only) descendant path.
        let mut to_delete_head: Vec<(BytePath, VertexAnchor)> = kind_flip_deletes;
        let mut deleted_keys: BTreeSet<Vec<u8>> = kind_flip_keys.clone();
        for (path, kind, anchor) in candidate_deletes {
            if kind == NodeKind::Directory
                && surviving_paths
                    .iter()
                    .any(|s| s != &path && path_matches_prefix(s, &path))
            {
                preserved_ro_paths.push(path);
                continue;
            }
            deleted_keys.insert(encode_byte_path(&path));
            to_delete_head.push((path.clone(), anchor));
            removed_paths.push(path);
        }

        // Ensure all missing parent directories exist for any restored directory/file.
        let mut will_exist_dirs: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut will_exist_files: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (key, stat) in &head_map {
            if deleted_keys.contains(key) {
                continue;
            }
            match stat.kind {
                NodeKind::Directory => {
                    will_exist_dirs.insert(key.clone());
                }
                NodeKind::ByteStream => {
                    will_exist_files.insert(key.clone());
                }
            }
        }
        for dir in &to_create_dirs {
            will_exist_dirs.insert(encode_byte_path(dir));
        }
        for (file, _, _) in &to_create_files {
            will_exist_files.insert(encode_byte_path(file));
        }

        let mut extra_parent_dirs: Vec<BytePath> = Vec::new();
        let create_targets: Vec<BytePath> = to_create_dirs
            .iter()
            .cloned()
            .chain(to_create_files.iter().map(|(p, _, _)| p.clone()))
            .collect();
        for target in &create_targets {
            let mut ancestors = Vec::new();
            let mut cur = parent_byte_path(target);
            while !cur.is_root() {
                ancestors.push(cur.clone());
                cur = parent_byte_path(&cur);
            }
            ancestors.reverse();
            for anc in ancestors {
                let k = encode_byte_path(&anc);
                if will_exist_files.contains(&k) {
                    return Err(PatchError::new(
                        PatchErrorCode::AlreadyExists,
                        format!(
                            "parent path `{}` is occupied by a non-directory during snapshot restore",
                            format_canonical_byte_path(&anc)
                        ),
                    ));
                }
                if will_exist_dirs.insert(k) {
                    extra_parent_dirs.push(anc);
                }
            }
        }
        to_create_dirs.extend(extra_parent_dirs);

        // Validate restored paths, quotas, and chunk presence before mutating.
        let max_file_size = self.chunks.config().quota.max_logical_file_size;
        let mut total_added: u64 = 0;
        let mut total_freed: u64 = 0;
        let mut dir_deltas: BTreeMap<Vec<u8>, isize> = BTreeMap::new();

        for (path, _) in &to_delete_head {
            let key = encode_byte_path(path);
            if !kind_flip_keys.contains(&key) {
                *dir_deltas
                    .entry(encode_byte_path(&parent_byte_path(path)))
                    .or_insert(0) -= 1;
            }
            let replaceable = self.graph.replaceable_path_bytes(channel, path)?;
            total_freed = total_freed.saturating_add(replaceable);
        }
        for dir in &to_create_dirs {
            self.validate_path(dir)?;
            let key = encode_byte_path(dir);
            if !kind_flip_keys.contains(&key) {
                *dir_deltas
                    .entry(encode_byte_path(&parent_byte_path(dir)))
                    .or_insert(0) += 1;
            }
        }
        for (path, slices, byte_length) in &to_create_files {
            self.validate_path(path)?;
            if *byte_length > max_file_size {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    "restored file exceeds max_logical_file_size quota",
                ));
            }
            for slice in slices {
                if !slice.is_empty()
                    && slice.chunk_hash != ChunkHash::ZERO
                    && !self.chunks.contains_chunk(slice.chunk_hash)?
                {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!(
                            "snapshot-pinned chunk {} missing from PatchChunkStore during restore",
                            slice.chunk_hash
                        ),
                    ));
                }
            }
            let key = encode_byte_path(path);
            if !kind_flip_keys.contains(&key) {
                *dir_deltas
                    .entry(encode_byte_path(&parent_byte_path(path)))
                    .or_insert(0) += 1;
            }
            total_added = total_added.checked_add(*byte_length).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "restore byte total overflows u64")
            })?;
        }
        for sp in &to_splice_files {
            self.validate_path(&sp.path)?;
            if sp.byte_length > max_file_size {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    "restored file exceeds max_logical_file_size quota",
                ));
            }
            for slice in &sp.slices {
                if !slice.is_empty()
                    && slice.chunk_hash != ChunkHash::ZERO
                    && !self.chunks.contains_chunk(slice.chunk_hash)?
                {
                    return Err(PatchError::new(
                        PatchErrorCode::Corrupt,
                        format!(
                            "snapshot-pinned chunk {} missing from PatchChunkStore during restore",
                            slice.chunk_hash
                        ),
                    ));
                }
            }
            let replaceable = self.graph.replaceable_path_bytes(channel, &sp.path)?;
            total_freed = total_freed.saturating_add(replaceable);
            total_added = total_added.checked_add(sp.byte_length).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "restore byte total overflows u64")
            })?;
        }

        // Sort operations deterministically:
        // 1. Deletes deepest-first (children before parent directories)
        // 2. Directory creates shallowest-first (parents before children)
        // 3. File creates and splices lexicographically by path bytes
        to_delete_head.sort_by(|a, b| {
            b.0.parts()
                .len()
                .cmp(&a.0.parts().len())
                .then_with(|| encode_byte_path(&a.0).cmp(&encode_byte_path(&b.0)))
        });
        to_create_dirs.sort_by(|a, b| {
            a.parts()
                .len()
                .cmp(&b.parts().len())
                .then_with(|| encode_byte_path(a).cmp(&encode_byte_path(b)))
        });
        to_create_files.sort_by_key(|(p, _, _)| encode_byte_path(p));
        to_splice_files.sort_by_key(|sp| encode_byte_path(&sp.path));

        // Preflight snapshot quota (count + projected pinned chunks) BEFORE committing
        // any restore change so a QuotaExceeded error leaves the channel untouched.
        let max_snapshot_entries = self.chunks.config().quota.max_snapshot_entries;
        let (existing_snapshots, existing_pin_entries) = self.graph.snapshot_quota_usage()?;
        let projected_snapshots = existing_snapshots.checked_add(1).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "snapshot count overflows usize")
        })?;
        let mut projected_pins: BTreeSet<ChunkHash> = BTreeSet::new();
        let mut spliced_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (_, slices, _) in &to_create_files {
            for s in slices {
                if s.chunk_hash != ChunkHash::ZERO && !s.is_empty() {
                    projected_pins.insert(s.chunk_hash);
                }
            }
        }
        for sp in &to_splice_files {
            spliced_keys.insert(encode_byte_path(&sp.path));
            for s in &sp.slices {
                if s.chunk_hash != ChunkHash::ZERO && !s.is_empty() {
                    projected_pins.insert(s.chunk_hash);
                }
            }
        }
        for (key, stat) in &head_map {
            if stat.kind != NodeKind::ByteStream
                || deleted_keys.contains(key)
                || spliced_keys.contains(key)
            {
                continue;
            }
            for v in self.graph.read_alive_vertices(channel, &stat.path)? {
                if v.chunk.chunk_hash != ChunkHash::ZERO {
                    projected_pins.insert(v.chunk.chunk_hash);
                }
            }
        }
        let projected_pin_entries = existing_pin_entries
            .checked_add(projected_pins.len())
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "projected snapshot pin entry count overflows usize",
                )
            })?;
        if projected_snapshots > max_snapshot_entries
            || projected_pin_entries > max_snapshot_entries
        {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "restore audit snapshot exceeds max_snapshot_entries quota ({max_snapshot_entries})"
                ),
            ));
        }

        let mut ops = Vec::with_capacity(
            to_delete_head.len()
                + to_create_dirs.len()
                + to_create_files.len()
                + to_splice_files.len(),
        );
        let mut create_op_idx = 0u64;
        let mut vertex_cursor = 0u64;

        for (path, node_root) in to_delete_head {
            ops.push(PatchOp::DeletePath { path, node_root });
        }
        for dir in to_create_dirs {
            let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
            create_op_idx += 1;
            ops.push(PatchOp::CreatePath {
                path: dir,
                kind: NodeKind::Directory,
                node_root: placeholder_root,
                inserted_vertices: Vec::new(),
            });
        }
        for (path, slices, _) in to_create_files {
            let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
            create_op_idx += 1;
            let inserted_vertices =
                build_contiguous_vertices_at(ChangeId::ZERO, &mut vertex_cursor, &slices)?;
            ops.push(PatchOp::CreatePath {
                path,
                kind: NodeKind::ByteStream,
                node_root: placeholder_root,
                inserted_vertices,
            });
        }
        for sp in to_splice_files {
            let inserted_vertices =
                build_contiguous_vertices_at(ChangeId::ZERO, &mut vertex_cursor, &sp.slices)?;
            ops.push(PatchOp::Splice {
                path: sp.path,
                node_root: sp.node_root,
                left_context: sp.left_context,
                right_context: sp.right_context,
                deleted_spans: sp.deleted_spans,
                inserted_vertices,
            });
        }

        let (new_change_id, head_state) = if ops.is_empty() {
            (None, ch_info.head_state)
        } else {
            self.check_directory_entry_deltas(channel, &dir_deltas)?;
            self.check_workspace_quota(total_added, total_freed)?;
            metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
            let parent_deps = self.graph.channel_heads(channel)?;
            let change = ChangeRecord::build_content_addressed(parent_deps, metadata, ops);
            let (patch_uuid, prep_meta, was_committed) = self
                .chunks
                .prepare_change_record_for_channel(Some(channel), &change, cancel)?;
            let outcome = self.commit_prepared_change(
                channel,
                patch_uuid,
                &change,
                &prep_meta,
                was_committed,
            )?;
            (Some(change.id), outcome.head_state)
        };

        let snap_label = format!(
            "restore:{}:include_inputs={include_inputs}",
            target_snap.snapshot_uuid
        );
        let new_snap = match self.create_snapshot(channel, Some(snap_label)) {
            Ok(snap) => snap,
            Err(err) => {
                if let Some(cid) = new_change_id {
                    let _ = self.unapply_change(channel, cid);
                }
                return Err(err);
            }
        };

        restored_paths.sort_by_key(encode_byte_path);
        restored_paths.dedup();
        removed_paths.sort_by_key(encode_byte_path);
        removed_paths.dedup();
        preserved_ro_paths.sort_by_key(encode_byte_path);
        preserved_ro_paths.dedup();

        Ok(RestoreSnapshotReport {
            channel: ch_info.name,
            channel_id: channel,
            target_snapshot_id: target_snap.snapshot_uuid,
            target_snapshot_seq: target_snap.snapshot_id,
            new_change_id,
            new_snapshot_id: new_snap.snapshot_uuid,
            new_snapshot_seq: new_snap.snapshot_id,
            include_inputs,
            restored_paths,
            removed_paths,
            preserved_ro_paths,
            head_state,
        })
    }

    fn assemble_chunk_slices(
        &self,
        slices: &[ChunkSlice],
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        let mut total_u64 = 0u64;
        for s in slices {
            total_u64 = total_u64.checked_add(s.len).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "chunk slice total overflows u64")
            })?;
        }
        let total = usize::try_from(total_u64).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "slice total does not fit usize")
        })?;
        let mut out = Vec::with_capacity(total);
        for &slice in slices {
            if !slice.is_empty() && slice.chunk_hash != ChunkHash::ZERO {
                self.chunks.read_slice_into(slice, &mut out, cancel)?;
            }
        }
        Ok(out)
    }

    /// Commits a change previously prepared in `fjall v4` (`KS_COORD_FENCE = PREPARED`).
    /// On DuckDB/graph failure, marks the fence `ROLLED_BACK` (cleaning up any
    /// unreferenced Phase-1 orphan chunks) or restores `COMMITTED` if the change
    /// was already committed on another channel.
    /// On success, executes a DuckDB `CHECKPOINT` in `Strict` mode, records authoritative
    /// `KS_OBJECT_HEADS` and `KS_GRAGGLE_ADJ` entries for touched byte streams, and
    /// advances `KS_COORD_FENCE` to `COMMITTED` (`SyncAll` in `Strict`, `Buffer` in `Ephemeral`).
    fn commit_prepared_change(
        &mut self,
        channel: ChannelId,
        patch_uuid: Uuid,
        change: &ChangeRecord,
        prep_meta: &PreparedFenceMeta,
        was_already_committed: bool,
    ) -> PatchResult<ApplyOutcome> {
        let max_file_size = Some(self.chunks.config().quota.max_logical_file_size);
        let (outcome, streams_opt) =
            match self
                .graph
                .apply_change_with_heads_and_limit(channel, change, max_file_size)
            {
                Ok(res) => res,
                Err(err) => {
                    if was_already_committed {
                        let _ = self.chunks.commit_fence_durable(patch_uuid);
                    } else {
                        let referenced = self.graph.referenced_chunk_hashes().unwrap_or_default();
                        let safe_orphans: Vec<ChunkHash> = prep_meta
                            .owned_new_chunks
                            .iter()
                            .copied()
                            .filter(|h| !referenced.contains(h))
                            .collect();
                        let remove_wal = prep_meta.inserted_new_patch.then_some(change.id);
                        let _ = self.chunks.rollback_fence_and_cleanup(
                            patch_uuid,
                            &safe_orphans,
                            remove_wal,
                        );
                    }
                    return Err(err);
                }
            };

        if !outcome.already_applied {
            self.checkpoint_if_strict()?;
        }

        if let Some((heads, graggles, deleted_objs)) = self.graph.load_phase3_updates(patch_uuid)? {
            self.chunks
                .commit_fence_with_deletes(patch_uuid, &heads, &graggles, &deleted_objs)?;
            return Ok(outcome);
        }

        let mut heads: Vec<(Uuid, ObjectHeadRecord)> = Vec::new();
        let mut graggles: Vec<(Uuid, Vec<GraggleSpanEntry>)> = Vec::new();
        let mut seen_objs: BTreeSet<Uuid> = BTreeSet::new();
        let epoch_u32 = u32::try_from((change.timestamp_unix_ns.unsigned_abs()) & 0xFFFF_FFFF)
            .unwrap_or(1)
            .max(1);

        if let Some(streams) = streams_opt {
            heads.reserve(streams.len());
            graggles.reserve(streams.len());
            for (obj_uuid, live_bytes, alive) in streams {
                if !seen_objs.insert(obj_uuid) {
                    continue;
                }
                let spans: Vec<GraggleSpanEntry> = alive
                    .iter()
                    .map(|v| GraggleSpanEntry {
                        vertex_uuid: self.chunks.next_uuidv7(),
                        chunk_hash: v.chunk.chunk_hash,
                        chunk_off: v.chunk.chunk_off,
                        len: v.chunk.len,
                        flags: GraggleSpanEntry::FLAG_ALIVE,
                        patch_uuid,
                    })
                    .collect();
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
        } else {
            for op in &change.ops {
                let path = match op {
                    PatchOp::CreatePath {
                        path,
                        kind: NodeKind::ByteStream,
                        ..
                    } => path,
                    PatchOp::Splice { path, .. } => path,
                    _ => continue,
                };
                if self
                    .graph
                    .stat_path(channel, path)
                    .is_ok_and(|s| s.kind == NodeKind::ByteStream)
                    && let Some(obj_uuid) = self.graph.path_object_uuid(channel, path)?
                    && seen_objs.insert(obj_uuid)
                {
                    let alive = self.graph.read_alive_vertices(channel, path)?;
                    let live_bytes = checked_vertex_bytes(&alive).unwrap_or(0);
                    let spans: Vec<GraggleSpanEntry> = alive
                        .iter()
                        .map(|v| GraggleSpanEntry {
                            vertex_uuid: self.chunks.next_uuidv7(),
                            chunk_hash: v.chunk.chunk_hash,
                            chunk_off: v.chunk.chunk_off,
                            len: v.chunk.len,
                            flags: GraggleSpanEntry::FLAG_ALIVE,
                            patch_uuid,
                        })
                        .collect();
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
        }
        self.chunks.commit_fence(patch_uuid, &heads, &graggles)?;
        Ok(outcome)
    }

    pub fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        self.validate_path(path)?;
        self.graph.stat_path(channel, path)
    }

    pub fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>> {
        if let Some(p) = prefix
            && !p.is_root()
        {
            self.validate_path(p)?;
        }
        self.graph.list_paths(channel, prefix)
    }

    /// Cursor-paginated immediate directory listing ordered lexicographically by
    /// entry component name (aligned with `parru:patchfs/channel.list-dir`).
    pub fn list_dir(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
        cursor: Option<&[u8]>,
        limit: u32,
        cancel: &CancellationToken,
    ) -> PatchResult<ListDirPage> {
        check_cancel(cancel)?;
        if !dir_path.is_root() {
            self.validate_path(dir_path)?;
        }
        if limit == 0 {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "list_dir limit must be >= 1",
            ));
        }
        if let Some(c) = cursor {
            validate_list_dir_cursor(c)?;
        }
        let max_entries =
            u32::try_from(self.chunks.config().quota.max_directory_entries).unwrap_or(u32::MAX);
        let effective_limit = limit.min(max_entries.max(1));
        self.graph
            .list_dir(channel, dir_path, cursor, effective_limit)
    }

    /// Creates a directory namespace node at `path`.
    pub fn create_directory(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        match self.graph.stat_path(channel, path) {
            Ok(_) => {
                return Err(PatchError::new(
                    PatchErrorCode::AlreadyExists,
                    "path already exists on channel",
                ));
            }
            Err(err) if err.code() == PatchErrorCode::NotFound => {}
            Err(err) => return Err(err),
        }
        self.check_single_new_dir_entry(channel, path)?;
        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0)?;
        let op = PatchOp::CreatePath {
            path: path.clone(),
            kind: NodeKind::Directory,
            node_root: placeholder_root,
            inserted_vertices: Vec::new(),
        };
        let change = ChangeRecord::build_content_addressed(parent_deps, metadata, vec![op]);
        let (patch_uuid, prep_meta, was_committed) = self
            .chunks
            .prepare_change_record_for_channel(Some(channel), &change, cancel)?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        Ok(change)
    }

    /// Creates or replaces a uniform byte stream at `path` using FastCDC chunking.
    pub fn upsert_path(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        data: &[u8],
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        let data_len = u64::try_from(data.len()).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "payload length overflows u64")
        })?;
        if data_len > self.chunks.config().quota.max_logical_file_size {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "payload exceeds max_logical_file_size quota",
            ));
        }
        self.check_write_op_quota(data_len)?;

        // If the path already exists as a byte stream, express the update as a
        // full-range Splice on its existing `node_root` so concurrent branch edits
        // retain shared node identity.
        match self.graph.stat_path(channel, path) {
            Ok(stat) => {
                if stat.kind == NodeKind::Directory {
                    return Err(PatchError::new(
                        PatchErrorCode::IsDirectory,
                        "cannot write byte stream over existing directory",
                    ));
                }
                return self.splice_bytes(
                    channel,
                    path,
                    ByteSplice::new(0, stat.byte_length, data.to_vec()),
                    metadata,
                    cancel,
                );
            }
            Err(err) if err.code() == PatchErrorCode::NotFound => {}
            Err(err) => return Err(err),
        }

        self.check_single_new_dir_entry(channel, path)?;
        self.check_workspace_quota(data_len, 0)?;

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, 0)?;
        let (patch_uuid, change, _, prep_meta, was_committed) =
            self.chunks.prepare_fastcdc_and_change_for_channel(
                Some(channel),
                data,
                cancel,
                |chunk_slices| {
                    let inserted_vertices =
                        build_contiguous_vertices(ChangeId::ZERO, chunk_slices)?;
                    let op = PatchOp::CreatePath {
                        path: path.clone(),
                        kind: NodeKind::ByteStream,
                        node_root: placeholder_root,
                        inserted_vertices,
                    };
                    Ok(ChangeRecord::build_content_addressed(
                        parent_deps,
                        metadata,
                        vec![op],
                    ))
                },
            )?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        self.commit_write_quota(data_len);
        Ok(change)
    }

    /// Creates all missing directories in `paths` in a single atomic `ChangeRecord`
    /// (single `fjall v4` 2PC + single DuckDB transaction). Returns `Ok(None)` if all
    /// directories already exist.
    pub fn ensure_directories_batch(
        &mut self,
        channel: ChannelId,
        paths: &[BytePath],
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        check_cancel(cancel)?;
        if paths.is_empty() {
            return Ok(None);
        }
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        let mut seen = BTreeSet::<Vec<u8>>::new();
        let mut missing = Vec::new();
        for path in paths {
            check_cancel(cancel)?;
            self.validate_path(path)?;
            let key = encode_byte_path(path);
            if !seen.insert(key) {
                continue;
            }
            match self.graph.stat_path(channel, path) {
                Ok(st) => {
                    if st.kind != NodeKind::Directory {
                        return Err(PatchError::new(
                            PatchErrorCode::AlreadyExists,
                            "path already exists as non-directory on channel",
                        ));
                    }
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {
                    missing.push(path.clone());
                }
                Err(err) => return Err(err),
            }
        }
        if missing.is_empty() {
            return Ok(None);
        }
        let mut dir_deltas: BTreeMap<Vec<u8>, isize> = BTreeMap::new();
        for dir in &missing {
            let parent_key = encode_byte_path(&parent_byte_path(dir));
            *dir_deltas.entry(parent_key).or_insert(0) += 1;
        }
        self.check_directory_entry_deltas(channel, &dir_deltas)?;

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let mut ops = Vec::with_capacity(missing.len());
        for (idx, path) in missing.into_iter().enumerate() {
            let placeholder_root = VertexAnchor::node_root_for_op(ChangeId::ZERO, idx as u64)?;
            ops.push(PatchOp::CreatePath {
                path,
                kind: NodeKind::Directory,
                node_root: placeholder_root,
                inserted_vertices: Vec::new(),
            });
        }
        let change = ChangeRecord::build_content_addressed(parent_deps, metadata, ops);
        let (patch_uuid, prep_meta, was_committed) = self
            .chunks
            .prepare_change_record_for_channel(Some(channel), &change, cancel)?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        Ok(Some(change))
    }

    /// Creates or replaces multiple byte streams atomically in ONE `ChangeRecord`
    /// (single FastCDC pass + single `fjall v4` 2PC + single DuckDB transaction +
    /// single durability barrier at batch end in `Strict` mode).
    pub fn upsert_paths_batch(
        &mut self,
        channel: ChannelId,
        entries: &[(BytePath, &[u8])],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ChangeRecord>> {
        match self.commit_entries_atomic(channel, entries, false, metadata, cancel)? {
            Some(change) => Ok(vec![change]),
            None => Ok(Vec::new()),
        }
    }

    /// Atomically ensures all missing parent directories and creates or replaces
    /// all `(path, bytes)` entries on `channel` in ONE single `ChangeRecord`
    /// (single FastCDC pass + single `fjall v4` 2PC + single DuckDB transaction
    /// + ONE DuckDB `CHECKPOINT` at batch end in `Strict` mode).
    ///
    /// Designed for bulk tree imports (`write_guest_files`, `dulwich` tree
    /// import, wheel unpack). Enforces per-workspace byte quota atomically across
    /// the entire batch before mutating any chunk or graph state.
    pub fn upsert_batch(
        &mut self,
        channel: ChannelId,
        entries: &[(BytePath, &[u8])],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        self.commit_entries_atomic(channel, entries, true, metadata, cancel)
    }

    /// Atomically commits a general multi-operation [`PatchFsBatch`] (directories,
    /// new/updated files, moves, and deletes) onto `channel` in ONE single
    /// `ChangeRecord` (one `fjall v4` 2PC + one DuckDB transaction + one
    /// durability barrier at batch end in `Strict` mode).
    pub fn commit_batch(
        &mut self,
        channel: ChannelId,
        batch: PatchFsBatch,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        check_cancel(cancel)?;
        if batch.is_empty() {
            return Ok(None);
        }
        let ensure_parents = batch.ensure_parent_dirs();
        if batch
            .ops()
            .iter()
            .all(|op| matches!(op, PatchFsBatchOp::UpsertFile { .. }))
        {
            let refs: Vec<(BytePath, &[u8])> = batch
                .ops()
                .iter()
                .filter_map(|op| match op {
                    PatchFsBatchOp::UpsertFile { path, data } => {
                        Some((path.clone(), data.as_slice()))
                    }
                    _ => None,
                })
                .collect();
            return self.commit_entries_atomic(channel, &refs, ensure_parents, metadata, cancel);
        }

        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }

        let ops_in = batch.into_ops();
        let mut explicit_dirs: Vec<BytePath> = Vec::new();
        let mut explicit_dir_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut upsert_idx: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut upserts: Vec<(BytePath, Vec<u8>)> = Vec::new();
        let mut delete_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut delete_paths: Vec<BytePath> = Vec::new();
        let mut move_from_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut move_to_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut move_pairs: Vec<(BytePath, BytePath)> = Vec::new();

        for op in ops_in {
            check_cancel(cancel)?;
            match op {
                PatchFsBatchOp::CreateDirectory { path } => {
                    self.validate_path(&path)?;
                    let key = encode_byte_path(&path);
                    if upsert_idx.contains_key(&key)
                        || delete_keys.contains(&key)
                        || move_from_keys.contains(&key)
                        || move_to_keys.contains(&key)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "conflicting batch operations targeting the same path",
                        ));
                    }
                    if explicit_dir_keys.insert(key) {
                        explicit_dirs.push(path);
                    }
                }
                PatchFsBatchOp::UpsertFile { path, data } => {
                    self.validate_path(&path)?;
                    let data_len = u64::try_from(data.len()).map_err(|_| {
                        PatchError::new(PatchErrorCode::Overflow, "payload length overflows u64")
                    })?;
                    if data_len > self.chunks.config().quota.max_logical_file_size {
                        return Err(PatchError::new(
                            PatchErrorCode::QuotaExceeded,
                            "payload exceeds max_logical_file_size quota",
                        ));
                    }
                    let key = encode_byte_path(&path);
                    if explicit_dir_keys.contains(&key)
                        || delete_keys.contains(&key)
                        || move_from_keys.contains(&key)
                        || move_to_keys.contains(&key)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "conflicting batch operations targeting the same path",
                        ));
                    }
                    if let Some(&pos) = upsert_idx.get(&key) {
                        upserts[pos].1 = data;
                    } else {
                        upsert_idx.insert(key, upserts.len());
                        upserts.push((path, data));
                    }
                }
                PatchFsBatchOp::DeletePath { path } => {
                    self.validate_path(&path)?;
                    let key = encode_byte_path(&path);
                    if explicit_dir_keys.contains(&key)
                        || upsert_idx.contains_key(&key)
                        || move_from_keys.contains(&key)
                        || move_to_keys.contains(&key)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "conflicting batch operations targeting the same path",
                        ));
                    }
                    if delete_keys.insert(key) {
                        delete_paths.push(path);
                    }
                }
                PatchFsBatchOp::MovePath { from_path, to_path } => {
                    self.validate_path(&from_path)?;
                    self.validate_path(&to_path)?;
                    if from_path == to_path {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "source and destination paths must differ",
                        ));
                    }
                    if path_matches_prefix(&to_path, &from_path) {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "cannot move directory into its own descendant",
                        ));
                    }
                    let fk = encode_byte_path(&from_path);
                    let tk = encode_byte_path(&to_path);
                    if explicit_dir_keys.contains(&fk)
                        || explicit_dir_keys.contains(&tk)
                        || upsert_idx.contains_key(&fk)
                        || upsert_idx.contains_key(&tk)
                        || delete_keys.contains(&fk)
                        || delete_keys.contains(&tk)
                        || move_from_keys.contains(&fk)
                        || move_to_keys.contains(&fk)
                        || move_from_keys.contains(&tk)
                        || move_to_keys.contains(&tk)
                    {
                        return Err(PatchError::new(
                            PatchErrorCode::InvalidInput,
                            "conflicting batch operations targeting the same path",
                        ));
                    }
                    move_from_keys.insert(fk);
                    move_to_keys.insert(tk);
                    move_pairs.push((from_path, to_path));
                }
            }
        }

        let mut missing_dirs: Vec<BytePath> = Vec::new();
        let mut seen_dirs: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut maybe_add_dir =
            |engine: &Self, dir: &BytePath, missing: &mut Vec<BytePath>| -> PatchResult<()> {
                let k = encode_byte_path(dir);
                if upsert_idx.contains_key(&k) {
                    return Err(PatchError::new(
                        PatchErrorCode::AlreadyExists,
                        "directory path collides with file path in the same batch",
                    ));
                }
                if !seen_dirs.insert(k) {
                    return Ok(());
                }
                match engine.graph.stat_path(channel, dir) {
                    Ok(st) => {
                        if st.kind != NodeKind::Directory {
                            return Err(PatchError::new(
                                PatchErrorCode::AlreadyExists,
                                "path already exists as non-directory on channel",
                            ));
                        }
                    }
                    Err(err) if err.code() == PatchErrorCode::NotFound => {
                        missing.push(dir.clone());
                    }
                    Err(err) => return Err(err),
                }
                Ok(())
            };

        if ensure_parents {
            let mut parent_targets: Vec<&BytePath> = Vec::new();
            for d in &explicit_dirs {
                parent_targets.push(d);
            }
            for (p, _) in &upserts {
                parent_targets.push(p);
            }
            for (_, to_p) in &move_pairs {
                parent_targets.push(to_p);
            }
            for target in parent_targets {
                let mut ancestors = Vec::new();
                let mut cur = parent_byte_path(target);
                while !cur.is_root() {
                    ancestors.push(cur.clone());
                    cur = parent_byte_path(&cur);
                }
                ancestors.reverse();
                for anc in ancestors {
                    maybe_add_dir(self, &anc, &mut missing_dirs)?;
                }
            }
        }
        for dir in &explicit_dirs {
            maybe_add_dir(self, dir, &mut missing_dirs)?;
        }

        let mut total_added: u64 = 0;
        let mut total_freed: u64 = 0;

        struct PlannedSplice {
            path: BytePath,
            node_root: VertexAnchor,
            left_context: ContextAnchor,
            right_context: ContextAnchor,
            deleted_spans: Vec<VertexId>,
            payload_idx: usize,
        }

        let mut new_files: Vec<(BytePath, usize)> = Vec::new();
        let mut existing_splices: Vec<PlannedSplice> = Vec::new();
        let mut payloads: Vec<&[u8]> = Vec::with_capacity(upserts.len());

        for (path, data) in &upserts {
            check_cancel(cancel)?;
            let data_len = u64::try_from(data.len()).map_err(|_| {
                PatchError::new(PatchErrorCode::Overflow, "payload length overflows u64")
            })?;
            total_added = total_added.checked_add(data_len).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "batch byte total overflows u64")
            })?;
            let payload_idx = payloads.len();
            payloads.push(data.as_slice());
            match self.graph.stat_path(channel, path) {
                Ok(stat) => {
                    if stat.kind == NodeKind::Directory {
                        return Err(PatchError::new(
                            PatchErrorCode::IsDirectory,
                            "cannot write byte stream over existing directory",
                        ));
                    }
                    let alive = self.graph.read_alive_vertices(channel, path)?;
                    let node_root = stat.root_vertex.anchor();
                    let (left_context, right_context, deleted_spans) =
                        plan_splice_anchors(node_root, &alive, 0, stat.byte_length)?;
                    let replaceable = self.graph.replaceable_path_bytes(channel, path)?;
                    total_freed = total_freed.saturating_add(replaceable);
                    existing_splices.push(PlannedSplice {
                        path: path.clone(),
                        node_root,
                        left_context,
                        right_context,
                        deleted_spans,
                        payload_idx,
                    });
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {
                    new_files.push((path.clone(), payload_idx));
                }
                Err(err) => return Err(err),
            }
        }

        let mut planned_moves: Vec<(BytePath, BytePath, VertexAnchor)> =
            Vec::with_capacity(move_pairs.len());
        for (from_path, to_path) in move_pairs {
            check_cancel(cancel)?;
            let stat = self.graph.stat_path(channel, &from_path)?;
            match self.graph.stat_path(channel, &to_path) {
                Ok(_) => {
                    return Err(PatchError::new(
                        PatchErrorCode::AlreadyExists,
                        "destination path already exists on channel",
                    ));
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {}
                Err(err) => return Err(err),
            }
            if stat.kind == NodeKind::ByteStream
                && !self.graph.list_paths(channel, Some(&to_path))?.is_empty()
            {
                return Err(PatchError::new(
                    PatchErrorCode::AlreadyExists,
                    "destination path is an existing implicit directory prefix",
                ));
            }
            if stat.kind == NodeKind::Directory {
                for desc in self.graph.list_paths(channel, Some(&from_path))? {
                    if desc.path == from_path {
                        continue;
                    }
                    let rebased = rebase_byte_path(&desc.path, &from_path, &to_path)?;
                    self.validate_path(&rebased)?;
                    match self.graph.stat_path(channel, &rebased) {
                        Ok(_) => {
                            return Err(PatchError::new(
                                PatchErrorCode::AlreadyExists,
                                "relocated descendant destination path already exists",
                            ));
                        }
                        Err(err) if err.code() == PatchErrorCode::NotFound => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            planned_moves.push((from_path, to_path, stat.root_vertex.anchor()));
        }

        let mut planned_deletes: Vec<(BytePath, VertexAnchor)> =
            Vec::with_capacity(delete_paths.len());
        for path in delete_paths {
            check_cancel(cancel)?;
            let stat = self.graph.stat_path(channel, &path)?;
            let replaceable = self.graph.replaceable_path_bytes(channel, &path)?;
            total_freed = total_freed.saturating_add(replaceable);
            planned_deletes.push((path, stat.root_vertex.anchor()));
        }

        if missing_dirs.is_empty()
            && new_files.is_empty()
            && existing_splices.is_empty()
            && planned_moves.is_empty()
            && planned_deletes.is_empty()
        {
            return Ok(None);
        }

        let mut dir_deltas: BTreeMap<Vec<u8>, isize> = BTreeMap::new();
        for dir in &missing_dirs {
            *dir_deltas
                .entry(encode_byte_path(&parent_byte_path(dir)))
                .or_insert(0) += 1;
        }
        for (path, _) in &new_files {
            *dir_deltas
                .entry(encode_byte_path(&parent_byte_path(path)))
                .or_insert(0) += 1;
        }
        for (from_path, to_path, _) in &planned_moves {
            let fp = encode_byte_path(&parent_byte_path(from_path));
            let tp = encode_byte_path(&parent_byte_path(to_path));
            if fp != tp {
                *dir_deltas.entry(fp).or_insert(0) -= 1;
                *dir_deltas.entry(tp).or_insert(0) += 1;
            }
        }
        for (path, _) in &planned_deletes {
            *dir_deltas
                .entry(encode_byte_path(&parent_byte_path(path)))
                .or_insert(0) -= 1;
        }
        self.check_directory_entry_deltas(channel, &dir_deltas)?;
        self.check_write_op_quota(total_added)?;
        self.check_workspace_quota(total_added, total_freed)?;

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let (patch_uuid, change, _, prep_meta, was_committed) =
            self.chunks.prepare_fastcdc_batch_and_change_for_channel(
                Some(channel),
                &payloads,
                cancel,
                |per_slices| {
                    let mut create_op_idx = 0u64;
                    let mut vertex_cursor = 0u64;
                    let mut ops = Vec::with_capacity(
                        missing_dirs.len()
                            + new_files.len()
                            + existing_splices.len()
                            + planned_moves.len()
                            + planned_deletes.len(),
                    );
                    for dir in &missing_dirs {
                        let placeholder_root =
                            VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
                        create_op_idx += 1;
                        ops.push(PatchOp::CreatePath {
                            path: dir.clone(),
                            kind: NodeKind::Directory,
                            node_root: placeholder_root,
                            inserted_vertices: Vec::new(),
                        });
                    }
                    for (path, payload_idx) in &new_files {
                        let placeholder_root =
                            VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
                        create_op_idx += 1;
                        let inserted_vertices = build_contiguous_vertices_at(
                            ChangeId::ZERO,
                            &mut vertex_cursor,
                            &per_slices[*payload_idx],
                        )?;
                        ops.push(PatchOp::CreatePath {
                            path: path.clone(),
                            kind: NodeKind::ByteStream,
                            node_root: placeholder_root,
                            inserted_vertices,
                        });
                    }
                    for sp in &existing_splices {
                        let inserted_vertices = build_contiguous_vertices_at(
                            ChangeId::ZERO,
                            &mut vertex_cursor,
                            &per_slices[sp.payload_idx],
                        )?;
                        ops.push(PatchOp::Splice {
                            path: sp.path.clone(),
                            node_root: sp.node_root,
                            left_context: sp.left_context,
                            right_context: sp.right_context,
                            deleted_spans: sp.deleted_spans.clone(),
                            inserted_vertices,
                        });
                    }
                    for (from_path, to_path, node_root) in &planned_moves {
                        ops.push(PatchOp::MovePath {
                            from_path: from_path.clone(),
                            to_path: to_path.clone(),
                            node_root: *node_root,
                        });
                    }
                    for (path, node_root) in &planned_deletes {
                        ops.push(PatchOp::DeletePath {
                            path: path.clone(),
                            node_root: *node_root,
                        });
                    }
                    Ok(ChangeRecord::build_content_addressed(
                        parent_deps,
                        metadata,
                        ops,
                    ))
                },
            )?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        self.commit_write_quota(total_added);
        Ok(Some(change))
    }

    fn commit_entries_atomic(
        &mut self,
        channel: ChannelId,
        entries: &[(BytePath, &[u8])],
        ensure_parent_dirs: bool,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        check_cancel(cancel)?;
        if entries.is_empty() {
            return Ok(None);
        }
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }

        // Deduplicate preserving last payload per path.
        let mut dedup_idx: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut ordered: Vec<(BytePath, &[u8])> = Vec::with_capacity(entries.len());
        for (path, data) in entries {
            check_cancel(cancel)?;
            self.validate_path(path)?;
            let data_len = u64::try_from(data.len()).map_err(|_| {
                PatchError::new(PatchErrorCode::Overflow, "payload length overflows u64")
            })?;
            if data_len > self.chunks.config().quota.max_logical_file_size {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    "payload exceeds max_logical_file_size quota",
                ));
            }
            let key = encode_byte_path(path);
            if let Some(&pos) = dedup_idx.get(&key) {
                ordered[pos].1 = data;
            } else {
                dedup_idx.insert(key, ordered.len());
                ordered.push((path.clone(), data));
            }
        }

        let mut missing_dirs: Vec<BytePath> = Vec::new();
        if ensure_parent_dirs {
            let mut seen_dirs: BTreeSet<Vec<u8>> = BTreeSet::new();
            for (path, _) in &ordered {
                let mut ancestors = Vec::new();
                let mut cur = parent_byte_path(path);
                while !cur.is_root() {
                    ancestors.push(cur.clone());
                    cur = parent_byte_path(&cur);
                }
                ancestors.reverse();
                for anc in ancestors {
                    let k = encode_byte_path(&anc);
                    if dedup_idx.contains_key(&k) {
                        return Err(PatchError::new(
                            PatchErrorCode::AlreadyExists,
                            "parent directory collides with file path in the same batch",
                        ));
                    }
                    if !seen_dirs.insert(k) {
                        continue;
                    }
                    match self.graph.stat_path(channel, &anc) {
                        Ok(st) => {
                            if st.kind != NodeKind::Directory {
                                return Err(PatchError::new(
                                    PatchErrorCode::AlreadyExists,
                                    "parent path already exists as non-directory on channel",
                                ));
                            }
                        }
                        Err(err) if err.code() == PatchErrorCode::NotFound => {
                            missing_dirs.push(anc);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }

        struct PlannedSplice {
            path: BytePath,
            node_root: VertexAnchor,
            left_context: ContextAnchor,
            right_context: ContextAnchor,
            deleted_spans: Vec<VertexId>,
            payload_idx: usize,
        }

        let mut new_paths: Vec<(BytePath, usize)> = Vec::new();
        let mut existing_splices: Vec<PlannedSplice> = Vec::new();
        let mut payloads: Vec<&[u8]> = Vec::with_capacity(ordered.len());
        let mut total_added: u64 = 0;
        let mut total_freed: u64 = 0;

        for (path, data) in ordered {
            check_cancel(cancel)?;
            let data_len = u64::try_from(data.len()).map_err(|_| {
                PatchError::new(PatchErrorCode::Overflow, "payload length overflows u64")
            })?;
            total_added = total_added.checked_add(data_len).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "batch byte total overflows u64")
            })?;
            let payload_idx = payloads.len();
            payloads.push(data);
            match self.graph.stat_path(channel, &path) {
                Ok(stat) => {
                    if stat.kind == NodeKind::Directory {
                        return Err(PatchError::new(
                            PatchErrorCode::IsDirectory,
                            "cannot write byte stream over existing directory",
                        ));
                    }
                    let alive = self.graph.read_alive_vertices(channel, &path)?;
                    let node_root = stat.root_vertex.anchor();
                    let (left_context, right_context, deleted_spans) =
                        plan_splice_anchors(node_root, &alive, 0, stat.byte_length)?;
                    let replaceable = self.graph.replaceable_path_bytes(channel, &path)?;
                    total_freed = total_freed.saturating_add(replaceable);
                    existing_splices.push(PlannedSplice {
                        path,
                        node_root,
                        left_context,
                        right_context,
                        deleted_spans,
                        payload_idx,
                    });
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {
                    new_paths.push((path, payload_idx));
                }
                Err(err) => return Err(err),
            }
        }

        let mut dir_deltas: BTreeMap<Vec<u8>, isize> = BTreeMap::new();
        for dir in &missing_dirs {
            *dir_deltas
                .entry(encode_byte_path(&parent_byte_path(dir)))
                .or_insert(0) += 1;
        }
        for (path, _) in &new_paths {
            *dir_deltas
                .entry(encode_byte_path(&parent_byte_path(path)))
                .or_insert(0) += 1;
        }
        self.check_directory_entry_deltas(channel, &dir_deltas)?;
        self.check_write_op_quota(total_added)?;
        self.check_workspace_quota(total_added, total_freed)?;

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let (patch_uuid, change, _, prep_meta, was_committed) =
            self.chunks.prepare_fastcdc_batch_and_change_for_channel(
                Some(channel),
                &payloads,
                cancel,
                |per_slices| {
                    let mut create_op_idx = 0u64;
                    let mut cursor = 0u64;
                    let mut ops = Vec::with_capacity(
                        missing_dirs.len() + new_paths.len() + existing_splices.len(),
                    );
                    for dir in &missing_dirs {
                        let placeholder_root =
                            VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
                        create_op_idx += 1;
                        ops.push(PatchOp::CreatePath {
                            path: dir.clone(),
                            kind: NodeKind::Directory,
                            node_root: placeholder_root,
                            inserted_vertices: Vec::new(),
                        });
                    }
                    for (path, payload_idx) in &new_paths {
                        let placeholder_root =
                            VertexAnchor::node_root_for_op(ChangeId::ZERO, create_op_idx)?;
                        create_op_idx += 1;
                        let inserted_vertices = build_contiguous_vertices_at(
                            ChangeId::ZERO,
                            &mut cursor,
                            &per_slices[*payload_idx],
                        )?;
                        ops.push(PatchOp::CreatePath {
                            path: path.clone(),
                            kind: NodeKind::ByteStream,
                            node_root: placeholder_root,
                            inserted_vertices,
                        });
                    }
                    for sp in &existing_splices {
                        let inserted_vertices = build_contiguous_vertices_at(
                            ChangeId::ZERO,
                            &mut cursor,
                            &per_slices[sp.payload_idx],
                        )?;
                        ops.push(PatchOp::Splice {
                            path: sp.path.clone(),
                            node_root: sp.node_root,
                            left_context: sp.left_context,
                            right_context: sp.right_context,
                            deleted_spans: sp.deleted_spans.clone(),
                            inserted_vertices,
                        });
                    }
                    Ok(ChangeRecord::build_content_addressed(
                        parent_deps,
                        metadata,
                        ops,
                    ))
                },
            )?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        self.commit_write_quota(total_added);
        Ok(Some(change))
    }

    /// Applies an exact byte-span splice `[offset .. offset + delete_len) -> insert_bytes`
    /// to an existing byte stream, splitting affected vertices cleanly at arbitrary
    /// byte offsets without copying immutable `fjall` chunk bytes.
    pub fn splice_bytes(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        splice: ByteSplice,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }

        let stat = self.graph.stat_path(channel, path)?;
        if stat.kind == NodeKind::Directory {
            return Err(PatchError::new(
                PatchErrorCode::IsDirectory,
                "cannot splice a directory node",
            ));
        }
        let delete_end = splice
            .offset
            .checked_add(splice.delete_len)
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "splice delete range overflows u64",
                )
            })?;
        if delete_end > stat.byte_length {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "splice range [{}..{}) exceeds logical byte length {}",
                    splice.offset, delete_end, stat.byte_length
                ),
            ));
        }

        let insert_len = u64::try_from(splice.insert_bytes.len()).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "insert length overflows u64")
        })?;
        let new_len = stat
            .byte_length
            .checked_sub(splice.delete_len)
            .and_then(|v| v.checked_add(insert_len))
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::Overflow,
                    "resulting byte length overflows u64",
                )
            })?;
        if new_len > self.chunks.config().quota.max_logical_file_size {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "splice exceeds max_logical_file_size quota",
            ));
        }
        self.check_write_op_quota(insert_len)?;
        let replaceable = self.graph.replaceable_path_bytes(channel, path)?;
        self.check_workspace_quota(new_len, replaceable)?;

        let alive = self.graph.read_alive_vertices(channel, path)?;
        let node_root = stat.root_vertex.anchor();
        let (left_context, right_context, deleted_spans) =
            plan_splice_anchors(node_root, &alive, splice.offset, delete_end)?;

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let (patch_uuid, change, _, prep_meta, was_committed) =
            self.chunks.prepare_fastcdc_and_change_for_channel(
                Some(channel),
                &splice.insert_bytes,
                cancel,
                |chunk_slices| {
                    let inserted_vertices =
                        build_contiguous_vertices(ChangeId::ZERO, chunk_slices)?;
                    let op = PatchOp::Splice {
                        path: path.clone(),
                        node_root,
                        left_context,
                        right_context,
                        deleted_spans,
                        inserted_vertices,
                    };
                    Ok(ChangeRecord::build_content_addressed(
                        parent_deps,
                        metadata,
                        vec![op],
                    ))
                },
            )?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        self.commit_write_quota(insert_len);
        Ok(change)
    }

    /// Reads the complete uniform byte stream of `path` on `channel` by
    /// assembling exact `(chunk_hash, chunk_off, len)` slices from `fjall`.
    pub fn read_bytes(
        &self,
        channel: ChannelId,
        path: &BytePath,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let alive = self.graph.read_alive_vertices(channel, path)?;
        let total_u64 = checked_vertex_bytes(&alive)?;
        self.check_read_op_quota(total_u64)?;
        let total = usize::try_from(total_u64).map_err(|_| {
            PatchError::new(PatchErrorCode::Overflow, "stream length does not fit usize")
        })?;
        let mut out = Vec::with_capacity(total);
        for v in alive {
            self.chunks.read_slice_into(v.chunk, &mut out, cancel)?;
        }
        self.commit_read_quota(out.len() as u64)?;
        Ok(out)
    }

    /// Bounded random-access byte-range read backed by vertex traversal and
    /// `fjall` sub-slice reads (aligned with `parru:patchfs/channel.read-range-at`).
    pub fn read_range(
        &self,
        channel: ChannelId,
        path: &BytePath,
        offset: u64,
        max_len: u64,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let per_op_limit = u64::try_from(self.chunks.config().quota.max_read_bytes_per_operation)
            .unwrap_or(u64::MAX);
        if max_len > per_op_limit {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "read_range length ({max_len} bytes) exceeds max_read_bytes_per_operation quota ({per_op_limit} bytes)"
                ),
            ));
        }
        if max_len == 0 {
            let _ = self.graph.read_alive_vertices(channel, path)?;
            return Ok(Vec::new());
        }
        let req_end = offset.checked_add(max_len).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "read_range end overflows u64")
        })?;
        let alive = self.graph.read_alive_vertices(channel, path)?;
        let total_stream = checked_vertex_bytes(&alive)?;
        let planned = total_stream.saturating_sub(offset).min(max_len);
        self.check_read_op_quota(planned)?;
        let cap = usize::try_from(planned).unwrap_or(0).min(1024 * 1024);
        let mut out = Vec::with_capacity(cap);
        let mut cursor = 0u64;

        for v in alive {
            let v_len = v.id.len();
            let v_end = cursor.checked_add(v_len).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "logical stream cursor overflow")
            })?;
            if v_end <= offset {
                cursor = v_end;
                continue;
            }
            if cursor >= req_end {
                break;
            }
            let slice_start = offset.saturating_sub(cursor);
            let slice_end = req_end.min(v_end) - cursor;
            let slice_len = slice_end - slice_start;
            let chunk_off = v.chunk.chunk_off.checked_add(slice_start).ok_or_else(|| {
                PatchError::new(PatchErrorCode::Overflow, "chunk_off overflow in read_range")
            })?;
            self.chunks.read_slice_into(
                ChunkSlice {
                    chunk_hash: v.chunk.chunk_hash,
                    chunk_off,
                    len: slice_len,
                },
                &mut out,
                cancel,
            )?;
            cursor = v_end;
        }
        self.commit_read_quota(out.len() as u64)?;
        Ok(out)
    }

    /// Atomically moves or renames a byte stream or directory (including all
    /// descendants) within `channel` via a zero-copy tree-edge `PatchOp::MovePath`
    /// change (aligned with `parru:patchfs/channel.move-path`).
    pub fn move_path(
        &mut self,
        channel: ChannelId,
        from_path: &BytePath,
        to_path: &BytePath,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        self.validate_path(from_path)?;
        self.validate_path(to_path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        if from_path == to_path {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "source and destination paths must differ",
            ));
        }
        if path_matches_prefix(to_path, from_path) {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                "cannot move directory into its own descendant",
            ));
        }

        let stat = self.graph.stat_path(channel, from_path)?;
        match self.graph.stat_path(channel, to_path) {
            Ok(_) => {
                return Err(PatchError::new(
                    PatchErrorCode::AlreadyExists,
                    "destination path already exists on channel",
                ));
            }
            Err(err) if err.code() == PatchErrorCode::NotFound => {}
            Err(err) => return Err(err),
        }
        if stat.kind == NodeKind::ByteStream
            && !self.graph.list_paths(channel, Some(to_path))?.is_empty()
        {
            return Err(PatchError::new(
                PatchErrorCode::AlreadyExists,
                "destination path is an existing implicit directory prefix",
            ));
        }
        if parent_byte_path(from_path) != parent_byte_path(to_path) {
            self.check_single_new_dir_entry(channel, to_path)?;
        }

        if stat.kind == NodeKind::Directory {
            for desc in self.graph.list_paths(channel, Some(from_path))? {
                if desc.path == *from_path {
                    continue;
                }
                let rebased = rebase_byte_path(&desc.path, from_path, to_path)?;
                self.validate_path(&rebased)?;
                match self.graph.stat_path(channel, &rebased) {
                    Ok(_) => {
                        return Err(PatchError::new(
                            PatchErrorCode::AlreadyExists,
                            "relocated descendant destination path already exists",
                        ));
                    }
                    Err(err) if err.code() == PatchErrorCode::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let op = PatchOp::MovePath {
            from_path: from_path.clone(),
            to_path: to_path.clone(),
            node_root: stat.root_vertex.anchor(),
        };
        let change = ChangeRecord::build_content_addressed(parent_deps, metadata, vec![op]);
        let (patch_uuid, prep_meta, was_committed) = self
            .chunks
            .prepare_change_record_for_channel(Some(channel), &change, cancel)?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        Ok(change)
    }

    /// Deletes a path on `channel` by committing an immutable `DeletePath` change.
    pub fn delete_path(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        self.validate_path(path)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        let stat = self.graph.stat_path(channel, path)?;
        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let parent_deps = self.graph.channel_heads(channel)?;
        let op = PatchOp::DeletePath {
            path: path.clone(),
            node_root: stat.root_vertex.anchor(),
        };
        let change = ChangeRecord::build_content_addressed(parent_deps, metadata, vec![op]);
        let (patch_uuid, prep_meta, was_committed) = self
            .chunks
            .prepare_change_record_for_channel(Some(channel), &change, cancel)?;
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        Ok(change)
    }

    /// Commutatively applies a `ChangeRecord` (typically produced on another
    /// channel) onto `target_channel`.
    pub fn apply_change(
        &mut self,
        target_channel: ChannelId,
        change: &ChangeRecord,
        cancel: &CancellationToken,
    ) -> PatchResult<ApplyOutcome> {
        check_cancel(cancel)?;
        for op in &change.ops {
            match op {
                PatchOp::CreatePath { path, .. }
                | PatchOp::Splice { path, .. }
                | PatchOp::DeletePath { path, .. }
                | PatchOp::ResolveConflict { path, .. } => {
                    self.validate_path(path)?;
                }
                PatchOp::MovePath {
                    from_path, to_path, ..
                } => {
                    self.validate_path(from_path)?;
                    self.validate_path(to_path)?;
                }
            }
        }
        let already_applied = self.graph.is_change_applied(target_channel, change.id)?;
        if !already_applied {
            let mut dir_deltas: BTreeMap<Vec<u8>, isize> = BTreeMap::new();
            let mut added: u64 = 0;
            let mut freed: u64 = 0;
            for op in &change.ops {
                match op {
                    PatchOp::CreatePath {
                        path,
                        kind,
                        inserted_vertices,
                        ..
                    } => {
                        if self.graph.stat_path(target_channel, path).is_err() {
                            *dir_deltas
                                .entry(encode_byte_path(&parent_byte_path(path)))
                                .or_insert(0) += 1;
                        }
                        if *kind == NodeKind::ByteStream {
                            for v in inserted_vertices {
                                added = added.checked_add(v.id.len()).ok_or_else(|| {
                                    PatchError::new(
                                        PatchErrorCode::Overflow,
                                        "change inserted bytes overflow u64",
                                    )
                                })?;
                            }
                        }
                    }
                    PatchOp::Splice {
                        path,
                        deleted_spans,
                        inserted_vertices,
                        ..
                    } => {
                        for v in inserted_vertices {
                            added = added.checked_add(v.id.len()).ok_or_else(|| {
                                PatchError::new(
                                    PatchErrorCode::Overflow,
                                    "change splice inserted bytes overflow u64",
                                )
                            })?;
                        }
                        let replaceable =
                            self.graph.replaceable_path_bytes(target_channel, path)?;
                        if replaceable > 0 {
                            let del_sum: u64 = deleted_spans
                                .iter()
                                .fold(0u64, |acc, s| acc.saturating_add(s.len()));
                            freed = freed.saturating_add(del_sum.min(replaceable));
                        }
                    }
                    PatchOp::DeletePath { path, .. } => {
                        if self.graph.stat_path(target_channel, path).is_ok() {
                            *dir_deltas
                                .entry(encode_byte_path(&parent_byte_path(path)))
                                .or_insert(0) -= 1;
                        }
                        let replaceable =
                            self.graph.replaceable_path_bytes(target_channel, path)?;
                        freed = freed.saturating_add(replaceable);
                    }
                    PatchOp::MovePath {
                        from_path, to_path, ..
                    } => {
                        let fp = encode_byte_path(&parent_byte_path(from_path));
                        let tp = encode_byte_path(&parent_byte_path(to_path));
                        if fp != tp {
                            if self.graph.stat_path(target_channel, from_path).is_ok() {
                                *dir_deltas.entry(fp).or_insert(0) -= 1;
                            }
                            if self.graph.stat_path(target_channel, to_path).is_err() {
                                *dir_deltas.entry(tp).or_insert(0) += 1;
                            }
                        }
                    }
                    PatchOp::ResolveConflict {
                        path,
                        action:
                            ConflictResolutionAction::ReplaceWithVertices {
                                discard_spans,
                                replacement_vertices,
                                ..
                            },
                        ..
                    } => {
                        for v in replacement_vertices {
                            added = added.checked_add(v.id.len()).ok_or_else(|| {
                                PatchError::new(
                                    PatchErrorCode::Overflow,
                                    "change conflict replacement bytes overflow u64",
                                )
                            })?;
                        }
                        let replaceable =
                            self.graph.replaceable_path_bytes(target_channel, path)?;
                        if replaceable > 0 {
                            let del_sum: u64 = discard_spans
                                .iter()
                                .fold(0u64, |acc, s| acc.saturating_add(s.len()));
                            freed = freed.saturating_add(del_sum.min(replaceable));
                        }
                    }
                    _ => {}
                }
            }
            self.check_directory_entry_deltas(target_channel, &dir_deltas)?;
            if self.max_workspace_bytes.is_some() && added > 0 {
                self.check_workspace_quota(added, freed)?;
            }
        }
        let (patch_uuid, prep_meta, was_committed) = self
            .chunks
            .prepare_change_record_for_channel(Some(target_channel), change, cancel)?;
        self.commit_prepared_change(
            target_channel,
            patch_uuid,
            change,
            &prep_meta,
            was_committed,
        )
    }

    /// Algebraically unapplies `change_id` from `channel`, rejecting requests
    /// when any other applied change structurally depends on it or when
    /// retained history invariants would be violated.
    pub fn unapply_change(
        &mut self,
        channel: ChannelId,
        change_id: ChangeId,
    ) -> PatchResult<UnapplyOutcome> {
        let out = self.graph.unapply_change(channel, change_id)?;
        self.checkpoint_if_strict()?;
        if let Some((heads, graggles, deleted_objs)) = self
            .graph
            .load_unapply_phase3_updates(channel, &out.reverted_paths)?
        {
            self.chunks
                .sync_object_heads_after_unapply(&heads, &graggles, &deleted_objs)?;
        }
        Ok(out)
    }

    /// Algebraically unapplies `change_id` from a channel resolved by `name` or `token`,
    /// preserving `PatchFsDurability::Strict` DuckDB checkpoint + `fjall v4` WAL sync.
    pub fn unapply_change_on_channel(
        &mut self,
        channel: &str,
        change_id: ChangeId,
    ) -> PatchResult<UnapplyOutcome> {
        let ch = self.resolve_channel(channel)?;
        self.unapply_change(ch.id, change_id)
    }

    /// Algebraically unapplies `change_id` from `channel`, enforcing `acl`
    /// write permissions (including the unconditional immutable `/lib/**` RO
    /// invariant and read-only `/inputs/**` guard) across every path touched by
    /// the target change before mutating the channel.
    pub fn unapply_change_with_acl(
        &mut self,
        channel: ChannelId,
        change_id: ChangeId,
        acl: &PatchFsPathAcl,
    ) -> PatchResult<UnapplyOutcome> {
        if let Some(change) = self.graph.get_change(change_id)? {
            for op in &change.ops {
                match op {
                    PatchOp::CreatePath { path, .. }
                    | PatchOp::Splice { path, .. }
                    | PatchOp::DeletePath { path, .. }
                    | PatchOp::ResolveConflict { path, .. } => {
                        acl.enforce_write(path)?;
                    }
                    PatchOp::MovePath {
                        from_path, to_path, ..
                    } => {
                        acl.enforce_move(from_path, to_path)?;
                        if let Ok(stat) = self.graph.stat_path(channel, to_path)
                            && stat.kind == NodeKind::Directory
                        {
                            for desc in self.graph.list_paths(channel, Some(to_path))? {
                                if desc.path == *to_path {
                                    continue;
                                }
                                acl.enforce_write(&desc.path)?;
                                let rebased = rebase_byte_path(&desc.path, to_path, from_path)?;
                                acl.enforce_write(&rebased)?;
                            }
                        }
                    }
                }
            }
        }
        self.unapply_change(channel, change_id)
    }

    /// Algebraically unapplies `change_id` from a channel resolved by `name` or
    /// `token` while enforcing `acl` write permissions across all touched paths.
    pub fn unapply_change_on_channel_with_acl(
        &mut self,
        channel: &str,
        change_id: ChangeId,
        acl: &PatchFsPathAcl,
    ) -> PatchResult<UnapplyOutcome> {
        let ch = self.resolve_channel(channel)?;
        self.unapply_change_with_acl(ch.id, change_id, acl)
    }

    /// Lists unresolved structured conflicts on `channel`, populating bounded
    /// leading `preview_bytes` (never line-delimited) from `PatchChunkStore`.
    pub fn list_conflicts(
        &self,
        channel: ChannelId,
        path_prefix: Option<&BytePath>,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ConflictRecord>> {
        check_cancel(cancel)?;
        if let Some(p) = path_prefix
            && !p.is_root()
        {
            self.validate_path(p)?;
        }
        let mut conflicts = self.graph.list_conflicts(channel, path_prefix)?;
        for conflict in &mut conflicts {
            for side in &mut conflict.sides {
                let mut preview = Vec::new();
                for vid in &side.vertices {
                    if preview.len() >= CONFLICT_PREVIEW_MAX_BYTES {
                        break;
                    }
                    if let Some(rec) = self.graph.get_vertex(vid.anchor())? {
                        let remaining = (CONFLICT_PREVIEW_MAX_BYTES - preview.len()) as u64;
                        let take = rec.chunk.len.min(remaining);
                        if take > 0 && rec.chunk.chunk_hash != ChunkHash::ZERO {
                            self.chunks.read_slice_into(
                                ChunkSlice {
                                    chunk_hash: rec.chunk.chunk_hash,
                                    chunk_off: rec.chunk.chunk_off,
                                    len: take,
                                },
                                &mut preview,
                                cancel,
                            )?;
                        }
                    }
                }
                side.preview_bytes = preview;
            }
        }
        Ok(conflicts)
    }

    /// Resolves a structured conflict on `channel` by committing a new
    /// causal resolution `ChangeRecord` depending on all competing sides.
    pub fn resolve_conflict(
        &mut self,
        channel: ChannelId,
        conflict_id: u64,
        resolution: ConflictResolution,
        mut metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        check_cancel(cancel)?;
        let ch_info = self.graph.get_channel(channel)?;
        if ch_info.access == AccessMode::ReadOnly {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!("channel {channel} is read-only"),
            ));
        }
        let conflicts = self.graph.list_conflicts(channel, None)?;
        let conflict = conflicts
            .into_iter()
            .find(|c| c.conflict_id == conflict_id)
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::NotFound,
                    format!("conflict {conflict_id} not found on channel {channel}"),
                )
            })?;

        let resolved_changes: Vec<ChangeId> = conflict.sides.iter().map(|s| s.change_id).collect();
        let mut parent_deps = self.graph.channel_heads(channel)?;
        parent_deps.extend(resolved_changes.iter().copied());

        let mut replace_bytes: Option<Vec<u8>> = None;
        let mut replace_ctx: Option<(Vec<VertexId>, ContextAnchor, ContextAnchor)> = None;

        let action = match resolution {
            ConflictResolution::KeepSide(winner) => {
                let winner_side = conflict
                    .sides
                    .iter()
                    .find(|s| s.change_id == winner)
                    .ok_or_else(|| {
                        PatchError::new(
                            PatchErrorCode::InvalidInput,
                            format!(
                                "winner change {winner} is not a side of conflict {conflict_id}"
                            ),
                        )
                    })?;

                match conflict.kind {
                    ConflictKind::TreeDivergence => {
                        let is_delete_winner = winner_side.vertices.is_empty()
                            && winner_side.vertex.is_empty()
                            && self.graph.get_change(winner)?.is_some_and(|ch| {
                                ch.ops.iter().any(|op| {
                                    matches!(op, PatchOp::DeletePath { path, .. } if path == &conflict.path)
                                })
                            });
                        let adopt_root = if is_delete_winner {
                            None
                        } else {
                            self.graph.get_change(winner)?.and_then(|ch| {
                                ch.ops.iter().find_map(|op| match op {
                                    PatchOp::CreatePath {
                                        path, node_root, ..
                                    } if path == &conflict.path => Some(*node_root),
                                    PatchOp::MovePath {
                                        to_path, node_root, ..
                                    } if to_path == &conflict.path => Some(*node_root),
                                    _ => None,
                                })
                            })
                        };
                        Some(ConflictResolutionAction::KeepSide {
                            winner,
                            discard_spans: Vec::new(),
                            adopt_node_root: adopt_root,
                            delete_path: is_delete_winner,
                        })
                    }
                    ConflictKind::ConcurrentEdit
                    | ConflictKind::ZombieResurrection
                    | ConflictKind::OrderCycle => {
                        let mut discard_spans = Vec::new();
                        for side in &conflict.sides {
                            if side.change_id != winner {
                                discard_spans.extend(side.vertices.iter().copied());
                            }
                        }
                        Some(ConflictResolutionAction::KeepSide {
                            winner,
                            discard_spans,
                            adopt_node_root: None,
                            delete_path: false,
                        })
                    }
                }
            }
            ConflictResolution::KeepBoth => {
                if conflict.kind == ConflictKind::TreeDivergence {
                    return Err(PatchError::new(
                        PatchErrorCode::InvalidInput,
                        "KeepBoth is invalid for TreeDivergence; choose KeepSide or ReplaceWithBytes",
                    ));
                }
                Some(ConflictResolutionAction::KeepBoth)
            }
            ConflictResolution::ReplaceWithBytes(bytes) => {
                let bytes_len = u64::try_from(bytes.len()).map_err(|_| {
                    PatchError::new(PatchErrorCode::Overflow, "replacement bytes overflow u64")
                })?;
                if bytes_len > self.chunks.config().quota.max_logical_file_size {
                    return Err(PatchError::new(
                        PatchErrorCode::QuotaExceeded,
                        "replacement exceeds max_logical_file_size quota",
                    ));
                }
                self.check_write_op_quota(bytes_len)?;

                let stat = self.graph.stat_path(channel, &conflict.path)?;
                let (discard_spans, left_context, right_context) =
                    if conflict.kind == ConflictKind::TreeDivergence {
                        let all_alive: Vec<VertexId> = if stat.kind == NodeKind::ByteStream {
                            self.graph
                                .read_alive_vertices(channel, &conflict.path)?
                                .iter()
                                .map(|v| v.id)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        (
                            all_alive,
                            ContextAnchor::NodeRoot(conflict.node_root),
                            ContextAnchor::NodeEnd(conflict.node_root),
                        )
                    } else {
                        let alive = self.graph.read_alive_vertices(channel, &conflict.path)?;
                        let discard_anchors: BTreeSet<VertexAnchor> = conflict
                            .sides
                            .iter()
                            .flat_map(|s| s.vertices.iter().map(VertexId::anchor))
                            .collect();
                        let discard_spans: Vec<VertexId> = conflict
                            .sides
                            .iter()
                            .flat_map(|s| s.vertices.iter().copied())
                            .collect();

                        let first_idx = alive
                            .iter()
                            .position(|v| discard_anchors.contains(&v.id.anchor()));
                        let last_idx = alive
                            .iter()
                            .rposition(|v| discard_anchors.contains(&v.id.anchor()));

                        let (left_ctx, right_ctx) = match (first_idx, last_idx) {
                            (Some(fi), Some(li)) => {
                                let left = if fi == 0 {
                                    ContextAnchor::NodeRoot(conflict.node_root)
                                } else {
                                    let prev = alive[fi - 1].id;
                                    ContextAnchor::AfterSpanEnd {
                                        change_id: prev.change_id,
                                        end_off: prev.end_off,
                                    }
                                };
                                let right = if li + 1 >= alive.len() {
                                    ContextAnchor::NodeEnd(conflict.node_root)
                                } else {
                                    let next = alive[li + 1].id;
                                    ContextAnchor::BeforeSpanStart {
                                        change_id: next.change_id,
                                        start_off: next.start_off,
                                    }
                                };
                                (left, right)
                            }
                            _ => {
                                let clamped_off =
                                    conflict.byte_offset.min(checked_vertex_bytes(&alive)?);
                                let (l, r, _) = plan_splice_anchors(
                                    conflict.node_root,
                                    &alive,
                                    clamped_off,
                                    clamped_off,
                                )?;
                                (l, r)
                            }
                        };
                        (discard_spans, left_ctx, right_ctx)
                    };

                let discarded_bytes: u64 = discard_spans
                    .iter()
                    .fold(0u64, |acc, s| acc.saturating_add(s.len()));
                let projected_file_len = stat
                    .byte_length
                    .saturating_sub(discarded_bytes)
                    .checked_add(bytes_len)
                    .ok_or_else(|| {
                        PatchError::new(
                            PatchErrorCode::Overflow,
                            "resulting conflict replacement byte length overflows u64",
                        )
                    })?;
                if projected_file_len > self.chunks.config().quota.max_logical_file_size {
                    return Err(PatchError::new(
                        PatchErrorCode::QuotaExceeded,
                        "replacement exceeds max_logical_file_size quota",
                    ));
                }
                let replaceable = self.graph.replaceable_path_bytes(channel, &conflict.path)?;
                self.check_workspace_quota(projected_file_len, replaceable)?;

                replace_bytes = Some(bytes);
                replace_ctx = Some((discard_spans, left_context, right_context));
                None
            }
        };

        metadata.timestamp_unix_ns = self.next_timestamp(metadata.timestamp_unix_ns);
        let written_bytes = replace_bytes
            .as_ref()
            .map(|b| u64::try_from(b.len()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let (patch_uuid, change, prep_meta, was_committed) =
            if let (Some(bytes), Some((discard_spans, left_context, right_context))) =
                (replace_bytes, replace_ctx)
            {
                let (pu, ch, _, pm, wc) = self.chunks.prepare_fastcdc_and_change_for_channel(
                    Some(channel),
                    &bytes,
                    cancel,
                    |chunk_slices| {
                        let replacement_vertices =
                            build_contiguous_vertices(ChangeId::ZERO, chunk_slices)?;
                        let op = PatchOp::ResolveConflict {
                            conflict_id,
                            path: conflict.path,
                            node_root: conflict.node_root,
                            resolved_changes,
                            action: ConflictResolutionAction::ReplaceWithVertices {
                                discard_spans,
                                left_context,
                                right_context,
                                replacement_vertices,
                            },
                        };
                        Ok(ChangeRecord::build_content_addressed(
                            parent_deps,
                            metadata,
                            vec![op],
                        ))
                    },
                )?;
                (pu, ch, pm, wc)
            } else {
                let op = PatchOp::ResolveConflict {
                    conflict_id,
                    path: conflict.path,
                    node_root: conflict.node_root,
                    resolved_changes,
                    action: action.expect("non-replace conflict action populated"),
                };
                let ch = ChangeRecord::build_content_addressed(parent_deps, metadata, vec![op]);
                let (pu, pm, wc) =
                    self.chunks
                        .prepare_change_record_for_channel(Some(channel), &ch, cancel)?;
                (pu, ch, pm, wc)
            };
        let _ =
            self.commit_prepared_change(channel, patch_uuid, &change, &prep_meta, was_committed)?;
        self.commit_write_quota(written_bytes);
        Ok(change)
    }

    pub fn diff_channels(
        &self,
        base: ChannelId,
        branch: ChannelId,
    ) -> PatchResult<Vec<ChannelDiffEntry>> {
        self.graph.diff_channels(base, branch)
    }

    /// Reclaims up to `max_chunks` unreferenced chunks from `PatchChunkStore`
    /// that are not reachable from any live channel vertex, retained undo/change
    /// history, archived deleted node, active overlay, unresolved `PREPARED`
    /// 2PC fence, or pinned snapshot (`D02-04` / `D02-05` / `D02-07`).
    pub fn collect_garbage(
        &self,
        max_chunks: usize,
        cancel: &CancellationToken,
    ) -> PatchResult<usize> {
        check_cancel(cancel)?;
        let max_allowed = self.chunks.config().quota.max_gc_chunks_per_operation;
        if max_chunks > max_allowed {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "collect_garbage max_chunks ({max_chunks}) exceeds max_gc_chunks_per_operation quota ({max_allowed})"
                ),
            ));
        }
        if max_chunks == 0 {
            return Ok(0);
        }
        if self.graph.is_ephemeral_graph()
            && self
                .chunks
                .config()
                .root
                .join("patchfs_graph.duckdb")
                .exists()
        {
            return Err(PatchError::new(
                PatchErrorCode::Conflict,
                "refusing destructive GC from ephemeral graph over persistent DuckDB workspace",
            ));
        }
        let mut referenced = self.graph.referenced_chunk_hashes()?;
        // Protect chunks referenced by any unresolved PREPARED 2PC fence.
        for (_, meta_opt, rec_opt) in self.chunks.list_prepared_fences_with_meta()? {
            if let Some(meta) = meta_opt {
                referenced.extend(meta.owned_new_chunks);
            }
            if let Some(rec) = rec_opt {
                collect_change_record_chunks(&rec, &mut referenced);
            }
        }
        let stored = self.chunks.list_chunk_hashes()?;
        let orphans: Vec<ChunkHash> = stored
            .into_iter()
            .filter(|h| !referenced.contains(h))
            .take(max_chunks)
            .collect();
        self.chunks.delete_unreferenced_chunks(&orphans, cancel)
    }
}

pub(crate) fn collect_change_record_chunks(change: &ChangeRecord, out: &mut BTreeSet<ChunkHash>) {
    for op in &change.ops {
        match op {
            PatchOp::CreatePath {
                inserted_vertices, ..
            }
            | PatchOp::Splice {
                inserted_vertices, ..
            } => {
                for v in inserted_vertices {
                    if v.chunk.chunk_hash != ChunkHash::ZERO {
                        out.insert(v.chunk.chunk_hash);
                    }
                }
            }
            PatchOp::ResolveConflict {
                action:
                    ConflictResolutionAction::ReplaceWithVertices {
                        replacement_vertices,
                        ..
                    },
                ..
            } => {
                for v in replacement_vertices {
                    if v.chunk.chunk_hash != ChunkHash::ZERO {
                        out.insert(v.chunk.chunk_hash);
                    }
                }
            }
            _ => {}
        }
    }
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

fn build_contiguous_vertices(
    change_id: ChangeId,
    chunks: &[ChunkSlice],
) -> PatchResult<Vec<VertexRecord>> {
    let mut cursor = 0u64;
    build_contiguous_vertices_at(change_id, &mut cursor, chunks)
}

fn build_contiguous_vertices_at(
    change_id: ChangeId,
    cursor: &mut u64,
    chunks: &[ChunkSlice],
) -> PatchResult<Vec<VertexRecord>> {
    let mut out = Vec::with_capacity(chunks.len());
    for &slice in chunks {
        if slice.is_empty() {
            continue;
        }
        let end_off = cursor.checked_add(slice.len).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "vertex end_off overflows u64")
        })?;
        let id = VertexId::new(change_id, *cursor, end_off)?;
        out.push(VertexRecord::new(id, slice)?);
        *cursor = end_off;
    }
    Ok(out)
}

/// Translates a logical byte-range splice `[start .. end)` on the current
/// ordered `alive` vertices into graph-anchored `(left_context, right_context,
/// deleted_spans)` so the resulting `PatchOp::Splice` commutes across concurrent
/// edits on forked channels.
fn plan_splice_anchors(
    node_root: VertexAnchor,
    alive: &[VertexRecord],
    start: u64,
    end: u64,
) -> PatchResult<(ContextAnchor, ContextAnchor, Vec<VertexId>)> {
    let mut deleted_spans = Vec::new();
    let mut left_context = ContextAnchor::NodeRoot(node_root);
    let mut right_context = ContextAnchor::NodeEnd(node_root);
    let mut found_right = false;
    let mut cursor = 0u64;

    for v in alive {
        let v_len = v.id.len();
        let v_end = cursor.checked_add(v_len).ok_or_else(|| {
            PatchError::new(PatchErrorCode::Overflow, "logical stream length overflow")
        })?;

        if v_end <= start {
            // Vertex lies strictly to the left of `start`.
            left_context = ContextAnchor::AfterSpanEnd {
                change_id: v.id.change_id,
                end_off: v.id.end_off,
            };
        } else if cursor >= end {
            // First vertex lying strictly to the right of `end`.
            if !found_right {
                right_context = ContextAnchor::BeforeSpanStart {
                    change_id: v.id.change_id,
                    start_off: v.id.start_off,
                };
                found_right = true;
            }
        } else {
            // Vertex overlaps `[start, end)` or contains a 0-length insertion point `start == end`.
            let local_start = start.saturating_sub(cursor);
            let local_end = end.min(v_end) - cursor;

            if local_start > 0 {
                // Prefix `[0 .. local_start)` of `v` remains alive immediately to the left.
                let split_off = v.id.start_off.checked_add(local_start).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "left context offset overflow")
                })?;
                left_context = ContextAnchor::AfterSpanEnd {
                    change_id: v.id.change_id,
                    end_off: split_off,
                };
            }

            if local_end > local_start {
                let del_start = v.id.start_off.checked_add(local_start).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "delete span start overflow")
                })?;
                let del_end = v.id.start_off.checked_add(local_end).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "delete span end overflow")
                })?;
                deleted_spans.push(VertexId::new(v.id.change_id, del_start, del_end)?);
            }

            if local_end < v_len && !found_right {
                // Suffix `[local_end .. v_len)` of `v` remains alive immediately to the right.
                let split_off = v.id.start_off.checked_add(local_end).ok_or_else(|| {
                    PatchError::new(PatchErrorCode::Overflow, "right context offset overflow")
                })?;
                right_context = ContextAnchor::BeforeSpanStart {
                    change_id: v.id.change_id,
                    start_off: split_off,
                };
                found_right = true;
            }
        }

        cursor = v_end;
    }

    Ok((left_context, right_context, deleted_spans))
}
