//! Bounded durable pub/sub MOQT track broker & mandatory stateful `RedactionStream`
//! task event publisher (`#![forbid(unsafe_code)]`).
//!
//! Hardened per Wave C3 defensive review (`H8`, `M11`, `M12`):
//! - Atomic `budget_lock` global reservation enforcing hard `16 MiB` RAM cap +
//!   `MAX_TRACKS = 1024` + pruning empty unpinned ended tracks (`H8`)
//! - Strictly non-blocking `try_send` fan-out (`cap = 64` per subscriber): slow/stalled
//!   subscribers are evicted via out-of-band `evict_tx` with `TooFarBehind`, while
//!   normal `end_track()` delivers `BrokerDelivery::Done(TrackEnded)` strictly in FIFO
//!   queue order AFTER all queued objects (`M12`)
//! - **Stateful `RedactionStream`:** `MoqtTaskEventSink` maintains ONE persistent
//!   `RedactionStream` for `stdout` and ONE for `stderr` per task, calling `write_chunk()`
//!   per chunk, `end_region()` at `on_log_eof()`, and pruning leaked entries if a terminal
//!   status arrives without EOF (`M11`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use dashmap::DashMap;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::wire::PublishDoneReason;
use crate::parrud::mcp::dispatch::redact_json_value;
use crate::parrud::mcp::{TaskEventSink, TaskLogStreamKind};
use crate::parrud_pqc::secrets_overlay::SessionRedactor;
use crate::secrets::{RedactionStream, Redactor};

pub const DEFAULT_TRACK_RING_MAX_OBJECTS: usize = 256;
pub const DEFAULT_TRACK_RING_MAX_BYTES: usize = 512 * 1024;
pub const DEFAULT_GLOBAL_BROKER_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_SUBSCRIBER_QUEUE_CAP: usize = 64;
pub const MAX_BROKER_TRACKS: usize = 1024;

pub type SubscriberId = u64;

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FullTrackName {
    pub namespace: Vec<String>,
    pub name: String,
}

impl FullTrackName {
    pub fn new(
        namespace: impl IntoIterator<Item = impl Into<String>>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into_iter().map(Into::into).collect(),
            name: name.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MoqtStoredObject {
    pub group_id: u64,
    pub subgroup_id: u64,
    pub object_id: u64,
    pub priority: u8,
    pub payload: Bytes,
    pub end_of_group: bool,
    pub end_of_track: bool,
}

#[derive(Clone, Debug)]
pub enum BrokerDelivery {
    Object(Arc<MoqtStoredObject>),
    Done(PublishDoneReason),
}

struct SubscriberEntry {
    tx: mpsc::Sender<BrokerDelivery>,
    /// Reserved EXCLUSIVELY for exceptional slow-subscriber eviction (`TooFarBehind`),
    /// never fired for normal `TrackEnded` so FIFO queue order is preserved (`M12`).
    evict_tx: Option<oneshot::Sender<PublishDoneReason>>,
}

struct TrackState {
    ring: VecDeque<Arc<MoqtStoredObject>>,
    ring_bytes: usize,
    next_group_id: u64,
    next_object_id: u64,
    ended: bool,
    pinned: bool, // public skills/catalog stay pinned during LRU eviction
    last_touched: Instant,
    subscribers: BTreeMap<SubscriberId, SubscriberEntry>,
}

impl TrackState {
    fn new(pinned: bool) -> Self {
        Self {
            ring: VecDeque::new(),
            ring_bytes: 0,
            next_group_id: 0,
            next_object_id: 0,
            ended: false,
            pinned,
            last_touched: Instant::now(),
            subscribers: BTreeMap::new(),
        }
    }
}

pub struct MoqtBroker {
    tracks: DashMap<FullTrackName, Arc<Mutex<TrackState>>>,
    /// Serializes global byte reservation, LRU eviction, and track-map pruning (`H8`).
    budget_lock: Mutex<()>,
    global_bytes: AtomicUsize,
    global_max_bytes: usize,
    track_max_objects: usize,
    track_max_bytes: usize,
    subscriber_queue_cap: usize,
    next_sub_id: AtomicU64,
    total_published: AtomicU64,
    slow_evictions: AtomicU64,
}

impl MoqtBroker {
    pub fn new(global_max_bytes: usize, subscriber_queue_cap: usize) -> Self {
        Self {
            tracks: DashMap::new(),
            budget_lock: Mutex::new(()),
            global_bytes: AtomicUsize::new(0),
            global_max_bytes: global_max_bytes.max(64 * 1024),
            track_max_objects: DEFAULT_TRACK_RING_MAX_OBJECTS,
            track_max_bytes: DEFAULT_TRACK_RING_MAX_BYTES,
            subscriber_queue_cap: subscriber_queue_cap.max(1),
            next_sub_id: AtomicU64::new(1),
            total_published: AtomicU64::new(0),
            slow_evictions: AtomicU64::new(0),
        }
    }

    pub fn stored_bytes(&self) -> usize {
        self.global_bytes.load(Ordering::Relaxed)
    }

    pub fn track_count(&self) -> usize {
        self.tracks.len()
    }

    pub fn total_objects_published(&self) -> u64 {
        self.total_published.load(Ordering::Relaxed)
    }

    pub fn slow_subscriber_evictions(&self) -> u64 {
        self.slow_evictions.load(Ordering::Relaxed)
    }

    pub fn track_exists(&self, track: &FullTrackName) -> bool {
        self.tracks.contains_key(track)
    }

    fn get_or_create_track(&self, track: &FullTrackName, pinned: bool) -> Arc<Mutex<TrackState>> {
        if let Some(existing) = self.tracks.get(track) {
            return Arc::clone(existing.value());
        }
        // Bound track cardinality by pruning oldest unpinned inactive tracks (H8).
        if self.tracks.len() >= MAX_BROKER_TRACKS {
            self.prune_inactive_tracks();
        }
        let state = Arc::new(Mutex::new(TrackState::new(pinned)));
        let entry = self
            .tracks
            .entry(track.clone())
            .or_insert_with(|| Arc::clone(&state));
        Arc::clone(entry.value())
    }

    /// Publish an object into `track` (either appending to current group or starting a
    /// new group when `new_group == true`). Fan-out is strictly non-blocking (`try_send`).
    pub fn publish_object(
        &self,
        track: &FullTrackName,
        payload: Bytes,
        priority: u8,
        new_group: bool,
        end_of_group: bool,
        pinned: bool,
    ) -> Arc<MoqtStoredObject> {
        let obj_len = payload.len();
        let state_arc = self.get_or_create_track(track, pinned);

        let _budget_guard = self
            .budget_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fits_ring =
            obj_len <= self.track_max_bytes && self.enforce_global_budget_locked(obj_len);

        let mut guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_touched = Instant::now();
        if pinned {
            guard.pinned = true;
        }
        let (group_id, object_id) = if new_group {
            let g = guard.next_group_id;
            guard.next_group_id = g.saturating_add(1);
            guard.next_object_id = 1;
            (g, 0)
        } else {
            let g = guard.next_group_id.saturating_sub(1);
            let o = guard.next_object_id;
            guard.next_object_id = o.saturating_add(1);
            if guard.next_group_id == 0 {
                guard.next_group_id = 1;
            }
            (g, o)
        };
        let obj = Arc::new(MoqtStoredObject {
            group_id,
            subgroup_id: 0,
            object_id,
            priority,
            payload,
            end_of_group,
            end_of_track: false,
        });

        // Hard bounded ring buffer retention (H8): never exceed track_max_bytes or global_max_bytes.
        if fits_ring {
            guard.ring.push_back(Arc::clone(&obj));
            guard.ring_bytes = guard.ring_bytes.saturating_add(obj_len);
            self.global_bytes.fetch_add(obj_len, Ordering::Relaxed);
            while guard.ring.len() > self.track_max_objects
                || guard.ring_bytes > self.track_max_bytes
            {
                if let Some(evicted) = guard.ring.pop_front() {
                    let sz = evicted.payload.len();
                    guard.ring_bytes = guard.ring_bytes.saturating_sub(sz);
                    self.sub_global_bytes(sz);
                } else {
                    break;
                }
            }
        }

        self.fanout_nonblocking(&mut guard, &obj);
        self.total_published.fetch_add(1, Ordering::Relaxed);
        obj
    }

    /// Publish an object with an explicit `(group_id, object_id)` (used for MCP
    /// request/response group correlation per `draft-jennings` §3.3).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_object_at_group(
        &self,
        track: &FullTrackName,
        group_id: u64,
        subgroup_id: u64,
        object_id: u64,
        payload: Bytes,
        priority: u8,
        end_of_group: bool,
    ) -> Arc<MoqtStoredObject> {
        let obj_len = payload.len();
        let state_arc = self.get_or_create_track(track, false);

        let _budget_guard = self
            .budget_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fits_ring =
            obj_len <= self.track_max_bytes && self.enforce_global_budget_locked(obj_len);

        let mut guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_touched = Instant::now();
        let obj = Arc::new(MoqtStoredObject {
            group_id,
            subgroup_id,
            object_id,
            priority,
            payload,
            end_of_group,
            end_of_track: false,
        });
        if fits_ring {
            guard.ring.push_back(Arc::clone(&obj));
            guard.ring_bytes = guard.ring_bytes.saturating_add(obj_len);
            self.global_bytes.fetch_add(obj_len, Ordering::Relaxed);
            while guard.ring.len() > self.track_max_objects
                || guard.ring_bytes > self.track_max_bytes
            {
                if let Some(evicted) = guard.ring.pop_front() {
                    let sz = evicted.payload.len();
                    guard.ring_bytes = guard.ring_bytes.saturating_sub(sz);
                    self.sub_global_bytes(sz);
                } else {
                    break;
                }
            }
        }
        self.fanout_nonblocking(&mut guard, &obj);
        self.total_published.fetch_add(1, Ordering::Relaxed);
        obj
    }

    fn fanout_nonblocking(&self, guard: &mut TrackState, obj: &Arc<MoqtStoredObject>) {
        let mut evicted_subs = Vec::new();
        for (&sub_id, entry) in &guard.subscribers {
            match entry.tx.try_send(BrokerDelivery::Object(Arc::clone(obj))) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    evicted_subs.push((sub_id, Some(PublishDoneReason::TooFarBehind)));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    evicted_subs.push((sub_id, None));
                }
            }
        }
        for (sub_id, reason) in evicted_subs {
            if let Some(mut removed) = guard.subscribers.remove(&sub_id)
                && let Some(r) = reason
            {
                self.slow_evictions.fetch_add(1, Ordering::Relaxed);
                if let Some(evict_tx) = removed.evict_tx.take() {
                    let _ = evict_tx.send(r);
                }
            }
        }
    }

    /// End a track cleanly. M12: Delivers `BrokerDelivery::Done(reason)` strictly
    /// in-queue (WITHOUT firing out-of-band `evict_tx`) so normal track completion
    /// never overtakes queued log objects!
    pub fn end_track(&self, track: &FullTrackName, reason: PublishDoneReason) {
        let Some(state_arc) = self.tracks.get(track).map(|e| Arc::clone(e.value())) else {
            return;
        };
        let mut guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.ended = true;
        guard.last_touched = Instant::now();
        let subs = std::mem::take(&mut guard.subscribers);
        for (_, sub) in subs {
            // Queue Done in FIFO order; drop `evict_tx` without sending so the sender
            // drains all previously queued objects before observing `Done(reason)`!
            let _ = sub.tx.try_send(BrokerDelivery::Done(reason));
        }
    }

    /// Subscribe to `track`, returning `(subscriber_id, fill_snapshot, live_rx, evict_rx)`.
    /// When `fill_latest` is true, returns all currently retained objects in ring order
    /// before live delivery resumes (atomic catch-up).
    pub fn subscribe(
        &self,
        track: &FullTrackName,
        fill_latest: bool,
    ) -> (
        SubscriberId,
        Vec<Arc<MoqtStoredObject>>,
        mpsc::Receiver<BrokerDelivery>,
        oneshot::Receiver<PublishDoneReason>,
    ) {
        let state_arc = self.get_or_create_track(track, false);
        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.subscriber_queue_cap);
        let (evict_tx, evict_rx) = oneshot::channel();
        let mut guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_touched = Instant::now();
        let snapshot = if fill_latest {
            guard.ring.iter().cloned().collect()
        } else {
            Vec::new()
        };
        if guard.ended {
            let _ = tx.try_send(BrokerDelivery::Done(PublishDoneReason::TrackEnded));
        } else {
            guard.subscribers.insert(
                sub_id,
                SubscriberEntry {
                    tx,
                    evict_tx: Some(evict_tx),
                },
            );
        }
        (sub_id, snapshot, rx, evict_rx)
    }

    pub fn unsubscribe(&self, track: &FullTrackName, sub_id: SubscriberId) {
        if let Some(state_arc) = self.tracks.get(track).map(|e| Arc::clone(e.value())) {
            let mut guard = state_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.subscribers.remove(&sub_id);
        }
    }

    /// Fetch the latest retained group (or all retained objects if single-group log track).
    pub fn fetch_latest(&self, track: &FullTrackName) -> Vec<Arc<MoqtStoredObject>> {
        let Some(state_arc) = self.tracks.get(track).map(|e| Arc::clone(e.value())) else {
            return Vec::new();
        };
        let guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.ring.is_empty() {
            return Vec::new();
        }
        let latest_group = guard.ring.back().map_or(0, |o| o.group_id);
        guard
            .ring
            .iter()
            .filter(|o| o.group_id == latest_group)
            .cloned()
            .collect()
    }

    /// Fetch objects in `[start_group..=end_group]` for deterministic reconnect replay.
    pub fn fetch_range(
        &self,
        track: &FullTrackName,
        start_group: u64,
        end_group: u64,
    ) -> Vec<Arc<MoqtStoredObject>> {
        let Some(state_arc) = self.tracks.get(track).map(|e| Arc::clone(e.value())) else {
            return Vec::new();
        };
        let guard = state_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .ring
            .iter()
            .filter(|o| o.group_id >= start_group && o.group_id <= end_group)
            .cloned()
            .collect()
    }

    fn sub_global_bytes(&self, amount: usize) {
        let _ = self
            .global_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(amount))
            });
    }

    fn prune_inactive_tracks(&self) {
        let mut removable: Vec<(FullTrackName, Instant, bool)> = Vec::new();
        for entry in self.tracks.iter() {
            if let Ok(guard) = entry.value().try_lock()
                && !guard.pinned
                && guard.subscribers.is_empty()
            {
                removable.push((entry.key().clone(), guard.last_touched, guard.ended));
            }
        }
        removable.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let target_remove = self.tracks.len().saturating_sub(MAX_BROKER_TRACKS / 2);
        for (name, _, _) in removable.into_iter().take(target_remove.max(1)) {
            if let Some((_, state_arc)) = self.tracks.remove(&name) {
                let mut guard = state_arc
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let sz = guard.ring_bytes;
                guard.ring.clear();
                guard.ring_bytes = 0;
                self.sub_global_bytes(sz);
            }
        }
    }

    /// Caller MUST hold `self.budget_lock`. Returns `true` if `incoming_bytes` fits
    /// within `global_max_bytes` after LRU eviction, `false` otherwise (`H8`).
    fn enforce_global_budget_locked(&self, incoming_bytes: usize) -> bool {
        if incoming_bytes > self.global_max_bytes {
            return false;
        }
        if self
            .global_bytes
            .load(Ordering::Relaxed)
            .saturating_add(incoming_bytes)
            <= self.global_max_bytes
        {
            return true;
        }
        let mut candidates: Vec<(FullTrackName, Instant, bool)> = Vec::new();
        for entry in self.tracks.iter() {
            if let Ok(guard) = entry.value().try_lock()
                && !guard.pinned
                && !guard.ring.is_empty()
            {
                candidates.push((entry.key().clone(), guard.last_touched, guard.ended));
            }
        }
        // Evict ended tracks first, then oldest unpinned tracks.
        candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let mut emptied_tracks = Vec::new();
        for (name, _, _) in candidates {
            if self
                .global_bytes
                .load(Ordering::Relaxed)
                .saturating_add(incoming_bytes)
                <= self.global_max_bytes
            {
                break;
            }
            if let Some(state_arc) = self.tracks.get(&name).map(|e| Arc::clone(e.value())) {
                let mut guard = state_arc
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while let Some(evicted) = guard.ring.pop_front() {
                    let sz = evicted.payload.len();
                    guard.ring_bytes = guard.ring_bytes.saturating_sub(sz);
                    self.sub_global_bytes(sz);
                    if self
                        .global_bytes
                        .load(Ordering::Relaxed)
                        .saturating_add(incoming_bytes)
                        <= self.global_max_bytes
                    {
                        break;
                    }
                }
                if guard.ring.is_empty() && guard.ended && guard.subscribers.is_empty() {
                    emptied_tracks.push(name);
                }
            }
        }
        for name in emptied_tracks {
            self.tracks.remove(&name);
        }
        self.global_bytes
            .load(Ordering::Relaxed)
            .saturating_add(incoming_bytes)
            <= self.global_max_bytes
    }
}

// ---------------------------------------------------------------------------
// Mandatory Stateful `RedactionStream` Task Event Publisher
// ---------------------------------------------------------------------------

struct TaskLogRedactionState {
    stdout_stream: RedactionStream,
    stderr_stream: RedactionStream,
    seq: u64,
}

/// Bridges `McpCore`'s `TaskEventSink` onto durable MOQT task log & status tracks,
/// guaranteeing EVERY published byte passes through stateful `RedactionStream`
/// BEFORE entering [`MoqtBroker`] or hitting any QUIC stream.
pub struct MoqtTaskEventSink {
    broker: Arc<MoqtBroker>,
    streams: DashMap<String, Mutex<TaskLogRedactionState>>,
}

impl MoqtTaskEventSink {
    pub fn new(broker: Arc<MoqtBroker>) -> Self {
        Self {
            broker,
            streams: DashMap::new(),
        }
    }

    fn publish_redacted_log_object(
        &self,
        task_id: &str,
        principal_id: &str,
        stream: TaskLogStreamKind,
        seq: u64,
        redacted_bytes: &[u8],
    ) {
        if redacted_bytes.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(redacted_bytes).into_owned();
        let payload = serde_json::to_vec(&json!({
            "task_id": task_id,
            "stream": stream,
            "seq": seq,
            "text": text
        }))
        .unwrap_or_default();
        let bytes = Bytes::from(payload);

        // Publish on concise Parru track `("parru", "tasks", task_id) -- ("logs")`.
        let alias_track = FullTrackName::new(["parru", "tasks", task_id], "logs");
        self.broker
            .publish_object(&alias_track, bytes.clone(), 95, false, false, false);

        // Publish on canonical `draft-jennings` client-scope track.
        if !principal_id.is_empty() {
            let canonical = FullTrackName::new(
                ["mcp", "parru", "clients", principal_id, "tasks", task_id],
                "logs",
            );
            self.broker
                .publish_object(&canonical, bytes, 95, false, false, false);
        }
    }
}

impl TaskEventSink for MoqtTaskEventSink {
    fn on_status_change(
        &self,
        task_id: &str,
        principal_id: &str,
        mut detailed_task_json: Value,
        redactor: Arc<Redactor>,
    ) {
        let is_terminal = matches!(
            detailed_task_json.get("status").and_then(Value::as_str),
            Some("completed" | "failed" | "cancelled")
        );
        let sess_redactor = SessionRedactor::from_redactor(Arc::clone(&redactor));
        redact_json_value(&mut detailed_task_json, &sess_redactor);
        let raw = serde_json::to_vec(&detailed_task_json).unwrap_or_else(|_| b"{}".to_vec());
        // Defense-in-depth byte-level redaction over serialized JSON.
        let safe_bytes = Bytes::from(redactor.redact_bytes(&raw));

        let alias_track = FullTrackName::new(["parru", "tasks", task_id], "status");
        self.broker
            .publish_object(&alias_track, safe_bytes.clone(), 15, true, true, false);

        if !principal_id.is_empty() {
            let canonical = FullTrackName::new(
                ["mcp", "parru", "clients", principal_id, "tasks", task_id],
                "state",
            );
            self.broker
                .publish_object(&canonical, safe_bytes, 15, true, true, false);
        }

        // M11: If a task reaches terminal status cleanly or abnormally, ensure any
        // lingering redaction stream state is finalized/pruned cleanly!
        if is_terminal {
            self.on_log_eof(task_id, principal_id);
        }
    }

    fn on_log_chunk(
        &self,
        task_id: &str,
        principal_id: &str,
        stream: TaskLogStreamKind,
        raw_bytes: &[u8],
        redactor: Arc<Redactor>,
    ) {
        if raw_bytes.is_empty() {
            return;
        }
        let state_entry = self.streams.entry(task_id.to_owned()).or_insert_with(|| {
            Mutex::new(TaskLogRedactionState {
                stdout_stream: RedactionStream::new(Arc::clone(&redactor)),
                stderr_stream: RedactionStream::new(Arc::clone(&redactor)),
                seq: 0,
            })
        });
        let (seq, safe_out) = {
            let mut guard = state_entry
                .value()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut out = Vec::with_capacity(raw_bytes.len());
            match stream {
                TaskLogStreamKind::Stdout => guard.stdout_stream.write_chunk(raw_bytes, &mut out),
                TaskLogStreamKind::Stderr => guard.stderr_stream.write_chunk(raw_bytes, &mut out),
            }
            if out.is_empty() {
                return;
            }
            let seq = guard.seq;
            guard.seq = seq.saturating_add(1);
            (seq, out)
        };
        drop(state_entry);
        self.publish_redacted_log_object(task_id, principal_id, stream, seq, &safe_out);
    }

    fn on_log_eof(&self, task_id: &str, principal_id: &str) {
        if let Some((_, state_mutex)) = self.streams.remove(task_id) {
            let mut guard = state_mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut stdout_tail = Vec::new();
            guard.stdout_stream.end_region(&mut stdout_tail);
            if !stdout_tail.is_empty() {
                let seq = guard.seq;
                guard.seq = seq.saturating_add(1);
                self.publish_redacted_log_object(
                    task_id,
                    principal_id,
                    TaskLogStreamKind::Stdout,
                    seq,
                    &stdout_tail,
                );
            }
            let mut stderr_tail = Vec::new();
            guard.stderr_stream.end_region(&mut stderr_tail);
            if !stderr_tail.is_empty() {
                let seq = guard.seq;
                guard.seq = seq.saturating_add(1);
                self.publish_redacted_log_object(
                    task_id,
                    principal_id,
                    TaskLogStreamKind::Stderr,
                    seq,
                    &stderr_tail,
                );
            }
        }
        let alias_track = FullTrackName::new(["parru", "tasks", task_id], "logs");
        self.broker
            .end_track(&alias_track, PublishDoneReason::TrackEnded);
        if !principal_id.is_empty() {
            let canonical = FullTrackName::new(
                ["mcp", "parru", "clients", principal_id, "tasks", task_id],
                "logs",
            );
            self.broker
                .end_track(&canonical, PublishDoneReason::TrackEnded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_chunk_split_secret_is_redacted_with_zero_raw_bytes_in_broker() {
        let broker = Arc::new(MoqtBroker::new(
            DEFAULT_GLOBAL_BROKER_MAX_BYTES,
            DEFAULT_SUBSCRIBER_QUEUE_CAP,
        ));
        let sink = MoqtTaskEventSink::new(Arc::clone(&broker));
        let redactor = Arc::new(Redactor::from_secrets([b"sk-split-secret-999".as_slice()]));

        let track = FullTrackName::new(["parru", "tasks", "tsk_test"], "logs");
        let (_sub_id, _, mut rx, _evict) = broker.subscribe(&track, false);

        // Split the secret right down the middle across two separate chunks!
        sink.on_log_chunk(
            "tsk_test",
            "p1",
            TaskLogStreamKind::Stdout,
            b"before sk-split-",
            Arc::clone(&redactor),
        );
        sink.on_log_chunk(
            "tsk_test",
            "p1",
            TaskLogStreamKind::Stdout,
            b"secret-999 after",
            Arc::clone(&redactor),
        );
        sink.on_log_eof("tsk_test", "p1");

        let mut combined = String::new();
        let mut saw_done = false;
        while let Ok(delivery) = rx.try_recv() {
            match delivery {
                BrokerDelivery::Object(obj) => {
                    assert!(!saw_done, "object arrived after TrackEnded!");
                    let s = std::str::from_utf8(&obj.payload).unwrap();
                    assert!(!s.contains("sk-split-"), "leaked secret prefix in {s}");
                    assert!(!s.contains("secret-999"), "leaked secret suffix in {s}");
                    combined.push_str(s);
                }
                BrokerDelivery::Done(PublishDoneReason::TrackEnded) => {
                    saw_done = true;
                }
                BrokerDelivery::Done(_) => {}
            }
        }
        assert!(saw_done, "expected FIFO TrackEnded after all objects");
        assert!(
            combined.contains("[REDACTED]"),
            "missing [REDACTED] in {combined}"
        );

        // Verify ring-buffer replay (`fetch_latest`) also has zero raw secret bytes!
        for obj in broker.fetch_latest(&track) {
            let s = std::str::from_utf8(&obj.payload).unwrap();
            assert!(!s.contains("sk-split-"));
            assert!(!s.contains("secret-999"));
        }
    }

    #[test]
    fn slow_subscriber_is_evicted_nonblocking_with_too_far_behind() {
        let broker = Arc::new(MoqtBroker::new(DEFAULT_GLOBAL_BROKER_MAX_BYTES, 4));
        let track = FullTrackName::new(["parru", "tasks", "tsk_slow"], "logs");
        let (_sub_id, _, _rx_stalled, mut evict_rx) = broker.subscribe(&track, false);

        for i in 0..20 {
            broker.publish_object(
                &track,
                Bytes::from(format!("chunk-{i}")),
                95,
                false,
                false,
                false,
            );
        }
        assert_eq!(
            evict_rx.try_recv().unwrap(),
            PublishDoneReason::TooFarBehind
        );
        assert_eq!(broker.slow_subscriber_evictions(), 1);
    }
}
