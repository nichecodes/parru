//! Experimental ALPN `"moqt"` PQC QUIC client (`#![forbid(unsafe_code)]`).
//!
//! Hardened per Wave C3 defensive review (`C1`, `H11`, `M13`):
//! - Generates a distinct per-connection pairwise `client_id` (`Uuid::now_v7()`)
//!   rather than reusing the server certificate hash (`C1`)
//! - Dedicated MCP response demultiplexer task routing by `group_id` into
//!   `mcp_waiters: DashMap<u64, oneshot::Sender<Value>>` with JSON-RPC `id` verification
//!   so concurrent `mcp_call_moqt` callers never consume each other's responses (`H11`)
//! - Scoped pending-request cleanup guards, bounded uni stream worker semaphore,
//!   aggregate FETCH object & byte ceilings, and explicit FETCH decode-error propagation (`M13`).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use uuid::Uuid;

use super::skills::{SkillMetadata, VerifiedSkillInstructions, verify_skill_instructions_hash};
use super::wire::{
    ControlMessage, FILTER_ABSOLUTE_START, FILTER_NEXT_GROUP_START, MAX_OBJECT_BYTES,
    MOQT_VERSION_DRAFT_14, MoqtWireProfile, OBJ_STATUS_END_OF_GROUP, OBJ_STATUS_END_OF_TRACK,
    OBJ_STATUS_NORMAL, STREAM_TYPE_FETCH_HEADER, STREAM_TYPE_SUBGROUP_EXPLICIT,
    STREAM_TYPE_SUBGROUP_ZERO, SubgroupHeader, read_control_frame, read_fetch_object,
    read_subgroup_header_after_type, read_subgroup_object, read_varint, write_control_frame,
    write_subgroup_header, write_subgroup_object,
};
use crate::parrud_pqc::keys::{ClientKeyLoader, DaemonDiscovery, EphemeralClientIdentity};
use crate::parrud_pqc::pqc_tls::{AlpnProtocol, PqcHandshakeEvidence};
use crate::parrud_pqc::quic::ParrudQuicConnector;

const MAX_CLIENT_UNI_WORKERS: usize = 64;
const MAX_FETCH_OBJECTS: usize = 1024;
const MAX_FETCH_TOTAL_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum MoqtClientError {
    Transport(String),
    Protocol(String),
    Timeout(String),
    HashMismatch(String),
}

impl fmt::Display for MoqtClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(m) => write!(f, "moqt transport error: {m}"),
            Self::Protocol(m) => write!(f, "moqt protocol error: {m}"),
            Self::Timeout(m) => write!(f, "moqt timeout: {m}"),
            Self::HashMismatch(m) => write!(f, "moqt skill instructionsHash mismatch: {m}"),
        }
    }
}

impl std::error::Error for MoqtClientError {}

#[derive(Clone, Debug)]
pub struct MoqtReceivedObject {
    pub subscription_id: u64,
    pub group_id: u64,
    pub subgroup_id: u64,
    pub object_id: u64,
    pub payload: Vec<u8>,
    pub end_of_group: bool,
    pub end_of_track: bool,
}

enum PendingControlReply {
    Subscribe(oneshot::Sender<Result<u64 /* track_alias */, String>>),
    Fetch(oneshot::Sender<Result<(), String>>),
    Publish(oneshot::Sender<Result<(), String>>),
}

struct SubChannel {
    subscription_id: u64,
    tx: mpsc::Sender<MoqtReceivedObject>,
}

struct PendingCtrlGuard {
    map: Arc<DashMap<u64, PendingControlReply>>,
    req_id: u64,
}

impl Drop for PendingCtrlGuard {
    fn drop(&mut self) {
        self.map.remove(&self.req_id);
    }
}

type FetchWaitersMap = Arc<DashMap<u64, oneshot::Sender<Result<Vec<MoqtReceivedObject>, String>>>>;

struct FetchWaiterGuard {
    map: FetchWaitersMap,
    req_id: u64,
}

impl Drop for FetchWaiterGuard {
    fn drop(&mut self) {
        self.map.remove(&self.req_id);
    }
}

struct McpWaiterGuard {
    map: Arc<DashMap<u64, oneshot::Sender<Value>>>,
    group_id: u64,
}

impl Drop for McpWaiterGuard {
    fn drop(&mut self) {
        self.map.remove(&self.group_id);
    }
}

struct McpControlState {
    pub_alias: u64,
    demux_task: tokio::task::JoinHandle<()>,
}

pub struct ParrudMoqtClient {
    conn: quinn::Connection,
    evidence: PqcHandshakeEvidence,
    ctrl_send: Arc<Mutex<quinn::SendStream>>,
    next_req_id: AtomicU64,
    next_pub_alias: AtomicU64,
    next_mcp_group: AtomicU64,
    pending_ctrl: Arc<DashMap<u64, PendingControlReply>>,
    alias_to_sub: Arc<DashMap<u64, SubChannel>>,
    sub_id_to_alias: Arc<DashMap<u64, u64>>,
    sub_receivers: Arc<DashMap<u64, Arc<Mutex<mpsc::Receiver<MoqtReceivedObject>>>>>,
    fetch_waiters: FetchWaitersMap,
    mcp_waiters: Arc<DashMap<u64, oneshot::Sender<Value>>>,
    client_id: String,
    mcp_control: Mutex<Option<McpControlState>>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ParrudMoqtClient {
    pub async fn connect(
        discovery: &DaemonDiscovery,
        loader: &dyn ClientKeyLoader,
        timeout: Duration,
    ) -> Result<Self, MoqtClientError> {
        let connected =
            ParrudQuicConnector::connect(discovery, loader, AlpnProtocol::Moqt, timeout)
                .await
                .map_err(|e| MoqtClientError::Transport(e.to_string()))?;
        Self::from_connected(connected.conn, connected.evidence, timeout).await
    }

    pub async fn connect_with_identity(
        discovery: &DaemonDiscovery,
        identity: &EphemeralClientIdentity,
        timeout: Duration,
    ) -> Result<Self, MoqtClientError> {
        let connected = ParrudQuicConnector::connect_with_identity(
            discovery,
            identity,
            AlpnProtocol::Moqt,
            timeout,
        )
        .await
        .map_err(|e| MoqtClientError::Transport(e.to_string()))?;
        Self::from_connected(connected.conn, connected.evidence, timeout).await
    }

    async fn from_connected(
        conn: quinn::Connection,
        evidence: PqcHandshakeEvidence,
        timeout: Duration,
    ) -> Result<Self, MoqtClientError> {
        let profile = MoqtWireProfile::Draft14;
        let (mut ctrl_send, mut ctrl_recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| MoqtClientError::Timeout("open_bi control stream timed out".to_owned()))?
            .map_err(|e| MoqtClientError::Transport(format!("open_bi: {e}")))?;

        write_control_frame(
            &mut ctrl_send,
            &ControlMessage::ClientSetup {
                supported_versions: vec![MOQT_VERSION_DRAFT_14],
                params: Vec::new(),
            },
            profile,
        )
        .await
        .map_err(|e| MoqtClientError::Protocol(e.to_string()))?;

        let setup_reply =
            tokio::time::timeout(timeout, read_control_frame(&mut ctrl_recv, profile))
                .await
                .map_err(|_| MoqtClientError::Timeout("SERVER_SETUP timed out".to_owned()))?
                .map_err(|e| MoqtClientError::Protocol(e.to_string()))?
                .ok_or_else(|| MoqtClientError::Protocol("EOF before SERVER_SETUP".to_owned()))?;
        match setup_reply {
            ControlMessage::ServerSetup {
                selected_version, ..
            } if selected_version == MOQT_VERSION_DRAFT_14 => {}
            other => {
                return Err(MoqtClientError::Protocol(format!(
                    "unexpected SERVER_SETUP reply: {other:?}"
                )));
            }
        }

        let pending_ctrl: Arc<DashMap<u64, PendingControlReply>> = Arc::new(DashMap::new());
        let alias_to_sub: Arc<DashMap<u64, SubChannel>> = Arc::new(DashMap::new());
        let sub_id_to_alias: Arc<DashMap<u64, u64>> = Arc::new(DashMap::new());
        let sub_receivers: Arc<DashMap<u64, Arc<Mutex<mpsc::Receiver<MoqtReceivedObject>>>>> =
            Arc::new(DashMap::new());
        let fetch_waiters: FetchWaitersMap = Arc::new(DashMap::new());
        let mcp_waiters: Arc<DashMap<u64, oneshot::Sender<Value>>> = Arc::new(DashMap::new());

        // Control reader background task.
        let ctrl_task = {
            let pending = Arc::clone(&pending_ctrl);
            let alias_map = Arc::clone(&alias_to_sub);
            let sub_to_alias = Arc::clone(&sub_id_to_alias);
            tokio::spawn(async move {
                while let Ok(Some(msg)) = read_control_frame(&mut ctrl_recv, profile).await {
                    match msg {
                        ControlMessage::SubscribeOk {
                            request_id,
                            track_alias,
                            ..
                        } => {
                            if let Some((_, PendingControlReply::Subscribe(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Ok(track_alias));
                            }
                        }
                        ControlMessage::SubscribeError {
                            request_id, reason, ..
                        } => {
                            if let Some((_, PendingControlReply::Subscribe(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Err(reason));
                            }
                        }
                        ControlMessage::FetchOk { request_id, .. } => {
                            if let Some((_, PendingControlReply::Fetch(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        ControlMessage::FetchError {
                            request_id, reason, ..
                        } => {
                            if let Some((_, PendingControlReply::Fetch(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Err(reason));
                            }
                        }
                        ControlMessage::PublishOk { request_id, .. } => {
                            if let Some((_, PendingControlReply::Publish(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        ControlMessage::PublishError {
                            request_id, reason, ..
                        } => {
                            if let Some((_, PendingControlReply::Publish(tx))) =
                                pending.remove(&request_id)
                            {
                                let _ = tx.send(Err(reason));
                            }
                        }
                        ControlMessage::PublishDone { request_id, .. } => {
                            if let Some((_, alias)) = sub_to_alias.remove(&request_id)
                                && let Some((_, sub)) = alias_map.remove(&alias)
                            {
                                let _ = sub.tx.try_send(MoqtReceivedObject {
                                    subscription_id: request_id,
                                    group_id: 0,
                                    subgroup_id: 0,
                                    object_id: 0,
                                    payload: Vec::new(),
                                    end_of_group: true,
                                    end_of_track: true,
                                });
                            }
                        }
                        ControlMessage::Goaway { .. } => break,
                        _ => {}
                    }
                }
            })
        };

        // Bounded unidirectional data-stream demux task (`M13`).
        let uni_task = {
            let conn = conn.clone();
            let alias_map = Arc::clone(&alias_to_sub);
            let fetches = Arc::clone(&fetch_waiters);
            let sem = Arc::new(Semaphore::new(MAX_CLIENT_UNI_WORKERS));
            tokio::spawn(async move {
                while let Ok(recv) = conn.accept_uni().await {
                    let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                        break;
                    };
                    let alias_map = Arc::clone(&alias_map);
                    let fetches = Arc::clone(&fetches);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_client_uni_stream(recv, alias_map, fetches).await;
                    });
                }
            })
        };

        // C1: Distinct per-connection pairwise client ID (never the server cert digest!).
        let client_id = format!("cli_{}", Uuid::now_v7().simple());

        Ok(Self {
            conn,
            evidence,
            ctrl_send: Arc::new(Mutex::new(ctrl_send)),
            next_req_id: AtomicU64::new(1),
            next_pub_alias: AtomicU64::new(100),
            next_mcp_group: AtomicU64::new(1),
            pending_ctrl,
            alias_to_sub,
            sub_id_to_alias,
            sub_receivers,
            fetch_waiters,
            mcp_waiters,
            client_id,
            mcp_control: Mutex::new(None),
            bg_tasks: vec![ctrl_task, uni_task],
        })
    }

    pub fn handshake_evidence(&self) -> &PqcHandshakeEvidence {
        &self.evidence
    }

    pub async fn subscribe_track(
        &self,
        namespace: &[String],
        track_name: &str,
        fill_latest: bool,
    ) -> Result<u64, MoqtClientError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx_reply, rx_reply) = oneshot::channel();
        self.pending_ctrl
            .insert(req_id, PendingControlReply::Subscribe(tx_reply));
        let _guard = PendingCtrlGuard {
            map: Arc::clone(&self.pending_ctrl),
            req_id,
        };

        let (obj_tx, obj_rx) = mpsc::channel(128);
        self.sub_receivers
            .insert(req_id, Arc::new(Mutex::new(obj_rx)));

        let filter_type = if fill_latest {
            FILTER_ABSOLUTE_START
        } else {
            FILTER_NEXT_GROUP_START
        };
        let write_res = {
            let mut w = self.ctrl_send.lock().await;
            write_control_frame(
                &mut *w,
                &ControlMessage::Subscribe {
                    request_id: req_id,
                    track_namespace: namespace.to_vec(),
                    track_name: track_name.to_owned(),
                    subscriber_priority: 20,
                    group_order: 1,
                    forward: 1,
                    filter_type,
                    params: Vec::new(),
                },
                MoqtWireProfile::Draft14,
            )
            .await
        };
        if let Err(e) = write_res {
            self.sub_receivers.remove(&req_id);
            return Err(MoqtClientError::Protocol(e.to_string()));
        }

        let alias_res = tokio::time::timeout(Duration::from_secs(10), rx_reply)
            .await
            .map_err(|_| MoqtClientError::Timeout("SUBSCRIBE_OK timed out".to_owned()))
            .and_then(|r| {
                r.map_err(|_| MoqtClientError::Transport("control stream closed".to_owned()))
            })
            .and_then(|r| r.map_err(MoqtClientError::Protocol));
        let alias = match alias_res {
            Ok(a) => a,
            Err(e) => {
                self.sub_receivers.remove(&req_id);
                return Err(e);
            }
        };

        self.sub_id_to_alias.insert(req_id, alias);
        self.alias_to_sub.insert(
            alias,
            SubChannel {
                subscription_id: req_id,
                tx: obj_tx,
            },
        );
        Ok(req_id)
    }

    pub async fn unsubscribe_track(&self, subscription_id: u64) -> Result<(), MoqtClientError> {
        if let Some((_, alias)) = self.sub_id_to_alias.remove(&subscription_id) {
            self.alias_to_sub.remove(&alias);
        }
        self.sub_receivers.remove(&subscription_id);
        let mut w = self.ctrl_send.lock().await;
        write_control_frame(
            &mut *w,
            &ControlMessage::Unsubscribe {
                request_id: subscription_id,
            },
            MoqtWireProfile::Draft14,
        )
        .await
        .map_err(|e| MoqtClientError::Protocol(e.to_string()))
    }

    pub async fn read_track_object(
        &self,
        subscription_id: u64,
        timeout: Duration,
    ) -> Result<Option<MoqtReceivedObject>, MoqtClientError> {
        let Some(rx_arc) = self
            .sub_receivers
            .get(&subscription_id)
            .map(|e| Arc::clone(e.value()))
        else {
            return Err(MoqtClientError::Protocol(format!(
                "unknown subscription_id {subscription_id}"
            )));
        };
        let mut rx = rx_arc.lock().await;
        match tokio::time::timeout(timeout, rx.recv()).await {
            Ok(Some(obj)) => Ok(Some(obj)),
            Ok(None) | Err(_) => Ok(None),
        }
    }

    pub async fn fetch_track_latest(
        &self,
        namespace: &[String],
        track_name: &str,
    ) -> Result<Vec<MoqtReceivedObject>, MoqtClientError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (ctrl_tx, ctrl_rx) = oneshot::channel();
        let (data_tx, data_rx) = oneshot::channel();
        self.pending_ctrl
            .insert(req_id, PendingControlReply::Fetch(ctrl_tx));
        self.fetch_waiters.insert(req_id, data_tx);
        let _ctrl_guard = PendingCtrlGuard {
            map: Arc::clone(&self.pending_ctrl),
            req_id,
        };
        let _fetch_guard = FetchWaiterGuard {
            map: Arc::clone(&self.fetch_waiters),
            req_id,
        };

        {
            let mut w = self.ctrl_send.lock().await;
            write_control_frame(
                &mut *w,
                &ControlMessage::Fetch {
                    request_id: req_id,
                    subscriber_priority: 45,
                    group_order: 1,
                    track_namespace: namespace.to_vec(),
                    track_name: track_name.to_owned(),
                    start_group: 0,
                    start_object: 0,
                    end_group: 0,
                    end_object: 0,
                    params: Vec::new(),
                },
                MoqtWireProfile::Draft14,
            )
            .await
            .map_err(|e| MoqtClientError::Protocol(e.to_string()))?;
        }

        let ctrl_res = tokio::time::timeout(Duration::from_secs(10), ctrl_rx)
            .await
            .map_err(|_| MoqtClientError::Timeout("FETCH_OK timed out".to_owned()))?
            .map_err(|_| MoqtClientError::Transport("control stream closed".to_owned()))?;
        if let Err(err) = ctrl_res {
            return Err(MoqtClientError::Protocol(err));
        }

        tokio::time::timeout(Duration::from_secs(10), data_rx)
            .await
            .map_err(|_| MoqtClientError::Timeout("FETCH data stream timed out".to_owned()))?
            .map_err(|_| MoqtClientError::Transport("FETCH stream closed early".to_owned()))?
            .map_err(MoqtClientError::Protocol)
    }

    /// Progressive Agent Skills discovery over MOQT:
    /// - `skill_name == None`: fetches compact `("parru", "skills") -- ("index")`
    /// - `skill_name == Some(name)`: fetches `metadata`, and if `include_instructions == true`,
    ///   lazily fetches `instructions` and verifies base64url SHA-256 `instructionsHash`!
    pub async fn discover_skills(
        &self,
        skill_name: Option<&str>,
        include_instructions: bool,
    ) -> Result<Value, MoqtClientError> {
        let Some(name) = skill_name else {
            let ns = vec!["parru".to_owned(), "skills".to_owned()];
            let objs = self.fetch_track_latest(&ns, "index").await?;
            let first = objs
                .first()
                .ok_or_else(|| MoqtClientError::Protocol("empty skills index".to_owned()))?;
            let idx: Value = serde_json::from_slice(&first.payload).map_err(|e| {
                MoqtClientError::Protocol(format!("invalid skills index json: {e}"))
            })?;
            return Ok(idx);
        };

        let ns = vec!["parru".to_owned(), "skills".to_owned(), name.to_owned()];
        let meta_objs = self.fetch_track_latest(&ns, "metadata").await?;
        let meta_obj = meta_objs.first().ok_or_else(|| {
            MoqtClientError::Protocol(format!("missing metadata for skill '{name}'"))
        })?;
        let meta: SkillMetadata = serde_json::from_slice(&meta_obj.payload)
            .map_err(|e| MoqtClientError::Protocol(format!("invalid skill metadata: {e}")))?;

        if !include_instructions {
            return Ok(json!({ "metadata": meta }));
        }

        let instr_objs = self.fetch_track_latest(&ns, "instructions").await?;
        let instr_obj = instr_objs.first().ok_or_else(|| {
            MoqtClientError::Protocol(format!("missing instructions for skill '{name}'"))
        })?;
        let instr_text = std::str::from_utf8(&instr_obj.payload)
            .map_err(|_| MoqtClientError::Protocol("non-UTF-8 skill instructions".to_owned()))?
            .to_owned();
        let verified = verify_skill_instructions_hash(&meta, &instr_text);
        if !verified {
            return Err(MoqtClientError::HashMismatch(format!(
                "skill '{name}' instructions failed SHA-256 verification"
            )));
        }
        let verified_doc = VerifiedSkillInstructions {
            id: meta.id.clone(),
            version: meta.version.clone(),
            instructions_hash: meta.instructions_hash.clone(),
            instructions: instr_text,
            hash_verified: true,
        };
        Ok(json!({
            "metadata": meta,
            "instructions": verified_doc
        }))
    }

    /// Execute an MCP `2026-07-28+` JSON-RPC request over the client-scope MOQT
    /// control request/response track pair with dedicated `group_id` demux and
    /// JSON-RPC `id` verification (`H11`).
    pub async fn mcp_call_moqt(
        &self,
        request_json: &Value,
        timeout: Duration,
    ) -> Result<Value, MoqtClientError> {
        let pub_alias = self.ensure_mcp_control_tracks().await?;
        let group_id = self.next_mcp_group.fetch_add(1, Ordering::Relaxed);
        let payload = serde_json::to_vec(request_json)
            .map_err(|e| MoqtClientError::Protocol(format!("encode mcp json: {e}")))?;

        // H11: Register waiter BEFORE transmitting request so reply is never missed or stolen!
        let (tx, rx) = oneshot::channel();
        self.mcp_waiters.insert(group_id, tx);
        let _waiter_guard = McpWaiterGuard {
            map: Arc::clone(&self.mcp_waiters),
            group_id,
        };

        let mut uni = self
            .conn
            .open_uni()
            .await
            .map_err(|e| MoqtClientError::Transport(format!("open_uni: {e}")))?;
        write_subgroup_header(
            &mut uni,
            &SubgroupHeader {
                track_alias: pub_alias,
                group_id,
                subgroup_id: 0,
                publisher_priority: 10,
            },
        )
        .await
        .map_err(|e| MoqtClientError::Protocol(e.to_string()))?;
        write_subgroup_object(&mut uni, 0, OBJ_STATUS_NORMAL, &payload, MAX_OBJECT_BYTES)
            .await
            .map_err(|e| MoqtClientError::Protocol(e.to_string()))?;
        let _ = uni.finish();

        let reply = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| MoqtClientError::Timeout("mcp_call_moqt timed out".to_owned()))?
            .map_err(|_| {
                MoqtClientError::Transport("MOQT MCP response channel closed".to_owned())
            })?;

        // H11: Verify returned JSON-RPC id matches request id when caller sent one
        // (allowing `id: null` strictly for protocol-level error responses).
        if let Some(expected_id) = request_json.get("id")
            && let Some(got_id) = reply.get("id")
            && got_id != expected_id
            && !(got_id.is_null() && reply.get("error").is_some())
        {
            return Err(MoqtClientError::Protocol(format!(
                "MOQT MCP response id mismatch: expected {expected_id}, got {got_id}"
            )));
        }
        Ok(reply)
    }

    /// Send arbitrary/malformed raw bytes on a fresh QUIC stream over this ALPN `"moqt"`
    /// connection for live adversarial isolation testing.
    pub async fn send_raw_moqt_bytes(&self, payload: &[u8]) -> Result<Value, MoqtClientError> {
        let mut uni = self
            .conn
            .open_uni()
            .await
            .map_err(|e| MoqtClientError::Transport(format!("open_uni: {e}")))?;
        let write_err = uni.write_all(payload).await.err().map(|e| e.to_string());
        let _ = uni.finish();
        let stopped = tokio::time::timeout(Duration::from_millis(200), uni.stopped())
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .map(u64::from);
        Ok(json!({
            "bytes_sent": payload.len(),
            "write_error": write_err,
            "stream_stop_code": stopped,
            "connection_closed": self.conn.close_reason().map(|r| r.to_string())
        }))
    }

    async fn ensure_mcp_control_tracks(&self) -> Result<u64, MoqtClientError> {
        let mut guard = self.mcp_control.lock().await;
        if let Some(ref st) = *guard {
            return Ok(st.pub_alias);
        }
        let ns = vec![
            "mcp".to_owned(),
            "parru".to_owned(),
            "clients".to_owned(),
            self.client_id.clone(),
            "control".to_owned(),
        ];
        // Subscribe to response track FIRST so responses are never missed!
        let resp_sub_id = self.subscribe_track(&ns, "response", false).await?;

        // Publish our request track.
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let pub_alias = self.next_pub_alias.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending_ctrl
            .insert(req_id, PendingControlReply::Publish(tx));
        let _pub_guard = PendingCtrlGuard {
            map: Arc::clone(&self.pending_ctrl),
            req_id,
        };
        {
            let mut w = self.ctrl_send.lock().await;
            write_control_frame(
                &mut *w,
                &ControlMessage::Publish {
                    request_id: req_id,
                    track_namespace: ns,
                    track_name: "request".to_owned(),
                    track_alias: pub_alias,
                    group_order: 1,
                    forward: 1,
                    params: Vec::new(),
                },
                MoqtWireProfile::Draft14,
            )
            .await
            .map_err(|e| MoqtClientError::Protocol(e.to_string()))?;
        }
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| MoqtClientError::Timeout("PUBLISH_OK timed out".to_owned()))?
            .map_err(|_| MoqtClientError::Transport("control stream closed".to_owned()))?
            .map_err(MoqtClientError::Protocol)?;

        // Spawn single dedicated response demultiplexer task (`H11`).
        let rx_arc = self
            .sub_receivers
            .get(&resp_sub_id)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| MoqtClientError::Protocol("missing response receiver".to_owned()))?;
        let waiters = Arc::clone(&self.mcp_waiters);
        let demux_task = tokio::spawn(async move {
            let mut rx = rx_arc.lock().await;
            while let Some(obj) = rx.recv().await {
                if obj.payload.is_empty() {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_slice::<Value>(&obj.payload)
                    && (parsed.get("result").is_some() || parsed.get("error").is_some())
                    && let Some((_, waiter)) = waiters.remove(&obj.group_id)
                {
                    let _ = waiter.send(parsed);
                }
            }
        });

        *guard = Some(McpControlState {
            pub_alias,
            demux_task,
        });
        Ok(pub_alias)
    }

    pub fn close(&self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"client_close");
        if let Ok(mut guard) = self.mcp_control.try_lock()
            && let Some(st) = guard.take()
        {
            st.demux_task.abort();
        }
        for task in &self.bg_tasks {
            task.abort();
        }
    }
}

impl Drop for ParrudMoqtClient {
    fn drop(&mut self) {
        self.close();
    }
}

async fn handle_client_uni_stream(
    mut recv: quinn::RecvStream,
    alias_to_sub: Arc<DashMap<u64, SubChannel>>,
    fetch_waiters: FetchWaitersMap,
) {
    let Ok(Some(stream_type)) = read_varint(&mut recv).await else {
        return;
    };
    if stream_type == STREAM_TYPE_FETCH_HEADER {
        let Ok(Some(request_id)) = read_varint(&mut recv).await else {
            return;
        };
        let mut items = Vec::new();
        let mut total_bytes = 0usize;
        let result: Result<Vec<MoqtReceivedObject>, String> = loop {
            match read_fetch_object(&mut recv, MAX_OBJECT_BYTES).await {
                Ok(Some(fo)) => {
                    if !fo.payload.is_empty() || fo.status != OBJ_STATUS_NORMAL {
                        if items.len() >= MAX_FETCH_OBJECTS {
                            break Err("FETCH response exceeded MAX_FETCH_OBJECTS".to_owned());
                        }
                        total_bytes = total_bytes.saturating_add(fo.payload.len());
                        if total_bytes > MAX_FETCH_TOTAL_BYTES {
                            break Err("FETCH response exceeded MAX_FETCH_TOTAL_BYTES".to_owned());
                        }
                        items.push(MoqtReceivedObject {
                            subscription_id: request_id,
                            group_id: fo.group_id,
                            subgroup_id: fo.subgroup_id,
                            object_id: fo.object_id,
                            payload: fo.payload,
                            end_of_group: fo.status == OBJ_STATUS_END_OF_GROUP,
                            end_of_track: fo.status == OBJ_STATUS_END_OF_TRACK,
                        });
                    }
                }
                Ok(None) => break Ok(items),
                Err(e) => break Err(format!("FETCH decode error: {e}")),
            }
        };
        if let Some((_, tx)) = fetch_waiters.remove(&request_id) {
            let _ = tx.send(result);
        }
    } else if stream_type == STREAM_TYPE_SUBGROUP_ZERO
        || stream_type == STREAM_TYPE_SUBGROUP_EXPLICIT
    {
        let Ok(hdr) = read_subgroup_header_after_type(&mut recv, stream_type).await else {
            return;
        };
        let Some(sub) = alias_to_sub
            .get(&hdr.track_alias)
            .map(|e| (e.subscription_id, e.tx.clone()))
        else {
            return;
        };
        let mut prev_id = None;
        while let Ok(Some(obj)) = read_subgroup_object(&mut recv, prev_id, MAX_OBJECT_BYTES).await {
            prev_id = Some(obj.object_id);
            if obj.payload.is_empty() && obj.status == OBJ_STATUS_NORMAL {
                continue;
            }
            let _ = sub
                .1
                .send(MoqtReceivedObject {
                    subscription_id: sub.0,
                    group_id: hdr.group_id,
                    subgroup_id: hdr.subgroup_id,
                    object_id: obj.object_id,
                    payload: obj.payload,
                    end_of_group: obj.status == OBJ_STATUS_END_OF_GROUP,
                    end_of_track: obj.status == OBJ_STATUS_END_OF_TRACK,
                })
                .await;
        }
    }
}
