//! Per-connection MOQT session state machine (`#![forbid(unsafe_code)]`).
//!
//! Hardened per Wave C3 defensive review (`C1`, `H9`, `H10`, `M12`):
//! - Async `authorize_read_track().await` enforcing authoritative principal ownership (`C1`)
//! - ALL per-connection child work (uni accept loop, uni handlers, subscription senders,
//!   FETCH senders) tracked inside connection-owned `JoinSet` + bounded semaphores +
//!   `AssertUnwindSafe(...).catch_unwind()`, cleanly aborted & joined BEFORE `run_moqt_session`
//!   releases `MoqtSupervisor`'s connection permit (`H9`)
//! - Bounded progress deadlines (`MOQT_IO_TIMEOUT`) on uni reads, outbound `open_uni`,
//!   and outbound writes raced directly against `cancel` and `evict_rx` (`H10`)
//! - Normal `TrackEnded` delivered strictly in FIFO queue order while `evict_rx` handles
//!   exceptional `TooFarBehind` slow-subscriber eviction (`M12`).

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::FutureExt as _;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::broker::{BrokerDelivery, FullTrackName, MoqtBroker, MoqtStoredObject, SubscriberId};
use super::isolation::MoqtLimits;
use super::mcp_adapter::{MoqtMcpAdapter, ParsedMcpRequestTrack};
use super::wire::{
    ControlMessage, FILTER_ABSOLUTE_START, FILTER_LATEST_OBJECT, FetchHeader, FetchObject,
    MOQT_ERR_DOES_NOT_EXIST, MOQT_ERR_EXCESSIVE_LOAD, MOQT_ERR_PROTOCOL_VIOLATION,
    MOQT_ERR_UNAUTHORIZED, MOQT_VERSION_DRAFT_14, MoqtWireProfile, OBJ_STATUS_END_OF_GROUP,
    OBJ_STATUS_END_OF_TRACK, OBJ_STATUS_NORMAL, PublishDoneReason, STREAM_TYPE_SUBGROUP_EXPLICIT,
    STREAM_TYPE_SUBGROUP_ZERO, SubgroupHeader, read_control_frame, read_subgroup_header_after_type,
    read_subgroup_object, read_varint, write_control_frame, write_fetch_header, write_fetch_object,
    write_subgroup_header, write_subgroup_object,
};
use crate::parrud_pqc::pqc_tls::PqcHandshakeEvidence;

const MOQT_IO_TIMEOUT: Duration = Duration::from_secs(10);

struct ActiveSubscription {
    track: FullTrackName,
    broker_sub_id: SubscriberId,
    cancel: CancellationToken,
}

struct PublishedRequestTrack {
    track: FullTrackName,
    parsed: ParsedMcpRequestTrack,
}

struct ControlRateLimiter {
    window_start: Instant,
    count: u32,
    max_per_sec: u32,
}

impl ControlRateLimiter {
    fn new(max_per_sec: u32) -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
            max_per_sec: max_per_sec.max(1),
        }
    }

    fn allow(&mut self) -> bool {
        if self.window_start.elapsed().as_secs() >= 1 {
            self.window_start = Instant::now();
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.count <= self.max_per_sec
    }
}

pub async fn run_moqt_session(
    conn: quinn::Connection,
    evidence: PqcHandshakeEvidence,
    broker: Arc<MoqtBroker>,
    mcp_adapter: Arc<MoqtMcpAdapter>,
    limits: MoqtLimits,
    shutdown: CancellationToken,
) {
    let profile = MoqtWireProfile::Draft14;
    let principal_id = evidence.peer_cert_sha256.clone();

    // 1. Accept initial bidirectional control stream within strict `setup_timeout`.
    let ctrl_pair = tokio::select! {
        _ = shutdown.cancelled() => {
            conn.close(quinn::VarInt::from_u32(0), b"moqt_shutdown");
            return;
        }
        res = tokio::time::timeout(limits.setup_timeout, conn.accept_bi()) => {
            match res {
                Ok(Ok(pair)) => pair,
                _ => {
                    conn.close(quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32), b"moqt_setup_timeout");
                    return;
                }
            }
        }
    };
    let (ctrl_send, mut ctrl_recv) = ctrl_pair;

    // 2. Enforce `CLIENT_SETUP` -> `SERVER_SETUP` version negotiation within `setup_timeout`.
    let first_msg = match tokio::time::timeout(
        limits.setup_timeout,
        read_control_frame(&mut ctrl_recv, profile),
    )
    .await
    {
        Ok(Ok(Some(msg))) => msg,
        _ => {
            conn.close(
                quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32),
                b"moqt_bad_setup",
            );
            return;
        }
    };
    let ControlMessage::ClientSetup {
        supported_versions, ..
    } = first_msg
    else {
        conn.close(
            quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32),
            b"moqt_expected_client_setup",
        );
        return;
    };
    if !supported_versions.contains(&MOQT_VERSION_DRAFT_14) {
        conn.close(
            quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32),
            b"moqt_unsupported_version",
        );
        return;
    }

    let ctrl_send = Arc::new(Mutex::new(ctrl_send));
    {
        let mut w = ctrl_send.lock().await;
        if tokio::time::timeout(
            limits.setup_timeout,
            write_control_frame(
                &mut *w,
                &ControlMessage::ServerSetup {
                    selected_version: MOQT_VERSION_DRAFT_14,
                    params: Vec::new(),
                },
                profile,
            ),
        )
        .await
        .is_err()
        {
            return;
        }
    }

    // 3. Per-connection supervised state (`H9`: ALL child tasks tracked in `child_tasks`!).
    let conn_cancel = shutdown.child_token();
    let subs: Arc<Mutex<BTreeMap<u64, ActiveSubscription>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let published_aliases: Arc<DashMap<u64, PublishedRequestTrack>> = Arc::new(DashMap::new());
    let next_alias = Arc::new(AtomicU64::new(1));
    let uni_sem = Arc::new(Semaphore::new(limits.max_uni_streams_per_conn.max(1)));
    let fetch_sem = Arc::new(Semaphore::new(limits.max_uni_streams_per_conn.max(1)));
    let mut child_tasks: JoinSet<()> = JoinSet::new();

    // Supervised incoming unidirectional data stream receiver.
    {
        let conn = conn.clone();
        let published_aliases = Arc::clone(&published_aliases);
        let mcp_adapter = Arc::clone(&mcp_adapter);
        let conn_cancel_c = conn_cancel.clone();
        let uni_sem = Arc::clone(&uni_sem);
        let principal_id = principal_id.clone();
        let max_obj = limits.max_object_bytes;
        child_tasks.spawn(async move {
            let mut inner_uni: JoinSet<()> = JoinSet::new();
            let _ = AssertUnwindSafe(async {
                loop {
                    while inner_uni.try_join_next().is_some() {}
                    let recv = tokio::select! {
                        _ = conn_cancel_c.cancelled() => break,
                        res = conn.accept_uni() => match res {
                            Ok(r) => r,
                            Err(_) => break,
                        }
                    };
                    let Ok(permit) = uni_sem.clone().try_acquire_owned() else {
                        conn.close(
                            quinn::VarInt::from_u32(MOQT_ERR_EXCESSIVE_LOAD as u32),
                            b"moqt_uni_limit",
                        );
                        break;
                    };
                    let aliases = Arc::clone(&published_aliases);
                    let adapter = Arc::clone(&mcp_adapter);
                    let principal = principal_id.clone();
                    let child_cancel = conn_cancel_c.clone();
                    inner_uni.spawn(async move {
                        let _permit = permit;
                        let _ = AssertUnwindSafe(handle_incoming_uni_stream(
                            recv,
                            aliases,
                            adapter,
                            principal,
                            max_obj,
                            child_cancel,
                        ))
                        .catch_unwind()
                        .await;
                    });
                }
            })
            .catch_unwind()
            .await;
            inner_uni.abort_all();
            while inner_uni.join_next().await.is_some() {}
        });
    }

    // 4. Control-stream read loop with rate limiting + continuous child-task reaping.
    let mut rate = ControlRateLimiter::new(limits.max_control_msgs_per_sec);
    loop {
        while child_tasks.try_join_next().is_some() {}
        let next = tokio::select! {
            _ = conn_cancel.cancelled() => break,
            res = read_control_frame(&mut ctrl_recv, profile) => res,
        };
        let msg = match next {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(_) => {
                conn.close(
                    quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32),
                    b"moqt_malformed_control_frame",
                );
                break;
            }
        };
        if !rate.allow() {
            conn.close(
                quinn::VarInt::from_u32(MOQT_ERR_EXCESSIVE_LOAD as u32),
                b"moqt_control_rate_limit",
            );
            break;
        }

        match msg {
            ControlMessage::Subscribe {
                request_id,
                track_namespace,
                track_name,
                filter_type,
                ..
            } => {
                let track = FullTrackName {
                    namespace: track_namespace,
                    name: track_name,
                };
                // C1: Default-deny authoritative principal authorization!
                if let Err(reason) = mcp_adapter
                    .authorize_read_track(&track, &principal_id)
                    .await
                {
                    let _ = send_control_bounded(
                        &ctrl_send,
                        &ControlMessage::SubscribeError {
                            request_id,
                            error_code: MOQT_ERR_UNAUTHORIZED,
                            reason,
                        },
                        profile,
                    )
                    .await;
                    continue;
                }
                {
                    let map = subs.lock().await;
                    if map.len() >= limits.max_subscriptions_per_conn {
                        let _ = send_control_bounded(
                            &ctrl_send,
                            &ControlMessage::SubscribeError {
                                request_id,
                                error_code: MOQT_ERR_EXCESSIVE_LOAD,
                                reason: "subscription limit exceeded".to_owned(),
                            },
                            profile,
                        )
                        .await;
                        continue;
                    }
                }
                let fill_latest =
                    filter_type == FILTER_LATEST_OBJECT || filter_type == FILTER_ABSOLUTE_START;
                let (broker_sub_id, snapshot, live_rx, evict_rx) =
                    broker.subscribe(&track, fill_latest);
                let alias = next_alias.fetch_add(1, Ordering::Relaxed);
                let sub_cancel = conn_cancel.child_token();

                {
                    let mut map = subs.lock().await;
                    map.insert(
                        request_id,
                        ActiveSubscription {
                            track: track.clone(),
                            broker_sub_id,
                            cancel: sub_cancel.clone(),
                        },
                    );
                }

                let largest = snapshot.last().map(|o| (o.group_id, o.object_id));
                let _ = send_control_bounded(
                    &ctrl_send,
                    &ControlMessage::SubscribeOk {
                        request_id,
                        track_alias: alias,
                        expires_ms: 0,
                        group_order: 1,
                        content_exists: largest.is_some(),
                        largest_location: largest,
                        params: Vec::new(),
                    },
                    profile,
                )
                .await;

                // Supervised non-blocking outbound subgroup sender (`H9` + `H10`).
                let conn_c = conn.clone();
                let ctrl_c = Arc::clone(&ctrl_send);
                let subs_c = Arc::clone(&subs);
                let broker_c = Arc::clone(&broker);
                let max_obj = limits.max_object_bytes;
                child_tasks.spawn(async move {
                    let _ = AssertUnwindSafe(drive_subscription_sender(
                        conn_c, ctrl_c, request_id, alias, snapshot, live_rx, evict_rx, sub_cancel,
                        max_obj, profile,
                    ))
                    .catch_unwind()
                    .await;
                    broker_c.unsubscribe(&track, broker_sub_id);
                    subs_c.lock().await.remove(&request_id);
                });
            }
            ControlMessage::Unsubscribe { request_id } => {
                if let Some(active) = subs.lock().await.remove(&request_id) {
                    active.cancel.cancel();
                    broker.unsubscribe(&active.track, active.broker_sub_id);
                }
            }
            ControlMessage::Fetch {
                request_id,
                track_namespace,
                track_name,
                start_group,
                end_group,
                ..
            } => {
                let track = FullTrackName {
                    namespace: track_namespace,
                    name: track_name,
                };
                // C1: Default-deny authoritative principal authorization!
                if let Err(reason) = mcp_adapter
                    .authorize_read_track(&track, &principal_id)
                    .await
                {
                    let _ = send_control_bounded(
                        &ctrl_send,
                        &ControlMessage::FetchError {
                            request_id,
                            error_code: MOQT_ERR_UNAUTHORIZED,
                            reason,
                        },
                        profile,
                    )
                    .await;
                    continue;
                }
                let Ok(fetch_permit) = fetch_sem.clone().try_acquire_owned() else {
                    let _ = send_control_bounded(
                        &ctrl_send,
                        &ControlMessage::FetchError {
                            request_id,
                            error_code: MOQT_ERR_EXCESSIVE_LOAD,
                            reason: "concurrent FETCH limit exceeded".to_owned(),
                        },
                        profile,
                    )
                    .await;
                    continue;
                };
                let objects = if end_group == 0 && start_group == 0 {
                    broker.fetch_latest(&track)
                } else {
                    broker.fetch_range(&track, start_group, end_group)
                };
                if objects.is_empty() && !broker.track_exists(&track) {
                    drop(fetch_permit);
                    let _ = send_control_bounded(
                        &ctrl_send,
                        &ControlMessage::FetchError {
                            request_id,
                            error_code: MOQT_ERR_DOES_NOT_EXIST,
                            reason: "track not found".to_owned(),
                        },
                        profile,
                    )
                    .await;
                    continue;
                }
                let (end_g, end_o) = objects.last().map_or((0, 0), |o| (o.group_id, o.object_id));
                let _ = send_control_bounded(
                    &ctrl_send,
                    &ControlMessage::FetchOk {
                        request_id,
                        group_order: 1,
                        end_of_track: true,
                        end_group: end_g,
                        end_object: end_o,
                        params: Vec::new(),
                    },
                    profile,
                )
                .await;

                // Supervised, bounded, timeout-protected FETCH sender (`H9` + `H10`).
                let conn_c = conn.clone();
                let cancel_c = conn_cancel.clone();
                let max_obj = limits.max_object_bytes;
                child_tasks.spawn(async move {
                    let _permit = fetch_permit;
                    let _ = AssertUnwindSafe(async move {
                        let open = tokio::select! {
                            _ = cancel_c.cancelled() => return,
                            res = tokio::time::timeout(MOQT_IO_TIMEOUT, conn_c.open_uni()) => res,
                        };
                        let Ok(Ok(mut uni)) = open else { return };
                        if tokio::time::timeout(
                            MOQT_IO_TIMEOUT,
                            write_fetch_header(&mut uni, &FetchHeader { request_id }),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                        {
                            for obj in objects {
                                if cancel_c.is_cancelled() {
                                    break;
                                }
                                let fo = FetchObject {
                                    group_id: obj.group_id,
                                    subgroup_id: obj.subgroup_id,
                                    object_id: obj.object_id,
                                    publisher_priority: obj.priority,
                                    status: OBJ_STATUS_NORMAL,
                                    payload: obj.payload.to_vec(),
                                };
                                let write_res = tokio::select! {
                                    _ = cancel_c.cancelled() => break,
                                    r = tokio::time::timeout(
                                        MOQT_IO_TIMEOUT,
                                        write_fetch_object(&mut uni, &fo, max_obj),
                                    ) => r,
                                };
                                if !write_res.is_ok_and(|r| r.is_ok()) {
                                    break;
                                }
                            }
                        }
                        let _ = uni.finish();
                    })
                    .catch_unwind()
                    .await;
                });
            }
            ControlMessage::Publish {
                request_id,
                track_namespace,
                track_name,
                track_alias,
                group_order,
                forward,
                ..
            } => {
                let track = FullTrackName {
                    namespace: track_namespace,
                    name: track_name,
                };
                match mcp_adapter.authorize_request_track(&track, &principal_id) {
                    Ok(parsed) => {
                        published_aliases
                            .insert(track_alias, PublishedRequestTrack { track, parsed });
                        let _ = send_control_bounded(
                            &ctrl_send,
                            &ControlMessage::PublishOk {
                                request_id,
                                forward,
                                subscriber_priority: 10,
                                group_order,
                                filter_type: FILTER_LATEST_OBJECT,
                                params: Vec::new(),
                            },
                            profile,
                        )
                        .await;
                    }
                    Err(reason) => {
                        let _ = send_control_bounded(
                            &ctrl_send,
                            &ControlMessage::PublishError {
                                request_id,
                                error_code: MOQT_ERR_UNAUTHORIZED,
                                reason,
                            },
                            profile,
                        )
                        .await;
                    }
                }
            }
            ControlMessage::PublishNamespace { request_id, .. } => {
                let _ = send_control_bounded(
                    &ctrl_send,
                    &ControlMessage::PublishNamespaceOk { request_id },
                    profile,
                )
                .await;
            }
            ControlMessage::PublishNamespaceDone { .. } | ControlMessage::Goaway { .. } => {
                break;
            }
            _ => {
                conn.close(
                    quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32),
                    b"moqt_unexpected_control_msg",
                );
                break;
            }
        }
    }

    // H9: Cancel & join ALL child tasks cleanly BEFORE returning and releasing conn permit!
    conn_cancel.cancel();
    let remaining = std::mem::take(&mut *subs.lock().await);
    for (_, active) in remaining {
        active.cancel.cancel();
        broker.unsubscribe(&active.track, active.broker_sub_id);
    }
    child_tasks.abort_all();
    while child_tasks.join_next().await.is_some() {}
}

async fn send_control_bounded(
    ctrl_send: &Arc<Mutex<quinn::SendStream>>,
    msg: &ControlMessage,
    profile: MoqtWireProfile,
) -> Result<(), ()> {
    let mut w = ctrl_send.lock().await;
    tokio::time::timeout(MOQT_IO_TIMEOUT, write_control_frame(&mut *w, msg, profile))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn handle_incoming_uni_stream(
    mut recv: quinn::RecvStream,
    published_aliases: Arc<DashMap<u64, PublishedRequestTrack>>,
    mcp_adapter: Arc<MoqtMcpAdapter>,
    principal_id: String,
    max_object_bytes: usize,
    conn_cancel: CancellationToken,
) {
    let st = tokio::select! {
        _ = conn_cancel.cancelled() => return,
        r = tokio::time::timeout(MOQT_IO_TIMEOUT, read_varint(&mut recv)) => r,
    };
    let Ok(Ok(Some(stream_type))) = st else {
        let _ = recv.stop(quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32));
        return;
    };
    if stream_type != STREAM_TYPE_SUBGROUP_ZERO && stream_type != STREAM_TYPE_SUBGROUP_EXPLICIT {
        let _ = recv.stop(quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32));
        return;
    }
    let hdr_res = tokio::select! {
        _ = conn_cancel.cancelled() => return,
        r = tokio::time::timeout(
            MOQT_IO_TIMEOUT,
            read_subgroup_header_after_type(&mut recv, stream_type),
        ) => r,
    };
    let Ok(Ok(hdr)) = hdr_res else {
        let _ = recv.stop(quinn::VarInt::from_u32(MOQT_ERR_PROTOCOL_VIOLATION as u32));
        return;
    };
    let Some(entry) = published_aliases.get(&hdr.track_alias) else {
        let _ = recv.stop(quinn::VarInt::from_u32(MOQT_ERR_DOES_NOT_EXIST as u32));
        return;
    };
    let track = entry.track.clone();
    let parsed = entry.parsed.clone();
    drop(entry);

    let mut prev_obj_id = None;
    loop {
        let obj_res = tokio::select! {
            _ = conn_cancel.cancelled() => break,
            r = tokio::time::timeout(
                MOQT_IO_TIMEOUT,
                read_subgroup_object(&mut recv, prev_obj_id, max_object_bytes),
            ) => r,
        };
        let Ok(Ok(Some(obj))) = obj_res else {
            break;
        };
        prev_obj_id = Some(obj.object_id);
        if !obj.payload.is_empty() {
            mcp_adapter.handle_request_object(
                track.clone(),
                parsed.clone(),
                hdr.group_id,
                obj.object_id,
                obj.payload,
                principal_id.clone(),
                conn_cancel.clone(),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_subscription_sender(
    conn: quinn::Connection,
    ctrl_send: Arc<Mutex<quinn::SendStream>>,
    request_id: u64,
    track_alias: u64,
    snapshot: Vec<Arc<MoqtStoredObject>>,
    mut live_rx: mpsc::Receiver<BrokerDelivery>,
    mut evict_rx: tokio::sync::oneshot::Receiver<PublishDoneReason>,
    cancel: CancellationToken,
    max_object_bytes: usize,
    profile: MoqtWireProfile,
) {
    let mut stream_count = 0u64;
    let mut done_reason: Option<PublishDoneReason> = None;

    // H10: Race snapshot writes against cancel, eviction, and MOQT_IO_TIMEOUT.
    for obj in snapshot {
        let send_fut = send_single_object_subgroup(&conn, track_alias, &obj, max_object_bytes);
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            ev = &mut evict_rx => {
                if let Ok(r) = ev {
                    done_reason = Some(r);
                }
                break;
            }
            r = tokio::time::timeout(MOQT_IO_TIMEOUT, send_fut) => r,
        };
        if !outcome.is_ok_and(|r| r.is_ok()) {
            return;
        }
        stream_count = stream_count.saturating_add(1);
    }

    if done_reason.is_none() {
        let mut evict_closed = false;
        loop {
            let delivery = if evict_closed {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    d = live_rx.recv() => d,
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    ev = &mut evict_rx => {
                        match ev {
                            Ok(reason) => {
                                done_reason = Some(reason);
                                break;
                            }
                            Err(_) => {
                                // M12: `evict_tx` was dropped without eviction (normal end_track);
                                // keep draining `live_rx` in FIFO order to deliver all queued objects + Done!
                                evict_closed = true;
                                continue;
                            }
                        }
                    }
                    d = live_rx.recv() => d,
                }
            };

            match delivery {
                Some(BrokerDelivery::Object(obj)) => {
                    let send_fut =
                        send_single_object_subgroup(&conn, track_alias, &obj, max_object_bytes);
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout(MOQT_IO_TIMEOUT, send_fut) => r,
                    };
                    if !res.is_ok_and(|r| r.is_ok()) {
                        break;
                    }
                    stream_count = stream_count.saturating_add(1);
                }
                Some(BrokerDelivery::Done(reason)) => {
                    done_reason = Some(reason);
                    break;
                }
                None => break,
            }
        }
    }

    if let Some(reason) = done_reason {
        let _ = send_control_bounded(
            &ctrl_send,
            &ControlMessage::PublishDone {
                request_id,
                reason,
                stream_count,
                detail: format!("{reason:?}"),
            },
            profile,
        )
        .await;
    }
}

async fn send_single_object_subgroup(
    conn: &quinn::Connection,
    track_alias: u64,
    obj: &MoqtStoredObject,
    max_object_bytes: usize,
) -> Result<(), super::wire::WireError> {
    let mut uni = conn
        .open_uni()
        .await
        .map_err(|e| super::wire::WireError::ProtocolViolation(format!("open_uni: {e}")))?;
    write_subgroup_header(
        &mut uni,
        &SubgroupHeader {
            track_alias,
            group_id: obj.group_id,
            subgroup_id: obj.subgroup_id,
            publisher_priority: obj.priority,
        },
    )
    .await?;
    write_subgroup_object(
        &mut uni,
        obj.object_id,
        OBJ_STATUS_NORMAL,
        &obj.payload,
        max_object_bytes,
    )
    .await?;
    if obj.end_of_track {
        let _ = write_subgroup_object(&mut uni, 0, OBJ_STATUS_END_OF_TRACK, &[], max_object_bytes)
            .await;
    } else if obj.end_of_group {
        let _ = write_subgroup_object(&mut uni, 0, OBJ_STATUS_END_OF_GROUP, &[], max_object_bytes)
            .await;
    }
    let _ = uni.finish();
    Ok(())
}
