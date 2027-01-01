//! MCP `2026-07-28+` over MOQT adapter (`draft-jennings-agentproto-mcp-over-moqt-01`).
//!
//! Hardened per Wave C3 defensive review (`C1` `[P0-CRITICAL]`, `H9`, `M1`):
//! - **Default-deny `authorize_read_track` (`C1`):**
//!   - Explicitly allows ONLY public `catalog` and `skills` tracks without ownership.
//!   - Requires authoritative `mcp.tasks().is_task_owner(task_id, principal_id)` for
//!     BOTH `parru/tasks/<id>/{logs,status}` AND `mcp/parru/clients/<cid>/tasks/<id>/*`.
//!   - Requires atomic `DashMap::entry` `client_principals` binding matching
//!     `principal_id` for ALL `mcp/parru/clients/<cid>/*` tracks!
//! - **Connection-scoped transient cancellation (`H9`):** Transient non-task MCP
//!   requests inherit `conn_cancel.child_token()` and run inside a bounded supervisor!
//! - **Shared cancellation validation (`M1`):** Subsequent-object `notifications/cancelled`
//!   frames run through `validate_cancellation_notification`.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use futures_util::FutureExt as _;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::broker::{FullTrackName, MoqtBroker};
use crate::parrud::mcp::protocol::validate_cancellation_notification;
use crate::parrud::mcp::{
    McpCore, McpDispatchOutcome, McpRequestEnvelope, McpStreamEvent, McpTransportHeaders,
    McpTransportKind,
};

const PRIORITY_MCP_CONTROL: u8 = 10;
const PRIORITY_MCP_TOOL: u8 = 15;
const PRIORITY_MCP_CATALOG: u8 = 40;
const MAX_CONCURRENT_MOQT_MCP_DISPATCHES: usize = 64;

#[derive(Clone, Debug)]
pub struct ParsedMcpRequestTrack {
    pub client_id: String,
    pub response_track: FullTrackName,
    pub priority: u8,
}

pub struct MoqtMcpAdapter {
    mcp: Arc<McpCore>,
    broker: Arc<MoqtBroker>,
    /// Binds pairwise `client_id` -> authenticated mTLS `peer_cert_sha256` principal (§2.2).
    client_principals: DashMap<String, String>,
    /// Per-(request_track, group_id) cancellation tokens for `notifications/cancelled` (§3.3.3).
    group_cancels: DashMap<(FullTrackName, u64), CancellationToken>,
    /// Global concurrency ceiling for MOQT MCP dispatch workers (`H9`).
    dispatch_sem: Arc<Semaphore>,
}

impl MoqtMcpAdapter {
    pub fn new(mcp: Arc<McpCore>, broker: Arc<MoqtBroker>) -> Self {
        let adapter = Self {
            mcp,
            broker,
            client_principals: DashMap::new(),
            group_cancels: DashMap::new(),
            dispatch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_MOQT_MCP_DISPATCHES)),
        };
        adapter.publish_catalog();
        adapter
    }

    pub fn publish_catalog(&self) {
        let doc = self.mcp.catalog_document();
        let bytes = Bytes::from(serde_json::to_vec(&doc).unwrap_or_else(|_| b"{}".to_vec()));
        let canon = FullTrackName::new(["mcp", "parru"], "catalog");
        self.broker.publish_object(
            &canon,
            bytes.clone(),
            PRIORITY_MCP_CATALOG,
            true,
            true,
            true,
        );
        let alias = FullTrackName::new(["parru", "mcp"], "catalog");
        self.broker
            .publish_object(&alias, bytes, PRIORITY_MCP_CATALOG, true, true, true);
    }

    /// Validate whether a client-published track is a recognized MCP request track
    /// and atomically bind pairwise `client_id` -> `principal_id` (`C1`, `draft-jennings` §2.2).
    pub fn authorize_request_track(
        &self,
        track: &FullTrackName,
        principal_id: &str,
    ) -> Result<ParsedMcpRequestTrack, String> {
        if track.name != "request" {
            return Err(format!(
                "expected 'request' track name, got '{}'",
                track.name
            ));
        }
        let ns: Vec<&str> = track.namespace.iter().map(String::as_str).collect();
        let (client_id, response_track, priority) = match ns.as_slice() {
            ["mcp", "parru", "clients", cid, "control"] => (
                (*cid).to_owned(),
                FullTrackName::new(["mcp", "parru", "clients", *cid, "control"], "response"),
                PRIORITY_MCP_CONTROL,
            ),
            ["mcp", "parru", "clients", cid, "tools", tool_name] => (
                (*cid).to_owned(),
                FullTrackName::new(
                    ["mcp", "parru", "clients", *cid, "tools", *tool_name],
                    "response",
                ),
                PRIORITY_MCP_TOOL,
            ),
            ["mcp", "parru", "clients", cid, "tasks", task_id] => (
                (*cid).to_owned(),
                FullTrackName::new(
                    ["mcp", "parru", "clients", *cid, "tasks", *task_id],
                    "response",
                ),
                PRIORITY_MCP_CONTROL,
            ),
            _ => {
                return Err(format!(
                    "unrecognized MCP request track namespace {:?}",
                    track.namespace
                ));
            }
        };

        self.bind_or_verify_client_id(&client_id, principal_id)?;

        Ok(ParsedMcpRequestTrack {
            client_id,
            response_track,
            priority,
        })
    }

    fn bind_or_verify_client_id(&self, client_id: &str, principal_id: &str) -> Result<(), String> {
        if client_id.is_empty() || client_id.len() > 128 {
            return Err("invalid client_id length".to_owned());
        }
        match self.client_principals.entry(client_id.to_owned()) {
            Entry::Vacant(slot) => {
                slot.insert(principal_id.to_owned());
                Ok(())
            }
            Entry::Occupied(slot) => {
                if slot.get() == principal_id {
                    Ok(())
                } else {
                    Err("client_id is bound to a different authenticated principal".to_owned())
                }
            }
        }
    }

    /// Default-deny authorization for `SUBSCRIBE` / `FETCH` on MOQT tracks (`C1`).
    ///
    /// - Explicitly public: catalog & immutable progressive Agent Skills tracks.
    /// - Task tracks (`parru/tasks/<id>` & `mcp/parru/clients/<principal>/tasks/<id>`):
    ///   strictly verified against authoritative `TaskManager::is_task_owner`!
    /// - Client response tracks (`mcp/parru/clients/<cid>/{control,tools/*,tasks/*}`):
    ///   strictly verified via atomic `client_principals` binding!
    /// - Everything else: denied with `MOQT_ERR_UNAUTHORIZED`!
    pub async fn authorize_read_track(
        &self,
        track: &FullTrackName,
        principal_id: &str,
    ) -> Result<(), String> {
        let ns: Vec<&str> = track.namespace.iter().map(String::as_str).collect();
        match (ns.as_slice(), track.name.as_str()) {
            // Explicitly public catalog & skills tracks.
            (["mcp", "parru"], "catalog")
            | (["parru", "mcp"], "catalog")
            | (["mcp", "parru", "skills"], "registry")
            | (["parru", "skills"], "index")
            | (["mcp", "parru", "skills", _], "metadata" | "instructions")
            | (["parru", "skills", _], "metadata" | "instructions") => Ok(()),

            // Concise Parru task tracks: MUST pass authoritative TaskManager principal check!
            (["parru", "tasks", task_id], "logs" | "status") => {
                if self.mcp.tasks().is_task_owner(task_id, principal_id).await {
                    Ok(())
                } else {
                    Err("unauthorized task track subscription".to_owned())
                }
            }

            // Canonical client-scoped task logs/state tracks (keyed by authenticated principal_id).
            (["mcp", "parru", "clients", scope_id, "tasks", task_id], "logs" | "state") => {
                if *scope_id == principal_id
                    && self.mcp.tasks().is_task_owner(task_id, principal_id).await
                {
                    Ok(())
                } else {
                    Err("unauthorized cross-principal task subscription".to_owned())
                }
            }

            // Client-scoped MCP response tracks (`control`, `tools/<tool>`, `tasks/<id>`).
            (["mcp", "parru", "clients", cid, "control"], "response")
            | (["mcp", "parru", "clients", cid, "tools", _], "response") => {
                self.bind_or_verify_client_id(cid, principal_id)
            }
            (["mcp", "parru", "clients", cid, "tasks", task_id], "response") => {
                self.bind_or_verify_client_id(cid, principal_id)?;
                if self.mcp.tasks().is_task_owner(task_id, principal_id).await {
                    Ok(())
                } else {
                    Err("unauthorized task response track".to_owned())
                }
            }

            // Default-deny ALL unrecognized private tracks!
            _ => Err("unauthorized MOQT track namespace".to_owned()),
        }
    }

    /// Process a received MOQT object on a client-published MCP request track
    /// inside bounded concurrency + `catch_unwind` + connection cancellation subtree (`H9`).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_request_object(
        self: &Arc<Self>,
        request_track: FullTrackName,
        parsed: ParsedMcpRequestTrack,
        group_id: u64,
        object_id: u64,
        payload: Vec<u8>,
        principal_id: String,
        conn_cancel: CancellationToken,
    ) {
        // Section 3.3.3 + M1: Validate `notifications/cancelled` via shared validator!
        if object_id > 0 {
            if let Ok(val) = serde_json::from_slice::<Value>(&payload)
                && matches!(validate_cancellation_notification(&val), Ok(Some(_)))
                && let Some((_, tok)) = self.group_cancels.remove(&(request_track, group_id))
            {
                tok.cancel();
            }
            return;
        }

        let Ok(permit) = self.dispatch_sem.clone().try_acquire_owned() else {
            return;
        };
        let cancel = conn_cancel.child_token();
        self.group_cancels
            .insert((request_track.clone(), group_id), cancel.clone());

        let this = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = AssertUnwindSafe(async move {
                let envelope = McpRequestEnvelope {
                    transport: McpTransportKind::Moqt,
                    raw_body: Bytes::from(payload),
                    headers: McpTransportHeaders::default(),
                    principal_id,
                };
                let outcome = this.mcp.dispatch(envelope, cancel).await;
                this.group_cancels.remove(&(request_track, group_id));

                match outcome {
                    McpDispatchOutcome::Single { response, .. } => {
                        let bytes = Bytes::from(
                            serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec()),
                        );
                        this.broker.publish_object_at_group(
                            &parsed.response_track,
                            group_id,
                            0,
                            0,
                            bytes,
                            parsed.priority,
                            true,
                        );
                    }
                    McpDispatchOutcome::Stream { mut rx } => {
                        let mut next_obj_id = 0u64;
                        while let Some(ev) = rx.recv().await {
                            match ev {
                                McpStreamEvent::Notification(val) => {
                                    let bytes = Bytes::from(
                                        serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec()),
                                    );
                                    this.broker.publish_object_at_group(
                                        &parsed.response_track,
                                        group_id,
                                        0,
                                        next_obj_id,
                                        bytes,
                                        parsed.priority,
                                        false,
                                    );
                                    next_obj_id = next_obj_id.saturating_add(1);
                                }
                                McpStreamEvent::Final(resp) => {
                                    let bytes = Bytes::from(
                                        serde_json::to_vec(&resp)
                                            .unwrap_or_else(|_| b"{}".to_vec()),
                                    );
                                    this.broker.publish_object_at_group(
                                        &parsed.response_track,
                                        group_id,
                                        0,
                                        next_obj_id,
                                        bytes,
                                        parsed.priority,
                                        true,
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    McpDispatchOutcome::AcceptedNotification => {}
                }
            })
            .catch_unwind()
            .await;
        });
    }
}
