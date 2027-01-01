//! HTTP/3 route handlers for `POST /mcp` (strict `2026-07-28+` Streamable HTTP),
//! `/v1/{ping,status,ps,kill,cancel,shutdown,tasks,rpc}`, and legacy SSE/verb traps
//! (`#![forbid(unsafe_code)]`).
//!
//! Hardened per Wave C3 defensive review (`H5`, `M3`, `W06`, `W14`):
//! - Bounded body reads with explicit `H3_BODY_READ_TIMEOUT` + `req_cancel` + `shutdown`
//!   `tokio::select!` and prompt `stream.stop_sending(H3_REQUEST_CANCELLED)` (`H5`)
//! - Strict distinction between absent vs non-UTF-8/duplicate headers (`M3`, `W06`)

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{H3_SSE_KEEPALIVE_INTERVAL, MAX_CONTROL_BODY_BYTES};
use crate::parrud::lifecycle::{IdleTracker, KillRequest};
use crate::parrud::mcp::dispatch::redact_json_value;
use crate::parrud::mcp::protocol::{
    header_mismatch_error, reject_legacy_http_method_or_path, validate_origin_header,
};
use crate::parrud::mcp::{
    ERR_INVALID_REQUEST, JsonRpcResponse, MAX_MCP_BODY_BYTES, McpCore, McpDispatchOutcome,
    McpRequestEnvelope, McpServiceBackend, McpStreamEvent, McpTransportHeaders, McpTransportKind,
};
use crate::parrud::moqt::MoqtSupervisor;
use crate::parrud_pqc::pqc_tls::PqcHandshakeEvidence;

const H3_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RPC_ENVELOPE_BYTES: usize = 6 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
pub async fn handle_h3_request<S>(
    req: Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    mcp: Arc<McpCore>,
    backend: Arc<dyn McpServiceBackend>,
    idle: Arc<IdleTracker>,
    moqt: Option<Arc<MoqtSupervisor>>,
    evidence: Arc<PqcHandshakeEvidence>,
    req_cancel: CancellationToken,
    shutdown: CancellationToken,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();

    // 1. Strict legacy HTTP+SSE and non-POST `/mcp` trap (`-32022 UnsupportedProtocolVersion`).
    let accept_hdr = header_str_lossy(&headers, "accept");
    if let Some((status, err_resp)) =
        reject_legacy_http_method_or_path(method.as_str(), &path, accept_hdr.as_deref())
    {
        let _ = send_json_response(&mut stream, status, &json!(err_resp)).await;
        return;
    }

    match (method, path.as_str()) {
        // -------------------------------------------------------------------
        // Strict MCP 2026-07-28+ Streamable HTTP endpoint (`POST /mcp`)
        // -------------------------------------------------------------------
        (Method::POST, "/mcp") => {
            // M3: Distinguish absent vs malformed non-UTF-8 vs duplicate Origin header!
            if has_duplicate_header(&headers, "origin") {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Duplicate Origin header",
                    Some(json!({ "reason": "invalid_origin" })),
                );
                let _ = send_json_response(&mut stream, 403, &json!(err_resp)).await;
                return;
            }
            let origin = match header_str_checked(&headers, "origin") {
                Ok(o) => o,
                Err(()) => {
                    let err_resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "Malformed non-UTF-8 Origin header",
                        Some(json!({ "reason": "invalid_origin" })),
                    );
                    let _ = send_json_response(&mut stream, 403, &json!(err_resp)).await;
                    return;
                }
            };
            if let Err(err_resp) = validate_origin_header(origin.as_deref()) {
                let _ = send_json_response(&mut stream, 403, &json!(err_resp)).await;
                return;
            }

            // W06/M3: Reject duplicate OR non-UTF-8 MCP routing / param headers with `-32020`.
            let mcp_headers = match extract_mcp_headers_strict(&headers) {
                Ok(h) => h,
                Err(reason) => {
                    let err_resp = header_mismatch_error(Value::Null, reason);
                    let _ = send_json_response(&mut stream, 400, &json!(err_resp)).await;
                    return;
                }
            };

            let raw_body = match read_bounded_body(
                &mut stream,
                MAX_MCP_BODY_BYTES,
                H3_BODY_READ_TIMEOUT,
                &req_cancel,
                &shutdown,
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadErr::TooLarge) => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        format!("body exceeds MAX_MCP_BODY_BYTES ({MAX_MCP_BODY_BYTES})"),
                        Some(json!({ "maxBytes": MAX_MCP_BODY_BYTES })),
                    );
                    let _ = send_json_response(&mut stream, 413, &json!(resp)).await;
                    return;
                }
                Err(BodyReadErr::TimedOut) => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "request body read timed out",
                        None,
                    );
                    let _ = send_json_response(&mut stream, 408, &json!(resp)).await;
                    return;
                }
                Err(BodyReadErr::Cancelled | BodyReadErr::Io) => return,
            };

            let envelope = McpRequestEnvelope {
                transport: McpTransportKind::H3StreamableHttp,
                raw_body,
                headers: mcp_headers,
                principal_id: evidence.peer_cert_sha256.clone(),
            };

            match mcp.dispatch(envelope, req_cancel.clone()).await {
                McpDispatchOutcome::Single {
                    http_status,
                    response,
                } => {
                    let _ = send_json_response(&mut stream, http_status, &json!(response)).await;
                }
                McpDispatchOutcome::AcceptedNotification => {
                    let _ = send_empty_response(&mut stream, 202).await;
                }
                McpDispatchOutcome::Stream { mut rx } => {
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .header("cache-control", "no-cache")
                        .header("x-accel-buffering", "no")
                        .body(())
                        .expect("valid sse response");
                    if stream.send_response(resp).await.is_err() {
                        return;
                    }
                    let mut keepalive = tokio::time::interval(H3_SSE_KEEPALIVE_INTERVAL);
                    keepalive.tick().await;
                    loop {
                        tokio::select! {
                            _ = req_cancel.cancelled() => break,
                            _ = shutdown.cancelled() => break,
                            _ = keepalive.tick() => {
                                if stream.send_data(Bytes::from_static(b":\n\n")).await.is_err() {
                                    break;
                                }
                            }
                            maybe_ev = rx.recv() => {
                                match maybe_ev {
                                    Some(McpStreamEvent::Notification(val)) => {
                                        let line = format!("data: {}\n\n", serde_json::to_string(&val).unwrap_or_default());
                                        if stream.send_data(Bytes::from(line)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(McpStreamEvent::Final(final_resp)) => {
                                        let line = format!("data: {}\n\n", serde_json::to_string(&final_resp).unwrap_or_default());
                                        let _ = stream.send_data(Bytes::from(line)).await;
                                        break;
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                    let _ = stream.finish().await;
                }
            }
        }

        // -------------------------------------------------------------------
        // Control-Plane Endpoints (`/v1/{ping,status,ps,kill,cancel,shutdown,tasks}`)
        // -------------------------------------------------------------------
        (Method::GET, "/v1/ping") => {
            let status = backend.daemon_status().await;
            let body = json!({
                "ok": true,
                "pid": status.pid,
                "instance_id": status.instance_id,
                "build_id": status.build_id,
                "uptime_secs": status.uptime_secs,
                "requests_served": status.requests_served,
                "active_sessions": status.active_sessions,
                "pqc": *evidence
            });
            let _ = send_json_response(&mut stream, 200, &body).await;
        }
        (Method::GET, "/v1/status") => {
            let status = backend.daemon_status().await;
            let mut body = serde_json::to_value(&status).unwrap_or_else(|_| json!({}));
            if let Some(ref m) = moqt
                && let Some(map) = body.as_object_mut()
            {
                map.insert("moqt".to_owned(), json!(m.metrics_snapshot()));
            }
            let _ = send_json_response(&mut stream, 200, &body).await;
        }
        (Method::GET, "/v1/ps" | "/v1/sessions") => {
            let sessions = backend.list_ps().await;
            let tasks = mcp.tasks().list_tasks_control_plane().await;
            let body = json!({
                "sessions": sessions,
                "tasks": tasks
            });
            let _ = send_json_response(&mut stream, 200, &body).await;
        }
        (Method::GET, "/v1/tasks") => {
            let tasks = mcp.tasks().list_tasks_control_plane().await;
            let _ = send_json_response(&mut stream, 200, &json!({ "tasks": tasks })).await;
        }
        (Method::GET, p) if p.starts_with("/v1/tasks/") => {
            let task_id = &p["/v1/tasks/".len()..];
            match mcp.tasks().inspect_task_control_plane(task_id).await {
                Some(task) => {
                    let _ = send_json_response(&mut stream, 200, &task).await;
                }
                None => {
                    let _ = send_json_response(
                        &mut stream,
                        404,
                        &json!({ "ok": false, "error": format!("unknown task '{task_id}'") }),
                    )
                    .await;
                }
            }
        }
        (Method::POST, "/v1/kill") => {
            let raw = match read_bounded_body(
                &mut stream,
                MAX_CONTROL_BODY_BYTES,
                H3_BODY_READ_TIMEOUT,
                &req_cancel,
                &shutdown,
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadErr::TimedOut) => {
                    let _ = send_json_response(
                        &mut stream,
                        408,
                        &json!({ "ok": false, "error": "kill body timed out" }),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": "invalid kill body" }),
                    )
                    .await;
                    return;
                }
            };
            let req_body: KillRequest = if raw.is_empty() {
                KillRequest::default()
            } else {
                match serde_json::from_slice(&raw) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = send_json_response(
                            &mut stream,
                            400,
                            &json!({ "ok": false, "error": format!("invalid KillRequest: {e}") }),
                        )
                        .await;
                        return;
                    }
                }
            };
            let trigger_daemon = req_body.daemon;
            match backend.kill_target(req_body).await {
                Ok(res) => {
                    let _ = send_json_response(&mut stream, 200, &json!(res)).await;
                    if trigger_daemon {
                        idle.begin_explicit_drain();
                        shutdown.cancel();
                    }
                }
                Err(err) => {
                    let code = if err.kind == crate::parrud::mcp::BackendErrorKind::NotFound {
                        404
                    } else {
                        400
                    };
                    let _ = send_json_response(
                        &mut stream,
                        code,
                        &json!({ "ok": false, "code": err.code_str(), "error": err.message }),
                    )
                    .await;
                }
            }
        }
        (Method::POST, "/v1/cancel") => {
            let raw = match read_bounded_body(
                &mut stream,
                MAX_CONTROL_BODY_BYTES,
                H3_BODY_READ_TIMEOUT,
                &req_cancel,
                &shutdown,
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadErr::TimedOut) => {
                    let _ = send_json_response(
                        &mut stream,
                        408,
                        &json!({ "ok": false, "error": "cancel body timed out" }),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": "invalid cancel body" }),
                    )
                    .await;
                    return;
                }
            };
            let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
            if let Some(task_id) = parsed.get("task_id").and_then(Value::as_str) {
                match mcp.tasks().cancel_task(task_id, None, &backend).await {
                    Ok(ack) => {
                        let _ = send_json_response(
                            &mut stream,
                            200,
                            &json!({ "ok": true, "task_id": task_id, "result": ack }),
                        )
                        .await;
                    }
                    Err(err) => {
                        let _ = send_json_response(
                            &mut stream,
                            404,
                            &json!({ "ok": false, "error": err.message }),
                        )
                        .await;
                    }
                }
                return;
            }
            let Some(session_id) = parsed.get("session_id").and_then(Value::as_str) else {
                let _ = send_json_response(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "missing session_id or task_id" }),
                )
                .await;
                return;
            };
            let cell_id = parsed.get("cell_id").and_then(Value::as_u64);
            match backend.cancel_cell(session_id.to_owned(), cell_id).await {
                Ok(receipt) => {
                    let _ = send_json_response(&mut stream, 200, &json!(receipt)).await;
                }
                Err(err) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "code": err.code_str(), "error": err.message }),
                    )
                    .await;
                }
            }
        }
        (Method::POST, "/v1/shutdown") => {
            let _ = send_json_response(
                &mut stream,
                200,
                &json!({ "ok": true, "shutting_down": true }),
            )
            .await;
            idle.begin_explicit_drain();
            shutdown.cancel();
        }

        // -------------------------------------------------------------------
        // Typed Delegation RPC (`POST /v1/rpc`) for CLI, `daemon.py`, `mcp_server.py`
        // -------------------------------------------------------------------
        (Method::POST, "/v1/rpc") => {
            let raw = match read_bounded_body(
                &mut stream,
                MAX_RPC_ENVELOPE_BYTES,
                H3_BODY_READ_TIMEOUT,
                &req_cancel,
                &shutdown,
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadErr::TooLarge) => {
                    let _ = send_json_response(
                        &mut stream,
                        413,
                        &json!({ "ok": false, "error": "RPC payload exceeds MAX_RPC_ENVELOPE_BYTES" }),
                    )
                    .await;
                    return;
                }
                Err(BodyReadErr::TimedOut) => {
                    let _ = send_json_response(
                        &mut stream,
                        408,
                        &json!({ "ok": false, "error": "RPC body read timed out" }),
                    )
                    .await;
                    return;
                }
                Err(BodyReadErr::Cancelled | BodyReadErr::Io) => return,
            };
            let parsed: Value = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(e) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": format!("invalid RPC json: {e}") }),
                    )
                    .await;
                    return;
                }
            };
            let Some(rpc_method) = parsed.get("method").and_then(Value::as_str) else {
                let _ = send_json_response(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "missing RPC method" }),
                )
                .await;
                return;
            };
            let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));
            if rpc_method == "shutdown" {
                let _ = send_json_response(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "result": { "shutting_down": true } }),
                )
                .await;
                idle.begin_explicit_drain();
                shutdown.cancel();
                return;
            }
            let session_hint = params
                .get("session_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let redactor = backend.session_redactor(session_hint.as_deref());
            match backend
                .dispatch_v1_rpc(rpc_method.to_owned(), params, req_cancel)
                .await
            {
                Ok(mut result) => {
                    redact_json_value(&mut result, &redactor);
                    let _ = send_json_response(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "result": result }),
                    )
                    .await;
                }
                Err(err) => {
                    let (scrubbed, _) = redactor.redact_str(&err.message);
                    let status =
                        if err.kind == crate::parrud::mcp::BackendErrorKind::CapacityExhausted {
                            503
                        } else {
                            200
                        };
                    let _ = send_json_response(
                        &mut stream,
                        status,
                        &json!({
                            "ok": false,
                            "code": err.code_str(),
                            "error": scrubbed
                        }),
                    )
                    .await;
                }
            }
        }
        _ => {
            let _ = send_json_response(
                &mut stream,
                404,
                &json!({ "ok": false, "error": format!("unknown route {path}") }),
            )
            .await;
        }
    }
}

enum BodyReadErr {
    TooLarge,
    TimedOut,
    Cancelled,
    Io,
}

async fn read_bounded_body<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    max_bytes: usize,
    timeout: Duration,
    req_cancel: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<Bytes, BodyReadErr>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = Vec::new();
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(BodyReadErr::TimedOut);
        }
        let next = tokio::select! {
            biased;
            _ = req_cancel.cancelled() => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(BodyReadErr::Cancelled);
            }
            _ = shutdown.cancelled() => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(BodyReadErr::Cancelled);
            }
            _ = tokio::time::sleep(rem) => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(BodyReadErr::TimedOut);
            }
            res = stream.recv_data() => res,
        };
        let Some(mut chunk) = next.map_err(|_| BodyReadErr::Io)? else {
            break;
        };
        let len = chunk.remaining();
        if out.len().saturating_add(len) > max_bytes {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(BodyReadErr::TooLarge);
        }
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            out.extend_from_slice(slice);
            let n = slice.len();
            chunk.advance(n);
        }
    }
    Ok(Bytes::from(out))
}

async fn send_json_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: u16,
    body: &Value,
) -> Result<(), ()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let resp = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(())
        .map_err(|_| ())?;
    stream.send_response(resp).await.map_err(|_| ())?;
    stream
        .send_data(Bytes::from(encoded))
        .await
        .map_err(|_| ())?;
    stream.finish().await.map_err(|_| ())?;
    Ok(())
}

async fn send_empty_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: u16,
) -> Result<(), ()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let resp = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::NO_CONTENT))
        .body(())
        .map_err(|_| ())?;
    stream.send_response(resp).await.map_err(|_| ())?;
    stream.finish().await.map_err(|_| ())?;
    Ok(())
}

fn has_duplicate_header(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all(name).iter().count() > 1
}

fn header_str_checked(headers: &HeaderMap, name: &str) -> Result<Option<String>, ()> {
    match headers.get(name) {
        None => Ok(None),
        Some(v) => v.to_str().map(|s| Some(s.to_owned())).map_err(|_| ()),
    }
}

fn header_str_lossy(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

fn extract_mcp_headers_strict(headers: &HeaderMap) -> Result<McpTransportHeaders, String> {
    for singleton in ["mcp-protocol-version", "mcp-method", "mcp-name"] {
        if has_duplicate_header(headers, singleton) {
            return Err(format!("duplicate {singleton} header"));
        }
    }
    let protocol_version = header_str_checked(headers, "mcp-protocol-version")
        .map_err(|_| "malformed non-UTF-8 MCP-Protocol-Version header".to_owned())?;
    let mcp_method = header_str_checked(headers, "mcp-method")
        .map_err(|_| "malformed non-UTF-8 Mcp-Method header".to_owned())?;
    let mcp_name = header_str_checked(headers, "mcp-name")
        .map_err(|_| "malformed non-UTF-8 Mcp-Name header".to_owned())?;

    let mut mcp_params = BTreeMap::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("mcp-param-") {
            let s = val
                .to_str()
                .map_err(|_| format!("malformed non-UTF-8 {lower} header"))?;
            if mcp_params.insert(lower.clone(), s.to_owned()).is_some() {
                return Err(format!("duplicate {lower} header"));
            }
        }
    }
    let accepts_sse = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
    Ok(McpTransportHeaders {
        protocol_version,
        mcp_method,
        mcp_name,
        legacy_session_id_present: headers.contains_key("mcp-session-id"),
        mcp_params,
        accepts_sse,
    })
}
