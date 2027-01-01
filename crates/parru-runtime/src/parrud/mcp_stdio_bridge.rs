//! Thin stateless `parru mcp` stdio-to-QUIC bridge (`#![forbid(unsafe_code)]`).
//!
//! Hardened per Wave C3 defensive review (`H6`, `H7`, `M1`, `N1`):
//! - Bounded concurrent admission (`MAX_STDIO_IN_FLIGHT = 64`) + continuous `JoinSet`
//!   reaping so long-lived bridges never leak completed join handles (`H6`)
//! - Shared `validate_cancellation_notification` runs BEFORE admission permit so
//!   cancellations never stall under saturation and reject legacy `_meta` (`M1`)
//! - Async loss-free stdout delivery with correlated JSON-RPC `-32603` errors on H3
//!   transport failures and clean termination on broken stdout (`H7`)
//! - Excludes `\r`/`\n` framing delimiters from `MAX_MCP_BODY_BYTES` size check (`N1`)
//! - Bounded `30 s` stdin EOF drain (cancelling long-lived `subscriptions/listen`)

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::parrud::h3::ParrudH3Client;
use crate::parrud::mcp::protocol::validate_cancellation_notification;
use crate::parrud::mcp::{
    ERR_INTERNAL_ERROR, ERR_INVALID_REQUEST, ERR_PARSE_ERROR, JsonRpcResponse, MAX_MCP_BODY_BYTES,
    McpCore, McpCoreOptions, McpDispatchOutcome, McpRequestEnvelope, McpServiceBackend,
    McpStreamEvent, McpTransportHeaders, McpTransportKind,
};

const MAX_STDIO_IN_FLIGHT: usize = 64;
const STDIO_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
pub struct StdioBridgeOptions {
    pub no_daemon: bool,
    pub force_daemon: bool,
    pub runtime_dir: Option<PathBuf>,
    pub env_toml: Option<PathBuf>,
    pub allow_host_cython: bool,
    pub allow_host_venv_mutation: bool,
    /// Optional pre-constructed in-process backend (used by CLI `--no-daemon` & tests).
    pub in_process_backend: Option<Arc<dyn McpServiceBackend>>,
    /// Optional pre-connected `ParrudH3Client` (used by live PQC QUIC tests & daemon mode).
    pub preconnected_h3: Option<Arc<ParrudH3Client>>,
}

enum BridgeTarget {
    DaemonH3(Arc<ParrudH3Client>),
    InProcess(Arc<McpCore>),
}

/// Run the stateless `parru mcp` stdio bridge on process `stdin`/`stdout`.
pub async fn run_stdio_bridge(opts: StdioBridgeOptions) -> Result<u8, String> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_stdio_bridge_io(stdin, stdout, opts).await
}

/// Generic testable entry point accepting arbitrary async reader/writer pairs.
pub async fn run_stdio_bridge_io<R, W>(
    mut reader: R,
    writer: W,
    opts: StdioBridgeOptions,
) -> Result<u8, String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let target = resolve_bridge_target(&opts)?;
    let writer = Arc::new(Mutex::new(writer));
    let writer_failed = Arc::new(AtomicBool::new(false));
    let in_flight: Arc<DashMap<String, CancellationToken>> = Arc::new(DashMap::new());
    let subscription_cancels: Arc<DashMap<String, CancellationToken>> = Arc::new(DashMap::new());
    let admit_sem = Arc::new(Semaphore::new(MAX_STDIO_IN_FLIGHT));
    let mut active_tasks = tokio::task::JoinSet::new();

    let mut raw_line = Vec::new();
    loop {
        // Continuously reap completed tasks so long-lived bridges stay O(in_flight) (H6).
        while active_tasks.try_join_next().is_some() {}
        if writer_failed.load(Ordering::Acquire) {
            break;
        }

        raw_line.clear();
        let n = read_bounded_line(&mut reader, &mut raw_line, MAX_MCP_BODY_BYTES)
            .await
            .map_err(|e| format!("stdio read error: {e}"))?;
        if n == 0 {
            break;
        }
        // N1: Exclude framing delimiters (\r\n) from document byte-size check.
        while raw_line.ends_with(b"\n") || raw_line.ends_with(b"\r") {
            raw_line.pop();
        }
        if raw_line.len() > MAX_MCP_BODY_BYTES {
            let err = JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                format!("stdin JSON-RPC frame exceeds MAX_MCP_BODY_BYTES ({MAX_MCP_BODY_BYTES})"),
                None,
            );
            if write_json_line(&writer, &serde_json::to_value(err).unwrap_or(Value::Null))
                .await
                .is_err()
            {
                writer_failed.store(true, Ordering::Release);
                break;
            }
            continue;
        }
        let line_str = match std::str::from_utf8(&raw_line) {
            Ok(s) => s.trim(),
            Err(_) => {
                let err = JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    "stdin line is not valid UTF-8",
                    None,
                );
                if write_json_line(&writer, &serde_json::to_value(err).unwrap_or(Value::Null))
                    .await
                    .is_err()
                {
                    writer_failed.store(true, Ordering::Release);
                    break;
                }
                continue;
            }
        };
        if line_str.is_empty() {
            continue;
        }

        // M1/H6: Process validated `notifications/cancelled` BEFORE acquiring admission permit!
        if let Ok(parsed) = serde_json::from_str::<Value>(line_str) {
            match validate_cancellation_notification(&parsed) {
                Err(err_resp) => {
                    if write_json_line(
                        &writer,
                        &serde_json::to_value(err_resp).unwrap_or(Value::Null),
                    )
                    .await
                    .is_err()
                    {
                        writer_failed.store(true, Ordering::Release);
                        break;
                    }
                    continue;
                }
                Ok(Some(req_id_val)) => {
                    let key = id_map_key(&req_id_val);
                    if let Some((_, tok)) = in_flight.remove(&key) {
                        tok.cancel();
                    }
                    subscription_cancels.remove(&key);
                    continue;
                }
                Ok(None)
                    if parsed.get("id").is_none()
                        && parsed.get("method").and_then(Value::as_str)
                            == Some("notifications/cancelled") =>
                {
                    continue;
                }
                Ok(None) => {}
            }
        }

        let Ok(permit) = Arc::clone(&admit_sem).acquire_owned().await else {
            break;
        };

        let line_bytes = Bytes::copy_from_slice(line_str.as_bytes());
        let parsed_opt = serde_json::from_str::<Value>(line_str).ok();
        let raw_id = parsed_opt.as_ref().and_then(|v| v.get("id").cloned());
        let id_key = raw_id.as_ref().map(id_map_key);
        let is_subscription = parsed_opt
            .as_ref()
            .and_then(|v| v.get("method"))
            .and_then(Value::as_str)
            == Some("subscriptions/listen");

        let req_cancel = CancellationToken::new();
        if let Some(ref k) = id_key {
            in_flight.insert(k.clone(), req_cancel.clone());
            if is_subscription {
                subscription_cancels.insert(k.clone(), req_cancel.clone());
            }
        }

        let writer_c = Arc::clone(&writer);
        let writer_failed_c = Arc::clone(&writer_failed);
        let in_flight_c = Arc::clone(&in_flight);
        let sub_cancels_c = Arc::clone(&subscription_cancels);
        match &target {
            BridgeTarget::DaemonH3(h3) => {
                let h3 = Arc::clone(h3);
                active_tasks.spawn(async move {
                    let _permit = permit;
                    let parsed = match serde_json::from_slice::<Value>(&line_bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            let err = JsonRpcResponse::err(
                                Value::Null,
                                ERR_PARSE_ERROR,
                                format!("Parse error: {e}"),
                                None,
                            );
                            if write_json_line(
                                &writer_c,
                                &serde_json::to_value(err).unwrap_or(Value::Null),
                            )
                            .await
                            .is_err()
                            {
                                writer_failed_c.store(true, Ordering::Release);
                            }
                            if let Some(ref k) = id_key {
                                in_flight_c.remove(k);
                                sub_cancels_c.remove(k);
                            }
                            return;
                        }
                    };
                    // H7: Use unbounded-loss-free sequential forwarding via bounded channel +
                    // dedicated async writer, guaranteeing terminal responses are never dropped!
                    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
                    let w_drain = Arc::clone(&writer_c);
                    let wf_drain = Arc::clone(&writer_failed_c);
                    let drain_task = tokio::spawn(async move {
                        while let Some(frame) = frame_rx.recv().await {
                            if write_json_line(&w_drain, &frame).await.is_err() {
                                wf_drain.store(true, Ordering::Release);
                                break;
                            }
                        }
                    });
                    let tx_for_cb = frame_tx.clone();
                    let call_res = h3
                        .mcp_call_cancellable(&parsed, None, &[], req_cancel, move |frame| {
                            let _ = tx_for_cb.send(frame);
                        })
                        .await;
                    if let Err(err) = call_res {
                        eprintln!("parru mcp: h3 bridge error: {err}");
                        if let Some(id_val) = raw_id {
                            let err_frame = JsonRpcResponse::err(
                                id_val,
                                ERR_INTERNAL_ERROR,
                                format!("daemon bridge transport error: {err}"),
                                None,
                            );
                            let _ = frame_tx
                                .send(serde_json::to_value(err_frame).unwrap_or(Value::Null));
                        }
                    }
                    drop(frame_tx);
                    let _ = drain_task.await;
                    if let Some(ref k) = id_key {
                        in_flight_c.remove(k);
                        sub_cancels_c.remove(k);
                    }
                });
            }
            BridgeTarget::InProcess(core) => {
                let core = Arc::clone(core);
                active_tasks.spawn(async move {
                    let _permit = permit;
                    let envelope = McpRequestEnvelope {
                        transport: McpTransportKind::StdioInProcess,
                        raw_body: line_bytes,
                        headers: McpTransportHeaders {
                            accepts_sse: false,
                            ..Default::default()
                        },
                        principal_id: "stdio-local".to_owned(),
                    };
                    match core.dispatch(envelope, req_cancel).await {
                        McpDispatchOutcome::Single { response, .. } => {
                            if write_json_line(
                                &writer_c,
                                &serde_json::to_value(response).unwrap_or(Value::Null),
                            )
                            .await
                            .is_err()
                            {
                                writer_failed_c.store(true, Ordering::Release);
                            }
                        }
                        McpDispatchOutcome::Stream { mut rx } => {
                            while let Some(ev) = rx.recv().await {
                                let val = match ev {
                                    McpStreamEvent::Notification(v) => v,
                                    McpStreamEvent::Final(r) => {
                                        serde_json::to_value(r).unwrap_or(Value::Null)
                                    }
                                };
                                if write_json_line(&writer_c, &val).await.is_err() {
                                    writer_failed_c.store(true, Ordering::Release);
                                    break;
                                }
                            }
                        }
                        McpDispatchOutcome::AcceptedNotification => {}
                    }
                    if let Some(ref k) = id_key {
                        in_flight_c.remove(k);
                        sub_cancels_c.remove(k);
                    }
                });
            }
        }
    }

    // Cancel long-lived subscription listeners on EOF so piped stdin exits cleanly (H6),
    // then drain ordinary in-flight requests within STDIO_EOF_DRAIN_TIMEOUT.
    for entry in subscription_cancels.iter() {
        entry.value().cancel();
    }
    let drain = async { while active_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(STDIO_EOF_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        for entry in in_flight.iter() {
            entry.value().cancel();
        }
        active_tasks.abort_all();
    }

    if writer_failed.load(Ordering::Acquire) {
        return Err("stdio stdout write failed".to_owned());
    }
    Ok(0)
}

fn resolve_bridge_target(opts: &StdioBridgeOptions) -> Result<BridgeTarget, String> {
    if let Some(ref h3) = opts.preconnected_h3 {
        return Ok(BridgeTarget::DaemonH3(Arc::clone(h3)));
    }
    if let Some(ref backend) = opts.in_process_backend {
        let core = Arc::new(McpCore::new(
            Arc::clone(backend),
            McpCoreOptions {
                allow_host_cython: opts.allow_host_cython,
                allow_host_venv_mutation: opts.allow_host_venv_mutation,
                ..Default::default()
            },
        ));
        return Ok(BridgeTarget::InProcess(core));
    }
    Err(
        "parru mcp: neither a connected parrud h3 client nor an in-process backend was provided"
            .to_owned(),
    )
}

fn id_map_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => other.to_string(),
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &Arc<Mutex<W>>,
    val: &Value,
) -> Result<(), std::io::Error> {
    let mut line = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    line.push(b'\n');
    let mut w = writer.lock().await;
    w.write_all(&line).await?;
    w.flush().await
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, std::io::Error> {
    // Allow 2 extra bytes for \r\n framing before stripping delimiters (N1).
    let buf_cap = max_bytes.saturating_add(3);
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if out.len() < buf_cap {
                let copy_len = take.min(buf_cap.saturating_sub(out.len()));
                out.extend_from_slice(&available[..copy_len]);
            }
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok(total);
        }
        let len = available.len();
        if out.len() < buf_cap {
            let copy_len = len.min(buf_cap.saturating_sub(out.len()));
            out.extend_from_slice(&available[..copy_len]);
        }
        reader.consume(len);
        total = total.saturating_add(len);
    }
}
