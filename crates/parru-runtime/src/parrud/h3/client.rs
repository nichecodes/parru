//! Primary QUIC ALPN `"h3"` PQC HTTP/3 client (`#![forbid(unsafe_code)]`).
//!
//! Used by `parru` CLI (`status`, `ps`, `kill`, `run`), the stateless `parru mcp`
//! stdio-to-QUIC bridge, and Lane 4's `ParrudClientHandle` (`crates/parru-py`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::{Method, Request};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::{McpHttpReply, RawH3Reply};
use crate::parrud::lifecycle::{DaemonStatusSnapshot, KillRequest};
use crate::parrud::mcp::MAX_MCP_BODY_BYTES;
use crate::parrud::mcp::protocol::{
    encode_rfc9110_mcp_header_value, expected_mcp_name_for_request,
};
use crate::parrud_pqc::keys::{ClientKeyLoader, DaemonDiscovery, EphemeralClientIdentity};
use crate::parrud_pqc::pqc_tls::{AlpnProtocol, PqcHandshakeEvidence};
use crate::parrud_pqc::quic::ParrudQuicConnector;

#[derive(Debug)]
pub enum H3ClientError {
    Transport(String),
    Protocol(String),
    Timeout(String),
    RemoteError { code: String, message: String },
}

impl fmt::Display for H3ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(m) => write!(f, "h3 transport error: {m}"),
            Self::Protocol(m) => write!(f, "h3 protocol error: {m}"),
            Self::Timeout(m) => write!(f, "h3 timeout: {m}"),
            Self::RemoteError { code, message } => write!(f, "{code}: {message}"),
        }
    }
}

impl std::error::Error for H3ClientError {}

pub struct ParrudH3Client {
    conn: quinn::Connection,
    evidence: PqcHandshakeEvidence,
    send_request: Arc<Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>,
    authority: String,
    driver_task: tokio::task::JoinHandle<()>,
}

impl ParrudH3Client {
    pub async fn connect(
        discovery: &DaemonDiscovery,
        loader: &dyn ClientKeyLoader,
        timeout: Duration,
    ) -> Result<Self, H3ClientError> {
        let connected = ParrudQuicConnector::connect(discovery, loader, AlpnProtocol::H3, timeout)
            .await
            .map_err(|e| H3ClientError::Transport(e.to_string()))?;
        Self::from_connected(connected.conn, connected.evidence, discovery).await
    }

    pub async fn connect_with_identity(
        discovery: &DaemonDiscovery,
        identity: &EphemeralClientIdentity,
        timeout: Duration,
    ) -> Result<Self, H3ClientError> {
        let connected = ParrudQuicConnector::connect_with_identity(
            discovery,
            identity,
            AlpnProtocol::H3,
            timeout,
        )
        .await
        .map_err(|e| H3ClientError::Transport(e.to_string()))?;
        Self::from_connected(connected.conn, connected.evidence, discovery).await
    }

    async fn from_connected(
        conn: quinn::Connection,
        evidence: PqcHandshakeEvidence,
        discovery: &DaemonDiscovery,
    ) -> Result<Self, H3ClientError> {
        let h3_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| H3ClientError::Transport(format!("h3 client init: {e}")))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Self {
            conn,
            evidence,
            send_request: Arc::new(Mutex::new(send_request)),
            authority: format!("localhost:{}", discovery.port),
            driver_task,
        })
    }

    pub fn handshake_evidence(&self) -> &PqcHandshakeEvidence {
        &self.evidence
    }

    /// Execute an arbitrary HTTP/3 request over an independent QUIC stream.
    pub async fn raw_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<RawH3Reply, H3ClientError> {
        let parsed_method = Method::from_bytes(method.as_bytes())
            .map_err(|e| H3ClientError::Protocol(format!("invalid HTTP method {method:?}: {e}")))?;
        let uri = format!("https://{}{}", self.authority, path);
        let mut builder = Request::builder().method(parsed_method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let req = builder
            .body(())
            .map_err(|e| H3ClientError::Protocol(format!("build h3 request: {e}")))?;

        let mut stream = {
            let mut sr = self.send_request.lock().await;
            sr.send_request(req)
                .await
                .map_err(|e| H3ClientError::Transport(format!("send_request: {e}")))?
        };
        if !body.is_empty() {
            stream
                .send_data(Bytes::copy_from_slice(body))
                .await
                .map_err(|e| H3ClientError::Transport(format!("send_data: {e}")))?;
        }
        stream
            .finish()
            .await
            .map_err(|e| H3ClientError::Transport(format!("finish: {e}")))?;

        let resp = stream
            .recv_response()
            .await
            .map_err(|e| H3ClientError::Transport(format!("recv_response: {e}")))?;
        let status = resp.status().as_u16();
        let mut resp_headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(s) = v.to_str() {
                resp_headers.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        let mut out = Vec::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|e| H3ClientError::Transport(format!("recv_data: {e}")))?
        {
            if out.len().saturating_add(chunk.remaining()) > MAX_MCP_BODY_BYTES {
                return Err(H3ClientError::Protocol(
                    "HTTP/3 response exceeds MAX_MCP_BODY_BYTES".to_owned(),
                ));
            }
            while chunk.has_remaining() {
                let s = chunk.chunk();
                out.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        Ok(RawH3Reply {
            status,
            headers: resp_headers,
            body: out,
        })
    }

    /// Execute a Streamable HTTP `POST /mcp` request, automatically mirroring
    /// `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` (including `params.taskId`
    /// per `TASK-035` and RFC 9110 `=?base64?...?=` encoding) unless explicitly
    /// overridden by `extra_headers` (for negative `-32022` / `-32020` tests!).
    pub async fn mcp_call(
        &self,
        request_json: &Value,
        protocol_version: Option<&str>,
        extra_headers: &[(String, String)],
    ) -> Result<McpHttpReply, H3ClientError> {
        let headers = build_mcp_h3_headers(request_json, protocol_version, extra_headers);
        let body_bytes = serde_json::to_vec(request_json)
            .map_err(|e| H3ClientError::Protocol(format!("serialize mcp json: {e}")))?;
        let raw = self
            .raw_request("POST", "/mcp", &headers, &body_bytes)
            .await?;
        let body = serde_json::from_slice::<Value>(&raw.body).ok();
        Ok(McpHttpReply {
            status: raw.status,
            headers: raw.headers,
            body,
            raw_body: raw.body,
        })
    }

    /// Cancellable `POST /mcp` call used by the stateless `parru mcp` stdio bridge:
    /// streams SSE `data:` JSON frames via `on_frame` AND immediately sends
    /// `STOP_SENDING(H3_REQUEST_CANCELLED)` if `cancel` fires!
    pub async fn mcp_call_cancellable<F>(
        &self,
        request_json: &Value,
        protocol_version: Option<&str>,
        extra_headers: &[(String, String)],
        cancel: CancellationToken,
        mut on_frame: F,
    ) -> Result<(), H3ClientError>
    where
        F: FnMut(Value) + Send,
    {
        let headers = build_mcp_h3_headers(request_json, protocol_version, extra_headers);
        let body_bytes = serde_json::to_vec(request_json)
            .map_err(|e| H3ClientError::Protocol(format!("serialize mcp json: {e}")))?;
        let uri = format!("https://{}/mcp", self.authority);
        let mut builder = Request::builder().method(Method::POST).uri(uri);
        for (k, v) in &headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let req = builder
            .body(())
            .map_err(|e| H3ClientError::Protocol(format!("build h3 request: {e}")))?;

        let mut stream = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = async {
                let mut sr = self.send_request.lock().await;
                sr.send_request(req).await
            } => res.map_err(|e| H3ClientError::Transport(format!("send_request: {e}")))?,
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Ok(());
            }
            res = stream.send_data(Bytes::from(body_bytes)) => {
                res.map_err(|e| H3ClientError::Transport(format!("send_data: {e}")))?;
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Ok(());
            }
            res = stream.finish() => {
                res.map_err(|e| H3ClientError::Transport(format!("finish: {e}")))?;
            }
        }

        let resp = tokio::select! {
            _ = cancel.cancelled() => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Ok(());
            }
            r = stream.recv_response() => r.map_err(|e| H3ClientError::Transport(format!("recv_response: {e}")))?,
        };
        if resp.status().as_u16() == 202 {
            return Ok(());
        }
        let is_sse = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

        if !is_sse {
            let mut body = Vec::new();
            loop {
                let next = tokio::select! {
                    _ = cancel.cancelled() => {
                        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                        return Ok(());
                    }
                    c = stream.recv_data() => c.map_err(|e| H3ClientError::Transport(format!("recv_data: {e}")))?,
                };
                let Some(mut chunk) = next else { break };
                if body.len().saturating_add(chunk.remaining()) > MAX_MCP_BODY_BYTES {
                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                    return Err(H3ClientError::Protocol(
                        "HTTP/3 MCP response exceeds MAX_MCP_BODY_BYTES".to_owned(),
                    ));
                }
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    body.extend_from_slice(s);
                    let n = s.len();
                    chunk.advance(n);
                }
            }
            let val: Value = serde_json::from_slice(&body)
                .map_err(|e| H3ClientError::Protocol(format!("invalid MCP JSON response: {e}")))?;
            on_frame(val);
            return Ok(());
        }

        // Byte-oriented incremental SSE parser preserving multibyte UTF-8 across QUIC chunks (M10).
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let next = tokio::select! {
                _ = cancel.cancelled() => {
                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                    return Ok(());
                }
                c = stream.recv_data() => c.map_err(|e| H3ClientError::Transport(format!("recv_data: {e}")))?,
            };
            let Some(mut chunk) = next else { break };
            if buf.len().saturating_add(chunk.remaining()) > MAX_MCP_BODY_BYTES {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(H3ClientError::Protocol(
                    "HTTP/3 SSE line exceeds MAX_MCP_BODY_BYTES".to_owned(),
                ));
            }
            while chunk.has_remaining() {
                let s = chunk.chunk();
                buf.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                if line_bytes.ends_with(b"\n") {
                    line_bytes.pop();
                }
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                let line = std::str::from_utf8(&line_bytes).map_err(|_| {
                    H3ClientError::Protocol("invalid UTF-8 in SSE event line".to_owned())
                })?;
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if !trimmed.is_empty() {
                        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
                            H3ClientError::Protocol(format!("invalid JSON in SSE data frame: {e}"))
                        })?;
                        on_frame(val);
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn ping(&self) -> Result<Value, H3ClientError> {
        let raw = self.raw_request("GET", "/v1/ping", &[], &[]).await?;
        parse_ok_json(raw)
    }

    pub async fn status(&self) -> Result<DaemonStatusSnapshot, H3ClientError> {
        let raw = self.raw_request("GET", "/v1/status", &[], &[]).await?;
        let val = parse_ok_json(raw)?;
        serde_json::from_value(val)
            .map_err(|e| H3ClientError::Protocol(format!("decode DaemonStatusSnapshot: {e}")))
    }

    pub async fn ps(&self) -> Result<Value, H3ClientError> {
        let raw = self.raw_request("GET", "/v1/ps", &[], &[]).await?;
        parse_ok_json(raw)
    }

    pub async fn kill(&self, req: KillRequest) -> Result<Value, H3ClientError> {
        let body = serde_json::to_vec(&req)
            .map_err(|e| H3ClientError::Protocol(format!("encode KillRequest: {e}")))?;
        let raw = self
            .raw_request(
                "POST",
                "/v1/kill",
                &[("content-type".to_owned(), "application/json".to_owned())],
                &body,
            )
            .await?;
        parse_ok_json(raw)
    }

    pub async fn cancel(
        &self,
        session_id: &str,
        cell_id: Option<u64>,
        task_id: Option<&str>,
    ) -> Result<Value, H3ClientError> {
        let payload = json!({
            "session_id": session_id,
            "cell_id": cell_id,
            "task_id": task_id
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| H3ClientError::Protocol(format!("encode cancel: {e}")))?;
        let raw = self
            .raw_request(
                "POST",
                "/v1/cancel",
                &[("content-type".to_owned(), "application/json".to_owned())],
                &body,
            )
            .await?;
        parse_ok_json(raw)
    }

    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value, H3ClientError> {
        let payload = json!({ "method": method, "params": params });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| H3ClientError::Protocol(format!("encode rpc: {e}")))?;
        let raw = self
            .raw_request(
                "POST",
                "/v1/rpc",
                &[("content-type".to_owned(), "application/json".to_owned())],
                &body,
            )
            .await?;
        let val = parse_ok_json(raw)?;
        if val.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(val.get("result").cloned().unwrap_or(Value::Null))
        } else {
            let code = val
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("rpc_error")
                .to_owned();
            let message = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown parrud RPC error")
                .to_owned();
            Err(H3ClientError::RemoteError { code, message })
        }
    }

    pub async fn shutdown(&self) -> Result<(), H3ClientError> {
        let _ = self.raw_request("POST", "/v1/shutdown", &[], &[]).await?;
        Ok(())
    }

    pub fn close(&self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"client_close");
        self.driver_task.abort();
    }
}

impl Drop for ParrudH3Client {
    fn drop(&mut self) {
        self.close();
    }
}

fn parse_ok_json(raw: RawH3Reply) -> Result<Value, H3ClientError> {
    let val: Value = serde_json::from_slice(&raw.body)
        .map_err(|e| H3ClientError::Protocol(format!("invalid JSON (HTTP {}): {e}", raw.status)))?;
    if raw.status >= 400 {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("HTTP {}", raw.status));
        return Err(H3ClientError::RemoteError {
            code: format!("http_{}", raw.status),
            message: msg,
        });
    }
    Ok(val)
}

pub fn build_mcp_h3_headers(
    request_json: &Value,
    protocol_version: Option<&str>,
    extra_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let has_override = |target: &str| {
        extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(target))
    };

    let mut headers = Vec::new();
    if !has_override("content-type") {
        headers.push(("content-type".to_owned(), "application/json".to_owned()));
    }
    if !has_override("accept") {
        headers.push((
            "accept".to_owned(),
            "application/json, text/event-stream".to_owned(),
        ));
    }

    let derived_version = protocol_version.or_else(|| {
        request_json
            .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
            .and_then(Value::as_str)
    });
    if !has_override("mcp-protocol-version")
        && let Some(ver) = derived_version
    {
        headers.push(("mcp-protocol-version".to_owned(), ver.to_owned()));
    }

    if !has_override("mcp-method")
        && let Some(method) = request_json.get("method").and_then(Value::as_str)
    {
        headers.push(("mcp-method".to_owned(), method.to_owned()));
        if !has_override("mcp-name")
            && let Some(params) = request_json.get("params")
            && let Some(target) = expected_mcp_name_for_request(method, params)
        {
            headers.push((
                "mcp-name".to_owned(),
                encode_rfc9110_mcp_header_value(&target),
            ));
        }
    }

    for (k, v) in extra_headers {
        headers.push((k.clone(), v.clone()));
    }
    headers
}
