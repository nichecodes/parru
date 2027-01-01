//! Strict MCP `2026-07-28+` protocol validator, RFC 9110 header sentinel codec,
//! and `-32022` / `-32020` / `-32021` / `-32602` / `-32601` error builders.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::{
    ERR_HEADER_MISMATCH, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_MISSING_REQUIRED_CAPABILITY, ERR_PARSE_ERROR, ERR_UNSUPPORTED_PROTOCOL_VERSION,
    JsonRpcErrorObject, JsonRpcResponse, MAX_MCP_BODY_BYTES, MCP_MIN_PROTOCOL_VERSION,
    MCP_SUPPORTED_VERSIONS, META_CLIENT_CAPABILITIES, META_CLIENT_INFO, META_LOG_LEVEL,
    META_PROTOCOL_VERSION, McpMeta, McpRequestEnvelope, McpTransportKind,
};

const BASE64_SENTINEL_PREFIX: &str = "=?base64?";
const BASE64_SENTINEL_SUFFIX: &str = "?=";

/// Legacy pre-`2026-07-28` handshake or deprecated feature methods rejected
/// unconditionally with JSON-RPC `-32022 UnsupportedProtocolVersion`.
const REJECTED_LEGACY_METHODS: &[&str] = &[
    "initialize",
    "notifications/initialized",
    "roots/list",
    "notifications/roots/list_changed",
    "sampling/createMessage",
    "logging/setLevel",
];

#[derive(Clone, Debug)]
pub enum ValidatedMcpMessage {
    Request {
        id: Value,
        method: String,
        params: Value,
        meta: McpMeta,
        principal_id: String,
        transport: McpTransportKind,
        accepts_sse: bool,
    },
    Notification {
        method: String,
        params: Value,
        principal_id: String,
        transport: McpTransportKind,
    },
}

/// Strictly verify an ISO-8601 `YYYY-MM-DD` MCP protocol version is `>= "2026-07-28"`
/// and in the server's supported revision set.
pub fn is_supported_protocol_version(version: &str) -> bool {
    if version.len() != 10 {
        return false;
    }
    let bytes = version.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    version >= MCP_MIN_PROTOCOL_VERSION && MCP_SUPPORTED_VERSIONS.contains(&version)
}

pub fn unsupported_protocol_error(
    id: Value,
    reason: &str,
    requested: Option<&str>,
    method: Option<&str>,
) -> JsonRpcResponse {
    let mut data = serde_json::Map::new();
    data.insert("supported".to_owned(), json!(MCP_SUPPORTED_VERSIONS));
    data.insert("reason".to_owned(), json!(reason));
    if let Some(req) = requested {
        data.insert("requested".to_owned(), json!(req));
    }
    if let Some(m) = method {
        data.insert("method".to_owned(), json!(m));
    }
    JsonRpcResponse::err(
        id,
        ERR_UNSUPPORTED_PROTOCOL_VERSION,
        format!(
            "UnsupportedProtocolVersion: server requires MCP >= {MCP_MIN_PROTOCOL_VERSION} ({reason})"
        ),
        Some(Value::Object(data)),
    )
}

pub fn header_mismatch_error(id: Value, detail: impl Into<String>) -> JsonRpcResponse {
    let msg = detail.into();
    JsonRpcResponse::err(
        id,
        ERR_HEADER_MISMATCH,
        format!("HeaderMismatch: {msg}"),
        Some(json!({ "details": msg })),
    )
}

pub fn missing_capability_error(id: Value, extension_id: &str) -> JsonRpcResponse {
    JsonRpcResponse::err(
        id,
        ERR_MISSING_REQUIRED_CAPABILITY,
        format!("MissingRequiredClientCapability: client must declare extension '{extension_id}'"),
        Some(json!({
            "requiredCapabilities": {
                "extensions": {
                    extension_id: {}
                }
            }
        })),
    )
}

pub fn missing_capability_error_object(extension_id: &str) -> JsonRpcErrorObject {
    JsonRpcErrorObject {
        code: ERR_MISSING_REQUIRED_CAPABILITY,
        message: format!(
            "MissingRequiredClientCapability: client must declare extension '{extension_id}'"
        ),
        data: Some(json!({
            "requiredCapabilities": {
                "extensions": {
                    extension_id: {}
                }
            }
        })),
    }
}

pub fn invalid_params_error(id: Value, detail: impl Into<String>) -> JsonRpcResponse {
    let msg = detail.into();
    JsonRpcResponse::err(
        id,
        ERR_INVALID_PARAMS,
        format!("Invalid params: {msg}"),
        Some(json!({ "details": msg })),
    )
}

pub fn method_not_found_error(id: Value, method: &str) -> JsonRpcResponse {
    JsonRpcResponse::err(
        id,
        ERR_METHOD_NOT_FOUND,
        format!("Method not found: {method}"),
        Some(json!({ "method": method })),
    )
}

/// Validate RFC 9110 field value safety and decode optional `=?base64?{b64}?=` sentinel
/// per MCP `2026-07-28` Streamable HTTP Value Encoding.
pub fn decode_rfc9110_mcp_header_value(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty MCP header value".to_owned());
    }
    for &b in raw.as_bytes() {
        if !(b == b'\t' || (0x20..=0x7e).contains(&b)) {
            return Err("MCP header value contains forbidden non-ASCII or control byte".to_owned());
        }
    }
    if let Some(rest) = raw.strip_prefix(BASE64_SENTINEL_PREFIX)
        && let Some(b64) = rest.strip_suffix(BASE64_SENTINEL_SUFFIX)
    {
        let decoded = STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("invalid base64 sentinel in MCP header: {e}"))?;
        return String::from_utf8(decoded)
            .map_err(|e| format!("non-UTF-8 base64 sentinel payload in MCP header: {e}"));
    }
    Ok(raw.to_owned())
}

/// Encode a header value using MCP `2026-07-28` RFC 9110 `=?base64?...?=` sentinel rules.
pub fn encode_rfc9110_mcp_header_value(val: &str) -> String {
    let matches_sentinel =
        val.starts_with(BASE64_SENTINEL_PREFIX) && val.ends_with(BASE64_SENTINEL_SUFFIX);
    let has_edge_ws = val.starts_with([' ', '\t']) || val.ends_with([' ', '\t']);
    let all_safe_ascii = !val.is_empty()
        && val
            .as_bytes()
            .iter()
            .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b));
    if all_safe_ascii && !has_edge_ws && !matches_sentinel {
        val.to_owned()
    } else {
        format!(
            "{BASE64_SENTINEL_PREFIX}{}{BASE64_SENTINEL_SUFFIX}",
            STANDARD.encode(val.as_bytes())
        )
    }
}

/// DNS-rebinding protection required by MCP `2026-07-28` Streamable HTTP:
/// if an `Origin` header is present, permit ONLY loopback origins (`localhost`,
/// `127.0.0.1`, `[::1]`).
#[allow(clippy::result_large_err)]
pub fn validate_origin_header(origin: Option<&str>) -> Result<(), JsonRpcResponse> {
    let Some(raw) = origin else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(JsonRpcResponse::err(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Origin header",
            Some(json!({ "reason": "invalid_origin" })),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"));
    let Some(rest) = without_scheme else {
        return Err(JsonRpcResponse::err(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Origin header: unsupported scheme",
            Some(json!({ "reason": "invalid_origin" })),
        ));
    };
    // Reject path/query/userinfo smuggling inside Origin.
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(JsonRpcResponse::err(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Origin header: non-authority characters",
            Some(json!({ "reason": "invalid_origin" })),
        ));
    }
    let host = if let Some(after_bracket) = rest.strip_prefix('[') {
        match after_bracket.split_once(']') {
            Some((v6, port_part)) => {
                if v6 != "::1" {
                    return Err(JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "Forbidden non-loopback IPv6 Origin header",
                        Some(json!({ "reason": "invalid_origin" })),
                    ));
                }
                if !port_part.is_empty() && !is_valid_port_suffix(port_part) {
                    return Err(JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "Invalid Origin header port",
                        Some(json!({ "reason": "invalid_origin" })),
                    ));
                }
                v6
            }
            None => {
                return Err(JsonRpcResponse::err(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Origin header IPv6 literal",
                    Some(json!({ "reason": "invalid_origin" })),
                ));
            }
        }
    } else if let Some((h, port)) = rest.split_once(':') {
        if !is_valid_port_str(port) {
            return Err(JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Origin header port",
                Some(json!({ "reason": "invalid_origin" })),
            ));
        }
        h
    } else {
        rest
    };

    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        Ok(())
    } else {
        Err(JsonRpcResponse::err(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Forbidden non-loopback Origin header",
            Some(json!({ "reason": "invalid_origin" })),
        ))
    }
}

fn is_valid_port_str(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_valid_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(is_valid_port_str)
}

/// Reject legacy HTTP+SSE endpoints (`GET /sse`, `POST /messages`, `GET /mcp`,
/// `DELETE /mcp`, non-POST verbs on `/mcp`, or legacy SSE-only `Accept` negotiation)
/// with HTTP `400 Bad Request` + JSON-RPC `-32022 UnsupportedProtocolVersion`.
///
/// Modern `2026-07-28` Streamable HTTP `POST /mcp` requests with
/// `Accept: application/json, text/event-stream` or `Accept: application/json`
/// are permitted cleanly.
pub fn reject_legacy_http_method_or_path(
    method: &str,
    path: &str,
    accept: Option<&str>,
) -> Option<(u16, JsonRpcResponse)> {
    let clean_path = path.split('?').next().unwrap_or(path);
    if clean_path == "/sse" || clean_path.starts_with("/sse/") || clean_path == "/messages" {
        return Some((
            400,
            unsupported_protocol_error(
                Value::Null,
                "legacy_http_sse_endpoint_rejected",
                None,
                Some(method),
            ),
        ));
    }
    if clean_path == "/mcp" && !method.eq_ignore_ascii_case("POST") {
        return Some((
            400,
            unsupported_protocol_error(
                Value::Null,
                "legacy_http_method_on_mcp_rejected",
                None,
                Some(method),
            ),
        ));
    }
    if clean_path == "/mcp"
        && let Some(acc) = accept
    {
        let lower = acc.to_ascii_lowercase();
        let wants_sse = lower.contains("text/event-stream");
        let accepts_json = lower.contains("application/json") || lower.contains("*/*");
        if wants_sse && !accepts_json {
            return Some((
                400,
                unsupported_protocol_error(
                    Value::Null,
                    "legacy_sse_only_accept_rejected",
                    None,
                    Some("POST"),
                ),
            ));
        }
    }
    None
}

/// Extract the expected `Mcp-Name` target from a JSON-RPC request body per
/// MCP `2026-07-28` Streamable HTTP + Tasks Extension (`TASK-035`).
pub fn expected_mcp_name_for_request(method: &str, params: &Value) -> Option<String> {
    match method {
        "tools/call" | "prompts/get" => params
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        "resources/read" => params
            .get("uri")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        "tasks/get" | "tasks/update" | "tasks/cancel" | "tasks/result" => params
            .get("taskId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    }
}

/// Full fail-closed MCP `2026-07-28+` validation pipeline applied uniformly across
/// `h3`, `stdio`, and `moqt`.
#[allow(clippy::result_large_err)]
pub fn parse_and_validate_envelope(
    envelope: &McpRequestEnvelope,
) -> Result<ValidatedMcpMessage, (u16, JsonRpcResponse)> {
    // 1. Stateful legacy `Mcp-Session-Id` header -> immediate `-32022`.
    if envelope.headers.legacy_session_id_present {
        return Err((
            400,
            unsupported_protocol_error(
                Value::Null,
                "stateful_mcp_session_id_rejected",
                envelope.headers.protocol_version.as_deref(),
                envelope.headers.mcp_method.as_deref(),
            ),
        ));
    }

    // 2. Unsupported `MCP-Protocol-Version` header -> immediate `-32022`.
    if let Some(ref hdr_ver) = envelope.headers.protocol_version
        && !is_supported_protocol_version(hdr_ver)
    {
        return Err((
            400,
            unsupported_protocol_error(
                Value::Null,
                "unsupported_protocol_version_header",
                Some(hdr_ver),
                envelope.headers.mcp_method.as_deref(),
            ),
        ));
    }

    // 3. Body byte limit -> `413 Payload Too Large`.
    if envelope.raw_body.len() > MAX_MCP_BODY_BYTES {
        return Err((
            413,
            JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                format!("request body exceeds MAX_MCP_BODY_BYTES ({MAX_MCP_BODY_BYTES})"),
                Some(json!({ "maxBytes": MAX_MCP_BODY_BYTES })),
            ),
        ));
    }

    // 4. Parse UTF-8 JSON-RPC 2.0 object (no batch arrays!).
    let text = std::str::from_utf8(&envelope.raw_body).map_err(|_| {
        (
            400,
            JsonRpcResponse::err(Value::Null, ERR_PARSE_ERROR, "Invalid UTF-8 body", None),
        )
    })?;
    let parsed: Value = serde_json::from_str(text).map_err(|err| {
        (
            400,
            JsonRpcResponse::err(
                Value::Null,
                ERR_PARSE_ERROR,
                format!("Parse error: {err}"),
                None,
            ),
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err((
            400,
            JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: JSON-RPC payload must be a single object (batching is forbidden)",
                None,
            ),
        ));
    };

    let req_id = obj.get("id").cloned();
    let err_id = req_id.clone().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err((
            400,
            JsonRpcResponse::err(
                err_id,
                ERR_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be \"2.0\"",
                None,
            ),
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err((
            400,
            JsonRpcResponse::err(
                err_id,
                ERR_INVALID_REQUEST,
                "Invalid Request: missing string method",
                None,
            ),
        ));
    };
    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    // 5. Strict legacy handshake & deprecated Roots/Sampling/Logging rejection
    //    (checked BEFORE missing `_meta` and BEFORE notification acceptance so
    //    `initialize` and `notifications/initialized` ALWAYS return HTTP 400 + `-32022`!).
    if REJECTED_LEGACY_METHODS.contains(&method)
        || method.starts_with("roots/")
        || method.starts_with("sampling/")
        || method.starts_with("logging/")
    {
        let reason = match method {
            "initialize" | "notifications/initialized" => "legacy_initialize_handshake_rejected",
            _ => "deprecated_pre_2026_07_28_feature_rejected",
        };
        let requested_ver = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .or_else(|| {
                params
                    .get("_meta")
                    .and_then(|m| m.get(META_PROTOCOL_VERSION))
                    .and_then(Value::as_str)
            });
        return Err((
            400,
            unsupported_protocol_error(err_id, reason, requested_ver, Some(method)),
        ));
    }

    // Reject legacy top-level `params.protocolVersion < "2026-07-28"`.
    if let Some(legacy_ver) = params.get("protocolVersion").and_then(Value::as_str)
        && !is_supported_protocol_version(legacy_ver)
    {
        return Err((
            400,
            unsupported_protocol_error(
                err_id,
                "legacy_params_protocol_version_rejected",
                Some(legacy_ver),
                Some(method),
            ),
        ));
    }

    // Reject legacy `Mcp-Session-Id` smuggled inside `_meta`.
    if let Some(meta_obj) = params.get("_meta").and_then(Value::as_object)
        && (meta_obj.contains_key("Mcp-Session-Id")
            || meta_obj.contains_key("mcp-session-id")
            || meta_obj.contains_key("sessionId"))
    {
        return Err((
            400,
            unsupported_protocol_error(
                err_id,
                "stateful_mcp_session_id_rejected",
                None,
                Some(method),
            ),
        ));
    }

    // M1: Reject unsupported `_meta[META_PROTOCOL_VERSION]` EVEN on notifications!
    if let Some(meta_ver) = params
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str)
        && !is_supported_protocol_version(meta_ver)
    {
        return Err((
            400,
            unsupported_protocol_error(
                err_id,
                "unsupported_protocol_version_meta",
                Some(meta_ver),
                Some(method),
            ),
        ));
    }

    // 6. Notifications (no `id` field):
    let Some(id) = req_id else {
        return Ok(ValidatedMcpMessage::Notification {
            method: method.to_owned(),
            params,
            principal_id: envelope.principal_id.clone(),
            transport: envelope.transport,
        });
    };

    // Validate JSON-RPC id type (String or Number; reject null/array/object).
    if !(id.is_string() || id.is_number()) {
        return Err((
            400,
            JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: id must be a string or number",
                None,
            ),
        ));
    }

    // 7. Strict per-request `_meta` validation (required on EVERY 2026-07-28 request).
    let meta_obj = params.get("_meta").and_then(Value::as_object);
    let body_version = meta_obj
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str);

    let protocol_version = match body_version {
        Some(ver) => {
            if !is_supported_protocol_version(ver) {
                return Err((
                    400,
                    unsupported_protocol_error(
                        id,
                        "unsupported_protocol_version_meta",
                        Some(ver),
                        Some(method),
                    ),
                ));
            }
            ver.to_owned()
        }
        None => {
            // If BOTH header and body omit protocolVersion over HTTP, treat as legacy
            // pre-2025-06-18 client and reject with `-32022`. Otherwise `-32602`.
            if envelope.transport == McpTransportKind::H3StreamableHttp
                && envelope.headers.protocol_version.is_none()
            {
                return Err((
                    400,
                    unsupported_protocol_error(
                        id,
                        "missing_2026_07_28_protocol_version",
                        None,
                        Some(method),
                    ),
                ));
            }
            return Err((
                400,
                invalid_params_error(
                    id,
                    format!("missing required params._meta['{META_PROTOCOL_VERSION}']"),
                ),
            ));
        }
    };

    let Some(client_capabilities) = meta_obj
        .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
        .filter(|v| v.is_object())
        .cloned()
    else {
        return Err((
            400,
            invalid_params_error(
                id,
                format!("missing required object params._meta['{META_CLIENT_CAPABILITIES}']"),
            ),
        ));
    };

    let client_info = meta_obj.and_then(|m| m.get(META_CLIENT_INFO)).cloned();
    let log_level = meta_obj
        .and_then(|m| m.get(META_LOG_LEVEL))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let progress_token = meta_obj.and_then(|m| m.get("progressToken")).cloned();

    // 8. Streamable HTTP mirrored header-vs-body validation (`-32020 HeaderMismatch`).
    if envelope.transport == McpTransportKind::H3StreamableHttp {
        match envelope.headers.protocol_version.as_deref() {
            None => {
                return Err((
                    400,
                    header_mismatch_error(id, "missing required MCP-Protocol-Version header"),
                ));
            }
            Some(hdr_v) if hdr_v != protocol_version => {
                return Err((
                    400,
                    header_mismatch_error(
                        id,
                        format!(
                            "MCP-Protocol-Version header '{hdr_v}' does not match body '{protocol_version}'"
                        ),
                    ),
                ));
            }
            Some(_) => {}
        }

        match envelope.headers.mcp_method.as_deref() {
            None => {
                return Err((
                    400,
                    header_mismatch_error(id, "missing required Mcp-Method header"),
                ));
            }
            Some(hdr_m) if hdr_m != method => {
                return Err((
                    400,
                    header_mismatch_error(
                        id,
                        format!("Mcp-Method header '{hdr_m}' does not match body '{method}'"),
                    ),
                ));
            }
            Some(_) => {}
        }

        if let Some(expected_name) = expected_mcp_name_for_request(method, &params) {
            let Some(raw_hdr_name) = envelope.headers.mcp_name.as_deref() else {
                return Err((
                    400,
                    header_mismatch_error(
                        id,
                        format!("missing required Mcp-Name header for method '{method}'"),
                    ),
                ));
            };
            let decoded_name = decode_rfc9110_mcp_header_value(raw_hdr_name)
                .map_err(|e| (400, header_mismatch_error(id.clone(), e)))?;
            if decoded_name != expected_name {
                return Err((
                    400,
                    header_mismatch_error(
                        id,
                        format!(
                            "Mcp-Name header '{decoded_name}' does not match body target '{expected_name}'"
                        ),
                    ),
                ));
            }
        } else if let Some(raw_hdr_name) = envelope.headers.mcp_name.as_deref() {
            // If present on a method that doesn't require it, still validate RFC 9110 syntax.
            decode_rfc9110_mcp_header_value(raw_hdr_name)
                .map_err(|e| (400, header_mismatch_error(id.clone(), e)))?;
        }

        for (k, raw_v) in &envelope.headers.mcp_params {
            decode_rfc9110_mcp_header_value(raw_v).map_err(|e| {
                (
                    400,
                    header_mismatch_error(id.clone(), format!("invalid header {k}: {e}")),
                )
            })?;
        }
    }

    Ok(ValidatedMcpMessage::Request {
        id,
        method: method.to_owned(),
        params,
        meta: McpMeta {
            protocol_version,
            client_capabilities,
            client_info,
            log_level,
            progress_token,
        },
        principal_id: envelope.principal_id.clone(),
        transport: envelope.transport,
        accepts_sse: envelope.headers.accepts_sse,
    })
}

/// Shared lightweight validator for `notifications/cancelled` fast-paths in stdio
/// and MoQT (`M1`): rejects legacy `_meta` protocol versions and `Mcp-Session-Id`
/// metadata before cancelling anything.
#[allow(clippy::result_large_err)]
pub fn validate_cancellation_notification(
    parsed: &Value,
) -> Result<Option<Value>, JsonRpcResponse> {
    if parsed.get("id").is_some()
        || parsed.get("method").and_then(Value::as_str) != Some("notifications/cancelled")
    {
        return Ok(None);
    }
    if parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(JsonRpcResponse::err(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be \"2.0\"",
            None,
        ));
    }
    if let Some(params) = parsed.get("params") {
        if let Some(meta_obj) = params.get("_meta").and_then(Value::as_object) {
            if meta_obj.contains_key("Mcp-Session-Id")
                || meta_obj.contains_key("mcp-session-id")
                || meta_obj.contains_key("sessionId")
            {
                return Err(unsupported_protocol_error(
                    Value::Null,
                    "stateful_mcp_session_id_rejected",
                    None,
                    Some("notifications/cancelled"),
                ));
            }
            if let Some(meta_ver) = meta_obj.get(META_PROTOCOL_VERSION).and_then(Value::as_str)
                && !is_supported_protocol_version(meta_ver)
            {
                return Err(unsupported_protocol_error(
                    Value::Null,
                    "unsupported_protocol_version_meta",
                    Some(meta_ver),
                    Some("notifications/cancelled"),
                ));
            }
        }
        return Ok(params.get("requestId").cloned());
    }
    Ok(None)
}
