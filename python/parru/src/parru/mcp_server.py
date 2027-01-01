"""Parru FastMCP (strictly MCP 2026-07-28+) tool surface for warm sessions,
DuckDB PatchFS, Tasks/MRTR, and PQC QUIC ``parrud`` delegation.

Security invariants:
- Strictly MCP ``2026-07-28+`` stateless protocol across HTTP, stdio, and in-memory
  transports: pre-``2026-07-28`` versions, ``initialize``/``notifications/initialized``,
  ``Mcp-Session-Id`` headers, legacy HTTP+SSE (``GET /sse``, ``POST /messages``,
  ``GET/DELETE /mcp``), and Roots/Sampling/Logging return JSON-RPC
  ``-32022 UnsupportedProtocolVersion`` (HTTP ``400`` over Streamable HTTP).
- Explicit ``session_id`` and ``channel`` tokens on every call (stateless style).
- Zero host filesystem paths exposed as caller inputs or leaked in capabilities.
- Unsandboxed host developer tools (``parru_compile_cython``,
  ``parru_venv_configure``) stay strictly disabled by default.
- All cell outputs, exceptions (including ``exception_type``), PatchFS reads/conflicts,
  task outputs, and tool errors pass through all governing workspace redaction vaults
  (``P0-01`` & ``P1-02``) in both daemon-delegated and in-process modes.
- Delegates to ``parrud`` over PQC QUIC ``h3`` when daemon mode is active; falls back
  to in-process ``WarmEnginePool`` ONLY under ``PARRU_NO_DAEMON=1`` or the Linux dev
  default when no explicit daemon target is configured.
"""

import argparse
import asyncio
import base64
import binascii
import contextlib
import json
import os
import secrets
import sys
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, override

import anyio
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.extensions import MethodBinding, ServerExtension
from mcp.server.context import ServerRequestContext
from mcp.server.runner import _serve_modern_stream
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    decode_header_value,
    find_duplicated_routing_header,
)
from mcp.shared.message import ServerMessageMetadata, SessionMessage
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    PROTOCOL_VERSION_META_KEY,
    DiscoverResult,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    RequestParams,
    ResourcesCapability,
    ServerCapabilities,
    ToolsCapability,
    UnsupportedProtocolVersionErrorData,
)
from mcp_types.jsonrpc import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    PARSE_ERROR,
    UNSUPPORTED_PROTOCOL_VERSION,
)
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.responses import Response
lazy from fastmcp.server.http import StarletteWithLifespan
lazy from mcp.server.context import CallNext, HandlerResult
lazy from starlette.types import ASGIApp, Message, Receive, Scope, Send

from parru._version import __version__
from parru.daemon import (
    ParrudClient,
    ParrudConfig,
    ParrudError,
    daemon_auto_spawn_enabled,
    parse_no_daemon_env,
)
from parru.embedded import _wait_worker
from parru.secrets import pypi_secretspec_available
from parru.session import (
    ChannelDiffItem,
    ChannelSummary,
    ConflictSummary,
    EvalResponse,
    HostPatchWorkspace,
    HostSecretVault,
    ListDirPageSummary,
    NodeStatSummary,
    ResetOptions,
    SandboxWarmSession,
    SessionErrorCode,
    SessionTelemetry,
    WarmSessionHub,
    WarmSessionProtocolError,
)

MCP_PROTOCOL_VERSION = "2026-07-28"
MCP_SUPPORTED_VERSIONS: tuple[str, ...] = ("2026-07-28",)
MCP_TASKS_EXTENSION_ID = "io.modelcontextprotocol/tasks"
ERR_UNSUPPORTED_PROTOCOL_VERSION = UNSUPPORTED_PROTOCOL_VERSION  # -32022
ERR_MISSING_REQUIRED_CAPABILITY = MISSING_REQUIRED_CLIENT_CAPABILITY  # -32021
ERR_HEADER_MISMATCH = HEADER_MISMATCH  # -32020

MAX_CODE_BYTES = 256 * 1024
MAX_PATH_LEN = 1024
MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024
MAX_LIST_LIMIT = 1024
MAX_TASKS = 256
TASK_TTL_SECS = 900.0

PARRU_ALLOW_HOST_CYTHON_ENV = "PARRU_ALLOW_HOST_CYTHON"
PARRU_ALLOW_HOST_VENV_MUTATION_ENV = "PARRU_ALLOW_HOST_VENV_MUTATION"

_FORBIDDEN_LEGACY_METHODS = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "roots/list",
        "notifications/roots/list_changed",
        "sampling/createMessage",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
    }
)

_TASK_METHODS_REQUIRING_NAME_MATCH = frozenset(
    {
        "tasks/get",
        "tasks/update",
        "tasks/cancel",
        "tasks/result",
    }
)

_ALL_TASK_METHODS = _TASK_METHODS_REQUIRING_NAME_MATCH | frozenset({"tasks/list"})

_FORBIDDEN_META_SESSION_KEYS = frozenset({"mcp-session-id", "Mcp-Session-Id", "sessionId"})

_LEGACY_SSE_PATHS = frozenset({"/sse", "/messages"})


def _env_opt_in_enabled(env_var: str) -> bool:
    raw = os.environ.get(env_var, "").strip().lower()
    return raw in {"1", "true", "yes"}


def _unsupported_protocol_data(requested: str) -> dict[str, Any]:
    return UnsupportedProtocolVersionErrorData(
        supported=list(MCP_SUPPORTED_VERSIONS),
        requested=requested,
    ).model_dump(mode="json")


def _unsupported_protocol_error(requested: str, *, detail: str | None = None) -> MCPError:
    msg = (
        "Unsupported protocol version: Parru requires MCP 2026-07-28+ stateless protocol"
        if detail is None
        else f"Unsupported protocol version ({detail}): Parru requires MCP 2026-07-28+"
    )
    return MCPError(
        code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
        message=msg,
        data=_unsupported_protocol_data(requested),
    )


def _missing_tasks_capability_error() -> MCPError:
    return MCPError(
        code=ERR_MISSING_REQUIRED_CAPABILITY,
        message=f"Client must declare {MCP_TASKS_EXTENSION_ID!r} capability",
        data={"requiredCapabilities": {"extensions": {MCP_TASKS_EXTENSION_ID: {}}}},
    )


def _client_declares_tasks_capability(params: Mapping[str, Any] | None) -> bool:
    if not isinstance(params, Mapping):
        return False
    meta = params.get("_meta")
    if not isinstance(meta, Mapping):
        return False
    caps = meta.get(CLIENT_CAPABILITIES_META_KEY)
    if not isinstance(caps, Mapping):
        return False
    exts = caps.get("extensions")
    return isinstance(exts, Mapping) and MCP_TASKS_EXTENSION_ID in exts


def _jsonrpc_error_bytes(
    *,
    request_id: int | str | None,
    code: int,
    message: str,
    data: Any = None,
) -> bytes:
    error_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error_obj["data"] = data
    body = {"jsonrpc": "2.0", "id": request_id, "error": error_obj}
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


def _extract_legacy_version_violation(
    method: str,
    params: Mapping[str, Any] | None,
    *,
    protocol_version: str | None = None,
) -> tuple[str, str] | None:
    """Return ``(requested, reason)`` if request violates strict ``2026-07-28+`` rules."""
    if method in _FORBIDDEN_LEGACY_METHODS:
        req = None
        if isinstance(params, Mapping):
            raw_pv = params.get("protocolVersion")
            if isinstance(raw_pv, str) and raw_pv:
                req = raw_pv
            else:
                meta = params.get("_meta")
                if isinstance(meta, Mapping):
                    for key in (
                        PROTOCOL_VERSION_META_KEY,
                        "mcp/protocolVersion",
                        "protocolVersion",
                    ):
                        mv = meta.get(key)
                        if isinstance(mv, str) and mv:
                            req = mv
                            break
        return (req or protocol_version or method, f"forbidden legacy method {method!r}")

    if protocol_version is not None and protocol_version not in MCP_SUPPORTED_VERSIONS:
        return (protocol_version, "pre-2026-07-28 protocol version")

    if isinstance(params, Mapping):
        raw_pv = params.get("protocolVersion")
        if isinstance(raw_pv, str) and raw_pv not in MCP_SUPPORTED_VERSIONS:
            return (raw_pv, "pre-2026-07-28 params.protocolVersion")
        meta = params.get("_meta")
        if isinstance(meta, Mapping):
            for sess_key in _FORBIDDEN_META_SESSION_KEYS:
                if sess_key in meta:
                    return (
                        f"stateful-meta-{sess_key}",
                        f"stateful session key {sess_key!r} forbidden in _meta",
                    )
            for alias_key in ("mcp/protocolVersion", "protocolVersion"):
                alias_val = meta.get(alias_key)
                if alias_val is not None and (
                    not isinstance(alias_val, str) or alias_val not in MCP_SUPPORTED_VERSIONS
                ):
                    return (str(alias_val), f"unsupported _meta.{alias_key}")
            canonical = meta.get(PROTOCOL_VERSION_META_KEY)
            if canonical is not None and (
                not isinstance(canonical, str) or canonical not in MCP_SUPPORTED_VERSIONS
            ):
                return (str(canonical), f"unsupported _meta[{PROTOCOL_VERSION_META_KEY!r}]")
    return None


class _Strict20260728ServerMiddleware:
    """Root MCP SDK ``ServerMiddleware`` enforcing ``2026-07-28+``, capabilities & ``as_task``.

    Runs BEFORE ``FastMCPServerMiddleware`` and BEFORE ``mcp.server.runner`` commits
    any ``initialize`` state, enforcing JSON-RPC ``-32022 UnsupportedProtocolVersion``,
    ``-32021 MissingRequiredClientCapability``, and authentic top-level ``2026-07-28``
    ``{"resultType": "task", "task": ...}`` creation when ``as_task=True``.
    """

    def __init__(
        self,
        *,
        task_store: _InProcessTaskStore | None = None,
        daemon_client: ParrudClient | None = None,
    ) -> None:
        self._task_store = task_store
        self._daemon = daemon_client

    async def __call__(
        self,
        ctx: ServerRequestContext[Any, Any],
        call_next: CallNext,
    ) -> HandlerResult:
        params = ctx.params if isinstance(ctx.params, Mapping) else None
        violation = _extract_legacy_version_violation(
            ctx.method,
            params,
            protocol_version=ctx.protocol_version,
        )
        if violation is not None:
            requested, reason = violation
            raise _unsupported_protocol_error(requested, detail=reason)
        if ctx.method in _ALL_TASK_METHODS and not _client_declares_tasks_capability(params):
            raise _missing_tasks_capability_error()
        if ctx.method == "tools/call" and isinstance(params, Mapping):
            args = params.get("arguments")
            if isinstance(args, Mapping) and args.get("as_task") is True:
                if not _client_declares_tasks_capability(params):
                    raise _missing_tasks_capability_error()
                return await self._handle_tool_as_task(ctx, params, args, call_next)
        return await call_next(ctx)

    async def _handle_tool_as_task(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: Mapping[str, Any],
        args: Mapping[str, Any],
        call_next: CallNext,
    ) -> HandlerResult:
        tool_name = str(params.get("name", ""))
        if tool_name not in {"parru_eval_cell", "parru_install_packages"}:
            raise MCPError(
                code=INVALID_PARAMS,
                message=f"tool {tool_name!r} does not support as_task=True",
            )
        if self._daemon is not None:
            raw_meta: dict[str, Any] = {PROTOCOL_VERSION_META_KEY: MCP_PROTOCOL_VERSION}
            incoming_meta = params.get("_meta")
            if isinstance(incoming_meta, Mapping) and CLIENT_CAPABILITIES_META_KEY in incoming_meta:
                raw_meta[CLIENT_CAPABILITIES_META_KEY] = incoming_meta[CLIENT_CAPABILITIES_META_KEY]
            reply = await _run_daemon_call(
                self._daemon.mcp_call,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": dict(args),
                        "_meta": raw_meta,
                    },
                },
                protocol_version=MCP_PROTOCOL_VERSION,
            )
            body = reply.get("body")
            if isinstance(body, dict) and "error" in body:
                err = body["error"]
                raise MCPError(
                    code=int(err.get("code", INVALID_PARAMS)),
                    message=str(err.get("message", "daemon task error")),
                    data=err.get("data"),
                )
            if isinstance(body, dict) and isinstance(body.get("result"), dict):
                raw_res = dict(body["result"])
                if "task" in raw_res and isinstance(raw_res["task"], dict):
                    return {
                        "resultType": "task",
                        "task": _normalize_task_record_wire(raw_res["task"]),
                    }
                if "taskId" in raw_res:
                    return {
                        "resultType": "task",
                        "task": _normalize_task_record_wire(raw_res),
                    }
                return raw_res
            raise MCPError(code=INVALID_PARAMS, message="unexpected daemon as_task response")

        store = self._task_store
        if store is None:
            raise MCPError(code=INVALID_PARAMS, message="in-process task store unavailable")

        # Execute the underlying tool synchronously in a background task with as_task=False.
        sync_args = {**args, "as_task": False}
        sync_params = {**params, "arguments": sync_args}
        sync_ctx = ServerRequestContext(
            request_id=ctx.request_id,
            method=ctx.method,
            params=sync_params,
            protocol_version=ctx.protocol_version,
            session=ctx.session,
            lifespan_context=ctx.lifespan_context,
            request=ctx.request,
            meta=ctx.meta,
        )
        bg_task: asyncio.Task[None] | None = None

        def _cancel_bg() -> None:
            if bg_task is not None and not bg_task.done():
                bg_task.cancel()

        rec = store.create(
            session_id=str(args["session_id"]) if isinstance(args.get("session_id"), str) else None,
            cancel_fn=_cancel_bg,
        )

        async def _runner() -> None:
            try:
                res = await call_next(sync_ctx)
                dumped = (
                    res.model_dump(mode="json", by_alias=True, exclude_none=True)
                    if isinstance(res, BaseModel)
                    else (dict(res) if isinstance(res, Mapping) else {"value": res})
                )
                sc = dumped.get("structuredContent")
                payload = dict(sc) if isinstance(sc, Mapping) else dumped
                is_err = bool(dumped.get("isError", False))
                if is_err:
                    store.mark_terminal(rec.task_id, status="failed", error=str(payload))
                else:
                    cancelled = bool(payload.get("cancelled", False))
                    store.mark_terminal(
                        rec.task_id,
                        status="cancelled" if cancelled else "completed",
                        result=dumped,
                    )
            except asyncio.CancelledError:
                store.mark_terminal(rec.task_id, status="cancelled")
            except Exception as exc:
                store.mark_terminal(rec.task_id, status="failed", error=str(exc))

        bg_task = asyncio.create_task(_runner())
        return {"resultType": "task", "task": store.to_wire(rec)}


class StrictMcp20260728AsgiMiddleware:
    """Outer ASGI middleware enforcing strict ``2026-07-28+`` stateless Streamable HTTP.

    Intercepts requests BEFORE ``StreamableHTTPSessionManager`` can fall back to
    legacy handshake/session handling:
    - Rejects ``/sse``, ``/messages``, ``GET /mcp``, ``DELETE /mcp``, non-POST methods
      with HTTP ``400`` + JSON-RPC ``-32022``.
    - Rejects any ``Mcp-Session-Id`` header with HTTP ``400`` + JSON-RPC ``-32022``.
    - Rejects legacy SSE-only ``Accept: text/event-stream`` (without ``application/json``)
      with HTTP ``400`` + JSON-RPC ``-32022``.
    - Rejects missing or pre-``2026-07-28`` ``MCP-Protocol-Version`` headers with
      HTTP ``400`` + JSON-RPC ``-32022``.
    - Rejects ``initialize``, id-less ``notifications/initialized`` (HTTP ``400`` + ``-32022``,
      never ``202``), and Roots/Sampling/Logging methods in the JSON-RPC body.
    - Enforces ``Mcp-Name == params.taskId`` for ``tasks/{get,update,cancel,result}``
      (HTTP ``400`` + JSON-RPC ``-32020 HeaderMismatch``).
    """

    def __init__(self, app: ASGIApp, *, mcp_path: str = "/mcp") -> None:
        self._app = app
        self._mcp_path = mcp_path.rstrip("/") or "/mcp"

    async def _send_jsonrpc_error(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        *,
        status_code: int,
        request_id: int | str | None,
        code: int,
        message: str,
        data: Any = None,
    ) -> None:
        payload = _jsonrpc_error_bytes(
            request_id=request_id,
            code=code,
            message=message,
            data=data,
        )
        await Response(
            content=payload,
            status_code=status_code,
            media_type="application/json",
        )(scope, receive, send)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", "")).rstrip("/") or "/"
        method = str(scope.get("method", "GET")).upper()
        raw_headers: list[tuple[str, str]] = [
            (k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope.get("headers", ())
        ]

        if path in _LEGACY_SSE_PATHS or (path == self._mcp_path and method != "POST"):
            await self._send_jsonrpc_error(
                scope,
                receive,
                send,
                status_code=400,
                request_id=None,
                code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                message=(
                    "Unsupported protocol version: legacy HTTP+SSE and non-POST "
                    "MCP endpoints are disabled"
                ),
                data=_unsupported_protocol_data(f"{method} {path}"),
            )
            return

        if path != self._mcp_path:
            await self._app(scope, receive, send)
            return

        # Reject stateful Mcp-Session-Id headers unconditionally.
        for h_name, _ in raw_headers:
            if h_name == "mcp-session-id":
                await self._send_jsonrpc_error(
                    scope,
                    receive,
                    send,
                    status_code=400,
                    request_id=None,
                    code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                    message=(
                        "Unsupported protocol version: stateful Mcp-Session-Id header "
                        "is forbidden in 2026-07-28 stateless mode"
                    ),
                    data=_unsupported_protocol_data("stateful-mcp-session-id"),
                )
                return

        # Reject duplicate MCP routing headers.
        dup = find_duplicated_routing_header(raw_headers)
        if dup is not None:
            await self._send_jsonrpc_error(
                scope,
                receive,
                send,
                status_code=400,
                request_id=None,
                code=ERR_HEADER_MISMATCH,
                message=f"{dup} header appears more than once",
            )
            return

        hdr_map: dict[str, str] = dict(raw_headers)

        # Reject non-loopback Origin headers explicitly (DNS-rebinding defense, W07).
        raw_origin = hdr_map.get("origin")
        if raw_origin is not None:
            from urllib.parse import urlparse

            parsed_origin = urlparse(raw_origin.strip())
            if parsed_origin.scheme not in {"http", "https"} or parsed_origin.hostname not in {
                "localhost",
                "127.0.0.1",
                "::1",
            }:
                await self._send_jsonrpc_error(
                    scope,
                    receive,
                    send,
                    status_code=403,
                    request_id=None,
                    code=INVALID_REQUEST,
                    message="Forbidden non-loopback Origin header",
                )
                return

        # Reject legacy SSE-only Accept header (modern Streamable HTTP allows
        # `application/json` or `application/json, text/event-stream`).
        accept_val = hdr_map.get("accept", "").lower()
        if (
            "text/event-stream" in accept_val
            and "application/json" not in accept_val
            and "*/*" not in accept_val
        ):
            await self._send_jsonrpc_error(
                scope,
                receive,
                send,
                status_code=400,
                request_id=None,
                code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                message=(
                    "Unsupported protocol version: legacy SSE-only Accept negotiation is disabled"
                ),
                data=_unsupported_protocol_data("legacy-sse-accept"),
            )
            return

        # Buffer request body (bounded by MAX_HTTP_BODY_BYTES) so we can recover request id
        # and inspect JSON-RPC method/params before handing off to StreamableHTTPSessionManager.
        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            event = await receive()
            if event["type"] == "http.request":
                chunk = event.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > MAX_HTTP_BODY_BYTES:
                    await self._send_jsonrpc_error(
                        scope,
                        receive,
                        send,
                        status_code=413,
                        request_id=None,
                        code=INVALID_REQUEST,
                        message="Request body exceeds 4 MiB limit",
                    )
                    return
                chunks.append(chunk)
                if not event.get("more_body", False):
                    break
            elif event["type"] == "http.disconnect":
                await Response(status_code=400)(scope, receive, send)
                return
        body_bytes = b"".join(chunks)

        decoded: Any = None
        req_id: int | str | None = None
        if body_bytes:
            try:
                decoded = json.loads(body_bytes.decode("utf-8"))
            except UnicodeDecodeError, json.JSONDecodeError:
                await self._send_jsonrpc_error(
                    scope,
                    receive,
                    send,
                    status_code=400,
                    request_id=None,
                    code=PARSE_ERROR,
                    message="Parse error",
                )
                return
            if isinstance(decoded, dict):
                raw_id = decoded.get("id")
                if isinstance(raw_id, (int, str)) and not isinstance(raw_id, bool):
                    req_id = raw_id

        pv_header = hdr_map.get(MCP_PROTOCOL_VERSION_HEADER)
        if pv_header is None:
            # Legacy pre-2026-07-28 clients omit MCP-Protocol-Version on `initialize` -> -32022.
            legacy_req: tuple[str, str] | None = None
            if isinstance(decoded, dict) and isinstance(decoded.get("method"), str):
                rpc_params_missing = (
                    decoded.get("params") if isinstance(decoded.get("params"), Mapping) else None
                )
                legacy_req = _extract_legacy_version_violation(
                    decoded["method"], rpc_params_missing
                )
            if legacy_req is not None:
                requested, reason = legacy_req
                await self._send_jsonrpc_error(
                    scope,
                    receive,
                    send,
                    status_code=400,
                    request_id=req_id,
                    code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                    message=(
                        f"Unsupported protocol version ({reason}): Parru requires MCP 2026-07-28+"
                    ),
                    data=_unsupported_protocol_data(requested),
                )
                return
            await self._send_jsonrpc_error(
                scope,
                receive,
                send,
                status_code=400,
                request_id=req_id,
                code=ERR_HEADER_MISMATCH,
                message="Missing required MCP-Protocol-Version header",
            )
            return
        if pv_header not in MCP_SUPPORTED_VERSIONS:
            requested = pv_header or "empty-mcp-protocol-version"
            if isinstance(decoded, dict) and isinstance(decoded.get("params"), dict):
                pv_body = decoded["params"].get("protocolVersion")
                if isinstance(pv_body, str) and pv_body:
                    requested = pv_body
            await self._send_jsonrpc_error(
                scope,
                receive,
                send,
                status_code=400,
                request_id=req_id,
                code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                message="Unsupported protocol version: MCP-Protocol-Version must be 2026-07-28",
                data=_unsupported_protocol_data(requested),
            )
            return

        if isinstance(decoded, dict):
            rpc_method = decoded.get("method")
            rpc_params = (
                decoded.get("params") if isinstance(decoded.get("params"), Mapping) else None
            )
            if isinstance(rpc_method, str):
                violation = _extract_legacy_version_violation(
                    rpc_method,
                    rpc_params,
                    protocol_version=pv_header,
                )
                if violation is not None:
                    requested, reason = violation
                    await self._send_jsonrpc_error(
                        scope,
                        receive,
                        send,
                        status_code=400,
                        request_id=req_id,
                        code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                        message=(
                            f"Unsupported protocol version ({reason}): "
                            "Parru requires MCP 2026-07-28+"
                        ),
                        data=_unsupported_protocol_data(requested),
                    )
                    return

                # Enforce mandatory Mcp-Method routing header (B08).
                raw_hdr_method = hdr_map.get(MCP_METHOD_HEADER)
                if raw_hdr_method is None or raw_hdr_method != rpc_method:
                    await self._send_jsonrpc_error(
                        scope,
                        receive,
                        send,
                        status_code=400,
                        request_id=req_id,
                        code=ERR_HEADER_MISMATCH,
                        message=(
                            "Missing required Mcp-Method header"
                            if raw_hdr_method is None
                            else "Mcp-Method header does not match JSON-RPC method"
                        ),
                    )
                    return

                # Enforce mandatory TASK-035 Mcp-Name == params.taskId for Tasks methods (B08).
                if rpc_method in _TASK_METHODS_REQUIRING_NAME_MATCH:
                    raw_name = hdr_map.get(MCP_NAME_HEADER)
                    decoded_name = decode_header_value(raw_name)
                    expected_task_id = (
                        rpc_params.get("taskId") if isinstance(rpc_params, Mapping) else None
                    )
                    if (
                        raw_name is None
                        or decoded_name is None
                        or not isinstance(expected_task_id, str)
                        or decoded_name != expected_task_id
                    ):
                        await self._send_jsonrpc_error(
                            scope,
                            receive,
                            send,
                            status_code=400,
                            request_id=req_id,
                            code=ERR_HEADER_MISMATCH,
                            message=(
                                "Missing required Mcp-Name header for task request"
                                if raw_name is None
                                else "Mcp-Name header does not match params.taskId"
                            ),
                        )
                        return

        # Replay buffered body into the downstream FastMCP Streamable HTTP ASGI app.
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self._app(scope, replay_receive, send)


# ---------------------------------------------------------------------------
# Strict 2026-07-28 Tasks Extension & MRTR Registry
# ---------------------------------------------------------------------------


class _TaskGetParams(RequestParams):
    task_id: str = Field(alias="taskId", min_length=1, max_length=128)


class _TaskResultParams(RequestParams):
    task_id: str = Field(alias="taskId", min_length=1, max_length=128)
    wait_ms: int | None = Field(alias="waitMs", default=None, ge=0, le=60_000)


class _TaskUpdateParams(RequestParams):
    task_id: str = Field(alias="taskId", min_length=1, max_length=128)
    input_responses: dict[str, Any] = Field(alias="inputResponses")
    request_state: str | None = Field(alias="requestState", default=None)


class _TaskCancelParams(RequestParams):
    task_id: str = Field(alias="taskId", min_length=1, max_length=128)


class _TaskListParams(RequestParams):
    cursor: str | None = None
    limit: int = Field(default=100, ge=1, le=256)


@dataclass(slots=True)
class _InProcessTaskRecord:
    task_id: str
    session_id: str | None
    status: Literal["working", "input_required", "completed", "failed", "cancelled"]
    created_monotonic: float
    updated_monotonic: float
    expires_monotonic: float
    created_at_iso: str
    last_updated_at_iso: str
    ttl_ms: int = int(TASK_TTL_SECS * 1000)
    poll_interval_ms: int = 250
    result: dict[str, Any] | None = None
    error: str | None = None
    input_requests: dict[str, Any] | None = None
    request_state: str | None = None
    cancel_fn: Callable[[], None] | None = None
    resume_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None
    done_event: asyncio.Event | None = None


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _normalize_task_record_wire(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize daemon/local task objects to one canonical 2026-07-28 shape (``C4-10``)."""
    out = dict(raw)
    if "ttlMs" in out and "ttl" not in out:
        out["ttl"] = out.pop("ttlMs")
    if "pollIntervalMs" in out and "pollInterval" not in out:
        out["pollInterval"] = out.pop("pollIntervalMs")
    out.setdefault("resultType", "complete")
    return out


class _InProcessTaskStore:
    """Bounded TTL task registry matching Rust ``TaskManager`` semantics (``C4-10``-``C4-13``)."""

    def __init__(
        self,
        *,
        max_tasks: int = MAX_TASKS,
        ttl_secs: float = TASK_TTL_SECS,
    ) -> None:
        self._max_tasks = max_tasks
        self._ttl_secs = ttl_secs
        self._tasks: dict[str, _InProcessTaskRecord] = {}

    def _prune_expired(self) -> None:
        now = time.monotonic()
        expired: list[tuple[str, _InProcessTaskRecord]] = [
            (tid, rec) for tid, rec in self._tasks.items() if now >= rec.expires_monotonic
        ]
        for tid, rec in expired:
            if rec.status in {"working", "input_required"} and rec.cancel_fn is not None:
                with contextlib.suppress(Exception):
                    rec.cancel_fn()
            if rec.done_event is not None:
                rec.done_event.set()
            self._tasks.pop(tid, None)

    def _make_room_or_reject(self) -> None:
        self._prune_expired()
        if len(self._tasks) < self._max_tasks:
            return
        terminal = [
            (rec.updated_monotonic, tid)
            for tid, rec in self._tasks.items()
            if rec.status in {"completed", "failed", "cancelled"}
        ]
        if terminal:
            terminal.sort()
            self._tasks.pop(terminal[0][1], None)
            return
        raise MCPError(
            code=INVALID_PARAMS,
            message=f"task capacity exhausted (max {self._max_tasks} active tasks)",
        )

    def create(
        self,
        *,
        session_id: str | None = None,
        status: Literal[
            "working", "input_required", "completed", "failed", "cancelled"
        ] = "working",
        result: dict[str, Any] | None = None,
        input_requests: dict[str, Any] | None = None,
        request_state: str | None = None,
        cancel_fn: Callable[[], None] | None = None,
        resume_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
    ) -> _InProcessTaskRecord:
        self._make_room_or_reject()
        now_m = time.monotonic()
        now_iso = _utc_now_iso()
        tid = f"tsk_{int(time.time() * 1000):013x}_{secrets.token_hex(16)}"
        evt = asyncio.Event()
        if status in {"completed", "failed", "cancelled"}:
            evt.set()
        rec = _InProcessTaskRecord(
            task_id=tid,
            session_id=session_id,
            status=status,
            created_monotonic=now_m,
            updated_monotonic=now_m,
            expires_monotonic=now_m + self._ttl_secs,
            created_at_iso=now_iso,
            last_updated_at_iso=now_iso,
            ttl_ms=int(self._ttl_secs * 1000),
            result=result,
            input_requests=input_requests,
            request_state=request_state,
            cancel_fn=cancel_fn,
            resume_fn=resume_fn,
            done_event=evt,
        )
        self._tasks[tid] = rec
        return rec

    def mark_terminal(
        self,
        task_id: str,
        *,
        status: Literal["completed", "failed", "cancelled"],
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        rec = self._tasks.get(task_id)
        if rec is None or rec.status in {"completed", "failed", "cancelled"}:
            return
        rec.status = status
        rec.result = result
        rec.error = error
        rec.input_requests = None
        rec.updated_monotonic = time.monotonic()
        rec.last_updated_at_iso = _utc_now_iso()
        if rec.done_event is not None:
            rec.done_event.set()

    def get(self, task_id: str) -> _InProcessTaskRecord | None:
        self._prune_expired()
        return self._tasks.get(task_id)

    def list_page(
        self, *, cursor: str | None = None, limit: int = 100
    ) -> tuple[list[_InProcessTaskRecord], str | None]:
        self._prune_expired()
        # Sort and paginate strictly by task_id (matching Rust TaskManager::list_tasks, C4-11).
        ordered = sorted(self._tasks.values(), key=lambda r: r.task_id)
        if cursor is not None:
            ordered = [r for r in ordered if r.task_id > cursor]
        page = ordered[:limit]
        next_cursor = page[-1].task_id if len(ordered) > limit and page else None
        return page, next_cursor

    def to_wire(self, rec: _InProcessTaskRecord) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "taskId": rec.task_id,
            "status": rec.status,
            "createdAt": rec.created_at_iso,
            "lastUpdatedAt": rec.last_updated_at_iso,
            "ttl": rec.ttl_ms,
            "pollInterval": rec.poll_interval_ms,
            "resultType": "complete",
        }
        if rec.result is not None:
            payload["result"] = rec.result
        if rec.error is not None:
            payload["error"] = rec.error
        if rec.input_requests is not None:
            payload["inputRequests"] = rec.input_requests
        if rec.request_state is not None:
            payload["requestState"] = rec.request_state
        return payload


class ParruTasksExtension(ServerExtension):
    """MCP ``2026-07-28`` ``io.modelcontextprotocol/tasks`` extension for durable handles."""

    identifier = MCP_TASKS_EXTENSION_ID

    def __init__(
        self,
        *,
        task_store: _InProcessTaskStore,
        daemon_client: ParrudClient | None = None,
        redact_fn: Callable[[str, str | None], str] | None = None,
    ) -> None:
        super().__init__()
        self._store = task_store
        self._daemon = daemon_client
        self._redact = redact_fn

    @override
    def settings(self) -> dict[str, Any]:
        return {}

    async def _delegate_daemon(
        self,
        ctx: ServerRequestContext[Any, Any],
        method: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        assert self._daemon is not None  # noqa: S101
        raw_meta: dict[str, Any] = {PROTOCOL_VERSION_META_KEY: MCP_PROTOCOL_VERSION}
        if isinstance(ctx.params, Mapping) and isinstance(ctx.params.get("_meta"), Mapping):
            incoming_meta = ctx.params["_meta"]
            if CLIENT_CAPABILITIES_META_KEY in incoming_meta:
                raw_meta[CLIENT_CAPABILITIES_META_KEY] = incoming_meta[CLIENT_CAPABILITIES_META_KEY]
        # Let native PyParrudClient.mcp_call project Mcp-Method and RFC 9110 encoded Mcp-Name.
        req_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": {**params, "_meta": raw_meta},
        }
        reply = await _wait_worker(
            asyncio.create_task(
                asyncio.to_thread(
                    self._daemon.mcp_call,
                    req_body,
                    protocol_version=MCP_PROTOCOL_VERSION,
                )
            )
        )
        body = reply.get("body")
        if isinstance(body, dict) and "error" in body:
            err = body["error"]
            raise MCPError(
                code=int(err.get("code", INVALID_PARAMS)),
                message=str(err.get("message", "task error")),
                data=err.get("data"),
            )
        if isinstance(body, dict) and isinstance(body.get("result"), dict):
            return dict(body["result"])
        raise MCPError(code=INVALID_PARAMS, message=f"unexpected parrud response for {method}")

    async def _handle_get(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: _TaskGetParams,
    ) -> dict[str, Any]:
        if self._daemon is not None:
            raw = await self._delegate_daemon(ctx, "tasks/get", {"taskId": params.task_id})
            return _normalize_task_record_wire(raw)
        rec = self._store.get(params.task_id)
        if rec is None:
            raise MCPError(code=INVALID_PARAMS, message=f"unknown taskId: {params.task_id!r}")
        return self._store.to_wire(rec)

    async def _handle_update(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: _TaskUpdateParams,
    ) -> dict[str, Any]:
        if self._daemon is not None:
            payload: dict[str, Any] = {
                "taskId": params.task_id,
                "inputResponses": params.input_responses,
            }
            if params.request_state is not None:
                payload["requestState"] = params.request_state
            return await self._delegate_daemon(ctx, "tasks/update", payload)
        rec = self._store.get(params.task_id)
        if rec is None:
            raise MCPError(code=INVALID_PARAMS, message=f"unknown taskId: {params.task_id!r}")
        if rec.status != "input_required":
            raise MCPError(
                code=INVALID_PARAMS,
                message=f"task {params.task_id!r} is in state {rec.status!r}, not 'input_required'",
            )
        if rec.request_state is not None and params.request_state != rec.request_state:
            raise MCPError(code=INVALID_PARAMS, message="invalid or mismatched requestState")
        resume_fn = rec.resume_fn
        rec.status = "working"
        rec.input_requests = None
        rec.updated_monotonic = time.monotonic()
        rec.last_updated_at_iso = _utc_now_iso()
        if resume_fn is not None:
            rec.resume_fn = None

            async def _run_continuation() -> None:
                try:
                    res = await resume_fn(dict(params.input_responses))
                    self._store.mark_terminal(params.task_id, status="completed", result=res)
                except asyncio.CancelledError:
                    self._store.mark_terminal(params.task_id, status="cancelled")
                except Exception as exc:
                    self._store.mark_terminal(params.task_id, status="failed", error=str(exc))

            cont_task = asyncio.create_task(_run_continuation())

            def _cancel_cont() -> None:
                if not cont_task.done():
                    cont_task.cancel()

            rec.cancel_fn = _cancel_cont
        else:
            self._store.mark_terminal(
                params.task_id,
                status="completed",
                result={"inputResponses": params.input_responses},
            )
        return {"resultType": "complete"}

    async def _handle_cancel(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: _TaskCancelParams,
    ) -> dict[str, Any]:
        if self._daemon is not None:
            return await self._delegate_daemon(ctx, "tasks/cancel", {"taskId": params.task_id})
        rec = self._store.get(params.task_id)
        if rec is None:
            raise MCPError(code=INVALID_PARAMS, message=f"unknown taskId: {params.task_id!r}")
        if rec.status in {"working", "input_required"}:
            if rec.cancel_fn is not None:
                with contextlib.suppress(Exception):
                    rec.cancel_fn()
            self._store.mark_terminal(params.task_id, status="cancelled")
        return {"resultType": "complete"}

    async def _handle_result(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: _TaskResultParams,
    ) -> dict[str, Any]:
        if self._daemon is not None:
            payload: dict[str, Any] = {"taskId": params.task_id}
            if params.wait_ms is not None:
                payload["waitMs"] = params.wait_ms
            return await self._delegate_daemon(ctx, "tasks/result", payload)
        rec = self._store.get(params.task_id)
        if rec is None:
            raise MCPError(code=INVALID_PARAMS, message=f"unknown taskId: {params.task_id!r}")
        if (
            rec.status in {"working", "input_required"}
            and params.wait_ms is not None
            and params.wait_ms > 0
            and rec.done_event is not None
        ):
            remaining_ttl = max(0.0, rec.expires_monotonic - time.monotonic())
            bound_wait = min(params.wait_ms / 1000.0, remaining_ttl)
            if bound_wait > 0.0:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(rec.done_event.wait(), timeout=bound_wait)
        rec = self._store.get(params.task_id)
        if rec is None:
            raise MCPError(code=INVALID_PARAMS, message=f"task expired: {params.task_id!r}")
        if rec.status == "failed":
            raise MCPError(code=INVALID_PARAMS, message=rec.error or "task failed")
        if rec.status == "cancelled":
            raise MCPError(code=INVALID_PARAMS, message=f"task cancelled: {params.task_id!r}")
        if rec.status == "completed" and rec.result is not None:
            return {**rec.result, "resultType": "complete"}
        return self._store.to_wire(rec)

    async def _handle_list(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: _TaskListParams,
    ) -> dict[str, Any]:
        if self._daemon is not None:
            payload: dict[str, Any] = {"limit": params.limit}
            if params.cursor is not None:
                payload["cursor"] = params.cursor
            raw = await self._delegate_daemon(ctx, "tasks/list", payload)
            tasks = raw.get("tasks", [])
            if isinstance(tasks, list):
                raw["tasks"] = [
                    _normalize_task_record_wire(t) if isinstance(t, Mapping) else t for t in tasks
                ]
            return raw
        records, next_cursor = self._store.list_page(cursor=params.cursor, limit=params.limit)
        out: dict[str, Any] = {
            "tasks": [self._store.to_wire(r) for r in records],
            "resultType": "complete",
        }
        if next_cursor is not None:
            out["nextCursor"] = next_cursor
        return out

    @override
    def methods(self) -> tuple[MethodBinding, ...]:
        modern_only = frozenset(MCP_SUPPORTED_VERSIONS)
        return (
            MethodBinding("tasks/get", _TaskGetParams, self._handle_get, modern_only),
            MethodBinding("tasks/update", _TaskUpdateParams, self._handle_update, modern_only),
            MethodBinding("tasks/cancel", _TaskCancelParams, self._handle_cancel, modern_only),
            MethodBinding("tasks/result", _TaskResultParams, self._handle_result, modern_only),
            MethodBinding("tasks/list", _TaskListParams, self._handle_list, modern_only),
        )


# ---------------------------------------------------------------------------
# Non-Stalling Event-Loop Stdio Pipe Adapter (Zero to_thread / Zero Self-Pipe)
# ---------------------------------------------------------------------------


class _StdinLineProtocol(asyncio.Protocol):
    """Pure event-loop pipe reader avoiding ``anyio.to_thread`` self-pipe stalls."""

    def __init__(self, line_queue: asyncio.Queue[bytes | None]) -> None:
        self._queue = line_queue
        self._buf = bytearray()
        self._eof_sent = False

    def _signal_eof(self) -> None:
        if not self._eof_sent:
            self._eof_sent = True
            self._queue.put_nowait(None)

    @override
    def data_received(self, data: bytes) -> None:
        self._buf.extend(data)
        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                break
            line = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            self._queue.put_nowait(line)

    @override
    def eof_received(self) -> bool:
        if self._buf:
            self._queue.put_nowait(bytes(self._buf))
            self._buf.clear()
        self._signal_eof()
        return False

    @override
    def connection_lost(self, exc: Exception | None) -> None:
        _ = exc
        self._signal_eof()


class _StdoutWriteProtocol(asyncio.BaseProtocol):
    """Flow-controlled event-loop stdout pipe writer with clean flush/close drain (``C4-28``)."""

    def __init__(self) -> None:
        self._can_write = asyncio.Event()
        self._can_write.set()
        self._closed = asyncio.Event()

    @override
    def pause_writing(self) -> None:
        self._can_write.clear()

    @override
    def resume_writing(self) -> None:
        self._can_write.set()

    @override
    def connection_lost(self, exc: Exception | None) -> None:
        _ = exc
        self._can_write.set()
        self._closed.set()

    async def drain(self) -> None:
        await self._can_write.wait()

    async def wait_closed(self) -> None:
        await self._closed.wait()


async def run_stdio_async(server: FastMCP) -> None:
    """Serve ``server`` over stdin/stdout using pure asyncio pipes (strictly ``2026-07-28+``).

    Replaces stock ``mcp.server.stdio.stdio_server()`` (which stalls under Linux seccomp
    when ``anyio.to_thread`` writes to ``BaseSelectorEventLoop._write_to_self()``) and
    intercepts pre-``2026-07-28`` / ``initialize`` frames BEFORE protocol era latching so
    legacy clients receive JSON-RPC ``-32022 UnsupportedProtocolVersion`` while valid
    ``2026-07-28`` requests and ``notifications/cancelled`` continue seamlessly on the same pipe.
    """
    loop = asyncio.get_running_loop()
    line_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    write_proto = _StdoutWriteProtocol()

    read_transport, _ = await loop.connect_read_pipe(
        lambda: _StdinLineProtocol(line_queue),
        sys.stdin.buffer,
    )
    write_transport, _ = await loop.connect_write_pipe(
        lambda: write_proto,
        sys.stdout.buffer,
    )

    async def _write_line(raw_json: bytes) -> None:
        if not write_transport.is_closing():
            await write_proto.drain()
            if not write_transport.is_closing():
                write_transport.write(raw_json + b"\n")

    read_send, read_recv = anyio.create_memory_object_stream[SessionMessage | Exception](64)
    write_send, write_recv = anyio.create_memory_object_stream[SessionMessage](64)
    pending_ids: set[int | str] = set()
    all_drained = asyncio.Event()
    all_drained.set()

    def _settle_request_id(req_id: int | str) -> None:
        pending_ids.discard(req_id)
        if not pending_ids:
            all_drained.set()

    def _make_unanswered_cb(req_id: int | str) -> Callable[[], Awaitable[None]]:
        async def _on_unanswered() -> None:
            _settle_request_id(req_id)

        return _on_unanswered

    async def pump_stdin() -> None:
        async with read_send:
            while True:
                line = await line_queue.get()
                if line is None:
                    await all_drained.wait()
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                if len(stripped) > MAX_HTTP_BODY_BYTES:
                    await _write_line(
                        _jsonrpc_error_bytes(
                            request_id=None,
                            code=PARSE_ERROR,
                            message="Frame exceeds 4 MiB limit",
                        )
                    )
                    continue
                try:
                    decoded = json.loads(stripped.decode("utf-8"))
                except UnicodeDecodeError, json.JSONDecodeError:
                    await _write_line(
                        _jsonrpc_error_bytes(
                            request_id=None,
                            code=PARSE_ERROR,
                            message="Parse error",
                        )
                    )
                    continue

                is_notification = isinstance(decoded, dict) and "id" not in decoded
                if isinstance(decoded, dict):
                    rpc_method = decoded.get("method")
                    raw_id = decoded.get("id")
                    req_id = (
                        raw_id
                        if isinstance(raw_id, (int, str)) and not isinstance(raw_id, bool)
                        else None
                    )
                    rpc_params = (
                        decoded.get("params")
                        if isinstance(decoded.get("params"), Mapping)
                        else None
                    )
                    if isinstance(rpc_method, str):
                        violation = _extract_legacy_version_violation(rpc_method, rpc_params)
                        if violation is not None:
                            requested, reason = violation
                            await _write_line(
                                _jsonrpc_error_bytes(
                                    request_id=req_id,
                                    code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                                    message=(
                                        f"Unsupported protocol version ({reason}): "
                                        "Parru requires MCP 2026-07-28+"
                                    ),
                                    data=_unsupported_protocol_data(requested),
                                )
                            )
                            continue
                        # Requests require the 2026-07-28 _meta envelope; modern notifications
                        # (e.g. notifications/cancelled) use MCP 2.4.1 notification framing.
                        if not is_notification:
                            meta = (
                                rpc_params.get("_meta") if isinstance(rpc_params, Mapping) else None
                            )
                            pv = (
                                meta.get(PROTOCOL_VERSION_META_KEY)
                                if isinstance(meta, Mapping)
                                else None
                            )
                            if pv not in MCP_SUPPORTED_VERSIONS:
                                await _write_line(
                                    _jsonrpc_error_bytes(
                                        request_id=req_id,
                                        code=ERR_UNSUPPORTED_PROTOCOL_VERSION,
                                        message=(
                                            "Unsupported protocol version: missing 2026-07-28 "
                                            "per-request _meta envelope"
                                        ),
                                        data=_unsupported_protocol_data(
                                            str(pv)
                                            if pv is not None
                                            else "missing-protocol-version"
                                        ),
                                    )
                                )
                                continue

                try:
                    if is_notification:
                        msg: JSONRPCMessage = JSONRPCNotification.model_validate(decoded)
                    else:
                        msg = JSONRPCRequest.model_validate(decoded)
                except Exception as exc:
                    await read_send.send(exc)
                    continue
                if isinstance(msg, JSONRPCRequest):
                    pending_ids.add(msg.id)
                    all_drained.clear()
                    # Hook on_request_unanswered so cancelled requests never hang EOF drain (C4-07).
                    metadata = ServerMessageMetadata(
                        on_request_unanswered=_make_unanswered_cb(msg.id)
                    )
                    await read_send.send(SessionMessage(msg, metadata=metadata))
                else:
                    await read_send.send(SessionMessage(msg))

    async def pump_stdout() -> None:
        async with write_recv:
            async for sess_msg in write_recv:
                dumped = sess_msg.message.model_dump(
                    mode="json",
                    by_alias=True,
                    exclude_none=True,
                )
                if isinstance(sess_msg.message, JSONRPCError) and sess_msg.message.id is None:
                    dumped["id"] = None
                await _write_line(json.dumps(dumped, separators=(",", ":")).encode("utf-8"))
                resp_id = getattr(sess_msg.message, "id", None)
                if resp_id is not None:
                    _settle_request_id(resp_id)

    try:
        async with (
            server._lifespan_manager(),
            server._mcp_server.lifespan(server._mcp_server) as lifespan_state,
            anyio.create_task_group() as tg,
        ):
            tg.start_soon(pump_stdin)
            tg.start_soon(pump_stdout)
            await _serve_modern_stream(
                server._mcp_server,
                read_recv,
                write_send,
                lifespan_state=lifespan_state,
                raise_exceptions=False,
            )
            await write_send.aclose()
    finally:
        with contextlib.suppress(Exception):
            await write_proto.drain()
        read_transport.close()
        write_transport.close()
        with contextlib.suppress(TimeoutError, Exception):
            await asyncio.wait_for(write_proto.wait_closed(), timeout=2.0)


# ---------------------------------------------------------------------------
# Pydantic Wire Models
# ---------------------------------------------------------------------------


class ChannelModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel_id: int
    token: str
    name: str
    read_only: bool
    head_state: str
    parent_channel_id: int | None


class NodeStatModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: Literal["byte_stream", "directory"]
    byte_length: int
    latest_change: str
    modified_unix_ns: int
    has_conflicts: bool


class TreeEntryModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    path: str
    stat: NodeStatModel


class ListDirModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: str
    dir_path: str
    entries: list[TreeEntryModel]
    next_cursor: str | None


class DiffEntryModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: Literal["added", "deleted", "modified"]
    base_change: str | None
    branch_change: str | None
    base_bytes: int | None
    branch_bytes: int | None


class ConflictSideModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    change_id: str
    preview_base64: str
    total_bytes: int


class ConflictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conflict_id: int
    path: str
    kind: str
    byte_offset: int
    sides: list[ConflictSideModel]


class SessionModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    channel: ChannelModel
    allowed_bundles: list[str]
    loaded_bundles: list[str]
    supports_dynamic_linking: bool = False


class CloseSessionModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    closed: bool


class LinkBundleModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    requested: str
    variant: str
    newly_linked: list[str]
    all_linked: list[str]
    extensions_registered: int
    site_zips_mounted: list[str]
    isa_extensions: list[str]


class CompileCythonModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    module_name: str
    init_symbol: str
    wasm_sha256: str
    language: str
    isa_extensions: list[str]
    build_ms: float
    cache_hit: bool
    loaded: bool


class ListBundlesModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    available: list[str]
    linked: list[str]
    allowed: list[str]
    supports_dynamic_linking: bool
    auto_link_enabled: bool


class EvalModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    cell_id: int
    execution_count: int
    succeeded: bool
    result_repr: str | None
    stdout: str
    stderr: str
    cancelled: bool
    truncated: bool
    store_generation: int
    interpreter_reset: bool
    elapsed_ns: int
    exception_type: str | None
    exception_message: str | None


class TelemetryModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    channel: str
    warm_store_uptime_ns: int
    cells_executed: int
    turns_cancelled: int
    output_truncated: bool
    truncated_cell_count: int
    store_generation: int
    reset_count: int
    total_fuel_consumed: int
    total_output_bytes: int
    linear_memory_bytes: int
    linear_memory_limit_bytes: int
    allowed_bundles: list[str]
    loaded_bundles: list[str]


class BytesReadModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: str
    path: str
    byte_length: int
    content_base64: str
    content_utf8: str | None


class MutationReceiptModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: str
    change_id: str


class InstalledDistModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str
    file_count: int


class InstallPackagesModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    packages: list[str]
    distributions: list[InstalledDistModel]
    layout: Literal["zip", "directory"]
    patchfs_paths: list[str]
    file_count: int
    total_bytes: int
    elapsed_ms: float
    bundle_zip_path: str | None


def _channel_model(ch: ChannelSummary) -> ChannelModel:
    return ChannelModel(
        channel_id=ch.channel_id,
        token=ch.token,
        name=ch.name,
        read_only=ch.read_only,
        head_state=ch.head_state,
        parent_channel_id=ch.parent_channel_id,
    )


def _node_stat_model(stat: NodeStatSummary) -> NodeStatModel:
    return NodeStatModel(
        path=stat.path,
        kind=stat.kind,
        byte_length=stat.byte_length,
        latest_change=stat.latest_change,
        modified_unix_ns=stat.modified_unix_ns,
        has_conflicts=stat.has_conflicts,
    )


def _list_dir_model(channel_name: str, dir_path: str, page: ListDirPageSummary) -> ListDirModel:
    return ListDirModel(
        channel=channel_name,
        dir_path=dir_path,
        entries=[
            TreeEntryModel(
                name=entry.name,
                path=entry.path,
                stat=_node_stat_model(entry.stat),
            )
            for entry in page.entries
        ],
        next_cursor=page.next_cursor,
    )


def _diff_model(item: ChannelDiffItem) -> DiffEntryModel:
    return DiffEntryModel(
        path=item.path,
        kind=item.kind,
        base_change=item.base_change,
        branch_change=item.branch_change,
        base_bytes=item.base_bytes,
        branch_bytes=item.branch_bytes,
    )


def _redact_text_all(text: str, vaults: tuple[HostSecretVault, ...]) -> str:
    out = text
    for v in vaults:
        out = v.redact_text(out)
    return out


def _redact_bytes_all(data: bytes, vaults: tuple[HostSecretVault, ...]) -> bytes:
    out = data
    for v in vaults:
        out = v.redact_bytes(out)
    return out


def _conflict_model(
    item: ConflictSummary,
    *,
    vaults: tuple[HostSecretVault, ...] = (),
) -> ConflictModel:
    sides: list[ConflictSideModel] = []
    for side in item.sides:
        preview = _redact_bytes_all(side.preview_bytes, vaults)
        sides.append(
            ConflictSideModel(
                change_id=side.change_id,
                preview_base64=base64.b64encode(preview).decode("ascii"),
                total_bytes=side.total_bytes,
            )
        )
    return ConflictModel(
        conflict_id=item.conflict_id,
        path=item.path,
        kind=item.kind,
        byte_offset=item.byte_offset,
        sides=sides,
    )


def _eval_model(
    session_id: str,
    resp: EvalResponse,
    *,
    vaults: tuple[HostSecretVault, ...] = (),
) -> EvalModel:
    return EvalModel(
        session_id=session_id,
        cell_id=resp.cell_id,
        execution_count=resp.execution_count,
        succeeded=resp.succeeded,
        result_repr=(
            None if resp.result_repr is None else _redact_text_all(resp.result_repr, vaults)
        ),
        stdout=_redact_text_all(resp.stdout, vaults),
        stderr=_redact_text_all(resp.stderr, vaults),
        cancelled=resp.cancelled,
        truncated=resp.truncated,
        store_generation=resp.store_generation,
        interpreter_reset=resp.interpreter_reset,
        elapsed_ns=resp.elapsed_ns,
        exception_type=(
            None
            if resp.exception is None
            else _redact_text_all(resp.exception.exception_type, vaults)
        ),
        exception_message=(
            None if resp.exception is None else _redact_text_all(resp.exception.message, vaults)
        ),
    )


def _telemetry_model(channel_name: str, stats: SessionTelemetry) -> TelemetryModel:
    return TelemetryModel(
        session_id=stats.session_id,
        channel=channel_name,
        warm_store_uptime_ns=stats.warm_store_uptime_ns,
        cells_executed=stats.cells_executed,
        turns_cancelled=stats.turns_cancelled,
        output_truncated=stats.output_truncated,
        truncated_cell_count=stats.truncated_cell_count,
        store_generation=stats.store_generation,
        reset_count=stats.reset_count,
        total_fuel_consumed=stats.total_fuel_consumed,
        total_output_bytes=stats.total_output_bytes,
        linear_memory_bytes=stats.linear_memory_bytes,
        linear_memory_limit_bytes=stats.linear_memory_limit_bytes,
        allowed_bundles=list(stats.allowed_bundles),
        loaded_bundles=list(stats.loaded_bundles),
    )


def _tool_error(
    message: str,
    *,
    vaults: tuple[HostSecretVault, ...] = (),
) -> ToolError:
    return ToolError(_redact_text_all(message, vaults))


def _check_patchfs_delete_acl(session: Any | None, raw_path: str) -> None:
    """Enforce RO protection on ``/lib/**``, ``/secrets/**``, and session RO ``fs_acl`` rules."""
    norm = "/" + raw_path.strip().lstrip("/")
    if norm in {"/", "/lib", "/secrets"} or norm.startswith(("/lib/", "/secrets/")):
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            f"read-only protected path cannot be deleted: {norm}",
        )
    if session is None or not hasattr(session, "describe_permissions"):
        return
    try:
        perms = session.describe_permissions()
    except Exception:
        return
    fs_acl = perms.get("fs_acl") if isinstance(perms, dict) else None
    if not isinstance(fs_acl, dict):
        return
    rules = fs_acl.get("rules")
    default_mode = str(fs_acl.get("default_mode", "ro")).lower()
    if not isinstance(rules, list):
        return
    import fnmatch

    effective = default_mode
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        pattern = str(rule.get("pattern", ""))
        mode = str(rule.get("mode", "ro")).lower()
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                effective = mode
        elif fnmatch.fnmatch(norm, pattern):
            effective = mode
    if effective != "rw":
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            f"path {norm!r} is read-only under session PatchFS ACL",
        )


async def _run_daemon_call[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Execute a blocking ``PyParrudClient`` (``py.detach``) call off the asyncio loop safely."""
    task = asyncio.create_task(asyncio.to_thread(fn, *args, **kwargs))
    return await _wait_worker(task)


def install_strict_2026_07_28_guards(
    server: FastMCP,
    *,
    task_store: _InProcessTaskStore | None = None,
    daemon_client: ParrudClient | None = None,
) -> _InProcessTaskStore:
    """Attach strict ``2026-07-28+`` middleware, ``server/discover`` override, and Tasks."""
    lowlevel = server._mcp_server
    store = task_store if task_store is not None else _InProcessTaskStore()
    if not any(isinstance(mw, _Strict20260728ServerMiddleware) for mw in lowlevel.middleware):
        lowlevel.middleware.insert(
            0,
            _Strict20260728ServerMiddleware(task_store=store, daemon_client=daemon_client),
        )

    tasks_ext = ParruTasksExtension(task_store=store, daemon_client=daemon_client)
    server.add_extension(tasks_ext)

    async def _handle_strict_discover(
        _ctx: ServerRequestContext[Any, Any],
        _params: RequestParams,
    ) -> DiscoverResult:
        return DiscoverResult(
            supported_versions=list(MCP_SUPPORTED_VERSIONS),
            capabilities=ServerCapabilities(
                tools=ToolsCapability(),
                resources=ResourcesCapability(),
                extensions={MCP_TASKS_EXTENSION_ID: tasks_ext.settings()},
            ),
            instructions=server.instructions,
            result_type="complete",
            cache_scope="public",
            ttl_ms=300_000,
            _meta={
                "io.modelcontextprotocol/serverInfo": {
                    "name": server.name,
                    "version": server.version or __version__,
                }
            },
        )

    lowlevel.add_request_handler("server/discover", RequestParams, _handle_strict_discover)
    return store


def register_mcp_tools(
    server: FastMCP,
    hub: WarmSessionHub | None,
    *,
    daemon_client: ParrudClient | None = None,
    secret_vault: HostSecretVault | None = None,
    allow_host_cython: bool = False,
    allow_host_venv_mutation: bool = False,
) -> None:
    """Attach Parru warm-session & PatchFS tools/resources onto ``server``.

    When ``daemon_client`` is supplied, tool calls delegate over PQC QUIC ``h3`` to
    ``parrud``. Otherwise calls execute against the in-process ``WarmSessionHub``.
    """
    if hub is None and daemon_client is None:
        raise ValueError("supply either hub or daemon_client")

    active_vault = secret_vault or (None if hub is None else hub.secret_vault)
    # Host-local developer tools require a local hub and explicit opt-in (W02).
    host_cython_enabled = hub is not None and (
        bool(allow_host_cython) or _env_opt_in_enabled(PARRU_ALLOW_HOST_CYTHON_ENV)
    )
    host_venv_mutation_enabled = hub is not None and (
        bool(allow_host_venv_mutation) or _env_opt_in_enabled(PARRU_ALLOW_HOST_VENV_MUTATION_ENV)
    )
    remembered_workspace_vaults: dict[int, list[HostSecretVault]] = {}

    def _snapshot_sessions_readonly() -> tuple[Any, ...]:
        """Inspect live sessions without touching hub LRU timestamps (``P2-04``)."""
        if hub is None:
            return ()
        sessions_map = getattr(hub, "_sessions", None)
        hub_lock = getattr(hub, "_lock", None)
        if isinstance(sessions_map, dict):
            if hub_lock is not None:
                with hub_lock:
                    return tuple(sessions_map.values())
            return tuple(sessions_map.values())
        collected_sessions: list[Any] = []
        for sid in hub.list_sessions():
            try:
                collected_sessions.append(hub.get(sid))
            except WarmSessionProtocolError:
                continue
        return tuple(collected_sessions)

    def resolve_vaults(
        session_id: str | None = None,
        *,
        workspace: HostPatchWorkspace | None = None,
    ) -> tuple[HostSecretVault, ...]:
        """Collect all redaction vaults governing a session/workspace (``P0-01``, ``P1-02``)."""
        seen: set[int] = set()
        collected: list[HostSecretVault] = []

        def add(candidate: Any) -> None:
            if isinstance(candidate, HostSecretVault) and id(candidate) not in seen:
                seen.add(id(candidate))
                collected.append(candidate)

        add(secret_vault)
        if hub is not None:
            add(hub.secret_vault)

        live_sessions = _snapshot_sessions_readonly()
        target_session: Any | None = None
        if session_id is not None:
            for sess in live_sessions:
                if getattr(sess, "session_id", None) == session_id:
                    target_session = sess
                    break
            if target_session is not None:
                add(getattr(target_session, "secret_vault", None))

        target_ws: HostPatchWorkspace | None = workspace
        if target_ws is None and target_session is not None:
            sess_ws = getattr(target_session, "workspace", None)
            if isinstance(sess_ws, HostPatchWorkspace):
                target_ws = sess_ws
        if target_ws is None and session_id is None and hub is not None:
            target_ws = hub.shared_workspace

        if target_ws is not None:
            ws_key = id(target_ws)
            ws_history = remembered_workspace_vaults.setdefault(ws_key, [])
            ws_seen = {id(v) for v in ws_history}
            for sess in live_sessions:
                if getattr(sess, "workspace", None) is target_ws:
                    cand = getattr(sess, "secret_vault", None)
                    if isinstance(cand, HostSecretVault):
                        add(cand)
                        if id(cand) not in ws_seen:
                            ws_seen.add(id(cand))
                            ws_history.append(cand)
            for remembered in ws_history:
                add(remembered)
        elif session_id is None:
            for sess in live_sessions:
                add(getattr(sess, "secret_vault", None))
        return tuple(collected)

    def _require_hub() -> WarmSessionHub:
        if hub is None:
            raise _tool_error("internal: in-process hub unavailable in daemon mode")
        return hub

    def _channel_from_daemon_dict(raw: Any, fallback_name: str = "main") -> ChannelModel:
        if isinstance(raw, dict):
            cid = int(raw.get("channel_id", 1))
            if "read_only" in raw:
                is_ro = bool(raw["read_only"])
            else:
                is_ro = str(raw.get("access_mode", "")).lower() in {"read_only", "readonly", "ro"}
            return ChannelModel(
                channel_id=cid,
                token=str(raw.get("token", f"ch_{cid}")),
                name=str(raw.get("name", fallback_name)),
                read_only=is_ro,
                head_state=str(raw.get("head_state", "")),
                parent_channel_id=(
                    None if raw.get("parent_channel_id") is None else int(raw["parent_channel_id"])
                ),
            )
        default_cid = 1
        return ChannelModel(
            channel_id=default_cid,
            token=f"ch_{default_cid}",
            name=fallback_name,
            read_only=False,
            head_state="",
            parent_channel_id=None,
        )

    @server.tool(
        name="parru_session_create",
        description="Create a warm Parru REPL session bound to a PatchFS channel.",
    )
    async def session_create(
        session_id: Annotated[str | None, Field(max_length=128)] = None,
        channel: Annotated[str, Field(min_length=1, max_length=128)] = "main",
        allowed_bundles: Annotated[list[str] | None, Field(max_length=32)] = None,
        packages: Annotated[list[str] | None, Field(max_length=64)] = None,
        scientific: bool = False,
        allow_scientific_v128: bool = False,
        dynamic: bool | None = None,
        bundles: Annotated[list[str] | None, Field(max_length=16)] = None,
        auto_link_bundles: bool = False,
        env: Annotated[str | None, Field(max_length=128)] = None,
    ) -> SessionModel:
        if daemon_client is not None:
            created_sid: str | None = None
            try:
                res = await _run_daemon_call(
                    daemon_client.create_session,
                    session_id=session_id,
                    channel=channel,
                    allowed_bundles=allowed_bundles,
                    scientific=scientific,
                    allow_scientific_v128=allow_scientific_v128,
                    dynamic=dynamic,
                    bundles=bundles,
                    auto_link_bundles=auto_link_bundles,
                    env=env,
                )
                sid = str(res["session_id"])
                created_sid = sid
                allowed_list = [str(x) for x in res.get("allowed_bundles", [])]
                loaded_list = [str(x) for x in res.get("loaded_bundles", [])]
                if packages is not None and len(packages) > 0:
                    try:
                        await _run_daemon_call(daemon_client.install_packages, sid, list(packages))
                    except BaseException:
                        with contextlib.suppress(Exception):
                            await _run_daemon_call(daemon_client.close_session, sid)
                        raise
                    with contextlib.suppress(ParrudError):
                        b_info = await _run_daemon_call(daemon_client.list_bundles, sid)
                        if isinstance(b_info.get("allowed"), list):
                            allowed_list = [str(x) for x in b_info["allowed"]]
                        if isinstance(b_info.get("linked"), list):
                            loaded_list = [str(x) for x in b_info["linked"]]
                chan_raw = (
                    res["channel_info"]
                    if isinstance(res.get("channel_info"), dict)
                    else res.get("channel")
                )
                return SessionModel(
                    session_id=sid,
                    channel=_channel_from_daemon_dict(chan_raw, fallback_name=channel),
                    allowed_bundles=allowed_list,
                    loaded_bundles=loaded_list,
                    supports_dynamic_linking=bool(res.get("supports_dynamic_linking", False)),
                )
            except ParrudError as exc:
                raise _tool_error(
                    str(exc), vaults=resolve_vaults(created_sid or session_id)
                ) from None

        from parru.uv_bootstrap import WheelBootstrapError

        local_hub = _require_hub()
        create_kwargs: dict[str, Any] = {
            "session_id": session_id,
            "channel_name": channel,
            "allowed_bundles": (
                tuple(allowed_bundles)
                if allowed_bundles is not None
                else ("sqlite", "numpy", "scipy", "polars")
            ),
            "secret_vault": active_vault,
            "packages": tuple(packages) if packages is not None else (),
            "scientific": scientific,
            "allow_scientific_v128": allow_scientific_v128,
            "dynamic": dynamic,
            "bundles": tuple(bundles) if bundles is not None else (),
            "auto_link_bundles": auto_link_bundles,
            "env": env,
        }
        try:
            # Offload blocking Wasm64 SandboxWarmSession / package installs off the loop (C4-20),
            # while keeping fast custom non-blocking factories zero-self-pipe (Blocker 3).
            needs_worker = getattr(local_hub, "_session_factory", None) is None or bool(packages)
            if needs_worker:
                session = await _run_daemon_call(local_hub.create_session, **create_kwargs)
            else:
                session = local_hub.create_session(**create_kwargs)
            resolve_vaults(session.session_id)
            allowed, loaded = session.list_bundles()
            supports_dyn = bool(getattr(session, "supports_dynamic_linking", False))
            return SessionModel(
                session_id=session.session_id,
                channel=_channel_model(session.channel_info()),
                allowed_bundles=list(allowed),
                loaded_bundles=list(loaded),
                supports_dynamic_linking=supports_dyn,
            )
        except (WarmSessionProtocolError, WheelBootstrapError) as exc:
            msg = (
                f"{exc.code.value}: {exc.message}"
                if isinstance(exc, WarmSessionProtocolError)
                else str(exc)
            )
            raise _tool_error(msg, vaults=resolve_vaults(session_id)) from None

    @server.tool(
        name="parru_close_session",
        description="Close a warm Parru session, releasing Wasm state and secret leases.",
        annotations={"destructiveHint": True, "idempotentHint": True},
    )
    async def close_session(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        missing_ok: bool = True,
    ) -> CloseSessionModel:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                res = await _run_daemon_call(daemon_client.close_session, session_id)
                closed = bool(res.get("closed", True))
                if not closed and not missing_ok:
                    raise _tool_error(f"not_found: session {session_id!r} not found", vaults=vaults)
                return CloseSessionModel(session_id=session_id, closed=closed)
            except ParrudError as exc:
                if missing_ok and "not found" in str(exc).lower():
                    return CloseSessionModel(session_id=session_id, closed=False)
                raise _tool_error(str(exc), vaults=vaults) from None

        local_hub = _require_hub()
        try:
            closed = local_hub.close_session(session_id, missing_ok=missing_ok)
            return CloseSessionModel(session_id=session_id, closed=closed)
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    @server.tool(
        name="parru_link_bundle",
        description=(
            "Dynamically link a Wasm64 dylink.0 bundle (e.g. numpy, scipy) into a live session."
        ),
    )
    async def link_bundle(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        bundle: Annotated[str, Field(min_length=1, max_length=64)],
    ) -> LinkBundleModel:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                receipt = await _run_daemon_call(daemon_client.link_bundle, session_id, bundle)
                return LinkBundleModel(
                    session_id=session_id,
                    requested=str(receipt.get("requested", bundle)),
                    variant=str(receipt.get("variant", "core")),
                    newly_linked=[str(x) for x in receipt.get("newly_linked", [])],
                    all_linked=[str(x) for x in receipt.get("all_linked", [])],
                    extensions_registered=int(receipt.get("extensions_registered", 0)),
                    site_zips_mounted=[str(x) for x in receipt.get("site_zips_mounted", [])],
                    isa_extensions=[str(x) for x in receipt.get("isa_extensions", [])],
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            session = _require_hub().get(session_id)
            linker_fn = getattr(session, "link_bundle", None)
            if not callable(linker_fn):
                raise _tool_error(
                    "invalid_input: session does not support dynamic linking",
                    vaults=vaults,
                )
            receipt: Any = await _run_daemon_call(linker_fn, bundle)
            return LinkBundleModel(
                session_id=session_id,
                requested=str(receipt["requested"]),
                variant=str(receipt["variant"]),
                newly_linked=[str(x) for x in receipt.get("newly_linked", [])],
                all_linked=[str(x) for x in receipt.get("all_linked", [])],
                extensions_registered=int(receipt.get("extensions_registered", 0)),
                site_zips_mounted=[str(x) for x in receipt.get("site_zips_mounted", [])],
                isa_extensions=[str(x) for x in receipt.get("isa_extensions", [])],
            )
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    if host_cython_enabled:

        @server.tool(
            name="parru_compile_cython",
            description=(
                "Compile Cython .pyx source for freestanding Wasm64 dylink.0 "
                "and load it into a live session (explicit host-developer opt-in only)."
            ),
        )
        async def compile_cython_tool(
            session_id: Annotated[str, Field(min_length=1, max_length=128)],
            source: Annotated[str, Field(min_length=1, max_length=131072)],
            module_name: str | None = None,
            language: Literal["c", "c++"] | None = None,
            simd128: bool = False,
            load: bool = True,
        ) -> CompileCythonModel:
            vaults = resolve_vaults(session_id)
            try:
                session = _require_hub().get(session_id)
                cy_fn = getattr(session, "compile_cython", None)
                if not callable(cy_fn):
                    raise _tool_error(
                        "invalid_input: session does not support Cython compilation",
                        vaults=vaults,
                    )
                art: Any = await _run_daemon_call(
                    cy_fn,
                    source,
                    module_name=module_name,
                    language=language,
                    simd128=simd128,
                    load=load,
                    allow_host_compiler=True,
                )
                return CompileCythonModel(
                    session_id=session_id,
                    module_name=str(art.module_name),
                    init_symbol=str(art.init_symbol),
                    wasm_sha256=str(art.wasm_sha256),
                    language=str(art.language),
                    isa_extensions=[str(x) for x in art.isa_extensions],
                    build_ms=float(art.build_ms),
                    cache_hit=bool(art.cache_hit),
                    loaded=bool(load),
                )
            except (
                WarmSessionProtocolError,
                PermissionError,
                ValueError,
                RuntimeError,
                FileNotFoundError,
            ) as exc:
                msg = (
                    f"{exc.code.value}: {exc.message}"
                    if isinstance(exc, WarmSessionProtocolError)
                    else str(exc)
                )
                raise _tool_error(msg, vaults=vaults) from None

    @server.tool(
        name="parru_list_bundles",
        description="List allowed, linked, and dynamically linkable bundles for a session.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def list_bundles(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> ListBundlesModel:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                info = await _run_daemon_call(daemon_client.list_bundles, session_id)
                return ListBundlesModel(
                    session_id=session_id,
                    available=[str(x) for x in info.get("available", [])],
                    linked=[str(x) for x in info.get("linked", [])],
                    allowed=[str(x) for x in info.get("allowed", [])],
                    supports_dynamic_linking=bool(info.get("supports_dynamic_linking", False)),
                    auto_link_enabled=bool(info.get("auto_link_enabled", False)),
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            session = _require_hub().get(session_id)
            allowed, loaded = session.list_bundles()
            avail_fn = getattr(session, "available_bundles", None)
            avail = list(avail_fn()) if callable(avail_fn) else []
            supports_dyn = bool(getattr(session, "supports_dynamic_linking", False))
            auto_link = bool(getattr(session, "auto_link_enabled", False))
            return ListBundlesModel(
                session_id=session_id,
                available=[str(x) for x in avail],
                linked=[str(x) for x in loaded],
                allowed=[str(x) for x in allowed],
                supports_dynamic_linking=supports_dyn,
                auto_link_enabled=auto_link,
            )
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    @server.tool(
        name="parru_eval_cell",
        description="Evaluate Python source inside an existing warm Parru session.",
    )
    async def eval_cell(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        code: Annotated[str, Field(max_length=MAX_CODE_BYTES)],
        store_history: bool = True,
        silent: bool = False,
        filename: Annotated[str | None, Field(max_length=MAX_PATH_LEN)] = None,
        as_task: bool = False,
    ) -> EvalModel:
        _ = as_task
        if len(code.encode("utf-8")) > MAX_CODE_BYTES:
            raise ToolError("invalid_input: code exceeds MAX_CODE_BYTES")
        vaults = resolve_vaults(session_id)

        if daemon_client is not None:
            worker: asyncio.Task[dict[str, Any]] = asyncio.create_task(
                asyncio.to_thread(
                    daemon_client.eval,
                    session_id,
                    code,
                    filename=filename,
                    store_history=store_history,
                    silent=silent,
                )
            )
            try:
                raw = await _wait_worker(worker)
            except asyncio.CancelledError:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(daemon_client.cancel, session_id)
                with contextlib.suppress(Exception):
                    await asyncio.shield(worker)
                raise
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

            exc_type = raw.get("exception_type")
            exc_msg = raw.get("exception_message")
            result_repr = raw.get("result_repr")
            return EvalModel(
                session_id=session_id,
                cell_id=int(raw.get("cell_id", 1)),
                execution_count=int(raw.get("execution_count", raw.get("cell_id", 1))),
                succeeded=bool(raw.get("succeeded", raw.get("ok", False))),
                result_repr=(
                    None if result_repr is None else _redact_text_all(str(result_repr), vaults)
                ),
                stdout=_redact_text_all(str(raw.get("stdout", "")), vaults),
                stderr=_redact_text_all(str(raw.get("stderr", "")), vaults),
                cancelled=bool(raw.get("cancelled", False)),
                truncated=bool(raw.get("truncated", False)),
                store_generation=int(raw.get("store_generation", 0)),
                interpreter_reset=bool(raw.get("interpreter_reset", False)),
                elapsed_ns=int(raw.get("elapsed_ns", 0)),
                exception_type=(
                    None if exc_type is None else _redact_text_all(str(exc_type), vaults)
                ),
                exception_message=(
                    None if exc_msg is None else _redact_text_all(str(exc_msg), vaults)
                ),
            )

        try:
            session = _require_hub().get(session_id)
            if isinstance(session, SandboxWarmSession):
                resp = await session.eval_cell_async(
                    code, store_history=store_history, silent=silent, filename=filename
                )
            else:
                resp = session.eval_cell(
                    code, store_history=store_history, silent=silent, filename=filename
                )
            return _eval_model(session_id, resp, vaults=resolve_vaults(session_id))
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None

    @server.tool(
        name="parru_session_cancel",
        description="Signal a running cell only if the supplied ID is current.",
    )
    async def session_cancel(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        cell_id: Annotated[int, Field(ge=1, lt=2**64)],
    ) -> dict[str, Any]:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                res = await _run_daemon_call(daemon_client.cancel, session_id, cell_id=cell_id)
                disp = str(res.get("disposition", "no_active_eval"))
                cancelled = bool(
                    res.get("cancelled", disp in {"cancelled_running", "already_cancelling"})
                )
                status_int = int(res.get("status", 1 if cancelled else 0))
                return {
                    "disposition": disp,
                    "cancelled": cancelled,
                    "status": status_int,
                    "cell_id": res.get("cell_id", cell_id),
                }
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            disp_enum = _require_hub().get(session_id).cancel(cell_id)
            disp_str = disp_enum.value
            cancelled = disp_str in {"cancelled_running", "already_cancelling", "signalled"}
            return {
                "disposition": disp_str,
                "cancelled": cancelled,
                "status": 1 if cancelled else 0,
                "cell_id": cell_id,
            }
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    def live_session(session_id: str) -> SandboxWarmSession:
        try:
            session = _require_hub().get(session_id)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None
        if not isinstance(session, SandboxWarmSession):
            raise ToolError("This operation requires a live CPython session")
        return session

    @server.tool(
        name="parru_session_active_cell",
        description="Read the cancellable cell ID without waiting for evaluation.",
        annotations={"readOnlyHint": True, "destructiveHint": False},
    )
    async def session_active_cell(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, int | None]:
        if daemon_client is not None:
            try:
                cid = await _run_daemon_call(daemon_client.active_cell_id, session_id)
                return {"cell_id": cid}
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        return {"cell_id": live_session(session_id).active_cell_id}

    @server.tool(
        name="parru_describe_permissions",
        description="Show effective file access, HTTP routes and host function names.",
        annotations={"readOnlyHint": True, "destructiveHint": False},
    )
    async def describe_permissions(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(daemon_client.describe_permissions, session_id)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        return live_session(session_id).describe_permissions()

    @server.tool(
        name="parru_http_audit_log",
        description="Read the session's redacted HTTP egress decisions.",
        annotations={"readOnlyHint": True, "destructiveHint": False},
    )
    async def http_audit_log(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> list[dict[str, Any]]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(daemon_client.http_audit_log, session_id)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        return live_session(session_id).http_audit_log()

    @server.tool(
        name="parru_patchfs_create_snapshot",
        description="Capture a copy-on-write snapshot of the current channel.",
        annotations={"destructiveHint": False},
    )
    async def patchfs_create_snapshot(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        label: Annotated[str | None, Field(max_length=512)] = None,
    ) -> dict[str, Any]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(daemon_client.create_snapshot, session_id, label)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        try:
            return live_session(session_id).create_snapshot(label)
        except RuntimeError as exc:
            raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

    @server.tool(
        name="parru_patchfs_list_snapshots",
        description="List immutable snapshot receipts for the current channel.",
        annotations={"readOnlyHint": True, "destructiveHint": False},
    )
    async def patchfs_list_snapshots(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> list[dict[str, Any]]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(daemon_client.list_snapshots, session_id)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        try:
            return live_session(session_id).list_snapshots()
        except RuntimeError as exc:
            raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

    @server.tool(
        name="parru_patchfs_restore_snapshot",
        description="Restore writable files on the current channel and record the change.",
        annotations={"destructiveHint": True},
    )
    async def patchfs_restore_snapshot(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        snapshot_id: str | int,
        include_inputs: bool = False,
    ) -> dict[str, Any]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(
                    daemon_client.restore_snapshot,
                    session_id,
                    snapshot_id,
                    include_inputs=include_inputs,
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        try:
            return live_session(session_id).restore_snapshot(
                snapshot_id, include_inputs=include_inputs
            )
        except RuntimeError as exc:
            raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

    @server.tool(
        name="parru_patchfs_unapply_change",
        description="Reverse one PatchFS change in the session's current channel.",
        annotations={"destructiveHint": True},
    )
    async def patchfs_unapply_change(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        change_id: Annotated[str, Field(pattern="^[a-fA-F0-9]{64}$")],
    ) -> dict[str, Any]:
        if daemon_client is not None:
            try:
                return await _run_daemon_call(daemon_client.unapply_change, session_id, change_id)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None
        try:
            return live_session(session_id).unapply_change(change_id)
        except RuntimeError as exc:
            raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

    @server.tool(
        name="parru_session_reset",
        description="Reset a warm Parru session namespace (soft or hard).",
    )
    async def session_reset(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        hard: bool = False,
        clear_history: bool = False,
        unload_dynamic_bundles: bool = False,
    ) -> TelemetryModel:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                await _run_daemon_call(
                    daemon_client.reset_session,
                    session_id,
                    clear_namespace=True,
                    hard=hard,
                    clear_history=clear_history or hard,
                    unload_dynamic_bundles=unload_dynamic_bundles or hard,
                )
                raw = await _run_daemon_call(daemon_client.telemetry, session_id)
                return _telemetry_from_daemon_dict(session_id, raw)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            session = _require_hub().get(session_id)
            session.reset_state(
                ResetOptions(
                    clear_namespace=True,
                    clear_history=clear_history or hard,
                    run_gc=True,
                    unload_dynamic_bundles=unload_dynamic_bundles or hard,
                ),
                hard=hard,
            )
            return _telemetry_model(session.channel_info().name, session.telemetry())
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    def _telemetry_from_daemon_dict(session_id: str, raw: dict[str, Any]) -> TelemetryModel:
        return TelemetryModel(
            session_id=str(raw.get("session_id", session_id)),
            channel=str(raw.get("channel", "main")),
            warm_store_uptime_ns=int(raw.get("warm_store_uptime_ns", 0)),
            cells_executed=int(raw.get("cells_executed", 0)),
            turns_cancelled=int(raw.get("turns_cancelled", 0)),
            output_truncated=bool(raw.get("output_truncated", False)),
            truncated_cell_count=int(raw.get("truncated_cell_count", 0)),
            store_generation=int(raw.get("store_generation", 0)),
            reset_count=int(raw.get("reset_count", 0)),
            total_fuel_consumed=int(raw.get("total_fuel_consumed", 0)),
            total_output_bytes=int(raw.get("total_output_bytes", 0)),
            linear_memory_bytes=int(raw.get("linear_memory_bytes", 0)),
            linear_memory_limit_bytes=int(raw.get("linear_memory_limit_bytes", 0)),
            allowed_bundles=[str(x) for x in raw.get("allowed_bundles", [])],
            loaded_bundles=[str(x) for x in raw.get("loaded_bundles", [])],
        )

    @server.tool(
        name="parru_session_telemetry",
        description="Inspect telemetry, loaded bundles, and memory usage for a warm session.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def session_telemetry(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> TelemetryModel:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(daemon_client.telemetry, session_id)
                return _telemetry_from_daemon_dict(session_id, raw)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            session = _require_hub().get(session_id)
            return _telemetry_model(session.channel_info().name, session.telemetry())
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    def resolve_workspace(session_id: str | None) -> HostPatchWorkspace:
        local_hub = _require_hub()
        if session_id is not None:
            session = local_hub.get(session_id)
            sess_ws = getattr(session, "workspace", None)
            if isinstance(sess_ws, HostPatchWorkspace):
                return sess_ws
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"session {session_id!r} does not expose a PatchFS workspace",
            )
        if (shared := local_hub.shared_workspace) is not None:
            return shared
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            "session_id is required because sessions use isolated per-session PatchFS workspaces",
        )

    @server.tool(
        name="parru_channel_list",
        description="List all branchable PatchFS channels in a session or shared workspace.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def channel_list(
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> list[ChannelModel]:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call, "channel_list", {"session_id": session_id}
                )
                items = raw.get("channels", raw.get("value", []))
                return [_channel_from_daemon_dict(ch) for ch in items]
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        try:
            ws = resolve_workspace(session_id)
            return [_channel_model(ch) for ch in ws.list_channels()]
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None

    @server.tool(
        name="parru_channel_branch",
        description="Fork an existing PatchFS channel into a new branch in O(1) logical time.",
    )
    async def channel_branch(
        source_channel: Annotated[str, Field(min_length=1, max_length=128)],
        new_name: Annotated[str, Field(min_length=1, max_length=128)],
        read_only: bool = False,
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> ChannelModel:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "channel_branch",
                    {
                        "source_channel": source_channel,
                        "name": new_name,
                        "new_name": new_name,
                        "read_only": read_only,
                        "session_id": session_id,
                    },
                )
                return _channel_from_daemon_dict(raw, fallback_name=new_name)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        try:
            ws = resolve_workspace(session_id)
            src = ws.resolve_channel(source_channel)
            forked = ws.fork_channel(src.channel_id, new_name, read_only=read_only)
            return _channel_model(forked)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None

    @server.tool(
        name="parru_channel_switch",
        description="Rebind a warm session to another PatchFS channel by name or opaque token.",
    )
    async def channel_switch(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        channel: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> ChannelModel:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "channel_switch",
                    {"session_id": session_id, "channel": channel},
                )
                return _channel_from_daemon_dict(raw, fallback_name=channel)
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        try:
            session = _require_hub().get(session_id)
            switched = session.switch_channel(channel)
            return _channel_model(switched)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None

    @server.tool(
        name="parru_patchfs_list_dir",
        description="Cursor-paginated immediate directory listing on a PatchFS channel.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def patchfs_list_dir(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        dir_path: Annotated[str, Field(max_length=MAX_PATH_LEN)] = "",
        cursor: Annotated[str | None, Field(max_length=MAX_PATH_LEN)] = None,
        limit: Annotated[int, Field(ge=1, le=MAX_LIST_LIMIT)] = 100,
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> ListDirModel:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_list_dir",
                    {
                        "channel": channel,
                        "path": dir_path,
                        "dir_path": dir_path,
                        "cursor": cursor,
                        "limit": limit,
                        "session_id": session_id,
                    },
                )
                normalized_entries: list[TreeEntryModel] = []
                for item in raw.get("entries", []):
                    if not isinstance(item, dict):
                        continue
                    entry_path = str(item.get("path", ""))
                    stat_raw = item.get("stat")
                    src_map: Mapping[str, Any] = stat_raw if isinstance(stat_raw, dict) else item
                    raw_kind = str(src_map.get("kind", "byte_stream"))
                    node_kind: Literal["byte_stream", "directory"] = (
                        "directory" if raw_kind == "directory" else "byte_stream"
                    )
                    stat_model = NodeStatModel(
                        path=str(src_map.get("path", entry_path)),
                        kind=node_kind,
                        byte_length=int(src_map.get("byte_length", src_map.get("size_bytes", 0))),
                        latest_change=str(
                            src_map.get("latest_change", src_map.get("last_change_id") or "")
                        ),
                        modified_unix_ns=int(src_map.get("modified_unix_ns", 0)),
                        has_conflicts=bool(
                            src_map.get("has_conflicts", int(src_map.get("conflict_count", 0)) > 0)
                        ),
                    )
                    normalized_entries.append(
                        TreeEntryModel(
                            path=entry_path,
                            name=str(item.get("name", "")),
                            stat=stat_model,
                        )
                    )
                return ListDirModel(
                    channel=str(raw.get("channel", channel)),
                    dir_path=str(raw.get("dir_path", raw.get("path", dir_path))),
                    entries=normalized_entries,
                    next_cursor=(
                        None if raw.get("next_cursor") is None else str(raw["next_cursor"])
                    ),
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        try:
            ws = resolve_workspace(session_id)
            ch = ws.resolve_channel(channel)
            page = ws.list_dir(
                ch.channel_id,
                dir_path=dir_path,
                cursor=cursor,
                limit=limit,
            )
            return _list_dir_model(ch.name, dir_path, page)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id),
            ) from None

    @server.tool(
        name="parru_patchfs_read_bytes",
        description="Read a uniform byte stream from a PatchFS channel.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def patchfs_read_bytes(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        path: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LEN)],
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> BytesReadModel:
        if daemon_client is not None:
            vaults = resolve_vaults(session_id)
            try:
                raw_dict = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_read_bytes",
                    {"channel": channel, "path": path, "session_id": session_id},
                )
                b64_val = raw_dict.get("content_base64")
                if b64_val is None:
                    b64_val = raw_dict.get("content_b64")
                if isinstance(b64_val, str):
                    raw = base64.b64decode(b64_val, validate=True)
                elif isinstance(raw_dict.get("data_hex"), str):
                    raw = bytes.fromhex(raw_dict["data_hex"])
                else:
                    raise ParrudError("patchfs_read_bytes response missing content payload")
                raw = _redact_bytes_all(raw, vaults)
                try:
                    decoded: str | None = raw.decode("utf-8")
                except UnicodeDecodeError:
                    decoded = None
                return BytesReadModel(
                    channel=str(raw_dict.get("channel", channel)),
                    path=path,
                    byte_length=len(raw),
                    content_base64=base64.b64encode(raw).decode("ascii"),
                    content_utf8=decoded,
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        ws: HostPatchWorkspace | None = None
        try:
            ws = resolve_workspace(session_id)
            vaults = resolve_vaults(session_id, workspace=ws)
            ch = ws.resolve_channel(channel)
            stat = ws.stat_path(ch.channel_id, path)
            if stat.kind != "byte_stream":
                raise _tool_error("invalid_input: path is not a byte stream", vaults=vaults)
            if stat.byte_length > MAX_PAYLOAD_BYTES:
                raise _tool_error(
                    "invalid_input: payload exceeds MAX_PAYLOAD_BYTES",
                    vaults=vaults,
                )
            raw = ws.read_bytes(ch.channel_id, path)
            if len(raw) > MAX_PAYLOAD_BYTES:
                raise _tool_error(
                    "invalid_input: payload exceeds MAX_PAYLOAD_BYTES",
                    vaults=vaults,
                )
            raw = _redact_bytes_all(raw, vaults)
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                decoded = None
            return BytesReadModel(
                channel=ch.name,
                path=path,
                byte_length=len(raw),
                content_base64=base64.b64encode(raw).decode("ascii"),
                content_utf8=decoded,
            )
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_patchfs_upsert_bytes",
        description="Create or replace a uniform byte stream on a writable PatchFS channel.",
    )
    async def patchfs_upsert_bytes(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        path: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LEN)],
        content_utf8: Annotated[str | None, Field(max_length=MAX_PAYLOAD_BYTES)] = None,
        content_base64: Annotated[str | None, Field(max_length=MAX_PAYLOAD_BYTES * 2)] = None,
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> MutationReceiptModel:
        if (content_utf8 is None) == (content_base64 is None):
            raise ToolError("invalid_input: supply exactly one of content_utf8 or content_base64")
        if content_utf8 is not None:
            payload = content_utf8.encode("utf-8")
        else:
            assert content_base64 is not None  # noqa: S101
            try:
                payload = base64.b64decode(content_base64, validate=True)
            except binascii.Error, ValueError:
                raise ToolError("invalid_input: content_base64 is not valid base64") from None
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise ToolError("invalid_input: payload exceeds MAX_PAYLOAD_BYTES")

        if daemon_client is not None:
            try:
                # Keep on channel-aware patchfs_upsert_bytes (h3 /v1/rpc allows 6 MiB, C4-04).
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_upsert_bytes",
                    {
                        "channel": channel,
                        "path": path,
                        "content_base64": base64.b64encode(payload).decode("ascii"),
                        "session_id": session_id,
                    },
                )
                change_id = str(raw.get("change_id", ""))
                if not change_id:
                    raise ParrudError("patchfs_upsert_bytes returned empty change_id")
                return MutationReceiptModel(
                    channel=str(raw.get("channel", channel)),
                    change_id=change_id,
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        ws: HostPatchWorkspace | None = None
        try:
            ws = resolve_workspace(session_id)
            ch = ws.resolve_channel(channel)
            change_id = ws.upsert_bytes(ch.channel_id, path, payload)
            return MutationReceiptModel(channel=ch.name, change_id=change_id)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_patchfs_delete",
        description=(
            "Delete a writable path on a PatchFS channel "
            "(ACL-enforced; denies /lib, /inputs RO, /secrets)."
        ),
        annotations={"destructiveHint": True},
    )
    async def patchfs_delete(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        path: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LEN)],
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> MutationReceiptModel:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_delete",
                    {"channel": channel, "path": path, "session_id": session_id},
                )
                return MutationReceiptModel(
                    channel=str(raw.get("channel", channel)),
                    change_id=str(raw["change_id"]),
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        ws: HostPatchWorkspace | None = None
        try:
            target_sess = _require_hub().get(session_id) if session_id is not None else None
            _check_patchfs_delete_acl(target_sess, path)
            ws = resolve_workspace(session_id)
            ch = ws.resolve_channel(channel)
            change_id = ws.delete_path(ch.channel_id, path)
            return MutationReceiptModel(channel=ch.name, change_id=change_id)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_patchfs_move_path",
        description="Atomically move or rename a byte stream or directory on a PatchFS channel.",
    )
    async def patchfs_move_path(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        from_path: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LEN)],
        to_path: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LEN)],
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> MutationReceiptModel:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_move_path",
                    {
                        "channel": channel,
                        "from_path": from_path,
                        "to_path": to_path,
                        "session_id": session_id,
                    },
                )
                return MutationReceiptModel(
                    channel=str(raw.get("channel", channel)),
                    change_id=str(raw["change_id"]),
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        ws: HostPatchWorkspace | None = None
        try:
            ws = resolve_workspace(session_id)
            ch = ws.resolve_channel(channel)
            change_id = ws.move_path(ch.channel_id, from_path, to_path)
            return MutationReceiptModel(channel=ch.name, change_id=change_id)
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_patchfs_diff",
        description="Compute metadata-only cross-channel diff without touching payload chunks.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def patchfs_diff(
        base_channel: Annotated[str, Field(min_length=1, max_length=128)],
        branch_channel: Annotated[str, Field(min_length=1, max_length=128)],
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> list[DiffEntryModel]:
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_diff",
                    {
                        "base_channel": base_channel,
                        "branch_channel": branch_channel,
                        "session_id": session_id,
                    },
                )
                items = raw.get("entries", raw.get("value", []))
                diff_out: list[DiffEntryModel] = []
                for item in items:
                    raw_dk = str(item.get("kind", "modified"))
                    diff_kind: Literal["added", "deleted", "modified"] = (
                        "added"
                        if raw_dk == "added"
                        else ("deleted" if raw_dk == "deleted" else "modified")
                    )
                    base_b = item.get("base_bytes", item.get("base_byte_length"))
                    branch_b = item.get("branch_bytes", item.get("branch_byte_length"))
                    diff_out.append(
                        DiffEntryModel(
                            path=str(item["path"]),
                            kind=diff_kind,
                            base_change=(
                                None
                                if item.get("base_change") is None
                                else str(item["base_change"])
                            ),
                            branch_change=(
                                None
                                if item.get("branch_change") is None
                                else str(item["branch_change"])
                            ),
                            base_bytes=None if base_b is None else int(base_b),
                            branch_bytes=None if branch_b is None else int(branch_b),
                        )
                    )
                return diff_out
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=resolve_vaults(session_id)) from None

        ws: HostPatchWorkspace | None = None
        try:
            ws = resolve_workspace(session_id)
            base = ws.resolve_channel(base_channel)
            branch = ws.resolve_channel(branch_channel)
            return [
                _diff_model(item) for item in ws.diff_channels(base.channel_id, branch.channel_id)
            ]
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_patchfs_conflicts",
        description="List unresolved structured PatchFS conflicts (zero inline conflict markers).",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def patchfs_conflicts(
        channel: Annotated[str, Field(min_length=1, max_length=128)],
        path_prefix: Annotated[str | None, Field(max_length=MAX_PATH_LEN)] = None,
        session_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
    ) -> list[ConflictModel]:
        if daemon_client is not None:
            vaults = resolve_vaults(session_id)
            try:
                raw = await _run_daemon_call(
                    daemon_client.call,
                    "patchfs_conflicts",
                    {"channel": channel, "path_prefix": path_prefix, "session_id": session_id},
                )
                items = raw.get("conflicts", raw.get("value", []))
                out: list[ConflictModel] = []
                for item in items:
                    raw_sides = item.get("sides")
                    if not isinstance(raw_sides, list):
                        raise ParrudError("patchfs_conflicts returned non-list sides payload")
                    sides_models: list[ConflictSideModel] = []
                    for s in raw_sides:
                        b64 = str(s.get("preview_base64", ""))
                        if vaults and b64:
                            b = base64.b64decode(b64, validate=True)
                            b64 = base64.b64encode(_redact_bytes_all(b, vaults)).decode("ascii")
                        sides_models.append(
                            ConflictSideModel(
                                change_id=str(s["change_id"]),
                                preview_base64=b64,
                                total_bytes=int(s.get("total_bytes", 0)),
                            )
                        )
                    out.append(
                        ConflictModel(
                            conflict_id=int(item["conflict_id"]),
                            path=str(item["path"]),
                            kind=str(item["kind"]),
                            byte_offset=int(item.get("byte_offset") or 0),
                            sides=sides_models,
                        )
                    )
                return out
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        ws: HostPatchWorkspace | None = None
        try:
            ws = resolve_workspace(session_id)
            vaults = resolve_vaults(session_id, workspace=ws)
            ch = ws.resolve_channel(channel)
            return [
                _conflict_model(item, vaults=vaults)
                for item in ws.list_conflicts(ch.channel_id, path_prefix=path_prefix)
            ]
        except WarmSessionProtocolError as exc:
            raise _tool_error(
                f"{exc.code.value}: {exc.message}",
                vaults=resolve_vaults(session_id, workspace=ws),
            ) from None

    @server.tool(
        name="parru_install_packages",
        description=(
            "Resolve, SHA-256 verify, and install pure-Python packages into a warm session's "
            "PatchFS /lib/site-packages via host uv."
        ),
    )
    async def install_packages(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        packages: Annotated[list[str], Field(min_length=1, max_length=64)],
        layout: Literal["zip", "directory"] = "zip",
        offline: bool = False,
        precompile_pyc: bool = True,
        as_task: bool = False,
    ) -> InstallPackagesModel:
        _ = as_task
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                res = await _run_daemon_call(
                    daemon_client.install_packages,
                    session_id,
                    packages,
                    layout=layout,
                    offline=offline,
                    precompile_pyc=precompile_pyc,
                )
                return InstallPackagesModel(
                    session_id=session_id,
                    packages=list(res.packages),
                    distributions=[
                        InstalledDistModel(
                            name=d.name,
                            version=d.version,
                            file_count=d.file_count,
                        )
                        for d in res.distributions
                    ],
                    layout=res.layout,
                    patchfs_paths=list(res.patchfs_paths),
                    file_count=res.file_count,
                    total_bytes=res.total_bytes,
                    elapsed_ms=res.elapsed_ms,
                    bundle_zip_path=res.bundle_zip_path,
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        from parru.uv_bootstrap import WheelBootstrapError

        try:
            session = _require_hub().get(session_id)
            installer = getattr(session, "install_packages", None)
            if not callable(installer):
                raise _tool_error(
                    "invalid_input: session does not support install_packages",
                    vaults=vaults,
                )
            local_res: Any = await _run_daemon_call(
                installer,
                packages,
                layout=layout,
                offline=offline,
                precompile_pyc=precompile_pyc,
            )
            return InstallPackagesModel(
                session_id=session_id,
                packages=list(local_res.packages),
                distributions=[
                    InstalledDistModel(
                        name=d.name,
                        version=d.version,
                        file_count=d.file_count,
                    )
                    for d in local_res.distributions
                ],
                layout=local_res.layout,
                patchfs_paths=list(local_res.patchfs_paths),
                file_count=local_res.file_count,
                total_bytes=local_res.total_bytes,
                elapsed_ms=local_res.elapsed_ms,
                bundle_zip_path=local_res.bundle_zip_path,
            )
        except (WarmSessionProtocolError, WheelBootstrapError) as exc:
            msg = (
                f"{exc.code.value}: {exc.message}"
                if isinstance(exc, WarmSessionProtocolError)
                else str(exc)
            )
            raise _tool_error(msg, vaults=vaults) from None

    @server.tool(
        name="parru_env_list",
        description="List Tier-2 Python environments and the active env for a warm session.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def env_list(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                raw = await _run_daemon_call(daemon_client.list_envs, session_id)
                return {
                    "session_id": session_id,
                    "active_env": raw.get("active_env"),
                    "envs": list(raw.get("envs", [])),
                    "supply_packages": list(raw.get("supply_packages", [])),
                    "supply_bundles": list(raw.get("supply_bundles", [])),
                }
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        local_hub = _require_hub()
        try:
            session = local_hub.get(session_id)
            list_fn = getattr(session, "list_envs", None)
            envs = [str(e) for e in (list_fn() if callable(list_fn) else ())]
            cur = getattr(session, "current_env", None)
            supply = getattr(session, "supply", None) or local_hub.supply
            return {
                "session_id": session_id,
                "active_env": None if cur is None else str(cur.name),
                "envs": envs,
                "supply_packages": (
                    [] if supply is None else sorted(str(k) for k in supply.packages)
                ),
                "supply_bundles": ([] if supply is None else [str(b) for b in supply.bundles]),
            }
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    @server.tool(
        name="parru_env_plan",
        description="Compute and validate a Tier-2 environment subset against Tier-1 supply.",
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    )
    async def env_plan(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        env_name: Annotated[str, Field(min_length=1, max_length=128)],
        packages: Annotated[list[str] | None, Field(max_length=64)] = None,
        bundles: Annotated[list[str] | None, Field(max_length=16)] = None,
        exclude: Annotated[list[str] | None, Field(max_length=64)] = None,
    ) -> dict[str, Any]:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                return await _run_daemon_call(
                    daemon_client.call,
                    "env_plan",
                    {
                        "session_id": session_id,
                        "env_name": env_name,
                        "packages": packages,
                        "bundles": bundles,
                        "exclude": exclude,
                    },
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        local_hub = _require_hub()
        try:
            session = local_hub.get(session_id)
            supply = getattr(session, "supply", None) or local_hub.supply
            if supply is None:
                raise _tool_error(
                    "invalid_input: session has no configured Tier-1 package supply",
                    vaults=vaults,
                )
            plan = supply.plan_env(
                env_name,
                packages=tuple(packages) if packages is not None else (),
                bundles=tuple(bundles) if bundles is not None else (),
                exclude=tuple(exclude) if exclude is not None else (),
            )
            return {
                "session_id": session_id,
                "env_name": str(plan["env_name"]),
                "python_packages": list(plan["python_packages"]),
                "native_bundles": list(plan["native_bundles"]),
                "excluded_from_supply": list(plan["excluded_from_supply"]),
                "denied_bundles": list(plan["denied_bundles"]),
                "auto_link": bool(plan["auto_link"]),
                "plan_sha256": str(plan["plan_sha256"]),
            }
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None
        except ToolError:
            raise
        except Exception as exc:
            raise _tool_error(f"invalid_input: {exc}", vaults=vaults) from None

    @server.tool(
        name="parru_env_activate",
        description="Activate a validated Tier-2 Python environment inside a live warm session.",
    )
    async def env_activate(
        session_id: Annotated[str, Field(min_length=1, max_length=128)],
        env_name: Annotated[str, Field(min_length=1, max_length=128)],
        packages: Annotated[list[str] | None, Field(max_length=64)] = None,
        bundles: Annotated[list[str] | None, Field(max_length=16)] = None,
        exclude: Annotated[list[str] | None, Field(max_length=64)] = None,
        link_now: bool = False,
    ) -> dict[str, Any]:
        vaults = resolve_vaults(session_id)
        if daemon_client is not None:
            try:
                return await _run_daemon_call(
                    daemon_client.call,
                    "env_activate",
                    {
                        "session_id": session_id,
                        "env_name": env_name,
                        "packages": packages,
                        "bundles": bundles,
                        "exclude": exclude,
                        "link_now": link_now,
                    },
                )
            except ParrudError as exc:
                raise _tool_error(str(exc), vaults=vaults) from None

        try:
            session = _require_hub().get(session_id)
            act_fn = getattr(session, "activate_env", None)
            if not callable(act_fn):
                raise _tool_error(
                    "invalid_input: session does not support activate_env",
                    vaults=vaults,
                )
            info = act_fn(
                env_name,
                packages=tuple(packages) if packages is not None else (),
                bundles=tuple(bundles) if bundles is not None else (),
                exclude=tuple(exclude) if exclude is not None else (),
                link_now=link_now,
            )
            return {
                "session_id": session_id,
                "name": str(info.name),
                "prefix": str(info.prefix),
                "python_packages": list(info.python_packages),
                "native_bundles": list(info.native_bundles),
                "excluded_from_supply": list(info.excluded_from_supply),
                "denied_bundles": list(info.denied_bundles),
                "auto_link": bool(info.auto_link),
                "plan_sha256": str(info.plan_sha256),
            }
        except WarmSessionProtocolError as exc:
            raise _tool_error(f"{exc.code.value}: {exc.message}", vaults=vaults) from None

    if host_venv_mutation_enabled:

        def _resolve_managed_venv_target(venv_name: str) -> Path:
            import tempfile

            if ".." in venv_name:
                raise _tool_error(
                    "invalid_input: venv_name must not contain '..'",
                    vaults=resolve_vaults(),
                )

            local_hub = _require_hub()
            managed_root = getattr(local_hub, "_managed_venv_root", None)
            if managed_root is None:
                managed_root = Path(tempfile.mkdtemp(prefix="parru-mcp-venvs-"))
                local_hub._managed_venv_root = managed_root
            root_path = Path(managed_root).resolve()
            target = (root_path / venv_name).resolve()
            if target == root_path or not target.is_relative_to(root_path):
                raise _tool_error(
                    "invalid_input: venv target escapes managed root",
                    vaults=resolve_vaults(),
                )
            return target

        @server.tool(
            name="parru_venv_configure",
            description=(
                "Create or update a host uv virtualenv under the hub's private managed venv root "
                "using a single safe venv_name identifier (explicit host-developer opt-in only)."
            ),
        )
        async def venv_configure(
            venv_name: Annotated[
                str,
                Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
            ],
            prompt: Annotated[str | None, Field(max_length=64)] = None,
            clear: bool = False,
            allow_existing: bool = True,
            system_site_packages: bool = False,
            relocatable: bool = False,
        ) -> dict[str, Any]:
            from parru.uv_env import configure_uv_venv

            target = _resolve_managed_venv_target(venv_name)
            try:
                info = await _run_daemon_call(
                    configure_uv_venv,
                    target,
                    prompt=prompt or venv_name,
                    clear=clear,
                    allow_existing=allow_existing,
                    system_site_packages=system_site_packages,
                    relocatable=relocatable,
                    parru_env=venv_name,
                )
                return {
                    "venv_name": venv_name,
                    "python_version": info.python_version,
                    "implementation_name": info.implementation_name,
                    "is_uv": info.is_uv,
                    "is_seed": info.is_seed,
                    "relocatable": info.relocatable,
                    "include_system_site_packages": info.include_system_site_packages,
                    "distribution_count": len(info.installed_distributions),
                }
            except Exception as exc:
                raise _tool_error(f"invalid_input: {exc}", vaults=resolve_vaults()) from None

    @server.resource(
        "parru://capabilities",
        name="parru_capabilities",
        description=(
            "Parru warm-session, PatchFS backend, PQC QUIC daemon, "
            "and secret-boundary capabilities."
        ),
        mime_type="application/json",
    )
    async def capabilities() -> str:
        if daemon_client is not None:
            status = await _run_daemon_call(daemon_client.status)
            hs = await _run_daemon_call(daemon_client.handshake_info)
            sessions = await _run_daemon_call(daemon_client.list_sessions)
            return json.dumps(
                {
                    "schema_version": 2,
                    "version": __version__,
                    "mcp_protocol_version": MCP_PROTOCOL_VERSION,
                    "strict_2026_07_28": True,
                    "backend": "parrud_pqc_quic_h3",
                    "pqc_transport": {
                        "alpn": hs.get("alpn"),
                        "kex_group": hs.get("kex_group"),
                        "peer_cert_sig_alg": hs.get("peer_cert_sig_alg"),
                        "tls_version": hs.get("tls_version"),
                    },
                    "sandbox_only": True,
                    "host_exec_eval": False,
                    "host_cython_enabled": host_cython_enabled,
                    "host_venv_mutation_enabled": host_venv_mutation_enabled,
                    "min_python_version": "3.15.3",
                    "host_path_exposed": False,
                    "active_sessions": sessions,
                    "daemon_state": status.get("state"),
                    "open_secret_leases": status.get("open_secret_leases", 0),
                },
                sort_keys=True,
            )

        local_hub = _require_hub()
        ws = local_hub.workspace
        vault_meta: dict[str, object]
        if active_vault is None:
            vault_meta = {
                "configured": False,
                "profile": None,
                "provider_scheme": None,
                "secretspec_backend": None,
                "as_path_delivery": None,
                "pypi_secretspec_available": pypi_secretspec_available(),
                "secret_names": [],
                "redactor_patterns": 0,
            }
        else:
            vault_meta = {
                "configured": True,
                "profile": active_vault.profile,
                "provider_scheme": active_vault.provider_scheme,
                "secretspec_backend": active_vault.secretspec_backend,
                "as_path_delivery": active_vault.as_path_delivery,
                "pypi_secretspec_available": pypi_secretspec_available(),
                "secret_names": [desc.name for desc in active_vault.handles()],
                "redactor_patterns": active_vault.redactor_pattern_count,
            }
        tls_meta: dict[str, object]
        hub_tls = getattr(local_hub, "tls_policy", None)
        raw_tls = hub_tls.to_dict() if hub_tls is not None and hasattr(hub_tls, "to_dict") else None
        if isinstance(raw_tls, dict):
            tls_meta = {str(k): v for k, v in raw_tls.items()}
        else:
            tls_meta = {
                "mode": "disabled",
                "allows_host_rustls": False,
                "allows_guest_openssl": False,
                "allow_http_plaintext": False,
                "allowed_hosts": [],
                "max_redirects": 0,
            }
        supply = local_hub.supply
        reg = local_hub.registry
        return json.dumps(
            {
                "schema_version": 2,
                "version": __version__,
                "mcp_protocol_version": MCP_PROTOCOL_VERSION,
                "strict_2026_07_28": True,
                "backend": "in_process_warm_pool",
                "sandbox_only": True,
                "host_exec_eval": False,
                "host_cython_enabled": host_cython_enabled,
                "host_venv_mutation_enabled": host_venv_mutation_enabled,
                "min_python_version": "3.15.3",
                "host_path_exposed": False,
                "tls_policy": tls_meta,
                "dynamic_linking": {
                    "supported": True,
                    "dylink_format": "dylink.0",
                    "manifest_present": getattr(local_hub, "dylink_manifest_path", None)
                    is not None,
                    "default_lean": True,
                },
                "uv_envs": {
                    "supported": True,
                    "two_tier_subsetting": True,
                    "supply_configured": supply is not None,
                    "configured_envs": ([] if supply is None else list(supply.list_env_names())),
                    "default_env": local_hub.default_env,
                },
                "artifact_cdn": {
                    "supported": True,
                    "configured": reg is not None,
                    "mirrors_supported": ["cloudflare-r2", "http", "github-releases", "local"],
                },
                "patchfs": {
                    "session_id_required": local_hub.shared_workspace is None,
                    "backend": ws.backend,
                    "uses_native": ws.uses_native,
                    "duckdb_version": ws.duckdb_version,
                    "channel_count": len(ws.list_channels()),
                },
                "secret_vault": vault_meta,
                "active_sessions": list(local_hub.list_session_ids()),
            },
            sort_keys=True,
        )


def _resolve_daemon_guest_paths(
    cpython_wasm_path: Any | None,
    stdlib_zip_path: Any | None,
) -> tuple[Path | None, Path | None]:
    """Resolve explicit or installed Wasm64 CPython guest & stdlib paths for ``parrud``."""
    from parru._artifacts import ArtifactKind, resolve_artifact

    sealed_res = resolve_artifact(
        ArtifactKind.SEALED,
        explicit=cpython_wasm_path,
        required=cpython_wasm_path is not None,
    )
    stdlib_res = resolve_artifact(
        ArtifactKind.STDLIB,
        explicit=stdlib_zip_path,
        required=stdlib_zip_path is not None,
    )
    return (
        None if sealed_res is None else sealed_res.path,
        None if stdlib_res is None else stdlib_res.path,
    )


def _resolve_daemon_full_guest_paths(
    cpython_wasm_path: Any | None,
    stdlib_zip_path: Any | None,
) -> tuple[Path | None, Path | None, Path | None, Path | None]:
    """Resolve sealed, dynamic, stdlib, and optional backed dylink manifest for ``parrud``."""
    from parru._artifacts import ArtifactKind, resolve_artifact, resolve_dylink_manifest

    wasm_p, stdlib_p = _resolve_daemon_guest_paths(cpython_wasm_path, stdlib_zip_path)
    dyn_res = resolve_artifact(ArtifactKind.DYN, required=False)
    manifest_p = resolve_dylink_manifest()
    return wasm_p, (None if dyn_res is None else dyn_res.path), stdlib_p, manifest_p


def create_mcp_server(
    hub: WarmSessionHub | None = None,
    *,
    daemon_client: ParrudClient | None = None,
    daemon_json: Path | str | None = None,
    runtime_dir: Path | str | None = None,
    no_daemon: bool | None = None,
    secret_vault: HostSecretVault | None = None,
    secretspec_config: Any | None = None,
    cpython_wasm_path: Any | None = None,
    stdlib_zip_path: Any | None = None,
    allow_host_cython: bool = False,
    allow_host_venv_mutation: bool = False,
) -> FastMCP:
    """Create a strictly-``2026-07-28+`` Parru FastMCP server.

    Backend resolution order:
    1. Explicit ``daemon_client`` -> delegates to ``parrud`` over PQC QUIC ``h3``.
    2. Explicit ``hub`` -> in-process ``WarmSessionHub`` (preserves embedded/unit behavior).
    3. Explicit ``daemon_json`` / ``runtime_dir`` or ``no_daemon=False`` or macOS default ->
       connects/auto-spawns ``parrud`` over PQC QUIC ``h3`` with resolved guest artifacts
       (falling back to in-process ``WarmEnginePool`` ONLY under ``PARRU_NO_DAEMON=1`` /
       ``no_daemon=True`` or Linux unset default).
    """
    if secret_vault is not None and secretspec_config is not None:
        raise ValueError("supply at most one of secret_vault or secretspec_config")
    if hub is not None and secretspec_config is not None:
        raise ValueError("pass secretspec_config to WarmSessionHub when supplying hub explicitly")
    if hub is not None and daemon_client is not None:
        raise ValueError("supply at most one of hub or daemon_client")

    resolved_daemon = daemon_client
    selected_hub = hub
    if resolved_daemon is None and selected_hub is None:
        # Resolve explicit flag BEFORE parsing env so malformed env cannot break it (C4-30).
        effective_no_daemon = no_daemon if no_daemon is not None else parse_no_daemon_env()
        explicit_target = daemon_json is not None or runtime_dir is not None
        if effective_no_daemon is True:
            resolved_daemon = None
        else:
            # Pass only explicit caller overrides so daemon._resolve_daemon_config()
            # honors PARRU_CDN_INDEX / PARRU_CDN_MIRROR before falling back to wheel `_guest/`.
            explicit_wasm = None if cpython_wasm_path is None else Path(cpython_wasm_path)
            explicit_stdlib = None if stdlib_zip_path is None else Path(stdlib_zip_path)
            cfg = ParrudConfig(
                runtime_dir=None if runtime_dir is None else Path(runtime_dir),
                daemon_json=None if daemon_json is None else Path(daemon_json),
                cpython_wasm=explicit_wasm,
                stdlib_zip=explicit_stdlib,
            )
            if explicit_target:
                if effective_no_daemon is False:
                    resolved_daemon = ParrudClient.ensure_running(cfg, auto_spawn=True)
                else:
                    resolved_daemon = ParrudClient.connect(cfg.resolved_daemon_json())
            elif effective_no_daemon is False:
                resolved_daemon = ParrudClient.ensure_running(cfg, auto_spawn=True)
            elif daemon_auto_spawn_enabled():
                resolved_daemon = ParrudClient.ensure_running(cfg)

        if resolved_daemon is None:
            if effective_no_daemon is False:
                raise ParrudError(
                    "explicit daemon mode requested (--daemon / PARRU_NO_DAEMON=0), "
                    "but parrud could not be started or reached"
                )
            selected_hub = WarmSessionHub(
                secret_vault=secret_vault,
                secretspec_config=secretspec_config,
                cpython_wasm_path=cpython_wasm_path,
                stdlib_zip_path=stdlib_zip_path,
            )

    server = FastMCP(
        name="parru",
        version=__version__,
        instructions=(
            "Parru warm-session and DuckDB PatchFS control plane (strictly MCP 2026-07-28+). "
            "Pass explicit session_id and channel identifiers on every call. "
            "Host filesystem paths and raw secret values are never exposed."
        ),
        mask_error_details=True,
        strict_input_validation=True,
    )
    install_strict_2026_07_28_guards(server, daemon_client=resolved_daemon)
    register_mcp_tools(
        server,
        selected_hub,
        daemon_client=resolved_daemon,
        secret_vault=secret_vault,
        allow_host_cython=allow_host_cython,
        allow_host_venv_mutation=allow_host_venv_mutation,
    )
    return server


def create_mcp_http_app(
    server: FastMCP,
    *,
    path: str = "/mcp",
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    max_request_body_size: int = MAX_HTTP_BODY_BYTES,
) -> StarletteWithLifespan:
    """Build a strictly-``2026-07-28+`` stateless Streamable HTTP Starlette app.

    Installs ``StrictMcp20260728AsgiMiddleware`` ahead of ``StreamableHTTPSessionManager``
    so legacy HTTP+SSE, ``Mcp-Session-Id``, ``initialize``, id-less
    ``notifications/initialized``, and pre-``2026-07-28`` headers ALWAYS return HTTP
    ``400`` + JSON-RPC ``-32022 UnsupportedProtocolVersion``.
    """
    return server.http_app(
        path=path,
        transport="streamable-http",
        json_response=True,
        stateless_http=True,
        host_origin_protection="auto",
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        max_request_body_size=max_request_body_size,
        middleware=[ASGIMiddleware(StrictMcp20260728AsgiMiddleware, mcp_path=path)],
    )


def main(
    server_factory: Callable[[], FastMCP] = create_mcp_server,
    argv: list[str] | None = None,
) -> None:
    parser = argparse.ArgumentParser(
        prog="parru-mcp",
        description="Parru strictly-2026-07-28+ FastMCP server (stdio or Streamable HTTP).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http"),
        default="stdio",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--path", default="/mcp")
    parser.add_argument("--no-daemon", action="store_true", default=False)
    parser.add_argument("--daemon", action="store_true", default=False)
    parser.add_argument("--runtime-dir", default=None)
    args = parser.parse_args(argv)

    if args.no_daemon and args.daemon:
        parser.error("cannot specify both --no-daemon and --daemon")

    if server_factory is create_mcp_server and (
        args.no_daemon or args.daemon or args.runtime_dir is not None
    ):
        no_daemon_flag: bool | None = True if args.no_daemon else (False if args.daemon else None)
        server = create_mcp_server(
            no_daemon=no_daemon_flag,
            runtime_dir=args.runtime_dir,
        )
    else:
        server = server_factory()

    if args.transport == "stdio":
        anyio.run(run_stdio_async, server)
        return

    import uvicorn

    app = create_mcp_http_app(server, path=args.path)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
