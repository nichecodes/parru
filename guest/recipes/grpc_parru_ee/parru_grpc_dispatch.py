"""Dual-stack non-POSIX gRPC dispatcher for Parru Wasm64 (`grpc._parru_dispatch`).

Routes `grpc.insecure_channel`, `grpc.secure_channel`, and `grpc.server` according to
the host-enforced session policy returned by `l4.grpc-policy-json`:
  - `disabled`        -> fail closed with `PermissionError`
  - `host_broker`     -> host-mediated HTTP/2 via `l4.grpc-cap-stream-*` (`net_grpc.rs`)
  - `guest_grpc_core` -> freestanding Wasm64 `grpc._cython.cygrpc` + BoringSSL +
                         `ParruL4EventEngine` (single-threaded cooperative loop)
  - `dual_stack`      -> defaults to `host_broker`; honors `PARRU_GRPC_BACKEND=guest_grpc_core`
"""

import base64
import importlib
import json
import os
import time
from typing import TYPE_CHECKING, Any, Self

_host: Any = importlib.import_module("_parru_grpc_host")

if TYPE_CHECKING:
    from collections.abc import Generator, Iterable, Iterator

_GUEST_SERVERS: list[GuestCoreServer] = []


def _pump_guest_servers() -> None:
    for srv in _GUEST_SERVERS.copy():
        if srv._started and not srv._stopped:
            srv.poll_once()


_host.set_idle_callback(_pump_guest_servers)


def get_policy() -> dict[str, Any]:
    raw = _host.policy_json()
    return json.loads(raw) if raw else {"mode": "disabled", "effective_default": "disabled"}


def select_backend(override: str | None = None) -> str:
    pol = get_policy()
    mode = str(pol.get("mode", "disabled"))
    if mode == "disabled":
        raise PermissionError("gRPC is disabled by session policy (GrpcStackMode::Disabled)")
    requested = override or os.environ.get("PARRU_GRPC_BACKEND") or ""
    requested = requested.strip().lower()
    if requested:
        if requested in ("host", "host_broker"):
            if not pol.get("allows_host_broker", False):
                raise PermissionError(f"gRPC backend 'host_broker' denied under mode '{mode}'")
            return "host_broker"
        if requested in ("guest", "guest_grpc_core"):
            if not pol.get("allows_guest_grpc_core", False):
                raise PermissionError(f"gRPC backend 'guest_grpc_core' denied under mode '{mode}'")
            return "guest_grpc_core"
        raise ValueError(f"Unknown PARRU_GRPC_BACKEND value: {requested!r}")
    eff = str(pol.get("effective_default", "disabled"))
    if eff not in ("host_broker", "guest_grpc_core"):
        raise PermissionError(f"gRPC backend unavailable under mode '{mode}'")
    return eff


class _HostBrokerRpcError(Exception):
    def __init__(
        self,
        code: Any,
        details: str,
        trailing_metadata: tuple[tuple[str, str], ...] = (),
    ) -> None:
        super().__init__(f"{code}: {details}")
        self._code = code
        self._details = details
        self._trailing_metadata = trailing_metadata

    def code(self) -> Any:
        return self._code

    def details(self) -> str:
        return self._details

    def trailing_metadata(self) -> tuple[tuple[str, str], ...]:
        return self._trailing_metadata


def _status_code_from_int(code_int: int) -> Any:
    import grpc

    for sc in grpc.StatusCode:
        if sc.value[0] == code_int:
            return sc
    return grpc.StatusCode.UNKNOWN


def _split_metadata(
    metadata: Any,
    secret_headers: list[tuple[str, str]],
) -> tuple[list[list[str]], list[list[str]]]:
    md_list: list[list[str]] = []
    sec_list: list[list[str]] = [[k, v] for k, v in secret_headers]
    if metadata is not None:
        for k, v in metadata:
            ks = str(k)
            vs = str(v)
            if ks.lower().startswith("x-parru-secret-header:"):
                sec_list.append([ks.split(":", 1)[1], vs])
            else:
                md_list.append([ks, vs])
    return md_list, sec_list


def _open_broker_stream(
    target: str,
    method: str,
    use_tls: bool,
    metadata: Any,
    secret_headers: list[tuple[str, str]],
    timeout: float | None,
) -> tuple[int, int]:
    pol = get_policy()
    if not pol.get("allows_host_broker", False):
        raise PermissionError("HostBroker gRPC calls denied by session policy")
    md_list, sec_list = _split_metadata(metadata, secret_headers)
    if timeout is not None and timeout <= 0:
        raise _HostBrokerRpcError(_status_code_from_int(4), "gRPC deadline exceeded")
    timeout_ms = max(1, int(timeout * 1000)) if timeout is not None else 30_000
    open_req = json.dumps(
        {
            "authority": target,
            "path": method,
            "use_tls": use_tls,
            "metadata": md_list,
            "secret_headers": sec_list,
            "timeout_ms": timeout_ms,
        }
    )
    return int(_host.stream_open(open_req)), timeout_ms


def _decode_reply(raw: str) -> tuple[bool, list[bytes]]:
    """Only a validated terminal envelope can finish an RPC successfully."""
    reply = json.loads(raw)
    if not isinstance(reply, dict):
        raise ValueError("invalid gRPC response envelope")
    eof = reply.get("eof")
    ok = reply.get("ok")
    code = reply.get("status_code")
    frames = reply.get("frames_b64")
    if (
        type(eof) is not bool
        or type(ok) is not bool
        or type(code) is not int
        or not isinstance(frames, list)
        or not all(isinstance(item, str) for item in frames)
    ):
        raise ValueError("incomplete gRPC response envelope")
    if eof:
        if not 0 <= code <= 16 or ok != (code == 0):
            raise ValueError("invalid terminal gRPC status")
        if code:
            raise _HostBrokerRpcError(
                _status_code_from_int(code),
                str(reply.get("status_message", "")),
                tuple((str(k), str(v)) for k, v in reply.get("trailing_metadata", [])),
            )
    elif ok or code != -1 or not frames:
        raise ValueError("invalid nonterminal gRPC response")
    return eof, [base64.b64decode(frame, validate=True) for frame in frames]


class _HostBrokerCallable:
    def __init__(
        self,
        target: str,
        method: str,
        use_tls: bool,
        request_serializer: Any,
        response_deserializer: Any,
        secret_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self._target = target
        self._method = method
        self._use_tls = use_tls
        self._req_ser = request_serializer
        self._resp_deser = response_deserializer
        self._secret_headers = list(secret_headers or [])

    def _payload(self, request: Any) -> bytes:
        raw = self._req_ser(request) if self._req_ser is not None else request
        if not isinstance(raw, (bytes, memoryview, bytearray)):
            raise TypeError("gRPC request serializer must return bytes")
        return bytes(raw)

    def _exchange(
        self,
        request: Any,
        timeout: float | None,
        metadata: Any,
        *,
        stream_input: bool,
        stream_output: bool,
    ) -> Generator[bytes]:
        # The Wasm guest is single threaded. Pump responses between sends,
        # yielding before advancing a request generator that depends on them.
        # A bounded poll also lets a peer wait for several inputs or END_STREAM.
        start = time.monotonic()
        handle, timeout_ms = _open_broker_stream(
            self._target, self._method, self._use_tls, metadata, self._secret_headers, timeout
        )
        deadline = start + timeout_ms / 1000

        def remaining_ms() -> int:
            left = deadline - time.monotonic()
            if left <= 0:
                raise _HostBrokerRpcError(_status_code_from_int(4), "gRPC deadline exceeded")
            return max(1, int(left * 1000))

        try:
            if not stream_input:
                _host.stream_send(handle, self._payload(request), True)
            else:
                requests = iter(request)
                for item in requests:
                    remaining_ms()
                    _host.stream_send(handle, self._payload(item), False)
                    if stream_output:
                        try:
                            raw = _host.stream_read(handle, min(remaining_ms(), 50))
                        except TimeoutError:
                            continue
                        eof, frames = _decode_reply(raw)
                        yield from frames
                        if eof:
                            return
                _host.stream_half_close(handle)

            while True:
                try:
                    raw = _host.stream_read(handle, remaining_ms())
                except TimeoutError as exc:
                    raise _HostBrokerRpcError(
                        _status_code_from_int(4), "gRPC deadline exceeded"
                    ) from exc
                eof, frames = _decode_reply(raw)
                yield from frames
                if eof:
                    return
        finally:
            _host.stream_close(handle)

    def _one(
        self, request: Any, timeout: float | None, metadata: Any, *, stream_input: bool
    ) -> Any:
        # Wait for the trailers before handing even a single response to caller code.
        response: bytes | None = None
        frames = self._exchange(
            request, timeout, metadata, stream_input=stream_input, stream_output=False
        )
        try:
            for frame in frames:
                if response is not None:
                    raise ValueError("unary gRPC call returned multiple messages")
                response = frame
        finally:
            frames.close()
        if response is None:
            raise ValueError("unary gRPC call returned no message")
        return self._resp_deser(response) if self._resp_deser is not None else response

    def _many(
        self, request: Any, timeout: float | None, metadata: Any, *, stream_input: bool
    ) -> Iterator[Any]:
        frames = self._exchange(
            request, timeout, metadata, stream_input=stream_input, stream_output=True
        )
        try:
            for frame in frames:
                yield self._resp_deser(frame) if self._resp_deser is not None else frame
        finally:
            frames.close()


class _HostBrokerUnaryCallable(_HostBrokerCallable):
    def __call__(
        self,
        request: Any,
        timeout: float | None = None,
        metadata: Any = None,
        credentials: Any = None,
        wait_for_ready: bool | None = None,
        compression: Any = None,
    ) -> Any:
        del credentials, wait_for_ready, compression
        return self._one(request, timeout, metadata, stream_input=False)


class _HostBrokerUnaryStreamCallable(_HostBrokerCallable):
    def __call__(
        self,
        request: Any,
        timeout: float | None = None,
        metadata: Any = None,
        credentials: Any = None,
        wait_for_ready: bool | None = None,
        compression: Any = None,
    ) -> Iterator[Any]:
        del credentials, wait_for_ready, compression
        return self._many(request, timeout, metadata, stream_input=False)


class _HostBrokerStreamUnaryCallable(_HostBrokerCallable):
    def __call__(
        self,
        request_iterator: Iterable[Any],
        timeout: float | None = None,
        metadata: Any = None,
        credentials: Any = None,
        wait_for_ready: bool | None = None,
        compression: Any = None,
    ) -> Any:
        del credentials, wait_for_ready, compression
        return self._one(request_iterator, timeout, metadata, stream_input=True)


class _HostBrokerStreamStreamCallable(_HostBrokerCallable):
    def __call__(
        self,
        request_iterator: Iterable[Any],
        timeout: float | None = None,
        metadata: Any = None,
        credentials: Any = None,
        wait_for_ready: bool | None = None,
        compression: Any = None,
    ) -> Iterator[Any]:
        del credentials, wait_for_ready, compression
        return self._many(request_iterator, timeout, metadata, stream_input=True)


class HostBrokerChannel:
    """grpc.Channel-compatible client backed by Parru HostGrpcBroker."""

    parru_backend = "host_broker"

    def __init__(self, target: str, *, use_tls: bool, options: Any = None) -> None:
        pol = get_policy()
        if not pol.get("allows_host_broker", False):
            raise PermissionError("HostBroker channel denied by session policy")
        self._target = target
        self._use_tls = use_tls
        self._options = options
        self._closed = False

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        _registered_method: bool = False,
    ) -> _HostBrokerUnaryCallable:
        del _registered_method
        return _HostBrokerUnaryCallable(
            self._target, method, self._use_tls, request_serializer, response_deserializer
        )

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        _registered_method: bool = False,
    ) -> _HostBrokerUnaryStreamCallable:
        del _registered_method
        return _HostBrokerUnaryStreamCallable(
            self._target, method, self._use_tls, request_serializer, response_deserializer
        )

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        _registered_method: bool = False,
    ) -> _HostBrokerStreamUnaryCallable:
        del _registered_method
        return _HostBrokerStreamUnaryCallable(
            self._target, method, self._use_tls, request_serializer, response_deserializer
        )

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        _registered_method: bool = False,
    ) -> _HostBrokerStreamStreamCallable:
        del _registered_method
        return _HostBrokerStreamStreamCallable(
            self._target, method, self._use_tls, request_serializer, response_deserializer
        )

    def subscribe(self, callback: Any, try_to_connect: bool = False) -> None:
        del callback, try_to_connect

    def unsubscribe(self, callback: Any) -> None:
        del callback

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Cooperative single-threaded GuestGrpcCore (`cygrpc` + BoringSSL + L4 EE)
# ---------------------------------------------------------------------------


def _status_code_from_cygrpc(cy_code: int) -> Any:
    import grpc

    for sc in grpc.StatusCode:
        if sc.value[0] == cy_code:
            return sc
    return grpc.StatusCode.UNKNOWN


class _GuestCoreServicerContext:
    def __init__(self, invocation_metadata: tuple[tuple[str, str], ...]) -> None:
        self._inv_meta = invocation_metadata
        self._code = 0
        self._details = ""
        self._trailing: list[tuple[str, str]] = []
        self._initial: list[tuple[str, str]] = []

    def invocation_metadata(self) -> tuple[tuple[str, str], ...]:
        return self._inv_meta

    def set_code(self, code: Any) -> None:
        self._code = int(code.value[0] if hasattr(code, "value") else code)

    def set_details(self, details: str) -> None:
        self._details = str(details)

    def set_trailing_metadata(self, md: Any) -> None:
        self._trailing = [(str(k), str(v)) for k, v in md]

    def send_initial_metadata(self, md: Any) -> None:
        self._initial = [(str(k), str(v)) for k, v in md]

    def abort(self, code: Any, details: str) -> None:
        self.set_code(code)
        self.set_details(details)
        raise _HostBrokerRpcError(code, details, tuple(self._trailing))


class _GuestHandlerCallDetails:
    def __init__(self, method: str, invocation_metadata: tuple[tuple[str, str], ...]) -> None:
        self.method = method
        self.invocation_metadata = invocation_metadata


class GuestCoreServer:
    """Single-threaded cooperative grpc.Server backed by real `cygrpc.Server`."""

    parru_backend = "guest_grpc_core"

    def __init__(
        self,
        handlers: Iterable[Any] | None = None,
        options: Any = None,
        xds: bool = False,
    ) -> None:
        from grpc._cython import cygrpc

        self._cygrpc = cygrpc
        self._handlers = list(handlers or [])
        self._cq = cygrpc.CompletionQueue(shutdown_cq=False)
        self._server = cygrpc.Server(options or (), bool(xds))
        self._server.register_completion_queue(self._cq)
        self._started = False
        self._stopped = False
        self._pending_calls: dict[int, dict[str, Any]] = {}
        self._next_tag = 1
        _GUEST_SERVERS.append(self)

    def add_generic_rpc_handlers(self, generic_rpc_handlers: Iterable[Any]) -> None:
        self._handlers.extend(generic_rpc_handlers)

    def add_insecure_port(self, address: str | bytes) -> int:
        addr_b = address.encode("utf-8") if isinstance(address, str) else address
        return int(self._server.add_http2_port(addr_b, None))

    def add_secure_port(self, address: str | bytes, server_credentials: Any) -> int:
        addr_b = address.encode("utf-8") if isinstance(address, str) else address
        cy_creds = getattr(server_credentials, "_credentials", server_credentials)
        return int(self._server.add_http2_port(addr_b, cy_creds))

    def _post_request_call(self) -> None:
        if self._started and not self._stopped:
            tag = ("req", self._next_tag)
            self._next_tag += 1
            self._server.request_call(self._cq, self._cq, tag)

    def start(self) -> None:
        if self._started:
            return
        self._server.start(backup_queue=False)
        self._started = True
        self._post_request_call()
        _host.pump_once()

    def _find_handler(self, method: str, inv_meta: tuple[tuple[str, str], ...]) -> Any:
        details = _GuestHandlerCallDetails(method, inv_meta)
        for h in self._handlers:
            rpc_handler = h.service(details)
            if rpc_handler is not None:
                return rpc_handler
        return None

    def poll_once(self) -> int:
        if not self._started or self._stopped:
            return 0
        cy = self._cygrpc
        handled = 0
        _host.pump_once()
        for _ in range(16):
            ev = self._cq.poll(deadline=time.time())
            if ev.completion_type == cy.CompletionType.queue_timeout:
                break
            if ev.completion_type == cy.CompletionType.queue_shutdown:
                self._stopped = True
                break
            handled += 1
            tag = ev.tag
            if isinstance(tag, tuple) and tag[0] == "req":
                if not ev.success:
                    continue
                self._post_request_call()
                method_raw = ev.call_details.method
                method = (
                    method_raw.decode("utf-8") if isinstance(method_raw, bytes) else str(method_raw)
                )
                inv_meta = tuple(
                    (
                        m.key.decode("utf-8") if isinstance(m.key, bytes) else str(m.key),
                        m.value.decode("utf-8") if isinstance(m.value, bytes) else str(m.value),
                    )
                    for m in (ev.invocation_metadata or ())
                )
                handler = self._find_handler(method, inv_meta)
                if handler is None:
                    ops = (
                        cy.SendInitialMetadataOperation((), 0),
                        cy.SendStatusFromServerOperation(
                            (),
                            cy.StatusCode.unimplemented,
                            f"method not found: {method}".encode(),
                            0,
                        ),
                    )
                    ev.call.start_server_batch(ops, ("done", 0))
                    continue
                if handler.unary_unary is not None:
                    cid = self._next_tag
                    self._next_tag += 1
                    self._pending_calls[cid] = {
                        "call": ev.call,
                        "handler": handler,
                        "inv_meta": inv_meta,
                    }
                    ev.call.start_server_batch(
                        (cy.ReceiveMessageOperation(0),),
                        ("recv", cid),
                    )
                else:
                    ops = (
                        cy.SendInitialMetadataOperation((), 0),
                        cy.SendStatusFromServerOperation(
                            (),
                            cy.StatusCode.unimplemented,
                            b"only unary_unary enabled in cooperative server",
                            0,
                        ),
                    )
                    ev.call.start_server_batch(ops, ("done", 0))
            elif isinstance(tag, tuple) and tag[0] == "recv":
                cid = tag[1]
                st = self._pending_calls.pop(cid, None)
                if st is None:
                    continue
                call = st["call"]
                handler = st["handler"]
                raw_msg = ev.batch_operations[0].message() or b""
                req_obj = (
                    handler.request_deserializer(raw_msg)
                    if handler.request_deserializer is not None
                    else raw_msg
                )
                ctx = _GuestCoreServicerContext(st["inv_meta"])
                try:
                    resp_obj = handler.unary_unary(req_obj, ctx)
                    resp_bytes = (
                        handler.response_serializer(resp_obj)
                        if handler.response_serializer is not None
                        else bytes(resp_obj)
                    )
                    ops = (
                        cy.SendInitialMetadataOperation(
                            tuple((k, v.encode("utf-8")) for k, v in ctx._initial), 0
                        ),
                        cy.SendMessageOperation(resp_bytes, 0),
                        cy.SendStatusFromServerOperation(
                            tuple((k, v.encode("utf-8")) for k, v in ctx._trailing),
                            cy.StatusCode(ctx._code),
                            ctx._details.encode("utf-8"),
                            0,
                        ),
                    )
                except _HostBrokerRpcError as exc:
                    ops = (
                        cy.SendInitialMetadataOperation((), 0),
                        cy.SendStatusFromServerOperation(
                            tuple((k, v.encode("utf-8")) for k, v in ctx._trailing),
                            cy.StatusCode(ctx._code),
                            str(exc.details()).encode("utf-8"),
                            0,
                        ),
                    )
                except Exception as exc:
                    ops = (
                        cy.SendInitialMetadataOperation((), 0),
                        cy.SendStatusFromServerOperation(
                            (),
                            cy.StatusCode.internal,
                            str(exc).encode("utf-8"),
                            0,
                        ),
                    )
                call.start_server_batch(ops, ("done", cid))
        return handled

    def stop(self, grace: float | None = None) -> None:
        del grace
        if self._stopped:
            return
        self._stopped = True
        try:
            self._server.shutdown(self._cq, ("shutdown", 0))
            for _ in range(8):
                _host.pump_once()
                ev = self._cq.poll(deadline=time.time() + 0.01)
                if (
                    ev.completion_type != self._cygrpc.CompletionType.queue_timeout
                    and isinstance(ev.tag, tuple)
                    and ev.tag[0] == "shutdown"
                ):
                    break
        finally:
            self._cq.shutdown()
            if self in _GUEST_SERVERS:
                _GUEST_SERVERS.remove(self)

    def wait_for_termination(self, timeout: float | None = None) -> bool:
        end = time.time() + (timeout if timeout is not None else 0.05)
        while not self._stopped and time.time() < end:
            self.poll_once()
        return self._stopped


class _GuestCoreUnaryCallable:
    def __init__(
        self,
        channel: GuestCoreChannel,
        method: str | bytes,
        request_serializer: Any,
        response_deserializer: Any,
    ) -> None:
        self._channel = channel
        self._method = method
        self._req_ser = request_serializer
        self._resp_deser = response_deserializer

    def __call__(
        self,
        request: Any,
        timeout: float | None = None,
        metadata: Any = None,
        credentials: Any = None,
        wait_for_ready: bool | None = None,
        compression: Any = None,
    ) -> Any:
        del credentials, wait_for_ready, compression
        cy = self._channel._cygrpc
        payload = self._req_ser(request) if self._req_ser is not None else bytes(request)
        deadline = time.time() + (timeout if timeout is not None else 10.0)
        method_b = self._method.encode("utf-8") if isinstance(self._method, str) else self._method
        md = tuple(
            (str(k), str(v).encode("utf-8") if not isinstance(v, bytes) else v)
            for k, v in (metadata or ())
        )
        ops = (
            cy.SendInitialMetadataOperation(md, 0),
            cy.SendMessageOperation(payload, 0),
            cy.SendCloseFromClientOperation(0),
            cy.ReceiveInitialMetadataOperation(0),
            cy.ReceiveMessageOperation(0),
            cy.ReceiveStatusOnClientOperation(0),
        )
        call = self._channel._cy_channel.segregated_call(
            0, method_b, None, deadline, md, None, ((ops, ("unary", 0)),)
        )
        _host.pump_once()
        _pump_guest_servers()
        ev = call.next_event()
        status_op = ev.batch_operations[5]
        msg_op = ev.batch_operations[4]
        code_int = int(status_op.code())
        if code_int != 0:
            details = status_op.details()
            if isinstance(details, bytes):
                details = details.decode("utf-8", errors="replace")
            raise _HostBrokerRpcError(_status_code_from_cygrpc(code_int), str(details))
        raw = msg_op.message() or b""
        return self._resp_deser(raw) if self._resp_deser is not None else raw


class GuestCoreChannel:
    """Cooperative grpc.Channel backed by real `cygrpc.Channel` + BoringSSL + L4 EventEngine."""

    parru_backend = "guest_grpc_core"

    def __init__(
        self,
        target: str | bytes,
        *,
        use_tls: bool,
        credentials: Any = None,
        options: Any = None,
        compression: Any = None,
    ) -> None:
        del compression
        target_str = target.decode("utf-8") if isinstance(target, bytes) else target
        _host.guest_authorize(target_str, use_tls)
        from grpc._cython import cygrpc

        self._cygrpc = cygrpc
        self._target = target
        target_b = target.encode("utf-8") if isinstance(target, str) else target
        cy_creds = getattr(credentials, "_credentials", credentials) if use_tls else None
        self._cy_channel = cygrpc.Channel(target_b, options or (), cy_creds)

    def unary_unary(
        self,
        method: str | bytes,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        _registered_method: bool = False,
    ) -> _GuestCoreUnaryCallable:
        del _registered_method
        return _GuestCoreUnaryCallable(self, method, request_serializer, response_deserializer)

    def subscribe(self, callback: Any, try_to_connect: bool = False) -> None:
        del callback, try_to_connect

    def unsubscribe(self, callback: Any) -> None:
        del callback

    def close(self) -> None:
        self._cy_channel.close(self._cygrpc.StatusCode.cancelled, "channel closed")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def create_guest_channel(
    target: str | bytes,
    *,
    use_tls: bool,
    credentials: Any = None,
    options: Any = None,
    compression: Any = None,
) -> GuestCoreChannel:
    return GuestCoreChannel(
        target,
        use_tls=use_tls,
        credentials=credentials,
        options=options,
        compression=compression,
    )


def create_guest_server(
    thread_pool: Any,
    handlers: Iterable[Any] | None = None,
    interceptors: Any = None,
    options: Any = None,
    maximum_concurrent_rpcs: int | None = None,
    compression: Any = None,
    xds: bool = False,
) -> GuestCoreServer:
    del thread_pool, interceptors, maximum_concurrent_rpcs, compression
    return GuestCoreServer(handlers=handlers, options=options, xds=xds)
