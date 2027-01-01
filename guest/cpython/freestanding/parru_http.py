"""Zero-POSIX host-brokered HTTP/TLS and cooperative asyncio bridge for Parru wasm64.

Installed automatically inside `parru-cpython-dyn.wasm` during boot.
- Zero POSIX sockets, zero `select`, zero `socketpair` (D9 preserved).
- Routes `urllib.request`, `httpx2`, and `httpx` through `_parru_l4.http_*`,
  where host `rustls` enforces `NetworkTlsPolicy` and capability-sentinel
  Codex OAuth substitution.
- Installs a cooperative single-threaded `asyncio` event loop so `asyncio.run()`
  and `anyio` work without POSIX self-pipes.
"""

import asyncio
import asyncio.events as _aio_events
import contextlib
import heapq
import http.client
import io
import sys
import time
import urllib.error
import urllib.request
import urllib.response
from typing import Any

import _parru_l4 as _l4

_DEFAULT_TIMEOUT_MS = 180_000
_DEFAULT_READ_CHUNK = 65_536
_INSTALLED = False
_PATCHED_HTTPX: set[str] = set()
_FINDING_HTTPX: set[str] = set()


def _timeout_to_ms(timeout: Any, default_ms: int = _DEFAULT_TIMEOUT_MS) -> int:
    if timeout is None:
        return default_ms
    if isinstance(timeout, dict):
        # httpx extensions["timeout"] = {"connect": ..., "read": ..., "write": ..., "pool": ...}
        cand = timeout.get("read")
        if cand is None:
            cand = timeout.get("connect")
        if cand is None:
            return default_ms
        timeout = cand
    try:
        secs = float(timeout)
    except TypeError, ValueError:
        return default_ms
    if secs <= 0 or secs != secs:  # non-positive or NaN
        return default_ms
    return max(1, min(int(secs * 1000.0), 600_000))


def _build_http_message(
    headers: list[list[str]] | list[tuple[str, str]],
) -> http.client.HTTPMessage:
    msg = http.client.HTTPMessage()
    for pair in headers:
        if len(pair) == 2:
            msg.add_header(str(pair[0]), str(pair[1]))
    return msg


def _native_open(method, url, headers, body, timeout_ms, cap):
    return _l4.http_stream_open(method, url, headers, body, int(timeout_ms), int(cap))


def _safe_close_handle(handle):
    if handle is not None:
        _l4.http_stream_close(handle)


class _L4RawStream(io.RawIOBase):
    """Native canonical stream<u8> reader."""

    def __init__(self, handle: Any, timeout_ms: int, eof: bool = False) -> None:
        super().__init__()
        self._handle: Any | None = None if eof else handle
        self._timeout_ms = int(timeout_ms)
        self._eof = bool(eof)
        self._buf = bytearray()

    def readable(self) -> bool:
        return True

    def _fill(self, max_bytes: int = _DEFAULT_READ_CHUNK) -> None:
        if self._eof or self._handle is None:
            return
        try:
            chunk, eof = _l4.http_stream_read(self._handle, max_bytes)
        except BaseException:
            self.close()
            raise
        if chunk:
            self._buf.extend(chunk)
        if eof:
            self._eof = True
            h = self._handle
            self._handle = None
            _safe_close_handle(h)

    def read(self, size: int = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed stream")
        if size is None or size < 0:
            while not self._eof:
                self._fill(_DEFAULT_READ_CHUNK)
            out = bytes(self._buf)
            self._buf.clear()
            return out
        if size == 0:
            return b""
        if not self._buf and not self._eof:
            self._fill(max(size, 4096))
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def readinto(self, b: Any) -> int:
        mv = memoryview(b).cast("B")
        data = self.read(len(mv))
        n = len(data)
        mv[:n] = data
        return n

    def close(self) -> None:
        if not self.closed:
            h = self._handle
            self._handle = None
            self._eof = True
            _safe_close_handle(h)
            super().close()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()


def _collect_urllib_body(data: Any) -> bytes:
    if data is None:
        return b""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    if hasattr(data, "read"):
        raw = data.read()
        return raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    chunks = [item.encode("utf-8") if isinstance(item, str) else bytes(item) for item in data]
    return b"".join(chunks)


class _L4BaseHTTPHandler(urllib.request.BaseHandler):
    def _do_l4_open(self, req: urllib.request.Request) -> Any:
        url = req.full_url
        method = req.get_method().upper()
        headers: list[tuple[str, str]] = []
        seen_lower: set[str] = set()
        for k, v in req.header_items():
            headers.append((str(k), str(v)))
            seen_lower.add(str(k).lower())
        if "user-agent" not in seen_lower:
            ua = f"Python-urllib/{sys.version_info.major}.{sys.version_info.minor}"
            headers.append(("User-Agent", ua))
        body = _collect_urllib_body(req.data)
        timeout_ms = _timeout_to_ms(getattr(req, "timeout", None))
        try:
            status, reason, headers, handle = _native_open(
                method,
                url,
                headers,
                body,
                timeout_ms,
                getattr(req, "max_response_bytes", 33554432),
            )
        except PermissionError as exc:
            raise urllib.error.URLError(exc) from exc
        except TimeoutError as exc:
            raise urllib.error.URLError(exc) from exc
        except OSError as exc:
            raise urllib.error.URLError(exc) from exc

        resp_headers = _build_http_message(headers)
        raw_stream = _L4RawStream(handle, timeout_ms)
        fp = io.BufferedReader(raw_stream)
        add_resp: Any = urllib.response.addinfourl(fp, resp_headers, url, code=status)
        add_resp.msg = reason
        add_resp.reason = reason
        if status >= 400 or status in (301, 302, 303, 307, 308):
            return self.parent.error("http", req, add_resp, status, reason, resp_headers)
        return add_resp


class _L4HTTPHandler(_L4BaseHTTPHandler):
    http_open = _L4BaseHTTPHandler._do_l4_open


class _L4HTTPSHandler(_L4BaseHTTPHandler):
    https_open = _L4BaseHTTPHandler._do_l4_open


def install_urllib_hooks() -> None:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPRedirectHandler())
    opener.add_handler(urllib.request.FileHandler())
    opener.add_handler(urllib.request.DataHandler())
    opener.add_handler(_L4HTTPHandler())
    opener.add_handler(_L4HTTPSHandler())
    urllib.request.install_opener(opener)


# --- httpx2 / httpx streaming transport integration ---


def _map_httpx_exc(mod: Any, exc: BaseException, request: Any) -> BaseException:
    msg = str(exc)
    if isinstance(exc, TimeoutError):
        return mod.ReadTimeout(msg, request=request)
    if isinstance(exc, PermissionError):
        return mod.ConnectError(msg, request=request)
    return mod.ConnectError(msg, request=request)


def _extract_httpx_headers(request: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in request.headers.raw:
        ks = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
        vs = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
        out.append((ks, vs))
    return out


def _open_httpx_l4(
    mod: Any, request: Any, body: bytes
) -> tuple[Any, int, str, list[tuple[bytes, bytes]], bool, int]:
    timeout_ext = request.extensions.get("timeout") if hasattr(request, "extensions") else None
    timeout_ms = _timeout_to_ms(timeout_ext)
    try:
        status, reason, headers, handle = _native_open(
            str(request.method).upper(),
            str(request.url),
            _extract_httpx_headers(request),
            body,
            timeout_ms,
            request.extensions.get("max_response_bytes", 33554432),
        )
    except BaseException as exc:
        if isinstance(exc, (PermissionError, TimeoutError, OSError)):
            raise _map_httpx_exc(mod, exc, request) from exc
        raise
    raw_headers = [(k.encode("ascii"), v.encode("latin-1")) for k, v in headers]
    eof = False
    return handle, status, reason, raw_headers, eof, timeout_ms


def _patch_httpx_module(mod: Any) -> None:
    mod_name = getattr(mod, "__name__", "")
    if not mod_name or mod_name in _PATCHED_HTTPX:
        return
    if not hasattr(mod, "HTTPTransport") or not hasattr(mod, "AsyncHTTPTransport"):
        return
    _PATCHED_HTTPX.add(mod_name)

    sync_base = mod.SyncByteStream
    async_base = mod.AsyncByteStream

    class _L4SyncByteStream(sync_base):  # type: ignore[misc, valid-type]
        def __init__(self, handle: Any, timeout_ms: int, eof: bool, request: Any) -> None:
            self._handle: Any | None = None if eof else handle
            self._timeout_ms = int(timeout_ms)
            self._eof = bool(eof)
            self._request = request

        def __iter__(self):
            while not self._eof and self._handle is not None:
                try:
                    chunk, eof = _l4.http_stream_read(self._handle, _DEFAULT_READ_CHUNK)
                except TimeoutError as exc:
                    self.close()
                    raise mod.ReadTimeout(str(exc), request=self._request) from exc
                except OSError as exc:
                    self.close()
                    raise mod.ReadError(str(exc), request=self._request) from exc
                if chunk:
                    yield chunk
                if eof:
                    self.close()
                    break

        def close(self) -> None:
            h = self._handle
            self._handle = None
            self._eof = True
            _safe_close_handle(h)

    class _L4AsyncByteStream(async_base):  # type: ignore[misc, valid-type]
        def __init__(self, handle: Any, timeout_ms: int, eof: bool, request: Any) -> None:
            self._handle: Any | None = None if eof else handle
            self._timeout_ms = int(timeout_ms)
            self._eof = bool(eof)
            self._request = request

        async def __aiter__(self):
            while not self._eof and self._handle is not None:
                try:
                    chunk, eof = _l4.http_stream_read(self._handle, _DEFAULT_READ_CHUNK)
                except TimeoutError as exc:
                    await self.aclose()
                    raise mod.ReadTimeout(str(exc), request=self._request) from exc
                except OSError as exc:
                    await self.aclose()
                    raise mod.ReadError(str(exc), request=self._request) from exc
                if chunk:
                    yield chunk
                if eof:
                    await self.aclose()
                    break
                await asyncio.sleep(0)

        async def aclose(self) -> None:
            h = self._handle
            self._handle = None
            self._eof = True
            _safe_close_handle(h)

    def _sync_init(self: Any, *_args: Any, **_kwargs: Any) -> None:
        self._pool = None
        self._parru_l4 = True

    def _sync_handle_request(self: Any, request: Any) -> Any:
        chunks = [bytes(chunk) for chunk in request.stream if chunk]
        handle, status, reason, raw_headers, eof, timeout_ms = _open_httpx_l4(
            mod, request, b"".join(chunks)
        )
        return mod.Response(
            status_code=status,
            headers=raw_headers,
            stream=_L4SyncByteStream(handle, timeout_ms, eof, request),
            extensions={
                "http_version": b"HTTP/1.1",
                "reason_phrase": reason.encode("latin-1", "replace"),
            },
            request=request,
        )

    def _sync_enter(self: Any) -> Any:
        return self

    def _sync_exit(self: Any, *_exc: Any) -> None:
        self.close()

    def _sync_close(self: Any) -> None:
        return None

    def _async_init(self: Any, *_args: Any, **_kwargs: Any) -> None:
        self._pool = None
        self._parru_l4 = True

    async def _async_handle_request(self: Any, request: Any) -> Any:
        chunks = [bytes(chunk) async for chunk in request.stream if chunk]
        handle, status, reason, raw_headers, eof, timeout_ms = _open_httpx_l4(
            mod, request, b"".join(chunks)
        )
        return mod.Response(
            status_code=status,
            headers=raw_headers,
            stream=_L4AsyncByteStream(handle, timeout_ms, eof, request),
            extensions={
                "http_version": b"HTTP/1.1",
                "reason_phrase": reason.encode("latin-1", "replace"),
            },
            request=request,
        )

    async def _async_aenter(self: Any) -> Any:
        return self

    async def _async_aexit(self: Any, *_exc: Any) -> None:
        await self.aclose()

    async def _async_aclose(self: Any) -> None:
        return None

    mod.HTTPTransport.__init__ = _sync_init
    mod.HTTPTransport.__enter__ = _sync_enter
    mod.HTTPTransport.__exit__ = _sync_exit
    mod.HTTPTransport.handle_request = _sync_handle_request
    mod.HTTPTransport.close = _sync_close
    mod.AsyncHTTPTransport.__init__ = _async_init
    mod.AsyncHTTPTransport.__aenter__ = _async_aenter
    mod.AsyncHTTPTransport.__aexit__ = _async_aexit
    mod.AsyncHTTPTransport.handle_async_request = _async_handle_request
    mod.AsyncHTTPTransport.aclose = _async_aclose


class _ParruHttpxLoader:
    def __init__(self, inner_loader: Any) -> None:
        self._inner = inner_loader

    def create_module(self, spec: Any) -> Any:
        if hasattr(self._inner, "create_module"):
            return self._inner.create_module(spec)
        return None

    def exec_module(self, module: Any) -> None:
        self._inner.exec_module(module)
        _patch_httpx_module(module)


class _ParruHttpxFinder:
    def find_spec(self, fullname: str, path: Any, target: Any = None) -> Any:
        if fullname not in ("httpx2", "httpx") or fullname in _FINDING_HTTPX:
            return None
        _FINDING_HTTPX.add(fullname)
        try:
            for finder in sys.meta_path:
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(fullname, path, target)
                if spec is not None and spec.loader is not None:
                    spec.loader = _ParruHttpxLoader(spec.loader)
                    return spec
            return None
        finally:
            _FINDING_HTTPX.discard(fullname)


def install_httpx_hooks() -> None:
    for name in ("httpx2", "httpx"):
        mod = sys.modules.get(name)
        if mod is not None:
            _patch_httpx_module(mod)
    if not any(isinstance(f, _ParruHttpxFinder) for f in sys.meta_path):
        sys.meta_path.insert(0, _ParruHttpxFinder())


# --- Zero-POSIX cooperative asyncio event loop ---


class _ParruEventLoop(asyncio.BaseEventLoop):
    """Single-threaded cooperative asyncio loop requiring zero POSIX sockets."""

    def __init__(self) -> None:
        super().__init__()

    def _make_socket_transport(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX sockets disabled in Parru wasm64 sandbox")

    def _make_ssl_transport(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX sockets disabled in Parru wasm64 sandbox")

    def _make_datagram_transport(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX sockets disabled in Parru wasm64 sandbox")

    def _make_read_pipe_transport(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX pipes disabled in Parru wasm64 sandbox")

    def _make_write_pipe_transport(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX pipes disabled in Parru wasm64 sandbox")

    def _write_to_self(self) -> None:
        return None

    def _process_events(self, event_list: Any) -> None:
        return None

    def add_reader(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX select/readers disabled in Parru wasm64 sandbox")

    def remove_reader(self, *_args: Any) -> bool:
        return False

    def add_writer(self, *_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("D9: POSIX select/writers disabled in Parru wasm64 sandbox")

    def remove_writer(self, *_args: Any) -> bool:
        return False

    def _run_once(self) -> None:
        sched_count = len(self._scheduled)
        while sched_count > 0 and self._scheduled[0]._cancelled:
            handle = heapq.heappop(self._scheduled)
            handle._scheduled = False
            sched_count -= 1

        timeout: float | None = None
        if self._ready or self._stopping:
            timeout = 0.0
        elif self._scheduled:
            timeout = self._scheduled[0]._when - self.time()

        if timeout is not None and timeout > 0.0:
            time.sleep(min(timeout, 0.05))
        elif timeout is None and not self._stopping:
            # No ready tasks and no timers scheduled; yield briefly.
            time.sleep(0.001)

        self._process_events([])

        end_time = self.time() + self._clock_resolution
        while self._scheduled:
            handle = self._scheduled[0]
            if handle._when >= end_time:
                break
            handle = heapq.heappop(self._scheduled)
            handle._scheduled = False
            self._ready.append(handle)

        ntodo = len(self._ready)
        for _ in range(ntodo):
            handle = self._ready.popleft()
            if handle._cancelled:
                continue
            handle._run()

    def run_in_executor(self, executor: Any, func: Any, *args: Any) -> Any:
        if executor is not None:
            return super().run_in_executor(executor, func, *args)
        fut = self.create_future()
        try:
            result = func(*args)
        except BaseException as exc:
            fut.set_exception(exc)
        else:
            fut.set_result(result)
        return fut

    async def shutdown_default_executor(self, *_args: Any, **_kwargs: Any) -> None:
        self._executor_shutdown_called = True
        self._default_executor = None

    def close(self) -> None:
        if self.is_closed():
            return
        super().close()


class _ParruEventLoopPolicy(_aio_events._BaseDefaultEventLoopPolicy):
    _loop_factory = _ParruEventLoop


def install_asyncio_hook() -> None:
    _aio_events._set_event_loop_policy(_ParruEventLoopPolicy())


def install_hooks() -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    install_asyncio_hook()
    if hasattr(_l4, "http_stream_open"):
        install_urllib_hooks()
        install_httpx_hooks()
