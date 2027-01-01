"""In-process Wasm sessions, route policies and bounded WIT host callbacks."""

import asyncio
import inspect
import json
import keyword
import math
import threading
import time
from collections.abc import AsyncIterator, Callable, Generator, Mapping, Sequence
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from parru.session import EvalResponse, SandboxWarmSession


class HostCallbackError(RuntimeError):
    """Structured callback transport error preserving stable WIT callback codes."""

    __slots__ = ("code", "parru_callback_code")

    def __init__(
        self,
        code: Literal["denied", "invalid", "too-large", "cancelled", "busy", "failed"],
        message: str,
    ) -> None:
        if code not in ("denied", "invalid", "too-large", "cancelled", "busy", "failed"):
            raise ValueError(f"unsupported callback error code {code!r}")
        super().__init__(message)
        self.code = code
        self.parru_callback_code = code


@dataclass(frozen=True, slots=True)
class HttpHeaderSecretRule:
    """Reference a host credential. Only the placeholder is visible to guest code."""

    header_name: str
    secret_ref: str
    placeholder: str | None = None
    value_template: str = "{secret}"


@dataclass(frozen=True, slots=True)
class HttpRule:
    """One outbound route. Rust validates names, methods, paths, headers and byte caps."""

    hosts: Sequence[str]
    path_prefixes: Sequence[str] = ("/",)
    methods: Sequence[str] = ("GET",)
    inject_headers: Sequence[HttpHeaderSecretRule | Mapping[str, Any]] = ()
    max_response_bytes: int | None = None
    approval: Literal["auto", "prompt"] = "auto"
    name: str | None = None


type HttpRules = Sequence[HttpRule | Mapping[str, Any]]
type HttpApproval = Callable[[dict[str, Any]], bool]
type HostFunctions = Mapping[str, Callable[..., Any]]
type FilePolicy = Mapping[str, str] | Sequence[Mapping[str, str]]


def _http_rules_json(rules: HttpRules) -> str:
    return json.dumps([asdict(r) if isinstance(r, HttpRule) else dict(r) for r in rules])


def _fs_policy_json(policy: FilePolicy, default_mode: str) -> str:
    rules = (
        [{"pattern": k, "mode": v} for k, v in policy.items()]
        if isinstance(policy, Mapping)
        else [dict(r) for r in policy]
    )
    return json.dumps({"rules": rules, "default_mode": default_mode})


def _identifier(name: str) -> str:
    if type(name) is not str or not name.isidentifier() or keyword.iskeyword(name):
        raise ValueError(f"Expected a Python identifier, got {name!r}")
    return name


def _json_expr(value: Any) -> str:
    # Opaque data, never interpolated as Python statements or host-evaluated.
    raw = json.dumps(value, allow_nan=False, separators=(",", ":"))
    return f"__import__('json').loads({raw!r})"


def _variable_code(variables: Mapping[str, Any]) -> str:
    for key in variables:
        _identifier(key)
    return f"globals().update({_json_expr(dict(variables))})"


def _call_code(name: str, args: Sequence[Any], kwargs: Mapping[str, Any]) -> str:
    return f"{_identifier(name)}(*{_json_expr(args)}, **{_json_expr(dict(kwargs))})"


# Only this constant and validated identifiers enter the guest program. Host
# references and method lookup stay in the allowlist, outside guest memory.
_FROZEN_BRIDGE = """
def _parru_bind(name):
    import _parru_l4 as l4, json
    if hasattr(l4, 'host_callback_invoke'):
        raise RuntimeError('legacy callback transport denied')
    def invoke(*args, **kwargs):
        request = json.dumps([args, kwargs], allow_nan=False, separators=(',', ':')).encode()
        if len(request) > 1048576:
            raise ValueError('host function request exceeds 1 MiB')
        handle = l4.child_spawn(json.dumps(['__parru_host_fn__', name]), '/', '{}', '[]')
        try:
            l4.child_stdin_write(handle, request)
        finally:
            l4.child_stdin_close(handle)
        rc, out, _ = l4.child_wait(handle)
        if rc:
            raise RuntimeError('host function failed')
        return json.loads(out)
    return invoke
"""

# Native @0.3.0 Component guest bridge: uses exact Lane 3 C PyCapsule API
# (`host_callback_invoke`, `host_object_acquire`, `host_object_call_method`,
# `host_object_close`) and tracks active capsules atomically so rebinding closes
# replaced handles cleanly without leaking guest resource slots (`P-P0-01`, `P-P1-08`).
_GUEST_BRIDGE = """
def _parru_bind(names, resources, streams):
    import _parru_l4 as l4
    from builtins import dict, globals, list
    from parru.wit_codec import CALLBACK_MAX_BYTES, decode, encode
    from types import SimpleNamespace

    invoke = l4.host_callback_invoke
    call_method = l4.host_object_call_method
    close_object = getattr(l4, 'host_object_close', None)
    ns = globals()
    prev_handles = ns.get('_parru_host_handles')
    if type(prev_handles) is not dict:
        prev_handles = {}

    def bind(fn, name):
        def call(*args, **kwargs):
            data = encode([list(args), kwargs], max_bytes=CALLBACK_MAX_BYTES)
            return decode(fn(name, data), max_bytes=CALLBACK_MAX_BYTES)
        return call

    def bind_stream(name, dispatch=None, method=None):
        def call(*args, **kwargs):
            data = encode([list(args), kwargs], max_bytes=CALLBACK_MAX_BYTES)
            if dispatch is not None:
                # Only a live object may authorize its method's stream.
                # The second call sends the single-use ticket verbatim.
                data = dispatch(method, data)
            stream = l4.host_callback_invoke_stream(name, data)
            try:
                while True:
                    item, last = l4.host_callback_stream_read(stream)
                    if item is not None:
                        yield decode(item, max_bytes=CALLBACK_MAX_BYTES)
                    if last:
                        return
            finally:
                l4.host_callback_stream_close(stream)
        return call

    acquired = {}
    fresh = []
    bound = {n: bind(invoke, n) for n in names}
    bound.update({n: bind_stream(n) for n in streams if "." not in n})
    try:
        for res_name, methods in resources.items():
            # A binding's method grant is immutable for its lifetime. Reuse
            # it so an unrelated registration needs no spare object slots.
            handle = prev_handles.get(res_name)
            if handle is None:
                handle = l4.host_object_acquire(res_name)
                fresh.append(handle)
            acquired[res_name] = handle
            def make_dispatch(h):
                def dispatch(method, data):
                    return call_method(h, method, data)
                return dispatch
            dispatch_fn = make_dispatch(handle)
            members = {}
            for m in methods:
                target = res_name + "." + m
                if target in streams:
                    members[m] = bind_stream(target, dispatch_fn, m)
                else:
                    members[m] = bind(dispatch_fn, m)
            bound[res_name] = SimpleNamespace(**members)
    except BaseException:
        if callable(close_object):
            for h in fresh:
                try:
                    close_object(h)
                except BaseException:
                    pass
        raise

    ns['_parru_host_handles'] = acquired
    ns.update(bound)
    if callable(close_object):
        for old_name, old_h in prev_handles.items():
            if acquired.get(old_name) is old_h:
                continue
            try:
                close_object(old_h)
            except BaseException:
                pass
"""


def _binding_code(
    names: Sequence[str],
    resources: Mapping[str, Sequence[str]],
    *,
    wit: bool,
    streams: Sequence[str] = (),
) -> str:
    if wit:
        plain = tuple(_identifier(n) for n in names if "." not in n)
        allowed = {_identifier(n): tuple(map(_identifier, ms)) for n, ms in resources.items()}
        streaming = tuple(".".join(map(_identifier, n.split("."))) for n in streams)
        return (
            _GUEST_BRIDGE + f"_parru_bind({plain!r}, {allowed!r}, {streaming!r})\ndel _parru_bind"
        )
    if streams:
        raise TypeError("streaming callbacks require a Component guest")
    parts = [_FROZEN_BRIDGE]
    parts.extend(
        f"{_identifier(name)} = _parru_bind({name!r})" for name in names if "." not in name
    )
    for name, methods in resources.items():
        members = ", ".join(f"{_identifier(m)}=_parru_bind({name + '.' + m!r})" for m in methods)
        parts.append(f"{_identifier(name)} = __import__('types').SimpleNamespace({members})")
    parts.append("del _parru_bind")
    return "\n".join(parts)


class _SessionLock:
    """Allow nested session operations while rejecting callback re-entry."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._callback: ContextVar[bool] = ContextVar("parru_callback", default=False)
        self._callback_guard = threading.Lock()
        self._in_callback_depth = 0
        self._callback_tasks: dict[asyncio.Task[Any], int] = {}
        self.turn_loop: asyncio.AbstractEventLoop | None = None
        self.last_used_ns = time.monotonic_ns()

    def reserve_if_idle(self) -> bool:
        # A callback on this thread may already hold the reentrant lock.
        return not self._lock.locked() and self._lock.acquire(blocking=False)

    def release_reservation(self) -> None:
        self._lock.release()

    def _in_callback_any_context(self) -> bool:
        with self._callback_guard:
            return self._in_callback_depth > 0

    def _current_task(self) -> asyncio.Task[Any] | None:
        try:
            return asyncio.current_task()
        except RuntimeError:
            return None

    def in_callback_origin(self) -> bool:
        if self._callback.get():
            return True
        task = self._current_task()
        with self._callback_guard:
            return task is not None and task in self._callback_tasks

    def check(self) -> None:
        if self.in_callback_origin():
            raise RuntimeError("A host callback cannot re-enter its running session")

    def check_new_turn(self) -> None:
        # Only callback-originated turns are re-entry. Independent async tasks
        # may queue while a callback runs and must remain cancellable there.
        self.check()

    def _begin_callback(self) -> asyncio.Task[Any] | None:
        task = self._current_task()
        with self._callback_guard:
            self._in_callback_depth += 1
            if task is not None:
                self._callback_tasks[task] = self._callback_tasks.get(task, 0) + 1
        return task

    def _end_callback(self, task: asyncio.Task[Any] | None) -> None:
        with self._callback_guard:
            self._in_callback_depth -= 1
            if task is not None:
                remaining = self._callback_tasks[task] - 1
                if remaining:
                    self._callback_tasks[task] = remaining
                else:
                    del self._callback_tasks[task]

    def callback[T, **P](self, fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> T:
        self.check()
        token = self._callback.set(True)
        task = self._begin_callback()
        try:
            return fn(*args, **kwargs)
        finally:
            self._end_callback(task)
            self._callback.reset(token)

    async def finish[T](self, pending: Any, pack: Callable[[Any], T]) -> T:
        token = self._callback.set(True)
        task = self._begin_callback()
        try:
            # Iterator operations are factories. Only create their awaitables
            # once this task actually starts on the caller's event loop. A
            # queued read can be cancelled before this coroutine ever runs.
            awaitable = pending if inspect.isawaitable(pending) else pending()
            return pack(await awaitable)
        finally:
            self._end_callback(task)
            self._callback.reset(token)

    def __enter__(self) -> None:
        self.check()
        # Reject sync re-entry from an independently spawned thread while this
        # session is suspended inside a host callback (`P1-07`) rather than
        # blocking indefinitely on the outer turn's RLock.
        if self._in_callback_any_context():
            if not self._lock.acquire(blocking=False):
                raise RuntimeError("A host callback cannot re-enter its running session")
        else:
            self._lock.acquire()
        self.last_used_ns = time.monotonic_ns()

    def __exit__(self, *_: object) -> None:
        self._lock.release()

    @contextmanager
    def wait_for_turn(self, cancelled: threading.Event) -> Generator[None]:
        """Release a cancelled queued worker even when another turn runs indefinitely."""
        self.check()
        while not cancelled.is_set():
            if self._lock.acquire(timeout=0.02):
                try:
                    if cancelled.is_set():
                        raise asyncio.CancelledError
                    yield
                    return
                finally:
                    self._lock.release()
        raise asyncio.CancelledError


def _dispatch(lock: _SessionLock, functions: HostFunctions) -> Callable[[str, str], str]:
    def handle(name: str, request: str) -> str:
        args, kwargs = json.loads(request)
        if not isinstance(args, list) or not isinstance(kwargs, dict):
            raise ValueError("Expected positional and keyword arguments")
        result = lock.callback(functions[name], *args, **kwargs)
        return json.dumps(result, allow_nan=False, separators=(",", ":"))

    return handle


def _dispatch_wit(
    lock: _SessionLock,
    functions: HostFunctions,
    loop: asyncio.AbstractEventLoop | None = None,
    *,
    streaming: bool = False,
) -> Callable[[str, bytes], Any]:
    """Dispatch a bounded TWIT request to a unary handler or a stream producer."""
    from parru.wit_codec import (
        CALLBACK_MAX_BYTES,
        WitCodecError,
        decode,
        encode,
        unwrap_primitives,
    )

    def pack(value: Any) -> bytes:
        try:
            return encode(value, max_bytes=CALLBACK_MAX_BYTES, allow_resources=False)
        except WitCodecError as exc:
            raise HostCallbackError(
                "too-large" if exc.limit_exceeded else "invalid", str(exc)
            ) from None

    async def complete[T](
        pending: Any, target: asyncio.AbstractEventLoop | None, convert: Callable[[Any], T]
    ) -> T:
        try:
            if target is None or target is asyncio.get_running_loop():
                return await lock.finish(pending, convert)
            delivery = lock.finish(pending, convert)
            try:
                if not target.is_running():
                    raise HostCallbackError("busy", "inactive callback loop")
                future = asyncio.run_coroutine_threadsafe(delivery, target)
            except RuntimeError:
                delivery.close()
                if inspect.iscoroutine(pending):
                    pending.close()
                raise HostCallbackError("busy", "inactive callback loop") from None
            try:
                return await _wait_worker(asyncio.wrap_future(future))
            except asyncio.CancelledError:
                future.cancel()
                raise
        except HostCallbackError:
            raise
        except asyncio.CancelledError:
            raise
        except PermissionError:
            raise HostCallbackError("denied", "host callback denied") from None
        except Exception:
            raise HostCallbackError("failed", "host callback failed") from None

    async def frames(source: Any, target: asyncio.AbstractEventLoop | None) -> AsyncIterator[bytes]:
        """Advance async iterators on the turn loop and sync iterators off the loop."""

        def identity(value: Any) -> Any:
            return value

        if inspect.isawaitable(source):
            source = await complete(source, target, identity)
        sentinel = object()

        def encode_item(value: Any) -> bytes | None:
            return None if value is sentinel else pack(value)

        if hasattr(source, "__aiter__"):

            async def open_iterator() -> Any:
                return aiter(source)

            iterator = await complete(open_iterator, target, identity)
            # Both operations run on the iterator's loop. Cancelling the
            # cross-thread Future does not mean anext() has unwound yet.
            reading = asyncio.Lock()

            async def read_one() -> Any:
                async with reading:
                    return await anext(iterator, sentinel)

            async def close_iterator() -> None:
                async with reading:
                    await iterator.aclose()

            try:
                while (frame := await complete(read_one, target, encode_item)) is not None:
                    yield frame
            finally:
                if getattr(iterator, "aclose", None) is not None:
                    await complete(close_iterator, target, identity)
            return

        try:
            items = await asyncio.to_thread(lock.callback, iter, source)
        except TypeError:
            raise HostCallbackError("invalid", "expected an iterable callback result") from None

        def advance() -> bytes | None:
            return encode_item(next(items, sentinel))

        async def advance_once() -> bytes | None:
            job = asyncio.create_task(asyncio.to_thread(lock.callback, advance))
            try:
                return await _wait_worker(job)
            except asyncio.CancelledError:
                # A running sync iterator cannot be interrupted by cancelling
                # its Future. Let next() return before closing it.
                with suppress(Exception):
                    await _await_uninterruptible(job)
                raise

        try:
            while (frame := await advance_once()) is not None:
                yield frame
        finally:
            if (close := getattr(items, "close", None)) is not None:
                await asyncio.to_thread(lock.callback, close)

    def handle(name: str, request: bytes) -> Any:
        if type(name) is not str or not 1 <= len(name) <= 128 or not name.isascii():
            raise HostCallbackError("invalid", "invalid callback name")
        if name not in functions:
            raise HostCallbackError("denied", "host callback denied")
        if len(request) > CALLBACK_MAX_BYTES:
            raise HostCallbackError("too-large", "callback request exceeds 1 MiB")
        try:
            pair = decode(request, max_bytes=CALLBACK_MAX_BYTES, allow_resources=False)
        except WitCodecError as exc:
            raise HostCallbackError(
                "too-large" if exc.limit_exceeded else "invalid", "invalid callback envelope"
            ) from None
        if type(pair) is not list or len(pair) != 2:
            raise HostCallbackError("invalid", "invalid callback envelope")
        raw_args, raw_kwargs = pair
        if (
            type(raw_args) not in (list, tuple)
            or type(raw_kwargs) is not dict
            or any(type(k) is not str for k in raw_kwargs)
        ):
            raise HostCallbackError("invalid", "invalid callback arguments")
        # Unwrap width-typed TWIT scalar subclasses (`S64(2)` -> `int(2)`) so host
        # Python validators checking `type(x) is int` (e.g., Datasette `max_rows`)
        # accept ordinary guest integers while `bool` stays strictly distinct (`P-P0-03`).
        args = unwrap_primitives(raw_args)
        kwargs = unwrap_primitives(raw_kwargs)
        try:
            value = lock.callback(functions[name], *args, **kwargs)
            if streaming:
                return frames(value, loop or lock.turn_loop)
            if inspect.isawaitable(value):
                return complete(value, loop or lock.turn_loop, pack)
            return lock.callback(pack, value)
        except HostCallbackError:
            raise
        except asyncio.CancelledError:
            raise
        except PermissionError:
            raise HostCallbackError("denied", "host callback denied") from None
        except Exception:
            raise HostCallbackError("failed", "host callback failed") from None

    return handle


def _dispatch_resource_method(
    lock: _SessionLock,
    resources: Mapping[str, HostFunctions],
    loop: asyncio.AbstractEventLoop | None = None,
) -> Callable[[str, str, bytes], Any]:
    """Dispatch only methods already selected and bound by the host."""
    handlers = {name: _dispatch_wit(lock, methods, loop) for name, methods in resources.items()}

    def handle(name: str, method: str, request: bytes) -> Any:
        if (
            type(name) is not str
            or not 1 <= len(name) <= 128
            or not name.isascii()
            or name not in handlers
            or type(method) is not str
            or method.startswith("_")
        ):
            raise HostCallbackError("denied", "host method denied")
        return handlers[name](method, request)

    return handle


def _session_options(
    timeout: float | None, memory_mb: int | None, options: dict[str, Any]
) -> dict[str, Any]:
    if timeout is not None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive number of seconds")
        if "turn_timeout_ms" in options:
            raise ValueError("Specify only one timeout")
        options["turn_timeout_ms"] = math.ceil(timeout * 1000)
    if memory_mb is not None:
        if type(memory_mb) is not int or memory_mb < 1:
            raise ValueError("memory_mb must be a positive integer")
        if "memory_limit_bytes" in options:
            raise ValueError("Specify only one memory limit")
        options["memory_limit_bytes"] = memory_mb * 1024 * 1024
    return options


def run(
    code: str,
    *,
    variables: Mapping[str, Any] | None = None,
    timeout: float | None = None,
    memory_mb: int | None = None,
    functions: HostFunctions | None = None,
    http_rules: HttpRules | None = None,
    durability: Literal["strict", "ephemeral"] = "strict",
    filename: str | None = None,
    **options: Any,
) -> EvalResponse:
    """Evaluate one cell in a new in-process session. Timeout is in seconds."""
    from parru.session import SandboxWarmSession

    with SandboxWarmSession(
        variables=variables,
        functions=functions,
        http_rules=http_rules,
        durability=durability,
        **_session_options(timeout, memory_mb, options),
    ) as session:
        return session.eval_cell(code, filename=filename)


def prepare(
    code: str,
    *,
    timeout: float | None = None,
    memory_mb: int | None = None,
    **options: Any,
) -> SandboxWarmSession:
    """Execute definitions once and return a context-managed session for repeated calls."""
    from parru.session import SandboxWarmSession

    session = SandboxWarmSession(**_session_options(timeout, memory_mb, options))
    try:
        return session.prepare(code)
    except BaseException:
        session.close()
        raise


async def _wait_worker[T](task: asyncio.Future[T]) -> T:
    """Preserve cancellation ownership and bound selector sleep on restricted hosts.

    Some offline hosts allow socketpair creation but reject asyncio's self-pipe
    writes. A timer lets the loop process worker completion even in that case.
    """
    while not task.done():
        await asyncio.wait((task,), timeout=0.05)
    return task.result()


async def _await_uninterruptible[T](task: asyncio.Task[T]) -> T:
    """Finish awaiting a worker task even if additional cancellations arrive during cleanup."""
    while not task.done():
        with suppress(asyncio.CancelledError):
            await asyncio.wait((task,), timeout=0.05)
    return task.result()


async def _close_session(session: SandboxWarmSession) -> None:
    close_task = asyncio.create_task(asyncio.to_thread(session.close))
    await _await_uninterruptible(close_task)


async def _new_session(options: dict[str, Any]) -> SandboxWarmSession:
    from parru.session import SandboxWarmSession

    opts = _session_options(options.pop("timeout", None), options.pop("memory_mb", None), options)
    task = asyncio.create_task(asyncio.to_thread(SandboxWarmSession, **opts))
    try:
        return await _wait_worker(task)
    except asyncio.CancelledError:
        try:
            session = await _await_uninterruptible(task)
        except BaseException:
            raise asyncio.CancelledError from None
        with suppress(BaseException):
            await _close_session(session)
        raise


async def run_async(code: str, *, filename: str | None = None, **options: Any) -> EvalResponse:
    """Evaluate in a worker thread and cancel the active guest turn on task cancellation."""
    async with await _new_session(options) as session:
        return await session.eval_cell_async(code, filename=filename)


async def prepare_async(code: str, **options: Any) -> SandboxWarmSession:
    """Async form of prepare(). Use the result as an async context manager."""
    session = await _new_session(options)
    try:
        return await session.prepare_async(code)
    except BaseException:
        await _close_session(session)
        raise
