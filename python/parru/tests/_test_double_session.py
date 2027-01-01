"""In-process host REPL test double kept strictly inside `tests/`.

Production code under `python/parru/src/` NEVER executes host `exec()`/`eval()`;
only `SandboxWarmSession` (backed by Rust `parru._native.HostKernel`) lives in `src/`.
"""

import ast
import builtins
import contextlib
import gc
import inspect
import io
import keyword
import secrets
import sys
import threading
import time
import traceback
from typing import Any
lazy from collections.abc import Callable, Iterable, Sequence
lazy from types import FrameType, ModuleType

from parru.session import (
    _BUNDLE_NAME_RE,
    _COMPLETION_TOKEN_RE,
    _DEFAULT_ALLOWED_BUNDLES,
    _DEFAULT_LINEAR_MEMORY_LIMIT_BYTES,
    _DOTTED_EXPR_RE,
    _IDENTIFIER_RE,
    _MISSING,
    _SESSION_ID_RE,
    ArenaStats,
    CancelDisposition,
    ChannelDiffItem,
    ChannelSummary,
    CompletionItem,
    CompletionKind,
    CompletionResult,
    ConflictSummary,
    EvalException,
    EvalResponse,
    HostPatchWorkspace,
    HostRedactionStream,
    HostSecretVault,
    InspectDetail,
    InspectResult,
    ListDirPageSummary,
    MimeBundleEntry,
    NodeStatSummary,
    ResetOptions,
    SessionErrorCode,
    SessionTelemetry,
    TracebackFrame,
    WarmSessionProtocolError,
    _build_completion_item,
    _extract_shape_summary,
    _render_repr_pretty,
    _safe_getattr,
    _validate_secret_pattern_iterable,
    load_native_module,
)


class TestDoubleWarmSession:
    """In-process host warm REPL session satisfying `WarmReplSession`.

    Bridges to `parru._native` (`PyWarmSessionRegistry`, `PyPatchFs`,
    `PyRedactionStream`) when provided/installed, and runs a deterministic
    in-memory Python 3.15.3+ warm namespace double for unit tests and offline
    host interactive development until the Phase 4 Wasm64 guest REPL is wired.
    """

    __test__ = False

    def __init__(
        self,
        *,
        session_id: str | None = None,
        workspace: HostPatchWorkspace | None = None,
        channel_name: str = "main",
        allowed_bundles: Sequence[str] = _DEFAULT_ALLOWED_BUNDLES,
        redacted_values: Iterable[bytes | str] = (),
        secret_vault: HostSecretVault | None = None,
        native_module: ModuleType | None = None,
        native_registry: Any | None = None,
        native_vault: Any | None = None,
        use_native_if_available: bool = False,
    ) -> None:
        selected_native = native_module
        if selected_native is None and use_native_if_available:
            selected_native = load_native_module()

        self._native_module = selected_native
        self._secret_vault = secret_vault
        effective_native_vault = (
            native_vault
            if native_vault is not None
            else (None if secret_vault is None else secret_vault.native_vault)
        )
        self._workspace = workspace or HostPatchWorkspace(initial_channel=channel_name)
        channel = self._workspace.resolve_channel(channel_name)
        self._channel_id = channel.channel_id

        validated_bundles: list[str] = []
        for bundle in allowed_bundles:
            if not _BUNDLE_NAME_RE.fullmatch(bundle):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"invalid bundle name: {bundle!r}",
                )
            if bundle not in validated_bundles:
                validated_bundles.append(bundle)
        self._allowed_bundles: tuple[str, ...] = tuple(sorted(validated_bundles))
        self._loaded_bundles: set[str] = set()

        if session_id is None:
            resolved_id = f"sess-{secrets.token_hex(16)}"
        else:
            if not _SESSION_ID_RE.fullmatch(session_id):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"invalid session_id: {session_id!r}",
                )
            resolved_id = session_id
        self._session_id = resolved_id

        self._native_registry: Any | None = native_registry
        if self._native_registry is None and selected_native is not None:
            registry_cls = getattr(selected_native, "PyWarmSessionRegistry", None)
            if registry_cls is not None:
                self._native_registry = registry_cls(64)

        if self._native_registry is not None:
            try:
                self._native_registry.create_session(
                    channel_name=channel.name,
                    revision_token=channel.head_state[:16],
                    read_only=channel.read_only,
                    client="host_terminal_ipython",
                    allowed_bundles=list(self._allowed_bundles),
                    session_id=self._session_id,
                    vault=effective_native_vault,
                )
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None

        _validate_secret_pattern_iterable(redacted_values, param="redacted_values")
        extra_redactions = [
            p.encode("utf-8") if isinstance(p, str) else bytes(p) for p in redacted_values
        ]
        self._extra_redaction_stream: HostRedactionStream | None = None
        if effective_native_vault is not None:
            self._redaction_stream = HostRedactionStream(
                native_stream=effective_native_vault.new_redaction_stream(),
            )
            if extra_redactions:
                self._extra_redaction_stream = HostRedactionStream.from_native_or_patterns(
                    extra_redactions,
                    native_module=selected_native,
                )
        elif secret_vault is not None:
            self._redaction_stream = secret_vault.new_redaction_stream()
            if extra_redactions:
                self._extra_redaction_stream = HostRedactionStream.from_native_or_patterns(
                    extra_redactions,
                    native_module=selected_native,
                )
        else:
            self._redaction_stream = HostRedactionStream.from_native_or_patterns(
                extra_redactions,
                native_module=selected_native,
            )

        self._created_ns = time.monotonic_ns()
        self._exec_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._active_cell_id: int | None = None
        self._cancel_signalled = False

        self._next_cell_id = 1
        self._closed = False
        self._execution_count = 0
        self._turns_cancelled = 0
        self._reset_count = 0
        self._total_fuel_consumed = 0
        self._total_output_bytes = 0
        self._cell_sources: dict[str, str] = {}
        self._history_in: dict[int, str] = {}
        self._history_out: dict[int, Any] = {}
        self._namespace: dict[str, Any] = {}
        self._init_namespace()

    def _init_namespace(self) -> None:
        self._namespace.clear()
        self._namespace["__name__"] = "__main__"
        self._namespace["__builtins__"] = builtins
        self._namespace["In"] = self._history_in
        self._namespace["Out"] = self._history_out

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def workspace(self) -> HostPatchWorkspace:
        return self._workspace

    @property
    def secret_vault(self) -> HostSecretVault | None:
        return self._secret_vault

    @property
    def native_module(self) -> ModuleType | None:
        return self._native_module

    @property
    def native_registry(self) -> Any | None:
        return self._native_registry

    @property
    def uses_native_registry(self) -> bool:
        return self._native_registry is not None

    def _is_closed(self) -> bool:
        with self._state_lock:
            return self._closed

    def eval_cell(
        self,
        code: str,
        *,
        filename: str | None = None,
        store_history: bool = True,
        silent: bool = False,
    ) -> EvalResponse:
        if not self._exec_lock.acquire(blocking=False):
            raise WarmSessionProtocolError(
                SessionErrorCode.BUSY,
                f"warm session {self._session_id} is already evaluating a cell",
            )

        try:
            started_ns = time.monotonic_ns()
            with self._state_lock:
                cell_id = self._next_cell_id
                self._next_cell_id += 1
                self._active_cell_id = cell_id
                self._cancel_signalled = False
                self._cancel_event.clear()

            logical_name = filename or f"<parru-cell-{cell_id}>"
            lease: Any | None = None
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            prev_trace = sys.gettrace()
            cancelled = False
            succeeded = False
            result_repr: str | None = None
            display_entries: list[MimeBundleEntry] = []
            eval_exc: EvalException | None = None

            try:
                if self._closed:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.NOT_INITIALIZED,
                        f"warm session {self._session_id} is closed",
                    )
                if self._native_registry is not None:
                    try:
                        lease = self._native_registry.begin_turn(self._session_id)
                    except Exception as exc:
                        raise WarmSessionProtocolError(
                            SessionErrorCode.INVALID_INPUT,
                            str(exc),
                        ) from None

                self._cell_sources[logical_name] = code
                tree = ast.parse(code, filename=logical_name, mode="exec")
                last_expr: ast.Expression | None = None
                if not silent and tree.body and isinstance(tree.body[-1], ast.Expr):
                    expr_stmt = tree.body.pop()
                    if isinstance(expr_stmt, ast.Expr):
                        last_expr = ast.Expression(body=expr_stmt.value)
                        ast.fix_missing_locations(last_expr)

                compiled_exec = compile(tree, logical_name, "exec")
                compiled_eval = (
                    compile(last_expr, logical_name, "eval") if last_expr is not None else None
                )

                cancel_event = self._cancel_event

                def _coop_trace(
                    _frame: FrameType,
                    _event: str,
                    _arg: object,
                ) -> Callable[[FrameType, str, object], Any]:
                    if cancel_event.is_set():
                        raise KeyboardInterrupt("cell cancelled by host")
                    return _coop_trace

                with (
                    contextlib.redirect_stdout(stdout_buf),
                    contextlib.redirect_stderr(stderr_buf),
                ):
                    sys.settrace(_coop_trace)
                    try:
                        # Host in-process test-double fallback until Phase 4 guest Wasm64 REPL.
                        exec(compiled_exec, self._namespace, self._namespace)  # noqa: S102
                        if compiled_eval is not None:
                            value = eval(compiled_eval, self._namespace, self._namespace)  # noqa: S307
                        else:
                            value = None
                    finally:
                        sys.settrace(prev_trace)

                self._execution_count += 1
                exec_count = self._execution_count
                if store_history:
                    self._history_in[exec_count] = code
                if value is not None and not silent:
                    if store_history:
                        self._history_out[exec_count] = value
                        self._namespace["_"] = value
                        self._namespace[f"_{exec_count}"] = value
                    pretty_text = _render_repr_pretty(value)
                    raw_repr = pretty_text if pretty_text is not None else repr(value)
                    result_repr = self._redact_region_text(raw_repr)
                    display_entries = self._extract_display_bundle(value, plain_text=raw_repr)
                succeeded = True
            except KeyboardInterrupt as exc:
                cancelled = True
                self._turns_cancelled += 1
                exec_count = self._execution_count
                eval_exc = self._build_eval_exception(exc, interrupted=True)
            except SyntaxError as exc:
                exec_count = self._execution_count
                eval_exc = EvalException(
                    exception_type=type(exc).__name__,
                    message=self._redact_region_text(str(exc)),
                    frames=(
                        TracebackFrame(
                            filename=exc.filename or logical_name,
                            line=exc.lineno or 1,
                            column=exc.offset,
                            function_name="<module>",
                            source_line=(
                                None
                                if exc.text is None
                                else self._redact_region_text(exc.text.rstrip("\n"))
                            ),
                        ),
                    ),
                    interrupted=False,
                )
            except WarmSessionProtocolError:
                raise
            except Exception as exc:
                exec_count = self._execution_count
                eval_exc = self._build_eval_exception(exc, interrupted=False)
            finally:
                sys.settrace(prev_trace)
                with self._state_lock:
                    self._active_cell_id = None
                    self._cancel_signalled = False
                    self._cancel_event.clear()

                elapsed_ns = max(1, time.monotonic_ns() - started_ns)
                redacted_stdout = self._redact_region_text(stdout_buf.getvalue())
                redacted_stderr = self._redact_region_text(stderr_buf.getvalue())
                output_bytes = len(redacted_stdout.encode("utf-8")) + len(
                    redacted_stderr.encode("utf-8")
                )
                fuel_estimate = max(1, len(code.encode("utf-8")) * 16 + elapsed_ns // 1_000)
                self._total_fuel_consumed += fuel_estimate
                self._total_output_bytes += output_bytes

                if lease is not None:
                    try:
                        if cancelled:
                            lease.complete_cancelled(fuel_estimate, output_bytes)
                        else:
                            lease.complete(fuel_estimate, output_bytes)
                    except Exception:
                        with contextlib.suppress(Exception):
                            lease.abandon()
                        if not self._is_closed():
                            raise
        finally:
            self._exec_lock.release()

        return EvalResponse(
            cell_id=cell_id,
            execution_count=exec_count,
            succeeded=succeeded,
            result_repr=result_repr,
            stdout=redacted_stdout,
            stderr=redacted_stderr,
            display_bundle=tuple(display_entries),
            exception=eval_exc,
            elapsed_ns=elapsed_ns,
            cancelled=cancelled,
        )

    def complete(
        self,
        code: str,
        cursor_byte_offset: int | None = None,
    ) -> CompletionResult:
        encoded = code.encode("utf-8")
        end_byte = len(encoded) if cursor_byte_offset is None else cursor_byte_offset
        if end_byte < 0 or end_byte > len(encoded):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"cursor_byte_offset {end_byte} out of bounds for {len(encoded)}-byte code",
            )
        prefix_text = encoded[:end_byte].decode("utf-8", errors="ignore")
        match = _COMPLETION_TOKEN_RE.search(prefix_text)
        if match is None:
            return CompletionResult(cursor_start=end_byte, cursor_end=end_byte, matches=())

        token = match.group(1)
        token_start_byte = len(prefix_text[: match.start(1)].encode("utf-8"))
        items: dict[str, CompletionItem] = {}

        if "." in token:
            base_expr, attr_prefix = token.rsplit(".", 1)
            replace_start_byte = len(prefix_text[: match.end(1) - len(attr_prefix)].encode("utf-8"))
            target = self._resolve_expression_safe(base_expr)
            if target is not _MISSING:
                for attr_name in sorted(set(dir(target))):
                    if attr_name.startswith(attr_prefix):
                        if attr_name.startswith("_") and not attr_prefix.startswith("_"):
                            continue
                        attr_val = _safe_getattr(target, attr_name)
                        items[attr_name] = _build_completion_item(
                            attr_name,
                            attr_val,
                            default_kind=CompletionKind.ATTRIBUTE,
                        )
            return CompletionResult(
                cursor_start=replace_start_byte,
                cursor_end=end_byte,
                matches=tuple(items[name] for name in sorted(items)),
            )

        for name, value in self._namespace.items():
            if name.startswith(token) and (token.startswith("_") or not name.startswith("_")):
                items[name] = _build_completion_item(name, value)
        for name in dir(builtins):
            if name.startswith(token) and name not in items:
                if name.startswith("_") and not token.startswith("_"):
                    continue
                items[name] = _build_completion_item(name, getattr(builtins, name))
        for kw in keyword.kwlist:
            if kw.startswith(token) and kw not in items:
                items[kw] = CompletionItem(text=kw, kind=CompletionKind.KEYWORD)

        return CompletionResult(
            cursor_start=token_start_byte,
            cursor_end=end_byte,
            matches=tuple(items[name] for name in sorted(items)),
        )

    def inspect(
        self,
        expression: str,
        detail: InspectDetail = InspectDetail.BRIEF,
    ) -> InspectResult:
        cleaned = expression.strip()
        if not cleaned or not _DOTTED_EXPR_RE.fullmatch(cleaned):
            return InspectResult(found=False, name=cleaned)

        target = self._resolve_expression_safe(cleaned)
        if target is _MISSING:
            return InspectResult(found=False, name=cleaned)

        type_name = type(target).__qualname__
        module_name = getattr(target, "__module__", None)
        if not isinstance(module_name, str):
            module_name = None

        signature_str: str | None = None
        if callable(target):
            with contextlib.suppress(TypeError, ValueError):
                signature_str = str(inspect.signature(target))

        raw_doc = inspect.getdoc(target)
        docstring = None if raw_doc is None else self._redact_region_text(raw_doc)
        shape_summary = _extract_shape_summary(target)

        source_code: str | None = None
        if detail == InspectDetail.VERBOSE:
            raw_source = self._extract_source_safe(target)
            if raw_source is not None:
                source_code = self._redact_region_text(raw_source)

        return InspectResult(
            found=True,
            name=cleaned,
            type_name=type_name,
            signature=signature_str,
            docstring=docstring,
            source=source_code,
            shape_summary=shape_summary,
            module_name=module_name,
        )

    def cancel(self, cell_id: int | None = None) -> CancelDisposition:
        with self._state_lock:
            if self._closed:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED,
                    f"warm session {self._session_id} is closed",
                )
            active = self._active_cell_id
            if active is None:
                return CancelDisposition.NO_ACTIVE_CELL
            if cell_id is not None and cell_id != active:
                return CancelDisposition.NO_ACTIVE_CELL
            if self._cancel_signalled:
                return CancelDisposition.ALREADY_CANCELLING
            self._cancel_signalled = True
            self._cancel_event.set()

        if self._native_registry is not None:
            try:
                self._native_registry.cancel_active_turn(self._session_id)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED
                    if self._is_closed()
                    else SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        return CancelDisposition.SIGNALLED

    def reset_state(
        self,
        options: ResetOptions | None = None,
        *,
        hard: bool = False,
    ) -> None:
        opts = options or ResetOptions()
        with self._exec_lock:
            if self._closed:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED,
                    f"warm session {self._session_id} is closed",
                )
            if self._native_registry is not None:
                try:
                    self._native_registry.reset_session(self._session_id)
                    if not hard and not opts.unload_dynamic_bundles:
                        for bundle in sorted(self._loaded_bundles):
                            self._native_registry.attach_bundle(self._session_id, bundle)
                except Exception as exc:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        str(exc),
                    ) from None
            if hard or opts.clear_namespace:
                self._init_namespace()
                self._cell_sources.clear()
            if hard or opts.clear_history:
                self._history_in.clear()
                self._history_out.clear()
                self._execution_count = 0
                self._namespace["In"] = self._history_in
                self._namespace["Out"] = self._history_out
            if hard or opts.unload_dynamic_bundles:
                self._loaded_bundles.clear()
            if hard or opts.run_gc:
                gc.collect()
            self._reset_count += 1

    def telemetry(self) -> SessionTelemetry:
        if self._closed:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                f"warm session {self._session_id} is closed",
            )
        uptime_ns = max(0, time.monotonic_ns() - self._created_ns)
        tracked_objects = len(gc.get_objects())
        heap_estimate = sys.getsizeof(self._namespace) + sum(
            sys.getsizeof(v) for v in self._namespace.values()
        )
        turns_cancelled = self._turns_cancelled
        total_fuel = self._total_fuel_consumed
        total_out = self._total_output_bytes
        reset_count = self._reset_count
        loaded = tuple(sorted(self._loaded_bundles))

        if self._native_registry is not None:
            try:
                snap = self._native_registry.snapshot(self._session_id)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED
                    if self._is_closed()
                    else SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            turns_cancelled = int(snap.turns_cancelled)
            total_fuel = int(snap.total_fuel_consumed)
            total_out = int(snap.total_output_bytes)
            reset_count = int(snap.reset_count)
            loaded = tuple(sorted(str(b) for b in snap.loaded_bundles))

        arenas = (
            ArenaStats(
                name="cpython-heap",
                allocated_bytes=heap_estimate,
                capacity_bytes=64 * 1024 * 1024,
                peak_bytes=heap_estimate,
                live_allocations=len(self._namespace),
            ),
            ArenaStats(
                name="native-bundle",
                allocated_bytes=len(loaded) * 2 * 1024 * 1024,
                capacity_bytes=48 * 1024 * 1024,
                peak_bytes=len(loaded) * 2 * 1024 * 1024,
                live_allocations=len(loaded),
            ),
            ArenaStats(
                name="ipc-ring",
                allocated_bytes=min(total_out, 1024 * 1024),
                capacity_bytes=4 * 1024 * 1024,
                peak_bytes=min(total_out, 1024 * 1024),
                live_allocations=1,
            ),
        )
        linear_bytes = sum(arena.allocated_bytes for arena in arenas)
        return SessionTelemetry(
            session_id=self._session_id,
            warm_store_uptime_ns=uptime_ns,
            cells_executed=self._execution_count,
            turns_cancelled=turns_cancelled,
            active_coop_tasks=1 if self._active_cell_id is not None else 0,
            linear_memory_bytes=linear_bytes,
            linear_memory_limit_bytes=_DEFAULT_LINEAR_MEMORY_LIMIT_BYTES,
            total_fuel_consumed=total_fuel,
            total_output_bytes=total_out,
            reset_count=reset_count,
            l4_arenas=arenas,
            allowed_bundles=self._allowed_bundles,
            loaded_bundles=loaded,
            cpython_objects_tracked=tracked_objects,
        )

    def channel_info(self) -> ChannelSummary:
        return self._workspace.get_channel(self._channel_id)

    def list_channels(self) -> tuple[ChannelSummary, ...]:
        return self._workspace.list_channels()

    def switch_channel(self, name_or_token: str) -> ChannelSummary:
        target = self._workspace.resolve_channel(name_or_token)
        with self._exec_lock:
            if self._closed:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED,
                    f"warm session {self._session_id} is closed",
                )
            if self._native_registry is not None:
                try:
                    self._native_registry.rebind_channel(
                        self._session_id,
                        target.name,
                        target.head_state[:16],
                        target.read_only,
                    )
                except Exception as exc:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        str(exc),
                    ) from None
            self._channel_id = target.channel_id
        return target

    def branch_channel(self, new_name: str, *, read_only: bool = False) -> ChannelSummary:
        forked = self._workspace.fork_channel(
            self._channel_id,
            new_name,
            read_only=read_only,
        )
        return self.switch_channel(forked.name)

    def diff_channel(self, other_name: str | None = None) -> tuple[ChannelDiffItem, ...]:
        current = self.channel_info()
        if other_name is not None:
            base = self._workspace.resolve_channel(other_name)
            return self._workspace.diff_channels(base.channel_id, current.channel_id)
        if current.parent_channel_id is not None:
            return self._workspace.diff_channels(current.parent_channel_id, current.channel_id)
        return ()

    def list_conflicts(self, path_prefix: str | None = None) -> tuple[ConflictSummary, ...]:
        return self._workspace.list_conflicts(self._channel_id, path_prefix=path_prefix)

    def list_dir(
        self,
        dir_path: str = "",
        *,
        cursor: str | None = None,
        limit: int = 256,
    ) -> ListDirPageSummary:
        return self._workspace.list_dir(
            self._channel_id,
            dir_path=dir_path,
            cursor=cursor,
            limit=limit,
        )

    def move_path(self, from_path: str, to_path: str) -> str:
        return self._workspace.move_path(self._channel_id, from_path, to_path)

    def stat_path(self, path: str) -> NodeStatSummary:
        return self._workspace.stat_path(self._channel_id, path)

    def read_bytes(self, path: str) -> bytes:
        return self._workspace.read_bytes(self._channel_id, path)

    def upsert_bytes(self, path: str, data: bytes) -> str:
        return self._workspace.upsert_bytes(self._channel_id, path, data)

    def load_bundle(self, bundle_name: str) -> tuple[str, ...]:
        if not _BUNDLE_NAME_RE.fullmatch(bundle_name):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"invalid dynamic Wasm64 bundle name: {bundle_name!r}",
            )
        if bundle_name not in self._allowed_bundles:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"bundle {bundle_name!r} is not permitted by session policy "
                f"(allowed: {', '.join(self._allowed_bundles) or 'none'})",
            )
        with self._exec_lock:
            if self._closed:
                raise WarmSessionProtocolError(
                    SessionErrorCode.NOT_INITIALIZED,
                    f"warm session {self._session_id} is closed",
                )
            if self._native_registry is not None:
                try:
                    self._native_registry.attach_bundle(self._session_id, bundle_name)
                except Exception as exc:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        str(exc),
                    ) from None
            self._loaded_bundles.add(bundle_name)
        return tuple(sorted(self._loaded_bundles))

    def list_bundles(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (self._allowed_bundles, tuple(sorted(self._loaded_bundles)))

    def close(self) -> None:
        with self._state_lock:
            self._closed = True
            self._cancel_event.set()
        if self._native_registry is not None:
            with contextlib.suppress(Exception):
                self._native_registry.close_session(self._session_id)

    def _redact_region_text(self, text: str) -> str:
        redacted = self._redaction_stream.redact_text(text)
        if self._extra_redaction_stream is not None:
            redacted = self._extra_redaction_stream.redact_text(redacted)
        return redacted

    def _extract_display_bundle(
        self,
        value: Any,
        *,
        plain_text: str | None = None,
    ) -> list[MimeBundleEntry]:
        entries: list[MimeBundleEntry] = []
        repr_html = getattr(value, "_repr_html_", None)
        if callable(repr_html):
            with contextlib.suppress(Exception):
                html = repr_html()
                if isinstance(html, str):
                    entries.append(
                        MimeBundleEntry(
                            mime_type="text/html",
                            data=self._redact_region_text(html).encode("utf-8"),
                        )
                    )
        repr_md = getattr(value, "_repr_markdown_", None)
        if callable(repr_md):
            with contextlib.suppress(Exception):
                md = repr_md()
                if isinstance(md, str):
                    entries.append(
                        MimeBundleEntry(
                            mime_type="text/markdown",
                            data=self._redact_region_text(md).encode("utf-8"),
                        )
                    )
        text_out = repr(value) if plain_text is None else plain_text
        entries.append(
            MimeBundleEntry(
                mime_type="text/plain",
                data=self._redact_region_text(text_out).encode("utf-8"),
            )
        )
        return entries

    def _build_eval_exception(self, exc: BaseException, *, interrupted: bool) -> EvalException:
        extracted = traceback.extract_tb(exc.__traceback__)
        frames: list[TracebackFrame] = []
        for frame in extracted:
            if frame.filename == __file__:
                continue
            source_line = frame.line
            if (
                (source_line is None or source_line == "")
                and frame.filename in self._cell_sources
                and frame.lineno is not None
            ):
                lines = self._cell_sources[frame.filename].splitlines()
                if 1 <= frame.lineno <= len(lines):
                    source_line = lines[frame.lineno - 1]
            frames.append(
                TracebackFrame(
                    filename=frame.filename,
                    line=frame.lineno or 0,
                    column=getattr(frame, "colno", None),
                    function_name=frame.name,
                    source_line=(
                        None if source_line is None else self._redact_region_text(source_line)
                    ),
                )
            )
        return EvalException(
            exception_type=type(exc).__name__,
            message=self._redact_region_text(str(exc)),
            frames=tuple(frames),
            interrupted=interrupted,
        )

    def _resolve_expression_safe(self, expression: str) -> Any:
        parts = expression.split(".")
        if not parts or not _IDENTIFIER_RE.fullmatch(parts[0]):
            return _MISSING
        root_name = parts[0]
        if root_name in self._namespace:
            obj: Any = self._namespace[root_name]
        elif hasattr(builtins, root_name):
            obj = getattr(builtins, root_name)
        else:
            return _MISSING

        for attr in parts[1:]:
            if not _IDENTIFIER_RE.fullmatch(attr):
                return _MISSING
            val = _safe_getattr(obj, attr)
            if val is _MISSING:
                return _MISSING
            obj = val
        return obj

    def _extract_source_safe(self, target: Any) -> str | None:
        with contextlib.suppress(OSError, TypeError):
            return inspect.getsource(target)

        code_obj = getattr(target, "__code__", None)
        if code_obj is not None:
            fname = getattr(code_obj, "co_filename", None)
            first_line = getattr(code_obj, "co_firstlineno", None)
            if isinstance(fname, str) and fname in self._cell_sources:
                cell_lines = self._cell_sources[fname].splitlines()
                if isinstance(first_line, int) and 1 <= first_line <= len(cell_lines):
                    return "\n".join(cell_lines[first_line - 1 :])
        return None
