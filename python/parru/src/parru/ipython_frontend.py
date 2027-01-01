"""Host-side terminal IPython / interactive REPL frontend for Parru.

Runs 100% on the Host Python 3.15.3+ interpreter with ZERO guest POSIX/TTY/termios
leakage: the guest session only receives typed `WarmReplSession` protocol calls
(`eval_cell`, `complete`, `inspect`, `cancel`, `reset_state`, `telemetry`, plus
host-side PatchFS channel/diff/conflict/bundle/attach operations).

When `IPython` is installed in the host venv, `launch_interactive()` can bind
into a host `TerminalInteractiveShell`; when offline without `IPython`, it falls
back seamlessly to a pure-stdlib interactive host terminal REPL loop.
"""

import argparse
import atexit
import codeop
import contextlib
import importlib
import importlib.util
import re
import shlex
import signal
import sys
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
lazy import io
lazy from collections.abc import Callable, Iterator, Sequence

from parru._version import __version__
from parru.session import (
    DEFAULT_TURN_TIMEOUT_MS,
    CancelDisposition,
    CompletionItem,
    CompletionKind,
    CompletionResult,
    EvalException,
    EvalResponse,
    HostPatchWorkspace,
    HostSecretVault,
    InspectDetail,
    InspectResult,
    PatchFsBackend,
    ResetOptions,
    SandboxWarmSession,
    SessionErrorCode,
    WarmReplSession,
    WarmSessionHub,
    WarmSessionProtocolError,
    load_native_module,
)

SUPPORTED_MAGICS: tuple[str, ...] = (
    "%parru_channel",
    "%parru_diff",
    "%parru_conflicts",
    "%parru_bundle",
    "%parru_link",
    "%parru_install",
    "%parru_env",
    "%parru_venv",
    "%parru_run",
    "%parru_stats",
    "%parru_reset",
    "%parru_attach",
    "%parru_cython",
    "%%cython",
)

_TRAILING_INSPECT_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(\?\??)\s*\Z"
)
_LEADING_INSPECT_RE = re.compile(
    r"^\s*(\?\??)([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\Z"
)


@dataclass(frozen=True, slots=True)
class FrontendResult:
    """Structured outcome produced by `ParruTerminalFrontend.execute_input()`."""

    kind: Literal["noop", "cell", "inspect", "magic", "error"]
    succeeded: bool
    output: str = ""
    error_output: str = ""
    eval_response: EvalResponse | None = None
    inspect_result: InspectResult | None = None
    cancelled: bool = False


@dataclass(slots=True)
class _SandboxedExecutionResult:
    """IPython `ExecutionResult`-compatible return object for sandboxed Wasm64 cells."""

    execution_count: int
    info: Any = None
    result: Any = None
    error_before_exec: BaseException | None = None
    error_in_exec: BaseException | None = None
    frontend_result: FrontendResult | None = None

    @property
    def success(self) -> bool:
        return self.error_before_exec is None and self.error_in_exec is None


_ALLOWED_IPYTHON_LINE_MAGICS: frozenset[str] = frozenset(
    {
        *(name.lstrip("%") for name in SUPPORTED_MAGICS if not name.startswith("%%")),
        "parru",
        "pip",
    }
)
_ALLOWED_IPYTHON_CELL_MAGICS: frozenset[str] = frozenset({"cython", "parru_cython"})


def _build_ipython_execution_result(
    raw_cell: str,
    *,
    store_history: bool,
    silent: bool,
    shell_futures: bool,
    cell_id: Any,
    frontend_result: FrontendResult,
    fallback_count: int,
) -> Any:
    eval_resp = frontend_result.eval_response
    exec_count = eval_resp.execution_count if eval_resp is not None else fallback_count
    result_val = eval_resp.result_repr if (eval_resp is not None and eval_resp.succeeded) else None
    err_exc: BaseException | None = (
        None
        if frontend_result.succeeded
        else RuntimeError(frontend_result.error_output or "Wasm64 sandbox execution failed")
    )
    try:
        core_mod: Any = importlib.import_module("IPython.core.interactiveshell")
        info_cls = getattr(core_mod, "ExecutionInfo", None)
        res_cls = getattr(core_mod, "ExecutionResult", None)
        if info_cls is not None and res_cls is not None:
            info = info_cls(
                raw_cell=raw_cell,
                store_history=store_history,
                silent=silent,
                shell_futures=shell_futures,
                cell_id=cell_id,
            )
            ip_res = res_cls(info)
            ip_res.execution_count = exec_count
            ip_res.result = result_val
            ip_res.error_before_exec = None
            ip_res.error_in_exec = err_exc
            ip_res.frontend_result = frontend_result
            return ip_res
    except Exception:  # noqa: S110 — fall back to compatible result object if IPython internals vary
        pass
    return _SandboxedExecutionResult(
        execution_count=exec_count,
        info={
            "raw_cell": raw_cell,
            "store_history": store_history,
            "silent": silent,
            "shell_futures": shell_futures,
            "cell_id": cell_id,
        },
        result=result_val,
        error_before_exec=None,
        error_in_exec=err_exc,
        frontend_result=frontend_result,
    )


class ParruTerminalFrontend:
    """Pure host-side terminal IPython/REPL controller over a live `WarmReplSession`."""

    def __init__(
        self,
        session: WarmReplSession | None = None,
        *,
        hub: WarmSessionHub | None = None,
        output_stream: io.TextIOBase | Any | None = None,
        error_stream: io.TextIOBase | Any | None = None,
    ) -> None:
        if hub is None:
            sess_ws = getattr(session, "workspace", None)
            if isinstance(sess_ws, HostPatchWorkspace):
                self._hub = WarmSessionHub(
                    workspace=sess_ws,
                    secret_vault=getattr(session, "secret_vault", None),
                    native_module=getattr(session, "native_module", None),
                    native_registry=getattr(session, "native_registry", None),
                )
            else:
                self._hub = WarmSessionHub()
        else:
            self._hub = hub
        if session is None:
            active_session: WarmReplSession = self._hub.create_session()
        else:
            active_session = self._hub.register(session)
        self._session: WarmReplSession = active_session
        self._out = sys.stdout if output_stream is None else output_stream
        self._err = sys.stderr if error_stream is None else error_stream
        self._prompt_count = 1
        self._host_history: list[str] = []

    def _active_workspace(self) -> HostPatchWorkspace:
        sess_ws = getattr(self._session, "workspace", None)
        if isinstance(sess_ws, HostPatchWorkspace):
            return sess_ws
        return self._hub.workspace

    @property
    def session(self) -> WarmReplSession:
        return self._session

    @property
    def hub(self) -> WarmSessionHub:
        return self._hub

    @property
    def host_history(self) -> tuple[str, ...]:
        return tuple(self._host_history)

    def complete_input(
        self,
        code: str,
        cursor_byte_offset: int | None = None,
    ) -> CompletionResult:
        """Return host magic completions or live warm-session namespace completions."""
        encoded = code.encode("utf-8")
        end_byte = len(encoded) if cursor_byte_offset is None else cursor_byte_offset
        prefix = encoded[:end_byte].decode("utf-8", errors="ignore")
        stripped = prefix.lstrip()
        if stripped.startswith("%") and " " not in stripped and "\n" not in stripped:
            start_byte = len(prefix[: len(prefix) - len(stripped)].encode("utf-8"))
            matches = tuple(
                CompletionItem(
                    text=magic,
                    kind=CompletionKind.KEYWORD,
                    type_hint="parru-magic",
                )
                for magic in (*SUPPORTED_MAGICS, "%pip")
                if magic.startswith(stripped)
            )
            return CompletionResult(cursor_start=start_byte, cursor_end=end_byte, matches=matches)
        return self._session.complete(code, cursor_byte_offset=end_byte)

    def handle_interrupt(self) -> CancelDisposition:
        """Request cancellation. The cell response indicates whether Python restarted."""
        return self._session.cancel()

    def execute_input(
        self,
        source: str,
        *,
        emit: bool = False,
        store_history: bool = True,
        silent: bool = False,
    ) -> FrontendResult:
        """Dispatch a host magic, `?`/`??` introspection, or warm guest cell."""
        stripped = source.strip()
        if not stripped:
            return FrontendResult(kind="noop", succeeded=True)

        if store_history:
            self._host_history.append(source)

        if stripped.startswith(("%%cython", "%parru_cython")):
            result = self._magic_cython(source)
        elif stripped.startswith("%parru_") or stripped == "%parru" or _is_pip_magic(stripped):
            result = self._dispatch_magic(stripped)
        elif (parsed_inspect := parse_inspect_syntax(stripped)) is not None:
            expr, detail = parsed_inspect
            result = self._dispatch_inspect(expr, detail)
        else:
            result = self._dispatch_cell(source, store_history=store_history, silent=silent)

        if emit and not silent:
            if result.output:
                self._out.write(result.output)
                if not result.output.endswith("\n"):
                    self._out.write("\n")
                self._out.flush()
            if result.error_output:
                self._err.write(result.error_output)
                if not result.error_output.endswith("\n"):
                    self._err.write("\n")
                self._err.flush()

        self._prompt_count += 1
        return result

    def _banner(self, *, frontend_label: str | None = None) -> str:
        ch = self._session.channel_info()
        label = (
            f", frontend={frontend_label}"
            if frontend_label is not None and frontend_label != ""
            else ""
        )
        return (
            f"Parru Host Terminal REPL (session={self._session.session_id}, "
            f"channel={ch.name}{label})\n"
            "Type %parru_stats, %parru_channel, obj?, obj??, Ctrl+C to cancel cell, "
            "Ctrl+D to exit.\n"
        )

    def run_repl(
        self,
        *,
        input_reader: Callable[[str], str] | None = None,
        banner: bool = True,
    ) -> int:
        """Run a pure-stdlib host interactive REPL loop with zero guest TTY leakage."""
        reader = input if input_reader is None else input_reader
        if banner:
            self._out.write(self._banner(frontend_label="stdlib-repl"))
            self._out.flush()

        buffer: list[str] = []
        while True:
            prompt = f"In [{self._prompt_count}]: " if not buffer else "   ...: "
            try:
                line = reader(prompt)
            except EOFError:
                self._out.write("\n")
                self._out.flush()
                return 0
            except KeyboardInterrupt:
                if buffer:
                    buffer.clear()
                    self._err.write("\nKeyboardInterrupt (input buffer cleared)\n")
                else:
                    disp = self.handle_interrupt()
                    self._err.write(
                        f"\nKeyboardInterrupt (cancel={disp.value})\n"
                    )
                self._err.flush()
                continue

            if not buffer:
                candidate_stripped = line.strip()
                if not candidate_stripped:
                    continue
                if candidate_stripped in {"exit", "quit", "exit()", "quit()"}:
                    return 0
                if (
                    candidate_stripped.startswith("%parru_")
                    or candidate_stripped == "%parru"
                    or _is_pip_magic(candidate_stripped)
                    or parse_inspect_syntax(candidate_stripped) is not None
                ):
                    self.execute_input(line, emit=True)
                    continue

            buffer.append(line)
            joined = "\n".join(buffer)
            if not _is_complete_python_input(joined):
                continue

            buffer.clear()
            self.execute_input(joined, emit=True)

    def launch_interactive(self, *, prefer_ipython: bool = True) -> int:
        """Launch IPython if installed in the host venv; otherwise run pure-stdlib REPL."""
        if prefer_ipython and ipython_available():
            shell = self.create_ipython_shell()
            if shell is not None:
                core_cls: Any = None
                term_cls: Any = None
                with contextlib.suppress(ImportError):
                    core_shell_mod: Any = importlib.import_module("IPython.core.interactiveshell")
                    core_cls = getattr(core_shell_mod, "InteractiveShell", None)
                with contextlib.suppress(ImportError):
                    term_shell_mod: Any = importlib.import_module(
                        "IPython.terminal.interactiveshell"
                    )
                    term_cls = getattr(term_shell_mod, "TerminalInteractiveShell", None)
                ip_version = "ipython"
                with contextlib.suppress(ImportError):
                    ip_mod: Any = importlib.import_module("IPython")
                    ver = getattr(ip_mod, "__version__", "")
                    ip_version = f"IPython {ver}".strip() if ver else "IPython"
                prev_core = getattr(core_cls, "_instance", None) if core_cls is not None else None
                prev_term = getattr(term_cls, "_instance", None) if term_cls is not None else None
                if core_cls is not None:
                    core_cls._instance = shell
                if term_cls is not None:
                    term_cls._instance = shell
                try:
                    self._out.write(self._banner(frontend_label=ip_version))
                    self._out.flush()
                    shell.mainloop()
                finally:
                    if core_cls is not None:
                        core_cls._instance = prev_core
                    if term_cls is not None:
                        term_cls._instance = prev_term
                    on_exit = getattr(shell, "atexit_operations", None)
                    if callable(on_exit):
                        atexit.unregister(on_exit)
                        try:
                            on_exit()
                        finally:
                            shell.cleanup()
                return 0
        return self.run_repl(banner=True)

    def create_ipython_shell(self) -> Any | None:
        """Create an isolated IPython terminal shell routing EVERY cell strictly to Wasm64."""
        if not ipython_available():
            return None
        interactiveshell_mod: Any = importlib.import_module("IPython.terminal.interactiveshell")
        shell_cls: Any = interactiveshell_mod.TerminalInteractiveShell
        frontend = self

        def complete_at(text: str, offset: int) -> CompletionResult:
            # IPython indexes Unicode characters. The guest indexes UTF-8 bytes.
            return frontend.complete_input(text, len(text[:offset].encode("utf-8")))

        class _GuestCompleter:
            """The adapter consumed by IPythonPTCompleter on a real terminal."""

            __slots__ = ()

            def completions(self, text: str, offset: int) -> Iterator[Any]:
                core = importlib.import_module("IPython.core.completer")
                result = complete_at(text, offset)
                raw = text.encode("utf-8")
                start = len(raw[: result.cursor_start].decode("utf-8"))
                end = len(raw[: result.cursor_end].decode("utf-8"))
                for match in result.matches:
                    yield core.Completion(
                        start,
                        end,
                        match.text,
                        type=match.kind.value,
                        signature=match.signature or "",
                    )

        class _ParruSandboxedTerminalShell(shell_cls):
            """IPython shell subclass that executes all cells strictly in Parru's Wasm64 guest."""

            def init_completer(self) -> None:
                self.Completer = _GuestCompleter()

            def _merge_shortcuts(self, user_shortcuts: Any = None) -> Any:
                # Strip IPython 9.19.1's F2 `open_input_in_editor` and any other
                # external-editor shortcut so interactive PTY input can never
                # write host temp files or spawn a host editor (`P1-B01`).
                kb = super()._merge_shortcuts(user_shortcuts=user_shortcuts)
                for binding in list(getattr(kb, "bindings", ())):
                    handler = getattr(binding, "handler", None)
                    if "editor" in getattr(handler, "__name__", "").lower():
                        kb.remove(handler)
                return kb

            def _extra_prompt_options(self) -> dict[str, Any]:
                # IPython resets this option on each prompt. Guest introspection
                # must run off prompt_toolkit's asyncio thread for CM64 callbacks.
                return {**super()._extra_prompt_options(), "complete_in_thread": True}

            def init_sys_modules(self) -> None:
                # An embedded frontend must not publish its scratch namespace.
                pass

            def init_builtins(self) -> None:
                trap = importlib.import_module("IPython.core.builtin_trap")
                self.builtin_trap = trap.BuiltinTrap(shell=self)

            def init_history(self) -> None:
                history = importlib.import_module("IPython.core.history")
                self.history_manager = history.HistoryManager(
                    shell=self, parent=self, hist_file=":memory:", enabled=False
                )
                self.configurables.append(self.history_manager)

            def __init__(self) -> None:
                empty_module = types.ModuleType("_parru_sandbox_empty")
                super().__init__(
                    user_module=empty_module,
                    user_ns={},
                    extra_open_editor_shortcuts=False,
                    term_title=False,
                )
                # Preserve IPython's references to these two isolated dictionaries.
                self.user_ns.clear()
                self.user_global_ns.clear()
                self._parru_frontend = frontend
                self.execution_count = frontend._prompt_count

            def run_cell(
                self,
                raw_cell: str,
                store_history: bool = False,
                silent: bool = False,
                shell_futures: bool = True,
                cell_id: Any = None,
            ) -> Any:
                stripped = raw_cell.strip()
                if stripped in {"exit", "quit", "exit()", "quit()"}:
                    ask_exit = getattr(self, "ask_exit", None)
                    if callable(ask_exit):
                        ask_exit()
                    noop = FrontendResult(kind="noop", succeeded=True)
                    return _build_ipython_execution_result(
                        raw_cell,
                        store_history=store_history,
                        silent=silent,
                        shell_futures=shell_futures,
                        cell_id=cell_id,
                        frontend_result=noop,
                        fallback_count=self.execution_count,
                    )

                fallback_count = frontend._prompt_count
                fe_res = frontend.execute_input(
                    raw_cell,
                    emit=not silent,
                    store_history=store_history,
                    silent=silent,
                )
                self.execution_count = frontend._prompt_count
                return _build_ipython_execution_result(
                    raw_cell,
                    store_history=store_history,
                    silent=silent,
                    shell_futures=shell_futures,
                    cell_id=cell_id,
                    frontend_result=fe_res,
                    fallback_count=fallback_count,
                )

            async def run_cell_async(
                self,
                raw_cell: str,
                store_history: bool = False,
                silent: bool = False,
                shell_futures: bool = True,
                transformed_cell: str | None = None,
                preprocessing_exc_tuple: Any = None,
                cell_id: Any = None,
            ) -> Any:
                _ = transformed_cell, preprocessing_exc_tuple
                return self.run_cell(
                    raw_cell,
                    store_history=store_history,
                    silent=silent,
                    shell_futures=shell_futures,
                    cell_id=cell_id,
                )

            def run_code(self, code_obj: Any, result: Any = None, *, async_: bool = False) -> Any:
                _ = code_obj, result, async_
                raise PermissionError(
                    "Host Python execution (run_code) is disabled in Parru sandboxed IPython; "
                    "every cell executes inside the Wasm64 session."
                )

            def run_ast_nodes(self, *args: Any, **kwargs: Any) -> Any:
                _ = args, kwargs
                raise PermissionError(
                    "Host Python execution (run_ast_nodes) is disabled in Parru sandboxed "
                    "IPython; every cell executes inside the Wasm64 session."
                )

            def ex(self, cmd: str) -> None:
                _ = cmd
                raise PermissionError(
                    "Host Python execution (ex) is disabled in Parru sandboxed IPython."
                )

            def ev(self, expr: str) -> Any:
                _ = expr
                raise PermissionError(
                    "Host Python execution (ev) is disabled in Parru sandboxed IPython."
                )

            def system(self, cmd: str) -> None:
                _ = cmd
                raise PermissionError(
                    "Host shell escapes (!cmd) are disabled in Parru sandboxed IPython."
                )

            def system_raw(self, cmd: str) -> None:
                _ = cmd
                raise PermissionError(
                    "Host shell escapes (system_raw) are disabled in Parru sandboxed IPython."
                )

            def system_piped(self, cmd: str) -> None:
                _ = cmd
                raise PermissionError(
                    "Host shell escapes (system_piped) are disabled in Parru sandboxed IPython."
                )

            def getoutput(self, cmd: str, *args: Any, **kwargs: Any) -> Any:
                _ = cmd, args, kwargs
                raise PermissionError(
                    "Host shell escapes (getoutput) are disabled in Parru sandboxed IPython."
                )

            def run_line_magic(
                self,
                magic_name: str,
                line: str = "",
                _stack_depth: int = 1,
            ) -> Any:
                _ = _stack_depth
                normalized = magic_name.lstrip("%")
                if normalized not in _ALLOWED_IPYTHON_LINE_MAGICS:
                    raise PermissionError(
                        f"Host IPython line magic %{normalized} is disabled in Parru sandboxed "
                        "IPython."
                    )
                cmd = f"%{normalized} {line}".strip()
                return frontend.execute_input(cmd, emit=True)

            def run_cell_magic(self, magic_name: str, line: str, cell: str) -> Any:
                normalized = magic_name.lstrip("%")
                if normalized not in _ALLOWED_IPYTHON_CELL_MAGICS:
                    raise PermissionError(
                        f"Host IPython cell magic %%{normalized} is disabled in Parru sandboxed "
                        "IPython."
                    )
                header = f"%%{normalized} {line}".strip()
                return frontend.execute_input(f"{header}\n{cell}", emit=True)

            def complete(
                self,
                text: str,
                line: str | None = None,
                cursor_pos: int | None = None,
            ) -> tuple[str, list[str]]:
                target = text if line is None else line
                res = complete_at(target, len(target) if cursor_pos is None else cursor_pos)
                return text, [item.text for item in res.matches]

        shell: Any = _ParruSandboxedTerminalShell()
        register_fn = getattr(shell, "register_magic_function", None)
        if callable(register_fn):
            for magic_name in SUPPORTED_MAGICS:
                if magic_name.startswith("%%"):
                    continue
                bare_name = magic_name.lstrip("%")

                def _make_handler(name: str) -> Callable[[str], None]:
                    def _handler(line: str) -> None:
                        cmd = f"%{name} {line}".strip()
                        frontend.execute_input(cmd, emit=True)

                    return _handler

                register_fn(_make_handler(bare_name), "line", bare_name)
        return shell

    def _dispatch_cell(
        self,
        source: str,
        *,
        store_history: bool = True,
        silent: bool = False,
    ) -> FrontendResult:
        return self._run_turn(
            "cell",
            lambda: self._session.eval_cell(source, store_history=store_history, silent=silent),
        )

    def _run_turn(
        self, kind: Literal["cell", "magic"], evaluate: Callable[[], EvalResponse]
    ) -> FrontendResult:
        try:
            if threading_is_main_thread() and isinstance(self._session, SandboxWarmSession):
                response = _interruptible_turn(self._session, evaluate)
            else:
                response = evaluate()
        except KeyboardInterrupt:
            return FrontendResult(
                kind=kind, succeeded=False, error_output="KeyboardInterrupt", cancelled=True
            )
        except WarmSessionProtocolError as exc:
            return FrontendResult(
                kind="error",
                succeeded=False,
                error_output=f"Session error ({exc.code.value}): {exc.message}",
            )

        out_parts: list[str] = []
        if response.stdout:
            out_parts.append(response.stdout.rstrip("\n"))
        if response.succeeded and response.result_repr is not None:
            out_parts.append(f"Out[{response.execution_count}]: {response.result_repr}")

        err_parts: list[str] = []
        if response.stderr:
            err_parts.append(response.stderr.rstrip("\n"))
        if response.exception is not None:
            err_parts.append(format_eval_exception(response.exception))

        if response.interpreter_reset:
            err_parts.append(
                "Interpreter restarted. Earlier Python variables were cleared. "
                "Saved workspace files remain available."
            )

        return FrontendResult(
            kind=kind,
            succeeded=response.succeeded,
            output="\n".join(out_parts),
            error_output="\n".join(err_parts),
            eval_response=response,
            cancelled=response.cancelled,
        )

    def _dispatch_inspect(self, expression: str, detail: InspectDetail) -> FrontendResult:
        try:
            result = self._session.inspect(expression, detail=detail)
        except WarmSessionProtocolError as exc:
            return FrontendResult(
                kind="error",
                succeeded=False,
                error_output=f"Inspect error ({exc.code.value}): {exc.message}",
            )
        if not result.found:
            return FrontendResult(
                kind="inspect",
                succeeded=False,
                error_output=f"Object `{expression}` not found in warm namespace.",
                inspect_result=result,
            )
        return FrontendResult(
            kind="inspect",
            succeeded=True,
            output=format_inspect_result(result, detail),
            inspect_result=result,
        )

    def _dispatch_magic(self, line: str) -> FrontendResult:
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=f"Invalid magic syntax: {exc}",
            )
        if not tokens:
            return FrontendResult(kind="noop", succeeded=True)
        magic = tokens[0]
        args = tokens[1:]

        try:
            if magic == "%parru_channel":
                return self._magic_channel(args)
            if magic == "%parru_diff":
                return self._magic_diff(args)
            if magic == "%parru_conflicts":
                return self._magic_conflicts(args)
            if magic == "%parru_bundle":
                return self._magic_bundle(args)
            if magic == "%parru_link":
                return self._magic_link(args)
            if magic == "%parru_install":
                return self._magic_install(args)
            if magic == "%parru_env":
                return self._magic_env(args)
            if magic == "%parru_venv":
                return self._magic_venv(args)
            if magic == "%parru_run":
                return self._magic_run(args)
            if magic == "%pip":
                if not args or args[0] != "install":
                    return FrontendResult(
                        kind="magic",
                        succeeded=False,
                        error_output=(
                            "Usage: %pip install [--layout=zip|directory] [--offline] <pkg>..."
                        ),
                    )
                return self._magic_install(args[1:])
            if magic == "%parru_stats":
                return self._magic_stats(args)
            if magic == "%parru_reset":
                return self._magic_reset(args)
            if magic == "%parru_attach":
                return self._magic_attach(args)
        except WarmSessionProtocolError as exc:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=f"{magic} failed ({exc.code.value}): {exc.message}",
            )

        return FrontendResult(
            kind="magic",
            succeeded=False,
            error_output=(
                f"Unknown Parru magic {magic!r}. Supported: {', '.join(SUPPORTED_MAGICS)}"
            ),
        )

    def _magic_cython(self, source: str) -> FrontendResult:
        lines = source.lstrip().splitlines()
        header = lines[0] if lines else ""
        body = "\n".join(lines[1:]) if len(lines) > 1 else ""
        try:
            tokens = shlex.split(header)
        except ValueError as exc:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=f"Invalid %%cython header: {exc}",
            )
        parser = argparse.ArgumentParser(prog="%%cython", add_help=False)
        parser.add_argument("-n", "--name", dest="name", default=None)
        parser.add_argument("--cplus", action="store_true")
        parser.add_argument("--simd128", action="store_true")
        parser.add_argument("--no-import", action="store_true")
        try:
            ns = parser.parse_args(tokens[1:])
        except SystemExit:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %%cython [-n NAME] [--cplus] [--simd128] [--no-import]",
            )
        if not body.strip():
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="%%cython requires a non-empty Cython cell body",
            )
        cy_fn = getattr(self._session, "compile_cython", None)
        if not callable(cy_fn):
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Session does not support compile_cython()",
            )
        try:
            art = cy_fn(
                body,
                module_name=ns.name,
                language="c++" if ns.cplus else None,
                simd128=bool(ns.simd128),
                load=True,
                import_into_namespace=not ns.no_import,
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
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=f"%%cython failed: {msg}",
            )
        status = "cache hit" if art.cache_hit else f"{art.build_ms:.0f} ms"
        isa = ",".join(art.isa_extensions) if art.isa_extensions else "scalar"
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=f"Loaded Cython module {art.module_name} ({art.language}, {isa}, {status})",
        )

    def _magic_channel(self, args: list[str]) -> FrontendResult:
        if not args or args[0] in {"show", "list"}:
            active = self._session.channel_info()
            channels = self._session.list_channels()
            lines = [
                (
                    f"Active channel: {active.name} (id={active.channel_id}, "
                    f"token={active.token}, ro={active.read_only}, head={active.head_state[:12]})"
                )
            ]
            for ch in channels:
                marker = "*" if ch.channel_id == active.channel_id else " "
                lines.append(
                    f"  {marker} {ch.name} [id={ch.channel_id}, token={ch.token}, "
                    f"ro={ch.read_only}, head={ch.head_state[:12]}]"
                )
            return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

        sub = args[0]
        if sub in {"branch", "fork"}:
            if len(args) < 2:
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Usage: %parru_channel branch <new_name> [--ro]",
                )
            new_name = args[1]
            read_only = "--ro" in args[2:] or "--read-only" in args[2:]
            branched = self._session.branch_channel(new_name, read_only=read_only)
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=(
                    f"Branched and switched to channel {branched.name} "
                    f"(id={branched.channel_id}, parent={branched.parent_channel_id}, "
                    f"token={branched.token}, ro={branched.read_only})"
                ),
            )

        if sub == "ls":
            return self._magic_channel_ls(args[1:])

        if sub in {"mv", "move"}:
            if len(args) != 3:
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Usage: %parru_channel mv <from_path> <to_path>",
                )
            active = self._session.channel_info()
            change_id = self._active_workspace().move_path(active.channel_id, args[1], args[2])
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=(
                    f"Moved {args[1]!r} -> {args[2]!r} on channel {active.name} "
                    f"(change={change_id[:12]})"
                ),
            )

        if sub == "switch":
            if len(args) != 2:
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Usage: %parru_channel switch <name_or_token>",
                )
            target = args[1]
        elif len(args) == 1:
            target = args[0]
        else:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=(
                    "Usage: %parru_channel "
                    "[show|list|ls [dir] [--limit N] [--cursor C]|mv <from> <to>|"
                    "switch <name>|branch <new_name> [--ro]]"
                ),
            )

        switched = self._session.switch_channel(target)
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=(
                f"Switched to channel {switched.name} "
                f"(id={switched.channel_id}, token={switched.token}, ro={switched.read_only})"
            ),
        )

    def _magic_channel_ls(self, args: list[str]) -> FrontendResult:
        dir_path = ""
        cursor: str | None = None
        limit = 256
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "--cursor" and idx + 1 < len(args):
                cursor = args[idx + 1]
                idx += 2
            elif tok == "--limit" and idx + 1 < len(args):
                try:
                    limit = int(args[idx + 1])
                except ValueError:
                    return FrontendResult(
                        kind="magic",
                        succeeded=False,
                        error_output=f"Invalid --limit value: {args[idx + 1]!r}",
                    )
                idx += 2
            elif tok.startswith("--"):
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output=(
                        f"Unknown option for %parru_channel ls: {tok!r}. "
                        "Usage: %parru_channel ls [dir] [--limit N] [--cursor C]"
                    ),
                )
            elif not dir_path:
                dir_path = tok
                idx += 1
            else:
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Usage: %parru_channel ls [dir] [--limit N] [--cursor C]",
                )
        active = self._session.channel_info()
        page = self._active_workspace().list_dir(
            active.channel_id,
            dir_path=dir_path,
            cursor=cursor,
            limit=limit,
        )
        label = dir_path or "/"
        if not page.entries:
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=f"Channel {active.name}:{label} (empty)",
            )
        lines = [f"Channel {active.name}:{label} ({len(page.entries)} entry(s)):"]
        for entry in page.entries:
            kind_tag = "dir " if entry.stat.kind == "directory" else "file"
            lines.append(f"  {kind_tag} {entry.name} ({entry.stat.byte_length} B)")
        if page.next_cursor is not None:
            lines.append(f"  next_cursor={page.next_cursor}")
        return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

    def _magic_diff(self, args: list[str]) -> FrontendResult:
        if len(args) > 1:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_diff [base_channel]",
            )
        other = args[0] if args else None
        diffs = self._session.diff_channel(other)
        active = self._session.channel_info()
        if not diffs:
            target_label = other or (
                f"parent#{active.parent_channel_id}"
                if active.parent_channel_id is not None
                else "none"
            )
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=f"No differences on channel {active.name} (vs {target_label}).",
            )
        lines = [f"Diff for channel {active.name} ({len(diffs)} path(s)):"]
        for item in diffs:
            base_sz = "-" if item.base_bytes is None else f"{item.base_bytes}B"
            branch_sz = "-" if item.branch_bytes is None else f"{item.branch_bytes}B"
            lines.append(f"  {item.kind:<8} {item.path} ({base_sz} -> {branch_sz})")
        return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

    def _magic_conflicts(self, args: list[str]) -> FrontendResult:
        if len(args) > 1:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_conflicts [path_prefix]",
            )
        prefix = args[0] if args else None
        conflicts = self._session.list_conflicts(prefix)
        active = self._session.channel_info()
        if not conflicts:
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=f"No structured conflicts on channel {active.name}.",
            )
        lines = [f"Structured conflicts on channel {active.name} ({len(conflicts)}):"]
        for conflict in conflicts:
            lines.append(
                f"  conflict#{conflict.conflict_id} path={conflict.path} "
                f"kind={conflict.kind} offset={conflict.byte_offset}"
            )
            for side in conflict.sides:
                preview_hex = side.preview_bytes[:24].hex()
                lines.append(
                    f"    side change={side.change_id[:12]} bytes={side.total_bytes} "
                    f"preview_hex={preview_hex}"
                )
        return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

    def _magic_bundle(self, args: list[str]) -> FrontendResult:
        if not args or args[0] == "list":
            allowed, loaded = self._session.list_bundles()
            lines = [
                f"Loaded bundles: {', '.join(loaded) if loaded else '(none)'}",
                f"Allowed bundles: {', '.join(allowed) if allowed else '(none)'}",
            ]
            avail_fn = getattr(self._session, "available_bundles", None)
            if callable(avail_fn):
                avail = avail_fn()
                if avail:
                    lines.append(f"Available dynamic bundles: {', '.join(avail)}")
            return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

        bundle_name = args[1] if args[0] == "load" and len(args) == 2 else args[0]
        if len(args) > 2 or (args[0] == "load" and len(args) != 2):
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_bundle [list | load <name> | <name>]",
            )
        loaded_after = self._session.load_bundle(bundle_name)
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=f"Loaded bundle {bundle_name!r}. Active bundles: {', '.join(loaded_after)}",
        )

    def _magic_link(self, args: list[str]) -> FrontendResult:
        if not args or args[0] == "list":
            avail_fn = getattr(self._session, "available_bundles", None)
            linked_fn = getattr(self._session, "linked_bundles", None)
            supports_dyn = bool(getattr(self._session, "supports_dynamic_linking", False))
            avail = tuple(avail_fn()) if callable(avail_fn) else ()
            linked = tuple(linked_fn()) if callable(linked_fn) else ()
            auto_link = bool(getattr(self._session, "auto_link_enabled", False))
            lines = [
                f"Dynamic linking supported: {supports_dyn} (auto_link={auto_link})",
                f"Linked bundles: {', '.join(linked) if linked else '(none)'}",
                f"Available bundles: {', '.join(avail) if avail else '(none)'}",
            ]
            return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

        use_simd128 = False
        targets: list[str] = []
        for tok in args:
            if tok == "--simd128":
                use_simd128 = True
            elif tok.startswith("-"):
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Usage: %parru_link [list | <bundle> [--simd128]]",
                )
            else:
                targets.append(tok)
        if len(targets) != 1:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_link [list | <bundle> [--simd128]]",
            )
        linker_fn = getattr(self._session, "link_bundle", None)
        if not callable(linker_fn):
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Active session does not support dynamic linking.",
            )
        spec = targets[0]
        if use_simd128 and ":" not in spec and "+" not in spec:
            spec = f"{spec}:simd128"
        receipt = linker_fn(spec)
        newly = ", ".join(str(x) for x in receipt.get("newly_linked", ())) or "(already linked)"
        all_linked = ", ".join(str(x) for x in receipt.get("all_linked", ()))
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=(
                f"Linked {receipt.get('requested')}:{receipt.get('variant')} "
                f"(new=[{newly}], active=[{all_linked}], "
                f"extensions={receipt.get('extensions_registered', 0)})"
            ),
        )

    def _magic_install(self, args: list[str]) -> FrontendResult:
        layout: Literal["zip", "directory"] = "zip"
        offline = False
        precompile_pyc = True
        packages: list[str] = []
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "--offline":
                offline = True
                idx += 1
            elif tok == "--no-pyc":
                precompile_pyc = False
                idx += 1
            elif tok.startswith("--layout="):
                val = tok.split("=", 1)[1]
                if val not in ("zip", "directory"):
                    return FrontendResult(
                        kind="magic",
                        succeeded=False,
                        error_output=(
                            f"Invalid --layout value {val!r}; expected 'zip' or 'directory'"
                        ),
                    )
                layout = "zip" if val == "zip" else "directory"
                idx += 1
            elif tok == "--layout" and idx + 1 < len(args):
                val = args[idx + 1]
                if val not in ("zip", "directory"):
                    return FrontendResult(
                        kind="magic",
                        succeeded=False,
                        error_output=(
                            f"Invalid --layout value {val!r}; expected 'zip' or 'directory'"
                        ),
                    )
                layout = "zip" if val == "zip" else "directory"
                idx += 2
            elif tok.startswith("-"):
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output=(
                        f"Unknown option for %parru_install: {tok!r}. "
                        "Usage: %parru_install [--layout=zip|directory] "
                        "[--offline] [--no-pyc] <pkg>..."
                    ),
                )
            else:
                packages.append(tok)
                idx += 1
        if not packages:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=(
                    "Usage: %parru_install [--layout=zip|directory] [--offline] [--no-pyc] <pkg>..."
                ),
            )
        installer = getattr(self._session, "install_packages", None)
        if not callable(installer):
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Active session does not support pure-Python package installation.",
            )
        res = installer(
            packages,
            layout=layout,
            offline=offline,
            precompile_pyc=precompile_pyc,
        )
        dist_summary = ", ".join(f"{d.name}=={d.version}" for d in res.distributions)
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=(
                f"Installed {len(res.distributions)} package(s) ({res.file_count} files, "
                f"{res.total_bytes} B, layout={res.layout}, {res.elapsed_ms:.1f} ms): "
                f"{dist_summary}"
            ),
        )

    def _magic_stats(self, args: list[str]) -> FrontendResult:
        if args:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_stats",
            )
        stats = self._session.telemetry()
        ch = self._session.channel_info()
        uptime_ms = stats.warm_store_uptime_ns / 1_000_000.0
        ws = self._active_workspace()
        backend_desc = ws.backend
        if ws.duckdb_version is not None:
            backend_desc = f"{backend_desc} ({ws.duckdb_version})"
        lines = [
            f"Session: {stats.session_id} (channel={ch.name}, uptime={uptime_ms:.1f} ms)",
            f"PatchFS: backend={backend_desc}, native={ws.uses_native}",
            (
                f"Execution: cells={stats.cells_executed}, cancelled={stats.turns_cancelled}, "
                f"resets={stats.reset_count}, active_coop_tasks={stats.active_coop_tasks}"
            ),
            (
                f"Resources: fuel={stats.total_fuel_consumed}, "
                f"output_bytes={stats.total_output_bytes}, "
                f"linear_memory={stats.linear_memory_bytes}/{stats.linear_memory_limit_bytes} B, "
                f"objects={stats.cpython_objects_tracked}"
            ),
            (
                f"Bundles: loaded=[{', '.join(stats.loaded_bundles)}] "
                f"allowed=[{', '.join(stats.allowed_bundles)}]"
            ),
        ]
        vault = getattr(self._session, "secret_vault", None) or self._hub.secret_vault
        if vault is not None:
            provider_label = vault.provider_scheme or "manifest"
            lines.append(
                f"Secrets: profile={vault.profile}, provider={provider_label}, "
                f"backend={vault.secretspec_backend}, as_path={vault.as_path_delivery}, "
                f"handles={len(vault.handles())}, redactor_patterns={vault.redactor_pattern_count}"
            )
        tls_pol = getattr(self._session, "tls_policy", None) or self._hub.tls_policy
        if tls_pol is not None:
            tls_mode = getattr(tls_pol, "mode", "disabled")
            lines.append(f"TLS: mode={tls_mode}")
        lines.append("L4 Arenas:")
        lines.extend(
            f"  - {arena.name}: {arena.allocated_bytes}/{arena.capacity_bytes} B "
            f"(peak={arena.peak_bytes} B, live={arena.live_allocations})"
            for arena in stats.l4_arenas
        )
        return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

    def _magic_reset(self, args: list[str]) -> FrontendResult:
        hard = "--hard" in args
        clear_history = "--clear-history" in args or hard
        unload_bundles = "--unload-bundles" in args or hard
        unknown = [a for a in args if a not in {"--hard", "--clear-history", "--unload-bundles"}]
        if unknown:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=(
                    f"Unknown flag(s) for %parru_reset: {', '.join(unknown)}. "
                    "Allowed: --hard, --clear-history, --unload-bundles"
                ),
            )
        self._session.reset_state(
            ResetOptions(
                clear_namespace=True,
                clear_history=clear_history,
                run_gc=True,
                unload_dynamic_bundles=unload_bundles,
            ),
            hard=hard,
        )
        mode = "hard" if hard else "soft"
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=f"Reset warm session {self._session.session_id} ({mode}).",
        )

    def _magic_attach(self, args: list[str]) -> FrontendResult:
        if not args:
            sessions = self._hub.list_session_ids()
            lines = [f"Active session: {self._session.session_id}", "Available sessions:"]
            for sid in sessions:
                marker = "*" if sid == self._session.session_id else " "
                lines.append(f"  {marker} {sid}")
            return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))
        if len(args) != 1:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_attach <session_id>",
            )
        target_id = args[0]
        attached = self._hub.get(target_id)
        self._session = attached
        stats = attached.telemetry()
        ch = attached.channel_info()
        return FrontendResult(
            kind="magic",
            succeeded=True,
            output=(
                f"Attached to warm session {attached.session_id} "
                f"(channel={ch.name}, cells={stats.cells_executed})"
            ),
        )

    def _magic_env(self, args: list[str]) -> FrontendResult:
        if not args or args[0] == "list":
            list_fn = getattr(self._session, "list_envs", None)
            envs = tuple(list_fn()) if callable(list_fn) else ()
            cur = getattr(self._session, "current_env", None)
            cur_name = None if cur is None else str(cur.name)
            lines = [f"Active env: {cur_name or '<none>'}", f"Configured envs: {list(envs)}"]
            supply = getattr(self._session, "supply", None)
            if supply is not None:
                lines.append(f"Supply packages: {sorted(supply.packages)}")
                lines.append(f"Supply bundles: {list(supply.bundles)}")
            return FrontendResult(kind="magic", succeeded=True, output="\n".join(lines))

        sub = args[0]
        if sub == "show":
            cur = getattr(self._session, "current_env", None)
            if cur is None:
                return FrontendResult(kind="magic", succeeded=True, output="No active env.")
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=(
                    f"env={cur.name} prefix={cur.prefix} "
                    f"packages={list(cur.python_packages)} "
                    f"bundles={list(cur.native_bundles)} "
                    f"excluded={list(cur.excluded_from_supply)} "
                    f"denied_bundles={list(cur.denied_bundles)}"
                ),
            )
        if sub == "activate" and len(args) >= 2:
            env_name = args[1]
            link_now = "--link-now" in args[2:]
            act_fn = getattr(self._session, "activate_env", None)
            if not callable(act_fn):
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Current session does not support activate_env.",
                )
            info = act_fn(env_name, link_now=link_now)
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=(
                    f"Activated env {info.name!r} (prefix={info.prefix}, "
                    f"packages={list(info.python_packages)}, bundles={list(info.native_bundles)})"
                ),
            )
        if sub == "sync":
            toml_path: str | None = args[1] if len(args) >= 2 else None
            sync_fn = getattr(self._session, "sync_toml", None)
            if not callable(sync_fn):
                return FrontendResult(
                    kind="magic",
                    succeeded=False,
                    error_output="Current session does not support sync_toml.",
                )
            sync_fn(toml_path)
            return FrontendResult(kind="magic", succeeded=True, output="Synced TOML supply.")
        return FrontendResult(
            kind="magic",
            succeeded=False,
            error_output=(
                "Usage: %parru_env [list|show|activate <name> [--link-now]|sync [<toml>]]"
            ),
        )

    def _magic_venv(self, args: list[str]) -> FrontendResult:
        from parru.uv_env import configure_uv_venv, inspect_uv_venv

        if not args:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output=(
                    "Usage: %parru_venv <configure|inspect> <path> [--prompt <p>] "
                    "[--clear] [--allow-existing]"
                ),
            )
        sub = args[0]
        if sub == "inspect" and len(args) == 2:
            try:
                info = inspect_uv_venv(args[1])
            except Exception as exc:
                return FrontendResult(kind="magic", succeeded=False, error_output=str(exc))
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=(
                    f"venv={info.root} python={info.python_version} "
                    f"is_uv={info.is_uv} dists={len(info.installed_distributions)}"
                ),
            )
        if sub == "configure" and len(args) >= 2:
            target = args[1]
            prompt: str | None = None
            clear = False
            allow_existing = False
            idx = 2
            while idx < len(args):
                tok = args[idx]
                if tok == "--prompt" and idx + 1 < len(args):
                    prompt = args[idx + 1]
                    idx += 2
                elif tok == "--clear":
                    clear = True
                    idx += 1
                elif tok == "--allow-existing":
                    allow_existing = True
                    idx += 1
                else:
                    return FrontendResult(
                        kind="magic",
                        succeeded=False,
                        error_output=f"Unknown %parru_venv flag: {tok!r}",
                    )
            try:
                info = configure_uv_venv(
                    target,
                    prompt=prompt,
                    clear=clear,
                    allow_existing=allow_existing,
                )
            except Exception as exc:
                return FrontendResult(kind="magic", succeeded=False, error_output=str(exc))
            return FrontendResult(
                kind="magic",
                succeeded=True,
                output=f"Configured uv venv {info.root} (python={info.python_version})",
            )
        return FrontendResult(
            kind="magic",
            succeeded=False,
            error_output=(
                "Usage: %parru_venv <configure|inspect> <path> [--prompt <p>] "
                "[--clear] [--allow-existing]"
            ),
        )

    def _magic_run(self, args: list[str]) -> FrontendResult:
        if len(args) != 1:
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Usage: %parru_run <script.py>",
            )
        run_fn = getattr(self._session, "run_script", None)
        if not callable(run_fn):
            return FrontendResult(
                kind="magic",
                succeeded=False,
                error_output="Current session does not support run_script.",
            )
        return self._run_turn("magic", lambda: run_fn(Path(args[0])))


def _interruptible_turn(
    session: SandboxWarmSession, evaluate: Callable[[], EvalResponse]
) -> EvalResponse:
    """Let the main thread process SIGINT while PyO3 is running in a worker."""
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context

    session._lock.check_new_turn()
    cancelled = threading.Event()
    owned = threading.Event()
    interrupted = False

    def request_interrupt(_signum: int, _frame: Any) -> None:
        # Python may run a signal handler inside any lock acquisition.
        nonlocal interrupted
        interrupted = True

    def run() -> EvalResponse:
        try:
            with session._lock.wait_for_turn(cancelled):
                owned.set()
                try:
                    return evaluate()
                finally:
                    owned.clear()
        except asyncio.CancelledError:
            raise KeyboardInterrupt from None

    previous = signal.signal(signal.SIGINT, request_interrupt)
    try:
        with ThreadPoolExecutor(max_workers=1) as worker:
            future = worker.submit(copy_context().run, run)
            while not future.done():
                if interrupted:
                    cancelled.set()
                    if owned.is_set():
                        cell = session.active_cell_id
                        if cell is not None and owned.is_set():
                            session.cancel(cell)
                            interrupted = False
                try:
                    return future.result(timeout=0.01)
                except TimeoutError:
                    continue
            return future.result()
    finally:
        signal.signal(signal.SIGINT, previous)


def _is_pip_magic(source: str) -> bool:
    return source == "%pip" or source.startswith("%pip ")


def parse_inspect_syntax(source: str) -> tuple[str, InspectDetail] | None:
    """Parse IPython `obj?` / `obj??` / `?obj` / `??obj` syntax on a single expression."""
    if "\n" in source:
        return None
    trailing = _TRAILING_INSPECT_RE.fullmatch(source)
    if trailing is not None:
        expr = str(trailing.group(1))
        detail = InspectDetail.VERBOSE if trailing.group(2) == "??" else InspectDetail.BRIEF
        return (expr, detail)
    leading = _LEADING_INSPECT_RE.fullmatch(source)
    if leading is not None:
        expr = str(leading.group(2))
        detail = InspectDetail.VERBOSE if leading.group(1) == "??" else InspectDetail.BRIEF
        return (expr, detail)
    return None


def format_inspect_result(result: InspectResult, detail: InspectDetail) -> str:
    """Format a live `InspectResult` for the host terminal."""
    lines = [f"Name:        {result.name}"]
    if result.type_name is not None:
        lines.append(f"Type:        {result.type_name}")
    if result.module_name is not None:
        lines.append(f"Module:      {result.module_name}")
    if result.signature is not None:
        lines.append(f"Signature:   {result.name}{result.signature}")
    if result.shape_summary is not None:
        lines.append(f"Shape:       {result.shape_summary}")
    if result.docstring is not None:
        lines.append("Docstring:")
        lines.append(result.docstring)
    if detail == InspectDetail.VERBOSE and result.source is not None:
        lines.append("Source:")
        lines.append(result.source)
    return "\n".join(lines)


def format_eval_exception(exc: EvalException) -> str:
    """Format a structured `EvalException` for the host terminal."""
    if exc.interrupted:
        detail = f": {exc.message}" if exc.message else ""
        return f"{exc.exception_type}{detail}"
    lines = ["Traceback (most recent call last):"]
    for frame in exc.frames:
        lines.append(f'  File "{frame.filename}", line {frame.line}, in {frame.function_name}')
        if frame.source_line is not None and frame.source_line != "":
            lines.append(f"    {frame.source_line}")
    if exc.message:
        lines.append(f"{exc.exception_type}: {exc.message}")
    else:
        lines.append(exc.exception_type)
    return "\n".join(lines)


def ipython_available() -> bool:
    """Return True when `IPython` is importable in the host Python 3.15.3+ venv."""
    return importlib.util.find_spec("IPython") is not None


def threading_is_main_thread() -> bool:
    """Return True when executing on the host process main thread (for SIGINT wiring)."""
    import threading

    return threading.current_thread() is threading.main_thread()


def _is_complete_python_input(source: str) -> bool:
    try:
        compiled = codeop.compile_command(source, "<parru-input>", "exec")
    except SyntaxError, OverflowError, ValueError:
        # Let eval_cell surface the exact syntax error cleanly.
        return True
    return compiled is not None


def main(
    argv: Sequence[str] | None = None,
    *,
    native_module: Any | None = None,
    package_cli: bool = False,
    require_target: bool = False,
    output_stream: io.TextIOBase | Any | None = None,
    error_stream: io.TextIOBase | Any | None = None,
) -> int:
    """CLI entry point for the host-side Parru terminal IPython/REPL frontend."""
    parser = argparse.ArgumentParser(
        prog="parru" if package_cli else "parru-ipython",
        description="Run Python in a Parru sandbox or open an interactive session.",
    )
    parser.add_argument("--version", action="version", version=f"parru {__version__}")
    parser.add_argument("--session-id", default=None, help="Explicit warm session_id to create.")
    parser.add_argument("--channel", default="main", help="Initial PatchFS channel name.")
    parser.add_argument(
        "--patchfs-root",
        default=None,
        help="Persistent host directory for DuckDB + fjall PatchFS storage.",
    )
    parser.add_argument(
        "--patchfs-backend",
        choices=("duckdb", "duckdb_in_memory", "in_memory"),
        default="duckdb",
        help="PatchFS graph backend when --patchfs-root is supplied (default: duckdb).",
    )
    parser.add_argument(
        "--secretspec",
        default=None,
        help="Path to a live secretspec.toml manifest to bind into the host secret vault.",
    )
    parser.add_argument(
        "--secretspec-profile",
        default="default",
        help="Active secretspec profile name (default: default).",
    )
    parser.add_argument(
        "--secretspec-provider",
        default=None,
        help="Optional secretspec provider override (e.g. 'env', 'dotenv:.env.production').",
    )
    parser.add_argument(
        "--secretspec-scope",
        default=None,
        help="Optional secretspec scope narrowing.",
    )
    parser.add_argument(
        "--secretspec-backend",
        choices=("auto", "native", "pypi"),
        default="auto",
        help="SecretSpec resolution backend (default: auto).",
    )
    parser.add_argument(
        "--secretspec-reason",
        default=None,
        help="Optional audit access reason forwarded to secretspec providers.",
    )
    parser.add_argument(
        "--secretspec-as-path",
        choices=("forbidden", "memory_vault", "ephemeral_file_lease"),
        default="forbidden",
        help="Host delivery policy for as_path=true secrets (default: forbidden).",
    )
    parser.add_argument(
        "--secretspec-retry-max-attempts",
        type=int,
        default=None,
        help="Optional provider retry attempt limit (1..=10) for native secretspec backend.",
    )
    parser.add_argument(
        "--secretspec-caller-name",
        default=None,
        help="Optional caller attribution integration name for secretspec audit records.",
    )
    parser.add_argument(
        "--secretspec-caller-version",
        default=None,
        help="Optional caller attribution version.",
    )
    parser.add_argument(
        "--secretspec-caller-operation",
        default=None,
        help="Optional caller attribution operation.",
    )
    parser.add_argument(
        "--secretspec-caller-resource",
        default=None,
        help="Optional caller attribution non-secret resource.",
    )
    parser.add_argument(
        "--bundle",
        action="append",
        default=[],
        help="Dynamic Wasm64 bundle to allow (repeatable).",
    )
    parser.add_argument(
        "--install",
        action="append",
        default=[],
        help="Pure-Python package to install into guest /lib/site-packages (repeatable).",
    )
    parser.add_argument(
        "--scientific",
        action="store_true",
        help="Boot the scientific wasm64 guest with bundled NumPy 2.6.0rc1 + SciPy 2.0.0rc1.",
    )
    parser.add_argument(
        "--scientific-simd128",
        action="store_true",
        help="Opt into the dual-gate simd128 scientific wasm64 guest.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sealed", action="store_true", help="Use the sealed CPython guest.")
    mode.add_argument(
        "--dynamic",
        action="store_true",
        help="Boot the lean dynamic wasm64 CPython core supporting on-demand dylink.0 bundles.",
    )
    parser.add_argument(
        "--link",
        action="append",
        default=[],
        help="Dynamic dylink.0 bundle to link on startup (repeatable, e.g. --link numpy).",
    )
    parser.add_argument(
        "--auto-link",
        action="store_true",
        help="Transparently link allowed numpy/scipy bundles on first import.",
    )
    parser.add_argument(
        "--toml",
        default=None,
        help="Path to parru.toml or pyproject.toml ([tool.parru]) for Tier-1/2 env config.",
    )
    parser.add_argument(
        "--env",
        default=None,
        help="Tier-2 Python environment name to activate on startup.",
    )
    parser.add_argument(
        "--cdn-index",
        default=None,
        help="CDN mirror spec (r2:<url>, github:<owner>/<repo>@<tag>, https://..., file://...).",
    )
    parser.add_argument(
        "--cdn-cache",
        default=None,
        help="Optional SHA-256 content-addressed artifact cache directory.",
    )
    parser.add_argument(
        "--supply-bundles",
        default=None,
        help="Comma-separated Tier-1 native bundle subset (e.g. numpy).",
    )
    parser.add_argument(
        "-c",
        "--exec",
        dest="exec_code",
        default=None,
        help="Execute a single cell or %%parru_* magic non-interactively and exit.",
    )
    parser.add_argument(
        "--no-ipython",
        action="store_true",
        help="Force pure-stdlib host REPL even if IPython is installed.",
    )
    parser.add_argument("script", nargs="?", help="Python source file to execute in Wasm.")
    parser.add_argument("--memory", type=int, help="Guest memory limit in MiB.")
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TURN_TIMEOUT_MS,
        help="Wall clock limit per cell in milliseconds (0 disables).",
    )
    parser.add_argument("--fuel", type=int, help="Positive Wasm instruction budget per cell.")
    parser.add_argument("--durability", choices=("strict", "ephemeral"), default="strict")
    parser.add_argument("--env-toml", help="Host HTTP policy from a Parru TOML manifest.")
    parsed = parser.parse_args(list(argv) if argv is not None else None)
    if require_target and parsed.script is None and parsed.exec_code is None:
        parser.error("parru run requires SCRIPT or -c CODE")
    if parsed.script is not None and parsed.exec_code is not None:
        parser.error("Specify either a script or -c")
    if parsed.memory is not None and parsed.memory < 1:
        parser.error("--memory must be positive")
    if parsed.timeout < 0:
        parser.error("--timeout must be nonnegative")
    if parsed.fuel is not None and parsed.fuel < 1:
        parser.error("--fuel must be positive")
    if parsed.sealed and (parsed.link or parsed.auto_link or parsed.toml or parsed.env):
        parser.error("--sealed cannot link dynamic bundles or environments")
    if parsed.dynamic and (parsed.scientific or parsed.scientific_simd128):
        parser.error("Select either a dynamic guest or a scientific image")
    err = sys.stderr if error_stream is None else error_stream
    selected_native = native_module if native_module is not None else load_native_module()

    secret_vault: HostSecretVault | None = None
    try:
        if parsed.patchfs_root is not None:
            backend = PatchFsBackend(parsed.patchfs_backend)
            if backend == PatchFsBackend.DUCKDB:
                workspace = HostPatchWorkspace.open_duckdb(
                    Path(parsed.patchfs_root),
                    native_module=selected_native,
                    initial_channel=parsed.channel,
                    durability=parsed.durability,
                )
            else:
                if selected_native is None:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.NOT_INITIALIZED,
                        f"--patchfs-root with backend={backend.value!r} requires "
                        "compiled parru._native extension",
                    )
                workspace = HostPatchWorkspace.open(
                    root=Path(parsed.patchfs_root),
                    backend=backend,
                    native_module=selected_native,
                    initial_channel=parsed.channel,
                    durability=parsed.durability,
                )
        else:
            workspace = None

        if parsed.secretspec is not None:
            from parru.secrets import (
                AsPathDeliveryMode,
                SecretSpecBackend,
                SecretSpecCallerContext,
                SecretSpecRuntimeConfig,
            )

            caller = (
                None
                if parsed.secretspec_caller_name is None
                else SecretSpecCallerContext(
                    name=parsed.secretspec_caller_name,
                    version=parsed.secretspec_caller_version,
                    operation=parsed.secretspec_caller_operation,
                    resource=parsed.secretspec_caller_resource,
                )
            )
            ss_cfg = SecretSpecRuntimeConfig.from_manifest(
                Path(parsed.secretspec),
                profile=parsed.secretspec_profile,
                provider=parsed.secretspec_provider,
                scope=parsed.secretspec_scope,
                reason=parsed.secretspec_reason,
                caller=caller,
                retry_max_attempts=parsed.secretspec_retry_max_attempts,
                as_path_delivery=AsPathDeliveryMode(parsed.secretspec_as_path),
                backend=SecretSpecBackend(parsed.secretspec_backend),
            )
            secret_vault = HostSecretVault.from_secretspec_config(
                ss_cfg,
                native_module=selected_native,
            )

        selected_registry: Any | None = None
        selected_supply: Any | None = None
        from parru._artifacts import ArtifactResolutionError, resolve_cdn_config

        try:
            cdn_cfg = resolve_cdn_config(
                index=parsed.cdn_index,
                cache_dir=parsed.cdn_cache,
            )
        except ArtifactResolutionError as exc:
            raise ValueError(str(exc)) from None
        if cdn_cfg is not None:
            from parru.uv_env import ArtifactRegistry

            selected_registry = ArtifactRegistry(
                [cdn_cfg.index],
                cache_dir=cdn_cfg.cache_dir,
                release_tag=cdn_cfg.release_tag,
                offline=cdn_cfg.offline,
                allow_http_plaintext=cdn_cfg.allow_http,
            )
        if parsed.toml is not None:
            from parru.uv_env import RuntimePackageSupply

            selected_supply = RuntimePackageSupply.from_toml(
                parsed.toml,
                registry=selected_registry,
                allow_scientific_v128=bool(parsed.scientific_simd128),
            )
        elif parsed.supply_bundles is not None:
            from parru.uv_env import RuntimePackageSupply

            sb_list = [b.strip() for b in parsed.supply_bundles.split(",") if b.strip()]
            selected_supply = RuntimePackageSupply.from_packages(
                bundles=sb_list,
                registry=selected_registry,
                allow_scientific_v128=bool(parsed.scientific_simd128),
            )

        hub = WarmSessionHub(
            workspace=workspace,
            secret_vault=secret_vault,
            native_module=selected_native,
            supply=selected_supply,
            registry=selected_registry,
            memory_limit_bytes=None if parsed.memory is None else parsed.memory * 1024 * 1024,
            turn_timeout_ms=parsed.timeout,
            consume_fuel=parsed.fuel is not None,
            durability=parsed.durability,
        )
        bundles = tuple(parsed.bundle) if parsed.bundle else ("sqlite", "numpy", "scipy", "polars")
        use_dyn = bool(
            parsed.dynamic
            or not (parsed.sealed or parsed.scientific or parsed.scientific_simd128)
            or parsed.link
            or parsed.auto_link
            or selected_supply is not None
            or parsed.env is not None
        )
        session = hub.create_session(
            session_id=parsed.session_id,
            channel_name=parsed.channel,
            allowed_bundles=bundles,
            secret_vault=secret_vault,
            packages=tuple(parsed.install),
            scientific=bool((parsed.scientific or parsed.scientific_simd128) and not use_dyn),
            allow_scientific_v128=bool(parsed.scientific_simd128),
            dynamic=use_dyn,
            bundles=tuple(parsed.link),
            auto_link_bundles=bool(parsed.auto_link),
            supply=selected_supply,
            registry=selected_registry,
            env=parsed.env,
            toml_path=parsed.toml,
            turn_fuel=parsed.fuel,
            http_toml_path=parsed.env_toml,
        )
    except (OSError, ValueError, OverflowError) as exc:
        if secret_vault is not None:
            secret_vault.close()
        err.write(f"parru: {exc}\n")
        return 2
    except WarmSessionProtocolError as exc:
        if secret_vault is not None:
            secret_vault.close()
        err.write(f"parru-ipython error ({exc.code.value}): {exc.message}\n")
        err.flush()
        return 2

    try:
        frontend = ParruTerminalFrontend(
            session,
            hub=hub,
            output_stream=output_stream,
            error_stream=error_stream,
        )
        if parsed.script is not None:
            script = Path(parsed.script)
            code = script.read_text(encoding="utf-8-sig")
            if not isinstance(session, SandboxWarmSession):
                raise ValueError("Scripts require a CPython session")
            session.prepare(f"__file__ = {str(script)!r}\n__import__('sys').argv = [__file__]")
            response = session.eval_cell(code, filename=str(script))
            out = sys.stdout if output_stream is None else output_stream
            out.write(response.stdout)
            out.flush()
            err.write(response.stderr)
            if response.exception is not None:
                err.write(format_eval_exception(response.exception) + "\n")
            if response.truncated:
                err.write("parru: output truncated at the session limit\n")
            err.flush()
            return 0 if response.succeeded and not response.truncated else 1
        if parsed.exec_code is not None:
            result = frontend.execute_input(parsed.exec_code, emit=True)
            if result.eval_response is not None and result.eval_response.truncated:
                err.write("parru: output truncated at the session limit\n")
                return 1
            return 0 if result.succeeded else 1
        return frontend.launch_interactive(prefer_ipython=not parsed.no_ipython)
    except (OSError, ValueError, WarmSessionProtocolError) as exc:
        err.write(f"parru: {exc}\n")
        return 1
    finally:
        close_fn = getattr(session, "close", None)
        if callable(close_fn):
            close_fn()
        if secret_vault is not None:
            secret_vault.close()


if __name__ == "__main__":
    raise SystemExit(main())
