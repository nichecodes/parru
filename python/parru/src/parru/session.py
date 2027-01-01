"""Typed Python 3.15.3+ warm REPL session protocol and in-process host bridge.

Exposes `wit/runtime/deps/parru-repl.wit` (`parru:repl/session@0.3.0`) and
`docs/architecture/parru-spec.md` (§3.4), optionally bridging to the Pure
PyO3 `0.30.1` native extension (`parru._native`) when built, with a clean
pure-Python host double for offline unit testing.
"""

import asyncio
import contextlib
import hashlib
import importlib
import importlib.util
import inspect
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Protocol, Self, override, runtime_checkable
lazy from collections.abc import Callable, Coroutine, Iterable, Mapping, Sequence
lazy from pathlib import Path
lazy from types import ModuleType

from parru.embedded import (
    FilePolicy,
    HostFunctions,
    HttpApproval,
    HttpRules,
    _binding_code,
    _call_code,
    _close_session,
    _dispatch,
    _dispatch_resource_method,
    _dispatch_wit,
    _fs_policy_json,
    _http_rules_json,
    _identifier,
    _SessionLock,
    _variable_code,
    _wait_worker,
)

REDACTED_PLACEHOLDER = "[REDACTED]"
_REDACTED_BYTES = REDACTED_PLACEHOLDER.encode("ascii")
DEFAULT_LINEAR_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024
DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_WORKSPACE_BYTES = 1024 * 1024 * 1024
DEFAULT_TURN_TIMEOUT_MS = 120_000
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_DEFAULT_LINEAR_MEMORY_LIMIT_BYTES = DEFAULT_LINEAR_MEMORY_LIMIT_BYTES
_DEFAULT_ALLOWED_BUNDLES: tuple[str, ...] = ("sqlite", "numpy", "scipy", "polars")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_DOTTED_EXPR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
_COMPLETION_TOKEN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_0-9]*)*)\Z")
_BUNDLE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_DEFAULT_WARM_POOL_LOCK = threading.Lock()
_DEFAULT_WARM_POOLS: dict[tuple[int, bool, bool, int | None], Any] = {}


def _get_default_warm_pool(
    selected_native: ModuleType,
    *,
    allow_scientific_v128: bool,
    consume_fuel: bool = False,
    backing_capacity_bytes: int | None = None,
) -> Any:
    key = (
        id(selected_native),
        bool(allow_scientific_v128),
        bool(consume_fuel),
        backing_capacity_bytes,
    )
    with _DEFAULT_WARM_POOL_LOCK:
        pool = _DEFAULT_WARM_POOLS.get(key)
        if pool is not None:
            return pool
        pool_cls = getattr(selected_native, "PyWarmEnginePool", None)
        if pool_cls is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "parru._native.PyWarmEnginePool is missing; rebuild parru-py",
            )
        if backing_capacity_bytes is not None:
            pool = pool_cls(
                allow_scientific_v128=allow_scientific_v128,
                consume_fuel=consume_fuel,
                backing_capacity_bytes=backing_capacity_bytes,
            )
        elif consume_fuel:
            pool = pool_cls(
                allow_scientific_v128=bool(allow_scientific_v128),
                consume_fuel=True,
            )
        else:
            pool = pool_cls(allow_scientific_v128=True) if allow_scientific_v128 else pool_cls()
        _DEFAULT_WARM_POOLS[key] = pool
        return pool


class SessionErrorCode(StrEnum):
    """Session-level protocol error categories matching `parru:repl/session`."""

    BUSY = "busy"
    INVALID_INPUT = "invalid_input"
    NOT_INITIALIZED = "not_initialized"
    CANCELLED = "cancelled"
    MEMORY_EXHAUSTED = "memory_exhausted"
    INTERNAL = "internal"


class WarmSessionProtocolError(RuntimeError):
    """Typed session-level protocol failure (distinct from guest Python exceptions)."""

    def __init__(self, code: SessionErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CompletionKind(StrEnum):
    """Semantic category for host IPython completion candidates."""

    MODULE = "module"
    CLASS_DEF = "class_def"
    FUNCTION = "function"
    VARIABLE = "variable"
    ATTRIBUTE = "attribute"
    KEYWORD = "keyword"
    PATH = "path"
    OTHER = "other"


class InspectDetail(StrEnum):
    """Introspection verbosity matching IPython `?` (`brief`) vs `??` (`verbose`)."""

    BRIEF = "brief"
    VERBOSE = "verbose"


class CancelDisposition(StrEnum):
    """Outcome of a cell cancellation request."""

    SIGNALLED = "signalled"
    NO_ACTIVE_CELL = "no_active_cell"
    ALREADY_CANCELLING = "already_cancelling"
    STALE_CELL = "stale_cell"


class PatchFsBackend(StrEnum):
    """Supported PatchFS graph backends for `HostPatchWorkspace`."""

    IN_MEMORY = "in_memory"
    DUCKDB = "duckdb"
    DUCKDB_IN_MEMORY = "duckdb_in_memory"


class PatchFsDurability(StrEnum):
    """PatchFS commit durability mode (`strict` by default; `ephemeral` for throwaway sandboxes)."""

    STRICT = "strict"
    EPHEMERAL = "ephemeral"


@dataclass(frozen=True, slots=True)
class NodeStatSummary:
    """Non-POSIX metadata for a PatchFS byte stream or directory."""

    path: str
    kind: Literal["byte_stream", "directory"]
    byte_length: int
    latest_change: str
    modified_unix_ns: int
    has_conflicts: bool


@dataclass(frozen=True, slots=True)
class TreeEntrySummary:
    """Immediate directory entry returned by cursor-paginated `list_dir()`."""

    name: str
    path: str
    stat: NodeStatSummary


@dataclass(frozen=True, slots=True)
class ListDirPageSummary:
    """Cursor-paginated directory listing page."""

    entries: tuple[TreeEntrySummary, ...]
    next_cursor: str | None = None


@dataclass(frozen=True, slots=True)
class SecretPolicySpec:
    """Declarative per-secret access and redaction policy for `HostSecretVault`."""

    name: str
    required: bool = True
    allow_guest_read_only_bytes: bool = False
    allowed_headers: tuple[str, ...] = ()
    redact_in_output: bool = True
    allow_as_path: bool = False
    allow_generation: bool = False


@dataclass(frozen=True, slots=True)
class SecretDescriptorSummary:
    """Non-secret metadata describing a bound opaque secret handle."""

    raw_id: int
    name: str
    allow_guest_read_only_bytes: bool
    allowed_headers: tuple[str, ...]
    redact_in_output: bool
    allow_as_path: bool = False
    allow_generation: bool = False


@dataclass(frozen=True, slots=True)
class EvalRequest:
    """Input payload for evaluating a Python cell in a persistent warm namespace."""

    cell_id: int
    code: str
    filename: str | None = None
    channel_token: str | None = None
    store_history: bool = True
    silent: bool = False


@dataclass(frozen=True, slots=True)
class MimeBundleEntry:
    """MIME-typed display entry emitted from expression evaluation."""

    mime_type: str
    data: bytes


@dataclass(frozen=True, slots=True)
class TracebackFrame:
    """Single structured Python traceback frame (internal host frames omitted)."""

    filename: str
    line: int
    column: int | None
    function_name: str
    source_line: str | None


@dataclass(frozen=True, slots=True)
class EvalException:
    """Structured Python exception report."""

    exception_type: str
    message: str
    frames: tuple[TracebackFrame, ...] = ()
    interrupted: bool = False


@dataclass(frozen=True, slots=True)
class EvalResponse:
    """Structured result of evaluating a cell inside a persistent warm interpreter."""

    cell_id: int
    execution_count: int
    succeeded: bool
    result_repr: str | None = None
    stdout: str = ""
    stderr: str = ""
    display_bundle: tuple[MimeBundleEntry, ...] = ()
    exception: EvalException | None = None
    elapsed_ns: int = 0
    cancelled: bool = False
    truncated: bool = False
    store_generation: int = 0
    interpreter_reset: bool = False


@dataclass(frozen=True, slots=True)
class CompletionItem:
    """Single tab-completion candidate resolved from the live namespace."""

    text: str
    kind: CompletionKind
    type_hint: str | None = None
    signature: str | None = None


@dataclass(frozen=True, slots=True)
class CompletionResult:
    """Completion UTF-8 byte span and candidates returned to the host completer."""

    cursor_start: int
    cursor_end: int
    matches: tuple[CompletionItem, ...]


@dataclass(frozen=True, slots=True)
class InspectResult:
    """Live object introspection result (`?` / `??`)."""

    found: bool
    name: str
    type_name: str | None = None
    signature: str | None = None
    docstring: str | None = None
    source: str | None = None
    shape_summary: str | None = None
    module_name: str | None = None


@dataclass(frozen=True, slots=True)
class ResetOptions:
    """Controls for resetting interpreter state while keeping the warm Store alive."""

    clear_namespace: bool = True
    clear_history: bool = False
    run_gc: bool = True
    unload_dynamic_bundles: bool = False


@dataclass(frozen=True, slots=True)
class ArenaStats:
    """Per-arena memory telemetry reported by the L4-OS allocator."""

    name: str
    allocated_bytes: int
    capacity_bytes: int
    peak_bytes: int
    live_allocations: int


@dataclass(frozen=True, slots=True)
class SessionTelemetry:
    """Live warm-Store, arena, bundle, and CPython 3.15 session telemetry."""

    session_id: str
    warm_store_uptime_ns: int
    cells_executed: int
    turns_cancelled: int
    active_coop_tasks: int
    linear_memory_bytes: int
    linear_memory_limit_bytes: int
    total_fuel_consumed: int
    total_output_bytes: int
    reset_count: int
    l4_arenas: tuple[ArenaStats, ...]
    allowed_bundles: tuple[str, ...]
    loaded_bundles: tuple[str, ...]
    cpython_objects_tracked: int
    peak_linear_memory_bytes: int = 0
    output_truncated: bool = False
    truncated_cell_count: int = 0
    store_generation: int = 0
    fuel_enabled: bool = False
    turn_timeout_ms: int = DEFAULT_TURN_TIMEOUT_MS


@dataclass(frozen=True, slots=True)
class ChannelSummary:
    """Metadata describing a branchable PatchFS channel."""

    channel_id: int
    token: str
    name: str
    read_only: bool
    head_state: str
    parent_channel_id: int | None = None


@dataclass(frozen=True, slots=True)
class ChannelDiffItem:
    """Single path difference between two PatchFS channels."""

    path: str
    kind: Literal["added", "deleted", "modified"]
    base_change: str | None = None
    branch_change: str | None = None
    base_bytes: int | None = None
    branch_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class ConflictSideSummary:
    """One competing change side of a structured PatchFS conflict."""

    change_id: str
    preview_bytes: bytes
    total_bytes: int


@dataclass(frozen=True, slots=True)
class ConflictSummary:
    """Structured graph conflict record (zero inline conflict markers)."""

    conflict_id: int
    path: str
    kind: str
    byte_offset: int
    sides: tuple[ConflictSideSummary, ...]


@runtime_checkable
class WarmReplSession(Protocol):
    """Host-side Python 3.15.3+ protocol for a live warm Parru REPL session."""

    @property
    def session_id(self) -> str: ...

    def eval_cell(
        self,
        code: str,
        *,
        filename: str | None = None,
        store_history: bool = True,
        silent: bool = False,
    ) -> EvalResponse: ...

    def complete(
        self,
        code: str,
        cursor_byte_offset: int | None = None,
    ) -> CompletionResult: ...

    def inspect(
        self,
        expression: str,
        detail: InspectDetail = InspectDetail.BRIEF,
    ) -> InspectResult: ...

    def cancel(self, cell_id: int | None = None) -> CancelDisposition: ...

    def reset_state(
        self,
        options: ResetOptions | None = None,
        *,
        hard: bool = False,
    ) -> None: ...

    def telemetry(self) -> SessionTelemetry: ...

    def channel_info(self) -> ChannelSummary: ...

    def list_channels(self) -> tuple[ChannelSummary, ...]: ...

    def switch_channel(self, name_or_token: str) -> ChannelSummary: ...

    def branch_channel(self, new_name: str, *, read_only: bool = False) -> ChannelSummary: ...

    def diff_channel(self, other_name: str | None = None) -> tuple[ChannelDiffItem, ...]: ...

    def list_conflicts(self, path_prefix: str | None = None) -> tuple[ConflictSummary, ...]: ...

    def load_bundle(self, bundle_name: str) -> tuple[str, ...]: ...

    def list_bundles(self) -> tuple[tuple[str, ...], tuple[str, ...]]: ...


def load_native_module() -> ModuleType | None:
    """Attempt to import the compiled Pure PyO3 `parru._native` extension."""
    name = "parru._native"
    if name in sys.modules:
        return importlib.import_module(name)
    if importlib.util.find_spec(name) is None:
        return None
    from parru._duckdb_loader import ensure_duckdb_preloaded

    ensure_duckdb_preloaded(required=True)
    return importlib.import_module(name)


def load_native_extension_from_path(
    artifact: Path,
    *,
    staging_dir: Path | None = None,
) -> ModuleType:
    """Explicitly load a compiled `parru._native` cdylib into Python 3.15.3+.

    On macOS, refuses to `dlopen` a dylib linked directly against `libpython`
    (build with `--features extension-module` so symbols resolve via
    `-undefined dynamic_lookup`).
    """
    if not artifact.is_file():
        raise WarmSessionProtocolError(
            SessionErrorCode.NOT_INITIALIZED,
            f"native extension artifact not found: {artifact.name}",
        )
    if sys.platform == "darwin":
        otool = subprocess.run(  # noqa: S603
            ["/usr/bin/otool", "-L", str(artifact)],
            capture_output=True,
            text=True,
            check=False,
        )
        dep_lines = otool.stdout.splitlines()[1:]
        if otool.returncode != 0 or any("libpython" in line for line in dep_lines):
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "native cdylib links libpython directly; build with `--features extension-module`",
            )

    import sysconfig

    gil_disabled = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    if gil_disabled and artifact.name.endswith(".abi3.so"):
        raise WarmSessionProtocolError(
            SessionErrorCode.NOT_INITIALIZED,
            f"cannot load abi3 extension {artifact.name!r} into free-threaded Python; "
            "build a cp315-cp315t free-threaded artifact",
        )

    if artifact.name.startswith("_native") and artifact.suffix == ".so":
        target = artifact
    else:
        if gil_disabled:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                f"cannot stage {artifact.name!r} as abi3 extension into free-threaded Python; "
                "build a cp315-cp315t free-threaded artifact",
            )
        stage_root = staging_dir or Path(tempfile.mkdtemp(prefix="parru-native-"))
        stage_root.mkdir(parents=True, exist_ok=True)
        target = stage_root / "_native.abi3.so"
        shutil.copy2(artifact, target)

    if gil_disabled and target.name.endswith(".abi3.so"):
        raise WarmSessionProtocolError(
            SessionErrorCode.NOT_INITIALIZED,
            f"cannot load abi3 extension {target.name!r} into free-threaded Python; "
            "build a cp315-cp315t free-threaded artifact",
        )

    spec = importlib.util.spec_from_file_location("_native", target)
    if spec is None or spec.loader is None:
        raise WarmSessionProtocolError(
            SessionErrorCode.NOT_INITIALIZED,
            "failed to create module spec for compiled parru._native extension",
        )
    from parru._duckdb_loader import ensure_duckdb_preloaded

    ensure_duckdb_preloaded(required=True)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validate_secret_pattern_iterable(
    patterns: Iterable[bytes | str],
    *,
    param: str = "patterns",
) -> None:
    if isinstance(patterns, (str, bytes, bytearray)):
        raise TypeError(
            f"{param} must be an iterable of secret values, not a single str/bytes/bytearray"
        )


class HostRedactionStream:
    """Chunk-boundary-safe host redaction stream matching `secretspec 0.22`.

    Delegates to `parru._native.PyRedactionStream` when available; otherwise
    uses an exact pure-Python longest-match prefix-buffering implementation
    supporting `end_region()` isolation across warm turns.
    """

    def __init__(
        self,
        patterns: Iterable[bytes | str] = (),
        *,
        native_stream: Any | None = None,
    ) -> None:
        _validate_secret_pattern_iterable(patterns, param="patterns")
        self._lock = threading.Lock()
        self._native_stream = native_stream
        unique: set[bytes] = set()
        for raw in patterns:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
            if encoded:
                unique.add(encoded)
        self._patterns: tuple[bytes, ...] = tuple(sorted(unique))
        self._pending = bytearray()
        self._redactions = 0
        self._regions_ended = 0

    @classmethod
    def from_native_or_patterns(
        cls,
        patterns: Iterable[bytes | str],
        native_module: ModuleType | None = None,
    ) -> HostRedactionStream:
        _validate_secret_pattern_iterable(patterns, param="patterns")
        materialized = [p.encode("utf-8") if isinstance(p, str) else bytes(p) for p in patterns]
        if native_module is not None:
            stream_cls = getattr(native_module, "PyRedactionStream", None)
            if stream_cls is not None:
                native_stream = stream_cls.from_secrets(materialized)
                return cls(materialized, native_stream=native_stream)
        return cls(materialized)

    @property
    def redactions(self) -> int:
        with self._lock:
            if self._native_stream is not None:
                return int(self._native_stream.redactions())
            return self._redactions

    @property
    def regions_ended(self) -> int:
        with self._lock:
            if self._native_stream is not None:
                return int(self._native_stream.regions_ended())
            return self._regions_ended

    @property
    def pending_len(self) -> int:
        with self._lock:
            if self._native_stream is not None:
                return int(self._native_stream.pending_len())
            return len(self._pending)

    def _write_chunk_unlocked(self, chunk: bytes) -> bytes:
        if self._native_stream is not None:
            return bytes(self._native_stream.write_chunk(chunk))
        if not chunk:
            return b""
        if not self._patterns:
            return chunk
        self._pending.extend(chunk)
        return self._scan_pending(finalize=False)

    def _end_region_unlocked(self) -> bytes:
        if self._native_stream is not None:
            return bytes(self._native_stream.end_region())
        out = self._scan_pending(finalize=True)
        self._regions_ended += 1
        return out

    def write_chunk(self, chunk: bytes) -> bytes:
        with self._lock:
            return self._write_chunk_unlocked(chunk)

    def end_region(self) -> bytes:
        with self._lock:
            return self._end_region_unlocked()

    def redact_bytes(self, data: bytes) -> bytes:
        if not data:
            return b""
        with self._lock:
            first = self._write_chunk_unlocked(data)
            tail = self._end_region_unlocked()
            return first + tail

    def redact_text(self, text: str) -> str:
        if not text:
            return ""
        return self.redact_bytes(text.encode("utf-8")).decode("utf-8", errors="replace")

    def _scan_pending(self, *, finalize: bool) -> bytes:
        if not self._pending:
            return b""
        if not self._patterns:
            out = bytes(self._pending)
            self._pending.clear()
            return out

        buf = bytes(self._pending)
        out = bytearray()
        cursor = 0
        emitted_until = 0
        stop_at: int | None = None
        buf_len = len(buf)

        while cursor < buf_len:
            tail = buf[cursor:]
            has_incomplete_prefix = False
            longest_match = 0
            for needle in self._patterns:
                if len(tail) >= len(needle):
                    if tail.startswith(needle) and len(needle) > longest_match:
                        longest_match = len(needle)
                elif not finalize and needle.startswith(tail):
                    has_incomplete_prefix = True

            if has_incomplete_prefix:
                stop_at = cursor
                break

            if longest_match > 0:
                if cursor > emitted_until:
                    out.extend(buf[emitted_until:cursor])
                out.extend(_REDACTED_BYTES)
                self._redactions += 1
                cursor += longest_match
                emitted_until = cursor
            else:
                cursor += 1

        keep_from = buf_len if stop_at is None else stop_at
        if keep_from > emitted_until:
            out.extend(buf[emitted_until:keep_from])

        if keep_from < buf_len:
            self._pending[:] = buf[keep_from:]
        else:
            self._pending.clear()
        return bytes(out)

    @override
    def __repr__(self) -> str:
        with self._lock:
            if self._native_stream is not None:
                pending = int(self._native_stream.pending_len())
                redactions = int(self._native_stream.redactions())
                regions = int(self._native_stream.regions_ended())
            else:
                pending = len(self._pending)
                redactions = self._redactions
                regions = self._regions_ended
        return (
            f"HostRedactionStream(pending_len={pending}, "
            f"redactions={redactions}, regions_ended={regions})"
        )


def _close_resolved_owner(owner: Any) -> None:
    close_fn = getattr(owner, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


class HostSecretVault:
    """Host-owned secret boundary wrapping `parru._native.PySecretVault` or PyPI `secretspec`.

    Enforces Parru's zero-plaintext-leakage invariants:
    - `__repr__` never prints secret values, raw file paths, or provider credentials.
    - Guest byte reads, `as_path` delivery, and generation fail closed unless
      explicitly opted in per secret policy.
    - Live SecretSpec loading supports both the compiled Rust `parru._native`
      engine and the PyPI Python `secretspec>=0.22.0` SDK.
    """

    def __init__(
        self,
        *,
        profile: str,
        native_vault: Any | None = None,
        fallback_secrets: Mapping[str, bytes] | None = None,
        fallback_policies: Mapping[str, SecretPolicySpec] | None = None,
        project: str | None = None,
        scope: str | None = None,
        provider_scheme: str | None = None,
        as_path_delivery: str = "forbidden",
        secretspec_backend: str | None = None,
        report: Any | None = None,
        pypi_resolved_owner: Any | None = None,
        extra_redaction_patterns: Sequence[bytes] = (),
    ) -> None:
        self._lock = threading.Lock()
        self._profile = profile
        self._native_vault = native_vault
        self._project = project
        self._scope = scope
        self._provider_scheme = provider_scheme
        self._as_path_delivery = as_path_delivery
        self._secretspec_backend = secretspec_backend or (
            "native" if native_vault is not None else "in_memory"
        )
        self._report = report
        self._pypi_resolved_owner = pypi_resolved_owner
        self._owner_finalizer: weakref.finalize[Any, Any] | None = (
            None
            if pypi_resolved_owner is None
            else weakref.finalize(self, _close_resolved_owner, pypi_resolved_owner)
        )
        self._extra_redaction_patterns: tuple[bytes, ...] = tuple(
            bytes(p) for p in extra_redaction_patterns if p
        )
        self._fallback_secrets: dict[str, bytes] = (
            {} if fallback_secrets is None else dict(fallback_secrets)
        )
        self._fallback_policies: dict[str, SecretPolicySpec] = (
            {} if fallback_policies is None else dict(fallback_policies)
        )
        self._fallback_ids: dict[str, int] = {
            name: idx for idx, name in enumerate(sorted(self._fallback_secrets), start=1)
        }

    @classmethod
    def from_secretspec_config(
        cls,
        config: Any,
        *,
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Build a `HostSecretVault` from a `SecretSpecRuntimeConfig`."""
        vault = config.build_vault(native_module=native_module)
        if not isinstance(vault, cls):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "config.build_vault() did not return a HostSecretVault",
            )
        return vault

    @classmethod
    def from_secretspec(
        cls,
        manifest_path: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        caller: Any | None = None,
        retry_max_attempts: int | None = None,
        as_path_delivery: str = "forbidden",
        backend: str = "auto",
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Load a live `secretspec >= 0.22.0` manifest via native or PyPI backend."""
        from parru.secrets import SecretSpecRuntimeConfig

        cfg = SecretSpecRuntimeConfig.from_manifest(
            manifest_path,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=policies,
            as_path_delivery=as_path_delivery,
            backend=backend,
        )
        return cfg.build_vault(native_module=native_module)

    @classmethod
    def from_secretspec_toml(
        cls,
        toml: str,
        base_dir: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        caller: Any | None = None,
        retry_max_attempts: int | None = None,
        as_path_delivery: str = "forbidden",
        backend: str = "auto",
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Parse an inline `secretspec >= 0.22.0` TOML manifest via native or PyPI backend."""
        from parru.secrets import SecretSpecRuntimeConfig

        cfg = SecretSpecRuntimeConfig.from_toml(
            toml,
            base_dir,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=policies,
            as_path_delivery=as_path_delivery,
            backend=backend,
        )
        return cfg.build_vault(native_module=native_module)

    @classmethod
    def from_secretspec_inline_spec(
        cls,
        inline_spec: Mapping[str, Any],
        base_dir: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        caller: Any | None = None,
        retry_max_attempts: int | None = None,
        as_path_delivery: str = "forbidden",
        backend: str = "auto",
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Parse an inline SecretSpec v2 specification via native or PyPI backend."""
        from parru.secrets import SecretSpecRuntimeConfig

        cfg = SecretSpecRuntimeConfig.from_inline_spec(
            inline_spec,
            base_dir,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=policies,
            as_path_delivery=as_path_delivery,
            backend=backend,
        )
        return cfg.build_vault(native_module=native_module)

    @classmethod
    def from_pypi_resolved(
        cls,
        resolved: Any,
        *,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: str = "forbidden",
        project: str | None = None,
        take_lease_ownership: bool = True,
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Build a `HostSecretVault` from an already-resolved PyPI `secretspec.Resolved`."""
        from parru.secrets import build_vault_from_pypi_resolved

        return build_vault_from_pypi_resolved(
            resolved,
            policies=policies,
            as_path_delivery=as_path_delivery,
            project=project,
            take_lease_ownership=take_lease_ownership,
            native_module=native_module,
        )

    @classmethod
    def from_pypi_secretspec(
        cls,
        source: Any,
        *,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: str = "forbidden",
        retry_max_attempts: int | None = None,
        project: str | None = None,
        take_lease_ownership: bool = True,
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Build a `HostSecretVault` from a PyPI `secretspec` builder, `Resolved`, or config."""
        from parru.secrets import SecretSpecRuntimeConfig, build_vault_from_pypi_resolved

        if isinstance(source, SecretSpecRuntimeConfig):
            return source.build_vault(native_module=native_module)
        if callable(getattr(source, "report", None)) and callable(getattr(source, "load", None)):
            cfg = SecretSpecRuntimeConfig.from_pypi_builder(
                source,
                policies=policies,
                as_path_delivery=as_path_delivery,
                retry_max_attempts=retry_max_attempts,
                backend="auto",
            )
            return cfg.build_vault(native_module=native_module)
        if isinstance(getattr(source, "secrets", None), Mapping) and isinstance(
            getattr(source, "profile", None), str
        ):
            return build_vault_from_pypi_resolved(
                source,
                policies=policies,
                as_path_delivery=as_path_delivery,
                project=project,
                take_lease_ownership=take_lease_ownership,
                native_module=native_module,
            )
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            "source must be a SecretSpecRuntimeConfig, PyPI secretspec builder, or Resolved object",
        )

    @classmethod
    def from_entries(
        cls,
        profile: str,
        secret_entries: Mapping[str, bytes | str],
        *,
        policies: Sequence[SecretPolicySpec] | None = None,
        native_module: ModuleType | None = None,
    ) -> HostSecretVault:
        """Build a host secret vault from explicit in-memory entries."""
        mod = native_module
        vault_cls = None if mod is None else getattr(mod, "PySecretVault", None)
        if vault_cls is not None:
            native_policies = _build_native_secret_policies(mod, policies)
            try:
                native_vault = vault_cls.from_entries(
                    profile,
                    dict(secret_entries),
                    native_policies,
                )
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            return cls(
                profile=str(native_vault.profile),
                native_vault=native_vault,
                project=getattr(native_vault, "project", None),
                scope=getattr(native_vault, "scope", None),
                provider_scheme=getattr(native_vault, "provider_scheme", "in_memory"),
                secretspec_backend="in_memory",
            )

        if not profile or any(ch in profile for ch in "\r\n\0 "):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "invalid secret profile name",
            )
        encoded_entries: dict[str, bytes] = {
            name: val.encode("utf-8") if isinstance(val, str) else bytes(val)
            for name, val in secret_entries.items()
        }
        resolved_policies: dict[str, SecretPolicySpec] = {}
        bound_secrets: dict[str, bytes] = {}
        specs = (
            list(policies)
            if policies is not None
            else [SecretPolicySpec(name=name) for name in encoded_entries]
        )
        for spec in specs:
            if spec.name in resolved_policies:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"duplicate secret policy entry: {spec.name}",
                )
            raw_val = encoded_entries.get(spec.name)
            if raw_val is None:
                if spec.required:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        f"required secret is not available: {spec.name}",
                    )
                continue
            resolved_policies[spec.name] = spec
            bound_secrets[spec.name] = raw_val
        return cls(
            profile=profile,
            fallback_secrets=bound_secrets,
            fallback_policies=resolved_policies,
            provider_scheme="in_memory",
            secretspec_backend="in_memory",
        )

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def project(self) -> str | None:
        return self._project

    @property
    def scope(self) -> str | None:
        return self._scope

    @property
    def provider_scheme(self) -> str | None:
        return self._provider_scheme

    @property
    def as_path_delivery(self) -> str:
        return self._as_path_delivery

    @property
    def secretspec_backend(self) -> str:
        return self._secretspec_backend

    @property
    def report(self) -> Any | None:
        return self._report

    @property
    def schema_json(self) -> str | None:
        if self._native_vault is not None:
            raw = getattr(self._native_vault, "schema_json", None)
            return None if raw is None else str(raw)
        return None

    @property
    def memvault_slot_count(self) -> int:
        if self._native_vault is not None:
            return int(getattr(self._native_vault, "memvault_slot_count", 0))
        return 0

    @property
    def memvault_disk_files_created(self) -> int:
        if self._native_vault is not None:
            return int(getattr(self._native_vault, "memvault_disk_files_created", 0))
        return 0

    def memvault_slot_len(self, name: str) -> int | None:
        if self._native_vault is not None and hasattr(self._native_vault, "memvault_slot_len"):
            val = self._native_vault.memvault_slot_len(name)
            return None if val is None else int(val)
        return None

    @property
    def uses_native(self) -> bool:
        return self._native_vault is not None

    def _session_vault(self, native: ModuleType) -> Any:
        if self._native_vault is not None:
            return self._native_vault
        # Bind only entries already selected by the caller's SecretSpec profile.
        # The host owner retains any leases for the full session lifetime.
        policies = _build_native_secret_policies(native, tuple(self._fallback_policies.values()))
        vault_cls = getattr(native, "PySecretVault", None)
        if vault_cls is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED, "Missing native SecretSpec vault"
            )
        return vault_cls.from_entries(self._profile, dict(self._fallback_secrets), policies)

    @property
    def native_vault(self) -> Any | None:
        return self._native_vault

    @property
    def redactor_pattern_count(self) -> int:
        if self._native_vault is not None:
            return int(self._native_vault.redactor_pattern_count)
        unique: set[bytes] = {
            value
            for name, value in self._fallback_secrets.items()
            if value and self._fallback_policies[name].redact_in_output
        }
        unique.update(self._extra_redaction_patterns)
        return len(unique)

    def close(self) -> bool:
        """Release any retained native `FileLease` or PyPI `Resolved` lease. Idempotent."""
        with self._lock:
            closed = False
            if self._native_vault is not None and hasattr(self._native_vault, "close"):
                closed = bool(self._native_vault.close()) or closed
            if self._owner_finalizer is not None:
                self._owner_finalizer.detach()
                self._owner_finalizer = None
            if self._pypi_resolved_owner is not None:
                owner = self._pypi_resolved_owner
                self._pypi_resolved_owner = None
                _close_resolved_owner(owner)
                closed = True
            return closed

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def handles(self) -> tuple[SecretDescriptorSummary, ...]:
        if self._native_vault is not None:
            return tuple(
                SecretDescriptorSummary(
                    raw_id=int(desc.handle.raw_id),
                    name=str(desc.name),
                    allow_guest_read_only_bytes=bool(desc.allow_guest_read_only_bytes),
                    allowed_headers=tuple(str(h) for h in desc.allowed_headers),
                    redact_in_output=bool(desc.redact_in_output),
                    allow_as_path=bool(getattr(desc, "allow_as_path", False)),
                    allow_generation=bool(getattr(desc, "allow_generation", False)),
                )
                for desc in self._native_vault.handles()
            )
        return tuple(
            SecretDescriptorSummary(
                raw_id=self._fallback_ids[name],
                name=name,
                allow_guest_read_only_bytes=self._fallback_policies[
                    name
                ].allow_guest_read_only_bytes,
                allowed_headers=tuple(
                    sorted(h.lower() for h in self._fallback_policies[name].allowed_headers)
                ),
                redact_in_output=self._fallback_policies[name].redact_in_output,
                allow_as_path=self._fallback_policies[name].allow_as_path,
                allow_generation=self._fallback_policies[name].allow_generation,
            )
            for name in sorted(self._fallback_secrets)
        )

    def handle_for_name(self, name: str) -> Any | None:
        if self._native_vault is not None:
            return self._native_vault.handle_for_name(name)
        return self._fallback_ids.get(name)

    def resolve_named_bytes_read_only(self, name: str) -> bytes:
        if self._native_vault is not None:
            try:
                return bytes(self._native_vault.resolve_named_bytes_read_only(name))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        policy = self._fallback_policies.get(name)
        if policy is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"required secret is not available: {name}",
            )
        if not policy.allow_guest_read_only_bytes:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"read-only guest byte access is denied by policy for secret {name}",
            )
        return self._fallback_secrets[name]

    def inject_header(self, handle: Any, header_name: str, template: str) -> Any:
        if self._native_vault is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "host header injection requires compiled parru._native SecretVault",
            )
        try:
            return self._native_vault.inject_header(handle, header_name, template)
        except Exception as exc:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                str(exc),
            ) from None

    def redact_bytes(self, data: bytes) -> bytes:
        if self._native_vault is not None:
            return bytes(self._native_vault.redact_bytes(data))
        return self.new_redaction_stream().redact_bytes(data)

    def redact_text(self, text: str) -> str:
        if self._native_vault is not None:
            return str(self._native_vault.redact_str(text))
        return self.new_redaction_stream().redact_text(text)

    def new_redaction_stream(self) -> HostRedactionStream:
        if self._native_vault is not None:
            return HostRedactionStream(native_stream=self._native_vault.new_redaction_stream())
        redacted = [
            value
            for name, value in self._fallback_secrets.items()
            if value and self._fallback_policies[name].redact_in_output
        ]
        redacted.extend(self._extra_redaction_patterns)
        return HostRedactionStream(redacted)

    @override
    def __repr__(self) -> str:
        handle_count = (
            len(self.handles()) if self._native_vault is not None else len(self._fallback_secrets)
        )
        return (
            f"HostSecretVault(profile={self._profile!r}, project={self._project!r}, "
            f"provider_scheme={self._provider_scheme!r}, backend={self._secretspec_backend!r}, "
            f"as_path_delivery={self._as_path_delivery!r}, handles={handle_count}, "
            f"redactor_patterns={self.redactor_pattern_count}, native={self.uses_native})"
        )


def _build_native_secret_policies(
    native_module: ModuleType | None,
    policies: Sequence[SecretPolicySpec] | None,
) -> list[Any] | None:
    if policies is None:
        return None
    if native_module is None:
        return None
    entry_cls = getattr(native_module, "PySecretPolicyEntry", None)
    if entry_cls is None:
        raise WarmSessionProtocolError(
            SessionErrorCode.NOT_INITIALIZED,
            "native module does not expose PySecretPolicyEntry",
        )
    built: list[Any] = []
    for spec in policies:
        try:
            built.append(
                entry_cls(
                    spec.name,
                    required=spec.required,
                    allow_guest_read_only_bytes=spec.allow_guest_read_only_bytes,
                    allowed_headers=list(spec.allowed_headers),
                    redact_in_output=spec.redact_in_output,
                    allow_as_path=spec.allow_as_path,
                    allow_generation=spec.allow_generation,
                )
            )
        except Exception as exc:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                str(exc),
            ) from None
    return built


def _normalize_relative_path(raw: str, *, allow_root: bool = False) -> str:
    if "\0" in raw:
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            "path must not contain NUL bytes",
        )
    parts: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    "parent traversal escapes channel root",
                )
            parts.pop()
            continue
        parts.append(seg)
    if not parts and not allow_root:
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            "path must not be empty channel root",
        )
    return "/".join(parts)


@dataclass(slots=True)
class _InMemoryChannelRecord:
    channel_id: int
    token: str
    name: str
    read_only: bool
    parent_channel_id: int | None
    files: dict[str, tuple[bytes, str]]
    directories: dict[str, str]
    conflicts: list[ConflictSummary]

    def head_state(self) -> str:
        hasher = hashlib.sha256()
        hasher.update(self.name.encode("utf-8"))
        for dpath in sorted(self.directories):
            hasher.update(b"D:")
            hasher.update(dpath.encode("utf-8"))
            hasher.update(self.directories[dpath].encode("ascii"))
        for path in sorted(self.files):
            payload, change_id = self.files[path]
            hasher.update(path.encode("utf-8"))
            hasher.update(change_id.encode("ascii"))
            hasher.update(len(payload).to_bytes(8, "little"))
        return hasher.hexdigest()

    def summary(self) -> ChannelSummary:
        return ChannelSummary(
            channel_id=self.channel_id,
            token=self.token,
            name=self.name,
            read_only=self.read_only,
            head_state=self.head_state(),
            parent_channel_id=self.parent_channel_id,
        )


class HostPatchWorkspace:
    """Host-owned PatchFS channel manager bridging native `PyPatchFs` or an in-memory double."""

    def __init__(
        self,
        *,
        native_patchfs: Any | None = None,
        initial_channel: str = "main",
        root_path: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._native_patchfs = native_patchfs
        self._root_path = root_path
        self._next_channel_id = 1
        self._channels: dict[int, _InMemoryChannelRecord] = {}
        self._by_name: dict[str, int] = {}
        self._by_token: dict[str, int] = {}

        if self._native_patchfs is not None:
            try:
                existing = self._native_patchfs.list_channels()
                if not any(ch.name == initial_channel for ch in existing):
                    self._native_patchfs.create_channel(initial_channel, False)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        else:
            self.create_channel(initial_channel, read_only=False)

    @classmethod
    def open(
        cls,
        *,
        root: Path | None = None,
        backend: PatchFsBackend | Literal["in_memory", "duckdb", "duckdb_in_memory"] = (
            PatchFsBackend.DUCKDB
        ),
        native_module: ModuleType | None = None,
        use_native_if_available: bool = False,
        initial_channel: str = "main",
        durability: PatchFsDurability | Literal["strict", "ephemeral"] = PatchFsDurability.STRICT,
        max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
    ) -> HostPatchWorkspace:
        selected_backend = PatchFsBackend(backend)
        selected_durability = PatchFsDurability(str(durability).strip().lower())
        mod = native_module
        if mod is None and use_native_if_available:
            mod = load_native_module()
        if root is not None and mod is not None:
            patchfs_cls = getattr(mod, "PyPatchFs", None)
            if patchfs_cls is not None:
                native_pf = _open_native_patchfs(
                    patchfs_cls,
                    root,
                    selected_backend,
                    durability=selected_durability.value,
                    max_workspace_bytes=max_workspace_bytes,
                )
                return cls(
                    native_patchfs=native_pf,
                    initial_channel=initial_channel,
                    root_path=Path(root),
                )
        return cls(initial_channel=initial_channel)

    @classmethod
    def open_duckdb(
        cls,
        root: Path | str,
        *,
        native_module: ModuleType | None = None,
        initial_channel: str = "main",
        durability: PatchFsDurability | Literal["strict", "ephemeral"] = PatchFsDurability.STRICT,
        max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
    ) -> HostPatchWorkspace:
        """Open a persistent DuckDB 2.0.1+ PatchFS workspace (fails closed without native)."""
        selected_durability = PatchFsDurability(str(durability).strip().lower())
        mod = native_module or load_native_module()
        patchfs_cls = None if mod is None else getattr(mod, "PyPatchFs", None)
        if patchfs_cls is None or not hasattr(patchfs_cls, "open_duckdb"):
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "persistent DuckDB PatchFS requires compiled parru._native extension",
            )
        root_dir = Path(root)
        native_pf = _open_native_patchfs(
            patchfs_cls,
            root_dir,
            PatchFsBackend.DUCKDB,
            durability=selected_durability.value,
            max_workspace_bytes=max_workspace_bytes,
        )
        return cls(
            native_patchfs=native_pf,
            initial_channel=initial_channel,
            root_path=root_dir,
        )

    @property
    def root_path(self) -> Path | None:
        return self._root_path

    @property
    def uses_native(self) -> bool:
        return self._native_patchfs is not None

    @property
    def backend(self) -> str:
        if self._native_patchfs is not None:
            return str(getattr(self._native_patchfs, "backend", "in_memory"))
        return "python_double"

    @property
    def duckdb_version(self) -> str | None:
        if self._native_patchfs is None:
            return None
        ver = getattr(self._native_patchfs, "duckdb_version", None)
        return None if ver is None else str(ver)

    @property
    def native_patchfs(self) -> Any | None:
        return self._native_patchfs

    @property
    def _shared_kernel_patchfs(self) -> Any | None:
        """The PatchFS handle a sandbox kernel can reuse without opening its own."""
        if self.backend in ("duckdb", "duckdb_in_memory"):
            return self._native_patchfs
        return None

    @property
    def durability(self) -> str:
        if self._native_patchfs is not None and hasattr(self._native_patchfs, "durability"):
            return str(self._native_patchfs.durability)
        return PatchFsDurability.STRICT.value

    def set_durability(
        self, durability: PatchFsDurability | Literal["strict", "ephemeral"]
    ) -> None:
        mode = PatchFsDurability(str(durability).strip().lower())
        if self._native_patchfs is not None and hasattr(self._native_patchfs, "set_durability"):
            self._native_patchfs.set_durability(mode.value)

    @property
    def max_workspace_bytes(self) -> int | None:
        if self._native_patchfs is not None and hasattr(
            self._native_patchfs, "max_workspace_bytes"
        ):
            raw = self._native_patchfs.max_workspace_bytes
            return None if raw is None else int(raw)
        return DEFAULT_MAX_WORKSPACE_BYTES

    def set_max_workspace_bytes(self, max_bytes: int | None) -> None:
        if max_bytes is not None and max_bytes < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_workspace_bytes must be >= 0 or None",
            )
        if self._native_patchfs is not None and hasattr(
            self._native_patchfs, "set_max_workspace_bytes"
        ):
            self._native_patchfs.set_max_workspace_bytes(max_bytes)

    @property
    def workspace_used_bytes(self) -> int:
        if self._native_patchfs is not None and hasattr(
            self._native_patchfs, "workspace_used_bytes"
        ):
            return int(self._native_patchfs.workspace_used_bytes)
        return 0

    def create_channel(self, name: str, *, read_only: bool = False) -> ChannelSummary:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.create_channel(name, read_only)
                return _summary_from_native_channel_info(ch.info())
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            if not name or "\0" in name:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    "channel name must be non-empty without NUL bytes",
                )
            if name in self._by_name:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {name!r} already exists",
                )
            cid = self._next_channel_id
            self._next_channel_id += 1
            digest = hashlib.sha256(f"{cid}:{name}".encode()).hexdigest()[:16]
            ch_tok = f"ch_{cid}_{digest}"
            rec = _InMemoryChannelRecord(
                channel_id=cid,
                token=ch_tok,
                name=name,
                read_only=read_only,
                parent_channel_id=None,
                files={},
                directories={},
                conflicts=[],
            )
            self._channels[cid] = rec
            self._by_name[name] = cid
            self._by_token[ch_tok] = cid
            return rec.summary()

    def fork_channel(
        self,
        parent_id: int,
        new_name: str,
        *,
        read_only: bool = False,
    ) -> ChannelSummary:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.fork_channel(parent_id, new_name, read_only)
                return _summary_from_native_channel_info(ch.info())
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            parent = self._channels.get(parent_id)
            if parent is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"parent channel {parent_id} not found",
                )
            if not new_name or "\0" in new_name:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    "channel name must be non-empty without NUL bytes",
                )
            if new_name in self._by_name:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {new_name!r} already exists",
                )
            cid = self._next_channel_id
            self._next_channel_id += 1
            digest = hashlib.sha256(f"{cid}:{new_name}".encode()).hexdigest()[:16]
            ch_tok = f"ch_{cid}_{digest}"
            rec = _InMemoryChannelRecord(
                channel_id=cid,
                token=ch_tok,
                name=new_name,
                read_only=read_only,
                parent_channel_id=parent_id,
                files=dict(parent.files),
                directories=dict(parent.directories),
                conflicts=list(parent.conflicts),
            )
            self._channels[cid] = rec
            self._by_name[new_name] = cid
            self._by_token[ch_tok] = cid
            return rec.summary()

    def resolve_channel(self, name_or_token: str) -> ChannelSummary:
        if self._native_patchfs is not None:
            try:
                channels = self._native_patchfs.list_channels()
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            for info in channels:
                if info.name == name_or_token or info.token == name_or_token:
                    return _summary_from_native_channel_info(info)
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"channel {name_or_token!r} not found",
            )
        with self._lock:
            cid = self._by_name.get(name_or_token)
            if cid is None:
                cid = self._by_token.get(name_or_token)
            if cid is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {name_or_token!r} not found",
                )
            return self._channels[cid].summary()

    def get_channel(self, channel_id: int) -> ChannelSummary:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return _summary_from_native_channel_info(ch.info())
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            return rec.summary()

    def list_channels(self) -> tuple[ChannelSummary, ...]:
        if self._native_patchfs is not None:
            try:
                return tuple(
                    _summary_from_native_channel_info(info)
                    for info in self._native_patchfs.list_channels()
                )
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            return tuple(self._channels[cid].summary() for cid in sorted(self._channels))

    def create_directory(self, channel_id: int, path: str) -> str:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return str(ch.create_directory(path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if rec.read_only:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {rec.name!r} is read-only",
                )
            if norm in rec.files or norm in rec.directories:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm!r} already exists on channel {rec.name!r}",
                )
            change_id = hashlib.sha256(
                f"{channel_id}:mkdir:{norm}:{time.time_ns()}".encode()
            ).hexdigest()
            rec.directories[norm] = change_id
            return change_id

    def upsert_bytes(self, channel_id: int, path: str, data: bytes) -> str:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return str(ch.upsert_bytes(path, data))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if rec.read_only:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {rec.name!r} is read-only",
                )
            if norm in rec.directories:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm!r} is a directory on channel {rec.name!r}",
                )
            change_id = hashlib.sha256(
                f"{channel_id}:{norm}:{time.time_ns()}:".encode() + data
            ).hexdigest()
            rec.files[norm] = (bytes(data), change_id)
            return change_id

    def splice_bytes(
        self,
        channel_id: int,
        path: str,
        offset: int,
        delete_len: int,
        insert_bytes: bytes,
    ) -> str:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return str(ch.splice_bytes(path, offset, delete_len, insert_bytes))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if rec.read_only:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {rec.name!r} is read-only",
                )
            entry = rec.files.get(norm)
            if entry is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm!r} not found on channel {rec.name!r}",
                )
            existing = entry[0]
            if offset < 0 or delete_len < 0 or offset + delete_len > len(existing):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"splice range [{offset}..{offset + delete_len}) out of bounds",
                )
            updated = existing[:offset] + bytes(insert_bytes) + existing[offset + delete_len :]
            change_id = hashlib.sha256(
                f"{channel_id}:splice:{norm}:{offset}:{delete_len}:{time.time_ns()}:".encode()
                + updated
            ).hexdigest()
            rec.files[norm] = (updated, change_id)
            return change_id

    def move_path(self, channel_id: int, from_path: str, to_path: str) -> str:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return str(ch.move_path(from_path, to_path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        src = _normalize_relative_path(from_path, allow_root=False)
        dst = _normalize_relative_path(to_path, allow_root=False)
        if src == dst:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "source and destination paths must differ",
            )
        if dst.startswith(f"{src}/"):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "cannot move directory into its own descendant",
            )
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if rec.read_only:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {rec.name!r} is read-only",
                )
            if dst in rec.files or dst in rec.directories:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"destination path {dst!r} already exists on channel {rec.name!r}",
                )
            change_id = hashlib.sha256(
                f"{channel_id}:move:{src}->{dst}:{time.time_ns()}".encode()
            ).hexdigest()
            if src in rec.files:
                if any(p.startswith(f"{dst}/") for p in rec.files) or any(
                    d.startswith(f"{dst}/") for d in rec.directories
                ):
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        f"destination path {dst!r} is an existing directory prefix",
                    )
                payload, _ = rec.files.pop(src)
                rec.files[dst] = (payload, change_id)
                return change_id
            if src in rec.directories:
                prefix = f"{src}/"
                file_moves = [
                    (p, f"{dst}/{p[len(prefix) :]}") for p in rec.files if p.startswith(prefix)
                ]
                dir_moves = [
                    (d, f"{dst}/{d[len(prefix) :]}")
                    for d in rec.directories
                    if d.startswith(prefix)
                ]
                for _, target in file_moves + dir_moves:
                    if target in rec.files or target in rec.directories:
                        raise WarmSessionProtocolError(
                            SessionErrorCode.INVALID_INPUT,
                            f"relocated descendant path {target!r} already exists",
                        )
                rec.directories.pop(src)
                rec.directories[dst] = change_id
                for old_p, new_p in file_moves:
                    payload, _ = rec.files.pop(old_p)
                    rec.files[new_p] = (payload, change_id)
                for old_d, new_d in dir_moves:
                    rec.directories.pop(old_d)
                    rec.directories[new_d] = change_id
                return change_id
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"path {src!r} not found on channel {rec.name!r}",
            )

    def delete_path(self, channel_id: int, path: str) -> str:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return str(ch.delete_path(path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if rec.read_only:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {rec.name!r} is read-only",
                )
            if norm in rec.files:
                rec.files.pop(norm)
            elif norm in rec.directories:
                rec.directories.pop(norm)
            else:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm!r} not found on channel {rec.name!r}",
                )
            return hashlib.sha256(f"{channel_id}:del:{norm}:{time.time_ns()}".encode()).hexdigest()

    def stat_path(self, channel_id: int, path: str) -> NodeStatSummary:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return _node_stat_from_native(ch.stat_path(path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if norm in rec.files:
                payload, cid = rec.files[norm]
                return NodeStatSummary(
                    path=norm,
                    kind="byte_stream",
                    byte_length=len(payload),
                    latest_change=cid,
                    modified_unix_ns=0,
                    has_conflicts=any(c.path == norm for c in rec.conflicts),
                )
            if norm in rec.directories:
                return NodeStatSummary(
                    path=norm,
                    kind="directory",
                    byte_length=0,
                    latest_change=rec.directories[norm],
                    modified_unix_ns=0,
                    has_conflicts=any(c.path == norm for c in rec.conflicts),
                )
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"path {norm!r} not found on channel {rec.name!r}",
            )

    def list_dir(
        self,
        channel_id: int,
        dir_path: str = "",
        *,
        cursor: str | None = None,
        limit: int = 256,
    ) -> ListDirPageSummary:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                arg_dir = None if not dir_path or dir_path == "/" else dir_path
                page = ch.list_dir(arg_dir, cursor, limit)
                return _list_dir_page_from_native(page)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        if limit <= 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "list_dir limit must be >= 1",
            )
        if cursor is not None and ("/" in cursor or "\0" in cursor):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "list_dir cursor must not contain NUL or '/'",
            )
        norm_dir = _normalize_relative_path(dir_path, allow_root=True)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if norm_dir and norm_dir in rec.files:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm_dir!r} is not a directory",
                )
            entries_by_name: dict[str, TreeEntrySummary] = {}
            prefix = f"{norm_dir}/" if norm_dir else ""
            for fpath, (payload, cid) in rec.files.items():
                if not fpath.startswith(prefix):
                    continue
                rem = fpath[len(prefix) :]
                if "/" not in rem:
                    entries_by_name[rem] = TreeEntrySummary(
                        name=rem,
                        path=fpath,
                        stat=NodeStatSummary(
                            path=fpath,
                            kind="byte_stream",
                            byte_length=len(payload),
                            latest_change=cid,
                            modified_unix_ns=0,
                            has_conflicts=any(c.path == fpath for c in rec.conflicts),
                        ),
                    )
            for dpath, cid in rec.directories.items():
                if not dpath.startswith(prefix):
                    continue
                rem = dpath[len(prefix) :]
                if "/" not in rem:
                    entries_by_name[rem] = TreeEntrySummary(
                        name=rem,
                        path=dpath,
                        stat=NodeStatSummary(
                            path=dpath,
                            kind="directory",
                            byte_length=0,
                            latest_change=cid,
                            modified_unix_ns=0,
                            has_conflicts=any(c.path == dpath for c in rec.conflicts),
                        ),
                    )
            ordered_names = sorted(entries_by_name)
            if cursor is not None:
                ordered_names = [n for n in ordered_names if n > cursor]
            page_names = ordered_names[:limit]
            has_more = len(ordered_names) > limit
            next_cur = page_names[-1] if has_more and page_names else None
            return ListDirPageSummary(
                entries=tuple(entries_by_name[n] for n in page_names),
                next_cursor=next_cur,
            )

    def read_bytes(self, channel_id: int, path: str) -> bytes:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                return bytes(ch.read_bytes(path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm = _normalize_relative_path(path, allow_root=False)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            entry = rec.files.get(norm)
            if entry is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"path {norm!r} not found on channel {rec.name!r}",
                )
            return entry[0]

    def record_conflict(self, channel_id: int, conflict: ConflictSummary) -> None:
        """Register a structured conflict on the in-memory test double."""
        if self._native_patchfs is not None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "native PatchFs conflicts are produced via commutative apply_change()",
            )
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            rec.conflicts.append(conflict)

    def diff_channels(self, base_id: int, branch_id: int) -> tuple[ChannelDiffItem, ...]:
        if self._native_patchfs is not None:
            try:
                entries = self._native_patchfs.diff_channels(base_id, branch_id)
                return tuple(_diff_item_from_native(entry) for entry in entries)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            base = self._channels.get(base_id)
            branch = self._channels.get(branch_id)
            if base is None or branch is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    "unknown channel id in diff_channels",
                )
            diffs: list[ChannelDiffItem] = []
            all_paths = sorted(
                set(base.files)
                | set(branch.files)
                | set(base.directories)
                | set(branch.directories)
            )
            for path in all_paths:
                base_entry = base.files.get(path)
                branch_entry = branch.files.get(path)
                base_dir = base.directories.get(path)
                branch_dir = branch.directories.get(path)
                if base_entry is None and base_dir is None:
                    if branch_entry is not None:
                        diffs.append(
                            ChannelDiffItem(
                                path=path,
                                kind="added",
                                base_change=None,
                                branch_change=branch_entry[1],
                                base_bytes=None,
                                branch_bytes=len(branch_entry[0]),
                            )
                        )
                    elif branch_dir is not None:
                        diffs.append(
                            ChannelDiffItem(
                                path=path,
                                kind="added",
                                base_change=None,
                                branch_change=branch_dir,
                                base_bytes=None,
                                branch_bytes=0,
                            )
                        )
                elif branch_entry is None and branch_dir is None:
                    if base_entry is not None:
                        diffs.append(
                            ChannelDiffItem(
                                path=path,
                                kind="deleted",
                                base_change=base_entry[1],
                                branch_change=None,
                                base_bytes=len(base_entry[0]),
                                branch_bytes=None,
                            )
                        )
                    elif base_dir is not None:
                        diffs.append(
                            ChannelDiffItem(
                                path=path,
                                kind="deleted",
                                base_change=base_dir,
                                branch_change=None,
                                base_bytes=0,
                                branch_bytes=None,
                            )
                        )
                elif (
                    base_entry is not None
                    and branch_entry is not None
                    and (base_entry[1] != branch_entry[1] or base_entry[0] != branch_entry[0])
                ):
                    diffs.append(
                        ChannelDiffItem(
                            path=path,
                            kind="modified",
                            base_change=base_entry[1],
                            branch_change=branch_entry[1],
                            base_bytes=len(base_entry[0]),
                            branch_bytes=len(branch_entry[0]),
                        )
                    )
                elif (base_entry is None) != (branch_entry is None) or (
                    base_dir is not None and branch_dir is not None and base_dir != branch_dir
                ):
                    diffs.append(
                        ChannelDiffItem(
                            path=path,
                            kind="modified",
                            base_change=base_entry[1] if base_entry is not None else base_dir,
                            branch_change=(
                                branch_entry[1] if branch_entry is not None else branch_dir
                            ),
                            base_bytes=len(base_entry[0]) if base_entry is not None else 0,
                            branch_bytes=len(branch_entry[0]) if branch_entry is not None else 0,
                        )
                    )
            return tuple(diffs)

    def list_conflicts(
        self,
        channel_id: int,
        path_prefix: str | None = None,
    ) -> tuple[ConflictSummary, ...]:
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                records = ch.list_conflicts(path_prefix)
                return tuple(_conflict_from_native(rec) for rec in records)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            if path_prefix is None:
                return tuple(rec.conflicts)
            norm = path_prefix.strip("/")
            return tuple(
                conflict
                for conflict in rec.conflicts
                if conflict.path == norm or conflict.path.startswith(f"{norm}/")
            )

    def upsert_batch(
        self,
        channel_id: int,
        entries: Sequence[tuple[str, bytes]],
    ) -> str | None:
        """Atomically create missing parent dirs and upsert `(path, data)` entries."""
        if not entries:
            return None
        payload = [(str(p), bytes(d)) for p, d in entries]
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                if hasattr(ch, "upsert_batch"):
                    cid = ch.upsert_batch(payload)
                    return None if cid is None else str(cid)
                last_cid: str | None = None
                for path, data in payload:
                    last_cid = str(ch.upsert_bytes(path, data))
                return last_cid
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        last_cid = None
        for path, data in payload:
            norm = _normalize_relative_path(path, allow_root=False)
            parts = norm.split("/")
            for depth in range(1, len(parts)):
                parent = "/".join(parts[:depth])
                with contextlib.suppress(WarmSessionProtocolError):
                    self.create_directory(channel_id, parent)
            last_cid = self.upsert_bytes(channel_id, path, data)
        return last_cid

    def list_paths(
        self,
        channel_id: int,
        prefix: str | None = None,
    ) -> tuple[NodeStatSummary, ...]:
        """List all nodes (directories and byte streams) on `channel_id`."""
        if self._native_patchfs is not None:
            try:
                ch = self._native_patchfs.open_channel(channel_id)
                arg_prefix = None if prefix is None or not prefix.strip("/") else prefix
                return tuple(_node_stat_from_native(s) for s in ch.list_paths(arg_prefix))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        norm_prefix = "" if prefix is None else _normalize_relative_path(prefix, allow_root=True)
        with self._lock:
            rec = self._channels.get(channel_id)
            if rec is None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"channel {channel_id} not found",
                )
            results: list[NodeStatSummary] = []
            for dpath, cid in sorted(rec.directories.items()):
                if not norm_prefix or dpath == norm_prefix or dpath.startswith(f"{norm_prefix}/"):
                    results.append(
                        NodeStatSummary(
                            path=dpath,
                            kind="directory",
                            byte_length=0,
                            latest_change=cid,
                            modified_unix_ns=0,
                            has_conflicts=any(c.path == dpath for c in rec.conflicts),
                        )
                    )
            for fpath, (payload, cid) in sorted(rec.files.items()):
                if not norm_prefix or fpath == norm_prefix or fpath.startswith(f"{norm_prefix}/"):
                    results.append(
                        NodeStatSummary(
                            path=fpath,
                            kind="byte_stream",
                            byte_length=len(payload),
                            latest_change=cid,
                            modified_unix_ns=0,
                            has_conflicts=any(c.path == fpath for c in rec.conflicts),
                        )
                    )
            results.sort(key=lambda item: item.path)
            return tuple(results)


def _open_native_patchfs(
    patchfs_cls: Any,
    root: Path,
    backend: PatchFsBackend,
    *,
    durability: str = PatchFsDurability.STRICT.value,
    max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
) -> Any:
    try:
        if backend == PatchFsBackend.DUCKDB and hasattr(patchfs_cls, "open_duckdb"):
            fn = patchfs_cls.open_duckdb
        elif backend == PatchFsBackend.DUCKDB_IN_MEMORY and hasattr(
            patchfs_cls, "open_duckdb_in_memory"
        ):
            fn = patchfs_cls.open_duckdb_in_memory
        elif backend == PatchFsBackend.IN_MEMORY and hasattr(patchfs_cls, "open_in_memory"):
            fn = patchfs_cls.open_in_memory
        else:
            fn = patchfs_cls
        try:
            return fn(
                str(root),
                durability=durability,
                max_workspace_bytes=max_workspace_bytes,
            )
        except TypeError:
            return fn(str(root))
    except Exception as exc:
        raise WarmSessionProtocolError(
            SessionErrorCode.INVALID_INPUT,
            str(exc),
        ) from None


def _node_stat_from_native(stat: Any) -> NodeStatSummary:
    raw_kind = str(stat.kind)
    kind: Literal["byte_stream", "directory"] = (
        "directory" if raw_kind == "directory" else "byte_stream"
    )
    return NodeStatSummary(
        path=str(stat.path),
        kind=kind,
        byte_length=int(stat.byte_length),
        latest_change=str(stat.latest_change),
        modified_unix_ns=int(stat.modified_unix_ns),
        has_conflicts=bool(stat.has_conflicts),
    )


def _list_dir_page_from_native(page: Any) -> ListDirPageSummary:
    entries = tuple(
        TreeEntrySummary(
            name=str(entry.name),
            path=str(entry.path),
            stat=_node_stat_from_native(entry.stat),
        )
        for entry in page.entries
    )
    raw_cursor = page.next_cursor
    return ListDirPageSummary(
        entries=entries,
        next_cursor=None if raw_cursor is None else str(raw_cursor),
    )


def _summary_from_native_channel_info(info: Any) -> ChannelSummary:
    return ChannelSummary(
        channel_id=int(info.channel_id),
        token=str(info.token),
        name=str(info.name),
        read_only=bool(info.read_only),
        head_state=str(info.head_state),
        parent_channel_id=(None if info.parent_channel_id is None else int(info.parent_channel_id)),
    )


def _diff_item_from_native(entry: Any) -> ChannelDiffItem:
    raw_kind = str(entry.kind)
    kind: Literal["added", "deleted", "modified"]
    if raw_kind == "added":
        kind = "added"
    elif raw_kind == "deleted":
        kind = "deleted"
    else:
        kind = "modified"
    return ChannelDiffItem(
        path=str(entry.path),
        kind=kind,
        base_change=None if entry.base_change is None else str(entry.base_change),
        branch_change=None if entry.branch_change is None else str(entry.branch_change),
        base_bytes=None if entry.base_bytes is None else int(entry.base_bytes),
        branch_bytes=None if entry.branch_bytes is None else int(entry.branch_bytes),
    )


def _conflict_from_native(rec: Any) -> ConflictSummary:
    sides = tuple(
        ConflictSideSummary(
            change_id=str(side.change_id),
            preview_bytes=bytes(side.preview_bytes),
            total_bytes=int(side.total_bytes),
        )
        for side in rec.sides
    )
    return ConflictSummary(
        conflict_id=int(rec.conflict_id),
        path=str(rec.path),
        kind=str(rec.kind),
        byte_offset=int(rec.byte_offset),
        sides=sides,
    )


class SandboxWarmSession:
    """Sandbox-only warm REPL session backed by Rust `parru._native.HostKernel`.

    NEVER executes host Python `exec()` or `eval()`. All turns route directly
    through Rust `HostKernel` (DuckDB PatchFS, `secretspec 0.22` redaction,
    toggleable `rustls` TLS policy, and optional live `wasm64`
    `l4-os-component.wasm`).
    """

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
        tls_policy: Any | None = None,
        grpc_policy: Any | None = None,
        codex_auth: bool | Path | str = False,
        continuation: bool = False,
        l4os_component_path: Path | str | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        scientific_site_zip_path: Path | str | None = None,
        scientific: bool = False,
        allow_scientific_v128: bool = False,
        dynamic: bool | None = None,
        dylink_manifest_path: Path | str | Literal[False] | None = None,
        bundles: str | Sequence[str] = (),
        auto_link_bundles: bool = False,
        warm_pool: Any | None = None,
        patchfs_root: Path | str | None = None,
        packages: str | Sequence[str] = (),
        supply: Any | None = None,
        env: str | None = None,
        toml_path: Path | str | None = None,
        registry: Any | None = None,
        durability: PatchFsDurability | Literal["strict", "ephemeral"] = PatchFsDurability.STRICT,
        max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
        memory_limit_bytes: int | None = None,
        turn_timeout_ms: int | None = DEFAULT_TURN_TIMEOUT_MS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_host_objects: int | None = None,
        max_callback_streams: int | None = None,
        allow_unsigned_guest_dlopen: bool = False,
        consume_fuel: bool = False,
        turn_fuel: int | None = None,
        backing_capacity_bytes: int | None = None,
        fs_acl: FilePolicy | None = None,
        http_rules: HttpRules | None = None,
        http_approval: HttpApproval | None = None,
        http_toml_path: Path | str | None = None,
        functions: HostFunctions | None = None,
        variables: Mapping[str, Any] | None = None,
    ) -> None:
        from parru.uv_env import RuntimePackageSupply

        selected_durability = PatchFsDurability(str(durability).strip().lower())
        if max_workspace_bytes is not None and max_workspace_bytes < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_workspace_bytes must be >= 0 or None",
            )
        if memory_limit_bytes is not None and memory_limit_bytes < 65_536:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "memory_limit_bytes must be >= 65536 (one Wasm page) or None",
            )
        if turn_timeout_ms is not None and turn_timeout_ms < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "turn_timeout_ms must be >= 0 or None",
            )
        if max_output_bytes < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_output_bytes must be >= 0",
            )
        callback_limits = {
            "max_host_objects": max_host_objects,
            "max_callback_streams": max_callback_streams,
        }
        for name, limit in callback_limits.items():
            if limit is not None and (type(limit) is not int or not 0 <= limit < 2**32):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"{name} must be an unsigned 32-bit integer or None",
                )

        selected_native = native_module or load_native_module()
        if selected_native is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "parru._native extension is required for SandboxWarmSession",
            )
        kernel_cls = getattr(selected_native, "PyHostKernel", None)
        if kernel_cls is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "parru._native.PyHostKernel is missing; rebuild parru-py",
            )

        self._native_module = selected_native
        self._native_registry = native_registry
        self._secret_vault = secret_vault
        normalized_redactions: list[bytes] = []
        for raw_secret in redacted_values:
            if isinstance(raw_secret, bytes):
                normalized_redactions.append(raw_secret)
            elif isinstance(raw_secret, str):
                normalized_redactions.append(raw_secret.encode("utf-8"))
            else:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    "redacted_values entries must be bytes or str",
                )
        self._redacted_values: tuple[bytes, ...] = tuple(normalized_redactions)
        self._owns_workspace = False

        from parru._artifacts import (
            ArtifactResolutionError,
            resolve_cdn_config,
            resolve_dylink_manifest,
        )
        from parru.uv_env import ArtifactRegistry

        normalized_packages = _normalize_packages(packages)
        startup_bundles = _normalize_packages(bundles)
        wants_greenlet = any(
            _pep508_base_name(s) == "greenlet" for s in (*normalized_packages, *startup_bundles)
        )
        use_continuation = bool(continuation or wants_greenlet)
        pkg_wants_scientific, pure_py_packages = _split_scientific_packages(normalized_packages)

        active_supply: RuntimePackageSupply | None = (
            supply if isinstance(supply, RuntimePackageSupply) else None
        )
        effective_registry: Any | None = registry
        if active_supply is None and toml_path is not None:
            active_supply = RuntimePackageSupply.from_toml(
                toml_path,
                registry=effective_registry,
                allow_scientific_v128=allow_scientific_v128,
                cpython_wasm_path=cpython_wasm_path,
                stdlib_zip_path=stdlib_zip_path,
                dylink_manifest_path=(
                    None
                    if dylink_manifest_path is False or dylink_manifest_path is None
                    else dylink_manifest_path
                ),
            )
        elif active_supply is None and effective_registry is None:
            try:
                env_cdn = resolve_cdn_config()
            except ArtifactResolutionError as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            if env_cdn is not None and (
                startup_bundles or pkg_wants_scientific or use_continuation or auto_link_bundles
            ):
                effective_registry = ArtifactRegistry(
                    [env_cdn.index],
                    cache_dir=env_cdn.cache_dir,
                    release_tag=env_cdn.release_tag,
                    offline=env_cdn.offline,
                    allow_http_plaintext=env_cdn.allow_http,
                )

        if (
            active_supply is None
            and effective_registry is not None
            and (cpython_wasm_path is None or stdlib_zip_path is None)
        ):
            if use_continuation:
                if cpython_wasm_path is None:
                    cont_art = effective_registry.fetch_artifact("cpython-dyn-cont")
                    cpython_wasm_path = Path(str(cont_art["path"]))
                if stdlib_zip_path is None:
                    stdlib_art = effective_registry.fetch_artifact("stdlib")
                    stdlib_zip_path = Path(str(stdlib_art["path"]))
            elif cpython_wasm_path is None and stdlib_zip_path is None:
                core = effective_registry.fetch_core()
                cpython_wasm_path = Path(str(core["cpython_dyn_wasm"]["path"]))
                stdlib_zip_path = Path(str(core["stdlib_zip"]["path"]))
            elif cpython_wasm_path is None:
                dyn_art = effective_registry.fetch_artifact("cpython-dyn")
                cpython_wasm_path = Path(str(dyn_art["path"]))
            else:
                stdlib_art = effective_registry.fetch_artifact("stdlib")
                stdlib_zip_path = Path(str(stdlib_art["path"]))

        self._supply: RuntimePackageSupply | None = active_supply
        self._registry: Any | None = (
            effective_registry
            if effective_registry is not None
            else getattr(active_supply, "registry", None)
        )
        self._current_env: Any | None = None
        self._custom_envs: dict[str, dict[str, Any]] = {}

        if active_supply is not None:
            if cpython_wasm_path is None and active_supply.cpython_wasm_path is not None:
                cpython_wasm_path = active_supply.cpython_wasm_path
            if stdlib_zip_path is None and active_supply.stdlib_zip_path is not None:
                stdlib_zip_path = active_supply.stdlib_zip_path
            if dylink_manifest_path is None and active_supply.dylink_manifest_path is not None:
                dylink_manifest_path = active_supply.dylink_manifest_path
            if not auto_link_bundles and active_supply.auto_link_bundles:
                auto_link_bundles = True
            if not allow_scientific_v128 and active_supply.allow_scientific_v128:
                allow_scientific_v128 = True
            if env is not None or (active_supply.bundles and dynamic is not True):
                dynamic = True

        if dynamic is None:
            dynamic = (
                cpython_wasm_path is None and not scientific and scientific_site_zip_path is None
            )
        if warm_pool is not None and backing_capacity_bytes is not None:
            raise ValueError("Configure backing_capacity_bytes on the supplied warm pool")
        explicit_dyn_wasm = cpython_wasm_path is not None and Path(cpython_wasm_path).name in (
            "parru-cpython-dyn.wasm",
            "parru-cpython-dyn-cont.wasm",
        )
        use_dynamic = bool(
            dynamic
            or use_continuation
            or startup_bundles
            or auto_link_bundles
            or explicit_dyn_wasm
            or (active_supply is not None and not scientific)
        )
        use_scientific = (
            False
            if use_dynamic
            else bool(scientific or allow_scientific_v128 or pkg_wants_scientific)
        )
        selected_variant = "simd128" if allow_scientific_v128 else "scalar"
        resolved_cpython_wasm = cpython_wasm_path
        resolved_sci_site = scientific_site_zip_path
        resolved_stdlib_zip = stdlib_zip_path
        resolved_dylink_manifest: Path | None = None
        if use_dynamic:
            if pkg_wants_scientific:
                # Forward package-requested numpy/scipy to dynamic link instead of static image.
                extra_sci = tuple(
                    _pep508_base_name(spec).replace("-", "_")
                    for spec in normalized_packages
                    if _pep508_base_name(spec) in _SCIENTIFIC_BUILTIN_PACKAGES
                )
                startup_bundles = _normalize_packages(startup_bundles, extra_sci)
            if resolved_cpython_wasm is None:
                resolved_cpython_wasm = _default_dyn_cpython_guest_path(
                    continuation=use_continuation
                )
            if resolved_stdlib_zip is None:
                resolved_stdlib_zip = _default_stdlib_zip_path()
            if dylink_manifest_path is False or dylink_manifest_path == "":
                resolved_dylink_manifest = None
            elif dylink_manifest_path is None:
                if (
                    active_supply is None
                    and self._registry is not None
                    and (startup_bundles or auto_link_bundles)
                ):
                    req_for_reg: list[str] | None = (
                        None
                        if auto_link_bundles and allowed_bundles is _DEFAULT_ALLOWED_BUNDLES
                        else (
                            list(allowed_bundles)
                            if auto_link_bundles and allowed_bundles is not _DEFAULT_ALLOWED_BUNDLES
                            else list(startup_bundles)
                        )
                    )
                    mat = self._registry.materialize_dylink_catalog(
                        req_for_reg,
                        variant=selected_variant,
                        allow_scientific_v128=bool(allow_scientific_v128),
                    )
                    resolved_dylink_manifest = Path(str(mat["manifest_path"]))
                else:
                    resolved_dylink_manifest = _default_dylink_manifest_path(
                        variant=selected_variant
                    )
            else:
                try:
                    resolved_dylink_manifest = resolve_dylink_manifest(
                        explicit=dylink_manifest_path,
                        variant=selected_variant,
                    )
                except ArtifactResolutionError as exc:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        str(exc),
                    ) from None
        elif use_scientific:
            if resolved_cpython_wasm is None:
                resolved_cpython_wasm = _default_scientific_guest_path(allow_scientific_v128)
            if resolved_sci_site is None:
                resolved_sci_site = _default_scientific_site_zip_path()
            if resolved_stdlib_zip is None:
                resolved_stdlib_zip = _default_stdlib_zip_path()
        elif resolved_cpython_wasm is None:
            resolved_cpython_wasm = _default_sealed_cpython_guest_path()
        if resolved_stdlib_zip is None:
            resolved_stdlib_zip = _default_stdlib_zip_path()
        if resolved_cpython_wasm is None or resolved_stdlib_zip is None:
            missing_desc = (
                "parru-cpython-dyn-cont.wasm (continuation guest)"
                if use_continuation and resolved_cpython_wasm is None
                else "CPython Wasm guest or stdlib"
            )
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                f"Missing {missing_desc}. Checked installed wheel package data ('parru/_guest/'), "
                "environment overrides ('PARRU_GUEST_DIR', 'PARRU_CPYTHON_DYN_WASM', "
                "'PARRU_CPYTHON_DYN_CONT_WASM', 'PARRU_CPYTHON_GUEST_WASM', "
                "'PARRU_STDLIB_ZIP'), and caller arguments ('cpython_wasm_path', "
                "'stdlib_zip_path').",
            )
        self._cpython_wasm_path: Path = Path(resolved_cpython_wasm).resolve()
        self._stdlib_zip_path: Path = Path(resolved_stdlib_zip).resolve()
        self._dylink_manifest_path: Path | None = (
            None if resolved_dylink_manifest is None else Path(resolved_dylink_manifest).resolve()
        )
        self._scientific: bool = use_scientific
        self._dynamic: bool = use_dynamic
        self._allow_scientific_v128: bool = bool(allow_scientific_v128)
        self._durability: PatchFsDurability = selected_durability
        self._max_workspace_bytes: int | None = max_workspace_bytes
        self._memory_limit_bytes: int | None = memory_limit_bytes
        self._turn_timeout_ms: int | None = turn_timeout_ms
        self._max_output_bytes: int = int(max_output_bytes)
        self._allow_unsigned_guest_dlopen: bool = bool(allow_unsigned_guest_dlopen)

        # LIVE-04: Collapse 3-way PatchFS split-brain onto ONE unified
        # Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>> shared across
        # HostPatchWorkspace, PyHostKernel, and PyCpythonGuest.
        external_duckdb_pf = workspace._shared_kernel_patchfs if workspace is not None else None

        if patchfs_root is not None:
            resolved_root: Path | None = Path(patchfs_root)
        elif (
            workspace is not None and workspace.root_path is not None and external_duckdb_pf is None
        ):
            resolved_root = workspace.root_path / "kernel-pfs"
        else:
            resolved_root = None

        native_vault = None
        if secret_vault is not None:
            native_vault = secret_vault._session_vault(selected_native)

        tls_cls = getattr(selected_native, "PyTlsPolicy", None)
        if tls_policy is None and tls_cls is not None:
            selected_tls = tls_cls.disabled()
        else:
            selected_tls = tls_policy

        l4os_arg = None if l4os_component_path is None else Path(l4os_component_path)
        cpython_guest: Any | None = None
        kernel_obj: Any | None = None
        selected_warm_pool: Any | None = warm_pool
        if (
            selected_warm_pool is not None
            and consume_fuel
            and not bool(getattr(selected_warm_pool, "consume_fuel", False))
        ):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "consume_fuel=True requires a fuel-enabled PyWarmEnginePool(consume_fuel=True)",
            )
        try:
            kernel_obj = kernel_cls.boot(
                None if external_duckdb_pf is not None else resolved_root,
                channel_name=channel_name,
                session_id=session_id,
                vault=native_vault,
                allowed_bundles=list(allowed_bundles),
                tls_policy=selected_tls,
                l4os_component_path=l4os_arg,
                output_limit_bytes=int(max_output_bytes),
                patchfs=external_duckdb_pf,
                durability=selected_durability.value,
                max_workspace_bytes=max_workspace_bytes,
            )
            shared_pf = (
                external_duckdb_pf if external_duckdb_pf is not None else kernel_obj.patchfs()
            )
            if external_duckdb_pf is not None and workspace is not None:
                self._workspace = workspace
                self._owns_workspace = False
            else:
                self._workspace = HostPatchWorkspace(
                    native_patchfs=shared_pf,
                    initial_channel=channel_name,
                    root_path=resolved_root,
                )
                self._owns_workspace = True

            if selected_warm_pool is None:
                selected_warm_pool = _get_default_warm_pool(
                    selected_native,
                    allow_scientific_v128=allow_scientific_v128,
                    consume_fuel=bool(consume_fuel),
                    backing_capacity_bytes=backing_capacity_bytes,
                )
            stdlib_arg = str(resolved_stdlib_zip)
            sci_site_arg = None if resolved_sci_site is None else str(resolved_sci_site)
            common_guest_kwargs: dict[str, Any] = {
                "stdlib_zip_path": stdlib_arg,
                "channel": channel_name,
                "vault": native_vault,
                "turn_fuel": turn_fuel,
                "patchfs": shared_pf,
                "durability": selected_durability.value,
                "max_workspace_bytes": max_workspace_bytes,
                "memory_limit_bytes": memory_limit_bytes,
                "turn_timeout_ms": turn_timeout_ms,
                "max_output_bytes": int(max_output_bytes),
                **{k: v for k, v in callback_limits.items() if v is not None},
                "allow_unsigned_guest_dlopen": bool(allow_unsigned_guest_dlopen),
            }
            if use_dynamic:
                manifest_arg = (
                    None if resolved_dylink_manifest is None else str(resolved_dylink_manifest)
                )
                effective_allowed = (
                    list(active_supply.bundles)
                    if active_supply is not None
                    else (
                        None
                        if allowed_bundles is _DEFAULT_ALLOWED_BUNDLES
                        else list(allowed_bundles)
                    )
                )
                cpython_guest = selected_warm_pool.instantiate_cpython(
                    str(resolved_cpython_wasm),
                    None,
                    scientific_site_zip_path=None,
                    dylink_manifest_path=manifest_arg,
                    allowed_bundles=effective_allowed,
                    auto_link_bundles=bool(auto_link_bundles),
                    **common_guest_kwargs,
                )
            elif sci_site_arg is not None:
                cpython_guest = selected_warm_pool.instantiate_cpython(
                    str(resolved_cpython_wasm),
                    None,
                    scientific_site_zip_path=sci_site_arg,
                    **common_guest_kwargs,
                )
            else:
                cpython_guest = selected_warm_pool.instantiate_cpython(
                    str(resolved_cpython_wasm),
                    None,
                    **common_guest_kwargs,
                )
            kernel_obj.attach_cpython_guest(cpython_guest)
        except WarmSessionProtocolError:
            if cpython_guest is not None:
                with contextlib.suppress(Exception):
                    cpython_guest.close()
            if kernel_obj is not None:
                with contextlib.suppress(Exception):
                    kernel_obj.close()
            raise
        except Exception as exc:
            if cpython_guest is not None:
                with contextlib.suppress(Exception):
                    cpython_guest.close()
            if kernel_obj is not None:
                with contextlib.suppress(Exception):
                    kernel_obj.close()
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                str(exc),
            ) from None

        self._kernel: Any | None = kernel_obj
        self._cpython_guest: Any | None = cpython_guest
        self._warm_pool: Any | None = selected_warm_pool
        self._consume_fuel: bool = bool(consume_fuel)
        self._session_id: str = ""
        self._allowed_bundles: tuple[str, ...] = tuple(allowed_bundles)
        self._tls_policy: Any | None = selected_tls
        self._grpc_policy: Any | None = grpc_policy
        self._continuation: bool = use_continuation
        self._codex_auth_lock = threading.Lock()
        self._codex_auth_enabled: bool = False
        self._codex_prev_tls_policy: Any | None = None
        self._codex_home: str = "/work/.codex"
        self._lock = _SessionLock()
        self._closed = False
        self._on_close_callbacks: list[Callable[[SandboxWarmSession], None]] = []
        self._functions: dict[str, Callable[..., Any]] = {}
        self._stream_functions: dict[str, Callable[..., Any]] = {}
        self._resources: dict[str, tuple[str, ...]] = {}
        self._bindings_dirty = False
        self._store_generation = 0
        self._guest_image: Path | None = None
        try:
            self._guest_image = Path(resolved_cpython_wasm)
            self._consume_fuel = bool(getattr(selected_warm_pool, "consume_fuel", consume_fuel))
            self._session_id = str(kernel_obj.session_id)
            self._tls_policy = kernel_obj.tls_policy()
            if (
                grpc_policy is not None
                and cpython_guest is not None
                and hasattr(cpython_guest, "set_grpc_policy")
            ):
                cpython_guest.set_grpc_policy(grpc_policy)
            if (
                selected_tls is not None
                and cpython_guest is not None
                and hasattr(cpython_guest, "set_tls_policy")
                and (use_dynamic or getattr(selected_tls, "mode", "disabled") != "disabled")
            ):
                cpython_guest.set_tls_policy(selected_tls)
            self._store_generation = int(getattr(cpython_guest, "store_generation", 0))
            if fs_acl is not None:
                self.set_fs_acl(fs_acl)
            if http_approval is not None:
                self.set_http_approval_callback(http_approval)
            config_path = http_toml_path if http_toml_path is not None else toml_path
            if config_path is not None:
                self.configure_http_from_toml(config_path)
            if http_rules is not None:
                self.set_http_rules(http_rules)
            if functions is not None and functions:
                self._register_functions(dict(functions), {})
            if variables is not None and variables:
                self._bootstrap(_variable_code(variables))
            if startup_bundles:
                for bname in startup_bundles:
                    self.link_bundle(bname)
            if pure_py_packages:
                self.install_packages(pure_py_packages)
            if env is not None:
                self.activate_env(env)
            if codex_auth:
                self.enable_codex_auth(
                    auth_path=None if codex_auth is True else codex_auth,
                )
        except BaseException:
            self.close()
            raise

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def cpython_wasm_path(self) -> Path:
        return self._cpython_wasm_path

    @property
    def stdlib_zip_path(self) -> Path:
        return self._stdlib_zip_path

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
    def durability(self) -> str:
        kernel = self._kernel
        if not self._closed and kernel is not None and hasattr(kernel, "durability"):
            return str(kernel.durability)
        return self._durability.value

    def set_durability(
        self, durability: PatchFsDurability | Literal["strict", "ephemeral"]
    ) -> None:
        mode = PatchFsDurability(str(durability).strip().lower())
        with self._lock:
            kernel = self._require_open()
            if hasattr(kernel, "set_durability"):
                kernel.set_durability(mode.value)
            self._durability = mode

    @property
    def max_workspace_bytes(self) -> int | None:
        kernel = self._kernel
        if not self._closed and kernel is not None and hasattr(kernel, "max_workspace_bytes"):
            raw = kernel.max_workspace_bytes
            return None if raw is None else int(raw)
        return self._max_workspace_bytes

    def set_max_workspace_bytes(self, max_bytes: int | None) -> None:
        if max_bytes is not None and max_bytes < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_workspace_bytes must be >= 0 or None",
            )
        with self._lock:
            kernel = self._require_open()
            if hasattr(kernel, "set_max_workspace_bytes"):
                kernel.set_max_workspace_bytes(max_bytes)
            self._max_workspace_bytes = max_bytes

    @property
    def workspace_used_bytes(self) -> int:
        kernel = self._kernel
        if not self._closed and kernel is not None and hasattr(kernel, "workspace_used_bytes"):
            return int(kernel.workspace_used_bytes)
        return 0

    @property
    def memory_limit_bytes(self) -> int:
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "memory_limit_bytes"):
            return int(guest.memory_limit_bytes())
        return (
            DEFAULT_LINEAR_MEMORY_LIMIT_BYTES
            if self._memory_limit_bytes is None
            else self._memory_limit_bytes
        )

    def set_memory_limit_bytes(self, limit_bytes: int) -> None:
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                guest.set_memory_limit_bytes(int(limit_bytes))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            self._memory_limit_bytes = int(limit_bytes)

    @property
    def turn_timeout_ms(self) -> int | None:
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "turn_timeout_ms"):
            raw = guest.turn_timeout_ms()
            return None if raw is None else int(raw)
        return self._turn_timeout_ms

    def set_turn_timeout_ms(self, timeout_ms: int | None) -> None:
        if timeout_ms is not None and timeout_ms < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "turn_timeout_ms must be >= 0 or None",
            )
        with self._lock:
            guest = self._require_cpython_guest()
            guest.set_turn_timeout_ms(None if timeout_ms is None else int(timeout_ms))
            self._turn_timeout_ms = None if timeout_ms is None else int(timeout_ms)

    @property
    def max_output_bytes(self) -> int:
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "max_output_bytes"):
            return int(guest.max_output_bytes())
        return self._max_output_bytes

    def set_max_output_bytes(self, max_bytes: int) -> None:
        if max_bytes < 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_output_bytes must be >= 0",
            )
        with self._lock:
            kernel = self._require_open()
            if hasattr(kernel, "set_output_limit_bytes"):
                kernel.set_output_limit_bytes(int(max_bytes))
            guest = self._cpython_guest
            if guest is not None and hasattr(guest, "set_max_output_bytes"):
                guest.set_max_output_bytes(int(max_bytes))
            self._max_output_bytes = int(max_bytes)

    @property
    def allow_unsigned_guest_dlopen(self) -> bool:
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "allow_unsigned_guest_dlopen"):
            return bool(guest.allow_unsigned_guest_dlopen)
        return self._allow_unsigned_guest_dlopen

    def set_allow_unsigned_guest_dlopen(self, allow: bool) -> None:
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                guest.set_allow_unsigned_guest_dlopen(bool(allow))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
            self._allow_unsigned_guest_dlopen = bool(allow)

    @property
    def fuel_enabled(self) -> bool:
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "fuel_enabled"):
            return bool(guest.fuel_enabled())
        return self._consume_fuel

    @property
    def turn_fuel(self) -> int:
        with self._lock:
            guest = self._require_cpython_guest()
            return int(guest.turn_fuel())

    def set_turn_fuel(self, fuel: int) -> None:
        """Set per-turn Wasm instruction fuel (raises RuntimeError on epoch-only sessions)."""
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                guest.set_turn_fuel(int(fuel))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None

    @property
    def tls_policy(self) -> Any | None:
        return self._tls_policy

    def set_tls_policy(self, policy: Any) -> None:
        if self._cpython_guest is None or not hasattr(self._cpython_guest, "set_tls_policy"):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "host HTTP/TLS policy requires a dynamic Wasm64 CPython guest",
            )
        self._cpython_guest.set_tls_policy(policy)
        self._tls_policy = policy

    def tls_policy_json(self) -> str:
        if self._cpython_guest is None or not hasattr(self._cpython_guest, "tls_policy_json"):
            return '{"mode":"disabled","allows_host_rustls":false,"codex_auth_enabled":false}'
        return str(self._cpython_guest.tls_policy_json())

    def _remove_codex_guest_sentinel(self, codex_home: str) -> None:
        if self._closed or self._cpython_guest is None:
            return
        cleanup_cell = (
            "def _parru_unmount_codex():\n"
            "    import os\n"
            f"    _ch = {codex_home!r}\n"
            "    _auth = os.path.join(_ch, 'auth.json')\n"
            "    try:\n"
            "        os.remove(_auth)\n"
            "    except FileNotFoundError:\n"
            "        pass\n"
            "    os.environ.pop('CODEX_HOME', None)\n"
            "_parru_unmount_codex()\n"
            "del _parru_unmount_codex\n"
        )
        with contextlib.suppress(Exception):
            self.eval_cell(cleanup_cell, store_history=False, silent=True)

    def _restore_or_disable_tls(self, prior_policy: Any | None) -> None:
        guest = self._cpython_guest
        if self._closed or guest is None or not hasattr(guest, "set_tls_policy"):
            return
        tls_cls = getattr(self._native_module, "PyTlsPolicy", None)
        target = (
            prior_policy
            if prior_policy is not None
            else (tls_cls.disabled() if tls_cls is not None else None)
        )
        if target is not None:
            guest.set_tls_policy(target)
            self._tls_policy = target

    def enable_codex_auth(
        self,
        auth_path: Path | str | None = None,
        *,
        codex_home: str = "/work/.codex",
        llm_user_path: str = "/work/.llm",
        allowed_authority: str = "chatgpt.com",
        allowed_path_prefix: str = "/backend-api/codex/",
        request_timeout_ms: int = 180_000,
    ) -> dict[str, Any]:
        """Atomically enable host-side Codex OAuth substitution with full fail-closed rollback."""
        if self._cpython_guest is None or not hasattr(self._cpython_guest, "configure_codex_auth"):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "Codex auth broker requires a dynamic Wasm64 CPython guest",
            )
        with self._codex_auth_lock:
            prior_tls = (
                self._codex_prev_tls_policy if self._codex_auth_enabled else self._tls_policy
            )
            prior_codex_home = self._codex_home
            mounted_sentinel = False
            try:
                # 1. Validate & load host auth BEFORE mutating TLS policy.
                info = self._cpython_guest.configure_codex_auth(
                    host_auth_path=None if auth_path is None else str(Path(auth_path)),
                    allowed_authority=allowed_authority,
                    allowed_path_prefix=allowed_path_prefix,
                )
                # 2. Upgrade TLS policy to allow the Codex authority.
                tls_cls = getattr(self._native_module, "PyTlsPolicy", None)
                if tls_cls is not None:
                    cur_hosts: list[str] = []
                    cur_plain = False
                    cur_redirects = 0
                    cur_loopback = False
                    if prior_tls is not None:
                        cur_hosts = list(getattr(prior_tls, "allowed_hosts", ()))
                        cur_plain = bool(getattr(prior_tls, "allow_http_plaintext", False))
                        cur_redirects = int(getattr(prior_tls, "max_redirects", 0))
                        cur_loopback = bool(getattr(prior_tls, "allow_loopback", False))
                    if allowed_authority.lower() not in {h.lower() for h in cur_hosts}:
                        cur_hosts.append(allowed_authority)
                    upgraded_tls = tls_cls(
                        mode="host_rustls",
                        allowed_hosts=cur_hosts,
                        allow_http_plaintext=cur_plain,
                        use_native_roots=True,
                        connect_timeout_ms=15_000,
                        request_timeout_ms=max(1, int(request_timeout_ms)),
                        max_redirects=cur_redirects,
                        allow_loopback=cur_loopback,
                    )
                    self._cpython_guest.set_tls_policy(upgraded_tls)
                    self._tls_policy = upgraded_tls

                # 3. Mount non-secret sentinel auth.json inside the guest.
                sentinel_json = str(info["sentinel_auth_json"])
                boot_cell = (
                    "def _parru_mount_codex():\n"
                    "    import os, sys\n"
                    f"    _ch = {codex_home!r}\n"
                    f"    _lh = {llm_user_path!r}\n"
                    "    os.makedirs(_ch, exist_ok=True)\n"
                    "    os.makedirs(_lh, exist_ok=True)\n"
                    "    _auth = os.path.join(_ch, 'auth.json')\n"
                    f"    with open(_auth, 'w', encoding='utf-8') as _fh:\n"
                    f"        _fh.write({sentinel_json!r})\n"
                    "    os.environ['CODEX_HOME'] = _ch\n"
                    "    os.environ.setdefault('LLM_USER_PATH', _lh)\n"
                    "    _lp = sys.modules.get('llm.plugins')\n"
                    "    if _lp is not None:\n"
                    "        _lp._loaded = False\n"
                    "_parru_mount_codex()\n"
                    "del _parru_mount_codex\n"
                )
                mounted_sentinel = True
                res = self.eval_cell(boot_cell)
                if not res.succeeded:
                    detail = res.stderr or (
                        res.exception.message if res.exception is not None else ""
                    )
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        f"failed to mount Codex sentinel auth.json in guest: {detail}",
                    )
            except BaseException:
                with contextlib.suppress(Exception):
                    self._cpython_guest.disable_codex_auth()
                if mounted_sentinel:
                    self._remove_codex_guest_sentinel(codex_home)
                with contextlib.suppress(Exception):
                    self._restore_or_disable_tls(prior_tls)
                self._codex_auth_enabled = False
                self._codex_prev_tls_policy = None
                self._codex_home = prior_codex_home
                raise

            self._codex_auth_enabled = True
            self._codex_prev_tls_policy = prior_tls
            self._codex_home = codex_home
            return {
                "codex_home": codex_home,
                "llm_user_path": llm_user_path,
                "allowed_authority": str(info["allowed_authority"]),
                "allowed_path_prefix": str(info["allowed_path_prefix"]),
                "host_auth_mode": str(info["host_auth_mode"]),
            }

    def disable_codex_auth(self, *, codex_home: str | None = None) -> None:
        """Atomically disable Codex broker, remove guest sentinel, and restore/disable TLS."""
        with self._codex_auth_lock:
            target_home = codex_home or self._codex_home
            prior_tls = self._codex_prev_tls_policy
            if self._cpython_guest is not None and hasattr(
                self._cpython_guest, "disable_codex_auth"
            ):
                self._cpython_guest.disable_codex_auth()
            self._remove_codex_guest_sentinel(target_home)
            self._restore_or_disable_tls(prior_tls)
            self._codex_auth_enabled = False
            self._codex_prev_tls_policy = None

    @property
    def grpc_policy(self) -> Any | None:
        return self._grpc_policy

    @property
    def continuation(self) -> bool:
        return self._continuation

    def set_grpc_policy(self, policy: Any) -> None:
        if self._cpython_guest is None or not hasattr(self._cpython_guest, "set_grpc_policy"):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "gRPC policy requires a dynamic Wasm64 CPython guest",
            )
        self._cpython_guest.set_grpc_policy(policy)
        self._grpc_policy = policy

    def register_grpc_secret(self, key: str, value: str) -> None:
        if self._cpython_guest is None or not hasattr(self._cpython_guest, "register_grpc_secret"):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "register_grpc_secret requires a dynamic Wasm64 CPython guest",
            )
        self._cpython_guest.register_grpc_secret(key, value)

    @property
    def warm_pool(self) -> Any | None:
        return self._warm_pool

    @property
    def cpython_guest_attached(self) -> bool:
        return self._cpython_guest is not None

    @property
    def l4os_component_attached(self) -> bool:
        if self._kernel is None:
            return False
        return bool(self._kernel.l4os_component_attached())

    def l4os_probe(self, payload_len: int = 64) -> dict[str, object]:
        kernel = self._require_open()
        report = kernel.l4os_probe(payload_len)
        return {
            "current_task": int(report.current_task),
            "active_task_count": int(report.active_task_count),
            "interrupt_toggled_ok": bool(report.interrupt_toggled_ok),
            "monotonic_now_ns": int(report.monotonic_now_ns),
            "hash_seed_xor": int(report.hash_seed_xor),
            "self_test_checksum": int(report.self_test_checksum),
        }

    def _require_open(self) -> Any:
        self._lock.check()
        if self._closed or self._kernel is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                f"sandbox session {self._session_id} is closed",
            )
        return self._kernel

    def _redact(self, text: str) -> str:
        out = text if self._secret_vault is None else self._secret_vault.redact_text(text)
        for secret in self._redacted_values:
            try:
                needle = secret.decode("utf-8", errors="ignore")
            except AttributeError:
                needle = str(secret)
            if needle:
                out = out.replace(needle, "[REDACTED]")
        return out

    def _observe_store(self) -> int:
        generation = int(getattr(self._cpython_guest, "store_generation", 0))
        if self._store_generation != generation:
            self._store_generation = generation
            self._bindings_dirty = bool(self._functions or self._stream_functions)
            self._current_env = None
        return generation

    def _bootstrap(self, code: str) -> None:
        """Run setup inside the guest using the session's ordinary turn budgets."""
        try:
            raw = self._require_open().eval_cell(
                code, store_history=False, silent=True, filename="<parru setup>"
            )
        finally:
            self._observe_store()
        if not raw["succeeded"]:
            raise WarmSessionProtocolError(
                SessionErrorCode.INTERNAL,
                self._redact(str(raw.get("exception_message") or "Guest setup failed")),
            )

    def set_fs_acl(self, rules: FilePolicy, *, default_mode: str = "ro") -> None:
        """Replace guest access rules in order. Last match wins and /lib stays read-only."""
        with self._lock:
            self._require_cpython_guest().set_fs_acl_json(_fs_policy_json(rules, default_mode))

    def create_snapshot(
        self, label: str | None = None, *, channel: str | None = None
    ) -> dict[str, Any]:
        with self._lock:
            return json.loads(self._require_cpython_guest().create_snapshot_json(label, channel))

    def list_snapshots(self, *, channel: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(self._require_cpython_guest().list_snapshots_json(channel))

    def restore_snapshot(
        self,
        snapshot_id: str | int,
        *,
        include_inputs: bool = False,
        channel: str | None = None,
    ) -> dict[str, Any]:
        """Revert writable paths. The host can opt into a full channel restore."""
        if type(include_inputs) is not bool:
            raise TypeError("include_inputs must be a bool")
        with self._lock:
            return json.loads(
                self._require_cpython_guest().restore_snapshot_json(
                    str(snapshot_id), include_inputs, channel
                )
            )

    def unapply_change(self, change_id: str, *, channel: str | None = None) -> dict[str, Any]:
        with self._lock:
            return json.loads(self._require_cpython_guest().unapply_change_json(change_id, channel))

    def configure_http_from_toml(self, path: Path | str) -> None:
        """Apply route policy from a manifest chosen by the host."""
        import tomllib

        source = Path(path)
        raw = source.read_text(encoding="utf-8")
        doc = tomllib.loads(raw)
        if source.name == "pyproject.toml":
            doc = doc.get("tool", {}).get("parru", {})
        if not {"http_policy", "http-policy", "http_rules", "http-rules"}.intersection(doc):
            return
        with self._lock:
            guest = self._require_cpython_guest()
            if source.name == "pyproject.toml":
                guest.apply_env_toml(raw, pyproject=True)
            else:
                guest.apply_env_toml(raw)

    def set_http_rules(self, rules: HttpRules) -> None:
        """Install validated routes atomically. An empty list removes them."""
        with self._lock:
            self._require_cpython_guest().set_http_rules_json(_http_rules_json(rules))

    def set_http_approval_callback(self, callback: HttpApproval | None) -> None:
        """Prompt routes require a callback returning exactly True."""
        if callback is not None and not callable(callback):
            raise TypeError("http_approval must be callable")
        with self._lock:
            guest = self._require_cpython_guest()
            lock = self._lock
            if callback is None:
                guest.set_http_approval_callback(None)
            else:

                def approve(raw: str) -> bool:
                    return lock.callback(callback, json.loads(raw)) is True

                guest.set_http_approval_callback(approve)

    def describe_permissions(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(self._require_cpython_guest().describe_permissions_json())

    def http_audit_log(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(self._require_cpython_guest().http_audit_log_json())

    def clear_http_audit_log(self) -> None:
        with self._lock:
            self._require_cpython_guest().clear_http_audit_log()

    def clear_http_rules(self) -> None:
        """Revoke declarative routes and active responses even during evaluation."""
        # Like cancel(), use the thread-safe native control path. Acquiring
        # the evaluation lock here would wait behind the read we must wake.
        self._require_cpython_guest().clear_http_rules()

    def callback_usage(self) -> dict[str, int]:
        """Read live WIT handle and stream counts without entering the guest."""
        guest = self._cpython_guest
        if self._closed or guest is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED, "no attached CPython guest"
            )
        return {str(key): int(count) for key, count in guest.callback_usage().items()}

    def _uses_wit(self) -> bool:
        guest = self._require_cpython_guest()
        probe = getattr(guest, "supports_wit_host_callbacks", None)
        if probe is not None and (probe() if callable(probe) else probe) is True:
            return True
        frozen_probe = getattr(guest, "is_frozen_v002_core", None)
        if (
            frozen_probe is not None
            and (frozen_probe() if callable(frozen_probe) else frozen_probe) is True
        ):
            return False
        if self._guest_image is not None and self._guest_image.is_file():
            with self._guest_image.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            if digest == "b14a031141f6e2774eb7cc116bd7b3f889dffe939120ece9ba30d2bb50ceceec":
                return False
        raise RuntimeError("WIT callbacks required outside the frozen v0.0.2 guest")

    def _set_native_handler(
        self,
        guest: Any,
        functions: dict[str, Callable[..., Any]],
        *,
        wit: bool,
        streams: HostFunctions | None = None,
    ) -> None:
        if wit:
            plain = {n: f for n, f in functions.items() if "." not in n}
            guest.set_host_callback_handler(
                list(plain), _dispatch_wit(self._lock, plain) if plain else None
            )
            if streams is not None:
                top_level = {n: f for n, f in streams.items() if "." not in n}
                guest.set_host_stream_callback_handler(
                    list(top_level),
                    _dispatch_wit(self._lock, top_level, streaming=True) if top_level else None,
                )
        else:
            if any(inspect.iscoroutinefunction(f) for f in functions.values()):
                raise TypeError("async callbacks require a Component guest")
            guest.set_host_function_handler(
                list(functions), _dispatch(self._lock, functions) if functions else None
            )

    def _register_native_resource(
        self,
        guest: Any,
        functions: dict[str, Callable[..., Any]],
        streams: HostFunctions,
        name: str,
        methods: tuple[str, ...],
    ) -> None:
        streaming = {m: streams[f"{name}.{m}"] for m in methods if f"{name}.{m}" in streams}
        bound = {m: functions[f"{name}.{m}"] for m in methods if m not in streaming}
        dispatch = _dispatch_resource_method(self._lock, {name: bound})

        def invoke(*args: Any) -> Any:
            if len(args) == 2:
                return dispatch(name, args[0], args[1])
            if len(args) == 3 and args[0] == name:
                return dispatch(name, args[1], args[2])
            raise RuntimeError("host method denied")

        if streaming:
            handler = _dispatch_wit(self._lock, streaming, streaming=True)
            guest.register_host_resource(
                name, list(bound), invoke, streaming=(list(streaming), handler)
            )
        else:
            guest.register_host_resource(name, list(bound), invoke)

    def _register_functions(
        self,
        functions: dict[str, Callable[..., Any]],
        resources: dict[str, tuple[str, ...]],
        *,
        streams: dict[str, Callable[..., Any]] | None = None,
    ) -> None:
        with self._lock:
            guest = self._require_cpython_guest()
            selected_streams = self._stream_functions if streams is None else streams
            if selected_streams.keys() & (functions.keys() | resources.keys()):
                raise ValueError("A streaming callback must have its own name")
            for key, fn in (functions | selected_streams).items():
                if type(key) is not str:
                    raise ValueError("Host callback names must be strings")
                parts = key.split(".")
                if len(parts) > 1 and (
                    len(parts) != 2 or parts[1] not in resources.get(parts[0], ())
                ):
                    raise ValueError(f"Unknown resource method {key!r}")
                for part in parts:
                    if (
                        not _identifier(part).isascii()
                        or len(part) > 128
                        or part in ("_parru_bind", "_parru_host_handles")
                    ):
                        raise ValueError("Host callbacks require ASCII identifiers")
                if not callable(fn):
                    raise TypeError(f"{key!r} must be callable")
            if resources.keys() & functions.keys():
                raise ValueError("A host resource and a host function cannot share a name")
            wit = self._uses_wit()
            code = _binding_code(
                tuple(functions), resources, wit=wit, streams=tuple(selected_streams)
            )

            added: list[str] = []
            try:
                self._set_native_handler(guest, functions, wit=wit, streams=streams)
                if wit:
                    for name, methods in resources.items():
                        if name not in self._resources:
                            self._register_native_resource(
                                guest, functions, selected_streams, name, methods
                            )
                            added.append(name)
                self._bootstrap(code)
            except BaseException:
                try:
                    for name in reversed(added):
                        guest.unregister_host_resource(name)
                    self._set_native_handler(
                        guest,
                        self._functions,
                        wit=wit,
                        streams=self._stream_functions if streams is not None else None,
                    )
                except BaseException:
                    self.close()
                    raise
                raise
            self._functions = functions
            self._stream_functions = selected_streams
            self._resources = resources
            self._bindings_dirty = False

    def bind_host_fn(
        self, name: str, function: Callable[..., Any], *, streaming: bool = False
    ) -> None:
        """Expose a unary function or a turn-scoped iterator of bounded WIT values.

        Streaming functions may return sync or async iterables. Guest Python
        consumes them with ordinary iteration and can call close() to stop early.
        """
        if type(streaming) is not bool:
            raise TypeError("streaming must be a bool")
        if not streaming:
            self.add_func(name, function)
            return
        with self._lock:
            self._register_functions(
                self._functions,
                self._resources,
                streams={**self._stream_functions, _identifier(name): function},
            )

    def add_func(self, name: str, function: Callable[..., Any]) -> None:
        """Expose a named host callback to this guest."""
        with self._lock:
            self._register_functions(
                {**self._functions, _identifier(name): function}, self._resources
            )

    def add_func_async(self, name: str, function: Callable[..., Any]) -> None:
        """Expose a coroutine function through the native callbacks interface."""
        if not inspect.iscoroutinefunction(function):
            raise TypeError("expected an async function")
        self.add_func(name, function)

    def add_resource(self, name: str, resource: object, *, methods: Sequence[str]) -> None:
        """Expose only explicitly selected methods of a host object."""
        self.bind_host_object(name, resource, methods=methods)

    def bind_host_object(
        self,
        name: str,
        resource: object,
        *,
        methods: Sequence[str],
        streaming_methods: Sequence[str] = (),
    ) -> None:
        """Expose public unary and streaming methods of one typed host object.

        Each streaming method returns a sync or async iterable. A call requires
        the object's live handle, even when its qualified name is known.
        """
        with self._lock:
            name = _identifier(name)
            if isinstance(streaming_methods, (str, bytes)):
                raise TypeError("streaming_methods must be a sequence of method names")
            if isinstance(methods, (str, bytes)) or name in self._resources:
                raise ValueError("Provide a new resource name and a sequence of methods")
            unary = tuple(_identifier(method) for method in methods)
            streaming = tuple(_identifier(method) for method in streaming_methods)
            selected = unary + streaming
            if not selected or len(set(selected)) != len(selected):
                raise ValueError("Provide a nonempty sequence of distinct resource methods")
            if any(method.startswith("_") for method in selected):
                raise ValueError("Only public methods can be exposed")
            if any(not m.isascii() or len(m) > 128 for m in (name, *selected)):
                raise ValueError("Resource names and methods require ASCII identifiers <= 128 B")
            if any(len(f"{name}.{m}") > 128 for m in streaming):
                raise ValueError("Qualified streaming method names must fit in 128 B")
            functions = dict(self._functions)
            for method in unary:
                functions[f"{name}.{method}"] = getattr(resource, method)
            streams = None
            if streaming:
                streams = dict(self._stream_functions)
                for method in streaming:
                    streams[f"{name}.{method}"] = getattr(resource, method)
            self._register_functions(
                functions, {**self._resources, name: selected}, streams=streams
            )

    @staticmethod
    def _check_prepared(response: EvalResponse) -> None:
        if not response.succeeded:
            message = response.exception.message if response.exception else "Preparation failed"
            raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, message)

    def prepare(self, code: str) -> Self:
        """Evaluate definitions once in this session and retain the guest namespace."""
        self._check_prepared(self.eval_cell(code))
        return self

    def call(self, name: str, /, *args: Any, **kwargs: Any) -> EvalResponse:
        """Call a guest function by name using JSON arguments."""
        return self.eval_cell(_call_code(name, args, kwargs))

    @inspect.markcoroutinefunction
    def eval_cell_async(self, code: str, **kwargs: Any) -> Coroutine[Any, Any, EvalResponse]:
        """Capture callback origin before a caller can replace the task context."""
        callback_origin = self._lock.in_callback_origin()
        return self._eval_cell_async(code, callback_origin=callback_origin, **kwargs)

    async def _eval_cell_async(
        self, code: str, *, callback_origin: bool, **kwargs: Any
    ) -> EvalResponse:
        """Serialize turns per session. Cancellation targets only this worker's cell."""
        if callback_origin:
            raise RuntimeError("A host callback cannot re-enter its running session")
        self._lock.check_new_turn()
        loop = asyncio.get_running_loop()
        cancelled = threading.Event()
        owned = threading.Event()

        def evaluate() -> EvalResponse:
            with self._lock.wait_for_turn(cancelled):
                self._lock.turn_loop = loop
                owned.set()
                try:
                    return self.eval_cell(code, **kwargs)
                finally:
                    self._lock.turn_loop = None
                    owned.clear()

        task = asyncio.create_task(asyncio.to_thread(evaluate))
        try:
            return await _wait_worker(task)
        except asyncio.CancelledError:
            cancelled.set()

            async def _drain_cancelled_turn() -> None:
                while not task.done():
                    if owned.is_set():
                        cell = self.active_cell_id
                        if cell is not None and owned.is_set():
                            self.cancel(cell)
                    await asyncio.sleep(0.002)

            from parru.embedded import _await_uninterruptible

            drain_task = asyncio.create_task(_drain_cancelled_turn())
            await _await_uninterruptible(drain_task)
            if not task.cancelled():
                task.exception()
            raise

    @inspect.markcoroutinefunction
    def prepare_async(self, code: str) -> Coroutine[Any, Any, Self]:
        callback_origin = self._lock.in_callback_origin()

        async def prepare() -> Self:
            if callback_origin:
                raise RuntimeError("A host callback cannot re-enter its running session")
            self._check_prepared(await self.eval_cell_async(code))
            return self

        return prepare()

    @inspect.markcoroutinefunction
    def call_async(
        self, name: str, /, *args: Any, **kwargs: Any
    ) -> Coroutine[Any, Any, EvalResponse]:
        callback_origin = self._lock.in_callback_origin()

        async def call() -> EvalResponse:
            if callback_origin:
                raise RuntimeError("A host callback cannot re-enter its running session")
            return await self.eval_cell_async(_call_code(name, args, kwargs))

        return call()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await _close_session(self)

    def eval_cell(
        self,
        code: str,
        *,
        filename: str | None = None,
        store_history: bool = True,
        silent: bool = False,
    ) -> EvalResponse:
        if not isinstance(code, str) or (
            filename is not None and (not isinstance(filename, str) or "\0" in filename)
        ):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT, "Invalid code or filename"
            )
        with self._lock:
            kernel = self._require_open()
            self._observe_store()
            if self._bindings_dirty:
                # The native registry retains grants across resets and store
                # replacement. Reacquire handles in the fresh guest namespace.
                wit = self._uses_wit()
                self._bootstrap(
                    _binding_code(
                        tuple(self._functions),
                        self._resources,
                        wit=wit,
                        streams=tuple(self._stream_functions),
                    )
                )
                self._bindings_dirty = False
            before = self._store_generation
            try:
                raw = kernel.eval_cell(
                    code,
                    store_history=store_history,
                    silent=silent,
                    filename=filename,
                )
            except Exception as exc:
                kind = SessionErrorCode.INTERNAL
                message = str(exc)
                if len(exc.args) == 2 and exc.args[0] in SessionErrorCode:
                    kind = SessionErrorCode(exc.args[0])
                    message = str(exc.args[1])
                elif isinstance(exc, (ValueError, TypeError, OverflowError)):
                    kind = SessionErrorCode.INVALID_INPUT
                elif isinstance(exc, MemoryError):
                    kind = SessionErrorCode.MEMORY_EXHAUSTED
                raise WarmSessionProtocolError(kind, self._redact(message)) from None
            finally:
                generation = self._observe_store()

        exc_type = raw.get("exception_type")
        eval_exc: EvalException | None = None
        if exc_type is not None:
            eval_exc = EvalException(
                exception_type=str(exc_type),
                message=self._redact(str(raw.get("exception_message") or "")),
                frames=(),
                interrupted=bool(raw.get("exception_interrupted")),
            )
        raw_repr = raw.get("result_repr")
        return EvalResponse(
            cell_id=int(raw["cell_id"]),
            execution_count=int(raw["execution_count"]),
            succeeded=bool(raw["succeeded"]),
            stdout=self._redact(str(raw.get("stdout") or "")),
            stderr=self._redact(str(raw.get("stderr") or "")),
            result_repr=None if raw_repr is None else self._redact(str(raw_repr)),
            display_bundle=(),
            exception=eval_exc,
            elapsed_ns=int(raw["elapsed_ns"]),
            cancelled=bool(raw["cancelled"]),
            truncated=bool(raw.get("truncated", False)),
            store_generation=generation,
            interpreter_reset=generation != before,
        )

    def _run_guest_introspection(self, snippet: str) -> Any | None:
        with self._lock:
            if self._closed or self._cpython_guest is None:
                return None
            try:
                raw = self._cpython_guest.eval_cell(snippet, 0)
            except Exception:
                return None
            finally:
                self._observe_store()
        if not raw or not raw.get("ok"):
            return None
        stdout = str(raw.get("stdout") or "").strip()
        if not stdout:
            return None
        last_line = stdout.splitlines()[-1]
        try:
            return json.loads(last_line)
        except json.JSONDecodeError:
            return None

    def complete(self, code: str, cursor_byte_offset: int | None = None) -> CompletionResult:
        raw_bytes = code.encode("utf-8")
        end_byte = (
            len(raw_bytes)
            if cursor_byte_offset is None
            else max(0, min(cursor_byte_offset, len(raw_bytes)))
        )
        if self._cpython_guest is None:
            return CompletionResult(cursor_start=end_byte, cursor_end=end_byte, matches=())
        prefix_text = raw_bytes[:end_byte].decode("utf-8", errors="ignore")
        match = _COMPLETION_TOKEN_RE.search(prefix_text)
        if match is None:
            return CompletionResult(cursor_start=end_byte, cursor_end=end_byte, matches=())
        token = match.group(1)
        if "." in token:
            parts = token.split(".")
            owner_parts = parts[:-1]
            attr_prefix = parts[-1]
        else:
            owner_parts = []
            attr_prefix = token
        cursor_start = end_byte - len(attr_prefix.encode("utf-8"))
        owner_json = json.dumps(owner_parts)
        prefix_json = json.dumps(attr_prefix)
        snippet = (
            "def _parru_tmp_c():\n"
            " import inspect, json, keyword\n"
            f" owners = {owner_json}\n"
            f" pfx = {prefix_json}\n"
            " g = globals()\n"
            " b = g.get('__builtins__')\n"
            " bd = b if isinstance(b, dict) else (vars(b) if b is not None else {})\n"
            " miss = object()\n"
            " seen = {}\n"
            " if owners:\n"
            "  cur = g.get(owners[0], bd.get(owners[0], miss))\n"
            "  for p in owners[1:]:\n"
            "   if cur is miss: break\n"
            "   try: cur = getattr(cur, p)\n"
            "   except Exception: cur = miss\n"
            "  if cur is not miss:\n"
            "   for n in dir(cur):\n"
            "    if not n.startswith(pfx): continue\n"
            "    try: v = inspect.getattr_static(cur, n)\n"
            "    except Exception:\n"
            "     try: v = getattr(cur, n)\n"
            "     except Exception: v = miss\n"
            "    seen[n] = v\n"
            " else:\n"
            "  for n in keyword.kwlist:\n"
            "   if n.startswith(pfx): seen[n] = ('__kw__', miss)\n"
            "  for n, v in bd.items():\n"
            "   if n.startswith(pfx): seen[n] = v\n"
            "  for n, v in g.items():\n"
            "   if n.startswith(pfx) and n != '_parru_tmp_c': seen[n] = v\n"
            " out = []\n"
            " for n in sorted(seen)[:64]:\n"
            "  v = seen[n]\n"
            "  if isinstance(v, tuple) and len(v) == 2 and v[0] == '__kw__' and v[1] is miss:\n"
            "   out.append({'text': n, 'kind': 'keyword', 'type_hint': None, 'signature': None})\n"
            "   continue\n"
            "  if v is miss:\n"
            "   out.append({'text': n, 'kind': 'attribute', "
            "'type_hint': None, 'signature': None})\n"
            "   continue\n"
            "  if inspect.ismodule(v): k = 'module'\n"
            "  elif inspect.isclass(v): k = 'class_def'\n"
            "  elif callable(v): k = 'function'\n"
            "  elif owners: k = 'attribute'\n"
            "  else: k = 'variable'\n"
            "  sig = None\n"
            "  if callable(v):\n"
            "   try: sig = str(inspect.signature(v))\n"
            "   except Exception: sig = None\n"
            "  out.append({'text': n, 'kind': k, "
            "'type_hint': type(v).__qualname__, 'signature': sig})\n"
            " print(json.dumps(out))\n"
            "try: _parru_tmp_c()\n"
            "finally: globals().pop('_parru_tmp_c', None)\n"
        )
        parsed = self._run_guest_introspection(snippet)
        if not isinstance(parsed, list):
            return CompletionResult(cursor_start=cursor_start, cursor_end=end_byte, matches=())
        items: list[CompletionItem] = []
        for entry in parsed:
            if not isinstance(entry, dict):
                continue
            text = self._redact(str(entry.get("text") or ""))
            if not text:
                continue
            raw_kind = str(entry.get("kind") or "other")
            try:
                kind = CompletionKind(raw_kind)
            except ValueError:
                kind = CompletionKind.OTHER
            raw_th = entry.get("type_hint")
            raw_sig = entry.get("signature")
            items.append(
                CompletionItem(
                    text=text,
                    kind=kind,
                    type_hint=None if raw_th is None else self._redact(str(raw_th)),
                    signature=None if raw_sig is None else self._redact(str(raw_sig)),
                )
            )
        return CompletionResult(
            cursor_start=cursor_start,
            cursor_end=end_byte,
            matches=tuple(items),
        )

    def inspect(
        self,
        expression: str,
        detail: InspectDetail = InspectDetail.BRIEF,
    ) -> InspectResult:
        if self._cpython_guest is None:
            return InspectResult(found=False, name=expression)
        expr = expression.strip()
        if not _DOTTED_EXPR_RE.fullmatch(expr):
            return InspectResult(found=False, name=expression)
        parts_json = json.dumps(expr.split("."))
        verbose_flag = "True" if detail == InspectDetail.VERBOSE else "False"
        snippet = (
            "def _parru_tmp_i():\n"
            " import inspect, json\n"
            f" parts = {parts_json}\n"
            f" want_src = {verbose_flag}\n"
            " g = globals()\n"
            " b = g.get('__builtins__')\n"
            " bd = b if isinstance(b, dict) else (vars(b) if b is not None else {})\n"
            " miss = object()\n"
            " obj = g.get(parts[0], bd.get(parts[0], miss))\n"
            " for p in parts[1:]:\n"
            "  if obj is miss: break\n"
            "  try: obj = getattr(obj, p)\n"
            "  except Exception: obj = miss\n"
            " if obj is miss:\n"
            "  print(json.dumps({'found': False}))\n"
            "  return\n"
            " sig = None\n"
            " if callable(obj):\n"
            "  try: sig = str(inspect.signature(obj))\n"
            "  except Exception: sig = None\n"
            " doc = None\n"
            " try: doc = inspect.getdoc(obj)\n"
            " except Exception: doc = None\n"
            " src = None\n"
            " if want_src:\n"
            "  try: src = inspect.getsource(obj)\n"
            "  except Exception: src = None\n"
            " shape_s = None\n"
            " sh = getattr(obj, 'shape', None)\n"
            " if isinstance(sh, tuple):\n"
            "  shape_s = f'shape={sh}'\n"
            "  dt = getattr(obj, 'dtype', None)\n"
            "  if dt is not None: shape_s += f', dtype={dt}'\n"
            " mod = getattr(obj, '__module__', None)\n"
            " print(json.dumps({\n"
            "  'found': True,\n"
            "  'type_name': type(obj).__qualname__,\n"
            "  'signature': sig,\n"
            "  'docstring': doc,\n"
            "  'source': src,\n"
            "  'shape_summary': shape_s,\n"
            "  'module_name': None if mod is None else str(mod),\n"
            " }))\n"
            "try: _parru_tmp_i()\n"
            "finally: globals().pop('_parru_tmp_i', None)\n"
        )
        parsed = self._run_guest_introspection(snippet)
        if not isinstance(parsed, dict) or not parsed.get("found"):
            return InspectResult(found=False, name=expr)

        def _opt(key: str) -> str | None:
            val = parsed.get(key)
            return None if val is None else self._redact(str(val))

        return InspectResult(
            found=True,
            name=expr,
            type_name=_opt("type_name"),
            signature=_opt("signature"),
            docstring=_opt("docstring"),
            source=_opt("source"),
            shape_summary=_opt("shape_summary"),
            module_name=_opt("module_name"),
        )

    @property
    def active_cell_id(self) -> int | None:
        """ID eligible for cancellation, or None. Never waits for the running cell."""
        cell_id = self._require_open().active_cell_id()
        return None if cell_id is None else int(cell_id)

    def interrupt(self, cell_id: int, *, grace_ms: int = 100) -> CancelDisposition:
        """Request KeyboardInterrupt at a guest checkpoint, then force a reset if still active.

        Only targets the given live cell. Grace is bounded to 0 to 1000 ms and never
        extends a resource deadline. Check the response for interpreter_reset.
        """
        if type(cell_id) is not int or not 0 <= cell_id < 2**64:
            raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, "Invalid cell ID")
        if type(grace_ms) is not int or not 0 <= grace_ms <= 1000:
            raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, "Invalid grace_ms")
        return CancelDisposition(self._require_open().interrupt(cell_id, grace_ms))

    def cancel(self, cell_id: int | None = None) -> CancelDisposition:
        if cell_id is not None and (type(cell_id) is not int or not 0 <= cell_id < 2**64):
            raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, "Invalid cell ID")
        if self._closed:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "SandboxWarmSession is closed",
            )
        kernel = self._kernel
        if kernel is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                "SandboxWarmSession is closed",
            )
        return CancelDisposition(kernel.cancel(cell_id))

    def reset_state(
        self,
        options: ResetOptions | None = None,
        *,
        hard: bool = False,
    ) -> None:
        opts = options or ResetOptions()
        with self._lock:
            kernel = self._require_open()
            try:
                kernel.reset_state(
                    clear_namespace=opts.clear_namespace or hard,
                    clear_history=opts.clear_history or hard,
                    run_gc=opts.run_gc,
                    unload_dynamic_bundles=opts.unload_dynamic_bundles or hard,
                )
                if opts.clear_namespace or hard:
                    self._bindings_dirty = bool(self._functions or self._stream_functions)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None

    def telemetry(self) -> SessionTelemetry:
        with self._lock:
            kernel = self._require_open()
            raw = kernel.telemetry()
        arenas = tuple(
            ArenaStats(
                name=str(item["name"]),
                allocated_bytes=int(item["allocated_bytes"]),
                capacity_bytes=int(item["capacity_bytes"]),
                peak_bytes=int(item["peak_bytes"]),
                live_allocations=int(item["live_allocations"]),
            )
            for item in raw.get("l4_arenas", ())
        )
        raw_loaded = tuple(str(b) for b in raw.get("loaded_bundles", ()))
        dyn_loaded = self.linked_bundles()
        merged_loaded = tuple(dict.fromkeys((*raw_loaded, *dyn_loaded)))
        return SessionTelemetry(
            session_id=str(raw["session_id"]),
            warm_store_uptime_ns=int(raw["warm_store_uptime_ns"]),
            cells_executed=int(raw["cells_executed"]),
            turns_cancelled=int(raw["turns_cancelled"]),
            reset_count=int(raw["reset_count"]),
            active_coop_tasks=int(raw["active_coop_tasks"]),
            total_fuel_consumed=int(raw["total_fuel_consumed"]),
            total_output_bytes=int(raw["total_output_bytes"]),
            linear_memory_bytes=int(raw["linear_memory_bytes"]),
            linear_memory_limit_bytes=int(raw["linear_memory_limit_bytes"]),
            l4_arenas=arenas,
            loaded_bundles=merged_loaded,
            allowed_bundles=tuple(str(b) for b in raw.get("allowed_bundles", ())),
            cpython_objects_tracked=int(raw["cpython_objects_tracked"]),
            peak_linear_memory_bytes=int(
                raw.get("peak_linear_memory_bytes", raw["linear_memory_bytes"])
            ),
            output_truncated=bool(raw.get("output_truncated", False)),
            truncated_cell_count=int(raw.get("truncated_cell_count", 0)),
            store_generation=int(raw.get("store_generation", 0)),
            fuel_enabled=bool(raw.get("fuel_enabled", self._consume_fuel)),
            turn_timeout_ms=int(
                raw.get(
                    "turn_timeout_ms",
                    0 if self._turn_timeout_ms is None else self._turn_timeout_ms,
                )
            ),
        )

    def channel_info(self) -> ChannelSummary:
        with self._lock:
            kernel = self._require_open()
            info = kernel.channel_info()
        raw_parent = info.get("parent_channel_id")
        return ChannelSummary(
            channel_id=int(info["channel_id"]),
            name=str(info["name"]),
            token=str(info["token"]),
            read_only=bool(info["read_only"]),
            head_state=str(info["head_state_hex"]),
            parent_channel_id=None if raw_parent is None else int(raw_parent),
        )

    def list_channels(self) -> tuple[ChannelSummary, ...]:
        return self._workspace.list_channels()

    def switch_channel(self, name_or_token: str) -> ChannelSummary:
        with self._lock:
            kernel = self._require_open()
            try:
                info = kernel.rebind_channel(name_or_token)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        raw_parent = info.get("parent_channel_id")
        return ChannelSummary(
            channel_id=int(info["channel_id"]),
            name=str(info["name"]),
            token=str(info["token"]),
            read_only=bool(info["read_only"]),
            head_state=str(info["head_state_hex"]),
            parent_channel_id=None if raw_parent is None else int(raw_parent),
        )

    def branch_channel(self, new_name: str, *, read_only: bool = False) -> ChannelSummary:
        with self._lock:
            kernel = self._require_open()
            current = kernel.channel_info()
            try:
                forked = kernel.fork_channel(str(current["name"]), new_name, read_only=read_only)
                rebound = kernel.rebind_channel(str(forked["name"]))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    str(exc),
                ) from None
        return ChannelSummary(
            channel_id=int(rebound["channel_id"]),
            name=str(rebound["name"]),
            token=str(rebound["token"]),
            read_only=bool(rebound["read_only"]),
            head_state=str(rebound["head_state_hex"]),
            parent_channel_id=int(current["channel_id"]),
        )

    def diff_channel(self, other_name: str | None = None) -> tuple[ChannelDiffItem, ...]:
        current = self.channel_info()
        if other_name is not None:
            base = self._workspace.resolve_channel(other_name)
            return self._workspace.diff_channels(base.channel_id, current.channel_id)
        if current.parent_channel_id is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT, "No parent channel. Specify a comparison channel."
            )
        return self._workspace.diff_channels(current.parent_channel_id, current.channel_id)

    def list_conflicts(self, path_prefix: str | None = None) -> tuple[ConflictSummary, ...]:
        return self._workspace.list_conflicts(
            self.channel_info().channel_id,
            path_prefix=path_prefix,
        )

    def list_dir(
        self,
        dir_path: str = "",
        *,
        cursor: str | None = None,
        limit: int = 100,
    ) -> ListDirPageSummary:
        return self._workspace.list_dir(
            self.channel_info().channel_id,
            dir_path=dir_path,
            cursor=cursor,
            limit=limit,
        )

    def list_paths(self, prefix: str | None = None) -> tuple[NodeStatSummary, ...]:
        """List all PatchFS nodes (directories and files) on the active channel."""
        return self._workspace.list_paths(self.channel_info().channel_id, prefix=prefix)

    def list_files(self, prefix: str | None = None) -> tuple[str, ...]:
        """List all byte-stream file paths on the active unified PatchFS channel."""
        return tuple(
            stat.path
            for stat in self._workspace.list_paths(self.channel_info().channel_id, prefix=prefix)
            if stat.kind == "byte_stream"
        )

    def stat_path(self, path: str) -> NodeStatSummary:
        return self._workspace.stat_path(self.channel_info().channel_id, path)

    def read_bytes(self, path: str) -> bytes:
        return self._workspace.read_bytes(self.channel_info().channel_id, path)

    def read_file(self, path: str) -> bytes:
        """Read raw bytes from the active unified PatchFS channel (flushing dirty handles)."""
        guest = self._cpython_guest
        if not self._closed and guest is not None and hasattr(guest, "read_file"):
            return self.read_guest_file(path)
        return self._workspace.read_bytes(self.channel_info().channel_id, path)

    def upsert_bytes(self, path: str, content: bytes) -> str:
        """Ensure parent dirs and write bytes atomically to the active unified PatchFS channel."""
        ch_id = self.channel_info().channel_id
        cid = self._workspace.upsert_batch(ch_id, [(path, content)])
        return "" if cid is None else cid

    def move_path(self, from_path: str, to_path: str) -> str:
        return self._workspace.move_path(self.channel_info().channel_id, from_path, to_path)

    @property
    def supports_dynamic_linking(self) -> bool:
        guest = self._cpython_guest
        if self._closed or guest is None:
            return False
        fn = getattr(guest, "supports_dynamic_linking", None)
        return bool(fn()) if callable(fn) else False

    @property
    def auto_link_enabled(self) -> bool:
        guest = self._cpython_guest
        if self._closed or guest is None:
            return False
        fn = getattr(guest, "auto_link_enabled", None)
        return bool(fn()) if callable(fn) else False

    def available_bundles(self) -> tuple[str, ...]:
        with self._lock:
            guest = self._cpython_guest
            if self._closed or guest is None:
                return ()
            fn = getattr(guest, "available_bundles", None)
            if not callable(fn):
                return ()
            return tuple(str(b) for b in fn())

    def linked_bundles(self) -> tuple[str, ...]:
        with self._lock:
            guest = self._cpython_guest
            if self._closed or guest is None:
                return ()
            fn = getattr(guest, "linked_bundles", None)
            if not callable(fn):
                return ()
            return tuple(str(b) for b in fn())

    def link_bundle(self, bundle_name: str) -> dict[str, Any]:
        """Dynamically link a Wasm64 `dylink.0` bundle into the live guest session."""
        with self._lock:
            guest = self._require_cpython_guest()
            fn = getattr(guest, "link_bundle", None)
            if not callable(fn):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"session {self._session_id} does not support dynamic linking",
                )
            try:
                raw = fn(str(bundle_name))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None
        return dict(raw)

    def link_dylink_bytes(
        self,
        name: str,
        wasm_bytes: bytes,
        extensions: Sequence[tuple[str, str]] = (),
    ) -> dict[str, Any]:
        """Dynamically link arbitrary Wasm64 `dylink.0` bytes into the live guest session."""
        with self._lock:
            guest = self._require_cpython_guest()
            fn = getattr(guest, "link_dylink_bytes", None)
            if not callable(fn):
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"session {self._session_id} does not support ad-hoc dylink.0 loading",
                )
            ext_list = [(str(m), str(s)) for m, s in extensions]
            try:
                raw = fn(str(name), bytes(wasm_bytes), ext_list)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None
        return dict(raw)

    def compile_cython(
        self,
        source: str,
        module_name: str | None = None,
        *,
        load: bool = True,
        import_into_namespace: bool = False,
        auto_link_deps: bool = True,
        allow_host_compiler: bool = False,
        **kwargs: Any,
    ) -> Any:
        """Compile Cython `.pyx` source for freestanding Wasm64 and optionally link it live."""
        from parru.cython_build import (
            _detect_source_deps,
            _require_host_compiler_opt_in,
        )
        from parru.cython_build import compile_cython as _compile_cy

        _require_host_compiler_opt_in(allow_host_compiler)

        if module_name is None:
            digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]
            mod_name = f"_parru_cy_{digest}"
        else:
            mod_name = module_name

        if auto_link_deps and load:
            use_np, use_sp, _ = _detect_source_deps(source)
            want_np = kwargs.get("include_numpy")
            want_sp = kwargs.get("include_scipy")
            linked = set(self.linked_bundles())
            if (use_sp or want_sp) and "scipy" not in linked:
                self.link_bundle("scipy")
            elif (use_np or want_np) and "numpy" not in linked:
                self.link_bundle("numpy")

        art = _compile_cy(
            source,
            mod_name,
            allow_host_compiler=allow_host_compiler,
            **kwargs,
        )
        if load:
            if "." in mod_name:
                parts = mod_name.split(".")[:-1]
                cur = "/work"
                ch_id = self.channel_info().channel_id
                for part in parts:
                    cur = f"{cur}/{part}"
                    init_path = f"{cur}/__init__.py"
                    try:
                        self._workspace.stat_path(ch_id, init_path)
                    except Exception:
                        self.upsert_bytes(init_path, b"")
            self.link_dylink_bytes(mod_name, art.wasm_bytes, [(mod_name, art.init_symbol)])
            # Ensure fresh import if module was hot-reloaded.
            self.eval_cell(
                "import sys as _s, importlib as _il; "
                f"_s.modules.pop({mod_name!r}, None); "
                "_il.invalidate_caches()",
                silent=True,
                store_history=False,
            )
            if import_into_namespace:
                if "." in mod_name:
                    leaf = mod_name.rsplit(".", 1)[-1]
                    code = f"import {mod_name}; {leaf} = {mod_name}"
                else:
                    code = (
                        f"import {mod_name}; "
                        f"globals().update({{k: v for k, v in vars({mod_name}).items() "
                        "if not k.startswith('_')})"
                    )
                resp = self.eval_cell(code, silent=True, store_history=False)
                if not resp.succeeded:
                    msg = resp.exception.message if resp.exception else resp.stderr
                    raise WarmSessionProtocolError(SessionErrorCode.INTERNAL, msg)
        return art

    def compile_c_library(
        self,
        source: str,
        guest_path: str | None = None,
        *,
        lib_name: str = "userlib",
        allow_host_compiler: bool = False,
        **kwargs: Any,
    ) -> Any:
        """Compile C/C++ source to a Wasm64 `dylink.0` shared lib and write it into PatchFS."""
        from parru.cython_build import compile_c_shared_lib as _compile_lib

        art = _compile_lib(
            source,
            lib_name=lib_name,
            allow_host_compiler=allow_host_compiler,
            **kwargs,
        )
        target = f"/work/lib{lib_name}.wasm" if guest_path is None else guest_path
        guest = self._require_cpython_guest()
        guest.write_file(target, art.wasm_bytes)
        return art

    def list_bundles(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        with self._lock:
            kernel = self._require_open()
            allowed, loaded = kernel.list_bundles()
            guest = self._cpython_guest
            dyn_loaded: tuple[str, ...] = ()
            if guest is not None:
                fn = getattr(guest, "linked_bundles", None)
                if callable(fn):
                    dyn_loaded = tuple(str(b) for b in fn())
        merged = tuple(dict.fromkeys((*(str(b) for b in loaded), *dyn_loaded)))
        return (tuple(str(b) for b in allowed), merged)

    def load_bundle(self, bundle_name: str) -> tuple[str, ...]:
        receipt = self.link_bundle(bundle_name)
        return tuple(str(b) for b in receipt.get("all_linked", ()))

    def _require_cpython_guest(self) -> Any:
        self._lock.check()
        if self._closed or self._cpython_guest is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.NOT_INITIALIZED,
                f"sandbox session {self._session_id} has no attached CPython guest",
            )
        return self._cpython_guest

    def write_guest_file(self, path: str, data: bytes) -> None:
        """Write raw bytes directly into the attached CPython guest's PatchFS."""
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                guest.write_file(path, data)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None

    def read_guest_file(self, path: str) -> bytes:
        """Read raw bytes directly from the attached CPython guest's PatchFS."""
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                return bytes(guest.read_file(path))
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None

    def write_guest_files(self, entries: Sequence[tuple[str, bytes]]) -> int:
        """Write multiple `(patchfs_path, data)` entries into the guest PatchFS."""
        payload = [(str(path), bytes(data)) for path, data in entries]
        with self._lock:
            guest = self._require_cpython_guest()
            try:
                if hasattr(guest, "write_files"):
                    return int(guest.write_files(payload))
                for path, data in payload:
                    guest.write_file(path, data)
                return len(payload)
            except Exception as exc:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    self._redact(str(exc)),
                ) from None

    def install_packages(
        self,
        packages: str | Sequence[str],
        *,
        layout: Literal["zip", "directory"] = "zip",
        offline: bool = False,
        index_url: str | None = None,
        find_links: Sequence[Path | str] = (),
        precompile_pyc: bool = True,
    ) -> Any:
        """Install pure-Python packages and dynamically link numpy/scipy bundles."""
        from parru.uv_bootstrap import (
            InstalledDistribution,
            PackageInstallResult,
            WheelBootstrapError,
            install_packages_into_guest,
        )

        with self._lock:
            self._require_cpython_guest()

        normalized = _normalize_packages(packages)
        linked_dists: list[InstalledDistribution] = []
        pure_py: list[str] = []
        avail_norm: set[str] = set()
        if self.supports_dynamic_linking:
            for bname in self.available_bundles():
                norm_b = _pep508_base_name(bname)
                avail_norm.add(norm_b)
                avail_norm.add(norm_b.replace("-", "_"))
                avail_norm.add(norm_b.replace("_", "-"))
            from parru.uv_env import load_bundle_install_metadata

            pkg_meta: dict[str, dict[str, Any]] = load_bundle_install_metadata(
                self._dylink_manifest_path,
                registry=self._registry,
            )
            linked_bundles: set[str] = set()
            seen_pure_reqs: set[str] = set()

            def _link_with_meta(bundle_key: str) -> None:
                norm_key = bundle_key.replace("-", "_")
                if norm_key in linked_bundles:
                    return
                linked_bundles.add(norm_key)
                meta = pkg_meta.get(norm_key) or {}
                for dep_b in meta.get("depends") or ():
                    dep_norm = _pep508_base_name(str(dep_b)).replace("-", "_")
                    if dep_norm in {"blas_lapack", "libcxx"}:
                        continue
                    if dep_norm in avail_norm:
                        _link_with_meta(dep_norm)
                receipt = self.link_bundle(norm_key)
                linked_dists.append(
                    InstalledDistribution(
                        name=norm_key.replace("_", "-"),
                        version=f"dylink-{receipt.get('variant', 'scalar')}",
                        file_count=int(receipt.get("extensions_registered", 0)) or 1,
                    )
                )
                for req in meta.get("requires_dist") or ():
                    req_s = str(req).strip()
                    if not req_s:
                        continue
                    req_base = _pep508_base_name(req_s).replace("-", "_")
                    if req_base in avail_norm:
                        _link_with_meta(req_base)
                    elif req_base not in seen_pure_reqs:
                        seen_pure_reqs.add(req_base)
                        pure_py.append(req_s)

            for spec in normalized:
                base = _pep508_base_name(spec)
                if base in avail_norm or base.replace("-", "_") in avail_norm:
                    _link_with_meta(base)
                else:
                    req_norm = base.replace("-", "_")
                    if req_norm not in seen_pure_reqs:
                        seen_pure_reqs.add(req_norm)
                        pure_py.append(spec)
        else:
            pure_py = list(normalized)

        if not pure_py:
            return PackageInstallResult(
                packages=normalized,
                distributions=tuple(linked_dists),
                layout=layout,
                patchfs_paths=(),
                file_count=len(linked_dists),
                total_bytes=0,
                elapsed_ms=0.0,
                bundle_zip_path=None,
            )

        def _eval_guest(code: str) -> None:
            resp = self.eval_cell(code, store_history=False, silent=True)
            if not resp.succeeded:
                detail = (
                    resp.exception.message
                    if resp.exception is not None
                    else (resp.stderr or "guest import cache refresh failed")
                )
                raise WarmSessionProtocolError(
                    SessionErrorCode.INTERNAL,
                    self._redact(detail),
                )

        link_cb = self.link_bundle if self.supports_dynamic_linking else None
        try:
            res = install_packages_into_guest(
                self.write_guest_file,
                _eval_guest,
                pure_py,
                layout=layout,
                write_files=self.write_guest_files,
                index_url=index_url,
                find_links=find_links,
                offline=offline,
                precompile_pyc=precompile_pyc,
                native_available=frozenset(avail_norm),
                link_native=link_cb,
            )
            if linked_dists:
                return PackageInstallResult(
                    packages=normalized,
                    distributions=(*linked_dists, *res.distributions),
                    layout=res.layout,
                    patchfs_paths=res.patchfs_paths,
                    file_count=res.file_count + len(linked_dists),
                    total_bytes=res.total_bytes,
                    elapsed_ms=res.elapsed_ms,
                    bundle_zip_path=res.bundle_zip_path,
                )
            return res
        except WheelBootstrapError as exc:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                self._redact(str(exc)),
            ) from None

    @classmethod
    def from_toml(
        cls,
        toml_path: Path | str,
        *,
        env: str | None = None,
        registry: Any | None = None,
        find_links: Sequence[Path | str] = (),
        offline: bool | None = None,
        allow_scientific_v128: bool = False,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | Literal[False] | None = None,
        **kwargs: Any,
    ) -> SandboxWarmSession:
        """Create a live session from `parru.toml` or `pyproject.toml` (`[tool.parru]`)."""
        from parru.uv_env import RuntimePackageSupply

        supply = RuntimePackageSupply.from_toml(
            toml_path,
            registry=registry,
            allow_scientific_v128=allow_scientific_v128,
            offline=offline,
            find_links=find_links,
            cpython_wasm_path=cpython_wasm_path,
            stdlib_zip_path=stdlib_zip_path,
            dylink_manifest_path=(
                None
                if dylink_manifest_path is False or dylink_manifest_path is None
                else dylink_manifest_path
            ),
        )
        return cls(
            supply=supply,
            toml_path=toml_path,
            env=env,
            registry=registry,
            allow_scientific_v128=allow_scientific_v128,
            cpython_wasm_path=cpython_wasm_path,
            stdlib_zip_path=stdlib_zip_path,
            dylink_manifest_path=dylink_manifest_path,
            **kwargs,
        )

    @property
    def supply(self) -> Any | None:
        return self._supply

    @property
    def current_env(self) -> Any | None:
        return self._current_env

    def configure_supply(self, supply: Any) -> Any:
        """Attach or replace the Tier-1 `RuntimePackageSupply` on this session."""
        with self._lock:
            self._supply = supply
            if getattr(supply, "registry", None) is not None:
                self._registry = supply.registry
            guest = self._cpython_guest
            if guest is not None and hasattr(guest, "set_allowed_bundles"):
                supports_dyn = bool(getattr(guest, "supports_dynamic_linking", lambda: False)())
                if supports_dyn:
                    guest.set_allowed_bundles(
                        list(supply.bundles),
                        auto_link=bool(supply.auto_link_bundles),
                    )
        return supply

    def create_env(
        self,
        name: str,
        *,
        packages: Sequence[str] = (),
        bundles: Sequence[str] = (),
        exclude: Sequence[str] = (),
        activate: bool = False,
        link_now: bool = False,
    ) -> dict[str, Any]:
        """Register and validate a Tier-2 environment strictly subsetting the Tier-1 supply."""
        if self._supply is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "configure_supply() or from_toml() is required before create_env()",
            )
        try:
            plan = self._supply.plan_env(
                name,
                packages=packages,
                bundles=bundles,
                exclude=exclude,
            )
        except Exception as exc:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                self._redact(str(exc)),
            ) from None
        self._custom_envs[name] = {
            "packages": tuple(packages),
            "bundles": tuple(bundles),
            "exclude": tuple(exclude),
            "plan": plan,
        }
        if activate:
            self.activate_env(name, link_now=link_now)
        return dict(plan)

    def activate_env(
        self,
        name: str,
        *,
        packages: Sequence[str] = (),
        bundles: Sequence[str] = (),
        exclude: Sequence[str] = (),
        script_source: str | None = None,
        link_now: bool = False,
    ) -> Any:
        """Activate a Tier-2 Python environment inside the live guest with strict isolation."""
        from parru.uv_env import activate_env_in_guest

        if self._supply is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "configure_supply() or from_toml() is required before activate_env()",
            )
        custom = self._custom_envs.get(name)
        eff_pkgs = packages or (() if custom is None else custom["packages"])
        eff_bundles = bundles or (() if custom is None else custom["bundles"])
        eff_exclude = exclude or (() if custom is None else custom["exclude"])
        try:
            plan = self._supply.plan_env(
                name,
                packages=eff_pkgs,
                bundles=eff_bundles,
                exclude=eff_exclude,
                script_source=script_source,
            )
            info = activate_env_in_guest(
                self,
                self._supply,
                plan,
                link_now=link_now,
            )
        except WarmSessionProtocolError:
            raise
        except Exception as exc:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                self._redact(str(exc)),
            ) from None
        self._current_env = info
        return info

    def list_envs(self) -> tuple[str, ...]:
        """Return all named Tier-2 environments known to this session."""
        names: set[str] = set(self._custom_envs)
        if self._supply is not None:
            names.update(self._supply.list_env_names())
        return tuple(sorted(names))

    def sync_toml(
        self,
        toml_path: Path | str | None = None,
        *,
        env: str | None = None,
        find_links: Sequence[Path | str] = (),
        offline: bool | None = None,
    ) -> Any:
        """Reload `parru.toml` / `pyproject.toml` into Tier-1 supply (and optional Tier-2 env)."""
        from parru.uv_env import RuntimePackageSupply

        target = (
            Path(toml_path)
            if toml_path is not None
            else (None if self._supply is None else self._supply.toml_path)
        )
        if target is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "no toml_path supplied and session has no existing TOML source",
            )
        new_supply = RuntimePackageSupply.from_toml(
            target,
            registry=self._registry,
            allow_scientific_v128=self._allow_scientific_v128,
            offline=offline,
            find_links=find_links,
        )
        self.configure_supply(new_supply)
        if env is not None:
            return self.activate_env(env)
        return new_supply

    def run_script(
        self,
        script: Path | str,
        *,
        link_now: bool = True,
    ) -> EvalResponse:
        """Execute a Python script under its ephemeral PEP 723 Tier-2 subset, then restore env."""
        if self._supply is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "configure_supply() or from_toml() is required before run_script()",
            )
        if isinstance(script, Path) or ("\n" not in script and Path(script).is_file()):
            src_path = Path(script)
            script_source = src_path.read_text(encoding="utf-8")
            script_label = f"script-{src_path.stem}"
        else:
            script_source = script
            script_label = "script-inline"
        prev_env = self._current_env
        self.activate_env(script_label, script_source=script_source, link_now=link_now)
        try:
            return self.eval_cell(script_source)
        finally:
            if prev_env is not None:
                with contextlib.suppress(Exception):
                    self.activate_env(prev_env.name)

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _add_close_callback(self, callback: Callable[[SandboxWarmSession], None]) -> None:
        already_closed = False
        with self._lock:
            if self._closed:
                already_closed = True
            elif callback not in self._on_close_callbacks:
                self._on_close_callbacks.append(callback)
        if already_closed:
            with contextlib.suppress(Exception):
                callback(self)

    def _remove_close_callback(self, callback: Callable[[SandboxWarmSession], None]) -> None:
        with self._lock, contextlib.suppress(ValueError):
            self._on_close_callbacks.remove(callback)

    def close(self) -> None:
        callbacks: list[Callable[[SandboxWarmSession], None]] = []
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._cpython_guest is not None:
                with contextlib.suppress(Exception):
                    self._cpython_guest.close()
                self._cpython_guest = None
            if self._kernel is not None:
                with contextlib.suppress(Exception):
                    self._kernel.close()
                self._kernel = None
            if self._owns_workspace:
                self._workspace._native_patchfs = None
            if self._native_registry is not None:
                with contextlib.suppress(Exception):
                    self._native_registry.close_session(self._session_id)
            self._codex_prev_tls_policy = None
            self._functions.clear()
            self._stream_functions.clear()
            self._resources.clear()
            callbacks = list(self._on_close_callbacks)
            self._on_close_callbacks.clear()
        for callback in callbacks:
            with contextlib.suppress(Exception):
                callback(self)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _normalize_packages(*groups: str | Sequence[str]) -> tuple[str, ...]:
    """Flatten, strip, and order-preservingly deduplicate package specs."""
    seen: set[str] = set()
    out: list[str] = []
    for group in groups:
        items = (group,) if isinstance(group, str) else group
        for raw in items:
            item = raw.strip()
            if item and item not in seen:
                seen.add(item)
                out.append(item)
    return tuple(out)


_SCIENTIFIC_BUILTIN_PACKAGES: frozenset[str] = frozenset({"numpy", "scipy"})


def _pep508_base_name(spec: str) -> str:
    head = spec.strip()
    for sep in (";", "@", "[", "<", ">", "=", "!", "~", " "):
        idx = head.find(sep)
        if idx >= 0:
            head = head[:idx]
    return head.strip().lower().replace("_", "-").replace(".", "-")


def _split_scientific_packages(packages: Sequence[str]) -> tuple[bool, tuple[str, ...]]:
    wants_sci = False
    pure_py: list[str] = []
    for spec in packages:
        if _pep508_base_name(spec) in _SCIENTIFIC_BUILTIN_PACKAGES:
            wants_sci = True
        else:
            pure_py.append(spec)
    return wants_sci, tuple(pure_py)


def _default_scientific_guest_path(allow_scientific_v128: bool) -> Path | None:
    from parru._artifacts import ArtifactKind, resolve_artifact

    kind = ArtifactKind.SCIENTIFIC_SIMD128 if allow_scientific_v128 else ArtifactKind.SCIENTIFIC
    resolved = resolve_artifact(kind, required=False)
    return None if resolved is None else resolved.path


def _default_dyn_cpython_guest_path(*, continuation: bool = False) -> Path | None:
    from parru._artifacts import ArtifactKind, resolve_artifact

    kind = ArtifactKind.DYN_CONT if continuation else ArtifactKind.DYN
    resolved = resolve_artifact(kind, required=False)
    return None if resolved is None else resolved.path


def _default_sealed_cpython_guest_path() -> Path | None:
    from parru._artifacts import ArtifactKind, resolve_artifact

    resolved = resolve_artifact(ArtifactKind.SEALED, required=False)
    return None if resolved is None else resolved.path


def _default_dylink_manifest_path(*, variant: str = "scalar") -> Path | None:
    from parru._artifacts import resolve_dylink_manifest

    return resolve_dylink_manifest(variant=variant)


def _default_scientific_site_zip_path() -> Path | None:
    from parru._artifacts import ArtifactKind, resolve_artifact

    resolved = resolve_artifact(ArtifactKind.SCIENTIFIC_SITE, required=False)
    return None if resolved is None else resolved.path


def _default_stdlib_zip_path() -> Path | None:
    from parru._artifacts import ArtifactKind, resolve_artifact

    resolved = resolve_artifact(ArtifactKind.STDLIB, required=False)
    return None if resolved is None else resolved.path


def _is_session_closed(session: Any) -> bool:
    """Return True if a session reports itself as closed via `is_closed` or `_closed`."""
    is_closed_attr = getattr(session, "is_closed", None)
    if isinstance(is_closed_attr, bool):
        return is_closed_attr
    if callable(is_closed_attr):
        with contextlib.suppress(Exception):
            return bool(is_closed_attr())
    return bool(getattr(session, "_closed", False))


class WarmSessionHub:
    """Host-side multi-session registry enabling `%parru_attach <session_id>`."""

    def __init__(
        self,
        *,
        workspace: HostPatchWorkspace | None = None,
        secret_vault: HostSecretVault | None = None,
        secretspec_config: Any | None = None,
        native_module: ModuleType | None = None,
        native_registry: Any | None = None,
        tls_policy: Any | None = None,
        l4os_component_path: Path | str | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        scientific_site_zip_path: Path | str | None = None,
        scientific: bool = False,
        allow_scientific_v128: bool = False,
        dynamic: bool | None = None,
        dylink_manifest_path: Path | str | Literal[False] | None = None,
        bundles: str | Sequence[str] = (),
        auto_link_bundles: bool = False,
        warm_pool: Any | None = None,
        packages: str | Sequence[str] = (),
        supply: Any | None = None,
        toml_path: Path | str | None = None,
        registry: Any | None = None,
        default_env: str | None = None,
        session_factory: Callable[..., WarmReplSession] | None = None,
        max_sessions: int = 64,
        eviction_policy: Literal["lru", "reject"] = "lru",
        durability: PatchFsDurability | Literal["strict", "ephemeral"] = PatchFsDurability.STRICT,
        max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
        memory_limit_bytes: int | None = None,
        turn_timeout_ms: int | None = DEFAULT_TURN_TIMEOUT_MS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_host_objects: int | None = None,
        max_callback_streams: int | None = None,
        allow_unsigned_guest_dlopen: bool = False,
        consume_fuel: bool = False,
    ) -> None:
        if max_sessions <= 0:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "max_sessions must be >= 1",
            )
        if secret_vault is not None and secretspec_config is not None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                "supply at most one of secret_vault or secretspec_config",
            )
        if secretspec_config is not None:
            secret_vault = HostSecretVault.from_pypi_secretspec(
                secretspec_config,
                native_module=native_module,
            )
        active_supply = supply
        if active_supply is None and toml_path is not None:
            from parru.uv_env import RuntimePackageSupply

            active_supply = RuntimePackageSupply.from_toml(
                toml_path,
                registry=registry,
                allow_scientific_v128=allow_scientific_v128,
                cpython_wasm_path=cpython_wasm_path,
                stdlib_zip_path=stdlib_zip_path,
                dylink_manifest_path=(
                    None
                    if dylink_manifest_path is False or dylink_manifest_path is None
                    else dylink_manifest_path
                ),
            )
        if eviction_policy not in ("lru", "reject"):
            raise ValueError("eviction_policy must be 'lru' or 'reject'")
        self._eviction_policy = eviction_policy
        self._last_used: dict[str, int] = {}
        self._lock = threading.Lock()
        self._workspace = workspace or HostPatchWorkspace()
        self._secret_vault = secret_vault
        self._native_module = native_module
        self._tls_policy = tls_policy
        self._l4os_component_path = l4os_component_path
        sup_cp = getattr(active_supply, "cpython_wasm_path", None)
        self._cpython_wasm_path: Path | str | None = (
            cpython_wasm_path
            if cpython_wasm_path is not None
            else (sup_cp if isinstance(sup_cp, (Path, str)) else None)
        )
        sup_sz = getattr(active_supply, "stdlib_zip_path", None)
        self._stdlib_zip_path: Path | str | None = (
            stdlib_zip_path
            if stdlib_zip_path is not None
            else (sup_sz if isinstance(sup_sz, (Path, str)) else None)
        )
        self._scientific_site_zip_path = scientific_site_zip_path
        self._scientific = bool(scientific or allow_scientific_v128)
        self._allow_scientific_v128 = bool(
            allow_scientific_v128 or getattr(active_supply, "allow_scientific_v128", False)
        )
        self._dynamic = dynamic
        sup_dm = getattr(active_supply, "dylink_manifest_path", None)
        self._dylink_manifest_path: Path | str | Literal[False] | None = (
            dylink_manifest_path
            if dylink_manifest_path is not None
            else (sup_dm if isinstance(sup_dm, (Path, str)) else None)
        )
        self._bundles: tuple[str, ...] = _normalize_packages(bundles)
        self._auto_link_bundles = bool(
            auto_link_bundles or getattr(active_supply, "auto_link_bundles", False)
        )
        self._warm_pool: Any | None = warm_pool
        self._scientific_simd128_pool: Any | None = None
        self._fuel_pools: dict[bool, Any] = {}
        self._packages: tuple[str, ...] = _normalize_packages(packages)
        self._supply: Any | None = active_supply
        self._registry: Any | None = (
            registry if registry is not None else getattr(active_supply, "registry", None)
        )
        self._default_env: str | None = default_env
        self._managed_venv_root: Path | None = None
        self._session_factory = session_factory
        self._max_sessions = max_sessions
        self._durability: PatchFsDurability = PatchFsDurability(str(durability).strip().lower())
        self._max_workspace_bytes: int | None = max_workspace_bytes
        self._memory_limit_bytes: int | None = memory_limit_bytes
        self._turn_timeout_ms: int | None = turn_timeout_ms
        self._max_output_bytes: int = int(max_output_bytes)
        self._max_host_objects = max_host_objects
        self._max_callback_streams = max_callback_streams
        self._allow_unsigned_guest_dlopen: bool = bool(allow_unsigned_guest_dlopen)
        self._consume_fuel: bool = bool(consume_fuel)
        self._native_registry: Any | None = native_registry
        if self._native_registry is None and native_module is not None:
            registry_cls = getattr(native_module, "PyWarmSessionRegistry", None)
            if registry_cls is not None:
                try:
                    self._native_registry = registry_cls(max_sessions)
                except Exception as exc:
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        str(exc),
                    ) from None
        self._sessions: dict[str, WarmReplSession] = {}
        self._close_callbacks: dict[str, tuple[WarmReplSession, Callable[[Any], None]]] = {}

    @classmethod
    def from_toml(
        cls,
        toml_path: Path | str,
        *,
        default_env: str | None = None,
        registry: Any | None = None,
        find_links: Sequence[Path | str] = (),
        offline: bool | None = None,
        allow_scientific_v128: bool = False,
        **kwargs: Any,
    ) -> WarmSessionHub:
        """Create a multi-session hub backed by a Tier-1 `RuntimePackageSupply` from TOML."""
        from parru.uv_env import RuntimePackageSupply

        supply = RuntimePackageSupply.from_toml(
            toml_path,
            registry=registry,
            allow_scientific_v128=allow_scientific_v128,
            offline=offline,
            find_links=find_links,
        )
        return cls(
            supply=supply,
            registry=registry,
            default_env=default_env,
            allow_scientific_v128=allow_scientific_v128,
            **kwargs,
        )

    @property
    def supply(self) -> Any | None:
        return self._supply

    @property
    def registry(self) -> Any | None:
        return self._registry

    @property
    def default_env(self) -> str | None:
        return self._default_env

    @property
    def workspace(self) -> HostPatchWorkspace:
        return self._workspace

    @property
    def shared_workspace(self) -> HostPatchWorkspace | None:
        """Return the hub workspace only when it backs every active session.

        Custom factories opt in by exposing the supplied workspace unchanged
        on their sessions. Check each snapshot outside the registry lock so
        that a custom workspace getter may inspect the hub.
        """
        with self._lock:
            sessions = tuple(self._sessions.values())
        if sessions:
            if all(getattr(s, "workspace", None) is self._workspace for s in sessions):
                return self._workspace
        elif self._session_factory is None and self._workspace._shared_kernel_patchfs is not None:
            return self._workspace
        return None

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
    def tls_policy(self) -> Any | None:
        return self._tls_policy

    @property
    def l4os_component_path(self) -> Path | str | None:
        return self._l4os_component_path

    @property
    def cpython_wasm_path(self) -> Path | str | None:
        return self._cpython_wasm_path

    @property
    def stdlib_zip_path(self) -> Path | str | None:
        return self._stdlib_zip_path

    @property
    def scientific_site_zip_path(self) -> Path | str | None:
        return self._scientific_site_zip_path

    @property
    def dylink_manifest_path(self) -> Path | str | None:
        if self._dylink_manifest_path is False or self._dylink_manifest_path == "":
            return None
        if self._dylink_manifest_path is None:
            return _default_dylink_manifest_path()
        return self._dylink_manifest_path

    @property
    def warm_pool(self) -> Any | None:
        return self._warm_pool

    @property
    def max_sessions(self) -> int:
        return self._max_sessions

    @property
    def active_session_count(self) -> int:
        with self._lock:
            self._prune_closed_unlocked()
            return len(self._sessions)

    def __bool__(self) -> bool:
        return True

    def __len__(self) -> int:
        return self.active_session_count

    def _prune_closed_unlocked(self) -> None:
        closed_ids = [sid for sid, sess in self._sessions.items() if _is_session_closed(sess)]
        for sid in closed_ids:
            self._sessions.pop(sid, None)
            self._last_used.pop(sid, None)
            self._close_callbacks.pop(sid, None)

    def _on_session_closed(self, session_id: str, session: WarmReplSession) -> None:
        with self._lock:
            if self._sessions.get(session_id) is session:
                del self._sessions[session_id]
                self._last_used.pop(session_id, None)
            hook_entry = self._close_callbacks.get(session_id)
            if hook_entry is not None and hook_entry[0] is session:
                del self._close_callbacks[session_id]

    def _make_close_callback(self, session_id: str) -> Callable[[Any], None]:
        hub_ref = weakref.ref(self)

        def _on_close(closed_session: Any) -> None:
            hub = hub_ref()
            if hub is not None:
                hub._on_session_closed(session_id, closed_session)

        return _on_close

    @staticmethod
    def _attach_close_hook(
        session: WarmReplSession,
        callback: Callable[[Any], None],
    ) -> None:
        add_cb = getattr(session, "_add_close_callback", None)
        if callable(add_cb):
            add_cb(callback)
            return
        close_fn = getattr(session, "close", None)
        if not callable(close_fn):
            if _is_session_closed(session):
                callback(session)
            return

        callbacks_attr = "_parru_hub_close_callbacks"
        close_attr = "close"
        existing_cbs = getattr(session, callbacks_attr, None)
        if isinstance(existing_cbs, list):
            if callback not in existing_cbs:
                existing_cbs.append(callback)
        else:
            callbacks_list: list[Callable[[Any], None]] = [callback]
            try:
                weak_sess = weakref.ref(session)
                get_target: Callable[[], Any] = weak_sess
            except TypeError:

                def _strong_target() -> Any:
                    return session

                get_target = _strong_target

            bound_func = (
                getattr(close_fn, "__func__", None)
                if getattr(close_fn, "__self__", None) is session
                else None
            )
            if callable(bound_func):

                def _wrapped_close(*args: Any, **kwargs: Any) -> Any:
                    target = get_target()
                    try:
                        if target is not None:
                            return bound_func(target, *args, **kwargs)
                        return None
                    finally:
                        pending = list(callbacks_list)
                        callbacks_list.clear()
                        if target is not None:
                            for cb in pending:
                                with contextlib.suppress(Exception):
                                    cb(target)
            else:

                def _wrapped_close(*args: Any, **kwargs: Any) -> Any:
                    target = get_target()
                    try:
                        return close_fn(*args, **kwargs)
                    finally:
                        pending = list(callbacks_list)
                        callbacks_list.clear()
                        if target is not None:
                            for cb in pending:
                                with contextlib.suppress(Exception):
                                    cb(target)

            with contextlib.suppress(AttributeError, TypeError):
                setattr(session, callbacks_attr, callbacks_list)
                setattr(session, close_attr, _wrapped_close)

        if _is_session_closed(session):
            callback(session)

    @staticmethod
    def _detach_close_hook(
        session: WarmReplSession,
        callback: Callable[[Any], None],
    ) -> None:
        remove_cb = getattr(session, "_remove_close_callback", None)
        if callable(remove_cb):
            with contextlib.suppress(Exception):
                remove_cb(callback)
            return
        existing_cbs = getattr(session, "_parru_hub_close_callbacks", None)
        if isinstance(existing_cbs, list):
            with contextlib.suppress(ValueError):
                existing_cbs.remove(callback)

    def _ensure_warm_pool(
        self,
        *,
        allow_scientific_v128: bool = False,
        consume_fuel: bool = False,
    ) -> Any | None:
        with self._lock:
            if consume_fuel:
                cached = self._fuel_pools.get(bool(allow_scientific_v128))
                if cached is not None:
                    return cached
                selected_native = self._native_module or load_native_module()
                if selected_native is None:
                    return None
                pool_cls = getattr(selected_native, "PyWarmEnginePool", None)
                if pool_cls is None:
                    return None
                pool = pool_cls(
                    allow_scientific_v128=bool(allow_scientific_v128),
                    consume_fuel=True,
                )
                self._fuel_pools[bool(allow_scientific_v128)] = pool
                return pool
            if allow_scientific_v128:
                if self._scientific_simd128_pool is not None:
                    return self._scientific_simd128_pool
                selected_native = self._native_module or load_native_module()
                if selected_native is None:
                    return None
                pool_cls = getattr(selected_native, "PyWarmEnginePool", None)
                if pool_cls is None:
                    return None
                self._scientific_simd128_pool = pool_cls(allow_scientific_v128=True)
                return self._scientific_simd128_pool
            if self._warm_pool is not None:
                return self._warm_pool
            selected_native = self._native_module or load_native_module()
            if selected_native is None:
                return None
            pool_cls = getattr(selected_native, "PyWarmEnginePool", None)
            if pool_cls is None:
                return None
            self._warm_pool = pool_cls()
            return self._warm_pool

    def _reserve_lru_unlocked(self) -> WarmReplSession:
        def last_used(sid: str) -> int:
            session = self._sessions[sid]
            used = self._last_used[sid]
            if isinstance(session, SandboxWarmSession):
                used = max(used, session._lock.last_used_ns)
            return used

        for sid in sorted(self._sessions, key=last_used):
            victim = self._sessions[sid]
            if isinstance(victim, SandboxWarmSession):
                if not victim._lock.reserve_if_idle():
                    continue
            elif getattr(victim, "active_cell_id", None) is not None:
                continue
            del self._sessions[sid]
            del self._last_used[sid]
            self._close_callbacks.pop(sid, None)
            return victim
        raise WarmSessionProtocolError(SessionErrorCode.BUSY, "All warm sessions are busy")

    def register(self, session: WarmReplSession) -> WarmReplSession:
        if _is_session_closed(session):
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"warm session {session.session_id!r} is closed",
            )
        callback: Callable[[Any], None] | None = None
        victim: WarmReplSession | None = None
        with self._lock:
            self._prune_closed_unlocked()
            existing = self._sessions.get(session.session_id)
            if existing is session:
                self._last_used[session.session_id] = time.monotonic_ns()
                return session
            if existing is not None:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"warm session {session.session_id!r} already exists",
                )
            if len(self._sessions) >= self._max_sessions and self._eviction_policy == "reject":
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"warm session registry capacity reached (max_sessions={self._max_sessions})",
                )
            if len(self._sessions) >= self._max_sessions:
                victim = self._reserve_lru_unlocked()
            callback = self._make_close_callback(session.session_id)
            self._sessions[session.session_id] = session
            self._last_used[session.session_id] = time.monotonic_ns()
            self._close_callbacks[session.session_id] = (session, callback)
        try:
            if victim is not None:
                # Close hooks may inspect the hub, so release its lock first.
                try:
                    close_fn = getattr(victim, "close", None)
                    if callable(close_fn):
                        close_fn()
                finally:
                    if isinstance(victim, SandboxWarmSession):
                        victim._lock.release_reservation()
            self._attach_close_hook(session, callback)
        except BaseException:
            self._on_session_closed(session.session_id, session)
            raise
        return session

    def create_session(
        self,
        *,
        session_id: str | None = None,
        channel_name: str = "main",
        allowed_bundles: Sequence[str] = _DEFAULT_ALLOWED_BUNDLES,
        redacted_values: Iterable[bytes | str] = (),
        secret_vault: HostSecretVault | None = None,
        tls_policy: Any | None = None,
        l4os_component_path: Path | str | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        scientific_site_zip_path: Path | str | None = None,
        scientific: bool = False,
        allow_scientific_v128: bool = False,
        dynamic: bool | None = None,
        dylink_manifest_path: Path | str | Literal[False] | None = None,
        bundles: str | Sequence[str] = (),
        auto_link_bundles: bool = False,
        packages: str | Sequence[str] = (),
        supply: Any | None = None,
        toml_path: Path | str | None = None,
        registry: Any | None = None,
        env: str | None = None,
        durability: PatchFsDurability | Literal["strict", "ephemeral"] | None = None,
        max_workspace_bytes: int | None = None,
        memory_limit_bytes: int | None = None,
        turn_timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        max_host_objects: int | None = None,
        max_callback_streams: int | None = None,
        allow_unsigned_guest_dlopen: bool | None = None,
        consume_fuel: bool | None = None,
        turn_fuel: int | None = None,
        http_toml_path: Path | str | None = None,
    ) -> WarmReplSession:
        with self._lock:
            self._prune_closed_unlocked()
            if session_id is not None and session_id in self._sessions:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"warm session {session_id!r} already exists",
                )
            if len(self._sessions) >= self._max_sessions and self._eviction_policy == "reject":
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"warm session registry capacity reached (max_sessions={self._max_sessions})",
                )
        selected_vault = secret_vault or self._secret_vault
        selected_tls = self._tls_policy if tls_policy is None else tls_policy
        selected_l4os = (
            self._l4os_component_path if l4os_component_path is None else l4os_component_path
        )
        selected_cpython = (
            self._cpython_wasm_path if cpython_wasm_path is None else cpython_wasm_path
        )
        selected_stdlib = self._stdlib_zip_path if stdlib_zip_path is None else stdlib_zip_path
        selected_sci_site = (
            self._scientific_site_zip_path
            if scientific_site_zip_path is None
            else scientific_site_zip_path
        )
        selected_manifest: Path | str | Literal[False] | None = (
            self._dylink_manifest_path if dylink_manifest_path is None else dylink_manifest_path
        )
        selected_supply = self._supply if supply is None else supply
        selected_registry = self._registry if registry is None else registry
        selected_env = self._default_env if env is None else env
        selected_durability = self._durability if durability is None else durability
        selected_max_ws = (
            self._max_workspace_bytes if max_workspace_bytes is None else max_workspace_bytes
        )
        selected_mem_limit = (
            self._memory_limit_bytes if memory_limit_bytes is None else memory_limit_bytes
        )
        selected_timeout = self._turn_timeout_ms if turn_timeout_ms is None else turn_timeout_ms
        selected_max_out = self._max_output_bytes if max_output_bytes is None else max_output_bytes
        selected_unsigned_dlopen = (
            self._allow_unsigned_guest_dlopen
            if allow_unsigned_guest_dlopen is None
            else bool(allow_unsigned_guest_dlopen)
        )
        selected_fuel = self._consume_fuel if consume_fuel is None else bool(consume_fuel)
        merged_packages = _normalize_packages(self._packages, packages)
        merged_bundles = _normalize_packages(self._bundles, bundles)
        wants_greenlet = any(
            _pep508_base_name(s) == "greenlet" for s in (*merged_packages, *merged_bundles)
        )
        use_auto_link = bool(auto_link_bundles or self._auto_link_bundles)
        selected_dynamic = self._dynamic if dynamic is None else dynamic
        if selected_dynamic is None:
            selected_dynamic = selected_cpython is None and not (scientific or self._scientific)
        use_dyn = bool(
            selected_dynamic
            or wants_greenlet
            or merged_bundles
            or use_auto_link
            or selected_supply is not None
            or toml_path is not None
        )
        pkg_wants_sci, pure_py_packages = _split_scientific_packages(merged_packages)
        use_v128 = bool(allow_scientific_v128 or self._allow_scientific_v128)
        use_sci = (
            False if use_dyn else bool(scientific or self._scientific or use_v128 or pkg_wants_sci)
        )
        if use_dyn and selected_cpython is None:
            sup_cp = getattr(selected_supply, "cpython_wasm_path", None)
            if sup_cp is not None:
                selected_cpython = sup_cp
            elif selected_registry is None:
                selected_cpython = _default_dyn_cpython_guest_path(continuation=wants_greenlet)
        elif use_sci and selected_cpython is None:
            selected_cpython = _default_scientific_guest_path(use_v128)
        selected_pool = (
            self._ensure_warm_pool(
                allow_scientific_v128=use_v128,
                consume_fuel=selected_fuel,
            )
            if (selected_cpython is not None or selected_registry is not None)
            else None
        )
        if self._session_factory is not None:
            session = self._session_factory(
                session_id=session_id,
                workspace=self._workspace,
                channel_name=channel_name,
                allowed_bundles=allowed_bundles,
                redacted_values=redacted_values,
                secret_vault=selected_vault,
                native_module=self._native_module,
                native_registry=self._native_registry,
            )
            if pure_py_packages:
                installer = getattr(session, "install_packages", None)
                if not callable(installer):
                    close_fn = getattr(session, "close", None)
                    if callable(close_fn):
                        close_fn()
                    raise WarmSessionProtocolError(
                        SessionErrorCode.INVALID_INPUT,
                        "session does not support install_packages",
                    )
                try:
                    installer(pure_py_packages)
                except Exception:
                    close_fn = getattr(session, "close", None)
                    if callable(close_fn):
                        close_fn()
                    raise
        else:
            session = SandboxWarmSession(
                session_id=session_id,
                workspace=self._workspace,
                channel_name=channel_name,
                allowed_bundles=allowed_bundles,
                redacted_values=redacted_values,
                secret_vault=selected_vault,
                native_module=self._native_module,
                native_registry=self._native_registry,
                tls_policy=selected_tls,
                l4os_component_path=selected_l4os,
                cpython_wasm_path=selected_cpython,
                stdlib_zip_path=selected_stdlib,
                scientific_site_zip_path=selected_sci_site,
                scientific=use_sci,
                allow_scientific_v128=use_v128,
                dynamic=use_dyn,
                dylink_manifest_path=selected_manifest,
                bundles=merged_bundles,
                auto_link_bundles=use_auto_link,
                warm_pool=selected_pool,
                packages=merged_packages,
                supply=selected_supply,
                toml_path=toml_path,
                registry=selected_registry,
                env=selected_env,
                durability=selected_durability,
                max_workspace_bytes=selected_max_ws,
                memory_limit_bytes=selected_mem_limit,
                turn_timeout_ms=selected_timeout,
                max_output_bytes=selected_max_out,
                max_host_objects=self._max_host_objects
                if max_host_objects is None
                else max_host_objects,
                max_callback_streams=(
                    self._max_callback_streams
                    if max_callback_streams is None
                    else max_callback_streams
                ),
                allow_unsigned_guest_dlopen=selected_unsigned_dlopen,
                consume_fuel=selected_fuel,
                turn_fuel=turn_fuel,
                http_toml_path=http_toml_path,
            )
        try:
            self.register(session)
        except BaseException:
            close_fn = getattr(session, "close", None)
            if callable(close_fn):
                close_fn()
            raise
        return session

    def get(self, session_id: str) -> WarmReplSession:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and _is_session_closed(session):
                self._sessions.pop(session_id, None)
                self._close_callbacks.pop(session_id, None)
                self._last_used.pop(session_id, None)
                session = None
            elif session is not None:
                self._last_used[session_id] = time.monotonic_ns()
        if session is None:
            raise WarmSessionProtocolError(
                SessionErrorCode.INVALID_INPUT,
                f"warm session {session_id!r} not found",
            )
        return session

    def get_session(self, session_id: str) -> WarmReplSession:
        """Return an active warm session by ID (alias of `get()`)."""
        return self.get(session_id)

    def list_session_ids(self) -> tuple[str, ...]:
        with self._lock:
            self._prune_closed_unlocked()
            return tuple(sorted(self._sessions))

    def list_sessions(self) -> tuple[str, ...]:
        """Return sorted active warm session IDs (alias of `list_session_ids()`)."""
        return self.list_session_ids()

    def unregister(self, session_id: str) -> WarmReplSession | None:
        """Detach `session_id` from hub tracking without closing the session."""
        with self._lock:
            self._prune_closed_unlocked()
            session = self._sessions.pop(session_id, None)
            self._last_used.pop(session_id, None)
            hook_entry = self._close_callbacks.pop(session_id, None)
        if hook_entry is not None:
            self._detach_close_hook(hook_entry[0], hook_entry[1])
        return session

    def close_session(self, session_id: str, *, missing_ok: bool = True) -> bool:
        """Remove `session_id` from the hub and close its underlying resources outside lock.

        Idempotent by default (`missing_ok=True` returns `False` if already absent/closed).
        """
        with self._lock:
            self._prune_closed_unlocked()
            session = self._sessions.pop(session_id, None)
            self._last_used.pop(session_id, None)
            hook_entry = self._close_callbacks.pop(session_id, None)
        if session is None:
            if not missing_ok:
                raise WarmSessionProtocolError(
                    SessionErrorCode.INVALID_INPUT,
                    f"warm session {session_id!r} not found",
                )
            return False
        if hook_entry is not None:
            self._detach_close_hook(hook_entry[0], hook_entry[1])
        try:
            close_fn = getattr(session, "close", None)
            if callable(close_fn):
                close_fn()
        finally:
            if self._native_registry is not None:
                with contextlib.suppress(Exception):
                    self._native_registry.close_session(session_id)
        return True

    def delete_session(self, session_id: str, *, missing_ok: bool = True) -> bool:
        """Close and delete `session_id` from the hub (alias of `close_session()`)."""
        return self.close_session(session_id, missing_ok=missing_ok)

    def close_all(self) -> int:
        """Detach and close every active session tracked by this hub."""
        with self._lock:
            self._prune_closed_unlocked()
            entries = list(self._sessions.items())
            hooks = list(self._close_callbacks.values())
            self._sessions.clear()
            self._last_used.clear()
            self._close_callbacks.clear()
        for hook_sess, cb in hooks:
            self._detach_close_hook(hook_sess, cb)
        first_error: Exception | None = None
        for sid, session in entries:
            try:
                close_fn = getattr(session, "close", None)
                if callable(close_fn):
                    close_fn()
            except Exception as exc:
                if first_error is None:
                    first_error = exc
            finally:
                if self._native_registry is not None:
                    with contextlib.suppress(Exception):
                        self._native_registry.close_session(sid)
        if first_error is not None:
            raise first_error
        return len(entries)

    def close(self) -> int:
        """Close all tracked sessions (alias of `close_all()`)."""
        return self.close_all()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close_all()


_MISSING = object()


def _safe_getattr(obj: Any, name: str) -> Any:
    try:
        static_val = inspect.getattr_static(obj, name)
    except AttributeError:
        pass
    else:
        if inspect.isfunction(static_val) and not isinstance(obj, type):
            return static_val.__get__(obj, type(obj))
        return static_val
    if isinstance(obj, Mapping):
        return _MISSING
    try:
        return getattr(obj, name)
    except Exception:
        return _MISSING


def _build_completion_item(
    name: str,
    value: Any,
    *,
    default_kind: CompletionKind | None = None,
) -> CompletionItem:
    if value is _MISSING:
        return CompletionItem(text=name, kind=default_kind or CompletionKind.ATTRIBUTE)
    if inspect.ismodule(value):
        kind = CompletionKind.MODULE
    elif inspect.isclass(value):
        kind = CompletionKind.CLASS_DEF
    elif callable(value):
        kind = CompletionKind.FUNCTION
    else:
        kind = default_kind or CompletionKind.VARIABLE

    signature: str | None = None
    if callable(value):
        with contextlib.suppress(TypeError, ValueError):
            signature = str(inspect.signature(value))

    return CompletionItem(
        text=name,
        kind=kind,
        type_hint=type(value).__qualname__,
        signature=signature,
    )


def _extract_shape_summary(target: Any) -> str | None:
    shape = _safe_getattr(target, "shape")
    if shape is _MISSING or not isinstance(shape, tuple):
        return None
    dtype = _safe_getattr(target, "dtype")
    columns = _safe_getattr(target, "columns")
    parts = [f"shape={shape}"]
    if dtype is not _MISSING and dtype is not None:
        parts.append(f"dtype={dtype}")
    if columns is not _MISSING and isinstance(columns, (list, tuple)):
        preview = ", ".join(str(col) for col in columns[:6])
        if len(columns) > 6:
            preview = f"{preview}, ..."
        parts.append(f"columns=[{preview}]")
    return ", ".join(parts)


class _HostPrettyPrinter:
    """Minimal host-side pretty-printer shim for IPython `_repr_pretty_` hooks."""

    def __init__(self) -> None:
        self._chunks: list[str] = []

    def text(self, value: str) -> None:
        self._chunks.append(value)

    def breakable(self, sep: str = " ") -> None:
        self._chunks.append(sep)

    def render(self) -> str:
        return "".join(self._chunks)


def _render_repr_pretty(value: Any) -> str | None:
    repr_pretty = getattr(value, "_repr_pretty_", None)
    if not callable(repr_pretty):
        return None
    printer = _HostPrettyPrinter()
    try:
        repr_pretty(printer, False)
    except Exception:
        return None
    rendered = printer.render()
    return rendered or None
