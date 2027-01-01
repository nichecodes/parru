"""Persistent process-local state and public exceptions for DuckDB preloading.

Kept separate from `parru._duckdb_loader` so `importlib.reload(parru._duckdb_loader)`
never destroys the pinned `ctypes.CDLL` handle, terminal failure state, synchronization
condition, hook lock, finder singleton, or exception class identities.
"""

import threading
from typing import Any
lazy from pathlib import Path


class DuckDbPreloadError(RuntimeError):
    """Raised when DuckDB cannot be located, loaded, or ABI-validated.

    Intentionally inherits from `RuntimeError` (never `ImportError`) so broad
    `except ImportError` fallbacks cannot silently swallow preload failures.
    """


class DuckDbSecurityError(DuckDbPreloadError):
    """Raised when a DuckDB library candidate violates symlink/permission/provenance trust."""


class _LoaderState:
    __slots__ = (
        "cond",
        "finder",
        "handle",
        "hook_lock",
        "loaded_path",
        "loading_owner",
        "terminal_failure",
    )

    def __init__(self) -> None:
        self.cond: threading.Condition = threading.Condition(threading.Lock())
        self.hook_lock: threading.Lock = threading.Lock()
        self.handle: Any | None = None
        self.loaded_path: Path | None = None
        self.terminal_failure: tuple[type[DuckDbPreloadError], str] | None = None
        self.loading_owner: int | None = None
        self.finder: Any | None = None


STATE = _LoaderState()

__all__ = [
    "STATE",
    "DuckDbPreloadError",
    "DuckDbSecurityError",
]
