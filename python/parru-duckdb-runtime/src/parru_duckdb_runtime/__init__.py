"""ABI-matched DuckDB 2.0.1 shared library locator and fail-closed preloader.

Provides deterministic resolution for `libduckdb.so` (Linux x86_64) and
`libduckdb.dylib` (macOS arm64) packaged inside `parru-duckdb-runtime`,
with a strictly gated editable-install fallback, identity-verified PEP 610
editable detection, immutable ABI-failure poisoning, and exact `v2.0.1` checks.
"""

import importlib.metadata
import json
import os
import stat
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse
from urllib.request import url2pathname

if TYPE_CHECKING:
    import ctypes

__version__: str = "0.1.0a1"
DUCKDB_VERSION: str = "2.0.1"
DUCKDB_RS_VERSION: str = "1.20001.0"
_EXPECTED_LIBRARY_VERSION_BYTES: bytes = b"v2.0.1"
_DIST_NAME: str = "parru-duckdb-runtime"

_PRELOAD_LOCK = threading.Lock()
_LOADED_HANDLE: ctypes.CDLL | None = None
_LOADED_PATH: Path | None = None
_TERMINAL_ABI_ERROR_MSG: str | None = None


class UnsafeLibraryError(RuntimeError):
    """Raised when a candidate DuckDB library fails symlink, file-type, or permission checks."""


class DuckDbAbiError(RuntimeError):
    """Raised when the loaded DuckDB shared library does not match the pinned v2.0.1 ABI."""


def expected_filename() -> str:
    """Return the platform shared-library filename for DuckDB 2.0.1."""
    if sys.platform == "linux":
        return "libduckdb.so"
    if sys.platform == "darwin":
        return "libduckdb.dylib"
    raise RuntimeError(f"unsupported platform for parru-duckdb-runtime: {sys.platform!r}")


def expected_soname() -> str:
    """Return the expected ELF DT_SONAME (Linux) or Mach-O LC_ID_DYLIB (macOS)."""
    if sys.platform == "linux":
        return "libduckdb.so"
    if sys.platform == "darwin":
        return "@rpath/libduckdb.dylib"
    raise RuntimeError(f"unsupported platform for parru-duckdb-runtime: {sys.platform!r}")


def abi_info() -> dict[str, object]:
    """Load the tracked `DUCKDB_ABI.json` manifest packaged with this runtime."""
    manifest_path = Path(os.path.dirname(os.path.abspath(__file__))) / "DUCKDB_ABI.json"
    try:
        st = os.lstat(manifest_path)
    except OSError as exc:
        raise DuckDbAbiError(f"cannot stat DUCKDB_ABI.json at {manifest_path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise UnsafeLibraryError(
            f"DUCKDB_ABI.json must be a regular non-symlink file: {manifest_path}"
        )
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise DuckDbAbiError(f"cannot parse DUCKDB_ABI.json at {manifest_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise DuckDbAbiError(f"malformed DUCKDB_ABI.json payload in {manifest_path}")
    return dict(raw)


def _file_url_to_local_path(url: str) -> Path | None:
    parsed = urlparse(url)
    if parsed.scheme != "file":
        return None
    if parsed.netloc not in {"", "localhost"}:
        return None
    raw_path = url2pathname(parsed.path)
    if not raw_path:
        return None
    return Path(raw_path)


def is_editable_install() -> bool:
    """Return True strictly for verified PEP 610 editable directory installations.

    Local wheel installs also write `direct_url.json` with a `file://` URL and
    `archive_info`; this check rejects `archive_info` and `vcs_info`, requires
    that the editable project root actually contains this imported module's
    `__file__` (closing multi-distribution `sys.path` shadowing), and falls back
    to `False` on missing, malformed, or ambiguous distribution metadata.
    """
    try:
        dist = importlib.metadata.distribution(_DIST_NAME)
        raw_text = dist.read_text("direct_url.json")
    except importlib.metadata.PackageNotFoundError, OSError, UnicodeDecodeError:
        return False
    if raw_text is None or not raw_text:
        return False
    try:
        data = json.loads(raw_text)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    url = data.get("url")
    dir_info = data.get("dir_info")
    if not (
        isinstance(url, str)
        and url.startswith("file://")
        and isinstance(dir_info, dict)
        and dir_info.get("editable") is True
        and "archive_info" not in data
        and "vcs_info" not in data
    ):
        return False

    editable_root = _file_url_to_local_path(url)
    if editable_root is None:
        return False
    try:
        resolved_root = editable_root.resolve(strict=True)
        resolved_self = Path(__file__).resolve(strict=True)
    except OSError:
        return False
    return resolved_self.is_relative_to(resolved_root)


def _validate_library_leaf(candidate: Path, *, origin: str) -> Path:
    """Run `os.lstat()` before any resolution and fail closed on unsafe file types."""
    st = os.lstat(candidate)
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeLibraryError(
            f"refusing to load symlinked DuckDB library from {origin}: {candidate}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise UnsafeLibraryError(f"DuckDB library from {origin} is not a regular file: {candidate}")
    if (st.st_mode & stat.S_IWOTH) != 0:
        raise UnsafeLibraryError(
            f"refusing to load world-writable DuckDB library from {origin}: {candidate}"
        )
    return candidate


def library_path() -> Path:
    """Locate and validate the pinned DuckDB 2.0.1 shared library path.

    Installed wheels resolve exclusively from their packaged package directory
    with zero environment-variable or home-directory fallback. Editable
    installations fall back deterministically to `PARRU_DUCKDB_LIB_DIR`,
    `DUCKDB_LIB_DIR`, or `$HOME/tools/duckdb`.
    """
    filename = expected_filename()
    pkg_dir = Path(os.path.dirname(os.path.abspath(__file__)))
    packaged = pkg_dir / filename
    try:
        return _validate_library_leaf(packaged, origin="installed wheel")
    except FileNotFoundError:
        if not is_editable_install():
            raise FileNotFoundError(
                f"packaged DuckDB {DUCKDB_VERSION} library missing from installed "
                f"{_DIST_NAME} wheel: {packaged}"
            ) from None

    for env_var in ("PARRU_DUCKDB_LIB_DIR", "DUCKDB_LIB_DIR"):
        raw_dir = os.environ.get(env_var, "").strip()
        if not raw_dir:
            continue
        env_candidate = Path(raw_dir) / filename
        try:
            return _validate_library_leaf(env_candidate, origin=env_var)
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"{env_var} is set to {raw_dir!r}, but {filename} was not found at {env_candidate}"
            ) from exc

    home_candidate = Path.home() / "tools" / "duckdb" / filename
    try:
        return _validate_library_leaf(home_candidate, origin="editable $HOME/tools/duckdb fallback")
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"editable {_DIST_NAME} install could not locate {filename}: set "
            f"PARRU_DUCKDB_LIB_DIR or DUCKDB_LIB_DIR (also checked {home_candidate})"
        ) from exc


def library_dir() -> Path:
    """Return the validated parent directory containing `libduckdb.{so,dylib}`."""
    return library_path().parent


def preload() -> ctypes.CDLL:
    """Thread-safely preload DuckDB 2.0.1 with `RTLD_GLOBAL` and verify exact ABI `v2.0.1`.

    Once `ctypes.CDLL(..., RTLD_GLOBAL)` maps a library into the process, any
    subsequent ABI verification failure permanently poisons preload state in
    this process so later callers deterministically receive a fresh
    `DuckDbAbiError` rather than retrying against a wrong already-mapped image.
    """
    global _LOADED_HANDLE, _LOADED_PATH, _TERMINAL_ABI_ERROR_MSG

    with _PRELOAD_LOCK:
        if _TERMINAL_ABI_ERROR_MSG is not None:
            raise DuckDbAbiError(_TERMINAL_ABI_ERROR_MSG)
        if _LOADED_HANDLE is not None:
            return _LOADED_HANDLE

        import ctypes

        path = library_path()
        resolved = path.resolve(strict=True)
        # Re-validate after resolution so no parent symlink swaps in a world-writable file.
        _validate_library_leaf(resolved, origin="resolved target")

        handle = ctypes.CDLL(str(resolved), mode=ctypes.RTLD_GLOBAL)
        try:
            try:
                version_fn = handle.duckdb_library_version
            except AttributeError as exc:
                msg = (
                    f"loaded DuckDB library {resolved} does not export duckdb_library_version "
                    "(process preload state poisoned; restart process)"
                )
                _TERMINAL_ABI_ERROR_MSG = msg
                raise DuckDbAbiError(msg) from exc

            version_fn.argtypes = []
            version_fn.restype = ctypes.c_char_p
            raw_version = version_fn()
            if not isinstance(raw_version, bytes) or raw_version != _EXPECTED_LIBRARY_VERSION_BYTES:
                msg = (
                    f"loaded DuckDB library {resolved} reported version {raw_version!r}; "
                    f"exact match {_EXPECTED_LIBRARY_VERSION_BYTES!r} is required for "
                    f"duckdb-rs == {DUCKDB_RS_VERSION} "
                    "(process preload state poisoned; restart process)"
                )
                _TERMINAL_ABI_ERROR_MSG = msg
                raise DuckDbAbiError(msg)
        except DuckDbAbiError:
            raise
        except Exception as exc:
            msg = (
                f"unexpected error verifying loaded DuckDB library {resolved}: {exc} "
                "(process preload state poisoned; restart process)"
            )
            _TERMINAL_ABI_ERROR_MSG = msg
            raise DuckDbAbiError(msg) from exc

        _LOADED_HANDLE = handle
        _LOADED_PATH = resolved
        return handle


__all__ = [
    "DUCKDB_RS_VERSION",
    "DUCKDB_VERSION",
    "DuckDbAbiError",
    "UnsafeLibraryError",
    "__version__",
    "abi_info",
    "expected_filename",
    "expected_soname",
    "is_editable_install",
    "library_dir",
    "library_path",
    "preload",
]
