"""Fail-closed DuckDB 2.0.1 shared-library preload and lazy native import hook.

Implements Gate 3 Design B:
- Registers a singleton `MetaPathFinder` (`_NativeFinder`) + `ExtensionFileLoader`
  subclass (`_NativeLoader`) in `sys.meta_path` immediately before `PathFinder`
  when `parru` is imported.
- Zero `dlopen`, zero `ctypes`, and zero `parru_duckdb_runtime` imports happen
  during `import parru`, `importlib.util.find_spec("parru._native")`, or
  pure-Python consumers (`parru.wit_codec`, `TestDoubleWarmSession`).
- When `parru._native` is actually loaded (direct `import parru._native`,
  `load_native_module()`, `component._native_module()`, or
  `load_native_extension_from_path()`), `ensure_duckdb_preloaded(required=True)`
  validates and preloads DuckDB `v2.0.1` (`RTLD_GLOBAL`) BEFORE `_imp.create_dynamic()`.
- Free-threading-safe (`3.15.3t` / `gil_used = false`) via persistent `threading.Condition`
  stored in `parru._duckdb_state` (survives `importlib.reload()`).
"""

import importlib
import importlib.machinery
import importlib.util
import os
import stat
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

from parru._duckdb_state import STATE, DuckDbPreloadError, DuckDbSecurityError
from parru._version import __version__

if TYPE_CHECKING:
    from collections.abc import Sequence

EXPECTED_DUCKDB_VERSION: bytes = b"v2.0.1"
PARRU_DUCKDB_LIB_DIR_ENV: str = "PARRU_DUCKDB_LIB_DIR"
DUCKDB_LIB_DIR_ENV: str = "DUCKDB_LIB_DIR"
_NATIVE_MODULE_NAME: str = "parru._native"
_RUNTIME_PACKAGE_NAME: str = "parru_duckdb_runtime"


def _expected_platform_filename() -> str:
    if sys.platform == "darwin":
        return "libduckdb.dylib"
    if sys.platform.startswith("linux"):
        return "libduckdb.so"
    raise DuckDbPreloadError(f"unsupported platform for Parru DuckDB preload: {sys.platform!r}")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_env_dir(env_name: str, raw: str) -> Path:
    if not raw or not raw.strip():
        raise DuckDbSecurityError(f"{env_name} is set but empty")
    if "\x00" in raw or _has_control_chars(raw):
        raise DuckDbSecurityError(f"{env_name} contains forbidden control characters")
    path = Path(raw)
    if not path.is_absolute():
        raise DuckDbSecurityError(f"{env_name} must be an absolute path: {raw!r}")
    try:
        dir_st = os.lstat(path)
    except FileNotFoundError as exc:
        raise DuckDbPreloadError(f"{env_name} directory does not exist: {path}") from exc
    except OSError as exc:
        raise DuckDbPreloadError(f"cannot stat {env_name} directory {path}: {exc}") from exc
    if stat.S_ISLNK(dir_st.st_mode):
        raise DuckDbSecurityError(f"refusing symlinked {env_name} directory: {path}")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise DuckDbSecurityError(f"{env_name} is not a directory: {path}")
    return path


def _validate_library_file(candidate: Path, *, source_label: str) -> tuple[Path, tuple[int, int]]:
    """Validate a DuckDB library leaf via `os.lstat` BEFORE canonicalization.

    Returns `(canonical_path, (st_dev, st_ino))` so post-load `dladdr` provenance
    compares against the exact pre-load inode identity without re-statting `expected_path`.
    """
    raw_str = os.fspath(candidate)
    if not raw_str or "\x00" in raw_str or _has_control_chars(raw_str):
        raise DuckDbSecurityError(f"invalid DuckDB library path ({source_label})")
    try:
        st = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise DuckDbPreloadError(
            f"DuckDB shared library not found ({source_label}): {candidate}"
        ) from exc
    except OSError as exc:
        raise DuckDbPreloadError(
            f"cannot inspect DuckDB shared library ({source_label}): {candidate} ({exc})"
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        raise DuckDbSecurityError(
            f"refusing symlinked DuckDB shared library ({source_label}): {candidate}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise DuckDbSecurityError(
            f"DuckDB shared library is not a regular file ({source_label}): {candidate}"
        )
    if st.st_size <= 0:
        raise DuckDbSecurityError(f"DuckDB shared library is empty ({source_label}): {candidate}")
    if (st.st_mode & stat.S_IWOTH) != 0:
        raise DuckDbSecurityError(
            f"refusing world-writable DuckDB shared library ({source_label}): {candidate}"
        )

    try:
        parent_st = os.stat(candidate.parent)
    except OSError as exc:
        raise DuckDbPreloadError(
            f"cannot inspect parent directory of DuckDB library ({source_label}): {exc}"
        ) from exc
    if not stat.S_ISDIR(parent_st.st_mode):
        raise DuckDbSecurityError(
            f"DuckDB library parent is not a directory ({source_label}): {candidate.parent}"
        )
    if (parent_st.st_mode & stat.S_IWOTH) != 0 and (parent_st.st_mode & stat.S_ISVTX) == 0:
        raise DuckDbSecurityError(
            f"refusing DuckDB library in non-sticky world-writable directory "
            f"({source_label}): {candidate.parent}"
        )

    try:
        canonical = candidate.resolve(strict=True)
        canon_st = os.stat(canonical)
    except OSError as exc:
        raise DuckDbPreloadError(
            f"cannot canonicalize DuckDB shared library ({source_label}): {candidate} ({exc})"
        ) from exc
    preload_identity = (st.st_dev, st.st_ino)
    if (canon_st.st_dev, canon_st.st_ino) != preload_identity:
        raise DuckDbSecurityError(
            f"DuckDB library identity changed during canonicalization ({source_label}): {candidate}"
        )
    if not os.access(canonical, os.R_OK):
        raise DuckDbPreloadError(
            f"DuckDB shared library is not readable ({source_label}): {canonical}"
        )
    return canonical, preload_identity


def _translate_runtime_exception(
    runtime: Any, exc: BaseException, *, context: str
) -> DuckDbPreloadError:
    if isinstance(exc, DuckDbPreloadError):
        return exc
    unsafe_cls = getattr(runtime, "UnsafeLibraryError", None)
    if isinstance(unsafe_cls, type) and isinstance(exc, unsafe_cls):
        return DuckDbSecurityError(f"{context}: {exc}")
    abi_cls = getattr(runtime, "DuckDbAbiError", None)
    if isinstance(abi_cls, type) and isinstance(exc, abi_cls):
        return DuckDbPreloadError(f"{context}: {exc}")
    return DuckDbPreloadError(f"{context}: {exc}")


def _resolve_runtime_and_path() -> tuple[Any | None, Path | None, tuple[int, int] | None, bool]:
    """Resolve `(runtime_or_None, canonical_path, (st_dev, st_ino), use_runtime_preload)`.

    Returns `(None, None, None, False)` ONLY when `parru_duckdb_runtime` is absent,
    no env override is set, and no verified dev-checkout DuckDB library exists.
    All security violations, broken installs, and invalid explicit env overrides
    raise immediately.
    """
    try:
        runtime_spec = importlib.util.find_spec(_RUNTIME_PACKAGE_NAME)
    except (ImportError, ValueError) as exc:
        raise DuckDbPreloadError(f"failed to locate {_RUNTIME_PACKAGE_NAME}: {exc}") from exc

    if runtime_spec is not None:
        try:
            runtime = importlib.import_module(_RUNTIME_PACKAGE_NAME)
        except Exception as exc:
            raise DuckDbPreloadError(f"failed to import {_RUNTIME_PACKAGE_NAME}: {exc}") from exc

        try:
            is_editable = bool(runtime.is_editable_install())
            filename = str(runtime.expected_filename())
        except Exception as exc:
            raise _translate_runtime_exception(
                runtime, exc, context="parru_duckdb_runtime metadata inspection failed"
            ) from exc

        if not is_editable:
            # Installed wheel: runtime.library_path() is the EXCLUSIVE authority.
            # Ambient DUCKDB_LIB_DIR / PARRU_DUCKDB_LIB_DIR must never mask wheel corruption.
            try:
                raw_path = Path(runtime.library_path())
            except Exception as exc:
                raise _translate_runtime_exception(
                    runtime,
                    exc,
                    context="installed parru-duckdb-runtime wheel failed library resolution",
                ) from exc
            canonical, preload_id = _validate_library_file(
                raw_path, source_label="parru-duckdb-runtime wheel"
            )
            return runtime, canonical, preload_id, True

        # Editable runtime: read env overrides once, validate strictly, and verify consistency.
        expected_override: tuple[Path, tuple[int, int]] | None = None
        raw_parru_dir = os.environ.get(PARRU_DUCKDB_LIB_DIR_ENV)
        raw_duckdb_dir = os.environ.get(DUCKDB_LIB_DIR_ENV)
        if raw_parru_dir is not None:
            env_dir = _validate_env_dir(PARRU_DUCKDB_LIB_DIR_ENV, raw_parru_dir)
            expected_override = _validate_library_file(
                env_dir / filename, source_label=PARRU_DUCKDB_LIB_DIR_ENV
            )
        elif raw_duckdb_dir is not None:
            env_dir = _validate_env_dir(DUCKDB_LIB_DIR_ENV, raw_duckdb_dir)
            expected_override = _validate_library_file(
                env_dir / filename, source_label=DUCKDB_LIB_DIR_ENV
            )

        try:
            raw_path = Path(runtime.library_path())
        except Exception as exc:
            raise _translate_runtime_exception(
                runtime,
                exc,
                context="editable parru_duckdb_runtime failed library resolution",
            ) from exc
        canonical, preload_id = _validate_library_file(
            raw_path, source_label="parru_duckdb_runtime (editable)"
        )
        if expected_override is not None and preload_id != expected_override[1]:
            raise DuckDbSecurityError(
                f"editable runtime selected {canonical}, disagreeing with "
                f"configured override {expected_override[0]}"
            )
        return runtime, canonical, preload_id, True

    # parru_duckdb_runtime is not installed: check explicit env overrides, then verified checkout.
    filename = _expected_platform_filename()
    raw_parru_dir = os.environ.get(PARRU_DUCKDB_LIB_DIR_ENV)
    if raw_parru_dir is not None:
        env_dir = _validate_env_dir(PARRU_DUCKDB_LIB_DIR_ENV, raw_parru_dir)
        canonical, preload_id = _validate_library_file(
            env_dir / filename, source_label=PARRU_DUCKDB_LIB_DIR_ENV
        )
        return None, canonical, preload_id, False
    raw_duckdb_dir = os.environ.get(DUCKDB_LIB_DIR_ENV)
    if raw_duckdb_dir is not None:
        env_dir = _validate_env_dir(DUCKDB_LIB_DIR_ENV, raw_duckdb_dir)
        canonical, preload_id = _validate_library_file(
            env_dir / filename, source_label=DUCKDB_LIB_DIR_ENV
        )
        return None, canonical, preload_id, False

    from parru._artifacts import find_repo_checkout_root

    checkout_root = find_repo_checkout_root()
    if checkout_root is not None:
        checkout_cand = checkout_root / "target" / "duckdb-runtime" / filename
        try:
            os.lstat(checkout_cand)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise DuckDbPreloadError(
                f"cannot inspect checkout DuckDB library {checkout_cand}: {exc}"
            ) from exc
        else:
            canonical, preload_id = _validate_library_file(
                checkout_cand, source_label="checkout target/duckdb-runtime"
            )
            return None, canonical, preload_id, False

        home_cand = Path.home() / "tools" / "duckdb" / filename
        try:
            os.lstat(home_cand)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise DuckDbPreloadError(
                f"cannot inspect devbox DuckDB library {home_cand}: {exc}"
            ) from exc
        else:
            canonical, preload_id = _validate_library_file(
                home_cand, source_label="devbox ~/tools/duckdb"
            )
            return None, canonical, preload_id, False

    return None, None, None, False


def _verify_abi_and_provenance(
    handle: Any,
    expected_path: Path,
    expected_identity: tuple[int, int] | None = None,
) -> None:
    """Assert exact `v2.0.1` ABI and verify `dladdr` maps back to pre-load `(st_dev, st_ino)`."""
    try:
        import ctypes
    except ImportError as exc:
        raise DuckDbPreloadError(f"ctypes is required to verify DuckDB ABI: {exc}") from exc

    try:
        version_fn = handle["duckdb_library_version"]
    except AttributeError as exc:
        raise DuckDbPreloadError(
            f"DuckDB library {expected_path} does not export duckdb_library_version"
        ) from exc
    version_fn.argtypes = ()
    version_fn.restype = ctypes.c_char_p
    version = version_fn()
    if version != EXPECTED_DUCKDB_VERSION:
        raise DuckDbPreloadError(
            f"DuckDB ABI mismatch from {expected_path}: got {version!r}, "
            f"expected exact {EXPECTED_DUCKDB_VERSION!r}"
        )

    # Verify via POSIX dladdr that duckdb_library_version actually belongs to the exact
    # pre-load (st_dev, st_ino) identity (catches pre-mapped hijacks & path-swap TOCTOU).
    class _DlInfo(ctypes.Structure):
        _fields_ = [
            ("dli_fname", ctypes.c_char_p),
            ("dli_fbase", ctypes.c_void_p),
            ("dli_sname", ctypes.c_char_p),
            ("dli_saddr", ctypes.c_void_p),
        ]

    try:
        proc_self = ctypes.CDLL(None)
        dladdr = proc_self.dladdr
        dladdr.argtypes = (ctypes.c_void_p, ctypes.POINTER(_DlInfo))
        dladdr.restype = ctypes.c_int
    except (AttributeError, OSError) as exc:
        raise DuckDbSecurityError(
            f"POSIX dladdr is unavailable to verify DuckDB provenance for {expected_path}: {exc}"
        ) from exc

    sym_addr = ctypes.cast(version_fn, ctypes.c_void_p).value
    if sym_addr is None or sym_addr == 0:
        raise DuckDbSecurityError(
            f"failed to inspect symbol address for duckdb_library_version in {expected_path}"
        )
    info = _DlInfo()
    if dladdr(sym_addr, ctypes.byref(info)) == 0 or not info.dli_fname:
        raise DuckDbSecurityError(
            f"dladdr failed to identify backing shared object for {expected_path}"
        )
    try:
        actual = Path(os.fsdecode(info.dli_fname)).resolve(strict=True)
        actual_st = os.stat(actual)
        if expected_identity is None:
            exp_st = os.stat(expected_path)
            target_identity = (exp_st.st_dev, exp_st.st_ino)
        else:
            target_identity = expected_identity
    except OSError as exc:
        raise DuckDbSecurityError(
            f"dladdr returned unresolvable backing path {info.dli_fname!r} for {expected_path}"
        ) from exc
    actual_identity = (actual_st.st_dev, actual_st.st_ino)
    if actual_identity != target_identity:
        raise DuckDbSecurityError(
            f"DuckDB symbol provenance mismatch: loaded {actual} "
            f"(dev={actual_identity[0]}, ino={actual_identity[1]}), "
            f"expected {expected_path} "
            f"(dev={target_identity[0]}, ino={target_identity[1]})"
        )


def resolve_duckdb_library_path() -> Path:
    """Validate and return the canonical DuckDB shared library path without loading it."""
    _, canonical, _, _ = _resolve_runtime_and_path()
    if canonical is None:
        raise DuckDbPreloadError(
            f"DuckDB 2.0.1 shared library not found. Install 'parru-duckdb-runtime=={__version__}'"
            f" or set {PARRU_DUCKDB_LIB_DIR_ENV} / {DUCKDB_LIB_DIR_ENV}."
        )
    return canonical


def loaded_duckdb_path() -> Path | None:
    """Return the canonical path of the preloaded DuckDB library, or `None` if not loaded."""
    with STATE.cond:
        return STATE.loaded_path


def _record_terminal_failure(exc: DuckDbPreloadError) -> None:
    err_type: type[DuckDbPreloadError] = (
        DuckDbSecurityError if isinstance(exc, DuckDbSecurityError) else DuckDbPreloadError
    )
    with STATE.cond:
        if STATE.terminal_failure is None:
            STATE.terminal_failure = (err_type, str(exc))


def ensure_duckdb_preloaded(*, required: bool = True) -> Any:
    """Thread-safely and idempotently preload DuckDB `v2.0.1` with `RTLD_GLOBAL`.

    When `required=False`, returns `None` ONLY if no runtime package, env override,
    or checkout library is present. Security, corruption, explicit-override, and
    ABI/provenance failures always raise.
    """
    tid = threading.get_ident()
    acquired_ownership = False
    mapped_library = False
    try:
        with STATE.cond:
            while True:
                if STATE.handle is not None:
                    return STATE.handle
                if STATE.terminal_failure is not None:
                    err_type, err_msg = STATE.terminal_failure
                    raise err_type(err_msg)
                if tid == STATE.loading_owner:
                    raise DuckDbPreloadError("recursive DuckDB preload detected on owning thread")
                if STATE.loading_owner is None:
                    STATE.loading_owner = tid
                    acquired_ownership = True
                    break
                STATE.cond.wait()

        runtime, canonical, preload_identity, use_runtime_preload = _resolve_runtime_and_path()
        if canonical is None:
            if required:
                raise DuckDbPreloadError(
                    "DuckDB 2.0.1 shared library not found. Install "
                    f"'parru-duckdb-runtime=={__version__}' or set "
                    f"{PARRU_DUCKDB_LIB_DIR_ENV} / {DUCKDB_LIB_DIR_ENV}."
                )
            return None

        if use_runtime_preload and runtime is not None:
            try:
                handle = runtime.preload()
            except Exception as exc:
                abi_cls = getattr(runtime, "DuckDbAbiError", None)
                if isinstance(abi_cls, type) and isinstance(exc, abi_cls):
                    mapped_library = True
                translated = _translate_runtime_exception(
                    runtime,
                    exc,
                    context=f"parru_duckdb_runtime.preload() failed for {canonical}",
                )
                if mapped_library:
                    _record_terminal_failure(translated)
                raise translated from exc
            mapped_library = True
        else:
            try:
                import ctypes
            except ImportError as exc:
                raise DuckDbPreloadError(
                    f"ctypes is required to preload DuckDB library {canonical}: {exc}"
                ) from exc

            try:
                handle = ctypes.CDLL(os.fspath(canonical), mode=ctypes.RTLD_GLOBAL)
            except OSError as exc:
                raise DuckDbPreloadError(
                    f"failed to dlopen DuckDB shared library {canonical} "
                    f"(platform={sys.platform!r}, expected_abi={EXPECTED_DUCKDB_VERSION!r}): {exc}"
                ) from exc
            mapped_library = True

        _verify_abi_and_provenance(handle, canonical, preload_identity)
        with STATE.cond:
            STATE.handle, STATE.loaded_path = handle, canonical
            return handle
    except DuckDbPreloadError as exc:
        if mapped_library:
            # Post-load ABI/provenance failure poisons process preload state because an
            # incompatible or unexpected image may already be mapped in the linker namespace.
            _record_terminal_failure(exc)
        raise
    finally:
        if acquired_ownership:
            with STATE.cond:
                if tid == STATE.loading_owner:
                    STATE.loading_owner = None
                STATE.cond.notify_all()


class _NativeLoader(importlib.machinery.ExtensionFileLoader):
    """Extension loader that preloads DuckDB immediately before `_imp.create_dynamic()`."""

    @override
    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Any:
        ensure_duckdb_preloaded(required=True)
        return super().create_module(spec)


class _NativeFinder:
    """Narrowly scoped `MetaPathFinder` intercepting ONLY `parru._native`."""

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: Any = None,
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname != _NATIVE_MODULE_NAME:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if (
            spec is not None
            and isinstance(spec.loader, importlib.machinery.ExtensionFileLoader)
            and isinstance(spec.origin, str)
        ):
            spec.loader = _NativeLoader(fullname, spec.origin)
        return spec


if STATE.finder is None:
    STATE.finder = _NativeFinder()
_FINDER: Any = STATE.finder


def install_native_import_hook() -> None:
    """Idempotently register the persistent finder immediately before `PathFinder`."""
    with STATE.hook_lock:
        finder = STATE.finder
        if finder is None:
            finder = _NativeFinder()
            STATE.finder = finder
        # Deduplicate any owned finders and ensure ordering precedes PathFinder.
        sys.meta_path[:] = [
            entry
            for entry in sys.meta_path
            if entry is not finder and type(entry).__name__ != "_NativeFinder"
        ]
        for idx, entry in enumerate(sys.meta_path):
            if entry is importlib.machinery.PathFinder:
                sys.meta_path.insert(idx, finder)
                return
        sys.meta_path.append(finder)


def _reset_state_for_tests() -> None:
    """Reset process-local cached preload state (strictly for isolated unit tests)."""
    with STATE.cond:
        STATE.handle = None
        STATE.loaded_path = None
        STATE.terminal_failure = None
        STATE.loading_owner = None


__all__ = [
    "DUCKDB_LIB_DIR_ENV",
    "EXPECTED_DUCKDB_VERSION",
    "PARRU_DUCKDB_LIB_DIR_ENV",
    "DuckDbPreloadError",
    "DuckDbSecurityError",
    "ensure_duckdb_preloaded",
    "install_native_import_hook",
    "loaded_duckdb_path",
    "resolve_duckdb_library_path",
]
