"""Gate 3 Lane 2 unit tests for DuckDB preload, canonical guest discovery, and CDN/daemon config."""

import importlib
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import threading
import tomllib
import types
from pathlib import Path
from typing import Any

import pytest

import parru
import parru._artifacts as artifacts_mod
import parru._duckdb_loader as loader_mod
from parru._artifacts import (
    BUNDLE_METADATA_SCHEMA,
    ArtifactKind,
    ArtifactResolutionError,
    ArtifactSource,
    describe_artifact_resolution,
    find_repo_checkout_root,
    load_embedded_bundle_metadata,
    resolve_artifact,
    resolve_cdn_config,
    resolve_dylink_manifest,
    resolve_parrud_binary,
)
from parru._duckdb_loader import (
    EXPECTED_DUCKDB_VERSION,
    DuckDbPreloadError,
    DuckDbSecurityError,
    _reset_state_for_tests,
    ensure_duckdb_preloaded,
    install_native_import_hook,
    loaded_duckdb_path,
    resolve_duckdb_library_path,
)
from parru._version import DEFAULT_CDN_RELEASE_TAG, __version__
from parru.component import ComponentUnavailableError
from parru.component import _native_module as component_native_module
from parru.daemon import (
    ParrudConfig,
    ParrudError,
    _find_parrud_binary,
    _resolve_daemon_config,
)
from parru.mcp_server import _resolve_daemon_full_guest_paths, _resolve_daemon_guest_paths
from parru.session import (
    SandboxWarmSession,
    load_native_extension_from_path,
    load_native_module,
)
from parru.uv_env import (
    _materialize_subset_manifest,
    _resolve_bundle_closure,
    _split_supply_specs,
    load_bundle_install_metadata,
)

DUCKDB_LIBRARY = "libduckdb.dylib" if sys.platform == "darwin" else "libduckdb.so"


def _make_fake_lib(
    directory: Path, name: str = DUCKDB_LIBRARY, payload: bytes = b"ELF-mock"
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(payload)
    os.chmod(path, 0o644)
    return path


def _make_fake_runtime_module(
    *,
    editable: bool,
    lib_path: Path | None = None,
    lib_exc: BaseException | None = None,
    preload_handle: Any | None = None,
    preload_exc: BaseException | None = None,
    filename: str = DUCKDB_LIBRARY,
) -> Any:
    mod: Any = types.ModuleType("parru_duckdb_runtime")

    class UnsafeLibraryError(RuntimeError):
        pass

    class DuckDbAbiError(RuntimeError):
        pass

    mod.UnsafeLibraryError = UnsafeLibraryError
    mod.DuckDbAbiError = DuckDbAbiError
    mod.is_editable_install = lambda: editable
    mod.expected_filename = lambda: filename

    def _library_path() -> Path:
        if lib_exc is not None:
            raise lib_exc
        if lib_path is None:
            raise FileNotFoundError("missing fake library")
        return lib_path

    def _preload() -> Any:
        if preload_exc is not None:
            raise preload_exc
        return preload_handle

    mod.library_path = _library_path
    mod.preload = _preload
    return mod


class _FakeHandle:
    def __init__(self, version: bytes | None) -> None:
        self._version = version

    def __getitem__(self, key: str) -> Any:
        if key != "duckdb_library_version":
            raise AttributeError(key)

        def _fn() -> bytes | None:
            return self._version

        return _fn


# ---------------------------------------------------------------------------
# 1. Version & Lazy Startup Hygiene
# ---------------------------------------------------------------------------


def test_version_constants_and_lazy_import_hygiene() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:a(?:0|[1-9]\d*))?", __version__)
    manifest = Path(__file__).resolve().parents[1] / "pyproject.toml"
    assert __version__ == tomllib.loads(manifest.read_text(encoding="utf-8"))["project"]["version"]
    assert DEFAULT_CDN_RELEASE_TAG == "v0.0.3-py3.15.3"
    assert parru.__version__ == __version__

    probe = (
        "import importlib.util, sys\n"
        "def audit(name, args):\n"
        "    if name == 'subprocess.Popen':\n"
        "        raise RuntimeError('unexpected subprocess.Popen during import')\n"
        "sys.addaudithook(audit)\n"
        "import parru\n"
        "import parru.wit_codec\n"
        "from parru._duckdb_loader import loaded_duckdb_path\n"
        "spec = importlib.util.find_spec('parru._native')\n"
        "forbidden = sorted(set(sys.modules) & {\n"
        "    'ctypes', 'parru_duckdb_runtime', 'pickle', '_pickle', 'shelve',\n"
        "    'fastmcp', 'llm', 'openai', 'datasette', 'pydantic',\n"
        "})\n"
        "print(parru.__version__, loaded_duckdb_path(), forbidden, spec is not None)\n"
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DUCKDB_LIB_DIR")
    }
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=True,
    )
    assert proc.stdout.strip().startswith(f"{__version__} None [] "), proc.stdout


def test_native_finder_registration_and_reload_idempotency() -> None:
    install_native_import_hook()
    install_native_import_hook()
    importlib.reload(parru)

    matches = [idx for idx, f in enumerate(sys.meta_path) if f is loader_mod._FINDER]
    assert len(matches) == 1
    path_finder_idx = sys.meta_path.index(importlib.machinery.PathFinder)
    assert matches[0] < path_finder_idx


# ---------------------------------------------------------------------------
# 2. _duckdb_loader.py Security, ABI, Provenance & Concurrency
# ---------------------------------------------------------------------------


def test_installed_wheel_duckdb_ignores_env_and_fails_closed_on_corruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_state_for_tests()
    valid_env_dir = tmp_path / "env-duck"
    _make_fake_lib(valid_env_dir)
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", str(valid_env_dir))
    monkeypatch.setenv("DUCKDB_LIB_DIR", str(valid_env_dir))

    # Case A: Installed wheel missing packaged library -> MUST fail closed (ignore env!).
    missing_rt = _make_fake_runtime_module(
        editable=False, lib_exc=FileNotFoundError("corrupt installed wheel")
    )
    monkeypatch.setattr(
        loader_mod.importlib.util,
        "find_spec",
        lambda name: object() if name == "parru_duckdb_runtime" else None,
    )
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda name: missing_rt)
    with pytest.raises(DuckDbPreloadError, match="corrupt installed wheel"):
        resolve_duckdb_library_path()

    # Case B: Installed wheel raising UnsafeLibraryError -> translates to DuckDbSecurityError.
    unsafe_rt = _make_fake_runtime_module(editable=False)
    unsafe_err = unsafe_rt.UnsafeLibraryError("symlinked packaged lib")  # type: ignore[attr-defined]
    unsafe_rt.library_path = lambda: (_ for _ in ()).throw(unsafe_err)  # type: ignore[attr-defined]
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda name: unsafe_rt)
    with pytest.raises(DuckDbSecurityError, match="symlinked packaged lib"):
        resolve_duckdb_library_path()

    # Case C: Installed wheel returns a symlink directly -> loader lstat rejects with SecurityError.
    real_lib = _make_fake_lib(tmp_path / "real")
    sym_dir = tmp_path / "wheel-sym"
    sym_dir.mkdir()
    sym_lib = sym_dir / DUCKDB_LIBRARY
    sym_lib.symlink_to(real_lib)
    sym_rt = _make_fake_runtime_module(editable=False, lib_path=sym_lib)
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda name: sym_rt)
    with pytest.raises(DuckDbSecurityError, match="symlinked"):
        resolve_duckdb_library_path()


def test_duckdb_loader_security_validations_runtime_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_state_for_tests()
    monkeypatch.setattr(loader_mod.importlib.util, "find_spec", lambda _name: None)
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    monkeypatch.delenv("PARRU_DUCKDB_LIB_DIR", raising=False)
    monkeypatch.delenv("DUCKDB_LIB_DIR", raising=False)

    # Absent + unconfigured + required=False -> returns None cleanly.
    assert ensure_duckdb_preloaded(required=False) is None
    assert loaded_duckdb_path() is None

    # Absent + required=True -> DuckDbPreloadError (NOT ImportError).
    with pytest.raises(DuckDbPreloadError) as exc_info:
        ensure_duckdb_preloaded(required=True)
    assert not isinstance(exc_info.value, ImportError)

    # Relative path in PARRU_DUCKDB_LIB_DIR -> DuckDbSecurityError even when required=False.
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", "relative/dir")
    with pytest.raises(DuckDbSecurityError, match="absolute path"):
        ensure_duckdb_preloaded(required=False)

    # Empty env var -> DuckDbSecurityError.
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", "   ")
    with pytest.raises(DuckDbSecurityError, match="empty"):
        resolve_duckdb_library_path()

    # World-writable leaf file -> DuckDbSecurityError.
    ww_dir = tmp_path / "ww"
    ww_lib = _make_fake_lib(ww_dir)
    os.chmod(ww_lib, 0o666)  # noqa: S103
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", str(ww_dir))
    with pytest.raises(DuckDbSecurityError, match="world-writable"):
        resolve_duckdb_library_path()

    # Symlinked directory -> DuckDbSecurityError.
    good_dir = tmp_path / "good"
    _make_fake_lib(good_dir)
    sym_parent = tmp_path / "sym-dir"
    sym_parent.symlink_to(good_dir)
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", str(sym_parent))
    with pytest.raises(DuckDbSecurityError, match="symlinked"):
        resolve_duckdb_library_path()

    # Valid non-symlink regular file -> resolves cleanly.
    monkeypatch.setenv("PARRU_DUCKDB_LIB_DIR", str(good_dir))
    resolved = resolve_duckdb_library_path()
    assert resolved == (good_dir / DUCKDB_LIBRARY).resolve()


def test_duckdb_loader_exact_v201_abi_rejects_v2010_and_poisons_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_state_for_tests()
    lib = _make_fake_lib(tmp_path / "abi")
    bad_rt = _make_fake_runtime_module(
        editable=False,
        lib_path=lib,
        preload_handle=_FakeHandle(b"v2.0.10"),
    )
    monkeypatch.setattr(
        loader_mod.importlib.util,
        "find_spec",
        lambda name: object() if name == "parru_duckdb_runtime" else None,
    )
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda _name: bad_rt)

    assert EXPECTED_DUCKDB_VERSION == b"v2.0.1"
    with pytest.raises(DuckDbPreloadError, match="ABI mismatch"):
        ensure_duckdb_preloaded(required=True)

    # Terminal post-load failure stays poisoned on subsequent calls.
    with pytest.raises(DuckDbPreloadError, match="ABI mismatch"):
        ensure_duckdb_preloaded(required=False)
    _reset_state_for_tests()


def test_duckdb_loader_concurrent_single_init_and_recursion_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_state_for_tests()
    lib = _make_fake_lib(tmp_path / "conc")
    calls = 0
    call_lock = threading.Lock()
    entered = threading.Event()
    release = threading.Event()
    sentinel = _FakeHandle(b"v2.0.1")

    def _slow_preload() -> Any:
        nonlocal calls
        with call_lock:
            calls += 1
        entered.set()
        release.wait(timeout=5.0)
        return sentinel

    rt = _make_fake_runtime_module(editable=False, lib_path=lib)
    rt.preload = _slow_preload  # type: ignore[attr-defined]
    monkeypatch.setattr(
        loader_mod.importlib.util,
        "find_spec",
        lambda name: object() if name == "parru_duckdb_runtime" else None,
    )
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda _name: rt)
    monkeypatch.setattr(loader_mod, "_verify_abi_and_provenance", lambda _h, _p, _id=None: None)

    results: list[Any] = []
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            results.append(ensure_duckdb_preloaded(required=True))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads:
        t.start()
    assert entered.wait(timeout=5.0)
    release.set()
    for t in threads:
        t.join(timeout=5.0)

    assert not errors
    assert calls == 1
    assert len(results) == 8
    assert all(r is sentinel for r in results)
    assert loaded_duckdb_path() == lib.resolve()

    # Same-thread recursive preload must raise cleanly instead of deadlocking.
    _reset_state_for_tests()

    def _recursive_preload() -> Any:
        return ensure_duckdb_preloaded(required=True)

    rt.preload = _recursive_preload  # type: ignore[attr-defined]
    with pytest.raises(DuckDbPreloadError, match="recursive"):
        ensure_duckdb_preloaded(required=True)
    _reset_state_for_tests()


def test_load_native_module_and_component_propagate_security_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delitem(sys.modules, "parru._native", raising=False)
    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: None)
    assert load_native_module() is None
    with pytest.raises(ComponentUnavailableError):
        component_native_module()

    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: object())

    def _boom(*, required: bool = True) -> Any:
        raise DuckDbSecurityError("symlink rejected")

    monkeypatch.setattr(loader_mod, "ensure_duckdb_preloaded", _boom)
    with pytest.raises(DuckDbSecurityError, match="symlink rejected"):
        load_native_module()
    with pytest.raises(DuckDbSecurityError, match="symlink rejected"):
        component_native_module()


def test_load_native_extension_from_path_preloads_before_module_from_spec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_so = tmp_path / "_native.abi3.so"
    fake_so.write_bytes(b"\x7fELF-fake")
    order: list[str] = []

    class _FakeLoader:
        def exec_module(self, mod: Any) -> None:
            order.append("exec_module")

    fake_spec = types.SimpleNamespace(loader=_FakeLoader(), name="_native")
    monkeypatch.setattr(importlib.util, "spec_from_file_location", lambda _n, _p: fake_spec)
    monkeypatch.setattr(
        loader_mod,
        "ensure_duckdb_preloaded",
        lambda *, required=True: order.append(f"preload:{required}"),
    )

    def _fake_mod_from_spec(_spec: Any) -> Any:
        order.append("module_from_spec")
        return types.ModuleType("_native")

    monkeypatch.setattr(importlib.util, "module_from_spec", _fake_mod_from_spec)
    mod = load_native_extension_from_path(fake_so)
    assert isinstance(mod, types.ModuleType)
    assert order == ["preload:True", "module_from_spec", "exec_module"]


# ---------------------------------------------------------------------------
# 3. _artifacts.py 4-Tier Precedence, Anti-Potemkin Checkout Guard & Diagnostics
# ---------------------------------------------------------------------------


def test_artifacts_four_tier_precedence_and_guest_dir_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel_guest = tmp_path / "wheel_guest"
    wheel_guest.mkdir()
    wheel_dyn = wheel_guest / "parru-cpython-dyn.wasm"
    wheel_dyn.write_bytes(b"wheel-dyn")
    wheel_stdlib = wheel_guest / "parru-stdlib-3.15.3.zip"
    wheel_stdlib.write_bytes(b"wheel-stdlib")

    checkout_root = tmp_path / "fake-repo"
    checkout_guest = checkout_root / "target" / "wasm64-guest"
    checkout_guest.mkdir(parents=True)
    (checkout_guest / "parru-cpython-dyn.wasm").write_bytes(b"checkout-dyn")

    overlay_dir = tmp_path / "overlay"
    overlay_dir.mkdir()
    overlay_cont = overlay_dir / "parru-cpython-dyn-cont.wasm"
    overlay_cont.write_bytes(b"overlay-cont")

    env_dyn = tmp_path / "env-dyn.wasm"
    env_dyn.write_bytes(b"env-dyn")
    caller_dyn = tmp_path / "caller-dyn.wasm"
    caller_dyn.write_bytes(b"caller-dyn")

    monkeypatch.setattr(artifacts_mod, "wheel_guest_dir", lambda: wheel_guest)
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: checkout_root)
    monkeypatch.delenv("PARRU_GUEST_DIR", raising=False)
    monkeypatch.delenv("PARRU_CPYTHON_DYN_WASM", raising=False)
    monkeypatch.delenv("PARRU_CPYTHON_DYN_CONT_WASM", raising=False)

    # Wheel beats checkout.
    r_wheel = resolve_artifact(ArtifactKind.DYN)
    assert r_wheel is not None
    assert r_wheel.source == ArtifactSource.WHEEL
    assert r_wheel.path == wheel_dyn.resolve()

    # Valid PARRU_GUEST_DIR acts as a per-file overlay:
    # present leaf wins, absent leaf continues cleanly to wheel!
    monkeypatch.setenv("PARRU_GUEST_DIR", str(overlay_dir))
    r_cont = resolve_artifact(ArtifactKind.DYN_CONT)
    assert r_cont is not None
    assert r_cont.source == ArtifactSource.GUEST_DIR
    assert r_cont.path == overlay_cont.resolve()

    r_dyn_through_overlay = resolve_artifact(ArtifactKind.DYN)
    assert r_dyn_through_overlay is not None
    assert r_dyn_through_overlay.source == ArtifactSource.WHEEL

    # Per-artifact env beats PARRU_GUEST_DIR and wheel.
    monkeypatch.setenv("PARRU_CPYTHON_DYN_WASM", str(env_dyn))
    r_env = resolve_artifact(ArtifactKind.DYN)
    assert r_env is not None
    assert r_env.source == ArtifactSource.ENV
    assert r_env.path == env_dyn.resolve()

    # Caller arg beats everything.
    r_caller = resolve_artifact(ArtifactKind.DYN, explicit=caller_dyn)
    assert r_caller is not None
    assert r_caller.source == ArtifactSource.CALLER
    assert r_caller.path == caller_dyn.resolve()

    # Invalid PARRU_GUEST_DIR (nonexistent or symlink) fails closed immediately.
    monkeypatch.delenv("PARRU_CPYTHON_DYN_WASM")
    monkeypatch.setenv("PARRU_GUEST_DIR", str(tmp_path / "missing-dir"))
    with pytest.raises(ArtifactResolutionError, match="does not exist"):
        resolve_artifact(ArtifactKind.DYN)

    # Missing required artifact names BOTH wheel _guest/ and env overrides.
    monkeypatch.delenv("PARRU_GUEST_DIR")
    monkeypatch.setattr(artifacts_mod, "wheel_guest_dir", lambda: None)
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    with pytest.raises(ArtifactResolutionError) as missing_exc:
        resolve_artifact(ArtifactKind.DYN, required=True)
    msg = str(missing_exc.value)
    assert "parru/_guest/parru-cpython-dyn.wasm" in msg
    assert "PARRU_CPYTHON_DYN_WASM" in msg
    assert "PARRU_GUEST_DIR" in msg
    assert "cpython_wasm_path" in msg


def test_find_repo_checkout_root_rejects_site_packages_and_shallow_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real editable checkout in this repo is detected.
    detected = find_repo_checkout_root()
    assert detected is not None
    assert (detected / "crates" / "parru-py" / "Cargo.toml").is_file()

    # Simulated installed wheel inside site-packages nested under a repo-like tree MUST return None!
    fake_site = tmp_path / "venv" / "lib" / "python3.15" / "site-packages" / "parru"
    fake_site.mkdir(parents=True)
    fake_mod = fake_site / "_artifacts.py"
    fake_mod.write_text("# mock\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    (tmp_path / "crates" / "parru-py").mkdir(parents=True)
    (tmp_path / "crates" / "parru-py" / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
    monkeypatch.setattr(artifacts_mod, "__file__", str(fake_mod))
    assert find_repo_checkout_root() is None

    # Shallow path (fewer than 4 parents) must never raise IndexError.
    monkeypatch.setattr(artifacts_mod, "__file__", "/parru/_artifacts.py")
    assert find_repo_checkout_root() is None


def test_describe_artifact_resolution_redacts_cdn_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PARRU_CDN_INDEX", "https://user:topsecret@cdn.example.test/idx.json")
    monkeypatch.delenv("PARRU_CDN_MIRROR", raising=False)
    desc = describe_artifact_resolution()
    rendered = json.dumps(desc)
    assert "topsecret" not in rendered
    assert desc["default_cdn_release_tag"] == "v0.0.3-py3.15.3"
    assert isinstance(desc["artifacts"], dict)


# ---------------------------------------------------------------------------
# 4. Five Dylink & CDN Traps + Daemon / MCP Config Resolution
# ---------------------------------------------------------------------------


def test_trap1_unbacked_dylink_manifest_returns_none_implicitly_and_fails_explicitly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guest_dir = tmp_path / "guest"
    guest_dir.mkdir()
    manifest = guest_dir / "dylink-scientific-bundles.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "parru.dylink-scientific-bundles.v1",
                "main_guest": {"path": "target/wasm64-guest/parru-cpython-dyn.wasm"},
                "variants": {
                    "scalar": {
                        "numpy": {
                            "name": "numpy",
                            "wasm_path": "target/wasm64-bundles/dylink/libparru_numpy_scalar.wasm",
                            "depends": [],
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    monkeypatch.setattr(artifacts_mod, "wheel_guest_dir", lambda: None)
    monkeypatch.delenv("PARRU_DYLINK_MANIFEST", raising=False)

    # Implicit checkout manifest with missing .wasm blobs -> None (safe empty catalog).
    fake_repo = tmp_path / "repo"
    prov = fake_repo / "guest" / "cpython" / "provenance"
    prov.mkdir(parents=True)
    (prov / "dylink-scientific-bundles.json").write_text(
        manifest.read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: fake_repo)
    monkeypatch.delenv("PARRU_GUEST_DIR", raising=False)
    assert resolve_dylink_manifest() is None

    # Present unbacked manifest in PARRU_GUEST_DIR -> fails closed (P1-4)!
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    monkeypatch.setenv("PARRU_GUEST_DIR", str(guest_dir))
    with pytest.raises(ArtifactResolutionError, match="missing backed wasm blob"):
        resolve_dylink_manifest()

    # Explicit override with missing .wasm blobs -> fails closed!
    monkeypatch.delenv("PARRU_GUEST_DIR", raising=False)
    with pytest.raises(ArtifactResolutionError, match="missing backed wasm blob"):
        resolve_dylink_manifest(explicit=manifest)


def test_trap2_embedded_bundle_metadata_vs_provider_backed_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from parru.uv_bootstrap import WheelBootstrapError
    from parru.uv_env import _available_dylink_bundle_names

    wheel_guest = tmp_path / "_guest"
    wheel_guest.mkdir()
    meta_file = wheel_guest / "dylink-bundle-metadata.json"
    meta_file.write_text(
        json.dumps(
            {
                "schema": BUNDLE_METADATA_SCHEMA,
                "python_version": "3.15.3",
                "bundles": {
                    "cffi": {
                        "name": "cffi",
                        "version": "2.0.0",
                        "depends": [],
                        "requires_dist": ["pycparser"],
                        "extensions": ["_cffi_backend"],
                        "root_modules": ["cffi", "_cffi_backend"],
                        "site_zip_mount_path": "/lib/site-packages/parru-cffi-site.zip",
                    },
                    "cryptography": {
                        "name": "cryptography",
                        "version": "46.0.0",
                        "depends": ["cffi"],
                        "requires_dist": ["cffi>=2.0"],
                        "extensions": ["cryptography.hazmat.bindings._rust"],
                        "root_modules": ["cryptography"],
                        "site_zip_mount_path": "/lib/site-packages/parru-cryptography-site.zip",
                    },
                    "pydantic_core": {
                        "name": "pydantic_core",
                        "version": "2.41.0",
                        "depends": [],
                        "requires_dist": ["typing-extensions>=4.14"],
                        "extensions": ["pydantic_core._pydantic_core"],
                        "root_modules": ["pydantic_core"],
                        "site_zip_mount_path": "/lib/site-packages/parru-pydantic_core-site.zip",
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(artifacts_mod, "wheel_guest_dir", lambda: wheel_guest)
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    monkeypatch.delenv("PARRU_DYLINK_PACKAGES_MANIFEST", raising=False)
    monkeypatch.delenv("PARRU_DYLINK_MANIFEST", raising=False)
    monkeypatch.delenv("PARRU_GUEST_DIR", raising=False)

    loaded = load_embedded_bundle_metadata()
    assert set(loaded) == {"cffi", "cryptography", "pydantic_core"}

    # Standalone metadata-only wheel MUST NOT advertise unbacked bundles as available!
    assert _available_dylink_bundle_names() == frozenset()
    pure_standalone, bundles_standalone = _split_supply_specs(
        ["cryptography>=45", "pydantic-core", "click>=8"]
    )
    assert pure_standalone == ["cryptography>=45", "pydantic-core", "click>=8"]
    assert bundles_standalone == []

    # With a provider-backed registry, scalar vs simd128 inventory is strictly scoped!
    class _FakeReg:
        def load_index(self) -> dict[str, Any]:
            return {
                "dylink_bundles": {
                    "scalar": {
                        "cffi": {"depends": []},
                        "cryptography": {"depends": ["cffi"]},
                        "pydantic_core": {"depends": []},
                    },
                    "simd128": {},
                }
            }

    reg = _FakeReg()
    assert _available_dylink_bundle_names(registry=reg, variant="scalar") == frozenset(
        {"cffi", "cryptography", "pydantic_core"}
    )
    assert _available_dylink_bundle_names(registry=reg, variant="simd128") == frozenset()

    pure, bundles = _split_supply_specs(
        ["cryptography>=45", "pydantic-core", "click>=8"],
        registry=reg,
        variant="scalar",
    )
    assert pure == ["click>=8"]
    assert bundles == ["cryptography", "pydantic_core"]
    assert _resolve_bundle_closure(["cryptography"], registry=reg) == ("cffi", "cryptography")

    install_meta = load_bundle_install_metadata(registry=reg)
    assert install_meta["cryptography"]["depends"] == ["cffi"]
    assert install_meta["cryptography"]["requires_dist"] == ["cffi>=2.0"]

    # Failing registry index MUST propagate WheelBootstrapError (never silently fall back).
    class _BrokenReg:
        def load_index(self) -> dict[str, Any]:
            raise RuntimeError("index network error")

    with pytest.raises(WheelBootstrapError, match="index network error"):
        _available_dylink_bundle_names(registry=_BrokenReg())

    # Reject metadata file that leaks host wasm_path!
    meta_file.write_text(
        json.dumps(
            {
                "schema": BUNDLE_METADATA_SCHEMA,
                "bundles": {"numpy": {"name": "numpy", "wasm_path": str(tmp_path / "evil.wasm")}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ArtifactResolutionError, match="must not contain host paths"):
        load_embedded_bundle_metadata()


def test_trap4_cdn_config_offline_by_default_and_mirror_tag_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "PARRU_CDN_INDEX",
        "PARRU_CDN_MIRROR",
        "PARRU_CDN_CACHE_DIR",
        "PARRU_CDN_RELEASE_TAG",
        "PARRU_CDN_OFFLINE",
        "PARRU_CDN_ALLOW_HTTP",
    ):
        monkeypatch.delenv(var, raising=False)

    assert resolve_cdn_config() is None

    # Unused auxiliary env var must not raise while CDN is disabled.
    monkeypatch.setenv("PARRU_CDN_OFFLINE", "maybe")
    assert resolve_cdn_config() is None
    monkeypatch.delenv("PARRU_CDN_OFFLINE")

    monkeypatch.setenv("PARRU_CDN_MIRROR", "https://cdn.example.test/releases")
    cfg = resolve_cdn_config()
    assert cfg is not None
    assert cfg.release_tag == "v0.0.3-py3.15.3"
    assert cfg.index == "https://cdn.example.test/releases/v0.0.3-py3.15.3"
    assert cfg.offline is False

    # Already-tagged mirror does not duplicate tag, even with query string.
    monkeypatch.setenv(
        "PARRU_CDN_MIRROR",
        "https://cdn.example.test/releases/v0.0.3-py3.15.3?token=abc",
    )
    cfg2 = resolve_cdn_config()
    assert cfg2 is not None
    assert cfg2.index == "https://cdn.example.test/releases/v0.0.3-py3.15.3?token=abc"

    # Both INDEX and MIRROR set simultaneously -> fail closed.
    monkeypatch.setenv("PARRU_CDN_INDEX", "https://other.example.test/release-index.json")
    with pytest.raises(ArtifactResolutionError, match="ambiguous"):
        resolve_cdn_config()

    # Invalid boolean when CDN IS enabled -> fail closed.
    monkeypatch.delenv("PARRU_CDN_MIRROR")
    monkeypatch.setenv("PARRU_CDN_OFFLINE", "maybe")
    with pytest.raises(ArtifactResolutionError, match="invalid boolean"):
        resolve_cdn_config()


def test_trap5_materialize_subset_manifest_uses_private_0700_dir_and_0600_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    fake_wasm = src_dir / "libparru_numpy_scalar.wasm"
    fake_wasm.write_bytes(b"\x00asm")
    manifest = src_dir / "dylink-scientific-bundles.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "parru.dylink-scientific-bundles.v1",
                "main_guest": {"path": str(fake_wasm)},
                "variants": {
                    "scalar": {
                        "numpy": {"name": "numpy", "wasm_path": str(fake_wasm), "depends": []},
                        "scipy": {"name": "scipy", "wasm_path": str(fake_wasm), "depends": []},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    out_path = _materialize_subset_manifest(manifest, ("numpy",))
    assert out_path.is_file()
    assert out_path.parent.is_relative_to(tmp_path / "xdg-cache")
    dir_mode = stat.S_IMODE(os.lstat(out_path.parent).st_mode)
    file_mode = stat.S_IMODE(os.lstat(out_path).st_mode)
    assert dir_mode == 0o700
    assert file_mode == 0o600
    assert not (out_path.parent / "dylink-packages.json").exists()
    parsed = json.loads(out_path.read_text(encoding="utf-8"))
    assert list(parsed["variants"]["scalar"].keys()) == ["numpy"]


def test_daemon_config_resolution_and_mcp_server_full_guest_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel_guest = tmp_path / "_guest"
    wheel_guest.mkdir()
    dyn_p = wheel_guest / "parru-cpython-dyn.wasm"
    sealed_p = wheel_guest / "parru-cpython-guest.wasm"
    stdlib_p = wheel_guest / "parru-stdlib-3.15.3.zip"
    for p in (dyn_p, sealed_p, stdlib_p):
        p.write_bytes(b"guest-bytes")

    monkeypatch.setattr(artifacts_mod, "wheel_guest_dir", lambda: wheel_guest)
    monkeypatch.setattr(artifacts_mod, "find_repo_checkout_root", lambda: None)
    for var in (
        "PARRU_GUEST_DIR",
        "PARRU_CPYTHON_DYN_WASM",
        "PARRU_CPYTHON_GUEST_WASM",
        "PARRU_STDLIB_ZIP",
        "PARRU_DYLINK_MANIFEST",
        "PARRU_CDN_INDEX",
        "PARRU_CDN_MIRROR",
    ):
        monkeypatch.delenv(var, raising=False)

    # Local wheel mode: _resolve_daemon_config fills sealed, dyn, stdlib (and leaves manifest None).
    local_cfg = _resolve_daemon_config(ParrudConfig(runtime_dir=tmp_path / "run"))
    assert local_cfg.cpython_wasm == sealed_p.resolve()
    assert local_cfg.cpython_dyn_wasm == dyn_p.resolve()
    assert local_cfg.stdlib_zip == stdlib_p.resolve()
    assert local_cfg.dylink_manifest is None

    # CDN mode (caller or env PARRU_CDN_INDEX): unspecified guest paths stay None!
    cdn_cfg = _resolve_daemon_config(
        ParrudConfig(runtime_dir=tmp_path / "run", cdn_index="https://cdn.example.test/idx.json")
    )
    assert cdn_cfg.cpython_wasm is None
    assert cdn_cfg.cpython_dyn_wasm is None
    assert cdn_cfg.stdlib_zip is None

    monkeypatch.setenv("PARRU_CDN_INDEX", "https://cdn.example.test/env-idx.json")
    env_cdn_cfg = _resolve_daemon_config(ParrudConfig(runtime_dir=tmp_path / "run"))
    assert env_cdn_cfg.cdn_index == "https://cdn.example.test/env-idx.json"
    assert env_cdn_cfg.cpython_wasm is None
    assert env_cdn_cfg.cpython_dyn_wasm is None
    assert env_cdn_cfg.stdlib_zip is None
    monkeypatch.delenv("PARRU_CDN_INDEX")

    # mcp_server guest path helpers use canonical wheel _guest/ without parents[4].
    mcp_sealed, mcp_stdlib = _resolve_daemon_guest_paths(None, None)
    assert mcp_sealed == sealed_p.resolve()
    assert mcp_stdlib == stdlib_p.resolve()
    f_sealed, f_dyn, f_stdlib, f_manifest = _resolve_daemon_full_guest_paths(None, None)
    assert (f_sealed, f_dyn, f_stdlib, f_manifest) == (
        sealed_p.resolve(),
        dyn_p.resolve(),
        stdlib_p.resolve(),
        None,
    )

    # _find_parrud_binary rejects symlinked explicit binary and respects PARRU_PARRUD_BIN.
    real_bin = tmp_path / "parrud"
    real_bin.write_bytes(b"#!/bin/sh\n")
    os.chmod(real_bin, 0o700)
    sym_bin = tmp_path / "parrud-link"
    sym_bin.symlink_to(real_bin)
    with pytest.raises(ParrudError, match="symlink"):
        _find_parrud_binary(sym_bin)
    monkeypatch.setenv("PARRU_PARRUD_BIN", str(real_bin))
    assert resolve_parrud_binary() == real_bin.resolve()

    # SandboxWarmSession exposes read-only cpython_wasm_path and stdlib_zip_path properties.
    assert isinstance(SandboxWarmSession.cpython_wasm_path, property)
    assert SandboxWarmSession.cpython_wasm_path.fset is None
    assert isinstance(SandboxWarmSession.stdlib_zip_path, property)
    assert SandboxWarmSession.stdlib_zip_path.fset is None


# ---------------------------------------------------------------------------
# 5. Wave 2B P1 Regression Tests (ABI Poison, Reload, Scalar-Only CI, 3.15.3t)
# ---------------------------------------------------------------------------


def test_runtime_abi_error_poisons_process_and_raises_fresh_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_state_for_tests()
    lib = _make_fake_lib(tmp_path / "abi-rt")
    rt = _make_fake_runtime_module(editable=False, lib_path=lib)
    preload_calls = 0

    def _bad_preload() -> Any:
        nonlocal preload_calls
        preload_calls += 1
        raise rt.DuckDbAbiError("wrong version v1.9.0")

    rt.preload = _bad_preload
    monkeypatch.setattr(
        loader_mod.importlib.util,
        "find_spec",
        lambda name: object() if name == "parru_duckdb_runtime" else None,
    )
    monkeypatch.setattr(loader_mod.importlib, "import_module", lambda _name: rt)

    with pytest.raises(DuckDbPreloadError, match=r"wrong version v1\.9\.0") as exc1:
        ensure_duckdb_preloaded(required=True)
    with pytest.raises(DuckDbPreloadError, match=r"wrong version v1\.9\.0") as exc2:
        ensure_duckdb_preloaded(required=True)
    assert preload_calls == 1
    assert exc1.value is not exc2.value
    _reset_state_for_tests()


def test_reload_duckdb_loader_preserves_state_exceptions_and_single_finder() -> None:
    exc_before = DuckDbSecurityError
    importlib.reload(loader_mod)
    importlib.reload(parru)

    assert loader_mod.DuckDbSecurityError is exc_before
    finders = [f for f in sys.meta_path if type(f).__name__ == "_NativeFinder"]
    assert len(finders) == 1
    assert sys.meta_path.index(finders[0]) < sys.meta_path.index(importlib.machinery.PathFinder)


def test_scalar_only_manifest_passes_scalar_and_empty_variants_fail(
    tmp_path: Path,
) -> None:
    scalar_blob = tmp_path / "libparru_numpy_scalar.wasm"
    scalar_blob.write_bytes(b"\x00asm-scalar")
    manifest = tmp_path / "dylink-scientific-bundles.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "parru.dylink-scientific-bundles.v1",
                "main_guest": {"path": str(scalar_blob)},
                "variants": {
                    "scalar": {
                        "numpy": {"name": "numpy", "wasm_path": str(scalar_blob), "depends": []}
                    },
                    "simd128": {
                        "numpy": {
                            "name": "numpy",
                            "wasm_path": str(tmp_path / "missing_simd128.wasm"),
                            "depends": [],
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    # 6-file scalar-only CI cache succeeds for scalar even though simd128 blob is absent!
    assert resolve_dylink_manifest(explicit=manifest, variant="scalar") == manifest.resolve()
    with pytest.raises(ArtifactResolutionError, match="missing backed wasm blob"):
        resolve_dylink_manifest(explicit=manifest, variant="simd128")

    # Empty scalar variant table must fail validation.
    empty_manifest = tmp_path / "empty-manifest.json"
    empty_manifest.write_text(
        json.dumps(
            {
                "schema": "parru.dylink-scientific-bundles.v1",
                "variants": {"scalar": {}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ArtifactResolutionError, match="no valid bundles"):
        resolve_dylink_manifest(explicit=empty_manifest, variant="scalar")

    # Explicit invalid packages_explicit validates even when primary manifest is absent!
    with pytest.raises(ArtifactResolutionError):
        resolve_dylink_manifest(packages_explicit=tmp_path / "nonexistent-packages.json")


def test_load_native_extension_rejects_abi3_on_free_threaded_before_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    import sysconfig

    fake_so = tmp_path / "libparru_py.so"
    fake_so.write_bytes(b"\x7fELF-fake")
    copied = False

    def _forbid_copy(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal copied
        copied = True
        raise AssertionError("shutil.copy2 must not run before free-threaded rejection")

    monkeypatch.setattr(
        sysconfig, "get_config_var", lambda key: 1 if key == "Py_GIL_DISABLED" else None
    )
    monkeypatch.setattr(shutil, "copy2", _forbid_copy)

    from parru.session import WarmSessionProtocolError

    with pytest.raises(WarmSessionProtocolError, match="free-threaded"):
        load_native_extension_from_path(fake_so)
    assert not copied


def test_preload_retains_lstat_inode_and_rejects_post_lstat_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify retained pre-load (st_dev, st_ino) detects an inode swap even at the same path."""
    import ctypes

    _reset_state_for_tests()
    lib = _make_fake_lib(tmp_path / "swap-dir", payload=b"orig-lib")
    canonical, orig_identity = loader_mod._validate_library_file(lib, source_label="unit")
    orig_st = os.lstat(lib)
    assert canonical == lib.resolve()
    assert orig_identity == (orig_st.st_dev, orig_st.st_ino)

    # Atomically swap a different inode onto the EXACT same path after pre-load lstat().
    replacement = _make_fake_lib(tmp_path / "swap-dir", name="libduckdb.new", payload=b"swapped")
    os.replace(replacement, lib)
    swapped_st = os.lstat(lib)
    assert (swapped_st.st_dev, swapped_st.st_ino) != orig_identity

    # Mock dladdr returning the exact same path string (`lib`):
    # old `os.path.samefile(actual, expected_path)` would have passed because it re-statted `lib`,
    # whereas retained pre-load `(st_dev, st_ino)` MUST catch the swap with DuckDbSecurityError!
    def _fake_dladdr(_addr: Any, info_ptr: Any) -> int:
        info_ptr._obj.dli_fname = os.fsencode(str(lib))
        return 1

    mock_lib = types.SimpleNamespace(dladdr=_fake_dladdr)

    orig_cdll = ctypes.CDLL
    monkeypatch.setattr(
        ctypes,
        "CDLL",
        lambda name, *args, **kwargs: (
            mock_lib if name is None else orig_cdll(name, *args, **kwargs)
        ),
    )
    monkeypatch.setattr(
        ctypes,
        "cast",
        lambda _obj, _typ: types.SimpleNamespace(value=0x123456),
    )

    with pytest.raises(DuckDbSecurityError, match="provenance mismatch"):
        loader_mod._verify_abi_and_provenance(
            _FakeHandle(b"v2.0.1"), canonical, expected_identity=orig_identity
        )
    _reset_state_for_tests()
