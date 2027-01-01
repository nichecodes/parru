"""Unit tests for `tools/preflight_dev_env.py` actionable diagnostics."""

import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import preflight_dev_env as preflight  # noqa: E402


def _write_fake_uv(bin_dir: Path, version_line: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    uv_script = bin_dir / "uv"
    uv_script.write_text(f"#!/bin/sh\necho '{version_line}'\n", encoding="utf-8")
    uv_script.chmod(0o755)
    return uv_script


def test_parse_uv_version_and_old_uv_diagnostic(tmp_path: Path) -> None:
    assert preflight.parse_uv_version("uv 0.14.0 (5fa93ac02 2026-12-17)") == (0, 14, 0)
    assert preflight.parse_uv_version("uv 0.13.17 (Homebrew)") == (0, 13, 17)
    assert preflight.parse_uv_version("not-uv") is None

    old_uv = _write_fake_uv(tmp_path / "old", "uv 0.13.17 (Homebrew 2026-12-16)")
    res_old = preflight.check_uv_tool(str(old_uv))
    assert res_old.status == "fail"
    assert "0.13.17" in res_old.summary
    assert res_old.fix is not None
    assert "0.14.0" in res_old.fix

    ok_uv = _write_fake_uv(tmp_path / "ok", "uv 0.14.0 (5fa93ac02 2026-12-17)")
    res_ok = preflight.check_uv_tool(str(ok_uv))
    assert res_ok.status == "pass"
    assert "0.14.0" in res_ok.summary


def test_cache_dir_diagnostics_writable_and_unwritable(tmp_path: Path) -> None:
    writable_dir = tmp_path / "uv-cache"
    writable_dir.mkdir()
    res_ok = preflight.check_cache_dir(
        name="uv_cache",
        env_var="UV_CACHE_DIR",
        env={"UV_CACHE_DIR": str(writable_dir)},
        default_path=tmp_path / "default-uv",
        recommended_rel="target/alpha-test/uv-cache",
        require_explicit=True,
    )
    assert res_ok.status == "pass"

    # A regular file configured as UV_CACHE_DIR is always unwritable as a directory.
    not_a_dir = tmp_path / "file-cache"
    not_a_dir.write_text("occupied", encoding="utf-8")
    res_file = preflight.check_cache_dir(
        name="uv_cache",
        env_var="UV_CACHE_DIR",
        env={"UV_CACHE_DIR": str(not_a_dir)},
        default_path=None,
        recommended_rel="target/alpha-test/uv-cache",
    )
    assert res_file.status == "fail"
    assert res_file.fix is not None
    assert "UV_CACHE_DIR" in res_file.fix

    # Read-only directory (only asserted when not running as root).
    ro_dir = tmp_path / "ro-cache"
    ro_dir.mkdir()
    ro_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        if os.geteuid() != 0:
            res_ro = preflight.check_cache_dir(
                name="uv_cache",
                env_var="UV_CACHE_DIR",
                env={"UV_CACHE_DIR": str(ro_dir)},
                default_path=None,
                recommended_rel="target/alpha-test/uv-cache",
            )
            assert res_ro.status == "fail"
            assert "not writable" in res_ro.summary
    finally:
        ro_dir.chmod(0o755)

    # Unset PARRU_WASMTIME_CACHE_DIR emits actionable warning.
    res_wt = preflight.check_cache_dir(
        name="wasmtime_cache",
        env_var="PARRU_WASMTIME_CACHE_DIR",
        env={},
        default_path=None,
        recommended_rel="target/alpha-test/wasmtime-cache",
    )
    assert res_wt.status == "warn"
    assert res_wt.fix is not None
    assert "PARRU_WASMTIME_CACHE_DIR" in res_wt.fix


def test_classify_parru_location_and_mode_enforcement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_repo = tmp_path / "repo"
    src_pkg = fake_repo / "python" / "parru" / "src" / "parru"
    src_pkg.mkdir(parents=True)
    src_init = src_pkg / "__init__.py"
    src_init.write_text("", encoding="utf-8")
    (fake_repo / "pyproject.toml").write_text('[project]\nversion = "0.1.0a1"\n', encoding="utf-8")

    wheel_pkg = tmp_path / "venv" / "lib" / "python3.15" / "site-packages" / "parru"
    wheel_pkg.mkdir(parents=True)
    wheel_init = wheel_pkg / "__init__.py"
    wheel_init.write_text("", encoding="utf-8")

    assert preflight.classify_parru_location(src_init, fake_repo) == "source"
    assert preflight.classify_parru_location(wheel_init, fake_repo) == "wheel"
    assert (
        preflight.classify_parru_location(tmp_path / "other" / "__init__.py", fake_repo) == "other"
    )

    fake_native = tmp_path / "_native.abi3.so"
    fake_native.write_bytes(b"native-bytes")

    def _fake_import_wheel(name: str) -> Any:
        if name == "parru":
            return SimpleNamespace(__file__=str(wheel_init), __version__="0.0.1")
        if name == "parru._native":
            return SimpleNamespace(__file__=str(fake_native), __version__="0.0.1")
        raise ImportError(name)

    monkeypatch.setattr(preflight.importlib, "import_module", _fake_import_wheel)
    loc_src, nat_src, _, _ = preflight.check_parru_and_native(
        repo_root=fake_repo, mode="source", strict_version=False
    )
    assert loc_src.status == "fail"
    assert "wheel" in loc_src.summary
    assert nat_src.status == "pass"

    loc_whl, _, _, _ = preflight.check_parru_and_native(
        repo_root=fake_repo, mode="wheel", strict_version=False
    )
    assert loc_whl.status == "pass"


def test_missing_or_mismatched_native_module_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_repo = tmp_path / "repo"
    src_pkg = fake_repo / "python" / "parru" / "src" / "parru"
    src_pkg.mkdir(parents=True)
    src_init = src_pkg / "__init__.py"
    src_init.write_text("", encoding="utf-8")
    (fake_repo / "pyproject.toml").write_text('[project]\nversion = "0.1.0a1"\n', encoding="utf-8")

    def _missing_native(name: str) -> Any:
        if name == "parru":
            return SimpleNamespace(__file__=str(src_init), __version__="0.1.0a1")
        raise ModuleNotFoundError("No module named 'parru._native'")

    monkeypatch.setattr(preflight.importlib, "import_module", _missing_native)
    loc_res, nat_res, _, _ = preflight.check_parru_and_native(
        repo_root=fake_repo, mode="source", strict_version=False
    )
    assert loc_res.status == "pass"
    assert nat_res.status == "fail"
    assert "parru._native" in nat_res.summary
    assert nat_res.fix is not None

    fake_native = tmp_path / "_native.abi3.so"
    fake_native.write_bytes(b"native-bytes")

    def _stale_native(name: str) -> Any:
        if name == "parru":
            return SimpleNamespace(__file__=str(src_init), __version__="0.1.0a1")
        if name == "parru._native":
            return SimpleNamespace(__file__=str(fake_native), __version__="0.0.1")
        raise ImportError(name)

    monkeypatch.setattr(preflight.importlib, "import_module", _stale_native)
    _, nat_warn, _, _ = preflight.check_parru_and_native(
        repo_root=fake_repo, mode="source", strict_version=False
    )
    assert nat_warn.status == "warn"
    _, nat_fail, _, _ = preflight.check_parru_and_native(
        repo_root=fake_repo, mode="source", strict_version=True
    )
    assert nat_fail.status == "fail"


def test_l4_component_missing_symlink_and_valid(tmp_path: Path) -> None:
    missing = tmp_path / "target" / "wasm64-l4os" / "l4-os-component.wasm"
    res_req = preflight.check_l4_component(repo_root=tmp_path, l4_path=None, required=True)
    assert res_req.status == "fail"
    assert res_req.fix is not None
    assert "build_l4os_component.py" in res_req.fix

    res_opt = preflight.check_l4_component(repo_root=tmp_path, l4_path=None, required=False)
    assert res_opt.status == "warn"

    real_file = tmp_path / "real.wasm"
    real_file.write_bytes(b"\x00asm\x0d\x00\x01\x00")
    missing.parent.mkdir(parents=True)
    missing.symlink_to(real_file)
    res_sym = preflight.check_l4_component(repo_root=tmp_path, l4_path=missing, required=True)
    assert res_sym.status == "fail"
    assert "symlink" in res_sym.summary

    missing.unlink()
    missing.write_bytes(b"\x00asm\x0d\x00\x01\x00")
    res_ok = preflight.check_l4_component(repo_root=tmp_path, l4_path=missing, required=True)
    assert res_ok.status == "pass"


def test_duckdb_relative_path_and_hash_verification(tmp_path: Path) -> None:
    abi_dir = tmp_path / "python" / "parru-duckdb-runtime" / "src" / "parru_duckdb_runtime"
    abi_dir.mkdir(parents=True)
    lib_dir = tmp_path / "duckdb"
    lib_dir.mkdir()
    lib_name = "libduckdb.dylib" if sys.platform == "darwin" else "libduckdb.so"
    plat_key = "darwin_arm64" if sys.platform == "darwin" else "linux_x86_64"
    lib_path = lib_dir / lib_name
    payload = b"synthetic-duckdb-2.0.1"
    lib_path.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()
    (abi_dir / "DUCKDB_ABI.json").write_text(
        json.dumps(
            {
                "duckdb_version": "2.0.1",
                "platforms": {
                    plat_key: {"library_filename": lib_name, "library_sha256": expected_sha}
                },
            }
        ),
        encoding="utf-8",
    )

    res_rel = preflight.check_duckdb_runtime(tmp_path, {"DUCKDB_LIB_DIR": "relative/duckdb"})
    assert res_rel.status == "fail"
    assert "absolute path" in res_rel.summary

    res_ok = preflight.check_duckdb_runtime(tmp_path, {"DUCKDB_LIB_DIR": str(lib_dir)})
    assert res_ok.status == "pass"

    lib_path.write_bytes(b"corrupted-duckdb")
    res_bad = preflight.check_duckdb_runtime(tmp_path, {"DUCKDB_LIB_DIR": str(lib_dir)})
    assert res_bad.status == "fail"
    assert "SHA-256 mismatch" in res_bad.summary


def test_dylink_manifest_coherence_catches_stale_blas_and_main_guest(tmp_path: Path) -> None:
    dyn_wasm = tmp_path / "parru-cpython-dyn.wasm"
    dyn_wasm.write_bytes(b"dyn-guest-bytes")
    dyn_sha = hashlib.sha256(dyn_wasm.read_bytes()).hexdigest()

    blas_wasm = tmp_path / "blobs" / "libparru_blas_lapack_scalar.wasm"
    blas_wasm.parent.mkdir(parents=True)
    blas_wasm.write_bytes(b"blas-scalar-bytes")
    blas_sha = hashlib.sha256(blas_wasm.read_bytes()).hexdigest()

    manifest = tmp_path / "dylink-scientific-bundles.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "parru.dylink-scientific-bundles.v1",
                "main_guest": {"path": "parru-cpython-dyn.wasm", "sha256": dyn_sha},
                "variants": {
                    "scalar": {
                        "blas_lapack": {
                            "name": "blas_lapack",
                            "wasm_path": "blobs/libparru_blas_lapack_scalar.wasm",
                            "wasm_sha256": blas_sha,
                            "site_zip": None,
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    ok_res = preflight.check_dylink_manifest_coherence(
        manifest_path=manifest, side_root=tmp_path, dyn_wasm_path=dyn_wasm
    )
    assert ok_res.status == "pass"

    # Mutate BLAS blob without updating manifest -> caught immediately.
    blas_wasm.write_bytes(b"different-blas-build")
    bad_blas = preflight.check_dylink_manifest_coherence(
        manifest_path=manifest, side_root=tmp_path, dyn_wasm_path=dyn_wasm
    )
    assert bad_blas.status == "fail"
    assert "SHA-256 mismatch" in bad_blas.summary

    # Restore BLAS, mutate dyn guest -> main_guest mismatch caught.
    blas_wasm.write_bytes(b"blas-scalar-bytes")
    dyn_wasm.write_bytes(b"other-dyn-guest")
    bad_dyn = preflight.check_dylink_manifest_coherence(
        manifest_path=manifest, side_root=tmp_path, dyn_wasm_path=dyn_wasm
    )
    assert bad_dyn.status == "fail"
    assert "main_guest mismatch" in bad_dyn.summary


@pytest.mark.parametrize("payload", ["[]", "{}", '{"artifacts": {}}'])
def test_missing_digest_lock_entries_fail_closed(tmp_path: Path, payload: str) -> None:
    lock = tmp_path / "guest-digests.json"
    lock.write_text(payload)
    for name, _ in preflight.CORE_GUEST_FILES:
        (tmp_path / name).write_bytes(b"unverified")
    result, _ = preflight.check_core_guests(
        repo_root=tmp_path,
        explicit_guest_dir=tmp_path,
        parru_path=None,
        env={},
        require_dyn_cont=True,
        digests_path=lock,
    )
    assert result.status == "fail"
