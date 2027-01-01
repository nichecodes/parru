"""Package and offline scientific archive tests (D2 + D3 SQLite boundary).

Covers:
  1. Deterministic offline scientific archive build, verify, install, prerelease
     metadata (`NumPy 2.6.0rc1` RC status), verbatim upstream license bundling,
     and fail-closed rejection of:
       - missing upstream license files,
       - mismatched BLAS blobs or incompatible `parru-cpython-dyn.wasm`,
       - broken dependency closure,
       - existing install destination (never deletes or overwrites),
       - extra unchecksummed files,
       - duplicate tar filenames (exact and case-folded),
       - per-file, total-byte, and member-count extraction limits,
       - unsafe tar symlinks and path traversal.
  2. Live Wasm64 offline package matrix (zero network fetching, configured via
     `PARRU_CANDIDATE_ROOT` or the active checkout root):
       - Clean core session: empty bundle catalog, guest SQLite works, guest
         `import numpy` and `import duckdb` fail without falling back to host
         `site-packages`.
       - Offline scientific archive install -> scalar variant discovery,
         dependency order (`blas_lapack` -> `numpy`), repeated linking idempotency,
         array sum, floating-point matrix multiplication, strict scalar rejection
         of `:simd128`, and relinking after `reset_state(hard=True)`.
       - Independent opt-in `simd128` variant verification (`allow_scientific_v128=True`),
         including array sum, matrix multiplication, repeated linking, and reset relink.
       - Runtime rejection of tampered `.wasm` side module and tampered `site_zip`
         with actionable SHA-256 diagnostics and zero partial link state.
"""

import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

from parru.session import (
    SandboxWarmSession,
    WarmSessionProtocolError,
    load_native_module,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import package_scientific_archive as sci_pkg  # noqa: E402


def _write_synthetic_licenses(root: Path) -> None:
    ob_dir = root / "target" / "phase-j" / "blas-lapack-build" / "openblas-src" / "OpenBLAS-0.3.34"
    ob_dir.mkdir(parents=True, exist_ok=True)
    (ob_dir / "LICENSE").write_text("OpenBLAS BSD-3-Clause synthetic text\n", encoding="utf-8")
    (ob_dir / "GotoBLAS_00License.txt").write_text(
        "GotoBLAS BSD synthetic text\n", encoding="utf-8"
    )

    semi_dir = root / "target" / "phase-i" / "src" / "semicolon-lapack"
    semi_dir.mkdir(parents=True, exist_ok=True)
    (semi_dir / "LICENSE").write_text("semicolon-lapack BSD-3-Clause text\n", encoding="utf-8")

    np_dir = root / "target" / "phase-j" / "src" / "numpy-2.6.0rc1"
    (np_dir / "numpy" / "random").mkdir(parents=True, exist_ok=True)
    (np_dir / "LICENSE.txt").write_text("NumPy 2.6.0rc1 BSD-3-Clause text\n", encoding="utf-8")
    (np_dir / "numpy" / "random" / "LICENSE.md").write_text(
        "NumPy random BSD-3-Clause/MIT text\n", encoding="utf-8"
    )
    (np_dir / "pyproject.toml").write_text(
        '[project]\nlicense-files = ["LICENSE.txt", "numpy/random/LICENSE.md"]\n',
        encoding="utf-8",
    )


def _make_synthetic_candidate(root: Path, *, with_licenses: bool = True) -> Path:
    guest_dir = root / "target" / "wasm64-guest"
    dylink_dir = root / "target" / "wasm64-bundles" / "dylink"
    prov_dir = root / "guest" / "cpython" / "provenance"
    for directory in (guest_dir, dylink_dir, prov_dir):
        directory.mkdir(parents=True, exist_ok=True)
    if with_licenses:
        _write_synthetic_licenses(root)

    dyn_bytes = b"\x00asm\x0d\x00\x01\x00synthetic-dyn-guest"
    stdlib_bytes = b"PK\x05\x06" + b"\x00" * 18 + b"stdlib"
    (guest_dir / "parru-cpython-dyn.wasm").write_bytes(dyn_bytes)
    (guest_dir / "parru-stdlib-3.15.3.zip").write_bytes(stdlib_bytes)

    blas_s = b"\x00asm\x01\x00\x00\x00blas-scalar"
    blas_v = b"\x00asm\x01\x00\x00\x00blas-simd128"
    np_s = b"\x00asm\x01\x00\x00\x00numpy-scalar"
    np_v = b"\x00asm\x01\x00\x00\x00numpy-simd128"
    np_zip = b"PK\x05\x06" + b"\x00" * 18 + b"numpy-site"

    (dylink_dir / "libparru_blas_lapack_scalar.wasm").write_bytes(blas_s)
    (dylink_dir / "libparru_blas_lapack_simd128.wasm").write_bytes(blas_v)
    (dylink_dir / "libparru_numpy_scalar.wasm").write_bytes(np_s)
    (dylink_dir / "libparru_numpy_simd128.wasm").write_bytes(np_v)
    (dylink_dir / "parru-numpy-site.zip").write_bytes(np_zip)

    def _h(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    site_meta = {
        "data_files": 1,
        "mount_path": "/lib/site-packages/parru-numpy-site.zip",
        "path": "target/wasm64-bundles/dylink/parru-numpy-site.zip",
        "py_files": 1,
        "sha256": _h(np_zip),
        "size_bytes": len(np_zip),
    }
    manifest = {
        "schema": "parru.dylink-scientific-bundles.v1",
        "built_at_utc": "2027-01-01T00:00:00Z",
        "compiler": "clang version 24.0.0git",
        "cpython_version": "3.15.3",
        "numpy_version": "2.6.0rc1",
        "scipy_version": "2.0.0rc1",
        "fortran_files": 0,
        "faer_used": False,
        "wasi_libc_present": False,
        "default_variant": "scalar",
        "main_guest": {
            "binary_kind": "component",
            "continuation_instrumented": False,
            "embedded_core_sha256": _h(b"core"),
            "export_count": 5108,
            "isa_extensions": [],
            "path": "target/wasm64-guest/parru-cpython-dyn.wasm",
            "sha256": _h(dyn_bytes),
            "size_bytes": len(dyn_bytes),
            "world": "parru:l4/kernel-world@0.3.0",
        },
        "variants": {
            "scalar": {
                "blas_lapack": {
                    "name": "blas_lapack",
                    "version": "openblas-0.3.34+semicolon-lapack",
                    "variant": "scalar",
                    "wasm_path": "target/wasm64-bundles/dylink/libparru_blas_lapack_scalar.wasm",
                    "wasm_size_bytes": len(blas_s),
                    "wasm_sha256": _h(blas_s),
                    "isa_extensions": [],
                    "depends": [],
                    "extensions": [],
                    "site_zip": None,
                    "import_count": 57,
                    "export_count": 2029,
                },
                "numpy": {
                    "name": "numpy",
                    "version": "2.6.0rc1",
                    "variant": "scalar",
                    "wasm_path": "target/wasm64-bundles/dylink/libparru_numpy_scalar.wasm",
                    "wasm_size_bytes": len(np_s),
                    "wasm_sha256": _h(np_s),
                    "isa_extensions": [],
                    "depends": ["blas_lapack"],
                    "extensions": [["numpy._core._multiarray_umath", "Parru_PyInit_np"]],
                    "site_zip": site_meta,
                    "import_count": 790,
                    "export_count": 19,
                },
            },
            "simd128": {
                "blas_lapack": {
                    "name": "blas_lapack",
                    "version": "openblas-0.3.34+semicolon-lapack",
                    "variant": "simd128",
                    "wasm_path": "target/wasm64-bundles/dylink/libparru_blas_lapack_simd128.wasm",
                    "wasm_size_bytes": len(blas_v),
                    "wasm_sha256": _h(blas_v),
                    "isa_extensions": ["simd128"],
                    "depends": [],
                    "extensions": [],
                    "site_zip": None,
                    "import_count": 58,
                    "export_count": 2029,
                },
                "numpy": {
                    "name": "numpy",
                    "version": "2.6.0rc1",
                    "variant": "simd128",
                    "wasm_path": "target/wasm64-bundles/dylink/libparru_numpy_simd128.wasm",
                    "wasm_size_bytes": len(np_v),
                    "wasm_sha256": _h(np_v),
                    "isa_extensions": ["simd128"],
                    "depends": ["blas_lapack"],
                    "extensions": [["numpy._core._multiarray_umath", "Parru_PyInit_np"]],
                    "site_zip": site_meta,
                    "import_count": 790,
                    "export_count": 19,
                },
            },
        },
    }
    (prov_dir / "dylink-scientific-bundles.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return root


def _resolve_live_candidate_root() -> Path:
    raw = os.environ.get("PARRU_CANDIDATE_ROOT", "").strip()
    cand = Path(raw).resolve() if raw else REPO_ROOT
    manifest = cand / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
    dyn = cand / "target" / "wasm64-guest" / "parru-cpython-dyn.wasm"
    stdlib = cand / "target" / "wasm64-guest" / "parru-stdlib-3.15.3.zip"
    blas = cand / "target" / "wasm64-bundles" / "dylink" / "libparru_blas_lapack_scalar.wasm"
    if manifest.is_file() and dyn.is_file() and stdlib.is_file() and blas.is_file():
        return cand
    if not raw and not blas.exists():
        pytest.skip(
            "Optional scientific modules unavailable. Set PARRU_CANDIDATE_ROOT to test them."
        )
    raise AssertionError(
        "missing matched candidate scientific root (set PARRU_CANDIDATE_ROOT to a matched "
        f"candidate root); checked: {cand}"
    )


def test_scientific_archive_deterministic_build_verify_install_and_licenses(
    tmp_path: Path,
) -> None:
    cand = _make_synthetic_candidate(tmp_path / "cand")
    manifest = cand / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
    guest_dir = cand / "target" / "wasm64-guest"

    r1 = sci_pkg.build_scientific_archive(
        manifest_path=manifest,
        guest_dir=guest_dir,
        side_root=cand,
        license_roots=[cand],
        out_dir=tmp_path / "dist1",
        version="0.1.0a1",
    )
    r2 = sci_pkg.build_scientific_archive(
        manifest_path=manifest,
        guest_dir=guest_dir,
        side_root=cand,
        license_roots=[cand],
        out_dir=tmp_path / "dist2",
        version="0.1.0a1",
    )
    assert r1["archive_sha256"] == r2["archive_sha256"]
    assert r1["parru_version"] == "0.1.0a1"
    assert r1["bundles"] == ["blas_lapack", "numpy"]
    assert r1["variants"] == ["scalar", "simd128"]
    assert r1["license_file_count"] >= 5

    meta = json.loads((tmp_path / "dist1" / "SCIENTIFIC-ARCHIVE.json").read_text(encoding="utf-8"))
    assert meta["packages"]["numpy"]["is_prerelease"] is True
    assert meta["packages"]["numpy"]["release_channel"] == "release-candidate"
    assert meta["packages"]["blas_lapack"]["is_prerelease"] is False
    assert "licenses/numpy/LICENSE.txt" in meta["packages"]["numpy"]["license_files"]
    assert "licenses/numpy/numpy/random/LICENSE.md" in meta["packages"]["numpy"]["license_files"]
    assert (
        "licenses/blas_lapack/OpenBLAS-LICENSE" in meta["packages"]["blas_lapack"]["license_files"]
    )
    assert (
        "licenses/blas_lapack/semicolon-lapack-LICENSE"
        in meta["packages"]["blas_lapack"]["license_files"]
    )

    archive_path = Path(r1["archive_path"])
    verified = sci_pkg.verify_scientific_archive(target=archive_path, guest_dir=guest_dir)
    assert verified["ok"] is True
    assert verified["guest_compatibility"] == "verified"
    assert verified["verified_license_files"] >= 5

    dest = tmp_path / "offline-install"
    installed = sci_pkg.install_scientific_archive(
        archive=archive_path, dest=dest, guest_dir=guest_dir
    )
    assert installed["ok"] is True
    assert (dest / "dylink-scientific-bundles.json").is_file()
    assert (dest / "SHA256SUMS").is_file()
    assert (dest / "LICENSES.txt").is_file()
    assert (dest / "README.txt").is_file()
    assert (dest / "licenses" / "numpy" / "LICENSE.txt").is_file()
    assert (dest / "licenses" / "blas_lapack" / "OpenBLAS-LICENSE").is_file()
    assert (dest / "licenses" / "blas_lapack" / "semicolon-lapack-LICENSE").is_file()
    lic_text = (dest / "LICENSES.txt").read_text(encoding="utf-8")
    assert "OpenBLAS BSD-3-Clause synthetic text" in lic_text
    assert "NumPy 2.6.0rc1 BSD-3-Clause text" in lic_text
    assert "THIRD_PARTY_NOTICES.md" not in lic_text

    # Re-installing into an existing destination must always fail and never delete it.
    sentinel = dest / "README.txt"
    before_bytes = sentinel.read_bytes()
    with pytest.raises(sci_pkg.ScientificArchiveError, match="already exists"):
        sci_pkg.install_scientific_archive(archive=archive_path, dest=dest, guest_dir=guest_dir)
    assert sentinel.read_bytes() == before_bytes

    # Extra unchecksummed file in extracted directory must be rejected.
    (dest / "stray.txt").write_text("unverified", encoding="utf-8")
    with pytest.raises(sci_pkg.ScientificArchiveError, match="unchecksummed extra files"):
        sci_pkg.verify_scientific_archive(target=dest, guest_dir=guest_dir)


def test_scientific_archive_rejects_missing_licenses_mismatches_and_tar_hazards(
    tmp_path: Path,
) -> None:
    cand_no_lic = _make_synthetic_candidate(tmp_path / "cand-nolic", with_licenses=False)
    with pytest.raises(sci_pkg.ScientificArchiveError, match=r"OpenBLAS.*LICENSE"):
        sci_pkg.build_scientific_archive(
            manifest_path=(
                cand_no_lic / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
            ),
            guest_dir=cand_no_lic / "target" / "wasm64-guest",
            side_root=cand_no_lic,
            license_roots=[cand_no_lic],
            out_dir=tmp_path / "dist-nolic",
            version="0.1.0a1",
        )

    cand = _make_synthetic_candidate(tmp_path / "cand")
    manifest = cand / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
    guest_dir = cand / "target" / "wasm64-guest"

    # Missing transitive dependency (`numpy` without `blas_lapack`) fails closed.
    with pytest.raises(sci_pkg.ScientificArchiveError, match="depends on 'blas_lapack'"):
        sci_pkg.build_scientific_archive(
            manifest_path=manifest,
            guest_dir=guest_dir,
            side_root=cand,
            license_roots=[cand],
            bundles=("numpy",),
            out_dir=tmp_path / "dist-bad-dep",
            version="0.1.0a1",
        )

    # Tampered BLAS side module fails closed (never rewrites expected hash).
    blas_path = cand / "target" / "wasm64-bundles" / "dylink" / "libparru_blas_lapack_scalar.wasm"
    orig_blas = blas_path.read_bytes()
    blas_path.write_bytes(orig_blas + b"tamper")
    try:
        with pytest.raises(sci_pkg.ScientificArchiveError, match="SHA-256 mismatch"):
            sci_pkg.build_scientific_archive(
                manifest_path=manifest,
                guest_dir=guest_dir,
                side_root=cand,
                license_roots=[cand],
                out_dir=tmp_path / "dist-bad-blas",
                version="0.1.0a1",
            )
    finally:
        blas_path.write_bytes(orig_blas)

    # Build valid archive, then verify against an incompatible dynamic guest -> fails closed.
    built = sci_pkg.build_scientific_archive(
        manifest_path=manifest,
        guest_dir=guest_dir,
        side_root=cand,
        license_roots=[cand],
        out_dir=tmp_path / "dist-ok",
        version="0.1.0a1",
    )
    archive_path = Path(built["archive_path"])
    wrong_dyn = tmp_path / "wrong-parru-cpython-dyn.wasm"
    wrong_dyn.write_bytes(b"\x00asm\x0d\x00\x01\x00different-guest")
    with pytest.raises(sci_pkg.ScientificArchiveError, match="incompatible dynamic guest"):
        sci_pkg.verify_scientific_archive(target=archive_path, dyn_wasm=wrong_dyn)

    # Extraction limits: per-file, total bytes, and member count caps.
    with pytest.raises(sci_pkg.ScientificArchiveError, match="per-file limit"):
        sci_pkg.verify_scientific_archive(target=archive_path, max_file_bytes=16)
    with pytest.raises(sci_pkg.ScientificArchiveError, match="extraction limit"):
        sci_pkg.verify_scientific_archive(target=archive_path, max_total_bytes=64)
    with pytest.raises(sci_pkg.ScientificArchiveError, match="member count"):
        sci_pkg.verify_scientific_archive(target=archive_path, max_members=2)

    # Exact duplicate filename in tar must be rejected.
    dup_tar = tmp_path / "dup.tar.gz"
    with tarfile.open(dup_tar, "w:gz") as tar:
        for payload in (b"first", b"second"):
            info = tarfile.TarInfo("root/SHA256SUMS")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    with pytest.raises(sci_pkg.ScientificArchiveError, match="duplicate archive entry"):
        sci_pkg.verify_scientific_archive(target=dup_tar)

    # Case-folded duplicate filename in tar must also be rejected (macOS APFS safety).
    case_dup_tar = tmp_path / "case-dup.tar.gz"
    with tarfile.open(case_dup_tar, "w:gz") as tar:
        for name in ("root/blobs/Foo.wasm", "root/blobs/foo.wasm"):
            info = tarfile.TarInfo(name)
            info.size = 4
            tar.addfile(info, io.BytesIO(b"data"))
    with pytest.raises(sci_pkg.ScientificArchiveError, match="duplicate archive entry"):
        sci_pkg.verify_scientific_archive(target=case_dup_tar)

    # Unsafe tar with symlink entry must be rejected before extraction.
    bad_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tar:
        sym = tarfile.TarInfo("root/evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tar.addfile(sym)
    with pytest.raises(sci_pkg.ScientificArchiveError, match="refusing link entry"):
        sci_pkg.verify_scientific_archive(target=bad_tar)

    # Unsafe tar with path traversal must be rejected.
    trav_tar = tmp_path / "traversal.tar.gz"
    with tarfile.open(trav_tar, "w:gz") as tar:
        info = tarfile.TarInfo("root/../escape.txt")
        data = b"nope"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(sci_pkg.ScientificArchiveError, match="unsafe relative segment"):
        sci_pkg.verify_scientific_archive(target=trav_tar)


@pytest.fixture(scope="module")
def offline_scientific_stage(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    cand = _resolve_live_candidate_root()
    stage = tmp_path_factory.mktemp("parru-offline-sci")
    manifest_src = cand / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
    guest_src = cand / "target" / "wasm64-guest"

    # Copy core dyn + stdlib into an isolated directory detached from the checkout.
    isolated_guests = stage / "core-guests"
    isolated_guests.mkdir()
    dyn_dst = isolated_guests / "parru-cpython-dyn.wasm"
    stdlib_dst = isolated_guests / "parru-stdlib-3.15.3.zip"
    shutil.copy2(guest_src / "parru-cpython-dyn.wasm", dyn_dst)
    shutil.copy2(guest_src / "parru-stdlib-3.15.3.zip", stdlib_dst)

    built = sci_pkg.build_scientific_archive(
        manifest_path=manifest_src,
        guest_dir=isolated_guests,
        side_root=cand,
        bundles=("blas_lapack", "numpy"),
        variants=("scalar", "simd128"),
        out_dir=stage / "dist",
    )
    installed = sci_pkg.install_scientific_archive(
        archive=Path(built["archive_path"]),
        dest=stage / "installed",
        guest_dir=isolated_guests,
    )
    return {
        "stage": stage,
        "dyn_wasm": dyn_dst,
        "stdlib_zip": stdlib_dst,
        "archive": Path(built["archive_path"]),
        "installed_dir": Path(installed["installed_dir"]),
        "manifest": Path(installed["manifest_path"]),
    }


@pytest.fixture(scope="module")
def strict_scalar_pool() -> Any:
    native = load_native_module()
    assert native is not None
    return native.PyWarmEnginePool(allow_scientific_v128=False)


@pytest.fixture(scope="module")
def simd128_optin_pool() -> Any:
    native = load_native_module()
    assert native is not None
    return native.PyWarmEnginePool(allow_scientific_v128=True)


@pytest.mark.live_wasm
def test_clean_core_session_isolation_sqlite_and_no_host_site_packages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline_scientific_stage: dict[str, Path],
    strict_scalar_pool: Any,
) -> None:
    native = load_native_module()
    assert native is not None

    # Create a host-only sentinel package on host sys.path to prove zero host leakage.
    host_only_site = tmp_path / "host-site"
    host_only_site.mkdir()
    (host_only_site / "parru_host_only_sentinel.py").write_text(
        "SENTINEL = 'from-host-site-packages'\n", encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(host_only_site))
    monkeypatch.chdir(tmp_path)

    with SandboxWarmSession(
        session_id="d2-clean-core",
        patchfs_root=tmp_path / "pfs-core",
        dynamic=True,
        durability="ephemeral",
        cpython_wasm_path=offline_scientific_stage["dyn_wasm"],
        stdlib_zip_path=offline_scientific_stage["stdlib_zip"],
        dylink_manifest_path=False,
        warm_pool=strict_scalar_pool,
        native_module=native,
    ) as session:
        assert session.available_bundles() == ()
        assert session.linked_bundles() == ()

        # Explicit link request without a configured bundle catalog must fail clearly.
        with pytest.raises(WarmSessionProtocolError, match=r"manifest|catalog|bundle|configured"):
            session.link_bundle("numpy")

        # Guest cannot import NumPy, DuckDB, or host-only modules on host sys.path.
        probe = session.eval_cell(
            "import sqlite3\n"
            "results = {}\n"
            "for mod in ('numpy', 'duckdb', 'parru_host_only_sentinel'):\n"
            "    try:\n"
            "        __import__(mod)\n"
            "        results[mod] = 'UNEXPECTED_IMPORT'\n"
            "    except ModuleNotFoundError:\n"
            "        results[mod] = 'ModuleNotFoundError'\n"
            "con = sqlite3.connect(':memory:')\n"
            "con.execute('CREATE TABLE items (name TEXT, amount INTEGER)')\n"
            "con.executemany('INSERT INTO items VALUES (?, ?)', [('a', 10), ('b', 32)])\n"
            "sql_sum = con.execute('SELECT SUM(amount) FROM items').fetchone()[0]\n"
            "con.close()\n"
            "(results, sql_sum, sqlite3.sqlite_version)\n"
        )
        assert probe.succeeded is True, f"core probe failed: {probe}"
        assert "'numpy': 'ModuleNotFoundError'" in (probe.result_repr or "")
        assert "'duckdb': 'ModuleNotFoundError'" in (probe.result_repr or "")
        assert "'parru_host_only_sentinel': 'ModuleNotFoundError'" in (probe.result_repr or "")
        assert ", 42, " in (probe.result_repr or "")


@pytest.mark.live_wasm
def test_offline_scientific_archive_scalar_discovery_matmul_and_reset_relink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline_scientific_stage: dict[str, Path],
    strict_scalar_pool: Any,
) -> None:
    native = load_native_module()
    assert native is not None
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PARRU_DYLINK_MANIFEST", str(offline_scientific_stage["manifest"]))

    with SandboxWarmSession(
        session_id="d2-offline-scalar",
        patchfs_root=tmp_path / "pfs-scalar",
        dynamic=True,
        durability="ephemeral",
        cpython_wasm_path=offline_scientific_stage["dyn_wasm"],
        stdlib_zip_path=offline_scientific_stage["stdlib_zip"],
        allow_scientific_v128=False,
        warm_pool=strict_scalar_pool,
        native_module=native,
    ) as session:
        avail = session.available_bundles()
        assert "blas_lapack" in avail
        assert "numpy" in avail
        assert "duckdb" not in avail
        assert session.linked_bundles() == ()

        # Strict scalar session must reject opt-in simd128 variant.
        with pytest.raises(WarmSessionProtocolError, match=r"simd128|v128|policy"):
            session.link_bundle("numpy:simd128")

        # Dependency order: blas_lapack is linked before numpy.
        first = session.link_bundle("numpy")
        assert first["variant"] == "scalar"
        assert first["newly_linked"] == ["blas_lapack", "numpy"]
        assert first["all_linked"] == ["blas_lapack", "numpy"]
        assert session.linked_bundles() == ("blas_lapack", "numpy")

        # Repeated linking is idempotent with empty newly_linked.
        second = session.link_bundle("numpy")
        assert second["newly_linked"] == []
        assert second["all_linked"] == ["blas_lapack", "numpy"]

        # Verify version, array sum, float64 BLAS matmul, and guest-only __file__.
        calc = session.eval_cell(
            "import numpy as np\n"
            "marker = 42\n"
            "assert np.__version__ == '2.6.0rc1'\n"
            "assert np.__file__.startswith('/lib/site-packages/parru-numpy-site.zip/')\n"
            "total = int(np.arange(10).sum())\n"
            "A = np.array([[1.5, 2.0], [3.0, -0.5]], dtype=np.float64)\n"
            "B = np.array([[2.0, -1.0], [0.5, 4.0]], dtype=np.float64)\n"
            "C = A @ B\n"
            "expected = np.array([[4.0, 6.5], [5.75, -5.0]], dtype=np.float64)\n"
            "err = float(np.max(np.abs(C - expected)))\n"
            "assert err < 1e-12, (C, err)\n"
            "(np.__version__, total, round(float(C[1, 0]), 2))\n"
        )
        assert calc.succeeded is True, f"scalar numpy eval failed: {calc}"
        assert calc.result_repr == "('2.6.0rc1', 45, 5.75)"

        # Soft reset clears user namespace variables while retaining linked bundles in the Store.
        gen_before = session.telemetry().store_generation
        session.reset_state()
        ns_cleared = session.eval_cell("'marker' in globals()")
        assert ns_cleared.succeeded is True
        assert ns_cleared.result_repr == "False"
        assert session.telemetry().store_generation == gen_before

        # Store reset (via timeout interruption) recreates the Store (clearing Python variables)
        # and automatically restores previously linked bundles on the fresh Store; calling
        # link_bundle again is idempotent and NumPy works immediately.
        session.eval_cell("after_soft_marker = 99")
        orig_timeout = session.turn_timeout_ms
        session.set_turn_timeout_ms(80)
        try:
            timed_out = session.eval_cell("while True:\n    pass\n")
        finally:
            session.set_turn_timeout_ms(orig_timeout)
        assert timed_out.succeeded is False
        assert timed_out.interpreter_reset is True
        assert session.telemetry().store_generation == gen_before + 1
        assert session.linked_bundles() == ("blas_lapack", "numpy")

        relinked = session.link_bundle("numpy")
        assert relinked["newly_linked"] == []
        assert relinked["all_linked"] == ["blas_lapack", "numpy"]
        assert session.linked_bundles() == ("blas_lapack", "numpy")
        after_relink = session.eval_cell(
            "assert 'after_soft_marker' not in globals()\n"
            "import numpy as np\n"
            "A = np.eye(3, dtype=np.float64) * 2.5\n"
            "B = np.ones((3, 3), dtype=np.float64)\n"
            "(int(np.arange(10).sum()), float((A @ B).sum()))\n"
        )
        assert after_relink.succeeded is True, f"relink eval failed: {after_relink}"
        assert after_relink.result_repr == "(45, 22.5)"

        # Explicit eviction clears all three views. Automatic recovery above
        # preserves committed host links, even though the namespace was lost.
        session.reset_state(hard=True)
        assert session.linked_bundles() == ()
        assert not session.list_bundles()[1]
        assert not session.telemetry().loaded_bundles
        assert session.link_bundle("numpy")["newly_linked"] == ["blas_lapack", "numpy"]
        assert session.eval_cell("import numpy as np; int(np.arange(10).sum())").result_repr == "45"


@pytest.mark.live_wasm
def test_offline_scientific_archive_simd128_variant_independently(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline_scientific_stage: dict[str, Path],
    simd128_optin_pool: Any,
) -> None:
    native = load_native_module()
    assert native is not None
    monkeypatch.chdir(tmp_path)

    with SandboxWarmSession(
        session_id="d2-offline-simd128",
        patchfs_root=tmp_path / "pfs-simd128",
        dynamic=True,
        durability="ephemeral",
        cpython_wasm_path=offline_scientific_stage["dyn_wasm"],
        stdlib_zip_path=offline_scientific_stage["stdlib_zip"],
        dylink_manifest_path=offline_scientific_stage["manifest"],
        allow_scientific_v128=True,
        warm_pool=simd128_optin_pool,
        native_module=native,
    ) as session:
        rec = session.link_bundle("numpy:simd128")
        assert rec["variant"] == "simd128"
        assert rec["newly_linked"] == ["blas_lapack", "numpy"]
        assert "simd128" in rec["isa_extensions"]

        # Repeated link is idempotent.
        rec2 = session.link_bundle("numpy:simd128")
        assert rec2["newly_linked"] == []

        calc = session.eval_cell(
            "import numpy as np\n"
            "assert np.__version__ == '2.6.0rc1'\n"
            "A = np.array([[2.0, 1.0], [0.5, 3.0]], dtype=np.float64)\n"
            "B = np.array([[1.0, 4.0], [2.0, -1.0]], dtype=np.float64)\n"
            "C = A @ B\n"
            "expected = np.array([[4.0, 7.0], [6.5, -1.0]], dtype=np.float64)\n"
            "assert float(np.max(np.abs(C - expected))) < 1e-12\n"
            "(np.__version__, int(np.arange(10).sum()), float(C[0, 1]))\n"
        )
        assert calc.succeeded is True, f"simd128 numpy eval failed: {calc}"
        assert calc.result_repr == "('2.6.0rc1', 45, 7.0)"

        # Store reset (via timeout interruption) recreates the Store (clearing Python variables)
        # and restores previously linked SIMD128 bundles cleanly.
        session.eval_cell("simd_marker = 7")
        gen_before = session.telemetry().store_generation
        orig_timeout = session.turn_timeout_ms
        session.set_turn_timeout_ms(80)
        try:
            timed_out = session.eval_cell("while True:\n    pass\n")
        finally:
            session.set_turn_timeout_ms(orig_timeout)
        assert timed_out.succeeded is False
        assert timed_out.interpreter_reset is True
        assert session.telemetry().store_generation == gen_before + 1
        assert session.linked_bundles() == ("blas_lapack", "numpy")
        relinked = session.link_bundle("numpy:simd128")
        assert relinked["variant"] == "simd128"
        assert relinked["newly_linked"] == []
        assert relinked["all_linked"] == ["blas_lapack", "numpy"]
        after_relink = session.eval_cell(
            "assert 'simd_marker' not in globals()\n"
            "import numpy as np\n"
            "A = np.array([[1.0, 2.0], [3.0, 4.0]], dtype=np.float64)\n"
            "(int(np.arange(10).sum()), float((A @ A)[1, 1]))\n"
        )
        assert after_relink.succeeded is True
        assert after_relink.result_repr == "(45, 22.0)"


@pytest.mark.live_wasm
def test_offline_scientific_archive_rejects_tampered_wasm_and_site_zip(
    tmp_path: Path,
    offline_scientific_stage: dict[str, Path],
    strict_scalar_pool: Any,
) -> None:
    native = load_native_module()
    assert native is not None

    # 1. Tampered BLAS side module must be rejected with SHA-256 mismatch before link.
    bad_wasm_dir = tmp_path / "tampered-wasm"
    shutil.copytree(offline_scientific_stage["installed_dir"], bad_wasm_dir)
    blas_blob = bad_wasm_dir / "blobs" / "libparru_blas_lapack_scalar.wasm"
    raw = bytearray(blas_blob.read_bytes())
    raw[-1] ^= 0xFF
    blas_blob.write_bytes(bytes(raw))

    with SandboxWarmSession(
        session_id="d2-bad-blas",
        patchfs_root=tmp_path / "pfs-bad-blas",
        dynamic=True,
        durability="ephemeral",
        cpython_wasm_path=offline_scientific_stage["dyn_wasm"],
        stdlib_zip_path=offline_scientific_stage["stdlib_zip"],
        dylink_manifest_path=bad_wasm_dir / "dylink-scientific-bundles.json",
        allow_scientific_v128=False,
        warm_pool=strict_scalar_pool,
        native_module=native,
    ) as session:
        with pytest.raises(WarmSessionProtocolError, match=r"SHA-256 mismatch.*blas_lapack"):
            session.link_bundle("numpy")
        assert session.linked_bundles() == ()

    # 2. Tampered NumPy site_zip must be rejected with SHA-256 mismatch without exposing numpy.
    bad_zip_dir = tmp_path / "tampered-zip"
    shutil.copytree(offline_scientific_stage["installed_dir"], bad_zip_dir)
    site_blob = bad_zip_dir / "blobs" / "parru-numpy-site.zip"
    zraw = bytearray(site_blob.read_bytes())
    zraw[-1] ^= 0xFF
    site_blob.write_bytes(bytes(zraw))

    with SandboxWarmSession(
        session_id="d2-bad-zip",
        patchfs_root=tmp_path / "pfs-bad-zip",
        dynamic=True,
        durability="ephemeral",
        cpython_wasm_path=offline_scientific_stage["dyn_wasm"],
        stdlib_zip_path=offline_scientific_stage["stdlib_zip"],
        dylink_manifest_path=bad_zip_dir / "dylink-scientific-bundles.json",
        allow_scientific_v128=False,
        warm_pool=strict_scalar_pool,
        native_module=native,
    ) as session:
        with pytest.raises(WarmSessionProtocolError, match=r"SHA-256 mismatch.*site zip"):
            session.link_bundle("numpy")
        probe = session.eval_cell(
            "try:\n"
            "    import numpy\n"
            "    res = 'LEAKED'\n"
            "except ModuleNotFoundError:\n"
            "    res = 'REJECTED_OK'\n"
            "res\n"
        )
        assert probe.succeeded is True
        assert probe.result_repr == "'REJECTED_OK'"
