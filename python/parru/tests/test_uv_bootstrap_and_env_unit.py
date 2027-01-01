"""Comprehensive, fast, hermetic unit tests for `parru.uv_bootstrap` and `parru.uv_env`."""

import base64
import hashlib
import importlib.util
import io
import json
import stat
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from parru.uv_bootstrap import (
    _DET_ZIP_DATE,
    InstalledDistribution,
    UniversalResolutionPlan,
    VerifiedWheelMember,
    WheelBootstrapError,
    _fetch_verified_wheel,
    _normalize_package_specs,
    _parse_req_name_and_extras,
    _select_pure_wheel_entry,
    _unpack_verified_wheels,
    _verify_target_dir,
    build_verified_site_zip,
    default_wheel_cache_dir,
    evaluate_pep508_marker,
    has_executable_magic,
    install_packages_into_guest,
    is_inert_distlib_launcher,
    normalize_pep503,
    resolve_and_verify_packages,
    resolve_universal_pylock,
    validate_member_path,
    verify_wheel_bytes,
    verify_wheel_file,
)
from parru.uv_env import (
    ArtifactRegistry,
    CdnMirror,
    RuntimePackageSupply,
    SuppliedPackage,
    UvVenvConfig,
    _build_guest_env_activation_code,
    _extract_req_name,
    _materialize_subset_manifest,
    _pack_site_dir_per_dist,
    _resolve_bundle_closure,
    _split_supply_specs,
    activate_env_in_guest,
    configure_uv_venv,
    inspect_uv_venv,
    normalize_bundle_name,
    normalize_package_name,
    parse_parru_toml,
    parse_pep723_script,
    parse_pyproject_toml,
    parse_uv_lock,
    plan_env_subset,
    plan_runtime_supply,
)


def _b64_sha256(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _build_wheel_bytes(
    name: str,
    version: str,
    files: dict[str, bytes],
    *,
    requires_dist: tuple[str, ...] = (),
    include_record: bool = True,
    tamper_record: dict[str, str] | None = None,
    omit_from_record: set[str] | None = None,
    symlink_entries: tuple[tuple[str, str], ...] = (),
    top_level: tuple[str, ...] | None = None,
) -> bytes:
    """Create a synthetic PEP 427 wheel in memory with configurable faults for testing."""
    dist_info = f"{name}-{version}.dist-info"
    all_files = dict(files)
    meta_lines = [
        "Metadata-Version: 2.3",
        f"Name: {name}",
        f"Version: {version}",
        *(f"Requires-Dist: {req}" for req in requires_dist),
        "",
        f"Synthetic test package {name}",
        "",
    ]
    all_files.setdefault(f"{dist_info}/METADATA", "\n".join(meta_lines).encode("utf-8"))
    all_files.setdefault(
        f"{dist_info}/WHEEL",
        b"Wheel-Version: 1.0\nGenerator: parru-unit\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    )
    if top_level is not None:
        all_files[f"{dist_info}/top_level.txt"] = ("\n".join(top_level) + "\n").encode("utf-8")

    omitted = omit_from_record or set()
    tampered = tamper_record or {}
    buf = io.BytesIO()
    record_rows: list[str] = []
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for rel in sorted(all_files):
            payload = all_files[rel]
            zf.writestr(rel, payload)
            if rel not in omitted:
                digest = tampered.get(rel, _b64_sha256(payload))
                record_rows.append(f"{rel},sha256={digest},{len(payload)}")
        for link_name, link_target in symlink_entries:
            info = zipfile.ZipInfo(link_name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, link_target.encode("utf-8"))
        if include_record:
            rec_path = f"{dist_info}/RECORD"
            record_rows.append(f"{rec_path},,")
            zf.writestr(rec_path, ("\n".join(record_rows) + "\n").encode("utf-8"))
    return buf.getvalue()


def _write_wheel_file(
    dest_dir: Path,
    name: str,
    version: str,
    modules: dict[str, str],
    *,
    requires_dist: tuple[str, ...] = (),
) -> Path:
    top_levels = tuple(
        sorted({p.split("/", 1)[0].removesuffix(".py") for p in modules if not p.startswith("_")})
    )
    raw = _build_wheel_bytes(
        name,
        version,
        {k: v.encode("utf-8") for k, v in modules.items()},
        requires_dist=requires_dist,
        top_level=top_levels or None,
    )
    whl = dest_dir / f"{name}-{version}-py3-none-any.whl"
    whl.write_bytes(raw)
    return whl


# ---------------------------------------------------------------------------
# parru.uv_bootstrap unit tests
# ---------------------------------------------------------------------------


def test_pep503_and_req_spec_parsing() -> None:
    assert normalize_pep503("  My__Pkg.Name--v2 ") == "my-pkg-name-v2"
    assert normalize_pep503("JustHTML") == "justhtml"
    assert _parse_req_name_and_extras("Requests[Security, socks_v5]>=2.30") == (
        "requests",
        frozenset({"security", "socks-v5"}),
    )
    assert _parse_req_name_and_extras("alpha") == ("alpha", frozenset())
    assert _parse_req_name_and_extras("  !!!invalid") == ("", frozenset())


def test_pep508_marker_evaluator_operators_precedence_and_errors() -> None:
    assert evaluate_pep508_marker("") is True
    assert evaluate_pep508_marker("   ") is True
    assert evaluate_pep508_marker("sys_platform == 'parru-wasm64'") is True
    assert evaluate_pep508_marker("sys_platform != 'emscripten' and os_name == 'posix'") is True
    assert evaluate_pep508_marker("platform_machine == 'wasm64' and python_version >= '3.15'")
    assert evaluate_pep508_marker("python_full_version === '3.15.3'") is True
    assert evaluate_pep508_marker("python_full_version ~= '3.15.0'") is True
    assert evaluate_pep508_marker("python_full_version ~= '3.14.0'") is False
    assert evaluate_pep508_marker("python_version < '3.15'") is False
    assert evaluate_pep508_marker("python_version <= '3.15'") is True
    assert evaluate_pep508_marker("python_version > '3.14'") is True
    assert evaluate_pep508_marker("'wasm64' in sys_platform") is True
    assert evaluate_pep508_marker("'win32' not in sys_platform") is True

    # Precedence: `and` binds tighter than `or`, overridden by parens.
    assert (
        evaluate_pep508_marker(
            "sys_platform == 'parru-wasm64' or os_name == 'nt' and python_version == '2.7'"
        )
        is True
    )
    assert (
        evaluate_pep508_marker(
            "(sys_platform == 'parru-wasm64' or os_name == 'nt') and python_version == '2.7'"
        )
        is False
    )

    # Extra normalization matches PEP 503.
    assert evaluate_pep508_marker("extra == 'dev_tools'", extra="DEV.tools") is True
    assert evaluate_pep508_marker("extra == 'dev-tools'", extra="other") is False

    # Custom environment override.
    assert (
        evaluate_pep508_marker("sys_platform == 'custom-os'", env={"sys_platform": "custom-os"})
        is True
    )

    # Fail closed on malformed marker expressions.
    for bad in (
        "sys_platform ==",
        "sys_platform 'linux'",
        "(sys_platform == 'parru-wasm64'",
        "sys_platform == 'parru-wasm64' trailing",
        "sys_platform @ 'parru-wasm64'",
        "== 'a'",
    ):
        with pytest.raises(WheelBootstrapError):
            evaluate_pep508_marker(bad)


def test_executable_magic_and_member_path_validation() -> None:
    assert has_executable_magic(b"\x7fELF\x02\x01\x01\x00") is True
    assert has_executable_magic(b"\x00asm\x01\x00\x00\x00") is True
    assert has_executable_magic(b"MZ" + b"\x00" * 62) is True
    assert has_executable_magic(b"MZ" + b"\x00" * 10) is False
    for macho in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ):
        assert has_executable_magic(macho + b"\x00\x00") is True
    assert has_executable_magic(b"plain binary lookup table data") is False

    assert validate_member_path("pkg/mod.py") == "pkg/mod.py"
    for bad_path in (
        "",
        "/abs/path.py",
        "win\\path.py",
        "nul\x00byte.py",
        "../escape.py",
        "a/../b.py",
        "a/./b.py",
        "a//b.py",
        "pkg/ext.so",
        "pkg/libfoo.so.1.2",
        "pkg/ext.pyd",
        "pkg/lib.dylib",
        "pkg/lib.dll",
        "pkg/evil.exe",
    ):
        with pytest.raises(WheelBootstrapError):
            validate_member_path(bad_path)

    launcher = "pip/_vendor/distlib/w64.exe"
    assert is_inert_distlib_launcher(launcher) is True
    assert is_inert_distlib_launcher("pkg/w64.exe") is False
    with pytest.raises(WheelBootstrapError, match="native binary forbidden"):
        validate_member_path(launcher, allow_inert_distlib_launcher=False)
    assert validate_member_path(launcher, allow_inert_distlib_launcher=True) == launcher
    with pytest.raises(WheelBootstrapError, match="native binary forbidden"):
        validate_member_path("pkg/w64.exe", allow_inert_distlib_launcher=True)


def test_verify_wheel_bytes_security_and_record_integrity(tmp_path: Path) -> None:
    # Valid wheel with benign .bin data + unhashed INSTALLER metadata.
    good_bytes = _build_wheel_bytes(
        "goodpkg",
        "1.0.0",
        {
            "goodpkg/__init__.py": b"X = 1\n",
            "goodpkg/table.bin": b"LOOKUP_TABLE_DATA",
            "goodpkg-1.0.0.dist-info/INSTALLER": b"uv\n",
        },
        omit_from_record={"goodpkg-1.0.0.dist-info/INSTALLER"},
    )
    members = verify_wheel_bytes(good_bytes)
    by_rel = {m.member_path: m for m in members}
    assert "goodpkg/__init__.py" in by_rel
    assert by_rel["goodpkg/__init__.py"].patchfs_path == "/lib/site-packages/goodpkg/__init__.py"
    assert by_rel["goodpkg/__init__.py"].sha256_hex == hashlib.sha256(b"X = 1\n").hexdigest()
    assert "goodpkg/table.bin" in by_rel

    whl_file = tmp_path / "goodpkg-1.0.0-py3-none-any.whl"
    whl_file.write_bytes(good_bytes)
    assert verify_wheel_file(whl_file) == members

    # Missing RECORD fails closed.
    no_rec = _build_wheel_bytes("norec", "1.0.0", {"norec.py": b"A = 1\n"}, include_record=False)
    with pytest.raises(WheelBootstrapError, match="missing \\*\\.dist-info/RECORD"):
        verify_wheel_bytes(no_rec)

    # Tampered RECORD digest fails closed.
    tampered = _build_wheel_bytes(
        "tamp",
        "1.0.0",
        {"tamp.py": b"A = 1\n"},
        tamper_record={"tamp.py": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
    )
    with pytest.raises(WheelBootstrapError, match="SHA-256 mismatch"):
        verify_wheel_bytes(tampered)

    # Unlisted payload file fails closed.
    unlisted = _build_wheel_bytes(
        "unlisted",
        "1.0.0",
        {"unlisted.py": b"A = 1\n", "sneaky.py": b"B = 2\n"},
        omit_from_record={"sneaky.py"},
    )
    with pytest.raises(WheelBootstrapError, match="missing from RECORD"):
        verify_wheel_bytes(unlisted)

    # Symlink member fails closed.
    sym = _build_wheel_bytes(
        "sympkg",
        "1.0.0",
        {"sympkg.py": b"A = 1\n"},
        symlink_entries=(("sympkg_link.py", "/etc/passwd"),),
    )
    with pytest.raises(WheelBootstrapError, match="symlink forbidden"):
        verify_wheel_bytes(sym)

    # Disguised executable ELF inside .bin fails closed.
    elf_bin = _build_wheel_bytes(
        "elfbin",
        "1.0.0",
        {"elfbin/payload.bin": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32},
    )
    with pytest.raises(WheelBootstrapError, match="disguised as \\.bin"):
        verify_wheel_bytes(elf_bin)

    # Inert Windows launcher rejected unless strip_inert_distlib_launchers=True.
    launcher_path = "pip/_vendor/distlib/w64.exe"
    with_launcher = _build_wheel_bytes(
        "pipstub",
        "1.0.0",
        {"pipstub.py": b"OK = True\n", launcher_path: b"MZ" + b"\x00" * 64},
    )
    with pytest.raises(WheelBootstrapError, match="native binary forbidden"):
        verify_wheel_bytes(with_launcher, strip_inert_distlib_launchers=False)
    stripped = verify_wheel_bytes(with_launcher, strip_inert_distlib_launchers=True)
    assert all(m.member_path != launcher_path for m in stripped)
    assert any(m.member_path == "pipstub.py" for m in stripped)


def test_normalize_specs_and_default_wheel_cache_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _normalize_package_specs("  alpha>=1.0 ") == ("alpha>=1.0",)
    assert _normalize_package_specs(["alpha", " beta==2.0 "]) == ("alpha", "beta==2.0")

    for bad_specs in ([], [""], ["   "], ["--index-url=https://evil"], ["pkg\x00name"], ["a\nb"]):
        with pytest.raises(WheelBootstrapError):
            _normalize_package_specs(bad_specs)

    custom = tmp_path / "custom-wheels"
    monkeypatch.setenv("PARRU_WHEEL_CACHE", str(custom))
    assert default_wheel_cache_dir() == custom

    monkeypatch.setenv("PARRU_WHEEL_CACHE", "")
    xdg = tmp_path / "xdg-cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    assert default_wheel_cache_dir() == xdg / "parru" / "wheels"

    monkeypatch.delenv("PARRU_WHEEL_CACHE", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", "")
    assert default_wheel_cache_dir() == Path.home() / ".cache" / "parru" / "wheels"


def test_select_pure_wheel_and_offline_cache_fallback(tmp_path: Path) -> None:
    # Platform wheels ignored; file:// preferred over https://; py3-none-any preferred.
    assert (
        _select_pure_wheel_entry([{"url": "https://example.com/pkg-1.0-cp315-manylinux.whl"}])
        is None
    )
    chosen = _select_pure_wheel_entry(
        [
            {"url": "https://example.com/pkg-1.0-py2.py3-none-any.whl"},
            {"url": "https://example.com/pkg-1.0-py3-none-any.whl"},
            {"url": "file:///tmp/pkg-1.0-py2.py3-none-any.whl"},
        ]
    )
    assert chosen is not None
    assert str(chosen["url"]).startswith("file://")

    # Local path verification & tamper rejection.
    whl = _write_wheel_file(tmp_path, "demo", "1.0.0", {"demo.py": "V = 1\n"})
    sha = hashlib.sha256(whl.read_bytes()).hexdigest()
    cache_dir = tmp_path / "wheel-cache"
    assert (
        _fetch_verified_wheel(
            {"path": str(whl), "hashes": {"sha256": sha}},
            cache_dir=cache_dir,
            offline=True,
        )
        == whl
    )
    with pytest.raises(WheelBootstrapError, match="SHA-256 mismatch"):
        _fetch_verified_wheel(
            {"path": str(whl), "hashes": {"sha256": "0" * 64}},
            cache_dir=cache_dir,
            offline=True,
        )
    with pytest.raises(WheelBootstrapError, match="local wheel path missing"):
        _fetch_verified_wheel(
            {"path": str(tmp_path / "missing.whl")},
            cache_dir=cache_dir,
            offline=True,
        )

    # file:// URL verification & tamper rejection.
    assert (
        _fetch_verified_wheel(
            {"url": whl.as_uri(), "hashes": {"sha256": sha}},
            cache_dir=cache_dir,
            offline=True,
        )
        == whl
    )
    with pytest.raises(WheelBootstrapError, match="SHA-256 mismatch"):
        _fetch_verified_wheel(
            {"url": whl.as_uri(), "hashes": {"sha256": "f" * 64}},
            cache_dir=cache_dir,
            offline=True,
        )

    # Plaintext http:// and non-pure https:// fail closed.
    with pytest.raises(WheelBootstrapError, match="unsupported wheel URL scheme"):
        _fetch_verified_wheel(
            {"url": "http://example.com/demo-1.0.0-py3-none-any.whl"},
            cache_dir=cache_dir,
            offline=True,
        )
    with pytest.raises(WheelBootstrapError, match="non-pure wheel URL"):
        _fetch_verified_wheel(
            {"url": "https://example.com/demo-1.0.0-cp315-linux_x86_64.whl"},
            cache_dir=cache_dir,
            offline=True,
        )

    # Offline cache fallback: miss fails closed, valid cache entry hits, corrupted entry misses.
    https_entry = {
        "url": "https://files.pythonhosted.org/packages/demo-1.0.0-py3-none-any.whl",
        "hashes": {"sha256": sha},
    }
    with pytest.raises(WheelBootstrapError, match="offline mode"):
        _fetch_verified_wheel(https_entry, cache_dir=cache_dir, offline=True)

    cached_path = cache_dir / f"{sha[:16]}_demo-1.0.0-py3-none-any.whl"
    cached_path.write_bytes(whl.read_bytes())
    assert _fetch_verified_wheel(https_entry, cache_dir=cache_dir, offline=True) == cached_path

    # Corrupt cached wheel => rejected in offline mode.
    cached_path.write_bytes(b"corrupted wheel bytes")
    with pytest.raises(WheelBootstrapError, match="offline mode"):
        _fetch_verified_wheel(https_entry, cache_dir=cache_dir, offline=True)


def test_build_verified_site_zip_determinism_and_pyc() -> None:
    good_py = b"def add(a, b):\n    return a + b\n"
    bad_syntax_py = b"def broken(:\n"
    members = [
        VerifiedWheelMember(
            member_path="pkg/mod.py",
            patchfs_path="/lib/site-packages/pkg/mod.py",
            sha256_hex=hashlib.sha256(good_py).hexdigest(),
            data=good_py,
        ),
        VerifiedWheelMember(
            member_path="pkg/bad_syntax.py",
            patchfs_path="/lib/site-packages/pkg/bad_syntax.py",
            sha256_hex=hashlib.sha256(bad_syntax_py).hexdigest(),
            data=bad_syntax_py,
        ),
    ]
    z1, sha1 = build_verified_site_zip(members, precompile_pyc=True)
    z2, sha2 = build_verified_site_zip(list(reversed(members)), precompile_pyc=True)
    assert z1 == z2
    assert sha1 == sha2

    with zipfile.ZipFile(io.BytesIO(z1), "r") as zf:
        names = set(zf.namelist())
        assert "pkg/mod.py" in names
        assert "pkg/bad_syntax.py" in names
        assert "pkg/bad_syntax.pyc" not in names
        if sys.version_info[:2] == (3, 15):
            assert "pkg/mod.pyc" in names
            assert zf.read("pkg/mod.pyc").startswith(importlib.util.MAGIC_NUMBER)
        for info in zf.infolist():
            assert info.date_time == _DET_ZIP_DATE

    z_nopyc, _ = build_verified_site_zip(members, precompile_pyc=False)
    with zipfile.ZipFile(io.BytesIO(z_nopyc), "r") as zf:
        assert "pkg/mod.pyc" not in zf.namelist()


def test_verify_target_dir_and_unpack_filtering(tmp_path: Path) -> None:
    whl_a = _write_wheel_file(tmp_path, "pkga", "1.0.0", {"pkga.py": "A = 1\n"})
    whl_b = _write_wheel_file(tmp_path, "pkgb", "2.0.0", {"pkgb.py": "B = 2\n"})

    members, dists = _unpack_verified_wheels(
        [("pkga", "1.0.0", whl_a), ("pkgb", "2.0.0", whl_b)],
        allow=frozenset({"pkga", "pkgb"}),
        exclude=frozenset({"pkgb"}),
    )
    assert [d.name for d in dists] == ["pkga"]
    assert all("pkgb" not in m.member_path for m in members)

    # Empty dir fails closed.
    empty_dir = tmp_path / "empty-site"
    empty_dir.mkdir()
    with pytest.raises(WheelBootstrapError, match="zero \\*\\.dist-info/RECORD"):
        _verify_target_dir(empty_dir)

    # Valid unpacked target dir with .lock and __pycache__ skipped.
    site_dir = tmp_path / "site"
    site_dir.mkdir()
    with zipfile.ZipFile(whl_a, "r") as zf:
        zf.extractall(site_dir)
    (site_dir / ".lock").write_bytes(b"")
    (site_dir / "__pycache__").mkdir()
    (site_dir / "__pycache__" / "pkga.cpython-315.pyc").write_bytes(b"pyc")
    verified, verified_dists = _verify_target_dir(site_dir)
    assert [d.name for d in verified_dists] == ["pkga"]
    assert any(m.member_path == "pkga.py" for m in verified)

    # Unlisted extra file fails closed.
    (site_dir / "rogue.py").write_text("EVIL = 1\n", encoding="utf-8")
    with pytest.raises(WheelBootstrapError, match="unlisted file"):
        _verify_target_dir(site_dir)
    (site_dir / "rogue.py").unlink()

    # Tampered file fails SHA-256 check.
    (site_dir / "pkga.py").write_text("A = 999\n", encoding="utf-8")
    with pytest.raises(WheelBootstrapError, match="SHA-256 mismatch"):
        _verify_target_dir(site_dir)


def test_install_packages_into_guest_zip_directory_and_native_delegation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    whl_dir = tmp_path / "wheels"
    whl_dir.mkdir()
    _write_wheel_file(whl_dir, "tinybase", "0.1.0", {"tinybase.py": "BASE = 7\n"})
    _write_wheel_file(
        whl_dir,
        "tinyapp",
        "1.2.3",
        {"tinyapp.py": "import tinybase\nVAL = tinybase.BASE + 1\n"},
        requires_dist=("tinybase>=0.1.0",),
    )

    # End-to-end offline uv universal resolution + zip layout.
    written_zip: dict[str, bytes] = {}
    evals_zip: list[str] = []
    res_zip = install_packages_into_guest(
        lambda p, b: written_zip.__setitem__(p, b),
        evals_zip.append,
        "tinyapp",
        layout="zip",
        find_links=(whl_dir,),
        offline=True,
        cache_dir=tmp_path / "cache",
    )
    assert res_zip.layout == "zip"
    assert res_zip.bundle_zip_path is not None
    assert res_zip.bundle_zip_path in written_zip
    assert {d.name for d in res_zip.distributions} == {"tinyapp", "tinybase"}
    assert any("sys.path.insert" in code for code in evals_zip)

    # Directory layout using batch write_files.
    batches: list[list[tuple[str, bytes]]] = []
    evals_dir: list[str] = []
    res_dir = install_packages_into_guest(
        lambda _p, _b: None,
        evals_dir.append,
        ["tinyapp"],
        layout="directory",
        write_files=lambda entries: batches.append(list(entries)),
        find_links=(whl_dir,),
        offline=True,
        cache_dir=tmp_path / "cache",
    )
    assert res_dir.layout == "directory"
    assert res_dir.bundle_zip_path is None
    assert len(batches) == 1
    assert any(p.endswith("/tinyapp.py") for p, _ in batches[0])
    assert any("invalidate_caches" in code for code in evals_dir)

    # resolve_and_verify_packages works hermetically offline too.
    verified_members, verified_dists = resolve_and_verify_packages(
        ["tinyapp"],
        find_links=(whl_dir,),
        offline=True,
        cache_dir=tmp_path / "cache",
    )
    assert {d.name for d in verified_dists} == {"tinyapp", "tinybase"}
    assert any(m.member_path == "tinyapp.py" for m in verified_members)

    # Native bundle delegation & fail-closed missing binary packages.
    fake_plan = UniversalResolutionPlan(
        pure_wheels=(),
        native_packages=(("numpy", "2.6.0"),),
        missing_binary_packages=(),
    )
    monkeypatch.setattr("parru.uv_bootstrap.resolve_universal_pylock", lambda *a, **kw: fake_plan)
    with pytest.raises(WheelBootstrapError, match="require dynamic Wasm64 dylink\\.0 linking"):
        install_packages_into_guest(lambda _p, _b: None, lambda _c: None, ["numpy"])

    linked_calls: list[str] = []
    res_native = install_packages_into_guest(
        lambda _p, _b: None,
        lambda _c: None,
        ["numpy"],
        link_native=lambda pkg: (
            linked_calls.append(pkg) or {"variant": "scalar", "extensions_registered": 3}
        ),
    )
    assert linked_calls == ["numpy"]
    assert res_native.distributions == (
        InstalledDistribution(name="numpy", version="dylink-scalar", file_count=3),
    )
    assert res_native.total_bytes == 0

    missing_plan = UniversalResolutionPlan(
        pure_wheels=(),
        native_packages=(),
        missing_binary_packages=(("mystery-c-ext", "0.9.0"),),
    )
    monkeypatch.setattr(
        "parru.uv_bootstrap.resolve_universal_pylock", lambda *a, **kw: missing_plan
    )
    with pytest.raises(WheelBootstrapError, match="mystery-c-ext==0\\.9\\.0"):
        install_packages_into_guest(lambda _p, _b: None, lambda _c: None, ["mystery-c-ext"])


def test_resolve_universal_pylock_polars_rt64_supersedes_rt32(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake_lock = (
        '[[packages]]\nname = "polars-runtime-32"\nversion = "2.2.0"\nwheels = []\n\n'
        '[[packages]]\nname = "polars-runtime-64"\nversion = "2.2.0"\nwheels = []\n'
    )
    fake_lock_rt32_only = (
        '[[packages]]\nname = "polars-runtime-32"\nversion = "2.2.0"\nwheels = []\n'
    )

    def _fake_run(
        cmd: list[str], *, input: str, **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        stdout = (
            fake_lock if ("rt64" in input or "polars-runtime-64" in input) else fake_lock_rt32_only
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    native = frozenset({"polars-runtime-32", "polars-runtime-64"})

    plan_rt64 = resolve_universal_pylock(
        ["polars[rt64]"],
        uv_binary="/usr/bin/uv",
        native_available=native,
        cache_dir=tmp_path,
    )
    assert plan_rt64.native_packages == (("polars-runtime-64", "2.2.0"),)
    assert plan_rt64.missing_binary_packages == ()

    plan_rt32 = resolve_universal_pylock(
        ["polars"],
        uv_binary="/usr/bin/uv",
        native_available=native,
        cache_dir=tmp_path,
    )
    assert plan_rt32.native_packages == (("polars-runtime-32", "2.2.0"),)

    plan_both = resolve_universal_pylock(
        ["polars-runtime-32", "polars-runtime-64"],
        uv_binary="/usr/bin/uv",
        native_available=native,
        cache_dir=tmp_path,
    )
    assert plan_both.native_packages == (
        ("polars-runtime-32", "2.2.0"),
        ("polars-runtime-64", "2.2.0"),
    )


# ---------------------------------------------------------------------------
# parru.uv_env unit tests
# ---------------------------------------------------------------------------


def test_uv_env_normalization_bundle_closure_and_cdn_mirrors(tmp_path: Path) -> None:
    assert normalize_package_name("My_Pkg.Name") == "my-pkg-name"
    assert normalize_bundle_name("blas-lapack:simd128") == "blas_lapack"
    assert normalize_bundle_name("scipy+v128") == "scipy"
    assert _extract_req_name("  Alpha_One>=1.2 ; python_version >= '3.15'") == "alpha-one"
    assert _extract_req_name("   ---bad") is None

    assert _resolve_bundle_closure(["openblas"]) == ("blas_lapack",)
    assert _resolve_bundle_closure(["numpy"]) == ("blas_lapack", "numpy")
    assert _resolve_bundle_closure(["scipy"]) == ("blas_lapack", "numpy", "scipy")
    assert _resolve_bundle_closure(["", "  "]) == ()

    specs = ["alpha>=1.0", "numpy", "openblas", "  ", "scipy==2.0"]
    backed_manifest = tmp_path / "dylink-scientific-bundles.json"
    backed_manifest.write_text(
        json.dumps(
            {
                "variants": {
                    "scalar": {
                        "blas_lapack": {"wasm_path": "a.wasm"},
                        "numpy": {"wasm_path": "b.wasm"},
                        "scipy": {"wasm_path": "c.wasm"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    pure_manifest, bundles_manifest = _split_supply_specs(specs, manifest_path=backed_manifest)
    assert pure_manifest == ["alpha>=1.0"]
    assert bundles_manifest == ["numpy", "blas_lapack", "scipy"]

    pure_avail, bundles_avail = _split_supply_specs(
        specs,
        available_bundles=frozenset({"blas_lapack", "numpy", "scipy"}),
    )
    assert pure_avail == ["alpha>=1.0"]
    assert bundles_avail == ["numpy", "blas_lapack", "scipy"]

    # Explicit empty available_bundles takes precedence over a populated manifest.
    pure_empty, bundles_empty = _split_supply_specs(
        specs,
        manifest_path=backed_manifest,
        available_bundles=frozenset(),
    )
    assert pure_empty == ["alpha>=1.0", "numpy", "openblas", "scipy==2.0"]
    assert bundles_empty == []

    # Missing manifest yields zero native bundles (all specs stay pure).
    pure_missing, bundles_missing = _split_supply_specs(
        specs,
        manifest_path=tmp_path / "missing-dylink-manifest.json",
    )
    assert pure_missing == ["alpha>=1.0", "numpy", "openblas", "scipy==2.0"]
    assert bundles_missing == []

    assert (
        CdnMirror.cloudflare_r2("https://cdn.example.com/", release="v0.0.2/").to_spec()
        == "r2:https://cdn.example.com/v0.0.2"
    )
    assert CdnMirror.cloudflare_r2("https://cdn.example.com/").to_spec() == (
        "r2:https://cdn.example.com"
    )
    assert (
        CdnMirror.http("https://mirror.example.com/", release="rel1").to_spec()
        == "https://mirror.example.com/rel1"
    )
    assert (
        CdnMirror.github_releases("example", "parru", "v0.0.2").to_spec()
        == "github:example/parru@v0.0.2"
    )
    local_mirror = CdnMirror.local(tmp_path)
    assert local_mirror.kind == "local"
    assert local_mirror.to_spec() == f"file://{tmp_path.resolve()}"


def _native_error_cls() -> type[Exception]:
    from parru.session import load_native_module

    mod = load_native_module()
    assert mod is not None
    raw = mod.ParruNativeError
    assert isinstance(raw, type)
    assert issubclass(raw, Exception)
    return raw


@pytest.mark.requires_native
def test_toml_pyproject_uv_lock_and_pep723_parsing(tmp_path: Path) -> None:
    toml_path = tmp_path / "parru.toml"
    toml_path.write_text(
        """
schema = "parru.env.v1"

[runtime]
variant = "scalar"
allow-scientific-v128 = false

[supply]
packages = ["alpha", "beta"]
bundles = ["numpy"]
exclude = ["gamma"]
offline = true

[envs.base]
packages = ["alpha>=1.0"]

[envs.child]
extends = "base"
bundles = ["numpy"]
env-vars = { MODE = "calc" }
""",
        encoding="utf-8",
    )
    parsed_parru = parse_parru_toml(toml_path)
    assert parsed_parru["runtime"]["variant"] == "scalar"
    assert "base" in parsed_parru["envs"]
    assert "child" in parsed_parru["envs"]

    pp_path = tmp_path / "pyproject.toml"
    pp_path.write_text(
        """
[project]
name = "unit-demo"
version = "0.2.0"
requires-python = ">=3.15.3"
dependencies = ["alpha>=1.0"]

[tool.parru.runtime]
variant = "scalar"

[tool.parru.supply]
packages = ["alpha"]
bundles = ["numpy"]
""",
        encoding="utf-8",
    )
    parsed_pp = parse_pyproject_toml(pp_path)
    assert parsed_pp["name"] == "unit-demo"
    assert parsed_pp["dependencies"] == ["alpha>=1.0"]

    lock_path = tmp_path / "uv.lock"
    lock_path.write_text(
        """
version = 1
revision = 3
requires-python = ">=3.15.3"

[[package]]
name = "alpha"
version = "1.2.0"
source = { registry = "https://pypi.org/simple" }
""",
        encoding="utf-8",
    )
    parsed_lock = parse_uv_lock(lock_path)
    assert parsed_lock["version"] == 1
    assert parsed_lock["packages"]["alpha"]["version"] == "1.2.0"

    script_with_meta = (
        "# /// script\n"
        '# requires-python = ">=3.15.3"\n'
        '# dependencies = ["alpha>=1.0", "beta"]\n'
        "# ///\n"
        "print('hello')\n"
    )
    pep = parse_pep723_script(script_with_meta)
    assert pep is not None
    assert pep["dependencies"] == ["alpha>=1.0", "beta"]
    assert parse_pep723_script("print('no pep 723 metadata')\n") is None


@pytest.mark.requires_native
def test_two_tier_subsetting_exclusions_cycles_and_simd128_non_escalation(tmp_path: Path) -> None:
    native_err = _native_error_cls()
    supplied_dists = [
        {"name": "coreutil", "version": "0.5.0", "requires_dist": []},
        {"name": "alpha", "version": "1.2.0", "requires_dist": ["coreutil>=0.1"]},
        {"name": "beta", "version": "2.0.0", "requires_dist": ["coreutil>=0.1"]},
    ]
    toml_path = tmp_path / "parru.toml"
    toml_path.write_text(
        """
schema = "parru.env.v1"

[runtime]
variant = "scalar"
allow-scientific-v128 = false

[supply]
packages = ["alpha", "beta"]
bundles = ["numpy"]

[envs.base]
packages = ["alpha>=1.0"]

[envs.alpha-only]
extends = "base"
exclude = ["beta"]

[envs.exclude-conflict]
packages = ["alpha>=1.0", "beta>=2.0"]
exclude = ["beta"]

[envs.with-numpy]
extends = "alpha-only"
bundles = ["numpy"]

[envs.bad-pkg]
packages = ["gamma"]

[envs.bad-bundle]
bundles = ["scipy"]

[envs.bad-ver]
packages = ["alpha>=9.0"]

[envs.self-cycle]
extends = "self-cycle"

[envs.cycle-a]
extends = "cycle-b"

[envs.cycle-b]
extends = "cycle-a"
""",
        encoding="utf-8",
    )

    rt_plan = plan_runtime_supply(toml_path, allow_scientific_v128=False)
    assert rt_plan["variant"] == "scalar"
    assert rt_plan["allow_scientific_v128"] is False
    assert "numpy" in rt_plan["bundles"]
    assert "blas_lapack" in rt_plan["bundles"]

    # Valid subsetting: alpha + transitive coreutil kept, beta excluded, numpy denied.
    plan_alpha = plan_env_subset(
        toml_path=toml_path,
        env_name="alpha-only",
        supplied_dists=supplied_dists,
        supplied_bundles=["blas_lapack", "numpy"],
    )
    assert sorted(plan_alpha["python_packages"]) == ["alpha", "coreutil"]
    assert "beta" in plan_alpha["excluded_from_supply"]
    assert plan_alpha["native_bundles"] == []
    assert "numpy" in plan_alpha["denied_bundles"]

    # Requiring an explicitly excluded package fails closed.
    with pytest.raises(native_err, match="requires excluded package"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="exclude-conflict",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )

    # Inherited env with allowed numpy bundle.
    plan_num = plan_env_subset(
        toml_path=toml_path,
        env_name="with-numpy",
        supplied_dists=supplied_dists,
        supplied_bundles=["blas_lapack", "numpy"],
    )
    assert plan_num["native_bundles"] == ["blas_lapack", "numpy"]
    assert plan_num["denied_bundles"] == []

    # Fail-closed subsetting violations.
    with pytest.raises(native_err, match="not supplied"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="bad-pkg",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )
    with pytest.raises(native_err, match="not supplied"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="bad-bundle",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )
    with pytest.raises(native_err, match="version mismatch"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="bad-ver",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )

    # Cycle detection: self-cycle and 2-cycle must fail closed.
    with pytest.raises(native_err, match="cycle"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="self-cycle",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )
    with pytest.raises(native_err, match="cycle"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="cycle-a",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
        )

    # SIMD128 non-escalation: scalar runtime without allow_scientific_v128 rejects simd128.
    simd_toml = tmp_path / "simd-escalate.toml"
    simd_toml.write_text(
        """
schema = "parru.env.v1"

[runtime]
variant = "simd128"
allow-scientific-v128 = false

[supply]
bundles = ["numpy"]
""",
        encoding="utf-8",
    )
    with pytest.raises(native_err, match="simd128"):
        plan_runtime_supply(simd_toml, allow_scientific_v128=False)

    # Tier-2 requesting simd128 when allow_scientific_v128=False fails closed.
    with pytest.raises(native_err, match="simd128"):
        plan_env_subset(
            toml_path=toml_path,
            env_name="with-numpy",
            supplied_dists=supplied_dists,
            supplied_bundles=["blas_lapack", "numpy"],
            extra_bundles=["numpy:simd128"],
            allow_scientific_v128=False,
        )


def test_materialize_subset_manifest_and_supply_activation(tmp_path: Path) -> None:
    src_manifest = tmp_path / "dylink.json"
    src_manifest.write_text(
        json.dumps(
            {
                "variants": {
                    "scalar": {
                        "blas_lapack": {"wasm_path": "a.wasm"},
                        "numpy": {"wasm_path": "b.wasm"},
                        "scipy": {"wasm_path": "c.wasm"},
                    },
                    "simd128": {
                        "blas_lapack": {"wasm_path": "a128.wasm"},
                        "numpy": {"wasm_path": "b128.wasm"},
                        "scipy": {"wasm_path": "c128.wasm"},
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    subset_path = _materialize_subset_manifest(src_manifest, ["numpy"])
    subset_data = json.loads(subset_path.read_text(encoding="utf-8"))
    assert sorted(subset_data["variants"]["scalar"]) == ["blas_lapack", "numpy"]
    assert "scipy" not in subset_data["variants"]["scalar"]
    assert "scipy" not in subset_data["variants"]["simd128"]

    # Test offline RuntimePackageSupply.from_packages + deterministic plan_sha256.
    whl_dir = tmp_path / "wheels"
    whl_dir.mkdir()
    _write_wheel_file(whl_dir, "alpha", "1.0.0", {"alpha.py": "A = 1\n"})
    _write_wheel_file(whl_dir, "beta", "1.0.0", {"beta.py": "B = 2\n"})

    sup1 = RuntimePackageSupply.from_packages(
        ["alpha", "beta", "numpy"],
        exclude=["beta"],
        find_links=(whl_dir,),
        offline=True,
        dylink_manifest_path=src_manifest,
    )
    sup2 = RuntimePackageSupply.from_packages(
        ["alpha", "numpy"],
        find_links=(whl_dir,),
        offline=True,
        dylink_manifest_path=src_manifest,
    )
    assert sorted(sup1.packages) == ["alpha"]
    assert sup1.bundles == ("blas_lapack", "numpy")
    assert sup1.plan_sha256 == sup2.plan_sha256
    assert sup1.distribution_graph() == [{"name": "alpha", "version": "1.0.0", "requires_dist": []}]
    assert sup1.dylink_manifest_path is not None
    assert sup1.dylink_manifest_path != src_manifest

    # Test activate_env_in_guest with a fake session double.
    @dataclass
    class _FakeResp:
        succeeded: bool = True
        stderr: str = ""
        exception: Any = None

    @dataclass
    class _FakeGuest:
        allowed_calls: list[tuple[list[str], bool]] = field(default_factory=list)

        def supports_dynamic_linking(self) -> bool:
            return True

        def set_allowed_bundles(self, bundles: list[str], *, auto_link: bool = False) -> None:
            self.allowed_calls.append((bundles, auto_link))

    @dataclass
    class _FakeSession:
        _cpython_guest: _FakeGuest = field(default_factory=_FakeGuest)
        written: list[tuple[str, bytes]] = field(default_factory=list)
        linked: list[str] = field(default_factory=list)
        evals: list[str] = field(default_factory=list)
        fail_eval: bool = False

        def write_guest_files(self, entries: list[tuple[str, bytes]]) -> None:
            self.written.extend(entries)

        def link_bundle(self, name: str) -> dict[str, Any]:
            self.linked.append(name)
            return {"requested": name}

        def eval_cell(
            self, code: str, *, store_history: bool = True, silent: bool = False
        ) -> _FakeResp:
            _ = (store_history, silent)
            self.evals.append(code)
            if self.fail_eval:
                return _FakeResp(succeeded=False, stderr="guest activation boom")
            return _FakeResp(succeeded=True)

    beta_pkg = SuppliedPackage(
        name="beta",
        version="1.0.0",
        requires_dist=(),
        top_level_modules=("beta",),
        zip_bytes=b"PK\x05\x06" + b"\x00" * 18,
        zip_sha256="b" * 64,
        patchfs_zip_path="/lib/supply/beta-1.0.0-bbbbbbbbbbbb.zip",
        file_count=1,
    )
    full_sup = RuntimePackageSupply(
        packages={**sup1.packages, "beta": beta_pkg},
        bundles=("numpy",),
    )
    sess = _FakeSession()
    info = activate_env_in_guest(
        sess,
        full_sup,
        {
            "env_name": "alpha-env",
            "python_packages": ["alpha"],
            "native_bundles": ["blas_lapack", "numpy"],
            "excluded_from_supply": ["beta"],
            "denied_bundles": ["scipy"],
            "auto_link": True,
            "strict_isolation": True,
            "env_vars": {"MY_VAR": "1"},
            "pyvenv_cfg_text": "parru-env = alpha-env\n",
            "plan_sha256": "deadbeef",
        },
        link_now=True,
    )
    assert info.name == "alpha-env"
    assert info.prefix == "/envs/alpha-env"
    assert info.pyvenv_cfg_path == "/envs/alpha-env/pyvenv.cfg"
    assert sess._cpython_guest.allowed_calls == [(["blas_lapack", "numpy"], True)]
    assert sess.linked == ["blas_lapack", "numpy"]
    written_paths = [p for p, _ in sess.written]
    assert "/envs/alpha-env/pyvenv.cfg" in written_paths
    assert "/envs/alpha-env/parru-env.json" in written_paths
    assert len(sess.evals) == 1
    assert "_ParruEnvGuardFinder" in sess.evals[0]

    # Missing package in supply fails closed.
    with pytest.raises(ValueError, match="missing from Tier-1 supply"):
        activate_env_in_guest(
            sess,
            full_sup,
            {"env_name": "bad", "python_packages": ["nonexistent"]},
        )

    # Guest eval failure propagates RuntimeError.
    failing_sess = _FakeSession(fail_eval=True)
    with pytest.raises(RuntimeError, match="guest activation boom"):
        activate_env_in_guest(
            failing_sess,
            full_sup,
            {"env_name": "boom", "python_packages": ["alpha"]},
        )

    # Verify activation code helper embeds expected config payload.
    code = _build_guest_env_activation_code(
        env_name="e1",
        prefix="/envs/e1",
        active_zips=["/lib/supply/a.zip"],
        allowed_native_modules=["numpy"],
        denied_pure_modules=["beta"],
        denied_native_modules=["scipy"],
        env_vars={"K": "V"},
        strict_isolation=True,
    )
    assert "_ParruEnvGuardFinder" in code
    assert '"env_name": "e1"' in code


def test_pack_site_dir_per_dist_and_tamper_detection(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    whl = _write_wheel_file(tmp_path, "packme", "0.3.0", {"packme.py": "P = 42\n"})
    with zipfile.ZipFile(whl, "r") as zf:
        zf.extractall(site)

    packed = _pack_site_dir_per_dist(site)
    assert list(packed) == ["packme"]
    assert packed["packme"].version == "0.3.0"
    assert packed["packme"].top_level_modules == ("packme",)

    # Tampering a file fails closed.
    (site / "packme.py").write_text("P = 999\n", encoding="utf-8")
    with pytest.raises(WheelBootstrapError, match="SHA-256 mismatch"):
        _pack_site_dir_per_dist(site)


@pytest.mark.requires_native
def test_artifact_registry_local_cdn_manifest_lookup_and_tamper_rejection(tmp_path: Path) -> None:
    native_err = _native_error_cls()
    with pytest.raises(ValueError, match="at least one mirror"):
        ArtifactRegistry([])

    cdn_root = tmp_path / "local-cdn"
    (cdn_root / "wasm64").mkdir(parents=True)
    core_wasm = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 16
    stdlib_zip = b"PK\x05\x06" + b"\x00" * 18
    (cdn_root / "wasm64" / "parru-cpython-dyn.wasm").write_bytes(core_wasm)
    (cdn_root / "wasm64" / "parru-stdlib-3.15.3.zip").write_bytes(stdlib_zip)

    index_doc = {
        "schema": "parru.release-index.v1",
        "release_tag": "v0.0.2-unit",
        "built_at_utc": "2026-12-25T00:00:00Z",
        "compiler": "clang-24",
        "cpython_version": "3.15.3",
        "numpy_version": "2.6.0",
        "scipy_version": "2.0.0",
        "default_variant": "scalar",
        "artifacts": {
            "cpython-dyn": {
                "rel_path": "wasm64/parru-cpython-dyn.wasm",
                "asset_name": "parru-cpython-dyn.wasm",
                "size_bytes": len(core_wasm),
                "sha256": hashlib.sha256(core_wasm).hexdigest(),
                "isa_extensions": [],
            },
            "stdlib": {
                "rel_path": "wasm64/parru-stdlib-3.15.3.zip",
                "asset_name": "parru-stdlib-3.15.3.zip",
                "size_bytes": len(stdlib_zip),
                "sha256": hashlib.sha256(stdlib_zip).hexdigest(),
                "isa_extensions": [],
            },
        },
        "dylink_bundles": {"scalar": {}},
    }
    (cdn_root / "release-index.json").write_text(json.dumps(index_doc), encoding="utf-8")

    cache_dir = tmp_path / "cdn-cache"
    reg = ArtifactRegistry([CdnMirror.local(cdn_root)], cache_dir=cache_dir)
    assert reg.cache_dir == cache_dir
    loaded_idx = reg.load_index()
    assert loaded_idx["release_tag"] == "v0.0.2-unit"

    core = reg.fetch_core()
    assert Path(str(core["cpython_dyn_wasm"]["path"])).read_bytes() == core_wasm
    assert Path(str(core["stdlib_zip"]["path"])).read_bytes() == stdlib_zip

    # Unknown artifact key fails closed.
    with pytest.raises(native_err, match="not present in release index"):
        reg.fetch_artifact("does-not-exist")

    # Tampered artifact in mirror fails SHA-256 verification on a fresh cache.
    (cdn_root / "wasm64" / "parru-cpython-dyn.wasm").write_bytes(b"TAMPERED_BYTES")
    fresh_reg = ArtifactRegistry([CdnMirror.local(cdn_root)], cache_dir=tmp_path / "fresh-cache")
    with pytest.raises(native_err, match=r"sha256|SHA-256|digest|mismatch"):
        fresh_reg.fetch_artifact("cpython-dyn")

    # Missing release-index.json fails closed.
    empty_cdn = tmp_path / "empty-cdn"
    empty_cdn.mkdir()
    bad_reg = ArtifactRegistry([CdnMirror.local(empty_cdn)], cache_dir=tmp_path / "bad-cache")
    with pytest.raises(native_err):
        bad_reg.load_index()


@pytest.mark.requires_native
def test_configure_and_inspect_uv_venv_py315_bootstrap(tmp_path: Path) -> None:
    native_err = _native_error_cls()
    venv_path = tmp_path / "unit-venv"
    cfg = UvVenvConfig(
        path=venv_path,
        prompt="parru-unit",
        clear=True,
        parru_env="unit-env",
        parru_supply_sha256="ab" * 32,
    )
    info = configure_uv_venv(cfg)
    assert info.is_uv is True
    assert info.python_version.startswith("3.15.")
    assert info.implementation_name.lower() == "cpython"
    assert info.root.resolve() == venv_path.resolve()

    pyvenv_text = (venv_path / "pyvenv.cfg").read_text(encoding="utf-8")
    assert "parru-managed = true" in pyvenv_text
    assert "parru-env = unit-env" in pyvenv_text
    assert f"parru-supply-sha256 = {'ab' * 32}" in pyvenv_text

    inspected = inspect_uv_venv(venv_path)
    assert inspected.is_uv is True
    assert inspected.python_version == info.python_version
    assert len(inspected.site_packages) >= 1

    # Inspecting a missing / non-venv directory fails closed.
    with pytest.raises(native_err, match="No virtual environment"):
        inspect_uv_venv(tmp_path / "not-a-venv")

    # Running the configured venv's python confirms >= 3.15.3.
    proc = subprocess.run(
        [str(info.python_executable), "-c", "import sys; print(sys.version_info[:3])"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "(3, 15," in proc.stdout
