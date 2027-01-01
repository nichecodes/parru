#!/usr/bin/env python3
"""Build, wrap, manifest, and verify Phase E freestanding Wasm64 library bundles.

Builds 4 real Component Model bundles (zero wasi-libc, zero WasmGC, zero relaxed-simd):
  1. `sqlite355`             — SQLite 3.55.0 (`-DSQLITE_OS_OTHER=1`, FTS5 + RTREE + PatchFS VFS)
  2. `zlib14`                — zlib 1.4 (`compress2`, `uncompress`, `crc32`, zero POSIX `gz*`)
  3. `parru-linalg-scalar`  — scalar IEEE-754 dot-product kernel (`-mno-simd128`)
  4. `parru-linalg-simd128` — opt-in portable `v128` kernel (`-msimd128 -mno-relaxed-simd`)

Writes:
  - `target/wasm64-bundles/<name>/<name>.wasm`
  - `target/wasm64-bundles/<name>/manifest.json`
  - `guest/cpython/provenance/phase-e-bundles.json`
  - `target/phase-e/bundles_report.json`

Enforces dual-gate verification via `tools/verify_component.py bundle`:
  - `sqlite355`, `zlib14`, `parru-linalg-scalar` pass strict default mode.
  - `parru-linalg-simd128` is REJECTED under strict default mode and ACCEPTED with
    `--allow-scientific-v128`.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cpython_cm64_shell import SIMD128_COMP_FEATURES, STRICT_COMP_FEATURES
from guest_version import PARRU_RELEASE

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
DEFAULT_DOWNLOADS = REPO_ROOT / "target" / "phase-e" / "downloads"
DEFAULT_OUT_DIR = REPO_ROOT / "target" / "wasm64-bundles"
DEFAULT_PROVENANCE = REPO_ROOT / "guest" / "cpython" / "provenance" / "phase-e-bundles.json"
DEFAULT_REPORT = REPO_ROOT / "target" / "phase-e" / "bundles_report.json"

SQLITE_VERSION = "3.55.0"
SQLITE_URL = "https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip"
SQLITE_ARCHIVE = "sqlite-amalgamation-3550000.zip"
SQLITE_PINNED_SHA256 = "c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782"

ZLIB_VERSION = "1.4"
ZLIB_URL = "https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz"
ZLIB_ARCHIVE = "zlib-1.4.tar.gz"
ZLIB_PINNED_SHA256 = "02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584"

ZLIB_CORE_SOURCES: tuple[str, ...] = (
    "adler32.c",
    "compress.c",
    "crc32.c",
    "deflate.c",
    "infback.c",
    "inffast.c",
    "inflate.c",
    "inftrees.c",
    "trees.c",
    "uncompr.c",
    "zutil.c",
)

PROVENANCE_SECTION_NAME = "parru.provenance.v1"
BUNDLE_WORLD = "parru:bundles/loader@0.3.0"

RUST_LLD_FALLBACK = Path(
    "/opt/rustup/toolchains/nightly-2026-12-18-x86_64-unknown-linux-gnu/lib/rustlib/"
    "x86_64-unknown-linux-gnu/bin/rust-lld"
)


@dataclass(frozen=True, slots=True)
class ExportSpec:
    core_name: str
    wit_name: str
    params: tuple[tuple[str, str], ...]
    result: str


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sig_hash(symbol: str, core_name: str) -> int:
    digest = hashlib.sha256(f"{symbol}:{core_name}".encode()).digest()
    return int.from_bytes(digest[:8], "little")


def _encode_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError("ULEB128 value must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            return bytes(out)


def _encode_custom_section(name: str, payload: bytes) -> bytes:
    name_bytes = name.encode("utf-8")
    body = _encode_uleb128(len(name_bytes)) + name_bytes + payload
    return b"\x00" + _encode_uleb128(len(body)) + body


def _run(cmd: list[str], *, cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
        )
    return res.stdout


def _find_tool(name: str, fallback: Path | None = None) -> str:
    found = shutil.which(name)
    if found is not None:
        return found
    if fallback is not None and fallback.is_file():
        return str(fallback)
    raise RuntimeError(f"required tool not found: {name}")


def _source_commit_hex() -> str:
    env_commit = os.environ.get("PARRU_SOURCE_COMMIT", "").strip()
    if re.fullmatch(r"[0-9a-f]{40}", env_commit):
        return env_commit
    for repo in (REPO_ROOT,):
        if not repo.is_dir():
            continue
        try:
            out = _run(["git", "-C", str(repo), "rev-parse", "HEAD"]).strip()
            if re.fullmatch(r"[0-9a-f]{40}", out):
                return out
        except RuntimeError:
            pass
    return "0" * 40


def _wasm_tools_semver(wasm_tools: str) -> str:
    out = _run([wasm_tools, "--version"]).strip()
    match = re.search(r"wasm-tools\s+(\d+\.\d+\.\d+)", out)
    if match is None:
        raise RuntimeError(f"unrecognized wasm-tools version: {out!r}")
    return str(match.group(1))


def _download_if_missing(url: str, dest: Path, *, expected_sha256: str | None = None) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS download URL: {url!r}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file():
        req = urllib.request.Request(url, headers={"User-Agent": "parru-builder"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
            data = resp.read()
        dest.write_bytes(data)
    digest = _sha256_file(dest)
    if expected_sha256 is not None and digest != expected_sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for {dest.name}: expected {expected_sha256}, got {digest}"
        )
    return digest


def _extract_sqlite(zip_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    root = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            member_path = (dest_dir / info.filename).resolve()
            if not member_path.is_relative_to(root):
                raise RuntimeError(f"unsafe zip member path: {info.filename!r}")
            if info.is_dir():
                member_path.mkdir(parents=True, exist_ok=True)
            else:
                member_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, member_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
    matches = list(dest_dir.rglob("sqlite3.c"))
    if not matches:
        raise RuntimeError(f"sqlite3.c not found after extracting {zip_path}")
    return matches[0].parent


def _extract_zlib(tar_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(dest_dir, filter="data")
    matches = list(dest_dir.rglob("zlib.h"))
    if not matches:
        raise RuntimeError(f"zlib.h not found after extracting {tar_path}")
    return matches[0].parent


def _wrap_bundle_component(
    core_wasm: Path,
    exports: tuple[ExportSpec, ...],
    *,
    wasm_tools: str,
    allow_simd128: bool,
    source_commit: str,
    out_wasm: Path,
    clang_major: int = 20,
) -> None:
    printed = _run([wasm_tools, "print", str(core_wasm)]).strip()
    if not (printed.startswith("(module") and printed.endswith(")")):
        raise RuntimeError(f"unexpected core wasm WAT output for {core_wasm}")
    inner = printed[len("(module") : -1].strip()
    inner = re.sub(r"^\$[A-Za-z0-9_.\-]+\s*", "", inner, count=1)
    inner = re.sub(r"^\(;.*?;\)\s*", "", inner, count=1)
    if clang_major < 20:
        inner = inner.replace("(table (;0;) i64 ", "(table (;0;) ")
        inner = inner.replace("(elem (;0;) (i64.const ", "(elem (;0;) (i32.const ")
    indented = "\n".join(f"    {line}" for line in inner.splitlines())

    lines: list[str] = [
        "(component",
        "  (core module $BundleCore",
        indented,
        "  )",
        "  (core instance $core (instantiate $BundleCore))",
    ]
    inst_lines: list[str] = ["  (instance $entry"]
    for idx, exp in enumerate(exports):
        c_alias = f"$c_{idx}"
        f_lift = f"$f_{idx}"
        params_str = " ".join(f'(param "{pname}" {ptype})' for pname, ptype in exp.params)
        lines.append(f'  (alias core export $core "{exp.core_name}" (core func {c_alias}))')
        sig = f"{params_str} (result {exp.result})".strip()
        lines.append(f"  (func {f_lift} {sig} (canon lift (core func {c_alias})))")
        inst_lines.append(f'    (export "{exp.wit_name}" (func {f_lift}))')
    inst_lines.append("  )")
    lines.extend(inst_lines)
    lines.append('  (export "entry" (instance $entry))')
    lines.append(")")

    validate_features = SIMD128_COMP_FEATURES if allow_simd128 else STRICT_COMP_FEATURES
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="parru-bundle-wrap-") as tmpdir:
        tmp = Path(tmpdir)
        comp_wat = tmp / "bundle.wat"
        comp_wasm = tmp / "bundle.wasm"
        comp_wat.write_text("\n".join(lines) + "\n", encoding="utf-8")
        _run([wasm_tools, "parse", str(comp_wat), "-o", str(comp_wasm)])
        _run([wasm_tools, "validate", f"--features={validate_features}", str(comp_wasm)])

        provenance = {
            "schema": "parru.component-provenance.v1",
            "world": BUNDLE_WORLD,
            "target": "wasm64-parru",
            "memory_abi": "memory64",
            "wasi_policy": "zero-wasi",
            "source_commit": source_commit,
            "verification": {"wasm_tools_version": _wasm_tools_semver(wasm_tools)},
        }
        prov_bytes = json.dumps(provenance, sort_keys=True, separators=(",", ":")).encode("utf-8")
        out_wasm.unlink(missing_ok=True)
        out_wasm.write_bytes(
            comp_wasm.read_bytes() + _encode_custom_section(PROVENANCE_SECTION_NAME, prov_bytes)
        )


def _write_manifest(
    bundle_dir: Path,
    *,
    name: str,
    version: str,
    artifact_name: str,
    exports: tuple[ExportSpec, ...],
    min_linear_memory_bytes: int,
    isa_extensions: tuple[str, ...],
    source_commit: str,
    clang_version: str,
    lld_version: str,
    wt_version: str,
    built_at_utc: str,
) -> Path:
    artifact_path = bundle_dir / artifact_name
    bundle_obj: dict[str, object] = {
        "name": name,
        "version": version,
        "abi": "wasm64-pic-c",
        "artifact": artifact_name,
        "sha256": _sha256_file(artifact_path),
        "code_bytes": artifact_path.stat().st_size,
        "min_linear_memory_bytes": min_linear_memory_bytes,
        "dependencies": [],
        "exports_python_module": None,
        "init_symbol": None,
        "symbols": [
            {
                "name": exp.core_name,
                "table_index": idx,
                "signature_hash": _sig_hash(exp.core_name, exp.wit_name),
            }
            for idx, exp in enumerate(exports)
        ],
    }
    if isa_extensions:
        bundle_obj["isa_extensions"] = list(isa_extensions)
    manifest: dict[str, object] = {
        "schema": "parru.bundle-manifest.v1",
        "bundle": bundle_obj,
        "provenance": {
            "target": "wasm64-parru",
            "wit_contract": BUNDLE_WORLD,
            "source_commit": source_commit,
            "toolchain": {
                "compiler": clang_version,
                "linker": lld_version,
                "wasm_tools_version": wt_version,
            },
            "built_at_utc": built_at_utc,
        },
    }
    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def _verify_bundle(
    manifest_path: Path,
    *,
    wasm_tools: str,
    allow_scientific_v128: bool,
) -> tuple[int, str, str]:
    cmd = [
        sys.executable,
        "-B",
        str(REPO_ROOT / "tools" / "verify_component.py"),
        "bundle",
        str(manifest_path),
        "--wasm-tools",
        wasm_tools,
        "--json",
    ]
    if allow_scientific_v128:
        cmd.append("--allow-scientific-v128")
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    return res.returncode, res.stdout, res.stderr


def _compile_and_link(
    clang: str,
    rust_lld: str,
    *,
    sources: list[Path],
    extra_cflags: list[str],
    include_dirs: list[Path],
    work_dir: Path,
    out_core: Path,
    exports: tuple[ExportSpec, ...],
    initial_memory: int = 8_388_608,
    stack_size: int = 131_072,
) -> None:
    obj_dir = work_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []
    for src in sources:
        obj = obj_dir / f"{src.stem}.o"
        cmd = [
            clang,
            "--target=wasm64-unknown-unknown",
            "-std=c11",
            "-nostdinc",
            "-ffreestanding",
            "-fno-builtin",
            "-O2",
            "-isystem",
            str(SYSROOT_INCLUDE),
        ]
        for inc in include_dirs:
            cmd.extend(["-I", str(inc)])
        cmd.extend(extra_cflags)
        cmd.extend(["-c", str(src), "-o", str(obj)])
        _run(cmd)
        objs.append(obj)

    link_cmd = [
        rust_lld,
        "-flavor",
        "wasm",
        "-mwasm64",
        "--no-entry",
        "--gc-sections",
        f"--initial-memory={initial_memory}",
        "-z",
        f"stack-size={stack_size}",
    ]
    link_cmd.extend(f"--export={exp.core_name}" for exp in exports)
    link_cmd.extend(str(o) for o in objs)
    link_cmd.append(str(SYSROOT_LIB))
    link_cmd.extend(["-o", str(out_core)])
    _run(link_cmd)


def build_all_bundles(
    *,
    out_dir: Path,
    downloads_dir: Path,
    provenance_path: Path,
    report_path: Path,
    clang: str,
    rust_lld: str,
    wasm_tools: str,
) -> dict[str, object]:
    if not SYSROOT_LIB.is_file():
        raise RuntimeError(
            f"missing freestanding sysroot archive {SYSROOT_LIB}; "
            "run tools/build_freestanding_sysroot.py first"
        )

    clang_version = _run([clang, "--version"]).splitlines()[0].strip()
    major_match = re.search(r"version\s+(\d+)\.", clang_version)
    clang_major = int(major_match.group(1)) if major_match is not None else 0
    lld_version = _run([rust_lld, "-flavor", "wasm", "--version"]).splitlines()[0].strip()
    wt_version = _wasm_tools_semver(wasm_tools)
    source_commit = _source_commit_hex()
    built_at_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    sqlite_zip = downloads_dir / SQLITE_ARCHIVE
    sqlite_sha = _download_if_missing(SQLITE_URL, sqlite_zip, expected_sha256=SQLITE_PINNED_SHA256)
    zlib_tar = downloads_dir / ZLIB_ARCHIVE
    zlib_sha = _download_if_missing(ZLIB_URL, zlib_tar, expected_sha256=ZLIB_PINNED_SHA256)

    provenance_doc: dict[str, object] = {
        "schema": "parru.phase-e.bundle-sources.v1",
        "updated_at_utc": built_at_utc,
        "sysroot_archive_sha256": _sha256_file(SYSROOT_LIB),
        "sources": {
            "sqlite": {
                "version": SQLITE_VERSION,
                "url": SQLITE_URL,
                "archive": SQLITE_ARCHIVE,
                "size_bytes": sqlite_zip.stat().st_size,
                "sha256": sqlite_sha,
            },
            "zlib": {
                "version": ZLIB_VERSION,
                "url": ZLIB_URL,
                "archive": ZLIB_ARCHIVE,
                "size_bytes": zlib_tar.stat().st_size,
                "sha256": zlib_sha,
            },
            "parru-linalg": {
                "version": PARRU_RELEASE,
                "source": "guest/bundles/linalg/parru_linalg_kernel.c",
                "sha256": _sha256_file(
                    REPO_ROOT / "guest" / "bundles" / "linalg" / "parru_linalg_kernel.c"
                ),
            },
        },
    }
    provenance_path.parent.mkdir(parents=True, exist_ok=True)
    provenance_path.write_text(
        json.dumps(provenance_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    bundle_reports: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="parru-phase-e-bundles-") as tmpdir:
        tmp = Path(tmpdir)
        sqlite_src_dir = _extract_sqlite(sqlite_zip, tmp / "sqlite_src")
        zlib_src_dir = _extract_zlib(zlib_tar, tmp / "zlib_src")

        # 1. SQLite 3.55.0
        sq_exports = (
            ExportSpec("parru_sqlite_version_number", "version-number", (), "s32"),
            ExportSpec("parru_sqlite_selftest", "selftest", (("seed", "s32"),), "s64"),
        )
        sq_dir = out_dir / "sqlite355"
        sq_core = tmp / "sqlite355_core.wasm"
        sq_cflags = [
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-DSQLITE_OS_OTHER=1",
            "-DSQLITE_THREADSAFE=0",
            "-DSQLITE_ENABLE_FTS4=1",
            "-DSQLITE_ENABLE_FTS3_PARENTHESIS=1",
            "-DSQLITE_ENABLE_FTS5=1",
            "-DSQLITE_ENABLE_RTREE=1",
            "-DSQLITE_ENABLE_MATH_FUNCTIONS=1",
            "-DSQLITE_ENABLE_STAT4=1",
            "-DSQLITE_ENABLE_COLUMN_METADATA=1",
            "-DSQLITE_ENABLE_DBSTAT_VTAB=1",
            "-DSQLITE_ENABLE_CARRAY=1",
            "-DSQLITE_OMIT_LOAD_EXTENSION=1",
            "-DSQLITE_OMIT_UTF16=1",
            "-DSQLITE_DISABLE_LFS=1",
            "-DSQLITE_HAVE_ISNAN=1",
            "-DSQLITE_DQS=0",
            "-DSQLITE_TEMP_STORE=3",
            "-DSQLITE_DEFAULT_MEMSTATUS=0",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-Wno-cast-function-type",
        ]
        _compile_and_link(
            clang,
            rust_lld,
            sources=[
                sqlite_src_dir / "sqlite3.c",
                REPO_ROOT / "guest" / "bundles" / "sqlite355" / "parru_sqlite_vfs.c",
            ],
            extra_cflags=sq_cflags,
            include_dirs=[sqlite_src_dir],
            work_dir=tmp / "build_sqlite",
            out_core=sq_core,
            exports=sq_exports,
            initial_memory=8_388_608,
            stack_size=262_144,
        )
        sq_wasm = sq_dir / "sqlite355.wasm"
        _wrap_bundle_component(
            sq_core,
            sq_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=sq_wasm,
            clang_major=clang_major,
        )
        sq_manifest = _write_manifest(
            sq_dir,
            name="sqlite355",
            version=SQLITE_VERSION,
            artifact_name="sqlite355.wasm",
            exports=sq_exports,
            min_linear_memory_bytes=8_388_608,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at_utc,
        )

        # 2. zlib 1.4
        zl_exports = (
            ExportSpec("parru_zlib_version_code", "version-code", (), "s32"),
            ExportSpec("parru_zlib_selftest", "selftest", (("repeat", "s32"),), "s64"),
        )
        zl_dir = out_dir / "zlib14"
        zl_core = tmp / "zlib14_core.wasm"
        zl_sources = [zlib_src_dir / s for s in ZLIB_CORE_SOURCES] + [
            REPO_ROOT / "guest" / "bundles" / "zlib14" / "parru_zlib_entry.c"
        ]
        _compile_and_link(
            clang,
            rust_lld,
            sources=zl_sources,
            extra_cflags=[
                "-mno-simd128",
                "-mno-relaxed-simd",
                "-DZ_SOLO=1",
                "-DHAVE_MEMCPY=1",
                "-include",
                "string.h",
                "-Wno-unused-parameter",
                "-Wno-deprecated-non-prototype",
            ],
            include_dirs=[zlib_src_dir],
            work_dir=tmp / "build_zlib",
            out_core=zl_core,
            exports=zl_exports,
            initial_memory=8_388_608,
            stack_size=131_072,
        )
        zl_wasm = zl_dir / "zlib14.wasm"
        _wrap_bundle_component(
            zl_core,
            zl_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=zl_wasm,
            clang_major=clang_major,
        )
        zl_manifest = _write_manifest(
            zl_dir,
            name="zlib14",
            version=ZLIB_VERSION,
            artifact_name="zlib14.wasm",
            exports=zl_exports,
            min_linear_memory_bytes=8_388_608,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at_utc,
        )

        # 3 & 4. parru-linalg-{scalar,simd128}
        la_exports = (
            ExportSpec("parru_linalg_is_simd128", "is-simd128", (), "s32"),
            ExportSpec("parru_linalg_dot_selftest", "dot-selftest", (("n", "s32"),), "s64"),
        )
        la_src = REPO_ROOT / "guest" / "bundles" / "linalg" / "parru_linalg_kernel.c"

        sc_dir = out_dir / "parru-linalg-scalar"
        sc_core = tmp / "linalg_scalar_core.wasm"
        _compile_and_link(
            clang,
            rust_lld,
            sources=[la_src],
            extra_cflags=["-mno-simd128", "-mno-relaxed-simd", "-Wall", "-Wextra", "-Werror"],
            include_dirs=[],
            work_dir=tmp / "build_linalg_scalar",
            out_core=sc_core,
            exports=la_exports,
            initial_memory=2_097_152,
            stack_size=65_536,
        )
        sc_wasm = sc_dir / "parru-linalg-scalar.wasm"
        _wrap_bundle_component(
            sc_core,
            la_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=sc_wasm,
            clang_major=clang_major,
        )
        sc_manifest = _write_manifest(
            sc_dir,
            name="parru-linalg-scalar",
            version=PARRU_RELEASE,
            artifact_name="parru-linalg-scalar.wasm",
            exports=la_exports,
            min_linear_memory_bytes=2_097_152,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at_utc,
        )

        simd_dir = out_dir / "parru-linalg-simd128"
        simd_core = tmp / "linalg_simd128_core.wasm"
        _compile_and_link(
            clang,
            rust_lld,
            sources=[la_src],
            extra_cflags=[
                "-msimd128",
                "-mno-relaxed-simd",
                "-DPARRU_USE_SIMD128=1",
                "-Wall",
                "-Wextra",
                "-Werror",
            ],
            include_dirs=[],
            work_dir=tmp / "build_linalg_simd128",
            out_core=simd_core,
            exports=la_exports,
            initial_memory=2_097_152,
            stack_size=65_536,
        )
        simd_wasm = simd_dir / "parru-linalg-simd128.wasm"
        _wrap_bundle_component(
            simd_core,
            la_exports,
            wasm_tools=wasm_tools,
            allow_simd128=True,
            source_commit=source_commit,
            out_wasm=simd_wasm,
            clang_major=clang_major,
        )
        simd_manifest = _write_manifest(
            simd_dir,
            name="parru-linalg-simd128",
            version=PARRU_RELEASE,
            artifact_name="parru-linalg-simd128.wasm",
            exports=la_exports,
            min_linear_memory_bytes=2_097_152,
            isa_extensions=("simd128",),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at_utc,
        )

    # Verify dual-gate admission rules via tools/verify_component.py
    for name, manifest_path, wasm_path in (
        ("sqlite355", sq_manifest, sq_wasm),
        ("zlib14", zl_manifest, zl_wasm),
        ("parru-linalg-scalar", sc_manifest, sc_wasm),
    ):
        rc, out, err = _verify_bundle(
            manifest_path, wasm_tools=wasm_tools, allow_scientific_v128=False
        )
        if rc != 0:
            raise RuntimeError(f"strict verification failed for {name}:\n{err}\n{out}")
        bundle_reports[name] = {
            "wasm": str(wasm_path.relative_to(REPO_ROOT)),
            "manifest": str(manifest_path.relative_to(REPO_ROOT)),
            "size_bytes": wasm_path.stat().st_size,
            "sha256": _sha256_file(wasm_path),
            "strict_mode": "PASS",
            "isa_extensions": [],
        }

    # `parru-linalg-simd128` MUST be rejected under strict mode and accepted under opt-in flag.
    strict_rc, strict_out, strict_err = _verify_bundle(
        simd_manifest, wasm_tools=wasm_tools, allow_scientific_v128=False
    )
    if strict_rc == 0:
        raise RuntimeError(
            "dual-gate violation: parru-linalg-simd128 unexpectedly passed strict mode"
        )
    optin_rc, optin_out, optin_err = _verify_bundle(
        simd_manifest, wasm_tools=wasm_tools, allow_scientific_v128=True
    )
    if optin_rc != 0:
        raise RuntimeError(
            f"opt-in verification failed for parru-linalg-simd128:\n{optin_err}\n{optin_out}"
        )
    bundle_reports["parru-linalg-simd128"] = {
        "wasm": str(simd_wasm.relative_to(REPO_ROOT)),
        "manifest": str(simd_manifest.relative_to(REPO_ROOT)),
        "size_bytes": simd_wasm.stat().st_size,
        "sha256": _sha256_file(simd_wasm),
        "strict_mode": "REJECTED_AS_EXPECTED",
        "strict_rejection_reason": (strict_err or strict_out).strip().splitlines()[-1],
        "opt_in_simd128_mode": "PASS",
        "isa_extensions": ["simd128"],
    }

    report: dict[str, object] = {
        "schema": "parru.phase-e.bundles-report.v1",
        "built_at_utc": built_at_utc,
        "source_commit": source_commit,
        "bundles": bundle_reports,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _find_clang() -> str:
    from clang_toolchain import find_clang

    return find_clang()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--downloads-dir", type=Path, default=DEFAULT_DOWNLOADS)
    parser.add_argument("--provenance", type=Path, default=DEFAULT_PROVENANCE)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--clang", default=None)
    parser.add_argument("--rust-lld", default=None)
    parser.add_argument("--wasm-tools", default=None)
    args = parser.parse_args()

    clang = str(args.clang) if args.clang else _find_clang()
    rust_lld = str(args.rust_lld) if args.rust_lld else _find_tool("rust-lld", RUST_LLD_FALLBACK)
    wasm_tools = str(args.wasm_tools) if args.wasm_tools else _find_tool("wasm-tools")
    report = build_all_bundles(
        out_dir=args.out_dir,
        downloads_dir=args.downloads_dir,
        provenance_path=args.provenance,
        report_path=args.report,
        clang=clang,
        rust_lld=rust_lld,
        wasm_tools=wasm_tools,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
