#!/usr/bin/env python3
"""Build Phase H freestanding wasm64 static C codec libraries and standalone bundles.

Compiles with Clang >= 24.0.0git (`--target=wasm64-unknown-unknown -mno-simd128 -mno-relaxed-simd`,
zero wasi-libc, zero WasmGC, zero Fortran):
  - `libsqlite3.a` (SQLite 3.55.0 + uniform `parru_l4_fs_*` PatchFS VFS)
  - `libz.a`       (zlib 1.4 `Z_SOLO` core)
  - `libbz2.a`     (bzip2 1.0.8 `-DBZ_NO_STDIO`)
  - `liblzma.a`    (xz 5.8.4 single-threaded liblzma)
  - `libzstd.a`    (zstd 1.5.7 `-DZSTD_DISABLE_ASM=1 -DZSTD_MULTITHREAD=0`)
  - `libexpat.a`   (CPython 3.15.3 bundled `Modules/expat`)

And wraps `bzip2`, `xz584`, `zstd157`, and `expat` as standalone verified Component Model
bundles under `target/wasm64-bundles/<name>/`, validating ALL 6 bundles (including
`sqlite355` and `zlib14`) through `tools/verify_component.py bundle` strict mode.
"""

import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from build_wasm64_bundles import (
    RUST_LLD_FALLBACK,
    ExportSpec,
    _find_tool,
    _run,
    _sha256_file,
    _source_commit_hex,
    _wasm_tools_semver,
    _wrap_bundle_component,
    _write_manifest,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
SYSROOT_MANIFEST = REPO_ROOT / "target" / "wasm64-sysroot" / "sysroot-manifest.json"
PHASE_E_DL = REPO_ROOT / "target" / "phase-e" / "downloads"
PHASE_H_DL = REPO_ROOT / "target" / "phase-h" / "downloads"
CODECS_SRC = REPO_ROOT / "target" / "phase-h" / "codecs-src"
CPYTHON_SRC = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
CODECS_OUT = REPO_ROOT / "target" / "wasm64-codecs"
BUNDLES_OUT = REPO_ROOT / "target" / "wasm64-bundles"
PROVENANCE_OUT = REPO_ROOT / "guest" / "cpython" / "provenance" / "phase-h-codecs.json"
REPORT_OUT = REPO_ROOT / "target" / "phase-h" / "codecs_report.json"

BASE_CFLAGS: tuple[str, ...] = (
    "--target=wasm64-unknown-unknown",
    "-std=c11",
    "-nostdinc",
    "-isystem",
    str(SYSROOT_INCLUDE),
    "-mno-simd128",
    "-mno-relaxed-simd",
    "-ffreestanding",
    "-O2",
    "-fvisibility=hidden",
)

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

BZ2_CORE_SOURCES: tuple[str, ...] = (
    "blocksort.c",
    "huffman.c",
    "crctable.c",
    "randtable.c",
    "compress.c",
    "decompress.c",
    "bzlib.c",
)


def _compile_many(
    clang: str,
    sources: list[Path],
    obj_dir: Path,
    extra_flags: tuple[str, ...],
) -> list[Path]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []
    for idx, src in enumerate(sources):
        obj = obj_dir / f"{idx:03d}_{src.stem}.o"
        _run([clang, *BASE_CFLAGS, *extra_flags, "-c", str(src), "-o", str(obj)])
        objs.append(obj)
    return objs


def _archive(ar: str, out_lib: Path, objs: list[Path]) -> None:
    out_lib.parent.mkdir(parents=True, exist_ok=True)
    if out_lib.exists():
        out_lib.unlink()
    _run([ar, "rcs", str(out_lib), *[str(o) for o in objs]])


def _link_bundle_core(
    lld: str,
    entry_obj: Path,
    codec_lib: Path,
    out_core: Path,
    exports: tuple[ExportSpec, ...],
) -> None:
    cmd = [
        lld,
        "-flavor",
        "wasm",
        "-mwasm64",
        "--no-entry",
        "--gc-sections",
        "--export-memory",
        "--stack-first",
        "-z",
        "stack-size=1048576",
        "--initial-memory=16777216",
        "--max-memory=268435456",
        *[f"--export={e.core_name}" for e in exports],
        "-o",
        str(out_core),
        str(entry_obj),
        str(codec_lib),
        str(SYSROOT_LIB),
    ]
    _run(cmd)


def _verify_bundle(bundle_dir: Path) -> dict[str, object]:
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "bundle",
            str(bundle_dir / "manifest.json"),
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"strict bundle verification failed for {bundle_dir.name}:\n"
            f"{proc.stderr}\n{proc.stdout}"
        )
    return {"strict_mode": "PASS", "verifier": json.loads(proc.stdout)}


def _extract_sqlite_zlib(work_dir: Path) -> tuple[Path, Path]:
    sq_dir = work_dir / "sqlite"
    sq_dir.mkdir(parents=True, exist_ok=True)
    sq_root_res = sq_dir.resolve()
    with zipfile.ZipFile(PHASE_E_DL / "sqlite-amalgamation-3550000.zip", "r") as zf:
        for member in zf.infolist():
            dest = (sq_dir / member.filename).resolve()
            if not dest.is_relative_to(sq_root_res):
                raise RuntimeError(f"unsafe zip member path: {member.filename}")
            zf.extract(member, sq_dir)
    sq_root = next(sq_dir.rglob("sqlite3.c")).parent

    zl_dir = work_dir / "zlib"
    zl_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(PHASE_E_DL / "zlib-1.4.tar.gz", "r:gz") as tf:
        tf.extractall(zl_dir, filter="data")
    zl_root = next(zl_dir.rglob("zlib.h")).parent
    return sq_root, zl_root


def _write_lzma_config_h(inc_dir: Path) -> None:
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "config.h").write_text(
        """#ifndef PARRU_LZMA_CONFIG_H
#define PARRU_LZMA_CONFIG_H
#define PACKAGE_NAME "XZ Utils"
#define PACKAGE_VERSION "5.8.4"
#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_STRINGS_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_ENCODERS 1
#define HAVE_DECODERS 1
#define HAVE_CHECK_CRC32 1
#define HAVE_CHECK_CRC64 1
#define HAVE_CHECK_SHA256 1
#define HAVE_ENCODER_LZMA1 1
#define HAVE_DECODER_LZMA1 1
#define HAVE_ENCODER_LZMA2 1
#define HAVE_DECODER_LZMA2 1
#define HAVE_ENCODER_DELTA 1
#define HAVE_DECODER_DELTA 1
#define HAVE_ENCODER_X86 1
#define HAVE_DECODER_X86 1
#define HAVE_ENCODER_ARM64 1
#define HAVE_DECODER_ARM64 1
#define HAVE_MF_HC3 1
#define HAVE_MF_HC4 1
#define HAVE_MF_BT2 1
#define HAVE_MF_BT3 1
#define HAVE_MF_BT4 1
#define TUKLIB_FAST_UNALIGNED_ACCESS 0
#define ASSUME_RAM 128
#endif
""",
        encoding="utf-8",
    )


def _lzma_sources(xz_root: Path) -> list[Path]:
    base = xz_root / "src" / "liblzma"
    rel_files = [
        "common/common.c",
        "common/block_util.c",
        "common/easy_preset.c",
        "common/filter_common.c",
        "common/index.c",
        "common/stream_flags_common.c",
        "common/vli_size.c",
        "common/alone_encoder.c",
        "common/block_buffer_encoder.c",
        "common/block_encoder.c",
        "common/block_header_encoder.c",
        "common/easy_buffer_encoder.c",
        "common/easy_encoder.c",
        "common/easy_encoder_memusage.c",
        "common/filter_buffer_encoder.c",
        "common/filter_encoder.c",
        "common/filter_flags_encoder.c",
        "common/index_encoder.c",
        "common/stream_buffer_encoder.c",
        "common/stream_encoder.c",
        "common/stream_flags_encoder.c",
        "common/vli_encoder.c",
        "common/alone_decoder.c",
        "common/auto_decoder.c",
        "common/block_buffer_decoder.c",
        "common/block_decoder.c",
        "common/block_header_decoder.c",
        "common/easy_decoder_memusage.c",
        "common/filter_buffer_decoder.c",
        "common/filter_decoder.c",
        "common/filter_flags_decoder.c",
        "common/index_decoder.c",
        "common/index_hash.c",
        "common/stream_buffer_decoder.c",
        "common/stream_decoder.c",
        "common/stream_flags_decoder.c",
        "common/vli_decoder.c",
        "check/check.c",
        "check/crc32_table.c",
        "check/crc32_fast.c",
        "check/crc64_table.c",
        "check/crc64_fast.c",
        "check/sha256.c",
        "lz/lz_encoder.c",
        "lz/lz_encoder_mf.c",
        "lz/lz_decoder.c",
        "lzma/lzma_encoder.c",
        "lzma/lzma_encoder_optimum_fast.c",
        "lzma/lzma_encoder_optimum_normal.c",
        "lzma/lzma_encoder_presets.c",
        "lzma/lzma_decoder.c",
        "lzma/lzma2_encoder.c",
        "lzma/lzma2_decoder.c",
        "lzma/fastpos_table.c",
        "rangecoder/price_table.c",
        "delta/delta_common.c",
        "delta/delta_encoder.c",
        "delta/delta_decoder.c",
        "simple/simple_coder.c",
        "simple/simple_encoder.c",
        "simple/simple_decoder.c",
        "simple/x86.c",
        "simple/arm64.c",
    ]
    return [base / r for r in rel_files if (base / r).is_file()]


def _write_expat_config_h(inc_dir: Path) -> None:
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "expat_config.h").write_text(
        """#ifndef PARRU_EXPAT_CONFIG_H
#define PARRU_EXPAT_CONFIG_H
#define BYTEORDER 1234
#define HAVE_MEMMOVE 1
#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_INTTYPES_H 1
#define STDC_HEADERS 1
#define XML_CONTEXT_BYTES 1024
#define XML_DTD 1
#define XML_NS 1
#define XML_GE 1
#define XML_DEV_URANDOM 0
#endif
""",
        encoding="utf-8",
    )


def main() -> int:
    from clang_toolchain import find_clang

    clang = find_clang()
    ar = _find_tool("ar", Path("/usr/bin/ar"))
    lld = _find_tool("rust-lld", RUST_LLD_FALLBACK)
    wasm_tools = _find_tool("wasm-tools")

    clang_version = _run([clang, "--version"]).splitlines()[0].strip()
    lld_version = _run([lld, "-flavor", "wasm", "--version"]).splitlines()[0].strip()
    wt_version = _wasm_tools_semver(wasm_tools)
    source_commit = _source_commit_hex()
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    lib_dir = CODECS_OUT / "lib"
    inc_out = CODECS_OUT / "include"
    lib_dir.mkdir(parents=True, exist_ok=True)
    inc_out.mkdir(parents=True, exist_ok=True)

    archives: dict[str, dict[str, object]] = {}
    bundles_rep: dict[str, dict[str, object]] = {}

    with tempfile.TemporaryDirectory(prefix="parru-codecs-") as tmp:
        work = Path(tmp)
        sq_root, zl_root = _extract_sqlite_zlib(work)
        bz_root = CODECS_SRC / "bzip2-1.0.8"
        xz_root = CODECS_SRC / "xz-5.8.4"
        zs_root = CODECS_SRC / "zstd-1.5.7"
        ex_root = CPYTHON_SRC / "Modules" / "expat"

        # 1. SQLite 3.55.0 static library (uniform parru_l4_fs_* VFS)
        sq_flags = (
            f"-I{sq_root}",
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
            "-DSQLITE_OMIT_DEPRECATED=1",
            "-DSQLITE_DEFAULT_MEMSTATUS=0",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-Wno-implicit-fallthrough",
        )
        sq_objs = _compile_many(
            clang,
            [
                sq_root / "sqlite3.c",
                REPO_ROOT / "guest" / "bundles" / "sqlite355" / "parru_sqlite_vfs.c",
            ],
            work / "obj_sqlite",
            sq_flags,
        )
        _archive(ar, lib_dir / "libsqlite3.a", sq_objs)
        shutil.copy2(sq_root / "sqlite3.h", inc_out / "sqlite3.h")
        archives["sqlite355"] = {
            "version": "3.55.0",
            "path": str((lib_dir / "libsqlite3.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "libsqlite3.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "libsqlite3.a"),
            "vfs_mode": "uniform-parru-l4-fs",
            "compile_options": [
                "ENABLE_FTS4",
                "ENABLE_FTS3_PARENTHESIS",
                "ENABLE_FTS5",
                "ENABLE_RTREE",
                "ENABLE_MATH_FUNCTIONS",
                "ENABLE_STAT4",
                "ENABLE_COLUMN_METADATA",
                "ENABLE_DBSTAT_VTAB",
                "ENABLE_CARRAY",
            ],
        }

        # 2. zlib 1.4 static library
        zl_flags = (
            f"-I{zl_root}",
            "-DZ_SOLO=1",
            "-DNO_GZCOMPRESS=1",
            "-Wno-deprecated-non-prototype",
        )
        zl_objs = _compile_many(
            clang, [zl_root / s for s in ZLIB_CORE_SOURCES], work / "obj_zlib", zl_flags
        )
        _archive(ar, lib_dir / "libz.a", zl_objs)
        for h in ("zlib.h", "zconf.h"):
            shutil.copy2(zl_root / h, inc_out / h)
        archives["zlib14"] = {
            "version": "1.4",
            "path": str((lib_dir / "libz.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "libz.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "libz.a"),
        }

        # 3. bzip2 1.0.8 static library + standalone bundle
        bz_flags = (
            f"-I{bz_root}",
            "-DBZ_NO_STDIO=1",
            "-Wno-unused-parameter",
            "-Wno-implicit-fallthrough",
        )
        bz_objs = _compile_many(
            clang, [bz_root / s for s in BZ2_CORE_SOURCES], work / "obj_bz2", bz_flags
        )
        _archive(ar, lib_dir / "libbz2.a", bz_objs)
        shutil.copy2(bz_root / "bzlib.h", inc_out / "bzlib.h")
        archives["bzip2"] = {
            "version": "1.0.8",
            "path": str((lib_dir / "libbz2.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "libbz2.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "libbz2.a"),
        }
        bz_exports = (ExportSpec("parru_bzip2_selftest", "selftest", (("repeats", "s32"),), "s64"),)
        bz_entry_obj = work / "obj_bz2" / "entry.o"
        _run(
            [
                clang,
                *BASE_CFLAGS,
                *bz_flags,
                "-c",
                str(REPO_ROOT / "guest" / "bundles" / "bzip2" / "parru_bzip2_entry.c"),
                "-o",
                str(bz_entry_obj),
            ]
        )
        bz_core = work / "bzip2_core.wasm"
        _link_bundle_core(lld, bz_entry_obj, lib_dir / "libbz2.a", bz_core, bz_exports)
        bz_dir = BUNDLES_OUT / "bzip2"
        _wrap_bundle_component(
            bz_core,
            bz_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=bz_dir / "bzip2.wasm",
        )
        _write_manifest(
            bz_dir,
            name="bzip2",
            version="1.0.8",
            artifact_name="bzip2.wasm",
            exports=bz_exports,
            min_linear_memory_bytes=16 * 1024 * 1024,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at,
        )
        bundles_rep["bzip2"] = {
            **_verify_bundle(bz_dir),
            "size_bytes": (bz_dir / "bzip2.wasm").stat().st_size,
            "sha256": _sha256_file(bz_dir / "bzip2.wasm"),
        }

        # 4. xz 5.8.4 (liblzma) static library + standalone bundle
        lzma_cfg_dir = work / "lzma_cfg"
        _write_lzma_config_h(lzma_cfg_dir)
        xz_flags = (
            f"-I{lzma_cfg_dir}",
            f"-I{xz_root / 'src' / 'liblzma' / 'api'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'common'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'check'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'lz'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'lzma'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'rangecoder'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'delta'}",
            f"-I{xz_root / 'src' / 'liblzma' / 'simple'}",
            f"-I{xz_root / 'src' / 'common'}",
            "-DHAVE_CONFIG_H=1",
            "-DLZMA_API_STATIC=1",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-Wno-implicit-fallthrough",
        )
        xz_objs = _compile_many(clang, _lzma_sources(xz_root), work / "obj_lzma", xz_flags)
        _archive(ar, lib_dir / "liblzma.a", xz_objs)
        shutil.copy2(xz_root / "src" / "liblzma" / "api" / "lzma.h", inc_out / "lzma.h")
        if (inc_out / "lzma").exists():
            shutil.rmtree(inc_out / "lzma")
        shutil.copytree(xz_root / "src" / "liblzma" / "api" / "lzma", inc_out / "lzma")
        archives["xz584"] = {
            "version": "5.8.4",
            "path": str((lib_dir / "liblzma.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "liblzma.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "liblzma.a"),
        }
        xz_exports = (ExportSpec("parru_xz_selftest", "selftest", (("repeats", "s32"),), "s64"),)
        xz_entry_obj = work / "obj_lzma" / "entry.o"
        _run(
            [
                clang,
                *BASE_CFLAGS,
                *xz_flags,
                "-c",
                str(REPO_ROOT / "guest" / "bundles" / "xz584" / "parru_xz_entry.c"),
                "-o",
                str(xz_entry_obj),
            ]
        )
        xz_core = work / "xz584_core.wasm"
        _link_bundle_core(lld, xz_entry_obj, lib_dir / "liblzma.a", xz_core, xz_exports)
        xz_dir = BUNDLES_OUT / "xz584"
        _wrap_bundle_component(
            xz_core,
            xz_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=xz_dir / "xz584.wasm",
        )
        _write_manifest(
            xz_dir,
            name="xz584",
            version="5.8.4",
            artifact_name="xz584.wasm",
            exports=xz_exports,
            min_linear_memory_bytes=16 * 1024 * 1024,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at,
        )
        bundles_rep["xz584"] = {
            **_verify_bundle(xz_dir),
            "size_bytes": (xz_dir / "xz584.wasm").stat().st_size,
            "sha256": _sha256_file(xz_dir / "xz584.wasm"),
        }

        # 5. zstd 1.5.7 static library + standalone bundle
        zs_srcs = sorted(
            [
                *(zs_root / "lib" / "common").glob("*.c"),
                *(zs_root / "lib" / "compress").glob("*.c"),
                *(zs_root / "lib" / "decompress").glob("*.c"),
            ]
        )
        zs_srcs = [
            p for p in zs_srcs if p.name not in ("pool.c", "threading.c", "zstdmt_compress.c")
        ]
        zs_flags = (
            f"-I{zs_root / 'lib'}",
            f"-I{zs_root / 'lib' / 'common'}",
            "-DZSTD_DISABLE_ASM=1",
            "-UZSTD_MULTITHREAD",
            "-DXXH_NO_INLINE_HINTS=1",
            "-DXXH_VECTOR=XXH_SCALAR",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-Wno-implicit-fallthrough",
        )
        zs_objs = _compile_many(clang, zs_srcs, work / "obj_zstd", zs_flags)
        _archive(ar, lib_dir / "libzstd.a", zs_objs)
        for h in ("zstd.h", "zstd_errors.h", "zdict.h"):
            shutil.copy2(zs_root / "lib" / h, inc_out / h)
        archives["zstd157"] = {
            "version": "1.5.7",
            "path": str((lib_dir / "libzstd.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "libzstd.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "libzstd.a"),
        }
        zs_exports = (
            ExportSpec("parru_zstd_version_number", "version-number", (), "s32"),
            ExportSpec("parru_zstd_selftest", "selftest", (("repeats", "s32"),), "s64"),
        )
        zs_entry_obj = work / "obj_zstd" / "entry.o"
        _run(
            [
                clang,
                *BASE_CFLAGS,
                *zs_flags,
                "-c",
                str(REPO_ROOT / "guest" / "bundles" / "zstd157" / "parru_zstd_entry.c"),
                "-o",
                str(zs_entry_obj),
            ]
        )
        zs_core = work / "zstd157_core.wasm"
        _link_bundle_core(lld, zs_entry_obj, lib_dir / "libzstd.a", zs_core, zs_exports)
        zs_dir = BUNDLES_OUT / "zstd157"
        _wrap_bundle_component(
            zs_core,
            zs_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=zs_dir / "zstd157.wasm",
        )
        _write_manifest(
            zs_dir,
            name="zstd157",
            version="1.5.7",
            artifact_name="zstd157.wasm",
            exports=zs_exports,
            min_linear_memory_bytes=16 * 1024 * 1024,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at,
        )
        bundles_rep["zstd157"] = {
            **_verify_bundle(zs_dir),
            "size_bytes": (zs_dir / "zstd157.wasm").stat().st_size,
            "sha256": _sha256_file(zs_dir / "zstd157.wasm"),
        }

        # 6. expat (from CPython 3.15.3 Modules/expat) static library + standalone bundle
        ex_cfg_dir = work / "expat_cfg"
        _write_expat_config_h(ex_cfg_dir)
        ex_flags = (
            f"-I{ex_cfg_dir}",
            f"-I{REPO_ROOT / 'guest' / 'cpython' / 'freestanding'}",
            f"-I{ex_root}",
            "-DHAVE_EXPAT_CONFIG_H=1",
            "-DXML_STATIC=1",
            "-DXML_POOR_ENTROPY=1",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-Wno-implicit-fallthrough",
        )
        ex_srcs = [ex_root / "xmlparse.c", ex_root / "xmlrole.c", ex_root / "xmltok.c"]
        if (ex_root / "xcs.c").is_file():
            ex_srcs.append(ex_root / "xcs.c")
        ex_objs = _compile_many(clang, ex_srcs, work / "obj_expat", ex_flags)
        _archive(ar, lib_dir / "libexpat.a", ex_objs)
        for h in ("expat.h", "expat_external.h", "pyexpatns.h"):
            if (ex_root / h).is_file():
                shutil.copy2(ex_root / h, inc_out / h)
        shutil.copy2(ex_cfg_dir / "expat_config.h", inc_out / "expat_config.h")
        archives["expat"] = {
            "version": "cpython-3.15.3-expat",
            "path": str((lib_dir / "libexpat.a").relative_to(REPO_ROOT)),
            "size_bytes": (lib_dir / "libexpat.a").stat().st_size,
            "sha256": _sha256_file(lib_dir / "libexpat.a"),
        }
        ex_exports = (ExportSpec("parru_expat_selftest", "selftest", (("seed", "s32"),), "s64"),)
        ex_entry_obj = work / "obj_expat" / "entry.o"
        _run(
            [
                clang,
                *BASE_CFLAGS,
                *ex_flags,
                "-c",
                str(REPO_ROOT / "guest" / "bundles" / "expat" / "parru_expat_entry.c"),
                "-o",
                str(ex_entry_obj),
            ]
        )
        ex_core = work / "expat_core.wasm"
        _link_bundle_core(lld, ex_entry_obj, lib_dir / "libexpat.a", ex_core, ex_exports)
        ex_dir = BUNDLES_OUT / "expat"
        _wrap_bundle_component(
            ex_core,
            ex_exports,
            wasm_tools=wasm_tools,
            allow_simd128=False,
            source_commit=source_commit,
            out_wasm=ex_dir / "expat.wasm",
        )
        _write_manifest(
            ex_dir,
            name="expat",
            version="2.7-cpython315",
            artifact_name="expat.wasm",
            exports=ex_exports,
            min_linear_memory_bytes=16 * 1024 * 1024,
            isa_extensions=(),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at,
        )
        bundles_rep["expat"] = {
            **_verify_bundle(ex_dir),
            "size_bytes": (ex_dir / "expat.wasm").stat().st_size,
            "sha256": _sha256_file(ex_dir / "expat.wasm"),
        }

    # Verify previously rebuilt sqlite355 & zlib14 bundles too.
    for existing in ("sqlite355", "zlib14"):
        edir = BUNDLES_OUT / existing
        wasm_p = edir / f"{existing}.wasm"
        bundles_rep[existing] = {
            **_verify_bundle(edir),
            "size_bytes": wasm_p.stat().st_size,
            "sha256": _sha256_file(wasm_p),
        }

    sysroot_meta = json.loads(SYSROOT_MANIFEST.read_text(encoding="utf-8"))
    provenance = {
        "schema": "parru.phase-h.codecs-provenance.v1",
        "built_at_utc": built_at,
        "source_commit": source_commit,
        "libm_provider": sysroot_meta["libm_provider"],
        "sources": {
            "openlibm": {"version": "0.8.8", "sha256": sysroot_meta["libm_provider"]["sha256"]},
            "bzip2": {
                "version": "1.0.8",
                "sha256": _sha256_file(PHASE_H_DL / "bzip2-1.0.8.tar.gz"),
            },
            "xz": {"version": "5.8.4", "sha256": _sha256_file(PHASE_H_DL / "xz-5.8.4.tar.xz")},
            "zstd": {"version": "1.5.7", "sha256": _sha256_file(PHASE_H_DL / "zstd-1.5.7.tar.gz")},
            "cpython": {
                "version": "3.15.3",
                "sha256": _sha256_file(PHASE_H_DL / "Python-3.15.3.tar.xz"),
            },
            "sqlite": {
                "version": "3.55.0",
                "sha256": _sha256_file(PHASE_E_DL / "sqlite-amalgamation-3550000.zip"),
            },
            "zlib": {"version": "1.4", "sha256": _sha256_file(PHASE_E_DL / "zlib-1.4.tar.gz")},
        },
        "archives": archives,
    }
    PROVENANCE_OUT.parent.mkdir(parents=True, exist_ok=True)
    PROVENANCE_OUT.write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    report = {
        "schema": "parru.phase-h.codecs-report.v1",
        "built_at_utc": built_at,
        "archives": archives,
        "bundles": {
            k: {
                "strict_mode": v["strict_mode"],
                "size_bytes": v["size_bytes"],
                "sha256": v["sha256"],
            }
            for k, v in bundles_rep.items()
        },
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
