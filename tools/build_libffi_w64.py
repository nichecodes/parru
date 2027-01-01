#!/usr/bin/env python3
"""Build Phase I Step I2 freestanding non-Emscripten Wasm64 libffi static lib & bundle."""

import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from build_wasm64_bundles import (
    ExportSpec,
    _find_tool,
    _run,
    _sha256_file,
    _source_commit_hex,
    _wasm_tools_semver,
    _wrap_bundle_component,
    _write_manifest,
)
from guest_version import PARRU_RELEASE

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
SRC_DIR = REPO_ROOT / "guest" / "bundles" / "libffi_w64"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
BUNDLE_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "libffi_w64"
BUILD_DIR = REPO_ROOT / "target" / "phase-i" / "build-libffi"


def main() -> int:
    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    ar = find_llvm_tool("llvm-ar")
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    cflags = (
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        f"-I{SRC_DIR}",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
    )

    ffi_obj = BUILD_DIR / "parru_libffi_w64.o"
    entry_obj = BUILD_DIR / "parru_libffi_entry.o"
    _run([clang, *cflags, "-c", str(SRC_DIR / "parru_libffi_w64.c"), "-o", str(ffi_obj)])
    _run([clang, *cflags, "-c", str(SRC_DIR / "parru_libffi_entry.c"), "-o", str(entry_obj)])

    lib_out = CODECS_LIB / "libffi_w64.a"
    CODECS_LIB.mkdir(parents=True, exist_ok=True)
    if lib_out.exists():
        lib_out.unlink()
    _run([ar, "rcs", str(lib_out), str(ffi_obj)])
    CODECS_INC.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SRC_DIR / "ffi.h", CODECS_INC / "ffi.h")

    exports = (
        ExportSpec("parru_libffi_abi_id", "abi-id", (), "s32"),
        ExportSpec("parru_libffi_selftest", "selftest", (("seed", "s32"),), "s64"),
    )
    core_wasm = BUILD_DIR / "libffi_w64_core.wasm"
    _run(
        [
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
            str(core_wasm),
            str(entry_obj),
            str(lib_out),
            str(SYSROOT_LIB),
        ]
    )

    source_commit = _source_commit_hex()
    clang_version = subprocess.check_output([clang, "--version"], text=True).splitlines()[0]
    lld_version = subprocess.check_output(
        [lld, "-flavor", "wasm", "--version"], text=True
    ).splitlines()[0]
    wt_version = _wasm_tools_semver(wasm_tools)
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    out_wasm = BUNDLE_DIR / "libffi_w64.wasm"
    _wrap_bundle_component(
        core_wasm,
        exports,
        wasm_tools=wasm_tools,
        allow_simd128=False,
        source_commit=source_commit,
        out_wasm=out_wasm,
    )
    _write_manifest(
        BUNDLE_DIR,
        name="libffi_w64",
        version=PARRU_RELEASE,
        artifact_name="libffi_w64.wasm",
        exports=exports,
        min_linear_memory_bytes=16 * 1024 * 1024,
        isa_extensions=(),
        source_commit=source_commit,
        clang_version=clang_version,
        lld_version=lld_version,
        wt_version=wt_version,
        built_at_utc=built_at,
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "bundle",
            str(BUNDLE_DIR / "manifest.json"),
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"libffi_w64 verify failed:\n{proc.stderr}\n{proc.stdout}")
    print(f"OK libffi_w64.wasm {out_wasm.stat().st_size}B sha256={_sha256_file(out_wasm)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
