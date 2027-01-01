#!/usr/bin/env python3
"""Build Phase I Step I5 Stage-1 freestanding Wasm64 devtools bundle."""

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
ENTRY_SRC = REPO_ROOT / "guest" / "bundles" / "devtools" / "parru_devtools_entry.c"
BUILD_DIR = REPO_ROOT / "target" / "phase-i" / "build-devtools"
BUNDLE_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "devtools"


def main() -> int:
    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj = BUILD_DIR / "parru_devtools_entry.o"
    _run(
        [
            clang,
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
            "-c",
            str(ENTRY_SRC),
            "-o",
            str(obj),
        ]
    )
    exports = (
        ExportSpec("parru_devtools_selftest", "selftest", (("mode", "s32"),), "s64"),
        ExportSpec("parru_devtools_diag_len", "diag-len", (), "s32"),
        ExportSpec("parru_devtools_diag_byte", "diag-byte", (("idx", "s32"),), "s32"),
    )
    core = BUILD_DIR / "parru_devtools_core.wasm"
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
            str(core),
            str(obj),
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
    out_wasm = BUNDLE_DIR / "parru-devtools-w64.wasm"
    _wrap_bundle_component(
        core,
        exports,
        wasm_tools=wasm_tools,
        allow_simd128=False,
        source_commit=source_commit,
        out_wasm=out_wasm,
    )
    _write_manifest(
        BUNDLE_DIR,
        name="parru_devtools_w64",
        version=PARRU_RELEASE,
        artifact_name="parru-devtools-w64.wasm",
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
        raise RuntimeError(f"devtools verify failed:\n{proc.stderr}\n{proc.stdout}")
    print(f"OK parru-devtools-w64.wasm {out_wasm.stat().st_size}B sha256={_sha256_file(out_wasm)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
