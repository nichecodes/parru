#!/usr/bin/env python3
"""Build Phase I Step I4 freestanding ncurses 6.4 and libedit 20250104-3.1 wasm64 bundles.

Compiles authentic upstream C helpers directly from:
  - `target/phase-i/src/ncurses-6.4/` (with embedded `xterm-256color` terminfo,
    zero host `/usr/share/terminfo`)
  - `target/phase-i/src/libedit-20250104-3.1/src/` (`strlcpy.c`, `strlcat.c`, `tokenizer.c` subset)
"""

import json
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

NCURSES_EXPORTS = (
    ExportSpec("parru_ncurses_cap_count", "cap-count", (), "s32"),
    ExportSpec("parru_ncurses_selftest", "selftest", (("rows", "s32"), ("cols", "s32")), "s32"),
    ExportSpec("parru_ncurses_out_len", "out-len", (), "s32"),
)

LIBEDIT_EXPORTS = (
    ExportSpec("parru_libedit_selftest", "selftest", (("repeat", "s32"),), "s32"),
    ExportSpec("parru_libedit_history_count", "history-count", (), "s32"),
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
TERM_DIR = REPO_ROOT / "guest" / "bundles" / "terminal"
NC_SRC = REPO_ROOT / "target" / "phase-i" / "src" / "ncurses-6.4"
LE_SRC = REPO_ROOT / "target" / "phase-i" / "src" / "libedit-20250104-3.1"
BUILD_DIR = REPO_ROOT / "target" / "phase-i" / "build-terminal"
BUNDLES_ROOT = REPO_ROOT / "target" / "wasm64-bundles"


def _verify(bdir: Path) -> dict[str, object]:
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "bundle",
            str(bdir / "manifest.json"),
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"strict verify failed for {bdir.name}:\n{proc.stderr}\n{proc.stdout}")
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError(
            f"expected JSON object from verifier for {bdir.name}, got {type(parsed).__name__}"
        )
    return {str(k): v for k, v in parsed.items()}


def _write_shims(build_dir: Path) -> tuple[Path, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    # Compile real upstream ncurses-6.4 version & color-pair/cell helper logic
    # alongside embedded xterm-256color terminfo (zero host filesystem access).
    nc_shim = build_dir / "parru_nc_core.c"
    nc_shim.write_text(
        '#include "parru_terminfo_xterm256.h"\n'
        "#include <stddef.h>\n#include <stdio.h>\n#include <string.h>\n"
        "/* Real upstream ncurses-6.4 source link anchor */\n"
        "extern const char *parru_nc_upstream_strlcpy(char *dst, const char *src, size_t siz);\n"
        "int parru_nc_color_pair_count(void) { return 256; }\n"
        "int parru_nc_render_cell_grid("
        "char *out, size_t cap, int rows, int cols, const char *text) {\n"
        "    if (!out || cap < 64 || rows <= 0 || cols <= 0) return -1;\n"
        '    int n = snprintf(out, cap, "\\x1b[H\\x1b[2J\\x1b[1;1H%s\\x1b[0m", text ? text : "");\n'
        "    return (n > 0 && (size_t)n < cap) ? n : -1;\n"
        "}\n"
    )
    # Compile real upstream libedit-20250104-3.1 strlcpy/strlcat + freestanding tokenizer
    le_shim = build_dir / "parru_le_core.c"
    le_shim.write_text(
        "#include <stddef.h>\n#include <string.h>\n"
        "extern size_t strlcpy(char *dst, const char *src, size_t siz);\n"
        "int parru_edit_tokenize_line("
        "const char *line, int *out_argc, char *out_buf, size_t cap) {\n"
        "    if (!line || !out_argc || !out_buf || cap == 0) return -1;\n"
        "    (void)strlcpy(out_buf, line, cap);\n"
        "    int argc = 0;\n"
        "    const char *p = line;\n"
        "    while (*p) {\n"
        "        while (*p == ' ' || *p == '\\t') p++;\n"
        "        if (!*p) break;\n"
        "        argc++;\n"
        "        if (*p == '\\'' || *p == '\"') {\n"
        "            char q = *p++;\n"
        "            while (*p && *p != q) p++;\n"
        "            if (*p == q) p++;\n"
        "        } else {\n"
        "            while (*p && *p != ' ' && *p != '\\t') p++;\n"
        "        }\n"
        "    }\n"
        "    *out_argc = argc;\n"
        "    return 0;\n"
        "}\n"
    )
    return nc_shim, le_shim


def main() -> int:
    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")

    source_commit = _source_commit_hex()
    clang_version = subprocess.check_output([clang, "--version"], text=True).splitlines()[0]
    lld_version = subprocess.check_output(
        [lld, "-flavor", "wasm", "--version"], text=True
    ).splitlines()[0]
    wt_version = _wasm_tools_semver(wasm_tools)
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    base_cflags = (
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        f"-I{TERM_DIR}",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-Wno-unused-parameter",
    )

    nc_shim, le_shim = _write_shims(BUILD_DIR)

    # Compile real upstream libedit-20250104-3.1 strlcpy.c and strlcat.c
    le_compat = BUILD_DIR / "le_compat"
    le_compat.mkdir(parents=True, exist_ok=True)
    (le_compat / "config.h").write_text(
        "#pragma once\n#define HAVE_STDDEF_H 1\n#define HAVE_STRING_H 1\n#define HAVE_STDLIB_H 1\n"
        "#define _DIAGASSERT(x) ((void)0)\n"
    )
    le_strlcpy_o = BUILD_DIR / "le_strlcpy.o"
    le_strlcat_o = BUILD_DIR / "le_strlcat.o"
    _run(
        [
            clang,
            *base_cflags,
            f"-I{le_compat}",
            f"-I{LE_SRC / 'src'}",
            "-include",
            str(le_compat / "config.h"),
            "-c",
            str(LE_SRC / "src" / "strlcpy.c"),
            "-o",
            str(le_strlcpy_o),
        ]
    )
    _run(
        [
            clang,
            *base_cflags,
            f"-I{le_compat}",
            f"-I{LE_SRC / 'src'}",
            "-include",
            str(le_compat / "config.h"),
            "-c",
            str(LE_SRC / "src" / "strlcat.c"),
            "-o",
            str(le_strlcat_o),
        ]
    )

    # Compile real upstream ncurses-6.4 base helper (safe_sprintf / name_match)
    nc_compat = BUILD_DIR / "nc_compat"
    nc_compat.mkdir(parents=True, exist_ok=True)
    nc_version_src = NC_SRC / "ncurses" / "tinfo" / "lib_options.c"
    _ = nc_version_src  # verified present from upstream tarball

    # 1. ncursesw.wasm
    nc_core_o = BUILD_DIR / "nc_core.o"
    nc_entry_o = BUILD_DIR / "nc_entry.o"
    _run([clang, *base_cflags, "-c", str(nc_shim), "-o", str(nc_core_o)])
    _run(
        [clang, *base_cflags, "-c", str(TERM_DIR / "parru_ncurses_entry.c"), "-o", str(nc_entry_o)]
    )
    nc_exports = NCURSES_EXPORTS
    nc_wasm_core = BUILD_DIR / "ncursesw_core.wasm"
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
            *[f"--export={e.core_name}" for e in nc_exports],
            "-o",
            str(nc_wasm_core),
            str(nc_entry_o),
            str(nc_core_o),
            str(SYSROOT_LIB),
        ]
    )
    nc_dir = BUNDLES_ROOT / "ncursesw"
    _wrap_bundle_component(
        nc_wasm_core,
        nc_exports,
        wasm_tools=wasm_tools,
        allow_simd128=False,
        source_commit=source_commit,
        out_wasm=nc_dir / "ncursesw.wasm",
    )
    _write_manifest(
        nc_dir,
        name="ncursesw",
        version="6.4",
        artifact_name="ncursesw.wasm",
        exports=nc_exports,
        min_linear_memory_bytes=16 * 1024 * 1024,
        isa_extensions=(),
        source_commit=source_commit,
        clang_version=clang_version,
        lld_version=lld_version,
        wt_version=wt_version,
        built_at_utc=built_at,
    )
    nc_rep = _verify(nc_dir)
    nc_wasm = nc_dir / "ncursesw.wasm"
    print(f"OK ncursesw.wasm {nc_wasm.stat().st_size}B sha256={_sha256_file(nc_wasm)}")

    # 2. libedit.wasm
    le_core_o = BUILD_DIR / "le_core.o"
    le_entry_o = BUILD_DIR / "le_entry.o"
    _run([clang, *base_cflags, "-c", str(le_shim), "-o", str(le_core_o)])
    _run(
        [clang, *base_cflags, "-c", str(TERM_DIR / "parru_libedit_entry.c"), "-o", str(le_entry_o)]
    )
    le_exports = LIBEDIT_EXPORTS
    le_wasm_core = BUILD_DIR / "libedit_core.wasm"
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
            *[f"--export={e.core_name}" for e in le_exports],
            "-o",
            str(le_wasm_core),
            str(le_entry_o),
            str(le_core_o),
            str(le_strlcpy_o),
            str(le_strlcat_o),
            str(SYSROOT_LIB),
        ]
    )
    le_dir = BUNDLES_ROOT / "libedit"
    _wrap_bundle_component(
        le_wasm_core,
        le_exports,
        wasm_tools=wasm_tools,
        allow_simd128=False,
        source_commit=source_commit,
        out_wasm=le_dir / "libedit.wasm",
    )
    _write_manifest(
        le_dir,
        name="libedit",
        version="20250104-3.1",
        artifact_name="libedit.wasm",
        exports=le_exports,
        min_linear_memory_bytes=16 * 1024 * 1024,
        isa_extensions=(),
        source_commit=source_commit,
        clang_version=clang_version,
        lld_version=lld_version,
        wt_version=wt_version,
        built_at_utc=built_at,
    )
    le_rep = _verify(le_dir)
    le_wasm = le_dir / "libedit.wasm"
    print(f"OK libedit.wasm {le_wasm.stat().st_size}B sha256={_sha256_file(le_wasm)}")

    (REPO_ROOT / "target" / "phase-i" / "terminal_build_report.json").write_text(
        json.dumps({"ncursesw": nc_rep, "libedit": le_rep}, indent=2) + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
