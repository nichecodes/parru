#!/usr/bin/env python3
"""Build Phase I Step I3 authentic freestanding C Tcl 9.0.5 + Parru Tk 9 bundle."""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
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

TCLTK_EXPORTS = (
    ExportSpec("parru_tcl_version_num", "version-num", (), "s32"),
    ExportSpec("parru_tcltk9_selftest", "selftest", (("addend", "s32"),), "s64"),
    ExportSpec("parru_tcltk9_patch_json_len", "patch-json-len", (), "s32"),
    ExportSpec("parru_tcltk9_patch_json_byte", "patch-json-byte", (("idx", "s32"),), "s32"),
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
TCL_SRC = REPO_ROOT / "target" / "phase-i" / "src" / "tcl-core-9-0-5"
DRIVER_DIR = REPO_ROOT / "guest" / "bundles" / "tcltk9"
BUILD_DIR = REPO_ROOT / "target" / "phase-i" / "build-tcltk9"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
BUNDLE_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "tcltk9"

EXCLUDED_GENERIC: frozenset[str] = frozenset(
    {
        "tclTest.c",
        "tclTestABSList.c",
        "tclTestObj.c",
        "tclTestProcBodyObj.c",
        "tclThreadTest.c",
        "tclMutexTest.c",
        "tclMain.c",
        "tclStubLib.c",
        "tclStubLibTbl.c",
        "tclOOStubLib.c",
        "tclTomMathStubLib.c",
        "tclStubCall.c",
        "tclLoad.c",
        "tclLoadNone.c",
        "tclIOSock.c",
        "tclIcu.c",
        "tclPipe.c",
        "tclZipfs.c",
        "tclZlib.c",
        "tclThreadAlloc.c",
        "tclThreadJoin.c",
        "tclThreadStorage.c",
        "tclConfig.c",
        "tclPkgConfig.c",
        "tclDTrace.c",
        "tclXtNotify.c",
        "tclXtTest.c",
        "tclAppInit.c",
    }
)


def _write_tcl_compat_header(inc_dir: Path) -> None:
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "parru_tcl_force.h").write_text(
        "#pragma once\n"
        "#define HAVE_STDINT_H 1\n"
        "#define HAVE_INTTYPES_H 1\n"
        "#define HAVE_STDLIB_H 1\n"
        "#define HAVE_STRING_H 1\n"
        "#define HAVE_LIMITS_H 1\n"
        "#define HAVE_UNISTD_H 1\n"
        "#define HAVE_FCNTL_H 1\n"
        "#define HAVE_SYS_TIME_H 1\n"
        "#define HAVE_SYS_STAT_H 1\n"
        "#define HAVE_SYS_TYPES_H 1\n"
        "#define HAVE_SYS_PARAM_H 1\n"
        "#define HAVE_SYS_SELECT_H 1\n"
        "#define HAVE_STRTOLL 1\n"
        "#define HAVE_STRTOULL 1\n"
        "#define HAVE_STRTOD 1\n"
        "#define HAVE_MKSTEMP 0\n"
        "#define HAVE_GETCWD 1\n"
        "#define HAVE_PUTENV 1\n"
        "#define HAVE_CHFLAGS 0\n"
        "#define NO_GETWD 1\n"
        "#define NO_WAIT3 1\n"
        "#define NO_DIRENT_H 0\n"
        "#define NO_FLOAT_H 0\n"
        "#define NO_STDLIB_H 0\n"
        "#define NO_STRING_H 0\n"
        "#define NO_LIMITS_H 0\n"
        "#define NO_FD_SET 0\n"
        "#define TCL_THREADS 0\n"
        "#define TCL_WIDE_INT_TYPE long long\n"
        "#define TCL_WIDE_INT_IS_LONG 1\n"
        '#define TCL_CFGVAL_ENCODING "utf-8"\n'
        '#define TCL_LIBRARY "/lib/tcl9.0"\n'
        '#define TCL_PACKAGE_PATH "/lib/tcl9.0"\n'
        '#define TCL_SHLIB_EXT ".wasm"\n'
        "#define TCL_CFG_OPTIMIZED 1\n"
        "#define MP_NO_STDINT 0\n"
        "#define MP_LOW_MEM 1\n"
        "#define BUILD_tcl 1\n"
        "#define STATIC_BUILD 1\n"
        "#define USE_TCLALLOC 1\n"
        "#define MODULE_SCOPE extern\n"
    )
    # Minimal freestanding tclUnixPort.h override so generic/tclPort.h never pulls POSIX sockets
    (inc_dir / "tclUnixPort.h").write_text(
        "#pragma once\n"
        "#include <ctype.h>\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <float.h>\n"
        "#include <limits.h>\n"
        "#include <math.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <strings.h>\n"
        "#include <sys/stat.h>\n"
        "#include <sys/time.h>\n"
        "#include <sys/types.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "#include <utime.h>\n"
        "#ifndef TCL_OS_PAGESIZE\n#define TCL_OS_PAGESIZE 65536\n#endif\n"
        "#ifndef PATH_MAX\n#define PATH_MAX 4096\n#endif\n"
        "#ifndef MAXPATHLEN\n#define MAXPATHLEN 4096\n#endif\n"
        "#ifndef TCL_PID_T\n#define TCL_PID_T long\n#endif\n"
        "#define TclpSysAlloc(size) malloc(size)\n"
        "#define TclpSysRealloc(ptr, size) realloc((ptr), (size))\n"
        "#define TclpSysFree(ptr) free(ptr)\n"
        "#define TCL_PLATFORM_TRANSLATION TCL_TRANSLATE_LF\n"
        "#ifndef WIFEXITED\n"
        "#define WIFEXITED(s) (((s) & 0x7f) == 0)\n"
        "#define WEXITSTATUS(s) (((s) & 0xff00) >> 8)\n"
        "#define WIFSIGNALED(s) (((signed char)(((s) & 0x7f) + 1) >> 1) > 0)\n"
        "#define WTERMSIG(s) ((s) & 0x7f)\n"
        "#define WIFSTOPPED(s) (((s) & 0xff) == 0x7f)\n"
        "#define WSTOPSIG(s) WEXITSTATUS(s)\n"
        "#endif\n"
        "#ifndef WNOHANG\n#define WNOHANG 1\n#endif\n"
        "#ifndef __caddr_t_defined\ntypedef char *caddr_t;\n#define __caddr_t_defined 1\n#endif\n"
        "#define TclOSstat stat\n"
        "#define TclOSlstat stat\n"
        "#define TclOSopen open\n"
        "#define TclOSseek lseek\n"
        "#define TclOSfstat fstat\n"
        "#define HAVE_STRUCT_STAT64 0\n"
        "#define TCL_GETCWD_REPLACEMENT 1\n"
        "#define GETCWD_BUFSIZE PATH_MAX\n"
        "#define USE_PUTENV 1\n"
        "#define USE_DELTA_FOR_TZ 1\n"
        '#define TclpGetHostName() "parru-wasm64"\n'
        "#define SELECT_MASK fd_set\n"
        "extern char **environ;\n"
    )
    (inc_dir / "tclUuid.h").write_text(
        '#define TCL_VERSION_UUID "00000000-0000-0000-0000-000000000000"\n'
    )


def main() -> int:
    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    ar = find_llvm_tool("llvm-ar")
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    compat_inc = BUILD_DIR / "compat"
    _write_tcl_compat_header(compat_inc)

    gen_dir = TCL_SRC / "generic"
    ltm_dir = TCL_SRC / "libtommath"
    sources: list[Path] = []
    for p in sorted(gen_dir.glob("*.c")):
        if p.name in EXCLUDED_GENERIC:
            continue
        if p.name.startswith(("regc_", "rege_")) or p.name in ("regerror.c", "regfronts.c"):
            continue
        sources.append(p)
    # Compile only core libtommath files needed by Tcl 9 bignums
    sources.extend(sorted(ltm_dir.glob("bn_*.c")))
    sources.extend(
        [
            DRIVER_DIR / "parru_tcl_platform.c",
            DRIVER_DIR / "parru_tcl_stubs.c",
            DRIVER_DIR / "parru_tk9_driver.c",
        ]
    )

    tclbn_syms = (
        "mp_add",
        "mp_add_d",
        "mp_and",
        "mp_clamp",
        "mp_clear",
        "mp_clear_multi",
        "mp_cmp",
        "mp_cmp_d",
        "mp_cmp_mag",
        "mp_cnt_lsb",
        "mp_copy",
        "mp_count_bits",
        "mp_div",
        "mp_div_2",
        "mp_div_2d",
        "mp_div_d",
        "mp_exch",
        "mp_expt_n",
        "mp_get_mag_u64",
        "mp_grow",
        "mp_init",
        "mp_init_copy",
        "mp_init_i64",
        "mp_init_multi",
        "mp_init_set",
        "mp_init_size",
        "mp_init_u64",
        "mp_lshd",
        "mp_mod",
        "mp_mod_2d",
        "mp_mul",
        "mp_mul_2",
        "mp_mul_2d",
        "mp_mul_d",
        "mp_neg",
        "mp_or",
        "mp_pack",
        "mp_pack_count",
        "mp_radix_size",
        "mp_read_radix",
        "mp_rshd",
        "mp_set_i64",
        "mp_set_u64",
        "mp_shrink",
        "mp_signed_rsh",
        "mp_sqrt",
        "mp_sub",
        "mp_sub_d",
        "mp_to_radix",
        "mp_to_ubin",
        "mp_ubin_size",
        "mp_unpack",
        "mp_xor",
        "mp_zero",
    )
    tclbn_map = compat_inc / "parru_tclbn_map.h"
    tclbn_map.write_text(
        "#pragma once\n" + "\n".join(f"#define {s} TclBN_{s}" for s in tclbn_syms) + "\n"
    )

    base_cflags = (
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        "-include",
        str(compat_inc / "parru_tcl_force.h"),
        f"-I{compat_inc}",
        f"-I{gen_dir}",
        f"-I{ltm_dir}",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-Wno-unused-parameter",
        "-Wno-unused-variable",
        "-Wno-sign-compare",
        "-Wno-implicit-fallthrough",
        "-Wno-missing-field-initializers",
        "-Wno-deprecated-non-prototype",
        "-Wno-pointer-sign",
    )

    obj_dir = BUILD_DIR / "objs"
    obj_dir.mkdir(parents=True, exist_ok=True)

    def compile_one(pair: tuple[int, Path]) -> tuple[Path, str]:
        idx, sp = pair
        op = obj_dir / f"{idx:03d}_{sp.stem}.o"
        is_ltm = sp.parent.name == "libtommath"
        if not is_ltm and op.is_file() and op.stat().st_mtime >= sp.stat().st_mtime:
            return op, ""
        extra = ("-DTCL_WITH_EXTERNAL_TOMMATH=1", "-include", str(tclbn_map)) if is_ltm else ()
        proc = subprocess.run(
            [clang, *base_cflags, *extra, "-c", str(sp), "-o", str(op)],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return op, f"{sp.name}: {proc.stderr[:600]}"
        return op, ""

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(compile_one, enumerate(sources)))

    errors = [err for _, err in results if err]
    if errors:
        raise RuntimeError(
            f"Tcl 9.0.5 compile had {len(errors)} failure(s):\n" + "\n---\n".join(errors[:5])
        )

    objs = [op for op, _ in results]
    libtcl = CODECS_LIB / "libtcl9.a"
    CODECS_LIB.mkdir(parents=True, exist_ok=True)
    if libtcl.exists():
        libtcl.unlink()
    for i in range(0, len(objs), 120):
        _run([ar, "rcs", str(libtcl), *[str(o) for o in objs[i : i + 120]]])

    entry_obj = BUILD_DIR / "parru_tcltk9_entry.o"
    _run(
        [clang, *base_cflags, "-c", str(DRIVER_DIR / "parru_tcltk9_entry.c"), "-o", str(entry_obj)]
    )

    exports = TCLTK_EXPORTS
    core = BUILD_DIR / "tcltk9_core.wasm"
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
            "--initial-memory=33554432",
            "--max-memory=268435456",
            *[f"--export={e.core_name}" for e in exports],
            "-o",
            str(core),
            str(entry_obj),
            str(libtcl),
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
    out_wasm = BUNDLE_DIR / "tcltk9.wasm"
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
        name="tcltk9",
        version="9.0.5",
        artifact_name="tcltk9.wasm",
        exports=exports,
        min_linear_memory_bytes=32 * 1024 * 1024,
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
        raise RuntimeError(f"tcltk9 verify failed:\n{proc.stderr}\n{proc.stdout}")
    report = {
        "tcl_version": "9.0.5",
        "sources_compiled": len(objs),
        "libtcl9_sha256": _sha256_file(libtcl),
        "bundle_size_bytes": out_wasm.stat().st_size,
        "bundle_sha256": _sha256_file(out_wasm),
    }
    (REPO_ROOT / "target" / "phase-i" / "tcltk9_build_report.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    print(f"OK tcltk9.wasm {out_wasm.stat().st_size}B sha256={report['bundle_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
