#!/usr/bin/env python3
"""Build freestanding LLVM 24 libc++ for Parru Wasm64 (zero wasi-libc, Wasmtime EH, or v128).

Compiles LLVM 24 `libcxx/src/*.cpp` with:
  - Clang 24 (`--target=wasm64-unknown-unknown -fPIC -O2 -DNDEBUG -fexceptions -frtti`)
  - `-fpass-plugin=target/tools/libparru_l4_cont_pass.so`
  - `_LIBCPP_HAS_THREADS=1`, `_LIBCPP_HAS_THREAD_API_EXTERNAL=1` (cooperative L4 backend)
  - `_LIBCPP_TYPEINFO_COMPARISON_IMPLEMENTATION=2` (cross-DSO strcmp matching)
  - `_LIBCPP_HAS_FILESYSTEM=1` (PatchFS), `_LIBCPP_HAS_LOCALIZATION=1` (C/UTF-8)

Outputs:
  - target/wasm64-sysroot/include/c++/v1/
  - target/wasm64-sysroot/lib/libc++_w64_pic.a
  - target/wasm64-pkgs/libcxx_w64.wasm  (shared dylink.0 runtime bundle)
"""

import hashlib
import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build_l4_cont_pass import OUT_SO as PASS_SO

REPO_ROOT = Path(__file__).resolve().parent.parent
LIBCXX_REPO = REPO_ROOT / "target" / "phase-k" / "llvm24-libcxx"
LIBCXX_SRC = LIBCXX_REPO / "libcxx" / "src"
LIBCXX_INC = LIBCXX_REPO / "libcxx" / "include"
LIBCXXABI_INC = LIBCXX_REPO / "libcxxabi" / "include"
SYSROOT_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_OUT = REPO_ROOT / "target" / "wasm64-sysroot"
CXX_INC_OUT = SYSROOT_OUT / "include" / "c++" / "v1"
OBJ_DIR = REPO_ROOT / "target" / "phase-k" / "obj" / "libcxx_w64"
LIB_OUT = SYSROOT_OUT / "lib" / "libc++_w64_pic.a"
PKG_OUT = REPO_ROOT / "target" / "wasm64-pkgs" / "libcxx_w64.wasm"
EH_ARCHIVE = SYSROOT_OUT / "lib" / "libparru_l4_eh.a"
WASM_TOOLS = Path(shutil.which("wasm-tools") or "wasm-tools")

CONFIG_SITE = """\
#ifndef _LIBCPP___CONFIG_SITE
#define _LIBCPP___CONFIG_SITE

#define _LIBCPP_ABI_VERSION 1
#define _LIBCPP_ABI_NAMESPACE __1
#define _LIBCPP_ABI_NAMESPACE_LEN 3
#define _LIBCPP_ABI_FORCE_ITANIUM 1
#define _LIBCPP_ABI_FORCE_MICROSOFT 0
#define _LIBCPP_HAS_THREADS 1
#define _LIBCPP_HAS_MONOTONIC_CLOCK 1
#define _LIBCPP_HAS_MUSL_LIBC 0
#define _LIBCPP_HAS_THREAD_API_PTHREAD 0
#define _LIBCPP_HAS_THREAD_API_EXTERNAL 1
#define _LIBCPP_HAS_THREAD_API_WIN32 0
#define _LIBCPP_HAS_THREAD_API_C11 0
#define _LIBCPP_HAS_VENDOR_AVAILABILITY_ANNOTATIONS 0
#define _LIBCPP_TYPEINFO_COMPARISON_IMPLEMENTATION 2
#define _LIBCPP_HAS_FILESYSTEM 1
#define _LIBCPP_HAS_RANDOM_DEVICE 1
#define _LIBCPP_HAS_LOCALIZATION 1
#define _LIBCPP_HAS_UNICODE 1
#define _LIBCPP_HAS_WIDE_CHARACTERS 1
#define _LIBCPP_HAS_TIME_ZONE_DATABASE 0
#define _LIBCPP_INSTRUMENTED_WITH_ASAN 0
#define _LIBCPP_HARDENING_MODE_DEFAULT _LIBCPP_HARDENING_MODE_NONE
#define _LIBCPP_ASSERTION_SEMANTIC_DEFAULT _LIBCPP_ASSERTION_SEMANTIC_IGNORE
#define _LIBCPP_LIBC_PICOLIBC 0
#define _LIBCPP_LIBC_NEWLIB 0
#define _LIBCPP_LIBC_LLVM_LIBC 0
#define _LIBCPP_HAS_NO_PLATFORM_WAIT 1
#define _LIBCPP_HAS_OPEN_WITH_LOCKING 0
#ifndef __PARRU_W64__
#  define __PARRU_W64__ 1
#endif

#endif // _LIBCPP___CONFIG_SITE
"""

CORE_SOURCES: tuple[str, ...] = (
    "algorithm.cpp",
    "any.cpp",
    "bind.cpp",
    "call_once.cpp",
    "charconv.cpp",
    "chrono.cpp",
    "condition_variable.cpp",
    "condition_variable_destructor.cpp",
    "error_category.cpp",
    "exception.cpp",
    "expected.cpp",
    "functional.cpp",
    "future.cpp",
    "hash.cpp",
    "memory.cpp",
    "memory_resource.cpp",
    "mutex.cpp",
    "mutex_destructor.cpp",
    "new.cpp",
    "new_handler.cpp",
    "new_helpers.cpp",
    "optional.cpp",
    "random.cpp",
    "random_shuffle.cpp",
    "ryu/d2fixed.cpp",
    "ryu/d2s.cpp",
    "ryu/f2s.cpp",
    "shared_mutex.cpp",
    "stdexcept.cpp",
    "string.cpp",
    "system_error.cpp",
    "thread.cpp",
    "typeinfo.cpp",
    "valarray.cpp",
    "variant.cpp",
    "vector.cpp",
    "verbose_abort.cpp",
    "filesystem/path.cpp",
    "filesystem/directory_entry.cpp",
    "filesystem/filesystem_clock.cpp",
    "filesystem/filesystem_error.cpp",
    "filesystem/int128_builtins.cpp",
    "filesystem/operations.cpp",
    "filesystem/directory_iterator.cpp",
    "ios.cpp",
    "ios.instantiations.cpp",
    "iostream.cpp",
    "locale.cpp",
    "ostream.cpp",
    "regex.cpp",
    "strstream.cpp",
)

FORBIDDEN_RE = re.compile(
    r"\b(?:try_table|throw_ref|exnref|v128\.|i8x16\.|i16x8\.|i32x4\.|i64x2\.|f32x4\.|f64x2\."
    r"|struct\.|array\.|extern\.convert_any)\b"
    r"|^\s*(?:try|throw|catch|catch_all|rethrow)\b",
    re.MULTILINE,
)


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, capture_output=True, text=True)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def install_headers() -> None:
    if CXX_INC_OUT.exists():
        shutil.rmtree(CXX_INC_OUT)
    shutil.copytree(LIBCXX_INC, CXX_INC_OUT)
    for name in ("cxxabi.h", "__cxxabi_config.h"):
        src = LIBCXXABI_INC / name
        if src.is_file():
            shutil.copy2(src, CXX_INC_OUT / name)
    (CXX_INC_OUT / "__config_site").write_text(CONFIG_SITE, encoding="utf-8")
    assertion_handler = LIBCXX_REPO / "libcxx" / "vendor" / "llvm" / "default_assertion_handler.in"
    if assertion_handler.is_file():
        shutil.copy2(assertion_handler, CXX_INC_OUT / "__assertion_handler")
    else:
        (CXX_INC_OUT / "__assertion_handler").write_text(
            "#ifndef _LIBCPP___ASSERTION_HANDLER\n"
            "#define _LIBCPP___ASSERTION_HANDLER\n"
            "#define _LIBCPP_ASSERTION_HANDLER(message) __builtin_trap()\n"
            "#endif\n",
            encoding="utf-8",
        )
    # Install Parru Wasm64 locale base API support backend.
    loc_src = REPO_ROOT / "guest" / "sysroot-w64" / "include_cxx" / "parru_w64_locale_support.h"
    shutil.copy2(loc_src, CXX_INC_OUT / "__locale_dir" / "support" / "parru_w64.h")
    loc_api = CXX_INC_OUT / "__locale_dir" / "locale_base_api.h"
    loc_txt = loc_api.read_text(encoding="utf-8")
    marker = "#  if defined(__APPLE__)"
    if "__PARRU_W64__" not in loc_txt and marker in loc_txt:
        loc_txt = loc_txt.replace(
            marker,
            "#  if defined(__PARRU_W64__)\n"
            "#    include <__locale_dir/support/parru_w64.h>\n"
            "#  elif defined(__APPLE__)",
            1,
        )
        loc_api.write_text(loc_txt, encoding="utf-8")


def _compile_one(rel: str) -> tuple[str, Path | None, str]:
    src = LIBCXX_SRC / rel
    if not src.is_file():
        return (rel, None, f"missing source {src}")
    obj = OBJ_DIR / (rel.replace("/", "_") + ".o")
    if obj.is_file() and obj.stat().st_mtime >= src.stat().st_mtime:
        return (rel, obj, "")
    no_abi_lib = rel in ("stdexcept.cpp", "new_handler.cpp")
    abi_flag = (
        "-D_LIBCPP_BUILDING_HAS_NO_ABI_LIBRARY" if no_abi_lib else "-DLIBCXX_BUILDING_LIBCXXABI"
    )
    cmd = [
        "/usr/bin/clang++-24",
        "--target=wasm64-unknown-unknown",
        "-std=c++23",
        "-fPIC",
        "-O2",
        "-DNDEBUG",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-nostdinc",
        "-nostdinc++",
        "-fexceptions",
        "-frtti",
        f"-fpass-plugin={PASS_SO}",
        "-D_LIBCPP_BUILDING_LIBRARY",
        abi_flag,
        "-D_LIBCPP_HAS_NO_PRAGMA_SYSTEM_HEADER",
        "-D__PARRU_W64__=1",
        *(["-D_POSIX_TIMERS=200809L"] if rel == "chrono.cpp" else []),
        "-isystem",
        str(CXX_INC_OUT),
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(LIBCXX_SRC),
        "-I",
        str(LIBCXX_SRC / "filesystem"),
        "-I",
        str(LIBCXX_REPO / "libc"),
        "-Wno-attributes",
        "-Wno-deprecated-declarations",
        "-Wno-unused-parameter",
        "-Wno-missing-field-initializers",
        "-Wno-sign-compare",
        "-c",
        str(src),
        "-o",
        str(obj),
    ]
    res = _run(cmd)
    if res.returncode != 0:
        return (rel, None, res.stderr.strip()[:600])
    return (rel, obj, "")


def main() -> int:
    install_headers()
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    PKG_OUT.parent.mkdir(parents=True, exist_ok=True)

    objs: list[Path] = []
    errors: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        for rel, obj, err in ex.map(_compile_one, CORE_SOURCES):
            if obj is None:
                errors.append((rel, err))
            else:
                objs.append(obj)

    if errors:
        print(f"FAILED {len(errors)}/{len(CORE_SOURCES)} libc++ sources:")
        for rel, err in errors[:15]:
            print(f"--- {rel} ---\n{err}\n")
        return 1

    # Compile parru_libcxx_eh_bridge.cpp (registers real std::bad_alloc into main guest).
    bridge_src = REPO_ROOT / "guest" / "sysroot-w64" / "src" / "parru_libcxx_eh_bridge.cpp"
    bridge_obj = OBJ_DIR / "parru_libcxx_eh_bridge.o"
    r_br = _run(
        [
            "/usr/bin/clang++-24",
            "--target=wasm64-unknown-unknown",
            "-std=c++23",
            "-fPIC",
            "-O2",
            "-DNDEBUG",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-nostdinc",
            "-nostdinc++",
            "-fexceptions",
            "-frtti",
            "-isystem",
            str(CXX_INC_OUT),
            "-isystem",
            str(SYSROOT_INC),
            "-c",
            str(bridge_src),
            "-o",
            str(bridge_obj),
        ]
    )
    if r_br.returncode != 0:
        raise RuntimeError(f"eh bridge compile failed:\n{r_br.stderr}")

    if LIB_OUT.exists():
        LIB_OUT.unlink()
    res = _run(["/usr/bin/ar", "rcs", str(LIB_OUT), *[str(o) for o in objs]])
    if res.returncode != 0:
        raise RuntimeError(f"ar failed:\n{res.stderr}")

    # SINGLE-INSTANCE L4-OS STATE INVARIANT:
    # Link ONLY parru_l4_rtti_pic.o + parru_libcxx_eh_bridge.o + libc++_w64_pic.a.
    # DO NOT link parru_l4_cont_eh_pic.o here — libcxx_w64.wasm imports
    # __parru_cont_mode, __cxa_*, parru_l4_cont_*, parru_l4_eh_*, parru_l4_tls_*
    # from "env" (exported once by parru-cpython-dyn*.wasm).
    # The freestanding sysroot can be built without RTTI. Its vtable alone
    # cannot resolve typeid(std::type_info) in pybind11 extensions.
    rtti_obj = OBJ_DIR / "parru_l4_rtti_pic.o"
    rtti = _run(
        [
            "/usr/bin/clang++-24",
            "--target=wasm64-unknown-unknown",
            "-std=c++23",
            "-O2",
            "-fPIC",
            "-ffreestanding",
            "-frtti",
            "-fno-exceptions",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-nostdinc",
            "-nostdinc++",
            "-isystem",
            str(SYSROOT_INC),
            "-c",
            str(REPO_ROOT / "guest/sysroot-w64/src/parru_l4_rtti.cpp"),
            "-o",
            str(rtti_obj),
        ]
    )
    if rtti.returncode != 0:
        raise RuntimeError(f"RTTI compile failed: {rtti.stderr}")
    # Export all defined libc++/RTTI/bridge symbols explicitly so dylink.0 side modules
    # resolve std::__1::*, __cxxabiv1::*, and parru_libcxx_register_eh_bridge cleanly.
    nm_res = _run(
        [
            "/usr/bin/llvm-nm-24",
            "--defined-only",
            "--extern-only",
            "--format=just-symbols",
            str(LIB_OUT),
            str(rtti_obj),
            str(bridge_obj),
        ]
    )
    if nm_res.returncode != 0:
        raise RuntimeError(f"llvm-nm-24 failed:\n{nm_res.stderr}")
    skip_exports = {
        "__wasm_call_ctors",
        "__wasm_apply_data_relocs",
        "__dso_handle",
        "__stack_pointer",
        "__parru_cont_mode",
        "_start",
        # Keep main guest's global new/delete/terminate/cxa_atexit unified if already exported.
    }
    def_syms = sorted(
        {
            line.strip()
            for line in nm_res.stdout.splitlines()
            if line.strip()
            and not line.startswith((".L", " "))
            and not line.endswith(":")
            and line.strip() not in skip_exports
            and not line.strip().startswith(
                (
                    "parru_l4_cont_",
                    "parru_l4_eh_",
                    "parru_l4_tls_",
                    "parru_l4_arena_",
                    "__cxa_",
                )
            )
        }
    )
    rsp_path = OBJ_DIR / "libcxx_w64_exports.rsp"
    rsp_path.write_text(
        "\n".join(f"--export-if-defined={s}" for s in def_syms) + "\n", encoding="utf-8"
    )
    ld_cmd = [
        "/usr/bin/wasm-ld-24",
        "-mwasm64",
        "--shared",
        "--Bsymbolic",
        "--experimental-pic",
        "--export-dynamic",
        "--export=_ZTISt9type_info",
        f"@{rsp_path}",
        "--whole-archive",
        str(LIB_OUT),
        "--no-whole-archive",
        str(rtti_obj),
        str(bridge_obj),
        "--allow-undefined",
        "-o",
        str(PKG_OUT),
    ]
    res = _run(ld_cmd)
    if res.returncode != 0:
        raise RuntimeError(f"libcxx_w64.wasm link failed:\n{res.stderr}")

    val = _run([str(WASM_TOOLS), "validate", "--features=memory64", str(PKG_OUT)])
    if val.returncode != 0:
        raise RuntimeError(f"wasm-tools validate failed:\n{val.stderr}")
    wat = _run([str(WASM_TOOLS), "print", str(PKG_OUT)])
    bad = FORBIDDEN_RE.findall(wat.stdout)
    if bad:
        raise RuntimeError(f"forbidden opcodes in libcxx_w64.wasm: {sorted(set(bad))[:10]}")

    print(
        json.dumps(
            {
                "archive": str(LIB_OUT.relative_to(REPO_ROOT)),
                "archive_bytes": LIB_OUT.stat().st_size,
                "archive_sha256": _sha256(LIB_OUT),
                "bundle": str(PKG_OUT.relative_to(REPO_ROOT)),
                "bundle_bytes": PKG_OUT.stat().st_size,
                "bundle_sha256": _sha256(PKG_OUT),
                "object_count": len(objs),
                "requested_exports": len(def_syms),
                "forbidden_opcodes": 0,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
