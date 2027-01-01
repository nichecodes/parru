#!/usr/bin/env python3
"""Build real upstream Apache Arrow 27.0.0 + pyarrow 27.0.0 for Parru Wasm64 dylink.0.

Key architecture invariants:
- Pure Clang 24.0.0git freestanding Wasm64 (`-mno-simd128 -mno-relaxed-simd`, zero `v128`).
- Freestanding LLVM 24 `libc++` (`libcxx_w64.wasm`) + L4-OS EH pass (`PARRU_PASS_EH_ONLY=1`).
- Zero Emscripten, zero `wasi-libc`, zero Binaryen, zero jemalloc/mimalloc, zero threads.
- `arrow::default_memory_pool()` returns `ParruL4MemoryPool` (`backend_name() == "parru_l4"`).
- Real upstream codecs (Snappy 1.2.2 compiled from source; zlib/zstd/bz2/lzma imported from
  `parru-cpython-dyn.wasm` exports), Thrift 0.25.0 (5 core files, zero Boost/sockets),
  simdjson 5.2.0 scalar fallback (`-DSIMDJSON_IMPLEMENTATION_FALLBACK=1`),
  uriparser 1.0.2, flatbuffers 24.3.6, rapidjson, Arrow Compute/IPC/Feather/CSV/JSON/FS,
  and Parquet (with `encryption_internal_nossl.cc`).
- Cythonizes `pyarrow/{lib,_compute,_parquet,_feather,_csv,_json,_fs}.pyx` with Cython
  and links a single `libparru_pkg_pyarrow_scalar.wasm` + `parru-pyarrow-site.zip`.
"""

import argparse
import concurrent.futures
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_wasm64_pkg_recipes as pkg  # noqa: E402
from clang_toolchain import find_clang  # noqa: E402

EXTRACT_DIR = REPO_ROOT / "target" / "phase-k" / "extracted"
ARROW_ROOT = EXTRACT_DIR / "arrow-apache-arrow-27.0.0"
ARROW_SRC = ARROW_ROOT / "cpp" / "src"
PYARROW_ROOT = EXTRACT_DIR / "pyarrow-27.0.0"
PYARROW_PY = PYARROW_ROOT / "pyarrow"
PYARROW_CPP = PYARROW_PY / "src"
SNAPPY_ROOT = EXTRACT_DIR / "snappy-1.2.2"
THRIFT_ROOT = EXTRACT_DIR / "thrift-0.25.0"
SIMDJSON_ROOT = EXTRACT_DIR / "simdjson-5.2.0"
URIPARSER_ROOT = EXTRACT_DIR / "uriparser-1.0.2"
FLATBUFFERS_INC = EXTRACT_DIR / "flatbuffers-24.3.6" / "include"
RAPIDJSON_INC = EXTRACT_DIR / "rapidjson-232389d4f1012dddec4ef84861face2d2ba85709" / "include"
PARRU_POOL_CC = REPO_ROOT / "guest" / "recipes" / "pyarrow_parru" / "parru_l4_memory_pool.cc"
CYTHON_BIN = REPO_ROOT / "target" / "phase-j" / "build-venv" / "bin" / "cython"
NUMPY_WASM = REPO_ROOT / "target" / "wasm64-bundles" / "dylink" / "libparru_numpy_scalar.wasm"

GEN_DIR = REPO_ROOT / "target" / "phase-k" / "pyarrow_gen"
OBJ_DIR = REPO_ROOT / "target" / "phase-k" / "obj" / "pyarrow"

ARROW_VERSION = "27.0.0"
CYTHON_MODULES = [
    ("lib", "pyarrow.lib", "PyInit_lib"),
    ("_compute", "pyarrow._compute", "PyInit__compute"),
    ("_parquet", "pyarrow._parquet", "PyInit__parquet"),
    ("_feather", "pyarrow._feather", "PyInit__feather"),
    ("_csv", "pyarrow._csv", "PyInit__csv"),
    ("_json", "pyarrow._json", "PyInit__json"),
    ("_fs", "pyarrow._fs", "PyInit__fs"),
]

# Ensure EH-only mode in the LLVM 24 IR pass plugin for pyarrow (no coroutine shadow stacks).
os.environ["PARRU_PASS_EH_ONLY"] = "1"  # noqa: S105


def _write_if_changed(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == content:
        return
    path.write_text(content, encoding="utf-8")


def _generate_headers() -> Path:
    inc = GEN_DIR / "include"
    inc.mkdir(parents=True, exist_ok=True)

    _write_if_changed(
        inc / "arrow" / "util" / "config.h",
        f"""\
#pragma once
#define ARROW_VERSION_MAJOR 27
#define ARROW_VERSION_MINOR 0
#define ARROW_VERSION_PATCH 0
#define ARROW_VERSION \\
  ((ARROW_VERSION_MAJOR * 1000) + ARROW_VERSION_MINOR) * 1000 + ARROW_VERSION_PATCH
#define ARROW_VERSION_STRING "{ARROW_VERSION}"
#define ARROW_SO_VERSION "2700"
#define ARROW_FULL_SO_VERSION "2700.0.0"
#define ARROW_CXX_COMPILER_ID "Clang"
#define ARROW_CXX_COMPILER_VERSION "24.0.0"
#define ARROW_BUILD_TYPE "RELEASE"
#define ARROW_PACKAGE_KIND "parru-wasm64"
#define ARROW_COMPUTE 1
#define ARROW_CSV 1
#define ARROW_FILESYSTEM 1
#define ARROW_IPC 1
#define ARROW_JSON 1
#define ARROW_PARQUET 1
#define ARROW_USE_NATIVE_INT128 1
#define ARROW_WITH_BZ2 1
#define ARROW_WITH_SNAPPY 1
#define ARROW_WITH_ZLIB 1
#define ARROW_WITH_ZSTD 1
""",
    )
    _write_if_changed(
        inc / "arrow" / "util" / "config_internal.h",
        """\
#pragma once
#define ARROW_CXX_COMPILER_FLAGS "-O2 -mno-simd128"
#define ARROW_GIT_ID "parru"
#define ARROW_GIT_DESCRIPTION "apache-arrow-27.0.0-parru-wasm64"
""",
    )
    _write_if_changed(
        inc / "parquet" / "parquet_version.h",
        f"""\
#ifndef PARQUET_VERSION_H
#define PARQUET_VERSION_H
#define PARQUET_VERSION_MAJOR 27
#define PARQUET_VERSION_MINOR 0
#define PARQUET_VERSION_PATCH 0
#define PARQUET_SO_VERSION "2700"
#define PARQUET_FULL_SO_VERSION "2700.0.0"
#define CREATED_BY_VERSION "parquet-cpp-arrow version {ARROW_VERSION}"
#endif
""",
    )
    _write_if_changed(
        inc / "arrow" / "python" / "config_internal.h",
        """\
#ifndef PYARROW_BUILD_TYPE
#define PYARROW_BUILD_TYPE "RELEASE"
#endif
""",
    )
    _write_if_changed(
        inc / "snappy-stubs-public.h",
        """\
#ifndef THIRD_PARTY_SNAPPY_OPENSOURCE_SNAPPY_STUBS_PUBLIC_H_
#define THIRD_PARTY_SNAPPY_OPENSOURCE_SNAPPY_STUBS_PUBLIC_H_
#include <cstddef>
#define SNAPPY_MAJOR 1
#define SNAPPY_MINOR 2
#define SNAPPY_PATCHLEVEL 2
#define SNAPPY_VERSION ((SNAPPY_MAJOR << 16) | (SNAPPY_MINOR << 8) | SNAPPY_PATCHLEVEL)
namespace snappy {
struct iovec {
  void* iov_base;
  size_t iov_len;
};
}  // namespace snappy
#endif
""",
    )
    _write_if_changed(
        inc / "thrift" / "thrift-config.h",
        """\
#ifndef THRIFT_THRIFT_CONFIG_H_
#define THRIFT_THRIFT_CONFIG_H_
#define PACKAGE_VERSION "0.25.0"
#define THRIFT_VERSION "0.25.0"
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_STDINT_H 1
#define HAVE_STRING_H 1
#define HAVE_STRERROR_R 1
#define HAVE_SYS_TIME_H 1
#define HAVE_UNISTD_H 1
#define SIGNED_RIGHT_SHIFT_IS 1
#define ARITHMETIC_RIGHT_SHIFT 1
#define THRIFT_LITTLE_ENDIAN 1234
#define __THRIFT_BYTE_ORDER 1234
#define __THRIFT_LITTLE_ENDIAN 1234
#define __THRIFT_BIG_ENDIAN 0
#endif
""",
    )
    _write_if_changed(
        inc / "thrift" / "config.h",
        '#include "thrift/thrift-config.h"\n',
    )
    # Little-endian byte-order macros (pure compiler builtins, zero POSIX deps).
    _write_if_changed(
        inc / "endian.h",
        """\
#pragma once
#include <stdint.h>
#define __LITTLE_ENDIAN 1234
#define __BIG_ENDIAN 4321
#define __PDP_ENDIAN 3412
#define __BYTE_ORDER __LITTLE_ENDIAN
#define LITTLE_ENDIAN __LITTLE_ENDIAN
#define BIG_ENDIAN __BIG_ENDIAN
#define PDP_ENDIAN __PDP_ENDIAN
#define BYTE_ORDER __BYTE_ORDER
#define htobe16(x) __builtin_bswap16((uint16_t)(x))
#define htole16(x) ((uint16_t)(x))
#define be16toh(x) __builtin_bswap16((uint16_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define htobe32(x) __builtin_bswap32((uint32_t)(x))
#define htole32(x) ((uint32_t)(x))
#define be32toh(x) __builtin_bswap32((uint32_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define htobe64(x) __builtin_bswap64((uint64_t)(x))
#define htole64(x) ((uint64_t)(x))
#define be64toh(x) __builtin_bswap64((uint64_t)(x))
#define le64toh(x) ((uint64_t)(x))
""",
    )
    # Pure inline byte-order helpers for Thrift's TProtocol.h (zero POSIX sockets).
    _write_if_changed(
        inc / "arpa" / "inet.h",
        """\
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
static inline uint16_t htons(uint16_t x) { return __builtin_bswap16(x); }
static inline uint16_t ntohs(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t htonl(uint32_t x) { return __builtin_bswap32(x); }
static inline uint32_t ntohl(uint32_t x) { return __builtin_bswap32(x); }
#ifdef __cplusplus
}
#endif
""",
    )
    _write_if_changed(
        inc / "parru_arrow_compat.h",
        """\
#pragma once
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <endian.h>
#ifdef __cplusplus
extern "C" {
#endif
char* arrow_strptime(const char* __restrict, const char* __restrict, struct tm* __restrict);
static inline char* strptime(const char* s, const char* fmt, struct tm* tm) {
  return arrow_strptime(s, fmt, tm);
}
static inline char* ctime_r(const time_t* t, char* buf) {
  const char* s = ctime(t);
  if (!s || !buf) return 0;
  strncpy(buf, s, 25);
  buf[25] = '\\0';
  return buf;
}
#ifdef __cplusplus
}
#endif
""",
    )
    # Minimal boost endian stub so Thrift's TProtocol.h needs zero Boost headers.
    _write_if_changed(
        inc / "boost" / "predef" / "other" / "endian.h",
        """\
#pragma once
#define BOOST_ENDIAN_BIG_BYTE 0
#define BOOST_ENDIAN_LITTLE_BYTE 1
#define BOOST_LITTLE_ENDIAN 1
""",
    )
    # Standalone snappy config.h for compiling snappy-1.2.2/*.cc.
    _write_if_changed(
        inc / "snappy_cfg" / "config.h",
        """\
#pragma once
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_BUILTIN_EXPECT 1
#define HAVE_BUILTIN_CTZ 1
#define HAVE_BUILTIN_PREFETCH 1
#define HAVE_SYS_UIO_H 0
#define SNAPPY_HAVE_SSSE3 0
#define SNAPPY_HAVE_X86_CRC32 0
#define SNAPPY_HAVE_NEON 0
#define SNAPPY_HAVE_NEON_CRC32 0
#define SNAPPY_HAVE_BMI2 0
#define SNAPPY_HAVE_ATTRIBUTE_ALWAYS_INLINE 1
#define SNAPPY_IS_BIG_ENDIAN 0
""",
    )
    # Stub headers for unused optional Arrow deps (xsimd not used; scalar only).
    _write_if_changed(
        inc / "arrow" / "util" / "bpacking_simd_internal.h",
        """\
#pragma once
#include "arrow/util/bpacking_internal.h"
#include "arrow/util/visibility.h"
#include <cstdint>
""",
    )
    # Copy & configure uriparser header directory if needed.
    _write_if_changed(
        inc / "UriConfig.h",
        """\
#pragma once
#define URI_ENABLE_ANSI 1
#define URI_ENABLE_UNICODE 0
#define PACKAGE_VERSION "1.0.2"
""",
    )
    # Minimal scalar xsimd stub for cpu_info.cc (zero SIMD in scalar Wasm64).
    _write_if_changed(
        inc / "xsimd" / "xsimd.hpp",
        """\
#pragma once
#include <cstdint>
namespace xsimd {
enum class x86_manufacturer { unknown, intel, amd };
struct cpu_features_stub {
  bool popcnt() const { return false; }
  bool bmi1() const { return false; }
  bool bmi2() const { return false; }
  bool ssse3() const { return false; }
  bool sse4_1() const { return false; }
  bool sse4_2() const { return false; }
  bool avx() const { return false; }
  bool avx2() const { return false; }
  bool avx512f() const { return false; }
  bool avx512cd() const { return false; }
  bool avx512dq() const { return false; }
  bool avx512bw() const { return false; }
  bool avx512vl() const { return false; }
  bool neon64() const { return false; }
  bool sve() const { return false; }
  int sve_vector_size() const { return 0; }
  int sve_size_bytes() const { return 0; }
  x86_manufacturer known_manufacturer() const { return x86_manufacturer::unknown; }
  bool fma3_sse42() const { return false; }
  bool fma3_avx() const { return false; }
  bool fma3_avx2() const { return false; }
};
namespace x86_cpuid_leaf7 { enum class ebx : int { none = 0 }; }
struct leaf7_stub {
  template <x86_cpuid_leaf7::ebx> bool all_bits_set() const { return false; }
};
struct x86_cpu_features_stub {
  leaf7_stub leaf7() const { return {}; }
};
inline cpu_features_stub cpu_features() { return {}; }
inline x86_cpu_features_stub x86_cpu_features_backend_default() { return {}; }
}  // namespace xsimd
""",
    )
    _write_if_changed(inc / "memory.h", "#pragma once\n#include <string.h>\n")
    # Non-POSIX sys/mman.h stub (MemoryMappedFile fails closed with ENOSYS; PatchFS I/O uses fs-*).
    _write_if_changed(
        inc / "sys" / "mman.h",
        """\
#pragma once
#include <errno.h>
#include <stddef.h>
#include <sys/types.h>
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20
#define MAP_ANON MAP_ANONYMOUS
#define MAP_FAILED ((void*)-1)
#define MS_ASYNC 1
#define MS_INVALIDATE 2
#define MS_SYNC 4
#ifdef __cplusplus
extern "C" {
#endif
static inline void* mmap(void* addr, size_t len, int prot, int flags, int fd, off_t off) {
  (void)addr; (void)len; (void)prot; (void)flags; (void)fd; (void)off;
  errno = ENOSYS;
  return MAP_FAILED;
}
static inline int munmap(void* addr, size_t len) { (void)addr; (void)len; return 0; }
static inline int msync(void* addr, size_t len, int flags) {
  (void)addr; (void)len; (void)flags;
  return 0;
}
#ifdef __cplusplus
}
#endif
""",
    )
    # Provide an empty config.h for uriparser when HAVE_CONFIG_H isn't set.
    _write_if_changed(
        inc / "parquet" / "windows_compatibility.h",
        (ARROW_SRC / "parquet" / "windows_compatibility.h").read_text(encoding="utf-8"),
    )
    return inc


def _prepare_patched_sources() -> dict[Path, Path]:
    """Return mapping of original Arrow source -> patched copy in GEN_DIR/patched."""
    patch_dir = GEN_DIR / "patched"
    patch_dir.mkdir(parents=True, exist_ok=True)
    patched: dict[Path, Path] = {}

    # 1. arrow/memory_pool.cc -> default_memory_pool() returns ParruL4MemoryPool.
    mp_orig = ARROW_SRC / "arrow" / "memory_pool.cc"
    mp_txt = mp_orig.read_text(encoding="utf-8")
    target = "MemoryPool* default_memory_pool() {"
    if target not in mp_txt:
        raise RuntimeError("default_memory_pool() not found in memory_pool.cc")
    mp_txt = (
        "namespace arrow { class MemoryPool; "
        "namespace parru { MemoryPool* parru_l4_memory_pool(); } }\n"
        + mp_txt.replace(
            target,
            target
            + "\n#if defined(__PARRU_W64__)\n"
            + "  return ::arrow::parru::parru_l4_memory_pool();\n#endif",
            1,
        )
    )
    # Also ensure default_backend_name() reports "parru_l4" when queried.
    bn_target = '    case MemoryPoolBackend::System:\n      return "system";'
    if bn_target in mp_txt:
        mp_txt = mp_txt.replace(
            bn_target,
            "    case MemoryPoolBackend::System:\n"
            "#if defined(__PARRU_W64__)\n"
            '      return "parru_l4";\n'
            "#else\n"
            '      return "system";\n'
            "#endif",
            1,
        )
    mp_out = patch_dir / "memory_pool.cc"
    _write_if_changed(mp_out, mp_txt)
    patched[mp_orig] = mp_out

    # 2. double-conversion/utils.h -> recognize __wasm64__ (IEEE-754 64-bit double ops).
    dc_src = ARROW_SRC / "arrow" / "vendored" / "double-conversion"
    dc_dst = patch_dir / "double-conversion"
    dc_inc_dst = GEN_DIR / "include" / "arrow" / "vendored" / "double-conversion"
    dc_dst.mkdir(parents=True, exist_ok=True)
    dc_inc_dst.mkdir(parents=True, exist_ok=True)
    for f in dc_src.iterdir():
        if not f.is_file():
            continue
        txt = f.read_text(encoding="utf-8")
        if f.name == "utils.h":
            txt = txt.replace(
                "defined(__EMSCRIPTEN__) || defined(__wasm32__)",
                "defined(__EMSCRIPTEN__) || defined(__wasm32__) || defined(__wasm64__)",
            )
            _write_if_changed(dc_inc_dst / f.name, txt)
        out_f = dc_dst / f.name
        _write_if_changed(out_f, txt)
        if f.suffix == ".cc":
            patched[f] = out_f
        else:
            _write_if_changed(dc_inc_dst / f.name, txt)

    # 3. arrow/util/atfork_internal.cc -> no pthread_atfork on single-process Wasm64.
    af_orig = ARROW_SRC / "arrow" / "util" / "atfork_internal.cc"
    af_txt = af_orig.read_text(encoding="utf-8")
    af_txt = af_txt.replace(
        "#ifndef _WIN32\n#  include <pthread.h>",
        "#if !defined(_WIN32) && !defined(__PARRU_W64__)\n#  include <pthread.h>",
    )
    af_txt = af_txt.replace(
        "#ifndef _WIN32\n    int r = pthread_atfork(",
        "#if !defined(_WIN32) && !defined(__PARRU_W64__)\n    int r = pthread_atfork(",
    )
    af_out = patch_dir / "atfork_internal.cc"
    _write_if_changed(af_out, af_txt)
    patched[af_orig] = af_out

    # 4. arrow/util/mutex.cc -> drop unused <pthread.h> include on Wasm64.
    mx_orig = ARROW_SRC / "arrow" / "util" / "mutex.cc"
    mx_txt = mx_orig.read_text(encoding="utf-8").replace(
        "#ifndef _WIN32\n#  include <pthread.h>",
        "#if !defined(_WIN32) && !defined(__PARRU_W64__)\n#  include <pthread.h>",
    )
    mx_out = patch_dir / "mutex.cc"
    _write_if_changed(mx_out, mx_txt)
    patched[mx_orig] = mx_out

    # 5. arrow/util/compression_zlib.cc -> explicit zalloc/zfree for Z_SOLO zlib 1.4.
    zl_orig = ARROW_SRC / "arrow" / "util" / "compression_zlib.cc"
    zl_txt = zl_orig.read_text(encoding="utf-8")
    zl_helper = (
        "#include <cstdlib>\n"
        "static inline voidpf parru_zalloc(voidpf, uInt items, uInt size) {\n"
        "  return std::calloc(items, size);\n"
        "}\n"
        "static inline void parru_zfree(voidpf, voidpf addr) { std::free(addr); }\n"
    )
    if "#include <zlib.h>" not in zl_txt:
        raise RuntimeError("missing '#include <zlib.h>' in compression_zlib.cc")
    zl_txt = zl_txt.replace("#include <zlib.h>", "#include <zlib.h>\n" + zl_helper, 1)
    zl_txt = zl_txt.replace(
        "memset(&stream_, 0, sizeof(stream_));",
        "memset(&stream_, 0, sizeof(stream_));\n"
        "    stream_.zalloc = parru_zalloc;\n"
        "    stream_.zfree = parru_zfree;",
    )
    zl_out = patch_dir / "compression_zlib.cc"
    _write_if_changed(zl_out, zl_txt)
    patched[zl_orig] = zl_out

    return patched


def _collect_sources() -> tuple[list[Path], list[Path], list[Path], list[Path], list[Path]]:
    """Return (arrow_cpp_srcs, snappy_srcs, thrift_srcs, uriparser_srcs, simdjson_srcs)."""
    arrow_srcs: list[Path] = []

    def add_if(rel: str) -> None:
        p = ARROW_SRC / rel
        if not p.is_file():
            raise FileNotFoundError(f"Missing Arrow source: {p}")
        arrow_srcs.append(p)

    for rel in [
        # ARROW_SRCS
        "arrow/builder.cc",
        "arrow/buffer.cc",
        "arrow/chunked_array.cc",
        "arrow/chunk_resolver.cc",
        "arrow/compare.cc",
        "arrow/config.cc",
        "arrow/datum.cc",
        "arrow/device.cc",
        "arrow/device_allocation_type_set.cc",
        "arrow/extension_type.cc",
        "arrow/extension/bool8.cc",
        "arrow/extension/fixed_shape_tensor.cc",
        "arrow/extension/json.cc",
        "arrow/extension/opaque.cc",
        "arrow/extension/parquet_variant.cc",
        "arrow/extension/tensor_internal.cc",
        "arrow/extension/uuid.cc",
        "arrow/extension/variable_shape_tensor.cc",
        "arrow/pretty_print.cc",
        "arrow/record_batch.cc",
        "arrow/result.cc",
        "arrow/scalar.cc",
        "arrow/sparse_tensor.cc",
        "arrow/status.cc",
        "arrow/table.cc",
        "arrow/table_builder.cc",
        "arrow/tensor.cc",
        "arrow/tensor/coo_converter.cc",
        "arrow/tensor/csf_converter.cc",
        "arrow/tensor/csx_converter.cc",
        "arrow/type.cc",
        "arrow/type_traits.cc",
        "arrow/visitor.cc",
        "arrow/c/bridge.cc",
        "arrow/c/dlpack.cc",
        "arrow/memory_pool.cc",
        # ARROW_VENDORED_SRCS
        "arrow/vendored/base64.cpp",
        "arrow/vendored/datetime.cpp",
        "arrow/vendored/double-conversion/bignum-dtoa.cc",
        "arrow/vendored/double-conversion/bignum.cc",
        "arrow/vendored/double-conversion/cached-powers.cc",
        "arrow/vendored/double-conversion/double-to-string.cc",
        "arrow/vendored/double-conversion/fast-dtoa.cc",
        "arrow/vendored/double-conversion/fixed-dtoa.cc",
        "arrow/vendored/double-conversion/string-to-double.cc",
        "arrow/vendored/double-conversion/strtod.cc",
        "arrow/vendored/musl/strptime.c",
        # ARROW_FILESYSTEM_SRCS
        "arrow/filesystem/filesystem.cc",
        "arrow/filesystem/localfs.cc",
        "arrow/filesystem/mockfs.cc",
        "arrow/filesystem/path_util.cc",
        "arrow/filesystem/util_internal.cc",
        # Generated parquet thrift types
        "generated/parquet_types.cpp",
    ]:
        add_if(rel)

    # arrow/array/*.cc
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "array").glob("*.cc"))
        if not any(k in p.name for k in ("_test.", "_benchmark"))
    )

    # arrow/io/*.cc
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "io").glob("*.cc"))
        if not any(k in p.name for k in ("_test.", "_benchmark", "hdfs", "test_common"))
    )

    # arrow/util/*.cc (exclude SIMD variants, brotli/lz4, tests/benchmarks)
    skip_util = {
        "bpacking_simd_128.cc",
        "bpacking_simd_256.cc",
        "bpacking_simd_avx512.cc",
        "byte_stream_split_internal_avx2.cc",
        "byte_stream_split_internal_sse4_2.cc",
        "compression_brotli.cc",
        "compression_lz4.cc",
        "compression_test.cc",
        "compression_benchmark.cc",
        "tracing_internal.cc",
    }
    for p in sorted((ARROW_SRC / "arrow" / "util").glob("*.cc")):
        if p.name in skip_util or "_test." in p.name or "_benchmark" in p.name or "test_" in p.name:
            continue
        arrow_srcs.append(p)
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "util" / "alp").glob("*.cc"))
        if "_test." not in p.name and "_benchmark" not in p.name
    )

    # arrow/ipc/*.cc
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "ipc").glob("*.cc"))
        if not any(
            k in p.name
            for k in (
                "_test.",
                "_benchmark",
                "fuzz",
                "test_common",
                "file_to_stream",
                "stream_to_file",
            )
        )
    )

    # arrow/csv/*.cc
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "csv").glob("*.cc"))
        if not any(k in p.name for k in ("_test.", "_benchmark", "fuzz", "test_common"))
    )

    # arrow/json/*.cc
    arrow_srcs.extend(
        p
        for p in sorted((ARROW_SRC / "arrow" / "json").glob("*.cc"))
        if not any(k in p.name for k in ("_test.", "_benchmark", "fuzz", "test_common"))
    )

    # arrow/compute/**/*.cc (scalar only)
    for p in sorted((ARROW_SRC / "arrow" / "compute").rglob("*.cc")):
        s = str(p.relative_to(ARROW_SRC))
        if any(
            k in s
            for k in (
                "_test.",
                "_benchmark",
                "benchmark_",
                "test_util",
                "test_env",
                "_avx",
                "_sse",
                "_neon",
                "_sve",
                "_lsx",
                "_lasx",
                ".inc.cc",
            )
        ):
            continue
        arrow_srcs.append(p)

    # parquet/*.cc (non-test/bench/fuzz/encryption-openssl)
    parquet_rels = [
        "parquet/arrow/path_internal.cc",
        "parquet/arrow/reader.cc",
        "parquet/arrow/reader_internal.cc",
        "parquet/arrow/schema.cc",
        "parquet/arrow/schema_internal.cc",
        "parquet/arrow/writer.cc",
        "parquet/bloom_filter.cc",
        "parquet/bloom_filter_reader.cc",
        "parquet/bloom_filter_writer.cc",
        "parquet/chunker_internal.cc",
        "parquet/column_reader.cc",
        "parquet/column_scanner.cc",
        "parquet/column_writer.cc",
        "parquet/decoder.cc",
        "parquet/encoder.cc",
        "parquet/encryption/encryption.cc",
        "parquet/encryption/encryption_internal_nossl.cc",
        "parquet/encryption/internal_file_decryptor.cc",
        "parquet/encryption/internal_file_encryptor.cc",
        "parquet/exception.cc",
        "parquet/file_reader.cc",
        "parquet/file_writer.cc",
        "parquet/geospatial/statistics.cc",
        "parquet/geospatial/util_internal.cc",
        "parquet/geospatial/util_json_internal.cc",
        "parquet/level_comparison.cc",
        "parquet/level_conversion.cc",
        "parquet/metadata.cc",
        "parquet/xxhasher.cc",
        "parquet/page_index.cc",
        "parquet/platform.cc",
        "parquet/printer.cc",
        "parquet/properties.cc",
        "parquet/schema.cc",
        "parquet/size_statistics.cc",
        "parquet/statistics.cc",
        "parquet/stream_reader.cc",
        "parquet/stream_writer.cc",
        "parquet/types.cc",
    ]
    for rel in parquet_rels:
        add_if(rel)

    # pyarrow/src/arrow/python/*.cc
    for p in sorted((PYARROW_CPP / "arrow" / "python").glob("*.cc")):
        if p.name in {
            "benchmark.cc",
            "flight.cc",
            "gdb.cc",
            "parquet_encryption.cc",
            "python_test.cc",
            "udf.cc",
        }:
            continue
        arrow_srcs.append(p)

    # Parru L4-OS Arena MemoryPool + exact i128->f64 builtins + __cxa_bad_cast + optional stubs
    arrow_srcs.append(PARRU_POOL_CC)
    extra_cc = GEN_DIR / "parru_pyarrow_extra.cc"
    _write_if_changed(
        extra_cc,
        """\
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <typeinfo>
#include <vector>

#include "arrow/python/platform.h"
#include "arrow/python/udf.h"
#include "arrow/compute/registry.h"
#include "arrow/datum.h"
#include "arrow/record_batch.h"
#include "arrow/result.h"
#include "arrow/status.h"

extern "C" {
void __cxa_bad_cast(void) { throw std::bad_cast(); }

static double parru_u128_to_f64(unsigned __int128 a) {
  if (a == 0) return 0.0;
  int sd = (a >> 64) != 0 ? (128 - __builtin_clzll(static_cast<uint64_t>(a >> 64)))
                          : (64 - __builtin_clzll(static_cast<uint64_t>(a)));
  const int mant_dig = 53;
  int e = sd - 1;
  uint64_t hi = 0;
  if (sd > mant_dig) {
    int shift = sd - mant_dig;
    unsigned __int128 truncated = a >> shift;
    unsigned __int128 rem = a - (truncated << shift);
    unsigned __int128 half = (static_cast<unsigned __int128>(1) << (shift - 1));
    if (rem > half || (rem == half && (truncated & 1))) {
      truncated += 1;
      if (truncated == (static_cast<unsigned __int128>(1) << mant_dig)) {
        truncated >>= 1;
        e += 1;
      }
    }
    hi = static_cast<uint64_t>(truncated);
  } else {
    hi = static_cast<uint64_t>(a) << (mant_dig - sd);
  }
  uint64_t bits = (static_cast<uint64_t>(e + 1023) << 52) | (hi & ((1ULL << 52) - 1));
  double out = 0.0;
  std::memcpy(&out, &bits, sizeof(out));
  return out;
}

double __floatuntidf(unsigned __int128 a) { return parru_u128_to_f64(a); }

double __floattidf(__int128 a) {
  if (a >= 0) return parru_u128_to_f64(static_cast<unsigned __int128>(a));
  unsigned __int128 mag = ~static_cast<unsigned __int128>(a) + 1;
  return -parru_u128_to_f64(mag);
}
}  // extern "C"

namespace arrow {
namespace gdb {
void TestSession() {}
}  // namespace gdb
namespace py {
namespace benchmark {
Status Benchmark_PandasObjectIsNull(PyObject*) {
  return Status::NotImplemented("benchmark helper disabled in Parru Wasm64 build");
}
}  // namespace benchmark
Status RegisterScalarFunction(PyObject*, UdfWrapperCallback, const UdfOptions&,
                              compute::FunctionRegistry*) {
  return Status::NotImplemented("Python scalar UDF disabled in Parru Wasm64 build");
}
Status RegisterVectorFunction(PyObject*, UdfWrapperCallback, const UdfOptions&,
                              compute::FunctionRegistry*) {
  return Status::NotImplemented("Python vector UDF disabled in Parru Wasm64 build");
}
Status RegisterAggregateFunction(PyObject*, UdfWrapperCallback, const UdfOptions&,
                                 compute::FunctionRegistry*) {
  return Status::NotImplemented("Python aggregate UDF disabled in Parru Wasm64 build");
}
Status RegisterTabularFunction(PyObject*, UdfWrapperCallback, const UdfOptions&,
                               compute::FunctionRegistry*) {
  return Status::NotImplemented("Python tabular UDF disabled in Parru Wasm64 build");
}
Result<std::shared_ptr<RecordBatchReader>> CallTabularFunction(
    const std::string&, const std::vector<Datum>&, compute::FunctionRegistry*) {
  return Status::NotImplemented("Python tabular UDF disabled in Parru Wasm64 build");
}
}  // namespace py
}  // namespace arrow
""",
    )
    arrow_srcs.append(extra_cc)

    snappy_srcs = [
        SNAPPY_ROOT / "snappy.cc",
        SNAPPY_ROOT / "snappy-sinksource.cc",
        SNAPPY_ROOT / "snappy-stubs-internal.cc",
        SNAPPY_ROOT / "snappy-c.cc",
    ]
    thrift_srcs = [
        THRIFT_ROOT / "lib" / "cpp" / "src" / "thrift" / "TApplicationException.cpp",
        THRIFT_ROOT / "lib" / "cpp" / "src" / "thrift" / "TOutput.cpp",
        THRIFT_ROOT / "lib" / "cpp" / "src" / "thrift" / "protocol" / "TProtocol.cpp",
        THRIFT_ROOT / "lib" / "cpp" / "src" / "thrift" / "transport" / "TBufferTransports.cpp",
        THRIFT_ROOT / "lib" / "cpp" / "src" / "thrift" / "transport" / "TTransportException.cpp",
    ]
    uriparser_srcs = sorted((URIPARSER_ROOT / "src").glob("*.c"))
    simdjson_srcs = [SIMDJSON_ROOT / "singleheader" / "simdjson.cpp"]

    # Deduplicate preserving order
    seen: set[Path] = set()
    uniq_arrow: list[Path] = []
    for p in arrow_srcs:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            uniq_arrow.append(p)
    return uniq_arrow, snappy_srcs, thrift_srcs, uriparser_srcs, simdjson_srcs


def _cythonize_modules(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    if not CYTHON_BIN.is_file():
        raise FileNotFoundError(f"Missing Cython binary: {CYTHON_BIN}")
    generated: list[Path] = []
    for stem, _mod, _init in CYTHON_MODULES:
        pyx = PYARROW_PY / f"{stem}.pyx"
        cpp_out = out_dir / f"{stem}.cpp"
        cmd = [
            str(CYTHON_BIN),
            "-3",
            "--cplus",
            "--fast-fail",
            "-I",
            str(PYARROW_ROOT),
            "-I",
            str(PYARROW_PY / "includes"),
            "-o",
            str(cpp_out),
            str(pyx),
        ]
        if not cpp_out.is_file() or cpp_out.stat().st_mtime < pyx.stat().st_mtime:
            res = subprocess.run(cmd, check=False, capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(f"Cython failed on {stem}.pyx:\n{res.stderr[:2500]}")
            print(f"  CYTHON {stem}.pyx -> {cpp_out.stat().st_size:,} B", flush=True)
        generated.append(cpp_out)
    return generated


def _compile_batch(
    tool: str,
    sources: list[Path],
    flags: list[str],
    *,
    tag: str,
    max_workers: int = 2,
    per_file_flags: dict[Path, list[str]] | None = None,
    patched: dict[Path, Path] | None = None,
) -> tuple[list[Path], list[tuple[str, str]]]:
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []
    errors: list[tuple[str, str]] = []

    def one(orig_src: Path) -> tuple[str, Path | None, str]:
        actual = (patched or {}).get(orig_src, orig_src)
        key = hashlib.sha256(f"{tag}:{orig_src}".encode()).hexdigest()[:10]
        obj = OBJ_DIR / f"{tag}_{key}_{orig_src.stem}.o"
        if obj.is_file() and obj.stat().st_mtime >= actual.stat().st_mtime:
            return (str(orig_src), obj, "")
        extra = (per_file_flags or {}).get(orig_src, [])
        cmd = [tool, *flags, *extra, "-c", str(actual), "-o", str(obj)]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            return (str(orig_src), None, res.stderr[:2000])
        return (str(orig_src), obj, "")

    done = 0
    total = len(sources)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for name, obj, err in pool.map(one, sources):
            done += 1
            if obj is None:
                errors.append((name, err))
                print(f"  [{tag} {done}/{total}] FAIL {Path(name).name}", flush=True)
            else:
                objs.append(obj)
                if done % 25 == 0 or done == total:
                    print(f"  [{tag} {done}/{total}] ok", flush=True)
    return objs, errors


def _collect_pyarrow_py_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    skip_dirs = {"tests", "src", "include", "includes", "__pycache__"}
    for p in sorted(PYARROW_PY.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(PYARROW_PY).parts
        if any(part in skip_dirs for part in rel_parts):
            continue
        if p.suffix == ".py":
            files[f"pyarrow/{p.relative_to(PYARROW_PY).as_posix()}"] = p.read_bytes()
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-workers", type=int, default=2)
    parser.add_argument("--keep-obj", action="store_true")
    parser.add_argument("--compile-only", action="store_true")
    args = parser.parse_args()

    clang = find_clang()
    clangxx = clang.replace("clang-", "clang++-")
    gen_inc = _generate_headers()
    patched = _prepare_patched_sources()
    np_inc = pkg._numpy_overlay_dir(GEN_DIR)

    cy_dir = GEN_DIR / "cython"
    print("=== Cythonizing pyarrow modules ===", flush=True)
    cy_srcs = _cythonize_modules(cy_dir)
    py_inc_out = gen_inc / "arrow" / "python"
    py_inc_out.mkdir(parents=True, exist_ok=True)
    for hdr_name in ("lib_api.h", "lib.h"):
        src_hdr = cy_dir / hdr_name
        if src_hdr.is_file():
            shutil.copy2(src_hdr, py_inc_out / hdr_name)

    arrow_srcs, snappy_srcs, thrift_srcs, uriparser_srcs, simdjson_srcs = _collect_sources()
    c_arrow_srcs = [p for p in arrow_srcs if p.suffix == ".c"]
    cxx_arrow_srcs = [p for p in arrow_srcs if p.suffix != ".c"]

    print(
        f"Sources: arrow_cxx={len(cxx_arrow_srcs)} arrow_c={len(c_arrow_srcs)} "
        f"snappy={len(snappy_srcs)} thrift={len(thrift_srcs)} "
        f"uriparser={len(uriparser_srcs)} simdjson={len(simdjson_srcs)} "
        f"cython={len(cy_srcs)}",
        flush=True,
    )

    extra_incs = [
        gen_inc,
        ARROW_SRC,
        PYARROW_CPP,
        FLATBUFFERS_INC,
        RAPIDJSON_INC,
        THRIFT_ROOT / "lib" / "cpp" / "src",
        SNAPPY_ROOT,
        SIMDJSON_ROOT / "singleheader",
        URIPARSER_ROOT / "include",
        np_inc,
        cy_dir,
        PYARROW_PY,
    ]
    base_cxx_flags = pkg._cxx_l4eh_flags(extra_incs, std="c++20", opt="-O2", pass_plugin=True)
    base_cxx_flags += [
        "-include",
        str(gen_inc / "parru_arrow_compat.h"),
        "-DARROW_STATIC=1",
        "-DPARQUET_STATIC=1",
        "-DARROW_PYTHON_STATIC=1",
        "-DARROW_NO_DEPRECATED_API=0",
        "-DARROW_WITH_SNAPPY=1",
        "-DARROW_WITH_ZLIB=1",
        "-DARROW_WITH_ZSTD=1",
        "-DARROW_WITH_BZ2=1",
        "-DSIMDJSON_IMPLEMENTATION_FALLBACK=1",
        "-DSIMDJSON_THREADS_ENABLED=0",
        "-DNPY_NO_DEPRECATED_API=NPY_1_7_API_VERSION",
        "-DPY_SSIZE_T_CLEAN=1",
        "-DHAVE_INTTYPES_H=1",
        "-DHAVE_STDINT_H=1",
        "-Wno-deprecated-declarations",
        "-Wno-unused-function",
        "-Wno-unused-variable",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-missing-field-initializers",
        "-Wno-implicit-fallthrough",
        "-Wno-unknown-pragmas",
        "-Wno-error",
        "-Wno-register",
        "-Wno-tautological-compare",
        "-Wno-parentheses",
        "-Wno-null-dereference",
        "-Wno-overloaded-virtual",
        "-Wno-invalid-offsetof",
    ]
    base_c_flags = [
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(pkg.SYSROOT_INC),
        "-I",
        str(gen_inc),
        "-I",
        str(ARROW_SRC),
        "-I",
        str(URIPARSER_ROOT / "include"),
        "-I",
        str(URIPARSER_ROOT / "src"),
        "-D__PARRU_W64__=1",
        "-DURI_STATIC_BUILD=1",
        "-DURI_ENABLE_ANSI=1",
        "-DURI_ENABLE_UNICODE=0",
        "-fPIC",
        "-O2",
        "-DNDEBUG",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-Wno-error",
        "-Wno-unused-parameter",
    ]
    snappy_flags = [
        *base_cxx_flags,
        "-I",
        str(gen_inc / "snappy_cfg"),
        "-DHAVE_CONFIG_H=1",
    ]

    all_objs: list[Path] = []
    all_errors: list[tuple[str, str]] = []

    for tag, tool, srcs, fl, patch_map in [
        ("uri", clang, uriparser_srcs, base_c_flags, None),
        ("arrow_c", clang, c_arrow_srcs, base_c_flags, None),
        ("snappy", clangxx, snappy_srcs, snappy_flags, None),
        ("thrift", clangxx, thrift_srcs, base_cxx_flags, None),
        ("simdjson", clangxx, simdjson_srcs, base_cxx_flags, None),
        ("arrow", clangxx, cxx_arrow_srcs, base_cxx_flags, patched),
        ("cython", clangxx, cy_srcs, base_cxx_flags, None),
    ]:
        print(f"=== Compiling {tag} ({len(srcs)} files) ===", flush=True)
        objs, errs = _compile_batch(
            tool, srcs, fl, tag=tag, max_workers=args.max_workers, patched=patch_map
        )
        all_objs.extend(objs)
        all_errors.extend(errs)

    if all_errors:
        print(f"\n=== {len(all_errors)} COMPILE FAILURES ===")
        uniq: dict[str, list[str]] = {}
        for name, err in all_errors:
            for line in err.splitlines():
                if ": error:" in line or ": fatal error:" in line:
                    key = re.sub(r"^.*?:\d+:\d+: ", "", line)
                    uniq.setdefault(key, []).append(Path(name).name)
        print(f"=== {len(uniq)} UNIQUE ERRORS ===")
        for key, fnames in sorted(uniq.items(), key=lambda kv: -len(kv[1]))[:40]:
            print(f"  ({len(fnames):3d}x, e.g. {fnames[0]}) {key}")
        for name, err in all_errors[:15]:
            print(f"--- {name} ---\n{err}\n")
        return 1

    if args.compile_only:
        print(f"COMPILE ONLY OK: {len(all_objs)} objects")
        return 0

    mains, main_exports = pkg.dynamic_main_records()
    _, numpy_exports, _ = pkg.parse_wasm_ie(NUMPY_WASM)
    dep_exports = dict(pkg._libcxx_exports())
    dep_exports.update(numpy_exports)

    init_exports = [init for _stem, _mod, init in CYTHON_MODULES]
    exts = [[mod, init] for _stem, mod, init in CYTHON_MODULES]

    print(f"=== Linking pyarrow ({len(all_objs)} objects) ===", flush=True)
    wasm, imps, exps = pkg._link_pkg_wasm(
        "pyarrow",
        all_objs,
        init_exports,
        main_exports=main_exports,
        dep_exports=dep_exports,
    )
    files = _collect_pyarrow_py_files()
    site_zip = pkg._package_site_zip(
        "pyarrow",
        "pyarrow",
        ARROW_VERSION,
        files,
        requires_dist=["numpy"],
    )
    entry = pkg._entry(
        "pyarrow",
        ARROW_VERSION,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="cpp20-cython-l4eh",
        depends=["numpy", "libcxx"],
    )

    pkg.record_package(entry, mains)
    print(
        f"OK pyarrow=={ARROW_VERSION} ({entry['wasm_size_bytes']:,} B, "
        f"site={entry['site_zip']['size_bytes']:,} B, imps={entry['import_count']}, "
        f"exps={entry['export_count']})",
        flush=True,
    )

    if not args.keep_obj:
        shutil.rmtree(OBJ_DIR, ignore_errors=True)
        shutil.rmtree(GEN_DIR, ignore_errors=True)
        print("Cleaned pyarrow build .o and gen dirs.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
