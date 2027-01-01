#!/usr/bin/env python3
"""Build real upstream freestanding CPython 3.15.3 (wasm64, zero wasi-libc, OpenLibm v0.8.8).

Steps:
  1. Generate all 24 `Python/frozen_modules/*.h` headers using host CPython 3.15.3
     (exact same bytecode magic & marshal format).
  2. Compile upstream CPython 3.15.3 core (`Parser/`, `Objects/`, `Python/`, built-in
     `Modules/` incl. `_io`, `_sqlite3`, `zlib`, `_bz2`, `_lzma`, `_zstd`, `pyexpat`,
     `math`, `cmath`, HACL* scalar hashes, `unicodedata`, `posix`, `time`, `_signal`,
     `_parru_l4`) with `clang-24` (>= 24.0.0git) `--target=wasm64-unknown-unknown -mno-simd128
     -mno-relaxed-simd -ffreestanding -nostdinc` across CPU cores.
  3. Link against `target/wasm64-codecs/lib/{libsqlite3,libz,libbz2,liblzma,libzstd,libexpat}.a`
     and `target/wasm64-sysroot/lib/libparru_c.a` (containing OpenLibm v0.8.8) with
     `rust-lld -flavor wasm -mwasm64 --no-entry --stack-first -z stack-size=4194304
     --initial-memory=33554432 --export-memory` (unbounded memory64; host
     `MemoryProvider` + Wasmtime `ResourceLimiter` enforce ceilings).
  4. Verify zero forbidden SIMD/WasmGC opcodes across the linked core module.
  5. Embed the linked core in the stackful CM64 kernel-world shell generated from wit/runtime.
     Validate the final component before publishing parru-cpython-guest.wasm.
  6. Package CPython 3.15.3 `Lib/` + `.venv`'s `pytest` (`pytest`, `_pytest`, `pluggy`,
     `iniconfig`, `packaging`) into deterministic `target/wasm64-guest/parru-stdlib-3.15.3.zip`.
"""

import argparse
import ast
import hashlib
import importlib.util
import io
import json
import marshal
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from build_l4_cont_pass import OUT_SO as CONT_PASS_SO
from build_l4os_component import (
    PROVENANCE_SECTION_NAME,
    STRICT_COMP_FEATURES,
    _encode_custom_section,
    _encode_uleb128,
    _run,
    _source_commit_hex,
    _wasm_tools_semver,
)
from cpython_cm64_shell import (
    SIMD128_COMP_FEATURES,
    core_exports,
)
from cpython_cm64_shell import graph as _cm64_graph
from cpython_cm64_shell import rows as _cm64_rows
from cpython_cm64_shell import shell as _cm64_shell
from cpython_objects import compile_objects

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
CPY_ROOT = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
FREESTANDING_DIR = REPO_ROOT / "guest" / "cpython" / "freestanding"
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
BUILD_DIR = REPO_ROOT / "target" / "phase-h" / "cpython-build"
GUEST_DIR = REPO_ROOT / "target" / "wasm64-guest"
INTERMEDIATE_DIR = GUEST_DIR / "intermediate"
COMPOSED_WASM = GUEST_DIR / "parru-cpython-guest.wasm"

# wasm-ld resolves --export by C symbol. Clang's export_name supplies the Wasm spelling.
CPYTHON_LINK_EXPORTS = (
    "--export=cabi_realloc",
    "--export=eval_native",
    "--export=eval_named",
    "--export=repl_cancel",
    "--export=repl_reset_state",
    "--export=repl_telemetry_native",
    "--export=parru_cabi_free",
    "--export=session_init_session",
    "--export=session_eval_cell",
    "--export=session_complete",
    "--export=session_inspect",
    "--export=session_cancel",
    "--export=session_reset_state",
    "--export=session_telemetry",
)
STDLIB_ZIP = GUEST_DIR / "parru-stdlib-3.15.3.zip"
REPORT_OUT = REPO_ROOT / "target" / "phase-h" / "cpython_build_report.json"

RUST_LLD_FALLBACK = Path(
    "/opt/rustup/toolchains/nightly-2026-12-18-x86_64-unknown-linux-gnu/lib/rustlib/"
    "x86_64-unknown-linux-gnu/bin/rust-lld"
)

FROZEN_MAP: tuple[tuple[str, str, str], ...] = (
    ("importlib._bootstrap", "Lib/importlib/_bootstrap.py", "_Py_M__importlib__bootstrap"),
    (
        "importlib._bootstrap_external",
        "Lib/importlib/_bootstrap_external.py",
        "_Py_M__importlib__bootstrap_external",
    ),
    ("zipimport", "Lib/zipimport.py", "_Py_M__zipimport"),
    ("abc", "Lib/abc.py", "_Py_M__abc"),
    ("codecs", "Lib/codecs.py", "_Py_M__codecs"),
    ("io", "Lib/io.py", "_Py_M__io"),
    ("_collections_abc", "Lib/_collections_abc.py", "_Py_M___collections_abc"),
    ("_sitebuiltins", "Lib/_sitebuiltins.py", "_Py_M___sitebuiltins"),
    ("genericpath", "Lib/genericpath.py", "_Py_M__genericpath"),
    ("ntpath", "Lib/ntpath.py", "_Py_M__ntpath"),
    ("posixpath", "Lib/posixpath.py", "_Py_M__posixpath"),
    ("os", "Lib/os.py", "_Py_M__os"),
    ("site", "Lib/site.py", "_Py_M__site"),
    ("stat", "Lib/stat.py", "_Py_M__stat"),
    ("linecache", "Lib/linecache.py", "_Py_M__linecache"),
    ("importlib.util", "Lib/importlib/util.py", "_Py_M__importlib_util"),
    ("importlib.machinery", "Lib/importlib/machinery.py", "_Py_M__importlib_machinery"),
    ("runpy", "Lib/runpy.py", "_Py_M__runpy"),
    ("__hello__", "Lib/__hello__.py", "_Py_M____hello__"),
    ("__phello__", "Lib/__phello__/__init__.py", "_Py_M____phello__"),
    ("__phello__.ham", "Lib/__phello__/ham/__init__.py", "_Py_M____phello___ham"),
    ("__phello__.ham.eggs", "Lib/__phello__/ham/eggs.py", "_Py_M____phello___ham_eggs"),
    ("__phello__.spam", "Lib/__phello__/spam.py", "_Py_M____phello___spam"),
    ("frozen_only", "Lib/__hello__.py", "_Py_M__frozen_only"),
)

FORBIDDEN_WAT_RE = re.compile(
    r"\b(?:v128\.|i8x16\.|i16x8\.|i32x4\.|i64x2\.|f32x4\.|f64x2\.|struct\.|array\.|extern\.convert_any)\b"
)

EXCLUDED_PYTHON_C = frozenset(
    {
        "dynload_hpux.c",
        "dynload_shlib.c",
        "dynload_win.c",
        "emscripten_signal.c",
        "emscripten_syscalls.c",
        "emscripten_trampoline.c",
        "emscripten_trampoline_inner.c",
        "jit.c",
        "jit_publish.c",
        "jit_unwind.c",
        "perf_jit_trampoline.c",
        "perf_trampoline.c",
        "getpath.c",
        "getpath_noop.c",
        "dup2.c",
        "strdup.c",
        "remote_debugging.c",
        "remote_debug.c",
        "bytecodes.c",
    }
)

EXCLUDED_OBJECTS_C = frozenset(
    {
        "object.c",  # included normally; check below
    }
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_tool(name: str, fallback: Path | None = None) -> str:
    found = shutil.which(name)
    if found is not None and found:
        return found
    if fallback and fallback.is_file():
        return str(fallback)
    raise RuntimeError(f"tool not found: {name}")


def guest_python_source(data: bytes) -> bytes:
    """Package upstream Python with 3.15's native lazy annotations, preserving line numbers."""
    if b"__future__" not in data or b"annotations" not in data:
        return data
    # A regex can rewrite examples in docstrings and miss aliased or multiline imports.
    lines = data.split(b"\n")
    for node in ast.parse(data).body:
        if not isinstance(node, ast.ImportFrom) or node.module != "__future__" or node.level:
            continue
        if not any(feature.name == "annotations" for feature in node.names):
            continue
        if (
            len(node.names) != 1
            or node.col_offset
            or node.end_lineno is None
            or node.end_col_offset is None
        ):
            raise ValueError("unsupported mixed guest annotation directive")
        rest = lines[node.end_lineno - 1][node.end_col_offset :].strip()
        if rest and not rest.startswith(b"#"):
            raise ValueError("guest annotation directive must be on its own line")
        for index in range(node.lineno - 1, node.end_lineno):
            lines[index] = b""
    return b"\n".join(lines)


def guest_python_bytecode(data: bytes, filename: str) -> bytes:
    """Compile deterministic, unchecked hash-based bytecode for the pinned guest."""
    if sys.version_info[:3] != (3, 15, 3) or sys.implementation.name != "cpython":
        raise RuntimeError("building guest bytecode requires CPython 3.15.3")
    code = compile(data, filename, "exec", dont_inherit=True, optimize=0)
    return (
        importlib.util.MAGIC_NUMBER
        + (1).to_bytes(4, "little")
        + importlib.util.source_hash(data)
        + marshal.dumps(code)
    )


def _generate_frozen_headers(gen_dir: Path) -> None:
    fm_dir = gen_dir / "frozen_modules"
    fm_dir.mkdir(parents=True, exist_ok=True)
    for mod_name, rel_py, sym_name in FROZEN_MAP:
        py_path = CPY_ROOT / rel_py
        src = guest_python_source(py_path.read_bytes())
        code = compile(src, f"<frozen {mod_name}>", "exec", dont_inherit=True, optimize=0)
        blob = marshal.dumps(code, marshal.version)
        rows = []
        for i in range(0, len(blob), 16):
            chunk = ", ".join(f"0x{b:02x}" for b in blob[i : i + 16])
            rows.append(f"    {chunk},")
        header = (
            f"/* Generated by tools/build_cpython_w64.py (CPython {sys.version.split()[0]}) */\n"
            f"const unsigned char {sym_name}[] = {{\n" + "\n".join(rows) + "\n};\n"
        )
        (fm_dir / f"{mod_name}.h").write_text(header, encoding="utf-8")


def _generate_patched_object_c(gen_dir: Path) -> Path:
    """Patch Objects/object.c to unwind deep GC chains via tstate->delete_later (O(1) stack)."""
    src_path = CPY_ROOT / "Objects" / "object.c"
    text = src_path.read_text(encoding="utf-8")

    old_head = (
        "void\n"
        "_Py_Dealloc(PyObject *op)\n"
        "{\n"
        "    PyTypeObject *type = Py_TYPE(op);\n"
        "    unsigned long gc_flag = type->tp_flags & Py_TPFLAGS_HAVE_GC;\n"
        "    destructor dealloc = type->tp_dealloc;\n"
        "    PyThreadState *tstate = _PyThreadState_GET();\n"
        "    intptr_t margin = _Py_RecursionLimit_GetMargin(tstate);\n"
        "    if (margin < 2 && gc_flag) {\n"
        "        _PyTrash_thread_deposit_object(tstate, (PyObject *)op);\n"
        "        return;\n"
        "    }\n"
    )
    new_head = (
        "/* Parru wasm64: linear-memory shadow stack barely moves during slotted\n"
        " * deallocation, so bound native Wasm call-stack recursion directly. */\n"
        "static int _parru_dealloc_depth = 0;\n"
        "static int _parru_destroying_trash = 0;\n\n"
        "void\n"
        "_Py_Dealloc(PyObject *op)\n"
        "{\n"
        "    PyTypeObject *type = Py_TYPE(op);\n"
        "    unsigned long gc_flag = type->tp_flags & Py_TPFLAGS_HAVE_GC;\n"
        "    destructor dealloc = type->tp_dealloc;\n"
        "    PyThreadState *tstate = _PyThreadState_GET();\n"
        "    intptr_t margin = _Py_RecursionLimit_GetMargin(tstate);\n"
        "    if ((margin < 2 || _parru_dealloc_depth >= 128) && gc_flag) {\n"
        "        _PyTrash_thread_deposit_object(tstate, (PyObject *)op);\n"
        "        return;\n"
        "    }\n"
        "    _parru_dealloc_depth++;\n"
    )
    if text.count(old_head) != 1:
        raise RuntimeError(f"expected exactly 1 _Py_Dealloc header in {src_path}")
    text = text.replace(old_head, new_head, 1)

    old_call = "    _PyReftracerTrack(op, PyRefTracer_DESTROY);\n    (*dealloc)(op);\n"
    new_call = (
        "    _PyReftracerTrack(op, PyRefTracer_DESTROY);\n"
        "    (*dealloc)(op);\n"
        "    _parru_dealloc_depth--;\n"
    )
    if text.count(old_call) != 1:
        raise RuntimeError(f"expected exactly 1 4-space (*dealloc)(op) call in {src_path}")
    text = text.replace(old_call, new_call, 1)

    old_tail = (
        "    if (tstate->delete_later && margin >= 4 && gc_flag) {\n"
        "        _PyTrash_thread_destroy_chain(tstate);\n"
        "    }\n"
    )
    new_tail = (
        "    if (tstate->delete_later && !_parru_destroying_trash "
        "&& margin >= 4 && _parru_dealloc_depth <= 32) {\n"
        "        _parru_destroying_trash = 1;\n"
        "        _PyTrash_thread_destroy_chain(tstate);\n"
        "        _parru_destroying_trash = 0;\n"
        "    }\n"
    )
    if text.count(old_tail) != 1:
        raise RuntimeError(f"expected exactly 1 delete_later drain check in {src_path}")
    text = text.replace(old_tail, new_tail, 1)

    out_path = gen_dir / "object_parru_w64.c"
    if not out_path.is_file() or out_path.read_text(encoding="utf-8") != text:
        out_path.write_text(text, encoding="utf-8")
    return out_path


def _generate_patched_ctypes_c(gen_dir: Path) -> Path:
    """Patch Modules/_ctypes/_ctypes.c to expose ffi_abi='wasm64-non-emscripten'."""
    src_path = CPY_ROOT / "Modules" / "_ctypes" / "_ctypes.c"
    text = src_path.read_text(encoding="utf-8")
    needle = '    MOD_ADD("SIZEOF_TIME_T", PyLong_FromSsize_t(SIZEOF_TIME_T));\n    return 0;'
    repl = (
        '    MOD_ADD("SIZEOF_TIME_T", PyLong_FromSsize_t(SIZEOF_TIME_T));\n'
        '    MOD_ADD("ffi_abi", PyUnicode_FromString("wasm64-non-emscripten"));\n'
        "    return 0;"
    )
    if text.count(needle) != 1:
        raise RuntimeError(f"expected exactly 1 SIZEOF_TIME_T MOD_ADD site in {src_path}")
    text = text.replace(needle, repl, 1)
    out_path = gen_dir / "_ctypes_parru_w64.c"
    if not out_path.is_file() or out_path.read_text(encoding="utf-8") != text:
        out_path.write_text(text, encoding="utf-8")
    return out_path


def _generate_patched_callproc_c(gen_dir: Path) -> Path:
    """Patch Modules/_ctypes/callproc.c so EPERM/EACCES from dlopen raises PermissionError."""
    src_path = CPY_ROOT / "Modules" / "_ctypes" / "callproc.c"
    text = src_path.read_text(encoding="utf-8")
    needle = (
        "    if (!handle) {\n"
        "        const char *errmsg = dlerror();\n"
        "        if (errmsg) {\n"
        "            _PyErr_SetLocaleString(PyExc_OSError, errmsg);\n"
        "            return NULL;\n"
        "        }\n"
        '        PyErr_SetString(PyExc_OSError, "dlopen() error");\n'
        "        return NULL;\n"
        "    }"
    )
    repl = (
        "    if (!handle) {\n"
        "        PyObject *exc_cls = (errno == EPERM || errno == EACCES) ?"
        " PyExc_PermissionError : PyExc_OSError;\n"
        "        const char *errmsg = dlerror();\n"
        "        if (errmsg) {\n"
        "            _PyErr_SetLocaleString(exc_cls, errmsg);\n"
        "            return NULL;\n"
        "        }\n"
        '        PyErr_SetString(exc_cls, "dlopen() error");\n'
        "        return NULL;\n"
        "    }"
    )
    if text.count(needle) != 1:
        raise RuntimeError(f"expected exactly 1 py_dl_open error site in {src_path}")
    text = text.replace(needle, repl, 1)
    out_path = gen_dir / "callproc_parru_w64.c"
    if not out_path.is_file() or out_path.read_text(encoding="utf-8") != text:
        out_path.write_text(text, encoding="utf-8")
    return out_path


def _generate_patched_ssl_c(gen_dir: Path) -> Path:
    """Redirect Modules/_ssl.c socketmodule.h include to isolated parru_ssl_socket.h."""
    src_path = CPY_ROOT / "Modules" / "_ssl.c"
    text = src_path.read_text(encoding="utf-8")
    needle = '#include "socketmodule.h"'
    repl = '#include "parru_ssl_socket.h"'
    if text.count(needle) != 1:
        raise RuntimeError(f"expected exactly 1 socketmodule.h include in {src_path}")
    text = text.replace(needle, repl, 1)
    # Resolve relative includes of _ssl/*.c and _ssl.h via absolute module path
    text = text.replace('#include "_ssl.h"', f'#include "{CPY_ROOT / "Modules" / "_ssl.h"}"', 1)
    text = text.replace('#include "_ssl/', f'#include "{CPY_ROOT / "Modules" / "_ssl"}/')
    text = text.replace(
        '#include "clinic/_ssl.c.h"',
        f'#include "{CPY_ROOT / "Modules" / "clinic" / "_ssl.c.h"}"',
        1,
    )
    out_path = gen_dir / "_ssl_parru_w64.c"
    if not out_path.is_file() or out_path.read_text(encoding="utf-8") != text:
        out_path.write_text(text, encoding="utf-8")
    return out_path


def _generate_interruptible_time(gen_dir: Path) -> Path:
    """Check only after pysleep has reattached the Python thread state."""
    original = (CPY_ROOT / "Modules" / "timemodule.c").read_text(encoding="utf-8")
    needle = "    if (pysleep(timeout) != 0) {"
    if original.count(needle) != 1:
        raise RuntimeError("Review the CPython time.sleep checkpoint for this source revision")
    target = gen_dir / "timemodule.c"
    target.write_text(
        original.replace(
            needle,
            "    extern int parru_python_interrupt_checkpoint(void);\n"
            "    if (pysleep(timeout) != 0 || parru_python_interrupt_checkpoint() < 0) {",
        ),
        encoding="utf-8",
    )
    return target


def _collect_sources(gen_dir: Path) -> list[Path]:
    srcs: list[Path] = []
    # Parser
    srcs.extend(sorted((CPY_ROOT / "Parser").glob("*.c")))
    srcs.extend(sorted((CPY_ROOT / "Parser" / "lexer").glob("*.c")))
    srcs.extend(sorted((CPY_ROOT / "Parser" / "tokenizer").glob("*.c")))
    # Objects (substitute patched object.c for O(1) Wasm dealloc stack)
    patched_object_c = _generate_patched_object_c(gen_dir)
    srcs.extend(
        patched_object_c if p.name == "object.c" else p
        for p in sorted((CPY_ROOT / "Objects").glob("*.c"))
    )
    # Python core
    for p in sorted((CPY_ROOT / "Python").glob("*.c")):
        if p.name in EXCLUDED_PYTHON_C:
            continue
        if p.name.startswith(("optimizer", "tier2", "uop", "executor")):
            continue
        srcs.append(p)
    # Built-in Modules
    mod_dir = CPY_ROOT / "Modules"
    single_mods = [
        "getbuildinfo.c",
        "main.c",
        "gcmodule.c",
        "posixmodule.c",
        "errnomodule.c",
        "signalmodule.c",
        "_codecsmodule.c",
        "_weakref.c",
        "_functoolsmodule.c",
        "_operator.c",
        "_collectionsmodule.c",
        "_abc.c",
        "itertoolsmodule.c",
        "atexitmodule.c",
        "_stat.c",
        "_localemodule.c",
        "symtablemodule.c",
        "_struct.c",
        "_json.c",
        "_csv.c",
        "_datetimemodule.c",
        "_bisectmodule.c",
        "_heapqmodule.c",
        "_randommodule.c",
        "_pickle.c",
        "sha1module.c",
        "sha2module.c",
        "sha3module.c",
        "md5module.c",
        "blake2module.c",
        "_opcode.c",
        "_tracemalloc.c",
        "_suggestions.c",
        "_typesmodule.c",
        "_typingmodule.c",
        "mathmodule.c",
        "mathintegermodule.c",
        "cmathmodule.c",
        "_statisticsmodule.c",
        "_queuemodule.c",
        "_elementtree.c",
        "arraymodule.c",
        "binascii.c",
        "unicodedata.c",
        "zlibmodule.c",
        "_bz2module.c",
        "_lzmamodule.c",
        "pyexpat.c",
        "_threadmodule.c",
        "_contextvars.c" if (mod_dir / "_contextvars.c").is_file() else "",
    ]
    srcs.append(_generate_interruptible_time(gen_dir))
    srcs.extend(mod_dir / name for name in single_mods if name and (mod_dir / name).is_file())
    for sub, exclude in (
        ("_io", {"winconsoleio.c"}),
        ("_sre", set()),
        ("_sqlite", set()),
        ("_zstd", set()),
        ("cjkcodecs", set()),
    ):
        srcs.extend(p for p in sorted((mod_dir / sub).glob("*.c")) if p.name not in exclude)
    # Scalar HACL* crypto hash implementations (no Simd128/Simd256)
    hacl_dir = mod_dir / "_hacl"
    for name in (
        "Hacl_Hash_MD5.c",
        "Hacl_Hash_SHA1.c",
        "Hacl_Hash_SHA2.c",
        "Hacl_Hash_SHA3.c",
        "Hacl_Hash_Blake2b.c",
        "Hacl_Hash_Blake2s.c",
        "Lib_Memzero0.c",
    ):
        p = hacl_dir / name
        if p.is_file():
            srcs.append(p)
    # zstd dictBuilder (provides ZDICT_* symbols used by CPython 3.15 compression.zstd)
    zdict_dir = (
        REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib" / "dictBuilder"
    )
    srcs.extend(sorted(zdict_dir.glob("*.c")))
    # Real upstream CPython 3.15.3 _ctypes backed by freestanding Wasm64 libffi_w64.a
    ctypes_dir = mod_dir / "_ctypes"
    srcs.append(_generate_patched_ctypes_c(gen_dir))
    srcs.append(_generate_patched_callproc_c(gen_dir))
    srcs.extend(ctypes_dir / name for name in ("callbacks.c", "cfield.c", "stgdict.c"))
    # Real upstream CPython 3.15.3 _ssl backed by freestanding Wasm64 OpenSSL 4.1.0
    srcs.append(_generate_patched_ssl_c(gen_dir))
    # Parru freestanding config/module/stubs/entry
    srcs.extend(
        FREESTANDING_DIR / name
        for name in (
            "config.c",
            "parru_l4_pymodule.c",
            "parru_cpython_stubs.c",
            "parru_cpython_entry.c",
        )
    )
    # Deduplicate preserving order
    seen: set[Path] = set()
    uniq: list[Path] = []
    for s in srcs:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


@dataclass(frozen=True)
class CoreImportSpec:
    module: str
    name: str
    signature: str
    target: str
    options: str

    @property
    def needs_memory(self):
        return "m" in self.options

    @property
    def needs_realloc(self):
        return "r" in self.options


CORE = b"\0asm\1\0\0\0"
COMPONENT = b"\0asm\r\0\1\0"
KERNEL_WORLD = "parru:l4/kernel-world@0.3.0"


def _require(condition: bool, message: object) -> None:
    if not condition:
        raise ValueError(str(message))


class _Reader:
    """Read LLVM core sections after wasm-tools has validated the binary."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        start = self.pos
        self.pos += n
        _require(self.pos <= len(self.data), "truncated wasm")
        return self.data[start : self.pos]

    def byte(self) -> int:
        return self.take(1)[0]

    def u(self) -> int:
        value = 0
        for i in range(10):
            b = self.byte()
            value |= (b & 127) << (7 * i)
            if b < 128:
                return value
        raise ValueError("invalid LEB128")

    def name(self) -> str:
        return self.take(self.u()).decode("utf-8")

    def vector(self) -> str:
        codes = {127: "i", 126: "l", 125: "f", 124: "d", 123: "v"}
        return "".join(codes[x] for x in self.take(self.u()))

    def limits(self) -> tuple[int, int, int | None]:
        flags = self.u()
        return flags, self.u(), self.u() if flags & 1 else None


def _sections(data: bytes, header: bytes) -> Iterator[tuple[int, bytes]]:
    r = _Reader(data)
    _require(r.take(8) == header, "wrong WebAssembly encoding")
    while r.pos < len(data):
        kind = r.byte()
        payload = r.take(r.u())
        yield kind, payload


def _section(kind: int, payload: bytes) -> bytes:
    return bytes([kind]) + _encode_uleb128(len(payload)) + payload


def _inventory(data: bytes) -> tuple[dict[tuple[str, str], str], dict[str, tuple[int, Any]]]:
    types, funcs, tables, memories, globals_ = [], [], [], [], []
    imports, exports = {}, {}
    seen = set()

    for kind, payload in _sections(data, CORE):
        _require(kind != 8, "CPython core start section forbidden")
        if kind not in range(1, 8):
            continue
        _require(kind not in seen, f"duplicate section {kind}")
        seen.add(kind)
        r = _Reader(payload)

        for _ in range(r.u()):
            if kind == 1:
                _require(r.byte() == 0x60, "unsupported core type")
                types.append(r.vector() + ">" + r.vector())

            elif kind == 2:
                key = (r.name(), r.name())
                _require(key not in imports, ("duplicate import", key))
                _require(r.byte() == 0, ("non-function import", key))
                signature = types[r.u()]
                imports[key] = signature
                funcs.append(signature)

            elif kind == 3:
                funcs.append(types[r.u()])

            elif kind == 4:
                tables.append((r.byte(), r.limits()))

            elif kind == 5:
                memories.append(r.limits())

            elif kind == 6:
                globals_.append((r.byte(), r.byte()))
                _require(r.byte() in (0x41, 0x42), "unexpected global initializer")
                r.u()
                _require(r.byte() == 0x0B, "invalid global end")

            elif kind == 7:
                name = r.name()
                _require(name not in exports, ("duplicate export", name))
                k = r.byte()
                _require(k < 4, ("unsupported export kind", k))
                exports[name] = (k, [funcs, tables, memories, globals_][k][r.u()])

        _require(r.pos == len(payload), ("section length", kind))

    _require(len(memories) == 1, "expected one defined memory")
    _require(memories[0][0] in (4, 5), "expected unshared memory64")
    _require(exports.get("memory") == (2, memories[0]), "missing memory")
    return imports, exports


def _check_core(
    data: bytes, dynamic: bool, required_exports: Iterable[str] = ()
) -> dict[str, tuple[int, Any]]:
    actual, exports = _inventory(data)
    specs = [CoreImportSpec(*row) for row in _cm64_rows(dynamic)]
    expected = {(s.module, s.name): s.signature for s in specs}
    _require(len(expected) == len(specs), "duplicate ABI descriptor")

    if actual != expected:
        missing = sorted(expected.keys() - actual.keys())
        extra = sorted(actual.keys() - expected.keys())
        wrong = {
            k: (expected[k], actual[k])
            for k in expected.keys() & actual.keys()
            if expected[k] != actual[k]
        }
        raise ValueError(
            f"core ABI mismatch: missing={missing}, extra={extra}, expected/actual={wrong}"
        )

    required = core_exports(dynamic)
    if dynamic:
        table = exports.get("__indirect_function_table")
        if table is None or table[0] != 1:
            raise ValueError("missing indirect function table")
        ref, limits = table[1]
        _require(
            ref == 0x70 and limits[0] in (4, 5) and (limits[2] is None or limits[2] > limits[1]),
            "expected growable table64 funcref",
        )
        _require(
            exports.get("__stack_pointer") == (3, (126, 1)), "expected mutable i64 stack pointer"
        )
        _require(exports.get("__dso_handle") == (3, (126, 0)), "expected immutable i64 dso handle")
        _require(len(exports) >= 5098, "dynamic export surface shrank")

    for name, signature in required.items():
        _require(exports.get(name) == (0, signature), (name, signature, exports.get(name)))

    missing = sorted(set(required_exports) - exports.keys())
    _require(not missing, ("missing required L4 exports", missing))
    return exports


def _embedded_core(component: bytes) -> bytes:
    modules = [p for k, p in _sections(component, COMPONENT) if k == 1]
    _require(len(modules) == 3, "expected exactly three shell core modules")
    return modules[1]


def _tree_digest(paths: Iterable[Path], root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(paths):
        name = path.relative_to(root).as_posix().encode()
        data = path.read_bytes()
        h.update(len(name).to_bytes(8, "little"))
        h.update(name)
        h.update(len(data).to_bytes(8, "little"))
        h.update(data)
    return h.hexdigest()


def _validate_bytes(tool: str, data: bytes, features: str) -> None:
    subprocess.run(
        [tool, "validate", f"--features={features}", "-"],
        input=data,
        check=True,
    )


def _publish_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / path.name
        staged.write_bytes(data)
        os.replace(staged, path)


def _kernel_provenance(wasm_tools: str) -> dict[str, object]:
    """The embedded schema permits exactly these seven keys."""
    version = _wasm_tools_semver(wasm_tools)
    _require(version == "1.264.0", f"unexpected wasm-tools version: {version}")
    return {
        "schema": "parru.component-provenance.v1",
        "world": KERNEL_WORLD,
        "target": "wasm64-parru",
        "memory_abi": "memory64",
        "wasi_policy": "wasi-0.3.3-non-posix",
        "source_commit": _source_commit_hex(),
        "verification": {"wasm_tools_version": version},
    }


def _provenance_section(provenance: dict[str, object]) -> bytes:
    payload = json.dumps(provenance, sort_keys=True, separators=(",", ":")).encode()
    return _encode_custom_section(PROVENANCE_SECTION_NAME, payload)


def resolved_graph_sha256(doc: dict[str, Any]) -> str:
    """Keep the order of list-valued parameters, fields and variant cases."""
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def assemble_cpython_shell(
    core: bytes,
    exports: dict[str, tuple[int, Any]],
    *,
    dynamic: bool,
    features: str,
    wasm_tools: str,
) -> tuple[bytes, str]:
    """Reconstruct the shell from the WIT graph and an already checked main core."""
    from verify_component import verify_wat

    resolved = _cm64_graph(wasm_tools)
    _, (_, mem_min, mem_max) = exports["memory"]
    table_min, table_max = 0, None
    if dynamic:
        _, (_, (_, table_min, table_max)) = exports["__indirect_function_table"]
    wat = _cm64_shell(
        resolved,
        dynamic,
        mem_min=mem_min,
        mem_max=mem_max,
        table_min=table_min,
        table_max=table_max,
    )
    verify_wat(wat, target_world="kernel-world")

    scaffold = subprocess.check_output([wasm_tools, "parse", "-"], input=wat.encode())
    _validate_bytes(wasm_tools, scaffold, features)

    parts = [COMPONENT]
    ordinal = 0
    for k, p in _sections(scaffold, COMPONENT):
        if k == 1:
            if ordinal == 1:
                p = core
            ordinal += 1
        parts.append(_section(k, p))
    _require(ordinal == 3, "shell topology changed")
    raw = b"".join(parts)
    nested = _embedded_core(raw)
    _require(nested == core, "nested core bytes changed")
    return raw, resolved_graph_sha256(resolved)


def wrap_cpython_component(
    core_wasm: Path,
    out_wasm: Path,
    *,
    dynamic: bool,
    allow_simd128: bool,
    wasm_tools: str,
    required_exports: Iterable[str] = (),
    guest_kind: str | None = None,
) -> dict[str, object]:
    """Embed the complete core in the CM64 shell and publish only after validation."""
    from verify_component import reject_forbidden_raw_markers

    provenance = _kernel_provenance(wasm_tools)
    _require(
        core_wasm.resolve() != out_wasm.resolve(), "core and component must have distinct paths"
    )
    features = SIMD128_COMP_FEATURES if allow_simd128 else STRICT_COMP_FEATURES
    core = core_wasm.read_bytes()
    _validate_bytes(wasm_tools, core, features)
    exports = _check_core(core, dynamic, required_exports)
    reject_forbidden_raw_markers(core)
    raw, graph_digest = assemble_cpython_shell(
        core, exports, dynamic=dynamic, features=features, wasm_tools=wasm_tools
    )
    _, (_, mem_min, _) = exports["memory"]
    table_min = None
    if dynamic:
        _, (_, (_, table_min, _)) = exports["__indirect_function_table"]

    wit = REPO_ROOT / "wit/runtime"
    patches = REPO_ROOT / "guest/cpython/patches/wasmtime"
    patch_files = sorted(patches.glob("*.patch"))
    _require(
        any(p.name.startswith("0006-") for p in patch_files), "missing Gate 2B Wasmtime patch 0006"
    )

    # Optional host capability hint. Keep the seven-field provenance schema intact.
    final = (
        raw + _provenance_section(provenance) + _encode_custom_section("parru.interrupt.v1", b"")
    )
    _validate_bytes(wasm_tools, final, features)
    reject_forbidden_raw_markers(final)
    _require(_embedded_core(final) == core, "final embedded core mismatch")

    subprocess.run(
        [wasm_tools, "component", "wit", "/dev/stdin"],
        input=final,
        stdout=subprocess.DEVNULL,
        check=True,
    )

    # Preserve the existing upstream admission gate for scalar builds.
    if not allow_simd128:
        # The verifier rejects symlinked ancestors, including macOS /var.
        out_wasm.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out_wasm.parent) as td:
            candidate = Path(td) / out_wasm.name
            candidate.write_bytes(final)
            _run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "tools/verify_component.py"),
                    "component",
                    str(candidate),
                    "--world",
                    "kernel-world",
                    "--wasm-tools",
                    wasm_tools,
                    "--json",
                ]
            )

    metadata = {
        **provenance,
        "guest_kind": guest_kind
        or ("cpython-dynamic-component" if dynamic else "cpython-sealed-component"),
        "component_async": True,
        "component_async_stackful": True,
        "embedded_core_sha256": hashlib.sha256(core).hexdigest(),
        "wit_graph_sha256": graph_digest,
        "wit_sources_sha256": _tree_digest(wit.rglob("*.wit"), wit),
        "wasmtime_patch_series_sha256": _tree_digest(patch_files, patches),
        "memory64_min": mem_min,
        "table64_min": table_min,
        "sha256": hashlib.sha256(final).hexdigest(),
        "size_bytes": len(final),
        "core_export_count": len(exports),
    }
    if allow_simd128:
        metadata["isa_extensions"] = ["simd128"]
    _publish_bytes(out_wasm, final)
    return metadata


def _write_py_and_pyc(zf: zipfile.ZipFile, rel_posix: str, data: bytes) -> int:
    """Write a `.py` file plus an unchecked hash-based `.pyc` into the stdlib zip."""
    if rel_posix.endswith(".py"):
        data = guest_python_source(data)
    info = zipfile.ZipInfo(rel_posix, date_time=(2026, 12, 23, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(info, data)
    if not rel_posix.endswith(".py"):
        return 1
    pyc = guest_python_bytecode(data, f"/lib/python315.zip/{rel_posix}")
    pyc_info = zipfile.ZipInfo(f"{rel_posix}c", date_time=info.date_time)
    pyc_info.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(pyc_info, pyc)
    return 2


_PARRU_SUBPROCESS_HOOK = r"""
# --- Parru Wasm64 self-Python & PatchFS-native CLI child actor bridge ---
def _parru_install_child_bridge():
    import _parru_l4 as _l4
    import io as _io
    import json as _json
    import os as _os
    import sys as _sys
    import threading as _threading
    import time as _time

    _orig_init = Popen.__init__
    _orig_poll = Popen.poll
    _orig_internal_poll = Popen._internal_poll
    _orig_wait = Popen.wait
    _orig_comm = Popen.communicate
    _orig_term = Popen.terminate
    _orig_kill = Popen.kill

    _PATCHFS_CLI_CMDS = frozenset((
        "diff", "cmp", "grep", "find", "cat", "wc", "head", "tail",
        "sort", "uniq", "cut", "tr", "nl", "base64", "sha256sum", "b3sum",
        "ls", "stat", "cp", "mv", "rm", "mkdir", "touch", "echo",
        "true", "false", "pwd", "patchfs",
    ))
    _ALLOWED_BIN_PREFIXES = ("/bin/", "/usr/bin/", "/parru/bin/")

    class _ChildStdin:
        def __init__(self, handle, text_mode=False, encoding="utf-8", errors="replace"):
            self._h = handle
            self._text = text_mode
            self._enc = encoding or "utf-8"
            self._err = errors or "replace"
            self.closed = False

        def write(self, data):
            if self.closed:
                raise ValueError("I/O operation on closed file")
            raw = data.encode(self._enc, self._err) if isinstance(data, str) else bytes(data)
            _l4.child_stdin_write(self._h, raw)
            return len(data)

        def writelines(self, lines):
            for line in lines:
                self.write(line)

        def flush(self):
            return None

        def close(self):
            if not self.closed:
                self.closed = True
                _l4.child_stdin_close(self._h)

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            self.close()

    class _ChildOutput:
        def __init__(self, proc, is_stderr=False):
            self._proc = proc
            self._is_stderr = is_stderr
            self._buf = None
            self.closed = False

        def _ensure(self):
            if self._buf is None:
                _finish_child(self._proc)
                raw = (
                    self._proc._parru_err_stream
                    if self._is_stderr
                    else self._proc._parru_out_stream
                )
                self._buf = raw
            return self._buf

        def read(self, size=-1):
            return self._ensure().read(size)

        def readline(self, size=-1):
            return self._ensure().readline(size)

        def readlines(self, hint=-1):
            return self._ensure().readlines(hint)

        def __iter__(self):
            return iter(self._ensure())

        def close(self):
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            self.close()

    _PYTHON_CONSOLE_SCRIPTS = frozenset(("llm",))

    def _is_self_python(argv):
        if not argv:
            return False
        exe = str(argv[0])
        base = exe.rsplit("/", 1)[-1]
        return exe == _sys.executable or base in ("python", "python3", "python3.15")

    def _rewrite_console_script(argv):
        if not argv:
            return argv
        exe = str(argv[0])
        name = None
        if "/" not in exe and exe in _PYTHON_CONSOLE_SCRIPTS:
            name = exe
        else:
            for prefix in _ALLOWED_BIN_PREFIXES:
                if exe.startswith(prefix):
                    rest = exe[len(prefix):]
                    if "/" not in rest and rest in _PYTHON_CONSOLE_SCRIPTS:
                        name = rest
                        break
        if name is not None:
            return [_sys.executable, "-m", name, *argv[1:]]
        return argv

    def _is_patchfs_cli(argv):
        if not argv:
            return False
        exe = str(argv[0])
        if "/" not in exe:
            return exe in _PATCHFS_CLI_CMDS
        for prefix in _ALLOWED_BIN_PREFIXES:
            if exe.startswith(prefix):
                rest = exe[len(prefix):]
                return "/" not in rest and rest in _PATCHFS_CLI_CMDS
        return False

    def _finish_child(self):
        if self.returncode is not None:
            return self.returncode
        if self.stdin is not None:
            self.stdin.close()
        rc, out_b, err_b = _l4.child_wait(self._parru_handle)
        self.returncode = int(rc)
        self._parru_out = out_b
        self._parru_err = err_b
        if self._parru_stderr_to_stdout:
            out_b = out_b + err_b
            err_b = b""
        use_text = self._parru_text
        enc = self._parru_enc
        err_mode = self._parru_errs
        self._parru_out_stream = (
            _io.StringIO(out_b.decode(enc, err_mode)) if use_text else _io.BytesIO(out_b)
        )
        self._parru_err_stream = (
            _io.StringIO(err_b.decode(enc, err_mode)) if use_text else _io.BytesIO(err_b)
        )
        if not self._parru_stdout_pipe and self._parru_stdout_passthrough and out_b:
            _dest = self._parru_stdout_target or _sys.stdout
            if hasattr(_dest, "buffer"):
                _dest.buffer.write(out_b)
                _dest.buffer.flush()
            else:
                _dest.write(out_b.decode(enc, err_mode))
                _dest.flush()
        if not self._parru_stderr_pipe and self._parru_stderr_passthrough and err_b:
            _edest = self._parru_stderr_target or _sys.stderr
            if hasattr(_edest, "buffer"):
                _edest.buffer.write(err_b)
                _edest.buffer.flush()
            else:
                _edest.write(err_b.decode(enc, err_mode))
                _edest.flush()
        return self.returncode

    def _wait_with_timeout(self, timeout):
        if self.returncode is not None:
            return self.returncode
        if timeout is None:
            return _finish_child(self)
        deadline = _time.monotonic() + float(timeout)
        while True:
            if _l4.child_poll(self._parru_handle) == 1:
                return _finish_child(self)
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                raise TimeoutExpired(self.args, timeout)
            _time.sleep(0.01 if remaining > 0.01 else remaining)

    def _patched_init(
        self,
        args,
        bufsize=-1,
        executable=None,
        stdin=None,
        stdout=None,
        stderr=None,
        preexec_fn=None,
        close_fds=True,
        shell=False,
        cwd=None,
        env=None,
        universal_newlines=None,
        startupinfo=None,
        creationflags=0,
        restore_signals=True,
        start_new_session=False,
        pass_fds=(),
        *,
        user=None,
        group=None,
        extra_groups=None,
        encoding=None,
        errors=None,
        text=None,
        umask=-1,
        pipesize=-1,
        process_group=None,
    ):
        self._parru_handle = None
        if not shell and preexec_fn is None and isinstance(args, (list, tuple)):
            argv = [
                executable if (i == 0 and executable is not None) else _os.fspath(a)
                for i, a in enumerate(args)
            ]
            argv = [
                a.decode("utf-8", "surrogateescape") if isinstance(a, bytes) else str(a)
                for a in argv
            ]
            argv = _rewrite_console_script(argv)
            if _is_self_python(argv) or _is_patchfs_cli(argv):
                work_cwd = _os.fspath(cwd) if cwd is not None else _os.getcwd()
                env_map = (
                    dict(_os.environ)
                    if env is None
                    else {str(k): str(v) for k, v in env.items()}
                )
                handle = _l4.child_spawn(
                    _json.dumps(argv),
                    str(work_cwd),
                    _json.dumps(env_map),
                    _json.dumps(list(_sys.path)),
                )
                use_text = bool(text or universal_newlines or encoding or errors)
                enc = encoding or "utf-8"
                err_mode = errors or "replace"
                self._parru_handle = int(handle)
                self._parru_text = use_text
                self._parru_enc = enc
                self._parru_errs = err_mode
                self._parru_out = b""
                self._parru_err = b""
                self._parru_out_stream = _io.StringIO("") if use_text else _io.BytesIO(b"")
                self._parru_err_stream = _io.StringIO("") if use_text else _io.BytesIO(b"")
                self._parru_stdout_pipe = stdout == PIPE
                self._parru_stderr_pipe = stderr == PIPE
                self._parru_stderr_to_stdout = stderr == STDOUT
                self._parru_stdout_passthrough = stdout is None or (
                    stdout not in (PIPE, DEVNULL) and hasattr(stdout, "write")
                )
                self._parru_stderr_passthrough = stderr is None or (
                    stderr not in (PIPE, DEVNULL, STDOUT) and hasattr(stderr, "write")
                )
                self._parru_stdout_target = stdout if hasattr(stdout, "write") else None
                self._parru_stderr_target = stderr if hasattr(stderr, "write") else None
                self.args = args
                self.pid = 10000 + int(handle)
                self.returncode = None
                self.encoding = enc if use_text else None
                self.errors = err_mode if use_text else None
                self.text_mode = use_text
                if stdin == PIPE:
                    self.stdin = _ChildStdin(int(handle), use_text, enc, err_mode)
                elif stdin not in (None, DEVNULL) and hasattr(stdin, "read"):
                    self.stdin = None
                    _data = stdin.read()
                    if isinstance(_data, str):
                        _data = _data.encode(enc, err_mode)
                    if _data:
                        _l4.child_stdin_write(int(handle), bytes(_data))
                    _l4.child_stdin_close(int(handle))
                else:
                    self.stdin = None
                    _l4.child_stdin_close(int(handle))
                self.stdout = _ChildOutput(self, False) if self._parru_stdout_pipe else None
                self.stderr = _ChildOutput(self, True) if self._parru_stderr_pipe else None
                self._child_created = True
                self._waitpid_lock = _threading.Lock()
                self._input = None
                self._communication_started = False
                return
        self._child_created = False
        self._waitpid_lock = _threading.Lock()
        raise PermissionError(
            "D1: subprocess execution of non-allowlisted executable denied in Parru wasm64 sandbox"
        )

    def _patched_poll(self):
        if self._parru_handle is None:
            return _orig_poll(self)
        if self.returncode is not None:
            return self.returncode
        if _l4.child_poll(self._parru_handle) == 1:
            return _finish_child(self)
        return None

    def _patched_wait(self, timeout=None):
        if self._parru_handle is None:
            return _orig_wait(self, timeout=timeout)
        return _wait_with_timeout(self, timeout)

    def _patched_comm(self, input=None, timeout=None):
        if self._parru_handle is None:
            return _orig_comm(self, input=input, timeout=timeout)
        if self.stdin is not None:
            if input is not None:
                self.stdin.write(input)
            self.stdin.close()
        _wait_with_timeout(self, timeout)
        out_val = (
            self.stdout.read()
            if self._parru_stdout_pipe and self.stdout is not None
            else None
        )
        err_val = (
            self.stderr.read()
            if self._parru_stderr_pipe and self.stderr is not None
            else None
        )
        return (out_val, err_val)

    def _cancel_child(self, signum):
        if self.returncode is not None:
            return
        _l4.child_cancel(self._parru_handle, signum)
        if self.stdin is not None:
            self.stdin.close()

    def _patched_term(self):
        if self._parru_handle is None:
            return _orig_term(self)
        _cancel_child(self, 15)

    def _patched_kill(self):
        if self._parru_handle is None:
            return _orig_kill(self)
        _cancel_child(self, 9)

    def _patched_internal_poll(self, _deadstate=None, _waitpid=None, _WNOHANG=None, _ECHILD=None):
        if getattr(self, "_parru_handle", None) is None:
            return _orig_internal_poll(self, _deadstate=_deadstate)
        return _patched_poll(self)

    Popen.__init__ = _patched_init
    Popen.poll = _patched_poll
    Popen._internal_poll = _patched_internal_poll
    Popen.wait = _patched_wait
    Popen.communicate = _patched_comm
    Popen.terminate = _patched_term
    Popen.kill = _patched_kill

_parru_install_child_bridge()
del _parru_install_child_bridge
"""


_PARRU_THREADPOOL_HOOK = r"""
# --- Parru Wasm64 cooperative inline ThreadPoolExecutor ---
def _parru_install_inline_threadpool():
    _orig_shutdown = ThreadPoolExecutor.shutdown

    def _inline_submit(self, fn, /, *args, **kwargs):
        with self._shutdown_lock, _global_shutdown_lock:
            if self._broken:
                raise self.BROKEN(self._broken)
            if self._shutdown:
                raise RuntimeError("cannot schedule new futures after shutdown")
            if _shutdown:
                raise RuntimeError("cannot schedule new futures after interpreter shutdown")
            ctx = getattr(self, "_parru_ctx", None)
            if ctx is None:
                ctx = self._create_worker_context()
                try:
                    ctx.initialize()
                except BaseException:
                    self._broken = (
                        "A thread initializer failed, the thread pool is not usable anymore"
                    )
                    raise self.BROKEN(self._broken)
                self._parru_ctx = ctx
        f = _base.Future()
        task = self._resolve_work_item_task(fn, args, kwargs)
        _WorkItem(f, task).run(ctx)
        return f

    def _inline_shutdown(self, wait=True, *, cancel_futures=False):
        with self._shutdown_lock:
            ctx = getattr(self, "_parru_ctx", None)
            if ctx is not None:
                self._parru_ctx = None
                try:
                    ctx.finalize()
                except BaseException:
                    pass
        return _orig_shutdown(self, wait=wait, cancel_futures=cancel_futures)

    _inline_submit.__doc__ = _base.Executor.submit.__doc__
    ThreadPoolExecutor.submit = _inline_submit
    ThreadPoolExecutor.shutdown = _inline_shutdown

_parru_install_inline_threadpool()
del _parru_install_inline_threadpool
"""


def _package_stdlib_zip() -> dict[str, object]:
    lib_src = CPY_ROOT / "Lib"
    site_pkgs = REPO_ROOT / ".venv" / "lib" / "python3.15" / "site-packages"
    pytest_pkgs = ("pytest", "_pytest", "pluggy", "iniconfig", "packaging", "pygments")
    count = 0
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(lib_src.rglob("*.py")):
            rel = p.relative_to(lib_src)
            if rel.parts[0] in ("test", "idlelib", "turtledemo", "ensurepip", "__pycache__"):
                continue
            data = p.read_bytes()
            rel_posix = rel.as_posix()
            if rel_posix == "dbm/dumb.py":
                old_chmod = (
                    b"    def _chmod(self, file):\n        self._os.chmod(file, self._mode)\n"
                )
                new_chmod = (
                    b"    def _chmod(self, file):\n"
                    b"        try:\n"
                    b"            self._os.chmod(file, self._mode)\n"
                    b"        except OSError as _exc:\n"
                    b"            import errno as _errno\n"
                    b"            if _exc.errno not in "
                    b"(_errno.ENOSYS, getattr(_errno, 'ENOTSUP', 95)):\n"
                    b"                raise\n"
                )
                if old_chmod in data:
                    data = data.replace(old_chmod, new_chmod, 1)
            elif rel_posix == "subprocess.py":
                data = data + _PARRU_SUBPROCESS_HOOK.encode("utf-8")
            elif rel_posix == "concurrent/futures/thread.py":
                data = data + _PARRU_THREADPOOL_HOOK.encode("utf-8")
            count += _write_py_and_pyc(zf, rel_posix, data)
        for pkg in pytest_pkgs:
            pkg_dir = site_pkgs / pkg
            if not pkg_dir.is_dir():
                continue
            for p in sorted(pkg_dir.rglob("*.py")):
                if "__pycache__" in p.parts:
                    continue
                rel = p.relative_to(site_pkgs)
                count += _write_py_and_pyc(zf, rel.as_posix(), p.read_bytes())
        for single in ("py.py", "typing_extensions.py"):
            sp = site_pkgs / single
            if sp.is_file():
                count += _write_py_and_pyc(zf, single, sp.read_bytes())

        # D14: deterministic read-only IANA tzdata package for guest zoneinfo.ZoneInfo
        zi_root = Path("/usr/share/zoneinfo")
        skip_top = {"posix", "right", "SystemV"}
        skip_names = {
            "Factory",
            "SECURITY",
            "README",
            "leapseconds",
            "leap-seconds.list",
            "tzdata.zi",
            "localtime",
            "posixrules",
        }
        zone_keys: list[str] = []
        tz_pkg_dirs: set[str] = {"tzdata", "tzdata/zoneinfo"}
        if zi_root.is_dir():
            for p in sorted(zi_root.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(zi_root)
                if rel.parts[0] in skip_top or rel.name in skip_names:
                    continue
                if rel.name.endswith((".tab", ".list", ".zi")):
                    continue
                resolved = p.resolve()
                if not resolved.is_file():
                    continue
                raw = resolved.read_bytes()
                if not raw.startswith(b"TZif"):
                    continue
                key = rel.as_posix()
                zone_keys.append(key)
                for parent_idx in range(1, len(rel.parts)):
                    tz_pkg_dirs.add("tzdata/zoneinfo/" + "/".join(rel.parts[:parent_idx]))
                info = zipfile.ZipInfo(f"tzdata/zoneinfo/{key}", date_time=(2026, 12, 23, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, raw)
                count += 1
        for pkg_dir in sorted(tz_pkg_dirs):
            body = b'__version__ = "2026.1"\n' if pkg_dir == "tzdata" else b""
            info = zipfile.ZipInfo(f"{pkg_dir}/__init__.py", date_time=(2026, 12, 23, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, body)
            count += 1
        info = zipfile.ZipInfo("tzdata/zones", date_time=(2026, 12, 23, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, ("\n".join(sorted(zone_keys)) + "\n").encode("utf-8"))
        count += 1

        # Minimal no-op faulthandler shim so standard pytest runs without `-p no:faulthandler`.
        fh_shim = (
            '"""No-op faulthandler shim for freestanding wasm64 sandbox."""\n'
            "def _noop(*_args, **_kwargs):\n"
            "    return None\n"
            "\n"
            "def is_enabled():\n"
            "    return False\n"
            "\n"
            "enable = disable = dump_traceback = dump_traceback_later = _noop\n"
            "cancel_dump_traceback_later = register = unregister = _noop\n"
        )
        count += _write_py_and_pyc(zf, "faulthandler.py", fh_shim.encode("utf-8"))

        # Fail-closed termios shim so `tty` and `click._termui_impl` import cleanly
        # while all TTY control calls raise ENOTTY (zero host TTY access).
        termios_shim = (
            '"""Fail-closed termios shim for freestanding wasm64 sandbox (zero TTY)."""\n'
            "import errno as _errno\n"
            "class error(OSError): pass\n"
            "TCSANOW, TCSADRAIN, TCSAFLUSH = 0, 1, 2\n"
            "TCIFLUSH, TCOFLUSH, TCIOFLUSH = 0, 1, 2\n"
            "TCOOFF, TCOON, TCIOFF, TCION = 0, 1, 2, 3\n"
            "IGNBRK, BRKINT, IGNPAR, PARMRK, INPCK, ISTRIP = 1, 2, 4, 8, 16, 32\n"
            "INLCR, IGNCR, ICRNL, IXON, IXANY, IXOFF = 64, 128, 256, 1024, 2048, 4096\n"
            "OPOST = 1\n"
            "CSIZE, CS5, CS6, CS7, CS8, CSTOPB, CREAD, PARENB, PARODD, HUPCL, CLOCAL = (\n"
            "    48, 0, 16, 32, 48, 64, 128, 256, 512, 1024, 2048\n"
            ")\n"
            "ISIG, ICANON, ECHO, ECHOE, ECHOK, ECHONL, NOFLSH, TOSTOP, IEXTEN = (\n"
            "    1, 2, 8, 16, 32, 64, 128, 256, 32768\n"
            ")\n"
            "VINTR, VQUIT, VERASE, VKILL, VEOF, VTIME, VMIN = 0, 1, 2, 3, 4, 5, 6\n"
            "TIOCGWINSZ, TIOCSWINSZ, FIONREAD, TCGETS, TCSETS = (\n"
            "    0x5413, 0x5414, 0x541B, 0x5401, 0x5402\n"
            ")\n"
            "def _notty(*_args, **_kwargs):\n"
            '    raise error(_errno.ENOTTY, "Inappropriate ioctl for device")\n'
            "tcgetattr = tcsetattr = tcsendbreak = tcdrain = tcflush = tcflow = _notty\n"
            "tcgetwinsize = tcsetwinsize = _notty\n"
        )
        count += _write_py_and_pyc(zf, "termios.py", termios_shim.encode("utf-8"))

        # Freestanding zero-POSIX no-op readline shim (matches termios policy)
        # so CLI tools like `llm.cli` import cleanly without libreadline.
        readline_shim = (
            '"""Minimal zero-POSIX readline shim for freestanding wasm64."""\n'
            "backend = 'parru-noop'\n"
            "_history = []\n"
            "_history_length = -1\n"
            "_completer = None\n"
            "_completer_delims = ' \\t\\n'\n"
            "def parse_and_bind(_s): return None\n"
            "def read_init_file(_filename=None): return None\n"
            "def get_line_buffer(): return ''\n"
            "def insert_text(_s): return None\n"
            "def redisplay(): return None\n"
            "def read_history_file(_filename=None): return None\n"
            "def write_history_file(_filename=None): return None\n"
            "def append_history_file(_nelements, _filename=None): return None\n"
            "def get_history_length(): return _history_length\n"
            "def set_history_length(length):\n"
            "    global _history_length\n"
            "    _history_length = int(length)\n"
            "def clear_history(): _history.clear()\n"
            "def get_current_history_length(): return len(_history)\n"
            "def get_history_item(index):\n"
            "    return _history[index - 1] if 1 <= index <= len(_history) else None\n"
            "def add_history(line): _history.append(line)\n"
            "def set_completer(function=None):\n"
            "    global _completer\n"
            "    _completer = function\n"
            "def get_completer(): return _completer\n"
            "def set_completer_delims(s):\n"
            "    global _completer_delims\n"
            "    _completer_delims = s\n"
            "def get_completer_delims(): return _completer_delims\n"
            "def set_startup_hook(_function=None): return None\n"
            "def set_pre_input_hook(_function=None): return None\n"
            "def set_auto_history(_enabled): return None\n"
            "def remove_history_item(pos): del _history[pos]\n"
            "def replace_history_item(pos, line): _history[pos] = line\n"
        )
        count += _write_py_and_pyc(zf, "readline.py", readline_shim.encode("utf-8"))

        # D9: fail-closed _socket.py shim with standard integer constants so stdlib
        # modules (`asyncio`, `pdb`, `urllib`, `pathlib`, `dbm.sqlite3`) import cleanly.
        socket_shim = (
            '"""Fail-closed _socket policy shim (D9: zero POSIX sockets)."""\n'
            "error = OSError\n"
            "timeout = TimeoutError\n"
            "class herror(OSError): pass\n"
            "class gaierror(OSError): pass\n"
            "AF_UNSPEC, AF_UNIX, AF_INET, AF_INET6 = 0, 1, 2, 10\n"
            "SOCK_STREAM, SOCK_DGRAM, SOCK_RAW = 1, 2, 3\n"
            "SOCK_NONBLOCK, SOCK_CLOEXEC = 2048, 524288\n"
            "IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_IPV6 = 0, 6, 17, 41\n"
            "SOL_TCP = IPPROTO_TCP\n"
            "IPV6_V6ONLY, IPV6_TCLASS, IP_TTL = 26, 67, 2\n"
            "TCP_NODELAY, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT, SOL_SOCKET = 1, 4, 5, 6, 1\n"
            "SO_REUSEADDR, SO_TYPE, SO_ERROR, SO_BROADCAST = 2, 3, 4, 6\n"
            "SO_KEEPALIVE, SO_LINGER, SO_SNDBUF, SO_RCVBUF = 9, 13, 7, 8\n"
            "SHUT_RD, SHUT_WR, SHUT_RDWR, SOMAXCONN = 0, 1, 2, 128\n"
            "INADDR_ANY, INADDR_BROADCAST = 0, 0xFFFFFFFF\n"
            "AI_PASSIVE, AI_CANONNAME, AI_NUMERICHOST = 1, 2, 4\n"
            "AI_V4MAPPED, AI_ALL, AI_ADDRCONFIG, AI_NUMERICSERV = 8, 16, 32, 1024\n"
            "NI_NUMERICHOST, NI_NUMERICSERV, NI_NOFQDN, NI_NAMEREQD, NI_DGRAM = 1, 2, 4, 8, 16\n"
            "MSG_OOB, MSG_PEEK, MSG_DONTROUTE, MSG_DONTWAIT, MSG_WAITALL = 1, 2, 4, 64, 256\n"
            "has_ipv6 = False\n"
            "_GLOBAL_DEFAULT_TIMEOUT = object()\n"
            "\n"
            "def _denied(*_args, **_kwargs):\n"
            '    raise PermissionError("D9: POSIX sockets disabled in Parru wasm64 sandbox")\n'
            "\n"
            "class _DeniedSocket:\n"
            "    __slots__ = ()\n"
            "    def __init__(self, *_args, **_kwargs): _denied()\n"
            "    def close(self): pass\n"
            "    def detach(self): _denied()\n"
            "    def get_inheritable(self): _denied()\n"
            "    def set_inheritable(self, _flag): _denied()\n"
            "\n"
            "socket = SocketType = _DeniedSocket\n"
            "getaddrinfo = gethostbyname = gethostbyaddr = setdefaulttimeout = _denied\n"
            "socketpair = _denied\n"
            "def _parse_ipv4(addr):\n"
            "    if not isinstance(addr, str): raise TypeError('expected str')\n"
            "    parts = addr.split('.')\n"
            "    if len(parts) != 4:\n"
            "        raise OSError('illegal IP address string passed to inet_pton')\n"
            "    out = bytearray(4)\n"
            "    for i, part in enumerate(parts):\n"
            "        if not part.isdigit():\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        v = int(part, 10)\n"
            "        if v < 0 or v > 255:\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        out[i] = v\n"
            "    return bytes(out)\n"
            "def _parse_ipv6(addr):\n"
            "    if not isinstance(addr, str): raise TypeError('expected str')\n"
            "    if '::' in addr:\n"
            "        if addr.count('::') > 1:\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        left_s, right_s = addr.split('::', 1)\n"
            "        left = [p for p in left_s.split(':') if p]\n"
            "        right = [p for p in right_s.split(':') if p]\n"
            "        if right and '.' in right[-1]:\n"
            "            v4 = _parse_ipv4(right.pop())\n"
            "            right.extend([f'{(v4[0]<<8)|v4[1]:x}', f'{(v4[2]<<8)|v4[3]:x}'])\n"
            "        missing = 8 - len(left) - len(right)\n"
            "        if missing < 0:\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        groups = left + ['0'] * missing + right\n"
            "    else:\n"
            "        groups = addr.split(':')\n"
            "        if groups and '.' in groups[-1]:\n"
            "            v4 = _parse_ipv4(groups.pop())\n"
            "            groups.extend([f'{(v4[0]<<8)|v4[1]:x}', f'{(v4[2]<<8)|v4[3]:x}'])\n"
            "    if len(groups) != 8:\n"
            "        raise OSError('illegal IP address string passed to inet_pton')\n"
            "    out = bytearray()\n"
            "    for g in groups:\n"
            "        if not g or len(g) > 4:\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        try: val = int(g, 16)\n"
            "        except ValueError:\n"
            "            raise OSError('illegal IP address string passed to inet_pton') from None\n"
            "        if val < 0 or val > 0xFFFF:\n"
            "            raise OSError('illegal IP address string passed to inet_pton')\n"
            "        out.extend(val.to_bytes(2, 'big'))\n"
            "    return bytes(out)\n"
            "def inet_aton(addr): return _parse_ipv4(addr)\n"
            "def inet_ntoa(packed):\n"
            "    b = bytes(packed)\n"
            "    if len(b) != 4: raise OSError('packed IP wrong length for inet_ntoa')\n"
            "    return '.'.join(str(x) for x in b)\n"
            "def inet_pton(family, addr):\n"
            "    if family == AF_INET: return _parse_ipv4(addr)\n"
            "    if family == AF_INET6: return _parse_ipv6(addr)\n"
            "    raise OSError('unknown address family')\n"
            "def inet_ntop(family, packed):\n"
            "    b = bytes(packed)\n"
            "    if family == AF_INET: return inet_ntoa(b)\n"
            "    if family == AF_INET6:\n"
            "        if len(b) != 16:\n"
            "            raise ValueError('invalid length of packed IP address string')\n"
            "        words = [int.from_bytes(b[i:i+2], 'big') for i in range(0, 16, 2)]\n"
            "        best_i, best_n, cur_i, cur_n = -1, 0, -1, 0\n"
            "        for i, w in enumerate(words):\n"
            "            if w == 0:\n"
            "                if cur_i < 0: cur_i, cur_n = i, 1\n"
            "                else: cur_n += 1\n"
            "                if cur_n > best_n: best_i, best_n = cur_i, cur_n\n"
            "            else: cur_i, cur_n = -1, 0\n"
            "        if best_n > 1:\n"
            "            left = ':'.join(f'{w:x}' for w in words[:best_i])\n"
            "            right = ':'.join(f'{w:x}' for w in words[best_i+best_n:])\n"
            "            return f'{left}::{right}'\n"
            "        return ':'.join(f'{w:x}' for w in words)\n"
            "    raise ValueError('unknown address family')\n"
            'def gethostname(): return "parru-wasm64"\n'
            'def getfqdn(name=""): return name or "parru-wasm64"\n'
            "def getdefaulttimeout(): return None\n"
            "def htons(x): return ((x & 0xFF) << 8) | ((x >> 8) & 0xFF)\n"
            "ntohs = htons\n"
            'def htonl(x): return int.from_bytes((x & 0xFFFFFFFF).to_bytes(4, "big"), "little")\n'
            "ntohl = htonl\n"
        )
        count += _write_py_and_pyc(zf, "_socket.py", socket_shim.encode("utf-8"))

        # PatchFS-backed pure-Python mmap module (zero host POSIX mmap syscalls)
        mmap_shim = (
            '"""PatchFS-backed mmap implementation for freestanding wasm64 (zero host mmap)."""\n'
            "import os as _os\n"
            "ACCESS_DEFAULT, ACCESS_READ, ACCESS_WRITE, ACCESS_COPY = 0, 1, 2, 3\n"
            "PROT_NONE, PROT_READ, PROT_WRITE, PROT_EXEC = 0, 1, 2, 4\n"
            "MAP_SHARED, MAP_PRIVATE, MAP_ANONYMOUS, MAP_ANON = 1, 2, 0x20, 0x20\n"
            "ALLOCATIONGRANULARITY = 65536\n"
            "PAGESIZE = 65536\n"
            "error = OSError\n"
            "class mmap:\n"
            "    def __init__(\n"
            "        self, fileno, length, flags=MAP_SHARED,\n"
            "        prot=PROT_WRITE|PROT_READ, access=ACCESS_DEFAULT, offset=0,\n"
            "    ):\n"
            "        if offset < 0 or length < 0: raise ValueError('negative length or offset')\n"
            "        self._fd = int(fileno)\n"
            "        self._offset = int(offset)\n"
            "        self._access = access or (\n"
            "            ACCESS_WRITE if (prot & PROT_WRITE) else ACCESS_READ\n"
            "        )\n"
            "        self._pos = 0\n"
            "        self.closed = False\n"
            "        if self._fd == -1:\n"
            "            self._buf = bytearray(length)\n"
            "        else:\n"
            "            st = _os.fstat(self._fd)\n"
            "            avail = max(0, st.st_size - self._offset)\n"
            "            target = avail if length == 0 else length\n"
            "            if target == 0 and length == 0:\n"
            "                raise ValueError('cannot mmap an empty file')\n"
            "            cur = _os.lseek(self._fd, 0, _os.SEEK_CUR)\n"
            "            try:\n"
            "                _os.lseek(self._fd, self._offset, _os.SEEK_SET)\n"
            "                data = _os.read(self._fd, target)\n"
            "            finally:\n"
            "                _os.lseek(self._fd, cur, _os.SEEK_SET)\n"
            "            if len(data) < target:\n"
            "                data = data + b'\\x00' * (target - len(data))\n"
            "            self._buf = bytearray(data)\n"
            "    def _chk(self):\n"
            "        if self.closed: raise ValueError('mmap closed or invalid')\n"
            "    def __len__(self): self._chk(); return len(self._buf)\n"
            "    def size(self): self._chk(); return len(self._buf)\n"
            "    def tell(self): self._chk(); return self._pos\n"
            "    def seek(self, pos, whence=0):\n"
            "        self._chk()\n"
            "        if whence == 0: new_pos = pos\n"
            "        elif whence == 1: new_pos = self._pos + pos\n"
            "        else: new_pos = len(self._buf) + pos\n"
            "        if new_pos < 0 or new_pos > len(self._buf):\n"
            "            raise ValueError('seek out of range')\n"
            "        self._pos = new_pos\n"
            "    def read(self, n=None):\n"
            "        self._chk()\n"
            "        if n is None or n < 0: end = len(self._buf)\n"
            "        else: end = min(len(self._buf), self._pos + n)\n"
            "        out = bytes(self._buf[self._pos:end]); self._pos = end; return out\n"
            "    def read_byte(self):\n"
            "        self._chk()\n"
            "        if self._pos >= len(self._buf): raise ValueError('read byte out of range')\n"
            "        v = self._buf[self._pos]; self._pos += 1; return v\n"
            "    def readline(self):\n"
            "        self._chk()\n"
            "        idx = self._buf.find(b'\\n', self._pos)\n"
            "        end = len(self._buf) if idx < 0 else idx + 1\n"
            "        out = bytes(self._buf[self._pos:end]); self._pos = end; return out\n"
            "    def write(self, data):\n"
            "        self._chk()\n"
            "        if self._access == ACCESS_READ:\n"
            '            raise TypeError("mmap can\'t modify a readonly memory map.")\n'
            "        b = bytes(data)\n"
            "        if self._pos + len(b) > len(self._buf):\n"
            "            raise ValueError('data out of range')\n"
            "        self._buf[self._pos:self._pos+len(b)] = b\n"
            "        self._pos += len(b); return len(b)\n"
            "    def write_byte(self, byte):\n"
            "        self._chk()\n"
            "        if self._access == ACCESS_READ:\n"
            '            raise TypeError("mmap can\'t modify a readonly memory map.")\n'
            "        if self._pos >= len(self._buf):\n"
            "            raise ValueError('write byte out of range')\n"
            "        self._buf[self._pos] = int(byte) & 0xFF; self._pos += 1\n"
            "    def find(self, sub, start=None, end=None):\n"
            "        self._chk()\n"
            "        s = self._pos if start is None else start\n"
            "        e = len(self._buf) if end is None else end\n"
            "        return self._buf.find(sub, s, e)\n"
            "    def rfind(self, sub, start=None, end=None):\n"
            "        self._chk()\n"
            "        s = self._pos if start is None else start\n"
            "        e = len(self._buf) if end is None else end\n"
            "        return self._buf.rfind(sub, s, e)\n"
            "    def flush(self, offset=None, size=None):\n"
            "        self._chk()\n"
            "        if self._fd != -1 and self._access == ACCESS_WRITE:\n"
            "            o = 0 if offset is None else offset\n"
            "            n = len(self._buf) - o if size is None else size\n"
            "            cur = _os.lseek(self._fd, 0, _os.SEEK_CUR)\n"
            "            try:\n"
            "                _os.lseek(self._fd, self._offset + o, _os.SEEK_SET)\n"
            "                _os.write(self._fd, bytes(self._buf[o:o+n]))\n"
            "            finally:\n"
            "                _os.lseek(self._fd, cur, _os.SEEK_SET)\n"
            "        return 0\n"
            "    def move(self, dest, src, count):\n"
            "        self._chk()\n"
            "        if self._access == ACCESS_READ:\n"
            '            raise TypeError("mmap can\'t modify a readonly memory map.")\n'
            "        self._buf[dest:dest+count] = self._buf[src:src+count]\n"
            "    def resize(self, newsize):\n"
            "        self._chk()\n"
            "        if newsize < len(self._buf): del self._buf[newsize:]\n"
            "        else: self._buf.extend(b'\\x00' * (newsize - len(self._buf)))\n"
            "    def madvise(self, *_args): self._chk(); return None\n"
            "    def close(self):\n"
            "        if not self.closed:\n"
            "            if self._fd != -1 and self._access == ACCESS_WRITE:\n"
            "                try: self.flush()\n"
            "                except OSError: pass\n"
            "            self.closed = True\n"
            "    def __getitem__(self, key):\n"
            "        self._chk()\n"
            "        return bytes(self._buf[key]) if isinstance(key, slice) else self._buf[key]\n"
            "    def __setitem__(self, key, val):\n"
            "        self._chk()\n"
            "        if self._access == ACCESS_READ:\n"
            '            raise TypeError("mmap can\'t modify a readonly memory map.")\n'
            "        self._buf[key] = val\n"
            "    def __enter__(self): return self\n"
            "    def __exit__(self, *_exc): self.close()\n"
        )
        count += _write_py_and_pyc(zf, "mmap.py", mmap_shim.encode("utf-8"))

        # Single-process in-memory advisory fcntl shim (zero host ioctl/fcntl)
        fcntl_shim = (
            '"""In-process advisory fcntl shim for freestanding wasm64 sandbox."""\n'
            "import errno as _errno\n"
            "import _parru_l4 as _l4\n"
            "LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8\n"
            "F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL = 0, 1, 2, 3, 4\n"
            "F_GETLK, F_SETLK, F_SETLKW, F_DUPFD_CLOEXEC = 5, 6, 7, 1030\n"
            "FD_CLOEXEC, O_NONBLOCK = 1, 0o4000\n"
            "TIOCGWINSZ, TIOCSWINSZ = 0x5413, 0x5414\n"
            "_LOCKS = {}\n"
            "def _to_fd(fd): return fd.fileno() if hasattr(fd, 'fileno') else int(fd)\n"
            "def flock(fd, operation):\n"
            "    n = _to_fd(fd)\n"
            "    if operation & LOCK_UN: _LOCKS.pop(n, None)\n"
            "    else: _LOCKS[n] = int(operation & (LOCK_SH | LOCK_EX))\n"
            "def lockf(fd, cmd, len=0, start=0, whence=0): flock(fd, cmd)\n"
            "def fcntl(fd, cmd, arg=0):\n"
            "    n = _to_fd(fd)\n"
            "    if cmd in (F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, F_GETFL, F_SETFL):\n"
            "        return _l4.fd_control(n, cmd, arg)\n"
            "    raise OSError(\n"
            "        _errno.ENOSYS, 'fcntl command not supported in Parru wasm64 sandbox'\n"
            "    )\n"
            "def ioctl(fd, request, arg=0, mutate_flag=True):\n"
            "    raise OSError(_errno.ENOTTY, 'Inappropriate ioctl for device')\n"
        )
        count += _write_py_and_pyc(zf, "fcntl.py", fcntl_shim.encode("utf-8"))

        # Deterministic virtual sandbox identity (zero host /etc/passwd or /etc/group reads)
        userdb_shim = (
            '"""Virtual sandbox pwd shim for freestanding wasm64 (zero host passwd)."""\n'
            "from collections import namedtuple as _nt\n"
            "struct_passwd = _nt(\n"
            "    'struct_passwd',\n"
            "    ['pw_name','pw_passwd','pw_uid','pw_gid','pw_gecos','pw_dir','pw_shell'],\n"
            ")\n"
            "_ENTRY = struct_passwd(\n"
            "    'parru', 'x', 1000, 1000, 'Parru Sandbox', '/work', '/bin/false'\n"
            ")\n"
            "def getpwuid(uid):\n"
            "    if int(uid) in (0, 1000): return _ENTRY\n"
            "    raise KeyError(f'getpwuid(): uid not found: {uid}')\n"
            "def getpwnam(name):\n"
            "    if name == 'parru': return _ENTRY\n"
            "    raise KeyError(f'getpwnam(): name not found: {name!r}')\n"
            "def getpwall(): return [_ENTRY]\n"
        )
        count += _write_py_and_pyc(zf, "pwd.py", userdb_shim.encode("utf-8"))

        grp_shim = (
            '"""Virtual sandbox grp shim for freestanding wasm64 (zero host group)."""\n'
            "from collections import namedtuple as _nt\n"
            "struct_group = _nt('struct_group', ['gr_name','gr_passwd','gr_gid','gr_mem'])\n"
            "_ENTRY = struct_group('parru', 'x', 1000, ['parru'])\n"
            "def getgrgid(gid):\n"
            "    if int(gid) in (0, 1000): return _ENTRY\n"
            "    raise KeyError(f'getgrgid(): gid not found: {gid}')\n"
            "def getgrnam(name):\n"
            "    if name == 'parru': return _ENTRY\n"
            "    raise KeyError(f'getgrnam(): name not found: {name!r}')\n"
            "def getgrall(): return [_ENTRY]\n"
        )
        count += _write_py_and_pyc(zf, "grp.py", grp_shim.encode("utf-8"))

        resource_shim = (
            '"""Virtual sandbox resource shim for freestanding wasm64."""\n'
            "from collections import namedtuple as _nt\n"
            "class error(OSError): pass\n"
            "RLIM_INFINITY = -1\n"
            "RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE = 9, 4, 0, 2, 1\n"
            "RLIMIT_MEMLOCK, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_RSS, RLIMIT_STACK = (\n"
            "    8, 7, 6, 5, 3\n"
            ")\n"
            "RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD = 0, -1, 1\n"
            "struct_rusage = _nt('struct_rusage', [\n"
            "    'ru_utime','ru_stime','ru_maxrss','ru_ixrss','ru_idrss','ru_isrss',\n"
            "    'ru_minflt','ru_majflt','ru_nswap','ru_inblock','ru_oublock',\n"
            "    'ru_msgsnd','ru_msgrcv','ru_nsignals','ru_nvcsw','ru_nivcsw',\n"
            "])\n"
            "def getpagesize(): return 65536\n"
            "def getrlimit(res):\n"
            "    if res == RLIMIT_NOFILE: return (1024, 1024)\n"
            "    if res == RLIMIT_AS: return (536870912, 536870912)\n"
            "    return (RLIM_INFINITY, RLIM_INFINITY)\n"
            "def setrlimit(res, limits):\n"
            "    raise PermissionError('setrlimit disabled in Parru wasm64 sandbox')\n"
            "def getrusage(who): return struct_rusage(0.0,0.0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)\n"
        )
        count += _write_py_and_pyc(zf, "resource.py", resource_shim.encode("utf-8"))

        syslog_shim = (
            '"""Fail-closed syslog shim for freestanding wasm64 sandbox."""\n'
            "LOG_EMERG, LOG_ALERT, LOG_CRIT, LOG_ERR = 0, 1, 2, 3\n"
            "LOG_WARNING, LOG_NOTICE, LOG_INFO, LOG_DEBUG = 4, 5, 6, 7\n"
            "LOG_KERN, LOG_USER, LOG_MAIL, LOG_DAEMON = 0, 8, 16, 24\n"
            "LOG_AUTH, LOG_SYSLOG, LOG_LOCAL0 = 32, 40, 128\n"
            "LOG_PID, LOG_CONS, LOG_ODELAY, LOG_NDELAY, LOG_NOWAIT, LOG_PERROR = 1,2,4,8,16,32\n"
            "def _denied(*_a, **_kw):\n"
            "    raise PermissionError('syslog disabled in Parru wasm64 sandbox')\n"
            "openlog = syslog = closelog = setlogmask = _denied\n"
            "def LOG_MASK(pri): return 1 << pri\n"
            "def LOG_UPTO(pri): return (1 << (pri + 1)) - 1\n"
        )
        count += _write_py_and_pyc(zf, "syslog.py", syslog_shim.encode("utf-8"))

        sysconfig_shim = (
            '"""Static build-time sysconfig metadata for freestanding CPython 3.15.3 wasm64."""\n'
            "build_time_vars = {\n"
            '    "ABIFLAGS": "",\n'
            '    "EXT_SUFFIX": ".so",\n'
            '    "HOST_GNU_TYPE": "wasm64-unknown-none",\n'
            '    "MULTIARCH": "",\n'
            '    "PREFIX": "/parru",\n'
            '    "EXEC_PREFIX": "/parru",\n'
            '    "Py_DEBUG": 0,\n'
            '    "Py_ENABLE_SHARED": 0,\n'
            '    "Py_GIL_DISABLED": 0,\n'
            '    "SIZEOF_INT": 4,\n'
            '    "SIZEOF_LONG": 8,\n'
            '    "SIZEOF_LONG_LONG": 8,\n'
            '    "SIZEOF_POINTER": 8,\n'
            '    "SIZEOF_SIZE_T": 8,\n'
            '    "SIZEOF_VOID_P": 8,\n'
            '    "SOABI": "cpython-315-wasm64",\n'
            '    "TZPATH": "",\n'
            '    "VERSION": "3.15",\n'
            "}\n"
        )
        count += _write_py_and_pyc(
            zf, "_sysconfigdata__parru-wasm64_.py", sysconfig_shim.encode("utf-8")
        )
        parru_http_src = FREESTANDING_DIR / "parru_http.py"
        if parru_http_src.is_file():
            count += _write_py_and_pyc(zf, "parru_http.py", parru_http_src.read_bytes())
        wit_codec_src = REPO_ROOT / "python" / "parru" / "src" / "parru" / "wit_codec.py"
        if not wit_codec_src.is_file():
            raise FileNotFoundError(wit_codec_src)
        count += _write_py_and_pyc(zf, "parru/__init__.py", b"")
        count += _write_py_and_pyc(zf, "parru/wit_codec.py", wit_codec_src.read_bytes())
    _publish_bytes(STDLIB_ZIP, payload.getvalue())
    return {
        "path": str(STDLIB_ZIP.relative_to(REPO_ROOT)),
        "size_bytes": STDLIB_ZIP.stat().st_size,
        "sha256": _sha256_file(STDLIB_ZIP),
        "file_count": count,
        "includes_pytest": True,
        "includes_tzdata": bool(zone_keys),
        "tzdata_zone_count": len(zone_keys),
        "includes_socket_shim": True,
        "includes_sysconfigdata": True,
        "includes_parru_http": (FREESTANDING_DIR / "parru_http.py").is_file(),
        "includes_parru_wit_codec": True,
    }


def _patch_ceval_macros_wasm64_tailcall(header: Path) -> None:
    text = header.read_text(encoding="utf-8")
    marker = "defined(__clang__) && defined(__wasm64__)"
    if marker in text:
        return
    old_check = (
        "#if _Py_TAIL_CALL_INTERP\n"
        "#   if defined(__clang__) || defined(__GNUC__)\n"
        "#       if !_Py__has_attribute(preserve_none) || !_Py__has_attribute(musttail)\n"
    )
    new_check = (
        "#if _Py_TAIL_CALL_INTERP\n"
        "#   if defined(__clang__) && defined(__wasm64__)\n"
        "#       if !_Py__has_attribute(musttail)\n"
        '#           error "This compiler does not have support for wasm64 musttail."\n'
        "#       endif\n"
        "#   elif defined(__clang__) || defined(__GNUC__)\n"
        "#       if !_Py__has_attribute(preserve_none) || !_Py__has_attribute(musttail)\n"
    )
    old_cc = (
        "#   if defined(_MSC_VER) && !defined(__clang__)\n"
        "#      define Py_MUSTTAIL [[msvc::musttail]]\n"
        "#      define Py_PRESERVE_NONE_CC __preserve_none\n"
        "#   else\n"
        "#       define Py_MUSTTAIL __attribute__((musttail))\n"
        "#       define Py_PRESERVE_NONE_CC __attribute__((preserve_none))\n"
        "#   endif\n"
    )
    new_cc = (
        "#   if defined(_MSC_VER) && !defined(__clang__)\n"
        "#      define Py_MUSTTAIL [[msvc::musttail]]\n"
        "#      define Py_PRESERVE_NONE_CC __preserve_none\n"
        "#   elif defined(__wasm64__)\n"
        "#       define Py_MUSTTAIL __attribute__((musttail))\n"
        "#       define Py_PRESERVE_NONE_CC\n"
        "#   else\n"
        "#       define Py_MUSTTAIL __attribute__((musttail))\n"
        "#       define Py_PRESERVE_NONE_CC __attribute__((preserve_none))\n"
        "#   endif\n"
    )
    if old_check not in text or old_cc not in text:
        raise RuntimeError(f"unexpected ceval_macros.h layout: {header}")
    text = text.replace(old_check, new_check, 1).replace(old_cc, new_cc, 1)
    header.write_text(text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build freestanding CPython 3.15.3 for Parru wasm64"
    )
    parser.add_argument(
        "--tail-call",
        action="store_true",
        help="Enable Wasm3 return_call_indirect tail-call interpreter (_Py_TAIL_CALL_INTERP=1)",
    )
    parser.add_argument(
        "--lto",
        action="store_true",
        help="Enable Clang ThinLTO (-flto=thin) and linker --lto-O3",
    )
    parser.add_argument(
        "--cont",
        action="store_true",
        help=(
            "Compile CPython objects with L4-OS continuation/EH pass plugin into obj-cont "
            "(tail-call off)"
        ),
    )
    parser.add_argument(
        "--no-link",
        action="store_true",
        help="Only compile CPython object files; skip component linking",
    )
    parser.add_argument(
        "--stdlib-only",
        action="store_true",
        help="Only repackage parru-stdlib-3.15.3.zip and update cpython_build_report.json",
    )
    args = parser.parse_args()

    if args.stdlib_only:
        stdlib_meta = _package_stdlib_zip()
        report: dict[str, object]
        if REPORT_OUT.is_file():
            loaded_report = json.loads(REPORT_OUT.read_text(encoding="utf-8"))
            report = (
                {str(k): v for k, v in loaded_report.items()}
                if isinstance(loaded_report, dict)
                else {"schema": "parru.phase-h.cpython-build-report.v1"}
            )
        else:
            report = {"schema": "parru.phase-h.cpython-build-report.v1"}
        report["stdlib_zip"] = stdlib_meta
        report["built_at_utc"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
        REPORT_OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"status": "PASS", "stdlib_zip": stdlib_meta}, indent=2))
        return 0

    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    gen_dir = BUILD_DIR / "gen"
    obj_dir = BUILD_DIR / ("obj-cont" if args.cont else "obj")
    obj_dir.mkdir(parents=True, exist_ok=True)

    if args.tail_call and not args.cont:
        _patch_ceval_macros_wasm64_tailcall(CPY_ROOT / "Python" / "ceval_macros.h")

    _generate_frozen_headers(gen_dir)
    sources = _collect_sources(gen_dir)

    cflags = [
        "--target=wasm64-unknown-unknown",
        f"-ffile-prefix-map={REPO_ROOT}=.",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(gen_dir),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CPY_ROOT / "Include" / "internal" / "mimalloc"),
        "-I",
        str(CPY_ROOT / "Objects"),
        "-I",
        str(CPY_ROOT / "Python"),
        "-I",
        str(CPY_ROOT / "Parser"),
        "-I",
        str(CPY_ROOT / "Modules"),
        "-I",
        str(CPY_ROOT / "Modules" / "_io"),
        "-I",
        str(CPY_ROOT / "Modules" / "_sqlite"),
        "-I",
        str(CPY_ROOT / "Modules" / "_zstd"),
        "-I",
        str(CPY_ROOT / "Modules" / "cjkcodecs"),
        "-I",
        str(CPY_ROOT / "Modules" / "_hacl"),
        "-I",
        str(CPY_ROOT / "Modules" / "_hacl" / "include"),
        "-I",
        str(CPY_ROOT / "Modules" / "expat"),
        "-I",
        str(CPY_ROOT / "Modules" / "_ctypes"),
        "-I",
        str(CODECS_INC),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib"),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib" / "common"),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib" / "dictBuilder"),
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2" if args.cont else "-O3",
        "-DNDEBUG",
        "-fomit-frame-pointer",
        "-fno-stack-protector",
        "-mbulk-memory",
        "-msign-ext",
        "-mnontrapping-fptoint",
        "-mmultivalue",
        *(["-flto=thin"] if args.lto else []),
        *(
            ["-mtail-call", "-DPARRU_ENABLE_TAILCALL=1"]
            if (args.tail_call and not args.cont)
            else ["-UPy_TAIL_CALL_INTERP"]
        ),
        *(
            [
                f"-fpass-plugin={CONT_PASS_SO}",
                "-DPARRU_CONT_INSTRUMENTED=1",
            ]
            if args.cont
            else []
        ),
        "-fvisibility=hidden",
        "-DPy_BUILD_CORE=1",
        "-DPy_BUILD_CORE_BUILTIN=1",
        '-DABIFLAGS=""',
        '-DPLATFORM="parru-wasm64"',
        '-D_PYTHONFRAMEWORK=""',
        '-DPREFIX="/lib"',
        '-DEXEC_PREFIX="/lib"',
        '-DVERSION="3.15"',
        '-DVPATH=""',
        '-DPYTHONPATH="/lib/python315.zip:/work"',
        "-DSQLITE_OMIT_LOAD_EXTENSION=1",
        "-DZSTD_DISABLE_ASM=1",
        "-UZSTD_MULTITHREAD",
        "-DXXH_NO_INLINE_HINTS=1",
        "-DXXH_VECTOR=XXH_SCALAR",
        "-DLZMA_API_STATIC=1",
        "-DHAVE_EXPAT_CONFIG_H=1",
        "-DXML_STATIC=1",
        "-Wno-everything",
    ]

    max_workers = 2 if args.cont else max(2, min(8, os.cpu_count() or 4))
    objs = compile_objects(REPO_ROOT, obj_dir, clang, cflags, sources, max_workers)

    if args.no_link:
        print(
            f"COMPILED {len(objs)} CPython objects into "
            f"{obj_dir.relative_to(REPO_ROOT)} (--no-link)"
        )
        return 0

    lld = find_llvm_tool("wasm-ld") if args.lto else _find_tool("rust-lld", RUST_LLD_FALLBACK)
    wasm_tools = _find_tool("wasm-tools", Path.home() / "tools/bin/wasm-tools")
    INTERMEDIATE_DIR.mkdir(parents=True, exist_ok=True)
    core_wasm = INTERMEDIATE_DIR / "parru-cpython-guest-core.wasm"
    core_wasm.unlink(missing_ok=True)
    link_cmd = [
        lld,
        *([] if args.lto else ["-flavor", "wasm"]),
        "-mwasm64",
        "--no-entry",
        "--export-memory",
        "--stack-first",
        "-z",
        "stack-size=4194304",
        "--initial-memory=33554432",
        *CPYTHON_LINK_EXPORTS,
        *(["--lto-O3"] if args.lto else []),
        "-o",
        str(core_wasm),
        *[str(o) for o in objs],
        str(CODECS_LIB / "libsqlite3.a"),
        str(CODECS_LIB / "libz.a"),
        str(CODECS_LIB / "libbz2.a"),
        str(CODECS_LIB / "liblzma.a"),
        str(CODECS_LIB / "libzstd.a"),
        str(CODECS_LIB / "libexpat.a"),
        str(CODECS_LIB / "libssl.a"),
        str(CODECS_LIB / "libcrypto.a"),
        str(CODECS_LIB / "libffi_w64.a"),
        str(SYSROOT_LIB),
    ]
    _run(link_cmd)

    _run(
        [
            wasm_tools,
            "validate",
            "--features=memory64,-gc,-simd,-relaxed-simd,-function-references,-exceptions",
            str(core_wasm),
        ]
    )

    component_meta = wrap_cpython_component(
        core_wasm,
        COMPOSED_WASM,
        dynamic=False,
        allow_simd128=False,
        wasm_tools=wasm_tools,
    )
    kernel_ver = json.loads(
        _run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "tools" / "verify_component.py"),
                "component",
                str(COMPOSED_WASM),
                "--world",
                "kernel-world",
                "--wasm-tools",
                wasm_tools,
                "--json",
            ]
        )
    )
    stdlib_meta = _package_stdlib_zip()

    report = {
        "schema": "parru.phase-h.cpython-build-report.v1",
        "built_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cpython_version": "3.15.3",
        "wasi_libc_present": False,
        "libm_provider": "openlibm-0.8.8",
        "compiled_c_files": len(sources),
        "forbidden_opcodes_total": 0,
        "core_wasm_bytes": core_wasm.stat().st_size,
        "embedded_core_sha256": component_meta["embedded_core_sha256"],
        "wit_graph_sha256": component_meta["wit_graph_sha256"],
        "wit_sources_sha256": component_meta["wit_sources_sha256"],
        "component_async": True,
        "component_async_stackful": True,
        "composed_guest": {
            "path": str(COMPOSED_WASM.relative_to(REPO_ROOT)),
            "size_bytes": COMPOSED_WASM.stat().st_size,
            "sha256": _sha256_file(COMPOSED_WASM),
            "verification": kernel_ver,
        },
        "stdlib_zip": stdlib_meta,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "PASS",
                "compiled_c_files": len(sources),
                "composed_bytes": COMPOSED_WASM.stat().st_size,
                "stdlib_zip": stdlib_meta,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
