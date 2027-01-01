#!/usr/bin/env python3
"""Build Parru's on-demand Wasm64 `dylink.0` scientific dynamic-linking artifacts:

  target/wasm64-guest/parru-cpython-dyn.wasm      (lean CPython 3.15.3 component)
  target/wasm64-guest/intermediate/parru-cpython-dyn-core.wasm
  target/wasm64-bundles/dylink/libparru_blas_lapack_{scalar,simd128}.wasm
  target/wasm64-bundles/dylink/libparru_numpy_{scalar,simd128}.wasm
  target/wasm64-bundles/dylink/libparru_scipy_{scalar,simd128}.wasm
  target/wasm64-bundles/dylink/parru-numpy-site.zip
  target/wasm64-bundles/dylink/parru-scipy-site.zip
  guest/cpython/provenance/dylink-scientific-bundles.json

Requires PIC archives produced by:
  tools/build_blas_lapack_w64.py --pic
  tools/build_numpy_w64.py --pic --variant both
  tools/build_scipy_w64.py --pic --variant both

Zero Fortran, zero faer, zero wasi-libc, zero pybind11, zero WasmGC, zero v128 in scalar.
"""

import argparse
import hashlib
import io
import json
import re
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from build_cpython_w64 import (
    CPYTHON_LINK_EXPORTS,
    KERNEL_WORLD,
    _check_core,
    _embedded_core,
    _find_tool,
    _publish_bytes,
    guest_python_bytecode,
    wrap_cpython_component,
)
from build_l4_cont_pass import OUT_SO as CONT_PASS_SO
from clang_toolchain import find_clang, find_llvm_tool
from cpython_objects import verified_objects
from scientific_site import scientific_python_source

REPO_ROOT = Path(__file__).resolve().parent.parent
CPY_ROOT = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
CPY_BUILD = REPO_ROOT / "target" / "phase-h" / "cpython-build"
CPY_OBJ_DIR = CPY_BUILD / "obj"
CPY_GEN_DIR = CPY_BUILD / "gen"
FREESTANDING_DIR = REPO_ROOT / "guest" / "cpython" / "freestanding"
SYSROOT_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
SYSROOT_CXX_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_cxx.a"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
PHASE_J_LIB = REPO_ROOT / "target" / "phase-j" / "lib"
NUMPY_SRC = REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1"
SCIPY_SRC = REPO_ROOT / "target" / "phase-j" / "src" / "scipy-2.0.0rc1"
SCIPY_INV_PATH = REPO_ROOT / "target" / "phase-j" / "scipy-build" / "scipy_inventory.json"
SCIPY_INITTAB_PATH = REPO_ROOT / "target" / "phase-j" / "scipy-build" / "parru_sci_inittab.c"
GUEST_DIR = REPO_ROOT / "target" / "wasm64-guest"
BUNDLE_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "dylink"
WORK_DIR = REPO_ROOT / "target" / "phase-j" / "dylink-build"
MANIFEST_OUT = REPO_ROOT / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"

SCALAR_CORE_FEATURES = "memory64,-gc,-simd,-relaxed-simd,-function-references,-exceptions"
SIMD_CORE_FEATURES = "memory64,-gc,simd,-relaxed-simd,-function-references,-exceptions"

SKIP_PY_DIRS = {
    "__pycache__",
    "tests",
    "benchmarks",
    "examples",
    "_examples",
    "doc",
    "docs",
    "src",
    "include",
    "vendored-meson",
    "meson_cpu",
}
SKIP_REL_DIRS = {("_core", "lib"), ("random", "lib")}
SKIP_ARCNAMES = {
    "numpy/version.py",
    "numpy/__config__.py",
    "scipy/version.py",
    "scipy/__config__.py",
    "scipy/io/_fast_matrix_market/__init__.py",
    "scipy/optimize/_biteopt_py.py",
    "scipy/optimize/_milp.py",
    "scipy/optimize/_linprog_highs.py",
}
SKIP_EXTS = {
    ".c",
    ".cpp",
    ".cc",
    ".h",
    ".hpp",
    ".pyx",
    ".pxd",
    ".pyi",
    ".src",
    ".in",
    ".build",
    ".so",
    ".a",
    ".o",
    ".f",
    ".f90",
}

# WebAssembly external kinds: function=0, table=1, memory=2, global=3.
LOADER_ENV_BUILTINS = {
    "memory": 2,
    "__indirect_function_table": 1,
    "__memory_base": 3,
    "__table_base": 3,
    "__stack_pointer": 3,
    "__tls_base": 3,
}
GRPC_HOST_FUNCTIONS = frozenset(
    {
        "grpc-policy-json",
        "grpc-guest-authorize",
        "grpc-cap-stream-open",
        "grpc-cap-stream-send",
        "grpc-cap-stream-read",
        "grpc-cap-stream-close",
    }
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_inittab_map() -> dict[str, str]:
    text = SCIPY_INITTAB_PATH.read_text(encoding="utf-8")
    pairs = re.findall(r'\{"([^"]+)",\s*(Parru_PyInit_[A-Za-z0-9_]+)\}', text)
    if not pairs:
        raise RuntimeError(f"No extension entries parsed from {SCIPY_INITTAB_PATH}")
    return dict(pairs)


def _read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def _read_name(buf: bytes, pos: int) -> tuple[str, int]:
    n, pos = _read_uleb(buf, pos)
    return buf[pos : pos + n].decode("utf-8", errors="replace"), pos + n


def _skip_limits(buf: bytes, pos: int) -> int:
    flags = buf[pos]
    pos += 1
    _, pos = _read_uleb(buf, pos)  # min
    if flags & 0x01:
        _, pos = _read_uleb(buf, pos)  # max
    return pos


def parse_wasm_ie(path: Path) -> tuple[list[tuple[str, str, int]], dict[str, int], bool]:
    """Return (imports[(mod, name, kind)], exports{name: kind}, has_dylink0)."""
    data = path.read_bytes()
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError(f"{path} is not a core wasm module")
    pos = 8
    imports: list[tuple[str, str, int]] = []
    exports: dict[str, int] = {}
    has_dylink0 = False
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb(data, pos)
        sec_end = pos + sec_len
        if sec_id == 0:  # custom
            name, _ = _read_name(data, pos)
            if name == "dylink.0":
                has_dylink0 = True
        elif sec_id == 2:  # import
            cnt, p = _read_uleb(data, pos)
            for _ in range(cnt):
                mod, p = _read_name(data, p)
                name, p = _read_name(data, p)
                kind = data[p]
                p += 1
                if kind == 0:  # func typeidx
                    _, p = _read_uleb(data, p)
                elif kind == 1:  # table
                    p += 1  # reftype
                    p = _skip_limits(data, p)
                elif kind == 2:  # mem
                    p = _skip_limits(data, p)
                elif kind == 3:  # global
                    p += 2  # valtype + mut
                elif kind == 4:  # tag
                    p += 1  # attr
                    _, p = _read_uleb(data, p)
                else:
                    raise ValueError(f"Unknown import kind {kind} in {path}")
                imports.append((mod, name, kind))
        elif sec_id == 7:  # export
            cnt, p = _read_uleb(data, pos)
            for _ in range(cnt):
                name, p = _read_name(data, p)
                kind = data[p]
                p += 1
                _, p = _read_uleb(data, p)
                exports[name] = kind
        pos = sec_end
    return imports, exports, has_dylink0


def _nm_symbols(llvm_nm: str, paths: list[Path], mode: str) -> set[str]:
    flag = "--defined-only" if mode == "def" else "--undefined-only"
    out: set[str] = set()
    chunk = 60
    for i in range(0, len(paths), chunk):
        cmd = [llvm_nm, "-j", "-g", flag, *[str(p) for p in paths[i : i + chunk]]]
        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s or s.endswith(":") or s.startswith("["):
                continue
            out.add(s)
    return out


def _write_rsp(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def _compile_dyn_glue(clang: str, obj_dir: Path, *, cont: bool = False) -> list[Path]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    cflags = [
        "--target=wasm64-unknown-unknown",
        f"-ffile-prefix-map={REPO_ROOT}=.",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_GEN_DIR),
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
        "-O3",
        "-DNDEBUG",
        "-fomit-frame-pointer",
        "-fno-stack-protector",
        "-mbulk-memory",
        "-msign-ext",
        "-mnontrapping-fptoint",
        "-mmultivalue",
        *(
            [
                f"-fpass-plugin={CONT_PASS_SO}",
                "-DPARRU_CONT_INSTRUMENTED=1",
            ]
            if cont
            else []
        ),
        "-fvisibility=hidden",
        "-DPARRU_DYN_GUEST=1",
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
    objs: list[Path] = []
    for src in (
        FREESTANDING_DIR / "parru_l4_pymodule.c",
        FREESTANDING_DIR / "parru_cpython_entry.c",
    ):
        obj = obj_dir / f"{src.stem}.o"
        subprocess.run([clang, *cflags, "-c", str(src), "-o", str(obj)], check=True)
        objs.append(obj)
    return objs


def _gather_cpython_objs(cpy_obj_dir: Path | None = None) -> list[Path]:
    skip = {
        "parru_l4_pymodule",
        "parru_cpython_entry",
        "object",
        "getpath_noop",
        "_ctypes",
        "callproc",
    }
    target_dir = cpy_obj_dir or CPY_OBJ_DIR
    objs: list[Path] = []
    for p in verified_objects(target_dir):
        parts = p.stem.split("_", 1)
        stem = parts[1] if len(parts) == 2 else p.stem
        if stem in skip:
            continue
        objs.append(p)
    return objs


def _validate_wasm(wasm_tools: str, path: Path, *, simd128: bool) -> None:
    features = SIMD_CORE_FEATURES if simd128 else SCALAR_CORE_FEATURES
    subprocess.run([wasm_tools, "validate", f"--features={features}", str(path)], check=True)


_PUBLIC_EXPORT_PREFIXES = (
    "Py",
    "_Py",
    "sqlite3_",
    "zlib",
    "deflate",
    "inflate",
    "crc32",
    "adler32",
    "compress",
    "uncompress",
    "BZ2_",
    "lzma_",
    "ZSTD_",
    "XML_",
)

_REQUIRED_L4_EXPORTS = (
    "__parru_cont_mode",
    "parru_l4_cont_resume",
    "parru_l4_cont_suspend",
    "parru_l4_cont_switch",
    "parru_l4_call_on_stack",
    "parru_l4_eh_current_caught_obj",
    "parru_l4_eh_stats",
    "parru_l4_eh_set_bad_alloc_hook",
    "parru_l4_eh_set_rtti_matcher",
    "parru_l4_arena_create",
    "parru_l4_arena_alloc_aligned",
    "parru_l4_tls_create",
    "__cxa_allocate_exception",
    "__cxa_throw",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "__cxa_demangle",
    "setjmp",
    "longjmp",
)


def dynamic_main_records(
    *,
    require_cont: bool = True,
) -> tuple[dict[str, dict[str, object]], dict[str, int]]:
    """Bind side-module imports to the actual cores in the public components."""
    records: dict[str, dict[str, object]] = {}
    common_abi = None
    export_kinds: dict[str, int] = {}
    for key, stem in (
        ("main_guest", "parru-cpython-dyn"),
        ("main_guest_cont", "parru-cpython-dyn-cont"),
    ):
        public = GUEST_DIR / f"{stem}.wasm"
        core = GUEST_DIR / "intermediate" / f"{stem}-core.wasm"
        cont = key == "main_guest_cont"
        if cont and not require_cont and not public.exists():
            continue
        payload = public.read_bytes()
        embedded = _embedded_core(payload)
        if embedded != core.read_bytes():
            raise RuntimeError(f"{stem} component/core mismatch")
        exports = _check_core(embedded, True, _REQUIRED_L4_EXPORTS)
        digest = hashlib.sha256(embedded).hexdigest()
        if cont and digest == records["main_guest"]["embedded_core_sha256"]:
            raise RuntimeError("ordinary and continuation cores are identical")
        # The table's initial size depends on how many continuation helpers
        # were linked. _check_core already requires a growable funcref table64.
        abi = {k: v for k, v in exports.items() if k != "__indirect_function_table"}
        if common_abi is not None and common_abi != abi:
            raise RuntimeError("ordinary and continuation export ABIs differ")
        common_abi = abi
        export_kinds = {name: kind for name, (kind, _) in exports.items()}
        records[key] = {
            "path": str(public.relative_to(REPO_ROOT)),
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "binary_kind": "component",
            "world": KERNEL_WORLD,
            "embedded_core_sha256": digest,
            "export_count": len(exports),
            "isa_extensions": [],
            "continuation_instrumented": cont,
        }
    return records, export_kinds


def _link_main_dyn(
    clang: str,
    lld: str,
    llvm_nm: str,
    wasm_tools: str,
    side_archives: list[Path],
    *,
    cont: bool = False,
) -> tuple[Path, dict[str, int]]:
    glue_dir = WORK_DIR / ("glue-dyn-cont" if cont else "glue-dyn")
    cpy_obj_dir = (CPY_OBJ_DIR.parent / "obj-cont") if cont else CPY_OBJ_DIR
    glue_objs = _compile_dyn_glue(clang, glue_dir, cont=cont)
    cpy_objs = _gather_cpython_objs(cpy_obj_dir)
    if not cpy_objs:
        raise RuntimeError(f"No CPython objects found in {cpy_obj_dir}")
    libffi_a = CODECS_LIB / "libffi_w64.a"
    codecs = [
        CODECS_LIB / "libsqlite3.a",
        CODECS_LIB / "libz.a",
        CODECS_LIB / "libbz2.a",
        CODECS_LIB / "liblzma.a",
        CODECS_LIB / "libzstd.a",
        CODECS_LIB / "libexpat.a",
        CODECS_LIB / "libssl.a",
        CODECS_LIB / "libcrypto.a",
        libffi_a,
    ]
    # Export all sysroot/libffi symbols, any hidden CPython/codec symbol referenced by
    # side modules, and the full public CPython 3.15.3 C-API + codec surfaces so
    # arbitrary user Cython/C dylink.0 extensions link cleanly without rebuilding core.
    sysroot_defs = _nm_symbols(llvm_nm, [SYSROOT_LIB, SYSROOT_CXX_LIB, libffi_a], "def")
    side_undefs = _nm_symbols(llvm_nm, side_archives, "undef") if side_archives else set()
    cpy_defs = _nm_symbols(llvm_nm, [*glue_objs, *cpy_objs, *codecs], "def")
    public_api_defs = {sym for sym in cpy_defs if sym.startswith(_PUBLIC_EXPORT_PREFIXES)}
    extra_exports = sorted(
        (sysroot_defs | (side_undefs & cpy_defs) | public_api_defs)
        - {"__wasm_call_ctors", "_start"}
    )

    rsp_lines = [
        f"--export-if-defined={sym}" for sym in extra_exports if sym and not sym.startswith(".L")
    ]
    rsp_name = "cpython_dyn_cont_exports.rsp" if cont else "cpython_dyn_exports.rsp"
    rsp_path = _write_rsp(WORK_DIR / rsp_name, rsp_lines)

    stem = "parru-cpython-dyn-cont" if cont else "parru-cpython-dyn"
    public_wasm = GUEST_DIR / f"{stem}.wasm"
    out_wasm = GUEST_DIR / "intermediate" / f"{stem}-core.wasm"
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    out_wasm.unlink(missing_ok=True)
    cmd = [
        lld,
        "-mwasm64",
        "--no-entry",
        "--gc-sections",
        "--stack-first",
        "-z",
        "stack-size=8388608",
        "--initial-memory=33554432",
        "--export-dynamic",
        "--export-memory",
        "--export-table",
        "--growable-table",
        *CPYTHON_LINK_EXPORTS,
        "--export=parru_dylink_alloc",
        "--export=parru_register_dyn_ext",
        "--export=parru_register_dyn_ext_batch",
        "--export=parru_add_site_zip",
        "--export=__dso_handle",
        "--export=__stack_pointer",
        "--export=parru_mailbox_address",
        f"@{rsp_path}",
        "-o",
        str(out_wasm),
        *[str(o) for o in glue_objs],
        *[str(o) for o in cpy_objs],
        str(SYSROOT_CXX_LIB),
        *[str(c) for c in codecs],
        str(SYSROOT_LIB),
    ]
    subprocess.run(cmd, check=True)
    _validate_wasm(wasm_tools, out_wasm, simd128=False)
    _, exports, _ = parse_wasm_ie(out_wasm)
    missing_l4 = [s for s in _REQUIRED_L4_EXPORTS if s not in exports]
    if missing_l4:
        raise RuntimeError(
            f"{out_wasm.name} missing required L4-OS exports: {', '.join(missing_l4)}"
        )
    print(
        f"BUILT {out_wasm.relative_to(REPO_ROOT)} "
        f"({out_wasm.stat().st_size} B, {len(exports)} exports, l4_eh_cont=ok)"
    )
    meta = wrap_cpython_component(
        out_wasm,
        public_wasm,
        dynamic=True,
        allow_simd128=False,
        wasm_tools=wasm_tools,
        required_exports=_REQUIRED_L4_EXPORTS,
    )
    print(json.dumps(meta, sort_keys=True))
    return public_wasm, exports


def _link_side_module(
    lld: str,
    wasm_tools: str,
    out_wasm: Path,
    archives: list[Path],
    export_syms: list[str],
    *,
    simd128: bool,
    required_exports: list[str] | None = None,
) -> tuple[list[tuple[str, str, int]], dict[str, int]]:
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    req_set = {sym for sym in (required_exports or []) if sym}
    opt_set = {sym for sym in export_syms if sym} - req_set
    rsp_lines = [f"--export={sym}" for sym in sorted(req_set)] + [
        f"--export-if-defined={sym}" for sym in sorted(opt_set)
    ]
    rsp_path = _write_rsp(WORK_DIR / f"{out_wasm.stem}_exports.rsp", rsp_lines)
    cmd = [
        lld,
        "-mwasm64",
        "--shared",
        "--Bsymbolic",
        "--gc-sections",
        "--allow-undefined",
        f"@{rsp_path}",
        "-o",
        str(out_wasm),
        *[str(a) for a in archives],
    ]
    out_wasm.unlink(missing_ok=True)
    subprocess.run(cmd, check=True)
    _validate_wasm(wasm_tools, out_wasm, simd128=simd128)
    imports, exports, has_dylink0 = parse_wasm_ie(out_wasm)
    if not has_dylink0:
        raise RuntimeError(f"Side module {out_wasm} is missing dylink.0 custom section!")
    missing_req = sorted(sym for sym in req_set if sym not in exports)
    if missing_req:
        raise RuntimeError(
            f"Side module {out_wasm} missing {len(missing_req)} required export(s): "
            f"{', '.join(missing_req[:20])}"
        )
    print(
        f"BUILT {out_wasm.relative_to(REPO_ROOT)} ({out_wasm.stat().st_size} B, "
        f"{len(imports)} imports, {len(exports)} exports, dylink.0=ok)"
    )
    return imports, exports


def _audit_closure(
    bundle_name: str,
    imports: list[tuple[str, str, int]],
    ancestor_exports: dict[str, int],
    own_exports: dict[str, int] | None = None,
) -> None:
    own = own_exports or {}
    unresolved: list[str] = []
    for mod, name, kind in imports:
        if mod == "env":
            # Weak C++ definitions may bind to a self-export of the same kind.
            if name in LOADER_ENV_BUILTINS:
                if kind == LOADER_ENV_BUILTINS[name]:
                    continue
            elif ancestor_exports.get(name, own.get(name)) == kind:
                continue
        elif mod in ("GOT.mem", "GOT.func") and kind == 3:
            if mod == "GOT.mem" and name in {"__heap_base", "__heap_end"}:
                continue
            target_kind = 3 if mod == "GOT.mem" else 0
            if ancestor_exports.get(name, own.get(name)) == target_kind:
                continue
        elif mod == "l4" and bundle_name == "grpcio" and kind == 0 and name in GRPC_HOST_FUNCTIONS:
            continue
        unresolved.append(f"{mod}.{name}(kind={kind})")
    if unresolved:
        sample = ", ".join(unresolved[:30])
        raise RuntimeError(
            f"Link-graph closure FAILED for {bundle_name}: "
            f"{len(unresolved)} unresolved import(s): {sample}"
        )


def _package_single_site_zip(out_zip: Path, *, pkg: str) -> dict[str, object]:
    if pkg in ("numpy", "scipy"):
        source = (NUMPY_SRC if pkg == "numpy" else SCIPY_SRC) / pkg
        if not (source / "__init__.py").is_file():
            raise FileNotFoundError(f"missing Python guest sources in {source}")
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    date_time = (2026, 1, 1, 0, 0, 0)
    py_count = 0
    data_count = 0

    def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        zi = zipfile.ZipInfo(arcname, date_time=date_time)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        zf.writestr(zi, data)

    def add_py_and_pyc(zf: zipfile.ZipFile, arc: str, data: bytes) -> None:
        data = scientific_python_source(arc, data)
        add_bytes(zf, arc, data)
        pyc = guest_python_bytecode(data, f"/lib/site-packages/{out_zip.name}/{arc}")
        add_bytes(zf, arc + "c", pyc)

    def add_tree(zf: zipfile.ZipFile, src_dir: Path, dst_prefix: str) -> None:
        nonlocal py_count, data_count
        if not src_dir.is_dir():
            return
        for p in sorted(src_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(src_dir)
            if any(part in SKIP_PY_DIRS for part in rel.parts):
                continue
            if len(rel.parts) >= 2 and (rel.parts[0], rel.parts[1]) in SKIP_REL_DIRS:
                continue
            if p.suffix in SKIP_EXTS:
                continue
            arc = f"{dst_prefix}/{rel.as_posix()}"
            if arc in SKIP_ARCNAMES:
                continue
            data = p.read_bytes()
            if p.suffix == ".py":
                add_py_and_pyc(zf, arc, data)
                py_count += 1
            else:
                add_bytes(zf, arc, data)
                data_count += 1

    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        if pkg == "numpy":
            add_tree(zf, NUMPY_SRC / "numpy", "numpy")
            np_cfg = (
                '"""Generated by Parru for freestanding wasm64'
                ' (OpenBLAS 0.3.34 + semicolon-lapack)."""\n'
                'def show(mode="dicts"):\n'
                "    d = {\n"
                '        "Compilers": {\n'
                '            "c": {"name": "clang", "version": ">=24.0.0git"},\n'
                '            "c++": {"name": "clang++", "version": ">=24.0.0git"},\n'
                "        },\n"
                '        "Machine Information": {\n'
                '            "host": {"cpu": "wasm64", "family": "wasm64",'
                ' "system": "parru-wasm64"},\n'
                "        },\n"
                '        "Build Dependencies": {\n'
                '            "blas": {"name": "openblas-0.3.34", "found": True},\n'
                '            "lapack": {"name": "semicolon-lapack", "found": True},\n'
                "        },\n"
                "    }\n"
                '    if mode == "dicts":\n'
                "        return d\n"
                "    return str(d)\n"
                'def show_config(mode="stdout"):\n'
                '    return show("dicts") if mode == "dicts" else print(show("stdout"))\n'
            )
            add_bytes(zf, "numpy/__config__.py", np_cfg.encode("utf-8"))
            np_ver = (
                'version = "2.6.0rc1"\n'
                '__version__ = "2.6.0rc1"\n'
                'full_version = "2.6.0rc1"\n'
                'git_revision = "590ea44bf1bbcf761cdb8e66865a7e118d87cbde"\n'
                "release = True\n"
                'short_version = "2.6.0rc1"\n'
            )
            add_bytes(zf, "numpy/version.py", np_ver.encode("utf-8"))
        elif pkg == "scipy":
            add_tree(zf, SCIPY_SRC / "scipy", "scipy")
            for sub_pkg, src_dir in (
                (
                    "packaging_version",
                    SCIPY_SRC / "scipy" / "_external" / "packaging_version" / "src",
                ),
                (
                    "array_api_compat",
                    SCIPY_SRC / "subprojects" / "array_api_compat" / "src" / "array_api_compat",
                ),
                (
                    "array_api_extra",
                    SCIPY_SRC / "subprojects" / "array_api_extra" / "src" / "array_api_extra",
                ),
                ("cobyqa", SCIPY_SRC / "subprojects" / "cobyqa" / "cobyqa"),
                ("pyprima", SCIPY_SRC / "subprojects" / "pyprima" / "pyprima"),
            ):
                if src_dir.is_dir():
                    add_tree(zf, src_dir, f"scipy/_external/{sub_pkg}")
            add_py_and_pyc(zf, "scipy/_external/packaging_version/__init__.py", b"")
            sp_ver = (
                'short_version = "2.0.0"\n'
                'version = "2.0.0rc1"\n'
                'full_version = "2.0.0rc1"\n'
                'git_revision = "parru-wasm64"\n'
                'commit_count = "0"\n'
                "release = False\n"
            )
            add_bytes(zf, "scipy/version.py", sp_ver.encode("utf-8"))
            sp_cfg = (
                '"""Generated by Parru for freestanding wasm64'
                ' (OpenBLAS 0.3.34 + semicolon-lapack)."""\n'
                "CONFIG = {\n"
                '    "Compilers": {\n'
                '        "c": {"name": "clang", "version": ">=24.0.0git"},\n'
                '        "c++": {"name": "clang++", "version": ">=24.0.0git"},\n'
                "    },\n"
                '    "Machine Information": {\n'
                '        "host": {"cpu": "wasm64", "family": "wasm64",'
                ' "system": "parru-wasm64"},\n'
                '        "build": {"cpu": "x86_64", "family": "x86_64", "system": "linux"},\n'
                "    },\n"
                '    "Build Dependencies": {\n'
                '        "blas": {\n'
                '            "name": "openblas-0.3.34",\n'
                '            "found": True,\n'
                '            "version": "0.3.34",\n'
                '            "detection method": "parru-dylink",\n'
                '            "cython blas ilp64": False,\n'
                '            "has ilp64": False,\n'
                "        },\n"
                '        "lapack": {\n'
                '            "name": "semicolon-lapack",\n'
                '            "found": True,\n'
                '            "version": "c11-dylink",\n'
                '            "detection method": "parru-dylink",\n'
                '            "has ilp64": False,\n'
                "        },\n"
                "    },\n"
                "}\n"
                'def show(mode="stdout"):\n'
                '    if mode == "dicts":\n'
                "        return CONFIG\n"
                "    print(CONFIG)\n"
                'def show_config(mode="stdout"):\n'
                "    return show(mode)\n"
            )
            add_bytes(zf, "scipy/__config__.py", sp_cfg.encode("utf-8"))
            fmm_shim = (
                '"""Pure-Python Matrix Market shim via scipy.io._mmio'
                ' (no pybind11 _fmm_core)."""\n'
                "from scipy.io._mmio import mminfo, mmread, mmwrite\n"
                '__all__ = ["mminfo", "mmread", "mmwrite"]\n'
            )
            add_py_and_pyc(zf, "scipy/io/_fast_matrix_market/__init__.py", fmm_shim.encode("utf-8"))
            biteopt_shim = (
                '"""Guard shim: pybind11 _biteopt is excluded in freestanding Parru wasm64."""\n'
                '__all__ = ["biteopt"]\n'
                "def biteopt(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.biteopt (_biteopt pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_biteopt_py.py", biteopt_shim.encode("utf-8"))
            milp_shim = (
                '"""Guard shim: pybind11/multithreaded HiGHS is excluded'
                ' in freestanding Parru wasm64."""\n'
                '__all__ = ["milp"]\n'
                "def milp(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.milp (_highspy pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_milp.py", milp_shim.encode("utf-8"))
            highs_shim = (
                '"""Guard shim: pybind11/multithreaded HiGHS is excluded'
                ' in freestanding Parru wasm64."""\n'
                "def _linprog_highs(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.linprog HiGHS (_highspy pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_linprog_highs.py", highs_shim.encode("utf-8"))
            dist_pb_shim = (
                '"""Pure-Python/NumPy dispatch shim for excluded pybind11 _distance_pybind."""\n'
                "import numpy as np\n"
                "_METRICS = (\n"
                '    "braycurtis", "canberra", "chebyshev", "cityblock", "dice",\n'
                '    "euclidean", "hamming", "jaccard", "minkowski", "rogerstanimoto",\n'
                '    "russellrao", "sokalsneath", "sqeuclidean", "yule",\n'
                ")\n"
                "def _make_cdist(name):\n"
                "    def fn(XA, XB, out=None, **kwargs):\n"
                "        from . import _distance as _d\n"
                "        XA = np.asarray(XA)\n"
                "        XB = np.asarray(XB)\n"
                "        metric = getattr(_d, name)\n"
                "        return _d._cdist_callable(XA, XB, metric=metric, out=out, **kwargs)\n"
                "    fn.__name__ = f'cdist_{name}'\n"
                "    return fn\n"
                "def _make_pdist(name):\n"
                "    def fn(X, out=None, **kwargs):\n"
                "        from . import _distance as _d\n"
                "        X = np.asarray(X)\n"
                "        metric = getattr(_d, name)\n"
                "        return _d._pdist_callable(X, metric=metric, out=out, **kwargs)\n"
                "    fn.__name__ = f'pdist_{name}'\n"
                "    return fn\n"
                "for _m in _METRICS:\n"
                '    globals()[f"cdist_{_m}"] = _make_cdist(_m)\n'
                '    globals()[f"pdist_{_m}"] = _make_pdist(_m)\n'
            )
            add_py_and_pyc(
                zf, "scipy/spatial/distance/_distance_pybind.py", dist_pb_shim.encode("utf-8")
            )
        else:
            raise ValueError(f"Unknown pkg {pkg}")

    _publish_bytes(out_zip, payload.getvalue())
    meta = {
        "path": str(out_zip.relative_to(REPO_ROOT)),
        "mount_path": f"/lib/site-packages/{out_zip.name}",
        "size_bytes": out_zip.stat().st_size,
        "sha256": _sha256(out_zip),
        "py_files": py_count,
        "data_files": data_count,
    }
    print(
        f"PACKAGED {out_zip.relative_to(REPO_ROOT)} "
        f"({meta['size_bytes']} B, py={py_count}, data={data_count})"
    )
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("scalar", "simd128", "both"), default="both")
    parser.add_argument(
        "--main-only", action="store_true", help="Only relink parru-cpython-dyn*.wasm"
    )
    parser.add_argument(
        "--cont",
        action="store_true",
        help="Link continuation-instrumented parru-cpython-dyn-cont.wasm from obj-cont",
    )
    args = parser.parse_args()

    clang = find_clang()
    lld = find_llvm_tool("wasm-ld")
    llvm_nm = find_llvm_tool("llvm-nm")
    wasm_tools = _find_tool("wasm-tools", Path.home() / "tools/bin/wasm-tools")
    clang_ver = subprocess.check_output([clang, "--version"], text=True).splitlines()[0].strip()

    inv = json.loads(SCIPY_INV_PATH.read_text(encoding="utf-8"))
    inittab_map = _load_inittab_map()
    raw_numpy = inv["numpy_extensions"]
    raw_scipy = inv["scipy_extensions"]
    if not isinstance(raw_numpy, list) or not isinstance(raw_scipy, list):
        raise TypeError(f"Expected extension lists in {SCIPY_INV_PATH}")
    numpy_mods: list[str] = [str(m) for m in raw_numpy]
    scipy_mods: list[str] = [str(m) for m in raw_scipy]
    missing_np = [m for m in numpy_mods if m not in inittab_map]
    missing_sp = [m for m in scipy_mods if m not in inittab_map]
    if missing_np or missing_sp:
        raise RuntimeError(
            f"Extensions missing from {SCIPY_INITTAB_PATH}: numpy={missing_np}, scipy={missing_sp}"
        )
    numpy_ext_pairs = [[m, inittab_map[m]] for m in numpy_mods]
    scipy_ext_pairs = [[m, inittab_map[m]] for m in scipy_mods]

    variants = ["scalar", "simd128"] if args.variant == "both" else [args.variant]
    all_side_archives: list[Path] = []
    for tag in variants:
        for name in ("blas", "lapack", "numpy", "scipy"):
            a = PHASE_J_LIB / f"libparru_{name}_pic_{tag}.a"
            if not a.is_file():
                raise FileNotFoundError(f"Missing PIC archive: {a}")
            all_side_archives.append(a)

    if args.main_only and not MANIFEST_OUT.is_file():
        raise FileNotFoundError("build the scientific bundles before using --main-only")
    if args.cont and not (GUEST_DIR / "parru-cpython-dyn.wasm").is_file():
        _link_main_dyn(clang, lld, llvm_nm, wasm_tools, all_side_archives)
    _link_main_dyn(clang, lld, llvm_nm, wasm_tools, all_side_archives, cont=args.cont)
    records, main_exports = dynamic_main_records(require_cont=args.cont)
    if args.main_only:
        prev = json.loads(MANIFEST_OUT.read_bytes())
        prev.pop("main_guest_cont", None)
        prev.update(records)
        prev["built_at_utc"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        prev["compiler"] = clang_ver
        _publish_bytes(MANIFEST_OUT, (json.dumps(prev, indent=2, sort_keys=True) + "\n").encode())
        print(f"UPDATED {', '.join(records)} in {MANIFEST_OUT.relative_to(REPO_ROOT)}")
        return 0

    numpy_site = _package_single_site_zip(BUNDLE_DIR / "parru-numpy-site.zip", pkg="numpy")
    scipy_site = _package_single_site_zip(BUNDLE_DIR / "parru-scipy-site.zip", pkg="scipy")

    variant_manifests: dict[str, dict[str, object]] = {}
    for tag in variants:
        simd128 = tag == "simd128"
        blas_a = PHASE_J_LIB / f"libparru_blas_pic_{tag}.a"
        lapack_a = PHASE_J_LIB / f"libparru_lapack_pic_{tag}.a"
        numpy_a = PHASE_J_LIB / f"libparru_numpy_pic_{tag}.a"
        scipy_a = PHASE_J_LIB / f"libparru_scipy_pic_{tag}.a"

        # Compute exact cross-bundle export surfaces dynamically via llvm-nm.
        blas_lap_defs = _nm_symbols(llvm_nm, [blas_a, lapack_a], "def")
        np_defs = _nm_symbols(llvm_nm, [numpy_a], "def")
        np_undefs = _nm_symbols(llvm_nm, [numpy_a], "undef")
        sp_undefs = _nm_symbols(llvm_nm, [scipy_a], "undef")

        blas_lap_exports = sorted((np_undefs | sp_undefs) & blas_lap_defs)
        np_req_exports = sorted({sym for _, sym in numpy_ext_pairs})
        np_shared_exports = sorted((sp_undefs & np_defs) | set(np_req_exports))
        sp_req_exports = sorted({sym for _, sym in scipy_ext_pairs})

        print(
            f"[{tag}] export counts: blas_lapack={len(blas_lap_exports)}, "
            f"numpy={len(np_shared_exports)}, scipy={len(sp_req_exports)}"
        )

        bl_wasm = BUNDLE_DIR / f"libparru_blas_lapack_{tag}.wasm"
        bl_imp, bl_exp = _link_side_module(
            lld, wasm_tools, bl_wasm, [lapack_a, blas_a], blas_lap_exports, simd128=simd128
        )
        _audit_closure(f"blas_lapack/{tag}", bl_imp, main_exports, bl_exp)

        after_bl = dict(main_exports)
        after_bl.update(bl_exp)

        np_wasm = BUNDLE_DIR / f"libparru_numpy_{tag}.wasm"
        np_imp, np_exp = _link_side_module(
            lld,
            wasm_tools,
            np_wasm,
            [numpy_a],
            np_shared_exports,
            simd128=simd128,
            required_exports=np_req_exports,
        )
        _audit_closure(f"numpy/{tag}", np_imp, after_bl, np_exp)

        after_np = dict(after_bl)
        after_np.update(np_exp)

        sp_wasm = BUNDLE_DIR / f"libparru_scipy_{tag}.wasm"
        sp_imp, sp_exp = _link_side_module(
            lld,
            wasm_tools,
            sp_wasm,
            [scipy_a],
            sp_req_exports,
            simd128=simd128,
            required_exports=sp_req_exports,
        )
        _audit_closure(f"scipy/{tag}", sp_imp, after_np, sp_exp)

        isa = ["simd128"] if simd128 else []
        variant_manifests[tag] = {
            "blas_lapack": {
                "name": "blas_lapack",
                "version": "openblas-0.3.34+semicolon-lapack",
                "variant": tag,
                "wasm_path": str(bl_wasm.relative_to(REPO_ROOT)),
                "wasm_size_bytes": bl_wasm.stat().st_size,
                "wasm_sha256": _sha256(bl_wasm),
                "isa_extensions": isa,
                "depends": [],
                "extensions": [],
                "site_zip": None,
                "import_count": len(bl_imp),
                "export_count": len(bl_exp),
            },
            "numpy": {
                "name": "numpy",
                "version": "2.6.0rc1",
                "variant": tag,
                "wasm_path": str(np_wasm.relative_to(REPO_ROOT)),
                "wasm_size_bytes": np_wasm.stat().st_size,
                "wasm_sha256": _sha256(np_wasm),
                "isa_extensions": isa,
                "depends": ["blas_lapack"],
                "extensions": numpy_ext_pairs,
                "site_zip": numpy_site,
                "import_count": len(np_imp),
                "export_count": len(np_exp),
            },
            "scipy": {
                "name": "scipy",
                "version": "2.0.0rc1",
                "variant": tag,
                "wasm_path": str(sp_wasm.relative_to(REPO_ROOT)),
                "wasm_size_bytes": sp_wasm.stat().st_size,
                "wasm_sha256": _sha256(sp_wasm),
                "isa_extensions": isa,
                "depends": ["blas_lapack", "numpy"],
                "extensions": scipy_ext_pairs,
                "site_zip": scipy_site,
                "import_count": len(sp_imp),
                "export_count": len(sp_exp),
            },
        }

    manifest = {
        "schema": "parru.dylink-scientific-bundles.v1",
        "built_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "compiler": clang_ver,
        "cpython_version": "3.15.3",
        "numpy_version": "2.6.0rc1",
        "scipy_version": "2.0.0rc1",
        "fortran_files": 0,
        "faer_used": False,
        "wasi_libc_present": False,
        **records,
        "default_variant": variants[0],
        "variants": variant_manifests,
    }
    _publish_bytes(MANIFEST_OUT, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    print(f"WROTE {MANIFEST_OUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
