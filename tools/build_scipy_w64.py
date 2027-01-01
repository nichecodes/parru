#!/usr/bin/env python3
"""Build core upstream SciPy 2.0.0rc1 C/C++17/Cython extensions for freestanding wasm64.

Uses Clang >= 24.0.0git (enforced by tools/clang_toolchain.py), SciPy 2.x-endorsed
C/C++ math libraries (xsf, boost_math, duccfft, superlu, qhull_r, unuran, cdflib,
minpack, dop, dfitpack, lbfgsb, slsqp, nnls, lsoda, vode, zvode, __quadpack,
arnaud, PROPACK, OpenBLAS 0.3.34, semicolon-lapack, OpenLibm v0.8.8), zero Fortran,
zero faer, zero wasi-libc, zero pybind11, zero C++ exceptions, zero RTTI.

Outputs:
  target/phase-j/lib/libparru_scipy_scalar.a
  target/phase-j/lib/libparru_scipy_simd128.a
  target/phase-j/scipy-build/parru_sci_inittab.c
  target/phase-j/scipy-build/scipy_inventory.json
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from clang_toolchain import clang_resource_include, find_clang, find_clangxx, find_llvm_tool

REPO_ROOT = Path(__file__).resolve().parent.parent
SCIPY_SRC = REPO_ROOT / "target" / "phase-j" / "src" / "scipy-2.0.0rc1"
SCIPY_PKG = SCIPY_SRC / "scipy"
SUBPROJ = SCIPY_SRC / "subprojects"
NUMPY_BUILD = REPO_ROOT / "target" / "phase-j" / "numpy-build"
NUMPY_PKG = REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1" / "numpy"
NUMPY_CORE_INC = NUMPY_PKG / "_core" / "include"
NUMPY_CFG_INC = NUMPY_BUILD / "gen" / "core_cfg" / "numpy"
NUMPY_API_INC = NUMPY_BUILD / "gen" / "api"
CPY_ROOT = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
FREESTANDING_DIR = REPO_ROOT / "guest" / "cpython" / "freestanding"
SYSROOT_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_CXX_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include_cxx"
BLAS_INC = REPO_ROOT / "guest" / "bundles" / "blas_c"
BRIDGES_DIR = REPO_ROOT / "guest" / "bundles" / "scipy_bridges"
BUILD_VENV = REPO_ROOT / "target" / "phase-j" / "build-venv"
BUILD_ROOT = REPO_ROOT / "target" / "phase-j" / "scipy-build"
GEN_DIR = BUILD_ROOT / "gen"
CY_ROOT = BUILD_ROOT / "cy_pkg"
PATCH_DIR = BUILD_ROOT / "patched"
OUT_LIB = REPO_ROOT / "target" / "phase-j" / "lib"

NUMPY_EXTENSIONS: list[tuple[str, str]] = [
    ("numpy._core._multiarray_umath", "numpy__core___multiarray_umath"),
    ("numpy.linalg.lapack_lite", "numpy_linalg_lapack_lite"),
    ("numpy.linalg._umath_linalg", "numpy_linalg__umath_linalg"),
    ("numpy.fft._pocketfft_umath", "numpy_fft__pocketfft_umath"),
    ("numpy.random._bounded_integers", "numpy_random__bounded_integers"),
    ("numpy.random._common", "numpy_random__common"),
    ("numpy.random._mt19937", "numpy_random__mt19937"),
    ("numpy.random._philox", "numpy_random__philox"),
    ("numpy.random._pcg64", "numpy_random__pcg64"),
    ("numpy.random._sfc64", "numpy_random__sfc64"),
    ("numpy.random.bit_generator", "numpy_random_bit_generator"),
    ("numpy.random._generator", "numpy_random__generator"),
    ("numpy.random.mtrand", "numpy_random_mtrand"),
]

# Full list of SciPy 2.0.0rc1 extensions built (mod_name -> flat_sym)
# Note: extensions omitted due to pybind11/C++ exceptions are transparently documented below.
EXCLUDED_EXTENSIONS: dict[str, str] = {
    "scipy.optimize._highspy._core": (
        "pybind11 + multithreaded HiGHS C++ exceptions (large standalone LP/MILP solver)"
    ),
    "scipy.optimize._highspy._highs_options": "pybind11 companion for HiGHS",
    "scipy.optimize._biteopt": (
        "pybind11 wrapper around subprojects/biteopt (Python fallback / other optimizers available)"
    ),
    "scipy.io._fast_matrix_market._fmm_core": (
        "pybind11 Matrix Market fast I/O (pure-Python fallback available)"
    ),
    "scipy.spatial.distance._distance_pybind": (
        "pybind11 acceleration path (_distance_wrap C kernel IS compiled)"
    ),
}

MATH_LIBRARIES: list[str] = [
    "xsf (scipy/special)",
    "boost_math (standalone, BOOST_NO_EXCEPTIONS)",
    "duccfft 0.42.0 (direct CPython C-API bridge, single-threaded)",
    "superlu 7.0.1",
    "qhull_r 8.0.2",
    "unuran 1.9.0",
    "cdflib.c",
    "minpack.c",
    "dop.c",
    "dfitpack.c",
    "lbfgsb.c",
    "slsqp.c",
    "nnls.c",
    "lsoda.c",
    "vode.c",
    "zvode.c",
    "__quadpack.c",
    "arnaud (pure-C ARPACK replacement)",
    "PROPACK (pure-C SVD)",
    "OpenBLAS 0.3.34 + semicolon-lapack (externally linked)",
    "OpenLibm v0.8.8 (externally linked)",
]


def _write_if_changed(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return
    path.write_text(text, encoding="utf-8")


def _archive(ar: str, out_a: Path, objs: list[Path]) -> None:
    if out_a.exists():
        out_a.unlink()
    chunk = 150
    for i in range(0, len(objs), chunk):
        subprocess.run([ar, "rcs", str(out_a), *[str(o) for o in objs[i : i + chunk]]], check=True)


def _mod_to_flat(mod: str) -> str:
    return mod.replace(".", "_")


def _generate_headers_and_codegens() -> None:
    py = str(BUILD_VENV / "bin" / "python")
    cfg_dir = GEN_DIR / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    # scipy_config.h (no TLS needed in single-threaded cooperative wasm64)
    _write_if_changed(
        cfg_dir / "scipy_config.h",
        """/* Generated by tools/build_scipy_w64.py for freestanding wasm64 */
#define SCIPY_TLS
""",
    )
    # messagestream_config.h (no open_memstream in freestanding sysroot)
    _write_if_changed(
        cfg_dir / "messagestream_config.h",
        "#define HAVE_OPEN_MEMSTREAM 0\n",
    )
    # superlu_config.h & superlu_config_upstream.h
    slu_cfg_dir = GEN_DIR / "superlu"
    slu_cfg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        SUBPROJ / "superlu" / "scipy_superlu_config.h", slu_cfg_dir / "superlu_config.h"
    )
    slu_in = (SUBPROJ / "superlu" / "superlu" / "SRC" / "superlu_config.h.in").read_text(
        encoding="utf-8"
    )
    slu_in = slu_in.replace("#cmakedefine HAVE_METIS @HAVE_METIS@", "/* #undef HAVE_METIS */")
    slu_in = slu_in.replace("#cmakedefine HAVE_COLAMD @HAVE_COLAMD@", "/* #undef HAVE_COLAMD */")
    slu_in = slu_in.replace(
        "#cmakedefine XSDK_INDEX_SIZE @XSDK_INDEX_SIZE@", "/* #undef XSDK_INDEX_SIZE */"
    )
    _write_if_changed(slu_cfg_dir / "superlu_config_upstream.h", slu_in)

    # 1) scipy/linalg/_generate_pyx.py
    lin_gen = GEN_DIR / "linalg"
    lin_gen.mkdir(parents=True, exist_ok=True)
    if not (lin_gen / "cython_blas.pyx").is_file():
        subprocess.run(
            [py, str(SCIPY_PKG / "linalg" / "_generate_pyx.py"), "-o", str(lin_gen)], check=True
        )

    # 2) scipy/special/_generate_pyx.py
    spc_gen = GEN_DIR / "special"
    spc_gen.mkdir(parents=True, exist_ok=True)
    if not (spc_gen / "_ufuncs.pyx").is_file():
        subprocess.run(
            [py, str(SCIPY_PKG / "special" / "_generate_pyx.py"), "-o", str(spc_gen)], check=True
        )

    # 3) scipy/sparse/_generate_sparsetools.py
    spt_gen = GEN_DIR / "sparsetools"
    spt_gen.mkdir(parents=True, exist_ok=True)
    if not (spt_gen / "sparsetools_impl.h").is_file():
        subprocess.run(
            [
                py,
                str(SCIPY_PKG / "sparse" / "_generate_sparsetools.py"),
                "--no-force",
                "-o",
                str(spt_gen),
            ],
            check=True,
        )

    # 4) Tempita .pyx.in files
    tempita_targets = [
        (SCIPY_PKG / "linalg" / "_decomp_update.pyx.in", lin_gen / "_decomp_update.pyx"),
        (
            SCIPY_PKG / "optimize" / "cython_optimize" / "_zeros.pyx.in",
            GEN_DIR / "optimize_cy" / "_zeros.pyx",
        ),
        (SCIPY_PKG / "sparse" / "_csparsetools.pyx.in", GEN_DIR / "sparse" / "_csparsetools.pyx"),
    ]
    code = """
import sys
from pathlib import Path
from Cython import Tempita
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
dst.parent.mkdir(parents=True, exist_ok=True)
text = src.read_text(encoding='utf-8')
tmpl = Tempita.Template(text, name=str(src))
dst.write_text(tmpl.substitute(), encoding='utf-8')
"""
    for src, dst in tempita_targets:
        if not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime:
            subprocess.run([py, "-c", code, str(src), str(dst)], check=True)


def _strip_try_catch(text: str) -> str:
    """Replace `try { BODY } catch (...) { ... } [catch (...) { ... }]` with `{ BODY }`."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        m = re.search(r"\btry\s*\{", text[i:])
        if not m:
            out.append(text[i:])
            break
        start = i + m.start()
        brace_open = i + m.end() - 1
        out.append(text[i:start])
        depth = 0
        j = brace_open
        while j < n:
            ch = text[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = text[brace_open : j + 1]
        out.append(body)
        k = j + 1
        while True:
            cm = re.match(r"\s*catch\s*\([^)]*\)\s*\{", text[k:])
            if not cm:
                break
            cbrace = k + cm.end() - 1
            depth = 0
            p = cbrace
            while p < n:
                if text[p] == "{":
                    depth += 1
                elif text[p] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                p += 1
            k = p + 1
        i = k
    return "".join(out)


def _stage_no_exception_patches() -> None:
    """Stage minimal `-fno-exceptions -fno-rtti` patches for duccfft and SciPy C++ units."""
    ducc_patch = PATCH_DIR / "ducc_inc" / "ducc0"
    (ducc_patch / "infra").mkdir(parents=True, exist_ok=True)
    (ducc_patch / "fft").mkdir(parents=True, exist_ok=True)

    err_src = SUBPROJ / "duccfft" / "ducc0" / "infra" / "error_handling.h"
    err_txt = err_src.read_text(encoding="utf-8")
    err_txt = err_txt.replace("#include <sstream>\n", "")
    err_txt = re.sub(
        r"inline ::std::ostream &print\(::std::ostream &os\) const\s*\{.*?\}",
        "inline void print_noop() const {}",
        err_txt,
        flags=re.DOTALL,
    )
    err_txt = re.sub(
        r"inline ::std::ostream &operator<<\(::std::ostream &os, const CodeLocation &loc\)"
        r"\s*\{.*?\}",
        "",
        err_txt,
        flags=re.DOTALL,
    )
    err_txt = re.sub(
        r"template<typename \.\.\.Args>\s*void streamDump__.*?"
        r"fail__\(Args&&\.\.\. args\)\s*\{.*?\}",
        "template<typename ...Args>\n"
        "[[noreturn]] DUCC0_NOINLINE void fail__(Args&&...) { __builtin_trap(); }",
        err_txt,
        flags=re.DOTALL,
    )
    _write_if_changed(ducc_patch / "infra" / "error_handling.h", err_txt)

    # Zero-RTTI type token replacement in ducc0/fft/fft.h & fft1d_impl.h
    fft_h_txt = (SUBPROJ / "duccfft" / "ducc0" / "fft" / "fft.h").read_text(encoding="utf-8")
    fft_h_txt = fft_h_txt.replace(
        "template<typename T> inline auto tidx() { return type_index(typeid(T)); }",
        "template<typename T> inline const void *tidx() {"
        " static const char tag = 0; return &tag; }",
    )
    fft_h_txt = fft_h_txt.replace("const type_index &ti", "const void *ti")
    _write_if_changed(ducc_patch / "fft" / "fft.h", fft_h_txt)

    fft1d_txt = (SUBPROJ / "duccfft" / "ducc0" / "fft" / "fft1d_impl.h").read_text(encoding="utf-8")
    fft1d_txt = fft1d_txt.replace("const type_index &", "const void *")
    fft1d_txt = fft1d_txt.replace("const type_index ticv", "const void *ticv")
    _write_if_changed(ducc_patch / "fft" / "fft1d_impl.h", fft1d_txt)

    # No-throw, single-threaded cache mutex in fftnd_impl.h
    fftnd_txt = (SUBPROJ / "duccfft" / "ducc0" / "fft" / "fftnd_impl.h").read_text(encoding="utf-8")
    fftnd_txt = re.sub(
        r"\bthrow\s+(?:std::)?(?:invalid_argument|runtime_error|logic_error)\([^)]*\);",
        "__builtin_trap();",
        fftnd_txt,
    )
    fftnd_txt = fftnd_txt.replace("static std::mutex mut;", "/* single-threaded wasm64 */")
    fftnd_txt = fftnd_txt.replace(
        "std::lock_guard<std::mutex> lock(mut);", "/* single-threaded wasm64 */"
    )
    fftnd_txt = fftnd_txt.replace("#include <mutex>", "/* single-threaded wasm64 */")
    _write_if_changed(ducc_patch / "fft" / "fftnd_impl.h", fftnd_txt)

    # unuran config.h (empty header; defines come from meson unuran_defines)
    unur_cfg_dir = GEN_DIR / "unuran"
    unur_cfg_dir.mkdir(parents=True, exist_ok=True)
    _write_if_changed(unur_cfg_dir / "config.h", "/* Generated by tools/build_scipy_w64.py */\n")

    # threading.cc without try/catch/throw
    thr_txt = (SUBPROJ / "duccfft" / "ducc0" / "infra" / "threading.cc").read_text(encoding="utf-8")
    thr_txt = _strip_try_catch(thr_txt)
    thr_txt = thr_txt.replace(
        'throw std::runtime_error("Work item submitted after shutdown");',
        "__builtin_trap();",
    )
    thr_txt = thr_txt.replace("if (ex)\n    std::rethrow_exception(ex);", "(void)ex;")
    _write_if_changed(PATCH_DIR / "ducc_threading.cc", thr_txt)

    # 1. scipy/_lib/_uarray: stage patched small_dynamic_array.h + _uarray_dispatch.cxx together
    ua_dir = PATCH_DIR / "uarray"
    ua_dir.mkdir(parents=True, exist_ok=True)
    sda_txt = (SCIPY_PKG / "_lib" / "_uarray" / "small_dynamic_array.h").read_text(encoding="utf-8")
    sda_txt = _strip_try_catch(sda_txt)
    sda_txt = re.sub(r"\bthrow\s*;", "__builtin_trap();", sda_txt)
    sda_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", sda_txt)
    _write_if_changed(ua_dir / "small_dynamic_array.h", sda_txt)
    ua_txt = (SCIPY_PKG / "_lib" / "_uarray" / "_uarray_dispatch.cxx").read_text(encoding="utf-8")
    ua_txt = _strip_try_catch(ua_txt)
    ua_txt = re.sub(r"\bthrow\s*;", "__builtin_trap();", ua_txt)
    ua_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", ua_txt)
    # Single-threaded freestanding wasm64: avoid TLS ordering hazards.
    ua_txt = ua_txt.replace("thread_local ", "static ")
    # Belt-and-suspenders: ensure identifiers and current_global_state are valid before use.
    ua_txt = ua_txt.replace(
        "Py_ssize_t backend_get_num_domains(PyObject * backend) {\n",
        "Py_ssize_t backend_get_num_domains(PyObject * backend) {\n"
        "  if (!identifiers.ua_domain->get() && !identifiers.init()) return -1;\n",
    )
    ua_txt = ua_txt.replace(
        "LoopReturn backend_for_each_domain(PyObject * backend, Func f) {\n",
        "LoopReturn backend_for_each_domain(PyObject * backend, Func f) {\n"
        "  if (!identifiers.ua_domain->get() && !identifiers.init()) return LoopReturn::Error;\n",
    )
    ua_txt = ua_txt.replace(
        "  auto has_ua_convert = PyObject_HasAttr(backend, identifiers.ua_convert->get());",
        "  if (!identifiers.ua_convert->get() && !identifiers.init()) return {};\n"
        "  auto has_ua_convert = PyObject_HasAttr(backend, identifiers.ua_convert->get());",
    )
    ua_txt = ua_txt.replace(
        "  if (!identifiers.init())\n    return nullptr;",
        "  current_global_state = global_domain_map.get();\n"
        "  if (!identifiers.init())\n    return nullptr;",
    )
    _write_if_changed(ua_dir / "_uarray_dispatch.cxx", ua_txt)

    # 2. scipy/special: patch boost_special_functions.h (no-RTTI/exc, inline ibeta*),
    #    tridiagonal.h, mathieu.h
    spc_patch = PATCH_DIR / "special"
    spc_patch.mkdir(parents=True, exist_ok=True)
    bsf_txt = (SCIPY_PKG / "special" / "boost_special_functions.h").read_text(encoding="utf-8")
    bsf_txt = bsf_txt.replace("typeid(RealType).name()", '"double"')
    bsf_txt = _strip_try_catch(bsf_txt)
    bsf_txt = re.sub(r"(?m)^(float|double)\s*\n([a-zA-Z0-9_]+\()", r"inline \1\n\2", bsf_txt)
    bsf_txt = re.sub(r"(?m)^(float|double) ([a-zA-Z0-9_]+\()", r"inline \1 \2", bsf_txt)
    _write_if_changed(spc_patch / "boost_special_functions.h", bsf_txt)
    xsf_patch = PATCH_DIR / "xsf_inc" / "xsf"
    (xsf_patch / "cephes").mkdir(parents=True, exist_ok=True)
    tk_txt = (SUBPROJ / "xsf" / "include" / "xsf" / "cephes" / "tukey.h").read_text(
        encoding="utf-8"
    )
    tk_txt = tk_txt.replace('#include "../config.h"', "#include <xsf/config.h>")
    tk_txt = tk_txt.replace(
        "double tukey_EPS = 1.0e-18;", "inline constexpr double tukey_EPS = 1.0e-18;"
    )
    _write_if_changed(xsf_patch / "cephes" / "tukey.h", tk_txt)
    st_txt = (SUBPROJ / "xsf" / "include" / "xsf" / "stats.h").read_text(encoding="utf-8")
    st_txt = re.sub(r'#include "([^"]+)"', r"#include <xsf/\1>", st_txt)
    _write_if_changed(xsf_patch / "stats.h", st_txt)
    np_txt = (SUBPROJ / "xsf" / "include" / "xsf" / "numpy.h").read_text(encoding="utf-8")
    for hdr in ("cpu/dual.h", "error.h", "mdspan.h", "relaxed_layout.h"):
        np_txt = np_txt.replace(f'#include "{hdr}"', f"#include <xsf/{hdr}>")
    np_txt = np_txt.replace(
        'extern "C" int wrap_PyUFunc_getfperr() { return PyUFunc_getfperr(); }',
        'extern "C" int wrap_PyUFunc_getfperr(void);',
    )
    np_txt = np_txt.replace(
        "int status = wrap_PyUFunc_getfperr();",
        "int status = PyUFunc_getfperr();",
    )
    np_txt = np_txt.replace(
        "    void set_error_check_fpe(", "    static inline void set_error_check_fpe("
    )
    np_txt = np_txt.replace("    PyObject *ufunc(", "    static inline PyObject *ufunc(")
    np_txt = np_txt.replace("    PyObject *gufunc(", "    static inline PyObject *gufunc(")
    _write_if_changed(xsf_patch / "numpy.h", np_txt)
    for hname in ("tridiagonal.h", "mathieu.h"):
        ht = (SCIPY_PKG / "special" / hname).read_text(encoding="utf-8")
        ht = _strip_try_catch(ht)
        ht = re.sub(r"(?m)^([ \t]*)throw\s+[^;]+;", r"\1__builtin_trap();", ht)
        _write_if_changed(spc_patch / hname, ht)
    for fname in ("_special_ufuncs.cpp", "cython_special_wrappers.cpp"):
        t = (SCIPY_PKG / "special" / fname).read_text(encoding="utf-8")
        t = _strip_try_catch(t)
        t = re.sub(r"(?m)^([ \t]*)throw\s+[^;]+;", r"\1__builtin_trap();", t)
        _write_if_changed(spc_patch / fname, t)

    # 3. scipy/linalg docs & batched_linalg
    for rel, dst_name in (
        ("linalg/src/blas/blas_docs.cpp", "blas_docs.cpp"),
        ("linalg/src/lapack/lapack_docs.cpp", "lapack_docs.cpp"),
    ):
        txt = (SCIPY_PKG / rel).read_text(encoding="utf-8")
        txt = _strip_try_catch(txt)
        _write_if_changed(PATCH_DIR / dst_name, txt)

    bl_patch = PATCH_DIR / "batched_linalg"
    bl_patch.mkdir(parents=True, exist_ok=True)
    cau_txt = (
        SCIPY_PKG / "linalg" / "src" / "batched_linalg" / "_common_array_utils.hpp"
    ).read_text(encoding="utf-8")
    cau_txt = _strip_try_catch(cau_txt)
    cau_txt = re.sub(r"\bthrow\s*;", "__builtin_trap();", cau_txt)
    cau_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", cau_txt)
    _write_if_changed(bl_patch / "_common_array_utils.hpp", cau_txt)
    blm_txt = (
        SCIPY_PKG / "linalg" / "src" / "batched_linalg" / "_batched_linalg_module.cpp"
    ).read_text(encoding="utf-8")
    blm_txt = _strip_try_catch(blm_txt)
    blm_txt = re.sub(r"\bthrow\s*;", "__builtin_trap();", blm_txt)
    blm_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", blm_txt)
    _write_if_changed(bl_patch / "_batched_linalg_module.cpp", blm_txt)

    wh_src = SCIPY_PKG / "linalg" / "src" / "wrapper" / "wrapper_helpers.hpp"
    if wh_src.is_file():
        wh_txt = wh_src.read_text(encoding="utf-8")
        if "throw " in wh_txt or "try {" in wh_txt:
            wh_txt = _strip_try_catch(wh_txt)
            wh_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", wh_txt)
            dst_wh = PATCH_DIR / "linalg_wrapper" / "wrapper_helpers.hpp"
            dst_wh.parent.mkdir(parents=True, exist_ok=True)
            _write_if_changed(dst_wh, wh_txt)

    # 4. scipy/interpolate/src (dierckx / __fitpack)
    dier_patch = PATCH_DIR / "dierckx"
    dier_patch.mkdir(parents=True, exist_ok=True)
    for fname in ("__fitpack.h", "__fitpack.cc", "_dierckxmodule.cc"):
        t = (SCIPY_PKG / "interpolate" / "src" / fname).read_text(encoding="utf-8")
        t = _strip_try_catch(t)
        t = re.sub(r"\bthrow\s*\([^;]+\)\s*;", "__builtin_trap();", t)
        t = re.sub(r"\bthrow\s*;", "__builtin_trap();", t)
        t = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", t)
        _write_if_changed(dier_patch / fname, t)

    # 5. scipy/sparse/sparsetools + generated *_impl.h
    spt_patch = PATCH_DIR / "sparsetools"
    spt_patch.mkdir(parents=True, exist_ok=True)
    for fname in (
        "csr.h",
        "bsr.h",
        "csc.h",
        "bsr.cxx",
        "csc.cxx",
        "csr.cxx",
        "other.cxx",
        "sparsetools.cxx",
    ):
        src = SCIPY_PKG / "sparse" / "sparsetools" / fname
        if src.is_file():
            t = src.read_text(encoding="utf-8")
            t = _strip_try_catch(t)
            t = re.sub(r"\bthrow\s*;", "__builtin_trap();", t)
            t = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", t)
            _write_if_changed(spt_patch / fname, t)
    for impl_h in (GEN_DIR / "sparsetools").glob("*_impl.h"):
        t = impl_h.read_text(encoding="utf-8")
        t = _strip_try_catch(t)
        t = re.sub(r"\bthrow\s*;", "__builtin_trap();", t)
        t = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", t)
        _write_if_changed(spt_patch / impl_h.name, t)

    # 6. scipy/spatial/ckdtree
    ckd_patch = PATCH_DIR / "ckdtree"
    ckd_patch.mkdir(parents=True, exist_ok=True)
    for src in (SCIPY_PKG / "spatial" / "ckdtree" / "src").glob("*"):
        if src.suffix in (".h", ".hxx", ".hpp", ".cxx", ".cc"):
            t = src.read_text(encoding="utf-8")
            t = _strip_try_catch(t)
            t = re.sub(r"\bthrow\s*;", "__builtin_trap();", t)
            t = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", t)
            _write_if_changed(ckd_patch / src.name, t)

    # 7. scipy/ndimage/src/_rank_filter_1d.cpp (strip try/catch; line 26 is a comment)
    rf_txt = (SCIPY_PKG / "ndimage" / "src" / "_rank_filter_1d.cpp").read_text(encoding="utf-8")
    rf_txt = _strip_try_catch(rf_txt)
    _write_if_changed(PATCH_DIR / "_rank_filter_1d.cpp", rf_txt)

    # 7b. scipy/stats/biasedurn/impls.cpp
    bu_patch = PATCH_DIR / "biasedurn_impls.cpp"
    bu_txt = (SCIPY_PKG / "stats" / "biasedurn" / "impls.cpp").read_text(encoding="utf-8")
    bu_txt = re.sub(r"(?m)^([ \t]*)throw\s+[^;]+;", r"\1__builtin_trap();", bu_txt)
    _write_if_changed(bu_patch, bu_txt)

    # 8. scipy/stats/_qmc_cy.pyx: single-threaded cooperative wasm64 (zero std::thread/std::mutex)
    qmc_txt = (SCIPY_PKG / "stats" / "_qmc_cy.pyx").read_text(encoding="utf-8")
    qmc_txt = re.sub(
        r'cdef extern from "<thread>".*?cdef mutex threaded_sum_mutex\n',
        "",
        qmc_txt,
        flags=re.DOTALL,
    )
    qmc_txt = re.sub(
        r"cdef double threaded_loops\(func_type loop_func,.*?return disc2\n",
        "cdef double threaded_loops(func_type loop_func,\n"
        "                           const double[:, ::1] sample_view,\n"
        "                           unsigned int workers) noexcept nogil:\n"
        "    return loop_func(sample_view, 0, sample_view.shape[0])\n",
        qmc_txt,
        flags=re.DOTALL,
    )
    qmc_txt = re.sub(
        r"cdef void one_thread_loop\(.*?threaded_sum_mutex\.unlock\(\)\n",
        "",
        qmc_txt,
        flags=re.DOTALL,
    )
    qmc_txt = re.sub(
        r"def _cy_van_der_corput\(Py_ssize_t n,.*?return sequence\n\n\n"
        r"cdef _cy_van_der_corput_threaded_loop",
        "def _cy_van_der_corput(Py_ssize_t n,\n"
        "                       long base,\n"
        "                       long start_index,\n"
        "                       unsigned int workers):\n"
        "    sequence = np.zeros(n, dtype=np.double)\n"
        "    cdef double[::1] sequence_view = sequence\n"
        "    _cy_van_der_corput_threaded_loop(0, n, base, start_index, sequence_view, None)\n"
        "    return sequence\n\n\ncdef _cy_van_der_corput_threaded_loop",
        qmc_txt,
        flags=re.DOTALL,
    )
    qmc_txt = re.sub(
        r"def _cy_van_der_corput_scrambled\(Py_ssize_t n,.*?return sequence\n\n\n"
        r"cdef _cy_van_der_corput_scrambled_loop",
        "def _cy_van_der_corput_scrambled(Py_ssize_t n,\n"
        "                                 long base,\n"
        "                                 long start_index,\n"
        "                                 const np.int64_t[:,::1] permutations,\n"
        "                                 unsigned int workers):\n"
        "    sequence = np.zeros(n)\n"
        "    cdef double[::1] sequence_view = sequence\n"
        "    _cy_van_der_corput_scrambled_loop("
        "0, n, base, start_index, permutations, sequence_view)\n"
        "    return sequence\n\n\ncdef _cy_van_der_corput_scrambled_loop",
        qmc_txt,
        flags=re.DOTALL,
    )
    _write_if_changed(PATCH_DIR / "_qmc_cy.pyx", qmc_txt)

    # 9. scipy/_lib/_ccallback_c.pyx: guard optional ctypes test declarations (no libffi/_ctypes)
    cc_txt = (SCIPY_PKG / "_lib" / "_ccallback_c.pyx").read_text(encoding="utf-8")
    cc_marker = "# Ctypes declarations of the callables above\nimport ctypes\n"
    if cc_marker in cc_txt:
        head, tail = cc_txt.split(cc_marker, 1)
        indented = "\n".join(("    " + line) if line else "" for line in tail.splitlines()) + "\n"
        cc_txt = (
            head
            + "# Ctypes declarations of the callables above (optional in freestanding wasm64)\n"
            + "try:\n"
            + "    import ctypes\n"
            + indented
            + "except ImportError:\n"
            + "    plus1_t = plus1_ctypes = plus1b_t = plus1b_ctypes = None\n"
            + "    plus1bc_t = plus1bc_ctypes = sine_t = sine_ctypes = None\n"
        )
    _write_if_changed(PATCH_DIR / "_ccallback_c.pyx", cc_txt)

    # 10. scipy/sparse/linalg/_dsolve/_superluobject.h: single-threaded wasm64
    #     (NPY_ALLOW_C_API is a no-op under NPY_ALLOW_THREADS=0, so SLU_BEGIN_THREADS
    #     must NOT call PyEval_SaveThread() and drop tstate before get_tls_global()).
    slu_py_patch = PATCH_DIR / "superlu_dsolve"
    slu_py_src = SCIPY_PKG / "sparse" / "linalg" / "_dsolve"
    slu_hdr = (slu_py_src / "_superluobject.h").read_text(encoding="utf-8")
    slu_hdr = slu_hdr.replace(
        "#define SLU_BEGIN_THREADS"
        " do { if (_save == NULL) _save = PyEval_SaveThread(); } while (0)",
        "#define SLU_BEGIN_THREADS do { (void)_save; } while (0)",
    ).replace(
        "#define SLU_END_THREADS  "
        " do { if (_save) { PyEval_RestoreThread((PyThreadState*)_save);"
        " _save = NULL;} } while (0)",
        "#define SLU_END_THREADS   do { (void)_save; } while (0)",
    )
    _write_if_changed(slu_py_patch / "_superluobject.h", slu_hdr)
    for fname in ("_superlumodule.c", "_superlu_utils.c", "_superluobject.c"):
        _write_if_changed(slu_py_patch / fname, (slu_py_src / fname).read_text(encoding="utf-8"))

    # 11. scipy/integrate/__quadpack.h: guard optional legacy ctypes lookup (no libffi/_ctypes)
    qp_patch = PATCH_DIR / "integrate"
    qp_src = SCIPY_PKG / "integrate"
    qp_hdr = (qp_src / "__quadpack.h").read_text(encoding="utf-8")
    qp_hdr = qp_hdr.replace(
        '        module = PyImport_ImportModule("ctypes");\n'
        "        if (module == NULL) {\n"
        "            return -1;\n"
        "        }\n\n"
        '        cfuncptr_type = PyObject_GetAttrString(module, "_CFuncPtr");\n'
        "        Py_DECREF(module);\n"
        "        if (cfuncptr_type == NULL) {\n"
        "            return -1;\n"
        "        }",
        '        module = PyImport_ImportModule("ctypes");\n'
        "        if (module == NULL) {\n"
        "            PyErr_Clear();\n"
        "        } else {\n"
        '            cfuncptr_type = PyObject_GetAttrString(module, "_CFuncPtr");\n'
        "            Py_DECREF(module);\n"
        "            if (cfuncptr_type == NULL) {\n"
        "                PyErr_Clear();\n"
        "            }\n"
        "        }",
    ).replace(
        "if (PyObject_TypeCheck(func, (PyTypeObject *)cfuncptr_type))",
        "if (cfuncptr_type != NULL && PyObject_TypeCheck(func, (PyTypeObject *)cfuncptr_type))",
    )
    _write_if_changed(qp_patch / "__quadpack.h", qp_hdr)
    _write_if_changed(
        qp_patch / "__quadpack.c", (qp_src / "__quadpack.c").read_text(encoding="utf-8")
    )


def _prepare_cython_tree() -> None:
    """Mirror SciPy .pxd/.pxi/__init__.py + generated .pyx/.pxd into package-layout dir."""
    if CY_ROOT.exists():
        # Refresh generated files only to keep Cython cache warm
        pass
    (CY_ROOT / "scipy").mkdir(parents=True, exist_ok=True)
    # Copy all __init__.py, __init__.pxd, *.pxd, *.pxi from scipy/
    for pat in ("__init__.py", "__init__.pxd", "*.pxd", "*.pxi"):
        for src in SCIPY_PKG.rglob(pat):
            rel = src.relative_to(SCIPY_PKG)
            if "tests" in rel.parts or "_highspy" in rel.parts:
                continue
            dst = CY_ROOT / "scipy" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime:
                shutil.copy2(src, dst)
    # Also copy generated .pxd and .pyx files into CY_ROOT/scipy/<pkg>/
    copies = [
        (GEN_DIR / "linalg" / "cython_blas.pxd", CY_ROOT / "scipy" / "linalg" / "cython_blas.pxd"),
        (
            GEN_DIR / "linalg" / "cython_lapack.pxd",
            CY_ROOT / "scipy" / "linalg" / "cython_lapack.pxd",
        ),
        (GEN_DIR / "linalg" / "cython_blas.pyx", CY_ROOT / "scipy" / "linalg" / "cython_blas.pyx"),
        (
            GEN_DIR / "linalg" / "cython_lapack.pyx",
            CY_ROOT / "scipy" / "linalg" / "cython_lapack.pyx",
        ),
        (
            GEN_DIR / "linalg" / "_decomp_update.pyx",
            CY_ROOT / "scipy" / "linalg" / "_decomp_update.pyx",
        ),
        (GEN_DIR / "special" / "_ufuncs.pyx", CY_ROOT / "scipy" / "special" / "_ufuncs.pyx"),
        (
            GEN_DIR / "special" / "_ufuncs_cxx.pyx",
            CY_ROOT / "scipy" / "special" / "_ufuncs_cxx.pyx",
        ),
        (
            GEN_DIR / "special" / "_ufuncs_cxx.pxd",
            CY_ROOT / "scipy" / "special" / "_ufuncs_cxx.pxd",
        ),
        (
            GEN_DIR / "optimize_cy" / "_zeros.pyx",
            CY_ROOT / "scipy" / "optimize" / "cython_optimize" / "_zeros.pyx",
        ),
        (
            GEN_DIR / "sparse" / "_csparsetools.pyx",
            CY_ROOT / "scipy" / "sparse" / "_csparsetools.pyx",
        ),
    ]
    for src, dst in copies:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime:
            shutil.copy2(src, dst)

    # Mirror numpy .pxd files so Cython finds cimport numpy cleanly
    for src in NUMPY_PKG.rglob("*.pxd"):
        rel = src.relative_to(NUMPY_PKG)
        if "tests" in rel.parts:
            continue
        dst = CY_ROOT / "numpy" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime:
            shutil.copy2(src, dst)
    for src in NUMPY_PKG.glob("__init__*.pxd"):
        dst = CY_ROOT / "numpy" / src.name
        if not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime:
            shutil.copy2(src, dst)
    for init_rel in ("__init__.py", "_core/__init__.py", "random/__init__.py"):
        src = NUMPY_PKG / init_rel
        dst = CY_ROOT / "numpy" / init_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file() and (not dst.is_file() or dst.stat().st_mtime < src.stat().st_mtime):
            shutil.copy2(src, dst)


def _cythonize_one(
    cython_exe: str, pyx_src: Path, mod_name: str, is_cpp: bool, out_dir: Path
) -> Path:
    """Cythonize a .pyx file into out_dir with fully qualified module name."""
    ext = ".cpp" if is_cpp else ".c"
    flat = _mod_to_flat(mod_name)
    out_file = out_dir / f"{flat}{ext}"
    # Place source inside CY_ROOT matching mod_name so Cython embeds exact module name
    parts = mod_name.split(".")
    staged_pyx = CY_ROOT.joinpath(*parts[:-1], f"{parts[-1]}.pyx")
    staged_pyx.parent.mkdir(parents=True, exist_ok=True)
    if (not staged_pyx.is_file() or staged_pyx.resolve() != pyx_src.resolve()) and (
        not staged_pyx.is_file() or staged_pyx.stat().st_mtime < pyx_src.stat().st_mtime
    ):
        shutil.copy2(pyx_src, staged_pyx)
    # Also copy sibling .pxd/.pxi from original dir (e.g. _ellip_harm.pxd, parameters.pxi)
    src_dir = pyx_src.parent
    for sib in list(src_dir.glob("*.pxd")) + list(src_dir.glob("*.pxi")):
        dst_sib = staged_pyx.parent / sib.name
        if not dst_sib.is_file() or dst_sib.stat().st_mtime < sib.stat().st_mtime:
            shutil.copy2(sib, dst_sib)

    if out_file.is_file() and out_file.stat().st_mtime >= staged_pyx.stat().st_mtime:
        return out_file

    cmd = [
        cython_exe,
        "-3",
        "--fast-fail",
        "-Xfreethreading_compatible=True",
        "--include-dir",
        str(CY_ROOT),
        "--include-dir",
        str(src_dir),
        "--output-file",
        str(out_file),
    ]
    if is_cpp:
        cmd.append("--cplus")
    cmd.append(str(staged_pyx.relative_to(CY_ROOT)))
    res = subprocess.run(cmd, cwd=str(CY_ROOT), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Cython failed for {mod_name}:\n{res.stderr[:1500]}\n{res.stdout[:800]}"
        )
    if is_cpp and out_file.is_file():
        cpp_txt = out_file.read_text(encoding="utf-8")
        if "try {" in cpp_txt or "throw;" in cpp_txt or "throw " in cpp_txt:
            cpp_txt = _strip_try_catch(cpp_txt)
            cpp_txt = re.sub(r"\bthrow\s*;", "__builtin_trap();", cpp_txt)
            cpp_txt = re.sub(r"\bthrow\s+[^;]+;", "__builtin_trap();", cpp_txt)
            out_file.write_text(cpp_txt, encoding="utf-8")
    return out_file


def _parse_unuran_sources() -> tuple[list[Path], list[str], list[str]]:
    mb = (SUBPROJ / "unuran" / "meson.build").read_text(encoding="utf-8")
    m = re.search(r"unuran_sources\s*=\s*files\((.*?)\)", mb, re.DOTALL)
    if not m:
        raise RuntimeError("unuran_sources not found")
    srcs = [SUBPROJ / "unuran" / str(p) for p in re.findall(r"'([^']+\.c)'", m.group(1))]
    m_inc = re.search(r"unuran_include_dirs\s*=\s*include_directories\((.*?)\)", mb, re.DOTALL)
    if not m_inc:
        raise RuntimeError("unuran_include_dirs not found")
    incs = [f"-I{SUBPROJ / 'unuran' / p}" for p in re.findall(r"'([^']+)'", m_inc.group(1))]
    m_def = re.search(r"unuran_defines\s*=\s*\[(.*?)\]", mb, re.DOTALL)
    if not m_def:
        raise RuntimeError("unuran_defines not found")
    defs: list[str] = []
    for line in m_def.group(1).splitlines():
        line = line.strip().rstrip(",")
        if not line or line.startswith("#"):
            continue
        if "unuran_version" in line:
            dm = re.search(r"'(-D[^']+)'", line)
            if dm:
                defs.append(dm.group(1) + "1.9.0")
        else:
            dm = re.search(r"'(-D[^']+)'", line)
            if dm:
                defs.append(dm.group(1))
    return srcs, incs, defs


def _collect_jobs(
    cython_exe: str,
) -> tuple[list[tuple[str, Path, bool, list[str], bool]], list[tuple[str, str]]]:
    """Return (compile_jobs, extensions); job = (unit, src, is_cpp, extra_flags, opt_o2)."""
    cy_out = GEN_DIR / "cy_c"
    cy_out.mkdir(parents=True, exist_ok=True)
    jobs: list[tuple[str, Path, bool, list[str], bool]] = []
    exts: list[tuple[str, str]] = []

    def reg_ext(mod: str) -> tuple[str, str]:
        flat = _mod_to_flat(mod)
        exts.append((mod, flat))
        leaf = mod.split(".")[-1]
        return flat, f"-DPyInit_{leaf}=Parru_PyInit_{flat}"

    def add_c(unit: str, src: Path, extra: list[str], opt_o2: bool = True) -> None:
        jobs.append((unit, src, False, extra, opt_o2))

    def add_cpp(unit: str, src: Path, extra: list[str], opt_o2: bool = True) -> None:
        jobs.append((unit, src, True, extra, opt_o2))

    def add_pyx(
        mod: str, pyx: Path, *, is_cpp: bool = False, extra: list[str] | None = None
    ) -> None:
        flat, pyinit = reg_ext(mod)
        gen = _cythonize_one(cython_exe, pyx, mod, is_cpp, cy_out)
        fl = ["-DCYTHON_CCOMPLEX=0", pyinit, *(extra or [])]
        if is_cpp:
            fl.append('-DCYTHON_EXTERN_C=extern "C"')
            add_cpp(f"cy_{flat}", gen, fl, opt_o2=False)
        else:
            add_c(f"cy_{flat}", gen, fl, opt_o2=False)

    lib_inc = [f"-I{SCIPY_PKG / '_lib'}", f"-I{SCIPY_PKG / '_lib' / 'src'}", f"-I{GEN_DIR / 'cfg'}"]
    bu_inc = [f"-I{SCIPY_PKG / '_build_utils' / 'src'}"]
    xsf_inc = [
        f"-I{PATCH_DIR / 'xsf_inc'}",
        f"-I{SUBPROJ / 'xsf' / 'include'}",
        f"-I{SUBPROJ / 'xsf'}",
    ]
    boost_inc = [
        f"-I{SUBPROJ / 'boost_math' / 'math' / 'include'}",
        "-DBOOST_MATH_STANDALONE=1",
        "-DBOOST_NO_EXCEPTIONS=1",
        "-DBOOST_MATH_DISABLE_THREADS=1",
    ]
    ducc_inc = [
        f"-I{PATCH_DIR / 'ducc_inc'}",
        f"-I{SUBPROJ / 'duccfft'}",
        "-DDUCC0_NO_LOWLEVEL_THREADING=1",
    ]
    blas_flags = [f"-I{BLAS_INC}", *bu_inc, "-DSIZEOF_INT=4"]
    cy_base = [f"-I{CY_ROOT}", *lib_inc, *bu_inc]

    # --- Shared support libraries (compiled ONCE to avoid duplicate symbols) ---
    add_c(
        "shared_wrap_dummy_g77",
        SCIPY_PKG / "_build_utils" / "src" / "wrap_dummy_g77_abi.c",
        [*bu_inc, *blas_flags],
    )
    add_c("shared_cdflib", SCIPY_PKG / "special" / "cdflib.c", [*lib_inc, *bu_inc])
    add_cpp(
        "shared_sf_error",
        SCIPY_PKG / "special" / "sf_error.cc",
        ["-DSP_SPECFUN_ERROR", f"-I{SCIPY_PKG / 'special'}", *lib_inc, *bu_inc, *xsf_inc],
    )

    # duccfft 0.42.0 core (3 files)
    for unit, src in (
        ("ducc_mav", SUBPROJ / "duccfft" / "ducc0" / "infra" / "mav.cc"),
        ("ducc_str", SUBPROJ / "duccfft" / "ducc0" / "infra" / "string_utils.cc"),
        ("ducc_thr", PATCH_DIR / "ducc_threading.cc"),
    ):
        add_cpp(unit, src, ducc_inc, opt_o2=True)

    # qhull_r 8.0.2 (17 files)
    qhull_dir = SUBPROJ / "qhull_r" / "libqhull_r"
    for c_file in sorted(qhull_dir.glob("*.c")):
        if c_file.name in (
            "geom2_r.c",
            "geom_r.c",
            "global_r.c",
            "io_r.c",
            "libqhull_r.c",
            "mem_r.c",
            "merge_r.c",
            "poly2_r.c",
            "poly_r.c",
            "qset_r.c",
            "random_r.c",
            "rboxlib_r.c",
            "stat_r.c",
            "user_r.c",
            "usermem_r.c",
            "userprintf_r.c",
            "userprintf_rbox_r.c",
        ):
            add_c(f"qhull_{c_file.stem}", c_file, [f"-I{qhull_dir}", f"-I{SUBPROJ / 'qhull_r'}"])

    # superlu 7.0.1
    slu_dir = SUBPROJ / "superlu" / "superlu" / "SRC"
    slu_mb = (SUBPROJ / "superlu" / "meson.build").read_text(encoding="utf-8")
    m_slu = re.search(r"superlu_sources\s*=\s*\[(.*?)\]", slu_mb, re.DOTALL)
    if not m_slu:
        raise RuntimeError("superlu_sources not found")
    slu_inc = [
        f"-I{GEN_DIR / 'superlu'}",
        f"-I{SUBPROJ / 'superlu'}",
        f"-I{slu_dir}",
        "-DUSE_VENDOR_BLAS=1",
        "-DNO_TIMER=1",
    ]
    for rel in re.findall(r"'([^']+\.c)'", m_slu.group(1)):
        p = SUBPROJ / "superlu" / rel
        if p.name == "input_error.c":
            continue
        if p.is_file():
            add_c(f"slu_{p.stem}", p, slu_inc)

    # unuran 1.9.0
    unur_srcs, unur_incs, unur_defs = _parse_unuran_sources()
    unur_flags = [f"-I{GEN_DIR / 'unuran'}", *unur_incs, *unur_defs]
    for p in unur_srcs:
        add_c(f"unur_{p.stem}", p, unur_flags, opt_o2=False)

    # --- 1. scipy._lib (4 extensions) ---
    add_pyx("scipy._lib._ccallback_c", PATCH_DIR / "_ccallback_c.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy._lib._fpumode")
    add_c(f"ext_{flat}", SCIPY_PKG / "_lib" / "_fpumode.c", [pyinit, *lib_inc], opt_o2=False)
    add_pyx("scipy._lib.messagestream", SCIPY_PKG / "_lib" / "messagestream.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy._lib._uarray._uarray")
    uarr_dir = SCIPY_PKG / "_lib" / "_uarray"
    add_cpp(
        f"ext_{flat}_disp",
        PATCH_DIR / "uarray" / "_uarray_dispatch.cxx",
        [pyinit, f"-I{PATCH_DIR / 'uarray'}", f"-I{uarr_dir}"],
        opt_o2=False,
    )
    add_cpp(
        f"ext_{flat}_vec",
        uarr_dir / "vectorcall.cxx",
        [f"-I{PATCH_DIR / 'uarray'}", f"-I{uarr_dir}"],
        opt_o2=False,
    )

    # --- 2. scipy.fft._duccfft.pyduccfft (C-API bridge over real duccfft) ---
    flat, pyinit = reg_ext("scipy.fft._duccfft.pyduccfft")
    add_cpp(f"ext_{flat}", BRIDGES_DIR / "parru_pyduccfft.cpp", [pyinit, *ducc_inc], opt_o2=True)

    # --- 3. scipy.fftpack.convolve ---
    add_pyx("scipy.fftpack.convolve", SCIPY_PKG / "fftpack" / "convolve.pyx", extra=cy_base)

    # --- 4. scipy.special (7 extensions: xsf + boost_math + cdflib) ---
    spc_dir = SCIPY_PKG / "special"
    spc_patch = PATCH_DIR / "special"
    spc_inc = [
        f"-I{spc_patch}",
        f"-I{spc_dir}",
        f"-I{GEN_DIR / 'special'}",
        f"-I{SCIPY_PKG}",
        *lib_inc,
        *bu_inc,
        *xsf_inc,
        *boost_inc,
        "-DSP_SPECFUN_ERROR",
    ]
    flat, pyinit = reg_ext("scipy.special._special_ufuncs")
    add_cpp(f"ext_{flat}_0", spc_patch / "_special_ufuncs.cpp", [pyinit, *spc_inc])
    add_cpp(f"ext_{flat}_1", spc_dir / "_special_ufuncs_docs.cpp", spc_inc, opt_o2=False)
    flat, pyinit = reg_ext("scipy.special._gufuncs")
    add_cpp(f"ext_{flat}_0", spc_dir / "_gufuncs.cpp", [pyinit, *spc_inc])
    add_cpp(f"ext_{flat}_1", spc_dir / "_gufuncs_docs.cpp", spc_inc, opt_o2=False)
    add_pyx(
        "scipy.special._specfun", spc_dir / "_specfun.pyx", is_cpp=True, extra=[*spc_inc, *cy_base]
    )
    add_pyx(
        "scipy.special._ufuncs", GEN_DIR / "special" / "_ufuncs.pyx", extra=[*spc_inc, *cy_base]
    )
    add_cpp("spc_cython_special_wrappers", spc_patch / "cython_special_wrappers.cpp", spc_inc)
    add_cpp("spc_dd_real_wrappers", spc_dir / "dd_real_wrappers.cpp", spc_inc)
    add_pyx(
        "scipy.special._ufuncs_cxx",
        GEN_DIR / "special" / "_ufuncs_cxx.pyx",
        is_cpp=True,
        extra=[*spc_inc, *cy_base, "-Dwrap_PyUFunc_getfperr=parru_wrap_fperr_ufuncs_cxx"],
    )
    add_pyx(
        "scipy.special._ellip_harm_2",
        spc_dir / "_ellip_harm_2.pyx",
        extra=[*spc_inc, *cy_base, "-Dwrap_PyUFunc_getfperr=parru_wrap_fperr_ellip_harm_2"],
    )
    add_pyx(
        "scipy.special.cython_special",
        spc_dir / "cython_special.pyx",
        extra=[*spc_inc, *cy_base, "-Dwrap_PyUFunc_getfperr=parru_wrap_fperr_cython_special"],
    )

    # --- 5. scipy.linalg (11 extensions) ---
    lin_dir = SCIPY_PKG / "linalg"
    lin_wrap_inc = [
        f"-I{PATCH_DIR / 'linalg_wrapper'}",
        f"-I{lin_dir / 'src' / 'wrapper'}",
        *bu_inc,
        *blas_flags,
        "-DSCIPY_DISABLE_SIMD",
    ]
    flat, pyinit = reg_ext("scipy.linalg._fblas")
    for s in ("blas_l1.cpp", "blas_l2.cpp", "blas_l3.cpp", "blas_docs.cpp", "blas_module.cpp"):
        extra = [pyinit] if s == "blas_module.cpp" else []
        src = (
            PATCH_DIR / "blas_docs.cpp" if s == "blas_docs.cpp" else (lin_dir / "src" / "blas" / s)
        )
        add_cpp(
            f"ext_{flat}_{Path(s).stem}",
            src,
            [*extra, f"-I{lin_dir / 'src' / 'blas'}", *lin_wrap_inc],
            opt_o2=(s != "blas_docs.cpp"),
        )
    flat, pyinit = reg_ext("scipy.linalg._flapack")
    for s in (
        "lapack_docs.cpp",
        "lapack_gen.cpp",
        "lapack_gen_banded.cpp",
        "lapack_gen_tri.cpp",
        "lapack_pos_def.cpp",
        "lapack_pos_def_tri.cpp",
        "lapack_sym_herm.cpp",
        "lapack_other.cpp",
        "lapack_module.cpp",
    ):
        extra = [pyinit] if s == "lapack_module.cpp" else []
        src = (
            PATCH_DIR / "lapack_docs.cpp"
            if s == "lapack_docs.cpp"
            else (lin_dir / "src" / "lapack" / s)
        )
        add_cpp(
            f"ext_{flat}_{Path(s).stem}",
            src,
            [*extra, f"-I{lin_dir / 'src' / 'lapack'}", *lin_wrap_inc],
            opt_o2=(s != "lapack_docs.cpp"),
        )
    flat, pyinit = reg_ext("scipy.linalg._batched_linalg")
    add_cpp(
        f"ext_{flat}",
        PATCH_DIR / "batched_linalg" / "_batched_linalg_module.cpp",
        [
            pyinit,
            f"-I{PATCH_DIR / 'batched_linalg'}",
            f"-I{lin_dir / 'src' / 'batched_linalg'}",
            f"-I{lin_dir / 'src' / 'lapack'}",
            *lin_wrap_inc,
        ],
    )
    flat, pyinit = reg_ext("scipy.linalg._internal_matfuncs")
    add_c(
        f"ext_{flat}_mod",
        lin_dir / "_matfuncsmodule.c",
        [pyinit, f"-I{lin_dir / 'src' / 'batched_linalg'}", *blas_flags, "-DSCIPY_DISABLE_SIMD"],
    )
    add_c(
        f"ext_{flat}_expm",
        lin_dir / "src" / "batched_linalg" / "_matfuncs_expm.c",
        [f"-I{lin_dir / 'src' / 'batched_linalg'}", *blas_flags, "-DSCIPY_DISABLE_SIMD"],
    )
    add_c(
        f"ext_{flat}_sqrtm",
        lin_dir / "src" / "batched_linalg" / "_matfuncs_sqrtm.c",
        [f"-I{lin_dir / 'src' / 'batched_linalg'}", *blas_flags, "-DSCIPY_DISABLE_SIMD"],
    )
    add_pyx(
        "scipy.linalg._decomp_interpolative", lin_dir / "_decomp_interpolative.pyx", extra=cy_base
    )
    add_pyx("scipy.linalg._solve_toeplitz", lin_dir / "_solve_toeplitz.pyx", extra=cy_base)
    add_pyx(
        "scipy.linalg._matfuncs_sqrtm_triu", lin_dir / "_matfuncs_sqrtm_triu.pyx", extra=cy_base
    )
    add_pyx(
        "scipy.linalg.cython_blas",
        GEN_DIR / "linalg" / "cython_blas.pyx",
        extra=[*cy_base, f"-I{GEN_DIR / 'linalg'}", *blas_flags],
    )
    add_pyx(
        "scipy.linalg.cython_lapack",
        GEN_DIR / "linalg" / "cython_lapack.pyx",
        extra=[*cy_base, f"-I{GEN_DIR / 'linalg'}", *blas_flags],
    )
    add_pyx("scipy.linalg._decomp_update", GEN_DIR / "linalg" / "_decomp_update.pyx", extra=cy_base)
    add_pyx(
        "scipy.linalg._cythonized_array_utils",
        lin_dir / "_cythonized_array_utils.pyx",
        extra=cy_base,
    )

    # --- 6. scipy.integrate (4 extensions: pure-C quadpack/lsoda/vode/zvode/dop) ---
    int_dir = SCIPY_PKG / "integrate"
    flat, pyinit = reg_ext("scipy.integrate._quadpack")
    add_c(
        f"ext_{flat}",
        PATCH_DIR / "integrate" / "__quadpack.c",
        [pyinit, f"-I{PATCH_DIR / 'integrate'}", f"-I{int_dir}", *lib_inc],
    )
    flat, pyinit = reg_ext("scipy.integrate._odepack")
    add_c(
        f"ext_{flat}_mod",
        int_dir / "_odepackmodule.c",
        [pyinit, f"-I{int_dir}", *lib_inc, *blas_flags],
    )
    add_c(f"ext_{flat}_lsoda", int_dir / "src" / "lsoda.c", [f"-I{int_dir}", *lib_inc, *blas_flags])
    flat, pyinit = reg_ext("scipy.integrate._vode")
    add_c(
        f"ext_{flat}_mod",
        int_dir / "_dzvodemodule.c",
        [pyinit, f"-I{int_dir}", *lib_inc, *blas_flags],
    )
    add_c(f"ext_{flat}_vode", int_dir / "src" / "vode.c", [f"-I{int_dir}", *lib_inc, *blas_flags])
    add_c(f"ext_{flat}_zvode", int_dir / "src" / "zvode.c", [f"-I{int_dir}", *lib_inc, *blas_flags])
    flat, pyinit = reg_ext("scipy.integrate._dop")
    add_c(f"ext_{flat}_mod", int_dir / "_dopmodule.c", [pyinit, f"-I{int_dir}", *lib_inc])
    add_c(f"ext_{flat}_dop", int_dir / "src" / "dop.c", [f"-I{int_dir}", *lib_inc])

    # --- 7. scipy.interpolate (5 extensions) ---
    itp_dir = SCIPY_PKG / "interpolate"
    add_pyx("scipy.interpolate._interpnd", itp_dir / "_interpnd.pyx", extra=cy_base)
    add_pyx("scipy.interpolate._ppoly", itp_dir / "_ppoly.pyx", extra=cy_base)
    add_pyx("scipy.interpolate._rgi_cython", itp_dir / "_rgi_cython.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.interpolate._dierckx")
    dier_patch = PATCH_DIR / "dierckx"
    add_cpp(
        f"ext_{flat}_mod",
        dier_patch / "_dierckxmodule.cc",
        [pyinit, f"-I{dier_patch}", f"-I{itp_dir}", f"-I{itp_dir / 'src'}", *blas_flags],
    )
    add_cpp(
        f"ext_{flat}_lib",
        dier_patch / "__fitpack.cc",
        [f"-I{dier_patch}", f"-I{itp_dir}", f"-I{itp_dir / 'src'}", *blas_flags],
    )
    flat, pyinit = reg_ext("scipy.interpolate._fitpack")
    add_c(f"ext_{flat}_mod", itp_dir / "src" / "_fitpackmodule.c", [pyinit, f"-I{itp_dir / 'src'}"])
    add_c(f"ext_{flat}_dfit", itp_dir / "src" / "dfitpack.c", [f"-I{itp_dir / 'src'}"])

    # --- 8. scipy.optimize (13 extensions) ---
    opt_dir = SCIPY_PKG / "optimize"
    flat, pyinit = reg_ext("scipy.optimize._direct")
    for s in (
        "_direct/direct_wrap.c",
        "_direct/DIRect.c",
        "_direct/DIRserial.c",
        "_direct/DIRsubrout.c",
        "_directmodule.c",
    ):
        extra = [pyinit] if s == "_directmodule.c" else []
        add_c(f"ext_{flat}_{Path(s).stem}", opt_dir / s, [*extra, f"-I{opt_dir}", *lib_inc])
    flat, pyinit = reg_ext("scipy.optimize._minpack")
    add_c(
        f"ext_{flat}_mod", opt_dir / "_minpackmodule.c", [pyinit, f"-I{opt_dir / 'src'}", *lib_inc]
    )
    add_c(f"ext_{flat}_lib", opt_dir / "src" / "minpack.c", [f"-I{opt_dir / 'src'}", *lib_inc])
    flat, pyinit = reg_ext("scipy.optimize._lsap")
    add_c(
        f"ext_{flat}_mod",
        opt_dir / "_lsapmodule.c",
        [pyinit, f"-I{opt_dir / 'rectangular_lsap'}", *lib_inc],
    )
    add_cpp(
        f"ext_{flat}_lib",
        opt_dir / "rectangular_lsap" / "rectangular_lsap.cpp",
        [f"-I{opt_dir / 'rectangular_lsap'}", *lib_inc],
    )
    flat, pyinit = reg_ext("scipy.optimize._zeros")
    add_c(f"ext_{flat}_mod", opt_dir / "_zerosmodule.c", [pyinit, f"-I{opt_dir / 'Zeros'}"])
    for s in ("bisect.c", "brenth.c", "brentq.c", "ridder.c"):
        add_c(f"ext_{flat}_{Path(s).stem}", opt_dir / "Zeros" / s, [f"-I{opt_dir / 'Zeros'}"])
    flat, pyinit = reg_ext("scipy.optimize._lbfgsb")
    add_c(
        f"ext_{flat}_mod",
        opt_dir / "_lbfgsbmodule.c",
        [pyinit, f"-I{opt_dir / 'src'}", *blas_flags],
    )
    add_c(f"ext_{flat}_lib", opt_dir / "src" / "lbfgsb.c", [f"-I{opt_dir / 'src'}", *blas_flags])
    add_pyx(
        "scipy.optimize._moduleTNC",
        opt_dir / "tnc" / "_moduleTNC.pyx",
        extra=[*cy_base, f"-I{opt_dir / 'tnc'}"],
    )
    add_c("opt_tnc_c", opt_dir / "tnc" / "tnc.c", [f"-I{opt_dir / 'tnc'}"])
    flat, pyinit = reg_ext("scipy.optimize._pava_pybind")
    add_cpp(f"ext_{flat}", BRIDGES_DIR / "parru_pava.cpp", [pyinit], opt_o2=True)
    add_pyx("scipy.optimize._group_columns", opt_dir / "_group_columns.pyx", extra=cy_base)
    add_pyx("scipy.optimize._bglu_dense", opt_dir / "_bglu_dense.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.optimize._slsqplib")
    add_c(
        f"ext_{flat}_mod", opt_dir / "_slsqpmodule.c", [pyinit, f"-I{opt_dir / 'src'}", *blas_flags]
    )
    add_c(f"ext_{flat}_slsqp", opt_dir / "src" / "slsqp.c", [f"-I{opt_dir / 'src'}", *blas_flags])
    add_c(f"ext_{flat}_nnls", opt_dir / "src" / "nnls.c", [f"-I{opt_dir / 'src'}", *blas_flags])
    add_pyx(
        "scipy.optimize._lsq.givens_elimination",
        opt_dir / "_lsq" / "givens_elimination.pyx",
        extra=cy_base,
    )
    add_pyx(
        "scipy.optimize._trlib._trlib",
        opt_dir / "_trlib" / "_trlib.pyx",
        extra=[*cy_base, f"-I{opt_dir / '_trlib'}", *blas_flags],
    )
    for s in (
        "trlib_krylov.c",
        "trlib_eigen_inverse.c",
        "trlib_leftmost.c",
        "trlib_quadratic_zero.c",
        "trlib_tri_factor.c",
    ):
        add_c(
            f"opt_trlib_{Path(s).stem}",
            opt_dir / "_trlib" / s,
            [f"-I{opt_dir / '_trlib'}", *lib_inc, *blas_flags],
        )
    add_pyx(
        "scipy.optimize.cython_optimize._zeros",
        GEN_DIR / "optimize_cy" / "_zeros.pyx",
        extra=[
            *cy_base,
            f"-I{opt_dir / 'cython_optimize'}",
            f"-I{opt_dir}",
            "-Dbisect=parru_cy_bisect",
            "-Dridder=parru_cy_ridder",
            "-Dbrenth=parru_cy_brenth",
            "-Dbrentq=parru_cy_brentq",
        ],
    )

    # --- 9. scipy.sparse (2) + csgraph (7) + linalg (3) ---
    sp_dir = SCIPY_PKG / "sparse"
    add_pyx("scipy.sparse._csparsetools", GEN_DIR / "sparse" / "_csparsetools.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.sparse._sparsetools")
    spt_patch = PATCH_DIR / "sparsetools"
    spt_inc = [
        f"-I{spt_patch}",
        f"-I{GEN_DIR / 'sparsetools'}",
        f"-I{sp_dir / 'sparsetools'}",
        *bu_inc,
    ]
    for s in ("bsr.cxx", "csc.cxx", "csr.cxx", "other.cxx", "sparsetools.cxx"):
        extra = [pyinit] if s == "sparsetools.cxx" else []
        add_cpp(f"ext_{flat}_{Path(s).stem}", spt_patch / s, [*extra, *spt_inc])
    csg_dir = sp_dir / "csgraph"
    for name in ("_flow", "_matching", "_min_spanning_tree", "_reordering", "_tools"):
        add_pyx(f"scipy.sparse.csgraph.{name}", csg_dir / f"{name}.pyx", extra=cy_base)
    for name in ("_shortest_path", "_traversal"):
        add_pyx(f"scipy.sparse.csgraph.{name}", csg_dir / f"{name}.pyx", is_cpp=True, extra=cy_base)
    flat, pyinit = reg_ext("scipy.sparse.linalg._dsolve._superlu")
    dsolve_dir = PATCH_DIR / "superlu_dsolve"
    for s in ("_superlumodule.c", "_superlu_utils.c", "_superluobject.c"):
        extra = [pyinit] if s == "_superlumodule.c" else []
        add_c(
            f"ext_{flat}_{Path(s).stem}",
            dsolve_dir / s,
            [
                *extra,
                f"-I{dsolve_dir}",
                f"-I{sp_dir / 'linalg' / '_dsolve'}",
                *slu_inc,
                *blas_flags,
            ],
        )
    flat, pyinit = reg_ext("scipy.sparse.linalg._eigen.arpack._arpacklib")
    arp_dir = sp_dir / "linalg" / "_eigen" / "arpack"
    arp_inc = [
        f"-I{arp_dir}",
        f"-I{arp_dir / 'arnaud' / 'include'}",
        "-DARNAUD_HAS_BLAS_CONFIG",
        *blas_flags,
    ]
    add_c(f"ext_{flat}_mod", arp_dir / "_arpackmodule.c", [pyinit, *arp_inc])
    for s in (
        "arnaud_n_single.c",
        "arnaud_n_double.c",
        "arnaud_n_single_complex.c",
        "arnaud_n_double_complex.c",
        "arnaud_s_single.c",
        "arnaud_s_double.c",
    ):
        add_c(f"ext_{flat}_{Path(s).stem}", arp_dir / "arnaud" / "src" / s, arp_inc)
    flat, pyinit = reg_ext("scipy.sparse.linalg._propack")
    pro_dir = sp_dir / "linalg" / "_propack"
    pro_inc = [
        f"-I{pro_dir / 'PROPACK' / 'include'}",
        f"-I{pro_dir / 'PROPACK' / 'src' / 'include'}",
        *lib_inc,
        *blas_flags,
    ]
    add_c(f"ext_{flat}_mod", pro_dir / "_propackmodule.c", [pyinit, *pro_inc])
    for s in (
        "common.c",
        "gemm_overwrite.c",
        "getu0.c",
        "gs.c",
        "lanbpro.c",
        "lansvd_irl.c",
        "lansvd.c",
        "ritzvec.c",
    ):
        add_c(f"ext_{flat}_{Path(s).stem}", pro_dir / "PROPACK" / "src" / s, pro_inc)

    # --- 10. scipy.spatial (3) + distance (2) + transform (2) ---
    spat_dir = SCIPY_PKG / "spatial"
    qh_inc = [f"-I{spat_dir}", f"-I{SUBPROJ / 'qhull_r'}", f"-I{qhull_dir}", *lib_inc, *bu_inc]
    add_pyx("scipy.spatial._qhull", spat_dir / "_qhull.pyx", extra=[*cy_base, *qh_inc])
    add_c("spat_qhull_misc", spat_dir / "qhull_misc.c", qh_inc)
    ckd_dir = spat_dir / "ckdtree" / "src"
    ckd_patch = PATCH_DIR / "ckdtree"
    add_pyx(
        "scipy.spatial._ckdtree",
        spat_dir / "_ckdtree.pyx",
        is_cpp=True,
        extra=[*cy_base, f"-I{ckd_patch}", f"-I{ckd_dir}"],
    )
    for s in (
        "build.cxx",
        "count_neighbors.cxx",
        "query.cxx",
        "query_ball_point.cxx",
        "query_ball_tree.cxx",
        "query_pairs.cxx",
        "sparse_distances.cxx",
    ):
        add_cpp(
            f"spat_ckd_{Path(s).stem}",
            ckd_patch / s,
            [f"-I{ckd_patch}", f"-I{ckd_dir}", *lib_inc, *bu_inc],
        )
    add_pyx("scipy.spatial._voronoi", spat_dir / "_voronoi.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.spatial.distance._distance_wrap")
    add_c(f"ext_{flat}", spat_dir / "distance" / "src" / "distance_wrap.c", [pyinit, *lib_inc])
    add_pyx(
        "scipy.spatial.distance._hausdorff", spat_dir / "distance" / "_hausdorff.pyx", extra=cy_base
    )
    add_pyx(
        "scipy.spatial.transform._rotation_cy",
        spat_dir / "transform" / "_rotation_cy.pyx",
        extra=cy_base,
    )
    add_pyx(
        "scipy.spatial.transform._rigid_transform_cy",
        spat_dir / "transform" / "_rigid_transform_cy.pyx",
        extra=cy_base,
    )

    # --- 11. scipy.signal (7 extensions) ---
    sig_dir = SCIPY_PKG / "signal"
    flat, pyinit = reg_ext("scipy.signal._sigtools")
    for s in (
        "_firfilter.cc",
        "_sigtoolsmodule.cc",
        "_medianfilter.cc",
        "_lfilter.cc",
        "_correlate_nd.cc",
    ):
        extra = [pyinit] if s == "_sigtoolsmodule.cc" else []
        add_cpp(f"ext_{flat}_{Path(s).stem}", sig_dir / s, [*extra, f"-I{sig_dir}", *bu_inc])
    add_pyx("scipy.signal._max_len_seq_inner", sig_dir / "_max_len_seq_inner.pyx", extra=cy_base)
    add_pyx("scipy.signal._peak_finding_utils", sig_dir / "_peak_finding_utils.pyx", extra=cy_base)
    add_pyx("scipy.signal._sosfilt", sig_dir / "_sosfilt.pyx", extra=cy_base)
    add_pyx("scipy.signal._upfirdn_apply", sig_dir / "_upfirdn_apply.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.signal._spline")
    add_cpp(f"ext_{flat}", sig_dir / "_splinemodule.cc", [pyinit, f"-I{sig_dir}"])
    flat, pyinit = reg_ext("scipy.signal._fftconv")
    add_cpp(f"ext_{flat}", BRIDGES_DIR / "parru_fftconv.cpp", [pyinit, f"-I{sig_dir}", *ducc_inc])

    # --- 12. scipy.ndimage (3 extensions) ---
    ndi_dir = SCIPY_PKG / "ndimage"
    flat, pyinit = reg_ext("scipy.ndimage._nd_image")
    for s in (
        "nd_image.c",
        "ni_filters.c",
        "ni_fourier.c",
        "ni_interpolation.c",
        "ni_measure.c",
        "ni_morphology.c",
        "ni_splines.c",
        "ni_support.c",
    ):
        extra = [pyinit] if s == "nd_image.c" else []
        add_c(
            f"ext_{flat}_{Path(s).stem}",
            ndi_dir / "src" / s,
            [*extra, f"-I{ndi_dir / 'src'}", *lib_inc, *bu_inc],
        )
    add_pyx("scipy.ndimage._ni_label", ndi_dir / "src" / "_ni_label.pyx", extra=cy_base)
    flat, pyinit = reg_ext("scipy.ndimage._rank_filter_1d")
    add_cpp(f"ext_{flat}", PATCH_DIR / "_rank_filter_1d.cpp", [pyinit, f"-I{ndi_dir / 'src'}"])

    # --- 13. scipy.stats (9 extensions) ---
    st_dir = SCIPY_PKG / "stats"
    add_pyx("scipy.stats._stats", st_dir / "_stats.pyx", extra=cy_base)
    add_pyx(
        "scipy.stats._ansari_swilk_statistics",
        st_dir / "_ansari_swilk_statistics.pyx",
        extra=cy_base,
    )
    add_pyx("scipy.stats._sobol", st_dir / "_sobol.pyx", extra=cy_base)
    add_pyx("scipy.stats._qmc_cy", PATCH_DIR / "_qmc_cy.pyx", is_cpp=True, extra=cy_base)
    add_pyx(
        "scipy.stats._biasedurn",
        st_dir / "_biasedurn.pyx",
        is_cpp=True,
        extra=[
            *cy_base,
            "-DR_BUILD",
            f"-I{st_dir}",
            f"-I{st_dir / 'biasedurn'}",
            f"-I{st_dir / 'libnpyrandom'}",
        ],
    )
    for s in ("fnchyppr.cpp", "impls.cpp", "stoc1.cpp", "stoc3.cpp", "wnchyppr.cpp"):
        src = PATCH_DIR / "biasedurn_impls.cpp" if s == "impls.cpp" else (st_dir / "biasedurn" / s)
        add_cpp(
            f"st_bu_{Path(s).stem}",
            src,
            ["-DR_BUILD", f"-I{st_dir / 'biasedurn'}", f"-I{st_dir / 'libnpyrandom'}"],
        )
    add_pyx("scipy.stats._qmvnt_cy", st_dir / "_qmvnt_cy.pyx", is_cpp=True, extra=cy_base)
    add_pyx(
        "scipy.stats._levy_stable.levyst",
        st_dir / "_levy_stable" / "levyst.pyx",
        extra=[*cy_base, f"-I{st_dir / '_levy_stable'}"],
    )
    add_c(
        "st_levyst_c",
        st_dir / "_levy_stable" / "c_src" / "levyst.c",
        [f"-I{st_dir / '_levy_stable' / 'c_src'}"],
    )
    add_pyx(
        "scipy.stats._rcont.rcont",
        st_dir / "_rcont" / "rcont.pyx",
        extra=[*cy_base, f"-I{st_dir / '_rcont'}", f"-I{st_dir / 'libnpyrandom'}"],
    )
    add_c("st_rcont_c", st_dir / "_rcont" / "_rcont.c", [f"-I{st_dir / 'libnpyrandom'}"])
    # NOTE: libnpyrandom/{logfactorial.c,distributions.c} are already in libparru_numpy_*.a!
    add_pyx(
        "scipy.stats._unuran.unuran_wrapper",
        st_dir / "_unuran" / "unuran_wrapper.pyx",
        extra=[*cy_base, f"-I{st_dir / '_unuran'}", *unur_flags],
    )

    # --- 14. scipy.cluster (3 extensions) ---
    cl_dir = SCIPY_PKG / "cluster"
    add_pyx(
        "scipy.cluster.hierarchy._hierarchy", cl_dir / "hierarchy" / "_hierarchy.pyx", extra=cy_base
    )
    add_pyx(
        "scipy.cluster.hierarchy._optimal_leaf_ordering",
        cl_dir / "hierarchy" / "_optimal_leaf_ordering.pyx",
        extra=cy_base,
    )
    add_pyx("scipy.cluster.vq._vq", cl_dir / "vq" / "_vq.pyx", extra=cy_base)

    # --- 15. scipy.io.matlab (3 extensions) ---
    mat_dir = SCIPY_PKG / "io" / "matlab"
    add_pyx("scipy.io.matlab._streams", mat_dir / "_streams.pyx", extra=cy_base)
    add_pyx("scipy.io.matlab._mio_utils", mat_dir / "_mio_utils.pyx", extra=cy_base)
    add_pyx(
        "scipy.io.matlab._mio5_utils", mat_dir / "_mio5_utils.pyx", extra=[*cy_base, f"-I{mat_dir}"]
    )

    return jobs, exts


def _write_inittab_and_inventory(scipy_exts: list[tuple[str, str]]) -> tuple[Path, Path]:
    all_exts = NUMPY_EXTENSIONS + scipy_exts
    # Sanity check uniqueness
    seen_mods: set[str] = set()
    seen_flats: set[str] = set()
    for mod, flat in all_exts:
        if mod in seen_mods:
            raise RuntimeError(f"duplicate mod {mod}")
        if flat in seen_flats:
            raise RuntimeError(f"duplicate flat {flat}")
        seen_mods.add(mod)
        seen_flats.add(flat)

    lines = ['#include "parru_sci_inittab.h"', ""]
    for _mod, flat in all_exts:
        lines.append(f"extern PyObject *Parru_PyInit_{flat}(void);")
    lines.append("")
    lines.append("const ParruSciExtEntry kParruSciExtensions[] = {")
    for mod, flat in all_exts:
        lines.append(f'    {{"{mod}", Parru_PyInit_{flat}}},')
    lines.append("    {NULL, NULL}")
    lines.append("};")
    lines.append("")
    inittab = BUILD_ROOT / "parru_sci_inittab.c"
    _write_if_changed(inittab, "\n".join(lines))

    inv = {
        "numpy_version": "2.6.0rc1",
        "scipy_version": "2.0.0rc1",
        "fortran_files": 0,
        "faer_used": False,
        "wasi_libc_used": False,
        "numpy_extension_count": len(NUMPY_EXTENSIONS),
        "scipy_extension_count": len(scipy_exts),
        "total_extension_count": len(all_exts),
        "numpy_extensions": [m for m, _ in NUMPY_EXTENSIONS],
        "scipy_extensions": [m for m, _ in scipy_exts],
        "excluded_extensions": EXCLUDED_EXTENSIONS,
        "math_libraries": MATH_LIBRARIES,
    }
    inv_path = BUILD_ROOT / "scipy_inventory.json"
    _write_if_changed(inv_path, json.dumps(inv, indent=2) + "\n")
    return inittab, inv_path


def _verify_no_v128(objdump: str, archive: Path) -> int:
    res = subprocess.run([objdump, "-d", str(archive)], check=True, capture_output=True, text=True)
    v128_lines = sum(
        1
        for line in res.stdout.splitlines()
        if "v128" in line or "i8x16" in line or "f64x2" in line or "f32x4" in line
    )
    return v128_lines


def _build_variant(
    clang: str,
    clangxx: str,
    ar: str,
    objdump: str,
    jobs: list[tuple[str, Path, bool, list[str], bool]],
    *,
    simd128: bool,
    pic: bool = False,
) -> None:
    tag = "simd128" if simd128 else "scalar"
    pic_tag = "pic-" if pic else ""
    pic_sfx = "_pic" if pic else ""
    pic_flags = ["-fPIC"] if pic else []
    isa = ["-msimd128", "-mno-relaxed-simd"] if simd128 else ["-mno-simd128", "-mno-relaxed-simd"]
    cinc = clang_resource_include(clang)
    obj_dir = BUILD_ROOT / f"obj-{pic_tag}{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)

    common_inc = [
        f"-I{NUMPY_CFG_INC}",
        f"-I{NUMPY_CORE_INC}",
        f"-I{NUMPY_API_INC}",
        f"-I{CPY_ROOT / 'Include'}",
        f"-I{FREESTANDING_DIR}",
    ]
    base_flags = [
        "--target=wasm64-unknown-unknown",
        "-nostdinc",
        "-ffreestanding",
        "-ffunction-sections",
        "-fdata-sections",
        "-fvisibility=hidden",
        *isa,
        *pic_flags,
        "-DNPY_NO_DEPRECATED_API=NPY_2_0_API_VERSION",
        "-D_FILE_OFFSET_BITS=64",
        "-DSCIPY_DISABLE_SIMD=1",
        "-Wno-everything",
        *common_inc,
    ]
    c_flags = [
        "-std=c11",
        "-UHAVE_THREAD_LOCAL",
        "-Dthread_local=",
        *base_flags,
        "-isystem",
        str(SYSROOT_INC),
        "-isystem",
        str(cinc),
    ]
    cpp_flags = [
        "-std=c++17",
        "-fno-exceptions",
        "-fno-rtti",
        "-nostdinc++",
        "-Drestrict=__restrict__",
        *(["-DPARRU_DYLINK_PIC=1", "-fvisibility-inlines-hidden"] if pic else []),
        *base_flags,
        "-isystem",
        str(SYSROOT_CXX_INC),
        "-isystem",
        "/usr/include/c++/13",
        "-isystem",
        "/usr/include/x86_64-linux-gnu/c++/13",
        "-isystem",
        str(SYSROOT_INC),
        "-isystem",
        str(cinc),
    ]

    def compile_one(item: tuple[str, Path, bool, list[str], bool]) -> tuple[Path, str | None]:
        unit, src, is_cpp, extra, opt_o2 = item
        opt = "-O2" if opt_o2 else "-Os"
        vis_tag = ":dylink_vis_hidden" if (pic and is_cpp) else ""
        key = hashlib.sha256(
            f"{unit}:{src}:{is_cpp}:{opt}:{' '.join(extra)}{vis_tag}".encode()
        ).hexdigest()[:10]
        obj = obj_dir / f"{key}_{unit}.o"
        src_mtime = src.stat().st_mtime
        if unit in ("ext_scipy_special__special_ufuncs_0", "ext_scipy_special__gufuncs_0"):
            xsf_np_hdr = PATCH_DIR / "xsf_inc" / "xsf" / "numpy.h"
            if xsf_np_hdr.is_file():
                src_mtime = max(src_mtime, xsf_np_hdr.stat().st_mtime)
        if obj.is_file() and obj.stat().st_mtime >= src_mtime:
            return obj, None
        cc = clangxx if is_cpp else clang
        fl = cpp_flags if is_cpp else c_flags
        res = subprocess.run(
            [cc, opt, *fl, *extra, "-c", str(src), "-o", str(obj)], capture_output=True, text=True
        )
        if res.returncode != 0:
            return obj, f"FAIL {unit} ({src}):\n{res.stderr[:1400]}"
        return obj, None

    workers = max(2, min(8, os.cpu_count() or 4))
    objs: list[Path] = []
    fails: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for obj, err in pool.map(compile_one, jobs):
            if err is not None:
                fails.append(err)
            else:
                objs.append(obj)

    if fails:
        sys.stderr.write(f"{len(fails)}/{len(jobs)} SciPy files failed for {tag}:\n")
        for f in fails[:30]:
            sys.stderr.write(f + "\n---\n")
        raise RuntimeError(f"SciPy {tag} build failed ({len(fails)} errors)")

    OUT_LIB.mkdir(parents=True, exist_ok=True)
    out_a = OUT_LIB / f"libparru_scipy{pic_sfx}_{tag}.a"
    _archive(ar, out_a, objs)
    print(f"BUILT {out_a.relative_to(REPO_ROOT)} ({out_a.stat().st_size} B, {len(objs)} objs)")
    if not simd128:
        v128 = _verify_no_v128(objdump, out_a)
        print(f"  v128_lines({out_a.name}) = {v128}")
        if v128 != 0:
            raise RuntimeError(f"Scalar archive {out_a} contains {v128} SIMD128 instructions!")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("scalar", "simd128", "both"), default="both")
    parser.add_argument(
        "--pic", action="store_true", help="Compile with -fPIC for dylink.0 shared modules"
    )
    args = parser.parse_args()

    clang = find_clang()
    clangxx = find_clangxx()
    ar = find_llvm_tool("llvm-ar")
    objdump = find_llvm_tool("llvm-objdump")
    cython_exe = str(BUILD_VENV / "bin" / "cython")
    print(f"Using clang={clang}, clang++={clangxx}, ar={ar}, cython={cython_exe}")

    _generate_headers_and_codegens()
    _stage_no_exception_patches()
    _prepare_cython_tree()
    jobs, scipy_exts = _collect_jobs(cython_exe)
    inittab, inv_path = _write_inittab_and_inventory(scipy_exts)
    print(
        f"Collected {len(jobs)} SciPy compile units across {len(scipy_exts)} extensions; "
        f"wrote {inittab.relative_to(REPO_ROOT)} and {inv_path.relative_to(REPO_ROOT)}"
    )

    if args.variant in ("scalar", "both"):
        _build_variant(clang, clangxx, ar, objdump, jobs, simd128=False, pic=args.pic)
    if args.variant in ("simd128", "both"):
        _build_variant(clang, clangxx, ar, objdump, jobs, simd128=True, pic=args.pic)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
