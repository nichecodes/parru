#!/usr/bin/env python3
"""Build Phase I Step I5 SciPy 2.0.0rc1 canonical C/C++ scientific bundles (no Fortran, no faer).

Produces 4 verified Wasm64 Component Model bundles:
  1. `openblas_scalar`  — OpenBLAS v0.3.34 + ilayn/semicolon-lapack@13a86851c6 (strict, 0 v128)
  2. `openblas_simd128` — OpenBLAS v0.3.34 kernel/wasm/*128 + semicolon-lapack (dual-gate v128)
  3. `scipy_xsf_scalar` — scipy/xsf@92888e60c07b + SciPy 2.0.0rc1 cdflib/minpack/dop/dfitpack
     + OpenLibm v0.8.8 (strict, 0 v128)
  4. `scipy_xsf_simd128` — same SciPy 2.0.0rc1 stack with portable -msimd128 (dual-gate v128)
"""

import json
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from build_phase_f_bench_artifacts import (
    _compile_openblas_objs,
)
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


def _clang_builtin_include(clang: str) -> Path:
    res = subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()
    return Path(res) / "include"


OPENBLAS_EXPORTS = (
    ExportSpec("parru_openblas_backend_id", "backend-id", (), "s32"),
    ExportSpec("parru_openblas_is_simd128", "is-simd128", (), "s32"),
    ExportSpec("parru_openblas_selftest", "selftest", (("repeats", "s32"),), "s32"),
    ExportSpec("parru_lapack_dgesv_selftest", "dgesv-selftest", (), "s32"),
    ExportSpec("parru_lapack_dpotrf_selftest", "dpotrf-selftest", (), "s32"),
)

XSF_EXPORTS = (
    ExportSpec("parru_xsf_is_simd128", "is-simd128", (), "s32"),
    ExportSpec("parru_xsf_j0", "j0", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_gamma", "gamma", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_gammaln", "gammaln", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_erf", "erf", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_ndtr", "ndtr", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_digamma", "digamma", (("x", "f64"),), "f64"),
    ExportSpec("parru_xsf_digammainv", "digammainv", (("y", "f64"),), "f64"),
    ExportSpec("parru_xsf_beta", "beta", (("a", "f64"), ("b", "f64")), "f64"),
    ExportSpec("parru_scipy2_cdflib_selftest", "cdflib-selftest", (), "s32"),
    ExportSpec("parru_scipy2_minpack_selftest", "minpack-selftest", (), "s32"),
    ExportSpec("parru_scipy2_dop_selftest", "dop-selftest", (), "s32"),
    ExportSpec("parru_scipy2_fitpack_selftest", "fitpack-selftest", (), "s32"),
    ExportSpec("parru_xsf_selftest", "selftest", (("repeats", "s32"),), "s32"),
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
BLAS_DIR = REPO_ROOT / "guest" / "bundles" / "blas_c"
OPENBLAS_TAR = REPO_ROOT / "target" / "phase-f" / "downloads" / "OpenBLAS-0.3.34.tar.gz"
SEMICOLON_LAPACK_DIR = REPO_ROOT / "target" / "phase-i" / "src" / "semicolon-lapack"
SEMICOLON_CBLAS_BRIDGE = BLAS_DIR / "parru_semicolon_cblas_bridge.c"
XSF_INC = REPO_ROOT / "target" / "phase-i" / "src" / "xsf-scipy2" / "include"
SCIPY2_DIR = REPO_ROOT / "target" / "phase-i" / "src" / "scipy-2.0.0rc1"
ARROW_INC = REPO_ROOT / "guest" / "bundles" / "scientific_bridge"
XSF_ENTRY = REPO_ROOT / "guest" / "bundles" / "scipy_xsf" / "parru_scipy_xsf_entry.cpp"
BUILD_DIR = REPO_ROOT / "target" / "phase-i" / "build-scientific"
BUNDLES_ROOT = REPO_ROOT / "target" / "wasm64-bundles"

SEMICOLON_LAPACK_FILES: tuple[str, ...] = (
    "src/d/dgesv.c",
    "src/d/dgetrf.c",
    "src/d/dgetrf2.c",
    "src/d/dgetf2.c",
    "src/d/dgetrs.c",
    "src/d/dlaswp.c",
    "src/d/dpotrf.c",
    "src/d/dpotrf2.c",
    "src/d/dpotf2.c",
    "src/d/disnan.c",
    "src/d/dlaisnan.c",
    "src/lapack_tuning.c",
    "src/lapack_tuning_override.c",
    "src/auxiliary/xerbla.c",
)

SCIPY2_C_FILES: tuple[str, ...] = (
    "cdflib.c",
    "minpack.c",
    "dop.c",
    "dfitpack.c",
)


def _verify_bundle(bundle_dir: Path, *, expect_simd128: bool) -> dict[str, object]:
    strict_cmd = [
        sys.executable,
        "-B",
        str(REPO_ROOT / "tools" / "verify_component.py"),
        "bundle",
        str(bundle_dir / "manifest.json"),
        "--json",
    ]
    strict_proc = subprocess.run(strict_cmd, check=False, capture_output=True, text=True)
    if expect_simd128:
        if strict_proc.returncode == 0:
            raise RuntimeError(
                f"dual-gate violation: strict mode unexpectedly accepted {bundle_dir.name}"
            )
        opt_proc = subprocess.run(
            [*strict_cmd, "--allow-scientific-v128"],
            check=False,
            capture_output=True,
            text=True,
        )
        if opt_proc.returncode != 0:
            raise RuntimeError(
                f"opt-in v128 verify failed for {bundle_dir.name}:\n"
                f"{opt_proc.stderr}\n{opt_proc.stdout}"
            )
        raw_opt = json.loads(opt_proc.stdout)
        if not isinstance(raw_opt, dict):
            raise RuntimeError(f"expected JSON object from verifier for {bundle_dir.name}")
        rep: dict[str, object] = {str(k): v for k, v in raw_opt.items()}
        rep["strict_mode_rejected"] = True
        return rep
    if strict_proc.returncode != 0:
        raise RuntimeError(
            f"strict verify failed for {bundle_dir.name}:\n"
            f"{strict_proc.stderr}\n{strict_proc.stdout}"
        )
    raw_strict = json.loads(strict_proc.stdout)
    if not isinstance(raw_strict, dict):
        raise RuntimeError(f"expected JSON object from verifier for {bundle_dir.name}")
    return {str(k): v for k, v in raw_strict.items()}


def _write_openblas_driver_entry(out_c: Path) -> None:
    out_c.write_text(
        "#include <stdint.h>\n#include <math.h>\n"
        '#include "semicolon_lapack_double.h"\n'
        "extern int32_t parru_blas_backend_id(void);\n"
        "extern int32_t parru_blas_is_simd128(void);\n"
        "extern double parru_ddot(int64_t n, const double *x, const double *y);\n"
        "extern void parru_dgemm_nn(int64_t m, int64_t n, int64_t k, double alpha, "
        "const double *a, int64_t lda, const double *b, int64_t ldb, "
        "double beta, double *c, int64_t ldc);\n"
        '__attribute__((visibility("default"), export_name("parru_openblas_backend_id")))\n'
        "int32_t parru_openblas_backend_id(void) { return parru_blas_backend_id(); }\n"
        '__attribute__((visibility("default"), export_name("parru_openblas_is_simd128")))\n'
        "int32_t parru_openblas_is_simd128(void) { return parru_blas_is_simd128(); }\n"
        '__attribute__((visibility("default"), export_name("parru_lapack_dgesv_selftest")))\n'
        "int32_t parru_lapack_dgesv_selftest(void) {\n"
        "    /* Col-major 4x4 non-symmetric A with exact solution x = [1, 2, 3, 4]. */\n"
        "    double a0[16] = { 2, 1, 3, 1,  1, 4, 2, 3,  1, 2, 5, 1,  3, 1, 1, 6 };\n"
        "    double a[16];\n"
        "    double x_true[4] = {1.0, 2.0, 3.0, 4.0};\n"
        "    double b[4] = {0.0, 0.0, 0.0, 0.0};\n"
        "    double b0[4];\n"
        "    for (int i = 0; i < 16; i++) a[i] = a0[i];\n"
        "    for (int i = 0; i < 4; i++) {\n"
        "        for (int j = 0; j < 4; j++) b[i] += a0[i + j * 4] * x_true[j];\n"
        "        b0[i] = b[i];\n"
        "    }\n"
        "    INT ipiv[4] = {0}; INT info = 0;\n"
        "    dgesv(4, 1, a, 4, ipiv, b, 4, &info);\n"
        "    if (info != 0) return -1;\n"
        "    for (int i = 0; i < 4; i++) {\n"
        "        double ax = 0.0;\n"
        "        for (int j = 0; j < 4; j++) ax += a0[i + j * 4] * b[j];\n"
        "        if (fabs(ax - b0[i]) > 1e-12) return -2;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        '__attribute__((visibility("default"), export_name("parru_lapack_dpotrf_selftest")))\n'
        "int32_t parru_lapack_dpotrf_selftest(void) {\n"
        "    /* Col-major 4x4 SPD matrix A. */\n"
        "    double a0[16] = { 10, 2, 1, 0,  2, 9, 3, 1,  1, 3, 8, 2,  0, 1, 2, 7 };\n"
        "    double l[16];\n"
        "    for (int i = 0; i < 16; i++) l[i] = a0[i];\n"
        "    INT info = 0;\n"
        '    dpotrf("L", 4, l, 4, &info);\n'
        "    if (info != 0) return -1;\n"
        "    for (int j = 0; j < 4; j++) {\n"
        "        for (int i = 0; i < 4; i++) {\n"
        "            double sum = 0.0;\n"
        "            for (int k = 0; k < 4; k++) {\n"
        "                double lik = (i >= k) ? l[i + k * 4] : 0.0;\n"
        "                double ljk = (j >= k) ? l[j + k * 4] : 0.0;\n"
        "                sum += lik * ljk;\n"
        "            }\n"
        "            if (fabs(sum - a0[i + j * 4]) > 1e-12) return -2;\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        '__attribute__((visibility("default"), export_name("parru_openblas_selftest")))\n'
        "int32_t parru_openblas_selftest(int32_t repeats) {\n"
        "    int32_t r = repeats > 0 ? repeats : 1;\n"
        "    double a[16], b[16], c[16];\n"
        "    for (int i = 0; i < 16; i++) { "
        "a[i] = (double)(i + 1); b[i] = (i % 5 == 0) ? 1.0 : 0.0; c[i] = 0.0; }\n"
        "    double x[4] = {1.0, 2.0, 3.0, 4.0};\n"
        "    double y[4] = {5.0, 6.0, 7.0, 8.0};\n"
        "    for (int32_t k = 0; k < r; k++) {\n"
        "        double dot = parru_ddot(4, x, y);\n"
        "        if (fabs(dot - 70.0) > 1e-12) return -1;\n"
        "        parru_dgemm_nn(4, 4, 4, 1.0, a, 4, b, 4, 0.0, c, 4);\n"
        "        for (int i = 0; i < 16; i++) { if (fabs(c[i] - a[i]) > 1e-12) return -2; }\n"
        "    }\n"
        "    if (parru_lapack_dgesv_selftest() != 0) return -3;\n"
        "    if (parru_lapack_dpotrf_selftest() != 0) return -4;\n"
        "    return 0;\n"
        "}\n"
    )


def _write_cxx_freestanding_shims(inc_dir: Path) -> None:
    """Minimal freestanding C++ headers for header-only xsf v0.2.2 (-fno-exceptions -fno-rtti)."""
    inc_dir.mkdir(parents=True, exist_ok=True)
    # Use system libstdc++ / clang++ headers ONLY for pure compile-time type_traits/limits/cmath
    # via explicit minimal shims (zero host libc/libstdc++ object linkage!).
    (inc_dir / "complex").write_text(
        '#pragma once\nextern "C" {\n#include <math.h>\n}\n'
        "namespace std {\n"
        "template<typename T> class complex {\n"
        "  T re_, im_;\n"
        "public:\n"
        "  constexpr complex(T r = T{}, T i = T{}) : re_(r), im_(i) {}\n"
        "  template<typename U> constexpr explicit complex(const complex<U>& o)"
        " : re_(static_cast<T>(o.real())), im_(static_cast<T>(o.imag())) {}\n"
        "  constexpr T real() const { return re_; }\n"
        "  constexpr T imag() const { return im_; }\n"
        "  void real(T r) { re_ = r; }\n"
        "  void imag(T i) { im_ = i; }\n"
        "  constexpr complex operator+(const complex& o) const"
        " { return {re_+o.re_, im_+o.im_}; }\n"
        "  constexpr complex operator-(const complex& o) const"
        " { return {re_-o.re_, im_-o.im_}; }\n"
        "  constexpr complex operator-() const { return {-re_, -im_}; }\n"
        "  constexpr complex operator*(const complex& o) const"
        " { return {re_*o.re_-im_*o.im_, re_*o.im_+im_*o.re_}; }\n"
        "  constexpr complex operator*(T s) const { return {re_*s, im_*s}; }\n"
        "  constexpr complex operator/(const complex& o) const"
        " { T d=o.re_*o.re_+o.im_*o.im_; return {(re_*o.re_+im_*o.im_)/d,"
        " (im_*o.re_-re_*o.im_)/d}; }\n"
        "  constexpr complex operator/(T s) const { return {re_/s, im_/s}; }\n"
        "  complex& operator+=(const complex& o) { re_+=o.re_; im_+=o.im_; return *this; }\n"
        "  complex& operator-=(const complex& o) { re_-=o.re_; im_-=o.im_; return *this; }\n"
        "  complex& operator*=(const complex& o) { *this = *this * o; return *this; }\n"
        "  complex& operator/=(const complex& o) { *this = *this / o; return *this; }\n"
        "  constexpr bool operator==(const complex& o) const"
        " { return re_==o.re_ && im_==o.im_; }\n"
        "  constexpr bool operator!=(const complex& o) const { return !(*this == o); }\n"
        "};\n"
        "template<typename T> constexpr complex<T> operator+(T a, const complex<T>& b)"
        " { return {a+b.real(), b.imag()}; }\n"
        "template<typename T> constexpr complex<T> operator-(T a, const complex<T>& b)"
        " { return {a-b.real(), -b.imag()}; }\n"
        "template<typename T> constexpr complex<T> operator*(T a, const complex<T>& b)"
        " { return {a*b.real(), a*b.imag()}; }\n"
        "template<typename T> constexpr complex<T> operator/(T a, const complex<T>& b)"
        " { return complex<T>(a) / b; }\n"
        "template<typename T> constexpr bool operator==(T a, const complex<T>& b)"
        " { return b.real() == a && b.imag() == T{}; }\n"
        "template<typename T> constexpr bool operator==(const complex<T>& a, T b)"
        " { return a.real() == b && a.imag() == T{}; }\n"
        "template<typename T> constexpr T real(const complex<T>& z) { return z.real(); }\n"
        "template<typename T> constexpr T imag(const complex<T>& z) { return z.imag(); }\n"
        "template<typename T> constexpr complex<T> conj(const complex<T>& z)"
        " { return {z.real(), -z.imag()}; }\n"
        "template<typename T> inline T abs(const complex<T>& z)"
        " { return hypot(z.real(), z.imag()); }\n"
        "template<typename T> inline T norm(const complex<T>& z)"
        " { return z.real()*z.real() + z.imag()*z.imag(); }\n"
        "template<typename T> inline T arg(const complex<T>& z)"
        " { return atan2(z.imag(), z.real()); }\n"
        "template<typename T> inline complex<T> exp(const complex<T>& z)"
        " { T e = ::exp(z.real()); return {e*::cos(z.imag()), e*::sin(z.imag())}; }\n"
        "template<typename T> inline complex<T> log(const complex<T>& z)"
        " { return {::log(abs(z)), arg(z)}; }\n"
        "template<typename T> inline complex<T> sqrt(const complex<T>& z)"
        " { T r = abs(z); T x = ::sqrt((r+z.real())/2);"
        " T y = ::copysign(::sqrt((r-z.real())/2), z.imag()); return {x, y}; }\n"
        "template<typename T> inline complex<T> sin(const complex<T>& z)"
        " { return {::sin(z.real())*::cosh(z.imag()), ::cos(z.real())*::sinh(z.imag())}; }\n"
        "template<typename T> inline complex<T> cos(const complex<T>& z)"
        " { return {::cos(z.real())*::cosh(z.imag()), -::sin(z.real())*::sinh(z.imag())}; }\n"
        "template<typename T> inline complex<T> sinh(const complex<T>& z)"
        " { return {::sinh(z.real())*::cos(z.imag()), ::cosh(z.real())*::sin(z.imag())}; }\n"
        "template<typename T> inline complex<T> cosh(const complex<T>& z)"
        " { return {::cosh(z.real())*::cos(z.imag()), ::sinh(z.real())*::sin(z.imag())}; }\n"
        "template<typename T> inline complex<T> pow(const complex<T>& z, const complex<T>& w)"
        " { return exp(w * log(z)); }\n"
        "template<typename T> inline complex<T> pow(const complex<T>& z, T w)"
        " { return exp(w * log(z)); }\n"
        "template<typename T> inline complex<T> pow(const complex<T>& z, int w)"
        " { return exp(static_cast<T>(w) * log(z)); }\n"
        "template<typename T> inline complex<T> pow(const complex<T>& z, unsigned int w)"
        " { return exp(static_cast<T>(w) * log(z)); }\n"
        "template<typename T> inline complex<T> polar(T r, T theta = T{})"
        " { return {r*::cos(theta), r*::sin(theta)}; }\n"
        "}\n"
    )
    (inc_dir / "cmath").write_text(
        '#pragma once\nextern "C" {\n#include <math.h>\n}\n'
        "#undef isinf\n#undef isnan\n#undef isfinite\n#undef signbit\n"
        "namespace std {\n"
        "using ::fabs; using ::fabsf; using ::fmod; using ::remainder; using ::copysign;\n"
        "using ::exp; using ::exp2; using ::expm1; using ::log; using ::log2;"
        " using ::log10; using ::log1p;\n"
        "using ::pow; using ::sqrt; using ::cbrt; using ::hypot;\n"
        "using ::sin; using ::cos; using ::tan; using ::asin; using ::acos;"
        " using ::atan; using ::atan2;\n"
        "using ::sinh; using ::cosh; using ::tanh; using ::asinh; using ::acosh; using ::atanh;\n"
        "using ::erf; using ::erfc; using ::tgamma; using ::lgamma;\n"
        "using ::ceil; using ::floor; using ::trunc; using ::round;"
        " using ::rint; using ::nearbyint;\n"
        "using ::frexp; using ::ldexp; using ::modf; using ::scalbn; using ::nextafter;\n"
        "using ::fmax; using ::fmin; using ::fma;\n"
        "inline bool isinf(double x) { return __builtin_isinf(x) != 0; }\n"
        "inline bool isinf(float x) { return __builtin_isinf(x) != 0; }\n"
        "inline bool isnan(double x) { return __builtin_isnan(x) != 0; }\n"
        "inline bool isnan(float x) { return __builtin_isnan(x) != 0; }\n"
        "inline bool isfinite(double x) { return __builtin_isfinite(x) != 0; }\n"
        "inline bool isfinite(float x) { return __builtin_isfinite(x) != 0; }\n"
        "inline bool signbit(double x) { return __builtin_signbit(x) != 0; }\n"
        "inline bool signbit(float x) { return __builtin_signbit(x) != 0; }\n"
        "inline double abs(double x) { return ::fabs(x); }\n"
        "inline float abs(float x) { return ::fabsf(x); }\n"
        "inline int abs(int x) { return x < 0 ? -x : x; }\n"
        "inline long abs(long x) { return x < 0 ? -x : x; }\n"
        "inline double max(double a, double b) { return a > b ? a : b; }\n"
        "inline double min(double a, double b) { return a < b ? a : b; }\n"
        "}\n"
    )
    (inc_dir / "cstdlib").write_text(
        '#pragma once\nextern "C" {\n#include <stdlib.h>\n}\n'
        "namespace std { using ::size_t; using ::ptrdiff_t; using ::malloc;"
        " using ::free; using ::calloc; using ::realloc;"
        " inline long long abs(long long x){return x<0?-x:x;} }\n"
    )
    (inc_dir / "new").write_text(
        '#pragma once\nextern "C" {\n#include <stddef.h>\n#include <stdlib.h>\n}\n'
        "namespace std { struct nothrow_t {}; inline constexpr nothrow_t nothrow{}; }\n"
        "inline void* operator new(size_t n, const std::nothrow_t&) noexcept"
        " { return malloc(n); }\n"
        "inline void* operator new[](size_t n, const std::nothrow_t&) noexcept"
        " { return malloc(n); }\n"
        "inline void operator delete(void* p) noexcept { free(p); }\n"
        "inline void operator delete(void* p, size_t) noexcept { free(p); }\n"
        "inline void operator delete[](void* p) noexcept { free(p); }\n"
        "inline void operator delete[](void* p, size_t) noexcept { free(p); }\n"
    )
    (inc_dir / "memory").write_text(
        '#pragma once\n#include <cstddef>\nextern "C" {\n#include <stdlib.h>\n}\n'
        "namespace std {\n"
        "template<typename T> class unique_ptr {\n"
        "  T* p_;\n"
        "public:\n"
        "  explicit unique_ptr(T* p = nullptr) noexcept : p_(p) {}\n"
        "  ~unique_ptr() { delete p_; }\n"
        "  T* get() const noexcept { return p_; }\n"
        "  explicit operator bool() const noexcept { return p_ != nullptr; }\n"
        "};\n"
        "template<typename T> class unique_ptr<T[]> {\n"
        "  T* p_;\n"
        "public:\n"
        "  explicit unique_ptr(T* p = nullptr) noexcept : p_(p) {}\n"
        "  unique_ptr(unique_ptr&& o) noexcept : p_(o.p_) { o.p_ = nullptr; }\n"
        "  unique_ptr& operator=(unique_ptr&& o) noexcept"
        " { if (this != &o) { free(p_); p_ = o.p_; o.p_ = nullptr; } return *this; }\n"
        "  ~unique_ptr() { free(p_); }\n"
        "  T* get() const noexcept { return p_; }\n"
        "  T& operator[](size_t i) const noexcept { return p_[i]; }\n"
        "  explicit operator bool() const noexcept { return p_ != nullptr; }\n"
        "  friend bool operator==(const unique_ptr& u, nullptr_t) noexcept"
        " { return u.p_ == nullptr; }\n"
        "  friend bool operator!=(const unique_ptr& u, nullptr_t) noexcept"
        " { return u.p_ != nullptr; }\n"
        "};\n"
        "}\n"
    )
    (inc_dir / "cstdint").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "namespace std { using ::int8_t; using ::int16_t; using ::int32_t; using ::int64_t;"
        " using ::uint8_t; using ::uint16_t; using ::uint32_t; using ::uint64_t;"
        " using ::intptr_t; using ::uintptr_t; }\n"
    )
    (inc_dir / "cstddef").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "namespace std { using ::size_t; using ::ptrdiff_t;"
        " using nullptr_t = decltype(nullptr); }\n"
    )
    (inc_dir / "cstring").write_text(
        '#pragma once\nextern "C" {\n#include <string.h>\n}\n'
        "namespace std { using ::memcpy; using ::memmove; using ::memset;"
        " using ::memcmp; using ::strlen; }\n"
    )
    (inc_dir / "cfloat").write_text("#pragma once\n#include <float.h>\n")
    (inc_dir / "cstdio").write_text(
        '#pragma once\nextern "C" {\n#include <stdio.h>\n}\n'
        "namespace std { using ::FILE; using ::printf; using ::snprintf; }\n"
    )
    (inc_dir / "climits").write_text("#pragma once\n#include <limits.h>\n")
    (inc_dir / "cassert").write_text("#pragma once\n#define assert(x) ((void)0)\n")
    (inc_dir / "limits").write_text(
        "#pragma once\n#include <float.h>\n#include <limits.h>\n"
        "namespace std {\n"
        "template<typename T> struct numeric_limits {\n"
        "  static constexpr bool is_specialized = false;\n"
        "  static constexpr T max() noexcept { return T{}; }\n"
        "  static constexpr T min() noexcept { return T{}; }\n"
        "  static constexpr T lowest() noexcept { return T{}; }\n"
        "  static constexpr T epsilon() noexcept { return T{}; }\n"
        "  static constexpr T infinity() noexcept { return T{}; }\n"
        "  static constexpr T quiet_NaN() noexcept { return T{}; }\n"
        "};\n"
        "template<> struct numeric_limits<double> {\n"
        "  static constexpr bool is_specialized = true;\n"
        "  static constexpr bool is_signed = true;\n"
        "  static constexpr bool is_integer = false;\n"
        "  static constexpr int digits = DBL_MANT_DIG;\n"
        "  static constexpr int max_exponent = DBL_MAX_EXP;\n"
        "  static constexpr int min_exponent = DBL_MIN_EXP;\n"
        "  static constexpr double max() noexcept { return DBL_MAX; }\n"
        "  static constexpr double min() noexcept { return DBL_MIN; }\n"
        "  static constexpr double lowest() noexcept { return -DBL_MAX; }\n"
        "  static constexpr double epsilon() noexcept { return DBL_EPSILON; }\n"
        "  static constexpr double denorm_min() noexcept { return __DBL_DENORM_MIN__; }\n"
        "  static constexpr double infinity() noexcept { return __builtin_huge_val(); }\n"
        '  static constexpr double quiet_NaN() noexcept { return __builtin_nan(""); }\n'
        "};\n"
        "template<> struct numeric_limits<float> {\n"
        "  static constexpr bool is_specialized = true;\n"
        "  static constexpr bool is_signed = true;\n"
        "  static constexpr bool is_integer = false;\n"
        "  static constexpr int digits = FLT_MANT_DIG;\n"
        "  static constexpr int max_exponent = FLT_MAX_EXP;\n"
        "  static constexpr int min_exponent = FLT_MIN_EXP;\n"
        "  static constexpr float max() noexcept { return FLT_MAX; }\n"
        "  static constexpr float min() noexcept { return FLT_MIN; }\n"
        "  static constexpr float lowest() noexcept { return -FLT_MAX; }\n"
        "  static constexpr float epsilon() noexcept { return FLT_EPSILON; }\n"
        "  static constexpr float denorm_min() noexcept { return __FLT_DENORM_MIN__; }\n"
        "  static constexpr float infinity() noexcept { return __builtin_huge_valf(); }\n"
        '  static constexpr float quiet_NaN() noexcept { return __builtin_nanf(""); }\n'
        "};\n"
        "template<> struct numeric_limits<int> {\n"
        "  static constexpr bool is_specialized = true;\n"
        "  static constexpr bool is_signed = true;\n"
        "  static constexpr bool is_integer = true;\n"
        "  static constexpr int max() noexcept { return INT_MAX; }\n"
        "  static constexpr int min() noexcept { return INT_MIN; }\n"
        "  static constexpr int lowest() noexcept { return INT_MIN; }\n"
        "};\n"
        "template<> struct numeric_limits<long> {\n"
        "  static constexpr bool is_specialized = true;\n"
        "  static constexpr bool is_signed = true;\n"
        "  static constexpr bool is_integer = true;\n"
        "  static constexpr long max() noexcept { return LONG_MAX; }\n"
        "  static constexpr long min() noexcept { return LONG_MIN; }\n"
        "  static constexpr long lowest() noexcept { return LONG_MIN; }\n"
        "};\n"
        "}\n"
    )
    (inc_dir / "type_traits").write_text(
        "#pragma once\n"
        "namespace std {\n"
        "template<typename T, T v> struct integral_constant {"
        " static constexpr T value = v; using value_type = T;"
        " constexpr operator T() const noexcept { return v; } };\n"
        "using true_type = integral_constant<bool, true>;\n"
        "using false_type = integral_constant<bool, false>;\n"
        "template<bool B, typename T = void> struct enable_if {};\n"
        "template<typename T> struct enable_if<true, T> { using type = T; };\n"
        "template<bool B, typename T = void>"
        " using enable_if_t = typename enable_if<B, T>::type;\n"
        "template<bool B, typename T, typename F> struct conditional { using type = T; };\n"
        "template<typename T, typename F> struct conditional<false, T, F> { using type = F; };\n"
        "template<bool B, typename T, typename F>"
        " using conditional_t = typename conditional<B, T, F>::type;\n"
        "template<typename T, typename U> struct is_same : false_type {};\n"
        "template<typename T> struct is_same<T, T> : true_type {};\n"
        "template<typename T, typename U>"
        " inline constexpr bool is_same_v = is_same<T, U>::value;\n"
        "template<typename T> struct remove_cv { using type = T; };\n"
        "template<typename T> struct remove_cv<const T> { using type = T; };\n"
        "template<typename T> struct remove_cv<volatile T> { using type = T; };\n"
        "template<typename T> struct remove_cv<const volatile T> { using type = T; };\n"
        "template<typename T> using remove_cv_t = typename remove_cv<T>::type;\n"
        "template<typename T> struct remove_reference { using type = T; };\n"
        "template<typename T> struct remove_reference<T&> { using type = T; };\n"
        "template<typename T> struct remove_reference<T&&> { using type = T; };\n"
        "template<typename T>"
        " using remove_reference_t = typename remove_reference<T>::type;\n"
        "template<typename T> struct decay { using type = remove_cv_t<remove_reference_t<T>>; };\n"
        "template<typename T> using decay_t = typename decay<T>::type;\n"
        "template<typename T> struct is_floating_point : false_type {};\n"
        "template<> struct is_floating_point<float> : true_type {};\n"
        "template<> struct is_floating_point<double> : true_type {};\n"
        "template<> struct is_floating_point<long double> : true_type {};\n"
        "template<typename T> inline constexpr bool is_floating_point_v ="
        " is_floating_point<remove_cv_t<T>>::value;\n"
        "template<typename T> struct is_integral : false_type {};\n"
        "template<> struct is_integral<signed char> : true_type {};\n"
        "template<> struct is_integral<unsigned char> : true_type {};\n"
        "template<> struct is_integral<short> : true_type {};\n"
        "template<> struct is_integral<unsigned short> : true_type {};\n"
        "template<> struct is_integral<int> : true_type {};\n"
        "template<> struct is_integral<long> : true_type {};\n"
        "template<> struct is_integral<long long> : true_type {};\n"
        "template<> struct is_integral<unsigned int> : true_type {};\n"
        "template<> struct is_integral<unsigned long> : true_type {};\n"
        "template<> struct is_integral<unsigned long long> : true_type {};\n"
        "template<> struct is_integral<bool> : true_type {};\n"
        "template<typename T> inline constexpr bool is_integral_v ="
        " is_integral<remove_cv_t<T>>::value;\n"
        "template<typename T>"
        " struct is_signed : integral_constant<bool, (T(-1) < T(0))> {};\n"
        "template<typename T>"
        " inline constexpr bool is_signed_v = is_signed<remove_cv_t<T>>::value;\n"
        "template<typename T> struct make_unsigned { using type = T; };\n"
        "template<> struct make_unsigned<signed char> { using type = unsigned char; };\n"
        "template<> struct make_unsigned<short> { using type = unsigned short; };\n"
        "template<> struct make_unsigned<int> { using type = unsigned int; };\n"
        "template<> struct make_unsigned<long> { using type = unsigned long; };\n"
        "template<> struct make_unsigned<long long> { using type = unsigned long long; };\n"
        "template<typename T>"
        " using make_unsigned_t = typename make_unsigned<remove_cv_t<T>>::type;\n"
        "template<typename T> struct is_arithmetic :"
        " integral_constant<bool, is_integral_v<T> || is_floating_point_v<T>> {};\n"
        "template<typename T>"
        " inline constexpr bool is_arithmetic_v = is_arithmetic<T>::value;\n"
        "template<typename T, typename U>"
        " struct common_type { using type = decltype(true ? T{} : U{}); };\n"
        "template<typename T, typename U>"
        " using common_type_t = typename common_type<T, U>::type;\n"
        "template<typename...> using void_t = void;\n"
        "template<typename F, typename... Args> struct invoke_result {"
        " using type = decltype((*static_cast<F*>(nullptr))((*static_cast<Args*>(nullptr))...));"
        " };\n"
        "template<typename F, typename... Args>"
        " using invoke_result_t = typename invoke_result<F, Args...>::type;\n"
        "}\n"
    )
    (inc_dir / "utility").write_text(
        "#pragma once\n#include <type_traits>\n"
        "namespace std {\n"
        "template<typename T> constexpr remove_reference_t<T>&& move(T&& t) noexcept"
        " { return static_cast<remove_reference_t<T>&&>(t); }\n"
        "template<typename T> constexpr void swap(T& a, T& b) noexcept"
        " { T c = move(a); a = move(b); b = move(c); }\n"
        "template<typename T1, typename T2> struct pair {"
        " T1 first; T2 second; constexpr pair() = default;"
        " constexpr pair(const T1& a, const T2& b) : first(a), second(b) {} };\n"
        "template<typename T1, typename T2>"
        " constexpr pair<decay_t<T1>, decay_t<T2>> make_pair(T1&& a, T2&& b) { return {a, b}; }\n"
        "}\n"
    )
    (inc_dir / "algorithm").write_text(
        "#pragma once\n"
        "namespace std {\n"
        "template<typename T> constexpr const T& min(const T& a, const T& b)"
        " { return (b < a) ? b : a; }\n"
        "template<typename T> constexpr const T& max(const T& a, const T& b)"
        " { return (a < b) ? b : a; }\n"
        "template<typename T> constexpr const T& clamp(const T& v, const T& lo, const T& hi)"
        " { return v < lo ? lo : (hi < v ? hi : v); }\n"
        "}\n"
    )
    (inc_dir / "array").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "namespace std {\n"
        "template<typename T, size_t N> struct array {\n"
        "  T elems[N];\n"
        "  constexpr T& operator[](size_t i) { return elems[i]; }\n"
        "  constexpr const T& operator[](size_t i) const { return elems[i]; }\n"
        "  constexpr size_t size() const noexcept { return N; }\n"
        "  constexpr T* data() noexcept { return elems; }\n"
        "  constexpr const T* data() const noexcept { return elems; }\n"
        "  constexpr T* begin() noexcept { return elems; }\n"
        "  constexpr T* end() noexcept { return elems + N; }\n"
        "  constexpr const T* begin() const noexcept { return elems; }\n"
        "  constexpr const T* end() const noexcept { return elems + N; }\n"
        "};\n"
        "}\n"
    )
    (inc_dir / "tuple").write_text(
        "#pragma once\n#include <utility>\n"
        "namespace std {\n"
        "template<typename... Ts> struct tuple {};\n"
        "template<typename T0, typename T1> struct tuple<T0, T1> {"
        " T0 a; T1 b; constexpr tuple(T0 x, T1 y) : a(x), b(y) {} };\n"
        "template<typename T0, typename T1, typename T2> struct tuple<T0, T1, T2> {"
        " T0 a; T1 b; T2 c; constexpr tuple(T0 x, T1 y, T2 z) : a(x), b(y), c(z) {} };\n"
        "template<typename T0, typename T1, typename T2, typename T3, typename T4>"
        " struct tuple<T0, T1, T2, T3, T4> { T0 a; T1 b; T2 c; T3 d; T4 e;"
        " constexpr tuple(T0 x0, T1 x1, T2 x2, T3 x3, T4 x4)"
        " : a(x0), b(x1), c(x2), d(x3), e(x4) {} };\n"
        "template<size_t I, typename T> struct tuple_element;\n"
        "template<typename T0, typename T1>"
        " struct tuple_element<0, tuple<T0, T1>> { using type = T0; };\n"
        "template<typename T0, typename T1>"
        " struct tuple_element<1, tuple<T0, T1>> { using type = T1; };\n"
        "template<typename T> struct tuple_size;\n"
        "template<typename T0, typename T1>"
        " struct tuple_size<tuple<T0, T1>> { static constexpr size_t value = 2; };\n"
        "template<typename T0, typename T1, typename T2>"
        " struct tuple_size<tuple<T0, T1, T2>> { static constexpr size_t value = 3; };\n"
        "template<typename T0, typename T1, typename T2, typename T3, typename T4>"
        " struct tuple_size<tuple<T0, T1, T2, T3, T4>>"
        " { static constexpr size_t value = 5; };\n"
        "template<size_t I, typename T0, typename T1> constexpr auto& get(tuple<T0, T1>& t)"
        " { if constexpr (I == 0) return t.a; else return t.b; }\n"
        "template<size_t I, typename T0, typename T1>"
        " constexpr const auto& get(const tuple<T0, T1>& t)"
        " { if constexpr (I == 0) return t.a; else return t.b; }\n"
        "template<typename T0, typename T1> constexpr auto make_tuple(T0 a, T1 b)"
        " { return tuple<T0, T1>(a, b); }\n"
        "template<typename T0, typename T1, typename T2>"
        " constexpr auto make_tuple(T0 a, T1 b, T2 c)"
        " { return tuple<T0, T1, T2>(a, b, c); }\n"
        "}\n"
    )
    (inc_dir / "functional").write_text("#pragma once\n")
    (inc_dir / "iterator").write_text(
        "#pragma once\n#include <stddef.h>\n#include <array>\n"
        "namespace std { template<typename T, size_t N>"
        " constexpr size_t size(const T (&)[N]) noexcept { return N; } }\n"
    )
    (inc_dir / "initializer_list").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "namespace std { template<typename T> class initializer_list {"
        " const T* p; size_t n;"
        " constexpr initializer_list(const T* a, size_t s) noexcept : p(a), n(s) {}"
        " public: constexpr initializer_list() noexcept : p(nullptr), n(0) {}"
        " constexpr size_t size() const noexcept { return n; }"
        " constexpr const T* begin() const noexcept { return p; }"
        " constexpr const T* end() const noexcept { return p + n; } }; }\n"
    )
    (inc_dir / "stdexcept").write_text("#pragma once\n")
    (inc_dir / "string").write_text("#pragma once\n")
    (inc_dir / "string_view").write_text("#pragma once\n")
    (inc_dir / "numeric").write_text("#pragma once\n")
    (inc_dir / "complex.h").write_text("#pragma once\n")
    (inc_dir / "inttypes.h").write_text("#pragma once\n#include <stdint.h>\n")
    (inc_dir / "cinttypes").write_text("#pragma once\n#include <inttypes.h>\n")


def main() -> int:
    from clang_toolchain import find_clang, find_clangxx, find_llvm_tool

    clang = find_clang()
    clangxx = find_clangxx()
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")
    clang_inc = _clang_builtin_include(clang)

    source_commit = _source_commit_hex()
    clang_version = subprocess.check_output([clang, "--version"], text=True).splitlines()[0]
    lld_version = subprocess.check_output(
        [lld, "-flavor", "wasm", "--version"], text=True
    ).splitlines()[0]
    wt_version = _wasm_tools_semver(wasm_tools)
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    reports: dict[str, dict[str, object]] = {}

    # 1. OpenBLAS v0.3.34 + ilayn/semicolon-lapack@13a86851c6 (scalar & opt-in v128)
    ob_entry_c = BUILD_DIR / "parru_openblas_entry.c"
    _write_openblas_driver_entry(ob_entry_c)
    sl_inc_pub = SEMICOLON_LAPACK_DIR / "include"
    sl_inc_priv = SEMICOLON_LAPACK_DIR / "src" / "include"
    with tempfile.TemporaryDirectory(prefix="parru_ob_") as td:
        with tarfile.open(OPENBLAS_TAR, "r:gz") as tf:
            tf.extractall(td, filter="data")
        ob_src = next(Path(td).glob("OpenBLAS-*"))

        for variant, allow_v128 in (("openblas_scalar", False), ("openblas_simd128", True)):
            ob_objs = _compile_openblas_objs(
                clang, clang_inc, ob_src, BUILD_DIR / "ob_objs", allow_simd128=allow_v128
            )
            isa_flags = (
                ["-msimd128", "-mno-relaxed-simd", "-DPARRU_USE_SIMD128=1"]
                if allow_v128
                else ["-mno-simd128", "-mno-relaxed-simd"]
            )
            sl_cflags = [
                "--target=wasm64-unknown-unknown",
                "-std=c11",
                "-nostdinc",
                "-isystem",
                str(SYSROOT_INCLUDE),
                "-isystem",
                str(clang_inc),
                f"-I{sl_inc_pub}",
                f"-I{sl_inc_priv}",
                *isa_flags,
                "-ffreestanding",
                "-O2",
                "-Wno-unused-parameter",
                "-Wno-unused-variable",
                "-Wno-sign-compare",
            ]
            sl_objs: list[Path] = []
            for rel in SEMICOLON_LAPACK_FILES:
                src_p = SEMICOLON_LAPACK_DIR / rel
                obj_p = BUILD_DIR / f"{variant}_sl_{src_p.stem}.o"
                _run([clang, *sl_cflags, "-c", str(src_p), "-o", str(obj_p)])
                sl_objs.append(obj_p)
            cblas_obj = BUILD_DIR / f"{variant}_cblas_bridge.o"
            _run([clang, *sl_cflags, "-c", str(SEMICOLON_CBLAS_BRIDGE), "-o", str(cblas_obj)])
            sl_objs.append(cblas_obj)
            ent_obj = BUILD_DIR / f"{variant}_entry.o"
            _run([clang, *sl_cflags, "-c", str(ob_entry_c), "-o", str(ent_obj)])
            exports = OPENBLAS_EXPORTS
            core = BUILD_DIR / f"{variant}_core.wasm"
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
                    str(ent_obj),
                    *[str(o) for o in sl_objs],
                    *[str(o) for o in ob_objs],
                    str(SYSROOT_LIB),
                ]
            )
            bdir = BUNDLES_ROOT / variant
            out_wasm = bdir / f"{variant}.wasm"
            _wrap_bundle_component(
                core,
                exports,
                wasm_tools=wasm_tools,
                allow_simd128=allow_v128,
                source_commit=source_commit,
                out_wasm=out_wasm,
            )
            _write_manifest(
                bdir,
                name=variant,
                version="0.3.34+semicolon-lapack-13a86851",
                artifact_name=f"{variant}.wasm",
                exports=exports,
                min_linear_memory_bytes=16 * 1024 * 1024,
                isa_extensions=("simd128",) if allow_v128 else (),
                source_commit=source_commit,
                clang_version=clang_version,
                lld_version=lld_version,
                wt_version=wt_version,
                built_at_utc=built_at,
            )
            rep = _verify_bundle(bdir, expect_simd128=allow_v128)
            reports[variant] = {
                "version": "0.3.34+semicolon-lapack-13a86851",
                "size_bytes": out_wasm.stat().st_size,
                "sha256": _sha256_file(out_wasm),
                "verify": rep,
            }
            print(
                f"OK {variant}.wasm {out_wasm.stat().st_size}B sha256={reports[variant]['sha256']}"
            )

    # 2. scipy/xsf@92888e60c07b + SciPy 2.0.0rc1 C replacements
    #    (cdflib, minpack, dop, dfitpack)
    cxx_shims = BUILD_DIR / "cxx_shims"
    _write_cxx_freestanding_shims(cxx_shims)
    for variant, allow_v128 in (("scipy_xsf_scalar", False), ("scipy_xsf_simd128", True)):
        isa_flags = (
            ["-msimd128", "-mno-relaxed-simd", "-DPARRU_USE_SIMD128=1"]
            if allow_v128
            else ["-mno-simd128", "-mno-relaxed-simd"]
        )
        c_flags = [
            "--target=wasm64-unknown-unknown",
            "-std=c11",
            "-nostdinc",
            "-isystem",
            str(SYSROOT_INCLUDE),
            "-isystem",
            str(clang_inc),
            f"-I{SCIPY2_DIR}",
            *isa_flags,
            "-ffreestanding",
            "-O2",
            "-Wno-unused-parameter",
            "-Wno-unused-variable",
            "-Wno-sign-compare",
        ]
        scipy2_objs: list[Path] = []
        for fname in SCIPY2_C_FILES:
            src_p = SCIPY2_DIR / fname
            obj_p = BUILD_DIR / f"{variant}_{src_p.stem}.o"
            _run([clang, *c_flags, "-c", str(src_p), "-o", str(obj_p)])
            scipy2_objs.append(obj_p)
        xsf_obj = BUILD_DIR / f"{variant}_xsf.o"
        _run(
            [
                clangxx,
                "--target=wasm64-unknown-unknown",
                "-std=c++17",
                "-fno-exceptions",
                "-fno-rtti",
                "-nostdlib",
                "-nostdinc++",
                "-DNULL=nullptr",
                "-include",
                str(cxx_shims / "new"),
                "-isystem",
                str(cxx_shims),
                "-isystem",
                str(SYSROOT_INCLUDE),
                "-isystem",
                str(clang_inc),
                f"-I{XSF_INC}",
                f"-I{SCIPY2_DIR}",
                f"-I{ARROW_INC}",
                "-DXSF_STANDALONE=1",
                *isa_flags,
                "-ffreestanding",
                "-O2",
                "-Wno-unused-parameter",
                "-Wno-sign-compare",
                "-c",
                str(XSF_ENTRY),
                "-o",
                str(xsf_obj),
            ]
        )
        exports = XSF_EXPORTS
        core = BUILD_DIR / f"{variant}_core.wasm"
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
                str(xsf_obj),
                *[str(o) for o in scipy2_objs],
                str(SYSROOT_LIB),
            ]
        )
        bdir = BUNDLES_ROOT / variant
        out_wasm = bdir / f"{variant}.wasm"
        _wrap_bundle_component(
            core,
            exports,
            wasm_tools=wasm_tools,
            allow_simd128=allow_v128,
            source_commit=source_commit,
            out_wasm=out_wasm,
        )
        _write_manifest(
            bdir,
            name=variant,
            version="2.0.0rc1+xsf-92888e60",
            artifact_name=f"{variant}.wasm",
            exports=exports,
            min_linear_memory_bytes=16 * 1024 * 1024,
            isa_extensions=("simd128",) if allow_v128 else (),
            source_commit=source_commit,
            clang_version=clang_version,
            lld_version=lld_version,
            wt_version=wt_version,
            built_at_utc=built_at,
        )
        rep = _verify_bundle(bdir, expect_simd128=allow_v128)
        reports[variant] = {
            "version": "2.0.0rc1+xsf-92888e60",
            "size_bytes": out_wasm.stat().st_size,
            "sha256": _sha256_file(out_wasm),
            "verify": rep,
        }
        print(f"OK {variant}.wasm {out_wasm.stat().st_size}B sha256={reports[variant]['sha256']}")

    (REPO_ROOT / "target" / "phase-i" / "scientific_build_report.json").write_text(
        json.dumps(reports, indent=2) + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
