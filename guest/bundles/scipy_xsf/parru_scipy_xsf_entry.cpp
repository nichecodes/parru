extern "C" {
#include <math.h>
}
#include <stdint.h>

/* Real upstream SciPy 2.0.0rc1 C/C++ scientific math stack:
 * - scipy/xsf @ 92888e60c07b (pinned subprojects/xsf in scipy/scipy@v2.0.0rc1)
 * - scipy/special/cdflib.c   (C11 translation of CDFLIB)
 * - scipy/optimize/src/minpack.c (C11 translation of MINPACK)
 * - scipy/integrate/src/dop.c    (C11 translation of DOP853/DOPRI5)
 * - scipy/interpolate/src/dfitpack.c (C11 translation of FITPACK)
 * - OpenLibm v0.8.8 (`libparru_c.a`)
 * Zero Fortran, zero faer, zero wasi-libc, zero Python.h.
 */
#include "xsf/cpu/bessel.h"
#include "xsf/beta.h"
#include "xsf/digamma.h"
#include "xsf/digammainv.h"
#include "xsf/erf.h"
#include "xsf/gamma.h"
#include "xsf/stats.h"
#include "parru_arrow_buffer_abi.h"
extern "C" {
#include "cdflib.h"
#include "minpack.h"
#include "dop.h"
#include "dfitpack.h"
}
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
#include <wasm_simd128.h>
#endif

extern "C" {

static int minpack_fcn(int *n, double *x, double *fvec, int *iflag) {
    (void)n;
    (void)iflag;
    /* Solve x^2 + y^2 - 5 = 0, x - y - 1 = 0 -> root (2, 1) */
    fvec[0] = x[0] * x[0] + x[1] * x[1] - 5.0;
    fvec[1] = x[0] - x[1] - 1.0;
    return 0;
}

static void dop_exp_fcn(int n, double x, double *y, double *f, double *rpar, int *ipar) {
    (void)n;
    (void)x;
    (void)rpar;
    (void)ipar;
    f[0] = y[0];
}

static double parru_xsf_batch_sum(const double *vals, int32_t count) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    v128_t acc = wasm_f64x2_splat(0.0);
    int32_t i = 0;
    for (; i + 1 < count; i += 2) {
        acc = wasm_f64x2_add(acc, wasm_v128_load(vals + i));
    }
    double sum = wasm_f64x2_extract_lane(acc, 0) + wasm_f64x2_extract_lane(acc, 1);
    for (; i < count; i++) sum += vals[i];
    return sum;
#else
    double sum = 0.0;
    for (int32_t i = 0; i < count; i++) sum += vals[i];
    return sum;
#endif
}

__attribute__((visibility("default"), export_name("parru_xsf_is_simd128")))
int32_t parru_xsf_is_simd128(void) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    return 1;
#else
    return 0;
#endif
}

__attribute__((visibility("default"), export_name("parru_xsf_j0")))
double parru_xsf_j0(double x) {
    return xsf::cyl_bessel_j0(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_gamma")))
double parru_xsf_gamma(double x) {
    return xsf::gamma(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_gammaln")))
double parru_xsf_gammaln(double x) {
    return xsf::gammaln(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_erf")))
double parru_xsf_erf(double x) {
    return xsf::erf(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_ndtr")))
double parru_xsf_ndtr(double x) {
    return xsf::ndtr(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_digamma")))
double parru_xsf_digamma(double x) {
    return xsf::digamma(x);
}

__attribute__((visibility("default"), export_name("parru_xsf_digammainv")))
double parru_xsf_digammainv(double y) {
    return xsf::digammainv(y);
}

__attribute__((visibility("default"), export_name("parru_xsf_beta")))
double parru_xsf_beta(double a, double b) {
    return xsf::beta(a, b);
}

__attribute__((visibility("default"), export_name("parru_scipy2_cdflib_selftest")))
int32_t parru_scipy2_cdflib_selftest(void) {
    /* cdff_which4 solves for dfd given p, q=1-p, f, dfn.
     * For F(4, 10) at f = 3.478049690765545, CDF p = 0.95, q = 0.05 -> dfd == 10.0. */
    struct TupleDID r = cdff_which4(0.95, 0.05, 3.478049690765545, 4.0);
    if (r.i1 != 0) return -1;
    if (fabs(r.d1 - 10.0) > 1e-6) return -2;
    return 0;
}

__attribute__((visibility("default"), export_name("parru_scipy2_minpack_selftest")))
int32_t parru_scipy2_minpack_selftest(void) {
    const int n = 2;
    double x[2] = {1.5, 0.5};
    double fvec[2] = {0.0, 0.0};
    double diag[2] = {1.0, 1.0};
    double fjac[4] = {0.0};
    double r[3] = {0.0};
    double qtf[2] = {0.0}, wa1[2] = {0.0}, wa2[2] = {0.0}, wa3[2] = {0.0}, wa4[2] = {0.0};
    int info = 0, nfev = 0;
    HYBRD(minpack_fcn, n, x, fvec, 1e-12, 200, n - 1, n - 1, 0.0, diag, 1, 100.0, 0,
          &info, &nfev, fjac, n, r, 3, qtf, wa1, wa2, wa3, wa4);
    if (info != 1) return -1;
    if (fabs(x[0] - 2.0) > 1e-10 || fabs(x[1] - 1.0) > 1e-10) return -2;
    return 0;
}

__attribute__((visibility("default"), export_name("parru_scipy2_dop_selftest")))
int32_t parru_scipy2_dop_selftest(void) {
    int n = 1;
    double x = 0.0, xend = 1.0;
    double y[1] = {1.0};
    double rtol[1] = {1e-13}, atol[1] = {1e-13};
    double work[128] = {0.0};
    int iwork[32] = {0};
    double rpar[1] = {0.0};
    int ipar[1] = {0};
    int ierr = 0;
    dopri853(n, dop_exp_fcn, &x, y, &xend, rtol, atol, 0, nullptr, 0,
             work, iwork, rpar, ipar, &ierr);
    if (ierr < 0) return -1;
    if (fabs(y[0] - 2.71828182845904523536) > 1e-11) return -2;
    return 0;
}

__attribute__((visibility("default"), export_name("parru_scipy2_fitpack_selftest")))
int32_t parru_scipy2_fitpack_selftest(void) {
    const int m = 9;
    const int k = 3;
    const int nest = m + k + 1;
    double xs[9] = {0.0, 0.125, 0.25, 0.375, 0.5, 0.625, 0.75, 0.875, 1.0};
    double ys[9];
    double w[9];
    for (int i = 0; i < m; i++) {
        ys[i] = xs[i] * xs[i];
        w[i] = 1.0;
    }
    double t[32] = {0.0}, c[32] = {0.0}, wrk[512] = {0.0};
    int iwrk[64] = {0};
    int n = 0, ier = 0;
    double fp = 0.0;
    curfit(0, m, xs, ys, w, 0.0, 1.0, k, 0.0, nest, &n, t, c, &fp, wrk, 512, iwrk, &ier);
    if (ier > 0) return -1;
    double qx[3] = {0.2, 0.55, 0.8};
    double qy[3] = {0.0, 0.0, 0.0};
    int ier2 = 0;
    splev(t, n, c, n, k, qx, qy, 3, 0, &ier2);
    if (ier2 != 0) return -2;
    for (int i = 0; i < 3; i++) {
        if (fabs(qy[i] - qx[i] * qx[i]) > 1e-10) return -3;
    }
    return 0;
}

/* Comprehensive parity + Arrow C Data / PyBuffer zero-copy self-test. */
__attribute__((visibility("default"), export_name("parru_xsf_selftest")))
int32_t parru_xsf_selftest(int32_t repeats) {
    int32_t n = repeats > 0 ? repeats : 1;
    double vals[6];
    for (int32_t i = 0; i < n; i++) {
        vals[0] = xsf::cyl_bessel_j0(1.0);
        vals[1] = xsf::gamma(5.0);
        vals[2] = xsf::erf(0.5);
        vals[3] = xsf::ndtr(0.0);
        vals[4] = xsf::digamma(1.0);
        vals[5] = xsf::beta(2.0, 3.0);
        double inv = xsf::digammainv(vals[4]);
        if (fabs(vals[0] - 0.7651976865579666) > 1e-12) return -1;
        if (fabs(vals[1] - 24.0) > 1e-12) return -2;
        if (fabs(vals[2] - 0.5204998778130465) > 1e-12) return -3;
        if (fabs(vals[3] - 0.5) > 1e-12) return -4;
        if (fabs(vals[4] - (-0.5772156649015329)) > 1e-12) return -5;
        if (fabs(vals[5] - (1.0 / 12.0)) > 1e-12) return -6;
        if (fabs(inv - 1.0) > 1e-11) return -7;
    }
    if (parru_scipy2_cdflib_selftest() != 0) return -10;
    if (parru_scipy2_minpack_selftest() != 0) return -11;
    if (parru_scipy2_dop_selftest() != 0) return -12;
    if (parru_scipy2_fitpack_selftest() != 0) return -13;

    ParruPyBuffer py_buf;
    ParruArrowSchema schema;
    ParruArrowArray array;
    const void *buf_ptrs[2];
    if (parru_arrow_wrap_f64(vals, 6, &py_buf, &schema, &array, buf_ptrs) != 0) {
        return -8;
    }
    double total = parru_xsf_batch_sum(vals, 6);
    if (fabs(total - (vals[0] + vals[1] + vals[2] + vals[3] + vals[4] + vals[5])) > 1e-12) {
        return -9;
    }
    return 0;
}

} /* extern "C" */
