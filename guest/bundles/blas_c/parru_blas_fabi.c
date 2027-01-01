/* Netlib Fortran-ABI BLAS Level 1-3 wrappers (`*_`) over Parru's CBLAS
 * (delegating FP64 hot paths to upstream OpenBLAS 0.3.34). Zero Fortran.
 */
#include <complex.h>
#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
#include "semicolon_cblas.h"

extern void xerbla_(char *srname, INT *info);

static inline INT f_ix(INT i, INT n, INT inc) {
    return inc >= 0 ? (INT)((int64_t)i * inc) : (INT)((int64_t)(i - (n - 1)) * inc);
}

static inline enum CBLAS_TRANSPOSE f_trans(const char *t) {
    if (!t) return CblasNoTrans;
    char c = (char)toupper((unsigned char)t[0]);
    if (c == 'C') return CblasConjTrans;
    if (c == 'T') return CblasTrans;
    return CblasNoTrans;
}

static inline enum CBLAS_UPLO f_uplo(const char *u) {
    return (u && toupper((unsigned char)u[0]) == 'L') ? CblasLower : CblasUpper;
}

static inline enum CBLAS_DIAG f_diag(const char *d) {
    return (d && toupper((unsigned char)d[0]) == 'U') ? CblasUnit : CblasNonUnit;
}

static inline enum CBLAS_SIDE f_side(const char *s) {
    return (s && toupper((unsigned char)s[0]) == 'R') ? CblasRight : CblasLeft;
}

INT lsame_(const char *ca, const char *cb) {
    if (!ca || !cb) return 0;
    return toupper((unsigned char)ca[0]) == toupper((unsigned char)cb[0]) ? 1 : 0;
}

void xerbla_array_(const char *srname_array, INT *srname_len, INT *info) {
    char buf[65];
    INT len = srname_len ? *srname_len : 0;
    if (len < 0) len = 0;
    if (len > 64) len = 64;
    if (srname_array && len > 0) {
        memcpy(buf, srname_array, (size_t)len);
    }
    buf[len] = '\0';
    xerbla_(buf, info);
}

/* Standard Netlib/Lawson-Hanson modified Givens rotation parameter generator */
#define DEFINE_ROTMG(NAME, T, FABS)                                                                \
void NAME(T *dd1, T *dd2, T *dx1, const T *dy1_ptr, T *dparam) {                                   \
    const T zero = (T)0, one = (T)1, two = (T)2;                                                   \
    const T gam = (T)4096, gamsq = (T)16777216, rgamsq = (T)(1.0 / 16777216.0);                    \
    T dflag, dh11 = zero, dh12 = zero, dh21 = zero, dh22 = zero;                                   \
    T d1 = *dd1, d2 = *dd2, x1 = *dx1, y1 = *dy1_ptr;                                              \
    if (d1 < zero) {                                                                               \
        dflag = (T)-1;                                                                             \
        dh11 = dh12 = dh21 = dh22 = zero;                                                          \
        d1 = d2 = x1 = zero;                                                                       \
    } else {                                                                                       \
        T dp2 = d2 * y1;                                                                           \
        if (dp2 == zero) {                                                                         \
            dflag = (T)-2;                                                                         \
            dparam[0] = dflag;                                                                     \
            return;                                                                                \
        }                                                                                          \
        T dp1 = d1 * x1;                                                                           \
        T dq2 = dp2 * y1;                                                                          \
        T dq1 = dp1 * x1;                                                                          \
        if (FABS(dq1) > FABS(dq2)) {                                                               \
            dh21 = -y1 / x1;                                                                       \
            dh12 = dp2 / dp1;                                                                      \
            T du = one - dh12 * dh21;                                                              \
            if (du > zero) {                                                                       \
                dflag = zero;                                                                      \
                d1 /= du;                                                                          \
                d2 /= du;                                                                          \
                x1 *= du;                                                                          \
            } else {                                                                               \
                dflag = (T)-1;                                                                     \
                dh11 = dh12 = dh21 = dh22 = zero;                                                  \
                d1 = d2 = x1 = zero;                                                               \
            }                                                                                      \
        } else if (dq2 < zero) {                                                                   \
            dflag = (T)-1;                                                                         \
            dh11 = dh12 = dh21 = dh22 = zero;                                                      \
            d1 = d2 = x1 = zero;                                                                   \
        } else {                                                                                   \
            dflag = one;                                                                           \
            dh11 = dp1 / dp2;                                                                      \
            dh22 = x1 / y1;                                                                        \
            T du = one + dh11 * dh22;                                                              \
            T dtemp = d2 / du;                                                                     \
            d2 = d1 / du;                                                                          \
            d1 = dtemp;                                                                            \
            x1 = y1 * du;                                                                          \
        }                                                                                          \
        if (d1 != zero) {                                                                          \
            while ((d1 <= rgamsq) || (d1 >= gamsq)) {                                              \
                if (dflag == zero) {                                                               \
                    dh11 = one; dh22 = one; dflag = (T)-1;                                         \
                } else {                                                                           \
                    dh21 = (T)-1; dh12 = one; dflag = (T)-1;                                       \
                }                                                                                  \
                if (d1 <= rgamsq) {                                                                \
                    d1 *= gamsq; x1 /= gam; dh11 /= gam; dh12 /= gam;                              \
                } else {                                                                           \
                    d1 /= gamsq; x1 *= gam; dh11 *= gam; dh12 *= gam;                              \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
        if (d2 != zero) {                                                                          \
            while ((FABS(d2) <= rgamsq) || (FABS(d2) >= gamsq)) {                                  \
                if (dflag == zero) {                                                               \
                    dh11 = one; dh22 = one; dflag = (T)-1;                                         \
                } else {                                                                           \
                    dh21 = (T)-1; dh12 = one; dflag = (T)-1;                                       \
                }                                                                                  \
                if (FABS(d2) <= rgamsq) {                                                          \
                    d2 *= gamsq; dh21 /= gam; dh22 /= gam;                                         \
                } else {                                                                           \
                    d2 /= gamsq; dh21 *= gam; dh22 *= gam;                                         \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
    }                                                                                              \
    (void)two;                                                                                     \
    if (dflag < zero) {                                                                            \
        dparam[1] = dh11; dparam[2] = dh21; dparam[3] = dh12; dparam[4] = dh22;                    \
    } else if (dflag == zero) {                                                                    \
        dparam[2] = dh21; dparam[3] = dh12;                                                        \
    } else {                                                                                       \
        dparam[1] = dh11; dparam[4] = dh22;                                                        \
    }                                                                                              \
    dparam[0] = dflag;                                                                             \
    *dd1 = d1; *dd2 = d2; *dx1 = x1;                                                               \
}

DEFINE_ROTMG(drotmg_, double, fabs)
DEFINE_ROTMG(srotmg_, float, fabsf)

double dcabs1_(const void *z) {
    const double *d = (const double *)z;
    return fabs(d[0]) + fabs(d[1]);
}

double dsdot_(INT *n, const float *x, INT *incx, const float *y, INT *incy) {
    double acc = 0.0;
    if (!n || *n <= 0) return acc;
    for (INT i = 0; i < *n; i++) {
        acc += (double)x[f_ix(i, *n, *incx)] * (double)y[f_ix(i, *n, *incy)];
    }
    return acc;
}

float sdsdot_(INT *n, const float *sb, const float *x, INT *incx, const float *y, INT *incy) {
    double acc = sb ? (double)(*sb) : 0.0;
    if (n && *n > 0) {
        for (INT i = 0; i < *n; i++) {
            acc += (double)x[f_ix(i, *n, *incx)] * (double)y[f_ix(i, *n, *incy)];
        }
    }
    return (float)acc;
}

/* --- Double --- */
double ddot_(INT *n, double *x, INT *incx, double *y, INT *incy) { return cblas_ddot(*n, x, *incx, y, *incy); }
double dnrm2_(INT *n, double *x, INT *incx) { return cblas_dnrm2(*n, x, *incx); }
double dasum_(INT *n, double *x, INT *incx) { return cblas_dasum(*n, x, *incx); }
INT idamax_(INT *n, double *x, INT *incx) { return (*n <= 0) ? 0 : (INT)(cblas_idamax(*n, x, *incx) + 1); }
void daxpy_(INT *n, double *a, double *x, INT *incx, double *y, INT *incy) { cblas_daxpy(*n, *a, x, *incx, y, *incy); }
void dcopy_(INT *n, double *x, INT *incx, double *y, INT *incy) { cblas_dcopy(*n, x, *incx, y, *incy); }
void dswap_(INT *n, double *x, INT *incx, double *y, INT *incy) { cblas_dswap(*n, x, *incx, y, *incy); }
void dscal_(INT *n, double *a, double *x, INT *incx) { cblas_dscal(*n, *a, x, *incx); }
void drot_(INT *n, double *x, INT *incx, double *y, INT *incy, double *c, double *s) { cblas_drot(*n, x, *incx, y, *incy, *c, *s); }
void drotg_(double *a, double *b, double *c, double *s) { cblas_drotg(a, b, c, s); }
void drotm_(INT *n, double *x, INT *incx, double *y, INT *incy, const double *p) { cblas_drotm(*n, x, *incx, y, *incy, p); }
void dgemv_(char *t, INT *m, INT *n, double *al, double *a, INT *lda, double *x, INT *ix, double *be, double *y, INT *iy) {
    cblas_dgemv(CblasColMajor, f_trans(t), *m, *n, *al, a, *lda, x, *ix, *be, y, *iy);
}
void dgbmv_(char *t, INT *m, INT *n, INT *kl, INT *ku, double *al, double *a, INT *lda, double *x, INT *ix, double *be, double *y, INT *iy) {
    cblas_dgbmv(CblasColMajor, f_trans(t), *m, *n, *kl, *ku, *al, a, *lda, x, *ix, *be, y, *iy);
}
void dsymv_(char *u, INT *n, double *al, double *a, INT *lda, double *x, INT *ix, double *be, double *y, INT *iy) {
    cblas_dsymv(CblasColMajor, f_uplo(u), *n, *al, a, *lda, x, *ix, *be, y, *iy);
}
void dsbmv_(char *u, INT *n, INT *k, double *al, double *a, INT *lda, double *x, INT *ix, double *be, double *y, INT *iy) {
    cblas_dsbmv(CblasColMajor, f_uplo(u), *n, *k, *al, a, *lda, x, *ix, *be, y, *iy);
}
void dspmv_(char *u, INT *n, double *al, double *ap, double *x, INT *ix, double *be, double *y, INT *iy) {
    cblas_dspmv(CblasColMajor, f_uplo(u), *n, *al, ap, x, *ix, *be, y, *iy);
}
void dger_(INT *m, INT *n, double *al, double *x, INT *ix, double *y, INT *iy, double *a, INT *lda) {
    cblas_dger(CblasColMajor, *m, *n, *al, x, *ix, y, *iy, a, *lda);
}
void dsyr_(char *u, INT *n, double *al, double *x, INT *ix, double *a, INT *lda) {
    cblas_dsyr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, a, *lda);
}
void dsyr2_(char *u, INT *n, double *al, double *x, INT *ix, double *y, INT *iy, double *a, INT *lda) {
    cblas_dsyr2(CblasColMajor, f_uplo(u), *n, *al, x, *ix, y, *iy, a, *lda);
}
void dspr_(char *u, INT *n, double *al, double *x, INT *ix, double *ap) {
    cblas_dspr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, ap);
}
void dspr2_(char *u, INT *n, double *al, double *x, INT *ix, double *y, INT *iy, double *ap) {
    cblas_dspr2(CblasColMajor, f_uplo(u), *n, *al, x, *ix, y, *iy, ap);
}
void dgemm_(char *ta, char *tb, INT *m, INT *n, INT *k, double *al, double *a, INT *lda, double *b, INT *ldb, double *be, double *c, INT *ldc) {
    cblas_dgemm(CblasColMajor, f_trans(ta), f_trans(tb), *m, *n, *k, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void dsymm_(char *si, char *u, INT *m, INT *n, double *al, double *a, INT *lda, double *b, INT *ldb, double *be, double *c, INT *ldc) {
    cblas_dsymm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void dsyrk_(char *u, char *t, INT *n, INT *k, double *al, double *a, INT *lda, double *be, double *c, INT *ldc) {
    cblas_dsyrk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, *be, c, *ldc);
}
void dsyr2k_(char *u, char *t, INT *n, INT *k, double *al, double *a, INT *lda, double *b, INT *ldb, double *be, double *c, INT *ldc) {
    cblas_dsyr2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void dtrmm_(char *si, char *u, char *t, char *d, INT *m, INT *n, double *al, double *a, INT *lda, double *b, INT *ldb) {
    cblas_dtrmm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, *al, a, *lda, b, *ldb);
}
void dtrsm_(char *si, char *u, char *t, char *d, INT *m, INT *n, double *al, double *a, INT *lda, double *b, INT *ldb) {
    cblas_dtrsm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, *al, a, *lda, b, *ldb);
}
void dtrmv_(char *u, char *t, char *d, INT *n, double *a, INT *lda, double *x, INT *ix) {
    cblas_dtrmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void dtrsv_(char *u, char *t, char *d, INT *n, double *a, INT *lda, double *x, INT *ix) {
    cblas_dtrsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void dtbmv_(char *u, char *t, char *d, INT *n, INT *k, double *a, INT *lda, double *x, INT *ix) {
    cblas_dtbmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void dtbsv_(char *u, char *t, char *d, INT *n, INT *k, double *a, INT *lda, double *x, INT *ix) {
    cblas_dtbsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void dtpmv_(char *u, char *t, char *d, INT *n, double *ap, double *x, INT *ix) {
    cblas_dtpmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}
void dtpsv_(char *u, char *t, char *d, INT *n, double *ap, double *x, INT *ix) {
    cblas_dtpsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}

/* --- Single --- */
float sdot_(INT *n, float *x, INT *incx, float *y, INT *incy) { return cblas_sdot(*n, x, *incx, y, *incy); }
float snrm2_(INT *n, float *x, INT *incx) { return cblas_snrm2(*n, x, *incx); }
float sasum_(INT *n, float *x, INT *incx) { return cblas_sasum(*n, x, *incx); }
INT isamax_(INT *n, float *x, INT *incx) { return (*n <= 0) ? 0 : (INT)(cblas_isamax(*n, x, *incx) + 1); }
void saxpy_(INT *n, float *a, float *x, INT *incx, float *y, INT *incy) { cblas_saxpy(*n, *a, x, *incx, y, *incy); }
void scopy_(INT *n, float *x, INT *incx, float *y, INT *incy) { cblas_scopy(*n, x, *incx, y, *incy); }
void sswap_(INT *n, float *x, INT *incx, float *y, INT *incy) { cblas_sswap(*n, x, *incx, y, *incy); }
void sscal_(INT *n, float *a, float *x, INT *incx) { cblas_sscal(*n, *a, x, *incx); }
void srot_(INT *n, float *x, INT *incx, float *y, INT *incy, float *c, float *s) { cblas_srot(*n, x, *incx, y, *incy, *c, *s); }
void srotg_(float *a, float *b, float *c, float *s) { cblas_srotg(a, b, c, s); }
void srotm_(INT *n, float *x, INT *incx, float *y, INT *incy, const float *p) { cblas_srotm(*n, x, *incx, y, *incy, p); }
void sgemv_(char *t, INT *m, INT *n, float *al, float *a, INT *lda, float *x, INT *ix, float *be, float *y, INT *iy) {
    cblas_sgemv(CblasColMajor, f_trans(t), *m, *n, *al, a, *lda, x, *ix, *be, y, *iy);
}
void sgbmv_(char *t, INT *m, INT *n, INT *kl, INT *ku, float *al, float *a, INT *lda, float *x, INT *ix, float *be, float *y, INT *iy) {
    cblas_sgbmv(CblasColMajor, f_trans(t), *m, *n, *kl, *ku, *al, a, *lda, x, *ix, *be, y, *iy);
}
void ssymv_(char *u, INT *n, float *al, float *a, INT *lda, float *x, INT *ix, float *be, float *y, INT *iy) {
    cblas_ssymv(CblasColMajor, f_uplo(u), *n, *al, a, *lda, x, *ix, *be, y, *iy);
}
void ssbmv_(char *u, INT *n, INT *k, float *al, float *a, INT *lda, float *x, INT *ix, float *be, float *y, INT *iy) {
    cblas_ssbmv(CblasColMajor, f_uplo(u), *n, *k, *al, a, *lda, x, *ix, *be, y, *iy);
}
void sspmv_(char *u, INT *n, float *al, float *ap, float *x, INT *ix, float *be, float *y, INT *iy) {
    cblas_sspmv(CblasColMajor, f_uplo(u), *n, *al, ap, x, *ix, *be, y, *iy);
}
void sger_(INT *m, INT *n, float *al, float *x, INT *ix, float *y, INT *iy, float *a, INT *lda) {
    cblas_sger(CblasColMajor, *m, *n, *al, x, *ix, y, *iy, a, *lda);
}
void ssyr_(char *u, INT *n, float *al, float *x, INT *ix, float *a, INT *lda) {
    cblas_ssyr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, a, *lda);
}
void ssyr2_(char *u, INT *n, float *al, float *x, INT *ix, float *y, INT *iy, float *a, INT *lda) {
    cblas_ssyr2(CblasColMajor, f_uplo(u), *n, *al, x, *ix, y, *iy, a, *lda);
}
void sspr_(char *u, INT *n, float *al, float *x, INT *ix, float *ap) {
    cblas_sspr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, ap);
}
void sspr2_(char *u, INT *n, float *al, float *x, INT *ix, float *y, INT *iy, float *ap) {
    cblas_sspr2(CblasColMajor, f_uplo(u), *n, *al, x, *ix, y, *iy, ap);
}
void sgemm_(char *ta, char *tb, INT *m, INT *n, INT *k, float *al, float *a, INT *lda, float *b, INT *ldb, float *be, float *c, INT *ldc) {
    cblas_sgemm(CblasColMajor, f_trans(ta), f_trans(tb), *m, *n, *k, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void ssymm_(char *si, char *u, INT *m, INT *n, float *al, float *a, INT *lda, float *b, INT *ldb, float *be, float *c, INT *ldc) {
    cblas_ssymm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void ssyrk_(char *u, char *t, INT *n, INT *k, float *al, float *a, INT *lda, float *be, float *c, INT *ldc) {
    cblas_ssyrk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, *be, c, *ldc);
}
void ssyr2k_(char *u, char *t, INT *n, INT *k, float *al, float *a, INT *lda, float *b, INT *ldb, float *be, float *c, INT *ldc) {
    cblas_ssyr2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, b, *ldb, *be, c, *ldc);
}
void strsm_(char *si, char *u, char *t, char *d, INT *m, INT *n, float *al, float *a, INT *lda, float *b, INT *ldb) {
    cblas_strsm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, *al, a, *lda, b, *ldb);
}
void strmm_(char *si, char *u, char *t, char *d, INT *m, INT *n, float *al, float *a, INT *lda, float *b, INT *ldb) {
    cblas_strmm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, *al, a, *lda, b, *ldb);
}
void strmv_(char *u, char *t, char *d, INT *n, float *a, INT *lda, float *x, INT *ix) {
    cblas_strmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void strsv_(char *u, char *t, char *d, INT *n, float *a, INT *lda, float *x, INT *ix) {
    cblas_strsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void stbmv_(char *u, char *t, char *d, INT *n, INT *k, float *a, INT *lda, float *x, INT *ix) {
    cblas_stbmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void stbsv_(char *u, char *t, char *d, INT *n, INT *k, float *a, INT *lda, float *x, INT *ix) {
    cblas_stbsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void stpmv_(char *u, char *t, char *d, INT *n, float *ap, float *x, INT *ix) {
    cblas_stpmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}
void stpsv_(char *u, char *t, char *d, INT *n, float *ap, float *x, INT *ix) {
    cblas_stpsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}

/* --- Complex double --- */
double _Complex zdotc_(INT *n, void *x, INT *incx, void *y, INT *incy) {
    double _Complex ret = 0.0;
    cblas_zdotc_sub(*n, x, *incx, y, *incy, &ret);
    return ret;
}
double _Complex zdotu_(INT *n, void *x, INT *incx, void *y, INT *incy) {
    double _Complex ret = 0.0;
    cblas_zdotu_sub(*n, x, *incx, y, *incy, &ret);
    return ret;
}
double dznrm2_(INT *n, void *x, INT *incx) { return cblas_dznrm2(*n, x, *incx); }
double dzasum_(INT *n, void *x, INT *incx) { return cblas_dzasum(*n, x, *incx); }
INT izamax_(INT *n, void *x, INT *incx) { return (*n <= 0) ? 0 : (INT)(cblas_izamax(*n, x, *incx) + 1); }
void zaxpy_(INT *n, void *a, void *x, INT *incx, void *y, INT *incy) { cblas_zaxpy(*n, a, x, *incx, y, *incy); }
void zcopy_(INT *n, void *x, INT *incx, void *y, INT *incy) { cblas_zcopy(*n, x, *incx, y, *incy); }
void zswap_(INT *n, void *x, INT *incx, void *y, INT *incy) { cblas_zswap(*n, x, *incx, y, *incy); }
void zscal_(INT *n, void *a, void *x, INT *incx) { cblas_zscal(*n, a, x, *incx); }
void zdscal_(INT *n, double *a, void *x, INT *incx) { cblas_zdscal(*n, *a, x, *incx); }
void zdrot_(INT *n, void *x, INT *incx, void *y, INT *incy, double *c, double *s) { cblas_zdrot(*n, x, *incx, y, *incy, *c, *s); }
void zrotg_(void *a, void *b, double *c, void *s) { cblas_zrotg(a, b, c, s); }
void zgemv_(char *t, INT *m, INT *n, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_zgemv(CblasColMajor, f_trans(t), *m, *n, al, a, *lda, x, *ix, be, y, *iy);
}
void zgbmv_(char *t, INT *m, INT *n, INT *kl, INT *ku, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_zgbmv(CblasColMajor, f_trans(t), *m, *n, *kl, *ku, al, a, *lda, x, *ix, be, y, *iy);
}
void zhemv_(char *u, INT *n, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_zhemv(CblasColMajor, f_uplo(u), *n, al, a, *lda, x, *ix, be, y, *iy);
}
void zhbmv_(char *u, INT *n, INT *k, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_zhbmv(CblasColMajor, f_uplo(u), *n, *k, al, a, *lda, x, *ix, be, y, *iy);
}
void zhpmv_(char *u, INT *n, void *al, void *ap, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_zhpmv(CblasColMajor, f_uplo(u), *n, al, ap, x, *ix, be, y, *iy);
}
void zgerc_(INT *m, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_zgerc(CblasColMajor, *m, *n, al, x, *ix, y, *iy, a, *lda);
}
void zgeru_(INT *m, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_zgeru(CblasColMajor, *m, *n, al, x, *ix, y, *iy, a, *lda);
}
void zher_(char *u, INT *n, double *al, void *x, INT *ix, void *a, INT *lda) {
    cblas_zher(CblasColMajor, f_uplo(u), *n, *al, x, *ix, a, *lda);
}
void zher2_(char *u, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_zher2(CblasColMajor, f_uplo(u), *n, al, x, *ix, y, *iy, a, *lda);
}
void zhpr_(char *u, INT *n, double *al, void *x, INT *ix, void *ap) {
    cblas_zhpr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, ap);
}
void zhpr2_(char *u, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *ap) {
    cblas_zhpr2(CblasColMajor, f_uplo(u), *n, al, x, *ix, y, *iy, ap);
}
void zgemm_(char *ta, char *tb, INT *m, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_zgemm(CblasColMajor, f_trans(ta), f_trans(tb), *m, *n, *k, al, a, *lda, b, *ldb, be, c, *ldc);
}
void zsymm_(char *si, char *u, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_zsymm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, al, a, *lda, b, *ldb, be, c, *ldc);
}
void zhemm_(char *si, char *u, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_zhemm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, al, a, *lda, b, *ldb, be, c, *ldc);
}
void zsyrk_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *be, void *c, INT *ldc) {
    cblas_zsyrk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, be, c, *ldc);
}
void zherk_(char *u, char *t, INT *n, INT *k, double *al, void *a, INT *lda, double *be, void *c, INT *ldc) {
    cblas_zherk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, *be, c, *ldc);
}
void zsyr2k_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_zsyr2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, b, *ldb, be, c, *ldc);
}
void zher2k_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, double *be, void *c, INT *ldc) {
    cblas_zher2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, b, *ldb, *be, c, *ldc);
}
void ztrsm_(char *si, char *u, char *t, char *d, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb) {
    cblas_ztrsm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, al, a, *lda, b, *ldb);
}
void ztrmm_(char *si, char *u, char *t, char *d, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb) {
    cblas_ztrmm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, al, a, *lda, b, *ldb);
}
void ztrmv_(char *u, char *t, char *d, INT *n, void *a, INT *lda, void *x, INT *ix) {
    cblas_ztrmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void ztrsv_(char *u, char *t, char *d, INT *n, void *a, INT *lda, void *x, INT *ix) {
    cblas_ztrsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void ztbmv_(char *u, char *t, char *d, INT *n, INT *k, void *a, INT *lda, void *x, INT *ix) {
    cblas_ztbmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void ztbsv_(char *u, char *t, char *d, INT *n, INT *k, void *a, INT *lda, void *x, INT *ix) {
    cblas_ztbsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void ztpmv_(char *u, char *t, char *d, INT *n, void *ap, void *x, INT *ix) {
    cblas_ztpmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}
void ztpsv_(char *u, char *t, char *d, INT *n, void *ap, void *x, INT *ix) {
    cblas_ztpsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}

/* --- Complex single --- */
float _Complex cdotc_(INT *n, void *x, INT *incx, void *y, INT *incy) {
    float _Complex ret = 0.0f;
    cblas_cdotc_sub(*n, x, *incx, y, *incy, &ret);
    return ret;
}
float _Complex cdotu_(INT *n, void *x, INT *incx, void *y, INT *incy) {
    float _Complex ret = 0.0f;
    cblas_cdotu_sub(*n, x, *incx, y, *incy, &ret);
    return ret;
}
float scnrm2_(INT *n, void *x, INT *incx) { return cblas_scnrm2(*n, x, *incx); }
float scasum_(INT *n, void *x, INT *incx) { return cblas_scasum(*n, x, *incx); }
INT icamax_(INT *n, void *x, INT *incx) { return (*n <= 0) ? 0 : (INT)(cblas_icamax(*n, x, *incx) + 1); }
void caxpy_(INT *n, void *a, void *x, INT *incx, void *y, INT *incy) { cblas_caxpy(*n, a, x, *incx, y, *incy); }
void ccopy_(INT *n, void *x, INT *incx, void *y, INT *incy) { cblas_ccopy(*n, x, *incx, y, *incy); }
void cswap_(INT *n, void *x, INT *incx, void *y, INT *incy) { cblas_cswap(*n, x, *incx, y, *incy); }
void cscal_(INT *n, void *a, void *x, INT *incx) { cblas_cscal(*n, a, x, *incx); }
void csscal_(INT *n, float *a, void *x, INT *incx) { cblas_csscal(*n, *a, x, *incx); }
void csrot_(INT *n, void *x, INT *incx, void *y, INT *incy, float *c, float *s) { cblas_csrot(*n, x, *incx, y, *incy, *c, *s); }
void crotg_(void *a, void *b, float *c, void *s) { cblas_crotg(a, b, c, s); }
void cgemv_(char *t, INT *m, INT *n, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_cgemv(CblasColMajor, f_trans(t), *m, *n, al, a, *lda, x, *ix, be, y, *iy);
}
void cgbmv_(char *t, INT *m, INT *n, INT *kl, INT *ku, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_cgbmv(CblasColMajor, f_trans(t), *m, *n, *kl, *ku, al, a, *lda, x, *ix, be, y, *iy);
}
void chemv_(char *u, INT *n, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_chemv(CblasColMajor, f_uplo(u), *n, al, a, *lda, x, *ix, be, y, *iy);
}
void chbmv_(char *u, INT *n, INT *k, void *al, void *a, INT *lda, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_chbmv(CblasColMajor, f_uplo(u), *n, *k, al, a, *lda, x, *ix, be, y, *iy);
}
void chpmv_(char *u, INT *n, void *al, void *ap, void *x, INT *ix, void *be, void *y, INT *iy) {
    cblas_chpmv(CblasColMajor, f_uplo(u), *n, al, ap, x, *ix, be, y, *iy);
}
void cgerc_(INT *m, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_cgerc(CblasColMajor, *m, *n, al, x, *ix, y, *iy, a, *lda);
}
void cgeru_(INT *m, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_cgeru(CblasColMajor, *m, *n, al, x, *ix, y, *iy, a, *lda);
}
void cher_(char *u, INT *n, float *al, void *x, INT *ix, void *a, INT *lda) {
    cblas_cher(CblasColMajor, f_uplo(u), *n, *al, x, *ix, a, *lda);
}
void cher2_(char *u, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *a, INT *lda) {
    cblas_cher2(CblasColMajor, f_uplo(u), *n, al, x, *ix, y, *iy, a, *lda);
}
void chpr_(char *u, INT *n, float *al, void *x, INT *ix, void *ap) {
    cblas_chpr(CblasColMajor, f_uplo(u), *n, *al, x, *ix, ap);
}
void chpr2_(char *u, INT *n, void *al, void *x, INT *ix, void *y, INT *iy, void *ap) {
    cblas_chpr2(CblasColMajor, f_uplo(u), *n, al, x, *ix, y, *iy, ap);
}
void cgemm_(char *ta, char *tb, INT *m, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_cgemm(CblasColMajor, f_trans(ta), f_trans(tb), *m, *n, *k, al, a, *lda, b, *ldb, be, c, *ldc);
}
void csymm_(char *si, char *u, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_csymm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, al, a, *lda, b, *ldb, be, c, *ldc);
}
void chemm_(char *si, char *u, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_chemm(CblasColMajor, f_side(si), f_uplo(u), *m, *n, al, a, *lda, b, *ldb, be, c, *ldc);
}
void csyrk_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *be, void *c, INT *ldc) {
    cblas_csyrk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, be, c, *ldc);
}
void cherk_(char *u, char *t, INT *n, INT *k, float *al, void *a, INT *lda, float *be, void *c, INT *ldc) {
    cblas_cherk(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, *al, a, *lda, *be, c, *ldc);
}
void csyr2k_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, void *be, void *c, INT *ldc) {
    cblas_csyr2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, b, *ldb, be, c, *ldc);
}
void cher2k_(char *u, char *t, INT *n, INT *k, void *al, void *a, INT *lda, void *b, INT *ldb, float *be, void *c, INT *ldc) {
    cblas_cher2k(CblasColMajor, f_uplo(u), f_trans(t), *n, *k, al, a, *lda, b, *ldb, *be, c, *ldc);
}
void ctrsm_(char *si, char *u, char *t, char *d, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb) {
    cblas_ctrsm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, al, a, *lda, b, *ldb);
}
void ctrmm_(char *si, char *u, char *t, char *d, INT *m, INT *n, void *al, void *a, INT *lda, void *b, INT *ldb) {
    cblas_ctrmm(CblasColMajor, f_side(si), f_uplo(u), f_trans(t), f_diag(d), *m, *n, al, a, *lda, b, *ldb);
}
void ctrmv_(char *u, char *t, char *d, INT *n, void *a, INT *lda, void *x, INT *ix) {
    cblas_ctrmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void ctrsv_(char *u, char *t, char *d, INT *n, void *a, INT *lda, void *x, INT *ix) {
    cblas_ctrsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, a, *lda, x, *ix);
}
void ctbmv_(char *u, char *t, char *d, INT *n, INT *k, void *a, INT *lda, void *x, INT *ix) {
    cblas_ctbmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void ctbsv_(char *u, char *t, char *d, INT *n, INT *k, void *a, INT *lda, void *x, INT *ix) {
    cblas_ctbsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, *k, a, *lda, x, *ix);
}
void ctpmv_(char *u, char *t, char *d, INT *n, void *ap, void *x, INT *ix) {
    cblas_ctpmv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}
void ctpsv_(char *u, char *t, char *d, INT *n, void *ap, void *x, INT *ix) {
    cblas_ctpsv(CblasColMajor, f_uplo(u), f_trans(t), f_diag(d), *n, ap, x, *ix);
}
