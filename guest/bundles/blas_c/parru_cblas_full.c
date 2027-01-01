/* Complete C11 CBLAS Level 1-3 implementation conforming to `semicolon_cblas.h`.
 *
 * Delegates hot FP64 `cblas_ddot`, `cblas_daxpy`, and column-major NN `cblas_dgemm`
 * directly to Parru's compiled upstream OpenBLAS 0.3.34 kernels (`parru_ddot`,
 * `parru_daxpy`, `parru_dgemm_nn`), using generic scalar kernels for strict
 * wasm64 and `kernel/wasm/*128` for dual-gate opt-in `v128`.
 *
 * Supports both CblasColMajor and CblasRowMajor across s/d/c/z precisions with
 * zero Fortran, zero wasi-libc, zero dynamic allocation.
 */
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include "semicolon_cblas.h"

extern double parru_ddot(int64_t n, const double *x, const double *y);
extern void parru_daxpy(int64_t n, double alpha, const double *x, double *y);
extern void parru_dgemm_nn(
    int64_t m, int64_t n, int64_t k,
    double alpha, const double *a, int64_t lda,
    const double *b, int64_t ldb,
    double beta, double *c, int64_t ldc
);
extern void parru_dgemm_colmajor(
    int32_t trans_a, int32_t trans_b,
    int64_t m, int64_t n, int64_t k,
    double alpha, const double *a, int64_t lda,
    const double *b, int64_t ldb,
    double beta, double *c, int64_t ldc
);

static inline INT parru_ix(INT i, INT n, INT inc) {
    return inc >= 0 ? (INT)((int64_t)i * inc) : (INT)((int64_t)(i - (n - 1)) * inc);
}

/* ============================================================================
 * Macro templates for real (s/d) BLAS Level 1, 2, 3
 * ============================================================================ */
#define DEFINE_REAL_BLAS(P, T, FABS, SQRT, USE_OB)                                                 \
T cblas_##P##dot(const INT n, const T *x, const INT incx, const T *y, const INT incy) {            \
    if (n <= 0) return (T)0;                                                                       \
    if (USE_OB && incx == 1 && incy == 1) return (T)parru_ddot((int64_t)n, (const double *)x, (const double *)y); \
    T acc = (T)0;                                                                                  \
    for (INT i = 0; i < n; i++) acc += x[parru_ix(i, n, incx)] * y[parru_ix(i, n, incy)];       \
    return acc;                                                                                    \
}                                                                                                  \
T cblas_##P##nrm2(const INT n, const T *x, const INT incx) {                                       \
    if (n <= 0 || incx <= 0) return (T)0;                                                          \
    T scale = (T)0, ssq = (T)1;                                                                    \
    for (INT i = 0; i < n; i++) {                                                                  \
        T xi = x[(int64_t)i * incx];                                                               \
        if (xi != (T)0) {                                                                          \
            T a = FABS(xi);                                                                        \
            if (scale < a) { T r = scale / a; ssq = (T)1 + ssq * r * r; scale = a; }               \
            else { T r = a / scale; ssq += r * r; }                                                \
        }                                                                                          \
    }                                                                                              \
    return scale * SQRT(ssq);                                                                      \
}                                                                                                  \
T cblas_##P##asum(const INT n, const T *x, const INT incx) {                                       \
    if (n <= 0 || incx <= 0) return (T)0;                                                          \
    T s = (T)0;                                                                                    \
    for (INT i = 0; i < n; i++) s += FABS(x[(int64_t)i * incx]);                                   \
    return s;                                                                                      \
}                                                                                                  \
CBLAS_INDEX cblas_i##P##amax(const INT n, const T *x, const INT incx) {                            \
    if (n <= 0 || incx <= 0) return 0;                                                             \
    CBLAS_INDEX best = 0; T bv = FABS(x[0]);                                                       \
    for (INT i = 1; i < n; i++) {                                                                  \
        T v = FABS(x[(int64_t)i * incx]);                                                          \
        if (v > bv) { bv = v; best = (CBLAS_INDEX)i; }                                             \
    }                                                                                              \
    return best;                                                                                   \
}                                                                                                  \
void cblas_##P##axpy(const INT n, const T alpha, const T *x, const INT incx, T *y, const INT incy) { \
    if (n <= 0 || alpha == (T)0) return;                                                           \
    if (USE_OB && incx == 1 && incy == 1) { parru_daxpy((int64_t)n, (double)alpha, (const double *)x, (double *)y); return; } \
    for (INT i = 0; i < n; i++) y[parru_ix(i, n, incy)] += alpha * x[parru_ix(i, n, incx)];      \
}                                                                                                  \
void cblas_##P##copy(const INT n, const T *x, const INT incx, T *y, const INT incy) {              \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) y[parru_ix(i, n, incy)] = x[parru_ix(i, n, incx)];               \
}                                                                                                  \
void cblas_##P##swap(const INT n, T *x, const INT incx, T *y, const INT incy) {                    \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT ix = parru_ix(i, n, incx), iy = parru_ix(i, n, incy);                                \
        T tmp = x[ix]; x[ix] = y[iy]; y[iy] = tmp;                                                 \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##scal(const INT n, const T alpha, T *x, const INT incx) {                           \
    if (n <= 0 || incx <= 0) return;                                                               \
    for (INT i = 0; i < n; i++) x[(int64_t)i * incx] *= alpha;                                     \
}                                                                                                  \
void cblas_##P##rot(const INT n, T *x, const INT incx, T *y, const INT incy, const T c, const T s) { \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT ix = parru_ix(i, n, incx), iy = parru_ix(i, n, incy);                                \
        T tx = c * x[ix] + s * y[iy];                                                              \
        y[iy] = c * y[iy] - s * x[ix];                                                             \
        x[ix] = tx;                                                                                \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##rotg(T *a, T *b, T *c, T *s) {                                                     \
    T da = *a, db = *b, roe = FABS(da) > FABS(db) ? da : db;                                       \
    T scale = FABS(da) + FABS(db), r = (T)0, z = (T)0;                                             \
    if (scale == (T)0) { *c = (T)1; *s = (T)0; }                                                   \
    else {                                                                                         \
        T ra = da / scale, rb = db / scale;                                                        \
        r = scale * SQRT(ra * ra + rb * rb);                                                       \
        if (roe < (T)0) r = -r;                                                                    \
        *c = da / r; *s = db / r;                                                                  \
        z = (T)1;                                                                                  \
        if (FABS(da) > FABS(db)) z = *s;                                                           \
        if (FABS(db) >= FABS(da) && *c != (T)0) z = (T)1 / *c;                                     \
    }                                                                                              \
    *a = r; *b = z;                                                                                \
}                                                                                                  \
void cblas_##P##rotm(const INT n, T *x, const INT incx, T *y, const INT incy, const T *p) {        \
    if (n <= 0 || p[0] == (T)-2) return;                                                           \
    T flag = p[0], h11, h12, h21, h22;                                                             \
    if (flag < (T)0) { h11 = p[1]; h21 = p[2]; h12 = p[3]; h22 = p[4]; }                           \
    else if (flag == (T)0) { h11 = (T)1; h21 = p[2]; h12 = p[3]; h22 = (T)1; }                     \
    else { h11 = p[1]; h21 = (T)-1; h12 = (T)1; h22 = p[4]; }                                      \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT ix = parru_ix(i, n, incx), iy = parru_ix(i, n, incy);                                \
        T w = x[ix], z = y[iy];                                                                    \
        x[ix] = w * h11 + z * h12;                                                                 \
        y[iy] = w * h21 + z * h22;                                                                 \
    }                                                                                              \
}                                                                                                  \
static inline T P##_get(const CBLAS_ORDER o, const T *a, INT lda, INT i, INT j) {                  \
    return o == CblasColMajor ? a[(int64_t)i + (int64_t)j * lda] : a[(int64_t)i * lda + j];        \
}                                                                                                  \
static inline void P##_set(const CBLAS_ORDER o, T *a, INT lda, INT i, INT j, T v) {                \
    if (o == CblasColMajor) a[(int64_t)i + (int64_t)j * lda] = v;                                  \
    else a[(int64_t)i * lda + j] = v;                                                              \
}                                                                                                  \
void cblas_##P##gemv(const CBLAS_ORDER o, const CBLAS_TRANSPOSE trans, const INT m, const INT n,   \
    const T alpha, const T *a, const INT lda, const T *x, const INT incx,                          \
    const T beta, T *y, const INT incy) {                                                          \
    if (m <= 0 || n <= 0) return;                                                                  \
    int tr = (trans != CblasNoTrans);                                                              \
    INT rows = tr ? n : m, cols = tr ? m : n;                                                      \
    for (INT i = 0; i < rows; i++) {                                                               \
        INT iy = parru_ix(i, rows, incy);                                                         \
        T yi = beta == (T)0 ? (T)0 : beta * y[iy];                                                 \
        if (alpha != (T)0) {                                                                       \
            T acc = (T)0;                                                                          \
            for (INT j = 0; j < cols; j++) {                                                       \
                T aij = tr ? P##_get(o, a, lda, j, i) : P##_get(o, a, lda, i, j);                  \
                acc += aij * x[parru_ix(j, cols, incx)];                                          \
            }                                                                                      \
            yi += alpha * acc;                                                                     \
        }                                                                                          \
        y[iy] = yi;                                                                                \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gbmv(const CBLAS_ORDER o, const CBLAS_TRANSPOSE trans, const INT m, const INT n,   \
    const INT kl, const INT ku, const T alpha, const T *a, const INT lda,                          \
    const T *x, const INT incx, const T beta, T *y, const INT incy) {                              \
    if (m <= 0 || n <= 0) return;                                                                  \
    int tr = (trans != CblasNoTrans);                                                              \
    INT rows = tr ? n : m, cols = tr ? m : n;                                                      \
    for (INT i = 0; i < rows; i++) {                                                               \
        INT iy = parru_ix(i, rows, incy);                                                         \
        T yi = beta == (T)0 ? (T)0 : beta * y[iy];                                                 \
        if (alpha != (T)0) {                                                                       \
            T acc = (T)0;                                                                          \
            for (INT j = 0; j < cols; j++) {                                                       \
                INT r = tr ? j : i, c = tr ? i : j;                                                \
                if (r >= c - ku && r <= c + kl) {                                                  \
                    T aij = (o == CblasColMajor)                                                   \
                        ? a[(int64_t)(ku + r - c) + (int64_t)c * lda]                              \
                        : a[(int64_t)r * lda + (kl + c - r)];                                      \
                    acc += aij * x[parru_ix(j, cols, incx)];                                      \
                }                                                                                  \
            }                                                                                      \
            yi += alpha * acc;                                                                     \
        }                                                                                          \
        y[iy] = yi;                                                                                \
    }                                                                                              \
}                                                                                                  \
static inline T P##_sym_get(const CBLAS_ORDER o, const CBLAS_UPLO u, const T *a, INT lda, INT i, INT j) { \
    if (u == CblasUpper) return i <= j ? P##_get(o, a, lda, i, j) : P##_get(o, a, lda, j, i);      \
    return i >= j ? P##_get(o, a, lda, i, j) : P##_get(o, a, lda, j, i);                           \
}                                                                                                  \
void cblas_##P##symv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,          \
    const T *a, const INT lda, const T *x, const INT incx, const T beta, T *y, const INT incy) {   \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        T yi = beta == (T)0 ? (T)0 : beta * y[iy];                                                 \
        if (alpha != (T)0) {                                                                       \
            T acc = (T)0;                                                                          \
            for (INT j = 0; j < n; j++) acc += P##_sym_get(o, u, a, lda, i, j) * x[parru_ix(j, n, incx)]; \
            yi += alpha * acc;                                                                     \
        }                                                                                          \
        y[iy] = yi;                                                                                \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##sbmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const INT k,            \
    const T alpha, const T *a, const INT lda, const T *x, const INT incx,                          \
    const T beta, T *y, const INT incy) {                                                          \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        T yi = beta == (T)0 ? (T)0 : beta * y[iy];                                                 \
        if (alpha != (T)0) {                                                                       \
            T acc = (T)0;                                                                          \
            for (INT j = 0; j < n; j++) {                                                          \
                INT r = i, c = j;                                                                  \
                if (u == CblasUpper ? (r > c) : (r < c)) { INT t = r; r = c; c = t; }              \
                INT diff = u == CblasUpper ? (c - r) : (r - c);                                    \
                if (diff <= k) {                                                                   \
                    T aij = (o == CblasColMajor)                                                   \
                        ? a[(int64_t)(u == CblasUpper ? k - diff : diff) + (int64_t)c * lda]       \
                        : a[(int64_t)r * lda + (u == CblasUpper ? diff : k - diff)];               \
                    acc += aij * x[parru_ix(j, n, incx)];                                         \
                }                                                                                  \
            }                                                                                      \
            yi += alpha * acc;                                                                     \
        }                                                                                          \
        y[iy] = yi;                                                                                \
    }                                                                                              \
}                                                                                                  \
static inline INT P##_pk_idx(const CBLAS_ORDER o, const CBLAS_UPLO u, INT n, INT i, INT j) {       \
    if (u == CblasUpper) {                                                                         \
        if (i > j) { INT t = i; i = j; j = t; }                                                    \
        return o == CblasColMajor ? (INT)(i + (int64_t)j * (j + 1) / 2)                            \
                                  : (INT)((int64_t)i * (2 * n - i - 1) / 2 + j);                   \
    } else {                                                                                       \
        if (i < j) { INT t = i; i = j; j = t; }                                                    \
        return o == CblasColMajor ? (INT)((int64_t)j * (2 * n - j - 1) / 2 + i)                    \
                                  : (INT)(j + (int64_t)i * (i + 1) / 2);                           \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##spmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,          \
    const T *ap, const T *x, const INT incx, const T beta, T *y, const INT incy) {                 \
    if (n <= 0) return;                                                                            \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        T yi = beta == (T)0 ? (T)0 : beta * y[iy];                                                 \
        if (alpha != (T)0) {                                                                       \
            T acc = (T)0;                                                                          \
            for (INT j = 0; j < n; j++) acc += ap[P##_pk_idx(o, u, n, i, j)] * x[parru_ix(j, n, incx)]; \
            yi += alpha * acc;                                                                     \
        }                                                                                          \
        y[iy] = yi;                                                                                \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const T *a, const INT lda, T *x, const INT incx) {         \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int up = (u == CblasUpper);                                                                    \
    int eff_up = tr ? !up : up;                                                                    \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (P##_get(o, a, lda, i, i) * x[ix]) : x[ix];                           \
            for (INT j = i + 1; j < n; j++) {                                                      \
                T aij = tr ? P##_get(o, a, lda, j, i) : P##_get(o, a, lda, i, j);                  \
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (P##_get(o, a, lda, i, i) * x[ix]) : x[ix];                           \
            for (INT j = 0; j < i; j++) {                                                          \
                T aij = tr ? P##_get(o, a, lda, j, i) : P##_get(o, a, lda, i, j);                  \
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const T *a, const INT lda, T *x, const INT incx) {         \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = i + 1; j < n; j++) {                                                      \
                T aij = tr ? P##_get(o, a, lda, j, i) : P##_get(o, a, lda, i, j);                  \
                sum -= aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            if (nounit) sum /= P##_get(o, a, lda, i, i);                                           \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = 0; j < i; j++) {                                                          \
                T aij = tr ? P##_get(o, a, lda, j, i) : P##_get(o, a, lda, i, j);                  \
                sum -= aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            if (nounit) sum /= P##_get(o, a, lda, i, i);                                           \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
static inline T P##_tb_get(const CBLAS_ORDER o, const CBLAS_UPLO u, const T *a, INT lda, INT k, INT r, INT c) { \
    if (u == CblasUpper) {                                                                         \
        if (r > c || c - r > k) return (T)0;                                                       \
        return o == CblasColMajor ? a[(int64_t)(k + r - c) + (int64_t)c * lda] : a[(int64_t)r * lda + (c - r)]; \
    } else {                                                                                       \
        if (r < c || r - c > k) return (T)0;                                                       \
        return o == CblasColMajor ? a[(int64_t)(r - c) + (int64_t)c * lda] : a[(int64_t)r * lda + (k + c - r)]; \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tbmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const INT k, const T *a, const INT lda, T *x, const INT incx) { \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (P##_tb_get(o, u, a, lda, k, i, i) * x[ix]) : x[ix];                  \
            for (INT j = i + 1; j < n && j <= i + k; j++) {                                        \
                T aij = tr ? P##_tb_get(o, u, a, lda, k, j, i) : P##_tb_get(o, u, a, lda, k, i, j);\
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (P##_tb_get(o, u, a, lda, k, i, i) * x[ix]) : x[ix];                  \
            for (INT j = (i > k ? i - k : 0); j < i; j++) {                                        \
                T aij = tr ? P##_tb_get(o, u, a, lda, k, j, i) : P##_tb_get(o, u, a, lda, k, i, j);\
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tbsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const INT k, const T *a, const INT lda, T *x, const INT incx) { \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = i + 1; j < n && j <= i + k; j++) {                                        \
                T aij = tr ? P##_tb_get(o, u, a, lda, k, j, i) : P##_tb_get(o, u, a, lda, k, i, j);\
                sum -= aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            if (nounit) sum /= P##_tb_get(o, u, a, lda, k, i, i);                                  \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = (i > k ? i - k : 0); j < i; j++) {                                        \
                T aij = tr ? P##_tb_get(o, u, a, lda, k, j, i) : P##_tb_get(o, u, a, lda, k, i, j);\
                sum -= aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            if (nounit) sum /= P##_tb_get(o, u, a, lda, k, i, i);                                  \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tpmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const T *ap, T *x, const INT incx) {                       \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (ap[P##_pk_idx(o, u, n, i, i)] * x[ix]) : x[ix];                      \
            for (INT j = i + 1; j < n; j++) {                                                      \
                T aij = ap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j)];                           \
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T acc = nounit ? (ap[P##_pk_idx(o, u, n, i, i)] * x[ix]) : x[ix];                      \
            for (INT j = 0; j < i; j++) {                                                          \
                T aij = ap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j)];                           \
                acc += aij * x[parru_ix(j, n, incx)];                                             \
            }                                                                                      \
            x[ix] = acc;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tpsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const T *ap, T *x, const INT incx) {                       \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = i + 1; j < n; j++)                                                        \
                sum -= ap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j)] * x[parru_ix(j, n, incx)]; \
            if (nounit) sum /= ap[P##_pk_idx(o, u, n, i, i)];                                      \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            T sum = x[ix];                                                                         \
            for (INT j = 0; j < i; j++)                                                            \
                sum -= ap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j)] * x[parru_ix(j, n, incx)]; \
            if (nounit) sum /= ap[P##_pk_idx(o, u, n, i, i)];                                      \
            x[ix] = sum;                                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##ger(const CBLAS_ORDER o, const INT m, const INT n, const T alpha,                  \
    const T *x, const INT incx, const T *y, const INT incy, T *a, const INT lda) {                 \
    if (m <= 0 || n <= 0 || alpha == (T)0) return;                                                 \
    for (INT j = 0; j < n; j++) {                                                                  \
        T ty = alpha * y[parru_ix(j, n, incy)];                                                   \
        for (INT i = 0; i < m; i++) {                                                              \
            T v = P##_get(o, a, lda, i, j) + x[parru_ix(i, m, incx)] * ty;                        \
            P##_set(o, a, lda, i, j, v);                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syr(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,           \
    const T *x, const INT incx, T *a, const INT lda) {                                             \
    if (n <= 0 || alpha == (T)0) return;                                                           \
    for (INT j = 0; j < n; j++) {                                                                  \
        T ty = alpha * x[parru_ix(j, n, incx)];                                                   \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++)                                                              \
            P##_set(o, a, lda, i, j, P##_get(o, a, lda, i, j) + x[parru_ix(i, n, incx)] * ty);    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syr2(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,          \
    const T *x, const INT incx, const T *y, const INT incy, T *a, const INT lda) {                 \
    if (n <= 0 || alpha == (T)0) return;                                                           \
    for (INT j = 0; j < n; j++) {                                                                  \
        T txj = alpha * x[parru_ix(j, n, incx)], tyj = alpha * y[parru_ix(j, n, incy)];          \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            T xi = x[parru_ix(i, n, incx)], yi = y[parru_ix(i, n, incy)];                        \
            P##_set(o, a, lda, i, j, P##_get(o, a, lda, i, j) + xi * tyj + yi * txj);              \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##spr(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,           \
    const T *x, const INT incx, T *ap) {                                                           \
    if (n <= 0 || alpha == (T)0) return;                                                           \
    for (INT j = 0; j < n; j++) {                                                                  \
        T ty = alpha * x[parru_ix(j, n, incx)];                                                   \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) ap[P##_pk_idx(o, u, n, i, j)] += x[parru_ix(i, n, incx)] * ty; \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##spr2(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const T alpha,          \
    const T *x, const INT incx, const T *y, const INT incy, T *ap) {                               \
    if (n <= 0 || alpha == (T)0) return;                                                           \
    for (INT j = 0; j < n; j++) {                                                                  \
        T txj = alpha * x[parru_ix(j, n, incx)], tyj = alpha * y[parru_ix(j, n, incy)];          \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            ap[P##_pk_idx(o, u, n, i, j)] += x[parru_ix(i, n, incx)] * tyj + y[parru_ix(i, n, incy)] * txj; \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gemm(const CBLAS_ORDER o, const CBLAS_TRANSPOSE ta, const CBLAS_TRANSPOSE tb,      \
    const INT m, const INT n, const INT k, const T alpha, const T *a, const INT lda,               \
    const T *b, const INT ldb, const T beta, T *c, const INT ldc) {                                \
    if (m <= 0 || n <= 0) return;                                                                  \
    if (USE_OB) {                                                                                  \
        if (o == CblasColMajor) {                                                                  \
            parru_dgemm_colmajor(                                                                 \
                ta != CblasNoTrans, tb != CblasNoTrans,                                            \
                (int64_t)m, (int64_t)n, (int64_t)k, (double)alpha,                                 \
                (const double *)a, (int64_t)lda, (const double *)b, (int64_t)ldb,                  \
                (double)beta, (double *)c, (int64_t)ldc);                                          \
            return;                                                                                \
        }                                                                                          \
        /* Row-major C = alpha*op(A)*op(B) + beta*C <=> Col-major C^T = alpha*op(B)^T*op(A)^T + beta*C^T */ \
        parru_dgemm_colmajor(                                                                     \
            tb != CblasNoTrans, ta != CblasNoTrans,                                                \
            (int64_t)n, (int64_t)m, (int64_t)k, (double)alpha,                                     \
            (const double *)b, (int64_t)ldb, (const double *)a, (int64_t)lda,                      \
            (double)beta, (double *)c, (int64_t)ldc);                                              \
        return;                                                                                    \
    }                                                                                              \
    int tta = (ta != CblasNoTrans), ttb = (tb != CblasNoTrans);                                    \
    for (INT j = 0; j < n; j++) {                                                                  \
        for (INT i = 0; i < m; i++) {                                                              \
            T acc = (T)0;                                                                          \
            for (INT p = 0; p < k; p++) {                                                          \
                T av = tta ? P##_get(o, a, lda, p, i) : P##_get(o, a, lda, i, p);                  \
                T bv = ttb ? P##_get(o, b, ldb, j, p) : P##_get(o, b, ldb, p, j);                  \
                acc += av * bv;                                                                    \
            }                                                                                      \
            T oc = beta == (T)0 ? (T)0 : beta * P##_get(o, c, ldc, i, j);                          \
            P##_set(o, c, ldc, i, j, oc + alpha * acc);                                            \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gemmtr(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE ta,          \
    const CBLAS_TRANSPOSE tb, const INT n, const INT k, const T alpha, const T *a, const INT lda,  \
    const T *b, const INT ldb, const T beta, T *c, const INT ldc) {                                \
    if (n <= 0) return;                                                                            \
    int tta = (ta != CblasNoTrans), ttb = (tb != CblasNoTrans);                                    \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            T acc = (T)0;                                                                          \
            for (INT p = 0; p < k; p++) {                                                          \
                T av = tta ? P##_get(o, a, lda, p, i) : P##_get(o, a, lda, i, p);                  \
                T bv = ttb ? P##_get(o, b, ldb, j, p) : P##_get(o, b, ldb, p, j);                  \
                acc += av * bv;                                                                    \
            }                                                                                      \
            T oc = beta == (T)0 ? (T)0 : beta * P##_get(o, c, ldc, i, j);                          \
            P##_set(o, c, ldc, i, j, oc + alpha * acc);                                            \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##symm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const INT m, const INT n, const T alpha, const T *a, const INT lda,                            \
    const T *b, const INT ldb, const T beta, T *c, const INT ldc) {                                \
    if (m <= 0 || n <= 0) return;                                                                  \
    for (INT j = 0; j < n; j++) {                                                                  \
        for (INT i = 0; i < m; i++) {                                                              \
            T acc = (T)0;                                                                          \
            if (side == CblasLeft) {                                                               \
                for (INT p = 0; p < m; p++) acc += P##_sym_get(o, u, a, lda, i, p) * P##_get(o, b, ldb, p, j); \
            } else {                                                                               \
                for (INT p = 0; p < n; p++) acc += P##_get(o, b, ldb, i, p) * P##_sym_get(o, u, a, lda, p, j); \
            }                                                                                      \
            T oc = beta == (T)0 ? (T)0 : beta * P##_get(o, c, ldc, i, j);                          \
            P##_set(o, c, ldc, i, j, oc + alpha * acc);                                            \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syrk(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const INT n, const INT k, const T alpha, const T *a, const INT lda,                            \
    const T beta, T *c, const INT ldc) {                                                           \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans);                                                              \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            T acc = (T)0;                                                                          \
            for (INT p = 0; p < k; p++) {                                                          \
                T ai = tr ? P##_get(o, a, lda, p, i) : P##_get(o, a, lda, i, p);                   \
                T aj = tr ? P##_get(o, a, lda, p, j) : P##_get(o, a, lda, j, p);                   \
                acc += ai * aj;                                                                    \
            }                                                                                      \
            T oc = beta == (T)0 ? (T)0 : beta * P##_get(o, c, ldc, i, j);                          \
            P##_set(o, c, ldc, i, j, oc + alpha * acc);                                            \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syr2k(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,        \
    const INT n, const INT k, const T alpha, const T *a, const INT lda,                            \
    const T *b, const INT ldb, const T beta, T *c, const INT ldc) {                                \
    if (n <= 0) return;                                                                            \
    int tr = (trans != CblasNoTrans);                                                              \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            T acc = (T)0;                                                                          \
            for (INT p = 0; p < k; p++) {                                                          \
                T ai = tr ? P##_get(o, a, lda, p, i) : P##_get(o, a, lda, i, p);                   \
                T aj = tr ? P##_get(o, a, lda, p, j) : P##_get(o, a, lda, j, p);                   \
                T bi = tr ? P##_get(o, b, ldb, p, i) : P##_get(o, b, ldb, i, p);                   \
                T bj = tr ? P##_get(o, b, ldb, p, j) : P##_get(o, b, ldb, j, p);                   \
                acc += ai * bj + bi * aj;                                                          \
            }                                                                                      \
            T oc = beta == (T)0 ? (T)0 : beta * P##_get(o, c, ldc, i, j);                          \
            P##_set(o, c, ldc, i, j, oc + alpha * acc);                                            \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trmm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const CBLAS_TRANSPOSE trans, const CBLAS_DIAG diag, const INT m, const INT n,                  \
    const T alpha, const T *a, const INT lda, T *b, const INT ldb) {                               \
    if (m <= 0 || n <= 0) return;                                                                  \
    if (alpha == (T)0) {                                                                           \
        for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++) P##_set(o, b, ldb, i, j, (T)0);    \
        return;                                                                                    \
    }                                                                                              \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int up = (u == CblasUpper);                                                                    \
    if (side == CblasLeft) {                                                                       \
        int eff_up = tr ? !up : up;                                                                \
        for (INT j = 0; j < n; j++) {                                                              \
            if (eff_up) {                                                                          \
                for (INT i = 0; i < m; i++) {                                                      \
                    T acc = nounit ? P##_get(o, a, lda, i, i) * P##_get(o, b, ldb, i, j) : P##_get(o, b, ldb, i, j); \
                    for (INT k = i + 1; k < m; k++) {                                              \
                        T aik = tr ? P##_get(o, a, lda, k, i) : P##_get(o, a, lda, i, k);          \
                        acc += aik * P##_get(o, b, ldb, k, j);                                     \
                    }                                                                              \
                    P##_set(o, b, ldb, i, j, alpha * acc);                                         \
                }                                                                                  \
            } else {                                                                               \
                for (INT i = m - 1; i >= 0; i--) {                                                 \
                    T acc = nounit ? P##_get(o, a, lda, i, i) * P##_get(o, b, ldb, i, j) : P##_get(o, b, ldb, i, j); \
                    for (INT k = 0; k < i; k++) {                                                  \
                        T aik = tr ? P##_get(o, a, lda, k, i) : P##_get(o, a, lda, i, k);          \
                        acc += aik * P##_get(o, b, ldb, k, j);                                     \
                    }                                                                              \
                    P##_set(o, b, ldb, i, j, alpha * acc);                                         \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
    } else {                                                                                       \
        int eff_up = tr ? !up : up;                                                                \
        for (INT i = 0; i < m; i++) {                                                              \
            if (eff_up) {                                                                          \
                for (INT j = n - 1; j >= 0; j--) {                                                 \
                    T acc = nounit ? P##_get(o, b, ldb, i, j) * P##_get(o, a, lda, j, j) : P##_get(o, b, ldb, i, j); \
                    for (INT k = 0; k < j; k++) {                                                  \
                        T akj = tr ? P##_get(o, a, lda, j, k) : P##_get(o, a, lda, k, j);          \
                        acc += P##_get(o, b, ldb, i, k) * akj;                                     \
                    }                                                                              \
                    P##_set(o, b, ldb, i, j, alpha * acc);                                         \
                }                                                                                  \
            } else {                                                                               \
                for (INT j = 0; j < n; j++) {                                                      \
                    T acc = nounit ? P##_get(o, b, ldb, i, j) * P##_get(o, a, lda, j, j) : P##_get(o, b, ldb, i, j); \
                    for (INT k = j + 1; k < n; k++) {                                              \
                        T akj = tr ? P##_get(o, a, lda, j, k) : P##_get(o, a, lda, k, j);          \
                        acc += P##_get(o, b, ldb, i, k) * akj;                                     \
                    }                                                                              \
                    P##_set(o, b, ldb, i, j, alpha * acc);                                         \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trsm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const CBLAS_TRANSPOSE trans, const CBLAS_DIAG diag, const INT m, const INT n,                  \
    const T alpha, const T *a, const INT lda, T *b, const INT ldb) {                               \
    if (m <= 0 || n <= 0) return;                                                                  \
    for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++)                                        \
        P##_set(o, b, ldb, i, j, alpha == (T)0 ? (T)0 : alpha * P##_get(o, b, ldb, i, j));         \
    if (alpha == (T)0) return;                                                                     \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (side == CblasLeft) {                                                                       \
        for (INT j = 0; j < n; j++) {                                                              \
            if (eff_up) {                                                                          \
                for (INT i = m - 1; i >= 0; i--) {                                                 \
                    T sum = P##_get(o, b, ldb, i, j);                                              \
                    for (INT k = i + 1; k < m; k++) {                                              \
                        T aik = tr ? P##_get(o, a, lda, k, i) : P##_get(o, a, lda, i, k);          \
                        sum -= aik * P##_get(o, b, ldb, k, j);                                     \
                    }                                                                              \
                    if (nounit) sum /= P##_get(o, a, lda, i, i);                                   \
                    P##_set(o, b, ldb, i, j, sum);                                                 \
                }                                                                                  \
            } else {                                                                               \
                for (INT i = 0; i < m; i++) {                                                      \
                    T sum = P##_get(o, b, ldb, i, j);                                              \
                    for (INT k = 0; k < i; k++) {                                                  \
                        T aik = tr ? P##_get(o, a, lda, k, i) : P##_get(o, a, lda, i, k);          \
                        sum -= aik * P##_get(o, b, ldb, k, j);                                     \
                    }                                                                              \
                    if (nounit) sum /= P##_get(o, a, lda, i, i);                                   \
                    P##_set(o, b, ldb, i, j, sum);                                                 \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < m; i++) {                                                              \
            if (eff_up) {                                                                          \
                for (INT j = 0; j < n; j++) {                                                      \
                    T sum = P##_get(o, b, ldb, i, j);                                              \
                    for (INT k = 0; k < j; k++) {                                                  \
                        T akj = tr ? P##_get(o, a, lda, j, k) : P##_get(o, a, lda, k, j);          \
                        sum -= P##_get(o, b, ldb, i, k) * akj;                                     \
                    }                                                                              \
                    if (nounit) sum /= P##_get(o, a, lda, j, j);                                   \
                    P##_set(o, b, ldb, i, j, sum);                                                 \
                }                                                                                  \
            } else {                                                                               \
                for (INT j = n - 1; j >= 0; j--) {                                                 \
                    T sum = P##_get(o, b, ldb, i, j);                                              \
                    for (INT k = j + 1; k < n; k++) {                                              \
                        T akj = tr ? P##_get(o, a, lda, j, k) : P##_get(o, a, lda, k, j);          \
                        sum -= P##_get(o, b, ldb, i, k) * akj;                                     \
                    }                                                                              \
                    if (nounit) sum /= P##_get(o, a, lda, j, j);                                   \
                    P##_set(o, b, ldb, i, j, sum);                                                 \
                }                                                                                  \
            }                                                                                      \
        }                                                                                          \
    }                                                                                              \
}

DEFINE_REAL_BLAS(s, float, fabsf, sqrtf, 0)
DEFINE_REAL_BLAS(d, double, fabs, sqrt, 1)

/* ============================================================================
 * Macro templates for complex (c/z) BLAS Level 1, 2, 3
 * ============================================================================ */
#define DEFINE_CPLX_BLAS(P, RP, R, FABS, SQRT)                                                     \
typedef struct { R re, im; } parru_##P##_t;                                                       \
static inline parru_##P##_t P##_add(parru_##P##_t a, parru_##P##_t b) { return (parru_##P##_t){a.re + b.re, a.im + b.im}; } \
static inline parru_##P##_t P##_sub(parru_##P##_t a, parru_##P##_t b) { return (parru_##P##_t){a.re - b.re, a.im - b.im}; } \
static inline parru_##P##_t P##_mul(parru_##P##_t a, parru_##P##_t b) { return (parru_##P##_t){a.re*b.re - a.im*b.im, a.re*b.im + a.im*b.re}; } \
static inline parru_##P##_t P##_conj(parru_##P##_t a) { return (parru_##P##_t){a.re, -a.im}; } \
static inline parru_##P##_t P##_div(parru_##P##_t a, parru_##P##_t b) {                         \
    R ar = FABS(b.re), ai = FABS(b.im);                                                            \
    if (ar >= ai) { R r = b.im / b.re; R d = b.re + b.im * r; return (parru_##P##_t){(a.re + a.im*r)/d, (a.im - a.re*r)/d}; } \
    else { R r = b.re / b.im; R d = b.im + b.re * r; return (parru_##P##_t){(a.re*r + a.im)/d, (a.im*r - a.re)/d}; } \
}                                                                                                  \
static inline parru_##P##_t P##_zero(void) { return (parru_##P##_t){(R)0, (R)0}; }               \
static inline parru_##P##_t P##_get(const CBLAS_ORDER o, const void *a, INT lda, INT i, INT j) {  \
    const parru_##P##_t *p = (const parru_##P##_t *)a;                                           \
    return o == CblasColMajor ? p[(int64_t)i + (int64_t)j * lda] : p[(int64_t)i * lda + j];        \
}                                                                                                  \
static inline void P##_set(const CBLAS_ORDER o, void *a, INT lda, INT i, INT j, parru_##P##_t v) {\
    parru_##P##_t *p = (parru_##P##_t *)a;                                                       \
    if (o == CblasColMajor) p[(int64_t)i + (int64_t)j * lda] = v; else p[(int64_t)i * lda + j] = v;\
}                                                                                                  \
static inline parru_##P##_t P##_tr_get(const CBLAS_ORDER o, const CBLAS_TRANSPOSE t, const void *a, INT lda, INT i, INT j) { \
    if (t == CblasNoTrans) return P##_get(o, a, lda, i, j);                                        \
    parru_##P##_t v = P##_get(o, a, lda, j, i);                                                   \
    return t == CblasConjTrans ? P##_conj(v) : v;                                                  \
}                                                                                                  \
static inline parru_##P##_t P##_hem_get(const CBLAS_ORDER o, const CBLAS_UPLO u, int herm, const void *a, INT lda, INT i, INT j) { \
    if (i == j) { parru_##P##_t v = P##_get(o, a, lda, i, i); if (herm) v.im = (R)0; return v; }  \
    int in_tri = (u == CblasUpper) ? (i < j) : (i > j);                                            \
    parru_##P##_t v = in_tri ? P##_get(o, a, lda, i, j) : P##_get(o, a, lda, j, i);               \
    return (!in_tri && herm) ? P##_conj(v) : v;                                                    \
}                                                                                                  \
static inline INT P##_pk_idx(const CBLAS_ORDER o, const CBLAS_UPLO u, INT n, INT i, INT j, int *did_swap) { \
    int sw = (u == CblasUpper) ? (i > j) : (i < j);                                                \
    if (did_swap) *did_swap = sw;                                                                  \
    if (sw) { INT t = i; i = j; j = t; }                                                           \
    if (u == CblasUpper) return o == CblasColMajor ? (INT)(i + (int64_t)j * (j + 1) / 2) : (INT)((int64_t)i * (2 * n - i - 1) / 2 + j); \
    return o == CblasColMajor ? (INT)((int64_t)j * (2 * n - j - 1) / 2 + i) : (INT)(j + (int64_t)i * (i + 1) / 2); \
}                                                                                                  \
void cblas_##P##dotu_sub(const INT n, const void *x, const INT incx, const void *y, const INT incy, void *ret) { \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    parru_##P##_t acc = P##_zero();                                                               \
    for (INT i = 0; i < n; i++) acc = P##_add(acc, P##_mul(px[parru_ix(i, n, incx)], py[parru_ix(i, n, incy)])); \
    *(parru_##P##_t *)ret = acc;                                                                  \
}                                                                                                  \
void cblas_##P##dotc_sub(const INT n, const void *x, const INT incx, const void *y, const INT incy, void *ret) { \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    parru_##P##_t acc = P##_zero();                                                               \
    for (INT i = 0; i < n; i++) acc = P##_add(acc, P##_mul(P##_conj(px[parru_ix(i, n, incx)]), py[parru_ix(i, n, incy)])); \
    *(parru_##P##_t *)ret = acc;                                                                  \
}                                                                                                  \
R cblas_##RP##nrm2(const INT n, const void *x, const INT incx) {                                   \
    if (n <= 0 || incx <= 0) return (R)0;                                                          \
    const parru_##P##_t *px = (const parru_##P##_t *)x;                                          \
    R scale = (R)0, ssq = (R)1;                                                                    \
    for (INT i = 0; i < n; i++) {                                                                  \
        parru_##P##_t v = px[(int64_t)i * incx];                                                  \
        R parts[2] = { FABS(v.re), FABS(v.im) };                                                   \
        for (int p = 0; p < 2; p++) if (parts[p] != (R)0) {                                        \
            if (scale < parts[p]) { R r = scale / parts[p]; ssq = (R)1 + ssq*r*r; scale = parts[p]; } \
            else { R r = parts[p] / scale; ssq += r*r; }                                           \
        }                                                                                          \
    }                                                                                              \
    return scale * SQRT(ssq);                                                                      \
}                                                                                                  \
R cblas_##RP##asum(const INT n, const void *x, const INT incx) {                                   \
    if (n <= 0 || incx <= 0) return (R)0;                                                          \
    const parru_##P##_t *px = (const parru_##P##_t *)x;                                          \
    R s = (R)0;                                                                                    \
    for (INT i = 0; i < n; i++) { parru_##P##_t v = px[(int64_t)i * incx]; s += FABS(v.re) + FABS(v.im); } \
    return s;                                                                                      \
}                                                                                                  \
CBLAS_INDEX cblas_i##P##amax(const INT n, const void *x, const INT incx) {                         \
    if (n <= 0 || incx <= 0) return 0;                                                             \
    const parru_##P##_t *px = (const parru_##P##_t *)x;                                          \
    CBLAS_INDEX best = 0; R bv = FABS(px[0].re) + FABS(px[0].im);                                  \
    for (INT i = 1; i < n; i++) {                                                                  \
        parru_##P##_t w = px[(int64_t)i * incx]; R v = FABS(w.re) + FABS(w.im);                   \
        if (v > bv) { bv = v; best = (CBLAS_INDEX)i; }                                             \
    }                                                                                              \
    return best;                                                                                   \
}                                                                                                  \
void cblas_##P##axpy(const INT n, const void *alpha, const void *x, const INT incx, void *y, const INT incy) { \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    const parru_##P##_t *px = (const parru_##P##_t *)x; parru_##P##_t *py = (parru_##P##_t *)y;\
    for (INT i = 0; i < n; i++) { INT iy = parru_ix(i, n, incy); py[iy] = P##_add(py[iy], P##_mul(al, px[parru_ix(i, n, incx)])); } \
}                                                                                                  \
void cblas_##P##copy(const INT n, const void *x, const INT incx, void *y, const INT incy) {        \
    const parru_##P##_t *px = (const parru_##P##_t *)x; parru_##P##_t *py = (parru_##P##_t *)y;\
    for (INT i = 0; i < n; i++) py[parru_ix(i, n, incy)] = px[parru_ix(i, n, incx)];             \
}                                                                                                  \
void cblas_##P##swap(const INT n, void *x, const INT incx, void *y, const INT incy) {              \
    parru_##P##_t *px = (parru_##P##_t *)x, *py = (parru_##P##_t *)y;                           \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT ix = parru_ix(i, n, incx), iy = parru_ix(i, n, incy);                                \
        parru_##P##_t t = px[ix]; px[ix] = py[iy]; py[iy] = t;                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##scal(const INT n, const void *alpha, void *x, const INT incx) {                    \
    if (n <= 0 || incx <= 0) return;                                                               \
    parru_##P##_t al = *(const parru_##P##_t *)alpha; parru_##P##_t *px = (parru_##P##_t *)x;  \
    for (INT i = 0; i < n; i++) px[(int64_t)i * incx] = P##_mul(al, px[(int64_t)i * incx]);        \
}                                                                                                  \
void cblas_##P##rscal_unused(void) {}                                                              \
void cblas_##P##rotg(void *a, void *b, R *c, void *s) {                                            \
    parru_##P##_t *pa = (parru_##P##_t *)a, *pb = (parru_##P##_t *)b, *ps = (parru_##P##_t *)s;\
    R an = SQRT(pa->re*pa->re + pa->im*pa->im), bn = SQRT(pb->re*pb->re + pb->im*pb->im);          \
    if (an == (R)0) { *c = (R)0; *ps = (parru_##P##_t){(R)1, (R)0}; *pa = *pb; return; }          \
    R scale = an + bn; R norm = scale * SQRT((an/scale)*(an/scale) + (bn/scale)*(bn/scale));       \
    parru_##P##_t alpha = {pa->re / an, pa->im / an};                                             \
    *c = an / norm;                                                                                \
    parru_##P##_t cb = P##_conj(*pb);                                                             \
    *ps = (parru_##P##_t){(alpha.re*cb.re - alpha.im*cb.im)/norm, (alpha.re*cb.im + alpha.im*cb.re)/norm}; \
    *pa = (parru_##P##_t){alpha.re * norm, alpha.im * norm};                                      \
}                                                                                                  \
void cblas_##P##gemv(const CBLAS_ORDER o, const CBLAS_TRANSPOSE trans, const INT m, const INT n,   \
    const void *alpha, const void *a, const INT lda, const void *x, const INT incx,                \
    const void *beta, void *y, const INT incy) {                                                   \
    if (m <= 0 || n <= 0) return;                                                                  \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    const parru_##P##_t *px = (const parru_##P##_t *)x; parru_##P##_t *py = (parru_##P##_t *)y;\
    INT rows = trans == CblasNoTrans ? m : n, cols = trans == CblasNoTrans ? n : m;                \
    for (INT i = 0; i < rows; i++) {                                                               \
        INT iy = parru_ix(i, rows, incy);                                                         \
        parru_##P##_t yi = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, py[iy]);   \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT j = 0; j < cols; j++) acc = P##_add(acc, P##_mul(P##_tr_get(o, trans, a, lda, i, j), px[parru_ix(j, cols, incx)])); \
        py[iy] = P##_add(yi, P##_mul(al, acc));                                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gbmv(const CBLAS_ORDER o, const CBLAS_TRANSPOSE trans, const INT m, const INT n,   \
    const INT kl, const INT ku, const void *alpha, const void *a, const INT lda,                   \
    const void *x, const INT incx, const void *beta, void *y, const INT incy) {                    \
    if (m <= 0 || n <= 0) return;                                                                  \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    const parru_##P##_t *pa = (const parru_##P##_t *)a, *px = (const parru_##P##_t *)x;         \
    parru_##P##_t *py = (parru_##P##_t *)y;                                                      \
    INT rows = trans == CblasNoTrans ? m : n, cols = trans == CblasNoTrans ? n : m;                \
    for (INT i = 0; i < rows; i++) {                                                               \
        INT iy = parru_ix(i, rows, incy);                                                         \
        parru_##P##_t yi = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, py[iy]);   \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT j = 0; j < cols; j++) {                                                           \
            INT r = trans == CblasNoTrans ? i : j, c = trans == CblasNoTrans ? j : i;              \
            if (r >= c - ku && r <= c + kl) {                                                      \
                parru_##P##_t v = (o == CblasColMajor) ? pa[(int64_t)(ku+r-c) + (int64_t)c*lda] : pa[(int64_t)r*lda + (kl+c-r)]; \
                if (trans == CblasConjTrans) v = P##_conj(v);                                      \
                acc = P##_add(acc, P##_mul(v, px[parru_ix(j, cols, incx)]));                      \
            }                                                                                      \
        }                                                                                          \
        py[iy] = P##_add(yi, P##_mul(al, acc));                                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hemv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const void *alpha,      \
    const void *a, const INT lda, const void *x, const INT incx, const void *beta, void *y, const INT incy) { \
    if (n <= 0) return;                                                                            \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    const parru_##P##_t *px = (const parru_##P##_t *)x; parru_##P##_t *py = (parru_##P##_t *)y;\
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        parru_##P##_t yi = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, py[iy]);   \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT j = 0; j < n; j++) acc = P##_add(acc, P##_mul(P##_hem_get(o, u, 1, a, lda, i, j), px[parru_ix(j, n, incx)])); \
        py[iy] = P##_add(yi, P##_mul(al, acc));                                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hbmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const INT k,            \
    const void *alpha, const void *a, const INT lda, const void *x, const INT incx, const void *beta, void *y, const INT incy) { \
    if (n <= 0) return;                                                                            \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    const parru_##P##_t *pa = (const parru_##P##_t *)a, *px = (const parru_##P##_t *)x;         \
    parru_##P##_t *py = (parru_##P##_t *)y;                                                      \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        parru_##P##_t yi = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, py[iy]);   \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT j = 0; j < n; j++) {                                                              \
            INT r = i, c = j; int sw = (u == CblasUpper ? (r > c) : (r < c));                      \
            if (sw) { INT t = r; r = c; c = t; }                                                   \
            INT diff = u == CblasUpper ? (c - r) : (r - c);                                        \
            if (diff <= k) {                                                                       \
                parru_##P##_t v = (o == CblasColMajor) ? pa[(int64_t)(u == CblasUpper ? k-diff : diff) + (int64_t)c*lda] : pa[(int64_t)r*lda + (u == CblasUpper ? diff : k-diff)]; \
                if (i == j) v.im = (R)0; else if (sw) v = P##_conj(v);                             \
                acc = P##_add(acc, P##_mul(v, px[parru_ix(j, n, incx)]));                         \
            }                                                                                      \
        }                                                                                          \
        py[iy] = P##_add(yi, P##_mul(al, acc));                                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hpmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const void *alpha,      \
    const void *ap, const void *x, const INT incx, const void *beta, void *y, const INT incy) {    \
    if (n <= 0) return;                                                                            \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    const parru_##P##_t *pap = (const parru_##P##_t *)ap, *px = (const parru_##P##_t *)x;      \
    parru_##P##_t *py = (parru_##P##_t *)y;                                                      \
    for (INT i = 0; i < n; i++) {                                                                  \
        INT iy = parru_ix(i, n, incy);                                                            \
        parru_##P##_t yi = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, py[iy]);   \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT j = 0; j < n; j++) {                                                              \
            int sw = 0; parru_##P##_t v = pap[P##_pk_idx(o, u, n, i, j, &sw)];                    \
            if (i == j) v.im = (R)0; else if (sw) v = P##_conj(v);                                 \
            acc = P##_add(acc, P##_mul(v, px[parru_ix(j, n, incx)]));                             \
        }                                                                                          \
        py[iy] = P##_add(yi, P##_mul(al, acc));                                                    \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const void *a, const INT lda, void *x, const INT incx) {   \
    if (n <= 0) return;                                                                            \
    parru_##P##_t *px = (parru_##P##_t *)x;                                                      \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t acc = nounit ? P##_mul(P##_tr_get(o, trans, a, lda, i, i), px[ix]) : px[ix]; \
            for (INT j = i + 1; j < n; j++) acc = P##_add(acc, P##_mul(P##_tr_get(o, trans, a, lda, i, j), px[parru_ix(j, n, incx)])); \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t acc = nounit ? P##_mul(P##_tr_get(o, trans, a, lda, i, i), px[ix]) : px[ix]; \
            for (INT j = 0; j < i; j++) acc = P##_add(acc, P##_mul(P##_tr_get(o, trans, a, lda, i, j), px[parru_ix(j, n, incx)])); \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const void *a, const INT lda, void *x, const INT incx) {   \
    if (n <= 0) return;                                                                            \
    parru_##P##_t *px = (parru_##P##_t *)x;                                                      \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = i + 1; j < n; j++) sum = P##_sub(sum, P##_mul(P##_tr_get(o, trans, a, lda, i, j), px[parru_ix(j, n, incx)])); \
            if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, i, i));                    \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = 0; j < i; j++) sum = P##_sub(sum, P##_mul(P##_tr_get(o, trans, a, lda, i, j), px[parru_ix(j, n, incx)])); \
            if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, i, i));                    \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
static inline parru_##P##_t P##_tb_get(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE t, const void *a, INT lda, INT k, INT r, INT c) { \
    const parru_##P##_t *pa = (const parru_##P##_t *)a;                                          \
    INT rr = (t == CblasNoTrans) ? r : c, cc = (t == CblasNoTrans) ? c : r;                        \
    parru_##P##_t v = P##_zero();                                                                 \
    if (u == CblasUpper) {                                                                         \
        if (rr > cc || cc - rr > k) return v;                                                      \
        v = o == CblasColMajor ? pa[(int64_t)(k+rr-cc)+(int64_t)cc*lda] : pa[(int64_t)rr*lda+(cc-rr)]; \
    } else {                                                                                       \
        if (rr < cc || rr - cc > k) return v;                                                      \
        v = o == CblasColMajor ? pa[(int64_t)(rr-cc)+(int64_t)cc*lda] : pa[(int64_t)rr*lda+(k+cc-rr)]; \
    }                                                                                              \
    return t == CblasConjTrans ? P##_conj(v) : v;                                                  \
}                                                                                                  \
void cblas_##P##tbmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const INT k, const void *a, const INT lda, void *x, const INT incx) { \
    if (n <= 0) return;                                                                            \
    parru_##P##_t *px = (parru_##P##_t *)x;                                                      \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t acc = nounit ? P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, i), px[ix]) : px[ix]; \
            for (INT j = i + 1; j < n && j <= i + k; j++) acc = P##_add(acc, P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, j), px[parru_ix(j, n, incx)])); \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t acc = nounit ? P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, i), px[ix]) : px[ix]; \
            for (INT j = (i > k ? i - k : 0); j < i; j++) acc = P##_add(acc, P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, j), px[parru_ix(j, n, incx)])); \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tbsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const INT k, const void *a, const INT lda, void *x, const INT incx) { \
    if (n <= 0) return;                                                                            \
    parru_##P##_t *px = (parru_##P##_t *)x;                                                      \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = i + 1; j < n && j <= i + k; j++) sum = P##_sub(sum, P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, j), px[parru_ix(j, n, incx)])); \
            if (nounit) sum = P##_div(sum, P##_tb_get(o, u, trans, a, lda, k, i, i));              \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = (i > k ? i - k : 0); j < i; j++) sum = P##_sub(sum, P##_mul(P##_tb_get(o, u, trans, a, lda, k, i, j), px[parru_ix(j, n, incx)])); \
            if (nounit) sum = P##_div(sum, P##_tb_get(o, u, trans, a, lda, k, i, i));              \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tpmv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const void *ap, void *x, const INT incx) {                 \
    if (n <= 0) return;                                                                            \
    const parru_##P##_t *pap = (const parru_##P##_t *)ap; parru_##P##_t *px = (parru_##P##_t *)x; \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t d = pap[P##_pk_idx(o, u, n, i, i, NULL)];                               \
            if (trans == CblasConjTrans) d = P##_conj(d);                                          \
            parru_##P##_t acc = nounit ? P##_mul(d, px[ix]) : px[ix];                             \
            for (INT j = i + 1; j < n; j++) {                                                      \
                parru_##P##_t v = pap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j, NULL)];         \
                if (trans == CblasConjTrans) v = P##_conj(v);                                      \
                acc = P##_add(acc, P##_mul(v, px[parru_ix(j, n, incx)]));                         \
            }                                                                                      \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx);                                                        \
            parru_##P##_t d = pap[P##_pk_idx(o, u, n, i, i, NULL)];                               \
            if (trans == CblasConjTrans) d = P##_conj(d);                                          \
            parru_##P##_t acc = nounit ? P##_mul(d, px[ix]) : px[ix];                             \
            for (INT j = 0; j < i; j++) {                                                          \
                parru_##P##_t v = pap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j, NULL)];         \
                if (trans == CblasConjTrans) v = P##_conj(v);                                      \
                acc = P##_add(acc, P##_mul(v, px[parru_ix(j, n, incx)]));                         \
            }                                                                                      \
            px[ix] = acc;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##tpsv(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const CBLAS_DIAG diag, const INT n, const void *ap, void *x, const INT incx) {                 \
    if (n <= 0) return;                                                                            \
    const parru_##P##_t *pap = (const parru_##P##_t *)ap; parru_##P##_t *px = (parru_##P##_t *)x; \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (eff_up) {                                                                                  \
        for (INT i = n - 1; i >= 0; i--) {                                                         \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = i + 1; j < n; j++) {                                                      \
                parru_##P##_t v = pap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j, NULL)];         \
                if (trans == CblasConjTrans) v = P##_conj(v);                                      \
                sum = P##_sub(sum, P##_mul(v, px[parru_ix(j, n, incx)]));                         \
            }                                                                                      \
            if (nounit) {                                                                          \
                parru_##P##_t d = pap[P##_pk_idx(o, u, n, i, i, NULL)];                           \
                if (trans == CblasConjTrans) d = P##_conj(d);                                      \
                sum = P##_div(sum, d);                                                             \
            }                                                                                      \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < n; i++) {                                                              \
            INT ix = parru_ix(i, n, incx); parru_##P##_t sum = px[ix];                           \
            for (INT j = 0; j < i; j++) {                                                          \
                parru_##P##_t v = pap[P##_pk_idx(o, u, n, tr ? j : i, tr ? i : j, NULL)];         \
                if (trans == CblasConjTrans) v = P##_conj(v);                                      \
                sum = P##_sub(sum, P##_mul(v, px[parru_ix(j, n, incx)]));                         \
            }                                                                                      \
            if (nounit) {                                                                          \
                parru_##P##_t d = pap[P##_pk_idx(o, u, n, i, i, NULL)];                           \
                if (trans == CblasConjTrans) d = P##_conj(d);                                      \
                sum = P##_div(sum, d);                                                             \
            }                                                                                      \
            px[ix] = sum;                                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##geru(const CBLAS_ORDER o, const INT m, const INT n, const void *alpha,             \
    const void *x, const INT incx, const void *y, const INT incy, void *a, const INT lda) {        \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t ty = P##_mul(al, py[parru_ix(j, n, incy)]);                                \
        for (INT i = 0; i < m; i++) P##_set(o, a, lda, i, j, P##_add(P##_get(o, a, lda, i, j), P##_mul(px[parru_ix(i, m, incx)], ty))); \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gerc(const CBLAS_ORDER o, const INT m, const INT n, const void *alpha,             \
    const void *x, const INT incx, const void *y, const INT incy, void *a, const INT lda) {        \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t ty = P##_mul(al, P##_conj(py[parru_ix(j, n, incy)]));                      \
        for (INT i = 0; i < m; i++) P##_set(o, a, lda, i, j, P##_add(P##_get(o, a, lda, i, j), P##_mul(px[parru_ix(i, m, incx)], ty))); \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##her(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const R alpha,           \
    const void *x, const INT incx, void *a, const INT lda) {                                       \
    const parru_##P##_t *px = (const parru_##P##_t *)x;                                          \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t cj = P##_conj(px[parru_ix(j, n, incx)]);                                   \
        parru_##P##_t ty = { alpha * cj.re, alpha * cj.im };                                      \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t v = P##_add(P##_get(o, a, lda, i, j), P##_mul(px[parru_ix(i, n, incx)], ty)); \
            if (i == j) v.im = (R)0;                                                               \
            P##_set(o, a, lda, i, j, v);                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##her2(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const void *alpha,      \
    const void *x, const INT incx, const void *y, const INT incy, void *a, const INT lda) {        \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t t1 = P##_mul(al, P##_conj(py[parru_ix(j, n, incy)]));                      \
        parru_##P##_t t2 = P##_mul(P##_conj(al), P##_conj(px[parru_ix(j, n, incx)]));            \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t v = P##_add(P##_get(o, a, lda, i, j),                                   \
                P##_add(P##_mul(px[parru_ix(i, n, incx)], t1), P##_mul(py[parru_ix(i, n, incy)], t2))); \
            if (i == j) v.im = (R)0;                                                               \
            P##_set(o, a, lda, i, j, v);                                                           \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hpr(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const R alpha,           \
    const void *x, const INT incx, void *ap) {                                                     \
    const parru_##P##_t *px = (const parru_##P##_t *)x; parru_##P##_t *pap = (parru_##P##_t *)ap; \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t cj = P##_conj(px[parru_ix(j, n, incx)]);                                   \
        parru_##P##_t ty = { alpha * cj.re, alpha * cj.im };                                      \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            INT idx = P##_pk_idx(o, u, n, i, j, NULL);                                             \
            pap[idx] = P##_add(pap[idx], P##_mul(px[parru_ix(i, n, incx)], ty));                  \
            if (i == j) pap[idx].im = (R)0;                                                        \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hpr2(const CBLAS_ORDER o, const CBLAS_UPLO u, const INT n, const void *alpha,      \
    const void *x, const INT incx, const void *y, const INT incy, void *ap) {                      \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    const parru_##P##_t *px = (const parru_##P##_t *)x, *py = (const parru_##P##_t *)y;         \
    parru_##P##_t *pap = (parru_##P##_t *)ap;                                                    \
    for (INT j = 0; j < n; j++) {                                                                  \
        parru_##P##_t t1 = P##_mul(al, P##_conj(py[parru_ix(j, n, incy)]));                      \
        parru_##P##_t t2 = P##_mul(P##_conj(al), P##_conj(px[parru_ix(j, n, incx)]));            \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            INT idx = P##_pk_idx(o, u, n, i, j, NULL);                                             \
            pap[idx] = P##_add(pap[idx], P##_add(P##_mul(px[parru_ix(i, n, incx)], t1), P##_mul(py[parru_ix(i, n, incy)], t2))); \
            if (i == j) pap[idx].im = (R)0;                                                        \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gemm(const CBLAS_ORDER o, const CBLAS_TRANSPOSE ta, const CBLAS_TRANSPOSE tb,      \
    const INT m, const INT n, const INT k, const void *alpha, const void *a, const INT lda,        \
    const void *b, const INT ldb, const void *beta, void *c, const INT ldc) {                      \
    if (m <= 0 || n <= 0) return;                                                                  \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++) {                                      \
        parru_##P##_t acc = P##_zero();                                                           \
        for (INT p = 0; p < k; p++) acc = P##_add(acc, P##_mul(P##_tr_get(o, ta, a, lda, i, p), P##_tr_get(o, tb, b, ldb, p, j))); \
        parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
        P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                                   \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##gemmtr(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE ta,          \
    const CBLAS_TRANSPOSE tb, const INT n, const INT k, const void *alpha, const void *a, const INT lda, \
    const void *b, const INT ldb, const void *beta, void *c, const INT ldc) {                      \
    if (n <= 0) return;                                                                            \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t acc = P##_zero();                                                       \
            for (INT p = 0; p < k; p++) acc = P##_add(acc, P##_mul(P##_tr_get(o, ta, a, lda, i, p), P##_tr_get(o, tb, b, ldb, p, j))); \
            parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
            P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                               \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##symm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const INT m, const INT n, const void *alpha, const void *a, const INT lda,                     \
    const void *b, const INT ldb, const void *beta, void *c, const INT ldc) {                      \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++) {                                      \
        parru_##P##_t acc = P##_zero();                                                           \
        if (side == CblasLeft) for (INT p = 0; p < m; p++) acc = P##_add(acc, P##_mul(P##_hem_get(o, u, 0, a, lda, i, p), P##_get(o, b, ldb, p, j))); \
        else for (INT p = 0; p < n; p++) acc = P##_add(acc, P##_mul(P##_get(o, b, ldb, i, p), P##_hem_get(o, u, 0, a, lda, p, j))); \
        parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
        P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                                   \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##hemm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const INT m, const INT n, const void *alpha, const void *a, const INT lda,                     \
    const void *b, const INT ldb, const void *beta, void *c, const INT ldc) {                      \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++) {                                      \
        parru_##P##_t acc = P##_zero();                                                           \
        if (side == CblasLeft) for (INT p = 0; p < m; p++) acc = P##_add(acc, P##_mul(P##_hem_get(o, u, 1, a, lda, i, p), P##_get(o, b, ldb, p, j))); \
        else for (INT p = 0; p < n; p++) acc = P##_add(acc, P##_mul(P##_get(o, b, ldb, i, p), P##_hem_get(o, u, 1, a, lda, p, j))); \
        parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
        P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                                   \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syrk(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const INT n, const INT k, const void *alpha, const void *a, const INT lda,                     \
    const void *beta, void *c, const INT ldc) {                                                    \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t acc = P##_zero();                                                       \
            for (INT p = 0; p < k; p++) {                                                          \
                parru_##P##_t ai = trans == CblasNoTrans ? P##_get(o, a, lda, i, p) : P##_get(o, a, lda, p, i); \
                parru_##P##_t aj = trans == CblasNoTrans ? P##_get(o, a, lda, j, p) : P##_get(o, a, lda, p, j); \
                acc = P##_add(acc, P##_mul(ai, aj));                                               \
            }                                                                                      \
            parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
            P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                               \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##herk(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,         \
    const INT n, const INT k, const R alpha, const void *a, const INT lda,                         \
    const R beta, void *c, const INT ldc) {                                                        \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t acc = P##_zero();                                                       \
            for (INT p = 0; p < k; p++) {                                                          \
                parru_##P##_t ai = trans == CblasNoTrans ? P##_get(o, a, lda, i, p) : P##_conj(P##_get(o, a, lda, p, i)); \
                parru_##P##_t aj = trans == CblasNoTrans ? P##_conj(P##_get(o, a, lda, j, p)) : P##_get(o, a, lda, p, j); \
                acc = P##_add(acc, P##_mul(ai, aj));                                               \
            }                                                                                      \
            parru_##P##_t oc = beta == (R)0 ? P##_zero() : P##_get(o, c, ldc, i, j);              \
            parru_##P##_t nv = { beta * oc.re + alpha * acc.re, beta * oc.im + alpha * acc.im };  \
            if (i == j) nv.im = (R)0;                                                              \
            P##_set(o, c, ldc, i, j, nv);                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##syr2k(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,        \
    const INT n, const INT k, const void *alpha, const void *a, const INT lda,                     \
    const void *b, const INT ldb, const void *beta, void *c, const INT ldc) {                      \
    parru_##P##_t al = *(const parru_##P##_t *)alpha, be = *(const parru_##P##_t *)beta;        \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t acc = P##_zero();                                                       \
            for (INT p = 0; p < k; p++) {                                                          \
                parru_##P##_t ai = trans == CblasNoTrans ? P##_get(o, a, lda, i, p) : P##_get(o, a, lda, p, i); \
                parru_##P##_t aj = trans == CblasNoTrans ? P##_get(o, a, lda, j, p) : P##_get(o, a, lda, p, j); \
                parru_##P##_t bi = trans == CblasNoTrans ? P##_get(o, b, ldb, i, p) : P##_get(o, b, ldb, p, i); \
                parru_##P##_t bj = trans == CblasNoTrans ? P##_get(o, b, ldb, j, p) : P##_get(o, b, ldb, p, j); \
                acc = P##_add(acc, P##_add(P##_mul(ai, bj), P##_mul(bi, aj)));                     \
            }                                                                                      \
            parru_##P##_t oc = (be.re == (R)0 && be.im == (R)0) ? P##_zero() : P##_mul(be, P##_get(o, c, ldc, i, j)); \
            P##_set(o, c, ldc, i, j, P##_add(oc, P##_mul(al, acc)));                               \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##her2k(const CBLAS_ORDER o, const CBLAS_UPLO u, const CBLAS_TRANSPOSE trans,        \
    const INT n, const INT k, const void *alpha, const void *a, const INT lda,                     \
    const void *b, const INT ldb, const R beta, void *c, const INT ldc) {                          \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    for (INT j = 0; j < n; j++) {                                                                  \
        INT is = (u == CblasUpper) ? 0 : j, ie = (u == CblasUpper) ? j + 1 : n;                    \
        for (INT i = is; i < ie; i++) {                                                            \
            parru_##P##_t acc = P##_zero();                                                       \
            for (INT p = 0; p < k; p++) {                                                          \
                parru_##P##_t ai = trans == CblasNoTrans ? P##_get(o, a, lda, i, p) : P##_conj(P##_get(o, a, lda, p, i)); \
                parru_##P##_t aj = trans == CblasNoTrans ? P##_conj(P##_get(o, a, lda, j, p)) : P##_get(o, a, lda, p, j); \
                parru_##P##_t bi = trans == CblasNoTrans ? P##_get(o, b, ldb, i, p) : P##_conj(P##_get(o, b, ldb, p, i)); \
                parru_##P##_t bj = trans == CblasNoTrans ? P##_conj(P##_get(o, b, ldb, j, p)) : P##_get(o, b, ldb, p, j); \
                acc = P##_add(acc, P##_add(P##_mul(al, P##_mul(ai, bj)), P##_mul(P##_conj(al), P##_mul(bi, aj)))); \
            }                                                                                      \
            parru_##P##_t oc = beta == (R)0 ? P##_zero() : P##_get(o, c, ldc, i, j);              \
            parru_##P##_t nv = { beta * oc.re + acc.re, beta * oc.im + acc.im };                  \
            if (i == j) nv.im = (R)0;                                                              \
            P##_set(o, c, ldc, i, j, nv);                                                          \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trmm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const CBLAS_TRANSPOSE trans, const CBLAS_DIAG diag, const INT m, const INT n,                  \
    const void *alpha, const void *a, const INT lda, void *b, const INT ldb) {                     \
    if (m <= 0 || n <= 0) return;                                                                  \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (side == CblasLeft) {                                                                       \
        for (INT j = 0; j < n; j++) {                                                              \
            if (eff_up) for (INT i = 0; i < m; i++) {                                              \
                parru_##P##_t acc = nounit ? P##_mul(P##_tr_get(o, trans, a, lda, i, i), P##_get(o, b, ldb, i, j)) : P##_get(o, b, ldb, i, j); \
                for (INT k = i + 1; k < m; k++) acc = P##_add(acc, P##_mul(P##_tr_get(o, trans, a, lda, i, k), P##_get(o, b, ldb, k, j))); \
                P##_set(o, b, ldb, i, j, P##_mul(al, acc));                                        \
            } else for (INT i = m - 1; i >= 0; i--) {                                              \
                parru_##P##_t acc = nounit ? P##_mul(P##_tr_get(o, trans, a, lda, i, i), P##_get(o, b, ldb, i, j)) : P##_get(o, b, ldb, i, j); \
                for (INT k = 0; k < i; k++) acc = P##_add(acc, P##_mul(P##_tr_get(o, trans, a, lda, i, k), P##_get(o, b, ldb, k, j))); \
                P##_set(o, b, ldb, i, j, P##_mul(al, acc));                                        \
            }                                                                                      \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < m; i++) {                                                              \
            if (eff_up) for (INT j = n - 1; j >= 0; j--) {                                         \
                parru_##P##_t acc = nounit ? P##_mul(P##_get(o, b, ldb, i, j), P##_tr_get(o, trans, a, lda, j, j)) : P##_get(o, b, ldb, i, j); \
                for (INT k = 0; k < j; k++) acc = P##_add(acc, P##_mul(P##_get(o, b, ldb, i, k), P##_tr_get(o, trans, a, lda, k, j))); \
                P##_set(o, b, ldb, i, j, P##_mul(al, acc));                                        \
            } else for (INT j = 0; j < n; j++) {                                                   \
                parru_##P##_t acc = nounit ? P##_mul(P##_get(o, b, ldb, i, j), P##_tr_get(o, trans, a, lda, j, j)) : P##_get(o, b, ldb, i, j); \
                for (INT k = j + 1; k < n; k++) acc = P##_add(acc, P##_mul(P##_get(o, b, ldb, i, k), P##_tr_get(o, trans, a, lda, k, j))); \
                P##_set(o, b, ldb, i, j, P##_mul(al, acc));                                        \
            }                                                                                      \
        }                                                                                          \
    }                                                                                              \
}                                                                                                  \
void cblas_##P##trsm(const CBLAS_ORDER o, const CBLAS_SIDE side, const CBLAS_UPLO u,               \
    const CBLAS_TRANSPOSE trans, const CBLAS_DIAG diag, const INT m, const INT n,                  \
    const void *alpha, const void *a, const INT lda, void *b, const INT ldb) {                     \
    if (m <= 0 || n <= 0) return;                                                                  \
    parru_##P##_t al = *(const parru_##P##_t *)alpha;                                            \
    for (INT j = 0; j < n; j++) for (INT i = 0; i < m; i++) P##_set(o, b, ldb, i, j, P##_mul(al, P##_get(o, b, ldb, i, j))); \
    int tr = (trans != CblasNoTrans), nounit = (diag == CblasNonUnit);                             \
    int eff_up = tr ? (u != CblasUpper) : (u == CblasUpper);                                       \
    if (side == CblasLeft) {                                                                       \
        for (INT j = 0; j < n; j++) {                                                              \
            if (eff_up) for (INT i = m - 1; i >= 0; i--) {                                         \
                parru_##P##_t sum = P##_get(o, b, ldb, i, j);                                     \
                for (INT k = i + 1; k < m; k++) sum = P##_sub(sum, P##_mul(P##_tr_get(o, trans, a, lda, i, k), P##_get(o, b, ldb, k, j))); \
                if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, i, i));                \
                P##_set(o, b, ldb, i, j, sum);                                                     \
            } else for (INT i = 0; i < m; i++) {                                                   \
                parru_##P##_t sum = P##_get(o, b, ldb, i, j);                                     \
                for (INT k = 0; k < i; k++) sum = P##_sub(sum, P##_mul(P##_tr_get(o, trans, a, lda, i, k), P##_get(o, b, ldb, k, j))); \
                if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, i, i));                \
                P##_set(o, b, ldb, i, j, sum);                                                     \
            }                                                                                      \
        }                                                                                          \
    } else {                                                                                       \
        for (INT i = 0; i < m; i++) {                                                              \
            if (eff_up) for (INT j = 0; j < n; j++) {                                              \
                parru_##P##_t sum = P##_get(o, b, ldb, i, j);                                     \
                for (INT k = 0; k < j; k++) sum = P##_sub(sum, P##_mul(P##_get(o, b, ldb, i, k), P##_tr_get(o, trans, a, lda, k, j))); \
                if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, j, j));                \
                P##_set(o, b, ldb, i, j, sum);                                                     \
            } else for (INT j = n - 1; j >= 0; j--) {                                              \
                parru_##P##_t sum = P##_get(o, b, ldb, i, j);                                     \
                for (INT k = j + 1; k < n; k++) sum = P##_sub(sum, P##_mul(P##_get(o, b, ldb, i, k), P##_tr_get(o, trans, a, lda, k, j))); \
                if (nounit) sum = P##_div(sum, P##_tr_get(o, trans, a, lda, j, j));                \
                P##_set(o, b, ldb, i, j, sum);                                                     \
            }                                                                                      \
        }                                                                                          \
    }                                                                                              \
}

DEFINE_CPLX_BLAS(c, sc, float, fabsf, sqrtf)
DEFINE_CPLX_BLAS(z, dz, double, fabs, sqrt)

void cblas_csscal(const INT n, const float alpha, void *x, const INT incx) {
    if (n <= 0 || incx <= 0) return;
    float *p = (float *)x;
    for (INT i = 0; i < n; i++) { p[(int64_t)2 * i * incx] *= alpha; p[(int64_t)2 * i * incx + 1] *= alpha; }
}
void cblas_zdscal(const INT n, const double alpha, void *x, const INT incx) {
    if (n <= 0 || incx <= 0) return;
    double *p = (double *)x;
    for (INT i = 0; i < n; i++) { p[(int64_t)2 * i * incx] *= alpha; p[(int64_t)2 * i * incx + 1] *= alpha; }
}
void cblas_csrot(const INT n, const void *x, const INT incx, void *y, const INT incy, const float c, const float s) {
    if (n <= 0) return;
    float *px = (float *)x, *py = (float *)y;
    for (INT i = 0; i < n; i++) {
        INT ix = 2 * parru_ix(i, n, incx), iy = 2 * parru_ix(i, n, incy);
        float rx = c * px[ix] + s * py[iy], ixv = c * px[ix + 1] + s * py[iy + 1];
        py[iy] = c * py[iy] - s * px[ix]; py[iy + 1] = c * py[iy + 1] - s * px[ix + 1];
        px[ix] = rx; px[ix + 1] = ixv;
    }
}
void cblas_zdrot(const INT n, const void *x, const INT incx, void *y, const INT incy, const double c, const double s) {
    if (n <= 0) return;
    double *px = (double *)x, *py = (double *)y;
    for (INT i = 0; i < n; i++) {
        INT ix = 2 * parru_ix(i, n, incx), iy = 2 * parru_ix(i, n, incy);
        double rx = c * px[ix] + s * py[iy], ixv = c * px[ix + 1] + s * py[iy + 1];
        py[iy] = c * py[iy] - s * px[ix]; py[iy + 1] = c * py[iy + 1] - s * px[ix + 1];
        px[ix] = rx; px[ix + 1] = ixv;
    }
}
