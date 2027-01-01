/* Minimal CBLAS bridge for `ilayn/semicolon-lapack` (C11, zero Fortran)
 * delegating core BLAS kernels to Parru's compiled upstream OpenBLAS v0.3.34.
 */
#include <math.h>
#include "semicolon_cblas.h"

extern double parru_ddot(int64_t n, const double *x, const double *y);
extern void parru_dgemm_nn(
    int64_t m, int64_t n, int64_t k,
    double alpha, const double *a, int64_t lda,
    const double *b, int64_t ldb,
    double beta, double *c, int64_t ldc
);

double cblas_ddot(const INT n, const double *x, const INT incx, const double *y, const INT incy) {
    if (n <= 0) return 0.0;
    if (incx == 1 && incy == 1) {
        return parru_ddot((int64_t)n, x, y);
    }
    double sum = 0.0;
    int64_t ix = incx >= 0 ? 0 : (int64_t)(1 - n) * incx;
    int64_t iy = incy >= 0 ? 0 : (int64_t)(1 - n) * incy;
    for (INT i = 0; i < n; i++, ix += incx, iy += incy) {
        sum += x[ix] * y[iy];
    }
    return sum;
}

void cblas_dscal(const INT n, const double alpha, double *x, const INT incx) {
    if (n <= 0 || incx <= 0) return;
    for (INT i = 0; i < n; i++) {
        x[(int64_t)i * incx] *= alpha;
    }
}

void cblas_dswap(const INT n, double *x, const INT incx, double *y, const INT incy) {
    if (n <= 0) return;
    int64_t ix = incx >= 0 ? 0 : (int64_t)(1 - n) * incx;
    int64_t iy = incy >= 0 ? 0 : (int64_t)(1 - n) * incy;
    for (INT i = 0; i < n; i++, ix += incx, iy += incy) {
        double tmp = x[ix];
        x[ix] = y[iy];
        y[iy] = tmp;
    }
}

CBLAS_INDEX cblas_idamax(const INT n, const double *x, const INT incx) {
    if (n <= 0 || incx <= 0) return 0;
    CBLAS_INDEX best = 0;
    double best_val = fabs(x[0]);
    for (INT i = 1; i < n; i++) {
        double v = fabs(x[(int64_t)i * incx]);
        if (v > best_val) {
            best_val = v;
            best = (CBLAS_INDEX)i;
        }
    }
    return best;
}

void cblas_dgemv(
    const enum CBLAS_ORDER order, const enum CBLAS_TRANSPOSE trans,
    const INT m, const INT n,
    const double alpha, const double *a, const INT lda,
    const double *x, const INT incx,
    const double beta, double *y, const INT incy
) {
    (void)order;
    if (m <= 0 || n <= 0) return;
    if (trans == CblasNoTrans) {
        for (INT i = 0; i < m; i++) {
            double yi = beta == 0.0 ? 0.0 : beta * y[(int64_t)i * incy];
            if (alpha != 0.0) {
                double acc = 0.0;
                for (INT j = 0; j < n; j++) {
                    acc += a[(int64_t)i + (int64_t)j * lda] * x[(int64_t)j * incx];
                }
                yi += alpha * acc;
            }
            y[(int64_t)i * incy] = yi;
        }
    } else {
        for (INT j = 0; j < n; j++) {
            double yj = beta == 0.0 ? 0.0 : beta * y[(int64_t)j * incy];
            if (alpha != 0.0) {
                double acc = 0.0;
                for (INT i = 0; i < m; i++) {
                    acc += a[(int64_t)i + (int64_t)j * lda] * x[(int64_t)i * incx];
                }
                yj += alpha * acc;
            }
            y[(int64_t)j * incy] = yj;
        }
    }
}

void cblas_dger(
    const enum CBLAS_ORDER order, const INT m, const INT n,
    const double alpha, const double *x, const INT incx,
    const double *y, const INT incy,
    double *a, const INT lda
) {
    (void)order;
    if (m <= 0 || n <= 0 || alpha == 0.0) return;
    for (INT j = 0; j < n; j++) {
        double temp = alpha * y[(int64_t)j * incy];
        if (temp != 0.0) {
            for (INT i = 0; i < m; i++) {
                a[(int64_t)i + (int64_t)j * lda] += x[(int64_t)i * incx] * temp;
            }
        }
    }
}

void cblas_dgemm(
    const enum CBLAS_ORDER order,
    const enum CBLAS_TRANSPOSE transa,
    const enum CBLAS_TRANSPOSE transb,
    const INT m, const INT n, const INT k,
    const double alpha, const double *a, const INT lda,
    const double *b, const INT ldb,
    const double beta, double *c, const INT ldc
) {
    (void)order;
    if (m <= 0 || n <= 0) return;
    if (transa == CblasNoTrans && transb == CblasNoTrans) {
        parru_dgemm_nn((int64_t)m, (int64_t)n, (int64_t)k, alpha, a, (int64_t)lda, b, (int64_t)ldb, beta, c, (int64_t)ldc);
        return;
    }
    int ta = (transa != CblasNoTrans);
    int tb = (transb != CblasNoTrans);
    for (INT j = 0; j < n; j++) {
        for (INT i = 0; i < m; i++) {
            double acc = 0.0;
            for (INT p = 0; p < k; p++) {
                double av = ta ? a[(int64_t)p + (int64_t)i * lda] : a[(int64_t)i + (int64_t)p * lda];
                double bv = tb ? b[(int64_t)j + (int64_t)p * ldb] : b[(int64_t)p + (int64_t)j * ldb];
                acc += av * bv;
            }
            double oldc = beta == 0.0 ? 0.0 : beta * c[(int64_t)i + (int64_t)j * ldc];
            c[(int64_t)i + (int64_t)j * ldc] = oldc + alpha * acc;
        }
    }
}

void cblas_dsyrk(
    const enum CBLAS_ORDER order,
    const enum CBLAS_UPLO uplo,
    const enum CBLAS_TRANSPOSE trans,
    const INT n, const INT k,
    const double alpha, const double *a, const INT lda,
    const double beta, double *c, const INT ldc
) {
    (void)order;
    if (n <= 0) return;
    int is_upper = (uplo == CblasUpper);
    int is_nt = (trans == CblasNoTrans);
    for (INT j = 0; j < n; j++) {
        INT i_start = is_upper ? 0 : j;
        INT i_end = is_upper ? (j + 1) : n;
        for (INT i = i_start; i < i_end; i++) {
            double acc = 0.0;
            for (INT p = 0; p < k; p++) {
                double ai = is_nt ? a[(int64_t)i + (int64_t)p * lda] : a[(int64_t)p + (int64_t)i * lda];
                double aj = is_nt ? a[(int64_t)j + (int64_t)p * lda] : a[(int64_t)p + (int64_t)j * lda];
                acc += ai * aj;
            }
            double oldc = beta == 0.0 ? 0.0 : beta * c[(int64_t)i + (int64_t)j * ldc];
            c[(int64_t)i + (int64_t)j * ldc] = oldc + alpha * acc;
        }
    }
}

void cblas_dtrsm(
    const enum CBLAS_ORDER order,
    const enum CBLAS_SIDE side,
    const enum CBLAS_UPLO uplo,
    const enum CBLAS_TRANSPOSE trans,
    const enum CBLAS_DIAG diag,
    const INT m, const INT n,
    const double alpha, const double *a, const INT lda,
    double *b, const INT ldb
) {
    (void)order;
    if (m <= 0 || n <= 0) return;
    int nounit = (diag == CblasNonUnit);
    if (alpha != 1.0) {
        for (INT j = 0; j < n; j++) {
            for (INT i = 0; i < m; i++) {
                b[(int64_t)i + (int64_t)j * ldb] *= alpha;
            }
        }
    }
    if (side == CblasLeft) {
        if (trans == CblasNoTrans) {
            if (uplo == CblasUpper) {
                for (INT j = 0; j < n; j++) {
                    for (INT k = m - 1; k >= 0; k--) {
                        double bk = b[(int64_t)k + (int64_t)j * ldb];
                        if (bk != 0.0) {
                            if (nounit) bk = b[(int64_t)k + (int64_t)j * ldb] = bk / a[(int64_t)k + (int64_t)k * lda];
                            for (INT i = 0; i < k; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= bk * a[(int64_t)i + (int64_t)k * lda];
                            }
                        }
                    }
                }
            } else {
                for (INT j = 0; j < n; j++) {
                    for (INT k = 0; k < m; k++) {
                        double bk = b[(int64_t)k + (int64_t)j * ldb];
                        if (bk != 0.0) {
                            if (nounit) bk = b[(int64_t)k + (int64_t)j * ldb] = bk / a[(int64_t)k + (int64_t)k * lda];
                            for (INT i = k + 1; i < m; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= bk * a[(int64_t)i + (int64_t)k * lda];
                            }
                        }
                    }
                }
            }
        } else {
            if (uplo == CblasUpper) {
                for (INT j = 0; j < n; j++) {
                    for (INT i = 0; i < m; i++) {
                        double tmp = b[(int64_t)i + (int64_t)j * ldb];
                        for (INT k = 0; k < i; k++) {
                            tmp -= a[(int64_t)k + (int64_t)i * lda] * b[(int64_t)k + (int64_t)j * ldb];
                        }
                        if (nounit) tmp /= a[(int64_t)i + (int64_t)i * lda];
                        b[(int64_t)i + (int64_t)j * ldb] = tmp;
                    }
                }
            } else {
                for (INT j = 0; j < n; j++) {
                    for (INT i = m - 1; i >= 0; i--) {
                        double tmp = b[(int64_t)i + (int64_t)j * ldb];
                        for (INT k = i + 1; k < m; k++) {
                            tmp -= a[(int64_t)k + (int64_t)i * lda] * b[(int64_t)k + (int64_t)j * ldb];
                        }
                        if (nounit) tmp /= a[(int64_t)i + (int64_t)i * lda];
                        b[(int64_t)i + (int64_t)j * ldb] = tmp;
                    }
                }
            }
        }
    } else {
        if (trans == CblasNoTrans) {
            if (uplo == CblasUpper) {
                for (INT j = 0; j < n; j++) {
                    for (INT k = 0; k < j; k++) {
                        double akj = a[(int64_t)k + (int64_t)j * lda];
                        if (akj != 0.0) {
                            for (INT i = 0; i < m; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= akj * b[(int64_t)i + (int64_t)k * ldb];
                            }
                        }
                    }
                    if (nounit) {
                        double inv = 1.0 / a[(int64_t)j + (int64_t)j * lda];
                        for (INT i = 0; i < m; i++) b[(int64_t)i + (int64_t)j * ldb] *= inv;
                    }
                }
            } else {
                for (INT j = n - 1; j >= 0; j--) {
                    for (INT k = j + 1; k < n; k++) {
                        double akj = a[(int64_t)k + (int64_t)j * lda];
                        if (akj != 0.0) {
                            for (INT i = 0; i < m; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= akj * b[(int64_t)i + (int64_t)k * ldb];
                            }
                        }
                    }
                    if (nounit) {
                        double inv = 1.0 / a[(int64_t)j + (int64_t)j * lda];
                        for (INT i = 0; i < m; i++) b[(int64_t)i + (int64_t)j * ldb] *= inv;
                    }
                }
            }
        } else {
            if (uplo == CblasUpper) {
                for (INT k = n - 1; k >= 0; k--) {
                    if (nounit) {
                        double inv = 1.0 / a[(int64_t)k + (int64_t)k * lda];
                        for (INT i = 0; i < m; i++) b[(int64_t)i + (int64_t)k * ldb] *= inv;
                    }
                    for (INT j = 0; j < k; j++) {
                        double ajk = a[(int64_t)j + (int64_t)k * lda];
                        if (ajk != 0.0) {
                            for (INT i = 0; i < m; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= ajk * b[(int64_t)i + (int64_t)k * ldb];
                            }
                        }
                    }
                }
            } else {
                for (INT k = 0; k < n; k++) {
                    if (nounit) {
                        double inv = 1.0 / a[(int64_t)k + (int64_t)k * lda];
                        for (INT i = 0; i < m; i++) b[(int64_t)i + (int64_t)k * ldb] *= inv;
                    }
                    for (INT j = k + 1; j < n; j++) {
                        double ajk = a[(int64_t)j + (int64_t)k * lda];
                        if (ajk != 0.0) {
                            for (INT i = 0; i < m; i++) {
                                b[(int64_t)i + (int64_t)j * ldb] -= ajk * b[(int64_t)i + (int64_t)k * ldb];
                            }
                        }
                    }
                }
            }
        }
    }
}
