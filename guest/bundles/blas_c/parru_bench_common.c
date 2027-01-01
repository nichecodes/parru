#include <math.h>
#include <stdint.h>
#include <string.h>

#include "parru_cblas_common.h"

/* Shared deterministic benchmark buffers & blocked LAPACK routines used identically
 * by both upstream OpenBLAS 0.3.34 and upstream BLIS 2.1 backends.
 * Zero hand-rolled BLAS microkernels: all Level-1/3 kernels come directly from upstream.
 */

static double g_a[PARRU_BLAS_MAX_BENCH_N * PARRU_BLAS_MAX_BENCH_N] __attribute__((aligned(128)));
static double g_b[PARRU_BLAS_MAX_BENCH_N * PARRU_BLAS_MAX_BENCH_N] __attribute__((aligned(128)));
static double g_c[PARRU_BLAS_MAX_BENCH_N * PARRU_BLAS_MAX_BENCH_N] __attribute__((aligned(128)));
static double g_ref[PARRU_BLAS_MAX_BENCH_N * PARRU_BLAS_MAX_BENCH_N] __attribute__((aligned(128)));

static int64_t hash_matrix(const double *m, int32_t count) {
    uint64_t h = 14695981039346656037ULL;
    for (int32_t i = 0; i < count; i++) {
        uint64_t bits = 0;
        memcpy(&bits, &m[i], sizeof(bits));
        h ^= bits;
        h *= 1099511628211ULL;
    }
    return (int64_t)(h & 0x7FFFFFFFFFFFFFFFULL);
}

static int32_t dpotf2_lower(int64_t n, double *a, int64_t lda) {
    for (int64_t k = 0; k < n; k++) {
        double diag = a[k + k * lda];
        for (int64_t s = 0; s < k; s++) {
            double v = a[k + s * lda];
            diag -= v * v;
        }
        if (diag <= 0.0 || !isfinite(diag)) {
            return (int32_t)(k + 1);
        }
        double root = sqrt(diag);
        a[k + k * lda] = root;
        double inv = 1.0 / root;
        for (int64_t i = k + 1; i < n; i++) {
            double sum = a[i + k * lda];
            for (int64_t s = 0; s < k; s++) {
                sum -= a[i + s * lda] * a[k + s * lda];
            }
            a[i + k * lda] = sum * inv;
        }
    }
    return 0;
}

/* Blocked right-looking LAPACK DPOTRF (NB=32) delegating panel solves and trailing
 * symmetric rank-k updates directly to backend `parru_dtrsm_llnn` & `parru_dsyrk_ln`.
 */
int32_t parru_dpotrf_lower(int64_t n, double *a, int64_t lda) {
    const int64_t nb = PARRU_BLAS_POTRF_NB;
    for (int64_t j = 0; j < n; j += nb) {
        int64_t jb = (n - j < nb) ? (n - j) : nb;
        /* Update diagonal block from previous panels: A_jj -= L_j0 * L_j0^T */
        if (j > 0) {
            parru_dsyrk_ln(jb, j, -1.0, a + j, lda, 1.0, a + j + j * lda, lda);
        }
        int32_t info = dpotf2_lower(jb, a + j + j * lda, lda);
        if (info != 0) {
            return (int32_t)(j + info);
        }
        int64_t rem = n - (j + jb);
        if (rem > 0) {
            /* Update panel A_{j+jb:n, j:j+jb} -= L_{j+jb:n, 0:j} * L_{j:j+jb, 0:j}^T */
            if (j > 0) {
                for (int64_t col = 0; col < jb; col++) {
                    for (int64_t s = 0; s < j; s++) {
                        double scale = -a[(j + col) + s * lda];
                        parru_daxpy(
                            rem,
                            scale,
                            a + (j + jb) + s * lda,
                            a + (j + jb) + (j + col) * lda
                        );
                    }
                }
            }
            /* Solve L_{j+jb:n, j:j+jb} * L_{j:j+jb, j:j+jb}^T = A_{j+jb:n, j:j+jb}
             * via transpose into scratch g_c, backend `parru_dtrsm_llnn`, transpose back.
             */
            for (int64_t col = 0; col < jb; col++) {
                for (int64_t row = 0; row < rem; row++) {
                    g_c[col + row * jb] = a[(j + jb + row) + (j + col) * lda];
                }
            }
            parru_dtrsm_llnn(jb, rem, a + j + j * lda, lda, g_c, jb);
            for (int64_t col = 0; col < jb; col++) {
                for (int64_t row = 0; row < rem; row++) {
                    a[(j + jb + row) + (j + col) * lda] = g_c[col + row * jb];
                }
            }
        }
    }
    return 0;
}

static void init_dgemm_inputs(int32_t n) {
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < n; i++) {
            double x = (double)((i * 13 + j * 7) % 97) - 48.0;
            double y = (double)((i * 5 + j * 11) % 89) - 44.0;
            g_a[i + j * n] = x * 0.015625;
            g_b[i + j * n] = y * 0.015625;
            g_c[i + j * n] = 0.0;
        }
    }
}

static void init_spd_matrix(int32_t n) {
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < n; i++) {
            double v = (i == j) ? (double)n + 4.0 : 0.25 / (double)(1 + (i > j ? i - j : j - i));
            g_a[i + j * n] = v;
            g_ref[i + j * n] = v;
        }
    }
}

int32_t parru_bench_prepare_dgemm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    init_dgemm_inputs(n);
    return 0;
}

int32_t parru_bench_run_dgemm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    parru_dgemm_nn(n, n, n, 1.0, g_a, n, g_b, n, 0.0, g_c, n);
    return 0;
}

int64_t parru_bench_checksum_dgemm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    return hash_matrix(g_c, n * n);
}

double parru_bench_dgemm_elem(int32_t n, int32_t idx) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N || idx < 0 || idx >= n * n) {
        return 0.0;
    }
    return g_c[idx];
}

int32_t parru_bench_prepare_dpotrf(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    init_spd_matrix(n);
    return 0;
}

int32_t parru_bench_run_dpotrf(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    return parru_dpotrf_lower(n, g_a, n);
}

int64_t parru_bench_checksum_dpotrf(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < j; i++) {
            g_a[i + j * n] = 0.0;
        }
    }
    return hash_matrix(g_a, n * n);
}

double parru_bench_dpotrf_residual(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return 1.0;
    }
    init_spd_matrix(n);
    if (parru_dpotrf_lower(n, g_a, n) != 0) {
        return 1.0;
    }
    double max_err = 0.0;
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = j; i < n; i++) {
            double acc = 0.0;
            for (int32_t k = 0; k <= j; k++) {
                acc += g_a[i + k * n] * g_a[j + k * n];
            }
            double err = fabs(acc - g_ref[i + j * n]);
            if (err > max_err) {
                max_err = err;
            }
        }
    }
    return max_err;
}

int32_t parru_bench_prepare_dtrsm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    init_spd_matrix(n);
    int32_t info = parru_dpotrf_lower(n, g_a, n);
    if (info != 0) {
        return info;
    }
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < j; i++) {
            g_a[i + j * n] = 0.0;
        }
    }
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < n; i++) {
            double v = (double)((i + j * 3) % 19) * 0.125;
            g_ref[i + j * n] = v;
            g_b[i + j * n] = v;
        }
    }
    return 0;
}

int32_t parru_bench_reset_dtrsm_rhs(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    memcpy(g_b, g_ref, (size_t)n * (size_t)n * sizeof(double));
    return 0;
}

int32_t parru_bench_run_dtrsm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    parru_dtrsm_llnn(n, n, g_a, n, g_b, n);
    return 0;
}

int64_t parru_bench_checksum_dtrsm(int32_t n) {
    if (n <= 0 || n > PARRU_BLAS_MAX_BENCH_N) {
        return -1;
    }
    return hash_matrix(g_b, n * n);
}

double parru_bench_dtrsm_residual(int32_t n) {
    if (parru_bench_prepare_dtrsm(n) != 0) {
        return 1.0;
    }
    parru_dtrsm_llnn(n, n, g_a, n, g_b, n);
    double max_err = 0.0;
    for (int32_t j = 0; j < n; j++) {
        for (int32_t i = 0; i < n; i++) {
            double acc = 0.0;
            for (int32_t k = 0; k <= i; k++) {
                acc += g_a[i + k * n] * g_b[k + j * n];
            }
            double err = fabs(acc - g_ref[i + j * n]);
            if (err > max_err) {
                max_err = err;
            }
        }
    }
    return max_err;
}

int64_t parru_bench_dgemm(int32_t n) {
    if (parru_bench_prepare_dgemm(n) != 0 || parru_bench_run_dgemm(n) != 0) {
        return -1;
    }
    return parru_bench_checksum_dgemm(n);
}

int64_t parru_bench_dpotrf(int32_t n) {
    if (parru_bench_prepare_dpotrf(n) != 0 || parru_bench_run_dpotrf(n) != 0) {
        return -1;
    }
    return parru_bench_checksum_dpotrf(n);
}

int64_t parru_bench_dtrsm(int32_t n) {
    if (parru_bench_prepare_dtrsm(n) != 0 || parru_bench_run_dtrsm(n) != 0) {
        return -1;
    }
    return parru_bench_checksum_dtrsm(n);
}
