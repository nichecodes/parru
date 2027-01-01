#include <stdint.h>
#include <string.h>

#include "parru_cblas_common.h"

/* Real unmodified upstream OpenBLAS 0.3.34 driver:
 *   - Scalar (`-mno-simd128 -mno-relaxed-simd`):
 *       kernel/generic/{gemmkernel_4x4,gemm_ncopy_4,gemm_tcopy_4,trsm_kernel_LT,trsm_ltcopy_4,dot}.c
 *       kernel/x86_64/daxpy.c
 *   - Opt-in portable v128 (`-msimd128 -mno-relaxed-simd -DARCH_WASM`):
 *       kernel/wasm/{gemmkernel_wasm128,trsm_kernel_LT_wasm128}.c
 *       kernel/generic/{gemm_ncopy_2,gemm_tcopy_2,trsm_ltcopy_2,dot}.c
 *       kernel/x86_64/daxpy.c
 * Zero hand-rolled BLAS microkernels.
 */

extern double parru_ob_ddot(int64_t n, double *x, int64_t inc_x, double *y, int64_t inc_y);
extern int parru_ob_daxpy(
    int64_t n,
    int64_t dummy0,
    int64_t dummy1,
    double da,
    double *x,
    int64_t inc_x,
    double *y,
    int64_t inc_y,
    double *dummy,
    int64_t dummy2
);
extern int parru_ob_gemm_tcopy(int64_t m, int64_t n, double *a, int64_t lda, double *b);
extern int parru_ob_gemm_ncopy(int64_t m, int64_t n, double *a, int64_t lda, double *b);
extern int parru_ob_gemmkernel_n(
    int64_t bm,
    int64_t bn,
    int64_t bk,
    double alpha,
    double *ba,
    double *bb,
    double *c,
    int64_t ldc
);
extern int parru_ob_trsm_ltcopy(
    int64_t m,
    int64_t n,
    double *a,
    int64_t lda,
    int64_t offset,
    double *b
);
extern int parru_ob_trsm_kernel_lt(
    int64_t m,
    int64_t n,
    int64_t k,
    double dummy1,
    double *a,
    double *b,
    double *c,
    int64_t ldc,
    int64_t offset
);

#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
#define OB_UNROLL_N 2
#else
#define OB_UNROLL_N 4
#endif

#define OB_MC 128
#define OB_KC 128
#define OB_NC 128

static double g_pack_a[OB_MC * OB_KC] __attribute__((aligned(128)));
static double g_pack_b[OB_KC * OB_NC] __attribute__((aligned(128)));

int32_t parru_blas_backend_id(void) {
    return PARRU_BLAS_OPENBLAS_0334;
}

int32_t parru_blas_is_simd128(void) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    return 1;
#else
    return 0;
#endif
}

double parru_ddot(int64_t n, const double *x, const double *y) {
    return parru_ob_ddot(n, (double *)x, 1, (double *)y, 1);
}

void parru_daxpy(int64_t n, double alpha, const double *x, double *y) {
    (void)parru_ob_daxpy(n, 0, 0, alpha, (double *)x, 1, y, 1, NULL, 0);
}

void parru_dgemm_colmajor(
    int32_t trans_a,
    int32_t trans_b,
    int64_t m,
    int64_t n,
    int64_t k,
    double alpha,
    const double *a,
    int64_t lda,
    const double *b,
    int64_t ldb,
    double beta,
    double *c,
    int64_t ldc
) {
    if (beta == 0.0) {
        for (int64_t j = 0; j < n; j++) {
            memset(c + j * ldc, 0, (size_t)m * sizeof(double));
        }
    } else if (beta != 1.0) {
        for (int64_t j = 0; j < n; j++) {
            double *col = c + j * ldc;
            for (int64_t i = 0; i < m; i++) {
                col[i] *= beta;
            }
        }
    }
    if (alpha == 0.0 || k == 0) {
        return;
    }

    for (int64_t pc = 0; pc < k; pc += OB_KC) {
        int64_t bk = (k - pc < OB_KC) ? (k - pc) : OB_KC;
        for (int64_t jc = 0; jc < n; jc += OB_NC) {
            int64_t bn = (n - jc < OB_NC) ? (n - jc) : OB_NC;
            if (!trans_b) {
                (void)parru_ob_gemm_ncopy(bk, bn, (double *)(b + pc + jc * ldb), ldb, g_pack_b);
            } else {
                (void)parru_ob_gemm_tcopy(bk, bn, (double *)(b + jc + pc * ldb), ldb, g_pack_b);
            }
            for (int64_t ic = 0; ic < m; ic += OB_MC) {
                int64_t bm = (m - ic < OB_MC) ? (m - ic) : OB_MC;
                if (!trans_a) {
                    (void)parru_ob_gemm_tcopy(bk, bm, (double *)(a + ic + pc * lda), lda, g_pack_a);
                } else {
                    (void)parru_ob_gemm_ncopy(bk, bm, (double *)(a + pc + ic * lda), lda, g_pack_a);
                }
                (void)parru_ob_gemmkernel_n(
                    bm, bn, bk, alpha, g_pack_a, g_pack_b, c + ic + jc * ldc, ldc
                );
            }
        }
    }
}

void parru_dgemm_nn(
    int64_t m,
    int64_t n,
    int64_t k,
    double alpha,
    const double *a,
    int64_t lda,
    const double *b,
    int64_t ldb,
    double beta,
    double *c,
    int64_t ldc
) {
    parru_dgemm_colmajor(0, 0, m, n, k, alpha, a, lda, b, ldb, beta, c, ldc);
}

void parru_dsyrk_ln(
    int64_t n,
    int64_t k,
    double alpha,
    const double *a,
    int64_t lda,
    double beta,
    double *c,
    int64_t ldc
) {
    /* Lower-triangular SYRK delegating packed rank-k update to upstream OpenBLAS GEMM kernels. */
    if (beta == 0.0) {
        for (int64_t j = 0; j < n; j++) {
            memset(c + j + j * ldc, 0, (size_t)(n - j) * sizeof(double));
        }
    } else if (beta != 1.0) {
        for (int64_t j = 0; j < n; j++) {
            double *col = c + j * ldc;
            for (int64_t i = j; i < n; i++) {
                col[i] *= beta;
            }
        }
    }
    if (alpha == 0.0 || k == 0) {
        return;
    }

    for (int64_t pc = 0; pc < k; pc += OB_KC) {
        int64_t bk = (k - pc < OB_KC) ? (k - pc) : OB_KC;
        for (int64_t j = 0; j < n; j += OB_NC) {
            int64_t bn = (n - j < OB_NC) ? (n - j) : OB_NC;
            /* Pack A_{j:j+bn, pc:pc+bk}^T directly into g_pack_b (using tcopy layout matches B). */
            (void)parru_ob_gemm_tcopy(bk, bn, (double *)(a + j + pc * lda), lda, g_pack_b);
            for (int64_t i = j; i < n; i += OB_MC) {
                int64_t bm = (n - i < OB_MC) ? (n - i) : OB_MC;
                (void)parru_ob_gemm_tcopy(bk, bm, (double *)(a + i + pc * lda), lda, g_pack_a);
                (void)parru_ob_gemmkernel_n(
                    bm, bn, bk, alpha, g_pack_a, g_pack_b, c + i + j * ldc, ldc
                );
            }
        }
    }
}

void parru_dtrsm_llnn(
    int64_t m,
    int64_t n,
    const double *l,
    int64_t ldl,
    double *b,
    int64_t ldb
) {
    /* Follows OpenBLAS driver/level3/trsm_L.c (!UPPER && !TRANSA) calling convention
     * directly against unmodified upstream `trsm_ltcopy_*` + `trsm_kernel_LT*` +
     * `gemm_ncopy_*` + `gemm_tcopy_*` + `gemmkernel_*`.
     */
    const double dm1 = -1.0;
    for (int64_t js = 0; js < n; js += OB_NC) {
        int64_t min_j = (n - js < OB_NC) ? (n - js) : OB_NC;
        for (int64_t ls = 0; ls < m; ls += OB_KC) {
            int64_t min_l = (m - ls < OB_KC) ? (m - ls) : OB_KC;
            int64_t min_i = (min_l < OB_MC) ? min_l : OB_MC;

            (void)parru_ob_trsm_ltcopy(
                min_l, min_i, (double *)(l + ls + ls * ldl), ldl, 0, g_pack_a
            );
            for (int64_t jjs = js; jjs < js + min_j;) {
                int64_t min_jj = js + min_j - jjs;
                if (min_jj >= OB_UNROLL_N * 3) {
                    min_jj = OB_UNROLL_N * 3;
                } else if (min_jj > OB_UNROLL_N) {
                    min_jj = OB_UNROLL_N;
                }
                (void)parru_ob_gemm_ncopy(
                    min_l,
                    min_jj,
                    b + ls + jjs * ldb,
                    ldb,
                    g_pack_b + min_l * (jjs - js)
                );
                (void)parru_ob_trsm_kernel_lt(
                    min_i,
                    min_jj,
                    min_l,
                    dm1,
                    g_pack_a,
                    g_pack_b + min_l * (jjs - js),
                    b + ls + jjs * ldb,
                    ldb,
                    0
                );
                jjs += min_jj;
            }

            for (int64_t is = ls + min_l; is < m; is += OB_MC) {
                int64_t rem_i = (m - is < OB_MC) ? (m - is) : OB_MC;
                (void)parru_ob_gemm_tcopy(
                    min_l, rem_i, (double *)(l + is + ls * ldl), ldl, g_pack_a
                );
                (void)parru_ob_gemmkernel_n(
                    rem_i, min_j, min_l, dm1, g_pack_a, g_pack_b, b + is + js * ldb, ldb
                );
            }
        }
    }
}
