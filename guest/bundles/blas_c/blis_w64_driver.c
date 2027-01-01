#include <stdint.h>

#include "blis_freestanding_compat.h"
#include "blis.h"
#include "parru_cblas_common.h"

/* Real unmodified upstream BLIS 2.1 driver (`libblis.a`, `--disable-system
 * --disable-threading --disable-tls --enable-cblas --disable-sup-handling generic`).
 * Zero hand-rolled BLAS microkernels.
 */

static int g_blis_inited = 0;

static void ensure_blis_init(void) {
    if (!g_blis_inited) {
        bli_init();
        g_blis_inited = 1;
    }
}

int32_t parru_blas_backend_id(void) {
    return PARRU_BLAS_BLIS_21;
}

int32_t parru_blas_is_simd128(void) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    return 1;
#else
    return 0;
#endif
}

double parru_ddot(int64_t n, const double *x, const double *y) {
    ensure_blis_init();
    double res = 0.0;
    bli_ddotv(BLIS_NO_CONJUGATE, BLIS_NO_CONJUGATE, (dim_t)n, (double *)x, 1, (double *)y, 1, &res);
    return res;
}

void parru_daxpy(int64_t n, double alpha, const double *x, double *y) {
    ensure_blis_init();
    bli_daxpyv(BLIS_NO_CONJUGATE, (dim_t)n, &alpha, (double *)x, 1, y, 1);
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
    ensure_blis_init();
    bli_dgemm(
        BLIS_NO_TRANSPOSE,
        BLIS_NO_TRANSPOSE,
        (dim_t)m,
        (dim_t)n,
        (dim_t)k,
        &alpha,
        (double *)a,
        1,
        (inc_t)lda,
        (double *)b,
        1,
        (inc_t)ldb,
        &beta,
        c,
        1,
        (inc_t)ldc
    );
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
    ensure_blis_init();
    bli_dsyrk(
        BLIS_LOWER,
        BLIS_NO_TRANSPOSE,
        (dim_t)n,
        (dim_t)k,
        &alpha,
        (double *)a,
        1,
        (inc_t)lda,
        &beta,
        c,
        1,
        (inc_t)ldc
    );
}

void parru_dtrsm_llnn(
    int64_t m,
    int64_t n,
    const double *l,
    int64_t ldl,
    double *b,
    int64_t ldb
) {
    ensure_blis_init();
    double one = 1.0;
    bli_dtrsm(
        BLIS_LEFT,
        BLIS_LOWER,
        BLIS_NO_TRANSPOSE,
        BLIS_NONUNIT_DIAG,
        (dim_t)m,
        (dim_t)n,
        &one,
        (double *)l,
        1,
        (inc_t)ldl,
        b,
        1,
        (inc_t)ldb
    );
}
