#ifndef PARRU_CBLAS_COMMON_H
#define PARRU_CBLAS_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <parru_l4.h>

_Static_assert(sizeof(void *) == 8, "Phase F requires wasm64 LP64 pointers");
_Static_assert(sizeof(size_t) == 8, "Phase F requires wasm64 LP64 size_t");

/* Canonical C BLAS/LAPACK backend identifiers. */
#define PARRU_BLAS_OPENBLAS_0334 1
#define PARRU_BLAS_BLIS_21 2
#define PARRU_BLAS_MAX_BENCH_N 512
#define PARRU_BLAS_POTRF_NB 32

int32_t parru_blas_backend_id(void);
int32_t parru_blas_is_simd128(void);

/* Core Level-1 / Level-3 BLAS & blocked Cholesky LAPACK (column-major, FP64). */
double parru_ddot(int64_t n, const double *x, const double *y);
void parru_daxpy(int64_t n, double alpha, const double *x, double *y);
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
);
void parru_dsyrk_ln(
    int64_t n,
    int64_t k,
    double alpha,
    const double *a,
    int64_t lda,
    double beta,
    double *c,
    int64_t ldc
);
void parru_dtrsm_llnn(
    int64_t m,
    int64_t n,
    const double *l,
    int64_t ldl,
    double *b,
    int64_t ldb
);
int32_t parru_dpotrf_lower(int64_t n, double *a, int64_t lda);

/* Separated prepare / pure-compute / checksum / residual entrypoints. */
int32_t parru_bench_prepare_dgemm(int32_t n);
int32_t parru_bench_run_dgemm(int32_t n);
int64_t parru_bench_checksum_dgemm(int32_t n);
double parru_bench_dgemm_elem(int32_t n, int32_t idx);

int32_t parru_bench_prepare_dpotrf(int32_t n);
int32_t parru_bench_run_dpotrf(int32_t n);
int64_t parru_bench_checksum_dpotrf(int32_t n);
double parru_bench_dpotrf_residual(int32_t n);

int32_t parru_bench_prepare_dtrsm(int32_t n);
int32_t parru_bench_reset_dtrsm_rhs(int32_t n);
int32_t parru_bench_run_dtrsm(int32_t n);
int64_t parru_bench_checksum_dtrsm(int32_t n);
double parru_bench_dtrsm_residual(int32_t n);

/* One-shot deterministic entrypoints for QEMU AArch64 CLI `--invoke` parity checks. */
int64_t parru_bench_dgemm(int32_t n);
int64_t parru_bench_dpotrf(int32_t n);
int64_t parru_bench_dtrsm(int32_t n);

#endif
