#ifndef PARRU_OPENBLAS_COMPAT_COMMON_H
#define PARRU_OPENBLAS_COMPAT_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* Minimal freestanding shim allowing unmodified upstream OpenBLAS 0.3.34
 * generic C and official kernel/wasm/ WASM128 kernels to compile cleanly
 * under Clang >= 24.0.0git --target=wasm64-unknown-unknown -nostdinc -ffreestanding.
 */
typedef int64_t BLASLONG;
typedef double FLOAT;
typedef double IFLOAT;

#ifndef BLAS_FINLINE
#define BLAS_FINLINE static inline
#endif

#ifndef COMPSIZE
#define COMPSIZE 1
#endif

#ifndef ZERO
#define ZERO 0.0
#endif

#ifndef ONE
#define ONE 1.0
#endif

#ifndef DOUBLE
#define DOUBLE 1
#endif

#ifndef CNAME
#define CNAME parru_openblas_kernel
#endif

#ifndef ALPHA
#define ALPHA alpha
#endif

#ifndef BETA
#define BETA beta
#endif

#ifndef TO_F32
#define TO_F32(x) (x)
#endif

#ifndef TO_OUTPUT
#define TO_OUTPUT(x) (x)
#endif

/* Ensure unused legacy OpenBLAS driver headers referencing <stdio.h> stay harmless. */
#ifndef GEMM_KERNEL_N
#define GEMM_KERNEL_N parru_ob_gemmkernel_n
#endif

/* Extern declaration matching OpenBLAS TRSM kernel internal call to GEMM_KERNEL. */
#if defined(PARRU_OB_NEED_GEMM_KERNEL_DECL) && PARRU_OB_NEED_GEMM_KERNEL_DECL
extern int GEMM_KERNEL_N(
    BLASLONG bm,
    BLASLONG bn,
    BLASLONG bk,
    FLOAT alpha,
    IFLOAT *ba,
    IFLOAT *bb,
    FLOAT *C,
    BLASLONG ldc
);
#endif

#endif
