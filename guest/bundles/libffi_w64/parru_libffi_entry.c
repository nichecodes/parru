#include "ffi.h"
#include <math.h>
#include <stdint.h>

static int64_t sample_add3(int64_t a, int64_t b, int64_t c) {
    return a + b + c;
}

static int32_t sample_mul_i32(int32_t a, int32_t b) {
    return a * b;
}

static double sample_fma_f64(double a, double b, double c) {
    return a * b + c;
}

static int64_t sample_sum16(
    int64_t a0, int64_t a1, int64_t a2, int64_t a3,
    int64_t a4, int64_t a5, int64_t a6, int64_t a7,
    int64_t a8, int64_t a9, int64_t a10, int64_t a11,
    int64_t a12, int64_t a13, int64_t a14, int64_t a15
) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 +
           a8 + a9 + a10 + a11 + a12 + a13 + a14 + a15;
}

__attribute__((visibility("default"), export_name("parru_libffi_abi_id")))
int32_t parru_libffi_abi_id(void) {
    return (int32_t)FFI_DEFAULT_ABI;
}

/* Verifies non-Emscripten Wasm64 ffi_prep_cif + ffi_call for i32, i64, f64,
 * and 16-argument calls. Returns 42 on pass, negative code on error. */
__attribute__((visibility("default"), export_name("parru_libffi_selftest")))
int64_t parru_libffi_selftest(int32_t seed) {
    ffi_cif cif;

    /* 1. i32(i32, i32) */
    ffi_type *t_i32_2[2] = {&ffi_type_sint32, &ffi_type_sint32};
    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 2, &ffi_type_sint32, t_i32_2) != FFI_OK) return -1;
    int32_t x = 6, y = 7, r32 = 0;
    void *a_i32_2[2] = {&x, &y};
    ffi_call(&cif, (ffi_raw_fn)sample_mul_i32, &r32, a_i32_2);
    if (r32 != 42) return -2;

    /* 2. i64(i64, i64, i64) */
    ffi_type *t_i64_3[3] = {&ffi_type_sint64, &ffi_type_sint64, &ffi_type_sint64};
    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 3, &ffi_type_sint64, t_i64_3) != FFI_OK) return -3;
    int64_t p = 10, q = 20, s = (int64_t)seed, r64 = 0;
    void *a_i64_3[3] = {&p, &q, &s};
    ffi_call(&cif, (ffi_raw_fn)sample_add3, &r64, a_i64_3);
    if (r64 != 30 + (int64_t)seed) return -4;

    /* 3. f64(f64, f64, f64) */
    ffi_type *t_f64_3[3] = {&ffi_type_double, &ffi_type_double, &ffi_type_double};
    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 3, &ffi_type_double, t_f64_3) != FFI_OK) return -5;
    double d0 = 3.5, d1 = 4.0, d2 = 1.25, rd = 0.0;
    void *a_f64_3[3] = {&d0, &d1, &d2};
    ffi_call(&cif, (ffi_raw_fn)sample_fma_f64, &rd, a_f64_3);
    if (fabs(rd - 15.25) > 1e-12) return -6;

    /* 4. 16-arg i64 */
    ffi_type *t_16[16];
    int64_t v_16[16];
    void *a_16[16];
    for (int i = 0; i < 16; i++) {
        t_16[i] = &ffi_type_sint64;
        v_16[i] = i + 1;
        a_16[i] = &v_16[i];
    }
    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 16, &ffi_type_sint64, t_16) != FFI_OK) return -7;
    int64_t r16 = 0;
    ffi_call(&cif, (ffi_raw_fn)sample_sum16, &r16, a_16);
    if (r16 != 136) return -8;

    return (int64_t)r32;
}
