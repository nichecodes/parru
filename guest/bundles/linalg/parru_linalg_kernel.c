#include <stdint.h>
#include <string.h>

#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
typedef double parru_f64x2 __attribute__((__vector_size__(16), __aligned__(16)));
#endif

/* Dual-compiled scientific dot-product kernel (scalar vs portable wasm v128).
 * Strictly avoids relaxed-simd FMA so IEEE-754 rounding is 100% bit-exact across
 * scalar, simd128, x86_64, and aarch64.
 */

#define MAX_VEC_LEN 4096

static double g_vec_a[MAX_VEC_LEN];
static double g_vec_b[MAX_VEC_LEN];

static void init_vectors(int32_t n) {
    for (int32_t i = 0; i < n; i++) {
        double x = (double)(i + 1);
        g_vec_a[i] = x * 0.25 + (double)(i % 7) * 0.125;
        g_vec_b[i] = (double)((n - i) + 3) * 0.0625 - (double)(i % 5) * 0.03125;
    }
}

static double dot_f64_lanes(const double *a, const double *b, int32_t n) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    parru_f64x2 acc = {0.0, 0.0};
    int32_t i = 0;
    for (; i + 1 < n; i += 2) {
        parru_f64x2 va = {a[i], a[i + 1]};
        parru_f64x2 vb = {b[i], b[i + 1]};
        acc = acc + (va * vb);
    }
    double sum = acc[0] + acc[1];
    if (i < n) {
        sum += a[i] * b[i];
    }
    return sum;
#else
    double acc0 = 0.0;
    double acc1 = 0.0;
    int32_t i = 0;
    for (; i + 1 < n; i += 2) {
        acc0 += a[i] * b[i];
        acc1 += a[i + 1] * b[i + 1];
    }
    double sum = acc0 + acc1;
    if (i < n) {
        sum += a[i] * b[i];
    }
    return sum;
#endif
}

int32_t parru_linalg_is_simd128(void) {
#if defined(PARRU_USE_SIMD128) && PARRU_USE_SIMD128
    return 1;
#else
    return 0;
#endif
}

int64_t parru_linalg_dot_selftest(int32_t n) {
    if (n <= 0) {
        n = 256;
    }
    if (n > MAX_VEC_LEN) {
        n = MAX_VEC_LEN;
    }
    init_vectors(n);
    double result = dot_f64_lanes(g_vec_a, g_vec_b, n);
    int64_t bits = 0;
    memcpy(&bits, &result, sizeof(bits));
    return bits;
}
