#include "blis_freestanding_compat.h"

#include <math.h>

#include "fenv.h"

/* Minimal freestanding ISO-C11/libm support for unmodified upstream BLIS 2.1
 * (`--disable-system --disable-threading --disable-tls generic`).
 * Zero POSIX, zero wasi-libc, zero pthreads.
 */

/* The Parru sysroot supplies rand, srand, strcasecmp, strncasecmp and sleep. */
int fegetround(void) {
    return FE_TONEAREST;
}

int fesetround(int round) {
    return round == FE_TONEAREST ? 0 : -1;
}

float sqrtf(float x) {
    return __builtin_sqrtf(x);
}

float fabsf(float x) {
    return __builtin_fabsf(x);
}

float copysignf(float x, float y) {
    return __builtin_copysignf(x, y);
}

float hypotf(float x, float y) {
    return (float)hypot((double)x, (double)y);
}

float sinf(float x) {
    return (float)sin((double)x);
}

float cosf(float x) {
    return (float)cos((double)x);
}

float atan2f(float y, float x) {
    return (float)atan2((double)y, (double)x);
}

int (isinf)(double x) {
    return __builtin_isinf(x);
}

int (isnan)(double x) {
    return __builtin_isnan(x);
}

int isinff(float x) {
    return __builtin_isinf((double)x);
}

int isnanf(float x) {
    return __builtin_isnan((double)x);
}
