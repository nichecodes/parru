#include <complex.h>
#include <math.h>

/* ABI-exact IEEE-128 long double (f128) wrappers over OpenLibm double
 * routines for freestanding wasm64 (where Clang >= 24.0.0git uses 128-bit long double
 * and OpenLibm 0.8.8 skips weak-aliasing when LDBL_MANT_DIG == 113). */

#define LDBL_UNARY(name) \
    long double name##l(long double x) { return (long double)name((double)x); }
#define LDBL_BINARY(name) \
    long double name##l(long double x, long double y) { return (long double)name((double)x, (double)y); }
#define CLDBL_UNARY(name) \
    _Complex long double name##l(_Complex long double z) { \
        _Complex double d = name((_Complex double)z); \
        return (_Complex long double)d; \
    }

LDBL_UNARY(acos)
LDBL_UNARY(acosh)
LDBL_UNARY(asin)
LDBL_UNARY(asinh)
LDBL_UNARY(atan)
LDBL_UNARY(atanh)
LDBL_BINARY(atan2)
LDBL_UNARY(ceil)
LDBL_UNARY(cos)
LDBL_UNARY(cosh)
LDBL_UNARY(erf)
LDBL_UNARY(erfc)
LDBL_UNARY(exp)
LDBL_UNARY(exp2)
LDBL_UNARY(expm1)
LDBL_UNARY(floor)
LDBL_UNARY(log)
LDBL_UNARY(log1p)
LDBL_UNARY(log10)
LDBL_UNARY(log2)
LDBL_UNARY(logb)
LDBL_UNARY(rint)
LDBL_UNARY(sin)
LDBL_UNARY(sinh)
LDBL_UNARY(sqrt)
LDBL_UNARY(tan)
LDBL_UNARY(tanh)
LDBL_UNARY(tgamma)
LDBL_UNARY(trunc)
LDBL_BINARY(hypot)
LDBL_BINARY(pow)
LDBL_BINARY(remainder)
LDBL_BINARY(nextafter)

long double fmal(long double x, long double y, long double z) {
    return (long double)fma((double)x, (double)y, (double)z);
}
long double frexpl(long double x, int *exp) {
    return (long double)frexp((double)x, exp);
}
long double ldexpl(long double x, int exp) {
    return (long double)ldexp((double)x, exp);
}
long double scalbnl(long double x, int exp) {
    return (long double)scalbn((double)x, exp);
}
long double remquol(long double x, long double y, int *quo) {
    return (long double)remquo((double)x, (double)y, quo);
}
long double nanl(const char *tag) {
    return (long double)nan(tag);
}
long double nexttowardl(long double x, long double y) {
    return (long double)nextafter((double)x, (double)y);
}
void sincosl(long double x, long double *s, long double *c) {
    double ds = 0.0, dc = 0.0;
    sincos((double)x, &ds, &dc);
    if (s) *s = (long double)ds;
    if (c) *c = (long double)dc;
}

long double cabsl(_Complex long double z) {
    return (long double)cabs((_Complex double)z);
}
long double creall(_Complex long double z) {
    return (long double)creal((_Complex double)z);
}
long double cimagl(_Complex long double z) {
    return (long double)cimag((_Complex double)z);
}
long double cargl(_Complex long double z) {
    return (long double)carg((_Complex double)z);
}
_Complex long double conjl(_Complex long double z) {
    return (_Complex long double)conj((_Complex double)z);
}
long double copysignl(long double x, long double y) {
    return (long double)copysign((double)x, (double)y);
}
CLDBL_UNARY(cacos)
CLDBL_UNARY(cacosh)
CLDBL_UNARY(casin)
CLDBL_UNARY(casinh)
CLDBL_UNARY(catan)
CLDBL_UNARY(catanh)
CLDBL_UNARY(cexp)
CLDBL_UNARY(clog)
CLDBL_UNARY(csin)
CLDBL_UNARY(ccos)
CLDBL_UNARY(ctan)
CLDBL_UNARY(csinh)
CLDBL_UNARY(ccosh)
CLDBL_UNARY(ctanh)
CLDBL_UNARY(csqrt)
_Complex long double cpowl(_Complex long double x, _Complex long double y) {
    return (_Complex long double)cpow((_Complex double)x, (_Complex double)y);
}
