#include <complex.h>
#include <math.h>

/* IEEE-754 / ISO C11 Annex G complex multiplication and division compiler-rt
 * builtins for freestanding wasm64 (zero host libgcc/compiler-rt dependency). */

#define DEFINE_MULC3(NAME, TYPE, ISINF, ISNAN, COPYSIGN)                    \
    _Complex TYPE NAME(TYPE a, TYPE b, TYPE c, TYPE d) {                    \
        TYPE ac = a * c;                                                    \
        TYPE bd = b * d;                                                    \
        TYPE ad = a * d;                                                    \
        TYPE bc = b * c;                                                    \
        TYPE x = ac - bd;                                                   \
        TYPE y = ad + bc;                                                   \
        if (ISNAN(x) && ISNAN(y)) {                                         \
            int recalc = 0;                                                 \
            if (ISINF(a) || ISINF(b)) {                                     \
                a = COPYSIGN(ISINF(a) ? (TYPE)1 : (TYPE)0, a);              \
                b = COPYSIGN(ISINF(b) ? (TYPE)1 : (TYPE)0, b);              \
                if (ISNAN(c)) c = COPYSIGN((TYPE)0, c);                     \
                if (ISNAN(d)) d = COPYSIGN((TYPE)0, d);                     \
                recalc = 1;                                                 \
            }                                                               \
            if (ISINF(c) || ISINF(d)) {                                     \
                c = COPYSIGN(ISINF(c) ? (TYPE)1 : (TYPE)0, c);              \
                d = COPYSIGN(ISINF(d) ? (TYPE)1 : (TYPE)0, d);              \
                if (ISNAN(a)) a = COPYSIGN((TYPE)0, a);                     \
                if (ISNAN(b)) b = COPYSIGN((TYPE)0, b);                     \
                recalc = 1;                                                 \
            }                                                               \
            if (!recalc && (ISINF(ac) || ISINF(bd) || ISINF(ad) || ISINF(bc))) { \
                if (ISNAN(a)) a = COPYSIGN((TYPE)0, a);                     \
                if (ISNAN(b)) b = COPYSIGN((TYPE)0, b);                     \
                if (ISNAN(c)) c = COPYSIGN((TYPE)0, c);                     \
                if (ISNAN(d)) d = COPYSIGN((TYPE)0, d);                     \
                recalc = 1;                                                 \
            }                                                               \
            if (recalc) {                                                   \
                x = (TYPE)INFINITY * (a * c - b * d);                       \
                y = (TYPE)INFINITY * (a * d + b * c);                       \
            }                                                               \
        }                                                                   \
        union { _Complex TYPE z; TYPE v[2]; } u;                            \
        u.v[0] = x;                                                         \
        u.v[1] = y;                                                         \
        return u.z;                                                         \
    }

#define DEFINE_DIVC3(NAME, TYPE, FABS, FMAX, ISFINITE, ISINF, ISNAN, COPYSIGN, LOGB, SCALBN) \
    _Complex TYPE NAME(TYPE a, TYPE b, TYPE c, TYPE d) {                    \
        int ilogbw = 0;                                                     \
        TYPE logbw = LOGB(FMAX(FABS(c), FABS(d)));                          \
        if (ISFINITE(logbw)) {                                              \
            ilogbw = (int)logbw;                                            \
            c = SCALBN(c, -ilogbw);                                         \
            d = SCALBN(d, -ilogbw);                                         \
        }                                                                   \
        TYPE denom = c * c + d * d;                                         \
        TYPE x = SCALBN((a * c + b * d) / denom, -ilogbw);                  \
        TYPE y = SCALBN((b * c - a * d) / denom, -ilogbw);                  \
        if (ISNAN(x) && ISNAN(y)) {                                         \
            if ((denom == (TYPE)0) && (!ISNAN(a) || !ISNAN(b))) {           \
                x = COPYSIGN((TYPE)INFINITY, c) * a;                        \
                y = COPYSIGN((TYPE)INFINITY, c) * b;                        \
            } else if ((ISINF(a) || ISINF(b)) && ISFINITE(c) && ISFINITE(d)) { \
                a = COPYSIGN(ISINF(a) ? (TYPE)1 : (TYPE)0, a);              \
                b = COPYSIGN(ISINF(b) ? (TYPE)1 : (TYPE)0, b);              \
                x = (TYPE)INFINITY * (a * c + b * d);                       \
                y = (TYPE)INFINITY * (b * c - a * d);                       \
            } else if (ISINF(logbw) && ISFINITE(a) && ISFINITE(b)) {        \
                c = COPYSIGN(ISINF(c) ? (TYPE)1 : (TYPE)0, c);              \
                d = COPYSIGN(ISINF(d) ? (TYPE)1 : (TYPE)0, d);              \
                x = (TYPE)0 * (a * c + b * d);                              \
                y = (TYPE)0 * (b * c - a * d);                              \
            }                                                               \
        }                                                                   \
        union { _Complex TYPE z; TYPE v[2]; } u;                            \
        u.v[0] = x;                                                         \
        u.v[1] = y;                                                         \
        return u.z;                                                         \
    }

static int parru_isinff(float x) { return __builtin_isinf(x); }
static int parru_isnanf(float x) { return __builtin_isnan(x); }
static int parru_isfinitef(float x) { return __builtin_isfinite(x); }
static int parru_isinfd(double x) { return __builtin_isinf(x); }
static int parru_isnand(double x) { return __builtin_isnan(x); }
static int parru_isfinited(double x) { return __builtin_isfinite(x); }
static int parru_isinfl(long double x) { return __builtin_isinf(x); }
static int parru_isnanl(long double x) { return __builtin_isnan(x); }
static int parru_isfinitel(long double x) { return __builtin_isfinite(x); }

static long double parru_logbl(long double x) { return (long double)logb((double)x); }
static long double parru_scalbnl(long double x, int n) { return (long double)scalbn((double)x, n); }

DEFINE_MULC3(__mulsc3, float, parru_isinff, parru_isnanf, copysignf)
DEFINE_MULC3(__muldc3, double, parru_isinfd, parru_isnand, copysign)
DEFINE_MULC3(__multc3, long double, parru_isinfl, parru_isnanl, copysignl)

DEFINE_DIVC3(__divsc3, float, fabsf, fmaxf, parru_isfinitef, parru_isinff, parru_isnanf, copysignf, logbf, scalbnf)
DEFINE_DIVC3(__divdc3, double, fabs, fmax, parru_isfinited, parru_isinfd, parru_isnand, copysign, logb, scalbn)
DEFINE_DIVC3(__divtc3, long double, fabsl, fmaxl, parru_isfinitel, parru_isinfl, parru_isnanl, copysignl, parru_logbl, parru_scalbnl)
