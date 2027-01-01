#include <stdint.h>

/* Freestanding compiler-rt 128-bit integer helpers for wasm64 LP64 (no v128). */

typedef unsigned __int128 u128_t;
typedef __int128 i128_t;

u128_t __ashlti3(u128_t a, int b) {
    if (b <= 0) {
        return a;
    }
    if (b >= 128) {
        return 0;
    }
    if (b >= 64) {
        return (u128_t)((uint64_t)a) << (b - 64) << 64;
    }
    uint64_t lo = (uint64_t)a;
    uint64_t hi = (uint64_t)(a >> 64);
    uint64_t new_hi = (hi << b) | (lo >> (64 - b));
    uint64_t new_lo = lo << b;
    return ((u128_t)new_hi << 64) | (u128_t)new_lo;
}

u128_t __lshrti3(u128_t a, int b) {
    if (b <= 0) {
        return a;
    }
    if (b >= 128) {
        return 0;
    }
    uint64_t lo = (uint64_t)a;
    uint64_t hi = (uint64_t)(a >> 64);
    if (b >= 64) {
        return (u128_t)(hi >> (b - 64));
    }
    uint64_t new_lo = (lo >> b) | (hi << (64 - b));
    uint64_t new_hi = hi >> b;
    return ((u128_t)new_hi << 64) | (u128_t)new_lo;
}

i128_t __ashrti3(i128_t a, int b) {
    if (b <= 0) {
        return a;
    }
    u128_t ua = (u128_t)a;
    uint64_t lo = (uint64_t)ua;
    int64_t hi = (int64_t)(ua >> 64);
    if (b >= 128) {
        return hi < 0 ? (i128_t)-1 : (i128_t)0;
    }
    if (b >= 64) {
        int64_t res_lo = hi >> (b - 64);
        int64_t res_hi = hi < 0 ? -1 : 0;
        return (i128_t)(((u128_t)(uint64_t)res_hi << 64) | (u128_t)(uint64_t)res_lo);
    }
    uint64_t new_lo = (lo >> b) | ((uint64_t)hi << (64 - b));
    int64_t new_hi = hi >> b;
    return (i128_t)(((u128_t)(uint64_t)new_hi << 64) | (u128_t)new_lo);
}

u128_t __multi3(u128_t a, u128_t b) {
    uint64_t a0 = (uint64_t)a;
    uint64_t a1 = (uint64_t)(a >> 64);
    uint64_t b0 = (uint64_t)b;
    uint64_t b1 = (uint64_t)(b >> 64);

    uint64_t a0_lo = a0 & 0xFFFFFFFFUL;
    uint64_t a0_hi = a0 >> 32;
    uint64_t b0_lo = b0 & 0xFFFFFFFFUL;
    uint64_t b0_hi = b0 >> 32;

    uint64_t p00 = a0_lo * b0_lo;
    uint64_t p01 = a0_lo * b0_hi;
    uint64_t p10 = a0_hi * b0_lo;
    uint64_t p11 = a0_hi * b0_hi;

    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFUL) + (p10 & 0xFFFFFFFFUL);
    uint64_t lo = (p00 & 0xFFFFFFFFUL) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    hi += a0 * b1 + a1 * b0;

    return ((u128_t)hi << 64) | (u128_t)lo;
}

static int u128_clz(u128_t x) {
    uint64_t hi = (uint64_t)(x >> 64);
    if (hi != 0) {
        return __builtin_clzll(hi);
    }
    uint64_t lo = (uint64_t)x;
    if (lo != 0) {
        return 64 + __builtin_clzll(lo);
    }
    return 128;
}

static u128_t u128_divmod(u128_t num, u128_t den, u128_t *rem_out) {
    if (den == 0) {
        __builtin_trap();
    }
    if (num < den) {
        if (rem_out != (u128_t *)0) {
            *rem_out = num;
        }
        return 0;
    }
    if (den == num) {
        if (rem_out != (u128_t *)0) {
            *rem_out = 0;
        }
        return 1;
    }
    u128_t q = 0;
    u128_t r = 0;
    int shift = 127 - u128_clz(num);
    for (int i = shift; i >= 0; i--) {
        r = __ashlti3(r, 1) | ((__lshrti3(num, i)) & 1U);
        if (r >= den) {
            r -= den;
            q |= __ashlti3((u128_t)1U, i);
        }
    }
    if (rem_out != (u128_t *)0) {
        *rem_out = r;
    }
    return q;
}

u128_t __udivti3(u128_t a, u128_t b) {
    return u128_divmod(a, b, (u128_t *)0);
}

u128_t __umodti3(u128_t a, u128_t b) {
    u128_t r = 0;
    (void)u128_divmod(a, b, &r);
    return r;
}

i128_t __divti3(i128_t a, i128_t b) {
    int neg = 0;
    u128_t ua = (u128_t)a;
    u128_t ub = (u128_t)b;
    if (a < 0) {
        ua = (u128_t)0 - ua;
        neg = !neg;
    }
    if (b < 0) {
        ub = (u128_t)0 - ub;
        neg = !neg;
    }
    u128_t q = u128_divmod(ua, ub, (u128_t *)0);
    return neg ? (i128_t)((u128_t)0 - q) : (i128_t)q;
}

i128_t __modti3(i128_t a, i128_t b) {
    int neg = a < 0;
    u128_t ua = neg ? ((u128_t)0 - (u128_t)a) : (u128_t)a;
    u128_t ub = b < 0 ? ((u128_t)0 - (u128_t)b) : (u128_t)b;
    u128_t r = 0;
    (void)u128_divmod(ua, ub, &r);
    return neg ? (i128_t)((u128_t)0 - r) : (i128_t)r;
}

/* --- True IEEE-754 binary128 (quad precision, 113-bit significand, RNE) --- */

static inline u128_t tf_to_bits(long double a) {
    u128_t bits = 0;
    __builtin_memcpy(&bits, &a, sizeof(bits));
    return bits;
}

static inline long double tf_from_bits(u128_t bits) {
    long double r = 0.0L;
    __builtin_memcpy(&r, &bits, sizeof(r));
    return r;
}

static inline u128_t tf_qnan_bits(void) {
    return ((u128_t)0x7FFF800000000000UL << 64);
}

static inline u128_t tf_inf_bits(uint32_t sign) {
    return ((u128_t)(((uint64_t)sign << 63) | (0x7FFFUL << 48)) << 64);
}

static inline u128_t tf_zero_bits(uint32_t sign) {
    return ((u128_t)((uint64_t)sign << 63) << 64);
}

static inline u128_t u128_rshift_sticky(u128_t x, int shift) {
    if (shift <= 0) {
        return x;
    }
    if (shift >= 128) {
        return x != 0 ? (u128_t)1U : (u128_t)0U;
    }
    u128_t mask = __ashlti3((u128_t)1U, shift) - 1;
    u128_t sticky = (x & mask) != 0 ? (u128_t)1U : (u128_t)0U;
    return __lshrti3(x, shift) | sticky;
}

/* Pack & round binary128 where `sig` has normal leading 1 at bit 115
 * (i.e. 113 significand bits + 3 GRS bits; bit 0 is sticky). */
static u128_t tf_pack_round(uint32_t sign, int32_t exp, u128_t sig) {
    if (sig == 0) {
        return tf_zero_bits(sign);
    }
    int msb = 127 - u128_clz(sig);
    if (msb > 115) {
        int shift = msb - 115;
        sig = u128_rshift_sticky(sig, shift);
        exp += shift;
    } else if (msb < 115) {
        int shift = 115 - msb;
        sig = __ashlti3(sig, shift);
        exp -= shift;
    }
    if (exp <= 0) {
        int rshift = 1 - exp;
        sig = u128_rshift_sticky(sig, rshift);
        exp = 0;
    }
    u128_t mant = __lshrti3(sig, 3);
    uint32_t grs = (uint32_t)(sig & 7U);
    if (grs > 4U || (grs == 4U && (mant & 1U) != 0)) {
        mant += 1;
    }
    if (exp == 0) {
        if (mant >= __ashlti3((u128_t)1U, 112)) {
            exp = 1;
        }
    } else {
        if (mant >= __ashlti3((u128_t)1U, 113)) {
            mant = __lshrti3(mant, 1);
            exp += 1;
        }
    }
    if (exp >= 0x7FFF) {
        return tf_inf_bits(sign);
    }
    u128_t frac = mant & (__ashlti3((u128_t)1U, 112) - 1);
    u128_t hdr = ((u128_t)(((uint64_t)sign << 63) | ((uint64_t)(uint32_t)exp << 48)) << 64);
    return hdr | frac;
}

static inline void tf_unpack(u128_t bits, uint32_t *sign, int32_t *exp, u128_t *frac) {
    uint64_t hi = (uint64_t)(bits >> 64);
    *sign = (uint32_t)(hi >> 63);
    *exp = (int32_t)((hi >> 48) & 0x7FFFUL);
    *frac = bits & (__ashlti3((u128_t)1U, 112) - 1);
}

static inline void u128_mul_wide(u128_t a, u128_t b, u128_t *hi_out, u128_t *lo_out) {
    uint64_t a0 = (uint64_t)a;
    uint64_t a1 = (uint64_t)(a >> 64);
    uint64_t b0 = (uint64_t)b;
    uint64_t b1 = (uint64_t)(b >> 64);

    u128_t p00 = (u128_t)a0 * (u128_t)b0;
    u128_t p01 = (u128_t)a0 * (u128_t)b1;
    u128_t p10 = (u128_t)a1 * (u128_t)b0;
    u128_t p11 = (u128_t)a1 * (u128_t)b1;

    u128_t mid = (p00 >> 64) + (u128_t)(uint64_t)p01 + (u128_t)(uint64_t)p10;
    u128_t lo = (u128_t)(uint64_t)p00 | (mid << 64);
    u128_t hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    *hi_out = hi;
    *lo_out = lo;
}

double __trunctfdf2(long double a) {
    u128_t bits = tf_to_bits(a);
    uint32_t sign = 0;
    int32_t exp128 = 0;
    u128_t frac = 0;
    tf_unpack(bits, &sign, &exp128, &frac);
    uint64_t s64 = (uint64_t)sign << 63;
    uint64_t out = 0;
    if (exp128 == 0x7FFF) {
        out = s64 | (0x7FFUL << 52) | (frac != 0 ? (1UL << 51) : 0UL);
    } else if (exp128 == 0) {
        out = s64;
    } else {
        int32_t exp64 = exp128 - 16383 + 1023;
        if (exp64 >= 0x7FF) {
            out = s64 | (0x7FFUL << 52);
        } else {
            u128_t sig = frac | __ashlti3((u128_t)1U, 112);
            /* Align to 53-bit significand + 3 GRS bits (56 total, leading 1 at bit 55). */
            int shift = 112 - 55; /* 57 */
            if (exp64 <= 0) {
                int sub = 1 - exp64;
                if (sub > 60) {
                    out = s64;
                } else {
                    u128_t shifted = u128_rshift_sticky(sig, shift + sub);
                    uint64_t mant = (uint64_t)(shifted >> 3);
                    uint32_t grs = (uint32_t)(shifted & 7U);
                    if (grs > 4U || (grs == 4U && (mant & 1UL) != 0)) {
                        mant += 1;
                    }
                    if (mant >= (1UL << 52)) {
                        out = s64 | (1UL << 52);
                    } else {
                        out = s64 | mant;
                    }
                }
            } else {
                u128_t shifted = u128_rshift_sticky(sig, shift);
                uint64_t mant = (uint64_t)(shifted >> 3);
                uint32_t grs = (uint32_t)(shifted & 7U);
                if (grs > 4U || (grs == 4U && (mant & 1UL) != 0)) {
                    mant += 1;
                }
                if (mant >= (1UL << 53)) {
                    mant >>= 1;
                    exp64 += 1;
                }
                if (exp64 >= 0x7FF) {
                    out = s64 | (0x7FFUL << 52);
                } else {
                    out = s64 | ((uint64_t)(uint32_t)exp64 << 52) | (mant & 0x000FFFFFFFFFFFFFUL);
                }
            }
        }
    }
    double r = 0.0;
    __builtin_memcpy(&r, &out, sizeof(r));
    return r;
}

long double __extenddftf2(double a) {
    uint64_t bits = 0;
    __builtin_memcpy(&bits, &a, sizeof(bits));
    uint32_t sign = (uint32_t)(bits >> 63);
    int32_t exp64 = (int32_t)((bits >> 52) & 0x7FFUL);
    uint64_t mant = bits & 0x000FFFFFFFFFFFFFUL;
    if (exp64 == 0x7FF) {
        if (mant != 0) {
            return tf_from_bits(tf_qnan_bits() | ((u128_t)sign << 127));
        }
        return tf_from_bits(tf_inf_bits(sign));
    }
    if (exp64 == 0) {
        if (mant == 0) {
            return tf_from_bits(tf_zero_bits(sign));
        }
        int lz = __builtin_clzll(mant) - 11; /* 1..52 */
        mant <<= lz;
        int32_t exp128 = 1 - lz - 1023 + 16383;
        u128_t frac = __ashlti3((u128_t)(mant & 0x000FFFFFFFFFFFFFUL), 60);
        return tf_from_bits(((u128_t)(((uint64_t)sign << 63) | ((uint64_t)(uint32_t)exp128 << 48)) << 64) | frac);
    }
    int32_t exp128 = exp64 - 1023 + 16383;
    u128_t frac = __ashlti3((u128_t)mant, 60);
    return tf_from_bits(((u128_t)(((uint64_t)sign << 63) | ((uint64_t)(uint32_t)exp128 << 48)) << 64) | frac);
}

static int tf_isnan(long double a) {
    u128_t bits = tf_to_bits(a);
    uint64_t hi = (uint64_t)(bits >> 64);
    uint64_t lo = (uint64_t)bits;
    int32_t exp128 = (int32_t)((hi >> 48) & 0x7FFFUL);
    uint64_t sig_hi = hi & 0x0000FFFFFFFFFFFFUL;
    return exp128 == 0x7FFF && (sig_hi | lo) != 0;
}

/* Exact IEEE-128 total-order-aware comparison returning:
 * -1 if a < b, 0 if a == b, +1 if a > b, 2 if unordered (NaN). */
static int tf_cmp_exact(long double a, long double b) {
    if (tf_isnan(a) || tf_isnan(b)) {
        return 2;
    }
    u128_t ba = tf_to_bits(a);
    u128_t bb = tf_to_bits(b);
    u128_t sign_mask = ((u128_t)1U) << 127;
    u128_t mag_a = ba & ~sign_mask;
    u128_t mag_b = bb & ~sign_mask;
    if (mag_a == 0 && mag_b == 0) {
        return 0; /* +0 == -0 */
    }
    int neg_a = (ba & sign_mask) != 0;
    int neg_b = (bb & sign_mask) != 0;
    if (neg_a != neg_b) {
        return neg_a ? -1 : 1;
    }
    if (mag_a == mag_b) {
        return 0;
    }
    int mag_lt = mag_a < mag_b;
    if (neg_a) {
        return mag_lt ? 1 : -1;
    }
    return mag_lt ? -1 : 1;
}

int __unordtf2(long double a, long double b) {
    return (tf_isnan(a) || tf_isnan(b)) ? 1 : 0;
}

int __eqtf2(long double a, long double b) {
    int c = tf_cmp_exact(a, b);
    return (c == 2) ? 1 : c;
}

int __netf2(long double a, long double b) {
    return __eqtf2(a, b);
}

int __lttf2(long double a, long double b) {
    int c = tf_cmp_exact(a, b);
    return (c == 2) ? 1 : c;
}

int __letf2(long double a, long double b) {
    return __lttf2(a, b);
}

int __gttf2(long double a, long double b) {
    int c = tf_cmp_exact(a, b);
    return (c == 2) ? -1 : c;
}

int __getf2(long double a, long double b) {
    return __gttf2(a, b);
}

long double __addtf3(long double a, long double b) {
    u128_t ba = tf_to_bits(a);
    u128_t bb = tf_to_bits(b);
    uint32_t sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    u128_t fa = 0, fb = 0;
    tf_unpack(ba, &sa, &ea, &fa);
    tf_unpack(bb, &sb, &eb, &fb);

    if ((ea == 0x7FFF && fa != 0) || (eb == 0x7FFF && fb != 0)) {
        return tf_from_bits(tf_qnan_bits());
    }
    if (ea == 0x7FFF) {
        if (eb == 0x7FFF && sa != sb) {
            return tf_from_bits(tf_qnan_bits());
        }
        return tf_from_bits(tf_inf_bits(sa));
    }
    if (eb == 0x7FFF) {
        return tf_from_bits(tf_inf_bits(sb));
    }
    u128_t ma_mag = ba & ~(((u128_t)1U) << 127);
    u128_t mb_mag = bb & ~(((u128_t)1U) << 127);
    if (ma_mag == 0 && mb_mag == 0) {
        return tf_from_bits(tf_zero_bits(sa & sb));
    }
    if (ma_mag == 0) {
        return b;
    }
    if (mb_mag == 0) {
        return a;
    }

    if (ma_mag < mb_mag) {
        uint32_t ts = sa; sa = sb; sb = ts;
        int32_t te = ea; ea = eb; eb = te;
        u128_t tf = fa; fa = fb; fb = tf;
    }
    u128_t sig_a, sig_b;
    if (ea == 0) {
        ea = 1;
        sig_a = __ashlti3(fa, 3);
    } else {
        sig_a = __ashlti3(fa | __ashlti3((u128_t)1U, 112), 3);
    }
    if (eb == 0) {
        eb = 1;
        sig_b = __ashlti3(fb, 3);
    } else {
        sig_b = __ashlti3(fb | __ashlti3((u128_t)1U, 112), 3);
    }
    int32_t diff = ea - eb;
    sig_b = u128_rshift_sticky(sig_b, diff);

    u128_t sig_r;
    if (sa == sb) {
        sig_r = sig_a + sig_b;
    } else {
        if (sig_a == sig_b) {
            return tf_from_bits(tf_zero_bits(0));
        }
        sig_r = sig_a - sig_b;
    }
    return tf_from_bits(tf_pack_round(sa, ea, sig_r));
}

long double __subtf3(long double a, long double b) {
    u128_t bb = tf_to_bits(b) ^ (((u128_t)1U) << 127);
    return __addtf3(a, tf_from_bits(bb));
}

long double __multf3(long double a, long double b) {
    u128_t ba = tf_to_bits(a);
    u128_t bb = tf_to_bits(b);
    uint32_t sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    u128_t fa = 0, fb = 0;
    tf_unpack(ba, &sa, &ea, &fa);
    tf_unpack(bb, &sb, &eb, &fb);
    uint32_t sr = sa ^ sb;

    int a_nan = (ea == 0x7FFF && fa != 0);
    int b_nan = (eb == 0x7FFF && fb != 0);
    if (a_nan || b_nan) {
        return tf_from_bits(tf_qnan_bits());
    }
    int a_inf = (ea == 0x7FFF);
    int b_inf = (eb == 0x7FFF);
    int a_zero = (ea == 0 && fa == 0);
    int b_zero = (eb == 0 && fb == 0);
    if ((a_inf && b_zero) || (a_zero && b_inf)) {
        return tf_from_bits(tf_qnan_bits());
    }
    if (a_inf || b_inf) {
        return tf_from_bits(tf_inf_bits(sr));
    }
    if (a_zero || b_zero) {
        return tf_from_bits(tf_zero_bits(sr));
    }

    u128_t ma, mb;
    if (ea == 0) {
        int shift = (127 - u128_clz(fa));
        int norm = 112 - shift;
        ma = __ashlti3(fa, norm);
        ea = 1 - norm;
    } else {
        ma = fa | __ashlti3((u128_t)1U, 112);
    }
    if (eb == 0) {
        int shift = (127 - u128_clz(fb));
        int norm = 112 - shift;
        mb = __ashlti3(fb, norm);
        eb = 1 - norm;
    } else {
        mb = fb | __ashlti3((u128_t)1U, 112);
    }

    u128_t p_hi = 0, p_lo = 0;
    u128_mul_wide(ma, mb, &p_hi, &p_lo);
    /* Product has bits in [0..225]. Shift right by 109 so bit 224 lands at bit 115
     * (normal product is in [2^224, 2^226); tf_pack_round handles msb == 116). */
    u128_t sticky = (p_lo & (__ashlti3((u128_t)1U, 109) - 1)) != 0 ? (u128_t)1U : (u128_t)0U;
    u128_t sig = __ashlti3(p_hi, 19) | __lshrti3(p_lo, 109) | sticky;
    int32_t er = ea + eb - 16383;
    return tf_from_bits(tf_pack_round(sr, er, sig));
}

long double __divtf3(long double a, long double b) {
    u128_t ba = tf_to_bits(a);
    u128_t bb = tf_to_bits(b);
    uint32_t sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    u128_t fa = 0, fb = 0;
    tf_unpack(ba, &sa, &ea, &fa);
    tf_unpack(bb, &sb, &eb, &fb);
    uint32_t sr = sa ^ sb;

    int a_nan = (ea == 0x7FFF && fa != 0);
    int b_nan = (eb == 0x7FFF && fb != 0);
    if (a_nan || b_nan) {
        return tf_from_bits(tf_qnan_bits());
    }
    int a_inf = (ea == 0x7FFF);
    int b_inf = (eb == 0x7FFF);
    int a_zero = (ea == 0 && fa == 0);
    int b_zero = (eb == 0 && fb == 0);
    if ((a_inf && b_inf) || (a_zero && b_zero)) {
        return tf_from_bits(tf_qnan_bits());
    }
    if (a_inf || b_zero) {
        return tf_from_bits(tf_inf_bits(sr));
    }
    if (a_zero || b_inf) {
        return tf_from_bits(tf_zero_bits(sr));
    }

    u128_t ma, mb;
    if (ea == 0) {
        int shift = 127 - u128_clz(fa);
        int norm = 112 - shift;
        ma = __ashlti3(fa, norm);
        ea = 1 - norm;
    } else {
        ma = fa | __ashlti3((u128_t)1U, 112);
    }
    if (eb == 0) {
        int shift = 127 - u128_clz(fb);
        int norm = 112 - shift;
        mb = __ashlti3(fb, norm);
        eb = 1 - norm;
    } else {
        mb = fb | __ashlti3((u128_t)1U, 112);
    }

    int32_t er = ea - eb + 16383;
    if (ma < mb) {
        ma = __ashlti3(ma, 1);
        er -= 1;
    }
    u128_t rem = ma;
    u128_t q = 0;
    for (int i = 114; i >= 0; i--) {
        if (rem >= mb) {
            rem -= mb;
            q |= __ashlti3((u128_t)1U, i);
        }
        rem = __ashlti3(rem, 1);
    }
    u128_t sig = __ashlti3(q, 1) | (rem != 0 ? (u128_t)1U : (u128_t)0U);
    return tf_from_bits(tf_pack_round(sr, er, sig));
}

long double __extendsftf2(float a) {
    return __extenddftf2((double)a);
}

float __trunctfsf2(long double a) {
    return (float)__trunctfdf2(a);
}

long double __floatunditf(uint64_t a) {
    if (a == 0) {
        return tf_from_bits(0);
    }
    int msb = 63 - __builtin_clzll(a);
    int32_t exp = 16383 + msb;
    u128_t frac = __ashlti3((u128_t)(a - (1ULL << msb)), 112 - msb);
    return tf_from_bits(((u128_t)((uint64_t)(uint32_t)exp << 48) << 64) | frac);
}

long double __floatditf(int64_t a) {
    if (a == 0) {
        return tf_from_bits(0);
    }
    if (a < 0) {
        uint64_t mag = (uint64_t)0 - (uint64_t)a;
        u128_t bits = tf_to_bits(__floatunditf(mag));
        return tf_from_bits(bits | ((u128_t)1U << 127));
    }
    return __floatunditf((uint64_t)a);
}

long double __floatsitf(int32_t a) {
    return __floatditf((int64_t)a);
}

long double __floatunsitf(uint32_t a) {
    return __floatunditf((uint64_t)a);
}

int32_t __fixtfsi(long double a) {
    return (int32_t)__trunctfdf2(a);
}

int64_t __fixtfdi(long double a) {
    return (int64_t)__trunctfdf2(a);
}

uint32_t __fixunstfsi(long double a) {
    return (uint32_t)__trunctfdf2(a);
}

uint64_t __fixunstfdi(long double a) {
    return (uint64_t)__trunctfdf2(a);
}
