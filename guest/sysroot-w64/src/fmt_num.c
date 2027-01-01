#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_errno = 0;

int *__parru_errno_location(void) {
    return &g_errno;
}

int isalpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
int isdigit(int c) { return c >= '0' && c <= '9'; }
int isalnum(int c) { return isalpha(c) || isdigit(c); }
int isspace(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
int isblank(int c) { return c == ' ' || c == '\t'; }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int islower(int c) { return c >= 'a' && c <= 'z'; }
int isupper(int c) { return c >= 'A' && c <= 'Z'; }
int isprint(int c) { return c >= 0x20 && c <= 0x7e; }
int isgraph(int c) { return c > 0x20 && c <= 0x7e; }
int iscntrl(int c) { return (c >= 0 && c < 0x20) || c == 0x7f; }
int ispunct(int c) { return isgraph(c) && !isalnum(c); }
int isascii(int c) { return (c & ~0x7f) == 0; }
int tolower(int c) { return isupper(c) ? (c + ('a' - 'A')) : c; }
int toupper(int c) { return islower(c) ? (c - ('a' - 'A')) : c; }

int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
long long llabs(long long x) { return x < 0 ? -x : x; }

div_t div(int numer, int denom) {
    div_t r = {numer / denom, numer % denom};
    return r;
}

ldiv_t ldiv(long numer, long denom) {
    ldiv_t r = {numer / denom, numer % denom};
    return r;
}

lldiv_t lldiv(long long numer, long long denom) {
    lldiv_t r = {numer / denom, numer % denom};
    return r;
}

static int digit_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return -1;
}

unsigned long long strtoull(const char *nptr, char **endptr, int base) {
    const char *p = nptr;
    while (isspace((unsigned char)*p)) p++;
    int neg = 0;
    if (*p == '+') p++;
    else if (*p == '-') { neg = 1; p++; }

    if (base == 0) {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            base = 16;
            p += 2;
        } else if (p[0] == '0') {
            base = 8;
        } else {
            base = 10;
        }
    } else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }

    unsigned long long acc = 0;
    int any = 0;
    int overflow = 0;
    unsigned long long cutoff = ULLONG_MAX / (unsigned long long)base;
    unsigned long long cutlim = ULLONG_MAX % (unsigned long long)base;
    for (;;) {
        int d = digit_val((unsigned char)*p);
        if (d < 0 || d >= base) break;
        if (overflow || acc > cutoff || (acc == cutoff && (unsigned long long)d > cutlim)) {
            overflow = 1;
        } else {
            acc = acc * (unsigned long long)base + (unsigned long long)d;
        }
        any = 1;
        p++;
    }
    if (endptr) {
        *endptr = (char *)(any ? p : nptr);
    }
    if (overflow) {
        errno = ERANGE;
        return ULLONG_MAX;
    }
    return neg ? (0ULL - acc) : acc;
}

long long strtoll(const char *nptr, char **endptr, int base) {
    const char *p = nptr;
    while (isspace((unsigned char)*p)) p++;
    int neg = 0;
    if (*p == '+') p++;
    else if (*p == '-') { neg = 1; p++; }
    char *ep = NULL;
    unsigned long long mag = strtoull(p, &ep, base);
    if (endptr) {
        *endptr = (ep == p) ? (char *)nptr : ep;
    }
    if (neg) {
        return -(long long)mag;
    }
    return (long long)mag;
}

long strtol(const char *nptr, char **endptr, int base) {
    return (long)strtoll(nptr, endptr, base);
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    return (unsigned long)strtoull(nptr, endptr, base);
}

int atoi(const char *s) { return (int)strtol(s, NULL, 10); }
long atol(const char *s) { return strtol(s, NULL, 10); }
long long atoll(const char *s) { return strtoll(s, NULL, 10); }
double atof(const char *s) { return strtod(s, NULL); }

static void put_ch(char *buf, size_t size, size_t *pos, char ch) {
    if (buf != NULL && size > 0 && *pos + 1 < size) {
        buf[*pos] = ch;
    }
    (*pos)++;
}

static void put_repeat(char *buf, size_t size, size_t *pos, char ch, int count) {
    for (int i = 0; i < count; i++) {
        put_ch(buf, size, pos, ch);
    }
}

static void put_str(char *buf, size_t size, size_t *pos, const char *s, int max_len, int width, int left) {
    if (s == NULL) s = "(null)";
    int len = 0;
    while (s[len] != '\0' && (max_len < 0 || len < max_len)) len++;
    int pad = width > len ? width - len : 0;
    if (!left) put_repeat(buf, size, pos, ' ', pad);
    for (int i = 0; i < len; i++) put_ch(buf, size, pos, s[i]);
    if (left) put_repeat(buf, size, pos, ' ', pad);
}

static void put_uint_fmt(
    char *buf,
    size_t size,
    size_t *pos,
    unsigned long long v,
    unsigned base,
    int upper,
    int width,
    int prec,
    int left,
    char pad,
    const char *prefix
) {
    char tmp[64];
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (v == 0) {
        if (prec != 0) tmp[n++] = '0';
    } else {
        while (v != 0) {
            tmp[n++] = digits[v % base];
            v /= base;
        }
    }
    int zeros = prec > n ? prec - n : 0;
    int plen = prefix ? (int)strlen(prefix) : 0;
    int total = plen + zeros + n;
    int spaces = width > total ? width - total : 0;
    if (!left && pad != '0') put_repeat(buf, size, pos, ' ', spaces);
    if (prefix) {
        for (int i = 0; i < plen; i++) put_ch(buf, size, pos, prefix[i]);
    }
    if (!left && pad == '0') put_repeat(buf, size, pos, '0', spaces);
    put_repeat(buf, size, pos, '0', zeros);
    while (n > 0) put_ch(buf, size, pos, tmp[--n]);
    if (left) put_repeat(buf, size, pos, ' ', spaces);
}

static void format_float(
    char *buf,
    size_t size,
    size_t *pos,
    double v,
    char spec,
    int width,
    int prec,
    int left,
    char pad,
    int plus,
    int space,
    int alt
) {
    char out[256];
    int o = 0;
    int neg = signbit(v) != 0;
    if (neg) v = -v;
    const char *sign = neg ? "-" : (plus ? "+" : (space ? " " : ""));

    if (isnan(v)) {
        const char *ns = (spec == 'E' || spec == 'F' || spec == 'G') ? "NAN" : "nan";
        int len = (int)strlen(sign) + 3;
        int sp = width > len ? width - len : 0;
        if (!left) put_repeat(buf, size, pos, ' ', sp);
        for (const char *s = sign; *s; s++) put_ch(buf, size, pos, *s);
        for (int i = 0; i < 3; i++) put_ch(buf, size, pos, ns[i]);
        if (left) put_repeat(buf, size, pos, ' ', sp);
        return;
    }
    if (isinf(v)) {
        const char *is = (spec == 'E' || spec == 'F' || spec == 'G') ? "INF" : "inf";
        int len = (int)strlen(sign) + 3;
        int sp = width > len ? width - len : 0;
        if (!left) put_repeat(buf, size, pos, ' ', sp);
        for (const char *s = sign; *s; s++) put_ch(buf, size, pos, *s);
        for (int i = 0; i < 3; i++) put_ch(buf, size, pos, is[i]);
        if (left) put_repeat(buf, size, pos, ' ', sp);
        return;
    }

    if (prec < 0) prec = 6;
    if (prec > 18) prec = 18;

    int upper = (spec == 'E' || spec == 'G' || spec == 'F' || spec == 'A');
    int use_exp = (spec == 'e' || spec == 'E');
    int trim_g = 0;
    if (spec == 'g' || spec == 'G') {
        if (prec == 0) prec = 1;
        int exp10 = 0;
        if (v != 0.0) {
            exp10 = (int)floor(log10(v));
        }
        if (exp10 < -4 || exp10 >= prec) {
            use_exp = 1;
            prec = prec - 1;
        } else {
            use_exp = 0;
            prec = prec - 1 - exp10;
            if (prec < 0) prec = 0;
        }
        trim_g = !alt;
    }

    int exp10 = 0;
    if (use_exp && v != 0.0) {
        exp10 = (int)floor(log10(v));
        v *= pow(10.0, (double)(-exp10));
        while (v >= 10.0) { v /= 10.0; exp10++; }
        while (v < 1.0 && v > 0.0) { v *= 10.0; exp10--; }
    }

    /* Rounding. */
    double rscale = 1.0;
    for (int i = 0; i < prec; i++) rscale *= 10.0;
    if (!use_exp && v > 1e18) {
        /* Switch to scientific for huge values to prevent u64 overflow. */
        use_exp = 1;
        exp10 = (int)floor(log10(v));
        v *= pow(10.0, (double)(-exp10));
    }
    double rounded = v + 0.5 / rscale;
    if (use_exp && rounded >= 10.0) {
        rounded /= 10.0;
        exp10++;
    }

    unsigned long long ip = (unsigned long long)floor(rounded);
    double frac = rounded - (double)ip;
    char ibuf[64];
    int in = 0;
    if (ip == 0) ibuf[in++] = '0';
    else {
        while (ip > 0 && in < 60) {
            ibuf[in++] = (char)('0' + (ip % 10ULL));
            ip /= 10ULL;
        }
    }
    while (in > 0 && o < (int)sizeof(out) - 4) out[o++] = ibuf[--in];

    if (prec > 0 || alt) {
        out[o++] = '.';
        for (int i = 0; i < prec && o < (int)sizeof(out) - 16; i++) {
            frac *= 10.0;
            int d = (int)floor(frac);
            if (d < 0) d = 0;
            if (d > 9) d = 9;
            out[o++] = (char)('0' + d);
            frac -= (double)d;
        }
        if (trim_g) {
            while (o > 0 && out[o - 1] == '0') o--;
            if (o > 0 && out[o - 1] == '.') o--;
        }
    }
    if (use_exp) {
        out[o++] = upper ? 'E' : 'e';
        out[o++] = exp10 < 0 ? '-' : '+';
        int ae = exp10 < 0 ? -exp10 : exp10;
        char ebuf[16];
        int en = 0;
        if (ae == 0) {
            ebuf[en++] = '0';
            ebuf[en++] = '0';
        } else {
            while (ae > 0) { ebuf[en++] = (char)('0' + (ae % 10)); ae /= 10; }
            if (en < 2) ebuf[en++] = '0';
        }
        while (en > 0 && o < (int)sizeof(out) - 1) out[o++] = ebuf[--en];
    }
    out[o] = '\0';

    int slen = (int)strlen(sign);
    int total = slen + o;
    int sp = width > total ? width - total : 0;
    if (!left && pad != '0') put_repeat(buf, size, pos, ' ', sp);
    for (int i = 0; i < slen; i++) put_ch(buf, size, pos, sign[i]);
    if (!left && pad == '0') put_repeat(buf, size, pos, '0', sp);
    for (int i = 0; i < o; i++) put_ch(buf, size, pos, out[i]);
    if (left) put_repeat(buf, size, pos, ' ', sp);
}

int vsnprintf(char *str, size_t size, const char *format, va_list ap) {
    size_t pos = 0;
    const char *f = format;
    while (*f != '\0') {
        if (*f != '%') {
            put_ch(str, size, &pos, *f++);
            continue;
        }
        f++;
        if (*f == '%') {
            put_ch(str, size, &pos, '%');
            f++;
            continue;
        }
        char pad = ' ';
        int left = 0, plus = 0, space = 0, alt = 0;
        while (*f == '-' || *f == '0' || *f == '+' || *f == ' ' || *f == '#') {
            if (*f == '-') left = 1;
            else if (*f == '0') pad = '0';
            else if (*f == '+') plus = 1;
            else if (*f == ' ') space = 1;
            else if (*f == '#') alt = 1;
            f++;
        }
        if (left) pad = ' ';
        int width = 0;
        if (*f == '*') {
            width = va_arg(ap, int);
            if (width < 0) { left = 1; width = -width; pad = ' '; }
            f++;
        } else {
            while (isdigit((unsigned char)*f)) width = width * 10 + (*f++ - '0');
        }
        int prec = -1;
        if (*f == '.') {
            f++;
            prec = 0;
            if (*f == '*') {
                prec = va_arg(ap, int);
                f++;
            } else {
                while (isdigit((unsigned char)*f)) prec = prec * 10 + (*f++ - '0');
            }
        }
        int len_mod = 0;
        if (*f == 'l') {
            f++; len_mod = 1;
            if (*f == 'l') { f++; len_mod = 2; }
        } else if (*f == 'z' || *f == 't' || *f == 'j') {
            f++; len_mod = 2;
        } else if (*f == 'h') {
            f++; if (*f == 'h') f++;
        } else if (*f == 'L') {
            f++; len_mod = 3;
        }

        char spec = *f ? *f++ : '\0';
        switch (spec) {
        case 'd':
        case 'i': {
            long long v = (len_mod >= 1) ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            const char *pfx = NULL;
            unsigned long long mag;
            if (v < 0) {
                pfx = "-";
                mag = (unsigned long long)(-(v + 1)) + 1ULL;
            } else {
                if (plus) pfx = "+";
                else if (space) pfx = " ";
                mag = (unsigned long long)v;
            }
            if (prec >= 0) pad = ' ';
            put_uint_fmt(str, size, &pos, mag, 10, 0, width, prec, left, pad, pfx);
            break;
        }
        case 'u': {
            unsigned long long v = (len_mod >= 1) ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            if (prec >= 0) pad = ' ';
            put_uint_fmt(str, size, &pos, v, 10, 0, width, prec, left, pad, NULL);
            break;
        }
        case 'x':
        case 'X': {
            unsigned long long v = (len_mod >= 1) ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            const char *pfx = (alt && v != 0) ? (spec == 'X' ? "0X" : "0x") : NULL;
            if (prec >= 0) pad = ' ';
            put_uint_fmt(str, size, &pos, v, 16, spec == 'X', width, prec, left, pad, pfx);
            break;
        }
        case 'o': {
            unsigned long long v = (len_mod >= 1) ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            const char *pfx = (alt && v != 0) ? "0" : NULL;
            if (prec >= 0) pad = ' ';
            put_uint_fmt(str, size, &pos, v, 8, 0, width, prec, left, pad, pfx);
            break;
        }
        case 'p': {
            uintptr_t v = (uintptr_t)va_arg(ap, void *);
            put_uint_fmt(str, size, &pos, (unsigned long long)v, 16, 0, width, -1, left, ' ', "0x");
            break;
        }
        case 'c': {
            char ch = (char)va_arg(ap, int);
            int sp = width > 1 ? width - 1 : 0;
            if (!left) put_repeat(str, size, &pos, ' ', sp);
            put_ch(str, size, &pos, ch);
            if (left) put_repeat(str, size, &pos, ' ', sp);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            put_str(str, size, &pos, s, prec, width, left);
            break;
        }
        case 'f':
        case 'F':
        case 'g':
        case 'G':
        case 'e':
        case 'E':
        case 'a':
        case 'A': {
            double v = (len_mod == 3) ? (double)va_arg(ap, long double) : va_arg(ap, double);
            format_float(str, size, &pos, v, spec, width, prec, left, pad, plus, space, alt);
            break;
        }
        case 'n': {
            int *out = va_arg(ap, int *);
            if (out) *out = (int)pos;
            break;
        }
        default:
            put_ch(str, size, &pos, spec);
            break;
        }
    }
    if (str != NULL && size > 0) {
        size_t nul = pos < size ? pos : size - 1;
        str[nul] = '\0';
    }
    return (int)pos;
}

int snprintf(char *str, size_t size, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(str, size, format, ap);
    va_end(ap);
    return n;
}

int vsprintf(char *str, const char *format, va_list ap) {
    return vsnprintf(str, (size_t)0x10000000UL, format, ap);
}

int sprintf(char *str, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(str, (size_t)0x10000000UL, format, ap);
    va_end(ap);
    return n;
}

static void swap_bytes(unsigned char *a, unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *)) {
    unsigned char *arr = (unsigned char *)base;
    if (nmemb < 2 || size == 0) return;
    size_t gap = nmemb / 2;
    while (gap > 0) {
        for (size_t i = gap; i < nmemb; i++) {
            size_t j = i;
            while (j >= gap && compar(arr + (j - gap) * size, arr + j * size) > 0) {
                swap_bytes(arr + (j - gap) * size, arr + j * size, size);
                j -= gap;
            }
        }
        gap /= 2;
    }
}

void *bsearch(
    const void *key,
    const void *base,
    size_t nmemb,
    size_t size,
    int (*compar)(const void *, const void *)
) {
    const unsigned char *arr = (const unsigned char *)base;
    size_t lo = 0;
    size_t hi = nmemb;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const void *elem = arr + mid * size;
        int cmp = compar(key, elem);
        if (cmp == 0) return (void *)elem;
        if (cmp < 0) hi = mid;
        else lo = mid + 1;
    }
    return NULL;
}
