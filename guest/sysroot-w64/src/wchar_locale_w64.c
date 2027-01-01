#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <parru_l4.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>

/* ---- Accurate strtod / strtof / strtold (supports hex floats, inf, nan) ---- */

double strtod(const char *nptr, char **endptr) {
    if (nptr == NULL) { if (endptr) *endptr = NULL; return 0.0; }
    const char *p = nptr;
    while (isspace((unsigned char)*p)) p++;
    double sign = 1.0;
    if (*p == '-') { sign = -1.0; p++; }
    else if (*p == '+') { p++; }

    if (strncasecmp(p, "inf", 3) == 0) {
        p += 3;
        if (strncasecmp(p, "inity", 5) == 0) p += 5;
        if (endptr) *endptr = (char *)p;
        return sign * HUGE_VAL;
    }
    if (strncasecmp(p, "nan", 3) == 0) {
        p += 3;
        if (*p == '(') {
            const char *q = p + 1;
            while (*q && *q != ')') q++;
            if (*q == ')') p = q + 1;
        }
        if (endptr) *endptr = (char *)p;
        return copysign((double)NAN, sign);
    }

    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        double val = 0.0;
        int any = 0;
        while (isxdigit((unsigned char)*p)) {
            int d = isdigit((unsigned char)*p) ? (*p - '0') : (tolower((unsigned char)*p) - 'a' + 10);
            val = val * 16.0 + (double)d;
            any = 1;
            p++;
        }
        if (*p == '.') {
            p++;
            double frac = 1.0 / 16.0;
            while (isxdigit((unsigned char)*p)) {
                int d = isdigit((unsigned char)*p) ? (*p - '0') : (tolower((unsigned char)*p) - 'a' + 10);
                val += (double)d * frac;
                frac /= 16.0;
                any = 1;
                p++;
            }
        }
        int bexp = 0;
        if (any && (*p == 'p' || *p == 'P')) {
            const char *ep = p + 1;
            int esign = 1;
            if (*ep == '-') { esign = -1; ep++; }
            else if (*ep == '+') ep++;
            int eany = 0;
            while (isdigit((unsigned char)*ep)) { bexp = bexp * 10 + (*ep - '0'); eany = 1; ep++; }
            if (eany) { p = ep; bexp *= esign; }
        }
        if (endptr) *endptr = (char *)(any ? p : nptr);
        return any ? sign * scalbn(val, bexp) : 0.0;
    }

    double val = 0.0;
    int any = 0;
    int exp_adj = 0;
    int digits = 0;
    while (isdigit((unsigned char)*p)) {
        if (digits < 19) {
            val = val * 10.0 + (double)(*p - '0');
            digits++;
        } else {
            exp_adj++;
        }
        any = 1;
        p++;
    }
    if (*p == '.') {
        p++;
        while (isdigit((unsigned char)*p)) {
            if (digits < 19) {
                val = val * 10.0 + (double)(*p - '0');
                exp_adj--;
                digits++;
            }
            any = 1;
            p++;
        }
    }
    int exp_v = 0;
    if (any && (*p == 'e' || *p == 'E')) {
        const char *ep = p + 1;
        int esign = 1;
        if (*ep == '-') { esign = -1; ep++; }
        else if (*ep == '+') ep++;
        int eany = 0;
        while (isdigit((unsigned char)*ep)) {
            if (exp_v < 10000) exp_v = exp_v * 10 + (*ep - '0');
            eany = 1;
            ep++;
        }
        if (eany) {
            p = ep;
            exp_v *= esign;
        }
    }
    if (endptr) *endptr = (char *)(any ? p : nptr);
    if (!any) return 0.0;
    int total_exp = exp_v + exp_adj;
    if (val == 0.0) return copysign(0.0, sign);
    if (total_exp > 308) { errno = ERANGE; return sign * HUGE_VAL; }
    if (total_exp < -324) { errno = ERANGE; return copysign(0.0, sign); }
    static const double kPow10Pos[] = {1e1, 1e2, 1e4, 1e8, 1e16, 1e32, 1e64, 1e128, 1e256};
    int ae = total_exp < 0 ? -total_exp : total_exp;
    double scale = 1.0;
    for (int i = 0; i < 9 && ae > 0; i++) {
        if (ae & 1) scale *= kPow10Pos[i];
        ae >>= 1;
    }
    if (total_exp >= 0) val *= scale;
    else val /= scale;
    return sign * val;
}

float strtof(const char *nptr, char **endptr) { return (float)strtod(nptr, endptr); }
long double strtold(const char *nptr, char **endptr) { return (long double)strtod(nptr, endptr); }

/* ---- UTF-8 wchar / wctype ---- */

size_t wcslen(const wchar_t *s) {
    size_t n = 0;
    while (s[n] != 0) n++;
    return n;
}
wchar_t *wcscpy(wchar_t *dst, const wchar_t *src) {
    wchar_t *out = dst;
    while ((*dst++ = *src++) != 0) {}
    return out;
}
wchar_t *wcsncpy(wchar_t *dst, const wchar_t *src, size_t n) {
    size_t i = 0;
    while (i < n && src[i] != 0) { dst[i] = src[i]; i++; }
    while (i < n) { dst[i++] = 0; }
    return dst;
}
int wcscmp(const wchar_t *a, const wchar_t *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)*a - (int)*b;
}
int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == 0) return (int)a[i] - (int)b[i];
    }
    return 0;
}
wchar_t *wcschr(const wchar_t *s, wchar_t c) {
    while (*s) { if (*s == c) return (wchar_t *)s; s++; }
    return c == 0 ? (wchar_t *)s : NULL;
}
wchar_t *wcsrchr(const wchar_t *s, wchar_t c) {
    const wchar_t *last = NULL;
    for (;;) { if (*s == c) last = s; if (*s == 0) break; s++; }
    return (wchar_t *)last;
}
wchar_t *wcsstr(const wchar_t *haystack, const wchar_t *needle) {
    if (*needle == 0) return (wchar_t *)haystack;
    size_t nlen = wcslen(needle);
    for (const wchar_t *h = haystack; *h != 0; h++) {
        if (*h == *needle && wcsncmp(h, needle, nlen) == 0) return (wchar_t *)h;
    }
    return NULL;
}
wchar_t *wmemcpy(wchar_t *dst, const wchar_t *src, size_t n) {
    return (wchar_t *)memcpy(dst, src, n * sizeof(wchar_t));
}
wchar_t *wmemmove(wchar_t *dst, const wchar_t *src, size_t n) {
    return (wchar_t *)memmove(dst, src, n * sizeof(wchar_t));
}
wchar_t *wmemset(wchar_t *dst, wchar_t c, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = c;
    return dst;
}
int wmemcmp(const wchar_t *a, const wchar_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
    }
    return 0;
}
wchar_t *wmemchr(const wchar_t *s, wchar_t c, size_t n) {
    for (size_t i = 0; i < n; i++) { if (s[i] == c) return (wchar_t *)(s + i); }
    return NULL;
}
wchar_t *wcsdup(const wchar_t *s) {
    size_t bytes = (wcslen(s) + 1) * sizeof(wchar_t);
    wchar_t *copy = (wchar_t *)malloc(bytes);
    if (copy) memcpy(copy, s, bytes);
    return copy;
}
wchar_t *wcscat(wchar_t *dst, const wchar_t *src) {
    wchar_t *d = dst + wcslen(dst);
    while ((*d++ = *src++) != 0) {}
    return dst;
}
wchar_t *wcsncat(wchar_t *dst, const wchar_t *src, size_t n) {
    wchar_t *d = dst + wcslen(dst);
    size_t i = 0;
    while (i < n && src[i] != 0) { d[i] = src[i]; i++; }
    d[i] = 0;
    return dst;
}

int mbsinit(const mbstate_t *ps) { return ps == NULL || ps->remaining == 0; }

size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps) {
    static mbstate_t internal_st;
    mbstate_t *st = ps ? ps : &internal_st;
    if (s == NULL) { st->code = 0; st->remaining = 0; return 0; }
    if (n == 0) return (size_t)-2;
    size_t i = 0;
    if (st->remaining == 0) {
        unsigned char b = (unsigned char)s[0];
        if (b < 0x80) {
            if (pwc) *pwc = (wchar_t)b;
            return b == 0 ? 0 : 1;
        } else if ((b & 0xE0) == 0xC0) {
            st->code = b & 0x1FU;
            st->remaining = 1;
        } else if ((b & 0xF0) == 0xE0) {
            st->code = b & 0x0FU;
            st->remaining = 2;
        } else if ((b & 0xF8) == 0xF0) {
            st->code = b & 0x07U;
            st->remaining = 3;
        } else {
            errno = EILSEQ;
            return (size_t)-1;
        }
        i = 1;
    }
    while (i < n && st->remaining > 0) {
        unsigned char b = (unsigned char)s[i++];
        if ((b & 0xC0) != 0x80) { errno = EILSEQ; return (size_t)-1; }
        st->code = (st->code << 6) | (b & 0x3FU);
        st->remaining--;
    }
    if (st->remaining > 0) return (size_t)-2;
    if (pwc) *pwc = (wchar_t)st->code;
    return st->code == 0 ? 0 : i;
}

size_t wcrtomb(char *s, wchar_t wc, mbstate_t *ps) {
    (void)ps;
    if (s == NULL) return 1;
    uint32_t cp = (uint32_t)wc;
    if (cp < 0x80) { s[0] = (char)cp; return 1; }
    if (cp < 0x800) {
        s[0] = (char)(0xC0 | (cp >> 6));
        s[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        s[0] = (char)(0xE0 | (cp >> 12));
        s[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        s[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp <= 0x10FFFF) {
        s[0] = (char)(0xF0 | (cp >> 18));
        s[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        s[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        s[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    errno = EILSEQ;
    return (size_t)-1;
}

size_t mbrlen(const char *s, size_t n, mbstate_t *ps) { return mbrtowc(NULL, s, n, ps); }

size_t mbsrtowcs(wchar_t *dst, const char **src, size_t len, mbstate_t *ps) {
    const char *p = *src;
    size_t count = 0;
    while (dst == NULL || count < len) {
        wchar_t wc = 0;
        size_t r = mbrtowc(&wc, p, 4, ps);
        if (r == (size_t)-1) return (size_t)-1;
        if (r == 0) { if (dst) dst[count] = 0; *src = NULL; return count; }
        if (dst) dst[count] = wc;
        p += r;
        count++;
    }
    *src = p;
    return count;
}

size_t wcsrtombs(char *dst, const wchar_t **src, size_t len, mbstate_t *ps) {
    const wchar_t *p = *src;
    size_t written = 0;
    char tmp[4];
    while (*p != 0) {
        size_t r = wcrtomb(tmp, *p, ps);
        if (r == (size_t)-1) return (size_t)-1;
        if (dst != NULL && written + r > len) break;
        if (dst != NULL) memcpy(dst + written, tmp, r);
        written += r;
        p++;
    }
    if (*p == 0) {
        if (dst != NULL && written < len) dst[written] = '\0';
        *src = NULL;
    } else {
        *src = p;
    }
    return written;
}

size_t mbstowcs(wchar_t *dest, const char *src, size_t n) {
    const char *p = src;
    mbstate_t st = {0, 0};
    return mbsrtowcs(dest, &p, n, &st);
}
size_t wcstombs(char *dest, const wchar_t *src, size_t n) {
    const wchar_t *p = src;
    mbstate_t st = {0, 0};
    return wcsrtombs(dest, &p, n, &st);
}
int mbtowc(wchar_t *pwc, const char *s, size_t n) {
    if (!s) return 0;
    mbstate_t st = {0, 0};
    size_t r = mbrtowc(pwc, s, n, &st);
    return (r == (size_t)-1 || r == (size_t)-2) ? -1 : (int)r;
}
int wctomb(char *s, wchar_t wc) {
    if (!s) return 0;
    mbstate_t st = {0, 0};
    size_t r = wcrtomb(s, wc, &st);
    return r == (size_t)-1 ? -1 : (int)r;
}
int mblen(const char *s, size_t n) { return mbtowc(NULL, s, n); }
int wcwidth(wchar_t wc) { return wc == 0 ? 0 : (wc < 0x20 || wc == 0x7f ? -1 : 1); }

int iswalnum(wint_t wc) { return wc < 128 ? isalnum((int)wc) : 0; }
int iswalpha(wint_t wc) { return wc < 128 ? isalpha((int)wc) : 0; }
int iswblank(wint_t wc) { return wc < 128 ? isblank((int)wc) : 0; }
int iswcntrl(wint_t wc) { return wc < 128 ? iscntrl((int)wc) : 0; }
int iswdigit(wint_t wc) { return wc < 128 ? isdigit((int)wc) : 0; }
int iswgraph(wint_t wc) { return wc < 128 ? isgraph((int)wc) : 0; }
int iswlower(wint_t wc) { return wc < 128 ? islower((int)wc) : 0; }
int iswprint(wint_t wc) { return wc < 128 ? isprint((int)wc) : (wc <= 0x10FFFF); }
int iswpunct(wint_t wc) { return wc < 128 ? ispunct((int)wc) : 0; }
int iswspace(wint_t wc) { return wc < 128 ? isspace((int)wc) : 0; }
int iswupper(wint_t wc) { return wc < 128 ? isupper((int)wc) : 0; }
int iswxdigit(wint_t wc) { return wc < 128 ? isxdigit((int)wc) : 0; }
wint_t towlower(wint_t wc) { return wc < 128 ? (wint_t)tolower((int)wc) : wc; }
wint_t towupper(wint_t wc) { return wc < 128 ? (wint_t)toupper((int)wc) : wc; }
wctype_t wctype(const char *name) {
    if (!name) return 0;
    if (strcmp(name, "alnum") == 0) return 1;
    if (strcmp(name, "alpha") == 0) return 2;
    if (strcmp(name, "blank") == 0) return 3;
    if (strcmp(name, "cntrl") == 0) return 4;
    if (strcmp(name, "digit") == 0) return 5;
    if (strcmp(name, "graph") == 0) return 6;
    if (strcmp(name, "lower") == 0) return 7;
    if (strcmp(name, "print") == 0) return 8;
    if (strcmp(name, "punct") == 0) return 9;
    if (strcmp(name, "space") == 0) return 10;
    if (strcmp(name, "upper") == 0) return 11;
    if (strcmp(name, "xdigit") == 0) return 12;
    return 0;
}
int iswctype(wint_t wc, wctype_t desc) {
    switch (desc) {
    case 1: return iswalnum(wc);
    case 2: return iswalpha(wc);
    case 3: return iswblank(wc);
    case 4: return iswcntrl(wc);
    case 5: return iswdigit(wc);
    case 6: return iswgraph(wc);
    case 7: return iswlower(wc);
    case 8: return iswprint(wc);
    case 9: return iswpunct(wc);
    case 10: return iswspace(wc);
    case 11: return iswupper(wc);
    case 12: return iswxdigit(wc);
    default: return 0;
    }
}

/* ---- C.UTF-8 locale ---- */

static char g_dot[] = ".";
static char g_empty[] = "";
static struct lconv g_lconv = {
    g_dot, g_empty, g_empty, g_empty, g_empty, g_empty, g_empty, g_empty,
    g_empty, g_empty, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX,
    CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX, CHAR_MAX
};

char *setlocale(int category, const char *locale) {
    (void)category;
    if (locale == NULL || locale[0] == '\0' || strcmp(locale, "C") == 0 ||
        strcmp(locale, "POSIX") == 0 || strcmp(locale, "C.UTF-8") == 0 ||
        strcmp(locale, "en_US.UTF-8") == 0) {
        return "C.UTF-8";
    }
    return NULL;
}
struct lconv *localeconv(void) { return &g_lconv; }

/* ---- Time & Clocks ---- */

static char g_tz_utc[] = "UTC";
char *tzname[2] = {g_tz_utc, g_tz_utc};
long timezone = 0;
int daylight = 0;
void tzset(void) {}

static int is_leap(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

static const int kMonthDays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};

/* Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian). */
struct tm *gmtime_r(const time_t *timep, struct tm *result) {
    if (!timep || !result) return NULL;
    int64_t t = *timep;
    int64_t days = t / 86400L;
    int64_t rem = t % 86400L;
    if (rem < 0) { rem += 86400L; days--; }
    result->tm_hour = (int)(rem / 3600L);
    rem %= 3600L;
    result->tm_min = (int)(rem / 60L);
    result->tm_sec = (int)(rem % 60L);

    int64_t wday = (days + 4L) % 7L;
    if (wday < 0) wday += 7L;
    result->tm_wday = (int)wday;

    int64_t z = days + 719468L;
    int64_t era = (z >= 0 ? z : z - 146096L) / 146097L;
    uint64_t doe = (uint64_t)(z - era * 146097L);
    uint64_t yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    int64_t y = (int64_t)yoe + era * 400L;
    uint64_t doy = doe - (365*yoe + yoe/4 - yoe/100);
    uint64_t mp = (5*doy + 2) / 153;
    uint64_t d = doy - (153*mp + 2)/5 + 1;
    uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2);

    result->tm_year = (int)(y - 1900);
    result->tm_mon = (int)(m - 1);
    result->tm_mday = (int)d;
    int yday = (int)d - 1;
    for (int i = 0; i < result->tm_mon; i++) {
        yday += kMonthDays[i] + (i == 1 && is_leap((int)y) ? 1 : 0);
    }
    result->tm_yday = yday;
    result->tm_isdst = 0;
    result->tm_gmtoff = 0;
    result->tm_zone = "UTC";
    return result;
}

static struct tm g_tm_buf;
struct tm *gmtime(const time_t *timep) { return gmtime_r(timep, &g_tm_buf); }
struct tm *localtime_r(const time_t *timep, struct tm *result) { return gmtime_r(timep, result); }
struct tm *localtime(const time_t *timep) { return gmtime_r(timep, &g_tm_buf); }

time_t timegm(struct tm *tm) {
    if (!tm) return -1;
    int64_t y = (int64_t)tm->tm_year + 1900;
    int m = tm->tm_mon + 1;
    int d = tm->tm_mday;
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t mp = (uint64_t)(m > 2 ? m - 3 : m + 9);
    uint64_t doy = (153 * mp + 2) / 5 + (uint64_t)d - 1;
    uint64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    time_t sec = days * 86400L + (int64_t)tm->tm_hour * 3600L + (int64_t)tm->tm_min * 60L + tm->tm_sec;
    (void)gmtime_r(&sec, tm);
    return sec;
}

time_t mktime(struct tm *tm) { return timegm(tm); }
double difftime(time_t t1, time_t t0) { return (double)(t1 - t0); }

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (!tp) { errno = EINVAL; return -1; }
    if (clk_id == CLOCK_MONOTONIC || clk_id == CLOCK_PROCESS_CPUTIME_ID || clk_id == CLOCK_THREAD_CPUTIME_ID) {
        uint64_t ns = parru_l4_monotonic_ns();
        tp->tv_sec = (time_t)(ns / 1000000000UL);
        tp->tv_nsec = (long)(ns % 1000000000UL);
    } else {
        parru_l4_split_timestamp(parru_l4_system_now_ns(), &tp->tv_sec, &tp->tv_nsec);
    }
    return 0;
}

int clock_getres(clockid_t clk_id, struct timespec *res) {
    (void)clk_id;
    if (res) { res->tv_sec = 0; res->tv_nsec = 1000; }
    return 0;
}

int nanosleep(const struct timespec *req, struct timespec *rem) {
    if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L) {
        errno = EINVAL;
        return -1;
    }
    uint64_t ns = (uint64_t)req->tv_sec * 1000000000ULL + (uint64_t)req->tv_nsec;
    parru_l4_sleep_ns(ns);
    if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
    return 0;
}

int gettimeofday(struct timeval *tv, struct timezone *tz) {
    (void)tz;
    if (!tv) { errno = EINVAL; return -1; }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = (suseconds_t)(ts.tv_nsec / 1000L);
    return 0;
}

time_t time(time_t *tloc) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (tloc) *tloc = ts.tv_sec;
    return ts.tv_sec;
}

clock_t clock(void) {
    return (clock_t)(parru_l4_monotonic_ns() / 1000UL);
}

size_t strftime(char *s, size_t max, const char *format, const struct tm *tm) {
    if (!s || max == 0 || !format || !tm) return 0;
    static const char *const kWday[7] = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static const char *const kMon[12] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    size_t pos = 0;
    for (const char *f = format; *f != '\0' && pos + 1 < max; f++) {
        if (*f != '%') { s[pos++] = *f; continue; }
        f++;
        char tmp[64];
        tmp[0] = '\0';
        switch (*f) {
        case '%': strcpy(tmp, "%"); break;
        case 'Y': snprintf(tmp, sizeof(tmp), "%04d", tm->tm_year + 1900); break;
        case 'y': snprintf(tmp, sizeof(tmp), "%02d", (tm->tm_year + 1900) % 100); break;
        case 'm': snprintf(tmp, sizeof(tmp), "%02d", tm->tm_mon + 1); break;
        case 'd': snprintf(tmp, sizeof(tmp), "%02d", tm->tm_mday); break;
        case 'H': snprintf(tmp, sizeof(tmp), "%02d", tm->tm_hour); break;
        case 'M': snprintf(tmp, sizeof(tmp), "%02d", tm->tm_min); break;
        case 'S': snprintf(tmp, sizeof(tmp), "%02d", tm->tm_sec); break;
        case 'j': snprintf(tmp, sizeof(tmp), "%03d", tm->tm_yday + 1); break;
        case 'w': snprintf(tmp, sizeof(tmp), "%d", tm->tm_wday); break;
        case 'a': strcpy(tmp, kWday[(tm->tm_wday >= 0 && tm->tm_wday < 7) ? tm->tm_wday : 0]); break;
        case 'b': strcpy(tmp, kMon[(tm->tm_mon >= 0 && tm->tm_mon < 12) ? tm->tm_mon : 0]); break;
        case 'Z': strcpy(tmp, "UTC"); break;
        case 'z': strcpy(tmp, "+0000"); break;
        case 'F': snprintf(tmp, sizeof(tmp), "%04d-%02d-%02d", tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday); break;
        case 'T': snprintf(tmp, sizeof(tmp), "%02d:%02d:%02d", tm->tm_hour, tm->tm_min, tm->tm_sec); break;
        default: tmp[0] = *f; tmp[1] = '\0'; break;
        }
        size_t len = strlen(tmp);
        if (pos + len >= max) return 0;
        memcpy(s + pos, tmp, len);
        pos += len;
    }
    s[pos] = '\0';
    return pos;
}

/* ---- Environment, atexit, exit, rand, realpath, system, setjmp ---- */

#define MAX_ENV 32
typedef struct { char *key; char *val; } EnvEntry;
static EnvEntry g_env[MAX_ENV];

char *getenv(const char *name) {
    if (!name) return NULL;
    for (int i = 0; i < MAX_ENV; i++) {
        if (g_env[i].key && strcmp(g_env[i].key, name) == 0) {
            return g_env[i].val;
        }
    }
    if (strcmp(name, "LANG") == 0 || strcmp(name, "LC_ALL") == 0) return "C.UTF-8";
    if (strcmp(name, "HOME") == 0) return "/work";
    if (strcmp(name, "TMPDIR") == 0) return "/tmp";
    if (strcmp(name, "PATH") == 0) return "";
    return NULL;
}

int setenv(const char *name, const char *value, int overwrite) {
    if (!name || !name[0] || strchr(name, '=') != NULL || !value) { errno = EINVAL; return -1; }
    for (int i = 0; i < MAX_ENV; i++) {
        if (g_env[i].key && strcmp(g_env[i].key, name) == 0) {
            if (!overwrite) return 0;
            char *nv = strdup(value);
            if (!nv) { errno = ENOMEM; return -1; }
            free(g_env[i].val);
            g_env[i].val = nv;
            return 0;
        }
    }
    for (int i = 0; i < MAX_ENV; i++) {
        if (!g_env[i].key) {
            g_env[i].key = strdup(name);
            g_env[i].val = strdup(value);
            if (!g_env[i].key || !g_env[i].val) { errno = ENOMEM; return -1; }
            return 0;
        }
    }
    errno = ENOMEM;
    return -1;
}

int unsetenv(const char *name) {
    if (!name || !name[0]) { errno = EINVAL; return -1; }
    for (int i = 0; i < MAX_ENV; i++) {
        if (g_env[i].key && strcmp(g_env[i].key, name) == 0) {
            free(g_env[i].key);
            free(g_env[i].val);
            g_env[i].key = NULL;
            g_env[i].val = NULL;
        }
    }
    return 0;
}

int putenv(char *string) {
    if (!string) { errno = EINVAL; return -1; }
    char *eq = strchr(string, '=');
    if (!eq) return unsetenv(string);
    size_t klen = (size_t)(eq - string);
    char *k = strndup(string, klen);
    if (!k) { errno = ENOMEM; return -1; }
    int rc = setenv(k, eq + 1, 1);
    free(k);
    return rc;
}

#define MAX_ATEXIT 32
static void (*g_atexit[MAX_ATEXIT])(void);
static int g_atexit_count = 0;

int atexit(void (*function)(void)) {
    if (!function || g_atexit_count >= MAX_ATEXIT) return -1;
    g_atexit[g_atexit_count++] = function;
    return 0;
}

_Noreturn void abort(void) { __builtin_trap(); }
_Noreturn void _Exit(int status) { (void)status; __builtin_trap(); }
_Noreturn void exit(int status) {
    while (g_atexit_count > 0) {
        g_atexit[--g_atexit_count]();
    }
    _Exit(status);
}

static unsigned long g_rand_state = 1UL;
void srand(unsigned int seed) { g_rand_state = seed; }
int rand(void) {
    g_rand_state = g_rand_state * 6364136223846793005UL + 1442695040888963407UL;
    return (int)((g_rand_state >> 33) & 0x7FFFFFFFUL);
}

int system(const char *command) {
    (void)command;
    errno = EPERM;
    return -1;
}

char *realpath(const char *path, char *resolved_path) {
    char norm[PARRU_FS_PATH_CAP];
    int32_t rc = parru_l4_fs_normalize(path, norm, sizeof(norm));
    if (rc < 0) { errno = -rc; return NULL; }
    char *out = resolved_path ? resolved_path : (char *)malloc(strlen(norm) + 1);
    if (!out) { errno = ENOMEM; return NULL; }
    return strcpy(out, norm);
}

/* setjmp() / longjmp() are implemented in parru_l4_cont_eh.c. */

/* ---- Freestanding C/UTF-8 locale_t & extended wchar helpers for libc++ ---- */
static uint8_t g_c_locale_sentinel = 1;

locale_t newlocale(int category_mask, const char *locale, locale_t base) {
    (void)category_mask;
    (void)locale;
    return base != NULL ? base : (locale_t)&g_c_locale_sentinel;
}

locale_t duplocale(locale_t loc) {
    return loc != NULL ? loc : (locale_t)&g_c_locale_sentinel;
}

void freelocale(locale_t loc) {
    (void)loc;
}

locale_t uselocale(locale_t newloc) {
    (void)newloc;
    return (locale_t)&g_c_locale_sentinel;
}

wchar_t *wcspbrk(const wchar_t *s, const wchar_t *accept) {
    if (!s || !accept) return NULL;
    for (; *s != 0; s++) {
        for (const wchar_t *a = accept; *a != 0; a++) {
            if (*s == *a) return (wchar_t *)s;
        }
    }
    return NULL;
}

size_t wcscspn(const wchar_t *s, const wchar_t *reject) {
    size_t n = 0;
    for (; s && s[n] != 0; n++) {
        for (const wchar_t *r = reject; r && *r != 0; r++) {
            if (s[n] == *r) return n;
        }
    }
    return n;
}

size_t wcsspn(const wchar_t *s, const wchar_t *accept) {
    size_t n = 0;
    for (; s && s[n] != 0; n++) {
        int found = 0;
        for (const wchar_t *a = accept; a && *a != 0; a++) {
            if (s[n] == *a) { found = 1; break; }
        }
        if (!found) break;
    }
    return n;
}

int wctob(wint_t c) {
    return (c <= 0x7FU) ? (int)c : EOF;
}

wint_t btowc(int c) {
    return (c >= 0 && c <= 0x7F) ? (wint_t)c : WEOF;
}

int wcscoll(const wchar_t *s1, const wchar_t *s2) {
    return wcscmp(s1, s2);
}

size_t wcsxfrm(wchar_t *dst, const wchar_t *src, size_t n) {
    size_t len = wcslen(src);
    if (dst != NULL && n > 0) {
        size_t cp = len < (n - 1) ? len : (n - 1);
        wmemcpy(dst, src, cp);
        dst[cp] = 0;
    }
    return len;
}

static size_t wcs_to_ascii_tmp(const wchar_t *w, char *buf, size_t cap) {
    size_t i = 0;
    while (w && w[i] != 0 && i + 1 < cap) {
        wchar_t ch = w[i];
        buf[i] = (ch >= 0 && ch < 128) ? (char)ch : '?';
        i++;
    }
    buf[i] = '\0';
    return i;
}

long wcstol(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base) {
    return (long)wcstoll(nptr, endptr, base);
}

long long wcstoll(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base) {
    char buf[128];
    wcs_to_ascii_tmp(nptr, buf, sizeof(buf));
    char *e = NULL;
    long long v = strtoll(buf, &e, base);
    if (endptr != NULL) {
        *endptr = (wchar_t *)(nptr + (e - buf));
    }
    return v;
}

unsigned long wcstoul(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base) {
    char buf[128];
    wcs_to_ascii_tmp(nptr, buf, sizeof(buf));
    char *e = NULL;
    unsigned long v = strtoul(buf, &e, base);
    if (endptr != NULL) {
        *endptr = (wchar_t *)(nptr + (e - buf));
    }
    return v;
}

unsigned long long wcstoull(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base) {
    char buf[128];
    wcs_to_ascii_tmp(nptr, buf, sizeof(buf));
    char *e = NULL;
    unsigned long long v = strtoull(buf, &e, base);
    if (endptr != NULL) {
        *endptr = (wchar_t *)(nptr + (e - buf));
    }
    return v;
}

double wcstod(const wchar_t *__restrict nptr, wchar_t **__restrict endptr) {
    char buf[128];
    wcs_to_ascii_tmp(nptr, buf, sizeof(buf));
    char *e = NULL;
    double v = strtod(buf, &e);
    if (endptr != NULL) {
        *endptr = (wchar_t *)(nptr + (e - buf));
    }
    return v;
}

float wcstof(const wchar_t *__restrict nptr, wchar_t **__restrict endptr) {
    return (float)wcstod(nptr, endptr);
}

long double wcstold(const wchar_t *__restrict nptr, wchar_t **__restrict endptr) {
    return (long double)wcstod(nptr, endptr);
}

size_t wcsftime(wchar_t *wcs, size_t maxsize, const wchar_t *format, const struct tm *tm) {
    char fmt[128];
    char out[256];
    wcs_to_ascii_tmp(format, fmt, sizeof(fmt));
    size_t n = strftime(out, sizeof(out), fmt, tm);
    if (wcs != NULL && maxsize > 0) {
        size_t cp = n < (maxsize - 1) ? n : (maxsize - 1);
        for (size_t i = 0; i < cp; i++) {
            wcs[i] = (wchar_t)(unsigned char)out[i];
        }
        wcs[cp] = 0;
    }
    return n < maxsize ? n : 0;
}

int vswprintf(wchar_t *s, size_t n, const wchar_t *format, va_list ap) {
    char fmt[256];
    char out[512];
    wcs_to_ascii_tmp(format, fmt, sizeof(fmt));
    int r = vsnprintf(out, sizeof(out), fmt, ap);
    if (r < 0 || s == NULL || n == 0) {
        return -1;
    }
    size_t cp = (size_t)r < (n - 1) ? (size_t)r : (n - 1);
    for (size_t i = 0; i < cp; i++) {
        s[i] = (wchar_t)(unsigned char)out[i];
    }
    s[cp] = 0;
    return (size_t)r < n ? r : -1;
}

int swprintf(wchar_t *s, size_t n, const wchar_t *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vswprintf(s, n, format, ap);
    va_end(ap);
    return r;
}

size_t mbsnrtowcs(wchar_t *dst, const char **src, size_t nms, size_t len, mbstate_t *ps) {
    (void)ps;
    if (!src || !*src) return 0;
    const char *s = *src;
    size_t i = 0;
    size_t out = 0;
    while (i < nms && s[i] != '\0' && (!dst || out < len)) {
        if (dst) dst[out] = (wchar_t)(unsigned char)s[i];
        out++;
        i++;
    }
    if (dst && (i >= nms || s[i] == '\0')) {
        if (out < len) dst[out] = 0;
        *src = (i < nms && s[i] == '\0') ? NULL : s + i;
    } else if (dst) {
        *src = s + i;
    }
    return out;
}

size_t wcsnrtombs(char *dst, const wchar_t **src, size_t nwc, size_t len, mbstate_t *ps) {
    (void)ps;
    if (!src || !*src) return 0;
    const wchar_t *s = *src;
    size_t i = 0;
    size_t out = 0;
    while (i < nwc && s[i] != 0 && (!dst || out < len)) {
        wchar_t wc = s[i];
        if (dst) dst[out] = (wc >= 0 && wc < 128) ? (char)wc : '?';
        out++;
        i++;
    }
    if (dst && (i >= nwc || s[i] == 0)) {
        if (out < len) dst[out] = '\0';
        *src = (i < nwc && s[i] == 0) ? NULL : s + i;
    } else if (dst) {
        *src = s + i;
    }
    return out;
}

#define C_CTRL   (__ISCNTRL)
#define C_SP     (__ISSPACE | __ISCNTRL)
#define C_BLSP   (__ISSPACE | __ISBLANK | __ISCNTRL)
#define C_BLPR   (__ISSPACE | __ISBLANK | __ISPRINT)
#define C_PUNCT  (__ISPUNCT | __ISPRINT)
#define C_DIG    (__ISDIGIT | __ISXDIGIT | __ISPRINT)
#define C_XUP    (__ISUPPER | __ISALPHA | __ISXDIGIT | __ISPRINT)
#define C_UP     (__ISUPPER | __ISALPHA | __ISPRINT)
#define C_XLO    (__ISLOWER | __ISALPHA | __ISXDIGIT | __ISPRINT)
#define C_LO     (__ISLOWER | __ISALPHA | __ISPRINT)

const unsigned short __ctypec[256] = {
    C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL,
    C_CTRL, C_BLSP, C_SP,   C_SP,   C_SP,   C_SP,   C_CTRL, C_CTRL,
    C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL,
    C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL, C_CTRL,
    C_BLPR, C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,
    C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,
    C_DIG,  C_DIG,  C_DIG,  C_DIG,  C_DIG,  C_DIG,  C_DIG,  C_DIG,
    C_DIG,  C_DIG,  C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,
    C_PUNCT,C_XUP,  C_XUP,  C_XUP,  C_XUP,  C_XUP,  C_XUP,  C_UP,
    C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,
    C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,   C_UP,
    C_UP,   C_UP,   C_UP,   C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,
    C_PUNCT,C_XLO,  C_XLO,  C_XLO,  C_XLO,  C_XLO,  C_XLO,  C_LO,
    C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,
    C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,   C_LO,
    C_LO,   C_LO,   C_LO,   C_PUNCT,C_PUNCT,C_PUNCT,C_PUNCT,C_CTRL,
};

wint_t fgetwc(FILE *stream) {
    if (!stream) return WEOF;
    int c0 = fgetc(stream);
    if (c0 == EOF) return WEOF;
    unsigned char b0 = (unsigned char)c0;
    if (b0 < 0x80) return (wint_t)b0;
    char buf[4];
    buf[0] = (char)b0;
    int need = ((b0 & 0xE0) == 0xC0) ? 2 : ((b0 & 0xF0) == 0xE0) ? 3 : ((b0 & 0xF8) == 0xF0) ? 4 : 0;
    if (need == 0) { errno = EILSEQ; return WEOF; }
    for (int i = 1; i < need; i++) {
        int ci = fgetc(stream);
        if (ci == EOF) { errno = EILSEQ; return WEOF; }
        buf[i] = (char)(unsigned char)ci;
    }
    mbstate_t st = {0, 0};
    wchar_t wc = 0;
    size_t r = mbrtowc(&wc, buf, (size_t)need, &st);
    if (r == (size_t)-1 || r == (size_t)-2) return WEOF;
    return (wint_t)wc;
}

wint_t getwc(FILE *stream) { return fgetwc(stream); }
wint_t getwchar(void) { return fgetwc(stdin); }

wint_t ungetwc(wint_t wc, FILE *stream) {
    if (!stream || wc == WEOF) return WEOF;
    if (wc < 0x80) {
        return ungetc((int)wc, stream) == EOF ? WEOF : wc;
    }
    return WEOF;
}

wint_t fputwc(wchar_t wc, FILE *stream) {
    if (!stream) return WEOF;
    char buf[8];
    mbstate_t st = {0, 0};
    size_t n = wcrtomb(buf, wc, &st);
    if (n == (size_t)-1) return WEOF;
    for (size_t i = 0; i < n; i++) {
        if (fputc((unsigned char)buf[i], stream) == EOF) return WEOF;
    }
    return (wint_t)wc;
}

wint_t putwc(wchar_t wc, FILE *stream) { return fputwc(wc, stream); }
wint_t putwchar(wchar_t wc) { return fputwc(wc, stdout); }

wchar_t *fgetws(wchar_t *ws, int n, FILE *stream) {
    if (!ws || n <= 0 || !stream) return NULL;
    int i = 0;
    while (i + 1 < n) {
        wint_t wc = fgetwc(stream);
        if (wc == WEOF) break;
        ws[i++] = (wchar_t)wc;
        if (wc == L'\n') break;
    }
    if (i == 0) return NULL;
    ws[i] = 0;
    return ws;
}

int fputws(const wchar_t *ws, FILE *stream) {
    if (!ws || !stream) return -1;
    while (*ws) {
        if (fputwc(*ws++, stream) == WEOF) return -1;
    }
    return 0;
}
