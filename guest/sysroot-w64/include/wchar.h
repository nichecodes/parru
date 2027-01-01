#ifndef PARRU_W64_WCHAR_H
#define PARRU_W64_WCHAR_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

typedef uint32_t wint_t;
typedef struct {
    uint32_t code;
    uint32_t remaining;
} mbstate_t;

#ifndef WEOF
#define WEOF ((wint_t)0xFFFFFFFFU)
#endif
#define WCHAR_MIN (-2147483647 - 1)
#define WCHAR_MAX 2147483647

#ifdef __cplusplus
extern "C" {
#endif

size_t wcslen(const wchar_t *s);
wchar_t *wcscpy(wchar_t *dst, const wchar_t *src);
wchar_t *wcsncpy(wchar_t *dst, const wchar_t *src, size_t n);
int wcscmp(const wchar_t *a, const wchar_t *b);
int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n);
wchar_t *wcschr(const wchar_t *s, wchar_t c);
wchar_t *wcsrchr(const wchar_t *s, wchar_t c);
wchar_t *wcsstr(const wchar_t *haystack, const wchar_t *needle);
wchar_t *wcspbrk(const wchar_t *s, const wchar_t *accept);
size_t wcscspn(const wchar_t *s, const wchar_t *reject);
size_t wcsspn(const wchar_t *s, const wchar_t *accept);
wchar_t *wmemcpy(wchar_t *dst, const wchar_t *src, size_t n);
wchar_t *wmemmove(wchar_t *dst, const wchar_t *src, size_t n);
wchar_t *wmemset(wchar_t *dst, wchar_t c, size_t n);
int wmemcmp(const wchar_t *a, const wchar_t *b, size_t n);
wchar_t *wmemchr(const wchar_t *s, wchar_t c, size_t n);
wchar_t *wcsdup(const wchar_t *s);
size_t wcscat_s_unused(void);
wchar_t *wcscat(wchar_t *dst, const wchar_t *src);
wchar_t *wcsncat(wchar_t *dst, const wchar_t *src, size_t n);

int mbsinit(const mbstate_t *ps);
size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps);
size_t wcrtomb(char *s, wchar_t wc, mbstate_t *ps);
size_t mbrlen(const char *s, size_t n, mbstate_t *ps);
size_t mbsrtowcs(wchar_t *dst, const char **src, size_t len, mbstate_t *ps);
size_t wcsrtombs(char *dst, const wchar_t **src, size_t len, mbstate_t *ps);
size_t mbsnrtowcs(wchar_t *dst, const char **src, size_t nms, size_t len, mbstate_t *ps);
size_t wcsnrtombs(char *dst, const wchar_t **src, size_t nwc, size_t len, mbstate_t *ps);
int wcwidth(wchar_t wc);
int wctob(wint_t c);
wint_t btowc(int c);
int wcscoll(const wchar_t *s1, const wchar_t *s2);
size_t wcsxfrm(wchar_t *dst, const wchar_t *src, size_t n);
size_t wcsftime(wchar_t *wcs, size_t maxsize, const wchar_t *format, const struct tm *tm);
wchar_t *wcstok(wchar_t *__restrict s, const wchar_t *__restrict delim, wchar_t **__restrict ptr);
long wcstol(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base);
long long wcstoll(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base);
unsigned long wcstoul(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base);
unsigned long long wcstoull(const wchar_t *__restrict nptr, wchar_t **__restrict endptr, int base);
float wcstof(const wchar_t *__restrict nptr, wchar_t **__restrict endptr);
double wcstod(const wchar_t *__restrict nptr, wchar_t **__restrict endptr);
long double wcstold(const wchar_t *__restrict nptr, wchar_t **__restrict endptr);
int swprintf(wchar_t *s, size_t n, const wchar_t *format, ...);
int vswprintf(wchar_t *s, size_t n, const wchar_t *format, va_list ap);
wint_t fgetwc(FILE *stream);
wint_t getwc(FILE *stream);
wint_t getwchar(void);
wint_t ungetwc(wint_t wc, FILE *stream);
wint_t fputwc(wchar_t wc, FILE *stream);
wint_t putwc(wchar_t wc, FILE *stream);
wint_t putwchar(wchar_t wc);
wchar_t *fgetws(wchar_t *ws, int n, FILE *stream);
int fputws(const wchar_t *ws, FILE *stream);

#ifdef __cplusplus
}
#endif

#endif
