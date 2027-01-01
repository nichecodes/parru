#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* With bulk memory, Clang lowers these builtins to range-checked memory.copy
 * and memory.fill even in freestanding mode. Without it they can call back
 * into these same libc functions. */
#ifndef __wasm_bulk_memory__
#error "The Wasm64 sysroot requires -mbulk-memory"
#endif

#undef memcpy
void *memcpy(void *dst, const void *src, size_t n) {
    return __builtin_memcpy(dst, src, n);
}

#undef memmove
void *memmove(void *dst, const void *src, size_t n) {
    return __builtin_memmove(dst, src, n);
}

#undef memset
void *memset(void *dst, int c, size_t n) {
    return __builtin_memset(dst, c, n);
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == target) {
            return (void *)(p + i);
        }
    }
    return NULL;
}

void *memrchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    for (size_t i = n; i > 0; i--) {
        if (p[i - 1] == target) {
            return (void *)(p + i - 1);
        }
    }
    return NULL;
}

void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    if (needlelen == 0) {
        return (void *)haystack;
    }
    if (needlelen > haystacklen) {
        return NULL;
    }
    const unsigned char *h = (const unsigned char *)haystack;
    const unsigned char *nd = (const unsigned char *)needle;
    size_t limit = haystacklen - needlelen;
    for (size_t i = 0; i <= limit; i++) {
        if (h[i] == nd[0] && memcmp(h + i, nd, needlelen) == 0) {
            return (void *)(h + i);
        }
    }
    return NULL;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t n = 0;
    while (n < maxlen && s[n] != '\0') {
        n++;
    }
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

int strcoll(const char *a, const char *b) {
    return strcmp(a, b);
}

size_t strxfrm(char *dst, const char *src, size_t n) {
    size_t len = strlen(src);
    if (n > 0) {
        size_t copy = len < n ? len : n - 1;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return len;
}

char *strcpy(char *dst, const char *src) {
    char *out = dst;
    while ((*dst++ = *src++) != '\0') {
    }
    return out;
}

char *strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0;
    while (i < n && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    while (i < n) {
        dst[i] = '\0';
        i++;
    }
    return dst;
}

char *stpcpy(char *dst, const char *src) {
    while ((*dst = *src) != '\0') {
        dst++;
        src++;
    }
    return dst;
}

char *strcat(char *dst, const char *src) {
    char *d = dst + strlen(dst);
    while ((*d++ = *src++) != '\0') {
    }
    return dst;
}

char *strncat(char *dst, const char *src, size_t n) {
    char *d = dst + strlen(dst);
    size_t i = 0;
    while (i < n && src[i] != '\0') {
        d[i] = src[i];
        i++;
    }
    d[i] = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char ch = (char)c;
    while (*s) {
        if (*s == ch) {
            return (char *)s;
        }
        s++;
    }
    return ch == '\0' ? (char *)s : NULL;
}

char *strrchr(const char *s, int c) {
    char ch = (char)c;
    const char *last = NULL;
    for (;;) {
        if (*s == ch) {
            last = s;
        }
        if (*s == '\0') {
            break;
        }
        s++;
    }
    return (char *)last;
}

char *strstr(const char *haystack, const char *needle) {
    if (*needle == '\0') {
        return (char *)haystack;
    }
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; h++) {
        if (*h == *needle && strncmp(h, needle, nlen) == 0) {
            return (char *)h;
        }
    }
    return NULL;
}

char *strpbrk(const char *s, const char *accept) {
    for (; *s != '\0'; s++) {
        if (strchr(accept, *s) != NULL) {
            return (char *)s;
        }
    }
    return NULL;
}

size_t strcspn(const char *s, const char *reject) {
    size_t i = 0;
    while (s[i] != '\0') {
        if (strchr(reject, s[i]) != NULL) {
            break;
        }
        i++;
    }
    return i;
}

size_t strspn(const char *s, const char *accept) {
    size_t i = 0;
    while (s[i] != '\0') {
        if (strchr(accept, s[i]) == NULL) {
            break;
        }
        i++;
    }
    return i;
}

char *strtok_r(char *str, const char *delim, char **saveptr) {
    if (str == NULL) {
        str = *saveptr;
    }
    if (str == NULL) {
        return NULL;
    }
    str += strspn(str, delim);
    if (*str == '\0') {
        *saveptr = str;
        return NULL;
    }
    char *end = str + strcspn(str, delim);
    if (*end != '\0') {
        *end = '\0';
        *saveptr = end + 1;
    } else {
        *saveptr = end;
    }
    return str;
}

static char *g_strtok_save = NULL;
char *strtok(char *str, const char *delim) {
    return strtok_r(str, delim, &g_strtok_save);
}

char *strdup(const char *s) {
    size_t len = strlen(s) + 1;
    char *copy = (char *)malloc(len);
    if (copy != NULL) {
        memcpy(copy, s, len);
    }
    return copy;
}

char *strndup(const char *s, size_t n) {
    size_t len = strnlen(s, n);
    char *copy = (char *)malloc(len + 1);
    if (copy != NULL) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

int strcasecmp(const char *s1, const char *s2) {
    while (*s1 && *s2) {
        int d = tolower((unsigned char)*s1) - tolower((unsigned char)*s2);
        if (d != 0) return d;
        s1++;
        s2++;
    }
    return tolower((unsigned char)*s1) - tolower((unsigned char)*s2);
}

int strncasecmp(const char *s1, const char *s2, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int c1 = tolower((unsigned char)s1[i]);
        int c2 = tolower((unsigned char)s2[i]);
        if (c1 != c2 || s1[i] == '\0') return c1 - c2;
    }
    return 0;
}

int ffs(int i) {
    if (i == 0) return 0;
    return __builtin_ctz((unsigned int)i) + 1;
}

char *strerror(int errnum) {
    switch (errnum) {
    case 0: return "ok";
    case EPERM: return "operation not permitted";
    case ENOENT: return "no such stream or directory";
    case EINTR: return "interrupted";
    case EIO: return "i/o error";
    case EBADF: return "bad descriptor";
    case EAGAIN: return "resource temporarily unavailable";
    case ENOMEM: return "out of memory";
    case EACCES: return "permission denied";
    case EEXIST: return "already exists";
    case ENOTDIR: return "not a directory";
    case EISDIR: return "is a directory";
    case EINVAL: return "invalid argument";
    case EMFILE: return "too many open streams";
    case ENOTTY: return "not a tty";
    case ENOSPC: return "no space left";
    case ESPIPE: return "illegal seek";
    case EROFS: return "read-only channel";
    case EPIPE: return "broken pipe";
    case EDOM: return "math domain error";
    case ERANGE: return "result out of range";
    case ENOSYS: return "not implemented in non-POSIX guest";
    case ENOTEMPTY: return "directory not empty";
    case EILSEQ: return "illegal byte sequence";
    case ENOTCAPABLE: return "capability denied";
    case ENOTSUP: return "operation not supported";
    default: return "guest error";
    }
}

int strerror_r(int errnum, char *buf, size_t buflen) {
    if (buf == NULL || buflen == 0) return EINVAL;
    const char *msg = strerror(errnum);
    size_t len = strlen(msg);
    if (len >= buflen) {
        memcpy(buf, msg, buflen - 1);
        buf[buflen - 1] = '\0';
        return ERANGE;
    }
    memcpy(buf, msg, len + 1);
    return 0;
}
