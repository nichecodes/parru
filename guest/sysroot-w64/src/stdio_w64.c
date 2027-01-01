#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>
#include <unistd.h>

struct parru_file {
    int fd;
    int eof;
    int err;
    int has_ungot;
    unsigned char ungot;
    int is_std;
    FILE *next;
};

static struct parru_file g_stdin  = {.fd = 0, .is_std = 1};
static struct parru_file g_stdout = {.fd = 1, .is_std = 1};
static struct parru_file g_stderr = {.fd = 2, .is_std = 1};
static FILE *g_files;

FILE *stdin  = &g_stdin;
FILE *stdout = &g_stdout;
FILE *stderr = &g_stderr;

static int parse_mode(const char *mode) {
    if (mode == NULL || mode[0] == '\0') return -1;
    int plus = strchr(mode, '+') != NULL;
    switch (mode[0]) {
    case 'r': return plus ? O_RDWR : O_RDONLY;
    case 'w': return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
    case 'a': return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
    default: return -1;
    }
}

FILE *fdopen(int fd, const char *mode) {
    int requested = parse_mode(mode);
    if (requested < 0) { errno = EINVAL; return NULL; }
    int status = fcntl(fd, F_GETFL);
    if (status < 0) return NULL;
    if ((status & O_ACCMODE) != O_RDWR && (status & O_ACCMODE) != (requested & O_ACCMODE)) {
        errno = EINVAL;
        return NULL;
    }
    FILE *f = (FILE *)calloc(1, sizeof(FILE));
    if (!f) { errno = ENOMEM; return NULL; }
    if ((requested & O_APPEND) && fcntl(fd, F_SETFL, status | O_APPEND) < 0) {
        free(f);
        return NULL;
    }
    f->fd = fd;
    f->next = g_files;
    g_files = f;
    return f;
}

static void release_file(FILE *stream) {
    FILE **link = &g_files;
    while (*link && *link != stream) link = &(*link)->next;
    if (*link) *link = stream->next;
    free(stream);
}

FILE *fopen(const char *pathname, const char *mode) {
    int flags = parse_mode(mode);
    if (flags < 0) { errno = EINVAL; return NULL; }
    int fd = open(pathname, flags);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, mode);
    if (!f) close(fd);
    return f;
}

FILE *freopen(const char *pathname, const char *mode, FILE *stream) {
    if (pathname == NULL) return stream;
    FILE *nf = fopen(pathname, mode);
    if (!nf) return NULL;
    if (stream) {
        if (stream->fd != nf->fd && dup2(nf->fd, stream->fd) < 0) {
            fclose(nf);
            return NULL;
        }
        if (stream->fd != nf->fd) close(nf->fd);
        stream->eof = 0;
        stream->err = 0;
        stream->has_ungot = 0;
        release_file(nf);
        return stream;
    }
    return nf;
}

FILE *tmpfile(void) {
    static unsigned long s_tmp_seq = 0;
    char path[64];
    snprintf(path, sizeof(path), "/tmp/parru_tmp_%lu", ++s_tmp_seq);
    return fopen(path, "w+");
}

int fclose(FILE *stream) {
    if (!stream) return EOF;
    if (stream->is_std) return 0;
    int rc = close(stream->fd);
    release_file(stream);
    return rc == 0 ? 0 : EOF;
}

int fileno(FILE *stream) {
    if (!stream) { errno = EBADF; return -1; }
    return stream->fd;
}

int feof(FILE *stream) { return stream ? stream->eof : 0; }
int ferror(FILE *stream) { return stream ? stream->err : 0; }
void clearerr(FILE *stream) {
    if (stream) { stream->eof = 0; stream->err = 0; }
}

int setvbuf(FILE *stream, char *buf, int mode, size_t size) {
    (void)stream; (void)buf; (void)mode; (void)size;
    return 0;
}
void setbuf(FILE *stream, char *buf) { (void)stream; (void)buf; }
int fflush(FILE *stream) {
    if (!stream) {
        int failed = 0;
        for (FILE *f = g_files; f; f = f->next) {
            if (fflush(f) == EOF && !failed) failed = errno;
        }
        if (failed) { errno = failed; return EOF; }
        return 0;
    }
    if (fdatasync(stream->fd) < 0) {
        stream->err = 1;
        return EOF;
    }
    return 0;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (!stream || !ptr || size == 0 || nmemb == 0) return 0;
    if (size > SIZE_MAX / nmemb) { stream->err = 1; errno = EOVERFLOW; return 0; }
    size_t want = size * nmemb;
    unsigned char *out = (unsigned char *)ptr;
    size_t got = 0;
    if (stream->has_ungot && want > 0) {
        out[got++] = stream->ungot;
        stream->has_ungot = 0;
    }
    while (got < want) {
        ssize_t n = read(stream->fd, out + got, want - got);
        if (n < 0) {
            stream->err = 1;
            break;
        }
        if (n == 0) {
            stream->eof = 1;
            break;
        }
        got += (size_t)n;
    }
    return got / size;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (!stream || !ptr || size == 0 || nmemb == 0) return 0;
    if (size > SIZE_MAX / nmemb) { stream->err = 1; errno = EOVERFLOW; return 0; }
    size_t total = size * nmemb;
    const unsigned char *src = (const unsigned char *)ptr;
    size_t written = 0;
    while (written < total) {
        ssize_t n = write(stream->fd, src + written, total - written);
        if (n <= 0) {
            stream->err = 1;
            break;
        }
        written += (size_t)n;
    }
    return written / size;
}

int fgetc(FILE *stream) {
    unsigned char c = 0;
    if (fread(&c, 1, 1, stream) != 1) return EOF;
    return (int)c;
}
int getc(FILE *stream) { return fgetc(stream); }
int getchar(void) { return fgetc(stdin); }

int ungetc(int c, FILE *stream) {
    if (c == EOF || !stream) return EOF;
    stream->ungot = (unsigned char)c;
    stream->has_ungot = 1;
    stream->eof = 0;
    return (unsigned char)c;
}

char *fgets(char *s, int size, FILE *stream) {
    if (!s || size <= 0 || !stream) return NULL;
    int i = 0;
    while (i + 1 < size) {
        int c = fgetc(stream);
        if (c == EOF) {
            if (i == 0) return NULL;
            break;
        }
        s[i++] = (char)c;
        if (c == '\n') break;
    }
    s[i] = '\0';
    return s;
}

int fputc(int c, FILE *stream) {
    unsigned char ch = (unsigned char)c;
    return fwrite(&ch, 1, 1, stream) == 1 ? (int)ch : EOF;
}
int putc(int c, FILE *stream) { return fputc(c, stream); }
int putchar(int c) { return fputc(c, stdout); }

int fputs(const char *s, FILE *stream) {
    if (!s || !stream) return EOF;
    size_t len = strlen(s);
    return fwrite(s, 1, len, stream) == len ? (int)len : EOF;
}

int puts(const char *s) {
    if (fputs(s, stdout) == EOF) return EOF;
    return fputc('\n', stdout) == EOF ? EOF : 0;
}

int vfprintf(FILE *stream, const char *format, va_list ap) {
    char stack_buf[1024];
    va_list copy;
    va_copy(copy, ap);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), format, copy);
    va_end(copy);
    if (n < 0) return n;
    if ((size_t)n < sizeof(stack_buf)) {
        return fwrite(stack_buf, 1, (size_t)n, stream) == (size_t)n ? n : -1;
    }
    char *heap = (char *)malloc((size_t)n + 1);
    if (!heap) { errno = ENOMEM; return -1; }
    int result = vsnprintf(heap, (size_t)n + 1, format, ap);
    if (result != n || fwrite(heap, 1, (size_t)n, stream) != (size_t)n) result = -1;
    free(heap);
    return result;
}

int fprintf(FILE *stream, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vfprintf(stream, format, ap);
    va_end(ap);
    return n;
}

int vprintf(const char *format, va_list ap) { return vfprintf(stdout, format, ap); }

int printf(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vfprintf(stdout, format, ap);
    va_end(ap);
    return n;
}

int fseeko(FILE *stream, off_t offset, int whence) {
    if (!stream) { errno = EBADF; return -1; }
    if (whence == SEEK_CUR && stream->has_ungot) {
        if (offset == INT64_MIN) { errno = EOVERFLOW; return -1; }
        offset -= 1;
    }
    off_t r = lseek(stream->fd, offset, whence);
    if (r < 0) return -1;
    stream->has_ungot = 0;
    stream->eof = 0;
    return 0;
}

int fseek(FILE *stream, long offset, int whence) {
    return fseeko(stream, (off_t)offset, whence);
}

off_t ftello(FILE *stream) {
    if (!stream) { errno = EBADF; return -1; }
    off_t pos = lseek(stream->fd, 0, SEEK_CUR);
    if (pos < 0) return -1;
    return stream->has_ungot && pos > 0 ? pos - 1 : pos;
}

long ftell(FILE *stream) { return (long)ftello(stream); }
void rewind(FILE *stream) {
    if (stream) {
        (void)fseeko(stream, 0, SEEK_SET);
        clearerr(stream);
    }
}

int fgetpos(FILE *stream, fpos_t *pos) {
    off_t p = ftello(stream);
    if (p < 0 || !pos) return -1;
    *pos = (fpos_t)p;
    return 0;
}

int fsetpos(FILE *stream, const fpos_t *pos) {
    if (!pos) return -1;
    return fseeko(stream, (off_t)*pos, SEEK_SET);
}

void perror(const char *s) {
    if (s && s[0] != '\0') {
        fprintf(stderr, "%s: %s\n", s, strerror(errno));
    } else {
        fprintf(stderr, "%s\n", strerror(errno));
    }
}

int remove(const char *pathname) {
    int rc = unlink(pathname);
    if (rc < 0 && errno == EISDIR) rc = rmdir(pathname);
    return rc;
}

int vsscanf(const char *str, const char *format, va_list ap) {
    if (!str || !format) return EOF;
    const char *s = str;
    const char *f = format;
    int assigned = 0;
    while (*f != '\0') {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*s)) s++;
            while (isspace((unsigned char)*f)) f++;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            s++; f++;
            continue;
        }
        f++;
        if (*f == '%') {
            if (*s != '%') break;
            s++; f++;
            continue;
        }
        int suppress = 0;
        if (*f == '*') { suppress = 1; f++; }
        int len_mod = 0;
        if (*f == 'l') { f++; len_mod = 1; if (*f == 'l') { f++; len_mod = 2; } }
        char spec = *f++;
        if (spec == 'd' || spec == 'i') {
            while (isspace((unsigned char)*s)) s++;
            char *ep = NULL;
            long long v = strtoll(s, &ep, spec == 'i' ? 0 : 10);
            if (ep == s) break;
            s = ep;
            if (!suppress) {
                if (len_mod >= 1) *va_arg(ap, long long *) = v;
                else *va_arg(ap, int *) = (int)v;
                assigned++;
            }
        } else if (spec == 'u' || spec == 'x' || spec == 'X') {
            while (isspace((unsigned char)*s)) s++;
            char *ep = NULL;
            unsigned long long v = strtoull(s, &ep, spec == 'u' ? 10 : 16);
            if (ep == s) break;
            s = ep;
            if (!suppress) {
                if (len_mod >= 1) *va_arg(ap, unsigned long long *) = v;
                else *va_arg(ap, unsigned int *) = (unsigned int)v;
                assigned++;
            }
        } else if (spec == 'f' || spec == 'g' || spec == 'e') {
            while (isspace((unsigned char)*s)) s++;
            char *ep = NULL;
            double v = strtod(s, &ep);
            if (ep == s) break;
            s = ep;
            if (!suppress) {
                if (len_mod >= 1) *va_arg(ap, double *) = v;
                else *va_arg(ap, float *) = (float)v;
                assigned++;
            }
        } else if (spec == 's') {
            while (isspace((unsigned char)*s)) s++;
            if (*s == '\0') break;
            char *out = suppress ? NULL : va_arg(ap, char *);
            while (*s != '\0' && !isspace((unsigned char)*s)) {
                if (out) *out++ = *s;
                s++;
            }
            if (out) { *out = '\0'; assigned++; }
        } else {
            break;
        }
    }
    return assigned;
}

int sscanf(const char *str, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vsscanf(str, format, ap);
    va_end(ap);
    return n;
}

int fscanf(FILE *stream, const char *format, ...) {
    char buf[1024];
    if (!fgets(buf, (int)sizeof(buf), stream)) return EOF;
    va_list ap;
    va_start(ap, format);
    int n = vsscanf(buf, format, ap);
    va_end(ap);
    return n;
}

int vasprintf(char **strp, const char *format, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    int needed = vsnprintf(NULL, 0, format, ap2);
    va_end(ap2);
    if (needed < 0) {
        if (strp) *strp = NULL;
        return -1;
    }
    char *buf = (char *)malloc((size_t)needed + 1UL);
    if (!buf) {
        if (strp) *strp = NULL;
        return -1;
    }
    int written = vsnprintf(buf, (size_t)needed + 1UL, format, ap);
    if (written < 0) {
        free(buf);
        if (strp) *strp = NULL;
        return -1;
    }
    if (strp) *strp = buf;
    return written;
}

int asprintf(char **strp, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vasprintf(strp, format, ap);
    va_end(ap);
    return n;
}
