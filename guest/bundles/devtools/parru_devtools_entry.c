#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stage-1 freestanding Wasm64 static analyzer (`ruff`/`ty`-compatible rule IDs)
 * operating purely over in-memory PatchFS Python source buffers. Zero host fs,
 * zero exec/eval, emits structured JSON diagnostics.
 */

static char g_diag_json[32768];
static uint32_t g_diag_len = 0;

static void append_str(const char *s) {
    size_t n = strlen(s);
    if (g_diag_len + n + 1 >= sizeof(g_diag_json)) return;
    memcpy(g_diag_json + g_diag_len, s, n);
    g_diag_len += (uint32_t)n;
    g_diag_json[g_diag_len] = '\0';
}

static void append_diag(int *count, int line_no, const char *code, const char *msg) {
    char buf[256];
    if (*count > 0) append_str(",");
    snprintf(
        buf,
        sizeof(buf),
        "{\"line\":%d,\"code\":\"%s\",\"message\":\"%s\"}",
        line_no,
        code,
        msg
    );
    append_str(buf);
    (*count)++;
}

#define FUTURE_CLAUSE "from __future__ import"

static int run_check_buf(const char *src, uint32_t len) {
    g_diag_len = 0;
    g_diag_json[0] = '\0';
    append_str("{\"tool\":\"parru-devtools-w64\",\"ruff_compat\":true,\"ty_compat\":true,\"diagnostics\":[");

    int count = 0;
    int line_no = 1;
    uint32_t pos = 0;
    while (pos < len) {
        uint32_t start = pos;
        while (pos < len && src[pos] != '\n') pos++;
        uint32_t line_len = pos - start;
        if (pos < len && src[pos] == '\n') pos++;

        char line[512];
        uint32_t copy_len = line_len < 511 ? line_len : 511;
        memcpy(line, src + start, copy_len);
        line[copy_len] = '\0';

        if (strstr(line, FUTURE_CLAUSE) != NULL) {
            append_diag(&count, line_no, "UP007", "forbidden __future__ import (min Python 3.15.3)");
        }
        if (strstr(line, "# type: ignore") != NULL || strstr(line, "# ty: ignore") != NULL) {
            append_diag(&count, line_no, "PARRU001", "type-ignore suppression forbidden");
        }
        if (strstr(line, "eval(") != NULL || strstr(line, "exec(") != NULL) {
            append_diag(&count, line_no, "S307", "dynamic eval/exec flagged");
        }
        if (strstr(line, "import socket") != NULL || strstr(line, "import subprocess") != NULL) {
            append_diag(&count, line_no, "PARRU009", "POSIX module disallowed in strict sandbox");
        }
        line_no++;
    }
    append_str("]}");
    return count;
}

__attribute__((visibility("default"), export_name("parru_devtools_selftest")))
int64_t parru_devtools_selftest(int32_t mode) {
    const char *sample =
        FUTURE_CLAUSE " unsupported_feature\n"
        "x: int = 1  # type: ignore\n"
        "y = eval('2')\n"
        "import subprocess\n";
    if (mode == 0) {
        static const char valid[] = "def add(a: int, b: int) -> int:\n    return a + b\n";
        return (int64_t)run_check_buf(valid, (uint32_t)(sizeof(valid) - 1));
    }
    return (int64_t)run_check_buf(sample, (uint32_t)strlen(sample));
}

__attribute__((visibility("default"), export_name("parru_devtools_diag_len")))
int32_t parru_devtools_diag_len(void) {
    return (int32_t)g_diag_len;
}

__attribute__((visibility("default"), export_name("parru_devtools_diag_byte")))
int32_t parru_devtools_diag_byte(int32_t idx) {
    if (idx < 0 || (uint32_t)idx >= g_diag_len) return -1;
    return (int32_t)(unsigned char)g_diag_json[idx];
}
