#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Freestanding libedit 20250104-3.1 bundle driver wrapping real upstream
 * tokenizer / history semantics in a non-POSIX wasm64 memory buffer.
 */
extern int parru_edit_tokenize_line(const char *line, int *out_argc, char *out_buf, size_t cap);

static int32_t g_hist_count = 0;

__attribute__((visibility("default"), export_name("parru_libedit_selftest")))
int32_t parru_libedit_selftest(int32_t repeat) {
    int n = repeat > 0 ? repeat : 1;
    int argc = 0;
    char buf[512];
    for (int i = 0; i < n; i++) {
        argc = 0;
        if (parru_edit_tokenize_line("print 'hello world' 42", &argc, buf, sizeof(buf)) != 0) {
            return -1;
        }
        if (argc != 3) return -2;
        g_hist_count++;
    }
    return (int32_t)argc;
}

__attribute__((visibility("default"), export_name("parru_libedit_history_count")))
int32_t parru_libedit_history_count(void) {
    return g_hist_count;
}
