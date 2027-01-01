#include "Python.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <wctype.h>

/* Freestanding Parru stubs for optional disabled CPython 3.15.3 subsystems
 * (Tier-2 JIT executor, faulthandler, Linux perf trampoline, remote debugger,
 * bzip2 -DBZ_NO_STDIO hook, single-threaded zstd POOL_* stubs, and wcstok/wcstol/environ/pause).
 */

int _PyDumpExecutors(FILE *out) { (void)out; return 0; }
void _PyExecutor_Free(void *exec) { (void)exec; }

PyStatus _PyFaulthandler_Init(int enable) { (void)enable; return PyStatus_Ok(); }
void _PyFaulthandler_Fini(void) {}

int _PyPerfTrampoline_Init(int activate) { (void)activate; return 0; }
int _PyPerfTrampoline_Fini(void) { return 0; }

int _PySysRemoteDebug_SendExec(int pid, int tid, const char *path) {
    (void)pid; (void)tid; (void)path;
    PyErr_SetString(PyExc_PermissionError, "D14: remote debugging disabled in Parru wasm64 sandbox");
    return -1;
}

void bz_internal_error(int errcode) {
    (void)errcode;
    __builtin_trap();
}

/* Single-threaded zstd POOL_* fallback (ZSTD_MULTITHREAD is undefined). */
void *POOL_create(size_t numThreads, size_t queueSize) {
    (void)numThreads; (void)queueSize;
    return NULL;
}
void POOL_add(void *ctx, void (*function)(void *), void *opaque) {
    (void)ctx;
    if (function) function(opaque);
}
void POOL_free(void *ctx) { (void)ctx; }

PyStatus _PyConfig_InitPathConfig(PyConfig *config, int compute_path_config) {
    (void)compute_path_config;
    PyStatus st = PyStatus_Ok();
    if (!config->program_name) {
        st = PyConfig_SetString(config, &config->program_name, L"python3.15");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->executable) {
        st = PyConfig_SetString(config, &config->executable, L"/lib/python3.15");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->home) {
        st = PyConfig_SetString(config, &config->home, L"/lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->prefix) {
        st = PyConfig_SetString(config, &config->prefix, L"/lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->exec_prefix) {
        st = PyConfig_SetString(config, &config->exec_prefix, L"/lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->base_prefix) {
        st = PyConfig_SetString(config, &config->base_prefix, L"/lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->base_exec_prefix) {
        st = PyConfig_SetString(config, &config->base_exec_prefix, L"/lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->platlibdir) {
        st = PyConfig_SetString(config, &config->platlibdir, L"lib");
        if (PyStatus_Exception(st)) return st;
    }
    if (!config->module_search_paths_set) {
        st = PyWideStringList_Append(&config->module_search_paths, L"/lib/python315.zip");
        if (PyStatus_Exception(st)) return st;
        st = PyWideStringList_Append(&config->module_search_paths, L"/lib/site-packages");
        if (PyStatus_Exception(st)) return st;
        st = PyWideStringList_Append(&config->module_search_paths, L"/work");
        if (PyStatus_Exception(st)) return st;
        config->module_search_paths_set = 1;
    }
    return PyStatus_Ok();
}

PyObject *_Py_Get_Getpath_CodeObject(void) {
    PyErr_SetString(PyExc_RuntimeError, "parru freestanding path config is built-in");
    return NULL;
}

static char *g_empty_env[1] = { NULL };
char **environ = g_empty_env;

int pause(void) {
    errno = EINTR;
    return -1;
}

wchar_t *wcstok(wchar_t *restrict s, const wchar_t *restrict delim, wchar_t **restrict ptr) {
    wchar_t *tok = s ? s : (ptr ? *ptr : NULL);
    if (!tok) return NULL;
    while (*tok && wcschr(delim, *tok) != NULL) {
        tok++;
    }
    if (*tok == L'\0') {
        if (ptr) *ptr = NULL;
        return NULL;
    }
    wchar_t *end = tok;
    while (*end && wcschr(delim, *end) == NULL) {
        end++;
    }
    if (*end != L'\0') {
        *end = L'\0';
        if (ptr) *ptr = end + 1;
    } else {
        if (ptr) *ptr = NULL;
    }
    return tok;
}

__attribute__((weak))
int __cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
    (void)fn;
    (void)arg;
    (void)dso;
    return 0;
}
