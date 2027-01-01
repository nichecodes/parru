#include <dlfcn.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>

#define MAX_BUNDLE_SYMS 64
#define SELF_HANDLE ((void *)1)

typedef struct {
    int in_use;
    char bundle[64];
    char symbol[64];
    void *addr;
} BundleSym;

static BundleSym g_syms[MAX_BUNDLE_SYMS];
static const char *g_last_error = NULL;
static char g_err_buf[512];
static const ParruDlopenOps *g_dlopen_ops = NULL;

void parru_l4_set_dlopen_ops(const ParruDlopenOps *ops) {
    g_dlopen_ops = ops;
}

static const char *const kAllowlistedBundles[] = {
    "sqlite355",
    "zlib14",
    "bzip2",
    "xz584",
    "zstd157",
    "expat",
    "openblas",
    "parru-linalg-scalar",
};

int32_t parru_l4_is_bundle_allowlisted(const char *bundle_name) {
    if (bundle_name == NULL || bundle_name[0] == '\0') return 0;
    size_t count = sizeof(kAllowlistedBundles) / sizeof(kAllowlistedBundles[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(bundle_name, kAllowlistedBundles[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int32_t parru_l4_register_bundle_symbol(const char *bundle_name, const char *symbol_name, void *addr) {
    if (!parru_l4_is_bundle_allowlisted(bundle_name) || symbol_name == NULL || addr == NULL) {
        errno = EPERM;
        return PARRU_DISP_EPERM;
    }
    for (int i = 0; i < MAX_BUNDLE_SYMS; i++) {
        if (!g_syms[i].in_use) {
            g_syms[i].in_use = 1;
            strncpy(g_syms[i].bundle, bundle_name, sizeof(g_syms[i].bundle) - 1);
            strncpy(g_syms[i].symbol, symbol_name, sizeof(g_syms[i].symbol) - 1);
            g_syms[i].addr = addr;
            return PARRU_DISP_OK;
        }
    }
    errno = ENOMEM;
    return PARRU_DISP_ENOTSUP;
}

static void *lookup_standalone_self_sym(const char *symbol) {
    if (strcmp(symbol, "strlen") == 0) return (void *)strlen;
    if (strcmp(symbol, "memcmp") == 0) return (void *)memcmp;
    if (strcmp(symbol, "memcpy") == 0) return (void *)memcpy;
    if (strcmp(symbol, "memmove") == 0) return (void *)memmove;
    if (strcmp(symbol, "memset") == 0) return (void *)memset;
    if (strcmp(symbol, "qsort") == 0) return (void *)qsort;
    if (strcmp(symbol, "sin") == 0) return (void *)sin;
    if (strcmp(symbol, "cos") == 0) return (void *)cos;
    if (strcmp(symbol, "sqrt") == 0) return (void *)sqrt;
    if (strcmp(symbol, "fabs") == 0) return (void *)fabs;
    if (strcmp(symbol, "floor") == 0) return (void *)floor;
    if (strcmp(symbol, "ceil") == 0) return (void *)ceil;
    return NULL;
}

void *dlopen(const char *filename, int flags) {
    if (g_dlopen_ops && g_dlopen_ops->dlopen_fn) {
        g_err_buf[0] = '\0';
        int out_errno = 0;
        void *h = g_dlopen_ops->dlopen_fn(filename, flags, g_err_buf, sizeof(g_err_buf), &out_errno);
        if (!h) {
            errno = out_errno != 0 ? out_errno : EPERM;
            g_last_error = g_err_buf[0] != '\0' ? g_err_buf : "dlopen denied in Parru wasm64 sandbox";
            return NULL;
        }
        g_last_error = NULL;
        return h;
    }

    (void)flags;
    if (filename == NULL || filename[0] == '\0') {
        g_last_error = NULL;
        return SELF_HANDLE;
    }
    if (!parru_l4_is_bundle_allowlisted(filename)) {
        g_last_error = "dlopen denied: bundle not in Parru L4 allowlist";
        errno = EPERM;
        return NULL;
    }
    g_last_error = NULL;
    return (void *)(filename);
}

void *dlsym(void *handle, const char *symbol) {
    if (handle == NULL || symbol == NULL) {
        g_last_error = "dlsym: null handle or symbol";
        return NULL;
    }
    if (g_dlopen_ops && g_dlopen_ops->dlsym_fn) {
        g_err_buf[0] = '\0';
        void *sym = g_dlopen_ops->dlsym_fn(handle, symbol, g_err_buf, sizeof(g_err_buf));
        if (!sym) {
            g_last_error = g_err_buf[0] != '\0' ? g_err_buf : "dlsym: symbol not found";
            return NULL;
        }
        g_last_error = NULL;
        return sym;
    }

    if (handle == SELF_HANDLE) {
        void *addr = lookup_standalone_self_sym(symbol);
        if (addr != NULL) {
            g_last_error = NULL;
            return addr;
        }
        g_last_error = "dlsym: symbol not found in standalone self handle";
        return NULL;
    }

    const char *bundle = (const char *)handle;
    for (int i = 0; i < MAX_BUNDLE_SYMS; i++) {
        if (g_syms[i].in_use && strcmp(g_syms[i].bundle, bundle) == 0 && strcmp(g_syms[i].symbol, symbol) == 0) {
            g_last_error = NULL;
            return g_syms[i].addr;
        }
    }
    g_last_error = "dlsym: symbol not found in allowlisted bundle";
    return NULL;
}

int dlclose(void *handle) {
    if (g_dlopen_ops && g_dlopen_ops->dlclose_fn) {
        return g_dlopen_ops->dlclose_fn(handle);
    }
    (void)handle;
    return 0;
}

char *dlerror(void) {
    const char *msg = g_last_error;
    g_last_error = NULL;
    return (char *)msg;
}
