#define PY_SSIZE_T_CLEAN
/* CPython 3.15 defines this marker itself in unicodeobject.h. */
#include "pyconfig.h"
#undef Py_USING_UNICODE
#include "Python.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <parru_l4.h>
#include "parru_cm64.h"

extern int parru_python_interrupt_checkpoint(void);
extern void parru_sqlite_vfs_stats(uint64_t *reads, uint64_t *writes, uint64_t *syncs);
extern int64_t parru_py_child_spawn(const char *argv_json, const char *cwd, const char *env_json, const char *sys_path_json);
extern int64_t parru_py_child_stdin_write(int64_t handle, const void *data, uint64_t len);
extern int32_t parru_py_child_stdin_close(int64_t handle);
extern int32_t parru_py_child_poll(int64_t handle);
extern int32_t parru_py_child_cancel(int64_t handle, int32_t signal);
extern int32_t parru_py_child_wait(int64_t handle, int32_t *out_exit_code, void **out_stdout, uint64_t *out_stdout_len, void **out_stderr, uint64_t *out_stderr_len);
extern void parru_py_child_free_buf(void *ptr);

static PyObject *py_policy_check(PyObject *self, PyObject *args) {
    (void)self;
    const char *sym = NULL;
    if (!PyArg_ParseTuple(args, "s", &sym)) {
        return NULL;
    }
    return PyLong_FromLong((long)parru_l4_policy_check(sym));
}

static PyObject *py_monotonic_ns(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong((unsigned long long)parru_l4_monotonic_ns());
}

static PyObject *py_random_u64(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong((unsigned long long)parru_l4_random_u64());
}

static PyObject *py_heap_stats(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    ParruHeapStats st;
    parru_heap_stats(&st);
    return Py_BuildValue(
        "{s:K,s:K,s:K,s:K}",
        "allocated_bytes", (unsigned long long)st.allocated_bytes,
        "capacity_bytes", (unsigned long long)st.capacity_bytes,
        "peak_bytes", (unsigned long long)st.peak_bytes,
        "live_allocations", (unsigned long long)st.live_allocations
    );
}

static PyObject *py_dlopen_check(PyObject *self, PyObject *args) {
    (void)self;
    const char *name = NULL;
    if (!PyArg_ParseTuple(args, "s", &name)) {
        return NULL;
    }
    void *h = dlopen(name, RTLD_LAZY);
    if (h == NULL) {
        PyErr_SetString(PyExc_PermissionError, dlerror() ? dlerror() : "dlopen denied");
        return NULL;
    }
    dlclose(h);
    Py_RETURN_TRUE;
}

static PyObject *py_sqlite_vfs_stats(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    uint64_t r = 0, w = 0, s = 0;
    parru_sqlite_vfs_stats(&r, &w, &s);
    return Py_BuildValue(
        "{s:K,s:K,s:K}",
        "reads", (unsigned long long)r,
        "writes", (unsigned long long)w,
        "syncs", (unsigned long long)s
    );
}

static PyObject *py_libm_provider(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyUnicode_FromString("openlibm-0.8.8");
}

static PyObject *py_child_spawn(PyObject *self, PyObject *args) {
    (void)self;
    const char *argv_json = NULL;
    const char *cwd = NULL;
    const char *env_json = NULL;
    const char *sys_path_json = NULL;
    if (!PyArg_ParseTuple(args, "ssss", &argv_json, &cwd, &env_json, &sys_path_json)) {
        return NULL;
    }
    int64_t h = parru_py_child_spawn(argv_json, cwd, env_json, sys_path_json);
    if (h < 0) {
        PyErr_SetString(PyExc_PermissionError, "D1: sandbox child_spawn denied");
        return NULL;
    }
    return PyLong_FromLongLong((long long)h);
}

static PyObject *py_child_stdin_write(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    Py_buffer view;
    if (!PyArg_ParseTuple(args, "Ly*", &handle, &view)) {
        return NULL;
    }
    int64_t n = parru_py_child_stdin_write((int64_t)handle, view.buf, (uint64_t)view.len);
    PyBuffer_Release(&view);
    if (n < 0) {
        errno = (int)(-n);
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
    return PyLong_FromLongLong((long long)n);
}

static PyObject *py_child_stdin_close(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    if (!PyArg_ParseTuple(args, "L", &handle)) {
        return NULL;
    }
    int32_t rc = parru_py_child_stdin_close((int64_t)handle);
    if (rc < 0) {
        errno = -rc;
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *py_child_poll(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    if (!PyArg_ParseTuple(args, "L", &handle)) {
        return NULL;
    }
    int32_t rc = parru_py_child_poll((int64_t)handle);
    if (rc < 0) {
        errno = -rc;
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
    return PyLong_FromLong((long)rc);
}

static PyObject *py_child_cancel(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    int signal = 0;
    if (!PyArg_ParseTuple(args, "Li", &handle, &signal)) return NULL;
    int32_t rc = parru_py_child_cancel((int64_t)handle, signal);
    if (rc < 0) {
        errno = -rc;
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    Py_RETURN_NONE;
}

static PyObject *py_child_wait(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    if (!PyArg_ParseTuple(args, "L", &handle)) {
        return NULL;
    }
    int32_t exit_code = 0;
    void *out_ptr = NULL;
    uint64_t out_len = 0;
    void *err_ptr = NULL;
    uint64_t err_len = 0;
    int32_t status = parru_py_child_wait(
        (int64_t)handle, &exit_code, &out_ptr, &out_len, &err_ptr, &err_len
    );
    PyObject *out_b = out_ptr && out_len > 0
        ? PyBytes_FromStringAndSize((const char *)out_ptr, (Py_ssize_t)out_len)
        : PyBytes_FromStringAndSize("", 0);
    PyObject *err_b = err_ptr && err_len > 0
        ? PyBytes_FromStringAndSize((const char *)err_ptr, (Py_ssize_t)err_len)
        : PyBytes_FromStringAndSize("", 0);
    if (out_ptr) parru_py_child_free_buf(out_ptr);
    if (err_ptr) parru_py_child_free_buf(err_ptr);
    if (!out_b || !err_b) {
        Py_XDECREF(out_b);
        Py_XDECREF(err_b);
        return NULL;
    }
    if (status < 0) {
        Py_DECREF(out_b);
        Py_DECREF(err_b);
        errno = -status;
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
    PyObject *tup = Py_BuildValue("(iOO)", (int)exit_code, out_b, err_b);
    Py_DECREF(out_b);
    Py_DECREF(err_b);
    return tup;
}

#if defined(PARRU_SCIENTIFIC_GUEST) || defined(PARRU_DYN_GUEST)
#ifdef PARRU_DYN_GUEST
typedef struct {
    char *name;
    PyObject *(*initfunc)(void);
} ParruDynExtEntry;

#define PARRU_MAX_DYN_EXTS 1024
typedef struct {
    size_t count;
    ParruDynExtEntry entries[PARRU_MAX_DYN_EXTS];
} ParruExtRegistry;

/* One guest thread owns the registry. Publish all init slots together, after
 * allocation, validation and hot-reload replacement have all succeeded. */
static ParruExtRegistry g_ext_registries[2];
static ParruExtRegistry *g_extensions = &g_ext_registries[0];

static int32_t register_extension(ParruExtRegistry *registry,
                                  uint64_t name_ptr, uint64_t name_len, uint64_t fn_ptr) {
    if (name_ptr == 0 || name_len == 0 || fn_ptr == 0) {
        return -22; /* EINVAL */
    }
    const char *src = (const char *)(uintptr_t)name_ptr;
    if (memchr(src, 0, (size_t)name_len)) return -22;
    for (size_t i = 0; i < registry->count; i++) {
        if (strlen(registry->entries[i].name) == (size_t)name_len &&
            memcmp(registry->entries[i].name, src, (size_t)name_len) == 0) {
            registry->entries[i].initfunc = (PyObject *(*)(void))(uintptr_t)fn_ptr;
            return 0; /* updated for hot-reload */
        }
    }
    if (registry->count >= PARRU_MAX_DYN_EXTS) {
        return -12; /* ENOMEM */
    }
    char *copy = (char *)malloc((size_t)name_len + 1);
    if (!copy) {
        return -12;
    }
    memcpy(copy, src, (size_t)name_len);
    copy[name_len] = '\0';
    registry->entries[registry->count].name = copy;
    registry->entries[registry->count].initfunc = (PyObject *(*)(void))(uintptr_t)fn_ptr;
    registry->count++;
    return 0;
}

__attribute__((visibility("default"), export_name("parru_register_dyn_ext")))
int32_t parru_register_dyn_ext(uint64_t name_ptr, uint64_t name_len, uint64_t fn_ptr) {
    return register_extension(g_extensions, name_ptr, name_len, fn_ptr);
}

/* Packed little-endian (name length u64, table slot u64, name bytes) records.
 * No initializers or other guest Python callbacks run during publication. */
__attribute__((visibility("default"), export_name("parru_register_dyn_ext_batch")))
int32_t parru_register_dyn_ext_batch(uint64_t ptr, uint64_t len) {
    if (!ptr || !len) return -22;
    ParruExtRegistry *next = &g_ext_registries[g_extensions == &g_ext_registries[0]];
    *next = *g_extensions;
    int32_t status = 0;
    const uint8_t *src = (const uint8_t *)(uintptr_t)ptr;
    while (len) {
        uint64_t name_len, slot;
        if (len < 16) { status = -22; break; }
        memcpy(&name_len, src, 8);
        memcpy(&slot, src + 8, 8);
        if (name_len > len - 16) { status = -22; break; }
        status = register_extension(next, (uint64_t)(uintptr_t)(src + 16), name_len, slot);
        if (status) break;
        src += 16 + name_len;
        len -= 16 + name_len;
    }
    if (status) {
        for (size_t i = g_extensions->count; i < next->count; ++i) {
            free(next->entries[i].name);
        }
        return status;
    }
    g_extensions = next;
    return 0;
}

static PyObject *(*find_sci_ext_fn(const char *fullname))(void) {
    if (!fullname) return NULL;
    for (size_t i = 0; i < g_extensions->count; i++) {
        if (strcmp(g_extensions->entries[i].name, fullname) == 0) {
            return g_extensions->entries[i].initfunc;
        }
    }
    return NULL;
}

static PyObject *py_sci_ext_names(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    PyObject *lst = PyList_New(0);
    if (!lst) return NULL;
    for (size_t i = 0; i < g_extensions->count; i++) {
        PyObject *s = PyUnicode_FromString(g_extensions->entries[i].name);
        if (!s || PyList_Append(lst, s) < 0) {
            Py_XDECREF(s);
            Py_DECREF(lst);
            return NULL;
        }
        Py_DECREF(s);
    }
    return lst;
}

static PyObject *py_link_bundle(PyObject *self, PyObject *args) {
    (void)self;
    const char *name = NULL;
    Py_ssize_t name_len = 0;
    if (!PyArg_ParseTuple(args, "s#", &name, &name_len)) {
        return NULL;
    }
    if (!name || name_len <= 0) {
        PyErr_SetString(PyExc_ValueError, "bundle name must be non-empty");
        return NULL;
    }
    int32_t rc = parru_guest_link_bundle(PTR(name), (L)name_len);
    if (rc == 0) {
        Py_RETURN_TRUE;
    }
    if (rc == -1 || rc == -13) {
        PyErr_Format(PyExc_PermissionError, "bundle '%s' denied by host policy", name);
        return NULL;
    }
    if (rc == -2) {
        PyErr_Format(PyExc_ModuleNotFoundError, "bundle '%s' is not available", name);
        return NULL;
    }
    PyErr_Format(PyExc_RuntimeError, "failed to link bundle '%s' (rc=%d)", name, (int)rc);
    return NULL;
}

static PyObject *py_auto_link_enabled(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    if (l4_auto_link_enabled()) {
        Py_RETURN_TRUE;
    }
    Py_RETURN_FALSE;
}

#else
#include "parru_sci_inittab.h"

static PyObject *(*find_sci_ext_fn(const char *fullname))(void) {
    if (!fullname) return NULL;
    for (size_t i = 0; kParruSciExtensions[i].name != NULL; i++) {
        if (strcmp(kParruSciExtensions[i].name, fullname) == 0) {
            return kParruSciExtensions[i].initfunc;
        }
    }
    return NULL;
}

static PyObject *py_sci_ext_names(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    PyObject *lst = PyList_New(0);
    if (!lst) return NULL;
    for (size_t i = 0; kParruSciExtensions[i].name != NULL; i++) {
        PyObject *s = PyUnicode_FromString(kParruSciExtensions[i].name);
        if (!s || PyList_Append(lst, s) < 0) {
            Py_XDECREF(s);
            Py_DECREF(lst);
            return NULL;
        }
        Py_DECREF(s);
    }
    return lst;
}
#endif

static PyObject *py_sci_ext_has(PyObject *self, PyObject *args) {
    (void)self;
    const char *fullname = NULL;
    if (!PyArg_ParseTuple(args, "s", &fullname)) {
        return NULL;
    }
    if (find_sci_ext_fn(fullname) != NULL) {
        Py_RETURN_TRUE;
    }
    Py_RETURN_FALSE;
}

static PyObject *py_sci_ext_create(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *spec = NULL;
    if (!PyArg_ParseTuple(args, "O", &spec)) {
        return NULL;
    }
    PyObject *name_obj = PyObject_GetAttrString(spec, "name");
    if (!name_obj) return NULL;
    const char *fullname = PyUnicode_AsUTF8(name_obj);
    if (!fullname) {
        Py_DECREF(name_obj);
        return NULL;
    }
    PyObject *(*initfunc)(void) = find_sci_ext_fn(fullname);
    if (!initfunc) {
        PyErr_Format(PyExc_ModuleNotFoundError, "No scientific builtin '%s'", fullname);
        Py_DECREF(name_obj);
        return NULL;
    }
    PyObject *res = initfunc();
    Py_DECREF(name_obj);
    if (!res) {
        return NULL;
    }
    if (PyObject_TypeCheck(res, &PyModuleDef_Type)) {
        PyModuleDef *def = (PyModuleDef *)res;
        return PyModule_FromDefAndSpec(def, spec);
    }
    if (PyModule_Check(res)) {
        PyModuleDef *def = PyModule_GetDef(res);
        if (def != NULL && def->m_slots == NULL && PyState_FindModule(def) == NULL) {
            if (PyState_AddModule(res, def) < 0) {
                Py_DECREF(res);
                return NULL;
            }
        }
    }
    return res;
}

static PyObject *py_sci_ext_exec(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *mod = NULL;
    if (!PyArg_ParseTuple(args, "O", &mod)) {
        return NULL;
    }
    if (!PyModule_Check(mod)) {
        Py_RETURN_NONE;
    }
    PyModuleDef *def = PyModule_GetDef(mod);
    if (def != NULL && def->m_slots != NULL) {
        if (PyModule_ExecDef(mod, def) < 0) {
            return NULL;
        }
    }
    Py_RETURN_NONE;
}
#endif

/* Native stream/future pairs and owned host objects use distinct capsule names. */
enum { HTTP_EP, CALLBACK_EP, OBJECT_EP };
enum { EP_BUSY = 1, EP_CLOSED = 2 };

typedef struct {
    I body, trailers, waitable_set, flags;
    I kind;
    PyObject *pending;
} L4Endpoint;

static const char *const ep_names[] = {"_parru_l4._L4HttpStream", "_parru_l4._L4CallbackStream",
                                       "_parru_l4._L4HostObject"};

static void release_cm(Slice s) {
    if (s.len) parru_cabi_free(s.ptr);
}

static PyObject *cm_text(Slice s, int latin) {
    REQUIRE(s.len <= PY_SSIZE_T_MAX);
    const char *p = s.len ? MEM(s.ptr) : "";
    return latin ? PyUnicode_DecodeLatin1(p, s.len, NULL)
                 : PyUnicode_DecodeUTF8(p, s.len, "strict");
}

static int utf8_slice(PyObject *o, Slice *s) {
    Py_ssize_t n;
    const char *p = PyUnicode_AsUTF8AndSize(o, &n);
    if (!p) return 0;
    *s = (Slice){PTR(p), (L)n};
    return 1;
}

static Slice byte_slice(PyObject *o) {
    return (Slice){PTR(PyBytes_AS_STRING(o)), PyBytes_GET_SIZE(o)};
}

static const char *const cb_code_names[] = {"denied",    "invalid", "too-large",
                                            "cancelled", "busy",    "failed"};
static const char *const http_code_names[] = {
    "policy-denied", "host-not-allowed", "invalid-input",      "tls-handshake-failed",
    "timeout",       "io-error",         "response-too-large", "redirect-denied"};

static PyObject *cm_error(ParruNetError e, int cb) {
    PyObject *kind = cb ? (e.code == 0   ? PyExc_PermissionError
                           : e.code == 3 ? PyExc_InterruptedError
                                         : PyExc_RuntimeError)
                        : (e.code <= 1 || e.code == 7 ? PyExc_PermissionError
                           : e.code == 4              ? PyExc_TimeoutError
                                                      : PyExc_OSError);
    const char *code_tok = cb ? (e.code < 6 ? cb_code_names[e.code] : "failed")
                              : (e.code < 8 ? http_code_names[e.code] : "io-error");
    PyObject *msg =
        e.message.len <= 4096 ? cm_text(e.message, 0) : PyUnicode_FromString("broker error");
    release_cm(e.message);
    if (!msg) return NULL;
    PyObject *exc = PyObject_CallOneArg(kind, msg);
    Py_DECREF(msg);
    if (!exc) return NULL;
    PyObject *code_obj = PyUnicode_FromString(code_tok);
    if (!code_obj || PyObject_SetAttrString(exc, "code", code_obj) < 0) {
        Py_XDECREF(code_obj);
        Py_DECREF(exc);
        return NULL;
    }
    Py_DECREF(code_obj);
    PyErr_SetRaisedException(exc);
    return NULL;
}

static int await_call(I status) {
    I tag = parru_wait_subtask(status);
    if (tag == 2) return 1;
    PyErr_SetString(PyExc_InterruptedError, "host operation cancelled");
    return 0;
}

static void finish_ep(L4Endpoint *e) {
    if (e->flags & EP_CLOSED) return;
    e->flags = EP_CLOSED;
    if (e->kind == OBJECT_EP)
        parru_drop_object(e->body);
    else {
        parru_drop_pair(e->body, e->trailers, e->kind == CALLBACK_EP);
        parru_set_drop(e->waitable_set);
    }
    e->body = e->trailers = e->waitable_set = 0;
}

static void destroy_ep(PyObject *o) {
    PyObject *saved = PyErr_GetRaisedException();
    const char *name = PyCapsule_GetName(o);
    L4Endpoint *e = name ? PyCapsule_GetPointer(o, name) : NULL;
    if (e) {
        finish_ep(e);
        Py_XDECREF(e->pending);
        free(e);
    }
    PyErr_Clear();
    PyErr_SetRaisedException(saved);
}

static PyObject *make_ep(I kind, I h, I f) {
    REQUIRE(h && (kind == OBJECT_EP || f));
    L4Endpoint *e = calloc(1, sizeof(*e));
    if (!e) {
        if (kind == OBJECT_EP)
            parru_drop_object(h);
        else
            parru_drop_pair(h, f, kind == CALLBACK_EP);
        return PyErr_NoMemory();
    }
    e->kind = kind;
    e->body = h;
    e->trailers = f;
    if (kind != OBJECT_EP) e->waitable_set = parru_set_new();
    PyObject *o = PyCapsule_New(e, ep_names[kind], destroy_ep);
    if (!o) {
        finish_ep(e);
        free(e);
    }
    return o;
}

static L4Endpoint *get_ep(PyObject *o, I kind) {
    return PyCapsule_GetPointer(o, ep_names[kind]);
}

static PyObject *close_ep(PyObject *o, I kind) {
    L4Endpoint *e = get_ep(o, kind);
    if (!e) return NULL;
    if (e->flags & EP_BUSY) return PyErr_Format(PyExc_RuntimeError, "operation in progress");
    finish_ep(e);
    Py_CLEAR(e->pending);
    Py_RETURN_NONE;
}

#define CLOSE_FN(F, K)                                                                             \
    static PyObject *F(PyObject *Py_UNUSED(m), PyObject *o) {                                      \
        return close_ep(o, K);                                                                     \
    }
CLOSE_FN(py_http_close, HTTP_EP)
CLOSE_FN(py_callback_close, CALLBACK_EP)
CLOSE_FN(py_object_close, OBJECT_EP)

static PyObject *py_http_policy_json(PyObject *Py_UNUSED(m), PyObject *Py_UNUSED(unused)) {
    Slice s = {0};
    l4_http_policy_json(PTR(&s));
    PyObject *v = cm_text(s, 0);
    release_cm(s);
    return v;
}

static PyObject *py_http_open(PyObject *Py_UNUSED(m), PyObject *args) {
    const char *method;
    PyObject *url, *headers, *body, *timeout, *cap;
    if (!PyArg_ParseTuple(args, "sUOOOO", &method, &url, &headers, &body, &timeout, &cap))
        return NULL;
    static const char *methods[] = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"};
    ParruHttpRequest q = {0};
    I i = 0;
    while (i < 7 && strcmp(methods[i], method))
        ++i;
    if (i == 7) return PyErr_Format(PyExc_ValueError, "unsupported HTTP method");
    q.method = (B)i;
    if (!utf8_slice(url, &q.url)) return NULL;

    if (body != Py_None) {
        if (!PyBytes_Check(body)) return PyErr_Format(PyExc_TypeError, "body must be bytes");
        q.body = (OptSlice){1, byte_slice(body)};
    }
    if (timeout != Py_None) q.timeout = (Opt64){1, PyLong_AsUnsignedLongLong(timeout)};
    if (PyErr_Occurred()) return NULL;
    q.max_response_bytes = PyLong_AsUnsignedLongLong(cap);
    if (PyErr_Occurred()) return NULL;
    if (!q.max_response_bytes || q.max_response_bytes > 67108864)
        return PyErr_Format(PyExc_ValueError, "invalid response byte cap");

    PyObject *pairs = PySequence_Tuple(headers);
    if (!pairs) return NULL;
    Py_ssize_t n = PyTuple_GET_SIZE(pairs);
    if (n > 4096) {
        Py_DECREF(pairs);
        return PyErr_Format(PyExc_ValueError, "too many headers");
    }
    ParruHeader *h = calloc(n ? n : 1, sizeof(*h));
    PyObject *keep = PyList_New(0);
    if (!h || !keep) {
        free(h);
        Py_DECREF(pairs);
        Py_XDECREF(keep);
        return PyErr_NoMemory();
    }
    for (Py_ssize_t j = 0; j < n; j++) {
        PyObject *p = PyTuple_GET_ITEM(pairs, j);
        if (!PyTuple_Check(p) || PyTuple_GET_SIZE(p) != 2) {
            PyErr_SetString(PyExc_TypeError, "expected header pair");
            goto bad;
        }
        PyObject *k = PyTuple_GET_ITEM(p, 0), *v = PyTuple_GET_ITEM(p, 1);
        if (!PyUnicode_Check(k) || (!PyBytes_Check(v) && !PyUnicode_Check(v))) {
            PyErr_SetString(PyExc_TypeError, "invalid HTTP header");
            goto bad;
        }
        if (!utf8_slice(k, &h[j].name)) goto bad;
        PyObject *b =
            PyBytes_Check(v) ? Py_NewRef(v) : PyUnicode_AsEncodedString(v, "latin-1", "strict");
        if (!b) goto bad;
        if (PyList_Append(keep, b) < 0) {
            Py_DECREF(b);
            goto bad;
        }
        h[j].value = byte_slice(b);
        Py_DECREF(b);
    }
    q.headers = (Slice){PTR(h), n};
    ParruHttpOpenRet r = {0};
    int ok = await_call(l4_http_open(PTR(&q), PTR(&r)));
    free(h);
    Py_DECREF(keep);
    Py_DECREF(pairs);
    if (!ok) return NULL;
    if (r.tag) return cm_error(r.u.err, 0);

    ParruHttpStreamResponse v = r.u.ok;
    PyObject *stream = make_ep(HTTP_EP, v.body, v.trailers);
    PyObject *reason = stream ? cm_text(v.reason, 0) : NULL;
    release_cm(v.reason);
    PyObject *lst = reason ? PyList_New(0) : NULL;
    ParruHeader *a = MEM(v.headers.ptr);
    for (L j = 0; j < v.headers.len; j++) {
        if (lst) {
            PyObject *k = cm_text(a[j].name, 0);
            PyObject *val = k ? cm_text(a[j].value, 1) : NULL;
            PyObject *p = val ? PyTuple_Pack(2, k, val) : NULL;
            if (!p || PyList_Append(lst, p) < 0) Py_CLEAR(lst);
            Py_XDECREF(k);
            Py_XDECREF(val);
            Py_XDECREF(p);
        }
        release_cm(a[j].name);
        release_cm(a[j].value);
    }
    release_cm(v.headers);
    if (!lst || parru_cancel_delivered()) {
        Py_XDECREF(stream);
        Py_XDECREF(reason);
        Py_XDECREF(lst);
        if (parru_cancel_delivered()) PyErr_SetNone(PyExc_InterruptedError);
        return NULL;
    }
    return Py_BuildValue("(iNNN)", (int)v.status, reason, lst, stream);
bad:
    free(h);
    Py_DECREF(keep);
    Py_DECREF(pairs);
    return NULL;
}

static int valid_frame(Slice s) {
    if (s.len >= 6 && s.len <= 1048576 && !memcmp(MEM(s.ptr), "TWIT\001", 5)) return 1;
    PyErr_SetString(PyExc_ValueError, "invalid or oversized TWIT frame");
    return 0;
}

static PyObject *read_ep(L4Endpoint *e, Py_ssize_t requested) {
    int cb = e->kind == CALLBACK_EP;
    if (e->pending) {
        PyObject *exc = e->pending;
        e->pending = NULL;
        PyErr_SetRaisedException(exc);
        return NULL;
    }
    if (e->flags & EP_CLOSED)
        return cb ? PyTuple_Pack(2, Py_None, Py_True) : Py_BuildValue("(yO)", "", Py_True);
    if (e->flags & EP_BUSY) return PyErr_Format(PyExc_RuntimeError, "concurrent stream read");
    if (requested <= 0) return PyErr_Format(PyExc_ValueError, "positive read size required");

    L limit = cb ? 1 : requested > 65536 ? 65536 : (L)requested;
    e->flags = EP_BUSY;
    for (;;) {
        Slice item = {0};
        PyObject *data = cb ? NULL : PyBytes_FromStringAndSize(NULL, limit);
        if (!cb && !data) {
            finish_ep(e);
            return NULL;
        }
        L r = cb ? parru_stream_read_list_u8(e->waitable_set, e->body, &item)
                 : parru_stream_read_u8(e->waitable_set, e->body, PyBytes_AS_STRING(data), limit);
        L count = r >> 4;
        I tag = r & 15;
        REQUIRE(count <= limit && tag <= 2);
        if (tag == 2 || parru_cancel_delivered()) {
            if (cb && count) release_cm(item);
            Py_XDECREF(data);
            finish_ep(e);
            return PyErr_Format(PyExc_InterruptedError, "stream cancelled");
        }
        if (!count && !tag) {
            Py_XDECREF(data);
            continue;
        }
        if (cb && count) {
            if (valid_frame(item)) data = PyBytes_FromStringAndSize(MEM(item.ptr), item.len);
            release_cm(item);
        } else if (!cb && count != limit) {
            if (_PyBytes_Resize(&data, (Py_ssize_t)count) < 0) {
                finish_ep(e);
                return NULL;
            }
        }
        if (count && !data) {
            finish_ep(e);
            return NULL;
        }
        if (tag == 1) {
            ParruTrailersRet tr = {0};
            I f = parru_future_read(e->waitable_set, e->trailers, &tr, cb);
            finish_ep(e);
            if (!f && tr.tag)
                cm_error(tr.err, cb);
            else if (f || parru_cancel_delivered())
                PyErr_SetString(f == 2 ? PyExc_InterruptedError : PyExc_OSError,
                                "stream completion unavailable");
            if (PyErr_Occurred()) {
                if (!count || parru_cancel_delivered()) {
                    Py_XDECREF(data);
                    return NULL;
                }
                /* Deliver final bytes first, then raise the trailer error on the next read. */
                e->pending = PyErr_GetRaisedException();
            }
        } else
            e->flags = 0;
        if (!data) data = Py_NewRef(Py_None);
        return Py_BuildValue("(NO)", data, tag == 1 && !e->pending ? Py_True : Py_False);
    }
}

static PyObject *py_http_read(PyObject *Py_UNUSED(m), PyObject *args) {
    PyObject *o;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "On", &o, &n)) return NULL;
    L4Endpoint *e = get_ep(o, HTTP_EP);
    return e ? read_ep(e, n) : NULL;
}
static PyObject *py_callback_read(PyObject *Py_UNUSED(m), PyObject *o) {
    L4Endpoint *e = get_ep(o, CALLBACK_EP);
    return e ? read_ep(e, 1) : NULL;
}

static int callback_name(PyObject *o, Slice *s) {
    if (!utf8_slice(o, s)) return 0;
    if (s->len && s->len <= 128 && PyUnicode_IS_ASCII(o) && !memchr(MEM(s->ptr), 0, s->len))
        return 1;
    PyErr_SetString(PyExc_ValueError, "invalid callback name");
    return 0;
}

static PyObject *py_acquire(PyObject *Py_UNUSED(m), PyObject *o) {
    Slice n;
    ParruAcquireRet r = {0};
    if (!PyUnicode_Check(o)) return PyErr_Format(PyExc_TypeError, "expected resource name");
    if (!callback_name(o, &n)) return NULL;
    l4_acquire(n.ptr, n.len, PTR(&r));
    return r.tag ? cm_error(r.u.err, 1) : make_ep(OBJECT_EP, r.u.ok, 0);
}

static PyObject *dispatch_cb(PyObject *args, int mode) {
    PyObject *o = NULL, *name, *payload;
    if (mode == 2) {
        if (!PyArg_ParseTuple(args, "OUS", &o, &name, &payload)) return NULL;
    } else if (!PyArg_ParseTuple(args, "US", &name, &payload))
        return NULL;
    Slice n, p = byte_slice(payload);
    if (!callback_name(name, &n) || !valid_frame(p)) return NULL;
    if (mode == 1) {
        ParruCallbackStreamRet r = {0};
        if (!await_call(l4_invoke_stream(n.ptr, n.len, p.ptr, p.len, PTR(&r)))) return NULL;
        if (r.tag) return cm_error(r.u.err, 1);
        PyObject *z = make_ep(CALLBACK_EP, r.u.ok.items, r.u.ok.completion);
        if (parru_cancel_delivered()) {
            Py_XDECREF(z);
            return PyErr_Format(PyExc_InterruptedError, "cancelled");
        }
        return z;
    }
    ParruCallbackBytesRet r = {0};
    if (mode == 2) {
        L4Endpoint *e = get_ep(o, OBJECT_EP);
        if (!e) return NULL;
        if (e->flags) return PyErr_Format(PyExc_RuntimeError, "closed or busy");
        e->flags = EP_BUSY;
        ParruCallMethodArgs q = {e->body, n, p};
        int ok = await_call(l4_call_method(PTR(&q), PTR(&r)));
        e->flags = 0;
        if (!ok) return NULL;
    } else if (!await_call(l4_invoke(n.ptr, n.len, p.ptr, p.len, PTR(&r))))
        return NULL;
    if (r.tag) return cm_error(r.u.err, 1);
    Slice v = r.u.ok;
    PyObject *z = parru_cancel_delivered() ? PyErr_Format(PyExc_InterruptedError, "cancelled")
                  : valid_frame(v)          ? PyBytes_FromStringAndSize(MEM(v.ptr), v.len)
                                            : NULL;
    release_cm(v);
    if (z && parru_python_interrupt_checkpoint() < 0) {
        Py_DECREF(z);
        return NULL;
    }
    return z;
}
#define DISPATCH(F, K)                                                                             \
    static PyObject *F(PyObject *Py_UNUSED(m), PyObject *a) {                                      \
        return dispatch_cb(a, K);                                                                  \
    }
DISPATCH(py_invoke, 0)
DISPATCH(py_invoke_stream, 1)
DISPATCH(py_call_method, 2)

static PyObject *py_fd_control(PyObject *self, PyObject *args) {
    (void)self;
    int fd, cmd, arg;
    if (!PyArg_ParseTuple(args, "iii:fd_control", &fd, &cmd, &arg)) return NULL;
    int rc = fcntl(fd, cmd, arg);
    if (rc < 0) return PyErr_SetFromErrno(PyExc_OSError);
    return PyLong_FromLong(rc);
}

static PyMethodDef kParruL4Methods[] = {
    {"fd_control", py_fd_control, METH_VARARGS, "Control a guest file descriptor."},
    {"policy_check", py_policy_check, METH_VARARGS, "Check D1-D15 capability disposition."},
    {"monotonic_ns", py_monotonic_ns, METH_NOARGS, "Return L4 monotonic clock in nanoseconds."},
    {"random_u64", py_random_u64, METH_NOARGS, "Return WASI 0.3.3 CSPRNG u64."},
    {"heap_stats", py_heap_stats, METH_NOARGS, "Return freestanding wasm64 heap statistics."},
    {"dlopen_check", py_dlopen_check, METH_VARARGS, "Verify bundle allowlist via dlopen."},
    {"sqlite_vfs_stats", py_sqlite_vfs_stats, METH_NOARGS, "Return uniform PatchFS SQLite VFS counters."},
    {"libm_provider", py_libm_provider, METH_NOARGS, "Return linked upstream libm provider."},
    {"child_spawn", py_child_spawn, METH_VARARGS, "Spawn isolated self-Python wasm64 child actor."},
    {"child_stdin_write", py_child_stdin_write, METH_VARARGS, "Write bytes to child actor stdin."},
    {"child_stdin_close", py_child_stdin_close, METH_VARARGS, "Close child actor stdin."},
    {"child_poll", py_child_poll, METH_VARARGS, "Poll child actor completion (0=running, 1=done)."},
    {"child_cancel", py_child_cancel, METH_VARARGS, "Request termination of a sandbox child actor."},
    {"child_wait", py_child_wait, METH_VARARGS, "Wait for child actor and return (rc, stdout, stderr)."},
#if defined(PARRU_SCIENTIFIC_GUEST) || defined(PARRU_DYN_GUEST)
    {"sci_ext_names", py_sci_ext_names, METH_NOARGS, "List linked scientific dotted built-in extensions."},
    {"sci_ext_has", py_sci_ext_has, METH_VARARGS, "Return True if scientific dotted built-in is registered."},
    {"sci_ext_create", py_sci_ext_create, METH_VARARGS, "Create module for a scientific dotted built-in from ModuleSpec."},
    {"sci_ext_exec", py_sci_ext_exec, METH_VARARGS, "Execute PEP 489 multi-phase slots for a scientific built-in."},
#endif
#ifdef PARRU_DYN_GUEST
    {"link_bundle", py_link_bundle, METH_VARARGS, "Request host dylink.0 bundle linking."},
    {"auto_link_enabled", py_auto_link_enabled, METH_NOARGS, "Return True if host auto-linking is enabled."},
#endif
    {"http_policy_json", py_http_policy_json, METH_NOARGS, NULL},
    {"http_stream_open", py_http_open, METH_VARARGS, NULL},
    {"http_stream_read", py_http_read, METH_VARARGS, NULL},
    {"http_stream_close", py_http_close, METH_O, NULL},
    {"host_callback_invoke", py_invoke, METH_VARARGS, NULL},
    {"host_callback_invoke_stream", py_invoke_stream, METH_VARARGS, NULL},
    {"host_callback_stream_read", py_callback_read, METH_O, NULL},
    {"host_callback_stream_close", py_callback_close, METH_O, NULL},
    {"host_object_acquire", py_acquire, METH_O, NULL},
    {"host_object_call_method", py_call_method, METH_VARARGS, NULL},
    {"host_object_close", py_object_close, METH_O, NULL},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef kParruL4Module = {
    PyModuleDef_HEAD_INIT,
    "_parru_l4",
    "Parru L4 capability adapter module for freestanding CPython 3.15.3 wasm64.",
    -1,
    kParruL4Methods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC PyInit__parru_l4(void) {
    return PyModule_Create(&kParruL4Module);
}

/* Fail-closed _posixsubprocess shim: allows stdlib `subprocess` / `pytest`
 * imports while strictly enforcing D1-D4 (zero fork/exec in Parru wasm64). */
static PyObject *py_posixsub_fork_exec(PyObject *self, PyObject *args) {
    (void)self;
    (void)args;
    PyErr_SetString(PyExc_PermissionError, "D1: fork_exec disabled in Parru wasm64 sandbox");
    return NULL;
}

static PyMethodDef kPosixSubMethods[] = {
    {"fork_exec", py_posixsub_fork_exec, METH_VARARGS, "Denied by D1-D4 policy."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef kPosixSubModule = {
    PyModuleDef_HEAD_INIT,
    "_posixsubprocess",
    "Fail-closed _posixsubprocess policy shim (D1-D4).",
    -1,
    kPosixSubMethods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC PyInit__posixsubprocess(void) {
    return PyModule_Create(&kPosixSubModule);
}

/* Fail-closed `select` policy shim: allows stdlib `subprocess`/`selectors`/`pytest`
 * imports while enforcing D9 (zero POSIX socket/fd polling). */
static PyObject *py_select_denied(PyObject *self, PyObject *args, PyObject *kw) {
    (void)self;
    (void)args;
    (void)kw;
    PyErr_SetString(PyExc_PermissionError, "D9: POSIX select disabled in Parru wasm64 sandbox");
    return NULL;
}

static PyMethodDef kSelectMethods[] = {
    {"select", _PyCFunction_CAST(py_select_denied), METH_VARARGS | METH_KEYWORDS, "Denied by D9 policy."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef kSelectModule = {
    PyModuleDef_HEAD_INIT,
    "select",
    "Fail-closed POSIX select policy shim (D9).",
    -1,
    kSelectMethods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC PyInit_select(void) {
    PyObject *m = PyModule_Create(&kSelectModule);
    if (m != NULL) {
        Py_INCREF(PyExc_OSError);
        PyModule_AddObject(m, "error", PyExc_OSError);
        PyModule_AddIntConstant(m, "PIPE_BUF", 4096);
    }
    return m;
}
