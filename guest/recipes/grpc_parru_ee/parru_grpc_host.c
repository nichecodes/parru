/* CPython C extension (`_parru_grpc_host`) exposing Parru L4-OS non-POSIX
 * gRPC hostcalls (`l4.grpc-*`) to `grpc/_parru_dispatch.py` and wiring
 * `parru_l4_grpc_authorize_hook` for `ParruL4EventEngine`.
 *
 * Zero POSIX sockets, zero DNS, zero pthreads.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

__attribute__((import_module("l4"), import_name("grpc-policy-json")))
extern int32_t parru_host_grpc_policy_json(uint64_t out_ptr, uint64_t out_cap);

__attribute__((import_module("l4"), import_name("grpc-guest-authorize")))
extern int32_t parru_host_grpc_guest_authorize(
    uint64_t auth_ptr, uint64_t auth_len, int32_t use_tls, uint64_t err_ptr, uint64_t err_cap);

__attribute__((import_module("l4"), import_name("grpc-cap-stream-open")))
extern int64_t parru_host_grpc_cap_stream_open(
    uint64_t req_ptr, uint64_t req_len, uint64_t err_ptr, uint64_t err_cap);

__attribute__((import_module("l4"), import_name("grpc-cap-stream-send")))
extern int32_t parru_host_grpc_cap_stream_send(
    int64_t handle, uint64_t data_ptr, uint64_t data_len, int32_t end_stream,
    uint64_t err_ptr, uint64_t err_cap);

__attribute__((import_module("l4"), import_name("grpc-cap-stream-read")))
extern int32_t parru_host_grpc_cap_stream_read(
    int64_t handle, uint64_t timeout_ms, uint64_t ret_ptr, uint64_t err_ptr, uint64_t err_cap);

__attribute__((import_module("l4"), import_name("grpc-cap-stream-close")))
extern int32_t parru_host_grpc_cap_stream_close(int64_t handle);

extern size_t parru_l4_grpc_pump_once(void);

/* Authorize hook registered into ParruL4EventEngine::SetAuthorizeHook(). */
int32_t parru_l4_grpc_authorize_hook(const char *authority, size_t authority_len, int32_t use_tls) {
    char err[256];
    err[0] = '\0';
    return parru_host_grpc_guest_authorize(
        (uint64_t)(uintptr_t)authority,
        (uint64_t)authority_len,
        use_tls,
        (uint64_t)(uintptr_t)err,
        sizeof(err));
}

static PyObject *py_policy_json(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    char stack_buf[4096];
    int32_t needed = parru_host_grpc_policy_json((uint64_t)(uintptr_t)stack_buf, sizeof(stack_buf));
    if (needed < 0) {
        PyErr_SetString(PyExc_RuntimeError, "l4.grpc-policy-json failed");
        return NULL;
    }
    if ((size_t)needed <= sizeof(stack_buf)) {
        return PyUnicode_FromStringAndSize(stack_buf, needed);
    }
    char *heap_buf = (char *)malloc((size_t)needed + 1);
    if (!heap_buf) {
        return PyErr_NoMemory();
    }
    int32_t got = parru_host_grpc_policy_json((uint64_t)(uintptr_t)heap_buf, (uint64_t)needed);
    PyObject *res = (got >= 0)
        ? PyUnicode_FromStringAndSize(heap_buf, got < needed ? got : needed)
        : NULL;
    free(heap_buf);
    if (!res && got < 0) {
        PyErr_SetString(PyExc_RuntimeError, "l4.grpc-policy-json retry failed");
    }
    return res;
}

static PyObject *py_guest_authorize(PyObject *self, PyObject *args) {
    (void)self;
    const char *authority = NULL;
    Py_ssize_t auth_len = 0;
    int use_tls = 1;
    if (!PyArg_ParseTuple(args, "s#|p", &authority, &auth_len, &use_tls)) {
        return NULL;
    }
    char err[512];
    err[0] = '\0';
    int32_t rc = parru_host_grpc_guest_authorize(
        (uint64_t)(uintptr_t)authority,
        (uint64_t)auth_len,
        use_tls ? 1 : 0,
        (uint64_t)(uintptr_t)err,
        sizeof(err));
    if (rc != 0) {
        err[sizeof(err) - 1] = '\0';
        PyErr_SetString(PyExc_PermissionError, err[0] ? err : "gRPC guest core denied by policy");
        return NULL;
    }
    Py_RETURN_TRUE;
}

static PyObject *py_stream_open(PyObject *self, PyObject *args) {
    (void)self;
    const char *req = NULL;
    Py_ssize_t req_len = 0;
    if (!PyArg_ParseTuple(args, "s#", &req, &req_len)) {
        return NULL;
    }
    char err[512];
    err[0] = '\0';
    int64_t handle = parru_host_grpc_cap_stream_open(
        (uint64_t)(uintptr_t)req,
        (uint64_t)req_len,
        (uint64_t)(uintptr_t)err,
        sizeof(err));
    if (handle < 0) {
        err[sizeof(err) - 1] = '\0';
        PyErr_SetString(PyExc_PermissionError, err[0] ? err : "gRPC stream open denied");
        return NULL;
    }
    return PyLong_FromLongLong((long long)handle);
}

static PyObject *py_stream_send(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    Py_buffer data;
    int end_stream = 1;
    if (!PyArg_ParseTuple(args, "Ly*|p", &handle, &data, &end_stream)) {
        return NULL;
    }
    char err[512];
    err[0] = '\0';
    int32_t rc = parru_host_grpc_cap_stream_send(
        (int64_t)handle,
        (uint64_t)(uintptr_t)data.buf,
        (uint64_t)data.len,
        end_stream ? 1 : 0,
        (uint64_t)(uintptr_t)err,
        sizeof(err));
    PyBuffer_Release(&data);
    if (rc != 0) {
        err[sizeof(err) - 1] = '\0';
        PyErr_SetString(PyExc_RuntimeError, err[0] ? err : "gRPC stream send failed");
        return NULL;
    }
    Py_RETURN_NONE;
}

/* Send mode 2 is a half-close with no message. Modes 0 and 1 always
 * carry a gRPC message, including a zero-byte serialized protobuf. */
static PyObject *py_stream_half_close(PyObject *self, PyObject *args) {
    (void)self;
    long long handle;
    if (!PyArg_ParseTuple(args, "L", &handle)) {
        return NULL;
    }
    char err[512] = {0};
    int32_t rc = parru_host_grpc_cap_stream_send(
        (int64_t)handle, 0, 0, 2, (uint64_t)(uintptr_t)err, sizeof(err));
    if (rc != 0) {
        err[sizeof(err) - 1] = '\0';
        PyErr_SetString(PyExc_RuntimeError, err[0] ? err : "gRPC stream half-close failed");
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *py_stream_read(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    unsigned long long timeout_ms = 30000ULL;
    if (!PyArg_ParseTuple(args, "L|K", &handle, &timeout_ms)) {
        return NULL;
    }
    uint64_t ret[2] = {0, 0};
    char err[512];
    err[0] = '\0';
    int32_t rc = parru_host_grpc_cap_stream_read(
        (int64_t)handle,
        (uint64_t)timeout_ms,
        (uint64_t)(uintptr_t)ret,
        (uint64_t)(uintptr_t)err,
        sizeof(err));
    if (rc != 0) {
        err[sizeof(err) - 1] = '\0';
        PyErr_SetString(rc == -2 ? PyExc_TimeoutError : PyExc_RuntimeError,
                        err[0] ? err : "gRPC stream read failed");
        return NULL;
    }
    if (ret[0] == 0 || ret[1] == 0) {
        free((void *)(uintptr_t)ret[0]);
        PyErr_SetString(PyExc_RuntimeError, "gRPC stream returned no response envelope");
        return NULL;
    }
    PyObject *out = PyUnicode_FromStringAndSize((const char *)(uintptr_t)ret[0], (Py_ssize_t)ret[1]);
    free((void *)(uintptr_t)ret[0]);
    return out;
}

static PyObject *py_stream_close(PyObject *self, PyObject *args) {
    (void)self;
    long long handle = 0;
    if (!PyArg_ParseTuple(args, "L", &handle)) {
        return NULL;
    }
    int32_t rc = parru_host_grpc_cap_stream_close((int64_t)handle);
    return PyLong_FromLong(rc);
}

static PyObject *py_pump_once(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromSize_t(parru_l4_grpc_pump_once());
}

static PyObject *g_idle_cb = NULL;
static int g_in_idle_hook = 0;

/* Invoked by parru_pollset_work when cooperative EventEngine work drains.
 * Uses PyGILState_Ensure/Release so it is safe from Cython `nogil` blocks.
 */
void parru_l4_grpc_invoke_idle_hook(void) {
    if (g_idle_cb == NULL || g_in_idle_hook) {
        return;
    }
    g_in_idle_hook = 1;
    PyGILState_STATE gstate = PyGILState_Ensure();
    PyObject *res = PyObject_CallNoArgs(g_idle_cb);
    if (res != NULL) {
        Py_DECREF(res);
    } else {
        PyErr_Clear();
    }
    PyGILState_Release(gstate);
    g_in_idle_hook = 0;
}

static PyObject *py_set_idle_callback(PyObject *self, PyObject *arg) {
    (void)self;
    if (arg == Py_None) {
        Py_XDECREF(g_idle_cb);
        g_idle_cb = NULL;
        Py_RETURN_NONE;
    }
    if (!PyCallable_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "idle callback must be callable or None");
        return NULL;
    }
    Py_INCREF(arg);
    Py_XDECREF(g_idle_cb);
    g_idle_cb = arg;
    Py_RETURN_NONE;
}

static PyMethodDef kMethods[] = {
    {"policy_json", py_policy_json, METH_NOARGS, "Return host gRPC policy JSON."},
    {"guest_authorize", py_guest_authorize, METH_VARARGS, "Authorize GuestGrpcCore endpoint."},
    {"stream_open", py_stream_open, METH_VARARGS, "Open a HostBroker gRPC stream."},
    {"stream_send", py_stream_send, METH_VARARGS, "Send framed bytes on a HostBroker stream."},
    {"stream_half_close", py_stream_half_close, METH_VARARGS, "End requests without a message."},
    {"stream_read", py_stream_read, METH_VARARGS, "Read frames/status JSON from a HostBroker stream."},
    {"stream_close", py_stream_close, METH_VARARGS, "Close a HostBroker gRPC stream."},
    {"pump_once", py_pump_once, METH_NOARGS, "Pump cooperative ParruL4EventEngine once."},
    {"set_idle_callback", py_set_idle_callback, METH_O, "Register cooperative server step hook."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef kModuleDef = {
    PyModuleDef_HEAD_INIT,
    "_parru_grpc_host",
    "Parru L4-OS non-POSIX gRPC hostcall bridge",
    -1,
    kMethods,
};

PyMODINIT_FUNC PyInit__parru_grpc_host(void) {
    return PyModule_Create(&kModuleDef);
}

/* Single-threaded Wasm64 TLS dynamic-init no-op stubs (separate TU avoids LLVM .22 rename). */
void _ZTHN9grpc_core7ExecCtx9exec_ctx_E(void) {}
void _ZTHN9grpc_core8Activity19g_current_activity_E(void) {}
