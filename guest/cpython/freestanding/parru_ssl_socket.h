#ifndef PARRU_SSL_SOCKET_H
#define PARRU_SSL_SOCKET_H

/* Isolated compatibility shim for compiling upstream CPython 3.15.3 Modules/_ssl.c
 * against freestanding Wasm64 OpenSSL 4.1.0 (configured `no-sock`, `no-posix-io`,
 * `no-threads`, `no-dso`). Keeps guest/sysroot-w64/include completely free of
 * POSIX socket headers (D9 non-POSIX policy).
 *
 * Raw socket fd binding fails closed (`SSL_set_fd` returns 0, `SOCKETCLOSE` is -1,
 * `IS_SELECTABLE` is 0), while `ssl.SSLContext`, `ssl.MemoryBIO`, `ssl.SSLError`,
 * `ssl.OPENSSL_VERSION`, cert/DER/PEM parsing, and cipher APIs run real OpenSSL 4.1.0.
 */

#include <stdint.h>
#include <stdio.h>
#include <sys/select.h>
#include "Python.h"
#include "openssl/ssl.h"
#include "openssl/bio.h"
#include "openssl/dh.h"
#include "openssl/pem.h"

#ifndef OPENSSL_THREADS
#define OPENSSL_THREADS 1
#endif

typedef int SOCKET_T;
#define Py_SOCKET_FD_CAN_BE_GE_FD_SETSIZE 1

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef SOCK_STREAM
#define SOCK_STREAM 1
#endif
#ifndef EAGAIN
#define EAGAIN 11
#endif
#ifndef EWOULDBLOCK
#define EWOULDBLOCK 11
#endif

#define SOCKETCLOSE(fd) (-1)
#define IS_SELECTABLE(s) (0)
#define _PyLong_FromSocket_t(fd) PyLong_FromLong(fd)
#define _PyLong_AsSocket_t(obj) ((int)PyLong_AsLong(obj))

static inline BIO *BIO_new_fp(FILE *stream, int close_flag) {
    (void)stream;
    (void)close_flag;
    return NULL;
}

static inline int SSL_set_fd(SSL *ssl, int fd) {
    (void)ssl;
    (void)fd;
    return 0;
}

static inline DH *parru_pem_read_dhparams(
    FILE *f,
    DH **x,
    pem_password_cb *cb,
    void *u
) {
    (void)f;
    (void)x;
    (void)cb;
    (void)u;
    return NULL;
}
#define PEM_read_DHparams parru_pem_read_dhparams

typedef struct {
    PyObject_HEAD
    SOCKET_T sock_fd;
    int sock_family;
    int sock_type;
    int sock_proto;
    PyTime_t sock_timeout;
    PyObject *errorhandler;
} PySocketSockObject;

typedef struct {
    PyTypeObject *Sock_Type;
    PyObject *error;
    PyObject *timeout_error;
} PySocketModule_APIObject;

static PyTypeObject ParruDeniedSocketType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "_parru_l4._DeniedSocketType",
    .tp_basicsize = sizeof(PySocketSockObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
};
static PySocketModule_APIObject parru_ssl_fake_socket_api = { NULL, NULL, NULL };
static PySocketModule_APIObject PySocketModule;

static inline PySocketModule_APIObject *PySocketModule_ImportModuleAndAPI(void) {
    if (Py_TYPE(&ParruDeniedSocketType) == NULL) {
        (void)PyType_Ready(&ParruDeniedSocketType);
    }
    parru_ssl_fake_socket_api.Sock_Type = &ParruDeniedSocketType;
    parru_ssl_fake_socket_api.error = PyExc_OSError;
    parru_ssl_fake_socket_api.timeout_error = PyExc_TimeoutError;
    PySocketModule = parru_ssl_fake_socket_api;
    return &PySocketModule;
}

#endif /* PARRU_SSL_SOCKET_H */
