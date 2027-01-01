#!/usr/bin/env python3
"""Build real upstream grpcio 1.86.1 (gRPC Core + BoringSSL + Abseil + cygrpc)
for Parru Wasm64 dylink.0 with zero POSIX sockets, zero c-ares, zero pthreads.

Key architecture invariants:
- Pure Clang 24.0.0git freestanding Wasm64 (`-mno-simd128 -mno-relaxed-simd`, zero `v128`).
- Freestanding LLVM 24 `libc++` (`libcxx_w64.wasm`) + L4-OS EH pass (`PARRU_PASS_EH_ONLY=1`).
- Zero Emscripten, zero `wasi-libc`, zero Binaryen, zero POSIX sockets/`epoll`/`kqueue`/`poll`.
- BoringSSL compiled with `-DOPENSSL_NO_ASM=1 -fvisibility=hidden` (zero symbol collision
  with OpenSSL 4.1.0 exported by `parru-cpython-dyn.wasm` / `cryptography`).
- Imports zlib 1.4 (`GZIP`+`GUNZIP` enabled) from `parru-cpython-dyn.wasm` `env`.
- Default EventEngine patched via work-copy `#elif defined(__PARRU_W64__)` to return
  `MakeParruL4EventEngine()` (memory-pipe loopback + `l4.grpc-guest-authorize` policy hook).
- Dual-stack `parru-grpcio-site.zip` routes `grpc.insecure_channel`, `grpc.secure_channel`,
  and `grpc.server` through `grpc._parru_dispatch` supporting all 4 `GrpcStackMode`s.
"""

import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_wasm64_pkg_recipes as pkg  # noqa: E402
from clang_toolchain import find_clang  # noqa: E402
from guest_version import PARRU_RELEASE_FLAG  # noqa: E402

GRPC_ROOT = REPO_ROOT / "target" / "phase-k" / "extracted" / "grpcio-1.86.1"
PYTHON_STEM = GRPC_ROOT / "src" / "python" / "grpcio"
GRPC_PY = PYTHON_STEM / "grpc"
EE_DIR = REPO_ROOT / "guest" / "recipes" / "grpc_parru_ee"
CYTHON_BIN = REPO_ROOT / "target" / "phase-j" / "build-venv" / "bin" / "cython"

GEN_DIR = REPO_ROOT / "target" / "phase-k" / "grpcio_gen"
OBJ_DIR = REPO_ROOT / "target" / "phase-k" / "obj" / "grpcio"

GRPC_VERSION = "1.86.1"
INIT_EXPORTS = ["PyInit_cygrpc", "PyInit__parru_grpc_host"]
FORBIDDEN_SSL_PREFIXES = (
    "SSL_",
    "EVP_",
    "BIO_",
    "X509_",
    "CRYPTO_",
    "RSA_",
    "EC_",
    "ECDSA_",
    "ECDH_",
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "AES_",
    "TLS_",
    "ASN1_",
    "PEM_",
    "PKCS",
    "BN_",
)

os.environ["PARRU_PASS_EH_ONLY"] = "1"  # noqa: S105


def _write_if_changed(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == content:
        return
    path.write_text(content, encoding="utf-8")


def _generate_headers() -> Path:
    inc = GEN_DIR / "include"
    inc.mkdir(parents=True, exist_ok=True)

    # Force-included custom GPR sync types + Wasm64 compatibility definitions.
    _write_if_changed(
        inc / "parru_grpc_compat.h",
        """\
#pragma once
#include <stdint.h>
#include <stddef.h>
#define GPR_CUSTOM_MU_TYPE int32_t
#define GPR_CUSTOM_CV_TYPE int32_t
#define GPR_CUSTOM_ONCE_TYPE int32_t
#define GPR_CUSTOM_ONCE_INIT 0
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef PRIX8
#define PRIX8 "X"
#endif
#ifndef PRIX16
#define PRIX16 "X"
#endif
#ifndef PRIX32
#define PRIX32 "X"
#endif
#ifndef PRIXPTR
#define PRIXPTR "lX"
#endif
#ifndef PRIXMAX
#define PRIXMAX "lX"
#endif
#ifndef PRIx8
#define PRIx8 "x"
#endif
#ifndef PRIx16
#define PRIx16 "x"
#endif
#ifndef PRIxPTR
#define PRIxPTR "lx"
#endif
#include <time.h>
#ifdef __cplusplus
extern "C" {
#endif
char* arrow_strptime(const char* __restrict, const char* __restrict, struct tm* __restrict);
static inline char* strptime(const char* s, const char* fmt, struct tm* tm) {
  return arrow_strptime(s, fmt, tm);
}
#ifdef __cplusplus
}
#endif
""",
    )

    # Pure address-struct / byte-order headers (zero POSIX socket syscalls).
    _write_if_changed(
        inc / "sys" / "socket.h",
        """\
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
typedef uint32_t socklen_t;
typedef uint16_t sa_family_t;
struct sockaddr {
  sa_family_t sa_family;
  char sa_data[14];
};
struct sockaddr_storage {
  sa_family_t ss_family;
  char __ss_padding[126];
};
#define AF_UNSPEC 0
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define PF_UNSPEC AF_UNSPEC
#define PF_INET AF_INET
#define PF_INET6 AF_INET6
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_ERROR 4
#define SO_KEEPALIVE 9
#define MSG_NOSIGNAL 0
#define SHUT_RD 0
#define SHUT_WR 1
#define SHUT_RDWR 2
#define SOMAXCONN 128
struct msghdr {
  void* msg_name;
  socklen_t msg_namelen;
  void* msg_iov;
  size_t msg_iovlen;
  void* msg_control;
  size_t msg_controllen;
  int msg_flags;
};
""",
    )

    _write_if_changed(
        inc / "netinet" / "in.h",
        """\
#pragma once
#include <stdint.h>
#include <sys/socket.h>
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
struct in_addr {
  in_addr_t s_addr;
};
struct sockaddr_in {
  sa_family_t sin_family;
  in_port_t sin_port;
  struct in_addr sin_addr;
  unsigned char sin_zero[8];
};
struct in6_addr {
  union {
    uint8_t __u6_addr8[16];
    uint16_t __u6_addr16[8];
    uint32_t __u6_addr32[4];
  } __in6_u;
};
#define s6_addr __in6_u.__u6_addr8
#define s6_addr16 __in6_u.__u6_addr16
#define s6_addr32 __in6_u.__u6_addr32
struct sockaddr_in6 {
  sa_family_t sin6_family;
  in_port_t sin6_port;
  uint32_t sin6_flowinfo;
  struct in6_addr sin6_addr;
  uint32_t sin6_scope_id;
};
#define INADDR_ANY ((in_addr_t)0x00000000)
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001)
#define INADDR_NONE ((in_addr_t)0xffffffff)
#define INET_ADDRSTRLEN 16
#define INET6_ADDRSTRLEN 46
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define IN6_IS_ADDR_V4MAPPED(a) \\
  ((((const uint32_t*)(a))[0] == 0) && (((const uint32_t*)(a))[1] == 0) && \\
   (((const uint32_t*)(a))[2] == __builtin_bswap32(0x0000ffffu)))
#define IN6_IS_ADDR_LOOPBACK(a) \\
  ((((const uint32_t*)(a))[0] == 0) && (((const uint32_t*)(a))[1] == 0) && \\
   (((const uint32_t*)(a))[2] == 0) && (((const uint32_t*)(a))[3] == __builtin_bswap32(1u)))
#define IN6_IS_ADDR_UNSPECIFIED(a) \\
  ((((const uint32_t*)(a))[0] == 0) && (((const uint32_t*)(a))[1] == 0) && \\
   (((const uint32_t*)(a))[2] == 0) && (((const uint32_t*)(a))[3] == 0))
#define IN6ADDR_ANY_INIT {{{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}}
#define IN6ADDR_LOOPBACK_INIT {{{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}}
static const struct in6_addr in6addr_any = IN6ADDR_ANY_INIT;
static const struct in6_addr in6addr_loopback = IN6ADDR_LOOPBACK_INIT;
#ifdef __cplusplus
extern "C" {
#endif
static inline uint16_t htons(uint16_t x) { return __builtin_bswap16(x); }
static inline uint16_t ntohs(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t htonl(uint32_t x) { return __builtin_bswap32(x); }
static inline uint32_t ntohl(uint32_t x) { return __builtin_bswap32(x); }
#ifdef __cplusplus
}
#endif
""",
    )

    _write_if_changed(
        inc / "netinet" / "tcp.h",
        """\
#pragma once
#define TCP_NODELAY 1
#define TCP_KEEPIDLE 4
#define TCP_KEEPINTVL 5
#define TCP_KEEPCNT 6
""",
    )

    _write_if_changed(
        inc / "arpa" / "inet.h",
        """\
#pragma once
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#ifdef __cplusplus
extern "C" {
#endif
static inline const char* inet_ntop(int af, const void* src, char* dst, socklen_t size) {
  if (!src || !dst) { errno = EINVAL; return 0; }
  if (af == AF_INET) {
    if (size < INET_ADDRSTRLEN) { errno = ENOSPC; return 0; }
    const uint8_t* b = (const uint8_t*)src;
    snprintf(dst, size, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return dst;
  }
  if (af == AF_INET6) {
    if (size < INET6_ADDRSTRLEN) { errno = ENOSPC; return 0; }
    const uint8_t* b = (const uint8_t*)src;
    int zero = 1;
    for (int i = 0; i < 16; ++i) if (b[i]) zero = 0;
    if (zero) { snprintf(dst, size, "::"); return dst; }
    int lo = 1;
    for (int i = 0; i < 15; ++i) if (b[i]) lo = 0;
    if (lo && b[15] == 1) { snprintf(dst, size, "::1"); return dst; }
    snprintf(dst, size, "%x:%x:%x:%x:%x:%x:%x:%x",
             ((unsigned)b[0]<<8)|b[1], ((unsigned)b[2]<<8)|b[3],
             ((unsigned)b[4]<<8)|b[5], ((unsigned)b[6]<<8)|b[7],
             ((unsigned)b[8]<<8)|b[9], ((unsigned)b[10]<<8)|b[11],
             ((unsigned)b[12]<<8)|b[13], ((unsigned)b[14]<<8)|b[15]);
    return dst;
  }
  errno = EAFNOSUPPORT;
  return 0;
}
static inline int inet_pton(int af, const char* src, void* dst) {
  if (!src || !dst) return 0;
  if (af == AF_INET) {
    unsigned a, b, c, d;
    char tail;
    if (sscanf(src, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) == 4 &&
        a < 256 && b < 256 && c < 256 && d < 256) {
      uint8_t* out = (uint8_t*)dst;
      out[0] = (uint8_t)a; out[1] = (uint8_t)b; out[2] = (uint8_t)c; out[3] = (uint8_t)d;
      return 1;
    }
    return 0;
  }
  if (af == AF_INET6) {
    uint8_t* out = (uint8_t*)dst;
    memset(out, 0, 16);
    if (strcmp(src, "::") == 0) return 1;
    if (strcmp(src, "::1") == 0) { out[15] = 1; return 1; }
    if (strncmp(src, "::ffff:", 7) == 0) {
      uint8_t v4[4];
      if (inet_pton(AF_INET, src + 7, v4) == 1) {
        out[10] = 0xff; out[11] = 0xff;
        memcpy(out + 12, v4, 4);
        return 1;
      }
    }
    unsigned g[8];
    if (sscanf(src, "%x:%x:%x:%x:%x:%x:%x:%x",
               &g[0],&g[1],&g[2],&g[3],&g[4],&g[5],&g[6],&g[7]) == 8) {
      for (int i = 0; i < 8; ++i) {
        out[i*2] = (uint8_t)(g[i] >> 8);
        out[i*2+1] = (uint8_t)(g[i] & 0xff);
      }
      return 1;
    }
    return 0;
  }
  errno = EAFNOSUPPORT;
  return -1;
}
#ifdef __cplusplus
}
#endif
""",
    )

    _write_if_changed(
        inc / "netdb.h",
        """\
#pragma once
#include <sys/socket.h>
struct addrinfo {
  int ai_flags;
  int ai_family;
  int ai_socktype;
  int ai_protocol;
  socklen_t ai_addrlen;
  struct sockaddr* ai_addr;
  char* ai_canonname;
  struct addrinfo* ai_next;
};
#define AI_PASSIVE 1
#define AI_NUMERICHOST 4
#define AI_NUMERICSERV 0x0400
#define NI_MAXHOST 1025
#define NI_MAXSERV 32
""",
    )

    _write_if_changed(
        inc / "sys" / "un.h",
        """\
#pragma once
#include <sys/socket.h>
struct sockaddr_un {
  sa_family_t sun_family;
  char sun_path[108];
};
""",
    )

    _write_if_changed(
        inc / "sys" / "uio.h",
        """\
#pragma once
#include <stddef.h>
struct iovec {
  void* iov_base;
  size_t iov_len;
};
""",
    )

    _write_if_changed(
        inc / "sys" / "utsname.h",
        """\
#pragma once
#include <string.h>
struct utsname {
  char sysname[65];
  char nodename[65];
  char release[65];
  char version[65];
  char machine[65];
};
static inline int uname(struct utsname* buf) {
  if (!buf) return -1;
  memset(buf, 0, sizeof(*buf));
  strcpy(buf->sysname, "ParruL4");
  strcpy(buf->nodename, "sandbox");
  strcpy(buf->release, PARRU_RELEASE);
  strcpy(buf->version, "wasm64");
  strcpy(buf->machine, "wasm64");
  return 0;
}
""",
    )

    _write_if_changed(
        inc / "endian.h",
        """\
#pragma once
#include <stdint.h>
#define __LITTLE_ENDIAN 1234
#define __BIG_ENDIAN 4321
#define __BYTE_ORDER __LITTLE_ENDIAN
#define LITTLE_ENDIAN __LITTLE_ENDIAN
#define BIG_ENDIAN __BIG_ENDIAN
#define BYTE_ORDER __BYTE_ORDER
#define htobe16(x) __builtin_bswap16((uint16_t)(x))
#define htole16(x) ((uint16_t)(x))
#define be16toh(x) __builtin_bswap16((uint16_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define htobe32(x) __builtin_bswap32((uint32_t)(x))
#define htole32(x) ((uint32_t)(x))
#define be32toh(x) __builtin_bswap32((uint32_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define htobe64(x) __builtin_bswap64((uint64_t)(x))
#define htole64(x) ((uint64_t)(x))
#define be64toh(x) __builtin_bswap64((uint64_t)(x))
#define le64toh(x) ((uint64_t)(x))
""",
    )

    _write_if_changed(
        inc / "memory.h",
        "#pragma once\n#include <string.h>\n",
    )

    # Override grpc/event_engine/port.h to use our pure address-struct headers
    # without defining GPR_LINUX / GRPC_POSIX_SOCKET / GRPC_EVENT_ENGINE_POSIX.
    _write_if_changed(
        inc / "grpc" / "event_engine" / "port.h",
        """\
#ifndef GRPC_EVENT_ENGINE_PORT_H
#define GRPC_EVENT_ENGINE_PORT_H
#include <grpc/support/port_platform.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif  // GRPC_EVENT_ENGINE_PORT_H
""",
    )

    # Override src/core/lib/iomgr/port.h: pure address structs only (zero POSIX sockets/epoll).
    _write_if_changed(
        inc / "src" / "core" / "lib" / "iomgr" / "port.h",
        """\
#ifndef GRPC_SRC_CORE_LIB_IOMGR_PORT_H
#define GRPC_SRC_CORE_LIB_IOMGR_PORT_H
#include <grpc/support/port_platform.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#define GRPC_POSIX_SOCKET_SOCKADDR 1
#define GRPC_GETHOSTNAME_FALLBACK 1
#endif  // GRPC_SRC_CORE_LIB_IOMGR_PORT_H
""",
    )

    # Override src/core/util/sync.h to add inline try_lock() alias on non-Abseil Mutex.
    sync_orig = GRPC_ROOT / "src" / "core" / "util" / "sync.h"
    sync_txt = sync_orig.read_text(encoding="utf-8")
    sync_anchor = (
        "  bool TryLock() ABSL_EXCLUSIVE_TRYLOCK_FUNCTION(true) {\n"
        "    return gpr_mu_trylock(&mu_) != 0;\n"
        "  }"
    )
    if sync_anchor not in sync_txt:
        raise RuntimeError("TryLock anchor missing in src/core/util/sync.h")
    sync_txt = sync_txt.replace(
        sync_anchor,
        sync_anchor
        + "\n  bool try_lock() ABSL_EXCLUSIVE_TRYLOCK_FUNCTION(true) {\n"
        + "    return TryLock();\n"
        + "  }",
        1,
    )
    _write_if_changed(inc / "src" / "core" / "util" / "sync.h", sync_txt)

    # Minimal sched.h stub for Abseil mutex.cc (single-threaded cooperative runtime).
    _write_if_changed(
        inc / "sched.h",
        """\
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
static inline int sched_yield(void) { return 0; }
#ifdef __cplusplus
}
#endif
""",
    )

    # Single-threaded pthread stub strictly for headers that include <pthread.h> unconditionally
    # (zero OS threads are ever spawned; matches CPython 3.15 pthread_stubs.h ABI exactly).
    _write_if_changed(
        inc / "pthread.h",
        """\
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#ifndef Py_CPYTHON_PTRHEAD_STUBS_H
typedef struct { void *__x; } pthread_cond_t;
typedef struct { unsigned __attr; } pthread_condattr_t;
typedef struct { void *__x; } pthread_mutex_t;
typedef struct { unsigned __attr; } pthread_mutexattr_t;
typedef unsigned pthread_key_t;
typedef unsigned pthread_t;
typedef struct { unsigned __attr; } pthread_attr_t;
#endif
typedef int pthread_once_t;
typedef struct { int state; } pthread_rwlock_t;
typedef int pthread_rwlockattr_t;
#ifndef PTHREAD_ONCE_INIT
#define PTHREAD_ONCE_INIT 0
#endif
#ifndef PTHREAD_MUTEX_INITIALIZER
#define PTHREAD_MUTEX_INITIALIZER {0}
#endif
#ifndef PTHREAD_COND_INITIALIZER
#define PTHREAD_COND_INITIALIZER {0}
#endif
#ifndef PTHREAD_RWLOCK_INITIALIZER
#define PTHREAD_RWLOCK_INITIALIZER {0}
#endif
#ifndef PTHREAD_MUTEX_DEFAULT
#define PTHREAD_MUTEX_DEFAULT 0
#endif
#ifndef PTHREAD_MUTEX_RECURSIVE
#define PTHREAD_MUTEX_RECURSIVE 1
#endif
#ifdef __cplusplus
extern "C" {
#endif
#ifndef Py_CPYTHON_PTRHEAD_STUBS_H
static inline int pthread_mutex_init(
    pthread_mutex_t* m, const pthread_mutexattr_t* a) {
  (void)a; if (m) m->__x = 0; return 0;
}
static inline int pthread_mutex_destroy(pthread_mutex_t* m) {
  (void)m; return 0;
}
static inline int pthread_mutex_lock(pthread_mutex_t* m) {
  if (m) m->__x = (void*)1; return 0;
}
static inline int pthread_mutex_trylock(pthread_mutex_t* m) {
  if (!m || m->__x) return EBUSY; m->__x = (void*)1; return 0;
}
static inline int pthread_mutex_unlock(pthread_mutex_t* m) {
  if (m) m->__x = 0; return 0;
}
static inline int pthread_mutexattr_init(pthread_mutexattr_t* a) {
  if (a) a->__attr = 0; return 0;
}
static inline int pthread_cond_init(
    pthread_cond_t* c, const pthread_condattr_t* a) {
  (void)a; if (c) c->__x = 0; return 0;
}
static inline int pthread_cond_destroy(pthread_cond_t* c) {
  (void)c; return 0;
}
static inline int pthread_cond_signal(pthread_cond_t* c) {
  if (c) c->__x = (void*)((uintptr_t)c->__x + 1); return 0;
}
static inline int pthread_cond_wait(pthread_cond_t* c, pthread_mutex_t* m) {
  (void)c; (void)m; return 0;
}
static inline int pthread_cond_timedwait(
    pthread_cond_t* c, pthread_mutex_t* m, const struct timespec* t) {
  (void)c; (void)m; (void)t; return ETIMEDOUT;
}
static inline int pthread_condattr_init(pthread_condattr_t* a) {
  if (a) a->__attr = 0; return 0;
}
static inline pthread_t pthread_self(void) { return 1; }
static inline int pthread_key_create(pthread_key_t* k, void (*dtor)(void*)) {
  (void)dtor; static unsigned next_k = 1; if (k) *k = next_k++; return 0;
}
static inline int pthread_key_delete(pthread_key_t k) { (void)k; return 0; }
static inline void* pthread_getspecific(pthread_key_t k) { (void)k; return 0; }
static inline int pthread_setspecific(pthread_key_t k, const void* v) {
  (void)k; (void)v; return 0;
}
#endif
static inline int pthread_mutexattr_destroy(pthread_mutexattr_t* a) {
  (void)a; return 0;
}
static inline int pthread_mutexattr_settype(pthread_mutexattr_t* a, int t) {
  if (a) a->__attr = (unsigned)t; return 0;
}
static inline int pthread_cond_broadcast(pthread_cond_t* c) {
  if (c) c->__x = (void*)((uintptr_t)c->__x + 1); return 0;
}
static inline int pthread_once(pthread_once_t* o, void (*fn)(void)) {
  if (o && *o == 0) { *o = 1; fn(); } return 0;
}
static inline int pthread_rwlock_init(
    pthread_rwlock_t* r, const pthread_rwlockattr_t* a) {
  (void)a; if (r) r->state = 0; return 0;
}
static inline int pthread_rwlock_destroy(pthread_rwlock_t* r) {
  (void)r; return 0;
}
static inline int pthread_rwlock_rdlock(pthread_rwlock_t* r) {
  (void)r; return 0;
}
static inline int pthread_rwlock_wrlock(pthread_rwlock_t* r) {
  (void)r; return 0;
}
static inline int pthread_rwlock_unlock(pthread_rwlock_t* r) {
  (void)r; return 0;
}
static inline int pthread_equal(pthread_t a, pthread_t b) { return a == b; }
static inline int pthread_atfork(
    void (*p)(void), void (*pa)(void), void (*ch)(void)) {
  (void)p; (void)pa; (void)ch; return 0;
}
#ifdef __cplusplus
}
#endif
""",
    )

    # Isolated zlib-only header dir so BoringSSL NEVER sees CODECS_INC/openssl/* (OpenSSL 4.1.0).
    zlib_inc = GEN_DIR / "zlib_inc"
    zlib_inc.mkdir(parents=True, exist_ok=True)
    for hname in ("zlib.h", "zconf.h"):
        shutil.copy2(pkg.CODECS_INC / hname, zlib_inc / hname)

    return inc


def _prepare_patched_sources() -> dict[Path, Path]:
    patch_dir = GEN_DIR / "patched"
    patch_dir.mkdir(parents=True, exist_ok=True)
    patched: dict[Path, Path] = {}

    # 1. default_event_engine_factory.cc -> return MakeParruL4EventEngine() on __PARRU_W64__.
    def_ee_orig = (
        GRPC_ROOT / "src" / "core" / "lib" / "event_engine" / "default_event_engine_factory.cc"
    )
    def_ee_txt = def_ee_orig.read_text(encoding="utf-8")
    hook = (
        "#elif defined(__PARRU_W64__)\n"
        '#include "parru_l4_event_engine.h"\n\n'
        "namespace grpc_event_engine::experimental {\n\n"
        "std::shared_ptr<EventEngine> DefaultEventEngineFactory() {\n"
        "  return MakeParruL4EventEngine();\n"
        "}\n\n"
        "}  // namespace grpc_event_engine::experimental\n"
        "#else\n"
    )
    if "#else\n" not in def_ee_txt:
        raise RuntimeError("missing '#else' marker in default_event_engine_factory.cc")
    def_ee_txt = def_ee_txt.replace("#else\n", hook, 1)
    def_ee_out = patch_dir / "default_event_engine_factory.cc"
    _write_if_changed(def_ee_out, def_ee_txt)
    patched[def_ee_orig] = def_ee_out

    return patched


def _is_excluded(rel: str) -> bool:
    if rel.startswith("third_party/cares/"):
        return True
    if rel.startswith("third_party/zlib/"):
        return True
    if rel.startswith("src/core/lib/event_engine/posix_engine/"):
        return True
    if rel.startswith("src/core/lib/event_engine/cf_engine/"):
        return True
    if rel.startswith("src/core/lib/event_engine/windows/"):
        return True
    if rel.startswith("src/core/lib/event_engine/thread_pool/"):
        return True
    if rel.startswith("src/core/lib/event_engine/thready_event_engine/"):
        return True
    if rel == "src/core/lib/event_engine/ares_resolver.cc":
        return True
    if rel.startswith("src/core/util/posix/"):
        return True
    if rel.startswith("src/core/util/linux/"):
        return True
    if rel.startswith("src/core/util/windows/"):
        return True
    if rel.startswith("src/core/util/iphone/"):
        return True
    if rel.startswith("src/core/util/msys/"):
        return True
    if rel in (
        "src/core/util/sync.cc",
        "src/core/util/sync_abseil.cc",
    ):
        return True
    if rel.startswith("src/core/lib/iomgr/"):
        keep_iomgr = {
            "src/core/lib/iomgr/buffer_list.cc",
            "src/core/lib/iomgr/call_combiner.cc",
            "src/core/lib/iomgr/closure.cc",
            "src/core/lib/iomgr/combiner.cc",
            "src/core/lib/iomgr/endpoint.cc",
            "src/core/lib/iomgr/error.cc",
            "src/core/lib/iomgr/event_engine_shims/closure.cc",
            "src/core/lib/iomgr/event_engine_shims/endpoint.cc",
            "src/core/lib/iomgr/event_engine_shims/tcp_client.cc",
            "src/core/lib/iomgr/exec_ctx.cc",
            "src/core/lib/iomgr/iomgr.cc",
            "src/core/lib/iomgr/iomgr_internal.cc",
            "src/core/lib/iomgr/lockfree_event.cc",
            "src/core/lib/iomgr/polling_entity.cc",
            "src/core/lib/iomgr/pollset.cc",
            "src/core/lib/iomgr/pollset_set.cc",
            "src/core/lib/iomgr/socket_mutator.cc",
            "src/core/lib/iomgr/tcp_client.cc",
            "src/core/lib/iomgr/tcp_server.cc",
            "src/core/lib/iomgr/timer.cc",
            "src/core/lib/iomgr/timer_generic.cc",
            "src/core/lib/iomgr/timer_heap.cc",
            "src/core/lib/iomgr/timer_manager.cc",
        }
        return rel not in keep_iomgr
    if rel in (
        "third_party/boringssl-with-bazel/crypto/rand/urandom.cc",
        "third_party/boringssl-with-bazel/crypto/rand/getentropy.cc",
        "third_party/boringssl-with-bazel/crypto/rand/windows.cc",
        "third_party/boringssl-with-bazel/crypto/rand/ios.cc",
        "third_party/boringssl-with-bazel/crypto/rand/trusty.cc",
        "third_party/boringssl-with-bazel/crypto/rand/deterministic.cc",
        "third_party/boringssl-with-bazel/crypto/thread_pthread.cc",
        "third_party/boringssl-with-bazel/crypto/thread_win.cc",
    ):
        return True
    if rel in (
        "third_party/abseil-cpp/absl/synchronization/internal/pthread_waiter.cc",
        "third_party/abseil-cpp/absl/synchronization/internal/futex_waiter.cc",
        "third_party/abseil-cpp/absl/synchronization/internal/sem_waiter.cc",
        "third_party/abseil-cpp/absl/synchronization/internal/win32_waiter.cc",
    ):
        return True
    # Avoid pulling in duplicate POSIX/Windows dns resolver backends
    if "resolver/dns/c_ares/" in rel or "resolver/dns/native/" in rel:
        return True
    return bool(rel.endswith((".S", ".s", ".asm")))


def _collect_sources() -> tuple[list[Path], list[Path], list[Path], list[Path]]:
    """Return (c_srcs, cxx_core_srcs, bssl_srcs, cy_and_glue_cxx)."""
    deps_path = PYTHON_STEM / "grpc_core_dependencies.py"
    spec = importlib.util.spec_from_file_location("grpc_core_dependencies", deps_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {deps_path}")
    deps = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deps)
    core_source_files = getattr(deps, "CORE_SOURCE_FILES", None)
    if not isinstance(core_source_files, (list, tuple)):
        raise RuntimeError(f"{deps_path} did not expose a CORE_SOURCE_FILES sequence")

    c_srcs: list[Path] = []
    cxx_core: list[Path] = []
    bssl_srcs: list[Path] = []

    for rel_obj in core_source_files:
        rel = str(rel_obj)
        if _is_excluded(rel):
            continue
        p = GRPC_ROOT / rel
        if not p.is_file():
            continue
        if rel.startswith("third_party/boringssl-with-bazel/"):
            bssl_srcs.append(p)
        elif p.suffix == ".c":
            c_srcs.append(p)
        else:
            cxx_core.append(p)

    # Setup.py extras
    log_init = GRPC_ROOT / "third_party" / "abseil-cpp" / "absl" / "log" / "initialize.cc"
    if log_init.is_file() and log_init not in cxx_core:
        cxx_core.append(log_init)
    pk_wrap = (
        PYTHON_STEM
        / "grpc"
        / "_cython"
        / "_cygrpc"
        / "private_key_signing"
        / "private_key_signer_py_wrapper.cc"
    )
    if pk_wrap.is_file():
        cxx_core.append(pk_wrap)

    # Cythonize cygrpc.pyx only if needed (try upstream cygrpc.cpp first).
    strptime_c = (
        REPO_ROOT
        / "target"
        / "phase-k"
        / "extracted"
        / "arrow-apache-arrow-27.0.0"
        / "cpp"
        / "src"
        / "arrow"
        / "vendored"
        / "musl"
        / "strptime.c"
    )
    if not strptime_c.is_file():
        raise FileNotFoundError(f"Missing required Arrow 27.0.0 strptime source: {strptime_c}")
    c_srcs.append(strptime_c)
    cy_cpp = GRPC_PY / "_cython" / "cygrpc.cpp"
    glue_cxx = [
        cy_cpp,
        EE_DIR / "parru_l4_event_engine.cc",
        EE_DIR / "parru_l4_iomgr.cc",
    ]
    return c_srcs, cxx_core, bssl_srcs, glue_cxx


def _compile_batch(
    tool: str,
    sources: list[Path],
    flags: list[str],
    *,
    tag: str,
    max_workers: int = 2,
    patched: dict[Path, Path] | None = None,
) -> tuple[list[Path], list[tuple[str, str]]]:
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []
    errors: list[tuple[str, str]] = []

    def one(orig_src: Path) -> tuple[str, Path | None, str]:
        actual = (patched or {}).get(orig_src, orig_src)
        key = hashlib.sha256(f"{tag}:{orig_src}".encode()).hexdigest()[:10]
        obj = OBJ_DIR / f"{tag}_{key}_{orig_src.stem}.o"
        if obj.is_file() and obj.stat().st_mtime >= actual.stat().st_mtime:
            return (str(orig_src), obj, "")
        cmd = [tool, *flags, "-c", str(actual), "-o", str(obj.with_suffix(".o.tmp"))]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            obj.with_suffix(".o.tmp").unlink(missing_ok=True)
            return (str(orig_src), None, res.stderr[:2500])
        obj.with_suffix(".o.tmp").replace(obj)
        return (str(orig_src), obj, "")

    done = 0
    total = len(sources)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for name, obj, err in pool.map(one, sources):
            done += 1
            if obj is None:
                errors.append((name, err))
                if len(errors) <= 30:
                    print(f"  [{tag} {done}/{total}] FAIL {Path(name).name}", flush=True)
            else:
                objs.append(obj)
                if done % 25 == 0 or done == total:
                    print(f"  [{tag} {done}/{total}] ok", flush=True)
    return objs, errors


def _patch_grpc_init(raw: bytes) -> bytes:
    txt = raw.decode("utf-8")
    # 1. insecure_channel
    old_insec = (
        "    from grpc import _channel  # pylint: disable=cyclic-import\n\n"
        "    return _channel.Channel(\n"
        "        target, () if options is None else options, None, compression\n"
        "    )"
    )
    new_insec = (
        "    from grpc import _parru_dispatch  # Parru dual-stack non-POSIX gRPC\n\n"
        "    backend = _parru_dispatch.select_backend()\n"
        '    if backend == "host_broker":\n'
        "        return _parru_dispatch.HostBrokerChannel(\n"
        "            target, use_tls=False, options=options\n"
        "        )\n"
        "    return _parru_dispatch.create_guest_channel(\n"
        "        target,\n"
        "        use_tls=False,\n"
        "        credentials=None,\n"
        "        options=options,\n"
        "        compression=compression,\n"
        "    )"
    )
    if old_insec not in txt:
        raise RuntimeError("insecure_channel patch target missing in grpc/__init__.py")
    txt = txt.replace(old_insec, new_insec, 1)

    # 2. secure_channel
    old_sec = (
        "    return _channel.Channel(\n"
        "        target,\n"
        "        () if options is None else options,\n"
        "        credentials._credentials,\n"
        "        compression,\n"
        "    )"
    )
    new_sec = (
        "    from grpc import _parru_dispatch  # Parru dual-stack non-POSIX gRPC\n\n"
        "    backend = _parru_dispatch.select_backend()\n"
        '    if backend == "host_broker":\n'
        "        return _parru_dispatch.HostBrokerChannel(target, use_tls=True, options=options)\n"
        "    return _parru_dispatch.create_guest_channel(\n"
        "        target,\n"
        "        use_tls=True,\n"
        "        credentials=credentials,\n"
        "        options=options,\n"
        "        compression=compression,\n"
        "    )"
    )
    if old_sec not in txt:
        raise RuntimeError("secure_channel patch target missing in grpc/__init__.py")
    txt = txt.replace(old_sec, new_sec, 1)

    # 3. server
    old_srv = (
        "    return _server.create_server(\n"
        "        thread_pool,\n"
        "        () if handlers is None else handlers,\n"
        "        () if interceptors is None else interceptors,\n"
        "        () if options is None else options,\n"
        "        maximum_concurrent_rpcs,\n"
        "        compression,\n"
        "        xds,\n"
        "    )"
    )
    new_srv = (
        "    from grpc import _parru_dispatch  # Parru dual-stack non-POSIX gRPC\n\n"
        "    backend = _parru_dispatch.select_backend()\n"
        '    if backend == "host_broker":\n'
        "        raise PermissionError(\n"
        '            "grpc.server() requires GrpcStackMode::GuestGrpcCore or DualStack with "\n'
        '            "PARRU_GRPC_BACKEND=guest_grpc_core"\n'
        "        )\n"
        "    return _parru_dispatch.create_guest_server(\n"
        "        thread_pool,\n"
        "        () if handlers is None else handlers,\n"
        "        () if interceptors is None else interceptors,\n"
        "        () if options is None else options,\n"
        "        maximum_concurrent_rpcs,\n"
        "        compression,\n"
        "        xds,\n"
        "    )"
    )
    if old_srv not in txt:
        raise RuntimeError("server patch target missing in grpc/__init__.py")
    txt = txt.replace(old_srv, new_srv, 1)
    return txt.encode("utf-8")


def _collect_grpc_py_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for p in sorted(GRPC_PY.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(GRPC_PY).parts
        if "__pycache__" in rel_parts or "tests" in rel_parts:
            continue
        if p.suffix == ".py":
            rel = f"grpc/{p.relative_to(GRPC_PY).as_posix()}"
            raw = p.read_bytes()
            if rel == "grpc/__init__.py":
                raw = _patch_grpc_init(raw)
            files[rel] = raw
        elif p.name == "roots.pem":
            files[f"grpc/{p.relative_to(GRPC_PY).as_posix()}"] = p.read_bytes()
    files["grpc/_parru_dispatch.py"] = (EE_DIR / "parru_grpc_dispatch.py").read_bytes()
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-workers", type=int, default=2)
    parser.add_argument("--keep-obj", action="store_true")
    parser.add_argument("--compile-only", action="store_true")
    args = parser.parse_args()

    clang = find_clang()
    clangxx = clang.replace("clang-", "clang++-")
    gen_inc = _generate_headers()
    patched = _prepare_patched_sources()

    c_srcs, cxx_core, bssl_srcs, glue_cxx = _collect_sources()
    host_c = EE_DIR / "parru_grpc_host.c"
    print(
        f"Sources: c={len(c_srcs)} cxx_core={len(cxx_core)} bssl={len(bssl_srcs)} "
        f"glue_cxx={len(glue_cxx)} host_c=1",
        flush=True,
    )

    grpc_incs = [
        gen_inc,
        EE_DIR,
        PYTHON_STEM,
        GRPC_ROOT / "include",
        GRPC_ROOT,
        GRPC_ROOT / "third_party" / "abseil-cpp",
        GRPC_ROOT / "third_party" / "address_sorting" / "include",
        GRPC_ROOT / "third_party" / "re2",
        GRPC_ROOT / "third_party" / "boringssl-with-bazel" / "include",
        GRPC_ROOT / "third_party" / "upb",
        GRPC_ROOT / "src" / "core" / "ext" / "upb-gen",
        GRPC_ROOT / "src" / "core" / "ext" / "upbdefs-gen",
        GRPC_ROOT / "third_party" / "utf8_range",
        GRPC_ROOT / "third_party" / "xxhash",
        GRPC_ROOT / "third_party" / "cel-c",
    ]
    common_defs = [
        "-include",
        str(gen_inc / "parru_grpc_compat.h"),
        "-DGPR_NO_AUTODETECT_PLATFORM=1",
        '-DGPR_PLATFORM_STRING="parru-wasm64"',
        "-DGPR_ARCH_64=1",
        "-DGPR_GCC_ATOMIC=1",
        "-DGPR_CPU_CUSTOM=1",
        "-DGPR_CUSTOM_SYNC=1",
        "-DGPR_DISABLE_ABSEIL_SYNC=1",
        "-DGRPC_ARES=0",
        "-DGRPC_TIMER_USE_GENERIC=1",
        "-DGRPC_ENABLE_FORK_SUPPORT=0",
        "-DGRPC_POSIX_FORK_ALLOW_PTHREAD_ATFORK=0",
        "-DGRPC_NO_BINDER=1",
        "-D__STDC_FORMAT_MACROS=1",
        '-DGRPC_XDS_USER_AGENT_NAME_SUFFIX="Python"',
        f'-DGRPC_XDS_USER_AGENT_VERSION_SUFFIX="{GRPC_VERSION}"',
        "-DOPENSSL_NO_ASM=1",
        "-DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED=1",
        "-DABSL_FORCE_THREAD_IDENTITY_MODE=1",
        "-DABSL_ALLOCATOR_NOTHROW=1",
        "-DABSL_RANDOM_USE_GET_ENTROPY=1",
        "-DHAVE_CONFIG_H=1",
        "-DPY_SSIZE_T_CLEAN=1",
        "-D_WIN32_WINNT=0x600",
    ]
    # Remove _WIN32_WINNT; it was only in upstream metadata for Windows.
    common_defs = [d for d in common_defs if not d.startswith("-D_WIN32_WINNT")]

    zlib_inc = GEN_DIR / "zlib_inc"
    base_cxx_flags = [
        str(zlib_inc) if tok == str(pkg.CODECS_INC) else tok
        for tok in pkg._cxx_l4eh_flags(grpc_incs, std="c++17", opt="-O2", pass_plugin=True)
    ]
    base_cxx_flags += [
        *common_defs,
        "-fvisibility=hidden",
        "-Wno-everything",
    ]
    bssl_cxx_flags = [
        *base_cxx_flags,
        "-DBORINGSSL_IMPLEMENTATION=1",
        "-DBORINGSSL_ALLOW_CXX_RUNTIME=1",
        "-DOPENSSL_NO_SOCK=1",
        "-fvisibility=hidden",
    ]
    base_c_flags = [
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(pkg.SYSROOT_INC),
        "-I",
        str(pkg.FREESTANDING_DIR),
        "-I",
        str(pkg.CPY_ROOT / "Include"),
        "-I",
        str(pkg.CPY_ROOT / "Include" / "internal"),
        "-I",
        str(zlib_inc),
    ]
    for inc in grpc_incs:
        base_c_flags.extend(["-I", str(inc)])
    arrow_src_inc = (
        REPO_ROOT / "target" / "phase-k" / "extracted" / "arrow-apache-arrow-27.0.0" / "cpp" / "src"
    )
    base_c_flags.extend(["-I", str(arrow_src_inc)])
    base_c_flags += [
        PARRU_RELEASE_FLAG,
        "-D__PARRU_W64__=1",
        "-DPARRU_EXT_MODULE=1",
        "-DPARRU_DYLINK_PIC=1",
        "-fPIC",
        "-O2",
        "-DNDEBUG",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-fvisibility=hidden",
        "-Wno-everything",
        *common_defs,
    ]

    all_objs: list[Path] = []
    all_errors: list[tuple[str, str]] = []

    batches = [
        ("host_c", clang, [host_c], base_c_flags, None),
        ("c", clang, c_srcs, base_c_flags, None),
        ("bssl", clangxx, bssl_srcs, bssl_cxx_flags, None),
        ("cxx", clangxx, cxx_core, base_cxx_flags, patched),
        ("glue", clangxx, glue_cxx, base_cxx_flags, None),
    ]
    for tag, tool, srcs, fl, patch_map in batches:
        print(f"=== Compiling {tag} ({len(srcs)} files) ===", flush=True)
        objs, errs = _compile_batch(
            tool, srcs, fl, tag=tag, max_workers=args.max_workers, patched=patch_map
        )
        all_objs.extend(objs)
        all_errors.extend(errs)

    if all_errors:
        print(f"\n=== {len(all_errors)} COMPILE FAILURES ===")
        uniq: dict[str, list[str]] = {}
        for name, err in all_errors:
            for line in err.splitlines():
                if ": error:" in line or ": fatal error:" in line:
                    key = re.sub(r"^.*?:\d+:\d+: ", "", line)
                    uniq.setdefault(key, []).append(Path(name).name)
        print(f"=== {len(uniq)} UNIQUE ERRORS ===")
        for key, fnames in sorted(uniq.items(), key=lambda kv: -len(kv[1]))[:45]:
            print(f"  ({len(fnames):3d}x, e.g. {fnames[0]}) {key}")
        for name, err in all_errors[:12]:
            print(f"--- {name} ---\n{err}\n")
        return 1

    if args.compile_only:
        print(f"COMPILE ONLY OK: {len(all_objs)} objects")
        return 0

    mains, main_exports = pkg.dynamic_main_records()
    dep_exports = dict(pkg._libcxx_exports())

    print(f"=== Linking grpcio ({len(all_objs)} objects) ===", flush=True)
    wasm, imps, exps = pkg._link_pkg_wasm(
        "grpcio",
        all_objs,
        INIT_EXPORTS,
        main_exports=main_exports,
        dep_exports=dep_exports,
    )

    # Mandatory BoringSSL vs OpenSSL 4.1.0 isolation gate:
    ssl_leaks = [
        f"{m}.{n}" for m, n, _k in imps if m == "env" and n.startswith(FORBIDDEN_SSL_PREFIXES)
    ]
    if ssl_leaks:
        raise RuntimeError(
            f"BoringSSL/OpenSSL isolation violated ({len(ssl_leaks)} env imports): {ssl_leaks[:20]}"
        )
    print("ISOLATION_OK: 0 OpenSSL/BoringSSL env imports leaked", flush=True)

    files = _collect_grpc_py_files()
    site_zip = pkg._package_site_zip(
        "grpcio",
        "grpcio",
        GRPC_VERSION,
        files,
        requires_dist=["typing-extensions"],
    )
    entry = pkg._entry(
        "grpcio",
        GRPC_VERSION,
        wasm,
        imps,
        exps,
        [
            ["grpc._cython.cygrpc", "PyInit_cygrpc"],
            ["_parru_grpc_host", "PyInit__parru_grpc_host"],
        ],
        site_zip,
        lang="cpp17-cython-boringssl-l4eh",
        depends=["libcxx"],
        requires_dist=["typing-extensions"],
    )

    pkg.record_package(entry, mains)
    print(
        f"OK grpcio=={GRPC_VERSION} ({entry['wasm_size_bytes']:,} B, "
        f"site={entry['site_zip']['size_bytes']:,} B, imps={entry['import_count']}, "
        f"exps={entry['export_count']})",
        flush=True,
    )

    if not args.keep_obj:
        shutil.rmtree(OBJ_DIR, ignore_errors=True)
        shutil.rmtree(GEN_DIR, ignore_errors=True)
        print("Cleaned grpcio build .o and gen dirs.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
