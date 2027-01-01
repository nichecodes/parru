#define PY_SSIZE_T_CLEAN
/* CPython 3.15 defines this marker itself in unicodeobject.h. */
#include "pyconfig.h"
#undef Py_USING_UNICODE
#include "Python.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>
#include "parru_cm64.h"

extern int parru_sqlite_register_vfs(void);

/* Native CM64 filesystem and runtime imports. */

typedef struct {
    int32_t status;      /* 0 = ok, < 0 = negated errno */
    int32_t is_dir;
    uint64_t size_bytes;
    int64_t mtime_ns;
    int32_t has_conflicts;
    int32_t _pad;
} CabiStatRet;

typedef struct {
    int32_t status;      /* 0 = ok, < 0 = negated errno */
    int32_t is_dir;
    uint64_t name_ptr;
    uint64_t name_len;
} CabiDirEntryRet;
ABI(CabiStatRet, 32, 8, mtime_ns, 16);
ABI(CabiDirEntryRet, 24, 8, name_ptr, 8);

__attribute__((import_module("l4"), import_name("fs-open")))
extern int64_t l4_fs_open(uint64_t path_ptr, uint64_t path_len, uint32_t flags);

__attribute__((import_module("l4"), import_name("fs-close")))
extern int32_t l4_fs_close(int64_t handle);

/* Canonical memory64 result<list<u8>, s32>. Never conflate a negative
 * PatchFS errno with an empty, successful read. */
typedef struct {
    uint8_t is_error;
    union {
        CabiSlice data;
        int32_t error;
    } payload;
} CabiReadRet;
typedef CabiReadRet ParruFsReadResult;
ABI(CabiReadRet, 24, 8, payload, 8);
OFF(CabiReadRet, is_error, 0);
__attribute__((import_module("l4"), import_name("fs-read-checked")))
extern void l4_fs_read(int64_t handle, uint64_t offset, uint64_t max_len, CabiReadRet *ret);

__attribute__((import_module("l4"), import_name("fs-splice")))
extern int64_t l4_fs_splice(
    int64_t handle,
    uint64_t offset,
    uint64_t delete_len,
    uint64_t data_ptr,
    uint64_t data_len
);

__attribute__((import_module("l4"), import_name("fs-truncate")))
extern int32_t l4_fs_truncate(int64_t handle, uint64_t new_size);

__attribute__((import_module("l4"), import_name("fs-fdatasync")))
extern int32_t l4_fs_fdatasync(int64_t handle);

__attribute__((import_module("l4"), import_name("fs-stat")))
extern void l4_fs_stat(uint64_t path_ptr, uint64_t path_len, CabiStatRet *ret);

__attribute__((import_module("l4"), import_name("fs-fstat")))
extern void l4_fs_fstat(int64_t handle, CabiStatRet *ret);

__attribute__((import_module("l4"), import_name("fs-unlink")))
extern int32_t l4_fs_unlink(uint64_t path_ptr, uint64_t path_len);

__attribute__((import_module("l4"), import_name("fs-mkdir")))
extern int32_t l4_fs_mkdir(uint64_t path_ptr, uint64_t path_len);

__attribute__((import_module("l4"), import_name("fs-rmdir")))
extern int32_t l4_fs_rmdir(uint64_t path_ptr, uint64_t path_len);

__attribute__((import_module("l4"), import_name("fs-rename")))
extern int32_t l4_fs_rename(
    uint64_t old_ptr,
    uint64_t old_len,
    uint64_t new_ptr,
    uint64_t new_len
);

__attribute__((import_module("l4"), import_name("fs-listdir-count")))
extern int64_t l4_fs_listdir_count(uint64_t path_ptr, uint64_t path_len);

__attribute__((import_module("l4"), import_name("fs-listdir-entry")))
extern void l4_fs_listdir_entry(
    uint64_t path_ptr,
    uint64_t path_len,
    int64_t index,
    CabiDirEntryRet *ret
);

__attribute__((import_module("l4"), import_name("io-write")))
extern int64_t l4_io_write(int32_t stream_kind, uint64_t data_ptr, uint64_t data_len);

__attribute__((import_module("l4"), import_name("monotonic-now-ns")))
extern uint64_t l4_monotonic_now_ns(void);

static S parru_system_now_ns(void) {
    ParruWasiInstant inst = {0};
    l4_system_now(&inst);
    const S billion = 1000000000L;
    REQUIRE(inst.nanoseconds < 1000000000U);
    S sec = inst.seconds, ns = inst.nanoseconds, value;

    /* Preserve representable negative boundary timestamps. */
    if (sec < 0) {
        ++sec;
        ns -= billion;
    }
    REQUIRE(!__builtin_mul_overflow(sec, billion, &value));
    REQUIRE(!__builtin_add_overflow(value, ns, &value));
    return value;
}

__attribute__((import_module("l4"), import_name("hash-seed-xor")))
extern uint64_t l4_hash_seed_xor(void);

__attribute__((import_module("l4"), import_name("check-interrupt")))
extern uint32_t l4_check_interrupt(void);

__attribute__((import_module("l4"), import_name("set-interrupt")))
extern void l4_set_interrupt(uint32_t interrupted);

typedef struct {
    int32_t status;
    int32_t exit_code;
    uint64_t stdout_ptr;
    uint64_t stdout_len;
    uint64_t stderr_ptr;
    uint64_t stderr_len;
} CabiChildWaitRet;
ABI(CabiChildWaitRet, 40, 8, stderr_ptr, 24);
OFF(CabiChildWaitRet, stdout_ptr, 8);

__attribute__((import_module("l4"), import_name("read-stdin")))
extern void l4_read_stdin(uint64_t max_len, CabiSlice *ret);

__attribute__((import_module("l4"), import_name("sleep-ns")))
extern void l4_sleep_ns(uint64_t ns);

__attribute__((import_module("l4"), import_name("child-spawn")))
extern int64_t l4_child_spawn(
    uint64_t argv_ptr,
    uint64_t argv_len,
    uint64_t cwd_ptr,
    uint64_t cwd_len,
    uint64_t env_ptr,
    uint64_t env_len,
    uint64_t sys_path_ptr,
    uint64_t sys_path_len
);

__attribute__((import_module("l4"), import_name("child-stdin-write")))
extern int64_t l4_child_stdin_write(int64_t handle, uint64_t data_ptr, uint64_t data_len);

__attribute__((import_module("l4"), import_name("child-stdin-close")))
extern int32_t l4_child_stdin_close(int64_t handle);

__attribute__((import_module("l4"), import_name("child-poll")))
extern int32_t l4_child_poll(int64_t handle);

__attribute__((import_module("l4"), import_name("child-cancel")))
extern int32_t l4_child_cancel(int64_t handle, int32_t signal);

__attribute__((import_module("l4"), import_name("child-wait")))
extern void l4_child_wait(int64_t handle, CabiChildWaitRet *ret);

/* Lowered slices remain live across suspension until explicitly released. */
static _Alignas(65536) unsigned char cabi_empty[1];

EXPORT("parru_cabi_free")
void parru_cabi_free(L ptr) {
    if (ptr && ptr != PTR(cabi_empty)) free(MEM(ptr));
}

EXPORT("cabi_realloc")
L cabi_realloc(L old_ptr, L old_size, L align, L new_size) {
    REQUIRE(align && !(align & (align - 1)) && align <= 65536);
    REQUIRE(!old_size || (old_ptr && old_ptr != PTR(cabi_empty)));
    REQUIRE(!old_size || old_ptr <= UINT64_MAX - old_size);

    if (!new_size) {
        if (old_size) parru_cabi_free(old_ptr);
        return PTR(cabi_empty);
    }

    L a = align < 16 ? 16 : align;
    REQUIRE(new_size <= INT64_MAX - (a - 1));
    L rounded = (new_size + a - 1) & ~(a - 1);
    void *p = aligned_alloc((size_t)a, (size_t)rounded);
    REQUIRE(p && !(PTR(p) & (a - 1)));

    if (old_size) {
        memcpy(p, MEM(old_ptr), (size_t)(old_size < new_size ? old_size : new_size));
        parru_cabi_free(old_ptr);
    }
    return PTR(p);
}

static void release_slice(Slice s) {
    if (s.len) parru_cabi_free(s.ptr);
}
static Slice literal(const char *s) {
    return (Slice){PTR(s), strlen(s)};
}

/* Each subtask or stream owns its waitable set. Latch delivered cancellation
 * through Python unwinding until the current task exits. */
static I delivered_cancel;
static I active;
static L active_id;

I parru_set_new(void) {
    I w = cm_new();
    REQUIRE(w);
    return w;
}
void parru_set_drop(I w) {
    if (w) cm_drop(w);
}

static I wait_event(I w, I h, I kind, I (*cancel)(I)) {
    ParruWaitablePayload e = {0};
    I k = cm_poll(w, PTR(&e));
    if (!k) k = cm_wait(w, PTR(&e));
    if (k == 6) { /* Task cancellation, distinct from an endpoint returning cancelled. */
        cm_join(h, 0);
        delivered_cancel = 1;
        return cancel(h);
    }
    REQUIRE(k == kind && e.handle == h);
    return e.result;
}

/* The low nibble is the subtask status, the upper bits are the waitable handle.
 * Only starting and started (0 and 1) need further events. */
I parru_wait_subtask(I packed) {
    I h = packed >> 4, state = packed & 15;
    REQUIRE(state <= 4);
    if (!h) {
        REQUIRE(state >= 2);
        return state;
    }
    if (state < 2) {
        I w = parru_set_new();
        cm_join(h, w);
        do {
            state = wait_event(w, h, 1, cm_sub_cancel);
            REQUIRE(state <= 4);
        } while (state < 2);
        if (!delivered_cancel) cm_join(h, 0);
        cm_drop(w);
    }
    cm_sub_drop(h);
    return state;
}

static I wait_read(I w, I h, I kind, I (*cancel)(I)) {
    REQUIRE(w && h);
    cm_join(h, w);
    I result = wait_event(w, h, kind, cancel);
    if (!delivered_cancel) cm_join(h, 0);
    return result;
}

L parru_stream_read_u8(I w, I h, void *dst, L n) {
    REQUIRE(n && n < (1UL << 28));
    L r = cm_body_read(h, PTR(dst), n);
    if (r == UINT64_MAX) r = wait_read(w, h, 2, cm_body_cancel);
    REQUIRE((r >> 4) <= n && (r & 15) <= 2);
    return r;
}

L parru_stream_read_list_u8(I w, I h, Slice *dst) {
    L r = cm_items_read(h, PTR(dst), 1);
    if (r == UINT64_MAX) r = wait_read(w, h, 2, cm_items_cancel);
    REQUIRE((r >> 4) <= 1 && (r & 15) <= 2);
    return r;
}

I parru_future_read(I w, I h, ParruTrailersRet *dst, I callback) {
    I r = callback ? cm_completion_read(h, PTR(dst)) : cm_trailers_read(h, PTR(dst));
    if (r == UINT32_MAX)
        r = wait_read(w, h, 4, callback ? cm_completion_cancel : cm_trailers_cancel);
    REQUIRE(r <= 2);
    return r;
}

I parru_cancel_delivered(void) {
    return delivered_cancel;
}
void parru_drop_object(I h) {
    cm_object_drop(h);
}
void parru_drop_pair(I stream, I future, I callback) {
    if (callback) {
        if (stream) cm_items_drop(stream);
        if (future) cm_completion_drop(future);
    } else {
        if (stream) cm_body_drop(stream);
        if (future) cm_trailers_drop(future);
    }
}

static int g_py_ready;
static int g_init_rc;

#ifdef PARRU_DYN_GUEST
__attribute__((visibility("default"))) void *__dso_handle = &__dso_handle;

__attribute__((visibility("default"), export_name("parru_dylink_alloc")))
uint64_t parru_dylink_alloc(uint64_t size, uint64_t align) {
    uint64_t a = align < 16UL ? 16UL : align;
    /* Ensure power-of-two alignment */
    if ((a & (a - 1UL)) != 0) {
        uint64_t p2 = 16UL;
        while (p2 < a && p2 < (1UL << 30)) p2 <<= 1;
        a = p2;
    }
    uint64_t sz = size == 0 ? 1UL : size;
    if (a < align || sz > INT64_MAX - (a - 1)) return 0;
    uint64_t alloc_sz = (sz + (a - 1UL)) & ~(a - 1UL);
    void *p = aligned_alloc((size_t)a, (size_t)alloc_sz);
    if (!p) {
        return 0;
    }
    memset(p, 0, (size_t)alloc_sz);
    return (uint64_t)(uintptr_t)p;
}

#define PARRU_MAX_PENDING_ZIPS 32
static char *g_pending_zips[PARRU_MAX_PENDING_ZIPS];
static size_t g_pending_zip_count = 0;
static void clear_pending_zips(void) {
    while (g_pending_zip_count) {
        char **path = &g_pending_zips[--g_pending_zip_count];
        free(*path);
        *path = NULL;
    }
}

static int append_sys_path_and_invalidate(const char *path_str) {
    /* Equality and cache callbacks can run Python and replace sys.path.
     * Hold a strong reference and propagate the original Python exception. */
    PyObject *sys_path = Py_XNewRef(PySys_GetObject("path"));
    if (!sys_path || !PyList_Check(sys_path)) {
        Py_XDECREF(sys_path);
        PyErr_SetString(PyExc_RuntimeError, "site ZIP requires a list in sys.path");
        return -1;
    }
    int rc = -1;
    Py_ssize_t inserted = -1;
    PyObject *path = PyUnicode_FromString(path_str);
    if (!path) goto done;
    int contains = PySequence_Contains(sys_path, path);
    if (contains < 0) goto done;
    if (!contains) {
        Py_ssize_t pos = PyList_GET_SIZE(sys_path);
        for (Py_ssize_t i = 0; i < pos; ++i) {
            PyObject *item = PyList_GET_ITEM(sys_path, i);
            if (PyUnicode_Check(item) &&
                PyUnicode_CompareWithASCIIString(item, "/lib/site-packages") == 0) {
                pos = i;
                break;
            }
        }
        if (PyList_Insert(sys_path, pos, path) < 0) goto done;
        inserted = pos;
    }
    PyObject *il = PyImport_ImportModule("importlib");
    if (!il) goto done;
    PyObject *res = PyObject_CallMethod(il, "invalidate_caches", NULL);
    Py_DECREF(il);
    if (!res) goto done;
    Py_DECREF(res);
    if (PySys_GetObject("path") != sys_path) {
        PyErr_SetString(PyExc_RuntimeError, "sys.path changed during ZIP registration");
        goto done;
    }
    rc = 0;
done:
    if (rc && inserted >= 0 && inserted < PyList_GET_SIZE(sys_path) &&
        PyList_GET_ITEM(sys_path, inserted) == path) {
        PyObject *err = PyErr_GetRaisedException();
        PyList_SetSlice(sys_path, inserted, inserted + 1, NULL);
        PyErr_SetRaisedException(err);
    }
    Py_XDECREF(path);
    Py_DECREF(sys_path);
    return rc;
}

__attribute__((visibility("default"), export_name("parru_add_site_zip")))
int32_t parru_add_site_zip(uint64_t path_ptr, uint64_t path_len) {
    if (path_ptr == 0 || path_len == 0 || path_len > PY_SSIZE_T_MAX ||
        path_ptr > UINT64_MAX - path_len || memchr(MEM(path_ptr), 0, path_len)) {
        return -EINVAL;
    }
    if (g_init_rc < 0) return -EIO;
    char *copy = (char *)malloc((size_t)path_len + 1);
    if (!copy) return -ENOMEM;
    memcpy(copy, MEM(path_ptr), (size_t)path_len);
    copy[path_len] = '\0';
    if (g_py_ready) {
        int rc = append_sys_path_and_invalidate(copy);
        /* This ABI reports failure by status, not through a later Python call. */
        if (rc) PyErr_Clear();
        free(copy);
        return rc;
    }
    if (g_pending_zip_count >= PARRU_MAX_PENDING_ZIPS) {
        free(copy);
        return -ENOMEM;
    }
    g_pending_zips[g_pending_zip_count++] = copy;
    return 0;
}
/* ---- Dynamic guest FFI / closure / sandboxed dlopen host imports ---- */
#include <ffi.h>

__attribute__((import_module("l4"), import_name("ffi-call")))
extern int32_t l4_ffi_call(
    uint64_t fn_slot,
    uint32_t nfixed,
    uint32_t nargs,
    uint64_t rdesc_ptr,
    uint64_t adesc_ptr,
    uint64_t rval_ptr,
    uint64_t avalues_ptr
);

__attribute__((import_module("l4"), import_name("ffi-alloc-closure-slot")))
extern uint64_t l4_ffi_alloc_closure_slot(void);

__attribute__((import_module("l4"), import_name("ffi-prep-closure")))
extern int32_t l4_ffi_prep_closure(
    uint64_t slot,
    uint32_t nargs,
    uint64_t rdesc_ptr,
    uint64_t adesc_ptr,
    uint64_t fun_slot,
    uint64_t cif_ptr,
    uint64_t user_data_ptr
);

__attribute__((import_module("l4"), import_name("ffi-free-closure")))
extern int32_t l4_ffi_free_closure(uint64_t slot);

__attribute__((import_module("l4"), import_name("dlopen")))
extern int64_t l4_dlopen(
    uint64_t path_ptr,
    uint64_t path_len,
    int32_t flags,
    uint64_t err_ptr,
    uint64_t err_cap
);

__attribute__((import_module("l4"), import_name("dlsym")))
extern uint64_t l4_dlsym(
    int64_t handle,
    uint64_t sym_ptr,
    uint64_t sym_len,
    uint64_t err_ptr,
    uint64_t err_cap
);

__attribute__((import_module("l4"), import_name("dlclose")))
extern int32_t l4_dlclose(int64_t handle);

/* The host stages work during the lower. Run it only on return to guest code.
 * A stack-local mailbox chains nested operations by address and generation. */
enum { MB_BEGIN = 1, MB_WORK = 2, MB_ACK = 3, MB_DONE = 4 };
enum { OP_LINK = 1, OP_OPEN = 2, OP_FFI = 3 };
enum { WORK_RELOC = 1, WORK_CTOR = 2, WORK_BATCH = 3, WORK_ZIP = 4, WORK_FFI = 5 };

typedef struct {
    L previous, generation;
    I operation, state, work;
    J status;
    L slot, arg0, arg1, result;
} ParruContinuationMailbox;

ABI(ParruContinuationMailbox, 64, 8, result, 56);
OFF(ParruContinuationMailbox, previous, 0);
OFF(ParruContinuationMailbox, generation, 8);
OFF(ParruContinuationMailbox, operation, 16);
OFF(ParruContinuationMailbox, state, 20);
OFF(ParruContinuationMailbox, work, 24);
OFF(ParruContinuationMailbox, status, 28);
OFF(ParruContinuationMailbox, slot, 32);
OFF(ParruContinuationMailbox, arg0, 40);
OFF(ParruContinuationMailbox, arg1, 48);

static volatile L mailbox_head;
static L mailbox_generation;

EXPORT("__parru_cont_mailbox")
L parru_mailbox_address(void) {
    return PTR(&mailbox_head);
}

extern J parru_register_dyn_ext_batch(L, L);

static void run_work(volatile ParruContinuationMailbox *m) {
    L slot = m->slot, a = m->arg0, b = m->arg1;
    J rc = 0;
    switch (m->work) {
        case WORK_RELOC:
        case WORK_CTOR:
            REQUIRE(slot);
            ((void (*)(void))(uintptr_t)slot)();
            break;
        case WORK_BATCH:
            rc = parru_register_dyn_ext_batch(a, b);
            break;
        case WORK_ZIP:
            rc = parru_add_site_zip(a, b);
            break;
        case WORK_FFI:
            /* A typed guest trampoline accepts the descriptor pointer here. */
            REQUIRE(slot);
            ((void (*)(L))(uintptr_t)slot)(a);
            break;
        default:
            __builtin_trap();
    }
    m->status = rc;
    m->state = MB_ACK;
}

#define DRIVE(OP, EXPR)                                                                            \
    do {                                                                                           \
        REQUIRE(mailbox_generation != UINT64_MAX);                                                 \
        L gen = ++mailbox_generation, prev = mailbox_head;                                         \
        volatile ParruContinuationMailbox m = {                                                   \
            .previous = prev, .generation = gen, .operation = (OP), .state = MB_BEGIN};            \
        mailbox_head = PTR(&m);                                                                    \
        for (;;) {                                                                                 \
            __typeof__(EXPR) v = (EXPR);                                                           \
            REQUIRE(mailbox_head == PTR(&m) && m.generation == gen && m.previous == prev &&        \
                    m.operation == (OP));                                                          \
            if (m.state == MB_DONE) {                                                              \
                mailbox_head = prev;                                                               \
                return v;                                                                          \
            }                                                                                      \
            REQUIRE(m.state == MB_WORK);                                                           \
            run_work(&m);                                                                          \
        }                                                                                          \
    } while (0)

J parru_guest_link_bundle(L p, L n) {
    DRIVE(OP_LINK, l4_link_bundle(p, n));
}
static S guest_dlopen(L p, L n, J flags, L err, L cap) {
    DRIVE(OP_OPEN, l4_dlopen(p, n, flags, err, cap));
}
static J guest_ffi(L f, I fixed, I count, L r, L a, L out, L values) {
    DRIVE(OP_FFI, l4_ffi_call(f, fixed, count, r, a, out, values));
}

static int32_t dyn_ffi_call_host(
    uint64_t fn_slot,
    uint32_t nfixed,
    uint32_t nargs,
    const ParruFfiArgDesc *rdesc,
    const ParruFfiArgDesc *adesc,
    void *rvalue,
    void **avalue
) {
    return guest_ffi(
        fn_slot,
        nfixed,
        nargs,
        (uint64_t)(uintptr_t)rdesc,
        (uint64_t)(uintptr_t)adesc,
        (uint64_t)(uintptr_t)rvalue,
        (uint64_t)(uintptr_t)avalue
    );
}

static int32_t dyn_prep_closure_host(
    uint64_t slot,
    uint32_t nargs,
    const ParruFfiArgDesc *rdesc,
    const ParruFfiArgDesc *adesc,
    uint64_t fun_slot,
    void *cif_ptr,
    void *user_data
) {
    return l4_ffi_prep_closure(
        slot,
        nargs,
        (uint64_t)(uintptr_t)rdesc,
        (uint64_t)(uintptr_t)adesc,
        fun_slot,
        (uint64_t)(uintptr_t)cif_ptr,
        (uint64_t)(uintptr_t)user_data
    );
}

static const ParruFfiHostOps kDynFfiOps = {
    dyn_ffi_call_host,
    l4_ffi_alloc_closure_slot,
    dyn_prep_closure_host,
    l4_ffi_free_closure,
};

static void *dyn_dlopen_fn(const char *filename, int flags, char *err_buf, size_t err_cap, int *out_errno) {
    uint64_t ptr = filename ? (uint64_t)(uintptr_t)filename : 0;
    uint64_t len = filename ? (uint64_t)strlen(filename) : 0;
    int64_t h = guest_dlopen(ptr, len, (int32_t)flags, (uint64_t)(uintptr_t)err_buf, (uint64_t)err_cap);
    if (h < 0) {
        if (out_errno) *out_errno = (int)(-h);
        return NULL;
    }
    return (void *)(uintptr_t)h;
}

static void *dyn_dlsym_fn(void *handle, const char *symbol, char *err_buf, size_t err_cap) {
    uint64_t sym_ptr = symbol ? (uint64_t)(uintptr_t)symbol : 0;
    uint64_t sym_len = symbol ? (uint64_t)strlen(symbol) : 0;
    uint64_t addr = l4_dlsym(
        (int64_t)(uintptr_t)handle,
        sym_ptr,
        sym_len,
        (uint64_t)(uintptr_t)err_buf,
        (uint64_t)err_cap
    );
    return (void *)(uintptr_t)addr;
}

static int dyn_dlclose_fn(void *handle) {
    return (int)l4_dlclose((int64_t)(uintptr_t)handle);
}

static const ParruDlopenOps kDynDlopenOps = {
    dyn_dlopen_fn,
    dyn_dlsym_fn,
    dyn_dlclose_fn,
};
#endif

/* ---- Host PatchFS vtable bridge ---- */

static int32_t bridge_open(const char *path, uint32_t flags, int64_t *out_handle) {
    int64_t h = l4_fs_open((uint64_t)(uintptr_t)path, (uint64_t)strlen(path), flags);
    if (h < 0) return (int32_t)h;
    *out_handle = h;
    return 0;
}

static int32_t bridge_close(int64_t handle) { return l4_fs_close(handle); }

static int64_t bridge_read_at(int64_t handle, uint64_t offset, void *buf, uint64_t max_len) {
    CabiReadRet result = {0};
    l4_fs_read(handle, offset, max_len, &result);
    if (result.is_error) return result.payload.error < 0 ? result.payload.error : -EIO;
    CabiSlice ret = result.payload.data;
    if (ret.len > max_len || (ret.len && !ret.ptr)) {
        release_slice(ret);
        return -EIO;
    }
    if (ret.len > 0 && ret.ptr != 0) {
        uint64_t copy = ret.len < max_len ? ret.len : max_len;
        memcpy(buf, (const void *)(uintptr_t)ret.ptr, (size_t)copy);
        release_slice(ret);
        return (int64_t)copy;
    }
    return 0;
}

static int32_t bridge_splice(
    int64_t handle,
    uint64_t offset,
    uint64_t delete_len,
    const void *data,
    uint64_t data_len,
    uint64_t *out_new_size
) {
    int64_t rc = l4_fs_splice(
        handle, offset, delete_len, (uint64_t)(uintptr_t)data, data_len
    );
    if (rc < 0) return (int32_t)rc;
    if (out_new_size) *out_new_size = (uint64_t)rc;
    return 0;
}

static int32_t bridge_truncate(int64_t handle, uint64_t new_size) {
    return l4_fs_truncate(handle, new_size);
}

static int32_t bridge_fdatasync(int64_t handle) {
    return l4_fs_fdatasync(handle);
}

static int32_t bridge_stat_path(const char *path, ParruFsStat *out_stat) {
    CabiStatRet ret = {0};
    l4_fs_stat((uint64_t)(uintptr_t)path, (uint64_t)strlen(path), &ret);
    if (ret.status < 0) return ret.status;
    out_stat->size_bytes = ret.size_bytes;
    out_stat->mtime_ns = ret.mtime_ns;
    out_stat->is_dir = ret.is_dir;
    out_stat->has_conflicts = ret.has_conflicts;
    return 0;
}

static int32_t bridge_stat_handle(int64_t handle, ParruFsStat *out_stat) {
    CabiStatRet ret = {0};
    l4_fs_fstat(handle, &ret);
    if (ret.status < 0) return ret.status;
    out_stat->size_bytes = ret.size_bytes;
    out_stat->mtime_ns = ret.mtime_ns;
    out_stat->is_dir = ret.is_dir;
    out_stat->has_conflicts = ret.has_conflicts;
    return 0;
}

static int32_t bridge_unlink(const char *path) {
    return l4_fs_unlink((uint64_t)(uintptr_t)path, (uint64_t)strlen(path));
}
static int32_t bridge_mkdir(const char *path) {
    return l4_fs_mkdir((uint64_t)(uintptr_t)path, (uint64_t)strlen(path));
}
static int32_t bridge_rmdir(const char *path) {
    return l4_fs_rmdir((uint64_t)(uintptr_t)path, (uint64_t)strlen(path));
}
static int32_t bridge_rename(const char *o, const char *n) {
    return l4_fs_rename(
        (uint64_t)(uintptr_t)o, (uint64_t)strlen(o),
        (uint64_t)(uintptr_t)n, (uint64_t)strlen(n)
    );
}
static int32_t bridge_listdir_count(const char *path, int64_t *out_count) {
    int64_t cnt = l4_fs_listdir_count((uint64_t)(uintptr_t)path, (uint64_t)strlen(path));
    if (cnt < 0) return (int32_t)cnt;
    *out_count = cnt;
    return 0;
}
static int32_t bridge_listdir_entry(
    const char *path, int64_t index, char *name_buf, uint64_t name_cap, int32_t *out_is_dir
) {
    CabiDirEntryRet ret = {0};
    l4_fs_listdir_entry((uint64_t)(uintptr_t)path, (uint64_t)strlen(path), index, &ret);
    if (ret.status < 0 || !name_cap) {
        release_slice((Slice){ret.name_ptr, ret.name_len});
        return ret.status < 0 ? ret.status : -EINVAL;
    }
    if (ret.name_len >= name_cap || !ret.name_ptr || !ret.name_len) {
        release_slice((Slice){ret.name_ptr, ret.name_len});
        return ret.name_len >= name_cap ? -ENAMETOOLONG : -EIO;
    }
    memcpy(name_buf, (const void *)(uintptr_t)ret.name_ptr, (size_t)ret.name_len);
    release_slice((Slice){ret.name_ptr, ret.name_len});
    name_buf[ret.name_len] = '\0';
    *out_is_dir = ret.is_dir;
    return 0;
}
static int64_t bridge_io_write(int32_t kind, const void *data, uint64_t len) {
    return l4_io_write(kind, (uint64_t)(uintptr_t)data, len);
}

/* Only check at Python-safe boundaries. The host owns hard cancellation and
 * deadlines independently of this guest-visible flag. No pending signal can
 * escape into a later turn, even if user code catches KeyboardInterrupt. */
int parru_python_interrupt_checkpoint(void) {
    if (!l4_check_interrupt()) return 0;
    l4_set_interrupt(0);
    PyErr_SetNone(PyExc_KeyboardInterrupt);
    return -1;
}

static int32_t bridge_check_interrupt(void) {
    return (int32_t)l4_check_interrupt();
}

static int64_t bridge_read_stdin(void *buf, uint64_t max_len) {
    CabiSlice ret = {0, 0};
    l4_read_stdin(max_len, &ret);
    if (ret.len > 0 && ret.ptr != 0) {
        uint64_t copy = ret.len < max_len ? ret.len : max_len;
        memcpy(buf, (const void *)(uintptr_t)ret.ptr, (size_t)copy);
        release_slice(ret);
        return (int64_t)copy;
    }
    return 0;
}

static void bridge_sleep_ns(uint64_t ns) {
    l4_sleep_ns(ns);
}

int64_t parru_py_child_spawn(
    const char *argv_json,
    const char *cwd,
    const char *env_json,
    const char *sys_path_json
) {
    return l4_child_spawn(
        (uint64_t)(uintptr_t)argv_json, (uint64_t)strlen(argv_json),
        (uint64_t)(uintptr_t)cwd, (uint64_t)strlen(cwd),
        (uint64_t)(uintptr_t)env_json, (uint64_t)strlen(env_json),
        (uint64_t)(uintptr_t)sys_path_json, (uint64_t)strlen(sys_path_json)
    );
}

int64_t parru_py_child_stdin_write(int64_t handle, const void *data, uint64_t len) {
    return l4_child_stdin_write(handle, (uint64_t)(uintptr_t)data, len);
}

int32_t parru_py_child_stdin_close(int64_t handle) {
    return l4_child_stdin_close(handle);
}

int32_t parru_py_child_poll(int64_t handle) {
    return l4_child_poll(handle);
}

int32_t parru_py_child_cancel(int64_t handle, int32_t signal) {
    return l4_child_cancel(handle, signal);
}

int32_t parru_py_child_wait(
    int64_t handle,
    int32_t *out_exit_code,
    void **out_stdout,
    uint64_t *out_stdout_len,
    void **out_stderr,
    uint64_t *out_stderr_len
) {
    CabiChildWaitRet ret = {0};
    l4_child_wait(handle, &ret);
    if (out_exit_code) *out_exit_code = ret.exit_code;
    if (out_stdout) {
        if (ret.stdout_ptr != 0 && ret.stdout_len > 0) {
            void *copy = malloc((size_t)ret.stdout_len);
            if (copy) memcpy(copy, (const void *)(uintptr_t)ret.stdout_ptr, (size_t)ret.stdout_len);
            *out_stdout = copy;
            if (out_stdout_len) *out_stdout_len = copy ? ret.stdout_len : 0;
        } else {
            *out_stdout = NULL;
            if (out_stdout_len) *out_stdout_len = 0;
        }
    }
    release_slice((Slice){ret.stdout_ptr, ret.stdout_len});
    if (out_stderr) {
        if (ret.stderr_ptr != 0 && ret.stderr_len > 0) {
            void *copy = malloc((size_t)ret.stderr_len);
            if (copy) memcpy(copy, (const void *)(uintptr_t)ret.stderr_ptr, (size_t)ret.stderr_len);
            *out_stderr = copy;
            if (out_stderr_len) *out_stderr_len = copy ? ret.stderr_len : 0;
        } else {
            *out_stderr = NULL;
            if (out_stderr_len) *out_stderr_len = 0;
        }
    }
    release_slice((Slice){ret.stderr_ptr, ret.stderr_len});
    return ret.status;
}

void parru_py_child_free_buf(void *ptr) {
    free(ptr);
}

static const ParruFsOps kHostPatchFsOps = {
    bridge_open,
    bridge_close,
    bridge_read_at,
    bridge_splice,
    bridge_truncate,
    bridge_fdatasync,
    bridge_stat_path,
    bridge_stat_handle,
    bridge_unlink,
    bridge_mkdir,
    bridge_rmdir,
    bridge_rename,
    bridge_listdir_count,
    bridge_listdir_entry,
    bridge_io_write,
};

/* ---- Lazy CPython 3.15.3 runtime state ---- */

static uint64_t g_boot_ns = 0;
static uint64_t g_cells_executed = 0;
static int64_t g_last_value = 0;
static PyObject *g_main_globals = NULL;
static char g_init_err_buf[512];

#if defined(PARRU_SCIENTIFIC_GUEST) || defined(PARRU_DYN_GUEST)
extern void __wasm_call_ctors(void);
static int g_wasm_ctors_done = 0;
#endif

static char *format_active_exception(size_t *out_len);

static int python_init_error(const char *stage) {
    size_t len = 0;
    char *exc = format_active_exception(&len);
    snprintf(g_init_err_buf, sizeof(g_init_err_buf), "CPython %s: %s",
             stage, exc ? exc : "unable to format exception");
    free(exc);
    return -2;
}

static int initialize_python(void) {
#if defined(PARRU_SCIENTIFIC_GUEST) || defined(PARRU_DYN_GUEST)
    if (!g_wasm_ctors_done) {
        g_wasm_ctors_done = 1;
        __wasm_call_ctors();
    }
#endif
    g_init_err_buf[0] = '\0';
    g_boot_ns = l4_monotonic_now_ns();
    parru_l4_fs_set_ops(&kHostPatchFsOps);
    parru_l4_set_monotonic_hook(l4_monotonic_now_ns);
    parru_l4_set_system_clock_hook(parru_system_now_ns);
    parru_l4_set_random_hook(l4_hash_seed_xor);
    parru_l4_set_interrupt_hook(bridge_check_interrupt);
    parru_l4_set_stdin_read_hook(bridge_read_stdin);
    parru_l4_set_sleep_ns_hook(bridge_sleep_ns);
#ifdef PARRU_DYN_GUEST
    parru_ffi_set_host_ops(&kDynFfiOps);
    parru_l4_set_dlopen_ops(&kDynDlopenOps);
#endif
    {
        extern void parru_l4_rtti_init(void) __attribute__((weak));
        if (parru_l4_rtti_init) parru_l4_rtti_init();
    }
    if (parru_sqlite_register_vfs() != 0) {
        snprintf(g_init_err_buf, sizeof(g_init_err_buf), "CPython SQLite VFS registration failed");
        return -1;
    }
    if (!getenv("HOME")) {
        setenv("HOME", "/work", 0);
    }
    if (!getenv("USER")) {
        setenv("USER", "parru", 0);
    }
    if (!getenv("LOGNAME")) {
        setenv("LOGNAME", "parru", 0);
    }
    if (!getenv("TMPDIR")) {
        setenv("TMPDIR", "/tmp", 0);
    }

    PyConfig config;
    PyConfig_InitIsolatedConfig(&config);
    config.write_bytecode = 0;
    config.use_environment = 0;
    config.site_import = 0;
    config.parse_argv = 0;
    config.install_signal_handlers = 0;
    config.module_search_paths_set = 1;
    PyStatus st = PyWideStringList_Append(&config.module_search_paths, L"/lib/python315.zip");
    if (!PyStatus_Exception(st))
        st = PyWideStringList_Append(&config.module_search_paths, L"/lib/site-packages");
    if (!PyStatus_Exception(st))
        st = PyWideStringList_Append(&config.module_search_paths, L"/work");
    if (!PyStatus_Exception(st))
        st = Py_InitializeFromConfig(&config);
    if (PyStatus_Exception(st)) {
        /* PyStatus is available even when CPython failed before a thread state exists. */
        snprintf(
            g_init_err_buf,
            sizeof(g_init_err_buf),
            "cpython init failed: func=%s msg=%s exit=%d",
            st.func ? st.func : "(null)",
            st.err_msg ? st.err_msg : "(null)",
            st.exitcode
        );
        PyConfig_Clear(&config);
        return -1;
    }
    PyConfig_Clear(&config);
    PyObject *main_mod = PyImport_AddModule("__main__");
    if (!main_mod) return python_init_error("loading __main__");
    PyObject *globals = PyModule_GetDict(main_mod);
    if (!globals) return python_init_error("reading __main__ namespace");
    Py_INCREF(globals);
    /* Expose fail-closed process-wait symbols so stdlib `subprocess` / `pytest`
     * can import cleanly while non-Python invocations raise PermissionError (D1-D4),
     * and auto-mount any pure-Python `*.zip` bundles in `/lib/site-packages`. */
    const char *compat_boot =
        "def _parru_boot():\n"
        "    import os as _os, sys as _sys\n"
        "    if not getattr(_os, '__file__', None):\n"
        "        _os.__file__ = '/lib/python315.zip/os.pyc'\n"
        "    def _parru_deny_proc(*_a, **_k):\n"
        "        raise PermissionError('D1: process operations disabled in Parru wasm64 sandbox')\n"
        "    for _n in ('waitpid', 'waitstatus_to_exitcode', 'WIFSTOPPED', 'WSTOPSIG'):\n"
        "        if not hasattr(_os, _n):\n"
        "            setattr(_os, _n, _parru_deny_proc)\n"
        "    if not hasattr(_os, 'WNOHANG'):\n"
        "        _os.WNOHANG = 1\n"
        "    try:\n"
        "        _sp = '/lib/site-packages'\n"
        "        if _os.path.isdir(_sp):\n"
        "            _zips = sorted(_sp + '/' + _e for _e in _os.listdir(_sp) if _e.endswith('.zip'))\n"
        "            if _zips:\n"
        "                _idx = _sys.path.index(_sp) if _sp in _sys.path else len(_sys.path)\n"
        "                for _z in reversed(_zips):\n"
        "                    if _z not in _sys.path:\n"
        "                        _sys.path.insert(_idx, _z)\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
#ifdef PARRU_SCIENTIFIC_GUEST
        "    import _parru_l4 as _l4\n"
        "    import importlib.machinery as _im\n"
        "    _sci_names = frozenset(_l4.sci_ext_names())\n"
        "    class _ParruSciExtLoader:\n"
        "        def create_module(self, spec):\n"
        "            return _l4.sci_ext_create(spec)\n"
        "        def exec_module(self, module):\n"
        "            _l4.sci_ext_exec(module)\n"
        "    class _ParruSciExtFinder:\n"
        "        _loader = _ParruSciExtLoader()\n"
        "        def find_spec(self, fullname, path, target=None):\n"
        "            if fullname in _sci_names:\n"
        "                return _im.ModuleSpec(fullname, self._loader, origin='parru-sci-builtin')\n"
        "            return None\n"
        "    _sys.meta_path.insert(0, _ParruSciExtFinder())\n"
#elif defined(PARRU_DYN_GUEST)
        "    import _parru_l4 as _l4\n"
        "    import importlib as _il\n"
        "    import importlib.machinery as _im\n"
        "    class _ParruSciExtLoader:\n"
        "        def create_module(self, spec):\n"
        "            return _l4.sci_ext_create(spec)\n"
        "        def exec_module(self, module):\n"
        "            _l4.sci_ext_exec(module)\n"
        "    class _ParruSciExtFinder:\n"
        "        _loader = _ParruSciExtLoader()\n"
        "        def find_spec(self, fullname, path, target=None):\n"
        "            if _l4.sci_ext_has(fullname):\n"
        "                return _im.ModuleSpec(fullname, self._loader, origin='parru-dylink-builtin')\n"
        "            return None\n"
        "    class _ParruAutoLinkFinder:\n"
        "        _in_progress = set()\n"
        "        _allowed = ('numpy', 'scipy')\n"
        "        def find_spec(self, fullname, path, target=None):\n"
        "            if not _l4.auto_link_enabled():\n"
        "                return None\n"
        "            top = fullname.split('.', 1)[0]\n"
        "            if top not in self._allowed or top in self._in_progress:\n"
        "                return None\n"
        "            self._in_progress.add(top)\n"
        "            try:\n"
        "                _l4.link_bundle(top)\n"
        "            except (PermissionError, ModuleNotFoundError, RuntimeError):\n"
        "                return None\n"
        "            finally:\n"
        "                self._in_progress.discard(top)\n"
        "            _il.invalidate_caches()\n"
        "            return _im.PathFinder.find_spec(fullname, path, target)\n"
        "    _sys.meta_path.insert(0, _ParruSciExtFinder())\n"
        "    _sys.meta_path.append(_ParruAutoLinkFinder())\n"
#endif
        "    import parru_http as _th\n"
        "    _th.install_hooks()\n"
        "_parru_boot()\n"
        "del _parru_boot\n";
    PyObject *boot_co = Py_CompileString(compat_boot, "<parru-boot>", Py_file_input);
    PyObject *boot_res = boot_co ? PyEval_EvalCode(boot_co, globals, globals) : NULL;
    Py_XDECREF(boot_co);
    if (!boot_res) {
        Py_DECREF(globals);
        return python_init_error("bootstrap");
    }
    Py_DECREF(boot_res);
#ifdef PARRU_DYN_GUEST
    for (size_t i = 0; i < g_pending_zip_count; i++) {
        if (append_sys_path_and_invalidate(g_pending_zips[i]) < 0) {
            Py_DECREF(globals);
            return python_init_error("installing pending site ZIP");
        }
    }
#endif
    g_main_globals = globals;
    return 0;
}

static int ensure_python_initialized(void) {
    if (g_py_ready) return 0;
    /* Retrying partial Py_InitializeFromConfig or executing partially installed
     * hooks in the same store is unsafe. Preserve the first failure verbatim. */
    if (g_init_rc) return g_init_rc;
    g_init_rc = 1;
    g_init_rc = initialize_python();
#ifdef PARRU_DYN_GUEST
    clear_pending_zips();
#endif
    g_py_ready = g_init_rc == 0;
    return g_init_rc;
}

typedef struct {
    int32_t ok;             /* 0 = ok, 1 = python exception / error */
    int32_t _pad;
    uint64_t cell_id;
    uint64_t execution_count;
    int64_t value;
    uint64_t stdout_ptr;
    uint64_t stdout_len;
    uint64_t stderr_ptr;
    uint64_t stderr_len;
    uint64_t summary_ptr;
    uint64_t summary_len;
} EvalNativeRet;

static EvalNativeRet g_eval_ret;

static char *dup_cabi_str(const char *s, size_t len, uint64_t *out_len) {
    if (!s || len == 0) {
        *out_len = 0;
        return NULL;
    }
    char *dst = (char *)cabi_realloc(0, 0, 1, len);
    if (dst) {
        memcpy(dst, s, len);
        *out_len = (uint64_t)len;
    } else {
        *out_len = 0;
    }
    return dst;
}

static char *format_active_exception(size_t *out_len) {
    PyObject *exc = PyErr_GetRaisedException();
    if (!exc) {
        const char *m = "unknown python error";
        *out_len = strlen(m);
        return strdup(m);
    }
    PyObject *type_name = PyObject_GetAttrString((PyObject *)Py_TYPE(exc), "__name__");
    PyObject *msg_obj = PyObject_Str(exc);
    const char *tn = type_name ? PyUnicode_AsUTF8(type_name) : "Exception";
    const char *ms = msg_obj ? PyUnicode_AsUTF8(msg_obj) : "";
    if (!tn) tn = "Exception";
    if (!ms) ms = "<unprintable exception>";
    PyErr_Clear();
    size_t need = strlen(tn) + 2 + strlen(ms) + 1;
    char *out = (char *)malloc(need);
    if (out) {
        snprintf(out, need, "%s: %s", tn, ms);
        *out_len = strlen(out);
    } else {
        *out_len = 0;
    }
    Py_XDECREF(type_name);
    Py_XDECREF(msg_obj);
    Py_DECREF(exc);
    return out;
}

static PyObject *g_ensure_std_code = NULL;
static PyObject *g_ast_parse_fn = NULL;
static PyObject *g_ast_expr_cls = NULL;
static PyObject *g_ast_expression_cls = NULL;
static PyObject *g_ast_fix_missing_fn = NULL;
static PyObject *g_builtin_compile_fn = NULL;
static PyObject *g_str_closed = NULL;
static PyObject *g_str_body = NULL;
static PyObject *g_str_value = NULL;
static PyObject *g_str_exec_mode = NULL;
static PyObject *g_str_eval_mode = NULL;

static int stream_is_open(const char *attr) {
    PyObject *st = PySys_GetObject(attr);
    if (!st || st == Py_None) {
        return 0;
    }
    if (!g_str_closed) {
        g_str_closed = PyUnicode_InternFromString("closed");
        if (!g_str_closed) {
            PyErr_Clear();
            return 0;
        }
    }
    PyObject *closed = PyObject_GetAttr(st, g_str_closed);
    if (!closed) {
        PyErr_Clear();
        return 1;
    }
    int is_closed = PyObject_IsTrue(closed);
    Py_DECREF(closed);
    if (is_closed < 0) {
        PyErr_Clear();
        return 1;
    }
    return is_closed == 0;
}

static void ensure_std_streams_fast(void) {
    if (stream_is_open("stdout") && stream_is_open("stderr")) {
        return;
    }
    if (!g_ensure_std_code) {
        const char *ensure_std_code =
            "def _parru_ensure_std():\n"
            "    import io as _io, sys as _sys\n"
            "    for _fd, _attr in ((1, 'stdout'), (2, 'stderr')):\n"
            "        _cur = getattr(_sys, _attr, None)\n"
            "        if _cur is None or getattr(_cur, 'closed', False):\n"
            "            _wrap = _io.TextIOWrapper(\n"
            "                _io.BufferedWriter(_io.FileIO(_fd, 'wb', closefd=False)),\n"
            "                encoding='utf-8', errors='surrogateescape', line_buffering=True,\n"
            "            )\n"
            "            setattr(_sys, _attr, _wrap)\n"
            "            setattr(_sys, '__' + _attr + '__', _wrap)\n"
            "_parru_ensure_std()\n"
            "del _parru_ensure_std\n";
        g_ensure_std_code = Py_CompileString(ensure_std_code, "<parru-std>", Py_file_input);
        if (!g_ensure_std_code) {
            PyErr_Clear();
            return;
        }
    }
    PyObject *std_res = PyEval_EvalCode(g_ensure_std_code, g_main_globals, g_main_globals);
    if (!std_res) {
        PyErr_Clear();
    } else {
        Py_DECREF(std_res);
    }
}

static int ensure_ast_helpers(void) {
    if (g_ast_parse_fn && g_ast_expr_cls && g_ast_expression_cls && g_ast_fix_missing_fn && g_builtin_compile_fn) {
        return 1;
    }
    PyObject *ast_mod = PyImport_ImportModule("ast");
    if (!ast_mod) {
        PyErr_Clear();
        return 0;
    }
    if (!g_ast_parse_fn) g_ast_parse_fn = PyObject_GetAttrString(ast_mod, "parse");
    if (!g_ast_expr_cls) g_ast_expr_cls = PyObject_GetAttrString(ast_mod, "Expr");
    if (!g_ast_expression_cls) g_ast_expression_cls = PyObject_GetAttrString(ast_mod, "Expression");
    if (!g_ast_fix_missing_fn) g_ast_fix_missing_fn = PyObject_GetAttrString(ast_mod, "fix_missing_locations");
    Py_DECREF(ast_mod);
    if (!g_builtin_compile_fn) {
        PyObject *builtins = PyEval_GetBuiltins();
        PyObject *c = builtins ? PyDict_GetItemString(builtins, "compile") : NULL;
        if (c) {
            Py_INCREF(c);
            g_builtin_compile_fn = c;
        }
    }
    if (!g_str_body) g_str_body = PyUnicode_InternFromString("body");
    if (!g_str_value) g_str_value = PyUnicode_InternFromString("value");
    if (!g_str_exec_mode) g_str_exec_mode = PyUnicode_InternFromString("exec");
    if (!g_str_eval_mode) g_str_eval_mode = PyUnicode_InternFromString("eval");
    if (!g_ast_parse_fn || !g_ast_expr_cls || !g_ast_expression_cls || !g_ast_fix_missing_fn || !g_builtin_compile_fn ||
        !g_str_body || !g_str_value || !g_str_exec_mode || !g_str_eval_mode) {
        PyErr_Clear();
        return 0;
    }
    return 1;
}

__attribute__((visibility("default"), export_name("parru:repl/session@0.2.0#eval-named")))
EvalNativeRet *eval_named(uint64_t cell_id, uint64_t code_ptr, uint64_t code_len,
                          uint64_t filename_ptr, uint64_t filename_len) {
    release_slice((Slice){g_eval_ret.summary_ptr, g_eval_ret.summary_len});
    memset(&g_eval_ret, 0, sizeof(g_eval_ret));
    g_eval_ret.cell_id = cell_id;

    char stack_code[4096];
    int heap_code = 0;
    char *code = stack_code;
    if ((size_t)code_len + 1 > sizeof(stack_code)) {
        code = (char *)malloc((size_t)code_len + 1);
        if (!code) {
            const char *err = "MemoryError: out of guest memory";
            g_eval_ret.ok = 1;
            g_eval_ret.summary_ptr = (uint64_t)(uintptr_t)dup_cabi_str(err, strlen(err), &g_eval_ret.summary_len);
            return &g_eval_ret;
        }
        heap_code = 1;
    }
    if (code_len > 0 && code_ptr != 0) {
        memcpy(code, (const void *)(uintptr_t)code_ptr, (size_t)code_len);
    }
    code[code_len] = '\0';

    int init_rc = ensure_python_initialized();
    if (init_rc != 0) {
        if (heap_code) free(code);
        const char *err = g_init_err_buf[0] ? g_init_err_buf : "cpython 3.15.3 initialization failed";
        g_eval_ret.ok = 1;
        g_eval_ret.summary_ptr = (uint64_t)(uintptr_t)dup_cabi_str(err, strlen(err), &g_eval_ret.summary_len);
        return &g_eval_ret;
    }

    if (l4_check_interrupt()) {
        if (heap_code) free(code);
        l4_set_interrupt(0);
        const char *err = "KeyboardInterrupt: cell cancelled before execution";
        g_eval_ret.ok = 1;
        g_eval_ret.summary_ptr = (uint64_t)(uintptr_t)dup_cabi_str(err, strlen(err), &g_eval_ret.summary_len);
        return &g_eval_ret;
    }

    ensure_std_streams_fast();

    g_cells_executed++;
    g_eval_ret.execution_count = g_cells_executed;

    /* Try compiling as pure expression first (fast path; zero ast import).
     * Otherwise use cached ast.parse helpers to split trailing ast.Expr for REPL parity
     * across multi-statement cells (e.g., `assert ...; 7`) and compile non-Expr trees once. */
    PyObject *res = NULL;
    PyObject *filename = filename_len
        ? PyUnicode_DecodeUTF8((const char *)(uintptr_t)filename_ptr, (Py_ssize_t)filename_len, "strict")
        : PyUnicode_FromString("<cell>");
    if (memchr(code, 0, (size_t)code_len)) {
        Py_CLEAR(filename);
        PyErr_SetString(PyExc_SyntaxError, "source code string cannot contain null bytes");
    }
    PyObject *co = filename
        ? Py_CompileStringObject(code, filename, Py_eval_input, NULL, -1) : NULL;
    if (co) {
        res = PyEval_EvalCode(co, g_main_globals, g_main_globals);
        Py_DECREF(co);
    } else if (filename) {
        PyErr_Clear();
        int handled = 0;
        if (ensure_ast_helpers()) {
            PyObject *code_obj = PyUnicode_FromStringAndSize(code, (Py_ssize_t)code_len);
            PyObject *tree = code_obj
                ? PyObject_CallFunctionObjArgs(g_ast_parse_fn, code_obj, filename, g_str_exec_mode, NULL)
                : NULL;
            Py_XDECREF(code_obj);
            if (!tree) {
                /* Preserve SyntaxError / parse failure for normal exception formatting. */
                handled = 1;
            } else {
                PyObject *body = PyObject_GetAttr(tree, g_str_body);
                if (body && PyList_Check(body) && PyList_GET_SIZE(body) > 0) {
                    Py_ssize_t n = PyList_GET_SIZE(body);
                    PyObject *last = PyList_GET_ITEM(body, n - 1);
                    if (PyObject_IsInstance(last, g_ast_expr_cls) == 1) {
                        handled = 1;
                        Py_INCREF(last);
                        if (PyList_SetSlice(body, n - 1, n, NULL) == 0) {
                            int prefix_ok = 1;
                            if (PyList_GET_SIZE(body) > 0) {
                                PyObject *prefix_co = PyObject_CallFunctionObjArgs(
                                    g_builtin_compile_fn, tree, filename, g_str_exec_mode, NULL);
                                if (!prefix_co) {
                                    prefix_ok = 0;
                                } else {
                                    PyObject *prefix_res = PyEval_EvalCode(prefix_co, g_main_globals, g_main_globals);
                                    Py_DECREF(prefix_co);
                                    if (!prefix_res) {
                                        prefix_ok = 0;
                                    } else {
                                        Py_DECREF(prefix_res);
                                    }
                                }
                            }
                            if (prefix_ok) {
                                PyObject *val_node = PyObject_GetAttr(last, g_str_value);
                                if (val_node) {
                                    PyObject *expr_tree = PyObject_CallFunctionObjArgs(g_ast_expression_cls, val_node, NULL);
                                    Py_DECREF(val_node);
                                    if (expr_tree) {
                                        PyObject *fixed = PyObject_CallFunctionObjArgs(g_ast_fix_missing_fn, expr_tree, NULL);
                                        if (fixed) {
                                            Py_DECREF(fixed);
                                            PyObject *expr_co = PyObject_CallFunctionObjArgs(
                                                g_builtin_compile_fn, expr_tree, filename, g_str_eval_mode, NULL);
                                            if (expr_co) {
                                                res = PyEval_EvalCode(expr_co, g_main_globals, g_main_globals);
                                                Py_DECREF(expr_co);
                                            }
                                        }
                                        Py_DECREF(expr_tree);
                                    }
                                }
                            }
                        }
                        Py_DECREF(last);
                    } else {
                        /* Compile parsed AST directly once (avoids re-parsing string). */
                        handled = 1;
                        PyObject *file_co = PyObject_CallFunctionObjArgs(
                            g_builtin_compile_fn, tree, filename, g_str_exec_mode, NULL);
                        if (file_co) {
                            res = PyEval_EvalCode(file_co, g_main_globals, g_main_globals);
                            Py_DECREF(file_co);
                        }
                    }
                }
                Py_XDECREF(body);
                Py_DECREF(tree);
            }
        }
        if (!handled) {
            PyObject *file_co = Py_CompileStringObject(code, filename, Py_file_input, NULL, -1);
            if (file_co) {
                res = PyEval_EvalCode(file_co, g_main_globals, g_main_globals);
                Py_DECREF(file_co);
            }
        }
    }

    Py_XDECREF(filename);
    char *summary = NULL;
    size_t summary_len = 0;
    if (res != NULL) {
        if (res != Py_None) {
            if (PyLong_Check(res)) {
                g_last_value = (int64_t)PyLong_AsLongLong(res);
                if (PyErr_Occurred()) PyErr_Clear();
            }
            PyObject *repr_obj = PyObject_Repr(res);
            if (repr_obj) {
                Py_ssize_t rlen = 0;
                const char *rstr = PyUnicode_AsUTF8AndSize(repr_obj, &rlen);
                if (rstr && rlen > 0) {
                    summary = (char *)malloc((size_t)rlen + 1);
                    if (summary) {
                        memcpy(summary, rstr, (size_t)rlen);
                        summary[rlen] = '\0';
                        summary_len = (size_t)rlen;
                    } else {
                        PyErr_NoMemory();
                    }
                }
                Py_DECREF(repr_obj);
            }
        }
        Py_DECREF(res);
    }
    if (!res || PyErr_Occurred()) {
        free(summary);
        summary = format_active_exception(&summary_len);
        g_eval_ret.ok = 1;
    } else {
        g_eval_ret.ok = 0;
        g_eval_ret.value = g_last_value;
    }

    /* Flush live fd-backed stdio streams so all buffered bytes reach l4_io_write. */
    const char *flush_attrs[4] = {"stdout", "stderr", "__stdout__", "__stderr__"};
    for (int fi = 0; fi < 4; fi++) {
        PyObject *st_obj = PySys_GetObject(flush_attrs[fi]);
        if (st_obj && st_obj != Py_None) {
            PyObject *fl = PyObject_CallMethod(st_obj, "flush", NULL);
            if (!fl && g_eval_ret.ok == 0) {
                free(summary);
                summary = format_active_exception(&summary_len);
                g_eval_ret.ok = 1;
            } else if (!fl) {
                PyErr_Clear();
            } else {
                Py_DECREF(fl);
            }
        }
    }

    if (summary && summary_len > 0) {
        g_eval_ret.summary_ptr = (uint64_t)(uintptr_t)dup_cabi_str(summary, summary_len, &g_eval_ret.summary_len);
        if (!g_eval_ret.summary_ptr) g_eval_ret.ok = 1;
    }

    free(summary);
    if (heap_code) free(code);
    return &g_eval_ret;
}

__attribute__((visibility("default"), export_name("parru:repl/session@0.2.0#eval-native")))
EvalNativeRet *eval_native(uint64_t cell_id, uint64_t code_ptr, uint64_t code_len) {
    return eval_named(cell_id, code_ptr, code_len, 0, 0);
}

__attribute__((visibility("default"), export_name("parru:repl/session@0.2.0#cancel")))
uint32_t repl_cancel(uint64_t cell_id) {
    /* Only the private pre-warm turn (id 0) can latch a guest interrupt.
     * The host owns the active cell and cancels it out of band. */
    if (cell_id != 0) return 0;
    l4_set_interrupt(1);
    return 1;
}

__attribute__((visibility("default"), export_name("parru:repl/session@0.2.0#reset-state")))
uint32_t repl_reset_state(uint32_t clear_namespace) {
    if (clear_namespace && g_py_ready && g_main_globals) {
        PyObject *builtins = PyDict_GetItemString(g_main_globals, "__builtins__");
        Py_XINCREF(builtins);
        PyDict_Clear(g_main_globals);
        if (builtins) {
            PyDict_SetItemString(g_main_globals, "__builtins__", builtins);
            Py_DECREF(builtins);
        }
        PyObject *main_name = PyUnicode_FromString("__main__");
        if (main_name) {
            PyDict_SetItemString(g_main_globals, "__name__", main_name);
            Py_DECREF(main_name);
        }
        PyDict_SetItemString(g_main_globals, "__doc__", Py_None);
        PyDict_SetItemString(g_main_globals, "__package__", Py_None);
        g_last_value = 0;
    }
    return 0;
}

typedef struct {
    uint64_t uptime_ns;
    uint64_t cells_executed;
    int64_t last_value;
    uint64_t linear_memory_bytes;
    uint64_t heap_allocated_bytes;
    uint64_t heap_capacity_bytes;
} TelemetryRet;

static TelemetryRet g_tel_ret;

__attribute__((visibility("default"), export_name("parru:repl/session@0.2.0#telemetry-native")))
TelemetryRet *repl_telemetry_native(void) {
    ParruHeapStats hs = {0};
    parru_heap_stats(&hs);
    uint64_t now = l4_monotonic_now_ns();
    g_tel_ret.uptime_ns = g_boot_ns > 0 && now >= g_boot_ns ? (now - g_boot_ns) : 0;
    g_tel_ret.cells_executed = g_cells_executed;
    g_tel_ret.last_value = g_last_value;
    g_tel_ret.linear_memory_bytes = (uint64_t)__builtin_wasm_memory_size(0) * PARRU_WASM_PAGE_BYTES;
    g_tel_ret.heap_allocated_bytes = hs.allocated_bytes;
    g_tel_ret.heap_capacity_bytes = hs.capacity_bytes;
    return &g_tel_ret;
}

/* Stackful parru:repl/session@0.3.0 adapters. */
static void unit_return(void (*ret)(I, I, L, L), I code, const char *msg) {
    if (delivered_cancel) {
        cm_task_cancel();
        return;
    }
    ret(msg != NULL, code, PTR(msg), msg ? strlen(msg) : 0);
}

EXPORT("session-init-session")
void session_init_session(void) {
    delivered_cancel = 0;
    int rc = ensure_python_initialized();
#ifdef PARRU_DYN_GUEST
    if (!rc && mailbox_head == 1ULL) {
        mailbox_head = 0;
        J lrc = parru_guest_link_bundle(0, 0);
        unit_return(cm_return_init_session, 2, lrc ? "host link continuation failed" : NULL);
        return;
    }
#endif
    unit_return(cm_return_init_session, 2, rc ? (g_init_err_buf[0] ? g_init_err_buf : "CPython initialization failed") : NULL);
}

EXPORT("session-eval-cell")
void session_eval_cell(L id, L cp, L cn, I hasfile, L fp, L fn, I haschan, L tp, L tn, I history,
                       I silent) {
    ParruEvalRet r = {0};
    delivered_cancel = 0;
    L start = l4_monotonic_now_ns();
    if (active || haschan || cn >= INT64_MAX || fn > INT64_MAX) {
        r.tag = 1;
        r.u.err.code = active ? 0 : 1;
        r.u.err.message = literal(active ? "busy" : "invalid input or unbound channel");
    } else {
        active = 1;
        active_id = id;
        EvalNativeRet *v = eval_named(id, cp, cn, hasfile ? fp : 0, hasfile ? fn : 0);
        ParruEvalResponse *o = &r.u.ok;
        o->id = id;
        o->count = v->execution_count;
        o->value = v->value;
        o->succeeded = !v->ok;
        o->summary = (Slice){v->summary_ptr, v->summary_len};
        o->out = (Slice){v->stdout_ptr, v->stdout_len};
        o->err = (Slice){v->stderr_ptr, v->stderr_len};
        if (!v->ok && !silent && v->summary_len) o->repr = (OptSlice){1, o->summary};
        if (v->ok) {
            o->exception.has = 1;
            ParruException *e = &o->exception.value;
            char *p = MEM(v->summary_ptr);
            char *sep = v->summary_len ? memchr(p, ':', v->summary_len) : NULL;
            e->type = sep ? (Slice){PTR(p), sep - p} : literal("Exception");
            e->message = o->summary;
            if (sep) {
                L skip = (L)(sep - p) + 1;
                if (skip < v->summary_len && p[skip] == ' ') ++skip;
                e->message = (Slice){PTR(p + skip), v->summary_len - skip};
            }
            e->interrupted =
                e->type.len == 17 && !memcmp(MEM(e->type.ptr), "KeyboardInterrupt", 17);
            o->cancelled = e->interrupted;
        }
        if (history && g_main_globals) {
            PyObject *in = PyDict_GetItemString(g_main_globals, "In");
            if (!in) {
                PyObject *x = PyList_New(0);
                if (x) {
                    PyDict_SetItemString(g_main_globals, "In", x);
                    Py_DECREF(x);
                }
                in = PyDict_GetItemString(g_main_globals, "In");
            }
            PyObject *x = PyUnicode_DecodeUTF8(MEM(cp), cn, "strict");
            if (x && in && PyList_Check(in)) PyList_Append(in, x);
            Py_XDECREF(x);
            PyErr_Clear();
        }
        L end = l4_monotonic_now_ns();
        o->elapsed = end >= start ? end - start : 0;
        active = 0;
    }
    release_slice((Slice){cp, cn});
    if (hasfile) release_slice((Slice){fp, fn});
    if (haschan) release_slice((Slice){tp, tn});
    if (delivered_cancel)
        cm_task_cancel();
    else
        cm_return_eval_cell(PTR(&r));
    if (!r.tag) {
        release_slice(r.u.ok.summary);
        g_eval_ret.summary_ptr = g_eval_ret.summary_len = 0;
    }
}

EXPORT("session-complete")
void session_complete(L p, L n, I cursor) {
    delivered_cancel = 0;
    I start = cursor;
    char *s = MEM(p);
    PyObject *keys = NULL;
    ParruCompletionItem *items = NULL;
    L used = 0;
    if (!g_main_globals) {
        Slice msg = literal("session not initialized");
        cm_return_complete(1, 2, msg.ptr, msg.len, 0);
        goto done;
    }
    if (cursor > n) goto fail;
    while (start) {
        B c = s[start - 1];
        if (!(c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') || c >= 128))
            break;
        --start;
    }
    keys = PyDict_Keys(g_main_globals);
    if (!keys) goto fail;
    items = calloc(4096, sizeof(*items));
    if (!items) goto fail;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(keys) && used < 4096; i++) {
        PyObject *k = PyList_GET_ITEM(keys, i);
        if (!PyUnicode_Check(k)) continue;
        Py_ssize_t len;
        const char *v = PyUnicode_AsUTF8AndSize(k, &len);
        if (!v) {
            PyErr_Clear();
            continue;
        }
        if ((L)len >= cursor - start && (!cursor || !memcmp(v, s + start, cursor - start))) {
            items[used].text = (Slice){PTR(v), len};
            items[used++].kind = 3;
        }
    }
    cm_return_complete(0, start, cursor, PTR(items), used);
    goto done;
fail:
    PyErr_Clear();
    cm_return_complete(1, 1, PTR("completion failed"), 17, 0);
done:
    free(items);
    Py_XDECREF(keys);
    release_slice((Slice){p, n});
}

EXPORT("session-inspect")
void session_inspect(L p, L n, I detail) {
    ParruInspectRet r = {0};
    PyObject *key = NULL, *doc = NULL;
    delivered_cancel = 0;
    ParruInspection *o = &r.u.ok;
    o->name = (Slice){p, n};
    if (!g_main_globals) {
        r.tag = 1;
        r.u.err.code = 2;
        r.u.err.message = literal("session not initialized");
        cm_return_inspect(PTR(&r));
        release_slice((Slice){p, n});
        return;
    }
    if (n <= PY_SSIZE_T_MAX) key = PyUnicode_DecodeUTF8(MEM(p), n, "strict");
    PyObject *v = key ? PyDict_GetItemWithError(g_main_globals, key) : NULL;
    Py_XINCREF(v);
    if (v) {
        o->found = 1;
        o->type = (OptSlice){1, literal(Py_TYPE(v)->tp_name)};
        doc = PyObject_GetAttrString(v, "__doc__");
        if (doc && PyUnicode_Check(doc)) {
            Py_ssize_t z;
            const char *q = PyUnicode_AsUTF8AndSize(doc, &z);
            if (q) o->doc = (OptSlice){1, {PTR(q), z}};
        }
    }
    (void)detail;
    PyErr_Clear();
    if (delivered_cancel)
        cm_task_cancel();
    else
        cm_return_inspect(PTR(&r));
    Py_XDECREF(doc);
    Py_XDECREF(v);
    Py_XDECREF(key);
    release_slice((Slice){p, n});
}

EXPORT("session-reset-state")
void session_reset_state(I ns, I history, I gc, I unload) {
    delivered_cancel = 0;
    if (active || unload) {
        unit_return(cm_return_reset_state, active ? 0 : 1,
                    active ? "busy" : "host bundle eviction required");
        return;
    }
    repl_reset_state(ns);
    if (history && g_main_globals) {
        const char *names[] = {"In", "Out", "_"};
        for (I i = 0; i < 3; i++) {
            PyDict_DelItemString(g_main_globals, names[i]);
            PyErr_Clear();
        }
    }
    if (gc && g_py_ready) PyGC_Collect();
    unit_return(cm_return_reset_state, 0, NULL);
}

EXPORT("session-cancel")
L session_cancel(I has_id, L id) {
    static ParruCancelRet r;
    memset(&r, 0, sizeof(r));
    if (!active || (has_id && id != active_id))
        r.u.ok = 1;
    else if (l4_check_interrupt())
        r.u.ok = 2;
    else
        l4_set_interrupt(1);
    return PTR(&r);
}

EXPORT("session-telemetry")
L session_telemetry(void) {
    static ParruSessionTelemetry t;
    static ParruArena arena;
    TelemetryRet *v = repl_telemetry_native();
    ParruHeapStats h = {0};
    parru_heap_stats(&h);
    arena = (ParruArena){literal("cpython"), h.allocated_bytes, h.capacity_bytes, h.peak_bytes,
                          h.live_allocations};
    t = (ParruSessionTelemetry){.uptime = v->uptime_ns,
                                 .cells = v->cells_executed,
                                 .tasks = active,
                                 .memory = v->linear_memory_bytes,
                                 .arenas = {PTR(&arena), 1}};
    return PTR(&t);
}
