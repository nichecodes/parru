#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>
#include <parru_l4_cont.h>

/* Shared single-instance mode flag exported by parru-cpython-dyn*.wasm. */
int32_t __parru_cont_mode = PARRU_CONT_NORMAL;

int32_t parru_l4_cont_get_mode(void) {
    return __parru_cont_mode;
}

void parru_l4_cont_set_mode(int32_t mode) {
    __parru_cont_mode = mode;
}

/* ---- Cooperative Itanium C++ ABI exception runtime ---- */

#define EXN_INLINE_CAP 256UL
#define EXN_MAGIC 0x4C3445584E484452UL

typedef struct ExnHeader {
    uint64_t magic;
    void *type_info;
    void (*destructor)(void *);
    uint64_t refcount;
    size_t thrown_size;
    uint32_t is_emergency;
    uint32_t is_dependent;
    void *primary_obj;
    void *adjusted_ptr;
    struct ExnHeader *next_caught;
    uint8_t inline_buf[EXN_INLINE_CAP];
    void *heap_obj;
} ExnHeader;

static ExnHeader g_exn_slots[PARRU_MAX_EXN_SLOTS];
static uint8_t g_exn_used[PARRU_MAX_EXN_SLOTS];
static ExnHeader g_emergency_slot;
static uint8_t g_emergency_used = 0;

static void *g_active_unwind_obj = NULL;
static void *g_catch_stack[PARRU_MAX_CATCH_DEPTH];
static uint32_t g_catch_depth = 0;
static uint32_t g_uncaught_count = 0;
static uint64_t g_exn_total_allocs = 0;
static uint64_t g_exn_total_frees = 0;
static uint64_t g_exn_emergency_uses = 0;

static ParruTerminateFn g_terminate_fn = NULL;
static int32_t (*g_rtti_matcher)(const void *thrown_ti, const void *catch_ti, void **obj_ptr) = NULL;
static void *(*g_bad_alloc_ctor)(void *slot, size_t cap) = NULL;
static const void *g_bad_alloc_ti = NULL;

/* Default weak SP hooks (overridden when linked with parru_l4_sp_w64.s or runtime hook). */
#if !defined(__wasm64__)
static uint64_t (*g_sp_get_hook)(void) = NULL;
static void (*g_sp_set_hook)(uint64_t) = NULL;
#endif

void parru_l4_cont_set_sp_hooks(uint64_t (*get_sp)(void), void (*set_sp)(uint64_t)) {
#if !defined(__wasm64__)
    g_sp_get_hook = get_sp;
    g_sp_set_hook = set_sp;
#else
    (void)get_sp;
    (void)set_sp;
#endif
}

#if !defined(__wasm64__)
__attribute__((weak)) uint64_t parru_l4_cont_read_sp(void) {
    if (g_sp_get_hook != NULL) {
        return g_sp_get_hook();
    }
    return 0;
}

__attribute__((weak)) void parru_l4_cont_write_sp(uint64_t sp) {
    if (g_sp_set_hook != NULL) {
        g_sp_set_hook(sp);
    }
}
#endif

__attribute__((noinline)) int64_t parru_l4_call_on_stack(
    uint64_t new_sp, ParruContEntryFn fn, void *arg, int64_t val
) {
    uint64_t prev = parru_l4_cont_read_sp();
    if (new_sp != 0 && prev != 0) {
        parru_l4_cont_write_sp(new_sp);
    }
    int64_t res = fn(arg, val);
    if (new_sp != 0 && prev != 0) {
        parru_l4_cont_write_sp(prev);
    }
    return res;
}

void parru_l4_eh_set_rtti_matcher(
    int32_t (*matcher)(const void *thrown_ti, const void *catch_ti, void **obj_ptr)
) {
    g_rtti_matcher = matcher;
}

void parru_l4_eh_set_bad_alloc_hook(void *(*alloc_bad_alloc)(void *slot, size_t cap), const void *ti) {
    g_bad_alloc_ctor = alloc_bad_alloc;
    g_bad_alloc_ti = ti;
}

ParruTerminateFn parru_l4_set_terminate(ParruTerminateFn fn) {
    ParruTerminateFn old = g_terminate_fn;
    g_terminate_fn = fn;
    return old;
}

ParruTerminateFn parru_l4_get_terminate(void) {
    return g_terminate_fn;
}

void parru_l4_terminate(void) {
    if (g_terminate_fn != NULL) {
        g_terminate_fn();
    }
    abort();
}

static ExnHeader *header_from_obj(void *obj) {
    if (obj == NULL) {
        return NULL;
    }
    if (g_emergency_used && (obj == g_emergency_slot.inline_buf || obj == g_emergency_slot.heap_obj)) {
        return &g_emergency_slot;
    }
    for (uint32_t i = 0; i < PARRU_MAX_EXN_SLOTS; i++) {
        if (!g_exn_used[i]) {
            continue;
        }
        ExnHeader *h = &g_exn_slots[i];
        if (obj == h->inline_buf || (h->heap_obj != NULL && obj == h->heap_obj)) {
            return h;
        }
    }
    return NULL;
}

static void *exn_payload_ptr(ExnHeader *h) {
    return h->heap_obj != NULL ? h->heap_obj : (void *)h->inline_buf;
}

static void release_header_slot(ExnHeader *h) {
    if (h == NULL || h->magic != EXN_MAGIC) {
        return;
    }
    if (h->is_emergency) {
        h->magic = 0;
        h->type_info = NULL;
        h->destructor = NULL;
        h->refcount = 0;
        h->thrown_size = 0;
        h->heap_obj = NULL;
        memset(h->inline_buf, 0, sizeof(h->inline_buf));
        g_emergency_used = 0;
        g_exn_total_frees++;
        return;
    }
    for (uint32_t i = 0; i < PARRU_MAX_EXN_SLOTS; i++) {
        if (&g_exn_slots[i] == h) {
            if (h->heap_obj != NULL) {
                free(h->heap_obj);
                h->heap_obj = NULL;
            }
            h->magic = 0;
            h->type_info = NULL;
            h->destructor = NULL;
            h->refcount = 0;
            h->thrown_size = 0;
            h->is_dependent = 0;
            h->primary_obj = NULL;
            memset(h->inline_buf, 0, sizeof(h->inline_buf));
            g_exn_used[i] = 0;
            g_exn_total_frees++;
            return;
        }
    }
}

void *parru_l4_eh_alloc_emergency_bad_alloc(void) {
    g_exn_emergency_uses++;
    if (g_emergency_used) {
        g_emergency_slot.refcount++;
        return g_emergency_slot.inline_buf;
    }
    memset(&g_emergency_slot, 0, sizeof(g_emergency_slot));
    g_emergency_slot.magic = EXN_MAGIC;
    g_emergency_slot.refcount = 1;
    g_emergency_slot.is_emergency = 1;
    g_emergency_slot.type_info = (void *)g_bad_alloc_ti;
    if (g_bad_alloc_ctor != NULL) {
        (void)g_bad_alloc_ctor(g_emergency_slot.inline_buf, sizeof(g_emergency_slot.inline_buf));
    } else {
        const char *msg = "std::bad_alloc";
        memcpy(g_emergency_slot.inline_buf, msg, strlen(msg) + 1);
    }
    g_emergency_slot.thrown_size = sizeof(g_emergency_slot.inline_buf);
    g_emergency_used = 1;
    g_exn_total_allocs++;
    return g_emergency_slot.inline_buf;
}

void *__cxa_allocate_exception(size_t thrown_size) {
    if (thrown_size == 0) {
        thrown_size = 1;
    }
    for (uint32_t i = 0; i < PARRU_MAX_EXN_SLOTS; i++) {
        if (!g_exn_used[i]) {
            ExnHeader *h = &g_exn_slots[i];
            memset(h, 0, sizeof(*h));
            if (thrown_size > EXN_INLINE_CAP) {
                if (thrown_size > SIZE_MAX - 15) return parru_l4_eh_alloc_emergency_bad_alloc();
                h->heap_obj = aligned_alloc(16UL, (thrown_size + 15UL) & ~15UL);
                if (h->heap_obj == NULL) {
                    return parru_l4_eh_alloc_emergency_bad_alloc();
                }
                memset(h->heap_obj, 0, thrown_size);
            }
            h->magic = EXN_MAGIC;
            h->thrown_size = thrown_size;
            h->refcount = 1;
            g_exn_used[i] = 1;
            g_exn_total_allocs++;
            return exn_payload_ptr(h);
        }
    }
    return parru_l4_eh_alloc_emergency_bad_alloc();
}

void __cxa_free_exception(void *thrown_exception) {
    ExnHeader *h = header_from_obj(thrown_exception);
    if (h != NULL) {
        release_header_slot(h);
    }
}

void *__cxa_allocate_dependent_exception(void) {
    void *p = __cxa_allocate_exception(sizeof(void *));
    ExnHeader *h = header_from_obj(p);
    if (h != NULL && !h->is_emergency) {
        h->is_dependent = 1;
    }
    return p;
}

void __cxa_free_dependent_exception(void *dep) {
    ExnHeader *h = header_from_obj(dep);
    if (h != NULL && h->is_dependent && h->primary_obj != NULL) {
        __cxa_decrement_exception_refcount(h->primary_obj);
        h->primary_obj = NULL;
    }
    __cxa_free_exception(dep);
}

void *__cxa_init_primary_exception(void *object, void *tinfo, void (*dest)(void *)) {
    ExnHeader *h = header_from_obj(object);
    if (h != NULL) {
        if (tinfo != NULL) {
            h->type_info = tinfo;
        }
        h->destructor = dest;
        h->refcount = 0;
    }
    return h;
}

void __cxa_throw(void *thrown_object, void *tinfo, void (*dest)(void *)) {
    ExnHeader *h = header_from_obj(thrown_object);
    if (h != NULL) {
        if (tinfo != NULL) {
            h->type_info = tinfo;
        }
        h->destructor = dest;
    }
    g_active_unwind_obj = thrown_object;
    g_uncaught_count++;
    __parru_cont_mode = PARRU_CONT_UNWIND_CPP_EXN;
}

void *__cxa_begin_catch(void *exception_object) {
    if (exception_object == NULL) {
        exception_object = g_active_unwind_obj;
    }
    g_active_unwind_obj = NULL;
    __parru_cont_mode = PARRU_CONT_NORMAL;
    if (g_uncaught_count > 0) {
        g_uncaught_count--;
    }
    if (g_catch_depth >= PARRU_MAX_CATCH_DEPTH) {
        parru_l4_terminate();
    }
    g_catch_stack[g_catch_depth++] = exception_object;
    ExnHeader *h = header_from_obj(exception_object);
    if (h != NULL) {
        if (h->adjusted_ptr != NULL) {
            void *adj = h->adjusted_ptr;
            h->adjusted_ptr = NULL;
            return adj;
        }
        if (h->is_dependent && h->primary_obj != NULL) {
            return h->primary_obj;
        }
        return exn_payload_ptr(h);
    }
    return exception_object;
}

void __cxa_end_catch(void) {
    if (g_catch_depth == 0) {
        return;
    }
    void *obj = g_catch_stack[--g_catch_depth];
    g_catch_stack[g_catch_depth] = NULL;
    if (__parru_cont_mode == PARRU_CONT_UNWIND_CPP_EXN && g_active_unwind_obj == obj) {
        /* Rethrown exception remains alive for the outer catch handler (resume
         * restores PARRU_CONT_UNWIND_CPP_EXN right after cleanup finishes).
         * Clear mode here so cleanup `invoke __cxa_end_catch()` does not
         * misread the pending rethrow as a destructor exception -> terminate(). */
        ExnHeader *h = header_from_obj(obj);
        if (h != NULL && h->refcount > 1) {
            h->refcount--;
        }
        __parru_cont_mode = PARRU_CONT_NORMAL;
        return;
    }
    __cxa_decrement_exception_refcount(obj);
}

void __cxa_rethrow(void) {
    if (g_catch_depth == 0) {
        parru_l4_terminate();
    }
    void *obj = g_catch_stack[g_catch_depth - 1];
    ExnHeader *h = header_from_obj(obj);
    if (h != NULL) {
        h->refcount++;
    }
    g_active_unwind_obj = obj;
    g_uncaught_count++;
    __parru_cont_mode = PARRU_CONT_UNWIND_CPP_EXN;
}

void *__cxa_get_exception_ptr(void *exception_object) {
    ExnHeader *h = header_from_obj(exception_object);
    if (h != NULL) {
        if (h->is_dependent && h->primary_obj != NULL) {
            return h->primary_obj;
        }
        return exn_payload_ptr(h);
    }
    return exception_object;
}

void *__cxa_current_exception_type(void) {
    if (g_catch_depth == 0) {
        return NULL;
    }
    ExnHeader *h = header_from_obj(g_catch_stack[g_catch_depth - 1]);
    return h != NULL ? h->type_info : NULL;
}

int __cxa_uncaught_exceptions(void) {
    return (int)g_uncaught_count;
}

int __cxa_uncaught_exception(void) {
    return g_uncaught_count > 0 ? 1 : 0;
}

void *__cxa_current_primary_exception(void) {
    if (g_catch_depth == 0) {
        return NULL;
    }
    void *obj = g_catch_stack[g_catch_depth - 1];
    ExnHeader *h = header_from_obj(obj);
    if (h != NULL) {
        if (h->is_dependent && h->primary_obj != NULL) {
            obj = h->primary_obj;
        }
        __cxa_increment_exception_refcount(obj);
    }
    return obj;
}

void __cxa_rethrow_primary_exception(void *primary_exception) {
    if (primary_exception == NULL) {
        return;
    }
    ExnHeader *h = header_from_obj(primary_exception);
    if (h != NULL) {
        h->refcount++;
        g_active_unwind_obj = exn_payload_ptr(h);
    } else {
        g_active_unwind_obj = primary_exception;
    }
    g_uncaught_count++;
    __parru_cont_mode = PARRU_CONT_UNWIND_CPP_EXN;
}

void __cxa_increment_exception_refcount(void *primary_exception) {
    ExnHeader *h = header_from_obj(primary_exception);
    if (h != NULL) {
        h->refcount++;
    }
}

void __cxa_decrement_exception_refcount(void *primary_exception) {
    ExnHeader *h = header_from_obj(primary_exception);
    if (h == NULL) {
        return;
    }
    if (h->refcount > 1) {
        h->refcount--;
        return;
    }
    if (h->destructor != NULL && !h->is_dependent) {
        /* WebAssembly C++ ABI destructors (D1/D2) return `this` (`void *`),
         * matching LLVM libc++abi's __cxa_cdtor_type on wasm32/wasm64. */
        void *(*dtor)(void *) = (void *(*)(void *))(void *)h->destructor;
        h->destructor = NULL;
        (void)dtor(exn_payload_ptr(h));
    }
    release_header_slot(h);
}

void __cxa_call_unexpected(void *exception_object) {
    (void)exception_object;
    parru_l4_terminate();
}

char *__cxa_demangle(
    const char *mangled_name,
    char *output_buffer,
    size_t *length,
    int *status
) {
    (void)output_buffer;
    (void)length;
    if (mangled_name == NULL) {
        if (status != NULL) {
            *status = -3; /* invalid argument */
        }
        return NULL;
    }
    if (status != NULL) {
        *status = -2; /* not demangled / mangled name kept verbatim */
    }
    return NULL;
}

void *__parru_eh_current_obj(void) {
    return g_active_unwind_obj;
}

void __parru_eh_set_unwind(void *obj) {
    g_active_unwind_obj = obj;
    __parru_cont_mode = PARRU_CONT_UNWIND_CPP_EXN;
}

void *parru_l4_eh_current_caught_obj(void) {
    if (g_catch_depth == 0) {
        return NULL;
    }
    return g_catch_stack[g_catch_depth - 1];
}

int32_t __parru_eh_match_clause(void *thrown_obj, const void *catch_typeinfo, void **out_adjusted) {
    if (out_adjusted != NULL) {
        *out_adjusted = thrown_obj;
    }
    /* catch(...) matches everything. */
    if (catch_typeinfo == NULL) {
        return 1;
    }
    ExnHeader *h = header_from_obj(thrown_obj);
    if (h == NULL || h->type_info == NULL) {
        return 0;
    }
    void *adj = exn_payload_ptr(h);
    if (h->is_dependent && h->primary_obj != NULL) {
        adj = h->primary_obj;
    }
    if (h->type_info == catch_typeinfo) {
        h->adjusted_ptr = adj;
        if (out_adjusted != NULL) {
            *out_adjusted = adj;
        }
        return 1;
    }
    if (g_rtti_matcher != NULL) {
        int32_t ok = g_rtti_matcher(h->type_info, catch_typeinfo, &adj);
        if (ok) {
            h->adjusted_ptr = adj;
            if (out_adjusted != NULL) {
                *out_adjusted = adj;
            }
        }
        return ok;
    }
    /* Fallback: compare Itanium type_info::name() pointers at offset 8 (LP64). */
    const char *t_name = *((const char *const *)((const uint8_t *)h->type_info + sizeof(void *)));
    const char *c_name = *((const char *const *)((const uint8_t *)catch_typeinfo + sizeof(void *)));
    if (t_name != NULL && c_name != NULL && strcmp(t_name, c_name) == 0) {
        h->adjusted_ptr = adj;
        if (out_adjusted != NULL) {
            *out_adjusted = adj;
        }
        return 1;
    }
    return 0;
}

void parru_l4_eh_stats(
    uint64_t *out_live, uint64_t *out_allocs, uint64_t *out_frees, uint64_t *out_emergency
) {
    uint64_t live = g_emergency_used ? 1UL : 0UL;
    for (uint32_t i = 0; i < PARRU_MAX_EXN_SLOTS; i++) {
        if (g_exn_used[i]) {
            live++;
        }
    }
    if (out_live != NULL) *out_live = live;
    if (out_allocs != NULL) *out_allocs = g_exn_total_allocs;
    if (out_frees != NULL) *out_frees = g_exn_total_frees;
    if (out_emergency != NULL) *out_emergency = g_exn_emergency_uses;
}

/* ---- Cooperative setjmp / longjmp runtime ---- */

static uint64_t g_next_setjmp_id = 1;
static uint64_t g_lj_frame_id = 0;
static int32_t g_lj_val = 0;
static uint64_t g_lj_cont = 0;
static uint64_t g_lj_shadow_cursor = 0;

uint64_t parru_l4_setjmp_next_id(void) {
    uint64_t id = g_next_setjmp_id++;
    if (id == 0) {
        id = g_next_setjmp_id++;
    }
    return id;
}

int32_t parru_l4_setjmp_enter(uint64_t *env, uint64_t frame_id) {
    if (env != NULL) {
        env[0] = frame_id;
        env[1] = parru_l4_cont_current();
        env[2] = parru_l4_cont_shadow_cursor(env[1]);
        env[3] = parru_l4_cont_read_sp();
        env[4] = 0;
        env[5] = 0;
        env[6] = 0;
        env[7] = 0x54414C41534A4D50UL;
    }
    return 0;
}

void parru_l4_setjmp_leave(uint64_t frame_id) {
    if (__parru_cont_mode == PARRU_CONT_UNWIND_LONGJMP && g_lj_frame_id == frame_id) {
        __parru_cont_mode = PARRU_CONT_NORMAL;
        g_lj_frame_id = 0;
    }
}

int32_t parru_l4_setjmp_check(uint64_t frame_id, int32_t *out_val) {
    if (__parru_cont_mode == PARRU_CONT_UNWIND_LONGJMP && g_lj_frame_id == frame_id) {
        if (g_lj_cont != 0 && g_lj_cont != parru_l4_cont_current()) {
            return 0;
        }
        if (out_val != NULL) {
            *out_val = g_lj_val != 0 ? g_lj_val : 1;
        }
        /* Rewind continuation shadow cursor safely if jumping within a continuation. */
        if (g_lj_shadow_cursor < parru_l4_cont_shadow_cursor(g_lj_cont)) {
            uint64_t drop_n = parru_l4_cont_shadow_cursor(g_lj_cont) - g_lj_shadow_cursor;
            uint8_t sink[64];
            while (drop_n > 0) {
                uint64_t chunk = drop_n > sizeof(sink) ? sizeof(sink) : drop_n;
                if (parru_l4_cont_pop(sink, chunk) != 0) break;
                drop_n -= chunk;
            }
        }
        __parru_cont_mode = PARRU_CONT_NORMAL;
        g_lj_frame_id = 0;
        g_lj_val = 0;
        g_lj_cont = 0;
        g_lj_shadow_cursor = 0;
        return 1;
    }
    return 0;
}

void parru_l4_longjmp(uint64_t *env, int32_t val) {
    if (env == NULL || env[7] != 0x54414C41534A4D50UL || env[0] == 0) {
        abort();
    }
    g_lj_frame_id = env[0];
    g_lj_cont = env[1];
    g_lj_shadow_cursor = env[2];
    g_lj_val = val == 0 ? 1 : val;
    __parru_cont_mode = PARRU_CONT_UNWIND_LONGJMP;
}

int setjmp(jmp_buf env) {
    uint64_t id = parru_l4_setjmp_next_id();
    return parru_l4_setjmp_enter((uint64_t *)env, id);
}

_Noreturn void longjmp(jmp_buf env, int val) {
    /* Instrumented calls are redirected to the returning helper in LLVM.
     * Without that transformation no caller can perform the cooperative unwind. */
    (void)env;
    (void)val;
    abort();
}

/* ---- Cooperative Continuation Scheduler & Arena-Backed Shadow Stacks ---- */

typedef struct ContSlot {
    uint32_t used;
    uint32_t generation;
    int32_t started;
    int32_t finished;
    int32_t overflowed;
    ParruContEntryFn entry_fn;
    void *entry_arg;
    ParruL4Arena *arena;
    uint8_t *shadow_buf;
    uint64_t shadow_cursor;
    uint64_t shadow_limit;
    uint8_t *c_stack_buf;
    uint64_t c_stack_base;
    uint64_t c_stack_top;
    int64_t transfer_val;
    int64_t result_val;
    ParruContHandle next_target;
    void *pending_throw_obj;
    /* Per-continuation saved EH state so switches never mix catch stacks. */
    void *saved_active_exn;
    void *saved_catch_stack[PARRU_MAX_CATCH_DEPTH];
    uint32_t saved_catch_depth;
    uint32_t saved_uncaught;
} ContSlot;

static ContSlot g_conts[PARRU_MAX_CONTINUATIONS];
static uint32_t g_cont_gens[PARRU_MAX_CONTINUATIONS] = {1U};
static ParruContHandle g_cur_cont = (1ULL << 32) | 0ULL;
static int32_t g_in_trampoline = 0;

static inline ParruContHandle pack_handle(uint32_t slot, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint64_t)slot;
}

static inline uint32_t handle_slot(ParruContHandle h) {
    return (uint32_t)(h & 0xFFFFFFFFULL);
}

static inline uint32_t handle_gen(ParruContHandle h) {
    return (uint32_t)(h >> 32);
}

static ContSlot *lookup_cont(ParruContHandle h) {
    uint32_t slot = handle_slot(h);
    uint32_t gen = handle_gen(h);
    if (slot == 0 || slot >= PARRU_MAX_CONTINUATIONS || gen == 0) {
        return NULL;
    }
    ContSlot *c = &g_conts[slot];
    if (!c->used || c->generation != gen) {
        return NULL;
    }
    return c;
}

static void save_eh_to_slot(ContSlot *c) {
    c->saved_active_exn = g_active_unwind_obj;
    c->saved_catch_depth = g_catch_depth;
    c->saved_uncaught = g_uncaught_count;
    for (uint32_t i = 0; i < g_catch_depth; i++) {
        c->saved_catch_stack[i] = g_catch_stack[i];
    }
}

static void restore_eh_from_slot(ContSlot *c) {
    g_active_unwind_obj = c->saved_active_exn;
    g_catch_depth = c->saved_catch_depth;
    g_uncaught_count = c->saved_uncaught;
    for (uint32_t i = 0; i < c->saved_catch_depth; i++) {
        g_catch_stack[i] = c->saved_catch_stack[i];
    }
}

ParruContHandle parru_l4_cont_current(void) {
    return g_cur_cont;
}

int32_t parru_l4_cont_is_valid(ParruContHandle handle) {
    if (handle == pack_handle(0, 1)) {
        return 1;
    }
    return lookup_cont(handle) != NULL ? 1 : 0;
}

int32_t parru_l4_cont_is_finished(ParruContHandle handle) {
    ContSlot *c = lookup_cont(handle);
    return (c == NULL || c->finished) ? 1 : 0;
}

uint64_t parru_l4_cont_c_stack_base(ParruContHandle handle) {
    ContSlot *c = lookup_cont(handle);
    return c != NULL ? c->c_stack_base : 0;
}

uint64_t parru_l4_cont_c_stack_top(ParruContHandle handle) {
    ContSlot *c = lookup_cont(handle);
    return c != NULL ? c->c_stack_top : 0;
}

uint64_t parru_l4_cont_shadow_cursor(ParruContHandle handle) {
    ContSlot *c = lookup_cont(handle);
    return c != NULL ? c->shadow_cursor : 0;
}

uint64_t parru_l4_cont_arena_bytes(ParruContHandle handle) {
    ContSlot *c = lookup_cont(handle);
    return c != NULL ? parru_l4_arena_bytes_allocated(c->arena) : 0;
}

uint64_t parru_l4_cont_live_count(void) {
    uint64_t n = 0;
    for (uint32_t i = 1; i < PARRU_MAX_CONTINUATIONS; i++) {
        if (g_conts[i].used) {
            n++;
        }
    }
    return n;
}

ParruContHandle parru_l4_cont_alloc(
    ParruContEntryFn entry_fn,
    void *entry_arg,
    uint64_t shadow_bytes,
    uint64_t c_stack_bytes,
    uint64_t arena_quota_bytes
) {
    if (entry_fn == NULL || shadow_bytes == 0 || c_stack_bytes == 0) {
        return 0;
    }
    if (c_stack_bytes > UINT64_MAX - (PARRU_APPLE_CACHE_LINE - 1UL) ||
        shadow_bytes > UINT64_MAX - 15UL) return 0;
    uint64_t aligned_c = (c_stack_bytes + (PARRU_APPLE_CACHE_LINE - 1UL))
                         & ~(PARRU_APPLE_CACHE_LINE - 1UL);
    uint64_t aligned_s = (shadow_bytes + 15UL) & ~15UL;
    if (aligned_c > UINT64_MAX - aligned_s) return 0;
    uint64_t quota = arena_quota_bytes > 0 ? arena_quota_bytes : (aligned_c + aligned_s);
    if (quota < aligned_c + aligned_s) {
        /* Fail closed: quota smaller than requested shadow + C stack. */
        return 0;
    }
    uint32_t slot_idx = 0;
    for (uint32_t i = 1; i < PARRU_MAX_CONTINUATIONS; i++) {
        if (!g_conts[i].used) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == 0) {
        return 0;
    }
    /* X1-11: Fail closed on 32-bit generation exhaustion (aligned with ACL2
     * cont_eh_operational.lisp `step-alloc-cont` and Rust `L4ContScheduler`)
     * before allocating any arena or stack buffers, preserving ABA immunity. */
    if (g_cont_gens[slot_idx] == UINT32_MAX) {
        return 0;
    }
    ParruL4Arena *arena = parru_l4_arena_create(quota);
    if (arena == NULL) {
        return 0;
    }
    uint8_t *s_buf = (uint8_t *)parru_l4_arena_alloc_aligned(arena, (size_t)aligned_s, 16UL);
    uint8_t *c_buf = (uint8_t *)parru_l4_arena_alloc_aligned(
        arena, (size_t)aligned_c, PARRU_APPLE_CACHE_LINE
    );
    if (s_buf == NULL || c_buf == NULL) {
        if (s_buf != NULL) parru_l4_arena_free(arena, s_buf, (size_t)aligned_s);
        if (c_buf != NULL) parru_l4_arena_free(arena, c_buf, (size_t)aligned_c);
        parru_l4_arena_destroy(arena);
        return 0;
    }
    memset(s_buf, 0, (size_t)aligned_s);
    memset(c_buf, 0, (size_t)aligned_c);
    uint32_t gen = g_cont_gens[slot_idx] + 1U;
    g_cont_gens[slot_idx] = gen;
    ContSlot *c = &g_conts[slot_idx];
    memset(c, 0, sizeof(*c));
    c->used = 1U;
    c->generation = gen;
    c->entry_fn = entry_fn;
    c->entry_arg = entry_arg;
    c->arena = arena;
    c->shadow_buf = s_buf;
    c->shadow_limit = aligned_s;
    c->c_stack_buf = c_buf;
    c->c_stack_base = (uint64_t)(uintptr_t)c_buf;
    c->c_stack_top = c->c_stack_base + aligned_c;
    return pack_handle(slot_idx, gen);
}

int32_t parru_l4_cont_free(ParruContHandle handle) {
    if (handle == g_cur_cont) {
        return -1;
    }
    ContSlot *c = lookup_cont(handle);
    if (c == NULL) {
        return -1;
    }
    if (c->shadow_buf != NULL) {
        parru_l4_arena_free(c->arena, c->shadow_buf, (size_t)c->shadow_limit);
    }
    if (c->c_stack_buf != NULL) {
        parru_l4_arena_free(
            c->arena, c->c_stack_buf, (size_t)(c->c_stack_top - c->c_stack_base)
        );
    }
    parru_l4_arena_destroy(c->arena);
    memset(c, 0, sizeof(*c));
    return 0;
}

int32_t parru_l4_cont_push(const void *data, uint64_t len) {
    ContSlot *c = lookup_cont(g_cur_cont);
    if (c == NULL || len == 0) {
        return 0;
    }
    if (len > c->shadow_limit || c->shadow_cursor > c->shadow_limit - len) {
        c->overflowed = 1;
        return -1;
    }
    uint8_t *dst = c->shadow_buf + c->shadow_cursor;
    const uint8_t *src = (const uint8_t *)data;
    for (uint64_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
    c->shadow_cursor += len;
    return 0;
}

int32_t parru_l4_cont_pop(void *out, uint64_t len) {
    ContSlot *c = lookup_cont(g_cur_cont);
    if (c == NULL || len == 0) {
        return 0;
    }
    if (len > c->shadow_cursor) {
        c->overflowed = 1;
        return -1;
    }
    c->shadow_cursor -= len;
    uint8_t *src = c->shadow_buf + c->shadow_cursor;
    uint8_t *dst = (uint8_t *)out;
    for (uint64_t i = 0; i < len; i++) {
        dst[i] = src[i];
        src[i] = 0;
    }
    return 0;
}

int32_t parru_l4_cont_push_u32(uint32_t v) {
    ContSlot *c = lookup_cont(g_cur_cont);
    if (c == NULL) {
        return 0;
    }
    if (c->shadow_limit < 4U || c->shadow_cursor > c->shadow_limit - 4U) {
        c->overflowed = 1;
        return -1;
    }
    uint8_t *dst = c->shadow_buf + c->shadow_cursor;
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
    c->shadow_cursor += 4U;
    return 0;
}

uint32_t parru_l4_cont_pop_u32(void) {
    ContSlot *c = lookup_cont(g_cur_cont);
    if (c == NULL) {
        return 0;
    }
    if (c->shadow_cursor < 4U) {
        c->overflowed = 1;
        return 0;
    }
    c->shadow_cursor -= 4U;
    uint8_t *src = c->shadow_buf + c->shadow_cursor;
    uint32_t v = ((uint32_t)src[0])
               | ((uint32_t)src[1] << 8)
               | ((uint32_t)src[2] << 16)
               | ((uint32_t)src[3] << 24);
    src[0] = 0;
    src[1] = 0;
    src[2] = 0;
    src[3] = 0;
    return v;
}

int32_t parru_l4_cont_had_overflow(void) {
    ContSlot *c = lookup_cont(g_cur_cont);
    return c != NULL ? c->overflowed : 0;
}

int32_t parru_l4_cont_stop_rewind(void) {
    if (__parru_cont_mode == PARRU_CONT_REWINDING) {
        __parru_cont_mode = PARRU_CONT_NORMAL;
        return 1;
    }
    return 0;
}

/* A switch to zero is the greenlet bridge's yield-to-root convention. Only
 * the canonical root generation is valid for a packed root handle. */
static int runnable_target(ParruContHandle target) {
    if (target == 0 || target == pack_handle(0, 1)) return 1;
    ContSlot *c = lookup_cont(target);
    return c != NULL && !c->finished;
}

static int64_t finish_rewind(ContSlot *c) {
    __parru_cont_mode = PARRU_CONT_NORMAL;
    if (c->pending_throw_obj) {
        void *obj = c->pending_throw_obj;
        c->pending_throw_obj = NULL;
        ++g_uncaught_count;
        __parru_eh_set_unwind(obj);
        return 0;
    }
    return c->transfer_val;
}

int64_t parru_l4_cont_suspend(int64_t value) {
    ContSlot *c = lookup_cont(g_cur_cont);
    if (c == NULL) {
        return value;
    }
    if (__parru_cont_mode == PARRU_CONT_REWINDING) {
        return finish_rewind(c);
    }
    c->transfer_val = value;
    c->next_target = 0;
    __parru_cont_mode = PARRU_CONT_SUSPENDING;
    return 0;
}

int64_t parru_l4_cont_switch(ParruContHandle target, int64_t value) {
    ContSlot *cur = lookup_cont(g_cur_cont);
    if (cur == NULL) {
        /* Called from root stack: run trampoline loop directly. */
        return parru_l4_cont_resume(target, value);
    }
    if (__parru_cont_mode == PARRU_CONT_REWINDING) {
        return finish_rewind(cur);
    }
    if (!runnable_target(target)) return -1;
    if (target == g_cur_cont) return value;
    cur->transfer_val = value;
    cur->next_target = target;
    __parru_cont_mode = PARRU_CONT_SUSPENDING;
    return 0;
}

int64_t parru_l4_cont_throw_into(ParruContHandle target, void *thrown_obj) {
    /* On re-entry this call has already delivered its object to the target. */
    if (__parru_cont_mode == PARRU_CONT_REWINDING) {
        ContSlot *cur = lookup_cont(g_cur_cont);
        return cur ? finish_rewind(cur) : -1;
    }
    ContSlot *c = lookup_cont(target);
    if (!c || c->finished || c->pending_throw_obj || !thrown_obj || target == g_cur_cont)
        return -1;
    c->pending_throw_obj = thrown_obj;
    return parru_l4_cont_switch(target, 0);
}

int64_t parru_l4_cont_resume(ParruContHandle target, int64_t value) {
    if (g_in_trampoline) {
        /* Nested resume from inside an active continuation bounces through trampoline. */
        return parru_l4_cont_switch(target, value);
    }
    if (!runnable_target(target)) return -1;
    if (target == 0 || target == g_cur_cont) return value;
    uint64_t root_sp = parru_l4_cont_read_sp();
    ContSlot root_eh;
    memset(&root_eh, 0, sizeof(root_eh));
    save_eh_to_slot(&root_eh);

    g_in_trampoline = 1;
    ParruContHandle cur_h = target;
    int64_t cur_val = value;
    int64_t final_ret = 0;
    void *uncaught = NULL;

    while (cur_h != 0 && cur_h != pack_handle(0, 1)) {
        ContSlot *c = lookup_cont(cur_h);
        if (c == NULL || c->finished) {
            final_ret = -1;
            break;
        }
        g_cur_cont = cur_h;
        c->transfer_val = cur_val;
        c->next_target = 0;
        restore_eh_from_slot(c);
        if (!c->started) {
            c->started = 1;
            __parru_cont_mode = PARRU_CONT_NORMAL;
            if (c->pending_throw_obj != NULL) {
                uncaught = c->pending_throw_obj;
                c->pending_throw_obj = NULL;
                c->finished = 1;
                final_ret = 0;
                break;
            }
        } else {
            __parru_cont_mode = PARRU_CONT_REWINDING;
        }
        int64_t res = parru_l4_call_on_stack(c->c_stack_top, c->entry_fn, c->entry_arg, cur_val);
        int32_t exit_mode = __parru_cont_mode;
        save_eh_to_slot(c);

        if (exit_mode == PARRU_CONT_SUSPENDING) {
            __parru_cont_mode = PARRU_CONT_NORMAL;
            if (c->overflowed) {
                c->finished = 1;
                final_ret = -1;
                break;
            }
            cur_val = c->transfer_val;
            cur_h = c->next_target;
            final_ret = cur_val;
            continue;
        }
        if (exit_mode == PARRU_CONT_UNWIND_CPP_EXN) {
            c->finished = 1;
            uncaught = c->saved_active_exn;
            c->saved_active_exn = NULL;
            final_ret = 0;
            break;
        }
        c->finished = 1;
        c->result_val = res;
        __parru_cont_mode = PARRU_CONT_NORMAL;
        final_ret = res;
        break;
    }

    if (root_sp != 0) {
        parru_l4_cont_write_sp(root_sp);
    }
    restore_eh_from_slot(&root_eh);
    g_cur_cont = pack_handle(0, 1);
    g_in_trampoline = 0;
    /* Transfer ownership only after restoring the root's own catch stack.
     * This also covers throws delivered before the first instruction runs. */
    if (uncaught) {
        ++g_uncaught_count;
        __parru_eh_set_unwind(uncaught);
    }
    return final_ret;
}

/* ---- Minimal cooperative TLS slots for LLVM 24 libc++ ---- */
#define PARRU_MAX_TLS_KEYS 64U
static void *g_tls_vals[PARRU_MAX_TLS_KEYS];
static uint32_t g_tls_next_key = 1U;

int32_t parru_l4_tls_create(uint32_t *out_key, void (*dtor)(void *)) {
    (void)dtor;
    if (out_key == NULL || g_tls_next_key >= PARRU_MAX_TLS_KEYS) {
        return 12; /* ENOMEM */
    }
    *out_key = g_tls_next_key++;
    return 0;
}

void *parru_l4_tls_get(uint32_t key) {
    if (key == 0U || key >= PARRU_MAX_TLS_KEYS) {
        return NULL;
    }
    return g_tls_vals[key];
}

int32_t parru_l4_tls_set(uint32_t key, void *p) {
    if (key == 0U || key >= PARRU_MAX_TLS_KEYS) {
        return 22; /* EINVAL */
    }
    g_tls_vals[key] = p;
    return 0;
}
