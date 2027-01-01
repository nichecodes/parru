#ifndef PARRU_L4_CONT_H
#define PARRU_L4_CONT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Cooperative continuation & exception modes shared across all dylink.0 modules. */
enum {
    PARRU_CONT_NORMAL = 0,
    PARRU_CONT_UNWIND_CPP_EXN = 1,
    PARRU_CONT_UNWIND_LONGJMP = 2,
    PARRU_CONT_SUSPENDING = 3,
    PARRU_CONT_REWINDING = 4
};

#define PARRU_MAX_CONTINUATIONS 64U
#define PARRU_MAX_EXN_SLOTS 64U
#define PARRU_MAX_CATCH_DEPTH 32U

/* Shared single-instance mode flag read by LLVM 24 L4 continuation/EH pass. */
extern int32_t __parru_cont_mode;

int32_t parru_l4_cont_get_mode(void);
void parru_l4_cont_set_mode(int32_t mode);

/* Continuation handle encoding: high 32 bits = generation, low 32 bits = slot. */
typedef uint64_t ParruContHandle;
typedef int64_t (*ParruContEntryFn)(void *arg, int64_t init_val);

ParruContHandle parru_l4_cont_current(void);
ParruContHandle parru_l4_cont_alloc(
    ParruContEntryFn entry_fn,
    void *entry_arg,
    uint64_t shadow_bytes,
    uint64_t c_stack_bytes,
    uint64_t arena_quota_bytes
);
int32_t parru_l4_cont_free(ParruContHandle handle);
int32_t parru_l4_cont_is_finished(ParruContHandle handle);
int32_t parru_l4_cont_is_valid(ParruContHandle handle);
uint64_t parru_l4_cont_c_stack_base(ParruContHandle handle);
uint64_t parru_l4_cont_c_stack_top(ParruContHandle handle);
uint64_t parru_l4_cont_shadow_cursor(ParruContHandle handle);
uint64_t parru_l4_cont_live_count(void);
uint64_t parru_l4_cont_arena_bytes(ParruContHandle handle);

/* Shadow-stack frame push/pop (LIFO across Suspending -> Rewinding). */
int32_t parru_l4_cont_push(const void *data, uint64_t len);
int32_t parru_l4_cont_pop(void *out, uint64_t len);
int32_t parru_l4_cont_push_u32(uint32_t v);
uint32_t parru_l4_cont_pop_u32(void);
int32_t parru_l4_cont_stop_rewind(void);
int32_t parru_l4_cont_had_overflow(void);

/* Cooperative suspend / resume / symmetric switch (trampoline bounce).
 * Invalid or finished transfer targets return -1 before a state transition.
 * A successful throw transfers object ownership to the destination. */
int64_t parru_l4_cont_suspend(int64_t value);
int64_t parru_l4_cont_resume(ParruContHandle target, int64_t value);
int64_t parru_l4_cont_switch(ParruContHandle target, int64_t value);
int64_t parru_l4_cont_throw_into(ParruContHandle target, void *thrown_obj);
void parru_l4_cont_set_sp_hooks(uint64_t (*get_sp)(void), void (*set_sp)(uint64_t));

/* Cooperative setjmp / longjmp runtime (zero __builtin_trap). */
uint64_t parru_l4_setjmp_next_id(void);
int32_t parru_l4_setjmp_enter(uint64_t *env, uint64_t frame_id);
void parru_l4_setjmp_leave(uint64_t frame_id);
int32_t parru_l4_setjmp_check(uint64_t frame_id, int32_t *out_val);
void parru_l4_longjmp(uint64_t *env, int32_t val);

#ifdef __cplusplus
#  define PARRU_NOEXCEPT noexcept
#else
#  define PARRU_NOEXCEPT
#endif

/* Itanium C++ ABI exception runtime backed by bounded slab + emergency std::bad_alloc.
 * In C++, <cxxabi.h> owns these declarations (including noreturn and wasm64 dtor return type). */
#if !defined(__cplusplus) || defined(PARRU_L4_CONT_DECLARE_CXA)
void *__cxa_allocate_exception(size_t thrown_size) PARRU_NOEXCEPT;
void __cxa_free_exception(void *thrown_exception) PARRU_NOEXCEPT;
void *__cxa_allocate_dependent_exception(void) PARRU_NOEXCEPT;
void __cxa_free_dependent_exception(void *dep) PARRU_NOEXCEPT;
void *__cxa_init_primary_exception(void *object, void *tinfo, void (*dest)(void *)) PARRU_NOEXCEPT;
void __cxa_throw(void *thrown_object, void *tinfo, void (*dest)(void *));
void *__cxa_begin_catch(void *exception_object) PARRU_NOEXCEPT;
void __cxa_end_catch(void);
void __cxa_rethrow(void);
void *__cxa_get_exception_ptr(void *exception_object) PARRU_NOEXCEPT;
void *__cxa_current_exception_type(void);
int __cxa_uncaught_exceptions(void) PARRU_NOEXCEPT;
int __cxa_uncaught_exception(void) PARRU_NOEXCEPT;
void *__cxa_current_primary_exception(void) PARRU_NOEXCEPT;
void __cxa_rethrow_primary_exception(void *primary_exception);
void __cxa_increment_exception_refcount(void *primary_exception) PARRU_NOEXCEPT;
void __cxa_decrement_exception_refcount(void *primary_exception) PARRU_NOEXCEPT;
void __cxa_call_unexpected(void *exception_object);
void __cxa_bad_cast(void);
void __cxa_bad_typeid(void);
#endif

/* Helpers called directly by libparru_l4_cont_pass.so. */
void *__parru_eh_current_obj(void);
void __parru_eh_set_unwind(void *obj);
int32_t __parru_eh_match_clause(void *thrown_obj, const void *catch_typeinfo, void **out_adjusted);
void parru_l4_eh_stats(uint64_t *out_live, uint64_t *out_allocs, uint64_t *out_frees, uint64_t *out_emergency);
void *parru_l4_eh_alloc_emergency_bad_alloc(void);
void *parru_l4_eh_current_caught_obj(void);
void parru_l4_eh_set_rtti_matcher(
    int32_t (*matcher)(const void *thrown_ti, const void *catch_ti, void **obj_ptr)
);
void parru_l4_eh_set_bad_alloc_hook(void *(*alloc_bad_alloc)(void *slot, size_t cap), const void *ti);

/* Termination handlers. */
typedef void (*ParruTerminateFn)(void);
ParruTerminateFn parru_l4_set_terminate(ParruTerminateFn fn);
ParruTerminateFn parru_l4_get_terminate(void);
void parru_l4_terminate(void);

/* Trampoline SP helpers implemented with pure Wasm64 ops (zero inline asm). */
uint64_t parru_l4_cont_read_sp(void);
void parru_l4_cont_write_sp(uint64_t sp);
int64_t parru_l4_call_on_stack(uint64_t new_sp, ParruContEntryFn fn, void *arg, int64_t val);
void parru_l4_rtti_init(void);

#ifdef __cplusplus
}
#endif

#endif
