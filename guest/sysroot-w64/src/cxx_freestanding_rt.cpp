/* Freestanding wasm64 C++17 runtime (`-fno-exceptions -fno-rtti`, zero wasi-libc).
 *
 * Provides operator new/delete (including aligned overloads), static-local
 * init guards (single-threaded cooperative wasm64), pure-virtual trap,
 * trapping std::__throw_* hooks, and libstdc++-13 prime rehash policy helpers
 * backed directly by Parru's freestanding allocator.
 */
#include <stddef.h>
#include <stdint.h>

extern "C" {
void *malloc(size_t size);
void *aligned_alloc(size_t alignment, size_t size);
void free(void *ptr);
void abort(void);
}

namespace std {
enum class align_val_t : size_t {};
struct nothrow_t { explicit nothrow_t() = default; };
extern const nothrow_t nothrow{};
}

static inline void *parru_cxx_alloc(size_t n) {
    if (n == 0) n = 1;
    void *p = malloc(n);
    if (!p) __builtin_trap();
    return p;
}

static inline void *parru_cxx_alloc_aligned(size_t n, size_t align) {
    if (n == 0) n = 1;
    if (align < sizeof(void *)) align = sizeof(void *);
    if (align & (align - 1)) {
        size_t p2 = 1;
        while (p2 < align) p2 <<= 1;
        align = p2;
    }
    size_t rounded = (n + align - 1) & ~(align - 1);
    void *p = aligned_alloc(align, rounded);
    if (!p) __builtin_trap();
    return p;
}

void *operator new(size_t n) { return parru_cxx_alloc(n); }
void *operator new[](size_t n) { return parru_cxx_alloc(n); }
void *operator new(size_t n, const std::nothrow_t &) noexcept { return malloc(n ? n : 1); }
void *operator new[](size_t n, const std::nothrow_t &) noexcept { return malloc(n ? n : 1); }
void *operator new(size_t n, std::align_val_t al) {
    return parru_cxx_alloc_aligned(n, static_cast<size_t>(al));
}
void *operator new[](size_t n, std::align_val_t al) {
    return parru_cxx_alloc_aligned(n, static_cast<size_t>(al));
}
void *operator new(size_t n, std::align_val_t al, const std::nothrow_t &) noexcept {
    size_t a = static_cast<size_t>(al);
    if (a < sizeof(void *)) a = sizeof(void *);
    size_t rounded = ((n ? n : 1) + a - 1) & ~(a - 1);
    return aligned_alloc(a, rounded);
}
void *operator new[](size_t n, std::align_val_t al, const std::nothrow_t &) noexcept {
    size_t a = static_cast<size_t>(al);
    if (a < sizeof(void *)) a = sizeof(void *);
    size_t rounded = ((n ? n : 1) + a - 1) & ~(a - 1);
    return aligned_alloc(a, rounded);
}

void operator delete(void *p) noexcept { free(p); }
void operator delete[](void *p) noexcept { free(p); }
void operator delete(void *p, size_t) noexcept { free(p); }
void operator delete[](void *p, size_t) noexcept { free(p); }
void operator delete(void *p, const std::nothrow_t &) noexcept { free(p); }
void operator delete[](void *p, const std::nothrow_t &) noexcept { free(p); }
void operator delete(void *p, std::align_val_t) noexcept { free(p); }
void operator delete[](void *p, std::align_val_t) noexcept { free(p); }
void operator delete(void *p, size_t, std::align_val_t) noexcept { free(p); }
void operator delete[](void *p, size_t, std::align_val_t) noexcept { free(p); }

extern "C" {
void __cxa_pure_virtual(void) { __builtin_trap(); }
void __cxa_deleted_virtual(void) { __builtin_trap(); }
int __cxa_atexit(void (*)(void *), void *, void *) { return 0; }
int __cxa_thread_atexit(void (*)(void *), void *, void *) { return 0; }

int __cxa_guard_acquire(uint64_t *guard) {
    uint8_t *b = reinterpret_cast<uint8_t *>(guard);
    return *b == 0 ? 1 : 0;
}
void __cxa_guard_release(uint64_t *guard) {
    uint8_t *b = reinterpret_cast<uint8_t *>(guard);
    *b = 1;
}
void __cxa_guard_abort(uint64_t *guard) {
    uint8_t *b = reinterpret_cast<uint8_t *>(guard);
    *b = 0;
}

void _ZSt17__throw_bad_allocv(void) { __builtin_trap(); }
void _ZSt28__throw_bad_array_new_lengthv(void) { __builtin_trap(); }
void _ZSt20__throw_length_errorPKc(const char *) { __builtin_trap(); }
void _ZSt20__throw_out_of_rangePKc(const char *) { __builtin_trap(); }
void _ZSt24__throw_out_of_range_fmtPKcz(const char *, ...) { __builtin_trap(); }
void _ZSt24__throw_invalid_argumentPKc(const char *) { __builtin_trap(); }
void _ZSt19__throw_logic_errorPKc(const char *) { __builtin_trap(); }
void _ZSt21__throw_runtime_errorPKc(const char *) { __builtin_trap(); }
void _ZSt19__throw_range_errorPKc(const char *) { __builtin_trap(); }
void _ZSt22__throw_overflow_errorPKc(const char *) { __builtin_trap(); }
void _ZSt20__throw_domain_errorPKc(const char *) { __builtin_trap(); }
void _ZSt20__throw_system_errori(int) { __builtin_trap(); }
void _ZSt25__throw_bad_function_callv(void) { __builtin_trap(); }
void _ZSt16__throw_bad_castv(void) { __builtin_trap(); }
void _ZSt18__throw_bad_typeidv(void) { __builtin_trap(); }
void _ZSt20__throw_bad_optional_access(void) { __builtin_trap(); }
void _ZSt21__throw_bad_variant_accessb(bool) { __builtin_trap(); }
void _ZSt9terminatev(void) { abort(); }

/* libstdc++-13 __detail::_Prime_rehash_policy helpers for unordered_{map,set}. */
static const size_t k_parru_primes[] = {
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    97, 193, 389, 769, 1543, 3079, 6151, 12289, 24593, 49157,
    98317, 196613, 393241, 786433, 1572869, 3145739, 6291469,
    12582917, 25165843, 50331653, 100663319, 201326611, 402653189,
    805306457, 1610612741, 3221225473UL
};
static const size_t k_parru_num_primes = sizeof(k_parru_primes) / sizeof(k_parru_primes[0]);

struct ParruRehashPolicy {
    float max_load_factor;
    size_t next_resize;
};

struct ParruRehashPair {
    bool first;
    size_t second;
};

size_t _ZNKSt8__detail20_Prime_rehash_policy11_M_next_bktEm(const ParruRehashPolicy *self, size_t n) {
    size_t p = k_parru_primes[k_parru_num_primes - 1];
    for (size_t i = 0; i < k_parru_num_primes; i++) {
        if (k_parru_primes[i] >= n) {
            p = k_parru_primes[i];
            break;
        }
    }
    const_cast<ParruRehashPolicy *>(self)->next_resize =
        static_cast<size_t>(static_cast<double>(p) * static_cast<double>(self->max_load_factor));
    return p;
}

ParruRehashPair _ZNKSt8__detail20_Prime_rehash_policy14_M_need_rehashEmmm(
    const ParruRehashPolicy *self, size_t n_bkt, size_t n_elt, size_t n_ins
) {
    if (n_elt + n_ins >= self->next_resize) {
        double min_bkts = static_cast<double>(n_elt + n_ins) / static_cast<double>(self->max_load_factor);
        size_t need = static_cast<size_t>(min_bkts) + 1;
        if (need >= n_bkt) {
            size_t next = _ZNKSt8__detail20_Prime_rehash_policy11_M_next_bktEm(self, need);
            return ParruRehashPair{true, next};
        }
        const_cast<ParruRehashPolicy *>(self)->next_resize =
            static_cast<size_t>(static_cast<double>(n_bkt) * static_cast<double>(self->max_load_factor));
    }
    return ParruRehashPair{false, 0};
}

/* libstdc++-13 __detail::_List_node_base hook/unhook for std::list (if used). */
struct ParruListNode {
    ParruListNode *next;
    ParruListNode *prev;
};

void _ZNSt8__detail15_List_node_base7_M_hookEPS0_(ParruListNode *self, ParruListNode *pos) {
    self->next = pos;
    self->prev = pos->prev;
    pos->prev->next = self;
    pos->prev = self;
}

void _ZNSt8__detail15_List_node_base9_M_unhookEv(ParruListNode *self) {
    ParruListNode *n = self->next;
    ParruListNode *p = self->prev;
    p->next = n;
    n->prev = p;
}

/* libstdc++-13 __detail::_Hash_bytes (FNV-1a 64-bit) for std::hash<std::string>. */
size_t _ZSt11_Hash_bytesPKvmm(const void *ptr, size_t len, size_t seed) {
    const uint8_t *p = static_cast<const uint8_t *>(ptr);
    size_t h = seed ^ 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* libstdc++-13 std::_Sp_make_shared_tag::_S_eq (always false with -fno-rtti). */
bool _ZNSt19_Sp_make_shared_tag5_S_eqERKSt9type_info(const void *) {
    return false;
}
}

namespace std {
class exception;
}
namespace boost {
struct source_location;
[[noreturn]] void throw_exception(std::exception const &) { __builtin_trap(); }
[[noreturn]] void throw_exception(std::exception const &, source_location const &) { __builtin_trap(); }
}
