/* Freestanding Wasm64 Itanium C++ ABI RTTI & __dynamic_cast runtime.
 *
 * Implements full cross-DSO RTTI matching (comparing type_info::name() strings
 * when vague-linkage pointers differ across dylink.0 side modules), multiple
 * and virtual inheritance pointer adjustment, catch-clause matching, and
 * __cxa_bad_cast / __cxa_bad_typeid.
 *
 * Compiled into libparru_l4_eh.a (and linked into libcxx_w64.wasm).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <parru_l4_cont.h>

namespace std {

class type_info {
public:
    virtual ~type_info();
    const char *name() const noexcept { return __type_name; }
    bool operator==(const type_info &rhs) const noexcept {
        return this == &rhs || (__type_name && rhs.__type_name && strcmp(__type_name, rhs.__type_name) == 0);
    }
    bool operator!=(const type_info &rhs) const noexcept { return !(*this == rhs); }
protected:
    explicit type_info(const char *n) noexcept : __type_name(n) {}
    const char *__type_name;
};

type_info::~type_info() {}

} // namespace std

namespace __cxxabiv1 {

static inline bool ti_eq(const std::type_info *a, const std::type_info *b) noexcept {
    if (a == b) return true;
    if (!a || !b) return false;
    const char *na = a->name();
    const char *nb = b->name();
    return na && nb && strcmp(na, nb) == 0;
}

class __shim_type_info : public std::type_info {
public:
    ~__shim_type_info() override;
    virtual bool can_catch(const __shim_type_info *thrown_type, void *&adjusted_ptr) const = 0;
};
__shim_type_info::~__shim_type_info() {}

class __fundamental_type_info : public __shim_type_info {
public:
    ~__fundamental_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        return ti_eq(this, thrown_type);
    }
};
__fundamental_type_info::~__fundamental_type_info() {}

class __array_type_info : public __shim_type_info {
public:
    ~__array_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        return ti_eq(this, thrown_type);
    }
};
__array_type_info::~__array_type_info() {}

class __function_type_info : public __shim_type_info {
public:
    ~__function_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        return ti_eq(this, thrown_type);
    }
};
__function_type_info::~__function_type_info() {}

class __enum_type_info : public __shim_type_info {
public:
    ~__enum_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        return ti_eq(this, thrown_type);
    }
};
__enum_type_info::~__enum_type_info() {}

class __class_type_info : public __shim_type_info {
public:
    ~__class_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&adjusted_ptr) const override;
    virtual bool search_above_dst(
        const __class_type_info *dst_type, void *cur_obj, void *&out_obj, bool is_public
    ) const;
};
__class_type_info::~__class_type_info() {}

bool __class_type_info::search_above_dst(
    const __class_type_info *dst_type, void *cur_obj, void *&out_obj, bool is_public
) const {
    if (is_public && ti_eq(this, dst_type)) {
        out_obj = cur_obj;
        return true;
    }
    return false;
}

class __si_class_type_info : public __class_type_info {
public:
    const __class_type_info *__base_type;
    ~__si_class_type_info() override;
    bool search_above_dst(
        const __class_type_info *dst_type, void *cur_obj, void *&out_obj, bool is_public
    ) const override {
        if (is_public && ti_eq(this, dst_type)) {
            out_obj = cur_obj;
            return true;
        }
        return __base_type && __base_type->search_above_dst(dst_type, cur_obj, out_obj, is_public);
    }
};
__si_class_type_info::~__si_class_type_info() {}

struct __base_class_type_info {
    const __class_type_info *__base_type;
    long __offset_flags;

    enum __offset_flags_masks {
        __virtual_mask = 0x1,
        __public_mask = 0x2,
        __offset_shift = 8
    };

    bool is_virtual() const noexcept { return (__offset_flags & __virtual_mask) != 0; }
    bool is_public() const noexcept { return (__offset_flags & __public_mask) != 0; }
    ptrdiff_t offset() const noexcept { return static_cast<ptrdiff_t>(__offset_flags >> __offset_shift); }
};

class __vmi_class_type_info : public __class_type_info {
public:
    unsigned int __flags;
    unsigned int __base_count;
    __base_class_type_info __base_info[1];
    ~__vmi_class_type_info() override;

    bool search_above_dst(
        const __class_type_info *dst_type, void *cur_obj, void *&out_obj, bool is_public
    ) const override {
        if (is_public && ti_eq(this, dst_type)) {
            out_obj = cur_obj;
            return true;
        }
        for (unsigned int i = 0; i < __base_count; i++) {
            const __base_class_type_info &bi = __base_info[i];
            if (!bi.__base_type) continue;
            bool pub = is_public && bi.is_public();
            if (!pub) continue;
            ptrdiff_t off = bi.offset();
            uint8_t *base_ptr = static_cast<uint8_t *>(cur_obj);
            if (bi.is_virtual()) {
                /* Itanium ABI: vtable pointer at cur_obj; vbase offset at vtable[off]. */
                const uint8_t *vtable = *reinterpret_cast<const uint8_t *const *>(cur_obj);
                ptrdiff_t vbase_off = *reinterpret_cast<const ptrdiff_t *>(vtable + off);
                base_ptr += vbase_off;
            } else {
                base_ptr += off;
            }
            if (bi.__base_type->search_above_dst(dst_type, base_ptr, out_obj, pub)) {
                return true;
            }
        }
        return false;
    }
};
__vmi_class_type_info::~__vmi_class_type_info() {}

bool __class_type_info::can_catch(const __shim_type_info *thrown_type, void *&adjusted_ptr) const {
    if (ti_eq(this, thrown_type)) {
        return true;
    }
    const auto *thrown_cls = static_cast<const __class_type_info *>(thrown_type);
    void *found = nullptr;
    if (thrown_cls && thrown_cls->search_above_dst(this, adjusted_ptr, found, true)) {
        adjusted_ptr = found;
        return true;
    }
    return false;
}

class __pbase_type_info : public __shim_type_info {
public:
    unsigned int __flags;
    const __shim_type_info *__pointee;

    enum __masks {
        __const_mask = 0x1,
        __volatile_mask = 0x2,
        __restrict_mask = 0x4,
        __incomplete_mask = 0x8,
        __incomplete_class_mask = 0x10,
        __transaction_safe_mask = 0x20,
        __noexcept_mask = 0x40
    };

    ~__pbase_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        if (ti_eq(this, thrown_type)) return true;
        return false;
    }
};
__pbase_type_info::~__pbase_type_info() {}

class __pointer_type_info : public __pbase_type_info {
public:
    ~__pointer_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&adjusted_ptr) const override {
        if (ti_eq(this, thrown_type)) return true;
        if (thrown_type && thrown_type->name() && strcmp(thrown_type->name(), "Dn") == 0) {
            return true; /* std::nullptr_t -> any pointer */
        }
        /* Match void* catch for any object pointer when cv-qualification permits. */
        if (__pointee && __pointee->name() && strcmp(__pointee->name(), "v") == 0) {
            if (thrown_type && thrown_type->name() && thrown_type->name()[0] == 'P') {
                return true;
            }
        }
        const auto *tp = static_cast<const __pointer_type_info *>(thrown_type);
        if (thrown_type && thrown_type->name() && thrown_type->name()[0] == 'P' &&
            __pointee && tp->__pointee) {
            if ((tp->__flags & ~__flags) != 0) return false;
            void *inner = adjusted_ptr;
            if (__pointee->can_catch(tp->__pointee, inner)) {
                adjusted_ptr = inner;
                return true;
            }
        }
        return false;
    }
};
__pointer_type_info::~__pointer_type_info() {}

class __pointer_to_member_type_info : public __pbase_type_info {
public:
    const __class_type_info *__context;
    ~__pointer_to_member_type_info() override;
    bool can_catch(const __shim_type_info *thrown_type, void *&) const override {
        return ti_eq(this, thrown_type);
    }
};
__pointer_to_member_type_info::~__pointer_to_member_type_info() {}

} // namespace __cxxabiv1

static bool is_class_ti_name(const std::type_info *ti) noexcept {
    if (!ti || !ti->name()) return false;
    const char *n = ti->name();
    return (n[0] >= '0' && n[0] <= '9') || n[0] == 'N' || n[0] == 'Z';
}

static bool is_ptr_ti_name(const std::type_info *ti) noexcept {
    if (!ti || !ti->name()) return false;
    return ti->name()[0] == 'P';
}

static int32_t parru_rtti_match_impl(const void *thrown_ti, const void *catch_ti, void **obj_ptr) {
    if (!catch_ti) return 1;
    if (!thrown_ti) return 0;
    const auto *t = static_cast<const std::type_info *>(thrown_ti);
    const auto *c = static_cast<const std::type_info *>(catch_ti);
    if (__cxxabiv1::ti_eq(t, c)) {
        return 1;
    }
    if (is_class_ti_name(t) && is_class_ti_name(c)) {
        const auto *tc = static_cast<const __cxxabiv1::__class_type_info *>(t);
        const auto *cc = static_cast<const __cxxabiv1::__class_type_info *>(c);
        void *found = nullptr;
        if (tc->search_above_dst(cc, obj_ptr ? *obj_ptr : nullptr, found, true)) {
            if (obj_ptr) *obj_ptr = found;
            return 1;
        }
        return 0;
    }
    if (is_ptr_ti_name(c)) {
        const auto *cp = static_cast<const __cxxabiv1::__pointer_type_info *>(c);
        void *cur = obj_ptr ? *obj_ptr : nullptr;
        if (cp->can_catch(static_cast<const __cxxabiv1::__shim_type_info *>(t), cur)) {
            if (obj_ptr) *obj_ptr = cur;
            return 1;
        }
    }
    return 0;
}

extern "C" {

void parru_l4_rtti_init(void) {
    parru_l4_eh_set_rtti_matcher(parru_rtti_match_impl);
}

/* Itanium ABI __dynamic_cast: derives most-derived object from vtable prefix
 * (offset_to_top at vtable[-2], type_info* at vtable[-1]) and searches bases.
 */
void *__dynamic_cast(
    const void *sub,
    const __cxxabiv1::__class_type_info *src,
    const __cxxabiv1::__class_type_info *dst,
    ptrdiff_t src2dst_hint
) {
    if (!sub || !dst) return nullptr;
    (void)src2dst_hint;
    const uint8_t *const *vtable_slot = static_cast<const uint8_t *const *>(sub);
    const ptrdiff_t *vtable_words = reinterpret_cast<const ptrdiff_t *>(*vtable_slot);
    ptrdiff_t offset_to_top = vtable_words[-2];
    const auto *dyn_ti =
        reinterpret_cast<const __cxxabiv1::__class_type_info *>(vtable_words[-1]);
    void *whole = const_cast<uint8_t *>(static_cast<const uint8_t *>(sub) + offset_to_top);
    if (__cxxabiv1::ti_eq(dyn_ti, dst)) {
        return whole;
    }
    void *found = nullptr;
    if (dyn_ti && dyn_ti->search_above_dst(dst, whole, found, true)) {
        return found;
    }
    if (src && !__cxxabiv1::ti_eq(dyn_ti, src)) {
        if (src->search_above_dst(dst, const_cast<void *>(sub), found, true)) {
            return found;
        }
    }
    return nullptr;
}

void __cxa_bad_cast(void) {
    parru_l4_terminate();
}

void __cxa_bad_typeid(void) {
    parru_l4_terminate();
}

} // extern "C"

__attribute__((constructor)) static void parru_rtti_ctor(void) {
    parru_l4_rtti_init();
}
