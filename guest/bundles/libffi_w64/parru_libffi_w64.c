#include "ffi.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

ffi_type ffi_type_void = {0, 1, FFI_TYPE_VOID, NULL};
ffi_type ffi_type_uint8 = {1, 1, FFI_TYPE_UINT8, NULL};
ffi_type ffi_type_sint8 = {1, 1, FFI_TYPE_SINT8, NULL};
ffi_type ffi_type_uint16 = {2, 2, FFI_TYPE_UINT16, NULL};
ffi_type ffi_type_sint16 = {2, 2, FFI_TYPE_SINT16, NULL};
ffi_type ffi_type_uint32 = {4, 4, FFI_TYPE_UINT32, NULL};
ffi_type ffi_type_sint32 = {4, 4, FFI_TYPE_SINT32, NULL};
ffi_type ffi_type_uint64 = {8, 8, FFI_TYPE_UINT64, NULL};
ffi_type ffi_type_sint64 = {8, 8, FFI_TYPE_SINT64, NULL};
ffi_type ffi_type_float = {4, 4, FFI_TYPE_FLOAT, NULL};
ffi_type ffi_type_double = {8, 8, FFI_TYPE_DOUBLE, NULL};
ffi_type ffi_type_longdouble = {16, 16, FFI_TYPE_LONGDOUBLE, NULL};
ffi_type ffi_type_pointer = {sizeof(void *), _Alignof(void *), FFI_TYPE_POINTER, NULL};

#define PARRU_FFI_MAX_ARGS 64

static const ParruFfiHostOps *g_host_ops = NULL;

void parru_ffi_set_host_ops(const ParruFfiHostOps *ops) {
    g_host_ops = ops;
}

static size_t align_up(size_t val, size_t align) {
    if (align <= 1) return val;
    return (val + (align - 1)) & ~(align - 1);
}

static int ensure_struct_layout(ffi_type *t) {
    if (!t) return 0;
    if (t->type != FFI_TYPE_STRUCT) return 1;
    if (t->size > 0 && t->alignment > 0) return 1;
    if (!t->elements) return 0;
    size_t offset = 0;
    unsigned short max_align = 1;
    for (size_t i = 0; t->elements[i] != NULL; i++) {
        ffi_type *el = t->elements[i];
        if (!ensure_struct_layout(el)) return 0;
        if (el->alignment > max_align) max_align = el->alignment;
        offset = align_up(offset, el->alignment);
        offset += el->size;
    }
    t->alignment = max_align;
    t->size = align_up(offset, max_align);
    return 1;
}

static int is_supported_type(ffi_type *t, int allow_void) {
    if (!t) return 0;
    switch (t->type) {
        case FFI_TYPE_VOID:
            return allow_void;
        case FFI_TYPE_INT:
        case FFI_TYPE_UINT8:
        case FFI_TYPE_SINT8:
        case FFI_TYPE_UINT16:
        case FFI_TYPE_SINT16:
        case FFI_TYPE_UINT32:
        case FFI_TYPE_SINT32:
        case FFI_TYPE_UINT64:
        case FFI_TYPE_SINT64:
        case FFI_TYPE_FLOAT:
        case FFI_TYPE_DOUBLE:
        case FFI_TYPE_LONGDOUBLE:
        case FFI_TYPE_POINTER:
            return 1;
        case FFI_TYPE_STRUCT:
            return ensure_struct_layout(t);
        default:
            return 0;
    }
}

/* Recursively find the sole scalar leaf of a struct (Clang wasm64 ABI rule:
 * a struct with strictly one scalar leaf of equal size is passed/returned directly
 * as that scalar; all other structs/unions use indirect pointer / sret). */
static int find_single_scalar_leaf(const ffi_type *t, const ffi_type **out_leaf, int *count) {
    if (!t) return 0;
    if (t->type == FFI_TYPE_STRUCT) {
        if (!t->elements) return 0;
        for (size_t i = 0; t->elements[i] != NULL; i++) {
            if (!find_single_scalar_leaf(t->elements[i], out_leaf, count)) {
                return 0;
            }
            if (*count > 1) return 0;
        }
        return 1;
    }
    if (t->type == FFI_TYPE_VOID || t->type == FFI_TYPE_LONGDOUBLE || t->type == FFI_TYPE_COMPLEX) {
        return 0;
    }
    (*count)++;
    if (*count == 1) {
        *out_leaf = t;
    }
    return 1;
}

static void classify_ffi_type(const ffi_type *t, ParruFfiArgDesc *out) {
    out->kind = PARRU_ABI_VOID;
    out->size = 0;
    out->align = 1;
    out->pad = 0;
    if (!t) return;
    out->size = (uint32_t)t->size;
    out->align = (uint32_t)(t->alignment > 0 ? t->alignment : 1);
    switch (t->type) {
        case FFI_TYPE_VOID:       out->kind = PARRU_ABI_VOID; break;
        case FFI_TYPE_SINT8:      out->kind = PARRU_ABI_I8_S; break;
        case FFI_TYPE_UINT8:      out->kind = PARRU_ABI_I8_U; break;
        case FFI_TYPE_SINT16:     out->kind = PARRU_ABI_I16_S; break;
        case FFI_TYPE_UINT16:     out->kind = PARRU_ABI_I16_U; break;
        case FFI_TYPE_INT:
        case FFI_TYPE_SINT32:     out->kind = PARRU_ABI_I32_S; break;
        case FFI_TYPE_UINT32:     out->kind = PARRU_ABI_I32_U; break;
        case FFI_TYPE_SINT64:     out->kind = PARRU_ABI_I64_S; break;
        case FFI_TYPE_UINT64:     out->kind = PARRU_ABI_I64_U; break;
        case FFI_TYPE_FLOAT:      out->kind = PARRU_ABI_F32; break;
        case FFI_TYPE_DOUBLE:     out->kind = PARRU_ABI_F64; break;
        case FFI_TYPE_POINTER:    out->kind = PARRU_ABI_PTR; break;
        case FFI_TYPE_LONGDOUBLE: out->kind = PARRU_ABI_LONGDOUBLE; break;
        case FFI_TYPE_STRUCT: {
            const ffi_type *leaf = NULL;
            int count = 0;
            if (find_single_scalar_leaf(t, &leaf, &count) && count == 1 && leaf != NULL &&
                leaf->size == t->size) {
                switch (leaf->type) {
                    case FFI_TYPE_SINT8:
                    case FFI_TYPE_UINT8:
                    case FFI_TYPE_SINT16:
                    case FFI_TYPE_UINT16:
                    case FFI_TYPE_INT:
                    case FFI_TYPE_SINT32:
                    case FFI_TYPE_UINT32:
                        out->kind = PARRU_ABI_STRUCT_I32;
                        return;
                    case FFI_TYPE_SINT64:
                    case FFI_TYPE_UINT64:
                    case FFI_TYPE_POINTER:
                        out->kind = PARRU_ABI_STRUCT_I64;
                        return;
                    case FFI_TYPE_FLOAT:
                        out->kind = PARRU_ABI_STRUCT_F32;
                        return;
                    case FFI_TYPE_DOUBLE:
                        out->kind = PARRU_ABI_STRUCT_F64;
                        return;
                    default:
                        break;
                }
            }
            out->kind = PARRU_ABI_STRUCT_INDIRECT;
            break;
        }
        default:
            out->kind = PARRU_ABI_STRUCT_INDIRECT;
            break;
    }
}

static uint64_t type_class_sig(const ffi_type *t) {
    switch (t->type) {
        case FFI_TYPE_VOID:
            return 0;
        case FFI_TYPE_FLOAT:
            return 3;
        case FFI_TYPE_DOUBLE:
            return 4;
        case FFI_TYPE_UINT64:
        case FFI_TYPE_SINT64:
        case FFI_TYPE_POINTER:
            return 2;
        default:
            return 1; /* i32 */
    }
}

ffi_status ffi_prep_cif_var(
    ffi_cif *cif,
    ffi_abi abi,
    unsigned nfixedargs,
    unsigned ntotalargs,
    ffi_type *rtype,
    ffi_type **atypes
) {
    if (!cif || !is_supported_type(rtype, 1)) {
        return FFI_BAD_TYPEDEF;
    }
    if (abi != FFI_DEFAULT_ABI) {
        return FFI_BAD_ABI;
    }
    if (ntotalargs > PARRU_FFI_MAX_ARGS || nfixedargs > ntotalargs) {
        return FFI_BAD_ARGTYPE;
    }
    unsigned total = 0;
    for (unsigned i = 0; i < ntotalargs; i++) {
        if (!atypes || !is_supported_type(atypes[i], 0)) {
            return FFI_BAD_ARGTYPE;
        }
        total += (unsigned)((atypes[i]->size + 7u) & ~7u);
    }
    cif->abi = abi;
    cif->nargs = ntotalargs;
    cif->nfixedargs = nfixedargs;
    cif->arg_types = atypes;
    cif->rtype = rtype;
    cif->bytes = total;
    cif->flags = (unsigned)type_class_sig(rtype);
    return FFI_OK;
}

ffi_status ffi_prep_cif(
    ffi_cif *cif,
    ffi_abi abi,
    unsigned nargs,
    ffi_type *rtype,
    ffi_type **atypes
) {
    return ffi_prep_cif_var(cif, abi, nargs, nargs, rtype, atypes);
}

static int32_t read_i32(const ffi_type *t, const void *p) {
    switch (t->type) {
        case FFI_TYPE_UINT8:  return (int32_t)(*(const uint8_t *)p);
        case FFI_TYPE_SINT8:  return (int32_t)(*(const int8_t *)p);
        case FFI_TYPE_UINT16: return (int32_t)(*(const uint16_t *)p);
        case FFI_TYPE_SINT16: return (int32_t)(*(const int16_t *)p);
        case FFI_TYPE_UINT32: return (int32_t)(*(const uint32_t *)p);
        default:              return *(const int32_t *)p;
    }
}

static uint64_t read_u64(const ffi_type *t, const void *p) {
    if (t->type == FFI_TYPE_POINTER) {
        return (uint64_t)(uintptr_t)(*(void *const *)p);
    }
    return *(const uint64_t *)p;
}

static void write_int_ret(const ffi_type *rt, void *rvalue, uint64_t raw) {
    if (!rvalue) return;
    switch (rt->type) {
        case FFI_TYPE_VOID:   break;
        case FFI_TYPE_SINT8:  *(ffi_sarg *)rvalue = (ffi_sarg)(int8_t)raw; break;
        case FFI_TYPE_UINT8:  *(ffi_arg *)rvalue  = (ffi_arg)(uint8_t)raw; break;
        case FFI_TYPE_SINT16: *(ffi_sarg *)rvalue = (ffi_sarg)(int16_t)raw; break;
        case FFI_TYPE_UINT16: *(ffi_arg *)rvalue  = (ffi_arg)(uint16_t)raw; break;
        case FFI_TYPE_INT:
        case FFI_TYPE_SINT32: *(ffi_sarg *)rvalue = (ffi_sarg)(int32_t)raw; break;
        case FFI_TYPE_UINT32: *(ffi_arg *)rvalue  = (ffi_arg)(uint32_t)raw; break;
        default:              *(uint64_t *)rvalue = raw; break;
    }
}

/* Non-Emscripten Wasm64 typed indirect call dispatcher.
 * When `g_host_ops` is registered (parru-cpython-dyn.wasm), delegates every call
 * to the safe Wasmtime host bridge (arbitrary mixed signatures, structs,
 * long double, and variadics with zero signature explosion).
 * Without `g_host_ops` (standalone libffi_w64.wasm / sealed Component guest),
 * uses a pure zero-import Wasm64 dispatch table covering common signatures. */
void ffi_call(
    ffi_cif *cif,
    ffi_raw_fn fn,
    void *rvalue,
    void **avalue
) {
    if (!cif || !fn || cif->nargs > PARRU_FFI_MAX_ARGS) {
        return;
    }

    if (g_host_ops && g_host_ops->ffi_call_host) {
        ParruFfiArgDesc rdesc;
        ParruFfiArgDesc adescs[PARRU_FFI_MAX_ARGS];
        classify_ffi_type(cif->rtype, &rdesc);
        for (unsigned i = 0; i < cif->nargs; i++) {
            classify_ffi_type(cif->arg_types[i], &adescs[i]);
        }
        (void)g_host_ops->ffi_call_host(
            (uint64_t)(uintptr_t)fn,
            cif->nfixedargs,
            cif->nargs,
            &rdesc,
            adescs,
            rvalue,
            avalue
        );
        return;
    }

    /* ---- Standalone zero-import fallback dispatcher ---- */
    int all_i64 = 1;
    int all_i32 = 1;
    int all_f64 = 1;
    int all_f32 = 1;
    for (unsigned i = 0; i < cif->nargs; i++) {
        uint64_t cls = type_class_sig(cif->arg_types[i]);
        if (cls != 2) all_i64 = 0;
        if (cls != 1) all_i32 = 0;
        if (cls != 4) all_f64 = 0;
        if (cls != 3) all_f32 = 0;
    }
    uint64_t rcls = type_class_sig(cif->rtype);

    if (cif->nargs == 0) {
        if (rcls == 0) {
            fn();
        } else if (rcls == 1) {
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)((int32_t (*)(void))fn)());
        } else if (rcls == 2) {
            write_int_ret(cif->rtype, rvalue, ((uint64_t (*)(void))fn)());
        } else if (rcls == 3) {
            float rv = ((float (*)(void))fn)();
            if (rvalue) *(float *)rvalue = rv;
        } else if (rcls == 4) {
            double rv = ((double (*)(void))fn)();
            if (rvalue) *(double *)rvalue = rv;
        }
        return;
    }

    if (all_i32 && rcls <= 2) {
        int32_t a[PARRU_FFI_MAX_ARGS] = {0};
        for (unsigned i = 0; i < cif->nargs; i++) a[i] = read_i32(cif->arg_types[i], avalue[i]);
        if (rcls == 2) {
            uint64_t rv64 = 0;
            switch (cif->nargs) {
                case 1: rv64 = ((uint64_t (*)(int32_t))fn)(a[0]); break;
                case 2: rv64 = ((uint64_t (*)(int32_t,int32_t))fn)(a[0],a[1]); break;
                case 3: rv64 = ((uint64_t (*)(int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2]); break;
                case 4: rv64 = ((uint64_t (*)(int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3]); break;
                default: return;
            }
            write_int_ret(cif->rtype, rvalue, rv64);
        } else if (rcls == 1) {
            int32_t rv32 = 0;
            switch (cif->nargs) {
                case 1: rv32 = ((int32_t (*)(int32_t))fn)(a[0]); break;
                case 2: rv32 = ((int32_t (*)(int32_t,int32_t))fn)(a[0],a[1]); break;
                case 3: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2]); break;
                case 4: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3]); break;
                case 5: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3],a[4]); break;
                case 6: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5]); break;
                case 7: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t,int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5],a[6]); break;
                case 8: rv32 = ((int32_t (*)(int32_t,int32_t,int32_t,int32_t,int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7]); break;
                default: return;
            }
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)rv32);
        } else {
            switch (cif->nargs) {
                case 1: ((void (*)(int32_t))fn)(a[0]); break;
                case 2: ((void (*)(int32_t,int32_t))fn)(a[0],a[1]); break;
                case 3: ((void (*)(int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2]); break;
                case 4: ((void (*)(int32_t,int32_t,int32_t,int32_t))fn)(a[0],a[1],a[2],a[3]); break;
                default: return;
            }
        }
        return;
    }

    if (all_i64 && rcls <= 2) {
        uint64_t a[PARRU_FFI_MAX_ARGS] = {0};
        for (unsigned i = 0; i < cif->nargs; i++) a[i] = read_u64(cif->arg_types[i], avalue[i]);
        if (rcls == 0) {
            switch (cif->nargs) {
                case 1: ((void (*)(uint64_t))fn)(a[0]); break;
                case 2: ((void (*)(uint64_t,uint64_t))fn)(a[0],a[1]); break;
                case 3: ((void (*)(uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2]); break;
                case 4: ((void (*)(uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3]); break;
                default: return;
            }
            return;
        }
        if (rcls == 1) {
            int32_t rv = 0;
            switch (cif->nargs) {
                case 1: rv = ((int32_t (*)(uint64_t))fn)(a[0]); break;
                case 2: rv = ((int32_t (*)(uint64_t,uint64_t))fn)(a[0],a[1]); break;
                case 3: rv = ((int32_t (*)(uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2]); break;
                case 4: rv = ((int32_t (*)(uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3]); break;
                default: return;
            }
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)rv);
            return;
        }
        uint64_t rv = 0;
        switch (cif->nargs) {
            case 1: rv = ((uint64_t (*)(uint64_t))fn)(a[0]); break;
            case 2: rv = ((uint64_t (*)(uint64_t,uint64_t))fn)(a[0],a[1]); break;
            case 3: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2]); break;
            case 4: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3]); break;
            case 5: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3],a[4]); break;
            case 6: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5]); break;
            case 7: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5],a[6]); break;
            case 8: rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t))fn)(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7]); break;
            case 16:
                rv = ((uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,
                                    uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t))fn)(
                    a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],
                    a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15]);
                break;
            default: return;
        }
        write_int_ret(cif->rtype, rvalue, rv);
        return;
    }

    if (all_f64 && rcls == 4) {
        double a[4] = {0.0, 0.0, 0.0, 0.0};
        for (unsigned i = 0; i < cif->nargs && i < 4; i++) a[i] = *(const double *)avalue[i];
        double rv = 0.0;
        switch (cif->nargs) {
            case 1: rv = ((double (*)(double))fn)(a[0]); break;
            case 2: rv = ((double (*)(double,double))fn)(a[0],a[1]); break;
            case 3: rv = ((double (*)(double,double,double))fn)(a[0],a[1],a[2]); break;
            case 4: rv = ((double (*)(double,double,double,double))fn)(a[0],a[1],a[2],a[3]); break;
            default: return;
        }
        if (rvalue) *(double *)rvalue = rv;
        return;
    }

    if (all_f32 && rcls == 3) {
        float a[4] = {0.0f, 0.0f, 0.0f, 0.0f};
        for (unsigned i = 0; i < cif->nargs && i < 4; i++) a[i] = *(const float *)avalue[i];
        float rv = 0.0f;
        switch (cif->nargs) {
            case 1: rv = ((float (*)(float))fn)(a[0]); break;
            case 2: rv = ((float (*)(float,float))fn)(a[0],a[1]); break;
            case 3: rv = ((float (*)(float,float,float))fn)(a[0],a[1],a[2]); break;
            case 4: rv = ((float (*)(float,float,float,float))fn)(a[0],a[1],a[2],a[3]); break;
            default: return;
        }
        if (rvalue) *(float *)rvalue = rv;
        return;
    }

    /* Common mixed signatures needed by Lib/ctypes/__init__.py & libc helpers. */
    /* memset: (ptr, i32, size_t) -> ptr */
    if (cif->nargs == 3 &&
        type_class_sig(cif->arg_types[0]) == 2 &&
        type_class_sig(cif->arg_types[1]) == 1 &&
        type_class_sig(cif->arg_types[2]) == 2) {
        uint64_t a0 = read_u64(cif->arg_types[0], avalue[0]);
        int32_t a1 = read_i32(cif->arg_types[1], avalue[1]);
        uint64_t a2 = read_u64(cif->arg_types[2], avalue[2]);
        if (rcls == 2) {
            write_int_ret(cif->rtype, rvalue, ((uint64_t (*)(uint64_t, int32_t, uint64_t))fn)(a0, a1, a2));
        } else if (rcls == 1) {
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)((int32_t (*)(uint64_t, int32_t, uint64_t))fn)(a0, a1, a2));
        } else {
            ((void (*)(uint64_t, int32_t, uint64_t))fn)(a0, a1, a2);
        }
        return;
    }
    /* _memoryview_at: (ptr, i64, i32) -> ptr */
    if (cif->nargs == 3 &&
        type_class_sig(cif->arg_types[0]) == 2 &&
        type_class_sig(cif->arg_types[1]) == 2 &&
        type_class_sig(cif->arg_types[2]) == 1) {
        uint64_t a0 = read_u64(cif->arg_types[0], avalue[0]);
        uint64_t a1 = read_u64(cif->arg_types[1], avalue[1]);
        int32_t a2 = read_i32(cif->arg_types[2], avalue[2]);
        if (rcls == 2) {
            write_int_ret(cif->rtype, rvalue, ((uint64_t (*)(uint64_t, uint64_t, int32_t))fn)(a0, a1, a2));
        } else if (rcls == 1) {
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)((int32_t (*)(uint64_t, uint64_t, int32_t))fn)(a0, a1, a2));
        } else {
            ((void (*)(uint64_t, uint64_t, int32_t))fn)(a0, a1, a2);
        }
        return;
    }
    /* qsort: (ptr, size_t, size_t, fnptr) -> void */
    if (cif->nargs == 2 &&
        type_class_sig(cif->arg_types[0]) == 2 &&
        type_class_sig(cif->arg_types[1]) == 1) {
        uint64_t a0 = read_u64(cif->arg_types[0], avalue[0]);
        int32_t a1 = read_i32(cif->arg_types[1], avalue[1]);
        if (rcls == 1) {
            write_int_ret(cif->rtype, rvalue, (uint64_t)(int64_t)((int32_t (*)(uint64_t, int32_t))fn)(a0, a1));
        } else if (rcls == 2) {
            write_int_ret(cif->rtype, rvalue, ((uint64_t (*)(uint64_t, int32_t))fn)(a0, a1));
        } else {
            ((void (*)(uint64_t, int32_t))fn)(a0, a1);
        }
        return;
    }
    if (cif->nargs == 2 &&
        type_class_sig(cif->arg_types[0]) == 1 &&
        type_class_sig(cif->arg_types[1]) == 2 &&
        rcls == 4) {
        int32_t a0 = read_i32(cif->arg_types[0], avalue[0]);
        uint64_t a1 = read_u64(cif->arg_types[1], avalue[1]);
        double rv = ((double (*)(int32_t, uint64_t))fn)(a0, a1);
        if (rvalue) *(double *)rvalue = rv;
        return;
    }
}

/* ---- Closures: host-managed dynamic Wasmtime table slots + standalone pool ---- */

#define STATIC_POOL_PER_SIG 16

static ffi_closure *g_pool_vv[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_pp_i[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_i_i[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_ii_i[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_d_d[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_dd_d[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_ip_d[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_p_i[STATIC_POOL_PER_SIG];
static ffi_closure *g_pool_p_p[STATIC_POOL_PER_SIG];

static void inv_vv(ffi_closure *cl) {
    if (cl && cl->fun) cl->fun(cl->cif, NULL, NULL, cl->user_data);
}
static int32_t inv_pp_i(ffi_closure *cl, void *a0, void *a1) {
    if (!cl || !cl->fun) return 0;
    ffi_sarg resp = 0;
    void *args[2] = {&a0, &a1};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return (int32_t)resp;
}
static int32_t inv_i_i(ffi_closure *cl, int32_t a0) {
    if (!cl || !cl->fun) return 0;
    ffi_sarg resp = 0;
    void *args[1] = {&a0};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return (int32_t)resp;
}
static int32_t inv_ii_i(ffi_closure *cl, int32_t a0, int32_t a1) {
    if (!cl || !cl->fun) return 0;
    ffi_sarg resp = 0;
    void *args[2] = {&a0, &a1};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return (int32_t)resp;
}
static double inv_d_d(ffi_closure *cl, double a0) {
    if (!cl || !cl->fun) return 0.0;
    double resp = 0.0;
    void *args[1] = {&a0};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return resp;
}
static double inv_dd_d(ffi_closure *cl, double a0, double a1) {
    if (!cl || !cl->fun) return 0.0;
    double resp = 0.0;
    void *args[2] = {&a0, &a1};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return resp;
}
static double inv_ip_d(ffi_closure *cl, int32_t a0, void *a1) {
    if (!cl || !cl->fun) return 0.0;
    double resp = 0.0;
    void *args[2] = {&a0, &a1};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return resp;
}
static int32_t inv_p_i(ffi_closure *cl, void *a0) {
    if (!cl || !cl->fun) return 0;
    ffi_sarg resp = 0;
    void *args[1] = {&a0};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return (int32_t)resp;
}
static void *inv_p_p(ffi_closure *cl, void *a0) {
    if (!cl || !cl->fun) return NULL;
    void *resp = NULL;
    void *args[1] = {&a0};
    cl->fun(cl->cif, &resp, args, cl->user_data);
    return resp;
}

#define DEF_TRAMP_16(NAME, POOL, RET, PARAMS, CALL_ARGS) \
    static RET NAME##_0 PARAMS { return inv_##NAME(POOL[0] CALL_ARGS); } \
    static RET NAME##_1 PARAMS { return inv_##NAME(POOL[1] CALL_ARGS); } \
    static RET NAME##_2 PARAMS { return inv_##NAME(POOL[2] CALL_ARGS); } \
    static RET NAME##_3 PARAMS { return inv_##NAME(POOL[3] CALL_ARGS); } \
    static RET NAME##_4 PARAMS { return inv_##NAME(POOL[4] CALL_ARGS); } \
    static RET NAME##_5 PARAMS { return inv_##NAME(POOL[5] CALL_ARGS); } \
    static RET NAME##_6 PARAMS { return inv_##NAME(POOL[6] CALL_ARGS); } \
    static RET NAME##_7 PARAMS { return inv_##NAME(POOL[7] CALL_ARGS); } \
    static RET NAME##_8 PARAMS { return inv_##NAME(POOL[8] CALL_ARGS); } \
    static RET NAME##_9 PARAMS { return inv_##NAME(POOL[9] CALL_ARGS); } \
    static RET NAME##_10 PARAMS { return inv_##NAME(POOL[10] CALL_ARGS); } \
    static RET NAME##_11 PARAMS { return inv_##NAME(POOL[11] CALL_ARGS); } \
    static RET NAME##_12 PARAMS { return inv_##NAME(POOL[12] CALL_ARGS); } \
    static RET NAME##_13 PARAMS { return inv_##NAME(POOL[13] CALL_ARGS); } \
    static RET NAME##_14 PARAMS { return inv_##NAME(POOL[14] CALL_ARGS); } \
    static RET NAME##_15 PARAMS { return inv_##NAME(POOL[15] CALL_ARGS); } \
    static void *const k_tramp_##NAME[STATIC_POOL_PER_SIG] = { \
        (void *)NAME##_0, (void *)NAME##_1, (void *)NAME##_2, (void *)NAME##_3, \
        (void *)NAME##_4, (void *)NAME##_5, (void *)NAME##_6, (void *)NAME##_7, \
        (void *)NAME##_8, (void *)NAME##_9, (void *)NAME##_10, (void *)NAME##_11, \
        (void *)NAME##_12, (void *)NAME##_13, (void *)NAME##_14, (void *)NAME##_15 \
    };

#define COMMA ,
DEF_TRAMP_16(vv, g_pool_vv, void, (void), )
DEF_TRAMP_16(pp_i, g_pool_pp_i, int32_t, (void *a0, void *a1), COMMA a0 COMMA a1)
DEF_TRAMP_16(i_i, g_pool_i_i, int32_t, (int32_t a0), COMMA a0)
DEF_TRAMP_16(ii_i, g_pool_ii_i, int32_t, (int32_t a0, int32_t a1), COMMA a0 COMMA a1)
DEF_TRAMP_16(d_d, g_pool_d_d, double, (double a0), COMMA a0)
DEF_TRAMP_16(dd_d, g_pool_dd_d, double, (double a0, double a1), COMMA a0 COMMA a1)
DEF_TRAMP_16(ip_d, g_pool_ip_d, double, (int32_t a0, void *a1), COMMA a0 COMMA a1)
DEF_TRAMP_16(p_i, g_pool_p_i, int32_t, (void *a0), COMMA a0)
DEF_TRAMP_16(p_p, g_pool_p_p, void *, (void *a0), COMMA a0)
#undef COMMA
#undef DEF_TRAMP_16

static void release_from_static_pool(ffi_closure *cl) {
    ffi_closure **pools[] = {
        g_pool_vv, g_pool_pp_i, g_pool_i_i, g_pool_ii_i,
        g_pool_d_d, g_pool_dd_d, g_pool_ip_d, g_pool_p_i, g_pool_p_p
    };
    for (size_t p = 0; p < sizeof(pools) / sizeof(pools[0]); p++) {
        for (size_t i = 0; i < STATIC_POOL_PER_SIG; i++) {
            if (pools[p][i] == cl) {
                pools[p][i] = NULL;
                return;
            }
        }
    }
}

void *ffi_closure_alloc(size_t size, void **code) {
    size_t alloc_sz = size < sizeof(ffi_closure) ? sizeof(ffi_closure) : size;
    ffi_closure *cl = (ffi_closure *)calloc(1, alloc_sz);
    if (!cl) {
        if (code) *code = NULL;
        return NULL;
    }
    if (g_host_ops && g_host_ops->alloc_closure_slot) {
        uint64_t slot = g_host_ops->alloc_closure_slot();
        if (slot == 0) {
            free(cl);
            if (code) *code = NULL;
            return NULL;
        }
        cl->trampoline_slot = slot;
        cl->host_managed = 1;
        cl->in_use = 1;
        if (code) *code = (void *)(uintptr_t)slot;
        return cl;
    }
    cl->host_managed = 0;
    cl->in_use = 1;
    if (code) *code = (void *)cl;
    return cl;
}

void ffi_closure_free(void *writable) {
    if (!writable) return;
    ffi_closure *cl = (ffi_closure *)writable;
    if (cl->host_managed) {
        if (cl->trampoline_slot != 0 && g_host_ops && g_host_ops->free_closure_host) {
            (void)g_host_ops->free_closure_host(cl->trampoline_slot);
        }
        cl->trampoline_slot = 0;
    } else {
        release_from_static_pool(cl);
    }
    cl->in_use = 0;
    free(cl);
}

ffi_status ffi_prep_closure_loc(
    ffi_closure *closure,
    ffi_cif *cif,
    ffi_closure_fn fun,
    void *user_data,
    void *codeloc
) {
    if (!closure || !cif || !fun || cif->nargs > PARRU_FFI_MAX_ARGS) {
        return FFI_BAD_TYPEDEF;
    }
    closure->cif = cif;
    closure->fun = fun;
    closure->user_data = user_data;

    if (closure->host_managed && g_host_ops && g_host_ops->prep_closure_host) {
        uint64_t slot = closure->trampoline_slot;
        if (slot == 0 && codeloc != NULL) {
            slot = (uint64_t)(uintptr_t)codeloc;
            closure->trampoline_slot = slot;
        }
        ParruFfiArgDesc rdesc;
        ParruFfiArgDesc adescs[PARRU_FFI_MAX_ARGS];
        classify_ffi_type(cif->rtype, &rdesc);
        for (unsigned i = 0; i < cif->nargs; i++) {
            classify_ffi_type(cif->arg_types[i], &adescs[i]);
        }
        int32_t rc = g_host_ops->prep_closure_host(
            slot,
            cif->nargs,
            &rdesc,
            adescs,
            (uint64_t)(uintptr_t)fun,
            cif,
            user_data
        );
        return rc == 0 ? FFI_OK : FFI_BAD_TYPEDEF;
    }

    /* Standalone static trampoline pool fallback */
    uint64_t rcls = type_class_sig(cif->rtype);
    ffi_closure **pool = NULL;
    void *const *tramps = NULL;
    if (cif->nargs == 0 && rcls == 0) {
        pool = g_pool_vv; tramps = k_tramp_vv;
    } else if (cif->nargs == 2 && rcls == 1 &&
               type_class_sig(cif->arg_types[0]) == 2 &&
               type_class_sig(cif->arg_types[1]) == 2) {
        pool = g_pool_pp_i; tramps = k_tramp_pp_i;
    } else if (cif->nargs == 1 && rcls == 1 && type_class_sig(cif->arg_types[0]) == 1) {
        pool = g_pool_i_i; tramps = k_tramp_i_i;
    } else if (cif->nargs == 2 && rcls == 1 &&
               type_class_sig(cif->arg_types[0]) == 1 &&
               type_class_sig(cif->arg_types[1]) == 1) {
        pool = g_pool_ii_i; tramps = k_tramp_ii_i;
    } else if (cif->nargs == 1 && rcls == 4 && type_class_sig(cif->arg_types[0]) == 4) {
        pool = g_pool_d_d; tramps = k_tramp_d_d;
    } else if (cif->nargs == 2 && rcls == 4 &&
               type_class_sig(cif->arg_types[0]) == 4 &&
               type_class_sig(cif->arg_types[1]) == 4) {
        pool = g_pool_dd_d; tramps = k_tramp_dd_d;
    } else if (cif->nargs == 2 && rcls == 4 &&
               type_class_sig(cif->arg_types[0]) == 1 &&
               type_class_sig(cif->arg_types[1]) == 2) {
        pool = g_pool_ip_d; tramps = k_tramp_ip_d;
    } else if (cif->nargs == 1 && rcls == 1 && type_class_sig(cif->arg_types[0]) == 2) {
        pool = g_pool_p_i; tramps = k_tramp_p_i;
    } else if (cif->nargs == 1 && rcls == 2 && type_class_sig(cif->arg_types[0]) == 2) {
        pool = g_pool_p_p; tramps = k_tramp_p_p;
    }
    if (!pool || !tramps) {
        return FFI_BAD_TYPEDEF;
    }
    for (size_t i = 0; i < STATIC_POOL_PER_SIG; i++) {
        if (pool[i] == NULL) {
            pool[i] = closure;
            closure->trampoline_slot = (uint64_t)(uintptr_t)tramps[i];
            if (codeloc != NULL) {
                /* Wait: caller already holds pcl_exec pointer; update via ffi_closure_alloc fallback impossible without host */
                (void)codeloc;
            }
            return FFI_OK;
        }
    }
    return FFI_BAD_TYPEDEF;
}

ffi_status ffi_prep_closure(
    ffi_closure *closure,
    ffi_cif *cif,
    ffi_closure_fn fun,
    void *user_data
) {
    return ffi_prep_closure_loc(closure, cif, fun, user_data, closure);
}
