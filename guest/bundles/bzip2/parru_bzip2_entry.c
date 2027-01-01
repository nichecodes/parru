#include <stdint.h>
#include <string.h>
#include "bzlib.h"

void bz_internal_error(int errcode) {
    (void)errcode;
    __builtin_trap();
}

int64_t parru_bzip2_selftest(int32_t repeats) {
    if (repeats < 1) repeats = 1;
    if (repeats > 64) repeats = 64;
    const char *phrase = "Parru freestanding wasm64 bzip2 1.0.8 codec roundtrip! ";
    size_t plen = strlen(phrase);
    size_t in_len = plen * (size_t)repeats;
    unsigned char src[4096];
    unsigned char comp[8192];
    unsigned char out[4096];
    if (in_len > sizeof(src)) return -1;
    for (int i = 0; i < repeats; i++) {
        memcpy(src + (size_t)i * plen, phrase, plen);
    }
    unsigned int comp_len = (unsigned int)sizeof(comp);
    if (BZ2_bzBuffToBuffCompress((char *)comp, &comp_len, (char *)src, (unsigned int)in_len, 5, 0, 0) != BZ_OK) {
        return -2;
    }
    unsigned int out_len = (unsigned int)sizeof(out);
    if (BZ2_bzBuffToBuffDecompress((char *)out, &out_len, (char *)comp, comp_len, 0, 0) != BZ_OK) {
        return -3;
    }
    if (out_len != in_len || memcmp(src, out, in_len) != 0) {
        return -4;
    }
    return (int64_t)((((uint64_t)comp_len) << 32) | (uint64_t)out_len);
}
