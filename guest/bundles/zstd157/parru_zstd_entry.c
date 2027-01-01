#include <stdint.h>
#include <string.h>
#include "zstd.h"

int32_t parru_zstd_version_number(void) {
    return (int32_t)ZSTD_versionNumber();
}

int64_t parru_zstd_selftest(int32_t repeats) {
    if (repeats < 1) repeats = 1;
    if (repeats > 64) repeats = 64;
    const char *phrase = "Parru freestanding wasm64 zstd 1.5.7 codec roundtrip! ";
    size_t plen = strlen(phrase);
    size_t in_len = plen * (size_t)repeats;
    uint8_t src[4096];
    uint8_t comp[8192];
    uint8_t out[4096];
    if (in_len > sizeof(src)) return -1;
    for (int i = 0; i < repeats; i++) {
        memcpy(src + (size_t)i * plen, phrase, plen);
    }
    size_t comp_len = ZSTD_compress(comp, sizeof(comp), src, in_len, 3);
    if (ZSTD_isError(comp_len)) return -2;
    size_t out_len = ZSTD_decompress(out, sizeof(out), comp, comp_len);
    if (ZSTD_isError(out_len)) return -3;
    if (out_len != in_len || memcmp(src, out, in_len) != 0) return -4;
    return (int64_t)((((uint64_t)comp_len) << 32) | (uint64_t)out_len);
}
