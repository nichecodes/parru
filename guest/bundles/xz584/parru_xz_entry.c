#include <stdint.h>
#include <string.h>
#include "lzma.h"

int64_t parru_xz_selftest(int32_t repeats) {
    if (repeats < 1) repeats = 1;
    if (repeats > 64) repeats = 64;
    const char *phrase = "Parru freestanding wasm64 liblzma xz 5.8.4 roundtrip! ";
    size_t plen = strlen(phrase);
    size_t in_len = plen * (size_t)repeats;
    uint8_t src[4096];
    uint8_t comp[8192];
    uint8_t out[4096];
    if (in_len > sizeof(src)) return -1;
    for (int i = 0; i < repeats; i++) {
        memcpy(src + (size_t)i * plen, phrase, plen);
    }
    size_t comp_pos = 0;
    if (lzma_easy_buffer_encode(3, LZMA_CHECK_CRC64, NULL, src, in_len, comp, &comp_pos, sizeof(comp)) != LZMA_OK) {
        return -2;
    }
    uint64_t memlimit = 64ULL * 1024ULL * 1024ULL;
    size_t in_pos = 0;
    size_t out_pos = 0;
    if (lzma_stream_buffer_decode(&memlimit, 0, NULL, comp, &in_pos, comp_pos, out, &out_pos, sizeof(out)) != LZMA_OK) {
        return -3;
    }
    if (out_pos != in_len || memcmp(src, out, in_len) != 0) {
        return -4;
    }
    return (int64_t)((((uint64_t)comp_pos) << 32) | (uint64_t)out_pos);
}
