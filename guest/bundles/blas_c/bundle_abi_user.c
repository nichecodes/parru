#include <stdint.h>
#include <string.h>

/* User-world scalar arena provider for Phase F 3-way Bundle-ABI benchmark.
 * Strictly compiled with `-mno-simd128 -mno-relaxed-simd`.
 * In Model 1 (`shared_pic_w64`), exports `memory` (64 MiB..256 MiB) shared
 * with the dynamic scientific bundle (whose static data starts at 48 MiB).
 */

#define USER_ARENA_SIZE (36UL * 1024UL * 1024UL) /* Safely below 48 MiB bundle base in Model 1; linker-disjoint in Model 3 */

static unsigned char g_user_arena[USER_ARENA_SIZE] __attribute__((aligned(128)));
static uint64_t g_arena_off = 0;

void parru_user_reset(void) {
    g_arena_off = 0;
}

uint64_t parru_user_alloc(uint64_t nbytes) {
    uint64_t aligned = (nbytes + 127UL) & ~127UL;
    if (g_arena_off + aligned > USER_ARENA_SIZE) {
        return 0;
    }
    uint64_t ptr = (uint64_t)(uintptr_t)(g_user_arena + g_arena_off);
    g_arena_off += aligned;
    return ptr;
}

uint64_t parru_user_fill_f64(uint64_t ptr_addr, int64_t count, int32_t seed) {
    double *p = (double *)(uintptr_t)ptr_addr;
    for (int64_t i = 0; i < count; i++) {
        p[i] = (double)((i + seed) & 255) * 0.0625 + 1.0;
    }
    return (uint64_t)count * sizeof(double);
}

uint64_t parru_user_fill_bytes(uint64_t ptr_addr, uint64_t len, int32_t seed) {
    unsigned char *p = (unsigned char *)(uintptr_t)ptr_addr;
    for (uint64_t i = 0; i < len; i++) {
        p[i] = (unsigned char)((i * 17U + (uint64_t)seed) & 0xFFU);
    }
    return len;
}

int64_t parru_user_checksum_f64(uint64_t ptr_addr, int64_t count) {
    const double *p = (const double *)(uintptr_t)ptr_addr;
    double s = 0.0;
    int64_t step = count > 1024 ? (count / 1024) : 1;
    for (int64_t i = 0; i < count; i += step) {
        s += p[i];
    }
    int64_t bits = 0;
    memcpy(&bits, &s, sizeof(bits));
    return bits;
}
