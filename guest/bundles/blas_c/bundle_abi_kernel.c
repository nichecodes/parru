#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "parru_cblas_common.h"
#include "zlib.h"

/* Shared bundle compute kernels exercised identically across Model 1 (`shared_pic_w64`),
 * Model 2 (`isolated_exchange_w64`), and Model 3 (`static_profile_w64`).
 */

static uint64_t g_bnd_arena_off = 0;
static unsigned char g_bnd_scratch[2 * 1024 * 1024] __attribute__((aligned(128)));
static unsigned char g_zlib_cmp[1024 * 1024 + 4096] __attribute__((aligned(128)));

#if defined(PARRU_NEED_XFER_BUF) && PARRU_NEED_XFER_BUF
/* Fixed scratch pool for Model 2 host-mediated ExchangeSlab transfers. */
static unsigned char g_xfer_in[16 * 1024 * 1024] __attribute__((aligned(128)));
static unsigned char g_xfer_out[16 * 1024 * 1024] __attribute__((aligned(128)));

uint64_t parru_bundle_xfer_in_ptr(void) {
    return (uint64_t)(uintptr_t)g_xfer_in;
}

uint64_t parru_bundle_xfer_out_ptr(void) {
    return (uint64_t)(uintptr_t)g_xfer_out;
}

uint64_t parru_bundle_xfer_cap(void) {
    return (uint64_t)sizeof(g_xfer_in);
}
#endif

int64_t parru_bundle_arrow_dot_ptr(uint64_t ptr_x, uint64_t ptr_y, int64_t count) {
    const double *x = (const double *)(uintptr_t)ptr_x;
    const double *y = (const double *)(uintptr_t)ptr_y;
    double res = parru_ddot(count, x, y);
    int64_t bits = 0;
    memcpy(&bits, &res, sizeof(bits));
    return bits;
}

int64_t parru_bundle_arrow_axpy_ptr(uint64_t ptr_x, uint64_t ptr_y, int64_t count, double alpha) {
    const double *x = (const double *)(uintptr_t)ptr_x;
    double *y = (double *)(uintptr_t)ptr_y;
    parru_daxpy(count, alpha, x, y);
    int64_t bits = 0;
    memcpy(&bits, &y[count > 0 ? count - 1 : 0], sizeof(bits));
    return bits;
}

static voidpf parru_zalloc(voidpf opaque, uInt items, uInt size) {
    (void)opaque;
    size_t want = ((size_t)items * (size_t)size + 15UL) & ~15UL;
    if (g_bnd_arena_off + want > sizeof(g_bnd_scratch)) {
        return Z_NULL;
    }
    void *p = g_bnd_scratch + g_bnd_arena_off;
    g_bnd_arena_off += want;
    memset(p, 0, want);
    return p;
}

static void parru_zfree(voidpf opaque, voidpf address) {
    (void)opaque;
    (void)address;
}

int64_t parru_bundle_zlib_roundtrip_ptr(uint64_t ptr_in, uint64_t len, uint64_t ptr_out) {
    const unsigned char *in = (const unsigned char *)(uintptr_t)ptr_in;
    unsigned char *out = (unsigned char *)(uintptr_t)ptr_out;
    if (len > 1024 * 1024) {
        return -1;
    }

    g_bnd_arena_off = 0;
    z_stream ds;
    memset(&ds, 0, sizeof(ds));
    ds.zalloc = parru_zalloc;
    ds.zfree = parru_zfree;
    if (deflateInit(&ds, 1) != Z_OK) {
        return -2;
    }
    ds.next_in = (Bytef *)in;
    ds.avail_in = (uInt)len;
    ds.next_out = g_zlib_cmp;
    ds.avail_out = (uInt)sizeof(g_zlib_cmp);
    int rc = deflate(&ds, Z_FINISH);
    uLong cmp_len = ds.total_out;
    deflateEnd(&ds);
    if (rc != Z_STREAM_END) {
        return -3;
    }

    g_bnd_arena_off = 0;
    z_stream is;
    memset(&is, 0, sizeof(is));
    is.zalloc = parru_zalloc;
    is.zfree = parru_zfree;
    if (inflateInit(&is) != Z_OK) {
        return -4;
    }
    is.next_in = g_zlib_cmp;
    is.avail_in = (uInt)cmp_len;
    is.next_out = out;
    is.avail_out = (uInt)len;
    rc = inflate(&is, Z_FINISH);
    uLong out_len = is.total_out;
    inflateEnd(&is);
    if (rc != Z_STREAM_END || out_len != len) {
        return -5;
    }

    uLong c = crc32(0L, Z_NULL, 0);
    c = crc32(c, out, (uInt)out_len);
    return (int64_t)(((uint64_t)c << 16) ^ (uint64_t)cmp_len);
}
