#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zlib.h"

/* Freestanding Z_SOLO zlib 1.4 wasm64 bundle entrypoint (zero wasi-libc, zero POSIX gz*). */

static voidpf parru_zalloc(voidpf opaque, uInt items, uInt size) {
    (void)opaque;
    return calloc((size_t)items, (size_t)size);
}

static void parru_zfree(voidpf opaque, voidpf address) {
    (void)opaque;
    free(address);
}

int32_t parru_zlib_version_code(void) {
    return (int32_t)ZLIB_VERNUM;
}

int64_t parru_zlib_selftest(int32_t repeat) {
    if (repeat <= 0) {
        repeat = 8;
    }
    if (repeat > 64) {
        repeat = 64;
    }
    static const char kPattern[] =
        "parru wasm64 freestanding zlib-1.4 patchfs-chunk integrity payload!\n";
    const size_t pat_len = sizeof(kPattern) - 1;
    const size_t raw_len = pat_len * (size_t)repeat;

    unsigned char raw_buf[64 * 80];
    unsigned char cmp_buf[64 * 80 + 128];
    unsigned char out_buf[64 * 80];

    if (raw_len > sizeof(raw_buf)) {
        return -1;
    }
    for (int32_t i = 0; i < repeat; i++) {
        memcpy(raw_buf + ((size_t)i * pat_len), kPattern, pat_len);
    }

    uLong orig_crc = crc32(0L, Z_NULL, 0);
    orig_crc = crc32(orig_crc, raw_buf, (uInt)raw_len);

    z_stream dstrm;
    memset(&dstrm, 0, sizeof(dstrm));
    dstrm.zalloc = parru_zalloc;
    dstrm.zfree = parru_zfree;
    int rc = deflateInit(&dstrm, 6);
    if (rc != Z_OK) {
        return -10 - rc;
    }
    dstrm.next_in = raw_buf;
    dstrm.avail_in = (uInt)raw_len;
    dstrm.next_out = cmp_buf;
    dstrm.avail_out = (uInt)sizeof(cmp_buf);
    rc = deflate(&dstrm, Z_FINISH);
    uLong cmp_len = dstrm.total_out;
    deflateEnd(&dstrm);
    if (rc != Z_STREAM_END || cmp_len >= raw_len) {
        return -20 - rc;
    }

    z_stream istrm;
    memset(&istrm, 0, sizeof(istrm));
    istrm.zalloc = parru_zalloc;
    istrm.zfree = parru_zfree;
    rc = inflateInit(&istrm);
    if (rc != Z_OK) {
        return -30 - rc;
    }
    istrm.next_in = cmp_buf;
    istrm.avail_in = (uInt)cmp_len;
    istrm.next_out = out_buf;
    istrm.avail_out = (uInt)sizeof(out_buf);
    rc = inflate(&istrm, Z_FINISH);
    uLong out_len = istrm.total_out;
    inflateEnd(&istrm);
    if (rc != Z_STREAM_END || out_len != raw_len) {
        return -40 - rc;
    }
    if (memcmp(raw_buf, out_buf, raw_len) != 0) {
        return -50;
    }

    uLong check_crc = crc32(0L, Z_NULL, 0);
    check_crc = crc32(check_crc, out_buf, (uInt)out_len);
    if (check_crc != orig_crc) {
        return -51;
    }

    return (int64_t)(((uint64_t)check_crc << 16) ^ (uint64_t)cmp_len);
}
