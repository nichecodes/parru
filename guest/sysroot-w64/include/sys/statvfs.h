#ifndef PARRU_W64_SYS_STATVFS_H
#define PARRU_W64_SYS_STATVFS_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t fsblkcnt_t;
typedef uint64_t fsfilcnt_t;

struct statvfs {
    unsigned long f_bsize;
    unsigned long f_frsize;
    fsblkcnt_t f_blocks;
    fsblkcnt_t f_bfree;
    fsblkcnt_t f_bavail;
    fsfilcnt_t f_files;
    fsfilcnt_t f_ffree;
    fsfilcnt_t f_favail;
    unsigned long f_fsid;
    unsigned long f_flag;
    unsigned long f_namemax;
};

static inline void __parru_fill_statvfs(struct statvfs *buf) {
    memset(buf, 0, sizeof(*buf));
    /* Virtual PatchFS backing capacity (4 GiB nominal, 16 KiB block size). */
    buf->f_bsize = 16384UL;
    buf->f_frsize = 16384UL;
    buf->f_blocks = 262144ULL;
    buf->f_bfree = 245760ULL;
    buf->f_bavail = 245760ULL;
    buf->f_files = 1048576ULL;
    buf->f_ffree = 1048000ULL;
    buf->f_favail = 1048000ULL;
    buf->f_fsid = 0x54414C41UL;
    buf->f_namemax = 255UL;
}

static inline int statvfs(const char *path, struct statvfs *buf) {
    (void)path;
    if (!buf) return -1;
    __parru_fill_statvfs(buf);
    return 0;
}

static inline int fstatvfs(int fd, struct statvfs *buf) {
    (void)fd;
    if (!buf) return -1;
    __parru_fill_statvfs(buf);
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif
