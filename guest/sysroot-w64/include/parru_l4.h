#ifndef PARRU_L4_H
#define PARRU_L4_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Parru freestanding wasm64 LP64 ABI contract (zero wasi-libc). */
#define PARRU_APPLE_CACHE_LINE 128UL
#define PARRU_WASM_PAGE_BYTES 65536UL

/* Heap telemetry exposed by guest/sysroot-w64/src/alloc_l4.c. */
typedef struct {
    uint64_t allocated_bytes;
    uint64_t capacity_bytes;
    uint64_t peak_bytes;
    uint64_t live_allocations;
} ParruHeapStats;

void parru_heap_stats(ParruHeapStats *out);

/* Zero-copy CPython 3.15 LP64 Py_buffer view for shared wasm64 scientific bundles. */
typedef struct {
    void *buf;
    int64_t len;
    int64_t itemsize;
    int32_t readonly;
    int32_t ndim;
    const char *format;
    const int64_t *shape;
    const int64_t *strides;
} ParruPyBuffer;

/* Arrow C Data Interface (LP64 exact layout for zero-copy Polars/NumPy/SciPy). */
typedef struct ParruArrowSchema {
    const char *format;
    const char *name;
    const char *metadata;
    int64_t flags;
    int64_t n_children;
    struct ParruArrowSchema **children;
    struct ParruArrowSchema *dictionary;
    void (*release)(struct ParruArrowSchema *);
    void *private_data;
} ParruArrowSchema;

typedef struct ParruArrowArray {
    int64_t length;
    int64_t null_count;
    int64_t offset;
    int64_t n_buffers;
    int64_t n_children;
    const void **buffers;
    struct ParruArrowArray **children;
    struct ParruArrowArray *dictionary;
    void (*release)(struct ParruArrowArray *);
    void *private_data;
} ParruArrowArray;

/* D1-D15 stdlib disposition codes for `_parru_l4` capability enforcement. */
enum {
    PARRU_DISP_OK = 0,
    PARRU_DISP_EPERM = 1,
    PARRU_DISP_ENOTSUP = 2,
    PARRU_DISP_ENOTCAPABLE = 3
};

/* Uniform non-POSIX PatchFS stream stat record (zero SQLite-specific write path). */
typedef struct {
    uint64_t size_bytes;
    int64_t mtime_ns;
    int32_t is_dir;
    int32_t has_conflicts;
} ParruFsStat;

/* Uniform open flags for parru_l4_fs_open(). */
enum {
    PARRU_FS_RDONLY = 0,
    PARRU_FS_WRONLY = 1,
    PARRU_FS_RDWR   = 2,
    PARRU_FS_CREAT  = 4,
    PARRU_FS_TRUNC  = 8,
    PARRU_FS_EXCL   = 16,
    PARRU_FS_APPEND = 32
};

/* Pluggable PatchFS operations vtable: defaults to in-memory byte-stream table
 * for standalone zero-import bundles, and is overridden by CPython user-guest to
 * route every FD and SQLite VFS op through host PatchFsEngine (fjall v4 + DuckDB 2.0.1).
 */
typedef struct {
    int32_t (*open_stream)(const char *path, uint32_t flags, int64_t *out_handle);
    int32_t (*close_stream)(int64_t handle);
    int64_t (*read_at)(int64_t handle, uint64_t offset, void *buf, uint64_t max_len);
    int32_t (*splice)(int64_t handle, uint64_t offset, uint64_t delete_len, const void *data, uint64_t data_len, uint64_t *out_new_size);
    int32_t (*truncate_stream)(int64_t handle, uint64_t new_size);
    int32_t (*fdatasync_stream)(int64_t handle);
    int32_t (*stat_path)(const char *path, ParruFsStat *out_stat);
    int32_t (*stat_handle)(int64_t handle, ParruFsStat *out_stat);
    int32_t (*unlink_path)(const char *path);
    int32_t (*mkdir_path)(const char *path);
    int32_t (*rmdir_path)(const char *path);
    int32_t (*rename_path)(const char *old_path, const char *new_path);
    int32_t (*listdir_count)(const char *path, int64_t *out_count);
    int32_t (*listdir_entry)(const char *path, int64_t index, char *name_buf, uint64_t name_cap, int32_t *out_is_dir);
    int64_t (*io_write)(int32_t stream_kind, const void *data, uint64_t len);
} ParruFsOps;

void parru_l4_fs_set_ops(const ParruFsOps *ops);
const ParruFsOps *parru_l4_fs_get_ops(void);

/* Bytes including the NUL. Resolve relative to the guest cwd, or return -errno.
 * Only use the output on success. There are no symlinks in this namespace. */
#define PARRU_FS_PATH_CAP 512
int32_t parru_l4_fs_normalize(const char *path, char *out, size_t cap);
int32_t parru_l4_fs_open(const char *path, uint32_t flags, int32_t *out_fd);
int32_t parru_l4_fs_close(int32_t fd);
int64_t parru_l4_fs_read_at(int32_t fd, uint64_t offset, void *buf, uint64_t max_len);
int32_t parru_l4_fs_splice(int32_t fd, uint64_t offset, uint64_t delete_len, const void *data, uint64_t data_len, uint64_t *out_new_size);
int32_t parru_l4_fs_truncate(int32_t fd, uint64_t new_size);
int32_t parru_l4_fs_fdatasync(int32_t fd);
int32_t parru_l4_fs_stat(const char *path, ParruFsStat *out_stat);
int32_t parru_l4_fs_fstat(int32_t fd, ParruFsStat *out_stat);
int32_t parru_l4_fs_unlink(const char *path);
int32_t parru_l4_fs_mkdir(const char *path);
int32_t parru_l4_fs_rmdir(const char *path);
int32_t parru_l4_fs_rename(const char *old_path, const char *new_path);
int32_t parru_l4_fs_access(const char *path);
int64_t parru_l4_fs_listdir_count(const char *path);
int32_t parru_l4_fs_listdir_entry(const char *path, int64_t index, char *name_buf, uint64_t name_cap, int32_t *out_is_dir);
int64_t parru_l4_io_write(int32_t stream_kind, const void *data, uint64_t len);
void parru_l4_fs_stats_counters(uint64_t *reads, uint64_t *splices, uint64_t *syncs);

/* Cooperative interrupt / clock / RNG hooks (overridden by L4-OS imports in user-guest). */
typedef int32_t (*ParruInterruptHook)(void);
typedef uint64_t (*ParruClockHook)(void);
typedef int64_t (*ParruSystemClockHook)(void);
typedef uint64_t (*ParruRandomHook)(void);
typedef int64_t (*ParruStdinReadHook)(void *buf, uint64_t max_len);
typedef void (*ParruSleepNsHook)(uint64_t ns);

void parru_l4_set_interrupt_hook(ParruInterruptHook hook);
int32_t parru_l4_check_interrupt(void);
void parru_l4_set_monotonic_hook(ParruClockHook hook);
void parru_l4_set_system_clock_hook(ParruSystemClockHook hook);
void parru_l4_set_random_hook(ParruRandomHook hook);
void parru_l4_set_stdin_read_hook(ParruStdinReadHook hook);
void parru_l4_set_sleep_ns_hook(ParruSleepNsHook hook);
int64_t parru_l4_io_read_stdin(void *buf, uint64_t max_len);
void parru_l4_sleep_ns(uint64_t ns);
int64_t parru_l4_system_now_ns(void);

/* POSIX times use floor seconds and a nonnegative remainder. The division
 * also works at INT64_MIN because the timestamp is never negated. */
static inline void parru_l4_split_timestamp(int64_t ns, int64_t *sec, long *nsec) {
    *sec = ns / 1000000000L;
    *nsec = ns % 1000000000L;
    if (*nsec < 0) {
        --*sec;
        *nsec += 1000000000L;
    }
}

/* Allowlisted dynamic bundle registry backing dlopen()/dlsym(). */
typedef struct {
    void *(*dlopen_fn)(const char *filename, int flags, char *err_buf, size_t err_cap, int *out_errno);
    void *(*dlsym_fn)(void *handle, const char *symbol, char *err_buf, size_t err_cap);
    int (*dlclose_fn)(void *handle);
} ParruDlopenOps;

void parru_l4_set_dlopen_ops(const ParruDlopenOps *ops);
int32_t parru_l4_register_bundle_symbol(const char *bundle_name, const char *symbol_name, void *addr);
int32_t parru_l4_is_bundle_allowlisted(const char *bundle_name);

int32_t parru_l4_policy_check(const char *symbol_name);
uint64_t parru_l4_monotonic_ns(void);
uint64_t parru_l4_random_u64(void);
int32_t parru_l4_validate_buffer(const ParruPyBuffer *view);
int32_t parru_l4_validate_arrow_f64(const ParruArrowArray *array, int64_t min_len);

/* L4-OS quota-bounded, 128 B Apple-Silicon-aligned arena C API. */
typedef struct ParruL4Arena ParruL4Arena;
ParruL4Arena *parru_l4_arena_create(uint64_t quota_bytes);
void parru_l4_arena_destroy(ParruL4Arena *arena);
void *parru_l4_arena_alloc_aligned(ParruL4Arena *arena, size_t size, size_t alignment);
void *parru_l4_arena_realloc_aligned(
    ParruL4Arena *arena, void *ptr, size_t old_size, size_t new_size, size_t alignment
);
void parru_l4_arena_free(ParruL4Arena *arena, void *ptr, size_t size);
uint64_t parru_l4_arena_bytes_allocated(const ParruL4Arena *arena);
uint64_t parru_l4_arena_peak_bytes(const ParruL4Arena *arena);
uint64_t parru_l4_arena_quota_bytes(const ParruL4Arena *arena);


#ifdef __cplusplus
}
#endif
#endif
