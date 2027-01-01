#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <parru_l4.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

/* Uniform `_parru_l4` PatchFS capability FD & byte-splice layer.
 * Zero SQLite-specific write path; zero POSIX kernel syscalls.
 * Standalone zero-import bundles use the built-in in-memory byte-stream table;
 * freestanding CPython user-guest installs the host PatchFsEngine vtable via
 * parru_l4_fs_set_ops().
 */

#define MAX_MEM_NODES 64
#define MAX_OPEN_FDS  128
#define MAX_PATH_LEN  PARRU_FS_PATH_CAP
#define MAX_MEM_BYTES (32 * 1024 * 1024)

typedef struct {
    int in_use;
    int is_dir;
    char path[MAX_PATH_LEN];
    unsigned char *data;
    uint64_t size;
    uint64_t cap;
    int64_t mtime_ns;
} MemNode;

/* dup shares the offset, status flags and one backend close obligation.
 * The slab is sufficient even with aliases: each live description owns at
 * least one descriptor. Guest execution is single-threaded. */
enum FileKind { STREAM, DIRECTORY, INPUT, OUTPUT, ERROR_OUTPUT };
typedef struct {
    int refs;
    enum FileKind kind;
    int64_t backend_handle;
    const ParruFsOps *ops;
    int status;
    uint64_t offset;
    char path[MAX_PATH_LEN];
} OpenFile;

typedef struct {
    OpenFile *file;
    int fd_flags;
} OpenFd;

struct parru_dir {
    char path[MAX_PATH_LEN];
    int64_t count;
    int64_t index;
    int owned_fd;
    struct dirent *items;
    struct dirent cur;
};

static MemNode g_mem_nodes[MAX_MEM_NODES];
static OpenFile g_open_files[MAX_OPEN_FDS] = {
    {.refs = 1, .kind = INPUT, .status = O_RDONLY},
    {.refs = 1, .kind = OUTPUT, .status = O_WRONLY},
    {.refs = 1, .kind = ERROR_OUTPUT, .status = O_WRONLY},
};
static OpenFd g_fds[MAX_OPEN_FDS] = {
    {&g_open_files[0], 0}, {&g_open_files[1], 0}, {&g_open_files[2], 0},
};
static char    g_cwd[MAX_PATH_LEN] = "/work";
static uint64_t g_stat_reads = 0;
static uint64_t g_stat_splices = 0;
static uint64_t g_stat_syncs = 0;
static const ParruFsOps *g_ops_override = NULL;
static ParruStdinReadHook g_stdin_hook = NULL;
static ParruSleepNsHook g_sleep_hook = NULL;

#define MAX_MODE_ENTRIES 512

typedef struct {
    int in_use;
    mode_t mode;
    char path[MAX_PATH_LEN];
} ModeEntry;

static ModeEntry g_mode_entries[MAX_MODE_ENTRIES];
static mode_t g_umask = 0022;

static int mode_find_idx(const char *norm_path) {
    if (norm_path == NULL || norm_path[0] == '\0') return -1;
    for (int i = 0; i < MAX_MODE_ENTRIES; i++) {
        if (g_mode_entries[i].in_use && strcmp(g_mode_entries[i].path, norm_path) == 0) {
            return i;
        }
    }
    return -1;
}

static int mode_lookup(const char *norm_path, mode_t *out_mode) {
    int idx = mode_find_idx(norm_path);
    if (idx < 0) return 0;
    if (out_mode) *out_mode = g_mode_entries[idx].mode;
    return 1;
}

static void mode_set(const char *norm_path, mode_t mode) {
    if (norm_path == NULL || norm_path[0] == '\0') return;
    mode_t masked = mode & 0777;
    int idx = mode_find_idx(norm_path);
    if (idx >= 0) {
        g_mode_entries[idx].mode = masked;
        return;
    }
    for (int i = 0; i < MAX_MODE_ENTRIES; i++) {
        if (!g_mode_entries[i].in_use) {
            g_mode_entries[i].in_use = 1;
            g_mode_entries[i].mode = masked;
            strncpy(g_mode_entries[i].path, norm_path, MAX_PATH_LEN - 1);
            g_mode_entries[i].path[MAX_PATH_LEN - 1] = '\0';
            return;
        }
    }
}

static void mode_remove(const char *norm_path) {
    int idx = mode_find_idx(norm_path);
    if (idx >= 0) {
        g_mode_entries[idx].in_use = 0;
        g_mode_entries[idx].path[0] = '\0';
    }
}

static void mode_rename(const char *old_norm, const char *new_norm) {
    if (strcmp(old_norm, new_norm) == 0) return;
    int idx = mode_find_idx(old_norm);
    mode_remove(new_norm);
    if (idx >= 0) {
        strncpy(g_mode_entries[idx].path, new_norm, MAX_PATH_LEN - 1);
        g_mode_entries[idx].path[MAX_PATH_LEN - 1] = '\0';
    }
}

/* Base is already canonical. Pop components in the output itself, without a
 * fixed-depth stack. A path that cannot be represented must never reach a
 * backend as its (possibly existing) prefix. */
static int32_t normalize_from(const char *base, const char *raw, char *out, size_t cap) {
    if (!raw || !out) return -EINVAL;
    if (!*raw) return -ENOENT;
    if (cap > MAX_PATH_LEN) cap = MAX_PATH_LEN;
    if (*raw == '/') base = "/";
    size_t pos = strlen(base);
    if (pos >= cap) return -ENAMETOOLONG;
    memcpy(out, base, pos);
    const char *p = raw;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') continue;
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            while (pos > 1 && out[pos - 1] != '/') --pos;
            if (pos > 1) --pos;
            continue;
        }
        size_t sep = pos > 1;
        if (len > NAME_MAX || len + sep >= cap - pos) return -ENAMETOOLONG;
        if (sep) out[pos++] = '/';
        memcpy(out + pos, start, len);
        pos += len;
    }
    out[pos] = '\0';
    return 0;
}

int32_t parru_l4_fs_normalize(const char *path, char *out, size_t cap) {
    char norm[MAX_PATH_LEN];
    int32_t rc = normalize_from(g_cwd, path, norm, sizeof(norm));
    if (rc < 0) return rc;
    if (!out) return -EINVAL;
    size_t len = strlen(norm);
    if (len >= cap) return -ENAMETOOLONG;
    memcpy(out, norm, len + 1);
    return 0;
}

static int32_t normalize_path(const char *raw, char out[MAX_PATH_LEN]) {
    return normalize_from(g_cwd, raw, out, MAX_PATH_LEN);
}

/* ---- Built-in standalone PatchFS-semantics memory backend ---- */

static int mem_find(const char *path) {
    for (int i = 0; i < MAX_MEM_NODES; i++) {
        if (g_mem_nodes[i].in_use && strcmp(g_mem_nodes[i].path, path) == 0) {
            return i;
        }
    }
    return -1;
}

static int mem_alloc_node(const char *path, int is_dir) {
    for (int i = 0; i < MAX_MEM_NODES; i++) {
        if (!g_mem_nodes[i].in_use) {
            g_mem_nodes[i].in_use = 1;
            g_mem_nodes[i].is_dir = is_dir;
            strncpy(g_mem_nodes[i].path, path, MAX_PATH_LEN - 1);
            g_mem_nodes[i].path[MAX_PATH_LEN - 1] = '\0';
            g_mem_nodes[i].data = NULL;
            g_mem_nodes[i].size = 0;
            g_mem_nodes[i].cap = 0;
            g_mem_nodes[i].mtime_ns = parru_l4_system_now_ns();
            return i;
        }
    }
    return -1;
}

static int mem_ensure_cap(MemNode *node, uint64_t need) {
    if (need <= node->cap) return 0;
    if (need > MAX_MEM_BYTES) return -ENOSPC;
    uint64_t next = node->cap > 0 ? node->cap : 4096UL;
    while (next < need) {
        if (next >= MAX_MEM_BYTES) {
            next = MAX_MEM_BYTES;
            break;
        }
        next *= 2UL;
    }
    unsigned char *buf = (unsigned char *)realloc(node->data, (size_t)next);
    if (buf == NULL) return -ENOMEM;
    if (next > node->cap) {
        memset(buf + node->cap, 0, (size_t)(next - node->cap));
    }
    node->data = buf;
    node->cap = next;
    return 0;
}

static int32_t mem_open(const char *path, uint32_t flags, int64_t *out_handle) {
    int idx = mem_find(path);
    if (idx >= 0 && (flags & PARRU_FS_CREAT) && (flags & PARRU_FS_EXCL)) {
        return -EEXIST;
    }
    if (idx < 0) {
        if ((flags & PARRU_FS_CREAT) == 0) {
            return -ENOENT;
        }
        idx = mem_alloc_node(path, 0);
        if (idx < 0) return -ENOSPC;
    }
    if (g_mem_nodes[idx].is_dir) {
        return -EISDIR;
    }
    if ((flags & PARRU_FS_TRUNC) != 0) {
        g_mem_nodes[idx].size = 0;
    }
    *out_handle = (int64_t)(idx + 1);
    return 0;
}

static int32_t mem_close(int64_t handle) {
    (void)handle;
    return 0;
}

static int64_t mem_read_at(int64_t handle, uint64_t offset, void *buf, uint64_t max_len) {
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= MAX_MEM_NODES || !g_mem_nodes[idx].in_use) return -EBADF;
    MemNode *node = &g_mem_nodes[idx];
    if (offset >= node->size || max_len == 0) return 0;
    uint64_t avail = node->size - offset;
    uint64_t take = avail < max_len ? avail : max_len;
    memcpy(buf, node->data + offset, (size_t)take);
    return (int64_t)take;
}

static int32_t mem_splice(
    int64_t handle,
    uint64_t offset,
    uint64_t delete_len,
    const void *data,
    uint64_t data_len,
    uint64_t *out_new_size
) {
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= MAX_MEM_NODES || !g_mem_nodes[idx].in_use) return -EBADF;
    MemNode *node = &g_mem_nodes[idx];
    /* Fast overwrite path when offset + delete_len matches data_len within/extending end. */
    uint64_t del_end = offset + delete_len;
    if (del_end > node->size) {
        uint64_t target = offset + data_len;
        int rc = mem_ensure_cap(node, target);
        if (rc != 0) return rc;
        if (offset > node->size) {
            memset(node->data + node->size, 0, (size_t)(offset - node->size));
        }
        if (data_len > 0 && data != NULL) {
            memcpy(node->data + offset, data, (size_t)data_len);
        }
        if (target > node->size) node->size = target;
    } else {
        uint64_t tail_len = node->size - del_end;
        uint64_t new_size = offset + data_len + tail_len;
        int rc = mem_ensure_cap(node, new_size);
        if (rc != 0) return rc;
        if (data_len != delete_len && tail_len > 0) {
            memmove(node->data + offset + data_len, node->data + del_end, (size_t)tail_len);
        }
        if (data_len > 0 && data != NULL) {
            memcpy(node->data + offset, data, (size_t)data_len);
        }
        node->size = new_size;
    }
    node->mtime_ns = parru_l4_system_now_ns();
    if (out_new_size) *out_new_size = node->size;
    return 0;
}

static int32_t mem_truncate(int64_t handle, uint64_t new_size) {
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= MAX_MEM_NODES || !g_mem_nodes[idx].in_use) return -EBADF;
    MemNode *node = &g_mem_nodes[idx];
    if (new_size > node->size) {
        int rc = mem_ensure_cap(node, new_size);
        if (rc != 0) return rc;
        memset(node->data + node->size, 0, (size_t)(new_size - node->size));
    }
    node->size = new_size;
    node->mtime_ns = parru_l4_system_now_ns();
    return 0;
}

static int32_t mem_fdatasync(int64_t handle) {
    (void)handle;
    return 0;
}

static int32_t mem_stat_path(const char *path, ParruFsStat *out_stat) {
    if (strcmp(path, "/") == 0 || strcmp(path, "/work") == 0) {
        out_stat->size_bytes = 0;
        out_stat->mtime_ns = parru_l4_system_now_ns();
        out_stat->is_dir = 1;
        out_stat->has_conflicts = 0;
        return 0;
    }
    int idx = mem_find(path);
    if (idx < 0) return -ENOENT;
    out_stat->size_bytes = g_mem_nodes[idx].size;
    out_stat->mtime_ns = g_mem_nodes[idx].mtime_ns;
    out_stat->is_dir = g_mem_nodes[idx].is_dir;
    out_stat->has_conflicts = 0;
    return 0;
}

static int32_t mem_stat_handle(int64_t handle, ParruFsStat *out_stat) {
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= MAX_MEM_NODES || !g_mem_nodes[idx].in_use) return -EBADF;
    out_stat->size_bytes = g_mem_nodes[idx].size;
    out_stat->mtime_ns = g_mem_nodes[idx].mtime_ns;
    out_stat->is_dir = g_mem_nodes[idx].is_dir;
    out_stat->has_conflicts = 0;
    return 0;
}

static int32_t mem_unlink(const char *path) {
    int idx = mem_find(path);
    if (idx < 0) return -ENOENT;
    if (g_mem_nodes[idx].is_dir) return -EISDIR;
    free(g_mem_nodes[idx].data);
    memset(&g_mem_nodes[idx], 0, sizeof(MemNode));
    return 0;
}

static int32_t mem_mkdir(const char *path) {
    if (mem_find(path) >= 0) return -EEXIST;
    int idx = mem_alloc_node(path, 1);
    return idx < 0 ? -ENOSPC : 0;
}

static int32_t mem_rmdir(const char *path) {
    int idx = mem_find(path);
    if (idx < 0) return -ENOENT;
    if (!g_mem_nodes[idx].is_dir) return -ENOTDIR;
    memset(&g_mem_nodes[idx], 0, sizeof(MemNode));
    return 0;
}

static int32_t mem_rename(const char *old_path, const char *new_path) {
    int idx = mem_find(old_path);
    if (idx < 0) return -ENOENT;
    int dst = mem_find(new_path);
    if (dst >= 0 && dst != idx) {
        free(g_mem_nodes[dst].data);
        memset(&g_mem_nodes[dst], 0, sizeof(MemNode));
    }
    strncpy(g_mem_nodes[idx].path, new_path, MAX_PATH_LEN - 1);
    g_mem_nodes[idx].path[MAX_PATH_LEN - 1] = '\0';
    return 0;
}

static int32_t mem_listdir_count(const char *path, int64_t *out_count) {
    size_t plen = strlen(path);
    int64_t cnt = 0;
    for (int i = 0; i < MAX_MEM_NODES; i++) {
        if (!g_mem_nodes[i].in_use) continue;
        const char *np = g_mem_nodes[i].path;
        if (plen == 1 && path[0] == '/') {
            if (np[0] == '/' && np[1] != '\0' && strchr(np + 1, '/') == NULL) cnt++;
        } else if (strncmp(np, path, plen) == 0 && np[plen] == '/') {
            const char *rest = np + plen + 1;
            if (rest[0] != '\0' && strchr(rest, '/') == NULL) cnt++;
        }
    }
    *out_count = cnt;
    return 0;
}

static int32_t mem_listdir_entry(const char *path, int64_t index, char *name_buf, uint64_t name_cap, int32_t *out_is_dir) {
    size_t plen = strlen(path);
    int64_t cur = 0;
    for (int i = 0; i < MAX_MEM_NODES; i++) {
        if (!g_mem_nodes[i].in_use) continue;
        const char *np = g_mem_nodes[i].path;
        const char *rest = NULL;
        if (plen == 1 && path[0] == '/') {
            if (np[0] == '/' && np[1] != '\0' && strchr(np + 1, '/') == NULL) rest = np + 1;
        } else if (strncmp(np, path, plen) == 0 && np[plen] == '/') {
            const char *r = np + plen + 1;
            if (r[0] != '\0' && strchr(r, '/') == NULL) rest = r;
        }
        if (rest != NULL) {
            if (cur == index) {
                if (strlen(rest) >= name_cap) return -ENAMETOOLONG;
                strcpy(name_buf, rest);
                *out_is_dir = g_mem_nodes[i].is_dir;
                return 0;
            }
            cur++;
        }
    }
    return -ENOENT;
}

static int64_t mem_io_write(int32_t stream_kind, const void *data, uint64_t len) {
    (void)stream_kind;
    (void)data;
    return (int64_t)len;
}

static const ParruFsOps kDefaultMemOps = {
    mem_open,
    mem_close,
    mem_read_at,
    mem_splice,
    mem_truncate,
    mem_fdatasync,
    mem_stat_path,
    mem_stat_handle,
    mem_unlink,
    mem_mkdir,
    mem_rmdir,
    mem_rename,
    mem_listdir_count,
    mem_listdir_entry,
    mem_io_write,
};

void parru_l4_fs_set_ops(const ParruFsOps *ops) { g_ops_override = ops; }
const ParruFsOps *parru_l4_fs_get_ops(void) { return g_ops_override ? g_ops_override : &kDefaultMemOps; }
void parru_l4_set_stdin_read_hook(ParruStdinReadHook hook) { g_stdin_hook = hook; }
void parru_l4_set_sleep_ns_hook(ParruSleepNsHook hook) { g_sleep_hook = hook; }
int64_t parru_l4_io_read_stdin(void *buf, uint64_t max_len) {
    if (g_stdin_hook == NULL || buf == NULL || max_len == 0) return 0;
    return g_stdin_hook(buf, max_len);
}
void parru_l4_sleep_ns(uint64_t ns) {
    if (g_sleep_hook != NULL && ns > 0) g_sleep_hook(ns);
}

static OpenFile *get_file(int fd) {
    return fd >= 0 && fd < MAX_OPEN_FDS ? g_fds[fd].file : NULL;
}

static int alloc_fd(int minimum) {
    for (int i = minimum; i < MAX_OPEN_FDS; i++) {
        if (!g_fds[i].file) return i;
    }
    return -1;
}

static OpenFile *free_description(void) {
    for (int i = 0; i < MAX_OPEN_FDS; i++) {
        if (!g_open_files[i].refs) return &g_open_files[i];
    }
    return NULL;
}

static int32_t to_errno(int32_t rc) {
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    return rc;
}

static int32_t open_description(const char *path, uint32_t flags, int extra, int32_t *out_fd) {
    if (!out_fd) return -EINVAL;
    char norm[MAX_PATH_LEN];
    int32_t rc = normalize_path(path, norm);
    if (rc < 0) return rc;
    int fd = alloc_fd(0);
    OpenFile *file = free_description();
    if (fd < 0 || !file) return -EMFILE;
    const ParruFsOps *ops = parru_l4_fs_get_ops();
    int status = (int)(flags & (PARRU_FS_WRONLY | PARRU_FS_RDWR));
    if (status == O_ACCMODE) return -EINVAL;
    if (flags & PARRU_FS_APPEND) status |= O_APPEND;
    status |= extra & (O_NONBLOCK | O_DIRECTORY);
    int64_t handle = 0;
    uint64_t offset = 0;
    enum FileKind kind = STREAM;
    if (extra & O_DIRECTORY) {
        ParruFsStat st;
        rc = ops->stat_path(norm, &st);
        if (rc < 0) return rc;
        if (!st.is_dir) return -ENOTDIR;
        if ((status & O_ACCMODE) != O_RDONLY || (flags & PARRU_FS_TRUNC)) return -EISDIR;
        kind = DIRECTORY;
    } else {
        rc = ops->open_stream(norm, flags, &handle);
        if (rc < 0) return rc;
        if (status & O_APPEND) {
            ParruFsStat st;
            rc = ops->stat_handle(handle, &st);
            if (rc < 0) {
                ops->close_stream(handle);
                return rc;
            }
            offset = st.size_bytes;
        }
    }
    *file = (OpenFile){
        .refs = 1, .kind = kind, .backend_handle = handle,
        .ops = ops, .status = status, .offset = offset,
    };
    strcpy(file->path, norm);
    g_fds[fd] = (OpenFd){file, (extra & O_CLOEXEC) ? FD_CLOEXEC : 0};
    *out_fd = fd;
    return 0;
}

int32_t parru_l4_fs_open(const char *path, uint32_t flags, int32_t *out_fd) {
    return open_description(path, flags, 0, out_fd);
}

int32_t parru_l4_fs_close(int32_t fd) {
    OpenFile *file = get_file(fd);
    if (!file) return -EBADF;
    g_fds[fd] = (OpenFd){0};
    if (--file->refs != 0) return 0;
    if (file->kind != STREAM) return 0;
    return file->ops->close_stream(file->backend_handle);
}

int64_t parru_l4_fs_read_at(int32_t fd, uint64_t offset, void *buf, uint64_t max_len) {
    OpenFile *file = get_file(fd);
    if (!file || (file->status & O_ACCMODE) == O_WRONLY) return -EBADF;
    if (file->kind == INPUT) return parru_l4_io_read_stdin(buf, max_len);
    if (file->kind == DIRECTORY) return -EISDIR;
    g_stat_reads++;
    return file->ops->read_at(file->backend_handle, offset, buf, max_len);
}

int32_t parru_l4_fs_splice(
    int32_t fd,
    uint64_t offset,
    uint64_t delete_len,
    const void *data,
    uint64_t data_len,
    uint64_t *out_new_size
) {
    OpenFile *file = get_file(fd);
    if (!file || (file->status & O_ACCMODE) == O_RDONLY) return -EBADF;
    if (file->kind == OUTPUT || file->kind == ERROR_OUTPUT) {
        int64_t w = parru_l4_io_write(file->kind == OUTPUT ? 1 : 2, data, data_len);
        if (w < 0) return (int32_t)w;
        if (out_new_size) *out_new_size = (uint64_t)w;
        return (uint64_t)w == data_len ? 0 : -EIO;
    }
    if (offset > INT64_MAX || data_len > INT64_MAX - offset) return -EOVERFLOW;
    g_stat_splices++;
    return file->ops->splice(
        file->backend_handle, offset, delete_len, data, data_len, out_new_size
    );
}

int32_t parru_l4_fs_truncate(int32_t fd, uint64_t new_size) {
    OpenFile *file = get_file(fd);
    if (!file || file->kind != STREAM || (file->status & O_ACCMODE) == O_RDONLY) return -EBADF;
    g_stat_splices++;
    return file->ops->truncate_stream(file->backend_handle, new_size);
}

int32_t parru_l4_fs_fdatasync(int32_t fd) {
    OpenFile *file = get_file(fd);
    if (!file) return -EBADF;
    if (file->kind != STREAM) return 0;
    g_stat_syncs++;
    return file->ops->fdatasync_stream(file->backend_handle);
}

int32_t parru_l4_fs_stat(const char *path, ParruFsStat *out_stat) {
    if (path == NULL || out_stat == NULL) return -EINVAL;
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    return parru_l4_fs_get_ops()->stat_path(norm, out_stat);
}

int32_t parru_l4_fs_fstat(int32_t fd, ParruFsStat *out_stat) {
    if (!out_stat) return -EINVAL;
    OpenFile *file = get_file(fd);
    if (!file) return -EBADF;
    if (file->kind == STREAM) return file->ops->stat_handle(file->backend_handle, out_stat);
    if (file->kind == DIRECTORY) return file->ops->stat_path(file->path, out_stat);
    memset(out_stat, 0, sizeof(*out_stat));
    return 0;
}

int32_t parru_l4_fs_unlink(const char *path) {
    if (path == NULL) return -EINVAL;
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    return parru_l4_fs_get_ops()->unlink_path(norm);
}

int32_t parru_l4_fs_mkdir(const char *path) {
    if (path == NULL) return -EINVAL;
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    return parru_l4_fs_get_ops()->mkdir_path(norm);
}

int32_t parru_l4_fs_rmdir(const char *path) {
    if (path == NULL) return -EINVAL;
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    return parru_l4_fs_get_ops()->rmdir_path(norm);
}

int32_t parru_l4_fs_rename(const char *old_path, const char *new_path) {
    if (old_path == NULL || new_path == NULL) return -EINVAL;
    char o[MAX_PATH_LEN], n[MAX_PATH_LEN];
    int32_t rc = normalize_path(old_path, o);
    if (rc < 0) return rc;
    rc = normalize_path(new_path, n);
    if (rc < 0) return rc;
    return parru_l4_fs_get_ops()->rename_path(o, n);
}

int32_t parru_l4_fs_access(const char *path) {
    ParruFsStat st;
    return parru_l4_fs_stat(path, &st);
}

int64_t parru_l4_fs_listdir_count(const char *path) {
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    int64_t count = 0;
    int32_t rc = parru_l4_fs_get_ops()->listdir_count(norm, &count);
    return rc < 0 ? rc : count;
}

int32_t parru_l4_fs_listdir_entry(const char *path, int64_t index, char *name_buf, uint64_t name_cap, int32_t *out_is_dir) {
    char norm[MAX_PATH_LEN];
    int32_t path_rc = normalize_path(path, norm);
    if (path_rc < 0) return path_rc;
    if (!name_buf || !name_cap || !out_is_dir || index < 0) return -EINVAL;
    return parru_l4_fs_get_ops()->listdir_entry(norm, index, name_buf, name_cap, out_is_dir);
}

int64_t parru_l4_io_write(int32_t stream_kind, const void *data, uint64_t len) {
    return parru_l4_fs_get_ops()->io_write(stream_kind, data, len);
}

void parru_l4_fs_stats_counters(uint64_t *reads, uint64_t *splices, uint64_t *syncs) {
    if (reads) *reads = g_stat_reads;
    if (splices) *splices = g_stat_splices;
    if (syncs) *syncs = g_stat_syncs;
}

/* ---- Thin non-POSIX C veneer over parru_l4_fs_* ---- */

static uint32_t map_open_flags(int flags) {
    uint32_t tf = 0;
    int acc = flags & O_ACCMODE;
    if (acc == O_WRONLY) tf |= PARRU_FS_WRONLY;
    else if (acc == O_RDWR) tf |= PARRU_FS_RDWR;
    if (flags & O_CREAT) tf |= PARRU_FS_CREAT;
    if (flags & O_TRUNC) tf |= PARRU_FS_TRUNC;
    if (flags & O_EXCL) tf |= PARRU_FS_EXCL;
    if (flags & O_APPEND) tf |= PARRU_FS_APPEND;
    return tf;
}

int open(const char *pathname, int flags, ...) {
    if ((flags & O_ACCMODE) == O_ACCMODE) return to_errno(-EINVAL);
    int32_t fd = -1;
    int32_t rc = open_description(pathname, map_open_flags(flags), flags, &fd);
    if (rc < 0) return to_errno(rc);
    return fd;
}

static int32_t resolve_at_path(int dirfd, const char *pathname, char out[MAX_PATH_LEN]) {
    if (!pathname) return -EINVAL;
    if (pathname[0] == '/' || dirfd == AT_FDCWD) return normalize_path(pathname, out);
    OpenFile *dir = get_file(dirfd);
    if (!dir) return -EBADF;
    if (dir->kind != DIRECTORY) return -ENOTDIR;
    return normalize_from(dir->path, pathname, out, MAX_PATH_LEN);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    char resolved[MAX_PATH_LEN];
    int32_t rc = resolve_at_path(dirfd, pathname, resolved);
    if (rc < 0) return to_errno(rc);
    return open(resolved, flags);
}

int creat(const char *pathname, mode_t mode) {
    (void)mode;
    return open(pathname, O_CREAT | O_WRONLY | O_TRUNC);
}

int close(int fd) { return to_errno(parru_l4_fs_close(fd)); }

ssize_t read(int fd, void *buf, size_t count) {
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    int64_t n = parru_l4_fs_read_at(fd, file->offset, buf, (uint64_t)count);
    if (n < 0) { errno = (int)(-n); return -1; }
    if (file->kind == STREAM) file->offset += (uint64_t)n;
    return (ssize_t)n;
}

ssize_t write(int fd, const void *buf, size_t count) {
    OpenFile *file = get_file(fd);
    if (!file || (file->status & O_ACCMODE) == O_RDONLY) return to_errno(-EBADF);
    if (file->kind == OUTPUT || file->kind == ERROR_OUTPUT) {
        int64_t w = parru_l4_io_write(file->kind == OUTPUT ? 1 : 2, buf, (uint64_t)count);
        if (w < 0) { errno = (int)(-w); return -1; }
        return (ssize_t)w;
    }
    if (!count) return 0;
    uint64_t offset = file->offset;
    if (file->status & O_APPEND) {
        ParruFsStat st;
        int32_t rc = parru_l4_fs_fstat(fd, &st);
        if (rc < 0) return to_errno(rc);
        offset = st.size_bytes;
    }
    uint64_t new_size = 0;
    int32_t rc = parru_l4_fs_splice(fd, offset, count, buf, count, &new_size);
    if (rc < 0) return to_errno(rc);
    file->offset = offset + count;
    return (ssize_t)count;
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    if (file->kind >= INPUT) return to_errno(-ESPIPE);
    if (offset < 0) { errno = EINVAL; return -1; }
    int64_t n = parru_l4_fs_read_at(fd, (uint64_t)offset, buf, (uint64_t)count);
    if (n < 0) { errno = (int)(-n); return -1; }
    return (ssize_t)n;
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    OpenFile *file = get_file(fd);
    if (!file || (file->status & O_ACCMODE) == O_RDONLY) return to_errno(-EBADF);
    if (file->kind >= INPUT) return to_errno(-ESPIPE);
    if (offset < 0) { errno = EINVAL; return -1; }
    if (!count) return 0;
    uint64_t new_size = 0;
    int32_t rc = parru_l4_fs_splice(fd, (uint64_t)offset, (uint64_t)count, buf, (uint64_t)count, &new_size);
    if (rc < 0) { errno = -rc; return -1; }
    return (ssize_t)count;
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
    ssize_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        ssize_t n = read(fd, iov[i].iov_base, iov[i].iov_len);
        if (n < 0) return total > 0 ? total : -1;
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
    ssize_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        ssize_t n = write(fd, iov[i].iov_base, iov[i].iov_len);
        if (n < 0) return total > 0 ? total : -1;
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}

off_t lseek(int fd, off_t offset, int whence) {
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    if (file->kind != STREAM) return to_errno(-ESPIPE);
    int64_t base = 0;
    if (whence == SEEK_SET) {
        base = 0;
    } else if (whence == SEEK_CUR) {
        if (file->offset > INT64_MAX) return to_errno(-EOVERFLOW);
        base = (int64_t)file->offset;
    } else if (whence == SEEK_END) {
        ParruFsStat st;
        int32_t rc = parru_l4_fs_fstat(fd, &st);
        if (rc < 0) { errno = -rc; return -1; }
        if (st.size_bytes > INT64_MAX) return to_errno(-EOVERFLOW);
        base = (int64_t)st.size_bytes;
    } else {
        errno = EINVAL;
        return -1;
    }
    int64_t target;
    if (__builtin_add_overflow(base, (int64_t)offset, &target)) return to_errno(-EOVERFLOW);
    if (target < 0) { errno = EINVAL; return -1; }
    file->offset = (uint64_t)target;
    return (off_t)target;
}

int ftruncate(int fd, off_t length) {
    if (length < 0) { errno = EINVAL; return -1; }
    return to_errno(parru_l4_fs_truncate(fd, (uint64_t)length));
}

int truncate(const char *path, off_t length) {
    if (length < 0) { errno = EINVAL; return -1; }
    int32_t fd = -1;
    int32_t rc = parru_l4_fs_open(path, PARRU_FS_RDWR, &fd);
    if (rc < 0) return to_errno(rc);
    int32_t trc = parru_l4_fs_truncate(fd, (uint64_t)length);
    int32_t close_rc = parru_l4_fs_close(fd);
    return to_errno(trc < 0 ? trc : close_rc);
}

int fsync(int fd) { return to_errno(parru_l4_fs_fdatasync(fd)); }
int fdatasync(int fd) { return to_errno(parru_l4_fs_fdatasync(fd)); }

static void fill_stat(const ParruFsStat *src, struct stat *dst, const char *norm_path) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = 1;
    dst->st_ino = 1;
    mode_t saved_mode = 0;
    if (norm_path != NULL && mode_lookup(norm_path, &saved_mode)) {
        dst->st_mode = (src->is_dir ? S_IFDIR : S_IFREG) | saved_mode;
    } else {
        dst->st_mode = src->is_dir ? (S_IFDIR | 0755) : (S_IFREG | 0644);
    }
    dst->st_uid = 1000;
    dst->st_gid = 1000;
    dst->st_nlink = 1;
    dst->st_size = (off_t)src->size_bytes;
    dst->st_blksize = 4096;
    dst->st_blocks = (blkcnt_t)((src->size_bytes + 511UL) / 512UL);
    parru_l4_split_timestamp(src->mtime_ns, &dst->st_mtim.tv_sec, &dst->st_mtim.tv_nsec);
    dst->st_atim = dst->st_mtim;
    dst->st_ctim = dst->st_mtim;
}

int stat(const char *pathname, struct stat *statbuf) {
    if (pathname == NULL || statbuf == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(pathname, norm)) < 0) return -1;
    ParruFsStat st;
    int32_t rc = parru_l4_fs_stat(norm, &st);
    if (rc < 0) return to_errno(rc);
    fill_stat(&st, statbuf, norm);
    return 0;
}

int lstat(const char *pathname, struct stat *statbuf) { return stat(pathname, statbuf); }
int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    (void)flags;
    char resolved[MAX_PATH_LEN];
    if (to_errno(resolve_at_path(dirfd, pathname, resolved)) < 0) return -1;
    return stat(resolved, statbuf);
}

int fstat(int fd, struct stat *statbuf) {
    if (statbuf == NULL) { errno = EINVAL; return -1; }
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    if (file->kind >= INPUT) {
        memset(statbuf, 0, sizeof(*statbuf));
        statbuf->st_mode = S_IFCHR | 0666;
        statbuf->st_uid = 1000;
        statbuf->st_gid = 1000;
        return 0;
    }
    ParruFsStat st;
    int32_t rc = parru_l4_fs_fstat(fd, &st);
    if (rc < 0) return to_errno(rc);
    fill_stat(&st, statbuf, file->path);
    return 0;
}

int access(const char *pathname, int mode) {
    (void)mode;
    return to_errno(parru_l4_fs_access(pathname));
}

int unlink(const char *pathname) {
    if (pathname == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(pathname, norm)) < 0) return -1;
    int32_t rc = parru_l4_fs_unlink(norm);
    if (rc == 0) mode_remove(norm);
    return to_errno(rc);
}

int unlinkat(int dirfd, const char *pathname, int flags) {
    if (pathname == NULL) { errno = EINVAL; return -1; }
    char resolved[MAX_PATH_LEN];
    if (to_errno(resolve_at_path(dirfd, pathname, resolved)) < 0) return -1;
    return (flags & AT_REMOVEDIR) ? rmdir(resolved) : unlink(resolved);
}

int rmdir(const char *pathname) {
    if (pathname == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(pathname, norm)) < 0) return -1;
    int32_t rc = parru_l4_fs_rmdir(norm);
    if (rc == 0) mode_remove(norm);
    return to_errno(rc);
}

int mkdir(const char *pathname, mode_t mode) {
    if (pathname == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(pathname, norm)) < 0) return -1;
    int32_t rc = parru_l4_fs_mkdir(norm);
    if (rc == 0) mode_set(norm, mode & ~g_umask & 0777);
    return to_errno(rc);
}

int rename(const char *oldpath, const char *newpath) {
    if (oldpath == NULL || newpath == NULL) { errno = EINVAL; return -1; }
    char o[MAX_PATH_LEN], n[MAX_PATH_LEN];
    if (to_errno(normalize_path(oldpath, o)) < 0) return -1;
    if (to_errno(normalize_path(newpath, n)) < 0) return -1;
    int32_t rc = parru_l4_fs_rename(o, n);
    if (rc == 0) mode_rename(o, n);
    return to_errno(rc);
}

int chdir(const char *path) {
    if (path == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(path, norm)) < 0) return -1;
    ParruFsStat st;
    int32_t rc = parru_l4_fs_stat(norm, &st);
    if (rc < 0) return to_errno(rc);
    if (!st.is_dir) { errno = ENOTDIR; return -1; }
    strcpy(g_cwd, norm);
    return 0;
}

int fchdir(int fd) {
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    if (file->kind != DIRECTORY) return to_errno(-ENOTDIR);
    return chdir(file->path);
}

char *getcwd(char *buf, size_t size) {
    size_t len = strlen(g_cwd) + 1;
    if (buf == NULL) {
        buf = (char *)malloc(len);
        if (buf == NULL) { errno = ENOMEM; return NULL; }
        memcpy(buf, g_cwd, len);
        return buf;
    }
    if (size < len) { errno = ERANGE; return NULL; }
    memcpy(buf, g_cwd, len);
    return buf;
}

int isatty(int fd) { errno = get_file(fd) ? ENOTTY : EBADF; return 0; }

static int duplicate_to(int oldfd, int newfd, int fd_flags) {
    OpenFile *file = get_file(oldfd);
    if (!file || newfd < 0 || newfd >= MAX_OPEN_FDS) return to_errno(-EBADF);
    if (oldfd == newfd) return newfd;
    /* dup2 closes its target silently, only after validating both numbers. */
    if (g_fds[newfd].file) (void)parru_l4_fs_close(newfd);
    file->refs++;
    g_fds[newfd] = (OpenFd){file, fd_flags};
    return newfd;
}

static int duplicate_from(int oldfd, int minimum, int fd_flags) {
    if (!get_file(oldfd)) return to_errno(-EBADF);
    if (minimum < 0 || minimum >= MAX_OPEN_FDS) return to_errno(-EINVAL);
    int fd = alloc_fd(minimum);
    if (fd < 0) return to_errno(-EMFILE);
    return duplicate_to(oldfd, fd, fd_flags);
}

int fcntl(int fd, int cmd, ...) {
    OpenFile *file = get_file(fd);
    if (!file) return to_errno(-EBADF);
    if (cmd == F_GETFD) return g_fds[fd].fd_flags;
    if (cmd == F_GETFL) return file->status;
    if (cmd != F_DUPFD && cmd != F_DUPFD_CLOEXEC && cmd != F_SETFL && cmd != F_SETFD)
        return to_errno(-EINVAL);
    va_list args;
    va_start(args, cmd);
    int arg = va_arg(args, int);
    va_end(args);
    if (cmd == F_SETFD) {
        g_fds[fd].fd_flags = arg & FD_CLOEXEC;
        return 0;
    }
    if (cmd == F_SETFL) {
        int mask = O_NONBLOCK | O_APPEND;
        file->status = (file->status & ~mask) | (arg & mask);
        return 0;
    }
    return duplicate_from(fd, arg, cmd == F_DUPFD_CLOEXEC ? FD_CLOEXEC : 0);
}

int dup(int oldfd) { return duplicate_from(oldfd, 0, 0); }

int dup2(int oldfd, int newfd) { return duplicate_to(oldfd, newfd, 0); }

int dup3(int oldfd, int newfd, int flags) {
    if (oldfd == newfd || (flags & ~O_CLOEXEC)) return to_errno(-EINVAL);
    return duplicate_to(oldfd, newfd, (flags & O_CLOEXEC) ? FD_CLOEXEC : 0);
}

DIR *opendir(const char *name) {
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(name, norm)) < 0) return NULL;
    ParruFsStat st;
    int32_t rc = parru_l4_fs_stat(norm, &st);
    if (rc < 0) { errno = -rc; return NULL; }
    if (!st.is_dir) { errno = ENOTDIR; return NULL; }
    int64_t cnt = parru_l4_fs_listdir_count(norm);
    if (cnt < 0) { errno = (int)(-cnt); return NULL; }
    DIR *d = (DIR *)calloc(1, sizeof(DIR));
    if (d == NULL) { errno = ENOMEM; return NULL; }
    strcpy(d->path, norm);
    if (cnt > 0) {
        d->items = (struct dirent *)calloc((size_t)cnt, sizeof(struct dirent));
        if (d->items == NULL) { free(d); errno = ENOMEM; return NULL; }
        int64_t filled = 0;
        for (int64_t i = 0; i < cnt; i++) {
            int32_t is_dir = 0;
            int32_t erc = parru_l4_fs_listdir_entry(
                norm, i, d->items[filled].d_name, sizeof(d->items[filled].d_name), &is_dir);
            if (erc < 0) {
                free(d->items);
                free(d);
                errno = -erc;
                return NULL;
            }
            d->items[filled].d_ino = (ino_t)(filled + 1);
            d->items[filled].d_type = is_dir ? DT_DIR : DT_REG;
            filled++;
        }
        d->count = filled;
    } else {
        d->count = 0;
    }
    d->index = 0;
    d->owned_fd = -1;
    return d;
}

DIR *fdopendir(int fd) {
    OpenFile *file = get_file(fd);
    if (!file || file->kind != DIRECTORY) {
        errno = file ? ENOTDIR : EBADF;
        return NULL;
    }
    DIR *d = opendir(file->path);
    if (d != NULL) {
        d->owned_fd = fd;
    }
    return d;
}

struct dirent *readdir(DIR *dirp) {
    if (dirp == NULL || dirp->index >= dirp->count) return NULL;
    if (dirp->items != NULL) {
        dirp->cur = dirp->items[dirp->index++];
        return &dirp->cur;
    }
    int32_t is_dir = 0;
    int32_t rc = parru_l4_fs_listdir_entry(dirp->path, dirp->index, dirp->cur.d_name, sizeof(dirp->cur.d_name), &is_dir);
    if (rc < 0) { errno = -rc; return NULL; }
    dirp->cur.d_ino = (ino_t)(dirp->index + 1);
    dirp->cur.d_type = is_dir ? DT_DIR : DT_REG;
    dirp->index++;
    return &dirp->cur;
}

int closedir(DIR *dirp) {
    if (dirp != NULL) {
        int owned = dirp->owned_fd;
        free(dirp->items);
        free(dirp);
        if (owned >= 0) return close(owned);
    }
    return 0;
}

void rewinddir(DIR *dirp) {
    if (dirp != NULL) dirp->index = 0;
}

/* Policy-denied POSIX functions (D1-D15). */
pid_t fork(void) { errno = EPERM; return -1; }
pid_t vfork(void) { errno = EPERM; return -1; }
int execv(const char *p, char *const argv[]) { (void)p; (void)argv; errno = EPERM; return -1; }
int execve(const char *p, char *const argv[], char *const envp[]) { (void)p; (void)argv; (void)envp; errno = EPERM; return -1; }
int execvp(const char *f, char *const argv[]) { (void)f; (void)argv; errno = EPERM; return -1; }
/* Advisory in-guest 0o777 mode bits (zero host OS permission effect; setuid/setgid/sticky stripped). */
int chmod(const char *p, mode_t m) {
    if (p == NULL) { errno = EINVAL; return -1; }
    char norm[MAX_PATH_LEN];
    if (to_errno(normalize_path(p, norm)) < 0) return -1;
    ParruFsStat st;
    int32_t rc = parru_l4_fs_stat(norm, &st);
    if (rc < 0) return to_errno(rc);
    mode_set(norm, m & 0777);
    return 0;
}
int fchmod(int fd, mode_t m) {
    OpenFile *file = get_file(fd);
    if (!file || file->kind >= INPUT) return to_errno(-EBADF);
    mode_set(file->path, m & 0777);
    return 0;
}
int chown(const char *p, uid_t u, gid_t g) { (void)p; (void)u; (void)g; errno = ENOTSUP; return -1; }
int fchown(int fd, uid_t u, gid_t g) { (void)fd; (void)u; (void)g; errno = ENOTSUP; return -1; }
int lchown(const char *p, uid_t u, gid_t g) { (void)p; (void)u; (void)g; errno = ENOTSUP; return -1; }
int link(const char *o, const char *n) { (void)o; (void)n; errno = ENOTSUP; return -1; }
int symlink(const char *t, const char *l) { (void)t; (void)l; errno = ENOTSUP; return -1; }
ssize_t readlink(const char *p, char *b, size_t s) { (void)p; (void)b; (void)s; errno = EINVAL; return -1; }
int mkfifo(const char *p, mode_t m) { (void)p; (void)m; errno = ENOTSUP; return -1; }
int mknod(const char *p, mode_t m, dev_t d) { (void)p; (void)m; (void)d; errno = ENOTSUP; return -1; }
int pipe(int pipefd[2]) { (void)pipefd; errno = ENOTSUP; return -1; }
int pipe2(int pipefd[2], int flags) { (void)pipefd; (void)flags; errno = ENOTSUP; return -1; }
mode_t umask(mode_t mask) {
    mode_t prev = g_umask;
    g_umask = mask & 0777;
    return prev;
}
int utimensat(int d, const char *p, const struct timespec t[2], int f) { (void)d; (void)p; (void)t; (void)f; return 0; }
int futimens(int fd, const struct timespec t[2]) { (void)fd; (void)t; return 0; }
int utime(const char *f, const struct utimbuf *t) { (void)f; (void)t; return 0; }
int utimes(const char *f, const struct timeval t[2]) { (void)f; (void)t; return 0; }
int poll(struct pollfd *fds, nfds_t nfds, int timeout) { (void)fds; (void)nfds; (void)timeout; return 0; }
int select(int nfds, fd_set *r, fd_set *w, fd_set *e, struct timeval *t) { (void)nfds; (void)r; (void)w; (void)e; (void)t; return 0; }

pid_t getpid(void) { return 1; }
pid_t getppid(void) { return 0; }
uid_t getuid(void) { return 1000; }
uid_t geteuid(void) { return 1000; }
gid_t getgid(void) { return 1000; }
gid_t getegid(void) { return 1000; }

long sysconf(int name) {
    switch (name) {
    case _SC_PAGESIZE: return (long)PARRU_WASM_PAGE_BYTES;
    case _SC_NPROCESSORS_ONLN:
    case _SC_NPROCESSORS_CONF: return 1;
    case _SC_CLK_TCK: return 100;
    case _SC_OPEN_MAX: return MAX_OPEN_FDS;
    default: errno = EINVAL; return -1;
    }
}

long pathconf(const char *path, int name) {
    (void)path;
    switch (name) {
    case _PC_NAME_MAX: return 255;
    case _PC_PATH_MAX: return MAX_PATH_LEN;
    default: errno = EINVAL; return -1;
    }
}

unsigned int sleep(unsigned int seconds) {
    parru_l4_sleep_ns((uint64_t)seconds * 1000000000ULL);
    return 0;
}
int usleep(useconds_t usec) {
    parru_l4_sleep_ns((uint64_t)usec * 1000ULL);
    return 0;
}

int getentropy(void *buffer, size_t length) {
    unsigned char *out = (unsigned char *)buffer;
    size_t i = 0;
    while (i < length) {
        uint64_t r = parru_l4_random_u64();
        size_t take = (length - i) < 8 ? (length - i) : 8;
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

int gethostname(char *name, size_t len) {
    const char *h = "parru-wasm64";
    size_t hl = strlen(h) + 1;
    if (len < hl) { errno = ENAMETOOLONG; return -1; }
    memcpy(name, h, hl);
    return 0;
}

int uname(struct utsname *buf) {
    if (buf == NULL) { errno = EINVAL; return -1; }
    memset(buf, 0, sizeof(*buf));
    strcpy(buf->sysname, "Parru-L4");
    strcpy(buf->nodename, "parru-wasm64");
    strcpy(buf->release, PARRU_RELEASE);
    strcpy(buf->version, "non-POSIX WASI 0.3.3");
    strcpy(buf->machine, "wasm64");
    return 0;
}

void _exit(int status) { (void)status; __builtin_trap(); }
