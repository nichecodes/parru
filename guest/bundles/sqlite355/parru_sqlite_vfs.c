#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>

#include "sqlite3.h"

/* Freestanding SQLite 3.55.0 custom VFS ("parru-patchfs") — Axis 5.
 * ZERO SQLite-specific write path: every open/read/write/truncate/sync/stat/
 * delete/access routes directly through the uniform `_parru_l4` PatchFS
 * stream / ByteSplice / fdatasync capability API (`parru_l4_fs_*`).
 *
 * Inside standalone zero-import bundles, `parru_l4_fs_*` uses the default
 * in-memory PatchFS-semantics table. Inside freestanding CPython 3.15.3
 * user-guest, `parru_l4_fs_set_ops()` overrides the vtable to hit the real
 * host `PatchFsEngine` (fjall v4 + DuckDB 2.0.1 LTS) with UUIDv7 provenance.
 */

#define MAX_PATH_LEN PARRU_FS_PATH_CAP
#define MAX_SHM_NODES 64
#define MAX_SHM_REGIONS 64

#ifndef SQLITE_OMIT_WAL
typedef struct {
    int in_use;
    int refcount;
    int pgsz;
    char path[MAX_PATH_LEN];
    void *regions[MAX_SHM_REGIONS];
    uint16_t shared_locks[SQLITE_SHM_NLOCK];
    uint8_t excl_mask;
} PatchFsShmNode;

static PatchFsShmNode g_shm_nodes[MAX_SHM_NODES];

static PatchFsShmNode *shm_lookup_or_alloc(const char *path, int pgsz) {
    int free_idx = -1;
    for (int i = 0; i < MAX_SHM_NODES; i++) {
        if (g_shm_nodes[i].in_use) {
            if (strcmp(g_shm_nodes[i].path, path) == 0) {
                return g_shm_nodes[i].pgsz == pgsz ? &g_shm_nodes[i] : NULL;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) {
        return NULL;
    }
    PatchFsShmNode *node = &g_shm_nodes[free_idx];
    memset(node, 0, sizeof(*node));
    node->in_use = 1;
    node->pgsz = pgsz;
    strcpy(node->path, path);
    return node;
}

static void shm_free_node(PatchFsShmNode *node) {
    for (int i = 0; i < MAX_SHM_REGIONS; i++) {
        if (node->regions[i] != NULL) {
            free(node->regions[i]);
            node->regions[i] = NULL;
        }
    }
    node->in_use = 0;
    node->refcount = 0;
    node->path[0] = '\0';
}
#endif

typedef struct PatchFsFile {
    sqlite3_file base;
    struct PatchFsFile *next;
    int32_t fd;
    int delete_on_close;
    int lock_level;
    char path[MAX_PATH_LEN];
#ifndef SQLITE_OMIT_WAL
    PatchFsShmNode *shm;
    uint8_t shm_shared_mask;
    uint8_t shm_excl_mask;
#endif
} PatchFsFile;

/* SQLite is single-threaded in this guest, but transactions on distinct
 * connections can overlap. The descriptor slab bounds this intrusive list. */
static PatchFsFile *g_open_files;

static uint64_t g_vfs_reads = 0;
static uint64_t g_vfs_writes = 0;
static uint64_t g_vfs_syncs = 0;

#ifndef SQLITE_OMIT_WAL
static int pfs_shm_unmap(sqlite3_file *file, int delete_flag);
#endif

static int pfs_close(sqlite3_file *file) {
    PatchFsFile *pf = (PatchFsFile *)file;
    PatchFsFile **link = &g_open_files;
    while (*link && *link != pf) link = &(*link)->next;
    if (*link) *link = pf->next;
    pf->next = NULL;
    pf->lock_level = SQLITE_LOCK_NONE;
    int result = SQLITE_OK;
#ifndef SQLITE_OMIT_WAL
    if (pf->shm != NULL) {
        (void)pfs_shm_unmap(file, 0);
    }
#endif
    if (pf->fd >= 0) {
        if (parru_l4_fs_close(pf->fd) < 0) result = SQLITE_IOERR_CLOSE;
        pf->fd = -1;
    }
    if (pf->delete_on_close && pf->path[0] != '\0') {
        int32_t rc = parru_l4_fs_unlink(pf->path);
        if (rc < 0 && rc != -ENOENT && result == SQLITE_OK) result = SQLITE_IOERR_DELETE;
    }
    pf->path[0] = '\0';
    pf->base.pMethods = NULL;
    return result;
}

static int pfs_read(sqlite3_file *file, void *buf, int amt, sqlite3_int64 offset) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || offset < 0 || amt < 0) {
        return SQLITE_IOERR_READ;
    }
    g_vfs_reads++;
    int64_t n = parru_l4_fs_read_at(pf->fd, (uint64_t)offset, buf, (uint64_t)amt);
    if (n < 0 || n > amt) {
        return SQLITE_IOERR_READ;
    }
    if (n == amt) {
        return SQLITE_OK;
    }
    memset((unsigned char *)buf + n, 0, (size_t)(amt - n));
    return SQLITE_IOERR_SHORT_READ;
}

static int pfs_write(sqlite3_file *file, const void *buf, int amt, sqlite3_int64 offset) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || offset < 0 || amt < 0) {
        return SQLITE_IOERR_WRITE;
    }
    uint64_t new_size = 0;
    int32_t rc = parru_l4_fs_splice(
        pf->fd,
        (uint64_t)offset,
        (uint64_t)amt,
        buf,
        (uint64_t)amt,
        &new_size
    );
    if (rc < 0) {
        if (rc == -ENOSPC) {
            return SQLITE_FULL;
        }
        if (rc == -ENOMEM) {
            return SQLITE_NOMEM;
        }
        return SQLITE_IOERR_WRITE;
    }
    g_vfs_writes++;
    return SQLITE_OK;
}

static int pfs_truncate(sqlite3_file *file, sqlite3_int64 size) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || size < 0) {
        return SQLITE_IOERR_TRUNCATE;
    }
    if (parru_l4_fs_truncate(pf->fd, (uint64_t)size) < 0) {
        return SQLITE_IOERR_TRUNCATE;
    }
    return SQLITE_OK;
}

static int pfs_sync(sqlite3_file *file, int flags) {
    (void)flags;
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0) {
        return SQLITE_IOERR_FSYNC;
    }
    g_vfs_syncs++;
    return parru_l4_fs_fdatasync(pf->fd) < 0 ? SQLITE_IOERR_FSYNC : SQLITE_OK;
}

static int pfs_file_size(sqlite3_file *file, sqlite3_int64 *out_size) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || out_size == NULL) {
        return SQLITE_IOERR_FSTAT;
    }
    ParruFsStat st;
    if (parru_l4_fs_fstat(pf->fd, &st) < 0) {
        return SQLITE_IOERR_FSTAT;
    }
    *out_size = (sqlite3_int64)st.size_bytes;
    return SQLITE_OK;
}

static int strongest_other_lock(const PatchFsFile *pf) {
    int level = SQLITE_LOCK_NONE;
    for (const PatchFsFile *other = g_open_files; other; other = other->next) {
        if (other != pf && other->lock_level > level && strcmp(other->path, pf->path) == 0) {
            level = other->lock_level;
        }
    }
    return level;
}

static int pfs_lock(sqlite3_file *file, int level) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || level < SQLITE_LOCK_SHARED || level > SQLITE_LOCK_EXCLUSIVE)
        return SQLITE_IOERR_LOCK;
    if (level <= pf->lock_level) return SQLITE_OK;
    int other = strongest_other_lock(pf);
    if (level == SQLITE_LOCK_SHARED) {
        if (other >= SQLITE_LOCK_PENDING) return SQLITE_BUSY;
    } else {
        if (pf->lock_level < SQLITE_LOCK_SHARED) return SQLITE_IOERR_LOCK;
        if (other >= SQLITE_LOCK_RESERVED) return SQLITE_BUSY;
        if (level == SQLITE_LOCK_EXCLUSIVE && other >= SQLITE_LOCK_SHARED) {
            /* Retain PENDING while waiting for existing readers to drain.
             * No fresh reader can starve the writer on the next attempt. */
            pf->lock_level = SQLITE_LOCK_PENDING;
            return SQLITE_BUSY;
        }
    }
    pf->lock_level = level;
    return SQLITE_OK;
}

static int pfs_unlock(sqlite3_file *file, int level) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->fd < 0 || (level != SQLITE_LOCK_NONE && level != SQLITE_LOCK_SHARED))
        return SQLITE_IOERR_UNLOCK;
    if (level < pf->lock_level) pf->lock_level = level;
    return SQLITE_OK;
}

static int pfs_check_reserved_lock(sqlite3_file *file, int *out) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (!out || pf->fd < 0) return SQLITE_IOERR_CHECKRESERVEDLOCK;
    *out = pf->lock_level >= SQLITE_LOCK_RESERVED || strongest_other_lock(pf) >= SQLITE_LOCK_RESERVED;
    return SQLITE_OK;
}

static int pfs_file_control(sqlite3_file *file, int op, void *arg) {
    if (op == SQLITE_FCNTL_LOCKSTATE && arg) {
        *(int *)arg = ((PatchFsFile *)file)->lock_level;
        return SQLITE_OK;
    }
    if (op == SQLITE_FCNTL_SYNC || op == SQLITE_FCNTL_COMMIT_PHASETWO ||
        op == SQLITE_FCNTL_SIZE_HINT) {
        return SQLITE_OK;
    }
    if (op == SQLITE_FCNTL_HAS_MOVED) {
        if (arg != NULL) *(int *)arg = 0;
        return SQLITE_OK;
    }
    return SQLITE_NOTFOUND;
}

static int pfs_sector_size(sqlite3_file *file) {
    (void)file;
    return 4096;
}

static int pfs_device_characteristics(sqlite3_file *file) {
    (void)file;
    /* Use ordinary SQLite journaling guarantees on every PatchFS backend. */
    return 0;
}

#ifndef SQLITE_OMIT_WAL
static int pfs_shm_map(
    sqlite3_file *file,
    int i_pg,
    int pgsz,
    int is_write,
    void volatile **pp
) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pp == NULL || i_pg < 0 || pgsz <= 0) {
        return SQLITE_IOERR_SHMOPEN;
    }
    *pp = NULL;
    if (i_pg >= MAX_SHM_REGIONS) {
        return SQLITE_NOMEM;
    }
    if (pf->shm == NULL) {
        PatchFsShmNode *node = shm_lookup_or_alloc(pf->path, pgsz);
        if (node == NULL) {
            return SQLITE_IOERR_SHMOPEN;
        }
        node->refcount++;
        pf->shm = node;
    }
    PatchFsShmNode *shm = pf->shm;
    if (shm->pgsz != pgsz) return SQLITE_IOERR_SHMMAP;
    if (shm->regions[i_pg] == NULL) {
        if (!is_write) {
            *pp = NULL;
            return SQLITE_OK;
        }
        void *mem = calloc(1, (size_t)pgsz);
        if (mem == NULL) {
            return SQLITE_NOMEM;
        }
        shm->regions[i_pg] = mem;
    }
    *pp = shm->regions[i_pg];
    return SQLITE_OK;
}

static int pfs_shm_lock(sqlite3_file *file, int offset, int n, int flags) {
    PatchFsFile *pf = (PatchFsFile *)file;
    if (pf->shm == NULL || offset < 0 || n < 1 || n > SQLITE_SHM_NLOCK ||
        offset > SQLITE_SHM_NLOCK - n ||
        (flags != (SQLITE_SHM_LOCK | SQLITE_SHM_SHARED) &&
         flags != (SQLITE_SHM_LOCK | SQLITE_SHM_EXCLUSIVE) &&
         flags != (SQLITE_SHM_UNLOCK | SQLITE_SHM_SHARED) &&
         flags != (SQLITE_SHM_UNLOCK | SQLITE_SHM_EXCLUSIVE))) {
        return SQLITE_IOERR_SHMLOCK;
    }
    PatchFsShmNode *shm = pf->shm;
    uint8_t mask = (uint8_t)(((1u << n) - 1u) << offset);

    if (flags & SQLITE_SHM_UNLOCK) {
        if (flags & SQLITE_SHM_EXCLUSIVE) {
            uint8_t owned = pf->shm_excl_mask & mask;
            shm->excl_mask &= (uint8_t)~owned;
            pf->shm_excl_mask &= (uint8_t)~owned;
        } else {
            for (int i = offset; i < offset + n; i++) {
                uint8_t bit = (uint8_t)(1u << i);
                if ((pf->shm_shared_mask & bit) != 0) {
                    if (shm->shared_locks[i] > 0) shm->shared_locks[i]--;
                    pf->shm_shared_mask &= (uint8_t)~bit;
                }
            }
        }
        return SQLITE_OK;
    }

    if ((shm->excl_mask & mask & ~pf->shm_excl_mask) != 0) return SQLITE_BUSY;
    if (flags & SQLITE_SHM_EXCLUSIVE) {
        for (int i = offset; i < offset + n; i++) {
            uint8_t bit = (uint8_t)(1u << i);
            uint16_t others = shm->shared_locks[i];
            if ((pf->shm_shared_mask & bit) != 0 && others > 0) others--;
            if (others > 0) {
                return SQLITE_BUSY;
            }
        }
        shm->excl_mask |= mask;
        pf->shm_excl_mask |= mask;
    } else {
        for (int i = offset; i < offset + n; i++) {
            uint8_t bit = (uint8_t)(1u << i);
            if ((pf->shm_shared_mask & bit) == 0) {
                shm->shared_locks[i]++;
                pf->shm_shared_mask |= bit;
            }
        }
    }
    return SQLITE_OK;
}

static void pfs_shm_barrier(sqlite3_file *file) {
    (void)file;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

static int pfs_shm_unmap(sqlite3_file *file, int delete_flag) {
    (void)delete_flag;
    PatchFsFile *pf = (PatchFsFile *)file;
    PatchFsShmNode *shm = pf->shm;
    if (shm == NULL) {
        return SQLITE_OK;
    }
    if (pf->shm_excl_mask != 0) {
        shm->excl_mask &= (uint8_t)~pf->shm_excl_mask;
        pf->shm_excl_mask = 0;
    }
    if (pf->shm_shared_mask != 0) {
        for (int i = 0; i < SQLITE_SHM_NLOCK; i++) {
            uint8_t bit = (uint8_t)(1u << i);
            if ((pf->shm_shared_mask & bit) != 0 && shm->shared_locks[i] > 0) {
                shm->shared_locks[i]--;
            }
        }
        pf->shm_shared_mask = 0;
    }
    pf->shm = NULL;
    if (shm->refcount > 0) {
        shm->refcount--;
    }
    /* This is a reconstructible in-memory WAL index. No mappings survive
     * the last connection, even when the WAL itself remains on PatchFS. */
    if (shm->refcount == 0) {
        shm_free_node(shm);
    }
    return SQLITE_OK;
}
#endif

static const sqlite3_io_methods kPatchFsIoMethods = {
#ifndef SQLITE_OMIT_WAL
    2,
#else
    1,
#endif
    pfs_close,
    pfs_read,
    pfs_write,
    pfs_truncate,
    pfs_sync,
    pfs_file_size,
    pfs_lock,
    pfs_unlock,
    pfs_check_reserved_lock,
    pfs_file_control,
    pfs_sector_size,
    pfs_device_characteristics,
#ifndef SQLITE_OMIT_WAL
    pfs_shm_map,
    pfs_shm_lock,
    pfs_shm_barrier,
    pfs_shm_unmap,
#else
    NULL,
    NULL,
    NULL,
    NULL,
#endif
    NULL,
    NULL,
};

/* Every VFS operation, including journal and WAL opens, must see the same
 * spelling that reaches PatchFS. The patchfs:// prefix is rooted at /work. */
static int32_t canonical_path(const char *name, char *out, size_t cap) {
    if (!name || !*name) return -ENOENT;
    if (strncmp(name, "patchfs://", 10) != 0) return parru_l4_fs_normalize(name, out, cap);
    const char *rest = name + 10;
    char path[MAX_PATH_LEN];
    size_t len = strlen(rest);
    if (len >= sizeof(path) - 6) return -ENAMETOOLONG;
    memcpy(path, "/work/", 6);
    memcpy(path + 6, rest, len + 1);
    return parru_l4_fs_normalize(path, out, cap);
}

static int pfs_open(
    sqlite3_vfs *vfs,
    const char *name,
    sqlite3_file *file,
    int flags,
    int *out_flags
) {
    (void)vfs;
    PatchFsFile *pf = (PatchFsFile *)file;
    memset(pf, 0, sizeof(*pf));
    pf->fd = -1;
    pf->delete_on_close = (flags & SQLITE_OPEN_DELETEONCLOSE) != 0;
    uint32_t tf = (flags & SQLITE_OPEN_READONLY) ? PARRU_FS_RDONLY : PARRU_FS_RDWR;
    if (flags & SQLITE_OPEN_CREATE) tf |= PARRU_FS_CREAT;
    if (flags & SQLITE_OPEN_EXCLUSIVE) tf |= PARRU_FS_EXCL;
    if (!name || !*name) {
        static unsigned long s_temp_seq;
        snprintf(pf->path, sizeof(pf->path), "/tmp/sqlite_tmp_%lu.db", ++s_temp_seq);
        pf->delete_on_close = 1;
        tf |= PARRU_FS_CREAT | PARRU_FS_EXCL;
    } else if (canonical_path(name, pf->path, sizeof(pf->path)) < 0) {
        return SQLITE_CANTOPEN;
    }
    if (parru_l4_fs_open(pf->path, tf, &pf->fd) < 0) return SQLITE_CANTOPEN;

    /* Only successful opens own a list entry and an xClose obligation. */
    pf->next = g_open_files;
    g_open_files = pf;
    pf->base.pMethods = &kPatchFsIoMethods;
    if (out_flags) *out_flags = flags;
    return SQLITE_OK;
}

static int pfs_delete(sqlite3_vfs *vfs, const char *name, int sync_dir) {
    (void)vfs;
    (void)sync_dir;
    char path[MAX_PATH_LEN];
    int32_t rc = canonical_path(name, path, sizeof(path));
    if (rc == 0) rc = parru_l4_fs_unlink(path);
    if (rc == -ENOENT) return SQLITE_IOERR_DELETE_NOENT;
    return rc < 0 ? SQLITE_IOERR_DELETE : SQLITE_OK;
}

static int pfs_access(sqlite3_vfs *vfs, const char *name, int flags, int *out_res) {
    (void)vfs;
    (void)flags;
    if (!out_res) return SQLITE_IOERR_ACCESS;
    char path[MAX_PATH_LEN];
    int32_t rc = canonical_path(name, path, sizeof(path));
    if (rc == 0) rc = parru_l4_fs_access(path);
    *out_res = rc == 0;
    return (rc == 0 || rc == -ENOENT) ? SQLITE_OK : SQLITE_IOERR_ACCESS;
}

static int pfs_full_pathname(sqlite3_vfs *vfs, const char *name, int n_out, char *z_out) {
    (void)vfs;
    if (n_out <= 0 || canonical_path(name, z_out, (size_t)n_out) < 0) return SQLITE_CANTOPEN;
    return SQLITE_OK;
}

static int pfs_randomness(sqlite3_vfs *vfs, int n_byte, char *z_out) {
    (void)vfs;
    int pos = 0;
    while (pos < n_byte) {
        uint64_t r = parru_l4_random_u64();
        int chunk = n_byte - pos;
        if (chunk > 8) {
            chunk = 8;
        }
        memcpy(z_out + pos, &r, (size_t)chunk);
        pos += chunk;
    }
    return n_byte;
}

static int pfs_sleep(sqlite3_vfs *vfs, int microseconds) {
    (void)vfs;
    if (microseconds <= 0) return 0;
    parru_l4_sleep_ns((uint64_t)microseconds * 1000);
    return microseconds;
}

static int pfs_current_time_int64(sqlite3_vfs *vfs, sqlite3_int64 *out_ms) {
    (void)vfs;
    /* SQLite expects milliseconds since Julian day zero. The Unix epoch
     * starts on Julian day 2440587.5, not at the guest's monotonic origin. */
    int64_t sec;
    long nsec;
    parru_l4_split_timestamp(parru_l4_system_now_ns(), &sec, &nsec);
    *out_ms = 210866760000000LL + sec * 1000 + nsec / 1000000;
    return SQLITE_OK;
}

static int pfs_current_time(sqlite3_vfs *vfs, double *out_jd) {
    sqlite3_int64 ms = 0;
    pfs_current_time_int64(vfs, &ms);
    *out_jd = (double)ms / 86400000.0;
    return SQLITE_OK;
}

static int pfs_get_last_error(sqlite3_vfs *vfs, int n_buf, char *z_buf) {
    (void)vfs;
    if (n_buf > 0 && z_buf != NULL) {
        z_buf[0] = '\0';
    }
    return 0;
}

static sqlite3_vfs g_patchfs_vfs = {
    2,
    (int)sizeof(PatchFsFile),
    MAX_PATH_LEN,
    NULL,
    "parru-patchfs",
    NULL,
    pfs_open,
    pfs_delete,
    pfs_access,
    pfs_full_pathname,
    NULL,
    NULL,
    NULL,
    NULL,
    pfs_randomness,
    pfs_sleep,
    pfs_current_time,
    pfs_get_last_error,
    pfs_current_time_int64,
    NULL,
    NULL,
    NULL,
};

int parru_sqlite_register_vfs(void) {
    return sqlite3_vfs_register(&g_patchfs_vfs, 1);
}

int sqlite3_os_init(void) {
    return parru_sqlite_register_vfs();
}

int sqlite3_os_end(void) {
    return SQLITE_OK;
}

int32_t parru_sqlite_version_number(void) {
    return (int32_t)sqlite3_libversion_number();
}

void parru_sqlite_vfs_stats(uint64_t *reads, uint64_t *writes, uint64_t *syncs) {
    if (reads) *reads = g_vfs_reads;
    if (writes) *writes = g_vfs_writes;
    if (syncs) *syncs = g_vfs_syncs;
}

static int exec_sql(sqlite3 *db, const char *sql) {
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (errmsg != NULL) {
        sqlite3_free(errmsg);
    }
    return rc;
}

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        return rc;
    }
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out = (int64_t)sqlite3_column_int64(stmt, 0);
        rc = SQLITE_OK;
    } else if (rc == SQLITE_DONE) {
        *out = 0;
        rc = SQLITE_OK;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int64_t parru_sqlite_selftest(int32_t seed) {
    g_vfs_reads = 0;
    g_vfs_writes = 0;
    g_vfs_syncs = 0;

    sqlite3_initialize();
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(
        "patchfs://phase_e_cell.db",
        &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
        "parru-patchfs"
    );
    if (rc != SQLITE_OK || db == NULL) {
        return -100 - rc;
    }

    if (exec_sql(db, "PRAGMA journal_mode=DELETE; PRAGMA page_size=4096;") != SQLITE_OK) {
        sqlite3_close(db);
        return -201;
    }
    if (exec_sql(
            db,
            "CREATE TABLE items(id INTEGER PRIMARY KEY, val INTEGER, tag TEXT);"
            "CREATE VIRTUAL TABLE docs USING fts5(title, body);"
            "CREATE VIRTUAL TABLE boxes USING rtree(id, minX, maxX, minY, maxY);"
        ) != SQLITE_OK) {
        sqlite3_close(db);
        return -202;
    }

    if (exec_sql(db, "BEGIN;") != SQLITE_OK) {
        sqlite3_close(db);
        return -203;
    }
    sqlite3_stmt *ins_item = NULL;
    sqlite3_stmt *ins_doc = NULL;
    sqlite3_stmt *ins_box = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO items(id, val, tag) VALUES(?,?,?);", -1, &ins_item, NULL) !=
            SQLITE_OK ||
        sqlite3_prepare_v2(db, "INSERT INTO docs(title, body) VALUES(?,?);", -1, &ins_doc, NULL) !=
            SQLITE_OK ||
        sqlite3_prepare_v2(
            db,
            "INSERT INTO boxes(id, minX, maxX, minY, maxY) VALUES(?,?,?,?,?);",
            -1,
            &ins_box,
            NULL
        ) != SQLITE_OK) {
        sqlite3_close(db);
        return -204;
    }

    const char *tags[4] = {"alpha", "beta", "parru patchfs", "wasm64 capability"};
    for (int i = 1; i <= 32; i++) {
        int64_t val = (int64_t)(seed + i * 7);
        sqlite3_reset(ins_item);
        sqlite3_bind_int(ins_item, 1, i);
        sqlite3_bind_int64(ins_item, 2, val);
        sqlite3_bind_text(ins_item, 3, tags[i & 3], -1, SQLITE_STATIC);
        if (sqlite3_step(ins_item) != SQLITE_DONE) {
            sqlite3_close(db);
            return -205;
        }

        sqlite3_reset(ins_doc);
        sqlite3_bind_text(ins_doc, 1, (i & 1) ? "kernel doc" : "user cell", -1, SQLITE_STATIC);
        sqlite3_bind_text(
            ins_doc,
            2,
            (i % 3 == 0) ? "freestanding sqlite patchfs fts5 verified" : "capability isolation model",
            -1,
            SQLITE_STATIC
        );
        if (sqlite3_step(ins_doc) != SQLITE_DONE) {
            sqlite3_close(db);
            return -206;
        }

        sqlite3_reset(ins_box);
        sqlite3_bind_int(ins_box, 1, i);
        sqlite3_bind_double(ins_box, 2, (double)i);
        sqlite3_bind_double(ins_box, 3, (double)(i + 2));
        sqlite3_bind_double(ins_box, 4, (double)(i * 2));
        sqlite3_bind_double(ins_box, 5, (double)(i * 2 + 3));
        if (sqlite3_step(ins_box) != SQLITE_DONE) {
            sqlite3_close(db);
            return -207;
        }
    }
    sqlite3_finalize(ins_item);
    sqlite3_finalize(ins_doc);
    sqlite3_finalize(ins_box);

    if (exec_sql(db, "COMMIT;") != SQLITE_OK) {
        sqlite3_close(db);
        return -208;
    }

#ifdef SQLITE_LIMIT_CTES
    (void)sqlite3_limit(db, SQLITE_LIMIT_CTES, 64);
#endif

    int64_t item_sum = 0;
    int64_t fts_hits = 0;
    int64_t rtree_hits = 0;
    if (query_i64(db, "SELECT SUM(val) FROM items;", &item_sum) != SQLITE_OK ||
        query_i64(db, "SELECT COUNT(*) FROM docs WHERE docs MATCH 'patchfs AND fts5';", &fts_hits) !=
            SQLITE_OK ||
        query_i64(
            db,
            "SELECT COUNT(*) FROM boxes WHERE maxX >= 10.0 AND minX <= 15.0 AND maxY >= 20.0;",
            &rtree_hits
        ) != SQLITE_OK) {
        sqlite3_close(db);
        return -209;
    }

#ifdef SQLITE_ENABLE_DBSTAT_VTAB
    int64_t dbstat_rows = 0;
    if (query_i64(db, "SELECT COUNT(*) FROM dbstat;", &dbstat_rows) != SQLITE_OK ||
        dbstat_rows <= 0) {
        sqlite3_close(db);
        return -210;
    }
#endif

    sqlite3_stmt *ic_stmt = NULL;
    int ic_ok = 0;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &ic_stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(ic_stmt) == SQLITE_ROW) {
            const unsigned char *txt = sqlite3_column_text(ic_stmt, 0);
            if (txt != NULL && strcmp((const char *)txt, "ok") == 0) {
                ic_ok = 1;
            }
        }
        sqlite3_finalize(ic_stmt);
    }
    sqlite3_close(db);
    pfs_delete(&g_patchfs_vfs, "patchfs://phase_e_cell.db", 0);

    if (!ic_ok || fts_hits != 10 || rtree_hits <= 0 || g_vfs_writes == 0 || g_vfs_reads == 0) {
        return -300 - (ic_ok ? 0 : 1) - (int64_t)fts_hits;
    }

    uint64_t h = (uint64_t)item_sum * 1099511628211ULL;
    h ^= ((uint64_t)fts_hits << 32) | (uint64_t)rtree_hits;
    h ^= (uint64_t)sqlite3_libversion_number();
    return (int64_t)(h & 0x7FFFFFFFFFFFFFFFULL);
}
