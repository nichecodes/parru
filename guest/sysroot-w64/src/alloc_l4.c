#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <parru_l4.h>

extern unsigned char __heap_base[];

#define BLOCK_MAGIC 0x54414C415F484550UL
#define ALIGN_BYTES 16UL
#define HDR_SIZE    32UL
/* Guard only against size_t/page-count address arithmetic overflow; the host
 * Wasmtime ResourceLimiter (and Wasm linear-memory header max) is the sole
 * authoritative memory ceiling. */
#define MAX_ADDR_WASM_PAGES (((size_t)-1) / PARRU_WASM_PAGE_BYTES)
#define NUM_BINS    12

typedef struct BlockHdr {
    uint64_t magic;
    size_t   cap;      /* usable payload bytes (16-byte aligned) */
    size_t   size;     /* requested payload bytes */
    uint32_t is_free;
    uint32_t leading;  /* recoverable leading bytes smaller than a free block */
} BlockHdr;

/* Free-list node stored inside payload when is_free == 1. */
typedef struct FreeNode {
    struct FreeNode *prev;
    struct FreeNode *next;
} FreeNode;

_Static_assert(sizeof(BlockHdr) <= HDR_SIZE, "BlockHdr must fit in HDR_SIZE");
_Static_assert(sizeof(FreeNode) <= ALIGN_BYTES, "FreeNode must fit in minimum payload");

static FreeNode *g_bins[NUM_BINS];
static uintptr_t g_heap_start = 0;
static uintptr_t g_slab_start = 0;
static uintptr_t g_brk = 0;
static uintptr_t g_limit = 0;
static uint64_t  g_owned_capacity = 0;
static uint64_t  g_live_bytes = 0;
static uint64_t  g_peak_bytes = 0;
static uint64_t  g_live_count = 0;

static uintptr_t align_up(uintptr_t v, size_t a) {
    return (v + (a - 1UL)) & ~(a - 1UL);
}

static int size_to_bin(size_t cap) {
    if (cap <= 32UL) return 0;
    if (cap <= 64UL) return 1;
    if (cap <= 128UL) return 2;
    if (cap <= 256UL) return 3;
    if (cap <= 512UL) return 4;
    if (cap <= 1024UL) return 5;
    if (cap <= 4096UL) return 6;
    if (cap <= 16384UL) return 7;
    if (cap <= 65536UL) return 8;
    if (cap <= 262144UL) return 9;
    if (cap <= 1048576UL) return 10;
    return 11;
}

static void bin_insert(BlockHdr *hdr) {
    int b = size_to_bin(hdr->cap);
    FreeNode *node = (FreeNode *)((unsigned char *)hdr + HDR_SIZE);
    node->prev = NULL;
    node->next = g_bins[b];
    if (g_bins[b] != NULL) {
        g_bins[b]->prev = node;
    }
    g_bins[b] = node;
    hdr->is_free = 1;
}

static void bin_remove(BlockHdr *hdr) {
    int b = size_to_bin(hdr->cap);
    FreeNode *node = (FreeNode *)((unsigned char *)hdr + HDR_SIZE);
    if (node->prev != NULL) {
        node->prev->next = node->next;
    } else if (g_bins[b] == node) {
        g_bins[b] = node->next;
    }
    if (node->next != NULL) {
        node->next->prev = node->prev;
    }
    node->prev = NULL;
    node->next = NULL;
    hdr->is_free = 0;
}

static void init_heap(void) {
    if (g_brk == 0) {
        g_heap_start = align_up((uintptr_t)__heap_base, PARRU_APPLE_CACHE_LINE);
        g_slab_start = g_heap_start;
        g_brk = g_heap_start;
        size_t cur_pages = __builtin_wasm_memory_size(0);
        if (cur_pages > MAX_ADDR_WASM_PAGES) {
            cur_pages = MAX_ADDR_WASM_PAGES;
        }
        g_limit = (uintptr_t)cur_pages * PARRU_WASM_PAGE_BYTES;
        if (g_limit < g_brk) {
            g_limit = g_brk;
        }
        g_owned_capacity = (uint64_t)(g_limit - g_heap_start);
    }
}

static int ensure_heap_room(size_t need) {
    init_heap();
    if (need <= (size_t)(g_limit - g_brk)) {
        return 1;
    }
    /* NEVER raise g_limit from __builtin_wasm_memory_size(0): foreign allocators
     * (e.g., Rust DLMALLOC in dylink.0 side modules) grow Wasm linear memory
     * independently. Compute pages for `need` alone so a disjoint slab at
     * `prev * PARRU_WASM_PAGE_BYTES` always holds the full request. */
    size_t exact_pages = (need / PARRU_WASM_PAGE_BYTES)
                       + ((need % PARRU_WASM_PAGE_BYTES) != 0UL ? 1UL : 0UL);
    if (exact_pages == 0UL || exact_pages > MAX_ADDR_WASM_PAGES) {
        return 0;
    }
    /* Grow in >= 1 MiB (16-page) chunks by default; if the host ResourceLimiter
     * rejects the padded batch near its cap, retry with exact_pages (and finally
     * exact contiguous pages if a partial tail remains in the active slab). */
    size_t grow_pages = exact_pages < 16UL ? 16UL : exact_pages;
    if (grow_pages > MAX_ADDR_WASM_PAGES) {
        grow_pages = exact_pages;
    }
    size_t prev = __builtin_wasm_memory_grow(0, grow_pages);
    if (prev == (size_t)-1 && grow_pages > exact_pages) {
        grow_pages = exact_pages;
        prev = __builtin_wasm_memory_grow(0, grow_pages);
    }
    if (prev == (size_t)-1) {
        size_t tail = (size_t)(g_limit - g_brk);
        if (tail > 0UL && need > tail) {
            size_t missing = need - tail;
            size_t contig_pages = (missing / PARRU_WASM_PAGE_BYTES)
                                + ((missing % PARRU_WASM_PAGE_BYTES) != 0UL ? 1UL : 0UL);
            if (contig_pages > 0UL && contig_pages < exact_pages) {
                grow_pages = contig_pages;
                prev = __builtin_wasm_memory_grow(0, grow_pages);
            }
        }
    }
    if (prev == (size_t)-1) {
        return 0;
    }
    if (prev > MAX_ADDR_WASM_PAGES || grow_pages > MAX_ADDR_WASM_PAGES - prev) {
        return 0;
    }
    uintptr_t new_base = (uintptr_t)prev * PARRU_WASM_PAGE_BYTES;
    uintptr_t new_end = (uintptr_t)(prev + grow_pages) * PARRU_WASM_PAGE_BYTES;
    g_owned_capacity += (uint64_t)grow_pages * PARRU_WASM_PAGE_BYTES;
    if (new_base == g_limit) {
        /* Contiguous extension of the active slab. */
        g_limit = new_end;
    } else {
        /* Foreign pages occupy [g_limit .. new_base): skip them completely!
         * Recycle any usable tail inside [g_brk .. g_limit) before moving to
         * the new disjoint slab [new_base .. new_end). */
        size_t rem = (size_t)(g_limit - g_brk);
        if (rem >= HDR_SIZE + 32UL) {
            BlockHdr *tail_hdr = (BlockHdr *)g_brk;
            tail_hdr->magic = BLOCK_MAGIC;
            tail_hdr->cap = (rem - HDR_SIZE) & ~(ALIGN_BYTES - 1UL);
            tail_hdr->size = 0;
            tail_hdr->is_free = 0;
            tail_hdr->leading = 0;
            bin_insert(tail_hdr);
        }
        g_slab_start = new_base;
        g_brk = new_base;
        g_limit = new_end;
    }
    return need <= (size_t)(g_limit - g_brk);
}

/* An aligned payload may leave bytes before its header. A large prefix
 * becomes its own free block. Keep a smaller prefix with the allocation
 * until free() restores the original block start. */
static size_t leading_bytes(uintptr_t base, size_t alignment) {
    return (0UL - (base + HDR_SIZE)) & (alignment - 1UL);
}

static void *claim_block(uintptr_t base, size_t cap, size_t pad, size_t want, size_t size) {
    if (pad >= HDR_SIZE + ALIGN_BYTES) {
        BlockHdr *gap = (BlockHdr *)base;
        *gap = (BlockHdr){.magic = BLOCK_MAGIC, .cap = pad - HDR_SIZE};
        bin_insert(gap);
        base += pad;
        cap -= pad;
        pad = 0;
    } else if (pad) {
        /* A preceding block must never see an obsolete free-list header. */
        ((BlockHdr *)base)->magic = 0;
    }

    BlockHdr *hdr = (BlockHdr *)(base + pad);
    cap -= pad;
    if (cap - want >= HDR_SIZE + ALIGN_BYTES) {
        BlockHdr *tail = (BlockHdr *)((uintptr_t)hdr + HDR_SIZE + want);
        *tail = (BlockHdr){.magic = BLOCK_MAGIC, .cap = cap - want - HDR_SIZE};
        bin_insert(tail);
        cap = want;
    }
    *hdr = (BlockHdr){
        .magic = BLOCK_MAGIC, .cap = cap, .size = size, .leading = (uint32_t)pad,
    };
    g_live_bytes += size;
    if (g_live_bytes > g_peak_bytes) {
        g_peak_bytes = g_live_bytes;
    }
    g_live_count++;
    return (unsigned char *)hdr + HDR_SIZE;
}

static void *allocate_aligned(size_t alignment, size_t size) {
    if (size == 0) {
        size = ALIGN_BYTES;
    }
    if (size > SIZE_MAX - (HDR_SIZE + ALIGN_BYTES)) {
        errno = ENOMEM;
        return NULL;
    }
    size_t want = (size_t)align_up(size, ALIGN_BYTES);
    for (int b = size_to_bin(want); b < NUM_BINS; b++) {
        for (FreeNode *n = g_bins[b]; n != NULL; n = n->next) {
            BlockHdr *hdr = (BlockHdr *)((unsigned char *)n - HDR_SIZE);
            if (hdr->magic != BLOCK_MAGIC || hdr->cap < want) continue;
            size_t pad = leading_bytes((uintptr_t)hdr, alignment);
            if (pad > hdr->cap - want) continue;
            bin_remove(hdr);
            return claim_block((uintptr_t)hdr, hdr->cap, pad, want, size);
        }
    }

    init_heap();
    size_t total = HDR_SIZE + want;
    size_t pad = leading_bytes(g_brk, alignment);
    size_t room = g_limit - g_brk;
    if (total > room || pad > room - total) {
        /* Growth can move us to a disjoint slab. Reserve space for its worst
         * possible aligned offset, then calculate the actual offset again. */
        size_t extra = alignment - ALIGN_BYTES;
        if (extra > SIZE_MAX - total || !ensure_heap_room(total + extra)) {
            errno = ENOMEM;
            return NULL;
        }
        pad = leading_bytes(g_brk, alignment);
    }
    uintptr_t base = g_brk;
    g_brk += total + pad;
    return claim_block(base, want + pad, pad, want, size);
}

void *malloc(size_t size) {
    return allocate_aligned(ALIGN_BYTES, size);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0 && size > ((size_t)-1) / nmemb) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = nmemb * size;
    void *ptr = malloc(total);
    if (ptr != NULL) {
        memset(ptr, 0, total);
    }
    return ptr;
}

void free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    BlockHdr *hdr = (BlockHdr *)((unsigned char *)ptr - HDR_SIZE);
    if (hdr->magic != BLOCK_MAGIC || hdr->is_free) {
        return;
    }
    if (g_live_bytes >= hdr->size) {
        g_live_bytes -= hdr->size;
    } else {
        g_live_bytes = 0;
    }
    if (g_live_count > 0) {
        g_live_count--;
    }
    hdr->size = 0;

    if (hdr->leading) {
        size_t pad = hdr->leading;
        size_t cap = hdr->cap + pad;
        hdr->magic = 0;
        hdr = (BlockHdr *)((unsigned char *)hdr - pad);
        *hdr = (BlockHdr){.magic = BLOCK_MAGIC, .cap = cap};
    }

    /* Forward coalesce and brk-return only within the active contiguous slab so
     * blocks from earlier slabs never peek past a slab boundary into foreign pages. */
    if ((uintptr_t)hdr >= g_slab_start) {
        uintptr_t next_addr = (uintptr_t)hdr + HDR_SIZE + hdr->cap;
        if (next_addr + HDR_SIZE < g_brk) {
            BlockHdr *next_hdr = (BlockHdr *)next_addr;
            if (next_hdr->magic == BLOCK_MAGIC && next_hdr->is_free) {
                bin_remove(next_hdr);
                hdr->cap += HDR_SIZE + next_hdr->cap;
                next_hdr->magic = 0;
            }
        }
        /* Return tail block directly to brk if possible. */
        if ((uintptr_t)hdr + HDR_SIZE + hdr->cap == g_brk) {
            hdr->magic = 0;
            g_brk = (uintptr_t)hdr;
            return;
        }
    }
    bin_insert(hdr);
}

void *realloc(void *ptr, size_t size) {
    if (ptr == NULL) {
        return malloc(size);
    }
    if (size == 0) {
        free(ptr);
        return NULL;
    }
    BlockHdr *hdr = (BlockHdr *)((unsigned char *)ptr - HDR_SIZE);
    if (hdr->magic != BLOCK_MAGIC || hdr->is_free) {
        return NULL;
    }
    if (hdr->cap >= size) {
        if (size >= hdr->size) {
            g_live_bytes += (size - hdr->size);
        } else {
            g_live_bytes -= (hdr->size - size);
        }
        if (g_live_bytes > g_peak_bytes) {
            g_peak_bytes = g_live_bytes;
        }
        hdr->size = size;
        return ptr;
    }
    if (size > ((size_t)-1) - (HDR_SIZE + ALIGN_BYTES)) {
        errno = ENOMEM;
        return NULL;
    }
    /* Try in-place extension only when at brk of the active slab AND growth stays contiguous. */
    if ((uintptr_t)hdr >= g_slab_start && (uintptr_t)hdr + HDR_SIZE + hdr->cap == g_brk) {
        size_t want = (size_t)align_up(size, ALIGN_BYTES);
        size_t grow = want - hdr->cap;
        uintptr_t old_brk = g_brk;
        if (ensure_heap_room(grow) && g_brk == old_brk) {
            g_brk = old_brk + grow;
            hdr->cap = want;
            g_live_bytes += (size - hdr->size);
            if (g_live_bytes > g_peak_bytes) {
                g_peak_bytes = g_live_bytes;
            }
            hdr->size = size;
            return ptr;
        }
    }
    void *next = malloc(size);
    if (next == NULL) {
        return NULL;
    }
    memcpy(next, ptr, hdr->size);
    free(ptr);
    return next;
}

void *aligned_alloc(size_t alignment, size_t size) {
    if (!alignment || (alignment & (alignment - 1UL)) != 0) {
        errno = EINVAL;
        return NULL;
    }
    return allocate_aligned(alignment < ALIGN_BYTES ? ALIGN_BYTES : alignment, size);
}

int posix_memalign(void **memptr, size_t alignment, size_t size) {
    if (memptr == NULL || alignment < sizeof(void *) || (alignment & (alignment - 1UL)) != 0) {
        return EINVAL;
    }
    void *p = aligned_alloc(alignment, size);
    if (p == NULL) {
        return ENOMEM;
    }
    *memptr = p;
    return 0;
}

void parru_heap_stats(ParruHeapStats *out) {
    if (out == NULL) {
        return;
    }
    init_heap();
    out->allocated_bytes = g_live_bytes;
    out->capacity_bytes = g_owned_capacity;
    out->peak_bytes = g_peak_bytes;
    out->live_allocations = g_live_count;
}

/* ---- Quota-bounded 128 B Apple-Silicon-aligned L4-OS arenas ---- */
#define ARENA_MAGIC 0x54414C415F41524EUL

struct ParruL4Arena {
    uint64_t magic;
    uint64_t quota_bytes;
    uint64_t live_bytes;
    uint64_t peak_bytes;
    uint64_t live_allocs;
};

ParruL4Arena *parru_l4_arena_create(uint64_t quota_bytes) {
    ParruL4Arena *a = (ParruL4Arena *)malloc(sizeof(ParruL4Arena));
    if (a == NULL) {
        return NULL;
    }
    a->magic = ARENA_MAGIC;
    a->quota_bytes = quota_bytes;
    a->live_bytes = 0;
    a->peak_bytes = 0;
    a->live_allocs = 0;
    return a;
}

void parru_l4_arena_destroy(ParruL4Arena *arena) {
    if (arena == NULL || arena->magic != ARENA_MAGIC) {
        return;
    }
    arena->magic = 0;
    free(arena);
}

/* Empty buffers have distinct storage. Charge the same one-byte minimum
 * at allocation, resize, and release. */
static size_t arena_charge(size_t size) { return size == 0 ? 1UL : size; }

void *parru_l4_arena_alloc_aligned(ParruL4Arena *arena, size_t size, size_t alignment) {
    if (arena != NULL && arena->magic != ARENA_MAGIC) {
        return NULL;
    }
    if (alignment < PARRU_APPLE_CACHE_LINE) {
        alignment = PARRU_APPLE_CACHE_LINE;
    }
    if ((alignment & (alignment - 1UL)) != 0) {
        errno = EINVAL;
        return NULL;
    }
    size_t req = arena_charge(size);
    if (arena != NULL && arena->quota_bytes > 0) {
        if (req > arena->quota_bytes || arena->live_bytes > arena->quota_bytes - req) {
            errno = ENOMEM;
            return NULL;
        }
    }
    void *p = aligned_alloc(alignment, req);
    if (p == NULL) {
        return NULL;
    }
    if (arena != NULL) {
        arena->live_bytes += req;
        if (arena->live_bytes > arena->peak_bytes) {
            arena->peak_bytes = arena->live_bytes;
        }
        arena->live_allocs++;
    }
    return p;
}

void *parru_l4_arena_realloc_aligned(
    ParruL4Arena *arena, void *ptr, size_t old_size, size_t new_size, size_t alignment
) {
    if (ptr == NULL) {
        return parru_l4_arena_alloc_aligned(arena, new_size, alignment);
    }
    if (new_size == 0) {
        parru_l4_arena_free(arena, ptr, old_size);
        return NULL;
    }
    if (arena != NULL && arena->magic != ARENA_MAGIC) {
        return NULL;
    }
    size_t old_charge = arena_charge(old_size);
    if (arena != NULL && arena->quota_bytes > 0 && new_size > old_charge) {
        uint64_t delta = new_size - old_charge;
        if (delta > arena->quota_bytes || arena->live_bytes > arena->quota_bytes - delta) {
            errno = ENOMEM;
            return NULL;
        }
    }
    void *next = parru_l4_arena_alloc_aligned(NULL, new_size, alignment);
    if (next == NULL) {
        return NULL;
    }
    size_t copy_n = old_size < new_size ? old_size : new_size;
    if (copy_n > 0) {
        memcpy(next, ptr, copy_n);
    }
    free(ptr);
    if (arena != NULL) {
        if (arena->live_bytes >= old_charge) {
            arena->live_bytes -= old_charge;
        } else {
            arena->live_bytes = 0;
        }
        arena->live_bytes += (uint64_t)new_size;
        if (arena->live_bytes > arena->peak_bytes) {
            arena->peak_bytes = arena->live_bytes;
        }
    }
    return next;
}

void parru_l4_arena_free(ParruL4Arena *arena, void *ptr, size_t size) {
    if (ptr == NULL) {
        return;
    }
    free(ptr);
    if (arena != NULL && arena->magic == ARENA_MAGIC) {
        size_t charge = arena_charge(size);
        if (arena->live_bytes >= charge) {
            arena->live_bytes -= charge;
        } else {
            arena->live_bytes = 0;
        }
        if (arena->live_allocs > 0) {
            arena->live_allocs--;
        }
    }
}

uint64_t parru_l4_arena_bytes_allocated(const ParruL4Arena *arena) {
    if (arena == NULL || arena->magic != ARENA_MAGIC) {
        return 0;
    }
    return arena->live_bytes;
}

uint64_t parru_l4_arena_peak_bytes(const ParruL4Arena *arena) {
    if (arena == NULL || arena->magic != ARENA_MAGIC) {
        return 0;
    }
    return arena->peak_bytes;
}

uint64_t parru_l4_arena_quota_bytes(const ParruL4Arena *arena) {
    if (arena == NULL || arena->magic != ARENA_MAGIC) {
        return 0;
    }
    return arena->quota_bytes;
}
