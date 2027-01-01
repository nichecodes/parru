#ifndef PARRU_ARROW_BUFFER_ABI_H
#define PARRU_ARROW_BUFFER_ABI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Zero-copy Wasm64 scientific buffer protocol bridge for NumPy / SciPy / Polars.
 * Matches Python Buffer Protocol layout + Apache Arrow C Data Interface.
 */
typedef struct ParruPyBuffer {
    void *buf;
    int64_t len;
    int64_t itemsize;
    int32_t readonly;
    int32_t ndim;
    const char *format;
    const int64_t *shape;
    const int64_t *strides;
} ParruPyBuffer;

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

static inline int parru_arrow_wrap_f64(
    double *data,
    int64_t length,
    ParruPyBuffer *py_buf,
    ParruArrowSchema *schema,
    ParruArrowArray *array,
    const void *buf_ptrs[2]
) {
    if (!data || length < 0 || !py_buf || !schema || !array || !buf_ptrs) {
        return -1;
    }
    py_buf->buf = data;
    py_buf->len = length * (int64_t)sizeof(double);
    py_buf->itemsize = (int64_t)sizeof(double);
    py_buf->readonly = 0;
    py_buf->ndim = 1;
    py_buf->format = "d";
    py_buf->shape = NULL;
    py_buf->strides = NULL;

    schema->format = "g"; /* Arrow float64 */
    schema->name = "data";
    schema->metadata = NULL;
    schema->flags = 0;
    schema->n_children = 0;
    schema->children = NULL;
    schema->dictionary = NULL;
    schema->release = NULL;
    schema->private_data = NULL;

    buf_ptrs[0] = NULL; /* validity bitmap: zero nulls */
    buf_ptrs[1] = data;

    array->length = length;
    array->null_count = 0;
    array->offset = 0;
    array->n_buffers = 2;
    array->n_children = 0;
    array->buffers = buf_ptrs;
    array->children = NULL;
    array->dictionary = NULL;
    array->release = NULL;
    array->private_data = NULL;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif
