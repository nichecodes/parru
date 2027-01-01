#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <parru_l4.h>

/* LP64 CPython 3.15 Py_buffer and Arrow C Data Interface validation helpers. */

static int is_supported_f64_format(const char *fmt) {
    if (fmt == NULL) {
        return 0;
    }
    return strcmp(fmt, "d") == 0 || strcmp(fmt, "<d") == 0 || strcmp(fmt, "=d") == 0 ||
           strcmp(fmt, "g") == 0;
}

int32_t parru_l4_validate_buffer(const ParruPyBuffer *view) {
    if (view == NULL || view->buf == NULL) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (view->len < 0 || view->itemsize <= 0 || view->ndim < 0 || view->ndim > 8) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (view->ndim > 0 && view->shape == NULL) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    int64_t expected_items = 1;
    for (int32_t i = 0; i < view->ndim; i++) {
        int64_t dim = view->shape[i];
        if (dim < 0) {
            errno = EINVAL;
            return PARRU_DISP_EPERM;
        }
        if (dim > 0 && expected_items > INT64_MAX / dim) {
            errno = ERANGE;
            return PARRU_DISP_EPERM;
        }
        expected_items *= dim;
    }
    if (expected_items > 0 && view->itemsize > INT64_MAX / expected_items) {
        errno = ERANGE;
        return PARRU_DISP_EPERM;
    }
    int64_t byte_len = expected_items * view->itemsize;
    if (byte_len > view->len) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (view->strides != NULL) {
        for (int32_t i = 0; i < view->ndim; i++) {
            int64_t st = view->strides[i];
            if (st < 0 || (st % view->itemsize) != 0) {
                errno = ENOTSUP;
                return PARRU_DISP_ENOTSUP;
            }
        }
    }
    if (view->format != NULL && !is_supported_f64_format(view->format)) {
        errno = ENOTSUP;
        return PARRU_DISP_ENOTSUP;
    }
    return PARRU_DISP_OK;
}

int32_t parru_l4_validate_arrow_f64(const ParruArrowArray *array, int64_t min_len) {
    if (array == NULL || array->buffers == NULL) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (min_len < 0 || array->length < min_len || array->offset < 0 || array->null_count < 0) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (array->n_buffers < 2 || array->buffers[1] == NULL) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    if (array->null_count > 0 && array->buffers[0] == NULL) {
        errno = EINVAL;
        return PARRU_DISP_EPERM;
    }
    return PARRU_DISP_OK;
}
