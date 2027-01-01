/* Direct CPython C-API bridge for SciPy 2.0's `scipy.fft._duccfft.pyduccfft`.
 *
 * Wraps the real upstream `subprojects/duccfft` C++17 FFT kernels directly
 * without pybind11, C++ exceptions, or RTTI (`-DDUCC0_NO_LOWLEVEL_THREADING
 * -fno-exceptions -fno-rtti`). Exports the exact 8 functions expected by
 * `scipy/fft/_duccfft/{basic,realtransforms,helper}.py`:
 *   c2c, r2c, c2r, r2r_fftpack, dct, dst, good_size, prev_good_size
 */
#define PY_SSIZE_T_CLEAN
#define NPY_NO_DEPRECATED_API NPY_2_0_API_VERSION
#define PY_ARRAY_UNIQUE_SYMBOL PARRU_PYDUCCFFT_ARRAY_API
#include <Python.h>
#include <numpy/arrayobject.h>

#include "ducc0/fft/fft.h"
#include "ducc0/fft/fftnd_impl.h"

#include <complex>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <type_traits>
#include <vector>

namespace {

using shape_t = ducc0::fmav_info::shape_t;
using stride_t = ducc0::fmav_info::stride_t;
using std::ptrdiff_t;
using std::size_t;

using ldbl_t = std::conditional_t<
    sizeof(long double) == sizeof(double), double, long double>;

static inline size_t prev_good_size_cmplx(size_t n) {
    if (n <= 12) return n;
    size_t bestfound = 1;
    for (size_t f11 = 1; f11 <= n; f11 *= 11) {
        for (size_t f117 = f11; f117 <= n; f117 *= 7) {
            for (size_t f1175 = f117; f1175 <= n; f1175 *= 5) {
                size_t x = f1175;
                while (x * 2 <= n) x *= 2;
                if (x > bestfound) bestfound = x;
                while (true) {
                    if (x * 3 <= n) x *= 3;
                    else if (x % 2 == 0) x /= 2;
                    else break;
                    if (x > bestfound) bestfound = x;
                }
            }
        }
    }
    return bestfound;
}

static inline size_t prev_good_size_real(size_t n) {
    if (n <= 6) return n;
    size_t bestfound = 1;
    for (size_t f5 = 1; f5 <= n; f5 *= 5) {
        size_t x = f5;
        while (x * 2 <= n) x *= 2;
        if (x > bestfound) bestfound = x;
        while (true) {
            if (x * 3 <= n) x *= 3;
            else if (x % 2 == 0) x /= 2;
            else break;
            if (x > bestfound) bestfound = x;
        }
    }
    return bestfound;
}

static bool parse_axes(PyObject *axes_obj, int ndim, shape_t &out_axes) {
    out_axes.clear();
    if (!axes_obj || axes_obj == Py_None) {
        out_axes.resize(static_cast<size_t>(ndim));
        for (int i = 0; i < ndim; ++i) out_axes[static_cast<size_t>(i)] = static_cast<size_t>(i);
        return true;
    }
    PyObject *seq = PySequence_Fast(axes_obj, "axes must be a sequence of ints");
    if (!seq) return false;
    Py_ssize_t len = PySequence_Fast_GET_SIZE(seq);
    if (len <= 0 || len > ndim) {
        Py_DECREF(seq);
        PyErr_SetString(PyExc_RuntimeError, "bad axes argument");
        return false;
    }
    out_axes.reserve(static_cast<size_t>(len));
    for (Py_ssize_t i = 0; i < len; ++i) {
        PyObject *item = PySequence_Fast_GET_ITEM(seq, i);
        long long ax = PyLong_AsLongLong(item);
        if (ax == -1 && PyErr_Occurred()) {
            Py_DECREF(seq);
            return false;
        }
        if (ax < 0) ax += ndim;
        if (ax < 0 || ax >= ndim) {
            Py_DECREF(seq);
            PyErr_SetString(PyExc_ValueError, "axes exceeds dimensionality of output");
            return false;
        }
        out_axes.push_back(static_cast<size_t>(ax));
    }
    Py_DECREF(seq);
    return true;
}

template <typename T>
static ducc0::cfmav<T> make_cfmav(PyArrayObject *arr) {
    int ndim = PyArray_NDIM(arr);
    shape_t shp(static_cast<size_t>(ndim));
    stride_t str(static_cast<size_t>(ndim));
    for (int i = 0; i < ndim; ++i) {
        shp[static_cast<size_t>(i)] = static_cast<size_t>(PyArray_DIM(arr, i));
        str[static_cast<size_t>(i)] = static_cast<ptrdiff_t>(PyArray_STRIDE(arr, i) / static_cast<npy_intp>(sizeof(T)));
    }
    return ducc0::cfmav<T>(static_cast<const T *>(PyArray_DATA(arr)), shp, str);
}

template <typename T>
static ducc0::vfmav<T> make_vfmav(PyArrayObject *arr) {
    int ndim = PyArray_NDIM(arr);
    shape_t shp(static_cast<size_t>(ndim));
    stride_t str(static_cast<size_t>(ndim));
    for (int i = 0; i < ndim; ++i) {
        shp[static_cast<size_t>(i)] = static_cast<size_t>(PyArray_DIM(arr, i));
        str[static_cast<size_t>(i)] = static_cast<ptrdiff_t>(PyArray_STRIDE(arr, i) / static_cast<npy_intp>(sizeof(T)));
    }
    return ducc0::vfmav<T>(static_cast<T *>(PyArray_DATA(arr)), shp, str);
}

template <typename T>
static constexpr int npy_typenum();
template <> constexpr int npy_typenum<float>() { return NPY_FLOAT; }
template <> constexpr int npy_typenum<double>() { return NPY_DOUBLE; }
template <> constexpr int npy_typenum<std::complex<float>>() { return NPY_CFLOAT; }
template <> constexpr int npy_typenum<std::complex<double>>() { return NPY_CDOUBLE; }
template <> constexpr int npy_typenum<long double>() { return NPY_LONGDOUBLE; }
template <> constexpr int npy_typenum<std::complex<long double>>() { return NPY_CLONGDOUBLE; }

template <typename T>
static PyArrayObject *get_out_array(PyObject *out_obj, const shape_t &dims) {
    const int typenum = npy_typenum<T>();
    if (!out_obj || out_obj == Py_None) {
        std::vector<npy_intp> npy_dims(dims.size());
        for (size_t i = 0; i < dims.size(); ++i) npy_dims[i] = static_cast<npy_intp>(dims[i]);
        return reinterpret_cast<PyArrayObject *>(
            PyArray_SimpleNew(static_cast<int>(dims.size()), npy_dims.data(), typenum));
    }
    if (!PyArray_Check(out_obj)) {
        PyErr_SetString(PyExc_TypeError, "out must be a numpy.ndarray");
        return nullptr;
    }
    auto *arr = reinterpret_cast<PyArrayObject *>(out_obj);
    if (PyArray_TYPE(arr) != typenum) {
        PyErr_SetString(PyExc_TypeError, "out has wrong dtype");
        return nullptr;
    }
    if (PyArray_NDIM(arr) != static_cast<int>(dims.size())) {
        PyErr_SetString(PyExc_ValueError, "out has wrong number of dimensions");
        return nullptr;
    }
    for (size_t i = 0; i < dims.size(); ++i) {
        if (static_cast<size_t>(PyArray_DIM(arr, static_cast<int>(i))) != dims[i]) {
            PyErr_SetString(PyExc_ValueError, "out has wrong shape");
            return nullptr;
        }
    }
    if (!PyArray_ISWRITEABLE(arr)) {
        PyErr_SetString(PyExc_ValueError, "out must be writeable");
        return nullptr;
    }
    Py_INCREF(arr);
    return arr;
}

template <typename T>
static bool norm_fct(int inorm, size_t N, T &out_fct) {
    if (inorm == 0) { out_fct = T(1); return true; }
    if (inorm == 2) { out_fct = T(1 / ldbl_t(N)); return true; }
    if (inorm == 1) { out_fct = T(1 / std::sqrt(ldbl_t(N))); return true; }
    PyErr_SetString(PyExc_ValueError, "invalid value for inorm (must be 0, 1, or 2)");
    return false;
}

template <typename T>
static bool norm_fct_shape(int inorm, const shape_t &shape, const shape_t &axes,
                           T &out_fct, size_t fct = 1, int delta = 0) {
    if (inorm == 0) { out_fct = T(1); return true; }
    size_t N = 1;
    for (size_t a : axes) {
        N *= fct * static_cast<size_t>(static_cast<int64_t>(shape[a]) + delta);
    }
    return norm_fct<T>(inorm, N, out_fct);
}

static bool has_aligned_strides(PyArrayObject *arr, size_t elem_size) {
    int ndim = PyArray_NDIM(arr);
    for (int i = 0; i < ndim; ++i) {
        if (PyArray_STRIDE(arr, i) % static_cast<npy_intp>(elem_size) != 0) {
            return false;
        }
    }
    return true;
}

static PyArrayObject *ensure_aligned(PyObject *obj, int typenum, size_t elem_size) {
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(
        PyArray_FromAny(obj, PyArray_DescrFromType(typenum), 0, 0,
                        NPY_ARRAY_ELEMENTSTRIDES, nullptr));
    if (!arr) return nullptr;
    if (!has_aligned_strides(arr, elem_size)) {
        PyArrayObject *contig = reinterpret_cast<PyArrayObject *>(
            PyArray_GETCONTIGUOUS(arr));
        Py_DECREF(arr);
        return contig;
    }
    return arr;
}

template <typename T>
static PyObject *run_c2c(PyArrayObject *in_arr, const shape_t &axes,
                         bool forward, int inorm, PyObject *out_obj) {
    using C = std::complex<T>;
    auto in = make_cfmav<C>(in_arr);
    T fct = T(1);
    if (!norm_fct_shape<T>(inorm, in.shape(), axes, fct)) return nullptr;
    PyArrayObject *res_arr = get_out_array<C>(out_obj, in.shape());
    if (!res_arr) return nullptr;
    auto res = make_vfmav<C>(res_arr);
    ducc0::c2c(in, res, axes, forward, fct, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

template <typename T>
static PyObject *run_c2c_sym(PyArrayObject *in_arr, const shape_t &axes,
                             bool forward, int inorm, PyObject *out_obj) {
    using C = std::complex<T>;
    auto in = make_cfmav<T>(in_arr);
    T fct = T(1);
    if (!norm_fct_shape<T>(inorm, in.shape(), axes, fct)) return nullptr;
    PyArrayObject *res_arr = get_out_array<C>(out_obj, in.shape());
    if (!res_arr) return nullptr;
    auto res = make_vfmav<C>(res_arr);
    shape_t shp_half = res.shape();
    shp_half[axes.back()] = shp_half[axes.back()] / 2 + 1;
    ducc0::vfmav<C> aout_half(res, shp_half, res.stride());
    ducc0::r2c(in, aout_half, axes, forward, fct, 1);
    using namespace ducc0::detail_fft;
    hermiteHelper(0, 0, 0, 0, res, res, axes,
        [](const C &c, C &, C &c1) { c1 = std::conj(c); }, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_c2c(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    PyObject *axes_obj = Py_None;
    int forward = 1;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    static const char *kwlist[] = {"a", "axes", "forward", "inorm", "out", "nthreads", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|OpiOn:c2c",
            const_cast<char **>(kwlist), &a_obj, &axes_obj, &forward, &inorm, &out_obj, &nthreads))
        return nullptr;
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_CDOUBLE) ret = run_c2c<double>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_CFLOAT) ret = run_c2c<float>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_CLONGDOUBLE) ret = run_c2c<ldbl_t>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_DOUBLE) ret = run_c2c_sym<double>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_FLOAT) ret = run_c2c_sym<float>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_LONGDOUBLE) ret = run_c2c_sym<ldbl_t>(arr, axes, forward != 0, inorm, out_obj);
    else {
        PyArrayObject *c = ensure_aligned(reinterpret_cast<PyObject *>(arr), NPY_DOUBLE, sizeof(double));
        if (c) {
            ret = run_c2c_sym<double>(c, axes, forward != 0, inorm, out_obj);
            Py_DECREF(c);
        }
    }
    Py_DECREF(arr);
    return ret;
}

template <typename T>
static PyObject *run_r2c(PyArrayObject *in_arr, const shape_t &axes,
                         bool forward, int inorm, PyObject *out_obj) {
    using C = std::complex<T>;
    auto in = make_cfmav<T>(in_arr);
    T fct = T(1);
    if (!norm_fct_shape<T>(inorm, in.shape(), axes, fct)) return nullptr;
    shape_t dims_out = in.shape();
    dims_out[axes.back()] = (dims_out[axes.back()] >> 1) + 1;
    PyArrayObject *res_arr = get_out_array<C>(out_obj, dims_out);
    if (!res_arr) return nullptr;
    auto res = make_vfmav<C>(res_arr);
    ducc0::r2c(in, res, axes, forward, fct, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_r2c(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    PyObject *axes_obj = Py_None;
    int forward = 1;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    static const char *kwlist[] = {"a", "axes", "forward", "inorm", "out", "nthreads", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|OpiOn:r2c",
            const_cast<char **>(kwlist), &a_obj, &axes_obj, &forward, &inorm, &out_obj, &nthreads))
        return nullptr;
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_DOUBLE) ret = run_r2c<double>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_FLOAT) ret = run_r2c<float>(arr, axes, forward != 0, inorm, out_obj);
    else if (dt == NPY_LONGDOUBLE) ret = run_r2c<ldbl_t>(arr, axes, forward != 0, inorm, out_obj);
    else {
        PyErr_SetString(PyExc_RuntimeError, "unsupported data type");
    }
    Py_DECREF(arr);
    return ret;
}

template <typename T>
static PyObject *run_c2r(PyArrayObject *in_arr, const shape_t &axes,
                         size_t lastsize, bool forward, int inorm, PyObject *out_obj) {
    using C = std::complex<T>;
    auto in = make_cfmav<C>(in_arr);
    size_t axis = axes.back();
    shape_t dims_out = in.shape();
    if (lastsize == 0) lastsize = 2 * in.shape(axis) - 1;
    if ((lastsize / 2) + 1 != in.shape(axis)) {
        PyErr_SetString(PyExc_ValueError, "bad lastsize");
        return nullptr;
    }
    dims_out[axis] = lastsize;
    T fct = T(1);
    if (!norm_fct_shape<T>(inorm, dims_out, axes, fct)) return nullptr;
    PyArrayObject *res_arr = get_out_array<T>(out_obj, dims_out);
    if (!res_arr) return nullptr;
    auto res = make_vfmav<T>(res_arr);
    ducc0::c2r(in, res, axes, forward, fct, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_c2r(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    PyObject *axes_obj = Py_None;
    Py_ssize_t lastsize = 0;
    int forward = 1;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    static const char *kwlist[] = {"a", "axes", "lastsize", "forward", "inorm", "out", "nthreads", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|OnpiOn:c2r",
            const_cast<char **>(kwlist), &a_obj, &axes_obj, &lastsize, &forward, &inorm, &out_obj, &nthreads))
        return nullptr;
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    if (lastsize < 0) {
        Py_DECREF(arr);
        PyErr_SetString(PyExc_ValueError, "bad lastsize");
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_CDOUBLE) ret = run_c2r<double>(arr, axes, static_cast<size_t>(lastsize), forward != 0, inorm, out_obj);
    else if (dt == NPY_CFLOAT) ret = run_c2r<float>(arr, axes, static_cast<size_t>(lastsize), forward != 0, inorm, out_obj);
    else if (dt == NPY_CLONGDOUBLE) ret = run_c2r<ldbl_t>(arr, axes, static_cast<size_t>(lastsize), forward != 0, inorm, out_obj);
    else {
        PyErr_SetString(PyExc_RuntimeError, "unsupported data type");
    }
    Py_DECREF(arr);
    return ret;
}

template <typename T>
static PyObject *run_r2r(PyArrayObject *in_arr, const shape_t &axes,
                         bool real2hermitian, bool forward, int inorm, PyObject *out_obj) {
    auto in = make_cfmav<T>(in_arr);
    T fct = T(1);
    if (!norm_fct_shape<T>(inorm, in.shape(), axes, fct)) return nullptr;
    PyArrayObject *res_arr = get_out_array<T>(out_obj, in.shape());
    if (!res_arr) return nullptr;
    auto res = make_vfmav<T>(res_arr);
    ducc0::r2r_fftpack(in, res, axes, real2hermitian, forward, fct, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_r2r_fftpack(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    PyObject *axes_obj = Py_None;
    int real2hermitian = 1;
    int forward = 1;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    static const char *kwlist[] = {"a", "axes", "real2hermitian", "forward", "inorm", "out", "nthreads", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "OOpp|iOn:r2r_fftpack",
            const_cast<char **>(kwlist), &a_obj, &axes_obj, &real2hermitian, &forward, &inorm, &out_obj, &nthreads))
        return nullptr;
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_DOUBLE) ret = run_r2r<double>(arr, axes, real2hermitian != 0, forward != 0, inorm, out_obj);
    else if (dt == NPY_FLOAT) ret = run_r2r<float>(arr, axes, real2hermitian != 0, forward != 0, inorm, out_obj);
    else if (dt == NPY_LONGDOUBLE) ret = run_r2r<ldbl_t>(arr, axes, real2hermitian != 0, forward != 0, inorm, out_obj);
    else {
        PyErr_SetString(PyExc_RuntimeError, "unsupported data type");
    }
    Py_DECREF(arr);
    return ret;
}

template <typename T>
static PyObject *run_dct(PyArrayObject *in_arr, const shape_t &axes,
                         int type, int inorm, PyObject *out_obj, bool ortho) {
    auto in = make_cfmav<T>(in_arr);
    T fct = T(1);
    bool ok = (type == 1)
        ? norm_fct_shape<T>(inorm, in.shape(), axes, fct, 2, -1)
        : norm_fct_shape<T>(inorm, in.shape(), axes, fct, 2, 0);
    if (!ok) return nullptr;
    PyArrayObject *res_arr = get_out_array<T>(out_obj, in.shape());
    if (!res_arr) return nullptr;
    auto res = make_vfmav<T>(res_arr);
    ducc0::dct(in, res, axes, type, fct, ortho, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_dct(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    int type = 2;
    PyObject *axes_obj = Py_None;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    PyObject *ortho_obj = Py_None;
    static const char *kwlist[] = {"a", "type", "axes", "inorm", "out", "nthreads", "ortho", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "Oi|OiOnO:dct",
            const_cast<char **>(kwlist), &a_obj, &type, &axes_obj, &inorm, &out_obj, &nthreads, &ortho_obj))
        return nullptr;
    if (type < 1 || type > 4) {
        PyErr_SetString(PyExc_ValueError, "invalid DCT type");
        return nullptr;
    }
    bool ortho = (ortho_obj == Py_None) ? (inorm == 1) : (PyObject_IsTrue(ortho_obj) == 1);
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_DOUBLE) ret = run_dct<double>(arr, axes, type, inorm, out_obj, ortho);
    else if (dt == NPY_FLOAT) ret = run_dct<float>(arr, axes, type, inorm, out_obj, ortho);
    else if (dt == NPY_LONGDOUBLE) ret = run_dct<ldbl_t>(arr, axes, type, inorm, out_obj, ortho);
    else {
        PyErr_SetString(PyExc_RuntimeError, "unsupported data type");
    }
    Py_DECREF(arr);
    return ret;
}

template <typename T>
static PyObject *run_dst(PyArrayObject *in_arr, const shape_t &axes,
                         int type, int inorm, PyObject *out_obj, bool ortho) {
    auto in = make_cfmav<T>(in_arr);
    T fct = T(1);
    bool ok = (type == 1)
        ? norm_fct_shape<T>(inorm, in.shape(), axes, fct, 2, 1)
        : norm_fct_shape<T>(inorm, in.shape(), axes, fct, 2, 0);
    if (!ok) return nullptr;
    PyArrayObject *res_arr = get_out_array<T>(out_obj, in.shape());
    if (!res_arr) return nullptr;
    auto res = make_vfmav<T>(res_arr);
    ducc0::dst(in, res, axes, type, fct, ortho, 1);
    return reinterpret_cast<PyObject *>(res_arr);
}

static PyObject *py_dst(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *a_obj = nullptr;
    int type = 2;
    PyObject *axes_obj = Py_None;
    int inorm = 0;
    PyObject *out_obj = Py_None;
    Py_ssize_t nthreads = 1;
    PyObject *ortho_obj = Py_None;
    static const char *kwlist[] = {"a", "type", "axes", "inorm", "out", "nthreads", "ortho", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "Oi|OiOnO:dst",
            const_cast<char **>(kwlist), &a_obj, &type, &axes_obj, &inorm, &out_obj, &nthreads, &ortho_obj))
        return nullptr;
    if (type < 1 || type > 4) {
        PyErr_SetString(PyExc_ValueError, "invalid DST type");
        return nullptr;
    }
    bool ortho = (ortho_obj == Py_None) ? (inorm == 1) : (PyObject_IsTrue(ortho_obj) == 1);
    PyArrayObject *arr = reinterpret_cast<PyArrayObject *>(PyArray_FROM_O(a_obj));
    if (!arr) return nullptr;
    shape_t axes;
    if (!parse_axes(axes_obj, PyArray_NDIM(arr), axes)) {
        Py_DECREF(arr);
        return nullptr;
    }
    int dt = PyArray_TYPE(arr);
    PyObject *ret = nullptr;
    if (dt == NPY_DOUBLE) ret = run_dst<double>(arr, axes, type, inorm, out_obj, ortho);
    else if (dt == NPY_FLOAT) ret = run_dst<float>(arr, axes, type, inorm, out_obj, ortho);
    else if (dt == NPY_LONGDOUBLE) ret = run_dst<ldbl_t>(arr, axes, type, inorm, out_obj, ortho);
    else {
        PyErr_SetString(PyExc_RuntimeError, "unsupported data type");
    }
    Py_DECREF(arr);
    return ret;
}

static PyObject *py_good_size(PyObject *, PyObject *args, PyObject *kwargs) {
    Py_ssize_t n_ = -1;
    int real = 0;
    static const char *kwlist[] = {"target", "real", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "n|p:good_size",
            const_cast<char **>(kwlist), &n_, &real))
        return nullptr;
    if (n_ < 0) {
        PyErr_SetString(PyExc_ValueError, "Target length must be positive");
        return nullptr;
    }
    if ((n_ - 1) > static_cast<Py_ssize_t>(std::numeric_limits<size_t>::max() / 11)) {
        PyErr_Format(PyExc_ValueError, "Target length is too large to perform an FFT: %zi", n_);
        return nullptr;
    }
    size_t n = static_cast<size_t>(n_);
    return PyLong_FromSize_t(real ? ducc0::good_size_real(n) : ducc0::good_size_complex(n));
}

static PyObject *py_prev_good_size(PyObject *, PyObject *args, PyObject *kwargs) {
    Py_ssize_t n_ = -1;
    int real = 0;
    static const char *kwlist[] = {"target", "real", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "n|p:prev_good_size",
            const_cast<char **>(kwlist), &n_, &real))
        return nullptr;
    if (n_ < 0) {
        PyErr_SetString(PyExc_ValueError, "Target length must be positive");
        return nullptr;
    }
    if ((n_ - 1) > static_cast<Py_ssize_t>(std::numeric_limits<size_t>::max() / 11)) {
        PyErr_Format(PyExc_ValueError, "Target length is too large to perform an FFT: %zi", n_);
        return nullptr;
    }
    size_t n = static_cast<size_t>(n_);
    return PyLong_FromSize_t(real ? prev_good_size_real(n) : prev_good_size_cmplx(n));
}

static PyMethodDef pyduccfft_methods[] = {
    {"c2c", reinterpret_cast<PyCFunction>(py_c2c), METH_VARARGS | METH_KEYWORDS, "Complex FFT via duccfft."},
    {"r2c", reinterpret_cast<PyCFunction>(py_r2c), METH_VARARGS | METH_KEYWORDS, "Real-to-complex FFT via duccfft."},
    {"c2r", reinterpret_cast<PyCFunction>(py_c2r), METH_VARARGS | METH_KEYWORDS, "Complex-to-real FFT via duccfft."},
    {"r2r_fftpack", reinterpret_cast<PyCFunction>(py_r2r_fftpack), METH_VARARGS | METH_KEYWORDS, "Real-to-real FFTPACK via duccfft."},
    {"dct", reinterpret_cast<PyCFunction>(py_dct), METH_VARARGS | METH_KEYWORDS, "Discrete cosine transform via duccfft."},
    {"dst", reinterpret_cast<PyCFunction>(py_dst), METH_VARARGS | METH_KEYWORDS, "Discrete sine transform via duccfft."},
    {"good_size", reinterpret_cast<PyCFunction>(py_good_size), METH_VARARGS | METH_KEYWORDS, "Smallest fast FFT size >= target."},
    {"prev_good_size", reinterpret_cast<PyCFunction>(py_prev_good_size), METH_VARARGS | METH_KEYWORDS, "Largest fast FFT size <= target."},
    {nullptr, nullptr, 0, nullptr}
};

static struct PyModuleDef pyduccfft_module = {
    PyModuleDef_HEAD_INIT,
    "pyduccfft",
    "Fast Fourier and trigonometric transforms (duccfft freestanding C-API bridge).",
    -1,
    pyduccfft_methods
};

} // namespace

PyMODINIT_FUNC PyInit_pyduccfft(void) {
    import_array();
    return PyModule_Create(&pyduccfft_module);
}
