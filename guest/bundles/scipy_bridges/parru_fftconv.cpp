/* Direct CPython C-API bridge for SciPy 2.0's `scipy.signal._fftconv`.
 *
 * Wraps the real upstream `scipy/signal/_fftconv.h` (duccfft backend) directly
 * without pybind11, C++ exceptions, or RTTI.
 */
#define PY_SSIZE_T_CLEAN
#define NPY_NO_DEPRECATED_API NPY_2_0_API_VERSION
#define PY_ARRAY_UNIQUE_SYMBOL PARRU_FFTCONV_ARRAY_API
#include <Python.h>
#include <numpy/arrayobject.h>

#include "_fftconv.h"

#include <algorithm>
#include <complex>
#include <cstring>
#include <vector>

namespace {

static bool parse_mode(const char *m, fftconv::ConvMode &out) {
    if (std::strcmp(m, "full") == 0) { out = fftconv::ConvMode::Full; return true; }
    if (std::strcmp(m, "same") == 0) { out = fftconv::ConvMode::Same; return true; }
    if (std::strcmp(m, "valid") == 0) { out = fftconv::ConvMode::Valid; return true; }
    PyErr_SetString(PyExc_ValueError, "acceptable mode flags are 'valid', 'same', or 'full'");
    return false;
}

static long parse_single_axis(PyObject *axes, Py_ssize_t ndim) {
    if (!axes || axes == Py_None) return (ndim == 1) ? 0 : -1;
    auto norm = [ndim](long a) -> long {
        if (a < 0) a += static_cast<long>(ndim);
        return (a >= 0 && a < static_cast<long>(ndim)) ? a : -1;
    };
    if (PyLong_Check(axes)) return norm(PyLong_AsLong(axes));
    PyObject *seq = PySequence_Fast(axes, nullptr);
    if (!seq) {
        PyErr_Clear();
        return -1;
    }
    if (PySequence_Fast_GET_SIZE(seq) != 1) {
        Py_DECREF(seq);
        return -1;
    }
    PyObject *item = PySequence_Fast_GET_ITEM(seq, 0);
    long a = PyLong_AsLong(item);
    Py_DECREF(seq);
    if (a == -1 && PyErr_Occurred()) {
        PyErr_Clear();
        return -1;
    }
    return norm(a);
}

template <typename T>
static PyObject *run_nd(PyArrayObject *a_in, PyArrayObject *b_in, int typenum,
                        long axis, fftconv::ConvMode mode) {
    PyArrayObject *a = reinterpret_cast<PyArrayObject *>(
        PyArray_FROMANY(reinterpret_cast<PyObject *>(a_in), typenum, 0, 0,
                        NPY_ARRAY_C_CONTIGUOUS | NPY_ARRAY_ALIGNED));
    if (!a) return nullptr;
    PyArrayObject *b = reinterpret_cast<PyArrayObject *>(
        PyArray_FROMANY(reinterpret_cast<PyObject *>(b_in), typenum, 0, 0,
                        NPY_ARRAY_C_CONTIGUOUS | NPY_ARRAY_ALIGNED));
    if (!b) { Py_DECREF(a); return nullptr; }
    int ndim = PyArray_NDIM(a);
    size_t outer = 1, inner = 1;
    for (int d = 0; d < axis; ++d) outer *= static_cast<size_t>(PyArray_DIM(a, d));
    for (int d = axis + 1; d < ndim; ++d) inner *= static_cast<size_t>(PyArray_DIM(a, d));
    size_t n = static_cast<size_t>(PyArray_DIM(a, static_cast<int>(axis)));
    size_t m = static_cast<size_t>(PyArray_DIM(b, static_cast<int>(axis)));
    size_t out_n = (mode == fftconv::ConvMode::Full) ? (n + m - 1)
                 : (mode == fftconv::ConvMode::Same) ? n
                 : (std::max(n, m) - std::min(n, m) + 1);
    std::vector<npy_intp> oshape(static_cast<size_t>(ndim));
    for (int d = 0; d < ndim; ++d) oshape[static_cast<size_t>(d)] = PyArray_DIM(a, d);
    oshape[static_cast<size_t>(axis)] = static_cast<npy_intp>(out_n);
    PyArrayObject *out = reinterpret_cast<PyArrayObject *>(
        PyArray_SimpleNew(ndim, oshape.data(), typenum));
    if (!out) { Py_DECREF(a); Py_DECREF(b); return nullptr; }
    bool ok = fftconv::oaconvolve_axis<T>(
        static_cast<const T *>(PyArray_DATA(a)), outer, n, inner,
        static_cast<const T *>(PyArray_DATA(b)), m,
        static_cast<T *>(PyArray_DATA(out)), mode, 1);
    Py_DECREF(a);
    Py_DECREF(b);
    if (!ok) {
        Py_DECREF(out);
        Py_RETURN_NONE;
    }
    return reinterpret_cast<PyObject *>(out);
}

static PyObject *py_oaconvolve(PyObject *, PyObject *args, PyObject *kwargs) {
    PyObject *in1 = nullptr, *in2 = nullptr, *axes = Py_None;
    const char *mode_str = nullptr;
    static const char *kwlist[] = {"in1", "in2", "mode", "axes", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "OOsO:oaconvolve",
            const_cast<char **>(kwlist), &in1, &in2, &mode_str, &axes))
        return nullptr;
    PyArrayObject *a = reinterpret_cast<PyArrayObject *>(PyArray_FromAny(in1, nullptr, 0, 0, 0, nullptr));
    if (!a) { PyErr_Clear(); Py_RETURN_NONE; }
    PyArrayObject *b = reinterpret_cast<PyArrayObject *>(PyArray_FromAny(in2, nullptr, 0, 0, 0, nullptr));
    if (!b) { Py_DECREF(a); PyErr_Clear(); Py_RETURN_NONE; }
    if (PyArray_NDIM(a) != PyArray_NDIM(b)) { Py_DECREF(a); Py_DECREF(b); Py_RETURN_NONE; }
    long axis = parse_single_axis(axes, PyArray_NDIM(a));
    if (axis < 0) { Py_DECREF(a); Py_DECREF(b); Py_RETURN_NONE; }
    for (int d = 0; d < PyArray_NDIM(a); ++d) {
        if (d != axis && PyArray_DIM(a, d) != PyArray_DIM(b, d)) {
            Py_DECREF(a); Py_DECREF(b); Py_RETURN_NONE;
        }
    }
    fftconv::ConvMode mode = fftconv::ConvMode::Full;
    if (!parse_mode(mode_str, mode)) { Py_DECREF(a); Py_DECREF(b); return nullptr; }
    if (fftconv::calc_oa_lens(
            static_cast<size_t>(PyArray_DIM(a, static_cast<int>(axis))),
            static_cast<size_t>(PyArray_DIM(b, static_cast<int>(axis)))).fallback) {
        Py_DECREF(a); Py_DECREF(b); Py_RETURN_NONE;
    }
    int ta = PyArray_TYPE(a), tb = PyArray_TYPE(b);
    PyObject *ret = nullptr;
    if (ta == NPY_DOUBLE && tb == NPY_DOUBLE) ret = run_nd<double>(a, b, NPY_DOUBLE, axis, mode);
    else if (ta == NPY_FLOAT && tb == NPY_FLOAT) ret = run_nd<float>(a, b, NPY_FLOAT, axis, mode);
    else if (ta == NPY_CDOUBLE && tb == NPY_CDOUBLE) ret = run_nd<std::complex<double>>(a, b, NPY_CDOUBLE, axis, mode);
    else if (ta == NPY_CFLOAT && tb == NPY_CFLOAT) ret = run_nd<std::complex<float>>(a, b, NPY_CFLOAT, axis, mode);
    else { Py_INCREF(Py_None); ret = Py_None; }
    Py_DECREF(a);
    Py_DECREF(b);
    return ret;
}

static PyObject *py_calc_oa_lens(PyObject *, PyObject *args, PyObject *kwargs) {
    unsigned long long s1 = 0, s2 = 0;
    static const char *kwlist[] = {"s1", "s2", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "KK:_calc_oa_lens",
            const_cast<char **>(kwlist), &s1, &s2))
        return nullptr;
    fftconv::OaLens r = fftconv::calc_oa_lens(static_cast<size_t>(s1), static_cast<size_t>(s2));
    PyObject *overlap = r.fallback ? Py_NewRef(Py_None) : PyLong_FromSize_t(r.overlap);
    PyObject *tup = Py_BuildValue("(NOkk)",
        PyLong_FromSize_t(r.block_size),
        overlap,
        static_cast<unsigned long>(r.in1_step),
        static_cast<unsigned long>(r.in2_step));
    Py_DECREF(overlap);
    return tup;
}

static PyObject *py_lambertw_wm1(PyObject *, PyObject *args, PyObject *kwargs) {
    double x = 0.0;
    static const char *kwlist[] = {"x", nullptr};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "d:_lambertw_wm1",
            const_cast<char **>(kwlist), &x))
        return nullptr;
    return PyFloat_FromDouble(fftconv::lambertw_wm1(x));
}

static PyMethodDef fftconv_methods[] = {
    {"oaconvolve", reinterpret_cast<PyCFunction>(py_oaconvolve), METH_VARARGS | METH_KEYWORDS, "Overlap-add convolution."},
    {"_lambertw_wm1", reinterpret_cast<PyCFunction>(py_lambertw_wm1), METH_VARARGS | METH_KEYWORDS, "Lambert W_{-1} helper."},
    {"_calc_oa_lens", reinterpret_cast<PyCFunction>(py_calc_oa_lens), METH_VARARGS | METH_KEYWORDS, "Overlap-add block sizes."},
    {nullptr, nullptr, 0, nullptr}
};

static struct PyModuleDef fftconv_module = {
    PyModuleDef_HEAD_INIT,
    "_fftconv",
    "C++ overlap-add convolution (duccfft freestanding C-API bridge).",
    -1,
    fftconv_methods
};

} // namespace

PyMODINIT_FUNC PyInit__fftconv(void) {
    import_array();
    return PyModule_Create(&fftconv_module);
}
