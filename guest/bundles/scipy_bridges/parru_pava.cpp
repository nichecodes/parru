/* Direct CPython C-API bridge for SciPy 2.0's `scipy.optimize._pava_pybind`.
 *
 * Implements Busing (2022) O(n) Pool Adjacent Violators Algorithm (PAVA) matching
 * `scipy/optimize/_pava/pava_pybind.cpp` identically, without pybind11.
 */
#define PY_SSIZE_T_CLEAN
#define NPY_NO_DEPRECATED_API NPY_2_0_API_VERSION
#define PY_ARRAY_UNIQUE_SYMBOL PARRU_PAVA_ARRAY_API
#include <Python.h>
#include <numpy/arrayobject.h>

#include <cstdint>

namespace {

static PyObject *py_pava(PyObject *, PyObject *args) {
    PyObject *x_obj = nullptr, *w_obj = nullptr, *r_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OOO:pava", &x_obj, &w_obj, &r_obj))
        return nullptr;
    PyArrayObject *xa = reinterpret_cast<PyArrayObject *>(
        PyArray_FROM_OTF(x_obj, NPY_DOUBLE, NPY_ARRAY_C_CONTIGUOUS | NPY_ARRAY_ALIGNED));
    if (!xa) return nullptr;
    PyArrayObject *wa = reinterpret_cast<PyArrayObject *>(
        PyArray_FROM_OTF(w_obj, NPY_DOUBLE, NPY_ARRAY_C_CONTIGUOUS | NPY_ARRAY_ALIGNED));
    if (!wa) { Py_DECREF(xa); return nullptr; }
    PyArrayObject *ra = reinterpret_cast<PyArrayObject *>(
        PyArray_FROM_OTF(r_obj, NPY_INTP, NPY_ARRAY_C_CONTIGUOUS | NPY_ARRAY_ALIGNED));
    if (!ra) { Py_DECREF(xa); Py_DECREF(wa); return nullptr; }

    double *x = static_cast<double *>(PyArray_DATA(xa));
    double *w = static_cast<double *>(PyArray_DATA(wa));
    npy_intp *r = static_cast<npy_intp *>(PyArray_DATA(ra));
    npy_intp n = PyArray_DIM(xa, 0);

    r[0] = 0;
    r[1] = 1;
    npy_intp b = 0;
    double xb_prev = x[b];
    double wb_prev = w[b];
    for (npy_intp i = 1; i < n; ++i) {
        b++;
        double xb = x[i];
        double wb = w[i];
        double sb = 0.0;
        if (xb_prev >= xb) {
            b--;
            sb = wb_prev * xb_prev + wb * xb;
            wb += wb_prev;
            xb = sb / wb;
            while (i < n - 1 && xb >= x[i + 1]) {
                i++;
                sb += w[i] * x[i];
                wb += w[i];
                xb = sb / wb;
            }
            while (b > 0 && x[b - 1] >= xb) {
                b--;
                sb += w[b] * x[b];
                wb += w[b];
                xb = sb / wb;
            }
        }
        x[b] = xb_prev = xb;
        w[b] = wb_prev = wb;
        r[b + 1] = i + 1;
    }

    npy_intp f = n - 1;
    for (npy_intp k = b; k >= 0; --k) {
        npy_intp t = r[k];
        double xk = x[k];
        for (npy_intp i = f; i >= t; --i) {
            x[i] = xk;
        }
        f = t - 1;
    }

    PyObject *ret = Py_BuildValue("(OOOn)", xa, wa, ra, static_cast<Py_ssize_t>(b + 1));
    Py_DECREF(xa);
    Py_DECREF(wa);
    Py_DECREF(ra);
    return ret;
}

static PyMethodDef pava_methods[] = {
    {"pava", py_pava, METH_VARARGS, "Pool adjacent violators algorithm (PAVA) for isotonic regression."},
    {nullptr, nullptr, 0, nullptr}
};

static struct PyModuleDef pava_module = {
    PyModuleDef_HEAD_INIT,
    "_pava_pybind",
    "Isotonic regression PAVA (freestanding C-API bridge).",
    -1,
    pava_methods
};

} // namespace

PyMODINIT_FUNC PyInit__pava_pybind(void) {
    import_array();
    return PyModule_Create(&pava_module);
}
