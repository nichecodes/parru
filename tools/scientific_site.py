"""Shared guest Python adaptations for sealed and dynamic scientific packages."""

from build_cpython_w64 import guest_python_source


def scientific_python_source(arc: str, data: bytes) -> bytes:
    data = guest_python_source(data)
    if arc == "scipy/_lib/_util.py":
        # SciPy 2.0rc1 inspects Rotation.random while Rotation is still being
        # defined. Use its own PEP 649 signature helper for that decorator.
        old = b"wrapped_signature = inspect.signature(fun)"
        new = b"wrapped_signature = wrapped_inspect_signature(fun)"
        if data.count(old) != 1 or b"def wrapped_inspect_signature(" not in data:
            raise ValueError("unexpected SciPy RNG signature implementation")
        return data.replace(old, new, 1)
    if arc == "scipy/_lib/_ccallback.py":
        txt = data.decode("utf-8")
        txt = txt.replace(
            "import ctypes\n\nPyCFuncPtr = ctypes.CFUNCTYPE(ctypes.c_void_p).__bases__[0]",
            "try:\n"
            "    import ctypes\n"
            "    PyCFuncPtr = ctypes.CFUNCTYPE(ctypes.c_void_p).__bases__[0]\n"
            "    _CVoidP = ctypes.c_void_p\n"
            "except ImportError:\n"
            "    ctypes = None\n"
            "    class PyCFuncPtr:\n"
            "        pass\n"
            "    class _CVoidP:\n"
            "        pass",
            1,
        )
        txt = txt.replace(
            "isinstance(user_data, ctypes.c_void_p)", "isinstance(user_data, _CVoidP)"
        )
        data = txt.encode("utf-8")
    elif arc == "scipy/io/arff/_arffread.py":
        txt = data.decode("utf-8")
        txt = txt.replace(
            "import ctypes\n",
            "try:\n    import ctypes\nexcept ImportError:\n    ctypes = None\n",
            1,
        )
        txt = txt.replace(
            "csv.field_size_limit(int(ctypes.c_ulong(-1).value // 2))",
            "csv.field_size_limit("
            "int(ctypes.c_ulong(-1).value // 2) if ctypes is not None else 2147483647)",
        )
        data = txt.encode("utf-8")
    elif arc == "scipy/stats/_continuous_distns.py":
        txt = data.decode("utf-8")
        txt = txt.replace(
            "import ctypes\n",
            "try:\n    import ctypes\nexcept ImportError:\n    ctypes = None\n",
            1,
        )
        data = txt.encode("utf-8")
    elif arc == "scipy/io/_netcdf.py":
        txt = data.decode("utf-8")
        txt = txt.replace(
            "import mmap as mm\n",
            "try:\n    import mmap as mm\nexcept ImportError:\n    mm = None\n",
            1,
        )
        txt = txt.replace(
            "if mmap is None:\n                mmap = True",
            "if mmap is None:\n                mmap = mm is not None",
        )
        txt = txt.replace(
            "if self.use_mmap:",
            "if self.use_mmap and mm is not None:",
        )
        data = txt.encode("utf-8")
    return data
