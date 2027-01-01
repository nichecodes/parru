#!/usr/bin/env python3
"""Link, wrap, and package Parru's freestanding wasm64 scientific
CPython 3.15.3 guest (NumPy 2.6.0rc1 + SciPy 2.0.0rc1) using Clang >= 24.0.0git.

Supports `--stage1-numpy-only` for the Stage-1 NumPy live Wasmtime gate before
building SciPy, and full dual-gate (`scalar` + `simd128`) composition once SciPy
is built. Leaves the lean `parru-cpython-guest.wasm` untouched.
"""

import argparse
import hashlib
import io
import json
import subprocess
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from build_cpython_w64 import (
    CPYTHON_LINK_EXPORTS,
    _find_tool,
    _publish_bytes,
    guest_python_bytecode,
    wrap_cpython_component,
)
from clang_toolchain import find_clang, find_llvm_tool
from cpython_cm64_shell import SIMD128_COMP_FEATURES as SIMD_COMP_FEATURES
from cpython_cm64_shell import STRICT_COMP_FEATURES as SCALAR_COMP_FEATURES
from cpython_objects import verified_objects
from scientific_site import scientific_python_source

REPO_ROOT = Path(__file__).resolve().parent.parent
CPY_ROOT = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
CPY_BUILD = REPO_ROOT / "target" / "phase-h" / "cpython-build"
CPY_OBJ_DIR = CPY_BUILD / "obj"
CPY_GEN_DIR = CPY_BUILD / "gen"
FREESTANDING_DIR = REPO_ROOT / "guest" / "cpython" / "freestanding"
SYSROOT_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
SYSROOT_CXX_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_cxx.a"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
PHASE_J_LIB = REPO_ROOT / "target" / "phase-j" / "lib"
NUMPY_SRC = REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1"
SCIPY_SRC = REPO_ROOT / "target" / "phase-j" / "src" / "scipy-2.0.0rc1"
GUEST_DIR = REPO_ROOT / "target" / "wasm64-guest"
WORK_DIR = REPO_ROOT / "target" / "phase-j" / "sci-guest-build"
PROVENANCE_OUT = REPO_ROOT / "guest" / "cpython" / "provenance" / "scientific-python-bindings.json"

SITE_CUSTOMIZE_PY = """\
# Parru scientific wasm64 sitecustomize: registers dotted built-in extensions.
import importlib.machinery as _im
import sys as _sys

try:
    import _parru_l4 as _l4
except ImportError:
    _l4 = None

if _l4 is not None and hasattr(_l4, "sci_ext_names"):
    _sci_names = frozenset(_l4.sci_ext_names())

    class _ParruSciExtLoader:
        def create_module(self, spec):
            return _l4.sci_ext_create(spec)

        def exec_module(self, module):
            _l4.sci_ext_exec(module)

    class _ParruSciExtFinder:
        _loader = _ParruSciExtLoader()

        def find_spec(self, fullname, path, target=None):
            if fullname in _sci_names:
                return _im.ModuleSpec(fullname, self._loader, origin="parru-sci-builtin")
            return None

    if not any(type(f).__name__ == "_ParruSciExtFinder" for f in _sys.meta_path):
        _sys.meta_path.insert(0, _ParruSciExtFinder())
"""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _compile_sci_glue(clang: str, inittab_c: Path, obj_dir: Path) -> list[Path]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    cflags = [
        "--target=wasm64-unknown-unknown",
        f"-ffile-prefix-map={REPO_ROOT}=.",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_GEN_DIR),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CPY_ROOT / "Include" / "internal" / "mimalloc"),
        "-I",
        str(CPY_ROOT / "Objects"),
        "-I",
        str(CPY_ROOT / "Python"),
        "-I",
        str(CPY_ROOT / "Parser"),
        "-I",
        str(CPY_ROOT / "Modules"),
        "-I",
        str(CPY_ROOT / "Modules" / "_io"),
        "-I",
        str(CPY_ROOT / "Modules" / "_sqlite"),
        "-I",
        str(CPY_ROOT / "Modules" / "_zstd"),
        "-I",
        str(CPY_ROOT / "Modules" / "cjkcodecs"),
        "-I",
        str(CPY_ROOT / "Modules" / "_hacl"),
        "-I",
        str(CPY_ROOT / "Modules" / "_hacl" / "include"),
        "-I",
        str(CPY_ROOT / "Modules" / "expat"),
        "-I",
        str(CODECS_INC),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib"),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib" / "common"),
        "-I",
        str(REPO_ROOT / "target" / "phase-h" / "codecs-src" / "zstd-1.5.7" / "lib" / "dictBuilder"),
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-DPARRU_SCIENTIFIC_GUEST=1",
        "-DPy_BUILD_CORE=1",
        "-DPy_BUILD_CORE_BUILTIN=1",
        '-DABIFLAGS=""',
        '-DPLATFORM="parru-wasm64"',
        '-D_PYTHONFRAMEWORK=""',
        '-DPREFIX="/lib"',
        '-DEXEC_PREFIX="/lib"',
        '-DVERSION="3.15"',
        '-DVPATH=""',
        '-DPYTHONPATH="/lib/python315.zip:/work"',
        "-DSQLITE_OMIT_LOAD_EXTENSION=1",
        "-DZSTD_DISABLE_ASM=1",
        "-UZSTD_MULTITHREAD",
        "-DXXH_NO_INLINE_HINTS=1",
        "-DXXH_VECTOR=XXH_SCALAR",
        "-DLZMA_API_STATIC=1",
        "-DHAVE_EXPAT_CONFIG_H=1",
        "-DXML_STATIC=1",
        "-Wno-everything",
    ]
    out_objs: list[Path] = []
    for src in (
        FREESTANDING_DIR / "parru_l4_pymodule.c",
        FREESTANDING_DIR / "parru_cpython_entry.c",
        inittab_c,
    ):
        obj = obj_dir / f"{src.stem}.o"
        subprocess.run([clang, *cflags, "-c", str(src), "-o", str(obj)], check=True)
        out_objs.append(obj)
    return out_objs


def _gather_cpython_objs() -> list[Path]:
    skip = {"parru_l4_pymodule", "parru_cpython_entry", "object", "getpath_noop"}
    objs: list[Path] = []
    for p in verified_objects(CPY_OBJ_DIR):
        # filenames are `<hash>_<stem>.o`
        parts = p.stem.split("_", 1)
        stem = parts[1] if len(parts) == 2 else p.stem
        if stem in skip:
            continue
        objs.append(p)
    return objs


def _build_guest(
    clang: str,
    lld: str,
    wasm_tools: str,
    inittab_c: Path,
    *,
    simd128: bool,
    stage1_numpy_only: bool,
) -> dict[str, object]:
    tag = "simd128" if simd128 else "scalar"
    glue_objs = _compile_sci_glue(clang, inittab_c, WORK_DIR / f"glue-{tag}")
    cpy_objs = _gather_cpython_objs()

    libs = [
        PHASE_J_LIB / f"libparru_numpy_{tag}.a",
    ]
    if not stage1_numpy_only:
        scipy_a = PHASE_J_LIB / f"libparru_scipy_{tag}.a"
        if not scipy_a.is_file():
            raise FileNotFoundError(
                f"Missing {scipy_a} (run build_scipy_w64.py or pass --stage1-numpy-only)"
            )
        libs.insert(0, scipy_a)
    libs.extend(
        [
            PHASE_J_LIB / f"libparru_lapack_{tag}.a",
            PHASE_J_LIB / f"libparru_blas_{tag}.a",
            SYSROOT_CXX_LIB,
            CODECS_LIB / "libsqlite3.a",
            CODECS_LIB / "libz.a",
            CODECS_LIB / "libbz2.a",
            CODECS_LIB / "liblzma.a",
            CODECS_LIB / "libzstd.a",
            CODECS_LIB / "libexpat.a",
            CODECS_LIB / "libssl.a",
            CODECS_LIB / "libcrypto.a",
            CODECS_LIB / "libffi_w64.a",
            SYSROOT_LIB,
        ]
    )

    core_wasm = GUEST_DIR / "intermediate" / f"cpython315_sci_{tag}_core.wasm"
    core_wasm.parent.mkdir(parents=True, exist_ok=True)
    core_wasm.unlink(missing_ok=True)
    link_cmd = [
        lld,
        "-mwasm64",
        "--no-entry",
        "--export-memory",
        "--gc-sections",
        "--stack-first",
        "-z",
        "stack-size=8388608",
        "--initial-memory=33554432",
        *CPYTHON_LINK_EXPORTS,
        "-o",
        str(core_wasm),
        *[str(o) for o in glue_objs],
        *[str(o) for o in cpy_objs],
        *[str(lib) for lib in libs],
    ]
    subprocess.run(link_cmd, check=True)

    core_feat = SIMD_COMP_FEATURES if simd128 else SCALAR_COMP_FEATURES
    subprocess.run([wasm_tools, "validate", f"--features={core_feat}", str(core_wasm)], check=True)

    out_name = (
        "parru-cpython-scientific-simd128-guest.wasm"
        if simd128
        else "parru-cpython-scientific-guest.wasm"
    )
    composed = GUEST_DIR / out_name
    GUEST_DIR.mkdir(parents=True, exist_ok=True)
    component_meta = wrap_cpython_component(
        core_wasm,
        composed,
        dynamic=False,
        allow_simd128=simd128,
        wasm_tools=wasm_tools,
        guest_kind="cpython-scientific-component",
    )

    # Strict verification gate for scalar; for simd128 verify with wasm-tools component validate
    if not simd128:
        ver_out = subprocess.check_output(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "tools" / "verify_component.py"),
                "component",
                str(composed),
                "--world",
                "kernel-world",
                "--wasm-tools",
                wasm_tools,
                "--json",
            ],
            text=True,
        )
        ver = json.loads(ver_out)
        ver["component"] = str(composed.relative_to(REPO_ROOT))
    else:
        subprocess.run(
            [wasm_tools, "validate", f"--features={SIMD_COMP_FEATURES}", str(composed)], check=True
        )
        ver = {"status": "PASS", "isa_extensions": ["simd128"]}

    print(
        f"BUILT {composed.relative_to(REPO_ROOT)} "
        f"({composed.stat().st_size} B, core={core_wasm.stat().st_size} B)"
    )
    return {
        "path": str(composed.relative_to(REPO_ROOT)),
        "size_bytes": composed.stat().st_size,
        "core_bytes": core_wasm.stat().st_size,
        "sha256": _sha256(composed),
        "embedded_core_sha256": component_meta["embedded_core_sha256"],
        "simd128": simd128,
        "verification": ver,
    }


def _package_site_zip(*, stage1_numpy_only: bool) -> dict[str, object]:
    out_zip = GUEST_DIR / "parru-scientific-site.zip"
    sources = [NUMPY_SRC / "numpy"]
    if not stage1_numpy_only:
        sources.append(SCIPY_SRC / "scipy")
    for source in sources:
        if not (source / "__init__.py").is_file():
            raise FileNotFoundError(f"missing Python guest sources in {source}")
    GUEST_DIR.mkdir(parents=True, exist_ok=True)
    # Use deterministic timestamp for reproducible zips
    date_time = (2026, 1, 1, 0, 0, 0)
    skip_dirs = {
        "__pycache__",
        "tests",
        "benchmarks",
        "examples",
        "_examples",
        "doc",
        "docs",
        "src",
        "include",
        "vendored-meson",
        "meson_cpu",
    }
    skip_rel_dirs = {("_core", "lib"), ("random", "lib")}
    skip_arcnames = {
        "numpy/version.py",
        "numpy/__config__.py",
        "scipy/version.py",
        "scipy/__config__.py",
        "scipy/io/_fast_matrix_market/__init__.py",
        "scipy/optimize/_biteopt_py.py",
        "scipy/optimize/_milp.py",
        "scipy/optimize/_linprog_highs.py",
    }
    py_count = 0
    data_count = 0

    def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        zi = zipfile.ZipInfo(arcname, date_time=date_time)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        zf.writestr(zi, data)

    def add_py_and_pyc(zf: zipfile.ZipFile, arc: str, data: bytes) -> None:
        data = scientific_python_source(arc, data)
        add_bytes(zf, arc, data)
        pyc = guest_python_bytecode(data, f"/lib/site-packages/{out_zip.name}/{arc}")
        add_bytes(zf, arc + "c", pyc)

    def add_tree(zf: zipfile.ZipFile, src_dir: Path, dst_prefix: str) -> None:
        nonlocal py_count, data_count
        if not src_dir.is_dir():
            return
        for p in sorted(src_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(src_dir)
            if any(part in skip_dirs for part in rel.parts):
                continue
            if len(rel.parts) >= 2 and (rel.parts[0], rel.parts[1]) in skip_rel_dirs:
                continue
            if p.suffix in (
                ".c",
                ".cpp",
                ".cc",
                ".h",
                ".hpp",
                ".pyx",
                ".pxd",
                ".pyi",
                ".src",
                ".in",
                ".build",
                ".so",
                ".a",
                ".o",
                ".f",
                ".f90",
            ):
                continue
            arc = f"{dst_prefix}/{rel.as_posix()}"
            if arc in skip_arcnames:
                continue
            data = p.read_bytes()
            if p.suffix == ".py":
                add_py_and_pyc(zf, arc, data)
                py_count += 1
            else:
                add_bytes(zf, arc, data)
                data_count += 1

    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        add_bytes(zf, "sitecustomize.py", SITE_CUSTOMIZE_PY.encode("utf-8"))
        # Write numpy/__config__.py stub if not present
        add_tree(zf, NUMPY_SRC / "numpy", "numpy")
        # Ensure numpy/__config__.py exists with canonical Parru metadata
        np_cfg = (
            '"""Generated by Parru for freestanding wasm64'
            ' (OpenBLAS 0.3.34 + semicolon-lapack)."""\n'
            'def show(mode="dicts"):\n'
            "    d = {\n"
            '        "Compilers": {\n'
            '            "c": {"name": "clang", "version": ">=24.0.0git"},\n'
            '            "c++": {"name": "clang++", "version": ">=24.0.0git"},\n'
            "        },\n"
            '        "Machine Information": {\n'
            '            "host": {"cpu": "wasm64", "family": "wasm64",'
            ' "system": "parru-wasm64"},\n'
            "        },\n"
            '        "Build Dependencies": {\n'
            '            "blas": {"name": "openblas-0.3.34", "found": True},\n'
            '            "lapack": {"name": "semicolon-lapack", "found": True},\n'
            "        },\n"
            "    }\n"
            '    if mode == "dicts":\n'
            "        return d\n"
            "    return str(d)\n"
            'def show_config(mode="stdout"):\n'
            '    return show("dicts") if mode == "dicts" else print(show("stdout"))\n'
        )
        add_bytes(zf, "numpy/__config__.py", np_cfg.encode("utf-8"))
        np_ver = (
            'version = "2.6.0rc1"\n'
            '__version__ = "2.6.0rc1"\n'
            'full_version = "2.6.0rc1"\n'
            'git_revision = "590ea44bf1bbcf761cdb8e66865a7e118d87cbde"\n'
            "release = True\n"
            'short_version = "2.6.0rc1"\n'
        )
        add_bytes(zf, "numpy/version.py", np_ver.encode("utf-8"))

        if not stage1_numpy_only:
            add_tree(zf, SCIPY_SRC / "scipy", "scipy")
            for sub_pkg, src_dir in (
                (
                    "packaging_version",
                    SCIPY_SRC / "scipy" / "_external" / "packaging_version" / "src",
                ),
                (
                    "array_api_compat",
                    SCIPY_SRC / "subprojects" / "array_api_compat" / "src" / "array_api_compat",
                ),
                (
                    "array_api_extra",
                    SCIPY_SRC / "subprojects" / "array_api_extra" / "src" / "array_api_extra",
                ),
                ("cobyqa", SCIPY_SRC / "subprojects" / "cobyqa" / "cobyqa"),
                ("pyprima", SCIPY_SRC / "subprojects" / "pyprima" / "pyprima"),
            ):
                if src_dir.is_dir():
                    add_tree(zf, src_dir, f"scipy/_external/{sub_pkg}")
            add_py_and_pyc(zf, "scipy/_external/packaging_version/__init__.py", b"")
            sp_ver = (
                'short_version = "2.0.0"\n'
                'version = "2.0.0rc1"\n'
                'full_version = "2.0.0rc1"\n'
                'git_revision = "parru-wasm64"\n'
                'commit_count = "0"\n'
                "release = False\n"
            )
            add_bytes(zf, "scipy/version.py", sp_ver.encode("utf-8"))
            sp_cfg = (
                '"""Generated by Parru for freestanding wasm64'
                ' (OpenBLAS 0.3.34 + semicolon-lapack)."""\n'
                "CONFIG = {\n"
                '    "Compilers": {\n'
                '        "c": {"name": "clang", "version": ">=24.0.0git"},\n'
                '        "c++": {"name": "clang++", "version": ">=24.0.0git"},\n'
                "    },\n"
                '    "Machine Information": {\n'
                '        "host": {"cpu": "wasm64", "family": "wasm64",'
                ' "system": "parru-wasm64"},\n'
                '        "build": {"cpu": "x86_64", "family": "x86_64", "system": "linux"},\n'
                "    },\n"
                '    "Build Dependencies": {\n'
                '        "blas": {\n'
                '            "name": "openblas-0.3.34",\n'
                '            "found": True,\n'
                '            "version": "0.3.34",\n'
                '            "detection method": "parru-static",\n'
                '            "cython blas ilp64": False,\n'
                '            "has ilp64": False,\n'
                "        },\n"
                '        "lapack": {\n'
                '            "name": "semicolon-lapack",\n'
                '            "found": True,\n'
                '            "version": "c11-static",\n'
                '            "detection method": "parru-static",\n'
                '            "has ilp64": False,\n'
                "        },\n"
                "    },\n"
                "}\n"
                'def show(mode="stdout"):\n'
                '    if mode == "dicts":\n'
                "        return CONFIG\n"
                "    print(CONFIG)\n"
                'def show_config(mode="stdout"):\n'
                "    return show(mode)\n"
            )
            add_bytes(zf, "scipy/__config__.py", sp_cfg.encode("utf-8"))
            # Pure-Python guarded shims for the 5 excluded pybind11 extensions:
            fmm_shim = (
                '"""Pure-Python Matrix Market shim via scipy.io._mmio'
                ' (no pybind11 _fmm_core)."""\n'
                "from scipy.io._mmio import mminfo, mmread, mmwrite\n"
                '__all__ = ["mminfo", "mmread", "mmwrite"]\n'
            )
            add_py_and_pyc(zf, "scipy/io/_fast_matrix_market/__init__.py", fmm_shim.encode("utf-8"))
            biteopt_shim = (
                '"""Guard shim: pybind11 _biteopt is excluded in freestanding Parru wasm64."""\n'
                '__all__ = ["biteopt"]\n'
                "def biteopt(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.biteopt (_biteopt pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_biteopt_py.py", biteopt_shim.encode("utf-8"))
            milp_shim = (
                '"""Guard shim: pybind11/multithreaded HiGHS is excluded'
                ' in freestanding Parru wasm64."""\n'
                '__all__ = ["milp"]\n'
                "def milp(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.milp (_highspy pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_milp.py", milp_shim.encode("utf-8"))
            highs_shim = (
                '"""Guard shim: pybind11/multithreaded HiGHS is excluded'
                ' in freestanding Parru wasm64."""\n'
                "def _linprog_highs(*args, **kwargs):\n"
                '    raise NotImplementedError("scipy.optimize.linprog HiGHS (_highspy pybind11) '
                'is excluded in freestanding Parru wasm64")\n'
            )
            add_py_and_pyc(zf, "scipy/optimize/_linprog_highs.py", highs_shim.encode("utf-8"))
            dist_pb_shim = (
                '"""Pure-Python/NumPy dispatch shim for excluded pybind11 _distance_pybind."""\n'
                "import numpy as np\n"
                "_METRICS = (\n"
                '    "braycurtis", "canberra", "chebyshev", "cityblock", "dice",\n'
                '    "euclidean", "hamming", "jaccard", "minkowski", "rogerstanimoto",\n'
                '    "russellrao", "sokalsneath", "sqeuclidean", "yule",\n'
                ")\n"
                "def _make_cdist(name):\n"
                "    def fn(XA, XB, out=None, **kwargs):\n"
                "        from . import _distance as _d\n"
                "        XA = np.asarray(XA)\n"
                "        XB = np.asarray(XB)\n"
                "        metric = getattr(_d, name)\n"
                "        return _d._cdist_callable(XA, XB, metric=metric, out=out, **kwargs)\n"
                "    fn.__name__ = f'cdist_{name}'\n"
                "    return fn\n"
                "def _make_pdist(name):\n"
                "    def fn(X, out=None, **kwargs):\n"
                "        from . import _distance as _d\n"
                "        X = np.asarray(X)\n"
                "        metric = getattr(_d, name)\n"
                "        return _d._pdist_callable(X, metric=metric, out=out, **kwargs)\n"
                "    fn.__name__ = f'pdist_{name}'\n"
                "    return fn\n"
                "for _m in _METRICS:\n"
                '    globals()[f"cdist_{_m}"] = _make_cdist(_m)\n'
                '    globals()[f"pdist_{_m}"] = _make_pdist(_m)\n'
            )
            add_py_and_pyc(
                zf, "scipy/spatial/distance/_distance_pybind.py", dist_pb_shim.encode("utf-8")
            )

    _publish_bytes(out_zip, payload.getvalue())
    meta = {
        "path": str(out_zip.relative_to(REPO_ROOT)),
        "size_bytes": out_zip.stat().st_size,
        "sha256": _sha256(out_zip),
        "py_files": py_count,
        "data_files": data_count,
        "stage1_numpy_only": stage1_numpy_only,
    }
    print(
        f"PACKAGED {out_zip.relative_to(REPO_ROOT)} "
        f"({meta['size_bytes']} B, py={py_count}, data={data_count})"
    )
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1-numpy-only", action="store_true")
    parser.add_argument("--variant", choices=("scalar", "simd128", "both"), default="both")
    args = parser.parse_args()

    clang = find_clang()
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools", Path.home() / "tools/bin/wasm-tools")
    clang_ver = subprocess.check_output([clang, "--version"], text=True).splitlines()[0].strip()

    inittab_c = (
        REPO_ROOT / "target" / "phase-j" / "numpy-build" / "parru_sci_inittab_stage1.c"
        if args.stage1_numpy_only
        else REPO_ROOT / "target" / "phase-j" / "scipy-build" / "parru_sci_inittab.c"
    )
    if not inittab_c.is_file():
        raise FileNotFoundError(f"Missing inittab: {inittab_c}")

    guests: dict[str, object] = {}
    if args.variant in ("scalar", "both"):
        guests["scalar"] = _build_guest(
            clang,
            lld,
            wasm_tools,
            inittab_c,
            simd128=False,
            stage1_numpy_only=args.stage1_numpy_only,
        )
    if args.variant in ("simd128", "both"):
        guests["simd128"] = _build_guest(
            clang,
            lld,
            wasm_tools,
            inittab_c,
            simd128=True,
            stage1_numpy_only=args.stage1_numpy_only,
        )

    site_meta = _package_site_zip(stage1_numpy_only=args.stage1_numpy_only)

    if not args.stage1_numpy_only:
        PROVENANCE_OUT.parent.mkdir(parents=True, exist_ok=True)
        inv_path = REPO_ROOT / "target" / "phase-j" / "scipy-build" / "scipy_inventory.json"
        inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else {}
        prov = {
            "schema": "parru.scientific-python-bindings.v1",
            "built_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "compiler": clang_ver,
            "cpython_version": "3.15.3",
            "numpy_version": "2.6.0rc1",
            "scipy_version": "2.0.0rc1",
            "fortran_files": 0,
            "faer_used": False,
            "wasi_libc_present": False,
            "math_libraries": inv.get("math_libraries", []),
            "inventory": {
                "numpy_extension_count": inv.get("numpy_extension_count", 0),
                "scipy_extension_count": inv.get("scipy_extension_count", 0),
                "total_extension_count": inv.get("total_extension_count", 0),
                "excluded_extensions": inv.get("excluded_extensions", {}),
            },
            "guests": guests,
            "site_zip": site_meta,
        }
        PROVENANCE_OUT.write_text(
            json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"WROTE {PROVENANCE_OUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
