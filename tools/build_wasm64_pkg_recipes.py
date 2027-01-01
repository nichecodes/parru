#!/usr/bin/env python3
"""Build real compiled C, Cython, C++, and Rust/PyO3 Wasm64 `dylink.0` package recipes.

Outputs:
  - `target/wasm64-bundles/dylink-pkgs/libparru_pkg_<name>_scalar.wasm`
  - `target/wasm64-bundles/dylink-pkgs/parru-<name>-site.zip`
  - `guest/cpython/provenance/dylink-packages.json` (`schema: parru.dylink-packages.v1`)

Hard invariants enforced on EVERY compiled module:
  - Clang >= 24.0.0git (`--target=wasm64-unknown-unknown -fPIC -mno-simd128 -mno-relaxed-simd`)
  - Rust >= 1.102 (`wasm64-unknown-unknown`, `-Z build-std=std,panic_abort`,
    `-C relocation-model=pic -C target-feature=-simd128`, shared CPython allocator + `getentropy`)
  - Zero Emscripten, zero `wasi-libc`, zero WasmGC, zero `relaxed-simd`, zero Wasm exceptions,
    zero `v128` in scalar default bundles.
  - Strict `wasm-tools validate` with
    `--features=memory64,-gc,-simd,-relaxed-simd,-function-references,-exceptions`
  - Valid `dylink.0` custom section and exact required `PyInit_*` export(s).
  - Zero unresolved imports against `parru-cpython-dyn.wasm` (+ declared bundle dependencies).
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

from build_cpython_w64 import (  # noqa: E402
    _publish_bytes,
    guest_python_bytecode,
    guest_python_source,
)
from build_dylink_scientific_w64 import (  # noqa: E402
    _audit_closure,
    _validate_wasm,
    _write_rsp,
    dynamic_main_records,
    parse_wasm_ie,
)
from build_l4_cont_pass import OUT_SO as CONT_PASS_SO  # noqa: E402
from clang_toolchain import find_clang  # noqa: E402

WORK_DIR = REPO_ROOT / "target" / "phase-k"
SRC_CACHE = WORK_DIR / "src"
EXTRACT_DIR = WORK_DIR / "extracted"
OBJ_DIR = WORK_DIR / "obj"
RUST_WORK = WORK_DIR / "rust"
OUT_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "dylink-pkgs"
MANIFEST_OUT = REPO_ROOT / "guest" / "cpython" / "provenance" / "dylink-packages.json"

CPY_ROOT = REPO_ROOT / "target" / "phase-h" / "cpython-src" / "Python-3.15.3"
FREESTANDING_DIR = REPO_ROOT / "guest" / "cpython" / "freestanding"
SYSROOT_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_CXX_INC = REPO_ROOT / "guest" / "sysroot-w64" / "include_cxx"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
SYSROOT_CXX_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_cxx.a"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
RUST_SHIM_DIR = REPO_ROOT / "guest" / "recipes" / "rust_w64_dylink_shim"

WASM_LD = "/usr/bin/wasm-ld-24"
LLVM_AR = "/usr/bin/llvm-ar-24"
LLVM_NM = "/usr/bin/llvm-nm-24"
WASM_TOOLS = shutil.which("wasm-tools") or str(Path.home() / "tools/bin/wasm-tools")
_DEFAULT_CYTHON = REPO_ROOT / "target" / "phase-j" / "build-venv" / "bin" / "cython"
CYTHON_BIN = (
    str(_DEFAULT_CYTHON)
    if _DEFAULT_CYTHON.is_file()
    else (shutil.which("cython") or str(_DEFAULT_CYTHON))
)
RUST_TOOLCHAIN = "nightly-2026-12-18"

_DET_ZIP_DATE = (2026, 12, 24, 0, 0, 0)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_sdist(pkg_name: str) -> tuple[str, Path, str]:
    """Download latest official PyPI `.tar.gz` sdist (reusing cache) -> (version, path, sha256)."""
    SRC_CACHE.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"https://pypi.org/pypi/{pkg_name}/json", timeout=30) as resp:
        meta = json.loads(resp.read())
    version = str(meta["info"]["version"])
    sdists = [
        u
        for u in meta.get("urls", [])
        if u.get("packagetype") == "sdist" and str(u.get("filename", "")).endswith(".tar.gz")
    ]
    if not sdists:
        raise RuntimeError(f"no .tar.gz sdist available for {pkg_name}=={version}")
    u = sdists[0]
    filename = str(u["filename"])
    expected_sha = str((u.get("digests") or {}).get("sha256") or "").lower()
    dest = SRC_CACHE / filename
    if dest.is_file():
        got = _sha256_file(dest)
        if not expected_sha or got == expected_sha:
            return version, dest, got
    with urllib.request.urlopen(str(u["url"]), timeout=120) as wr:  # noqa: S310
        data = wr.read()
    got = hashlib.sha256(data).hexdigest()
    if expected_sha and got != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {got}")
    dest.write_bytes(data)
    return version, dest, got


def _extract_tar(archive: Path, dest_name: str) -> Path:
    dest = EXTRACT_DIR / dest_name
    marker = dest / ".parru_extracted"
    if marker.is_file():
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        # Strip single top-level directory
        roots = {m.name.split("/", 1)[0] for m in members if m.name and m.name != "."}
        strip_prefix = f"{next(iter(roots))}/" if len(roots) == 1 else ""
        for m in members:
            if m.issym() or m.islnk() or m.isdev():
                continue
            rel = m.name
            if strip_prefix and rel.startswith(strip_prefix):
                rel = rel[len(strip_prefix) :]
            elif strip_prefix and rel == strip_prefix.rstrip("/"):
                continue
            if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                continue
            target = dest / rel
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is not None:
                    target.write_bytes(src.read())
    marker.write_text(archive.name, encoding="utf-8")
    return dest


def _base_cflags(extra_inc: list[Path] | None = None, *, is_cpp: bool = False) -> list[str]:
    flags = [
        "--target=wasm64-unknown-unknown",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CODECS_INC),
    ]
    if is_cpp:
        flags = [
            "--target=wasm64-unknown-unknown",
            "-std=c++17",
            "-nostdinc++",
            "-nostdinc",
            "-isystem",
            str(SYSROOT_CXX_INC),
            "-isystem",
            str(SYSROOT_INC),
            "-I",
            str(FREESTANDING_DIR),
            "-I",
            str(CPY_ROOT / "Include"),
            "-I",
            str(CPY_ROOT / "Include" / "internal"),
            "-I",
            str(CODECS_INC),
            "-fno-exceptions",
            "-fno-rtti",
            "-DPARRU_DYLINK_PIC=1",
            "-fvisibility-inlines-hidden",
        ]
    else:
        flags.append("-std=c11")
    for inc in extra_inc or []:
        flags.extend(["-I", str(inc)])
    flags.extend(
        [
            "-fPIC",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-ffreestanding",
            "-O2",
            "-fvisibility=hidden",
            "-DPARRU_EXT_MODULE=1",
            "-DPARRU_DYLINK_PIC=1",
            "-Wno-macro-redefined",
            "-Wno-deprecated-declarations",
            "-Wno-unused-function",
            "-Wno-unused-variable",
            "-Wno-incompatible-pointer-types",
            "-Wno-sign-compare",
        ]
    )
    return flags


def _compile_sources(
    clang: str,
    recipe_name: str,
    sources: list[Path],
    cflags: list[str],
    *,
    is_cpp: bool = False,
    per_file_flags: dict[Path, list[str]] | None = None,
) -> list[Path]:
    out_dir = OBJ_DIR / recipe_name
    out_dir.mkdir(parents=True, exist_ok=True)
    tool = clang.replace("clang-", "clang++-") if is_cpp else clang

    def one(src: Path) -> Path:
        key = hashlib.sha256(str(src).encode("utf-8")).hexdigest()[:10]
        obj = out_dir / f"{key}_{src.stem}.o"
        extra = (per_file_flags or {}).get(src, [])
        cmd = [tool, *cflags, *extra, "-c", str(src), "-o", str(obj)]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"clang failed on {src.name} ({recipe_name}):\n{res.stderr[:2500]}")
        return obj

    max_w = max(2, min(8, os.cpu_count() or 4))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
        return list(pool.map(one, sources))


def _link_pkg_wasm(
    recipe_name: str,
    inputs: list[Path],
    init_exports: list[str],
    *,
    extra_exports: list[str] | None = None,
    main_exports: dict[str, int],
    dep_exports: dict[str, int] | None = None,
) -> tuple[Path, list[tuple[str, str, int]], dict[str, int]]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_wasm = OUT_DIR / f"libparru_pkg_{recipe_name}_scalar.wasm"
    rsp_lines = [f"--export={s}" for s in sorted(set(init_exports))] + [
        f"--export-if-defined={s}" for s in sorted(set(extra_exports or []))
    ]
    rsp_path = _write_rsp(WORK_DIR / f"{recipe_name}_exports.rsp", rsp_lines)
    cmd = [
        WASM_LD,
        "-mwasm64",
        "--shared",
        "--Bsymbolic",
        "--gc-sections",
        "--allow-undefined",
        f"@{rsp_path}",
        "-o",
        str(out_wasm),
        *[str(p) for p in inputs],
    ]
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"wasm-ld failed for {recipe_name}:\n{res.stderr[:2500]}")
    _validate_wasm(WASM_TOOLS, out_wasm, simd128=False)
    imports, exports, has_dylink0 = parse_wasm_ie(out_wasm)
    if not has_dylink0:
        raise RuntimeError(f"{out_wasm.name} missing dylink.0 custom section")
    for sym in init_exports:
        if sym not in exports:
            raise RuntimeError(f"{out_wasm.name} missing required export {sym}")
    _audit_closure(recipe_name, imports, main_exports | (dep_exports or {}), exports)
    return out_wasm, imports, exports


def _package_site_zip(
    recipe_name: str,
    pkg_name: str,
    version: str,
    files: dict[str, bytes],
    *,
    requires_dist: list[str] | None = None,
    allow_no_py: bool = False,
) -> dict[str, Any]:
    """Pack package `.py`/data + minimal `.dist-info` into a deterministic deflated site zip."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = OUT_DIR / f"parru-{recipe_name}-site.zip"
    dist_info = f"{recipe_name}-{version}.dist-info"
    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {pkg_name}",
        f"Version: {version}",
    ]
    meta_lines.extend(f"Requires-Dist: {req}" for req in requires_dist or [])
    if not allow_no_py and not any(k.endswith(".py") for k in files):
        raise RuntimeError(f"refusing to package empty site zip for {recipe_name} (no .py files)")
    all_files = dict(files)
    all_files[f"{dist_info}/METADATA"] = ("\n".join(meta_lines) + "\n").encode("utf-8")
    payload, receipt = _site_archive(zip_path, all_files)
    _publish_bytes(zip_path, payload)
    return receipt


def _package_python_source(rel: str, data: bytes) -> bytes:
    data = guest_python_source(data)
    # These decorators only need the parameter layout. Request strings so
    # inspect does not try to resolve type-only names during class definition.
    if rel in {"pandas/util/_decorators.py", "matplotlib/_api/deprecation.py"}:
        source = b"inspect.signature(func)"
        adapted = b"inspect.signature(func, annotation_format=annotationlib.Format.STRING)"
        if source in data:
            if b"\nimport inspect\n" not in data:
                raise ValueError(f"missing inspect import in {rel}")
            data = data.replace(
                b"\nimport inspect\n", b"\nimport annotationlib\nimport inspect\n", 1
            )
            data = data.replace(source, adapted)
    return data


def _site_archive(zip_path: Path, all_files: dict[str, bytes]) -> tuple[bytes, dict[str, Any]]:
    """Encode sources and bytecode together using the guest interpreter's ABI."""
    py_count = 0
    data_count = 0
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        for rel in sorted(all_files):
            raw = all_files[rel]
            if rel.endswith(".py"):
                raw = _package_python_source(rel, raw)
            info = zipfile.ZipInfo(rel, date_time=_DET_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, raw)
            if rel.endswith(".py"):
                py_count += 1
                pyc = guest_python_bytecode(raw, f"/lib/site-packages/{zip_path.name}/{rel}")
                pi = zipfile.ZipInfo(f"{rel}c", date_time=_DET_ZIP_DATE)
                pi.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(pi, pyc)
            else:
                data_count += 1
    payload = buf.getvalue()
    return payload, {
        "path": str(zip_path.relative_to(REPO_ROOT)),
        "mount_path": f"/lib/site-packages/{zip_path.name}",
        "size_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "py_files": py_count,
        "data_files": data_count,
    }


def _collect_py_tree(root: Path, rel_prefix: str = "") -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts:
            continue
        if p.suffix in (".py", ".pyi", ".typed", ".txt", ".json"):
            if "tests" in p.relative_to(root).parts:
                continue
            rel = p.relative_to(root).as_posix()
            out[f"{rel_prefix}{rel}"] = p.read_bytes()
    return out


# ---- Wave A: Real C / Cython / C++ Recipes ----


def build_markupsafe(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("markupsafe")
    src_root = _extract_tar(sdist, f"markupsafe-{ver}")
    objs = _compile_sources(
        clang, "markupsafe", [src_root / "src/markupsafe/_speedups.c"], _base_cflags()
    )
    wasm, imps, exps = _link_pkg_wasm(
        "markupsafe", objs, ["PyInit__speedups"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "src/markupsafe", "markupsafe/")
    sz = _package_site_zip("markupsafe", "MarkupSafe", ver, site_files)
    return _entry(
        "markupsafe",
        ver,
        wasm,
        imps,
        exps,
        [["markupsafe._speedups", "PyInit__speedups"]],
        sz,
        lang="c",
    )


def build_pyyaml(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("pyyaml")
    src_root = _extract_tar(sdist, f"pyyaml-{ver}")
    yaml_c_tar = SRC_CACHE / "yaml-0.2.5.tar.gz"
    libyaml_root = _extract_tar(yaml_c_tar, "libyaml-0.2.5")
    # Write minimal config.h for freestanding libyaml 0.2.5
    cfg_dir = WORK_DIR / "libyaml_cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.h").write_text(
        "#define YAML_VERSION_MAJOR 0\n"
        "#define YAML_VERSION_MINOR 2\n"
        "#define YAML_VERSION_PATCH 5\n"
        '#define YAML_VERSION_STRING "0.2.5"\n'
        "#define YAML_DECLARE_STATIC 1\n",
        encoding="utf-8",
    )
    # Compile real upstream C libyaml
    libyaml_srcs = sorted((libyaml_root / "src").glob("*.c"))
    yaml_flags = [
        *_base_cflags([libyaml_root / "include", cfg_dir, src_root / "yaml"]),
        "-DHAVE_CONFIG_H=1",
        "-DYAML_DECLARE_STATIC=1",
    ]
    libyaml_objs = _compile_sources(clang, "pyyaml_libyaml", libyaml_srcs, yaml_flags)
    # Run Cython 3.3.2 on yaml/_yaml.pyx
    cy_out = WORK_DIR / "pyyaml_yaml.c"
    res = subprocess.run(
        [CYTHON_BIN, "-3", str(src_root / "yaml/_yaml.pyx"), "-o", str(cy_out)],
        check=False,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"cython failed on _yaml.pyx:\n{res.stderr[:2000]}")
    cy_objs = _compile_sources(clang, "pyyaml_cy", [cy_out], yaml_flags)
    wasm, imps, exps = _link_pkg_wasm(
        "pyyaml", [*cy_objs, *libyaml_objs], ["PyInit__yaml"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "lib/yaml", "yaml/")
    sz = _package_site_zip("pyyaml", "PyYAML", ver, site_files)
    return _entry(
        "pyyaml",
        ver,
        wasm,
        imps,
        exps,
        [["yaml._yaml", "PyInit__yaml"]],
        sz,
        lang="c+cython",
    )


def build_cffi(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("cffi")
    src_root = _extract_tar(sdist, f"cffi-{ver}")
    # Recipe-local shims (zero global sysroot POSIX pollution, zero Emscripten macro):
    #   1. Patched _cffi_backend.c enabling libffi_w64's ffi_closure_alloc / ffi_prep_closure_loc
    #      / ffi_prep_cif_var under __PARRU_WASM64__.
    #   2. Single-threaded misc_thread_posix.h (CPython's thread_pthread_stubs.h calls
    #      Py_FatalError on non-NULL pthread_key_create destructor).
    #   3. Recipe-local sys/mman.h stub for dead code behind CFFI_CHECK_FFI_CLOSURE_ALLOC == 1.
    patched_dir = WORK_DIR / "cffi_patched"
    patched_dir.mkdir(parents=True, exist_ok=True)
    orig_c = (src_root / "src/c/_cffi_backend.c").read_text(encoding="utf-8")
    anchor = "#elif defined(__EMSCRIPTEN__)"
    if anchor not in orig_c:
        raise RuntimeError("expected __EMSCRIPTEN__ guard not found in _cffi_backend.c")
    parru_block = (
        "#elif defined(__PARRU_WASM64__)\n"
        "# define CFFI_CHECK_FFI_CLOSURE_ALLOC 1\n"
        "# define CFFI_CHECK_FFI_CLOSURE_ALLOC_MAYBE 1\n"
        "# define CFFI_CHECK_FFI_PREP_CLOSURE_LOC 1\n"
        "# define CFFI_CHECK_FFI_PREP_CLOSURE_LOC_MAYBE 1\n"
        "# define CFFI_CHECK_FFI_PREP_CIF_VAR 1\n"
        "# define CFFI_CHECK_FFI_PREP_CIF_VAR_MAYBE 1\n" + anchor
    )
    patched_c = patched_dir / "_cffi_backend.c"
    patched_c.write_text(orig_c.replace(anchor, parru_block, 1), encoding="utf-8")
    (patched_dir / "misc_thread_posix.h").write_text(
        "#ifndef CFFI_MISC_THREAD_POSIX_H\n"
        "#define CFFI_MISC_THREAD_POSIX_H\n"
        '#include "misc_thread_common.h"\n'
        "static struct cffi_tls_s *g_cffi_tls = NULL;\n"
        "static void init_cffi_tls(void) {}\n"
        "static struct cffi_tls_s *_make_cffi_tls(void) {\n"
        "    g_cffi_tls = (struct cffi_tls_s *)calloc(1, sizeof(struct cffi_tls_s));\n"
        "    return g_cffi_tls;\n"
        "}\n"
        "static struct cffi_tls_s *get_cffi_tls(void) {\n"
        "    return g_cffi_tls ? g_cffi_tls : _make_cffi_tls();\n"
        "}\n"
        "#define save_errno save_errno_only\n"
        "#define restore_errno restore_errno_only\n"
        "#endif\n",
        encoding="utf-8",
    )
    compat_inc = WORK_DIR / "cffi_compat_inc"
    (compat_inc / "sys").mkdir(parents=True, exist_ok=True)
    (compat_inc / "sys" / "mman.h").write_text(
        "#ifndef PARRU_CFFI_COMPAT_MMAN_H\n"
        "#define PARRU_CFFI_COMPAT_MMAN_H\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#define PROT_NONE  0x0\n"
        "#define PROT_READ  0x1\n"
        "#define PROT_WRITE 0x2\n"
        "#define PROT_EXEC  0x4\n"
        "#define MAP_PRIVATE   0x02\n"
        "#define MAP_ANONYMOUS 0x20\n"
        "#define MAP_ANON      MAP_ANONYMOUS\n"
        "#define MAP_FAILED    ((void *)-1)\n"
        "static inline void *mmap(void *a, size_t l, int p, int f, int fd, long o) {\n"
        "    (void)a; (void)l; (void)p; (void)f; (void)fd; (void)o; return MAP_FAILED;\n"
        "}\n"
        "static inline int munmap(void *a, size_t l) { (void)a; (void)l; return -1; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    flags = [
        *_base_cflags([patched_dir, compat_inc, src_root / "src/c", CODECS_INC]),
        "-D__PARRU_WASM64__=1",
        "-DHAVE_FFI_PREP_CIF_VAR=1",
        "-DUSE__THREAD=0",
        "-include",
        "alloca.h",
        "-Wno-implicit-function-declaration",
    ]
    objs = _compile_sources(clang, "cffi", [patched_c], flags)
    wasm, imps, exps = _link_pkg_wasm(
        "cffi", objs, ["PyInit__cffi_backend"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "src/cffi", "cffi/")
    sz = _package_site_zip("cffi", "cffi", ver, site_files, requires_dist=["pycparser"])
    return _entry(
        "cffi",
        ver,
        wasm,
        imps,
        exps,
        [["_cffi_backend", "PyInit__cffi_backend"]],
        sz,
        lang="c",
        requires_dist=["pycparser"],
    )


def build_regex(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("regex")
    src_root = _extract_tar(sdist, f"regex-{ver}")
    srcs = [src_root / "src/_regex.c", src_root / "src/_regex_unicode.c"]
    objs = _compile_sources(clang, "regex", srcs, _base_cflags([src_root / "src"]))
    wasm, imps, exps = _link_pkg_wasm("regex", objs, ["PyInit__regex"], main_exports=main_exports)
    # regex-2026.x places Python modules under regex/; older sdists use src/regex or regex_3/
    py_dir = src_root / "regex"
    if not py_dir.is_dir():
        py_dir = src_root / "src/regex"
    if not py_dir.is_dir():
        py_dir = src_root / "regex_3"
    site_files = _collect_py_tree(py_dir, "regex/")
    sz = _package_site_zip("regex", "regex", ver, site_files)
    return _entry(
        "regex",
        ver,
        wasm,
        imps,
        exps,
        [["regex._regex", "PyInit__regex"]],
        sz,
        lang="c",
    )


def build_msgpack(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("msgpack")
    src_root = _extract_tar(sdist, f"msgpack-{ver}")
    compat_inc = WORK_DIR / "msgpack_compat_inc"
    (compat_inc / "arpa").mkdir(parents=True, exist_ok=True)
    (compat_inc / "arpa" / "inet.h").write_text(
        "#ifndef PARRU_MSGPACK_COMPAT_INET_H\n"
        "#define PARRU_MSGPACK_COMPAT_INET_H\n"
        "#include <stdint.h>\n"
        "static inline uint16_t htons(uint16_t x) { return __builtin_bswap16(x); }\n"
        "static inline uint16_t ntohs(uint16_t x) { return __builtin_bswap16(x); }\n"
        "static inline uint32_t htonl(uint32_t x) { return __builtin_bswap32(x); }\n"
        "static inline uint32_t ntohl(uint32_t x) { return __builtin_bswap32(x); }\n"
        "#endif\n",
        encoding="utf-8",
    )
    c_src = src_root / "msgpack/_cmsgpack.c"
    if not c_src.is_file():
        c_src = WORK_DIR / "msgpack_cmsgpack.c"
        subprocess.run(
            [CYTHON_BIN, "-3", str(src_root / "msgpack/_cmsgpack.pyx"), "-o", str(c_src)],
            check=True,
        )
    objs = _compile_sources(
        clang, "msgpack", [c_src], _base_cflags([compat_inc, src_root, src_root / "msgpack"])
    )
    wasm, imps, exps = _link_pkg_wasm(
        "msgpack", objs, ["PyInit__cmsgpack"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "msgpack", "msgpack/")
    sz = _package_site_zip("msgpack", "msgpack", ver, site_files)
    return _entry(
        "msgpack",
        ver,
        wasm,
        imps,
        exps,
        [["msgpack._cmsgpack", "PyInit__cmsgpack"]],
        sz,
        lang="c+cython",
    )


def build_google_crc32c(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("google-crc32c")
    src_root = _extract_tar(sdist, f"google-crc32c-{ver}")
    crc_root = _extract_tar(SRC_CACHE / "crc32c-1.1.2.tar.gz", "crc32c-1.1.2")
    # Compile portable scalar Castagnoli CRC32C C wrapper from Google crc32c portable table
    portable_c = WORK_DIR / "parru_crc32c_portable.c"
    portable_c.write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "static uint32_t g_tbl[256];\n"
        "static int g_init = 0;\n"
        "static void init_tbl(void) {\n"
        "    if (g_init) return;\n"
        "    for (uint32_t i = 0; i < 256; i++) {\n"
        "        uint32_t c = i;\n"
        "        for (int j = 0; j < 8; j++)\n"
        "            c = (c & 1u) ? (0x82f63b78u ^ (c >> 1)) : (c >> 1);\n"
        "        g_tbl[i] = c;\n"
        "    }\n"
        "    g_init = 1;\n"
        "}\n"
        "uint32_t crc32c_extend(uint32_t crc, const uint8_t* data, size_t count) {\n"
        "    init_tbl();\n"
        "    uint32_t c = ~crc;\n"
        "    for (size_t i = 0; i < count; i++)\n"
        "        c = g_tbl[(c ^ data[i]) & 0xffu] ^ (c >> 8);\n"
        "    return ~c;\n"
        "}\n"
        "uint32_t crc32c_value(const uint8_t* data, size_t count) {"
        " return crc32c_extend(0, data, count); }\n",
        encoding="utf-8",
    )
    flags = _base_cflags([crc_root / "include", src_root / "src"])
    objs = _compile_sources(
        clang, "google_crc32c", [src_root / "src/google_crc32c/_crc32c.c", portable_c], flags
    )
    wasm, imps, exps = _link_pkg_wasm(
        "google_crc32c", objs, ["PyInit__crc32c"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "src/google_crc32c", "google_crc32c/")
    sz = _package_site_zip("google_crc32c", "google-crc32c", ver, site_files)
    return _entry(
        "google_crc32c",
        ver,
        wasm,
        imps,
        exps,
        [["google_crc32c._crc32c", "PyInit__crc32c"]],
        sz,
        lang="c",
    )


def build_brotli(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("brotli")
    src_root = _extract_tar(sdist, f"brotli-{ver}")
    # Strict Wasm64 indirect call typing: CPython calls METH_NOARGS with (self, NULL).
    patched_dir = WORK_DIR / "brotli_patched"
    patched_dir.mkdir(parents=True, exist_ok=True)
    orig_b = (src_root / "python/_brotli.c").read_text(encoding="utf-8")
    for fn_sig, new_sig in (
        (
            "static PyObject* brotli_Compressor_flush(PyBrotli_Compressor* self)",
            (
                "static PyObject* brotli_Compressor_flush("
                "PyBrotli_Compressor* self, PyObject* _unused)"
            ),
        ),
        (
            "static PyObject* brotli_Compressor_finish(PyBrotli_Compressor* self)",
            (
                "static PyObject* brotli_Compressor_finish("
                "PyBrotli_Compressor* self, PyObject* _unused)"
            ),
        ),
        (
            "static PyObject* brotli_Decompressor_is_finished(PyBrotli_Decompressor* self)",
            (
                "static PyObject* brotli_Decompressor_is_finished("
                "PyBrotli_Decompressor* self, PyObject* _unused)"
            ),
        ),
        (
            (
                "static PyObject* brotli_Decompressor_can_accept_more_data(\n"
                "    PyBrotli_Decompressor* self)"
            ),
            (
                "static PyObject* brotli_Decompressor_can_accept_more_data(\n"
                "    PyBrotli_Decompressor* self, PyObject* _unused)"
            ),
        ),
    ):
        if fn_sig in orig_b:
            orig_b = orig_b.replace(fn_sig, new_sig, 1)
    # Also handle single-line formatting of can_accept_more_data
    orig_b = orig_b.replace(
        "brotli_Decompressor_can_accept_more_data(PyBrotli_Decompressor* self)",
        "brotli_Decompressor_can_accept_more_data(PyBrotli_Decompressor* self, PyObject* _unused)",
    )
    orig_b = re.sub(
        r"brotli_Decompressor_can_accept_more_data\(\s*PyBrotli_Decompressor\*\s+self\s*\)",
        "brotli_Decompressor_can_accept_more_data(PyBrotli_Decompressor* self, PyObject* _unused)",
        orig_b,
    )
    patched_b = patched_dir / "_brotli.c"
    patched_b.write_text(orig_b, encoding="utf-8")
    srcs = [patched_b]
    for sub in ("common", "dec", "enc"):
        srcs.extend(sorted((src_root / "c" / sub).glob("*.c")))
    flags = [
        *_base_cflags([src_root / "c/include", src_root / "c"]),
        "-DBROTLI_BUILD_PORTABLE=1",
    ]
    objs = _compile_sources(clang, "brotli", srcs, flags)
    wasm, imps, exps = _link_pkg_wasm("brotli", objs, ["PyInit__brotli"], main_exports=main_exports)
    site_files = {"brotli.py": (src_root / "python/brotli.py").read_bytes()}
    sz = _package_site_zip("brotli", "brotli", ver, site_files)
    return _entry(
        "brotli",
        ver,
        wasm,
        imps,
        exps,
        [["_brotli", "PyInit__brotli"]],
        sz,
        lang="c",
    )


def build_msgspec(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("msgspec")
    src_root = _extract_tar(sdist, f"msgspec-{ver}")
    flags = [*_base_cflags([src_root / "src/msgspec"]), "-D_GNU_SOURCE=1"]
    objs = _compile_sources(clang, "msgspec", [src_root / "src/msgspec/_core.c"], flags)
    wasm, imps, exps = _link_pkg_wasm("msgspec", objs, ["PyInit__core"], main_exports=main_exports)
    site_files = _collect_py_tree(src_root / "src/msgspec", "msgspec/")
    sz = _package_site_zip("msgspec", "msgspec", ver, site_files)
    return _entry(
        "msgspec",
        ver,
        wasm,
        imps,
        exps,
        [["msgspec._core", "PyInit__core"]],
        sz,
        lang="c",
    )


def build_tornado(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("tornado")
    src_root = _extract_tar(sdist, f"tornado-{ver}")
    objs = _compile_sources(
        clang, "tornado", [src_root / "tornado/speedups.c"], _base_cflags([src_root / "tornado"])
    )
    wasm, imps, exps = _link_pkg_wasm(
        "tornado", objs, ["PyInit_speedups"], main_exports=main_exports
    )
    site_files = _collect_py_tree(src_root / "tornado", "tornado/")
    sz = _package_site_zip("tornado", "tornado", ver, site_files)
    return _entry(
        "tornado",
        ver,
        wasm,
        imps,
        exps,
        [["tornado.speedups", "PyInit_speedups"]],
        sz,
        lang="c",
    )


# ---- Wave B: Real Rust / PyO3 Wasm64 dylink.0 Recipes ----


def _write_pyo3_config(out_path: Path, *, abi3: bool = False) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "\n".join(
            [
                "implementation=CPython",
                "version=3.15",
                "shared=true",
                f"abi3={'true' if abi3 else 'false'}",
                "lib_name=python3.15",
                f"lib_dir={CPY_ROOT}",
                "executable=/bin/false",
                "pointer_width=64",
                "build_flags=",
                "suppress_build_script_link_lines=true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return out_path


def _prepare_patched_tokio(ver: str = "1.55.0") -> Path:
    """Copy `tokio-<ver>` from Cargo cache and gate time metrics for `wasm64-unknown-unknown`."""
    dest = RUST_WORK / f"patched_tokio_{ver}"
    marker = dest / ".parru_patched"
    if marker.is_file():
        return dest
    batch_rs = dest / "src" / "runtime" / "metrics" / "batch.rs"
    if not dest.is_dir():
        matches = sorted(Path("/opt/cargo/registry/src").glob(f"*/tokio-{ver}"))
        if not matches:
            raise FileNotFoundError(f"tokio-{ver} not found in /opt/cargo/registry/src")
        shutil.copytree(matches[0], dest)
    txt = batch_rs.read_text(encoding="utf-8")
    if 'target_arch = "wasm64"' not in txt:
        old = '        target_arch = "wasm32",'
        new = '        any(target_arch = "wasm32", target_arch = "wasm64"),'
        if old not in txt:
            raise RuntimeError(f"expected wasm32 gate missing in {batch_rs}")
        batch_rs.write_text(txt.replace(old, new, 1), encoding="utf-8")
    marker.write_text("ok\n", encoding="utf-8")
    return dest


def _prepare_patched_pyo3(ver: str) -> Path:
    """Copy `pyo3-<ver>` from Cargo cache and add `wasm64-unknown-unknown` arm to `osstr.rs`."""
    dest = RUST_WORK / f"patched_pyo3_{ver}"
    marker = dest / ".parru_patched"
    if marker.is_file():
        return dest
    matches = sorted(Path("/opt/cargo/registry/src").glob(f"*/pyo3-{ver}"))
    if not matches:
        raise RuntimeError(f"pyo3-{ver} not found in /opt/cargo/registry/src")
    src = matches[0]
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)
    osstr = dest / "src" / "conversions" / "std" / "osstr.rs"
    txt = osstr.read_text(encoding="utf-8")
    patched = txt.replace(
        'target_os = "wasi"',
        'any(target_os = "wasi", all(target_family = "wasm", target_os = "unknown"))',
    )
    if patched == txt:
        raise RuntimeError(f'expected target_os = "wasi" not found in {osstr}')
    osstr.write_text(patched, encoding="utf-8")
    marker.write_text(ver, encoding="utf-8")
    return dest


def _detect_pyo3_patch_version(crate_dir: Path, cargo_toml: str) -> str | None:
    """Return cached pyo3 patch version (`0.29.3`/`0.30.1`), or None for pyo3-ffi only."""
    combined = cargo_toml
    parent_toml = crate_dir.parent / "Cargo.toml"
    grand_toml = crate_dir.parent.parent / "Cargo.toml"
    for cand in (parent_toml, grand_toml):
        if cand.is_file() and cand != crate_dir / "Cargo.toml":
            with contextlib.suppress(OSError):
                combined += "\n" + cand.read_text(encoding="utf-8")
    if (
        re.search(r"(?m)^\s*pyo3\s*=", combined)
        or "pyo3.workspace" in combined
        or "[dependencies.pyo3]" in combined
    ):
        if re.search(r"0\.29", combined):
            return "0.29.3"
        return "0.30.1"
    return None


def _summarize_cargo_error(output: str) -> str:
    lines = output.splitlines()
    err_lines: list[str] = []
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("error[", "error:", "Caused by:")):
            err_lines.extend(lines[idx : idx + 6])
            if len(err_lines) >= 24:
                break
    if err_lines:
        return "\n".join(err_lines)[:1800]
    return output[-1500:]


def _patch_orjson_scalar_build_rs(src_root: Path) -> None:
    brs = src_root / "build.rs"
    txt = brs.read_text(encoding="utf-8")
    # `orjson`'s build.rs checks host `cfg(target_arch = "x86_64")` instead of target arch!
    # Guard both inline_int/inline_str and avx512 off for portable scalar wasm64-unknown-unknown.
    txt = txt.replace(
        '#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]',
        "#[cfg(any())]",
    )
    txt = txt.replace(
        '#[cfg(all(target_arch = "x86_64", not(target_os = "macos")))]',
        "#[cfg(any())]",
    )
    brs.write_text(txt, encoding="utf-8")


def _build_rust_pyo3_recipe(
    recipe_name: str,
    pkg_name: str,
    init_symbol: str,
    ext_mod_name: str,
    crate_subdir: str,
    py_subdir: str,
    py_prefix: str,
    main_exports: dict[str, int],
    *,
    abi3: bool = False,
    upstream_features: list[str] | None = None,
    depends: list[str] | None = None,
    requires_dist: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
    extra_links: list[Path] | None = None,
    extra_cargo_args: list[str] | None = None,
    getrandom_v2_custom: bool = False,
    pyo3_patch_ver: str | None = "auto",
    pre_build_hook: Any | None = None,
    single_module_pyi: str | None = None,
    extra_py_trees: list[tuple[str, str]] | None = None,
    use_shim: bool = True,
) -> dict[str, Any]:
    import tomllib

    ver, sdist, _ = _download_sdist(pkg_name)
    src_root = _extract_tar(sdist, f"{recipe_name}-{ver}")
    crate_dir = src_root / crate_subdir if crate_subdir else src_root

    if pre_build_hook is not None:
        pre_build_hook(src_root)

    # Build a tiny wrapper crate pulling in the upstream crate + our shared CPython allocator
    # & getentropy shim so we NEVER hit dlmalloc or GOT.mem.__heap_base collisions!
    wrap_dir = RUST_WORK / f"wrap_{recipe_name}"
    wrap_dir.mkdir(parents=True, exist_ok=True)
    (wrap_dir / "src").mkdir(exist_ok=True)

    # Read upstream crate name & `[lib] name` cleanly via tomllib.
    cargo_toml = (crate_dir / "Cargo.toml").read_text(encoding="utf-8")
    parsed_toml = tomllib.loads(cargo_toml)
    upstream_crate = str(parsed_toml["package"]["name"])
    lib_section = parsed_toml.get("lib") or {}
    lib_ident = str(lib_section.get("name") or upstream_crate).replace("-", "_")

    # Expose "rlib" only in the extracted build copy so Cargo does not try to link an
    # unused non-PIC cdylib with rust-lld (wrapper builds staticlib for wasm-ld-24 --shared).
    if 'crate-type = ["cdylib", "rlib"]' in cargo_toml:
        (crate_dir / "Cargo.toml").write_text(
            cargo_toml.replace('crate-type = ["cdylib", "rlib"]', 'crate-type = ["rlib"]'),
            encoding="utf-8",
        )
    elif 'crate-type = ["cdylib"]' in cargo_toml:
        (crate_dir / "Cargo.toml").write_text(
            cargo_toml.replace('crate-type = ["cdylib"]', 'crate-type = ["rlib"]'),
            encoding="utf-8",
        )
    elif '"cdylib"' in cargo_toml and '"rlib"' not in cargo_toml:
        (crate_dir / "Cargo.toml").write_text(
            cargo_toml.replace('"cdylib"', '"rlib"'),
            encoding="utf-8",
        )

    feat_clause = ""
    if upstream_features is not None and upstream_features:
        f_list = ", ".join(f'"{f}"' for f in upstream_features)
        feat_clause = f", features = [{f_list}]"
    shim_dep = f'parru-rust-w64-dylink-shim = {{ path = "{RUST_SHIM_DIR}" }}\n' if use_shim else ""
    shim_use = "pub use parru_rust_w64_dylink_shim::parru_rust_w64_shim_keep;\n" if use_shim else ""
    extra_deps = ""
    if getrandom_v2_custom:
        extra_deps = (
            'getrandom_v2 = { package = "getrandom", version = "0.2", features = ["custom"] }\n'
        )
    patch_lines = [f'libc = {{ path = "{REPO_ROOT / "guest/recipes/libc_w64_shim"}" }}']
    resolved_pyo3 = (
        _detect_pyo3_patch_version(crate_dir, cargo_toml)
        if pyo3_patch_ver == "auto"
        else pyo3_patch_ver
    )
    if resolved_pyo3 is not None and resolved_pyo3:
        pdir = _prepare_patched_pyo3(resolved_pyo3)
        patch_lines.append(f'pyo3 = {{ path = "{pdir}" }}')
    patch_block = "\n".join(patch_lines)
    (wrap_dir / "Cargo.toml").write_text(
        f"[workspace]\n\n"
        f"[package]\n"
        f'name = "parru_wrap_{recipe_name}"\n'
        f'version = "0.1.0"\n'
        f'edition = "2024"\n\n'
        f"[lib]\n"
        f'crate-type = ["staticlib"]\n\n'
        f"[dependencies]\n"
        f"{shim_dep}"
        f'{upstream_crate} = {{ path = "{crate_dir}"{feat_clause} }}\n'
        f"{extra_deps}\n"
        f"[patch.crates-io]\n"
        f"{patch_block}\n",
        encoding="utf-8",
    )
    (wrap_dir / "src/lib.rs").write_text(
        f"pub extern crate {lib_ident};\n{shim_use}",
        encoding="utf-8",
    )

    pyo3_cfg = _write_pyo3_config(
        RUST_WORK / f"pyo3_config_w64_{'abi3' if abi3 else 'cpython'}.txt", abi3=abi3
    )
    cflags_w64 = " ".join(
        [
            "--target=wasm64-unknown-unknown",
            "-nostdinc",
            f"-isystem {SYSROOT_INC}",
            f"-I{FREESTANDING_DIR}",
            f"-I{CPY_ROOT / 'Include'}",
            f"-I{CODECS_INC}",
            "-fPIC",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-ffreestanding",
            "-O2",
        ]
    )
    env = os.environ.copy()
    env.update(
        {
            "CARGO_HOME": "/opt/cargo",
            "RUSTUP_HOME": "/opt/rustup",
            "PYO3_CROSS": "1",
            "PYO3_CONFIG_FILE": str(pyo3_cfg),
            "PYO3_NO_PYTHON": "1",
            "PYO3_USE_ABI3_FORWARD_COMPATIBILITY": "1",
            "CC_wasm64_unknown_unknown": "/usr/bin/clang-24",
            "AR_wasm64_unknown_unknown": LLVM_AR,
            "CFLAGS_wasm64_unknown_unknown": cflags_w64,
            "RUSTFLAGS": (
                "-C relocation-model=pic -C target-feature=-simd128"
                ' --cfg getrandom_backend="custom"'
            ),
        }
    )
    if extra_env is not None and extra_env:
        env.update(extra_env)

    target_dir = RUST_WORK / ("target_shared_abi3" if abi3 else "target_shared_cpython")
    cmd = [
        "cargo",
        f"+{RUST_TOOLCHAIN}",
        "build",
        "--manifest-path",
        str(wrap_dir / "Cargo.toml"),
        "--target",
        "wasm64-unknown-unknown",
        "--release",
        "-Z",
        "build-std=std,panic_abort",
        "--target-dir",
        str(target_dir),
        *(extra_cargo_args or []),
    ]
    res = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"cargo build failed for {recipe_name}:\n"
            f"{_summarize_cargo_error(res.stderr or res.stdout)}"
        )

    static_a = target_dir / "wasm64-unknown-unknown/release" / f"libparru_wrap_{recipe_name}.a"
    if not static_a.is_file():
        raise RuntimeError(f"missing staticlib {static_a}")

    # Only pull the init symbol + archive dependencies (no --whole-archive bloat!)
    link_inputs = [static_a, *(extra_links or [])]
    wasm, imps, exps = _link_pkg_wasm(
        recipe_name, link_inputs, [init_symbol], main_exports=main_exports
    )
    if single_module_pyi is not None:
        pyi_path = src_root / single_module_pyi
        site_files = {f"{ext_mod_name}.pyi": pyi_path.read_bytes()} if pyi_path.is_file() else {}
        sz = _package_site_zip(
            recipe_name,
            pkg_name,
            ver,
            site_files,
            requires_dist=requires_dist,
            allow_no_py=True,
        )
    else:
        site_files = _collect_py_tree(src_root / py_subdir, py_prefix)
        for sub_dir, sub_prefix in extra_py_trees or []:
            cand = src_root / sub_dir
            if cand.is_file():
                site_files[sub_prefix or cand.name] = cand.read_bytes()
            else:
                site_files.update(_collect_py_tree(cand, sub_prefix))
        sz = _package_site_zip(recipe_name, pkg_name, ver, site_files, requires_dist=requires_dist)
    return _entry(
        recipe_name,
        ver,
        wasm,
        imps,
        exps,
        [[ext_mod_name, init_symbol]],
        sz,
        lang="rust+pyo3",
        depends=depends,
        requires_dist=requires_dist,
    )


def _patch_cryptography_gil_abi(src_root: Path) -> None:
    """Drop `abi3t` (free-threaded `Py_GIL_DISABLED`) to match GIL-enabled CPython 3.15.3."""
    root_toml = src_root / "Cargo.toml"
    txt = root_toml.read_text(encoding="utf-8")
    patched = txt.replace('features = ["abi3", "abi3t"]', 'features = ["abi3"]')
    if patched != txt:
        root_toml.write_text(patched, encoding="utf-8")


def _ensure_openssl_pic(clang: str | None = None) -> Path:
    """Build isolated `-fPIC` OpenSSL 4.1.0 archives for `cryptography` `dylink.0` if missing."""
    ossl_pic = WORK_DIR / "openssl-pic"
    out_lib = ossl_pic / "lib"
    if (out_lib / "libcrypto.a").is_file() and (out_lib / "libssl.a").is_file():
        return ossl_pic
    from build_openssl_w64 import (
        OPENSSL_SRC,
        SYSROOT_INCLUDE,
        _archive,
        _parse_makefile_sources,
    )

    build_root = REPO_ROOT / "target/phase-i/build-openssl"
    makefile = build_root / "Makefile"
    compat_inc = build_root / "parru_openssl_compat"
    out_lib.mkdir(parents=True, exist_ok=True)
    if not (ossl_pic / "include").exists():
        (ossl_pic / "include").symlink_to(CODECS_INC)
    cc = clang or find_clang()
    crypto_entries, ssl_entries, per_obj_flags = _parse_makefile_sources(
        makefile.read_text(encoding="utf-8")
    )
    base_cflags = (
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        "-include",
        str(compat_inc / "parru_openssl_force.h"),
        f"-I{build_root}",
        f"-I{build_root / 'include'}",
        f"-I{build_root / 'providers' / 'common' / 'include'}",
        f"-I{OPENSSL_SRC}",
        f"-I{OPENSSL_SRC / 'include'}",
        f"-I{OPENSSL_SRC / 'providers' / 'common' / 'include'}",
        f"-I{OPENSSL_SRC / 'providers' / 'implementations' / 'include'}",
        "-fPIC",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-DL_ENDIAN",
        "-DOPENSSL_NO_ASM",
        "-DOPENSSL_BUILDING_OPENSSL",
        '-DOPENSSLDIR="/etc/ssl"',
        '-DENGINESDIR="/lib/engines"',
        '-DMODULESDIR="/lib/ossl-modules"',
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-missing-field-initializers",
        "-Wno-implicit-fallthrough",
        "-Wno-deprecated-declarations",
    )

    def _compile_group(entries: list[str], out_dir: Path) -> list[Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        tasks: list[tuple[Path, Path, list[str]]] = []
        for idx, item in enumerate(entries):
            obj_rel, src_rel = item.split("|", 1)
            if not src_rel:
                continue
            sp = Path(src_rel)
            if not sp.is_absolute():
                if (build_root / src_rel).is_file():
                    sp = (build_root / src_rel).resolve()
                elif (OPENSSL_SRC / src_rel).is_file():
                    sp = (OPENSSL_SRC / src_rel).resolve()
                else:
                    continue
            safe = obj_rel.replace("/", "__").replace(".o", "")
            op = out_dir / f"{idx:04d}_{safe}.o"
            resolved: list[str] = []
            for flag in per_obj_flags.get(obj_rel, []):
                if flag.startswith("-I") and (not flag.startswith("-I.") or flag == "-I."):
                    rel = flag[2:]
                    if not os.path.isabs(rel):
                        if (build_root / rel).is_dir():
                            resolved.append(f"-I{build_root / rel}")
                        if (OPENSSL_SRC / rel).is_dir():
                            resolved.append(f"-I{OPENSSL_SRC / rel}")
                    else:
                        resolved.append(flag)
                elif not flag.startswith("-I."):
                    resolved.append(flag)
            resolved.append(f"-I{build_root / Path(obj_rel).parent}")
            resolved.append(f"-I{sp.parent}")
            tasks.append((sp, op, resolved))

        def _one(task: tuple[Path, Path, list[str]]) -> Path:
            sp, op, ex = task
            if op.is_file() and op.stat().st_mtime >= sp.stat().st_mtime:
                return op
            proc = subprocess.run(
                [cc, *base_cflags, *ex, "-c", str(sp), "-o", str(op)],
                check=False,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"PIC OpenSSL compile failed for {sp.name}: {proc.stderr[:1000]}"
                )
            return op

        max_w = max(2, min(8, os.cpu_count() or 4))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            return list(pool.map(_one, tasks))

    c_objs = _compile_group(crypto_entries, ossl_pic / "obj_crypto")
    s_objs = _compile_group(ssl_entries, ossl_pic / "obj_ssl")
    _archive(LLVM_AR, out_lib / "libcrypto.a", c_objs)
    _archive(LLVM_AR, out_lib / "libssl.a", s_objs)
    return ossl_pic


def _prepare_cryptography_env() -> dict[str, str]:
    # cryptography-cffi/build.rs derives <prefix>/include/python3.15 from PYO3_CROSS_LIB_DIR.
    fake_root = RUST_WORK / "cryptography_pyroot"
    lib_dir = fake_root / "lib" / "python3.15"
    inc_link = fake_root / "include" / "python3.15"
    lib_dir.mkdir(parents=True, exist_ok=True)
    inc_link.parent.mkdir(parents=True, exist_ok=True)
    if not inc_link.exists():
        inc_link.symlink_to(CPY_ROOT / "Include")
    # Fail-closed non-POSIX stubs for the 4 socket-only functions absent in OPENSSL_NO_SOCK.
    no_sock_h = RUST_WORK / "cryptography_no_sock.h"
    no_sock_h.write_text(
        "#ifndef PARRU_CRYPTOGRAPHY_NO_SOCK_H\n"
        "#define PARRU_CRYPTOGRAPHY_NO_SOCK_H\n"
        "#include <stddef.h>\n"
        "typedef union bio_addr_st BIO_ADDR;\n"
        "typedef struct ssl_st SSL;\n"
        "static inline BIO_ADDR *BIO_ADDR_new(void) { return NULL; }\n"
        "static inline void BIO_ADDR_free(BIO_ADDR *ap) { (void)ap; }\n"
        "static inline int DTLSv1_listen(SSL *s, BIO_ADDR *client)"
        " { (void)s; (void)client; return -1; }\n"
        "static inline int SSL_set_fd(SSL *s, int fd) { (void)s; (void)fd; return 0; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    cflags = " ".join(
        [
            "--target=wasm64-unknown-unknown",
            "-nostdinc",
            f"-isystem {SYSROOT_INC}",
            f"-I{FREESTANDING_DIR}",
            f"-I{CPY_ROOT / 'Include'}",
            f"-I{CODECS_INC}",
            "-fPIC",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-ffreestanding",
            "-O2",
            "-include",
            "alloca.h",
            "-include",
            str(no_sock_h),
        ]
    )
    ossl_pic = _ensure_openssl_pic()
    return {
        "PYO3_PYTHON": str(REPO_ROOT / ".venv/bin/python"),
        "PYO3_CROSS_LIB_DIR": str(lib_dir),
        "OPENSSL_DIR": str(ossl_pic),
        "OPENSSL_LIB_DIR": str(ossl_pic / "lib"),
        "OPENSSL_INCLUDE_DIR": str(CODECS_INC),
        "OPENSSL_STATIC": "1",
        "OPENSSL_NO_VENDOR": "1",
        "CFLAGS_wasm64_unknown_unknown": cflags,
    }


def _entry(
    name: str,
    version: str,
    wasm: Path,
    imports: list[tuple[str, str, int]],
    exports: dict[str, int],
    extensions: list[list[str]],
    site_zip: dict[str, Any],
    *,
    lang: str,
    depends: list[str] | None = None,
    requires_dist: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "variant": "scalar",
        "wasm_path": str(wasm.relative_to(REPO_ROOT)),
        "wasm_size_bytes": wasm.stat().st_size,
        "wasm_sha256": _sha256_file(wasm),
        "isa_extensions": [],
        "depends": list(depends or []),
        "requires_dist": list(requires_dist or []),
        "extensions": extensions,
        "site_zip": site_zip,
        "import_count": len(imports),
        "export_count": len(exports),
        "lang": lang,
    }


# ---- Wave C: Real C & Rust/PyO3 Recipes ----


def build_time_machine(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("time-machine")
    src_root = _extract_tar(sdist, f"time_machine-{ver}")
    src_c = src_root / "src" / "_time_machine.c"
    compat_inc = WORK_DIR / "compat_inc_time_machine"
    compat_inc.mkdir(parents=True, exist_ok=True)
    # CPython's Include/cpython/pthread_stubs.h already defines pthread_mutex_t; keep
    # <pthread.h> empty and elide lock/unlock in the single-threaded Wasm64 guest.
    (compat_inc / "pthread.h").write_text(
        "/* parru single-threaded stub */\n#define PTHREAD_MUTEX_INITIALIZER { 0 }\n",
        encoding="utf-8",
    )
    patched_c = compat_inc / "_time_machine_st.c"
    patched_c.write_text(
        src_c.read_text(encoding="utf-8")
        .replace("pthread_mutex_lock(&patch_mutex);", "(void)patch_mutex;")
        .replace("pthread_mutex_unlock(&patch_mutex);", "(void)patch_mutex;"),
        encoding="utf-8",
    )
    flags = [*_base_cflags([compat_inc, src_root / "src"]), "-Wno-unused-function"]
    objs = _compile_sources(clang, "time_machine", [patched_c], flags)
    wasm, imps, exps = _link_pkg_wasm(
        "time_machine",
        objs,
        ["PyInit__time_machine"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "src" / "time_machine", "time_machine/")
    site_zip = _package_site_zip(
        "time_machine",
        "time-machine",
        ver,
        files,
        requires_dist=["python-dateutil"],
    )
    return _entry(
        "time_machine",
        ver,
        wasm,
        imps,
        exps,
        [["_time_machine", "PyInit__time_machine"]],
        site_zip,
        lang="c",
        requires_dist=["python-dateutil"],
    )


def build_hiredis(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("hiredis")
    src_root = _extract_tar(sdist, f"hiredis-{ver}")
    # Pure RESP2/RESP3 parser & command formatter: keep only non-socket hiredis helpers.
    gen_dir = WORK_DIR / "hiredis_gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    # Compile upstream vendor/hiredis/hiredis.c with --gc-sections? No, keep it clean:
    # extract only redisFormatCommandArgv (and its dependencies) via compiling hiredis.c
    # without network connect symbols by providing zero-socket link stubs if gc-sections keeps them.
    srcs = [
        src_root / "src" / "hiredis.c",
        src_root / "src" / "pack.c",
        src_root / "src" / "reader.c",
        src_root / "vendor" / "hiredis" / "alloc.c",
        src_root / "vendor" / "hiredis" / "hiredis.c",
        src_root / "vendor" / "hiredis" / "read.c",
        src_root / "vendor" / "hiredis" / "sds.c",
    ]
    # Remove unused socket/connect calls inside hiredis.c copy (zero POSIX net symbols).
    orig_hc = (src_root / "vendor" / "hiredis" / "hiredis.c").read_text(encoding="utf-8")
    if "redisContextConnectTcp" in orig_hc:
        # Try compiling vendor/hiredis/hiredis.c directly with --gc-sections first.
        pass
    flags = [*_base_cflags([src_root / "vendor", src_root / "src"]), "-std=c99"]
    objs = _compile_sources(clang, "hiredis", srcs, flags)
    wasm, imps, exps = _link_pkg_wasm(
        "hiredis",
        objs,
        ["PyInit_hiredis"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "hiredis", "hiredis/")
    site_zip = _package_site_zip("hiredis", "hiredis", ver, files)
    return _entry(
        "hiredis",
        ver,
        wasm,
        imps,
        exps,
        [["hiredis.hiredis", "PyInit_hiredis"]],
        site_zip,
        lang="c",
    )


def build_ijson(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("ijson")
    src_root = _extract_tar(sdist, f"ijson-{ver}")
    yajl_tar = SRC_CACHE / "yajl-2.1.0.tar.gz"
    if not yajl_tar.is_file():
        urllib.request.urlretrieve(
            "https://github.com/lloyd/yajl/archive/refs/tags/2.1.0.tar.gz", yajl_tar
        )
    yajl_root = _extract_tar(yajl_tar, "yajl-2.1.0")
    yajl_gen_inc = WORK_DIR / "yajl_inc"
    yajl_api_dst = yajl_gen_inc / "yajl"
    yajl_api_dst.mkdir(parents=True, exist_ok=True)
    for h in (yajl_root / "src" / "api").glob("*.h"):
        shutil.copy2(h, yajl_api_dst / h.name)
    (yajl_api_dst / "yajl_version.h").write_text(
        "#ifndef YAJL_VERSION_H_\n"
        "#define YAJL_VERSION_H_\n"
        "#include <yajl/yajl_common.h>\n"
        "#define YAJL_MAJOR 2\n"
        "#define YAJL_MINOR 1\n"
        "#define YAJL_MICRO 0\n"
        "#define YAJL_VERSION ((YAJL_MAJOR * 10000) + (YAJL_MINOR * 100) + YAJL_MICRO)\n"
        "int YAJL_API yajl_version(void);\n"
        "#endif\n",
        encoding="utf-8",
    )
    ext_dir = src_root / "src" / "ijson" / "backends" / "ext" / "_yajl2"
    yajl_srcs = [p for p in sorted((yajl_root / "src").glob("*.c")) if p.name != "yajl_version.c"]
    srcs = [*sorted(ext_dir.glob("*.c")), *yajl_srcs]
    flags = _base_cflags([ext_dir, yajl_gen_inc, yajl_root / "src"])
    objs = _compile_sources(clang, "ijson", srcs, flags)
    wasm, imps, exps = _link_pkg_wasm(
        "ijson",
        objs,
        ["PyInit__yajl2"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "src" / "ijson", "ijson/")
    site_zip = _package_site_zip("ijson", "ijson", ver, files)
    return _entry(
        "ijson",
        ver,
        wasm,
        imps,
        exps,
        [["ijson.backends._yajl2", "PyInit__yajl2"]],
        site_zip,
        lang="c",
    )


def build_argon2_cffi_bindings(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("argon2-cffi-bindings")
    src_root = _extract_tar(sdist, f"argon2_cffi_bindings-{ver}")
    arg_root = src_root / "extras" / "libargon2"
    srcs = [
        src_root / "src" / "_argon2_cffi_bindings" / "_ffi.c",
        arg_root / "src" / "argon2.c",
        arg_root / "src" / "blake2" / "blake2b.c",
        arg_root / "src" / "core.c",
        arg_root / "src" / "encoding.c",
        arg_root / "src" / "ref.c",
        arg_root / "src" / "thread.c",
    ]
    flags = [
        *_base_cflags([arg_root / "include", arg_root / "src"]),
        "-D_CFFI_NO_LIMITED_API=1",
        "-DARGON2_NO_THREADS=1",
        "-include",
        "alloca.h",
    ]
    objs = _compile_sources(clang, "argon2_cffi_bindings", srcs, flags)
    wasm, imps, exps = _link_pkg_wasm(
        "argon2_cffi_bindings",
        objs,
        ["PyInit__ffi"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "src" / "_argon2_cffi_bindings", "_argon2_cffi_bindings/")
    site_zip = _package_site_zip(
        "argon2_cffi_bindings",
        "argon2-cffi-bindings",
        ver,
        files,
        requires_dist=["cffi>=1.0.1"],
    )
    return _entry(
        "argon2_cffi_bindings",
        ver,
        wasm,
        imps,
        exps,
        [["_argon2_cffi_bindings._ffi", "PyInit__ffi"]],
        site_zip,
        lang="c",
        depends=["cffi"],
        requires_dist=["cffi>=1.0.1"],
    )


def _parse_libsodium_sources(makefile_am: Path, src_dir: Path) -> list[Path]:
    """Extract portable non-SIMD C source list from libsodium Makefile.am."""
    text = makefile_am.read_text(encoding="utf-8")
    out: list[Path] = []
    seen: set[str] = set()
    skip_markers = (
        "/aesni/",
        "/avx2/",
        "/avx512/",
        "/sse2/",
        "/sse41/",
        "/ssse3/",
        "/sandy2x/",
        "/armcrypto/",
        "/neon/",
        "_aesni",
        "_avx2",
        "_avx512",
        "_sse2",
        "_sse41",
        "_ssse3",
        "_armcrypto",
        "aes256gcm_armcrypto",
        "randombytes_sysrandom",
        "randombytes_nativeclient",
    )
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(("libsodium_la_SOURCES =", "libsodium_la_SOURCES +=")):
            in_block = True
            line = line.split("=", 1)[1].strip()
        if not in_block:
            continue
        if line.startswith(("#", "if ", "endif")) or line == "else":
            continue
        if line.startswith("libsodium_la_"):
            in_block = False
            continue
        tok = line.rstrip("\\").strip()
        if tok.endswith(".c") and not any(m in tok for m in skip_markers):
            cand = src_dir / tok
            if cand.is_file() and tok not in seen:
                seen.add(tok)
                out.append(cand)
        if not raw.rstrip().endswith("\\") and not tok:
            in_block = False
    return out


def build_pynacl(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("pynacl")
    src_root = _extract_tar(sdist, f"pynacl-{ver}")
    sodium_root = src_root / "src" / "libsodium"
    sodium_src = sodium_root / "src" / "libsodium"
    sodium_inc = sodium_src / "include"

    gen_dir = WORK_DIR / "libsodium_gen"
    (gen_dir / "sodium").mkdir(parents=True, exist_ok=True)
    ver_h = (sodium_inc / "sodium" / "version.h.in").read_text(encoding="utf-8")
    ver_h = (
        ver_h.replace("@VERSION@", "1.0.20")
        .replace("@SODIUM_LIBRARY_VERSION_MAJOR@", "26")
        .replace("@SODIUM_LIBRARY_VERSION_MINOR@", "2")
        .replace("@SODIUM_LIBRARY_MINIMAL_DEF@", "")
    )
    (gen_dir / "sodium" / "version.h").write_text(ver_h, encoding="utf-8")
    (gen_dir / "config.h").write_text(
        "#define HAVE_STDINT_H 1\n"
        "#define HAVE_STDLIB_H 1\n"
        "#define HAVE_STRING_H 1\n"
        "#define HAVE_STRINGS_H 1\n"
        "#define HAVE_UNISTD_H 1\n"
        "#define HAVE_INTTYPES_H 1\n"
        "#define HAVE_MEMSET 1\n"
        "#define HAVE_INLINE 1\n"
        "#define HAVE_SAFE_MEMCPY 1\n"
        "#define CONFIGURED 1\n"
        "#define NATIVE_LITTLE_ENDIAN 1\n"
        "#define SODIUM_STATIC 1\n",
        encoding="utf-8",
    )

    # Portable scalar randombytes backend routed to Parru Wasm64 getentropy().
    rb_c = gen_dir / "randombytes_parru.c"
    rb_c.write_text(
        '#include "randombytes.h"\n'
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "extern int getentropy(void *buf, size_t buflen);\n"
        'static const char *parru_impl_name(void) { return "sysrandom"; }\n'
        "static uint32_t parru_random(void) {\n"
        "    uint32_t v = 0;\n"
        "    getentropy(&v, sizeof(v));\n"
        "    return v;\n"
        "}\n"
        "static void parru_buf(void *const buf, const size_t size) {\n"
        "    unsigned char *p = (unsigned char *)buf;\n"
        "    size_t left = size;\n"
        "    while (left > 0) {\n"
        "        size_t chunk = left > 256 ? 256 : left;\n"
        "        getentropy(p, chunk);\n"
        "        p += chunk;\n"
        "        left -= chunk;\n"
        "    }\n"
        "}\n"
        "static void parru_stir(void) {}\n"
        "static int parru_close(void) { return 0; }\n"
        "const struct randombytes_implementation randombytes_sysrandom_implementation = {\n"
        "    parru_impl_name, parru_random, parru_stir, NULL, parru_buf, parru_close\n"
        "};\n",
        encoding="utf-8",
    )

    # Generate nacl/_sodium.c using host cffi (`emit_c_code`) against pynacl's own build.py.
    host_py = REPO_ROOT / ".venv" / "bin" / "python"
    gen_sodium_c = gen_dir / "_sodium.c"
    emit_script = (
        f"import runpy, sys\n"
        f"sys.path.insert(0, {str(src_root / 'src' / 'bindings')!r})\n"
        f"ns = runpy.run_path({str(src_root / 'src' / 'bindings' / 'build.py')!r})\n"
        f"ffi = ns['ffi']\n"
        f"ffi.emit_c_code({str(gen_sodium_c)!r})\n"
    )
    subprocess.run([str(host_py), "-c", emit_script], check=True)

    sodium_srcs = _parse_libsodium_sources(sodium_src / "Makefile.am", sodium_src)
    salsa_rb = sodium_src / "randombytes" / "internal" / "randombytes_internal_random.c"
    if salsa_rb.is_file() and salsa_rb not in sodium_srcs:
        sodium_srcs.append(salsa_rb)
    sodium_srcs = [
        p
        for p in sodium_srcs
        if "aegis" not in p.name or "soft" in p.name or "aead_aegis" in p.name
    ]
    all_srcs = [gen_sodium_c, rb_c, *sodium_srcs]

    flags = [
        *_base_cflags([gen_dir, gen_dir / "sodium", sodium_inc, sodium_inc / "sodium"]),
        "-DHAVE_CONFIG_H=1",
        "-DSODIUM_STATIC=1",
        "-D_CFFI_NO_LIMITED_API=1",
        "-DCONFIGURED=1",
        "-DNATIVE_LITTLE_ENDIAN=1",
        "-include",
        "alloca.h",
        "-Wno-everything",
    ]
    objs = _compile_sources(clang, "pynacl", all_srcs, flags)
    wasm, imps, exps = _link_pkg_wasm(
        "pynacl",
        objs,
        ["PyInit__sodium"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "src" / "nacl", "nacl/")
    site_zip = _package_site_zip(
        "pynacl",
        "pynacl",
        ver,
        files,
        requires_dist=["cffi>=1.4.1"],
    )
    return _entry(
        "pynacl",
        ver,
        wasm,
        imps,
        exps,
        [["nacl._sodium", "PyInit__sodium"]],
        site_zip,
        lang="c",
        depends=["cffi"],
        requires_dist=["cffi>=1.4.1"],
    )


def build_librt(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("librt")
    src_root = _extract_tar(sdist, f"librt-{ver}")
    # Compile all 6 pure-C librt submodules into one dylink.0 module with generic scalar base64.
    base64_stub = WORK_DIR / "librt_gen"
    base64_stub.mkdir(parents=True, exist_ok=True)
    stubs_c = base64_stub / "librt_base64_scalar_stubs.c"
    b64_dir = src_root / "base64"
    stub_lines = [
        f'#include "{b64_dir / "libbase64.h"}"',
        f'#include "{b64_dir / "codecs.h"}"',
    ]
    for arch in ("ssse3", "sse41", "sse42", "avx", "avx2", "avx512", "neon32", "neon64"):
        stub_lines.append(
            f"void base64_stream_encode_{arch} BASE64_ENC_PARAMS"
            " {{ base64_enc_stub(state, src, srclen, out, outlen); }}"
        )
        stub_lines.append(
            f"int base64_stream_decode_{arch} BASE64_DEC_PARAMS"
            " {{ return base64_dec_stub(state, src, srclen, out, outlen); }}"
        )
    stubs_c.write_text("\n".join(stub_lines) + "\n", encoding="utf-8")
    # Single-threaded Wasm64 guest: empty pthread.h shim (CPython provides pthread_stubs.h types),
    # and patch librt_random.c so pthread_key_create passes NULL (CPython's thread_pthread_stubs.h
    # calls Py_FatalError on any non-NULL destructor).
    (base64_stub / "pthread.h").write_text(
        "/* parru single-threaded stub */\n#define PTHREAD_MUTEX_INITIALIZER { 0 }\n",
        encoding="utf-8",
    )
    orig_rand_c = (src_root / "random" / "librt_random.c").read_text(encoding="utf-8")
    rand_anchor = "pthread_key_create(&tls_key, tls_rng_destructor)"
    if rand_anchor not in orig_rand_c:
        raise RuntimeError("expected pthread_key_create call not found in librt_random.c")
    patched_rand_c = base64_stub / "librt_random.c"
    patched_rand_c.write_text(
        orig_rand_c.replace(rand_anchor, "pthread_key_create(&tls_key, NULL)", 1),
        encoding="utf-8",
    )
    shared_srcs = [
        src_root / "init.c",
        src_root / "int_ops.c",
        src_root / "exc_ops.c",
        src_root / "pythonsupport.c",
        src_root / "getargsfast.c",
    ]
    ext_srcs = [
        *shared_srcs,
        src_root / "internal" / "librt_internal.c",
        src_root / "strings" / "librt_strings.c",
        src_root / "base64" / "librt_base64.c",
        src_root / "base64" / "lib.c",
        src_root / "base64" / "codec_choose.c",
        src_root / "base64" / "tables" / "tables.c",
        src_root / "base64" / "arch" / "generic" / "codec.c",
        stubs_c,
        src_root / "time" / "librt_time.c",
        patched_rand_c,
        *[p for p in sorted((src_root / "vecs").glob("*.c")) if p.name != "vec_template.c"],
    ]
    flags = [
        "-iquote",
        str(b64_dir),
        *_base_cflags(
            [
                base64_stub,
                src_root,
                src_root / "internal",
                src_root / "strings",
                src_root / "base64",
                src_root / "base64" / "arch" / "generic",
                src_root / "random",
                src_root / "vecs",
            ]
        ),
    ]
    objs = _compile_sources(clang, "librt", ext_srcs, flags)
    exts = [
        ["librt.internal", "PyInit_internal"],
        ["librt.strings", "PyInit_strings"],
        ["librt.base64", "PyInit_base64"],
        ["librt.vecs", "PyInit_vecs"],
        ["librt.time", "PyInit_time"],
        ["librt.random", "PyInit_random"],
    ]
    wasm, imps, exps = _link_pkg_wasm(
        "librt",
        objs,
        [sym for _, sym in exts],
        main_exports=main_exports,
    )
    # Create minimal librt package namespace (__init__.py + .pyi stubs from sdist if any).
    files: dict[str, bytes] = {"librt/__init__.py": b""}
    for sub in ("internal", "strings", "base64", "vecs", "time", "random"):
        pyi = src_root / sub / f"{sub}.pyi"
        if pyi.is_file():
            files[f"librt/{sub}.pyi"] = pyi.read_bytes()
    site_zip = _package_site_zip("librt", "librt", ver, files)
    return _entry("librt", ver, wasm, imps, exps, exts, site_zip, lang="c")


def _patch_ast_serialize(src_root: Path) -> None:
    toml = src_root / "Cargo.toml"
    txt = toml.read_text(encoding="utf-8")
    txt = txt.replace(', "pyo3/abi3t-py315"', "")
    toml.write_text(txt, encoding="utf-8")


def _patch_grimp_single_threaded(src_root: Path) -> None:
    """Replace 3 rayon parallel iterators with sequential iterators for single-threaded Wasm64."""
    for rel, old, new in [
        ("rust/src/import_scanning.rs", ".par_iter()", ".iter()"),
        ("rust/src/graph/higher_order_queries.rs", ".into_par_iter()", ".into_iter()"),
        ("rust/src/graph/mod.rs", ".par_bridge()\n", ""),
    ]:
        p = src_root / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8")
            p.write_text(txt.replace(old, new), encoding="utf-8")
    hq = src_root / "rust/src/graph/higher_order_queries.rs"
    if hq.is_file():
        txt = hq.read_text(encoding="utf-8")
        old_hq = (
            ".try_fold(\n"
            "                Vec::new,\n"
            "                |mut v: Vec<PackageDependency>,"
            " (from_package, to_package)| -> GrimpResult<_> {\n"
            "                    if let Some(dep) = self.find_illegal_dependencies(\n"
            "                        from_package,\n"
            "                        to_package,\n"
            "                        &all_layer_modules,\n"
            "                    )? {\n"
            "                        v.push(dep);\n"
            "                    }\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )\n"
            "            .try_reduce(\n"
            "                Vec::new,\n"
            "                |mut v: Vec<PackageDependency>, package_dependencies| {\n"
            "                    v.extend(package_dependencies);\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )"
        )
        new_hq = (
            ".try_fold(\n"
            "                Vec::new(),\n"
            "                |mut v: Vec<PackageDependency>,"
            " (from_package, to_package)| -> GrimpResult<_> {\n"
            "                    if let Some(dep) = self.find_illegal_dependencies(\n"
            "                        from_package,\n"
            "                        to_package,\n"
            "                        &all_layer_modules,\n"
            "                    )? {\n"
            "                        v.push(dep);\n"
            "                    }\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )"
        )
        hq.write_text(txt.replace(old_hq, new_hq), encoding="utf-8")
    gm = src_root / "rust/src/graph/mod.rs"
    if gm.is_file():
        txt = gm.read_text(encoding="utf-8")
        old_gm = (
            "                        .try_fold(\n"
            "                Vec::new,\n"
            "                |mut v: Vec<PyPackageDependency>, levels| -> GrimpResult<_> {\n"
            "                    v.extend(self._graph."
            "find_illegal_dependencies_for_layers(&levels)?);\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )\n"
            "            .try_reduce(\n"
            "                Vec::new,\n"
            "                |mut v: Vec<PyPackageDependency>, package_dependencies| {\n"
            "                    v.extend(package_dependencies);\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )?;"
        )
        new_gm = (
            "            .try_fold(\n"
            "                Vec::new(),\n"
            "                |mut v: Vec<PyPackageDependency>, levels| -> GrimpResult<_> {\n"
            "                    v.extend(self._graph."
            "find_illegal_dependencies_for_layers(&levels)?);\n"
            "                    Ok(v)\n"
            "                },\n"
            "            )?;"
        )
        gm.write_text(txt.replace(old_gm, new_gm), encoding="utf-8")
    for rel in (
        "rust/src/import_scanning.rs",
        "rust/src/graph/higher_order_queries.rs",
        "rust/src/graph/mod.rs",
    ):
        p = src_root / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8")
            p.write_text(txt.replace("use rayon::prelude::*;\n", ""), encoding="utf-8")
    # Pin get-size2 and compact_str to match ruff 0.15.20 (grimp's Cargo.lock versions).
    toml = src_root / "rust" / "Cargo.toml"
    if toml.is_file():
        txt = toml.read_text(encoding="utf-8")
        if "get-size2 =" not in txt:
            txt = txt.replace(
                "[dependencies]\n",
                '[dependencies]\nget-size2 = "=0.10.1"\ncompact_str = "=0.9.1"\n',
                1,
            )
            toml.write_text(txt, encoding="utf-8")


def _patch_libcst_single_threaded(src_root: Path) -> None:
    """Avoid stacker native asm on wasm64 by relying on Parru's 8 MiB stack."""
    toml = src_root / "native" / "libcst" / "Cargo.toml"
    if toml.is_file():
        txt = toml.read_text(encoding="utf-8")
        txt = txt.replace(
            'ruff_python_parser = { version = "0.0.21", features = ["stacker"] }',
            'ruff_python_parser = { version = "0.0.21" }',
        )
        toml.write_text(txt, encoding="utf-8")


RECIPES: dict[str, Any] = {
    # Wave A: C / Cython / C++
    "markupsafe": ("c", build_markupsafe),
    "pyyaml": ("c", build_pyyaml),
    "cffi": ("c", build_cffi),
    "regex": ("c", build_regex),
    "msgpack": ("c", build_msgpack),
    "google_crc32c": ("c", build_google_crc32c),
    "brotli": ("c", build_brotli),
    "msgspec": ("c", build_msgspec),
    "tornado": ("c", build_tornado),
    # Wave B: Rust / PyO3
    "rpds_py": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "rpds_py",
            "rpds-py",
            "PyInit_rpds",
            "rpds",
            "",
            "",
            "",
            me,
            pyo3_patch_ver="0.29.3",
            single_module_pyi="rpds.pyi",
        ),
    ),
    "jiter": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "jiter",
            "jiter",
            "PyInit_jiter",
            "jiter",
            "crates/jiter-python",
            "",
            "",
            me,
            upstream_features=["extension-module"],
            pyo3_patch_ver="0.30.1",
            single_module_pyi="crates/jiter-python/jiter.pyi",
        ),
    ),
    "cbor2": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "cbor2",
            "cbor2",
            "PyInit__cbor2",
            "cbor2._cbor2",
            "rust",
            "python/cbor2",
            "cbor2/",
            me,
            pyo3_patch_ver="0.30.1",
        ),
    ),
    "bcrypt": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "bcrypt",
            "bcrypt",
            "PyInit__bcrypt",
            "bcrypt._bcrypt",
            "src/_bcrypt",
            "src/bcrypt",
            "bcrypt/",
            me,
            abi3=True,
            upstream_features=["extension-module"],
            pyo3_patch_ver="0.30.1",
        ),
    ),
    "pydantic_core": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "pydantic_core",
            "pydantic-core",
            "PyInit__pydantic_core",
            "pydantic_core._pydantic_core",
            "",
            "python/pydantic_core",
            "pydantic_core/",
            me,
            requires_dist=["typing-extensions>=4.12.2"],
            pyo3_patch_ver="0.30.1",
        ),
    ),
    "orjson": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "orjson",
            "orjson",
            "PyInit_orjson",
            "orjson.orjson",
            "",
            "pysrc/orjson",
            "orjson/",
            me,
            pyo3_patch_ver=None,
            pre_build_hook=_patch_orjson_scalar_build_rs,
            use_shim=False,
        ),
    ),
    "tiktoken": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "tiktoken",
            "tiktoken",
            "PyInit__tiktoken",
            "tiktoken._tiktoken",
            "",
            "tiktoken",
            "tiktoken/",
            me,
            upstream_features=["python"],
            depends=["regex"],
            requires_dist=["regex>=2022.1.18", "requests>=2.26.0"],
            pyo3_patch_ver="0.29.3",
            extra_py_trees=[("tiktoken_ext", "tiktoken_ext/")],
        ),
    ),
    "cryptography": (
        "rust",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "cryptography",
            "cryptography",
            "PyInit__rust",
            "cryptography.hazmat.bindings._rust",
            "src/rust",
            "src/cryptography",
            "cryptography/",
            me,
            abi3=True,
            depends=["cffi"],
            requires_dist=["cffi>=2.0.0"],
            extra_env=_prepare_cryptography_env(),
            extra_links=[
                WORK_DIR / "openssl-pic/lib/libssl.a",
                WORK_DIR / "openssl-pic/lib/libcrypto.a",
            ],
            getrandom_v2_custom=True,
            pyo3_patch_ver="0.30.1",
            pre_build_hook=_patch_cryptography_gil_abi,
        ),
    ),
    # Wave C: Pure C + Rust/PyO3
    "time_machine": ("wave_c", build_time_machine),
    "hiredis": ("wave_c", build_hiredis),
    "ijson": ("wave_c", build_ijson),
    "argon2_cffi_bindings": ("wave_c", build_argon2_cffi_bindings),
    "pynacl": ("wave_c", build_pynacl),
    "librt": ("wave_c", build_librt),
    "hypothesis": (
        "wave_c",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "hypothesis",
            "hypothesis",
            "PyInit__native",
            "hypothesis._native",
            "rust",
            "src/hypothesis",
            "hypothesis/",
            me,
            abi3=True,
            upstream_features=["abi3"],
            pyo3_patch_ver="0.30.1",
            requires_dist=["sortedcontainers<3.0.0,>=2.1.0"],
            extra_py_trees=[
                ("src/_hypothesis_globals.py", "_hypothesis_globals.py"),
                ("src/_hypothesis_pytestplugin.py", "_hypothesis_pytestplugin.py"),
                ("src/_hypothesis_ftz_detector.py", "_hypothesis_ftz_detector.py"),
            ],
        ),
    ),
    "ast_serialize": (
        "wave_c",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "ast_serialize",
            "ast-serialize",
            "PyInit_ast_serialize",
            "ast_serialize",
            "",
            "",
            "",
            me,
            abi3=True,
            upstream_features=["stable-abi", "singlethreaded"],
            getrandom_v2_custom=True,
            pyo3_patch_ver="0.29.3",
            pre_build_hook=_patch_ast_serialize,
            single_module_pyi="ast_serialize.pyi",
        ),
    ),
    "libcst": (
        "wave_c",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "libcst",
            "libcst",
            "PyInit_native",
            "libcst.native",
            "native/libcst",
            "libcst",
            "libcst/",
            me,
            upstream_features=["py"],
            pyo3_patch_ver="0.29.3",
            pre_build_hook=_patch_libcst_single_threaded,
        ),
    ),
    "grimp": (
        "wave_c",
        lambda _clang, me: _build_rust_pyo3_recipe(
            "grimp",
            "grimp",
            "PyInit__rustgrimp",
            "grimp._rustgrimp",
            "rust",
            "src/grimp",
            "grimp/",
            me,
            upstream_features=["extension-module"],
            getrandom_v2_custom=True,
            pyo3_patch_ver="0.29.3",
            pre_build_hook=_patch_grimp_single_threaded,
        ),
    ),
    # Wave D: Flagship Heavyweights (XML, Imaging, DataFrames, Constraint Solver)
    "lxml": ("wave_d", lambda clang, me: build_lxml(clang, me)),
    "pillow": ("wave_d", lambda clang, me: build_pillow(clang, me)),
    "polars_runtime_32": ("wave_d", lambda _clang, me: build_polars_runtime_32(me)),
    "polars_runtime_64": ("wave_d", lambda _clang, me: build_polars_runtime_64(me)),
    "pandas": ("wave_d", lambda clang, me: build_pandas(clang, me)),
    "kiwisolver": ("wave_d", lambda clang, me: build_kiwisolver(clang, me)),
    # Wave D (L4-OS EH / Continuation / freestanding libc++):
    "rapidfuzz": ("wave_d", lambda clang, me: build_rapidfuzz(clang, me)),
    "contourpy": ("wave_d", lambda clang, me: build_contourpy(clang, me)),
    "matplotlib": ("wave_d", lambda clang, me: build_matplotlib(clang, me)),
    "greenlet": ("wave_d", lambda clang, me: build_greenlet(clang, me)),
}


# ---- Wave D: Flagship C & Rust Heavyweights ----


def _ensure_libxml2_and_libxslt_pic(clang: str) -> tuple[list[Path], list[Path], list[Path]]:
    """Build scalar `-fPIC` libxml2-2.13.5 + libxslt-1.1.42 + libexslt static archives."""
    xml_tar = SRC_CACHE / "libxml2-2.13.5.tar.xz"
    xslt_tar = SRC_CACHE / "libxslt-1.1.42.tar.xz"
    xml_root = EXTRACT_DIR / "libxml2-2.13.5"
    xslt_root = EXTRACT_DIR / "libxslt-1.1.42"
    if not xml_root.is_dir():
        with tarfile.open(xml_tar, "r:xz") as tf:
            tf.extractall(EXTRACT_DIR, filter="data")
    if not xslt_root.is_dir():
        with tarfile.open(xslt_tar, "r:xz") as tf:
            tf.extractall(EXTRACT_DIR, filter="data")

    gen_dir = WORK_DIR / "xml_gen"
    (gen_dir / "libxml").mkdir(parents=True, exist_ok=True)
    (gen_dir / "libxslt").mkdir(parents=True, exist_ok=True)
    (gen_dir / "libexslt").mkdir(parents=True, exist_ok=True)

    # Render libxml/xmlversion.h (non-POSIX scalar: no threads/HTTP/FTP/iconv/ICU/LZMA/modules).
    xmlver_in = (xml_root / "include" / "libxml" / "xmlversion.h.in").read_text(encoding="utf-8")
    xml_subs = {
        "@VERSION@": "2.13.5",
        "@LIBXML_VERSION_NUMBER@": "21305",
        "@LIBXML_VERSION_EXTRA@": "",
        "@MODULE_EXTENSION@": ".wasm",
        "@WITH_THREADS@": "0",
        "@WITH_THREAD_ALLOC@": "0",
        "@WITH_FTP@": "0",
        "@WITH_HTTP@": "0",
        "@WITH_ICONV@": "0",
        "@WITH_ICU@": "0",
        "@WITH_LZMA@": "0",
        "@WITH_MODULES@": "0",
        "@WITH_DEBUG@": "0",
        "@WITH_TREE@": "1",
        "@WITH_OUTPUT@": "1",
        "@WITH_PUSH@": "1",
        "@WITH_READER@": "1",
        "@WITH_PATTERN@": "1",
        "@WITH_WRITER@": "1",
        "@WITH_SAX1@": "1",
        "@WITH_VALID@": "1",
        "@WITH_HTML@": "1",
        "@WITH_LEGACY@": "1",
        "@WITH_C14N@": "1",
        "@WITH_CATALOG@": "1",
        "@WITH_XPATH@": "1",
        "@WITH_XPTR@": "1",
        "@WITH_XPTR_LOCS@": "1",
        "@WITH_XINCLUDE@": "1",
        "@WITH_ISO8859X@": "1",
        "@WITH_REGEXPS@": "1",
        "@WITH_SCHEMAS@": "1",
        "@WITH_SCHEMATRON@": "1",
        "@WITH_ZLIB@": "0",
    }
    for k, v in xml_subs.items():
        xmlver_in = xmlver_in.replace(k, v)
    (gen_dir / "libxml" / "xmlversion.h").write_text(xmlver_in, encoding="utf-8")
    (gen_dir / "config.h").write_text(
        "#define HAVE_STDINT_H 1\n"
        "#define HAVE_STDLIB_H 1\n"
        "#define HAVE_STRING_H 1\n"
        "#define HAVE_STRINGS_H 1\n"
        "#define HAVE_UNISTD_H 1\n"
        "#define HAVE_FCNTL_H 1\n"
        "#define HAVE_SYS_STAT_H 1\n"
        "#define HAVE_SYS_TYPES_H 1\n"
        "#define HAVE_TIME_H 1\n"
        "#define HAVE_SYS_TIME_H 1\n"
        "#define HAVE_LIMITS_H 1\n"
        "#define HAVE_FLOAT_H 1\n"
        "#define HAVE_MATH_H 1\n"
        "#define HAVE_INTTYPES_H 1\n"
        "#define HAVE_SNPRINTF 1\n"
        "#define HAVE_VSNPRINTF 1\n"
        "#define HAVE_GETTIMEOFDAY 1\n"
        "#define HAVE_STAT 1\n"
        "#define HAVE_ISNAN 1\n"
        "#define HAVE_ISINF 1\n"
        "#define HAVE_STRFTIME 1\n"
        "#define HAVE_LOCALTIME 1\n"
        "#define HAVE_GMTIME 1\n"
        "#define HAVE_RAND_R 0\n"
        '#define XML_SYSCONFDIR "/etc"\n'
        '#define XML_XML_DEFAULT_CATALOG "file:///etc/xml/catalog"\n'
        "#define LIBXML_STATIC 1\n"
        "#define LIBXSLT_STATIC 1\n"
        "#define LIBEXSLT_STATIC 1\n"
        "#define HAVE_VA_COPY 1\n"
        '#define PACKAGE_VERSION "2.13.5"\n'
        '#define VERSION "1.1.42"\n',
        encoding="utf-8",
    )

    # Render libxslt/xsltconfig.h and libexslt/exsltconfig.h.
    xsltcfg = (xslt_root / "libxslt" / "xsltconfig.h.in").read_text(encoding="utf-8")
    for k, v in {
        "@VERSION@": "1.1.42",
        "@LIBXSLT_VERSION_NUMBER@": "10142",
        "@LIBXSLT_VERSION_EXTRA@": "",
        "@LIBXSLT_DEFAULT_PLUGINS_PATH@": "/lib/libxslt-plugins",
        "@WITH_DEBUGGER@": "0",
        "@WITH_MODULES@": "0",
        "@WITH_PROFILER@": "1",
        "@WITH_TRIO@": "0",
        "@WITH_XSLT_DEBUG@": "0",
    }.items():
        xsltcfg = xsltcfg.replace(k, v)
    (gen_dir / "libxslt" / "xsltconfig.h").write_text(xsltcfg, encoding="utf-8")

    exsltcfg = (xslt_root / "libexslt" / "exsltconfig.h.in").read_text(encoding="utf-8")
    for k, v in {
        "@LIBEXSLT_VERSION@": "0.8.23",
        "@LIBEXSLT_VERSION_NUMBER@": "823",
        "@LIBEXSLT_VERSION_EXTRA@": "",
        "@WITH_CRYPTO@": "0",
    }.items():
        exsltcfg = exsltcfg.replace(k, v)
    (gen_dir / "libexslt" / "exsltconfig.h").write_text(exsltcfg, encoding="utf-8")

    xml_inc = [gen_dir, xml_root / "include", xslt_root, CODECS_INC]
    xml_srcs = [
        xml_root / name
        for name in (
            "buf.c",
            "chvalid.c",
            "dict.c",
            "entities.c",
            "encoding.c",
            "error.c",
            "globals.c",
            "hash.c",
            "list.c",
            "parser.c",
            "parserInternals.c",
            "SAX2.c",
            "threads.c",
            "tree.c",
            "uri.c",
            "valid.c",
            "xmlIO.c",
            "xmlmemory.c",
            "xmlstring.c",
            "c14n.c",
            "catalog.c",
            "HTMLparser.c",
            "HTMLtree.c",
            "legacy.c",
            "SAX.c",
            "xmlsave.c",
            "pattern.c",
            "xmlreader.c",
            "xmlregexp.c",
            "xmlunicode.c",
            "relaxng.c",
            "xmlschemas.c",
            "xmlschemastypes.c",
            "schematron.c",
            "xmlwriter.c",
            "xinclude.c",
            "xpath.c",
            "xlink.c",
            "xpointer.c",
        )
        if (xml_root / name).is_file()
    ]
    xslt_srcs = [
        xslt_root / "libxslt" / name
        for name in (
            "attrvt.c",
            "xslt.c",
            "xsltlocale.c",
            "xsltutils.c",
            "pattern.c",
            "templates.c",
            "variables.c",
            "keys.c",
            "numbers.c",
            "extensions.c",
            "extra.c",
            "functions.c",
            "namespaces.c",
            "imports.c",
            "attributes.c",
            "documents.c",
            "preproc.c",
            "transform.c",
            "security.c",
        )
    ]
    exslt_srcs = [
        xslt_root / "libexslt" / name
        for name in (
            "exslt.c",
            "common.c",
            "crypto.c",
            "math.c",
            "sets.c",
            "functions.c",
            "strings.c",
            "date.c",
            "saxon.c",
            "dynamic.c",
        )
    ]
    cflags_lib = [
        *_base_cflags(xml_inc),
        "-DHAVE_CONFIG_H=1",
        "-DLIBXML_STATIC=1",
        "-DLIBXSLT_STATIC=1",
        "-DLIBEXSLT_STATIC=1",
        "-D_GNU_SOURCE=1",
        "-Wno-everything",
    ]
    xml_objs = _compile_sources(clang, "libxml2_pic", xml_srcs, [*cflags_lib, f"-I{xml_root}"])
    xslt_objs = _compile_sources(
        clang,
        "libxslt_pic",
        [*xslt_srcs, *exslt_srcs],
        [*cflags_lib, f"-I{xslt_root / 'libxslt'}", f"-I{xslt_root / 'libexslt'}"],
    )
    return xml_objs, xslt_objs, xml_inc


def build_lxml(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("lxml")
    src_root = _extract_tar(sdist, f"lxml-{ver}")
    xml_objs, xslt_objs, xml_inc = _ensure_libxml2_and_libxslt_pic(clang)
    lxml_src = src_root / "src" / "lxml"
    ext_srcs = [
        lxml_src / "etree.c",
        lxml_src / "objectify.c",
        lxml_src / "_elementpath.c",
        lxml_src / "builder.c",
        lxml_src / "sax.c",
        lxml_src / "html" / "diff.c",
        lxml_src / "html" / "_difflib.c",
    ]
    # Give each Cython module its own compile pass only if duplicate static helper symbols exist;
    # Cython emits static helpers so single link normally succeeds cleanly.
    flags = [
        *_base_cflags([*xml_inc, lxml_src, lxml_src / "includes"]),
        "-DLIBXML_STATIC=1",
        "-DLIBXSLT_STATIC=1",
        "-DLIBEXSLT_STATIC=1",
        "-DCYTHON_CLINE_IN_TRACEBACK=0",
        "-Wno-everything",
    ]
    lxml_objs = _compile_sources(clang, "lxml", ext_srcs, flags)
    exts = [
        ["lxml.etree", "PyInit_etree"],
        ["lxml.objectify", "PyInit_objectify"],
        ["lxml._elementpath", "PyInit__elementpath"],
        ["lxml.builder", "PyInit_builder"],
        ["lxml.sax", "PyInit_sax"],
        ["lxml.html.diff", "PyInit_diff"],
        ["lxml.html._difflib", "PyInit__difflib"],
    ]
    wasm, imps, exps = _link_pkg_wasm(
        "lxml",
        [*lxml_objs, *xslt_objs, *xml_objs],
        [sym for _, sym in exts],
        main_exports=main_exports,
    )
    files = _collect_py_tree(lxml_src, "lxml/")
    site_zip = _package_site_zip("lxml", "lxml", ver, files)
    return _entry("lxml", ver, wasm, imps, exps, exts, site_zip, lang="cython+c")


def _ensure_pillow_c_libs_pic(clang: str) -> tuple[list[Path], list[Path]]:
    """Build scalar `-fPIC` jpeg-9f, libpng-1.6.44, and freetype-2.13.3 objects."""
    jpg_root = EXTRACT_DIR / "jpeg-9f"
    png_root = EXTRACT_DIR / "libpng-1.6.44"
    ft_root = EXTRACT_DIR / "freetype-2.13.3"

    gen_dir = WORK_DIR / "pillow_libs_gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    (gen_dir / "memory.h").write_text("#include <string.h>\n", encoding="utf-8")
    # jpeg-9f jconfig.h from jconfig.txt (pure ANSI C, no-backing-store jmemnobs.c).
    jcfg = (jpg_root / "jconfig.txt").read_text(encoding="utf-8")
    jcfg = jcfg.replace("#undef HAVE_PROTOTYPES", "#define HAVE_PROTOTYPES 1")
    jcfg = jcfg.replace("#undef HAVE_UNSIGNED_CHAR", "#define HAVE_UNSIGNED_CHAR 1")
    jcfg = jcfg.replace("#undef HAVE_UNSIGNED_SHORT", "#define HAVE_UNSIGNED_SHORT 1")
    jcfg = jcfg.replace("#undef HAVE_STDDEF_H", "#define HAVE_STDDEF_H 1")
    jcfg = jcfg.replace("#undef HAVE_STDLIB_H", "#define HAVE_STDLIB_H 1")
    (gen_dir / "jconfig.h").write_text(jcfg, encoding="utf-8")
    jpg_names = (
        "jaricom.c",
        "jcapimin.c",
        "jcapistd.c",
        "jcarith.c",
        "jccoefct.c",
        "jccolor.c",
        "jcdctmgr.c",
        "jchuff.c",
        "jcinit.c",
        "jcmainct.c",
        "jcmarker.c",
        "jcmaster.c",
        "jcomapi.c",
        "jcparam.c",
        "jcprepct.c",
        "jcsample.c",
        "jctrans.c",
        "jdapimin.c",
        "jdapistd.c",
        "jdarith.c",
        "jdatadst.c",
        "jdatasrc.c",
        "jdcoefct.c",
        "jdcolor.c",
        "jddctmgr.c",
        "jdhuff.c",
        "jdinput.c",
        "jdmainct.c",
        "jdmarker.c",
        "jdmaster.c",
        "jdmerge.c",
        "jdpostct.c",
        "jdsample.c",
        "jdtrans.c",
        "jerror.c",
        "jfdctflt.c",
        "jfdctfst.c",
        "jfdctint.c",
        "jidctflt.c",
        "jidctfst.c",
        "jidctint.c",
        "jquant1.c",
        "jquant2.c",
        "jutils.c",
        "jmemmgr.c",
        "jmemnobs.c",
    )
    jpg_objs = _compile_sources(
        clang,
        "libjpeg_pic",
        [jpg_root / n for n in jpg_names],
        [*_base_cflags([gen_dir, jpg_root]), "-Wno-everything"],
    )

    # libpng-1.6.44 (prebuilt pnglibconf.h, zero SIMD, uses core zlib).
    shutil.copy2(png_root / "scripts" / "pnglibconf.h.prebuilt", gen_dir / "pnglibconf.h")
    png_srcs = [p for p in sorted(png_root.glob("*.c")) if p.name not in ("example.c", "pngtest.c")]
    png_objs = _compile_sources(
        clang,
        "libpng_pic",
        png_srcs,
        [
            *_base_cflags([gen_dir, png_root, CODECS_INC]),
            "-DPNG_ARM_NEON_OPT=0",
            "-DPNG_POWERPC_VSX_OPT=0",
            "-DPNG_INTEL_SSE_OPT=0",
            "-DPNG_MIPS_MSA_OPT=0",
            "-Wno-everything",
        ],
    )

    # freetype-2.13.3 (minimal modular C build with zlib, no harfbuzz/brotli/png dependency).
    ft_srcs = [
        ft_root / "src/autofit/autofit.c",
        ft_root / "src/base/ftbase.c",
        ft_root / "src/base/ftbbox.c",
        ft_root / "src/base/ftbdf.c",
        ft_root / "src/base/ftbitmap.c",
        ft_root / "src/base/ftcid.c",
        ft_root / "src/base/ftdebug.c",
        ft_root / "src/base/ftfstype.c",
        ft_root / "src/base/ftgasp.c",
        ft_root / "src/base/ftglyph.c",
        ft_root / "src/base/ftgxval.c",
        ft_root / "src/base/ftinit.c",
        ft_root / "src/base/ftmm.c",
        ft_root / "src/base/ftotval.c",
        ft_root / "src/base/ftpatent.c",
        ft_root / "src/base/ftpfr.c",
        ft_root / "src/base/ftstroke.c",
        ft_root / "src/base/ftsynth.c",
        ft_root / "src/base/ftsystem.c",
        ft_root / "src/base/fttype1.c",
        ft_root / "src/base/ftwinfnt.c",
        ft_root / "src/bdf/bdf.c",
        ft_root / "src/cff/cff.c",
        ft_root / "src/cid/type1cid.c",
        ft_root / "src/gzip/ftgzip.c",
        ft_root / "src/lzw/ftlzw.c",
        ft_root / "src/pcf/pcf.c",
        ft_root / "src/pfr/pfr.c",
        ft_root / "src/psaux/psaux.c",
        ft_root / "src/pshinter/pshinter.c",
        ft_root / "src/psnames/psnames.c",
        ft_root / "src/raster/raster.c",
        ft_root / "src/sdf/sdf.c",
        ft_root / "src/sfnt/sfnt.c",
        ft_root / "src/smooth/smooth.c",
        ft_root / "src/svg/svg.c",
        ft_root / "src/truetype/truetype.c",
        ft_root / "src/type1/type1.c",
        ft_root / "src/type42/type42.c",
        ft_root / "src/winfonts/winfnt.c",
    ]
    ft_objs = _compile_sources(
        clang,
        "freetype_pic",
        [p for p in ft_srcs if p.is_file()],
        [
            *_base_cflags([ft_root / "include", CODECS_INC]),
            "-DFT2_BUILD_LIBRARY=1",
            "-DFT_CONFIG_OPTION_SYSTEM_ZLIB=1",
            "-Wno-everything",
        ],
    )
    inc_dirs = [gen_dir, jpg_root, png_root, ft_root / "include", CODECS_INC]
    return [*jpg_objs, *png_objs, *ft_objs], inc_dirs


def build_pillow(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    ver, sdist, _ = _download_sdist("pillow")
    src_root = _extract_tar(sdist, f"pillow-{ver}")
    lib_objs, lib_incs = _ensure_pillow_c_libs_pic(clang)

    setup_txt = (src_root / "setup.py").read_text(encoding="utf-8")
    m = re.search(r"_LIB_IMAGING\s*=\s*\((.*?)\)", setup_txt, re.DOTALL)
    lib_img_names = re.findall(r'"([^"]+)"', m.group(1)) if m else []
    gen_dir = WORK_DIR / "pillow_libs_gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    zsolo_helpers = (
        "\n#include <stdlib.h>\n"
        "static voidpf parru_pillow_zalloc(voidpf opaque, uInt items, uInt size) {\n"
        "    (void)opaque;\n"
        "    return (voidpf)calloc((size_t)items, (size_t)size);\n"
        "}\n"
        "static void parru_pillow_zfree(voidpf opaque, voidpf address) {\n"
        "    (void)opaque;\n"
        "    free(address);\n"
        "}\n"
    )
    zip_patched: list[Path] = []
    for zname in ("ZipEncode.c", "ZipDecode.c"):
        zsrc = (src_root / "src" / "libImaging" / zname).read_text(encoding="utf-8")
        zsrc = zsrc.replace('#include "ZipCodecs.h"', '#include "ZipCodecs.h"\n' + zsolo_helpers, 1)
        zsrc = zsrc.replace("(alloc_func)0", "parru_pillow_zalloc")
        zsrc = zsrc.replace("(alloc_func)NULL", "parru_pillow_zalloc")
        zsrc = zsrc.replace("(free_func)0", "parru_pillow_zfree")
        zsrc = zsrc.replace("(free_func)NULL", "parru_pillow_zfree")
        zout = gen_dir / zname
        zout.write_text(zsrc, encoding="utf-8")
        zip_patched.append(zout)

    imaging_srcs = [
        src_root / "src" / "_imaging.c",
        src_root / "src" / "libImaging" / "Mode.c",
        *[
            src_root / "src" / f"{n}.c"
            for n in ("decode", "encode", "map", "display", "outline", "path")
        ],
        *[
            src_root / "src" / "libImaging" / f"{n}.c"
            for n in lib_img_names
            if n not in ("ZipEncode", "ZipDecode")
        ],
        *zip_patched,
        src_root / "src" / "_imagingft.c",
        src_root / "src" / "_imagingmath.c",
        src_root / "src" / "_imagingmorph.c",
    ]
    imaging_srcs = [p for p in imaging_srcs if p.is_file()]
    flags = [
        *_base_cflags([*lib_incs, src_root / "src", src_root / "src" / "libImaging"]),
        "-DHAVE_LIBJPEG=1",
        "-DHAVE_LIBZ=1",
        "-DHAVE_FREETYPE=1",
        '-DPILLOW_VERSION="' + ver + '"',
        "-Wno-everything",
    ]
    objs = _compile_sources(clang, "pillow", imaging_srcs, flags)
    exts = [
        ["PIL._imaging", "PyInit__imaging"],
        ["PIL._imagingft", "PyInit__imagingft"],
        ["PIL._imagingmath", "PyInit__imagingmath"],
        ["PIL._imagingmorph", "PyInit__imagingmorph"],
    ]
    wasm, imps, exps = _link_pkg_wasm(
        "pillow",
        [*objs, *lib_objs],
        [sym for _, sym in exts],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "src" / "PIL", "PIL/")
    site_zip = _package_site_zip("pillow", "pillow", ver, files)
    return _entry("pillow", ver, wasm, imps, exps, exts, site_zip, lang="c")


def _build_polars_runtime(main_exports: dict[str, int], *, bits: Literal[32, 64]) -> dict[str, Any]:
    """Build Rust/PyO3 polars-runtime-{32,64}==2.2.0 on Polars's wasm single-thread runtime."""
    pkg_name = f"polars-runtime-{bits}"
    bundle_name = f"polars_runtime_{bits}"
    py_pkg = f"_polars_runtime_{bits}"
    ver, sdist, _ = _download_sdist(pkg_name)
    src_root = _extract_tar(sdist, f"{bundle_name}-{ver}")
    rt_dir = src_root / "py-polars" / "runtime" / pkg_name
    py_crate = src_root / "crates" / "polars-python"

    # Ensure build.rs finds a `_polars_runtime_{32,64}` folder above rt_dir.
    rt_py_dir = src_root / py_pkg
    rt_py_dir.mkdir(parents=True, exist_ok=True)
    if not (rt_py_dir / "__init__.py").is_file():
        (rt_py_dir / "__init__.py").write_text(
            "from .build_feature_flags import BUILD_FEATURE_FLAGS\n"
            "__all__ = ['BUILD_FEATURE_FLAGS']\n",
            encoding="utf-8",
        )

    # Strip abi3t-py315, allocator, parquet_kms (aws-lc-rs C/asm), and non-scalar features.
    rt_toml = rt_dir / "Cargo.toml"
    rt_txt = rt_toml.read_text(encoding="utf-8")
    rt_txt = rt_txt.replace(', "abi3t-py315"', "")
    rt_txt = rt_txt.replace('"allocator", ', "")
    rt_txt = rt_txt.replace('"iejoin", ', "")
    rt_txt = rt_txt.replace('crate-type = ["cdylib"]', 'crate-type = ["rlib"]')
    rt_txt = rt_txt.replace('default = ["full", "nightly"]', "default = []")
    rt_toml.write_text(rt_txt, encoding="utf-8")

    pp_toml = py_crate / "Cargo.toml"
    pp_txt = pp_toml.read_text(encoding="utf-8")
    pp_txt = pp_txt.replace(', "abi3t-py315"', "")
    pp_txt = pp_txt.replace('  "polars-io/parquet_kms",\n', "")
    pp_txt = pp_txt.replace('  "dep:parquet-key-management",\n', "")
    pp_txt = pp_txt.replace('  "asof_join",\n', "")
    pp_toml.write_text(pp_txt, encoding="utf-8")

    # Strip streaming from parquet/json/scan_lines/ipc/csv and drop wasm_js/js browser bindings.
    polars_toml = src_root / "crates" / "polars" / "Cargo.toml"
    pt = polars_toml.read_text(encoding="utf-8")
    pt = pt.replace('  "streaming",\n', "")
    pt = pt.replace('getrandom = { version = "0.4", features = ["wasm_js"] }\n', "")
    pt = pt.replace(
        'old_getrandom = { version = "0.2", features = ["js"], package = "getrandom" }',
        'old_getrandom = { version = "0.2", features = ["custom"], package = "getrandom" }',
    )
    polars_toml.write_text(pt, encoding="utf-8")

    arrow_toml = src_root / "crates" / "polars-arrow" / "Cargo.toml"
    at = arrow_toml.read_text(encoding="utf-8")
    at = at.replace('getrandom = { version = "0.4", features = ["wasm_js"] }\n', "")
    at = at.replace(
        'old_getrandom = { version = "0.2", features = ["js"], package = "getrandom" }',
        'old_getrandom = { version = "0.2", features = ["custom"], package = "getrandom" }',
    )
    arrow_toml.write_text(at, encoding="utf-8")

    # Upstream polars-lazy omits `?` on `polars-stream/bigidx`, which forces
    # polars-stream -> file_cache -> cloud -> reqwest -> tokio/net -> mio.
    plazy_toml = src_root / "crates" / "polars-lazy" / "Cargo.toml"
    plt = plazy_toml.read_text(encoding="utf-8")
    plt_new = plt.replace('"polars-stream/bigidx"', '"polars-stream?/bigidx"')
    if plt_new != plt:
        plazy_toml.write_text(plt_new, encoding="utf-8")

    for cname in ("polars-core", "polars-dtype"):
        ct_path = src_root / "crates" / cname / "Cargo.toml"
        ct = ct_path.read_text(encoding="utf-8")
        ct = ct.replace(
            'uuid = { workspace = true, features = ["js"] }',
            'uuid = { workspace = true, features = ["rng-getrandom"] }',
        )
        ct_path.write_text(ct, encoding="utf-8")

    on_startup = py_crate / "src" / "on_startup.rs"
    os_txt = on_startup.read_text(encoding="utf-8")
    stream_stmt = (
        "        polars_stream::nodes::io_sources::external_python::"
        "PY_EXTERNAL_READER_VTABLE.get_or_init(\n"
        "            || polars_stream::nodes::io_sources::external_python::"
        "PyExternalReaderVTable {\n"
        "                extract_schema: dataset_provider_funcs::extract_schema,\n"
        "                enter_polars_send_df: |py, df, tx: &polars_stream::nodes::io_sources::"
        "external_python::ExternalPythonReaderDataFrameTx| "
        "py.enter_polars_ok(|| tx.send_df_(df)).unwrap(),\n"
        "                extract_df: |py, py_df| python_df_to_rust(py, py_df).map_err(to_py_err),\n"
        "            },\n"
        "        );"
    )
    guarded_stmt = '        #[cfg(feature = "streaming")]\n' + stream_stmt
    if stream_stmt in os_txt and guarded_stmt not in os_txt:
        os_txt = os_txt.replace(stream_stmt, guarded_stmt, 1)
        on_startup.write_text(os_txt, encoding="utf-8")

    # Drop mio/net and rt-multi-thread from polars-async so Wasm64 runs single-threaded cleanly.
    pa_toml = src_root / "crates" / "polars-async" / "Cargo.toml"
    pa_txt = pa_toml.read_text(encoding="utf-8")
    pa_txt = pa_txt.replace(
        'tokio = { workspace = true, features = ["rt-multi-thread", "sync", "net", "time"] }',
        'tokio = { workspace = true, features = ["rt", "sync", "time"] }',
    )
    pa_toml.write_text(pa_txt, encoding="utf-8")

    pc_toml = src_root / "crates" / "polars-core" / "Cargo.toml"
    pc_txt = pc_toml.read_text(encoding="utf-8")
    pc_txt = pc_txt.replace(
        'tokio = { workspace = true, features = ["fs", "net", "rt-multi-thread", "time", "sync"] }',
        'tokio = { workspace = true, features = ["rt", "time", "sync"] }',
    )
    pc_txt = pc_txt.replace('fmt = ["comfy-table/tty"]', 'fmt = ["comfy-table"]')
    pc_toml.write_text(pc_txt, encoding="utf-8")

    # Use pure-scalar Rust flate2 backend (miniz_oxide) instead of zlib-rs simd_wasm64.
    for ct_path in (src_root / "crates").rglob("Cargo.toml"):
        ct_txt = ct_path.read_text(encoding="utf-8")
        if "flate2/zlib-rs" in ct_txt:
            ct_path.write_text(
                ct_txt.replace("flate2/zlib-rs", "flate2/rust_backend"), encoding="utf-8"
            )

    pc_rt = src_root / "crates" / "polars-core" / "src" / "runtime.rs"
    prt = pc_rt.read_text(encoding="utf-8")
    old_block_on = (
        "    pub fn block_on<R: Send, F: FnOnce() -> R + Send>(&self, f: F) -> R {\n"
        "        if THREAD_POOL.current_thread_index().is_some() {"
    )
    new_block_on = (
        "    pub fn block_on<R: Send, F: FnOnce() -> R + Send>(&self, f: F) -> R {\n"
        '        #[cfg(not(any(target_os = "emscripten", not(target_family = "wasm"))))]\n'
        "        { return f(); }\n"
        '        #[cfg(any(target_os = "emscripten", not(target_family = "wasm")))]\n'
        "        if THREAD_POOL.current_thread_index().is_some() {"
    )
    if old_block_on in prt:
        pc_rt.write_text(prt.replace(old_block_on, new_block_on, 1), encoding="utf-8")

    pc_fmt = src_root / "crates" / "polars-core" / "src" / "fmt.rs"
    pfmt = pc_fmt.read_text(encoding="utf-8")
    pc_fmt.write_text(
        pfmt.replace(
            "if table.width().is_none() && !table.is_tty() {",
            "if table.width().is_none() {",
        ),
        encoding="utf-8",
    )

    # Replace tokio::fs and POSIX pread_exact in polars-io with std::fs / Read+Seek.
    pio_bs = src_root / "crates" / "polars-io" / "src" / "utils" / "byte_source.rs"
    pbs = pio_bs.read_text(encoding="utf-8")
    pbs = pbs.replace(
        "            tokio::fs::File::open(path)\n"
        "                .await\n"
        "                .map_err(|err| _limit_path_len_io_err(path, err))?\n"
        "                .into_std()\n"
        "                .await,",
        "            std::fs::File::open(path)\n"
        "                .map_err(|err| _limit_path_len_io_err(path, err))?,",
    )
    pbs = pbs.replace(
        "    pread_exact(file, &mut buf, offset)?;",
        "    { use std::io::{Read, Seek, SeekFrom}; let mut f = file;"
        " f.seek(SeekFrom::Start(offset))?; f.read_exact(&mut buf)?; }",
    )
    pio_bs.write_text(pbs, encoding="utf-8")

    pio_mk = src_root / "crates" / "polars-io" / "src" / "utils" / "mkdir.rs"
    pmk = pio_mk.read_text(encoding="utf-8")
    pmk = pmk.replace(
        "pub async fn tokio_mkdir_recursive(path: &PlRefPath) -> PolarsResult<()> {\n"
        "    let Some(parent) = writable_parent(path)? else {\n"
        "        return Ok(());\n"
        "    };\n\n"
        "    tokio::fs::DirBuilder::new()\n"
        "        .recursive(true)\n"
        "        .create(&parent)\n"
        "        .await\n"
        "        .map_err(|err| _limit_path_len_io_err(&parent, err))\n"
        "}",
        "pub async fn tokio_mkdir_recursive(path: &PlRefPath) -> PolarsResult<()> {\n"
        "    mkdir_recursive(path)\n"
        "}",
    )
    pio_mk.write_text(pmk, encoding="utf-8")

    # Replace libc::write and tokio::fs::write in polars-ooc.
    pooc_ga = src_root / "crates" / "polars-ooc" / "src" / "global_alloc.rs"
    pga = pooc_ga.read_text(encoding="utf-8")
    pga = pga.replace(
        "        libc::write(2, MSG.as_ptr().cast(), MSG.len() as _);\n        libc::abort()",
        '        #[cfg(not(target_family = "wasm"))]\n'
        "        libc::write(2, MSG.as_ptr().cast(), MSG.len() as _);\n"
        "        let _ = MSG;\n"
        "        std::process::abort()",
    )
    pooc_ga.write_text(pga, encoding="utf-8")

    pooc_sf = src_root / "crates" / "polars-ooc" / "src" / "spill_frame.rs"
    psf = pooc_sf.read_text(encoding="utf-8")
    psf = psf.replace(
        "match tokio::fs::write(spill_file.path(), buf).await {",
        "match std::fs::write(spill_file.path(), buf) {",
    )
    pooc_sf.write_text(psf, encoding="utf-8")

    # Make polars-ooc spill_file cleanup synchronous on single-threaded Wasm64 (no cleaner thread).
    pooc_sfile = src_root / "crates" / "polars-ooc" / "src" / "spill_file.rs"
    psfile = pooc_sfile.read_text(encoding="utf-8")
    old_drop = (
        "        SPILL_CLEANER\n"
        "            .send_rq\n"
        "            .send(CleanRequest::File(\n"
        "                core::mem::take(&mut self.path),\n"
        "                self.size,\n"
        "            ))\n"
        "            .unwrap();"
    )
    new_drop = (
        "        let p = core::mem::take(&mut self.path);\n"
        "        if !p.as_os_str().is_empty() {\n"
        "            let _ = std::fs::remove_file(&p);\n"
        "            BYTES_SPILLED_TO_DISK.fetch_sub(self.size);\n"
        "        }"
    )
    if old_drop in psfile:
        psfile = psfile.replace(old_drop, new_drop, 1)
    psfile = psfile.replace(
        "pub fn init_ooc_cleaner() {\n    LazyLock::force(&SPILL_CLEANER);\n}",
        'pub fn init_ooc_cleaner() {\n    #[cfg(not(target_family = "wasm"))]\n'
        "    LazyLock::force(&SPILL_CLEANER);\n}",
    )
    psfile = psfile.replace(
        "pub fn flush_ooc_cleanup() {\n"
        "    // A forked child does not inherit the cleaner thread, nothing would answer.",
        'pub fn flush_ooc_cleanup() {\n    #[cfg(target_family = "wasm")]\n    return;\n'
        "    // A forked child does not inherit the cleaner thread, nothing would answer.",
    )
    pooc_sfile.write_text(psfile, encoding="utf-8")

    # Drop pola-rs/hashbrown fork prefetch hints (absent in crates.io hashbrown 0.17.1).
    for rel in (
        "crates/polars-expr/src/groups/single_key.rs",
        "crates/polars-expr/src/idx_table/single_key.rs",
        "crates/polars-expr/src/key_rows/map.rs",
    ):
        pf_path = src_root / rel
        pft = pf_path.read_text(encoding="utf-8")
        pft = re.sub(r"self\.table\.prefetch_(?:insert|get)\([^;]*\);", "let _ = hash;", pft)
        pf_path.write_text(pft, encoding="utf-8")

    psql_ctx = src_root / "crates" / "polars-sql" / "src" / "context.rs"
    pctx = psql_ctx.read_text(encoding="utf-8")
    pctx = pctx.replace(
        '#[cfg(feature = "asof_join")]\nuse polars_core::utils::try_get_supertype;',
        "use polars_core::utils::try_get_supertype;",
    )
    psql_ctx.write_text(pctx, encoding="utf-8")

    # Gate parquet_kms (requires aws-lc-rs/KMS) and polars_cloud_observer (requires streaming).
    pp_io_mod = py_crate / "src" / "io" / "mod.rs"
    pp_io_mod.write_text(
        pp_io_mod.read_text(encoding="utf-8").replace(
            '#[cfg(feature = "parquet")]\npub mod parquet_kms;',
            '#[cfg(feature = "parquet_kms")]\npub mod parquet_kms;',
        ),
        encoding="utf-8",
    )
    pp_lib = py_crate / "src" / "lib.rs"
    pp_lib.write_text(
        pp_lib.read_text(encoding="utf-8").replace(
            '#[cfg(feature = "pymethods")]\npub mod polars_cloud_observer;',
            '#[cfg(all(feature = "pymethods", feature = "streaming"))]\n'
            "pub mod polars_cloud_observer;",
        ),
        encoding="utf-8",
    )
    pp_capi = py_crate / "src" / "c_api" / "mod.rs"
    pca = pp_capi.read_text(encoding="utf-8")
    pca = pca.replace(
        '#[cfg(feature = "parquet")]\nuse crate::io::parquet_kms::',
        '#[cfg(feature = "parquet_kms")]\nuse crate::io::parquet_kms::',
    )
    pca = pca.replace(
        '#[cfg(feature = "pymethods")]\n'
        "    m.add_class::<crate::polars_cloud_observer::CloudStreamingMetricsHandle>()",
        '#[cfg(all(feature = "pymethods", feature = "streaming"))]\n'
        "    m.add_class::<crate::polars_cloud_observer::CloudStreamingMetricsHandle>()",
    )
    pca = pca.replace(
        '#[cfg(feature = "pymethods")]\n    m.add_wrapped(wrap_pyfunction!(\n'
        "        crate::polars_cloud_observer::set_query_monitoring",
        '#[cfg(all(feature = "pymethods", feature = "streaming"))]\n'
        "    m.add_wrapped(wrap_pyfunction!(\n"
        "        crate::polars_cloud_observer::set_query_monitoring",
    )
    for cls in (
        "PyKmsConnectionConfig",
        "PyCryptoFactory",
        "PyEncryptionConfiguration",
        "PyDecryptionConfiguration",
    ):
        pca = pca.replace(
            f'#[cfg(feature = "parquet")]\n    m.add_class::<{cls}>().unwrap();',
            f'#[cfg(feature = "parquet_kms")]\n    m.add_class::<{cls}>().unwrap();',
        )
    pp_capi.write_text(pca, encoding="utf-8")

    pa_lib = src_root / "crates" / "polars-async" / "src" / "lib.rs"
    pl_txt = pa_lib.read_text(encoding="utf-8")
    pl_txt = pl_txt.replace("Builder::new_multi_thread()", "Builder::new_current_thread()")
    pl_txt = pl_txt.replace("            .worker_threads(n_threads)\n", "")
    pl_txt = pl_txt.replace("            .enable_io()\n", "")
    pl_txt = pl_txt.replace("tokio::task::block_in_place(f)", "f()")
    pl_txt = pl_txt.replace(
        "tokio::task::block_in_place(|| self.rt.block_on(future))",
        "self.rt.block_on(future)",
    )
    pa_lib.write_text(pl_txt, encoding="utf-8")

    # Replace aws-lc-rs (C/asm) in polars-parquet with pure-Rust aes-gcm + custom getrandom.
    pq_root = src_root / "crates" / "polars-parquet"
    pq_toml = pq_root / "Cargo.toml"
    pqt = pq_toml.read_text(encoding="utf-8")
    pqt = pqt.replace(
        'aws-lc-rs = { version = "1.15", default-features = false, features = ["aws-lc-sys"] }',
        'aes-gcm = "0.10"\ngetrandom = { version = "0.2", features = ["custom"] }',
    )
    pq_toml.write_text(pqt, encoding="utf-8")

    pq_err = pq_root / "src" / "parquet" / "error.rs"
    pqe = pq_err.read_text(encoding="utf-8")
    aws_err_impl = (
        "impl From<aws_lc_rs::error::Unspecified> for ParquetError {\n"
        "    fn from(e: aws_lc_rs::error::Unspecified) -> ParquetError {\n"
        '        ParquetError::Encryption(format!("underlying aws-lc-rs error: {e}"))\n'
        "    }\n"
        "}\n"
    )
    if aws_err_impl in pqe:
        pq_err.write_text(pqe.replace(aws_err_impl, ""), encoding="utf-8")

    pq_enc = pq_root / "src" / "parquet" / "encryption" / "encrypt.rs"
    pqenc = pq_enc.read_text(encoding="utf-8")
    pqenc = pqenc.replace("use aws_lc_rs::rand::{SecureRandom, SystemRandom};\n", "")
    old_rng = (
        "        let rng = SystemRandom::new();\n"
        "        let mut aad_file_unique = vec![0u8; 8];\n"
        "        rng.fill(&mut aad_file_unique)?;"
    )
    new_rng = (
        "        let mut aad_file_unique = vec![0u8; 8];\n"
        "        getrandom::getrandom(&mut aad_file_unique)\n"
        '            .map_err(|e| encryption_err!("getrandom failed: {e}"))?;'
    )
    pqenc = pqenc.replace(old_rng, new_rng)
    pq_enc.write_text(pqenc, encoding="utf-8")

    pq_ciphers = pq_root / "src" / "parquet" / "encryption" / "ciphers.rs"
    pq_ciphers.write_text(
        "use std::fmt::{self, Debug};\n"
        "use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};\n"
        "use aes_gcm::aead::{AeadInPlace, KeyInit};\n"
        "use crate::parquet::error::ParquetResult;\n\n"
        "const RIGHT_TWELVE: u128 = 0x0000_0000_ffff_ffff_ffff_ffff_ffff_ffff;\n"
        "pub(crate) const NONCE_LEN: usize = 12;\n"
        "pub(crate) const TAG_LEN: usize = 16;\n"
        "pub(crate) const SIZE_LEN: usize = 4;\n\n"
        "pub(crate) fn aes_gcm_algorithm(key_bytes: &[u8], key_name: &str)"
        " -> ParquetResult<usize> {\n"
        "    if key_bytes.len() == 16 || key_bytes.len() == 32 {\n"
        "        Ok(key_bytes.len())\n"
        "    } else {\n"
        "        Err(encryption_err!(\n"
        '            "{}: unsupported key length: {}, expected 16 or 32 bytes",\n'
        "            key_name, key_bytes.len()\n"
        "        ))\n"
        "    }\n"
        "}\n\n"
        "enum AesGcmKey {\n"
        "    Aes128(Box<Aes128Gcm>),\n"
        "    Aes256(Box<Aes256Gcm>),\n"
        "}\n\n"
        "impl Debug for AesGcmKey {\n"
        "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
        "        match self {\n"
        '            Self::Aes128(_) => f.write_str("Aes128Gcm"),\n'
        '            Self::Aes256(_) => f.write_str("Aes256Gcm"),\n'
        "        }\n"
        "    }\n"
        "}\n\n"
        "impl AesGcmKey {\n"
        "    fn new(key_bytes: &[u8], key_name: &str) -> ParquetResult<Self> {\n"
        "        match aes_gcm_algorithm(key_bytes, key_name)? {\n"
        "            16 => Aes128Gcm::new_from_slice(key_bytes)\n"
        "                .map(|k| Self::Aes128(Box::new(k)))\n"
        '                .map_err(|_| encryption_err!("Failed to create AES-128-GCM key")),\n'
        "            32 => Aes256Gcm::new_from_slice(key_bytes)\n"
        "                .map(|k| Self::Aes256(Box::new(k)))\n"
        '                .map_err(|_| encryption_err!("Failed to create AES-256-GCM key")),\n'
        '            _ => Err(encryption_err!("Unsupported AES-GCM key length")),\n'
        "        }\n"
        "    }\n"
        "    fn encrypt_detached(&self, nonce: &[u8; NONCE_LEN], aad: &[u8],"
        " buf: &mut [u8]) -> ParquetResult<[u8; TAG_LEN]> {\n"
        "        let n = Nonce::from_slice(nonce);\n"
        "        let tag = match self {\n"
        "            Self::Aes128(k) => k.encrypt_in_place_detached(n, aad, buf),\n"
        "            Self::Aes256(k) => k.encrypt_in_place_detached(n, aad, buf),\n"
        "        }\n"
        '        .map_err(|_| encryption_err!("AES-GCM encryption failed"))?;\n'
        "        let mut out = [0u8; TAG_LEN];\n"
        "        out.copy_from_slice(tag.as_slice());\n"
        "        Ok(out)\n"
        "    }\n"
        "    fn decrypt_detached(&self, nonce: &[u8; NONCE_LEN], aad: &[u8],"
        " buf: &mut [u8], tag: &[u8; TAG_LEN]) -> ParquetResult<()> {\n"
        "        let n = Nonce::from_slice(nonce);\n"
        "        let t = Tag::from_slice(tag);\n"
        "        match self {\n"
        "            Self::Aes128(k) => k.decrypt_in_place_detached(n, aad, buf, t),\n"
        "            Self::Aes256(k) => k.decrypt_in_place_detached(n, aad, buf, t),\n"
        "        }\n"
        '        .map_err(|_| encryption_err!("AES-GCM decryption failed"))\n'
        "    }\n"
        "}\n\n"
        "pub(crate) trait BlockDecryptor: Debug + Send + Sync {\n"
        "    fn decrypt(&self, length_and_ciphertext: &[u8], aad: &[u8])"
        " -> ParquetResult<Vec<u8>>;\n"
        "    fn compute_plaintext_tag(&self, aad: &[u8], plaintext: &[u8])"
        " -> ParquetResult<Vec<u8>>;\n"
        "}\n\n"
        "#[derive(Debug)]\n"
        "pub(crate) struct AesGcmBlockDecryptor { key: AesGcmKey }\n\n"
        "impl AesGcmBlockDecryptor {\n"
        "    pub(crate) fn new(key_bytes: &[u8]) -> ParquetResult<Self> {\n"
        '        Ok(Self { key: AesGcmKey::new(key_bytes, "decryption key")? })\n'
        "    }\n"
        "}\n\n"
        "impl BlockDecryptor for AesGcmBlockDecryptor {\n"
        "    fn decrypt(&self, length_and_ciphertext: &[u8], aad: &[u8])"
        " -> ParquetResult<Vec<u8>> {\n"
        "        if length_and_ciphertext.len() < SIZE_LEN + NONCE_LEN + TAG_LEN {\n"
        '            return Err(encryption_err!("Encrypted buffer is too short: got {} bytes",'
        " length_and_ciphertext.len()));\n"
        "        }\n"
        "        let nonce: [u8; NONCE_LEN] ="
        " length_and_ciphertext[SIZE_LEN..SIZE_LEN + NONCE_LEN].try_into().unwrap();\n"
        "        let tag_start = length_and_ciphertext.len() - TAG_LEN;\n"
        "        let tag: [u8; TAG_LEN] = length_and_ciphertext[tag_start..].try_into().unwrap();\n"
        "        let mut buf = length_and_ciphertext[SIZE_LEN + NONCE_LEN..tag_start].to_vec();\n"
        "        self.key.decrypt_detached(&nonce, aad, &mut buf, &tag)?;\n"
        "        Ok(buf)\n"
        "    }\n"
        "    fn compute_plaintext_tag(&self, aad: &[u8], plaintext: &[u8])"
        " -> ParquetResult<Vec<u8>> {\n"
        "        if plaintext.len() < NONCE_LEN + TAG_LEN {\n"
        '            return Err(encryption_err!("Plaintext buffer is too short: got {} bytes",'
        " plaintext.len()));\n"
        "        }\n"
        "        let plaintext_end = plaintext.len() - NONCE_LEN - TAG_LEN;\n"
        "        let nonce: [u8; NONCE_LEN] ="
        " plaintext[plaintext_end..plaintext_end + NONCE_LEN].try_into().unwrap();\n"
        "        let mut buf = plaintext[..plaintext_end].to_vec();\n"
        "        let tag = self.key.encrypt_detached(&nonce, aad, &mut buf)?;\n"
        "        Ok(tag.to_vec())\n"
        "    }\n"
        "}\n\n"
        "pub(crate) trait BlockEncryptor: Debug + Send + Sync {\n"
        "    fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> ParquetResult<Vec<u8>>;\n"
        "}\n\n"
        "#[derive(Debug, Clone)]\n"
        "struct CounterNonce { start: u128, counter: u128 }\n\n"
        "impl CounterNonce {\n"
        "    fn new() -> ParquetResult<Self> {\n"
        "        let mut buf = [0u8; 16];\n"
        "        getrandom::getrandom(&mut buf)"
        '.map_err(|e| encryption_err!("getrandom failed: {e}"))?;\n'
        "        let start = u128::from_ne_bytes(buf) & RIGHT_TWELVE;\n"
        "        Ok(Self { start, counter: start.wrapping_add(1) })\n"
        "    }\n"
        "    fn advance(&mut self) -> ParquetResult<[u8; NONCE_LEN]> {\n"
        "        if (self.counter & RIGHT_TWELVE) == (self.start & RIGHT_TWELVE) {\n"
        '            Err(encryption_err!("AES-GCM nonce sequence exhausted"))\n'
        "        } else {\n"
        "            let buf: [u8; NONCE_LEN] ="
        " self.counter.to_le_bytes()[0..NONCE_LEN].try_into().unwrap();\n"
        "            self.counter = self.counter.wrapping_add(1);\n"
        "            Ok(buf)\n"
        "        }\n"
        "    }\n"
        "}\n\n"
        "#[derive(Debug)]\n"
        "pub(crate) struct AesGcmBlockEncryptor"
        " { key: AesGcmKey, nonce_sequence: CounterNonce }\n\n"
        "impl AesGcmBlockEncryptor {\n"
        "    pub(crate) fn new(key_bytes: &[u8]) -> ParquetResult<Self> {\n"
        '        Ok(Self { key: AesGcmKey::new(key_bytes, "encryption key")?,'
        " nonce_sequence: CounterNonce::new()? })\n"
        "    }\n"
        "}\n\n"
        "impl BlockEncryptor for AesGcmBlockEncryptor {\n"
        "    fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> ParquetResult<Vec<u8>> {\n"
        "        let ciphertext_length: u32 = (NONCE_LEN + plaintext.len() + TAG_LEN)\n"
        "            .try_into()\n"
        '            .map_err(|err| encryption_err!("Plaintext data too long. {err:?}"))?;\n'
        "        let mut ciphertext = Vec::with_capacity(SIZE_LEN + ciphertext_length as usize);\n"
        "        ciphertext.extend(ciphertext_length.to_le_bytes());\n"
        "        let nonce = self.nonce_sequence.advance()?;\n"
        "        ciphertext.extend(nonce);\n"
        "        ciphertext.extend(plaintext);\n"
        "        let tag = self.key.encrypt_detached("
        "&nonce, aad, &mut ciphertext[SIZE_LEN + NONCE_LEN..])?;\n"
        "        ciphertext.extend(tag);\n"
        "        Ok(ciphertext)\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    # Idempotent Wasm64 patches: disable tokio/time (whose Clock::new calls Instant::now()
    # unconditionally even without enable_time()), and avoid Tokio timer driver and OS thread
    # spawning in polars-async, polars-plan drain_bounded, and pl_async tuner.
    for crate_name, old_tok, new_tok in (
        (
            "polars-async",
            'tokio = { workspace = true, features = ["rt", "sync", "time"] }',
            'tokio = { workspace = true, features = ["rt", "sync"] }',
        ),
        (
            "polars-core",
            'tokio = { workspace = true, features = ["rt", "time", "sync"] }',
            'tokio = { workspace = true, features = ["rt", "sync"] }',
        ),
        (
            "polars-plan",
            'tokio = { workspace = true, features = ["time"] }',
            "tokio = { workspace = true }",
        ),
    ):
        ct = src_root / "crates" / crate_name / "Cargo.toml"
        ct_txt = ct.read_text(encoding="utf-8")
        if old_tok in ct_txt:
            ct.write_text(ct_txt.replace(old_tok, new_tok, 1), encoding="utf-8")

    pasync_lib = src_root / "crates" / "polars-async" / "src" / "lib.rs"
    pa_txt = pasync_lib.read_text(encoding="utf-8")
    if "parru_wasm_rt" not in pa_txt:
        old_rt = (
            "        let rt = Builder::new_current_thread()\n"
            "            .max_blocking_threads(max_blocking)\n"
            "            .on_thread_start(move || {\n"
            "                if tokio_thread_count_start.fetch_add(1) + 1 >= "
            "(max_total_threads as i64) && !warned.load() {\n"
            "                    warned.store(true);\n"
            '                    polars_warn!("POLARS_MAX_BLOCKING_THREAD_COUNT reached '
            '({max_blocking}), this may indicate a deadlock");\n'
            "                }\n"
            "            })\n"
            "            .on_thread_stop(move || { tokio_thread_count_stop.fetch_sub(1); })\n"
            "            .enable_time()\n"
            "            .build()\n"
            "            .unwrap();"
        )
        new_rt = (
            '        #[cfg(not(target_family = "wasm"))]\n'
            f"{old_rt}\n"
            '        #[cfg(target_family = "wasm")]\n'
            "        let rt = { // parru_wasm_rt\n"
            "            let _ = (\n"
            "                max_total_threads, warned,\n"
            "                tokio_thread_count_start, tokio_thread_count_stop,\n"
            "            );\n"
            "            Builder::new_current_thread().build().unwrap()\n"
            "        };"
        )
        old_sb = "        self.rt.spawn_blocking(f)"
        new_sb = (
            '        #[cfg(not(target_family = "wasm"))]\n'
            "        { self.rt.spawn_blocking(f) }\n"
            '        #[cfg(target_family = "wasm")]\n'
            "        { let res = f(); self.rt.spawn(async move { res }) }"
        )
        pa_txt = pa_txt.replace(old_rt, new_rt, 1).replace(old_sb, new_sb, 1)
        pasync_lib.write_text(pa_txt, encoding="utf-8")

    pplan_utils = src_root / "crates" / "polars-plan" / "src" / "utils.rs"
    ppu_txt = pplan_utils.read_text(encoding="utf-8")
    if "parru_wasm_drain" not in ppu_txt:
        old_drain = (
            "    tokio::time::timeout(RESOLVER_DRAIN_TIMEOUT, async {\n"
            "        while stream.next().await.is_some() {}\n"
            "    })\n"
            "    .await\n"
            "    .is_err()"
        )
        new_drain = (
            '    #[cfg(not(target_family = "wasm"))]\n'
            "    {\n"
            "        tokio::time::timeout(RESOLVER_DRAIN_TIMEOUT, async {\n"
            "            while stream.next().await.is_some() {}\n"
            "        })\n"
            "        .await\n"
            "        .is_err()\n"
            "    }\n"
            '    #[cfg(target_family = "wasm")]\n'
            "    { // parru_wasm_drain\n"
            "        while stream.next().await.is_some() {}\n"
            "        false\n"
            "    }"
        )
        ppu_txt = ppu_txt.replace(old_drain, new_drain, 1)
        pplan_utils.write_text(ppu_txt, encoding="utf-8")

    pio_async = src_root / "crates" / "polars-io" / "src" / "pl_async.rs"
    pia_txt = pio_async.read_text(encoding="utf-8")
    if "parru_wasm_tuner" not in pia_txt:
        old_tune = "    let (semaphore, initial_budget) = get_semaphore();"
        new_tune = (
            '    #[cfg(target_family = "wasm")]\n'
            "    { // parru_wasm_tuner\n"
            "        let _ = requested_budget;\n"
            "        return callable().await;\n"
            "    }\n"
            '    #[cfg(not(target_family = "wasm"))]\n'
            "    {\n"
            "    let (semaphore, initial_budget) = get_semaphore();"
        )
        old_end = "    res\n}\n\npub async fn with_concurrency_budget"
        new_end = "    res\n    }\n}\n\npub async fn with_concurrency_budget"
        if old_tune in pia_txt and old_end in pia_txt:
            pia_txt = pia_txt.replace(old_tune, new_tune, 1).replace(old_end, new_end, 1)
            pio_async.write_text(pia_txt, encoding="utf-8")

    # Route Engine::Streaming | Engine::Auto -> Engine::InMemory when `streaming` is disabled
    # so SQLContext and LazyFrame.collect() run synchronously without polars-stream.
    plazy_frame = src_root / "crates" / "polars-lazy" / "src" / "frame" / "mod.rs"
    plf_txt = plazy_frame.read_text(encoding="utf-8")
    if "parru_wasm_inmem_engine" not in plf_txt:
        old_eng = (
            "        let engine = match engine {\n"
            "            Engine::Streaming => Engine::Streaming,\n"
            '            _ if std::env::var("POLARS_FORCE_STREAMING").as_deref() == Ok("1") '
            "=> Engine::Streaming,\n"
            "            Engine::Auto => {\n"
            "                if self.opt_state.eager() {\n"
            "                    Engine::InMemory\n"
            "                } else {\n"
            "                    Engine::Streaming\n"
            "                }\n"
            "            },\n"
            "            v => v,\n"
            "        };"
        )
        new_eng = (
            '        #[cfg(feature = "streaming")]\n'
            f"{old_eng}\n"
            '        #[cfg(not(feature = "streaming"))]\n'
            "        let engine = match engine {\n"
            "            // parru_wasm_inmem_engine\n"
            "            Engine::Streaming | Engine::Auto => Engine::InMemory,\n"
            "            v => v,\n"
            "        };"
        )
        if old_eng in plf_txt:
            plazy_frame.write_text(plf_txt.replace(old_eng, new_eng, 1), encoding="utf-8")

    # Synchronous in-memory FileSink & Scan fallback in polars-mem-engine when streaming is off
    # (CSV, Parquet, IPC, and NDJSON via polars-io::prelude without polars-stream or cloud deps).
    pmem_lp = src_root / "crates" / "polars-mem-engine" / "src" / "planner" / "lp.rs"
    pml_txt = pmem_lp.read_text(encoding="utf-8")
    if "parru_wasm_inmem_io" not in pml_txt:
        old_sink = (
            "            SinkTypeIR::File(_) | SinkTypeIR::Partitioned { .. } => {\n"
            "                get_streaming_executor_builder()(root, lp_arena, expr_arena)\n"
            "            },"
        )
        new_sink = (
            "            SinkTypeIR::File(file_sink) => {\n"
            "                if build_streaming_executor.is_some() {\n"
            "                    get_streaming_executor_builder()(root, lp_arena, expr_arena)\n"
            "                } else {\n"
            "                    // parru_wasm_inmem_io\n"
            "                    let mut opt_sink = Some(file_sink);\n"
            "                    Ok(Box::new(SinkExecutor {\n"
            "                        input: recurse!(input, state)?,\n"
            '                        name: PlSmallStr::from_static("inmem_file"),\n'
            "                        f: Box::new(move |mut df, _state| {\n"
            "                            use polars_io::prelude::SerWriter as _;\n"
            "                            use polars_plan::dsl::FileWriteFormat;\n"
            '                            let sink = opt_sink.take().expect("runs once");\n'
            "                            let mut w = sink.target.open_into_writable(\n"
            "                                sink.unified_sink_args.cloud_options.as_deref(),\n"
            "                                sink.unified_sink_args.mkdir, None, 1, None,\n"
            "                            )?;\n"
            "                            match sink.file_format {\n"
            '                                #[cfg(feature = "csv")]\n'
            "                                FileWriteFormat::Csv(o) => {\n"
            "                                    polars_io::csv::write::CsvWriter::new(&mut w)\n"
            "                                        .include_header(o.include_header)\n"
            "                                        .include_bom(o.include_bom)\n"
            "                                        .with_separator(\n"
            "                                            o.serialize_options.separator)\n"
            "                                        .with_quote_char(\n"
            "                                            o.serialize_options.quote_char)\n"
            "                                        .with_quote_style(\n"
            "                                            o.serialize_options.quote_style)\n"
            "                                        .with_batch_size(o.batch_size)\n"
            "                                        .finish(&mut df)?;\n"
            "                                },\n"
            '                                #[cfg(feature = "parquet")]\n'
            "                                FileWriteFormat::Parquet(o) => {\n"
            "                                    polars_io::parquet::write::ParquetWriter\n"
            "                                        ::new(&mut w)\n"
            "                                        .with_compression(o.compression)\n"
            "                                        .with_statistics(o.statistics.clone())\n"
            "                                        .with_row_group_size(o.row_group_size)\n"
            "                                        .with_data_page_size(o.data_page_size)\n"
            "                                        .finish(&mut df)?;\n"
            "                                },\n"
            '                                #[cfg(feature = "ipc")]\n'
            "                                FileWriteFormat::Ipc(o) => {\n"
            "                                    polars_io::prelude::IpcWriter::new(&mut w)\n"
            "                                        .with_compression(o.compression)\n"
            "                                        .with_compat_level(o.compat_level)\n"
            "                                        .finish(&mut df)?;\n"
            "                                },\n"
            '                                #[cfg(feature = "json")]\n'
            "                                FileWriteFormat::NDJson(_) => {\n"
            "                                    polars_io::json::JsonWriter::new(&mut w)\n"
            "                                        .with_json_format(\n"
            "                                            polars_io::json::JsonFormat::JsonLines,\n"
            "                                        )\n"
            "                                        .finish(&mut df)?;\n"
            "                                },\n"
            "                            }\n"
            "                            w.close(sink.unified_sink_args.sync_on_close)\n"
            "                                .map_err(PolarsError::from)?;\n"
            "                            Ok(Some(DataFrame::empty()))\n"
            "                        }),\n"
            "                    }))\n"
            "                }\n"
            "            },\n"
            "            SinkTypeIR::Partitioned { .. } => {\n"
            "                get_streaming_executor_builder()(root, lp_arena, expr_arena)\n"
            "            },"
        )
        old_slice = "        Slice { .. } if slice_of_streaming_scan => {"
        new_slice = (
            "        Slice { .. } if slice_of_streaming_scan "
            "&& build_streaming_executor.is_some() => {"
        )
        old_scan_arm = (
            "                _ => get_streaming_executor_builder()(root, lp_arena, expr_arena),"
        )
        new_scan_arm = (
            "                other => {\n"
            "                    if build_streaming_executor.is_some() {\n"
            "                        *scan_type = other;\n"
            "                        if let IR::Scan { scan_type: st, .. } "
            "= lp_arena.get_mut(root) {\n"
            "                            *st = scan_type;\n"
            "                        }\n"
            "                        get_streaming_executor_builder()(root, lp_arena, expr_arena)\n"
            "                    } else {\n"
            "                        struct InMemoryFileScanExec {\n"
            "                            sources: ScanSources,\n"
            "                            scan_type: FileScanIR,\n"
            "                            unified_scan_args: Box<UnifiedScanArgs>,\n"
            "                            file_info: FileInfo,\n"
            "                            output_schema: Option<SchemaRef>,\n"
            "                            predicate: Option<crate::scan_predicate::ScanPredicate>,\n"
            "                        }\n"
            "                        impl Executor for InMemoryFileScanExec {\n"
            "                            fn execute(\n"
            "                                &mut self, state: &mut ExecutionState,\n"
            "                            ) -> PolarsResult<DataFrame> {\n"
            "                                use polars_io::prelude::SerReader as _;\n"
            "                                let mut dfs = Vec::new();\n"
            "                                for src in self.sources.iter() {\n"
            "                                    let buf = src.to_memslice()?;\n"
            "                                    let cur = std::io::Cursor::new(buf.as_slice());\n"
            "                                    let df = match &self.scan_type {\n"
            '                                        #[cfg(feature = "csv")]\n'
            "                                        FileScanIR::Csv { options } => {\n"
            "                                            (**options).clone()\n"
            "                                                .into_reader_with_file_handle(cur)\n"
            "                                                .finish()?\n"
            "                                        },\n"
            '                                        #[cfg(feature = "parquet")]\n'
            "                                        FileScanIR::Parquet { .. } => {\n"
            "                                            polars_io::parquet::read::ParquetReader\n"
            "                                                ::new(cur).finish()?\n"
            "                                        },\n"
            '                                        #[cfg(feature = "ipc")]\n'
            "                                        FileScanIR::Ipc { .. } => {\n"
            "                                            polars_io::prelude::IpcReader\n"
            "                                                ::new(cur).finish()?\n"
            "                                        },\n"
            '                                        #[cfg(feature = "json")]\n'
            "                                        FileScanIR::NDJson { .. } => {\n"
            "                                            polars_io::json::JsonReader::new(cur)\n"
            "                                                .with_json_format(\n"
            "                                                    polars_io::json::JsonFormat\n"
            "                                                        ::JsonLines,\n"
            "                                                ).finish()?\n"
            "                                        },\n"
            "                                        _ => polars_bail!(InvalidOperation:\n"
            '                                            "unsupported scan in in-memory engine"),\n'
            "                                    };\n"
            "                                    dfs.push(df);\n"
            "                                }\n"
            "                                let mut df = if dfs.is_empty() {\n"
            "                                    let s = self.output_schema.as_ref()\n"
            "                                        .unwrap_or(&self.file_info.schema);\n"
            "                                    DataFrame::empty_with_schema(s)\n"
            "                                } else {\n"
            "                                    polars_core::utils::\n"
            "                                        accumulate_dataframes_vertical(dfs)?\n"
            "                                };\n"
            "                                if let Some(p) "
            "= &self.unified_scan_args.projection {\n"
            "                                    df = df.select(p.iter().cloned())?;\n"
            "                                }\n"
            "                                if let Some(sl) "
            "= &self.unified_scan_args.pre_slice {\n"
            "                                    df = df.slice(*sl);\n"
            "                                }\n"
            "                                if let Some(pr) = &self.predicate {\n"
            "                                    let c = pr.predicate.evaluate(&df, state)?;\n"
            "                                    df = df.filter(c.bool()?)?;\n"
            "                                }\n"
            "                                Ok(df)\n"
            "                            }\n"
            "                        }\n"
            "                        Ok(Box::new(InMemoryFileScanExec {\n"
            "                            sources, scan_type: other, unified_scan_args,\n"
            "                            file_info, output_schema, predicate,\n"
            "                        }))\n"
            "                    }\n"
            "                },"
        )
        if old_sink in pml_txt and old_scan_arm in pml_txt:
            pml_txt = (
                pml_txt.replace(old_sink, new_sink, 1)
                .replace(old_slice, new_slice, 1)
                .replace("            scan_type,\n", "            mut scan_type,\n", 1)
                .replace(old_scan_arm, new_scan_arm, 1)
            )
            pmem_lp.write_text(pml_txt, encoding="utf-8")

    # Strip any rustflags target-cpu/allocator overrides in workspace .cargo/config.toml if present.
    ws_cargo_cfg = src_root / ".cargo" / "config.toml"
    if ws_cargo_cfg.is_file():
        ws_cargo_cfg.rename(src_root / ".cargo" / "config.toml.bak")

    # Ensure pure-Rust flate2 backend (avoid zlib-ng C/asm) by compiling with clean scalar features.
    features = [
        "csv",
        "json",
        "parquet",
        "ipc",
        "ipc_streaming",
        "sql",
        "object",
        "trigonometry",
        "sign",
        "is_in",
        "cross_join",
        "pct_change",
        "repeat_by",
        "meta",
        "search_sorted",
        "decompress",
        "regex",
        "pivot",
        "top_k",
        "propagate_nans",
        "timezones",
        "cse",
        "merge_sorted",
        "list_gather",
        "list_filter",
        "list_count",
        "array_count",
        "binary_encoding",
        "list_sets",
        "list_drop_nulls",
        "list_sample",
        "cutqcut",
        "rle",
        "extract_groups",
        "peaks",
        "hist",
        "find_many",
        "dtypes",
        "operations",
        "optimizations",
    ]
    wrap_dir = RUST_WORK / f"wrap_{bundle_name}"
    wrap_dir.mkdir(parents=True, exist_ok=True)
    (wrap_dir / "src").mkdir(exist_ok=True)
    feat_list = ", ".join(f'"{f}"' for f in features)
    pdir = _prepare_patched_pyo3("0.30.1")
    tdir = _prepare_patched_tokio("1.55.0")
    (wrap_dir / "Cargo.toml").write_text(
        "[workspace]\n\n"
        "[package]\n"
        f'name = "parru_wrap_{bundle_name}"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n\n'
        "[lib]\n"
        'crate-type = ["staticlib"]\n\n'
        "[dependencies]\n"
        f'parru-rust-w64-dylink-shim = {{ path = "{RUST_SHIM_DIR}" }}\n'
        f'{pkg_name} = {{ path = "{rt_dir}", default-features = false, '
        f"features = [{feat_list}] }}\n"
        'getrandom_v2 = { package = "getrandom", version = "0.2", features = ["custom"] }\n\n'
        "[patch.crates-io]\n"
        f'libc = {{ path = "{REPO_ROOT / "guest/recipes/libc_w64_shim"}" }}\n'
        f'pyo3 = {{ path = "{pdir}" }}\n'
        f'tokio = {{ path = "{tdir}" }}\n',
        encoding="utf-8",
    )
    (wrap_dir / "src" / "lib.rs").write_text(
        "pub extern crate _polars_runtime;\n"
        "pub use parru_rust_w64_dylink_shim::parru_rust_w64_shim_keep;\n",
        encoding="utf-8",
    )

    pyo3_cfg = _write_pyo3_config(RUST_WORK / "pyo3_config_w64_abi3.txt", abi3=True)
    cflags_w64 = " ".join(
        [
            "--target=wasm64-unknown-unknown",
            "-nostdinc",
            f"-isystem {SYSROOT_INC}",
            f"-I{FREESTANDING_DIR}",
            f"-I{CPY_ROOT / 'Include'}",
            f"-I{CODECS_INC}",
            "-fPIC",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-ffreestanding",
            "-O2",
        ]
    )
    env = os.environ.copy()
    env.update(
        {
            "CARGO_HOME": "/opt/cargo",
            "RUSTUP_HOME": "/opt/rustup",
            "PYO3_CROSS": "1",
            "PYO3_CONFIG_FILE": str(pyo3_cfg),
            "PYO3_NO_PYTHON": "1",
            "PYO3_USE_ABI3_FORWARD_COMPATIBILITY": "1",
            "CC_wasm64_unknown_unknown": "/usr/bin/clang-24",
            "AR_wasm64_unknown_unknown": LLVM_AR,
            "CFLAGS_wasm64_unknown_unknown": cflags_w64,
            "RUSTFLAGS": (
                "-C relocation-model=pic -C target-feature=-simd128 "
                '--cfg getrandom_backend="custom"'
            ),
        }
    )
    target_dir = RUST_WORK / "target_polars"
    static_a = target_dir / f"wasm64-unknown-unknown/release/libparru_wrap_{bundle_name}.a"
    if not static_a.is_file() or os.environ.get("PARRU_REBUILD_POLARS") == "1":
        cmd = [
            "cargo",
            f"+{RUST_TOOLCHAIN}",
            "build",
            "--manifest-path",
            str(wrap_dir / "Cargo.toml"),
            "--target",
            "wasm64-unknown-unknown",
            "--release",
            "-Z",
            "build-std=std,panic_abort",
            "--target-dir",
            str(target_dir),
        ]
        res = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            msg = _summarize_cargo_error(res.stderr or res.stdout)
            raise RuntimeError(f"cargo build failed for {bundle_name}:\n{msg}")
    wasm, imps, exps = _link_pkg_wasm(
        bundle_name,
        [static_a],
        ["PyInit__polars_runtime"],
        main_exports=main_exports,
    )
    stripped_tmp = wasm.with_suffix(".stripped.wasm")
    subprocess.run(
        [WASM_TOOLS, "strip", "-d", "^name$", "-o", str(stripped_tmp), str(wasm)],
        check=True,
    )
    stripped_tmp.replace(wasm)
    _validate_wasm(WASM_TOOLS, wasm, simd128=False)
    site_files = _collect_py_tree(rt_py_dir, f"{py_pkg}/")
    sz = _package_site_zip(bundle_name, pkg_name, ver, site_files)
    return _entry(
        bundle_name,
        ver,
        wasm,
        imps,
        exps,
        [[f"{py_pkg}._polars_runtime", "PyInit__polars_runtime"]],
        sz,
        lang="rust+pyo3",
    )


def build_polars_runtime_32(main_exports: dict[str, int]) -> dict[str, Any]:
    """Build Rust/PyO3 polars-runtime-32==2.2.0 (`u32` row indices) for scalar Wasm64."""
    return _build_polars_runtime(main_exports, bits=32)


def build_polars_runtime_64(main_exports: dict[str, int]) -> dict[str, Any]:
    """Build Rust/PyO3 polars-runtime-64==2.2.0 (`bigidx` / `u64` row indices) for scalar Wasm64."""
    return _build_polars_runtime(main_exports, bits=64)


def build_pandas(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build pandas==3.1.2 (scalar moments, -std=c++20 -fno-exceptions, depends=numpy)."""
    ver, sdist, _ = _download_sdist("pandas")
    src_root = _extract_tar(sdist, f"pandas-{ver}")
    libs_dir = src_root / "pandas" / "_libs"
    build_venv_py = REPO_ROOT / "target" / "phase-j" / "build-venv" / "bin" / "python"
    cython_bin = REPO_ROOT / "target" / "phase-j" / "build-venv" / "bin" / "cython"
    numpy_inc = (
        REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1" / "numpy" / "_core" / "include"
    )
    numpy_wasm = REPO_ROOT / "target" / "wasm64-bundles" / "dylink" / "libparru_numpy_scalar.wasm"
    fast_float_inc = src_root / "subprojects" / "fast_float-8.2.10" / "include"

    gen_dir = WORK_DIR / "pandas_gen"
    pxi_dir = gen_dir / "pxi"
    cy_dir = gen_dir / "cy"
    simd_dir = gen_dir / "simd"
    for d in (pxi_dir, cy_dir, simd_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Generate pandas_simd_config.h using upstream's portable scalar backend (zero SIMD).
    (simd_dir / "pandas_simd_config.h").write_text(
        "#define PANDAS_HAVE_SCALAR 1\n", encoding="utf-8"
    )

    # Generate all .pxi helper files from .pxi.in templates via Cython.Tempita.
    for pxi_in in sorted(libs_dir.glob("*.pxi.in")):
        res = subprocess.run(
            [
                str(build_venv_py),
                str(src_root / "generate_pxi.py"),
                str(pxi_in),
                "-o",
                str(pxi_dir),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"generate_pxi failed on {pxi_in.name}:\n{res.stderr[:1500]}")

    # Map every .pyx extension -> (module_dotted_name, pyinit_sym, is_cpp).
    pyx_specs: list[tuple[Path, str, str, bool]] = [
        (pyx, f"pandas._libs.{pyx.stem}", f"PyInit_{pyx.stem}", False)
        for pyx in sorted(libs_dir.glob("*.pyx"))
    ]
    pyx_specs.extend(
        (pyx, f"pandas._libs.tslibs.{pyx.stem}", f"PyInit_{pyx.stem}", False)
        for pyx in sorted((libs_dir / "tslibs").glob("*.pyx"))
    )
    pyx_specs.extend(
        (pyx, f"pandas._libs.window.{pyx.stem}", f"PyInit_{pyx.stem}", pyx.stem == "aggregations")
        for pyx in sorted((libs_dir / "window").glob("*.pyx"))
    )

    def cythonize_one(spec: tuple[Path, str, str, bool]) -> tuple[Path, bool]:
        pyx, mod_name, _, is_cpp = spec
        out_ext = ".cpp" if is_cpp else ".c"
        out_src = cy_dir / (mod_name.replace(".", "_") + out_ext)
        cmd = [
            str(cython_bin),
            "-3",
            "-X",
            "always_allow_keywords=true",
            "--include-dir",
            str(pxi_dir),
            "-I",
            str(src_root),
            "-I",
            str(REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1"),
            f"--module-name={mod_name}",
            *(["--cplus"] if is_cpp else []),
            str(pyx),
            "-o",
            str(out_src),
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cython failed on {mod_name}:\n{res.stderr[:1500]}")
        return out_src, is_cpp

    max_w = max(2, min(8, os.cpu_count() or 4))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
        cy_outputs = list(pool.map(cythonize_one, pyx_specs))

    c_cy_srcs = [p for p, is_cpp in cy_outputs if not is_cpp]
    cpp_cy_srcs = [p for p, is_cpp in cy_outputs if is_cpp]

    # Strip Cython's boilerplate __Pyx_CppExn2PyErr and `try { body } catch (...) { ... }`
    # wrappers around std::signbit/deque/stack/unordered_map so -fno-exceptions stays strictly ON.
    for cpp_p in cpp_cy_srcs:
        txt = cpp_p.read_text(encoding="utf-8")
        txt = txt.replace("#include <ios>", "/* <ios> elided */")
        marker = "static void __Pyx_CppExn2PyErr() {"
        if marker in txt:
            i0 = txt.index(marker)
            depth = 0
            i = txt.index("{", i0)
            while i < len(txt):
                if txt[i] == "{":
                    depth += 1
                elif txt[i] == "}":
                    depth -= 1
                    if depth == 0:
                        txt = txt[:i0] + "static void __Pyx_CppExn2PyErr() {}" + txt[i + 1 :]
                        break
                i += 1
        # Iteratively unwrap `try { <body> } catch(...) { <handler> }` -> `{ <body> }`.
        pos = 0
        out_parts: list[str] = []
        while True:
            m = re.search(r"\btry\s*\{", txt[pos:])
            if not m:
                out_parts.append(txt[pos:])
                break
            t_start = pos + m.start()
            b_open = pos + m.end() - 1
            depth = 0
            j = b_open
            while j < len(txt):
                if txt[j] == "{":
                    depth += 1
                elif txt[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            body = txt[b_open + 1 : j]
            c_m = re.match(r"\s*catch\s*\([^)]*\)\s*\{", txt[j + 1 :])
            if not c_m:
                out_parts.append(txt[pos : j + 1])
                pos = j + 1
                continue
            c_open = j + 1 + c_m.end() - 1
            depth = 0
            k = c_open
            while k < len(txt):
                if txt[k] == "{":
                    depth += 1
                elif txt[k] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            out_parts.append(txt[pos:t_start])
            out_parts.append("{" + body + "}")
            pos = k + 1
        txt = "".join(out_parts)
        # Drop any leftover rethrow comment/statement if present (none expected after stripping).
        cpp_p.write_text(txt, encoding="utf-8")

    # Hand-written C and C++20 scalar sources (shared helpers compiled ONCE to avoid dup symbols).
    c_hand_srcs = [
        libs_dir / "src" / "datetime" / "date_conversions.c",
        libs_dir / "src" / "datetime" / "pd_datetime.c",
        libs_dir / "src" / "parser" / "io.c",
        libs_dir / "src" / "parser" / "pd_parser.c",
        libs_dir / "src" / "vendored" / "numpy" / "datetime" / "np_datetime.c",
        libs_dir / "src" / "vendored" / "numpy" / "datetime" / "np_datetime_strings.c",
        libs_dir / "src" / "vendored" / "ujson" / "lib" / "ultrajsondec.c",
        libs_dir / "src" / "vendored" / "ujson" / "lib" / "ultrajsonenc.c",
        libs_dir / "src" / "vendored" / "ujson" / "python" / "JSONtoObj.c",
        libs_dir / "src" / "vendored" / "ujson" / "python" / "objToJSON.c",
        libs_dir / "src" / "vendored" / "ujson" / "python" / "ujson.c",
    ]
    cpp_hand_srcs = [
        libs_dir / "src" / "parser" / "fast_float_wrappers.cpp",
        libs_dir / "src" / "parser" / "tokenizer.cpp",
        libs_dir / "simd" / "moments_scalar.cpp",
    ]

    numpy_cfg_inc = REPO_ROOT / "target" / "phase-j" / "numpy-build" / "gen" / "core_cfg" / "numpy"
    np_overlay_root = gen_dir / "np_inc"
    np_overlay_dir = np_overlay_root / "numpy"
    if np_overlay_root.exists():
        shutil.rmtree(np_overlay_root)
    shutil.copytree(numpy_inc / "numpy", np_overlay_dir)
    for gen_h in numpy_cfg_inc.glob("*.h"):
        shutil.copy2(gen_h, np_overlay_dir / gen_h.name)
    common_incs = [np_overlay_root, libs_dir / "include", libs_dir, simd_dir, fast_float_inc]
    c_flags = [
        *_base_cflags(common_incs),
        "-DNPY_NO_DEPRECATED_API=0",
        "-Wno-everything",
    ]
    # Use C++20 (moments_scalar.cpp uses <span>) strictly with -fno-exceptions -fno-rtti.
    cpp_flags = [
        "--target=wasm64-unknown-unknown",
        "-std=c++20",
        "-nostdinc++",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_CXX_INC),
        "-isystem",
        "/usr/include/c++/13",
        "-isystem",
        "/usr/include/x86_64-linux-gnu/c++/13",
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CODECS_INC),
        "-include",
        "strings.h",
        *[arg for inc in common_incs for arg in ("-I", str(inc))],
        "-fno-exceptions",
        "-fno-rtti",
        "-Drestrict=__restrict__",
        "-DPARRU_EXT_MODULE=1",
        "-DPARRU_DYLINK_PIC=1",
        "-fPIC",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-fvisibility-inlines-hidden",
        "-DNPY_NO_DEPRECATED_API=0",
        "-Wno-everything",
    ]
    c_objs = _compile_sources(clang, "pandas_c", [*c_hand_srcs, *c_cy_srcs], c_flags)
    cpp_objs = _compile_sources(
        clang, "pandas_cpp", [*cpp_hand_srcs, *cpp_cy_srcs], cpp_flags, is_cpp=True
    )

    exts: list[list[str]] = [[mod_name, init_sym] for _, mod_name, init_sym, _ in pyx_specs] + [
        ["pandas._libs.pandas_datetime", "PyInit_pandas_datetime"],
        ["pandas._libs.pandas_parser", "PyInit_pandas_parser"],
        ["pandas._libs._ujson", "PyInit__ujson"],
    ]
    _, numpy_exports, _ = parse_wasm_ie(numpy_wasm)
    link_inputs = [*c_objs, *cpp_objs]
    wasm, imps, exps = _link_pkg_wasm(
        "pandas",
        link_inputs,
        [sym for _, sym in exts],
        main_exports=main_exports,
        dep_exports=numpy_exports,
    )
    files = _collect_py_tree(src_root / "pandas", "pandas/")
    files["pandas/_version_meson.py"] = f'__version__ = "{ver}"\n__git_version__ = ""\n'.encode()
    site_zip = _package_site_zip(
        "pandas",
        "pandas",
        ver,
        files,
        requires_dist=["numpy>=2.3.3", "python-dateutil>=2.9.0"],
    )
    return _entry(
        "pandas",
        ver,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="c+cython+cpp20",
        depends=["numpy"],
        requires_dist=["numpy>=2.3.3", "python-dateutil>=2.9.0"],
    )


def build_kiwisolver(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build kiwisolver==1.5.1 with -fno-exceptions -fno-rtti (11 throws -> status codes)."""
    ver, sdist, _ = _download_sdist("kiwisolver")
    src_root = _extract_tar(sdist, f"kiwisolver-{ver}")
    cppy_ver, cppy_sdist, _ = _download_sdist("cppy")
    cppy_root = _extract_tar(cppy_sdist, f"cppy-{cppy_ver}")

    gen_root = WORK_DIR / "kiwisolver_gen"
    if gen_root.exists():
        shutil.rmtree(gen_root)
    shutil.copytree(src_root / "kiwi", gen_root / "kiwi")
    shutil.copytree(src_root / "py" / "src", gen_root / "py" / "src")

    # Patch kiwi/solverimpl.h to track SolverError status instead of throwing C++ exceptions.
    impl_p = gen_root / "kiwi" / "solverimpl.h"
    impl_t = impl_p.read_text(encoding="utf-8")
    error_enum = (
        "enum class SolverError {\n"
        "    Ok = 0,\n"
        "    DuplicateConstraint,\n"
        "    UnsatisfiableConstraint,\n"
        "    UnknownConstraint,\n"
        "    DuplicateEditVariable,\n"
        "    BadRequiredStrength,\n"
        "    UnknownEditVariable,\n"
        "    InternalSolverError,\n"
        "};\n\n"
    )
    impl_t = impl_t.replace("namespace impl\n{\n", "namespace impl\n{\n\n" + error_enum, 1)
    impl_t = impl_t.replace(
        "SolverImpl() : m_objective( new Row() ), m_id_tick( 1 ) {}",
        "SolverImpl() : m_objective( new Row() ), m_id_tick( 1 ),"
        ' m_last_error( SolverError::Ok ), m_last_error_msg( "" ) {}\n'
        "\tSolverError lastError() const { return m_last_error; }\n"
        "\tconst char* lastErrorMsg() const { return m_last_error_msg; }\n"
        '\tvoid clearError() { m_last_error = SolverError::Ok; m_last_error_msg = ""; }',
        1,
    )
    impl_t = impl_t.replace(
        "std::unique_ptr<Row> m_objective;\n",
        "std::unique_ptr<Row> m_objective;\n"
        "\tSolverError m_last_error;\n\tconst char* m_last_error_msg;\n",
        1,
    )
    # Also ensure DualOptimizeGuard doesn't clobber an error or call dualOptimize on error.
    impl_t = impl_t.replace(
        "~DualOptimizeGuard() { m_impl.dualOptimize(); }",
        "~DualOptimizeGuard() {"
        " if( m_impl.lastError() == SolverError::Ok ) m_impl.dualOptimize(); }",
    )
    # Replace all 11 throw sites cleanly.
    throw_map = [
        (
            "throw DuplicateConstraint( constraint );",
            (
                "{ m_last_error = SolverError::DuplicateConstraint;"
                ' m_last_error_msg = "DuplicateConstraint"; return; }'
            ),
        ),
        (
            "throw UnsatisfiableConstraint( constraint );",
            (
                "{ m_last_error = SolverError::UnsatisfiableConstraint;"
                ' m_last_error_msg = "UnsatisfiableConstraint"; return; }'
            ),
        ),
        (
            "throw UnknownConstraint( constraint );",
            (
                "{ m_last_error = SolverError::UnknownConstraint;"
                ' m_last_error_msg = "UnknownConstraint"; return; }'
            ),
        ),
        (
            'throw InternalSolverError( "failed to find leaving row" );',
            (
                "{ m_last_error = SolverError::InternalSolverError;"
                ' m_last_error_msg = "failed to find leaving row"; return; }'
            ),
        ),
        (
            "throw DuplicateEditVariable( variable );",
            (
                "{ m_last_error = SolverError::DuplicateEditVariable;"
                ' m_last_error_msg = "DuplicateEditVariable"; return; }'
            ),
        ),
        (
            "throw BadRequiredStrength();",
            (
                "{ m_last_error = SolverError::BadRequiredStrength;"
                ' m_last_error_msg = "A required strength cannot be used in this context.";'
                " return; }"
            ),
        ),
        (
            "throw UnknownEditVariable( variable );",
            (
                "{ m_last_error = SolverError::UnknownEditVariable;"
                ' m_last_error_msg = "UnknownEditVariable"; return; }'
            ),
        ),
        (
            'throw InternalSolverError( "The objective is unbounded." );',
            (
                "{ m_last_error = SolverError::InternalSolverError;"
                ' m_last_error_msg = "The objective is unbounded."; return; }'
            ),
        ),
        (
            'throw InternalSolverError( "Dual optimize failed." );',
            (
                "{ m_last_error = SolverError::InternalSolverError;"
                ' m_last_error_msg = "Dual optimize failed."; return; }'
            ),
        ),
    ]
    for old, new in throw_map:
        impl_t = impl_t.replace(old, new)
    # Guard addConstraint/removeConstraint return in addEditVariable/removeEditVariable.
    impl_t = impl_t.replace(
        "\t\taddConstraint( cn );\n\t\tEditInfo info;",
        "\t\taddConstraint( cn );\n"
        "\t\tif( m_last_error != SolverError::Ok ) return;\n\t\tEditInfo info;",
    )
    impl_t = impl_t.replace(
        "\t\tremoveConstraint( it->second.constraint );\n\t\tm_edits.erase( it );",
        "\t\tremoveConstraint( it->second.constraint );\n"
        "\t\tif( m_last_error != SolverError::Ok ) return;\n\t\tm_edits.erase( it );",
    )
    impl_p.write_text(impl_t, encoding="utf-8")

    # Expose lastError / lastErrorMsg / clearError on kiwi::Solver.
    sol_h = gen_root / "kiwi" / "solver.h"
    sh_t = sol_h.read_text(encoding="utf-8")
    sh_t = sh_t.replace(
        "\tvoid reset()\n\t{\n\t\tm_impl.reset();\n\t}",
        "\tvoid reset()\n\t{\n\t\tm_impl.clearError();\n\t\tm_impl.reset();\n\t}\n\n"
        "\timpl::SolverError lastError() const { return m_impl.lastError(); }\n"
        "\tconst char* lastErrorMsg() const { return m_impl.lastErrorMsg(); }\n"
        "\tvoid clearError() { m_impl.clearError(); }",
    )
    sol_h.write_text(sh_t, encoding="utf-8")

    # Avoid <iostream>/<sstream> dependencies in debug.h under freestanding sysroot.
    dbg_h = gen_root / "kiwi" / "debug.h"
    dbg_h.write_text(
        "#pragma once\n#include <iosfwd>\n#include <string>\n"
        "namespace kiwi { namespace impl { class SolverImpl; } "
        "namespace debug { "
        "inline void dump( const impl::SolverImpl& ) {} "
        "inline void dump( const impl::SolverImpl&, std::ostream& ) {} "
        'inline std::string dumps( const impl::SolverImpl& ) { return ""; } '
        "} }\n",
        encoding="utf-8",
    )

    # Replace std::stringstream in Term/Constraint/Expression repr with freestanding snprintf.
    fmt_helper = (
        "#include <stdio.h>\n#include <string>\n"
        "static inline void _kw_append_double(std::string& out, double v) {\n"
        "    char buf[64];\n"
        '    int n = snprintf(buf, sizeof(buf), "%.15g", v);\n'
        "    if (n > 0) out.append(buf, static_cast<size_t>(n));\n"
        "}\n"
    )
    term_p = gen_root / "py" / "src" / "term.cpp"
    tt = term_p.read_text(encoding="utf-8").replace("#include <sstream>", fmt_helper)
    tt = tt.replace(
        '\tstd::stringstream stream;\n\tstream << self->coefficient << " * ";\n'
        "\tACQUIRE_GLOBAL_LOCK();\n"
        "\tstd::string name = reinterpret_cast<Variable*>( self->variable )->variable.name();\n"
        "\tRELEASE_GLOBAL_LOCK();\n\tstream << name;\n"
        "\treturn PyUnicode_FromString( stream.str().c_str() );",
        "\tstd::string out;\n\t_kw_append_double(out, self->coefficient);\n"
        '\tout += " * ";\n\tACQUIRE_GLOBAL_LOCK();\n'
        "\tstd::string name = reinterpret_cast<Variable*>( self->variable )->variable.name();\n"
        "\tRELEASE_GLOBAL_LOCK();\n\tout += name;\n"
        "\treturn PyUnicode_FromString( out.c_str() );",
    )
    term_p.write_text(tt, encoding="utf-8")

    expr_p = gen_root / "py" / "src" / "expression.cpp"
    et = expr_p.read_text(encoding="utf-8").replace("#include <sstream>", fmt_helper)
    et = et.replace("std::stringstream stream;", "std::string out;")
    et = et.replace(
        'stream << term->coefficient << " * ";',
        '_kw_append_double(out, term->coefficient); out += " * ";',
    )
    et = et.replace("stream << name;", "out += name;")
    et = et.replace('stream << " + ";', 'out += " + ";')
    et = et.replace("stream << self->constant;", "_kw_append_double(out, self->constant);")
    et = et.replace("stream.str().c_str()", "out.c_str()")
    expr_p.write_text(et, encoding="utf-8")

    cn_p = gen_root / "py" / "src" / "constraint.cpp"
    ct = cn_p.read_text(encoding="utf-8").replace("#include <sstream>", fmt_helper)
    ct = ct.replace("std::stringstream stream;", "std::string out;")
    ct = ct.replace(
        'stream << term->coefficient << " * ";',
        '_kw_append_double(out, term->coefficient); out += " * ";',
    )
    ct = ct.replace("stream << name;", "out += name;")
    ct = ct.replace('stream << " + ";', 'out += " + ";')
    ct = ct.replace("stream << expr->constant;", "_kw_append_double(out, expr->constant);")
    ct = ct.replace('stream << " == 0";', 'out += " == 0";')
    ct = ct.replace('stream << " <= 0";', 'out += " <= 0";')
    ct = ct.replace('stream << " >= 0";', 'out += " >= 0";')
    ct = ct.replace(
        'stream << " | strength = " << strength;',
        'out += " | strength = "; _kw_append_double(out, strength);',
    )
    ct = ct.replace('stream << " (VIOLATED)";', 'out += " (VIOLATED)";')
    ct = ct.replace("stream.str().c_str()", "out.c_str()")
    cn_p.write_text(ct, encoding="utf-8")

    # Replace the 7 try/catch blocks in py/src/solver.cpp with explicit error-status checks.
    py_sol = gen_root / "py" / "src" / "solver.cpp"
    ps_t = py_sol.read_text(encoding="utf-8")
    repls = [
        (
            (
                "\ttry\n\t{\n\t\tACQUIRE_GLOBAL_LOCK();\n"
                "\t\tself->solver.addConstraint( cn->constraint );\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n\t}\n"
                "\tcatch( const kiwi::DuplicateConstraint& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( DuplicateConstraint, other );\n\t\treturn 0;\n\t}\n"
                "\tcatch( const kiwi::UnsatisfiableConstraint& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( UnsatisfiableConstraint, other );\n\t\treturn 0;\n\t}"
            ),
            (
                "\tACQUIRE_GLOBAL_LOCK();\n\tself->solver.clearError();\n"
                "\tself->solver.addConstraint( cn->constraint );\n"
                "\tauto _err = self->solver.lastError();\n"
                "\tconst char* _msg = self->solver.lastErrorMsg();\n\tRELEASE_GLOBAL_LOCK();\n"
                "\tif( _err == kiwi::impl::SolverError::DuplicateConstraint )"
                " { PyErr_SetObject( DuplicateConstraint, other ); return 0; }\n"
                "\tif( _err == kiwi::impl::SolverError::UnsatisfiableConstraint )"
                " { PyErr_SetObject( UnsatisfiableConstraint, other ); return 0; }\n"
                "\tif( _err != kiwi::impl::SolverError::Ok )"
                " { PyErr_SetString( PyExc_RuntimeError, _msg ); return 0; }"
            ),
        ),
        (
            (
                "\ttry\n\t{\n\t\tACQUIRE_GLOBAL_LOCK();\n"
                "\t\tself->solver.removeConstraint( cn->constraint );\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n\t}\n"
                "\tcatch( const kiwi::UnknownConstraint& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( UnknownConstraint, other );\n\t\treturn 0;\n\t}"
            ),
            (
                "\tACQUIRE_GLOBAL_LOCK();\n\tself->solver.clearError();\n"
                "\tself->solver.removeConstraint( cn->constraint );\n"
                "\tauto _err = self->solver.lastError();\n"
                "\tconst char* _msg = self->solver.lastErrorMsg();\n\tRELEASE_GLOBAL_LOCK();\n"
                "\tif( _err == kiwi::impl::SolverError::UnknownConstraint )"
                " { PyErr_SetObject( UnknownConstraint, other ); return 0; }\n"
                "\tif( _err != kiwi::impl::SolverError::Ok )"
                " { PyErr_SetString( PyExc_RuntimeError, _msg ); return 0; }"
            ),
        ),
        (
            (
                "\ttry\n\t{\n\t\tACQUIRE_GLOBAL_LOCK();\n"
                "\t\tself->solver.addEditVariable( var->variable, strength );\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n\t}\n"
                "\tcatch( const kiwi::DuplicateEditVariable& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( DuplicateEditVariable, pyvar );\n\t\treturn 0;\n\t}\n"
                "\tcatch( const kiwi::BadRequiredStrength& e )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetString( BadRequiredStrength, e.what() );\n\t\treturn 0;\n\t}"
            ),
            (
                "\tACQUIRE_GLOBAL_LOCK();\n\tself->solver.clearError();\n"
                "\tself->solver.addEditVariable( var->variable, strength );\n"
                "\tauto _err = self->solver.lastError();\n"
                "\tconst char* _msg = self->solver.lastErrorMsg();\n\tRELEASE_GLOBAL_LOCK();\n"
                "\tif( _err == kiwi::impl::SolverError::DuplicateEditVariable )"
                " { PyErr_SetObject( DuplicateEditVariable, pyvar ); return 0; }\n"
                "\tif( _err == kiwi::impl::SolverError::BadRequiredStrength )"
                " { PyErr_SetString( BadRequiredStrength, _msg ); return 0; }\n"
                "\tif( _err != kiwi::impl::SolverError::Ok )"
                " { PyErr_SetString( PyExc_RuntimeError, _msg ); return 0; }"
            ),
        ),
        (
            (
                "\ttry\n\t{\n\t\tACQUIRE_GLOBAL_LOCK();\n"
                "\t\tself->solver.removeEditVariable( var->variable );\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n\t}\n"
                "\tcatch( const kiwi::UnknownEditVariable& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( UnknownEditVariable, other );\n\t\treturn 0;\n\t}"
            ),
            (
                "\tACQUIRE_GLOBAL_LOCK();\n\tself->solver.clearError();\n"
                "\tself->solver.removeEditVariable( var->variable );\n"
                "\tauto _err = self->solver.lastError();\n"
                "\tconst char* _msg = self->solver.lastErrorMsg();\n\tRELEASE_GLOBAL_LOCK();\n"
                "\tif( _err == kiwi::impl::SolverError::UnknownEditVariable )"
                " { PyErr_SetObject( UnknownEditVariable, other ); return 0; }\n"
                "\tif( _err != kiwi::impl::SolverError::Ok )"
                " { PyErr_SetString( PyExc_RuntimeError, _msg ); return 0; }"
            ),
        ),
        (
            (
                "\ttry\n\t{\n\t\tACQUIRE_GLOBAL_LOCK();\n"
                "\t\tself->solver.suggestValue( var->variable, value );\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n\t}\n"
                "\tcatch( const kiwi::UnknownEditVariable& )\n\t{\n"
                "\t\tRELEASE_GLOBAL_LOCK();\n"
                "\t\tPyErr_SetObject( UnknownEditVariable, pyvar );\n\t\treturn 0;\n\t}"
            ),
            (
                "\tACQUIRE_GLOBAL_LOCK();\n\tself->solver.clearError();\n"
                "\tself->solver.suggestValue( var->variable, value );\n"
                "\tauto _err = self->solver.lastError();\n"
                "\tconst char* _msg = self->solver.lastErrorMsg();\n\tRELEASE_GLOBAL_LOCK();\n"
                "\tif( _err == kiwi::impl::SolverError::UnknownEditVariable )"
                " { PyErr_SetObject( UnknownEditVariable, pyvar ); return 0; }\n"
                "\tif( _err != kiwi::impl::SolverError::Ok )"
                " { PyErr_SetString( PyExc_RuntimeError, _msg ); return 0; }"
            ),
        ),
    ]
    for old, new in repls:
        if old not in ps_t:
            raise RuntimeError(f"kiwisolver patch pattern not found:\n{old[:120]}")
        ps_t = ps_t.replace(old, new, 1)
    py_sol.write_text(ps_t, encoding="utf-8")

    # Guard unused std::recursive_mutex global_lock when Py_GIL_DISABLED is off.
    py_kw = gen_root / "py" / "src" / "kiwisolver.cpp"
    pkw = py_kw.read_text(encoding="utf-8")
    pkw = pkw.replace(
        "std::recursive_mutex global_lock;",
        "#ifdef Py_GIL_DISABLED\nstd::recursive_mutex global_lock;\n#endif",
    )
    py_kw.write_text(pkw, encoding="utf-8")

    # Replace remaining std::map uses with kiwi's bundled Loki::AssocVector (zero RB-tree deps).
    cn_h = gen_root / "kiwi" / "constraint.h"
    cn_ht = cn_h.read_text(encoding="utf-8")
    cn_ht = cn_ht.replace("#include <map>", '#include "AssocVector.h"', 1)
    cn_ht = cn_ht.replace("std::map<Variable, double>", "Loki::AssocVector<Variable, double>")
    cn_h.write_text(cn_ht, encoding="utf-8")

    util_h = gen_root / "py" / "src" / "util.h"
    u_ht = util_h.read_text(encoding="utf-8")
    u_ht = u_ht.replace("#include <map>", "#include <kiwi/AssocVector.h>", 1)
    u_ht = u_ht.replace("std::map<PyObject*, double>", "Loki::AssocVector<PyObject*, double>")
    util_h.write_text(u_ht, encoding="utf-8")

    # Fix all 17 METH_NOARGS functions to take (self, PyObject* _unused) for strict Wasm64
    # call_indirect typing.
    noargs_names = (
        "Solver_updateVariables",
        "Solver_reset",
        "Solver_dump",
        "Solver_dumps",
        "Term_variable",
        "Term_coefficient",
        "Term_value",
        "Expression_terms",
        "Expression_constant",
        "Expression_value",
        "Constraint_expression",
        "Constraint_op",
        "Constraint_strength",
        "Constraint_violated",
        "Variable_name",
        "Variable_context",
        "Variable_value",
    )
    noargs_re = re.compile(
        r"\b(" + "|".join(noargs_names) + r")\s*\(\s*([A-Za-z_]\w*\s*\*\s*self)\s*\)"
    )
    for src_cpp in (gen_root / "py" / "src").glob("*.cpp"):
        txt = src_cpp.read_text(encoding="utf-8")
        new_txt = noargs_re.sub(r"\1( \2, PyObject* /*unused*/ )", txt)
        if new_txt != txt:
            src_cpp.write_text(new_txt, encoding="utf-8")

    # Ensure single-threaded compilation without std::recursive_mutex header issues.
    cpp_srcs = sorted((gen_root / "py" / "src").glob("*.cpp"))
    cpp_flags = [
        "--target=wasm64-unknown-unknown",
        "-std=c++17",
        "-nostdinc++",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_CXX_INC),
        "-isystem",
        "/usr/include/c++/13",
        "-isystem",
        "/usr/include/x86_64-linux-gnu/c++/13",
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CODECS_INC),
        "-I",
        str(gen_root),
        "-I",
        str(gen_root / "py" / "src"),
        "-I",
        str(cppy_root / "cppy" / "include"),
        "-fno-exceptions",
        "-fno-rtti",
        "-Drestrict=__restrict__",
        "-DPARRU_EXT_MODULE=1",
        "-DPARRU_DYLINK_PIC=1",
        "-fPIC",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-fvisibility=hidden",
        "-fvisibility-inlines-hidden",
        "-Wno-everything",
    ]
    objs = _compile_sources(clang, "kiwisolver", cpp_srcs, cpp_flags, is_cpp=True)
    link_inputs = [*objs]
    if SYSROOT_CXX_LIB.is_file():
        link_inputs.append(SYSROOT_CXX_LIB)
    wasm, imps, exps = _link_pkg_wasm(
        "kiwisolver",
        link_inputs,
        ["PyInit__cext"],
        main_exports=main_exports,
    )
    files = _collect_py_tree(src_root / "py" / "kiwisolver", "kiwisolver/")
    site_zip = _package_site_zip("kiwisolver", "kiwisolver", ver, files)
    return _entry(
        "kiwisolver",
        ver,
        wasm,
        imps,
        exps,
        [["kiwisolver._cext", "PyInit__cext"]],
        site_zip,
        lang="cpp17-noexc",
    )


# ---- Wave D (L4-OS Continuation / Itanium EH / Freestanding LLVM 24 libc++) ----

LIBCXX_INC = REPO_ROOT / "target" / "wasm64-sysroot" / "include" / "c++" / "v1"
LIBCXX_WASM = REPO_ROOT / "target" / "wasm64-pkgs" / "libcxx_w64.wasm"
PYBIND11_INC = EXTRACT_DIR / "pybind11-3.1.0" / "include"


def _cxx_l4eh_flags(
    extra_incs: list[Path],
    *,
    std: str = "c++20",
    opt: str = "-O2",
    pass_plugin: bool = True,
) -> list[str]:
    flags = [
        "--target=wasm64-unknown-unknown",
        f"-std={std}",
        "-nostdinc",
        "-nostdinc++",
        "-isystem",
        str(LIBCXX_INC),
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(CPY_ROOT / "Include"),
        "-I",
        str(CPY_ROOT / "Include" / "internal"),
        "-I",
        str(CODECS_INC),
    ]
    for inc in extra_incs:
        flags.extend(["-I", str(inc)])
    flags.extend(
        [
            "-fexceptions",
            "-frtti",
            "-D__PARRU_W64__=1",
            "-DPARRU_EXT_MODULE=1",
            "-DPARRU_DYLINK_PIC=1",
            "-Drestrict=__restrict__",
            "-fPIC",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-ffreestanding",
            opt,
            "-DNDEBUG",
            "-fvisibility=hidden",
            "-Wno-everything",
        ]
    )
    if pass_plugin:
        flags.append(f"-fpass-plugin={CONT_PASS_SO}")
    return flags


def _libcxx_exports() -> dict[str, int]:
    _, exps, _ = parse_wasm_ie(LIBCXX_WASM)
    return exps


def _numpy_overlay_dir(gen_dir: Path) -> Path:
    numpy_inc = (
        REPO_ROOT / "target" / "phase-j" / "src" / "numpy-2.6.0rc1" / "numpy" / "_core" / "include"
    )
    numpy_cfg_inc = REPO_ROOT / "target" / "phase-j" / "numpy-build" / "gen" / "core_cfg" / "numpy"
    out_root = gen_dir / "np_inc"
    out_dir = out_root / "numpy"
    if out_root.exists():
        shutil.rmtree(out_root)
    shutil.copytree(numpy_inc / "numpy", out_dir)
    for gen_h in numpy_cfg_inc.glob("*.h"):
        shutil.copy2(gen_h, out_dir / gen_h.name)
    return out_root


def _numpy_wasm_exports() -> dict[str, int]:
    numpy_wasm = REPO_ROOT / "target" / "wasm64-bundles" / "dylink" / "libparru_numpy_scalar.wasm"
    if numpy_wasm.is_file():
        _, exps, _ = parse_wasm_ie(numpy_wasm)
        return exps
    return {}


def build_rapidfuzz(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build real upstream rapidfuzz==4.0.1 C++/Cython extensions (scalar, zero x86_64_v3)."""
    ver, sdist, _ = _download_sdist("rapidfuzz")
    src_root = _extract_tar(sdist, f"rapidfuzz-{ver}")
    gen_dir = WORK_DIR / "rapidfuzz_gen"
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    rf_dir = gen_dir / "rapidfuzz"
    shutil.copytree(src_root / "src" / "rapidfuzz", rf_dir)
    tp_path = rf_dir / "thread_pool.hpp"
    tp_txt = tp_path.read_text(encoding="utf-8")
    tp_txt = tp_txt.replace(
        "#ifndef _WIN32\n#include <pthread.h>\n#endif",
        "#if !defined(_WIN32) && !defined(__PARRU_W64__)\n#include <pthread.h>\n#endif",
        1,
    )
    tp_txt = tp_txt.replace(
        "pthread_atfork(before_fork, after_fork_parent, after_fork_child);",
        "#ifndef __PARRU_W64__\n"
        "            pthread_atfork(before_fork, after_fork_parent, after_fork_child);\n#endif",
        1,
    )
    tp_txt = tp_txt.replace(
        "    size_t reserve(size_t count) noexcept\n    {",
        "    size_t reserve(size_t count) noexcept\n    {\n"
        "#ifdef __PARRU_W64__\n        (void)count;\n        return 0;\n#endif",
        1,
    )
    tp_path.write_text(tp_txt, encoding="utf-8")
    # On scalar Wasm64 (no x86 cpuid.h), CpuInfo reports zero x86 SIMD features.
    (rf_dir / "FeatureDetector" / "CpuInfo.cpp").write_text(
        '#include "CpuInfo.hpp"\nCpuInfo::CpuInfo() : supportedFeatures(0) {}\n',
        encoding="utf-8",
    )
    extern_rf = src_root / "extern" / "rapidfuzz-cpp"
    extra_incs = [gen_dir, src_root / "src", rf_dir, rf_dir / "distance"]
    if extern_rf.is_dir():
        extra_incs.append(extern_rf)

    cxx_srcs = [
        rf_dir / "_feature_detector_cpp.cxx",
        rf_dir / "FeatureDetector" / "CpuInfo.cpp",
        rf_dir / "fuzz_cpp.cxx",
        rf_dir / "process_cpp_impl.cxx",
        rf_dir / "distance" / "_initialize_cpp.cxx",
        rf_dir / "distance" / "metrics_cpp.cxx",
    ]
    missing = [str(p) for p in cxx_srcs if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"rapidfuzz missing sources: {missing}")

    flags = _cxx_l4eh_flags(extra_incs, std="c++17", opt="-O2")
    objs = _compile_sources(clang, "rapidfuzz", cxx_srcs, flags, is_cpp=True)
    exts = [
        ["rapidfuzz._feature_detector_cpp", "PyInit__feature_detector_cpp"],
        ["rapidfuzz.fuzz_cpp", "PyInit_fuzz_cpp"],
        ["rapidfuzz.process_cpp_impl", "PyInit_process_cpp_impl"],
        ["rapidfuzz.distance._initialize_cpp", "PyInit__initialize_cpp"],
        ["rapidfuzz.distance.metrics_cpp", "PyInit_metrics_cpp"],
    ]
    dep_exps = _libcxx_exports()
    wasm, imps, exps = _link_pkg_wasm(
        "rapidfuzz",
        objs,
        [sym for _, sym in exts],
        main_exports=main_exports,
        dep_exports=dep_exps,
    )
    files = _collect_py_tree(rf_dir, "rapidfuzz/")
    site_zip = _package_site_zip("rapidfuzz", "rapidfuzz", ver, files)
    return _entry(
        "rapidfuzz",
        ver,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="cpp17-libcxx-l4eh",
        depends=["libcxx"],
    )


def build_contourpy(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build real upstream contourpy==1.4.0 via pybind11 3.1.0 + freestanding libc++ + L4 EH."""
    ver, sdist, _ = _download_sdist("contourpy")
    src_root = _extract_tar(sdist, f"contourpy-{ver}")
    gen_dir = WORK_DIR / "contourpy_gen"
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    src_copy = gen_dir / "src"
    shutil.copytree(src_root / "src", src_copy)
    np_inc = _numpy_overlay_dir(gen_dir)

    # Single-threaded cooperative fallback inside Wasm64 (zero OS std::thread spawn).
    threaded_cpp = src_copy / "threaded.cpp"
    t_txt = threaded_cpp.read_text(encoding="utf-8")
    t_txt = t_txt.replace(
        "_n_threads(limit_n_threads(n_threads, get_n_chunks())),",
        "_n_threads(1),",
        1,
    )
    t_txt = t_txt.replace(
        "std::vector<std::thread> threads;",
        "/* __PARRU_W64__: single cooperative fiber */\n"
        "    if (false) { std::vector<std::thread> threads;",
        1,
    )
    t_txt = t_txt.replace(
        "thread_function(std::ref(return_lists));  // Main thread work.",
        "} thread_function(std::ref(return_lists));  // Main thread work.",
        1,
    )
    t_txt = t_txt.replace(
        "for (auto& thread : threads)\n        thread.join();\n"
        "    assert(_next_chunk == 2*get_n_chunks());\n    threads.clear();",
        "assert(_next_chunk == 2*get_n_chunks());",
        1,
    )
    threaded_cpp.write_text(t_txt, encoding="utf-8")

    cpp_names = (
        "chunk_local.cpp",
        "contour_generator.cpp",
        "converter.cpp",
        "fill_type.cpp",
        "line_type.cpp",
        "mpl2005_original.cpp",
        "mpl2005.cpp",
        "mpl2014.cpp",
        "outer_or_hole.cpp",
        "serial.cpp",
        "threaded.cpp",
        "util.cpp",
        "wrap.cpp",
        "z_interp.cpp",
    )
    cpp_srcs = [src_copy / n for n in cpp_names]
    flags = [
        *_cxx_l4eh_flags([PYBIND11_INC, np_inc, src_copy], std="c++17", opt="-O2"),
        f'-DCONTOURPY_VERSION="{ver}"',
    ]
    objs = _compile_sources(clang, "contourpy", cpp_srcs, flags, is_cpp=True)
    exts = [["contourpy._contourpy", "PyInit__contourpy"]]
    dep_exps = {**_libcxx_exports(), **_numpy_wasm_exports()}
    wasm, imps, exps = _link_pkg_wasm(
        "contourpy",
        objs,
        ["PyInit__contourpy"],
        main_exports=main_exports,
        dep_exports=dep_exps,
    )
    files = _collect_py_tree(src_root / "lib" / "contourpy", "contourpy/")
    site_zip = _package_site_zip(
        "contourpy", "contourpy", ver, files, requires_dist=["numpy>=1.25"]
    )
    return _entry(
        "contourpy",
        ver,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="cpp17-pybind11-l4eh",
        depends=["numpy", "libcxx"],
    )


def build_matplotlib(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build upstream matplotlib==3.11.2 (Agg/SVG/PDF/PS/ft2font/qhull/tri/_tkagg + mpl-data)."""
    ver, sdist, _ = _download_sdist("matplotlib")
    src_root = _extract_tar(sdist, f"matplotlib-{ver}")
    ft_root = EXTRACT_DIR / "freetype-2.13.3"
    qhull_root = EXTRACT_DIR / "qhull-8.0.2"
    agg_root = src_root / "extern" / "agg24-svn"

    gen_dir = WORK_DIR / "matplotlib_gen"
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    src_copy = gen_dir / "src"
    shutil.copytree(src_root / "src", src_copy)
    np_inc = _numpy_overlay_dir(gen_dir)

    # Wire _tkagg.cpp under __PARRU_W64__ to Parru's freestanding Tcl9/_tkinter PhotoImage bridge.
    tkagg_cpp = src_copy / "_tkagg.cpp"
    tk_bridge = r"""
#if defined(__PARRU_W64__)
#include <Python.h>
#include <pybind11/pybind11.h>
#include <pybind11/numpy.h>
#include <string>
#include <tuple>
namespace py = pybind11;
using namespace pybind11::literals;

static void mpl_tk_blit(
    py::object interp_obj,
    const char *photo_name,
    py::array_t<unsigned char> data,
    int comp_rule,
    std::tuple<int, int, int, int> offset,
    std::tuple<int, int, int, int> bbox
) {
    (void)comp_rule;
    (void)offset;
    (void)bbox;
    auto *tkapp_obj = static_cast<PyObject *>(PyLong_AsVoidPtr(interp_obj.ptr()));
    if (!tkapp_obj || PyErr_Occurred()) {
        throw py::error_already_set();
    }
    py::handle tkapp(tkapp_obj);
    auto r = data.unchecked<3>();
    if (r.shape(2) != 4) {
        throw py::value_error("Data pointer must be RGBA");
    }
    py::bytes raw(reinterpret_cast<const char *>(data.data()), static_cast<size_t>(data.nbytes()));
    tkapp.attr("call")(photo_name, "put", raw);
}

static py::object mpl_tk_enable_dpi_awareness(py::object frame_handle, py::object interp) {
    (void)frame_handle;
    (void)interp;
    return py::none();
}

PYBIND11_MODULE(_tkagg, m) {
    m.def("blit", &mpl_tk_blit,
          "interp"_a, "photo_name"_a, "data"_a, "comp_rule"_a, "offset"_a, "bbox"_a);
    m.def("enable_dpi_awareness", &mpl_tk_enable_dpi_awareness,
          "frame_handle"_a, "interp"_a);
    m.attr("TK_PHOTO_COMPOSITE_OVERLAY") = 0;
    m.attr("TK_PHOTO_COMPOSITE_SET") = 1;
}
#else
"""
    tkagg_cpp.write_text(
        tk_bridge + tkagg_cpp.read_text(encoding="utf-8") + "\n#endif\n",
        encoding="utf-8",
    )

    # 1. FreeType 2.13.3 compiled WITH L4-OS pass plugin so real ft_setjmp/ft_longjmp works.
    ft_srcs = [
        p
        for p in (
            ft_root / "src/autofit/autofit.c",
            ft_root / "src/base/ftbase.c",
            ft_root / "src/base/ftbbox.c",
            ft_root / "src/base/ftbdf.c",
            ft_root / "src/base/ftbitmap.c",
            ft_root / "src/base/ftcid.c",
            ft_root / "src/base/ftdebug.c",
            ft_root / "src/base/ftfstype.c",
            ft_root / "src/base/ftgasp.c",
            ft_root / "src/base/ftglyph.c",
            ft_root / "src/base/ftgxval.c",
            ft_root / "src/base/ftinit.c",
            ft_root / "src/base/ftmm.c",
            ft_root / "src/base/ftotval.c",
            ft_root / "src/base/ftpatent.c",
            ft_root / "src/base/ftpfr.c",
            ft_root / "src/base/ftstroke.c",
            ft_root / "src/base/ftsynth.c",
            ft_root / "src/base/ftsystem.c",
            ft_root / "src/base/fttype1.c",
            ft_root / "src/base/ftwinfnt.c",
            ft_root / "src/bdf/bdf.c",
            ft_root / "src/cff/cff.c",
            ft_root / "src/cid/type1cid.c",
            ft_root / "src/gzip/ftgzip.c",
            ft_root / "src/lzw/ftlzw.c",
            ft_root / "src/pcf/pcf.c",
            ft_root / "src/pfr/pfr.c",
            ft_root / "src/psaux/psaux.c",
            ft_root / "src/pshinter/pshinter.c",
            ft_root / "src/psnames/psnames.c",
            ft_root / "src/raster/raster.c",
            ft_root / "src/sdf/sdf.c",
            ft_root / "src/sfnt/sfnt.c",
            ft_root / "src/smooth/smooth.c",
            ft_root / "src/svg/svg.c",
            ft_root / "src/truetype/truetype.c",
            ft_root / "src/type1/type1.c",
            ft_root / "src/type42/type42.c",
            ft_root / "src/winfonts/winfnt.c",
        )
        if p.is_file()
    ]
    ft_objs = _compile_sources(
        clang,
        "freetype_mpl_cont",
        ft_srcs,
        [
            *_base_cflags([ft_root / "include", CODECS_INC]),
            "-DFT2_BUILD_LIBRARY=1",
            "-DFT_CONFIG_OPTION_SYSTEM_ZLIB=1",
            f"-fpass-plugin={CONT_PASS_SO}",
            "-Wno-everything",
        ],
    )

    # 2. qhull 8.0.2 (reentrant libqhull_r, compiled with pass plugin for real setjmp/longjmp).
    qh_names = (
        "geom2_r.c",
        "geom_r.c",
        "global_r.c",
        "io_r.c",
        "libqhull_r.c",
        "mem_r.c",
        "merge_r.c",
        "poly2_r.c",
        "poly_r.c",
        "qset_r.c",
        "random_r.c",
        "rboxlib_r.c",
        "stat_r.c",
        "usermem_r.c",
        "userprintf_rbox_r.c",
        "userprintf_r.c",
        "user_r.c",
    )
    qh_objs = _compile_sources(
        clang,
        "qhull_mpl_cont",
        [qhull_root / "src" / "libqhull_r" / n for n in qh_names],
        [
            *_base_cflags([qhull_root / "src"]),
            f"-fpass-plugin={CONT_PASS_SO}",
            "-Wno-everything",
        ],
    )

    # 3. Bundled agg24-svn.
    agg_srcs = sorted((agg_root / "src").glob("*.cpp"))
    agg_objs = _compile_sources(
        clang,
        "agg24_mpl",
        agg_srcs,
        _cxx_l4eh_flags([agg_root / "include"], std="c++17", opt="-O2"),
        is_cpp=True,
    )

    # 3b. Real upstream HarfBuzz 14.1.0 (unity build, zero exceptions/RTTI, zero threads).
    hb_root = EXTRACT_DIR / "harfbuzz-14.1.0"
    sb_root = EXTRACT_DIR / "SheenBidi-3.0.0"
    raqm_root = EXTRACT_DIR / "libraqm-0.10.5"
    raqm_inc = gen_dir / "raqm_inc"
    raqm_inc.mkdir(parents=True, exist_ok=True)
    raqm_ver_in = (raqm_root / "src" / "raqm-version.h.in").read_text(encoding="utf-8")
    (raqm_inc / "raqm-version.h").write_text(
        raqm_ver_in.replace("@RAQM_VERSION_MAJOR@", "0")
        .replace("@RAQM_VERSION_MINOR@", "10")
        .replace("@RAQM_VERSION_MICRO@", "5")
        .replace("@RAQM_VERSION@", "0.10.5"),
        encoding="utf-8",
    )
    hb_flags = [
        "--target=wasm64-unknown-unknown",
        "-std=c++17",
        "-nostdinc",
        "-nostdinc++",
        "-isystem",
        str(LIBCXX_INC),
        "-isystem",
        str(SYSROOT_INC),
        "-I",
        str(FREESTANDING_DIR),
        "-I",
        str(hb_root / "src"),
        "-I",
        str(ft_root / "include"),
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-threadsafe-statics",
        "-DHB_NO_MT=1",
        "-DHAVE_OT=1",
        "-DHAVE_FREETYPE=1",
        "-DHB_NO_MMAP=1",
        "-DHB_NDEBUG=1",
        "-D__PARRU_W64__=1",
        "-fPIC",
        "-mno-simd128",
        "-mno-relaxed-simd",
        "-ffreestanding",
        "-O2",
        "-DNDEBUG",
        "-fvisibility=hidden",
        "-Wno-everything",
    ]
    hb_objs = _compile_sources(
        clang,
        "harfbuzz_mpl",
        [hb_root / "src" / "harfbuzz.cc"],
        hb_flags,
        is_cpp=True,
    )

    # 3c. Real upstream SheenBidi 3.0.0 (pure C99 unity build).
    sb_objs = _compile_sources(
        clang,
        "sheenbidi_mpl",
        [sb_root / "Source" / "SheenBidi.c"],
        [
            *_base_cflags([sb_root / "Headers", sb_root / "Source"]),
            "-DSB_CONFIG_UNITY=1",
            "-Wno-everything",
        ],
    )

    # 3d. Real upstream libraqm 0.10.5 (wired to FreeType + HarfBuzz + SheenBidi).
    raqm_objs = _compile_sources(
        clang,
        "libraqm_mpl",
        [raqm_root / "src" / "raqm.c"],
        [
            *_base_cflags(
                [
                    raqm_inc,
                    raqm_root / "src",
                    ft_root / "include",
                    hb_root / "src",
                    sb_root / "Headers",
                ]
            ),
            "-DRAQM_SHEENBIDI=1",
            "-DRAQM_SHEENBIDI_GT_2_9=1",
            "-Wno-everything",
        ],
    )

    # 4. Matplotlib C++ / pybind11 extension modules.
    mpl_cpp_srcs = [
        src_copy / "_backend_agg.cpp",
        src_copy / "_backend_agg_wrapper.cpp",
        src_copy / "_c_internal_utils.cpp",
        src_copy / "ft2font.cpp",
        src_copy / "ft2font_wrapper.cpp",
        src_copy / "_image_wrapper.cpp",
        src_copy / "py_converters.cpp",
        src_copy / "_path_wrapper.cpp",
        src_copy / "_qhull_wrapper.cpp",
        src_copy / "_tkagg.cpp",
        src_copy / "tri" / "_tri.cpp",
        src_copy / "tri" / "_tri_wrapper.cpp",
    ]
    mpl_flags = [
        *_cxx_l4eh_flags(
            [
                PYBIND11_INC,
                np_inc,
                src_copy,
                agg_root / "include",
                ft_root / "include",
                qhull_root / "src",
                raqm_inc,
                raqm_root / "src",
                hb_root / "src",
            ],
            std="c++17",
            opt="-O2",
        ),
        '-DFREETYPE_BUILD_TYPE="local"',
        "-DMPL_DEVNULL=/dev/null",
    ]
    mpl_objs = _compile_sources(clang, "matplotlib", mpl_cpp_srcs, mpl_flags, is_cpp=True)

    exts = [
        ["matplotlib.backends._backend_agg", "PyInit__backend_agg"],
        ["matplotlib._c_internal_utils", "PyInit__c_internal_utils"],
        ["matplotlib.ft2font", "PyInit_ft2font"],
        ["matplotlib._image", "PyInit__image"],
        ["matplotlib._path", "PyInit__path"],
        ["matplotlib._qhull", "PyInit__qhull"],
        ["matplotlib.backends._tkagg", "PyInit__tkagg"],
        ["matplotlib._tri", "PyInit__tri"],
    ]
    dep_exps = {**_libcxx_exports(), **_numpy_wasm_exports()}
    wasm, imps, exps = _link_pkg_wasm(
        "matplotlib",
        [*mpl_objs, *agg_objs, *ft_objs, *qh_objs, *hb_objs, *sb_objs, *raqm_objs],
        [sym for _, sym in exts],
        main_exports=main_exports,
        dep_exports=dep_exps,
    )
    files = _collect_py_tree(src_root / "lib" / "matplotlib", "matplotlib/")
    # Ensure mpl-data fonts/styles/colormaps/images/matplotlibrc are bundled.
    mpl_data_root = src_root / "lib" / "matplotlib" / "mpl-data"
    if mpl_data_root.is_dir():
        for p in sorted(mpl_data_root.rglob("*")):
            if p.is_file():
                rel = "matplotlib/mpl-data/" + p.relative_to(mpl_data_root).as_posix()
                if rel not in files:
                    files[rel] = p.read_bytes()
    # Allow FontManager to enumerate bundled mpl-data fonts directly from zipimport ROM.
    if "matplotlib/font_manager.py" in files:
        fm_src = files["matplotlib/font_manager.py"].decode("utf-8")
        fm_anchor = '            for fontext in ["afm", "ttf"]:'
        if fm_anchor in fm_src and "PARRU_ZIP_MPL_DATA_FONTS" not in fm_src:
            fm_patch = (
                "            # PARRU_ZIP_MPL_DATA_FONTS: discover bundled fonts inside .zip ROM\n"
                "            _dp = str(mpl.get_data_path())\n"
                "            if '.zip/' in _dp and not os.path.isdir(\n"
                "                os.path.join(_dp, 'fonts', 'ttf')\n"
                "            ):\n"
                "                import zipfile as _zf\n"
                "                _zpath, _zsub = _dp.split('.zip/', 1)\n"
                "                _zpath += '.zip'\n"
                "                _prefix = _zsub.rstrip('/') + '/fonts/'\n"
                "                try:\n"
                "                    with _zf.ZipFile(_zpath, 'r') as _z:\n"
                "                        for _zn in _z.namelist():\n"
                "                            if _zn.startswith(_prefix) and _zn.lower().endswith(\n"
                "                                ('.ttf', '.otf', '.afm')\n"
                "                            ):\n"
                "                                try:\n"
                "                                    self.addfont(_zpath + '/' + _zn)\n"
                "                                except Exception:\n"
                "                                    pass\n"
                "                except Exception:\n"
                "                    pass\n"
            )
            fm_src = fm_src.replace(fm_anchor, fm_patch + fm_anchor, 1)
            files["matplotlib/font_manager.py"] = fm_src.encode("utf-8")
            files.pop("matplotlib/font_manager.pyc", None)
    # Provide clean _version.py if sdist lacks setuptools_scm output.
    if "matplotlib/_version.py" not in files:
        files["matplotlib/_version.py"] = (
            f'version = "{ver}"\nversion_tuple = tuple(int(x) for x in "{ver}".split(".")[:3])\n'
        ).encode()
    # Also include pylab.py and mpl_toolkits.
    pylab_py = src_root / "lib" / "pylab.py"
    if pylab_py.is_file():
        files["pylab.py"] = pylab_py.read_bytes()
    mpl_toolkits_dir = src_root / "lib" / "mpl_toolkits"
    if mpl_toolkits_dir.is_dir():
        files.update(_collect_py_tree(mpl_toolkits_dir, "mpl_toolkits/"))

    mpl_requires = [
        "contourpy>=1.0.1",
        "cycler>=0.10",
        "fonttools>=4.22.0",
        "kiwisolver>=1.3.1",
        "numpy>=1.25",
        "packaging>=20.0",
        "pillow>=9",
        "pyparsing>=2.3.1",
        "python-dateutil>=2.7",
    ]
    site_zip = _package_site_zip(
        "matplotlib",
        "matplotlib",
        ver,
        files,
        requires_dist=mpl_requires,
    )
    return _entry(
        "matplotlib",
        ver,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="cpp17-pybind11-l4eh",
        depends=["numpy", "pillow", "contourpy", "kiwisolver", "libcxx"],
        requires_dist=mpl_requires,
    )


def build_greenlet(clang: str, main_exports: dict[str, int]) -> dict[str, Any]:
    """Build real upstream greenlet==3.5.6 backed by Parru L4-OS cooperative continuations."""
    ver, sdist, _ = _download_sdist("greenlet")
    src_root = _extract_tar(sdist, f"greenlet-{ver}")
    gen_dir = WORK_DIR / "greenlet_gen"
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    g_copy = gen_dir / "greenlet"
    shutil.copytree(src_root / "src" / "greenlet", g_copy)

    # Pure L4-OS Wasm64 continuation switch header (zero inline asm, zero POSIX ucontext).
    (g_copy / "platform" / "switch_wasm64_parru.h").write_text(
        """\
#ifndef PARRU_SWITCH_WASM64_H
#define PARRU_SWITCH_WASM64_H
#define STACK_REFPLUS 1
#ifdef SLP_EVAL
#define STACK_MAGIC 0
#include <parru_l4_cont.h>

static ParruContHandle g_parru_target_cont = 0;

static int slp_switch(void) {
    (void)parru_l4_cont_switch(g_parru_target_cont, 0);
    return 0;
}
#endif
#endif
""",
        encoding="utf-8",
    )
    ps_path = g_copy / "slp_platformselect.h"
    ps_txt = ps_path.read_text(encoding="utf-8")
    if "__PARRU_W64__" not in ps_txt:
        ps_txt = ps_txt.replace(
            "#if   defined(MS_WIN32)",
            "#if   defined(__PARRU_W64__)\n"
            '# include "platform/switch_wasm64_parru.h"\n#elif defined(MS_WIN32)',
            1,
        )
        ps_path.write_text(ps_txt, encoding="utf-8")

    def _require(needle: str, text: str, label: str) -> None:
        if needle not in text:
            raise RuntimeError(f"greenlet patch anchor missing in {label}: {needle!r}")

    # Patch TGreenlet.hpp: per-Greenlet L4 continuation handle + pending run pointer.
    tg_hpp = g_copy / "TGreenlet.hpp"
    hpp_txt = tg_hpp.read_text(encoding="utf-8")
    _require('#include "greenlet_allocator.hpp"', hpp_txt, "TGreenlet.hpp")
    hpp_txt = hpp_txt.replace(
        '#include "greenlet_allocator.hpp"',
        '#include "greenlet_allocator.hpp"\n'
        "#ifdef __PARRU_W64__\n#include <parru_l4_cont.h>\n#endif",
        1,
    )
    _require("        PythonState python_state;", hpp_txt, "TGreenlet.hpp")
    hpp_txt = hpp_txt.replace(
        "        PythonState python_state;",
        "        PythonState python_state;\n"
        "#ifdef __PARRU_W64__\n        ParruContHandle _parru_cont = 0;\n#endif",
        1,
    )
    ib_anchor = "        void inner_bootstrap(PyGreenlet* origin_greenlet, PyObject* run);"
    _require(ib_anchor, hpp_txt, "TGreenlet.hpp")
    hpp_txt = hpp_txt.replace(
        ib_anchor,
        ib_anchor + "\n#ifdef __PARRU_W64__\n"
        "        PyObject* _parru_pending_run = nullptr;\n"
        "        static int64_t parru_entry(void* raw_self, int64_t init_val);\n#endif",
        1,
    )
    tg_hpp.write_text(hpp_txt, encoding="utf-8")

    # Patch TGreenlet.cpp: select target continuation handle before slp_switch().
    tg_cpp = g_copy / "TGreenlet.cpp"
    cpp_txt = tg_cpp.read_text(encoding="utf-8")
    _require("        err = slp_switch();", cpp_txt, "TGreenlet.cpp")
    cpp_txt = cpp_txt.replace(
        "        err = slp_switch();",
        "#ifdef __PARRU_W64__\n"
        "        g_parru_target_cont = this->_parru_cont;\n#endif\n"
        "        err = slp_switch();",
        1,
    )
    tg_cpp.write_text(cpp_txt, encoding="utf-8")

    # Patch TUserGreenlet.cpp: real continuation alloc/free/entry trampoline.
    tu_cpp = g_copy / "TUserGreenlet.cpp"
    tu_txt = tu_cpp.read_text(encoding="utf-8")
    _require("    this->tp_clear();\n}", tu_txt, "TUserGreenlet.cpp")
    tu_txt = tu_txt.replace(
        "    this->tp_clear();\n}",
        """    this->tp_clear();
#ifdef __PARRU_W64__
    if (this->_parru_pending_run != nullptr) {
        PyObject* pending = this->_parru_pending_run;
        this->_parru_pending_run = nullptr;
        Py_DECREF(pending);
    }
    if (this->_parru_cont != 0) {
        parru_l4_cont_free(this->_parru_cont);
        this->_parru_cont = 0;
    }
#endif
}

#ifdef __PARRU_W64__
int64_t UserGreenlet::parru_entry(void* raw_self, int64_t /*init_val*/)
{
    switching_thread_state = nullptr;
    UserGreenlet* self = static_cast<UserGreenlet*>(raw_self);
    OwnedGreenlet origin = self->g_switchstack_success();
    PyObject* run_obj = self->_parru_pending_run;
    self->_parru_pending_run = nullptr;
    try {
        self->inner_bootstrap(origin.relinquish_ownership(), run_obj);
    }
    catch (const std::exception& e) {
        std::string base = "greenlet: Unhandled C++ exception: ";
        base += e.what();
        Py_FatalError(base.c_str());
    }
    catch (...) {
        throw;
    }
    Py_FatalError("greenlet: inner_bootstrap returned with no exception.\\n");
    return 0;
}
#endif""",
        1,
    )
    target_switch = (
        "    /* perform the initial switch */\n"
        "    switchstack_result_t err = this->g_switchstack();"
    )
    _require(target_switch, tu_txt, "TUserGreenlet.cpp")
    tu_txt = tu_txt.replace(
        target_switch,
        """#ifdef __PARRU_W64__
    if (this->_parru_cont == 0) {
        this->_parru_pending_run = run.relinquish_ownership();
        this->_parru_cont = parru_l4_cont_alloc(
            &UserGreenlet::parru_entry,
            this,
            262144ULL,
            262144ULL,
            1048576ULL
        );
        if (this->_parru_cont == 0) {
            PyObject* pending = this->_parru_pending_run;
            this->_parru_pending_run = nullptr;
            Py_XDECREF(pending);
            this->stack_state = StackState();
            this->_main_greenlet.CLEAR();
            PyErr_NoMemory();
            return switchstack_result_t(-1);
        }
    }
#endif
    /* perform the initial switch */
    switchstack_result_t err = this->g_switchstack();""",
        1,
    )
    _require("    run.relinquish_ownership();\n\n    return err;", tu_txt, "TUserGreenlet.cpp")
    tu_txt = tu_txt.replace(
        "    run.relinquish_ownership();\n\n    return err;",
        "#ifndef __PARRU_W64__\n    run.relinquish_ownership();\n#endif\n\n    return err;",
        1,
    )
    tu_cpp.write_text(tu_txt, encoding="utf-8")

    # Patch TStackState.cpp: isolated L4 C stacks require zero heap stack-copying.
    ts_cpp = g_copy / "TStackState.cpp"
    ts_txt = ts_cpp.read_text(encoding="utf-8")
    _require("    /* Restore the heap copy back into the C stack */", ts_txt, "TStackState.cpp")
    ts_txt = ts_txt.replace(
        "    /* Restore the heap copy back into the C stack */\n    if (this->_stack_saved != 0) {",
        "    /* Restore the heap copy back into the C stack */\n"
        "#ifndef __PARRU_W64__\n    if (this->_stack_saved != 0) {",
        1,
    )
    ts_txt = ts_txt.replace(
        "        this->free_stack_copy();\n    }\n    StackState* owner",
        "        this->free_stack_copy();\n    }\n#endif\n    StackState* owner",
        1,
    )
    _require("    /* must free all the C stack up to target_stop */", ts_txt, "TStackState.cpp")
    ts_txt = ts_txt.replace(
        "    /* must free all the C stack up to target_stop */",
        "#ifdef __PARRU_W64__\n    (void)stackref; (void)current;\n    return 0;\n#endif\n"
        "    /* must free all the C stack up to target_stop */",
        1,
    )
    copy_sig = "void StackState::copy_from_stack(void* vdest, const void* vsrc, size_t n) const\n{"
    _require(copy_sig, ts_txt, "TStackState.cpp")
    ts_txt = ts_txt.replace(
        copy_sig,
        copy_sig + "\n#ifdef __PARRU_W64__\n    memcpy(vdest, vsrc, n);\n    return;\n#endif",
        1,
    )
    ts_cpp.write_text(ts_txt, encoding="utf-8")

    # Wasm64 enforces exact call_indirect arity; CPython METH_NOARGS invokes (self, NULL).
    pg_cpp = g_copy / "PyGreenlet.cpp"
    pg_txt = pg_cpp.read_text(encoding="utf-8")
    pg_txt = pg_txt.replace(
        "green_getstate(PyGreenlet* self)",
        "green_getstate(PyGreenlet* self, PyObject* UNUSED(ignored))",
        1,
    )
    pg_cpp.write_text(pg_txt, encoding="utf-8")

    pm_cpp = g_copy / "PyModule.cpp"
    pm_txt = pm_cpp.read_text(encoding="utf-8")
    for fn_name in (
        "mod_getcurrent",
        "mod_gettrace",
        "mod_get_pending_cleanup_count",
        "mod_get_total_main_greenlets",
        "mod_get_clocks_used_doing_optional_cleanup",
        "mod_get_tstate_trash_delete_nesting",
    ):
        pm_txt = pm_txt.replace(
            f"{fn_name}(PyObject* UNUSED(module))",
            f"{fn_name}(PyObject* UNUSED(module), PyObject* UNUSED(ignored))",
            1,
        )
    pm_cpp.write_text(pm_txt, encoding="utf-8")

    # greenlet.cpp #includes the other .cpp translation units directly in upstream build.
    flags = _cxx_l4eh_flags([g_copy, g_copy / "platform"], std="c++17", opt="-O2")
    objs = _compile_sources(clang, "greenlet", [g_copy / "greenlet.cpp"], flags, is_cpp=True)
    exts = [["greenlet._greenlet", "PyInit__greenlet"]]
    wasm, imps, exps = _link_pkg_wasm(
        "greenlet",
        objs,
        ["PyInit__greenlet"],
        main_exports=main_exports,
        dep_exports=_libcxx_exports(),
    )
    files = _collect_py_tree(src_root / "src" / "greenlet", "greenlet/")
    site_zip = _package_site_zip("greenlet", "greenlet", ver, files)
    return _entry(
        "greenlet",
        ver,
        wasm,
        imps,
        exps,
        exts,
        site_zip,
        lang="cpp17-libcxx-l4cont",
        depends=["libcxx"],
    )


def _publish_catalog(manifest: dict[str, Any]) -> None:
    manifest["built_at_utc"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    _publish_bytes(MANIFEST_OUT, (json.dumps(manifest, indent=2) + "\n").encode())


def record_package(entry: dict[str, Any], mains: dict[str, dict[str, object]]) -> None:
    """Update a separately built Arrow or gRPC module without losing its siblings."""
    manifest = json.loads(MANIFEST_OUT.read_bytes())
    if manifest["schema"] != "parru.dylink-packages.v1":
        raise ValueError("unexpected package manifest schema")
    manifest.update(mains)
    manifest["variants"]["scalar"][entry["name"]] = entry
    manifest.get("failures", {}).pop(entry["name"], None)
    _publish_catalog(manifest)


def repack_sites() -> None:
    """Rebuild locked Python site archives offline, without relinking native code."""
    manifest = json.loads(MANIFEST_OUT.read_bytes())
    if (
        manifest["schema"] != "parru.dylink-packages.v1"
        or manifest["cpython_version"] != "3.15.3"
        or manifest["failures"]
        or set(manifest["variants"]) != {"scalar"}
        or set(manifest["variants"]["scalar"]) != set(RECIPES) | {"libcxx", "pyarrow", "grpcio"}
    ):
        raise RuntimeError("a complete package manifest is required to repack sites")
    records, _ = dynamic_main_records()
    manifest.update(records)
    pending: dict[Path, bytes] = {}
    for name, entry in manifest["variants"]["scalar"].items():
        if name != entry["name"] or entry["variant"] != "scalar":
            raise RuntimeError(f"invalid package identity for {name!r}")
        wasm = LIBCXX_WASM if name == "libcxx" else OUT_DIR / f"libparru_pkg_{name}_scalar.wasm"
        if entry["wasm_path"] != str(wasm.relative_to(REPO_ROOT)):
            raise RuntimeError(f"unexpected Wasm path for {name}")
        if (
            wasm.stat().st_size != entry["wasm_size_bytes"]
            or _sha256_file(wasm) != entry["wasm_sha256"]
        ):
            raise RuntimeError(f"locked Wasm mismatch for {name}")
        if name == "libcxx" and entry["site_zip"] is None:
            continue
        site = entry["site_zip"]
        path = OUT_DIR / f"parru-{name}-site.zip"
        if site["path"] != str(path.relative_to(REPO_ROOT)):
            raise RuntimeError(f"unexpected site path for {name}")
        raw = path.read_bytes()
        if len(raw) != site["size_bytes"] or hashlib.sha256(raw).hexdigest() != site["sha256"]:
            raise RuntimeError(f"locked site mismatch for {name}")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            members = set(names)
            if len(names) != len(members) or any(
                rel.endswith(".pyc") and rel[:-1] not in members for rel in names
            ):
                raise RuntimeError(f"duplicate member or missing Python source in {path.name}")
            files = {rel: archive.read(rel) for rel in names if not rel.endswith(".pyc")}
        payload, updated = _site_archive(path, files)
        for key in ("py_files", "data_files", "mount_path"):
            if updated[key] != site[key]:
                raise RuntimeError(f"unexpected {key} change in {path.name}")
        if raw != payload:
            pending[path] = payload
        entry["site_zip"] = updated

    # Nothing changes on disk until every input and rebuilt archive has passed.
    for path, payload in pending.items():
        _publish_bytes(path, payload)
    if pending or manifest != json.loads(MANIFEST_OUT.read_bytes()):
        _publish_catalog(manifest)
    print(f"Verified locked side modules, refreshed both main components and {len(pending)} sites")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wave", choices=("a", "b", "all"), default="a")
    parser.add_argument("--only", nargs="*", default=None)
    parser.add_argument(
        "--merge", action="store_true", help="Retain existing recipes (now the default)"
    )
    parser.add_argument(
        "--repack-sites",
        action="store_true",
        help="Verify locked side modules and regenerate Python sites from their archived sources",
    )
    args = parser.parse_args()
    if args.repack_sites:
        if args.merge or args.only is not None or args.wave != "a":
            parser.error("--repack-sites operates on the whole locked manifest")
        repack_sites()
        return 0

    clang = find_clang()
    clang_ver = subprocess.check_output([clang, "--version"], text=True).splitlines()[0].strip()
    records, main_exports = dynamic_main_records()

    selected: list[str] = []
    if args.only:
        selected = [n.replace("-", "_") for n in args.only]
    else:
        for name, (wave, _) in RECIPES.items():
            if (
                args.wave == "all"
                or (args.wave == "a" and wave == "c")
                or (args.wave == "b" and wave == "rust")
            ):
                selected.append(name)

    existing_scalar: dict[str, Any] = {}
    previous_failures: dict[str, str] = {}
    if MANIFEST_OUT.is_file():
        prev = json.loads(MANIFEST_OUT.read_bytes())
        if prev["schema"] != "parru.dylink-packages.v1":
            raise ValueError("unexpected package manifest schema")
        existing_scalar = dict(prev["variants"]["scalar"])
        previous_failures = dict(prev.get("failures", {}))

    built: dict[str, Any] = dict(existing_scalar)
    failures: dict[str, str] = {}

    for name in selected:
        if name not in RECIPES:
            failures[name] = f"unknown recipe {name}"
            continue
        _, fn = RECIPES[name]
        print(f"=== BUILDING {name} ===", flush=True)
        try:
            entry = fn(clang, main_exports)
            built[name] = entry
            previous_failures.pop(name, None)
            print(
                f"  OK {name}=={entry['version']} ({entry['lang']}) "
                f"{entry['wasm_size_bytes']:,} B, site={entry['site_zip']['size_bytes']:,} B, "
                f"imps={entry['import_count']}, exps={entry['export_count']}",
                flush=True,
            )
        except Exception as exc:
            msg = str(exc)
            failures[name] = msg
            print(f"  FAIL {name}: {msg[:1800]}", flush=True)

    if failures:
        print("Recipe build failed, leaving the package catalog unchanged", flush=True)
        return 1
    manifest: dict[str, Any] = {
        "schema": "parru.dylink-packages.v1",
        "compiler": clang_ver,
        "rust_toolchain": RUST_TOOLCHAIN,
        "cpython_version": "3.15.3",
        "default_variant": "scalar",
        **records,
        "variants": {"scalar": built},
        "failures": previous_failures,
    }
    _publish_catalog(manifest)
    print(
        f"\nWROTE {MANIFEST_OUT.relative_to(REPO_ROOT)}: "
        f"{len(selected)} built, {len(built)} catalog entries",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
