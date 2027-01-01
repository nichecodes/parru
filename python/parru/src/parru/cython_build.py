"""Host-side Cython 3.3.2 + Clang >=24 freestanding Wasm64 `dylink.0` compiler.

Compiles user `.pyx` / `.pxd` / C / C++ extensions (including `cimport numpy`
and `cimport scipy.linalg.cython_blas` / `scipy.special.cython_special`) and
standalone C/C++ shared libraries into verified Wasm64 `dylink.0` PIC side
modules ready to load live into a warm Parru guest session.

Invariants:
- Zero WasmGC, zero `relaxed-simd`, zero Wasm exceptions.
- Scalar by default (`-mno-simd128`); `simd128=True` is strictly opt-in and
  still dual-gated by `EngineIsaPolicy.allow_scientific_v128` on the Rust host.
- Zero Emscripten glue, zero `wasi-libc`, zero host `dlopen`/`exec`/`eval`.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal
lazy from collections.abc import Mapping, Sequence

PARRU_ALLOW_HOST_CYTHON_ENV = "PARRU_ALLOW_HOST_CYTHON"
_DEFAULT_TOOL_TIMEOUT_S = 120.0
_ALLOWED_OPTIMIZE_FLAGS = frozenset({"-O0", "-O1", "-O2", "-O3", "-Os", "-Oz", "-Og"})
_SCALAR_CORE_FEATURES = "memory64,-gc,-simd,-relaxed-simd,-function-references,-exceptions"
_SIMD_CORE_FEATURES = "memory64,-gc,simd,-relaxed-simd,-function-references,-exceptions"
_VALID_MOD_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
_VALID_LIB_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+\Z")
_VALID_DEFINE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:=[^\r\n\0]*)?\Z")
_PP_DIRECTIVE_LINE_RE = re.compile(
    r"^[ \t]*(?:/\*.*?\*/[ \t]*)*#(?:[ \t]|/\*.*?\*/)*([A-Za-z_][A-Za-z0-9_]*)(.*)$"
)
_INCLUDE_LITERAL_RE = re.compile(r'^(?:"([^"\r\n]+)"|<([^>\r\n]+)>)\s*\Z')
_CDEF_EXTERN_FROM_RE = re.compile(
    r"""(?m)\bcdef\s+extern\s+from\s+"""
    r"""(?:[rRbBuU]?(?:"([^"\r\n]*)"|'([^'\r\n]*)')|(\*|None(?=\s*:))|([^\s:#]+))"""
)
_CYTHON_INCLUDE_RE = re.compile(
    r"""(?m)^[ \t]*include[ \t]+[rRbBuU]?(?:"([^"\r\n]*)"|'([^'\r\n]*)')"""
)
_HAS_EMBED_RE = re.compile(r"\b__has_embed\b")
_HAS_INCLUDE_RE = re.compile(r"\b__has_include(?:_next)?\b")
_INCBIN_RE = re.compile(r"\.incbin\b")


def _host_compiler_allowed(allow_host_compiler: bool) -> bool:
    if allow_host_compiler:
        return True
    raw = os.environ.get(PARRU_ALLOW_HOST_CYTHON_ENV, "").strip().lower()
    return raw in {"1", "true", "yes"}


def _require_host_compiler_opt_in(allow_host_compiler: bool) -> None:
    if not _host_compiler_allowed(allow_host_compiler):
        raise PermissionError(
            "Host Cython/Clang compiler access is disabled by default (SEC-04); "
            f"pass allow_host_compiler=True or set {PARRU_ALLOW_HOST_CYTHON_ENV}=1 "
            "for explicit host-developer opt-in."
        )


def _validate_build_flags(optimize: str, defines: Sequence[str]) -> None:
    if optimize not in _ALLOWED_OPTIMIZE_FLAGS:
        raise ValueError(
            f"unsafe Clang optimize flag {optimize!r}; allowed: {sorted(_ALLOWED_OPTIMIZE_FLAGS)}"
        )
    for df in defines:
        if not _VALID_DEFINE_RE.match(df):
            raise ValueError(f"unsafe preprocessor define: {df!r}")


def _resolve_safe_temp_path(tdir: Path, raw_name: str, *, label: str) -> Path:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name or ":" in raw_name:
        raise ValueError(f"unsafe {label} path: {raw_name!r}")
    if raw_name.startswith(("/", "~")):
        raise ValueError(f"unsafe absolute {label} path: {raw_name!r}")
    pure = PurePosixPath(raw_name)
    if pure.is_absolute() or not pure.parts:
        raise ValueError(f"unsafe {label} path: {raw_name!r}")
    if any(part in ("", ".", "..") for part in pure.parts):
        raise ValueError(f"unsafe traversal {label} path: {raw_name!r}")
    root_resolved = tdir.resolve()
    dest = (tdir / pure).resolve()
    if dest == root_resolved or not dest.is_relative_to(root_resolved):
        raise ValueError(f"unsafe escaping {label} path: {raw_name!r}")
    return dest


def _normalize_preprocessor_lines(source: str) -> str:
    unfolded = re.sub(r"\\\r?\n", "", source)
    return unfolded.replace("??=", "#").replace("%:", "#")


def _strip_c_comments_preserving_strings(source: str) -> str:
    """Strip C/C++ comments outside string/char literals while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                cur = source[i]
                out.append(cur)
                i += 1
                if cur == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                elif cur == quote:
                    break
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            out.append(" ")
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _validate_header_target(target: str, *, context: str) -> None:
    stripped = target.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        stripped = stripped[1:-1].strip()
    if not stripped:
        raise ValueError(f"forbidden empty {context}")
    if any(ch in stripped for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"forbidden control character in {context}: {stripped!r}")
    if stripped.startswith(("/", "~")) or "\\" in stripped or ":" in stripped:
        raise ValueError(f"forbidden absolute or host-path {context}: {stripped!r}")
    parts = PurePosixPath(stripped).parts
    if any(part == ".." for part in parts):
        raise ValueError(f"forbidden parent-traversal {context}: {stripped!r}")


def _strip_trailing_c_comments(fragment: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", " ", fragment)
    return re.sub(r"//.*$", "", no_block).strip()


def _validate_c_directives_in_text(
    text: str,
    *,
    label: str,
    strip_c_comments: bool,
) -> None:
    normalized = _normalize_preprocessor_lines(text)
    if strip_c_comments:
        normalized = _strip_c_comments_preserving_strings(normalized)

    if _HAS_EMBED_RE.search(normalized):
        raise ValueError(f"forbidden preprocessor operator __has_embed in {label}")
    if _HAS_INCLUDE_RE.search(normalized):
        raise ValueError(f"forbidden preprocessor operator __has_include in {label}")
    if _INCBIN_RE.search(normalized):
        raise ValueError(f"forbidden inline assembler directive .incbin in {label}")

    for line in normalized.splitlines():
        m = _PP_DIRECTIVE_LINE_RE.match(line)
        if m is None:
            continue
        directive = m.group(1).lower()
        rest = _strip_trailing_c_comments(m.group(2))
        if directive == "embed":
            raise ValueError(f"forbidden preprocessor directive #embed in {label}")
        if directive == "include_next":
            raise ValueError(f"forbidden preprocessor directive #include_next in {label}")
        if directive == "import":
            raise ValueError(f"forbidden preprocessor directive #import in {label}")
        if directive == "include":
            lit = _INCLUDE_LITERAL_RE.match(rest)
            if lit is None:
                raise ValueError(
                    f"forbidden non-literal or macro #include directive in {label}: {rest!r}"
                )
            hdr = lit.group(1) if lit.group(1) is not None else lit.group(2)
            assert hdr is not None  # noqa: S101
            _validate_header_target(hdr, context=f"#include directive in {label}")


def _validate_cython_directives(
    source: str,
    *,
    label: str,
    allowed_pxd_names: frozenset[str],
) -> None:
    for m in _CDEF_EXTERN_FROM_RE.finditer(source):
        if m.group(3) in ("*", "None"):
            continue
        quoted = m.group(1) if m.group(1) is not None else m.group(2)
        if quoted is not None:
            _validate_header_target(quoted, context=f"cdef extern from in {label}")
            continue
        raw_tok = m.group(4)
        raise ValueError(f"forbidden cdef extern from target in {label}: {raw_tok!r}")

    for m in _CYTHON_INCLUDE_RE.finditer(source):
        target = m.group(1) if m.group(1) is not None else m.group(2)
        assert target is not None  # noqa: S101
        _validate_header_target(target, context=f"Cython include directive in {label}")
        norm = PurePosixPath(target).as_posix()
        if norm not in allowed_pxd_names:
            raise ValueError(
                f"forbidden Cython include directive targeting external host file in {label}: "
                f"{target!r}"
            )


def validate_cython_source(
    source: str,
    *,
    pxd_files: Mapping[str, str] | None = None,
    extra_sources: Sequence[tuple[str, str]] = (),
) -> None:
    """Validate untrusted Cython/C sources against dangerous host-file preprocessor directives."""
    allowed_pxd = frozenset(PurePosixPath(name).as_posix() for name in (pxd_files or {}))
    _validate_cython_directives(source, label="main .pyx", allowed_pxd_names=allowed_pxd)
    _validate_c_directives_in_text(source, label="main .pyx", strip_c_comments=False)
    for fname, content in (pxd_files or {}).items():
        _validate_cython_directives(content, label=f"pxd {fname!r}", allowed_pxd_names=allowed_pxd)
        _validate_c_directives_in_text(content, label=f"pxd {fname!r}", strip_c_comments=False)
    for fname, content in extra_sources:
        _validate_c_directives_in_text(
            content,
            label=f"extra source {fname!r}",
            strip_c_comments=True,
        )


@dataclass(frozen=True, slots=True)
class CythonToolchain:
    """Resolved host toolchain and header paths for Wasm64 Cython/C builds."""

    repo_root: Path
    cython_exe: Path
    clang: Path
    clangxx: Path
    wasm_ld: Path
    wasm_tools: Path
    cpython_include: Path
    freestanding_include: Path
    sysroot_include: Path
    sysroot_cxx_include: Path
    clang_resource_include: Path
    numpy_include_dirs: tuple[Path, ...]
    scipy_pxd_dirs: tuple[Path, ...]
    cython_version: str
    clang_version: str


@dataclass(frozen=True, slots=True)
class CompiledCythonArtifact:
    """Compiled and validated Wasm64 `dylink.0` Cython Python extension."""

    module_name: str
    init_symbol: str
    wasm_bytes: bytes
    wasm_sha256: str
    isa_extensions: tuple[str, ...]
    language: Literal["c", "c++"]
    generated_source: str
    exports: tuple[str, ...]
    imports: tuple[str, ...]
    build_ms: float
    cache_hit: bool = False


@dataclass(frozen=True, slots=True)
class CompiledSharedLibArtifact:
    """Compiled and validated Wasm64 `dylink.0` C/C++ shared library for `ctypes`."""

    lib_name: str
    wasm_bytes: bytes
    wasm_sha256: str
    isa_extensions: tuple[str, ...]
    language: Literal["c", "c++"]
    exports: tuple[str, ...]
    imports: tuple[str, ...]
    build_ms: float
    cache_hit: bool = False


def _default_repo_root() -> Path:
    here = Path(__file__).resolve()
    for anc in here.parents:
        if (anc / "guest" / "cpython" / "freestanding" / "pyconfig.h").is_file():
            return anc
    env_root = os.environ.get("PARRU_REPO_ROOT")
    if env_root is not None and env_root:
        return Path(env_root).resolve()
    return Path.cwd()


def _parse_clang_major(version_line: str) -> int:
    m = re.search(r"version\s+(\d+)\.", version_line)
    return int(m.group(1)) if m else 0


def _run_tool(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run a verified host toolchain executable via explicit argv list."""
    return subprocess.run(  # noqa: S603 — invokes resolved host toolchain binary with argv list
        list(cmd),
        capture_output=True,
        text=True,
        timeout=_DEFAULT_TOOL_TIMEOUT_S,
    )


def _check_tool_output(cmd: Sequence[str], *, merge_stderr: bool = False) -> str:
    proc = subprocess.run(  # noqa: S603 — invokes resolved host toolchain binary with argv list
        list(cmd),
        capture_output=True,
        text=True,
        check=True,
        timeout=_DEFAULT_TOOL_TIMEOUT_S,
    )
    return (proc.stdout + proc.stderr) if merge_stderr else proc.stdout


def _find_clang_bin(name: str) -> Path:
    candidates: list[Path] = []
    llvm24 = Path("/usr/lib/llvm-24/bin") / name
    if llvm24.is_file():
        candidates.append(llvm24)
    found = shutil.which(name)
    if found is not None and found:
        candidates.append(Path(found))
    if not candidates:
        raise FileNotFoundError(
            f"Required LLVM/Clang >=24 tool '{name}' not found "
            "(checked /usr/lib/llvm-24/bin and PATH)"
        )
    if name in ("clang", "clang++"):
        for cand in candidates:
            out = _check_tool_output([str(cand), "--version"]).splitlines()[0]
            if _parse_clang_major(out) >= 24:
                return cand
        raise RuntimeError(f"Parru requires {name} >= 24.0.0git (candidates: {candidates})")
    return candidates[0]


def _find_wasm_ld() -> Path:
    for cand in (
        Path("/usr/lib/llvm-24/bin/wasm-ld"),
        Path("/usr/lib/llvm-24/bin/lld"),
    ):
        if cand.is_file():
            return cand
    found = shutil.which("wasm-ld")
    if found is not None and found:
        return Path(found)
    raise FileNotFoundError("wasm-ld (>=24) not found")


def _find_wasm_tools() -> Path:
    selected = os.environ.get("WASM_TOOLS", "")
    found = shutil.which(selected or "wasm-tools")
    if found is not None:
        return Path(found)
    if selected:
        raise FileNotFoundError(f"WASM_TOOLS is not executable: {selected}")
    fallback = Path.home() / "tools" / "bin" / "wasm-tools"
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return fallback
    raise FileNotFoundError("wasm-tools not found")


def _find_cython(repo_root: Path, explicit: str | Path | None = None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    env_cy = os.environ.get("PARRU_CYTHON")
    if env_cy is not None and env_cy:
        candidates.append(Path(env_cy))
    which_cy = shutil.which("cython")
    if which_cy is not None and which_cy:
        candidates.append(Path(which_cy))
    candidates.append(repo_root / "target" / "phase-j" / "build-venv" / "bin" / "cython")
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Cython executable not found (checked explicit arg, PARRU_CYTHON, PATH, "
        f"and {repo_root / 'target/phase-j/build-venv/bin/cython'})"
    )


def discover_cython_toolchain(
    *,
    repo_root: str | Path | None = None,
    cython_exe: str | Path | None = None,
) -> CythonToolchain:
    """Resolve and validate the host Cython 3.x + Clang >=24 Wasm64 toolchain."""
    root = _default_repo_root() if repo_root is None else Path(repo_root).resolve()
    cy = _find_cython(root, cython_exe)
    clang = _find_clang_bin("clang")
    clangxx = _find_clang_bin("clang++")
    wasm_ld = _find_wasm_ld()
    wasm_tools = _find_wasm_tools()

    res_dir = _check_tool_output([str(clang), "-print-resource-dir"]).strip()
    clang_res_inc = Path(res_dir) / "include"

    cy_ver = _check_tool_output([str(cy), "--version"], merge_stderr=True).strip()
    cl_ver = _check_tool_output([str(clang), "--version"]).splitlines()[0].strip()

    cpy_inc = root / "target" / "phase-h" / "cpython-src" / "Python-3.15.3" / "Include"
    fs_inc = root / "guest" / "cpython" / "freestanding"
    sys_inc = root / "guest" / "sysroot-w64" / "include"
    sys_cxx_inc = root / "guest" / "sysroot-w64" / "include_cxx"

    np_dirs = tuple(
        p
        for p in (
            root / "target" / "phase-j" / "numpy-build" / "gen" / "core_cfg" / "numpy",
            root / "target" / "phase-j" / "numpy-build" / "gen" / "core_cfg",
            root / "target" / "phase-j" / "numpy-build" / "gen" / "api",
            root / "target" / "phase-j" / "src" / "numpy-2.6.0rc1" / "numpy" / "_core" / "include",
            root / "target" / "phase-j" / "src" / "numpy-2.6.0rc1",
        )
        if p.is_dir()
    )
    sp_dirs = tuple(
        p
        for p in (
            root / "target" / "phase-j" / "scipy-build" / "cy_pkg",
            root / "target" / "phase-j" / "src" / "scipy-2.0.0rc1",
        )
        if p.is_dir()
    )

    return CythonToolchain(
        repo_root=root,
        cython_exe=cy,
        clang=clang,
        clangxx=clangxx,
        wasm_ld=wasm_ld,
        wasm_tools=wasm_tools,
        cpython_include=cpy_inc,
        freestanding_include=fs_inc,
        sysroot_include=sys_inc,
        sysroot_cxx_include=sys_cxx_inc,
        clang_resource_include=clang_res_inc,
        numpy_include_dirs=np_dirs,
        scipy_pxd_dirs=sp_dirs,
        cython_version=cy_ver,
        clang_version=cl_ver,
    )


def _read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def _read_name(buf: bytes, pos: int) -> tuple[str, int]:
    n, pos = _read_uleb(buf, pos)
    return buf[pos : pos + n].decode("utf-8", errors="replace"), pos + n


def _skip_limits(buf: bytes, pos: int) -> int:
    flags = buf[pos]
    pos += 1
    _, pos = _read_uleb(buf, pos)
    if flags & 0x01:
        _, pos = _read_uleb(buf, pos)
    return pos


def parse_wasm_imports_exports(wasm_bytes: bytes) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(imports, exports)` names from a core Wasm binary."""
    if wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("not a core Wasm module")
    pos = 8
    imports: list[str] = []
    exports: list[str] = []
    while pos < len(wasm_bytes):
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = _read_uleb(wasm_bytes, pos)
        sec_end = pos + sec_len
        if sec_id == 2:
            cnt, p = _read_uleb(wasm_bytes, pos)
            for _ in range(cnt):
                mod, p = _read_name(wasm_bytes, p)
                name, p = _read_name(wasm_bytes, p)
                kind = wasm_bytes[p]
                p += 1
                if kind == 0:
                    _, p = _read_uleb(wasm_bytes, p)
                elif kind == 1:
                    p += 1
                    p = _skip_limits(wasm_bytes, p)
                elif kind == 2:
                    p = _skip_limits(wasm_bytes, p)
                elif kind == 3:
                    p += 2
                elif kind == 4:
                    p += 1
                    _, p = _read_uleb(wasm_bytes, p)
                else:
                    raise ValueError(f"unknown import kind {kind}")
                imports.append(f"{mod}.{name}")
        elif sec_id == 7:
            cnt, p = _read_uleb(wasm_bytes, pos)
            for _ in range(cnt):
                name, p = _read_name(wasm_bytes, p)
                p += 1
                _, p = _read_uleb(wasm_bytes, p)
                exports.append(name)
        pos = sec_end
    return tuple(imports), tuple(exports)


def _validate_wasm_file(wasm_tools: Path, wasm_path: Path, *, simd128: bool) -> None:
    feats = _SIMD_CORE_FEATURES if simd128 else _SCALAR_CORE_FEATURES
    proc = _run_tool([str(wasm_tools), "validate", f"--features={feats}", str(wasm_path)])
    if proc.returncode != 0:
        raise RuntimeError(
            f"wasm-tools validate failed (simd128={simd128}):\n{proc.stderr}\n{proc.stdout}"
        )


def _base_clang_flags(
    tc: CythonToolchain,
    *,
    language: Literal["c", "c++"],
    simd128: bool,
    optimize: str,
    include_dirs: Sequence[Path],
    defines: Sequence[str],
    visibility: str,
    include_python: bool,
    include_numpy: bool,
) -> list[str]:
    isa = ["-msimd128", "-mno-relaxed-simd"] if simd128 else ["-mno-simd128", "-mno-relaxed-simd"]
    flags = [
        optimize,
        "--target=wasm64-unknown-unknown",
        "-fPIC",
        "-nostdinc",
        "-ffreestanding",
        "-ffunction-sections",
        "-fdata-sections",
        f"-fvisibility={visibility}",
        *isa,
        "-D_FILE_OFFSET_BITS=64",
        "-Wno-everything",
    ]
    if include_python:
        flags.extend(
            [
                "-DPARRU_EXT_MODULE=1",
                "-DPY_SSIZE_T_CLEAN=1",
                f"-I{tc.cpython_include}",
                f"-I{tc.freestanding_include}",
            ]
        )
    if include_numpy:
        flags.append("-DNPY_NO_DEPRECATED_API=NPY_2_0_API_VERSION")
        flags.extend(f"-I{d}" for d in tc.numpy_include_dirs)
    flags.extend(f"-I{d}" for d in include_dirs)
    flags.extend(f"-D{df}" for df in defines)
    if language == "c++":
        # A cross-build can stage the same GCC headers on hosts without libstdc++.
        gcc_include = tc.repo_root / "target" / "wasm64-sysroot" / "usr" / "include"
        if not (gcc_include / "c++/13/vector").is_file():
            gcc_include = Path("/usr/include")
        flags.extend(
            [
                "-std=c++17",
                "-fno-exceptions",
                "-fno-rtti",
                "-nostdinc++",
                "-Drestrict=__restrict__",
                "-DPARRU_DYLINK_PIC=1",
                "-fvisibility-inlines-hidden",
                "-isystem",
                str(tc.sysroot_cxx_include),
                "-isystem",
                str(gcc_include / "c++/13"),
                "-isystem",
                str(gcc_include / "x86_64-linux-gnu/c++/13"),
            ]
        )
    else:
        flags.extend(["-std=c11", "-UHAVE_THREAD_LOCAL", "-Dthread_local="])
    flags.extend(
        [
            "-isystem",
            str(tc.sysroot_include),
            "-isystem",
            str(tc.clang_resource_include),
        ]
    )
    return flags


def _default_cache_dir(tc: CythonToolchain) -> Path:
    env_dir = os.environ.get("PARRU_CYTHON_CACHE")
    if env_dir is not None and env_dir:
        return Path(env_dir)
    return tc.repo_root / "target" / "cython-cache"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_source_deps(source: str) -> tuple[bool, bool, bool]:
    use_np = bool(re.search(r"\bcimport\s+numpy\b|\bfrom\s+numpy\s+cimport\b", source))
    use_sp = bool(re.search(r"\bcimport\s+scipy\b|\bfrom\s+scipy(?:\.\w+)*\s+cimport\b", source))
    use_cpp = bool(re.search(r"#\s*distutils:\s*language\s*=\s*c\+\+", source))
    return use_np, use_sp, use_cpp


def _strip_cython_cpp_exceptions(src: str) -> str:
    """Adapt Cython's generated C++ `except +` glue for Parru's `-fno-exceptions` Wasm64 ABI."""
    # Replace Cython's `__Pyx_CppExn2PyErr` helper (which uses try/throw/catch).
    src = re.sub(
        r"static\s+void\s+__Pyx_CppExn2PyErr\s*\(\s*\)\s*\{.*?\n\}",
        "static void __Pyx_CppExn2PyErr() { /* -fno-exceptions Wasm64 */ }",
        src,
        flags=re.DOTALL,
    )
    # Rewrite Cython-emitted `try {` ... `} catch(...) {` blocks while preserving brace balance.
    src = re.sub(r"^(\s*)try\s*\{", r"\1if (1) {", src, flags=re.MULTILINE)
    src = re.sub(
        r"^(\s*\})\s*catch\s*\([^)]*\)\s*\{",
        r"\1 else if (0) {",
        src,
        flags=re.MULTILINE,
    )
    return src


def compile_cython(
    source: str,
    module_name: str,
    *,
    language: Literal["c", "c++"] | None = None,
    pxd_files: Mapping[str, str] | None = None,
    extra_sources: Sequence[tuple[str, str]] = (),
    include_dirs: Sequence[str | Path] = (),
    defines: Sequence[str] = (),
    compiler_directives: Mapping[str, Any] | None = None,
    include_numpy: bool | None = None,
    include_scipy: bool | None = None,
    simd128: bool = False,
    optimize: str = "-O2",
    cache_dir: str | Path | None = None,
    toolchain: CythonToolchain | None = None,
    allow_host_compiler: bool = False,
) -> CompiledCythonArtifact:
    """Compile Cython `.pyx` source to a verified Wasm64 `dylink.0` side module."""
    t0 = time.perf_counter()
    _require_host_compiler_opt_in(allow_host_compiler)
    if not _VALID_MOD_NAME_RE.match(module_name):
        raise ValueError(f"invalid Cython module name: {module_name!r}")
    _validate_build_flags(optimize, defines)
    for fname in pxd_files or {}:
        _validate_header_target(fname, context="pxd_files path")
    for fname, _ in extra_sources:
        _validate_header_target(fname, context="extra_sources path")
    validate_cython_source(source, pxd_files=pxd_files, extra_sources=extra_sources)

    tc = discover_cython_toolchain() if toolchain is None else toolchain
    auto_np, auto_sp, auto_cpp = _detect_source_deps(source)
    lang: Literal["c", "c++"] = ("c++" if auto_cpp else "c") if language is None else language
    use_np = auto_np if include_numpy is None else include_numpy
    use_sp = auto_sp if include_scipy is None else include_scipy
    leaf = module_name.rsplit(".", 1)[-1]
    init_sym = f"PyInit_{leaf}"
    isa_exts: tuple[str, ...] = ("simd128",) if simd128 else ()

    directives = {"language_level": "3"}
    if compiler_directives is not None:
        for k, v in compiler_directives.items():
            directives[str(k)] = v

    key_payload = json.dumps(
        {
            "kind": "cython",
            "module_name": module_name,
            "source": source,
            "language": lang,
            "pxd_files": dict(sorted((pxd_files or {}).items())),
            "extra_sources": list(extra_sources),
            "include_dirs": [str(Path(p).resolve()) for p in include_dirs],
            "defines": list(defines),
            "directives": directives,
            "use_np": use_np,
            "use_sp": use_sp,
            "simd128": simd128,
            "optimize": optimize,
            "cython_version": tc.cython_version,
            "clang_version": tc.clang_version,
        },
        sort_keys=True,
    ).encode("utf-8")
    cache_key = _sha256_bytes(key_payload)
    croot = _default_cache_dir(tc) if cache_dir is None else Path(cache_dir)
    wasm_cache = croot / f"{cache_key}.wasm"
    meta_cache = croot / f"{cache_key}.json"
    if wasm_cache.is_file() and meta_cache.is_file():
        wasm_bytes = wasm_cache.read_bytes()
        meta = json.loads(meta_cache.read_text(encoding="utf-8"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return CompiledCythonArtifact(
            module_name=module_name,
            init_symbol=init_sym,
            wasm_bytes=wasm_bytes,
            wasm_sha256=_sha256_bytes(wasm_bytes),
            isa_extensions=isa_exts,
            language=lang,
            generated_source=str(meta.get("generated_source", "")),
            exports=tuple(str(x) for x in meta.get("exports", ())),
            imports=tuple(str(x) for x in meta.get("imports", ())),
            build_ms=elapsed_ms,
            cache_hit=True,
        )

    with tempfile.TemporaryDirectory(prefix="parru-cython-") as tmp:
        tdir = Path(tmp)
        pyx_path = tdir / f"{leaf}.pyx"
        pyx_path.write_text(source, encoding="utf-8")
        for fname, content in (pxd_files or {}).items():
            dest = _resolve_safe_temp_path(tdir, fname, label="pxd_files")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

        gen_ext = ".cpp" if lang == "c++" else ".c"
        gen_path = tdir / f"{leaf}{gen_ext}"
        cy_cmd = [
            str(tc.cython_exe),
            "-3",
            "--module-name",
            module_name,
            "-I",
            str(tdir),
        ]
        if lang == "c++":
            cy_cmd.append("--cplus")
        if use_np:
            for d in tc.numpy_include_dirs:
                cy_cmd.extend(["-I", str(d)])
        if use_sp:
            for d in tc.scipy_pxd_dirs:
                cy_cmd.extend(["-I", str(d)])
        for d in include_dirs:
            cy_cmd.extend(["-I", str(d)])
        for k, v in sorted(directives.items()):
            cy_cmd.extend(["-X", f"{k}={v}"])
        cy_cmd.extend([str(pyx_path), "-o", str(gen_path)])

        cy_res = _run_tool(cy_cmd)
        if cy_res.returncode != 0:
            raise RuntimeError(f"Cython compilation failed:\n{cy_res.stderr}\n{cy_res.stdout}")
        gen_src = gen_path.read_text(encoding="utf-8", errors="replace")
        # Pass 2: validate Cython-generated C/C++ before invoking Clang 24.
        _validate_c_directives_in_text(
            gen_src,
            label=f"generated {leaf}{gen_ext}",
            strip_c_comments=True,
        )
        if lang == "c++":
            gen_src = _strip_cython_cpp_exceptions(gen_src)
            gen_path.write_text(gen_src, encoding="utf-8")

        extra_inc = [tdir, *(Path(p).resolve() for p in include_dirs)]
        cc = tc.clangxx if lang == "c++" else tc.clang
        cflags = _base_clang_flags(
            tc,
            language=lang,
            simd128=simd128,
            optimize=optimize,
            include_dirs=extra_inc,
            defines=defines,
            visibility="hidden",
            include_python=True,
            include_numpy=use_np,
        )
        objs: list[Path] = []
        main_obj = tdir / f"{leaf}.o"
        c_res = _run_tool([str(cc), *cflags, "-c", str(gen_path), "-o", str(main_obj)])
        if c_res.returncode != 0:
            raise RuntimeError(f"Clang Wasm64 compilation failed:\n{c_res.stderr}\n{c_res.stdout}")
        objs.append(main_obj)

        for idx, (fname, content) in enumerate(extra_sources):
            src_p = _resolve_safe_temp_path(tdir, fname, label="extra_sources")
            src_p.parent.mkdir(parents=True, exist_ok=True)
            src_p.write_text(content, encoding="utf-8")
            is_cpp = src_p.suffix in (".cpp", ".cc", ".cxx", ".hpp")
            x_lang: Literal["c", "c++"] = "c++" if is_cpp else "c"
            x_cc = tc.clangxx if is_cpp else tc.clang
            x_flags = _base_clang_flags(
                tc,
                language=x_lang,
                simd128=simd128,
                optimize=optimize,
                include_dirs=extra_inc,
                defines=defines,
                visibility="hidden",
                include_python=True,
                include_numpy=use_np,
            )
            x_obj = tdir / f"extra_{idx}_{src_p.stem}.o"
            x_res = _run_tool([str(x_cc), *x_flags, "-c", str(src_p), "-o", str(x_obj)])
            if x_res.returncode != 0:
                raise RuntimeError(
                    f"Clang compilation failed for {fname}:\n{x_res.stderr}\n{x_res.stdout}"
                )
            objs.append(x_obj)

        out_wasm = tdir / f"{leaf}.wasm"
        ld_cmd = [
            str(tc.wasm_ld),
            "-mwasm64",
            "--shared",
            "--Bsymbolic",
            "--gc-sections",
            "--allow-undefined",
            f"--export={init_sym}",
            "-o",
            str(out_wasm),
            *(str(o) for o in objs),
        ]
        ld_res = _run_tool(ld_cmd)
        if ld_res.returncode != 0:
            raise RuntimeError(f"wasm-ld link failed:\n{ld_res.stderr}\n{ld_res.stdout}")
        _validate_wasm_file(tc.wasm_tools, out_wasm, simd128=simd128)
        wasm_bytes = out_wasm.read_bytes()

    imports, exports = parse_wasm_imports_exports(wasm_bytes)
    sha = _sha256_bytes(wasm_bytes)
    croot.mkdir(parents=True, exist_ok=True)
    wasm_cache.write_bytes(wasm_bytes)
    meta_cache.write_text(
        json.dumps(
            {
                "module_name": module_name,
                "init_symbol": init_sym,
                "wasm_sha256": sha,
                "exports": list(exports),
                "imports": list(imports),
                "generated_source": gen_src[:65536],
            }
        ),
        encoding="utf-8",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return CompiledCythonArtifact(
        module_name=module_name,
        init_symbol=init_sym,
        wasm_bytes=wasm_bytes,
        wasm_sha256=sha,
        isa_extensions=isa_exts,
        language=lang,
        generated_source=gen_src,
        exports=exports,
        imports=imports,
        build_ms=elapsed_ms,
        cache_hit=False,
    )


def compile_c_shared_lib(
    source: str,
    lib_name: str = "userlib",
    *,
    language: Literal["c", "c++"] = "c",
    exported_symbols: Sequence[str] | None = None,
    extra_sources: Sequence[tuple[str, str]] = (),
    include_dirs: Sequence[str | Path] = (),
    defines: Sequence[str] = (),
    simd128: bool = False,
    optimize: str = "-O2",
    cache_dir: str | Path | None = None,
    toolchain: CythonToolchain | None = None,
    allow_host_compiler: bool = False,
) -> CompiledSharedLibArtifact:
    """Compile C/C++ source to a Wasm64 `dylink.0` shared library for `ctypes.CDLL`."""
    t0 = time.perf_counter()
    _require_host_compiler_opt_in(allow_host_compiler)
    if not _VALID_LIB_NAME_RE.match(lib_name) or lib_name in (".", "..") or ".." in lib_name:
        raise ValueError(f"invalid shared library name: {lib_name!r}")
    _validate_build_flags(optimize, defines)
    _validate_c_directives_in_text(source, label=f"shared lib {lib_name!r}", strip_c_comments=True)
    for fname, content in extra_sources:
        _validate_header_target(fname, context="extra_sources path")
        _validate_c_directives_in_text(
            content,
            label=f"extra source {fname!r}",
            strip_c_comments=True,
        )

    tc = discover_cython_toolchain() if toolchain is None else toolchain
    isa_exts: tuple[str, ...] = ("simd128",) if simd128 else ()

    key_payload = json.dumps(
        {
            "kind": "shared_lib",
            "lib_name": lib_name,
            "source": source,
            "language": language,
            "exported_symbols": None if exported_symbols is None else list(exported_symbols),
            "extra_sources": list(extra_sources),
            "include_dirs": [str(Path(p).resolve()) for p in include_dirs],
            "defines": list(defines),
            "simd128": simd128,
            "optimize": optimize,
            "clang_version": tc.clang_version,
        },
        sort_keys=True,
    ).encode("utf-8")
    cache_key = _sha256_bytes(key_payload)
    croot = _default_cache_dir(tc) if cache_dir is None else Path(cache_dir)
    wasm_cache = croot / f"{cache_key}.wasm"
    meta_cache = croot / f"{cache_key}.json"
    if wasm_cache.is_file() and meta_cache.is_file():
        wasm_bytes = wasm_cache.read_bytes()
        meta = json.loads(meta_cache.read_text(encoding="utf-8"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return CompiledSharedLibArtifact(
            lib_name=lib_name,
            wasm_bytes=wasm_bytes,
            wasm_sha256=_sha256_bytes(wasm_bytes),
            isa_extensions=isa_exts,
            language=language,
            exports=tuple(str(x) for x in meta.get("exports", ())),
            imports=tuple(str(x) for x in meta.get("imports", ())),
            build_ms=elapsed_ms,
            cache_hit=True,
        )

    with tempfile.TemporaryDirectory(prefix="parru-cshared-") as tmp:
        tdir = Path(tmp)
        ext = ".cpp" if language == "c++" else ".c"
        src_p = tdir / f"{lib_name}{ext}"
        src_p.write_text(source, encoding="utf-8")
        extra_inc = [tdir, *(Path(p).resolve() for p in include_dirs)]
        cc = tc.clangxx if language == "c++" else tc.clang
        vis = "hidden" if exported_symbols is not None else "default"
        cflags = _base_clang_flags(
            tc,
            language=language,
            simd128=simd128,
            optimize=optimize,
            include_dirs=extra_inc,
            defines=defines,
            visibility=vis,
            include_python=False,
            include_numpy=False,
        )
        objs: list[Path] = []
        main_obj = tdir / f"{lib_name}.o"
        c_res = _run_tool([str(cc), *cflags, "-c", str(src_p), "-o", str(main_obj)])
        if c_res.returncode != 0:
            raise RuntimeError(
                f"Clang shared-lib compilation failed:\n{c_res.stderr}\n{c_res.stdout}"
            )
        objs.append(main_obj)

        for idx, (fname, content) in enumerate(extra_sources):
            xp = _resolve_safe_temp_path(tdir, fname, label="extra_sources")
            xp.parent.mkdir(parents=True, exist_ok=True)
            xp.write_text(content, encoding="utf-8")
            is_cpp = xp.suffix in (".cpp", ".cc", ".cxx", ".hpp")
            x_lang: Literal["c", "c++"] = "c++" if is_cpp else "c"
            x_cc = tc.clangxx if is_cpp else tc.clang
            x_flags = _base_clang_flags(
                tc,
                language=x_lang,
                simd128=simd128,
                optimize=optimize,
                include_dirs=extra_inc,
                defines=defines,
                visibility=vis,
                include_python=False,
                include_numpy=False,
            )
            x_obj = tdir / f"extra_{idx}_{xp.stem}.o"
            x_res = _run_tool([str(x_cc), *x_flags, "-c", str(xp), "-o", str(x_obj)])
            if x_res.returncode != 0:
                raise RuntimeError(
                    f"Clang compilation failed for {fname}:\n{x_res.stderr}\n{x_res.stdout}"
                )
            objs.append(x_obj)

        out_wasm = tdir / f"lib{lib_name}.wasm"
        ld_cmd = [
            str(tc.wasm_ld),
            "-mwasm64",
            "--shared",
            "--Bsymbolic",
            "--gc-sections",
            "--allow-undefined",
        ]
        if exported_symbols is not None:
            ld_cmd.extend(f"--export={sym}" for sym in exported_symbols)
        else:
            ld_cmd.append("--export-dynamic")
        ld_cmd.extend(["-o", str(out_wasm), *(str(o) for o in objs)])
        ld_res = _run_tool(ld_cmd)
        if ld_res.returncode != 0:
            raise RuntimeError(f"wasm-ld shared-lib link failed:\n{ld_res.stderr}\n{ld_res.stdout}")
        _validate_wasm_file(tc.wasm_tools, out_wasm, simd128=simd128)
        wasm_bytes = out_wasm.read_bytes()

    imports, exports = parse_wasm_imports_exports(wasm_bytes)
    sha = _sha256_bytes(wasm_bytes)
    croot.mkdir(parents=True, exist_ok=True)
    wasm_cache.write_bytes(wasm_bytes)
    meta_cache.write_text(
        json.dumps(
            {
                "lib_name": lib_name,
                "wasm_sha256": sha,
                "exports": list(exports),
                "imports": list(imports),
            }
        ),
        encoding="utf-8",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return CompiledSharedLibArtifact(
        lib_name=lib_name,
        wasm_bytes=wasm_bytes,
        wasm_sha256=sha,
        isa_extensions=isa_exts,
        language=language,
        exports=exports,
        imports=imports,
        build_ms=elapsed_ms,
        cache_hit=False,
    )
