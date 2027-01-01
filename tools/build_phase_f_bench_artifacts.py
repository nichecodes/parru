#!/usr/bin/env python3
"""Build Phase F Wasm64 benchmark artifacts from unmodified upstream C sources:
1. Canonical C BLAS/LAPACK stacks (zero Fortran, zero `faer`, zero `wasi-libc`):
   - `openblas-c-{scalar,simd128}.wasm`: OpenBLAS v0.3.34 generic 4x4 (scalar) and
     official `kernel/wasm/{gemmkernel_wasm128,trsm_kernel_LT_wasm128}.c` +
     `kernel/generic/dot.c` + `kernel/x86_64/daxpy.c` (`intrin_wasm.h`, portable v128).
   - `blis-c-{scalar,simd128}.wasm`: real configured upstream BLIS 2.1 `libblis.a`
     (`--disable-system --disable-threading --disable-tls --enable-cblas
       --disable-sup-handling generic`).
2. 3-Way Bundle-ABI Models for BOTH OpenBLAS 0.3.34 and BLIS 2.1 (18 total modules):
   - Model 1 (`shared_pic_w64`): `abi_m1_user_scalar.wasm` +
     `abi_m1_{ob,blis}_bundle_{scalar,simd128}.wasm` (shared `memory64`, zero-copy)
   - Model 2 (`isolated_exchange_w64`): `abi_m2_user_scalar.wasm` +
     `abi_m2_{ob,blis}_bundle_{scalar,simd128}.wasm` (disjoint `memory64`)
   - Model 3 (`static_profile_w64`): `abi_m3_{ob,blis}_static_{scalar,simd128}.wasm`
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
BLAS_DIR = REPO_ROOT / "guest" / "bundles" / "blas_c"
OB_COMPAT = BLAS_DIR / "openblas_compat"
BLIS_COMPAT = BLAS_DIR / "blis_compat"

DEFAULT_DL_DIR = REPO_ROOT / "target" / "phase-f" / "downloads"
DEFAULT_CACHE_DIR = REPO_ROOT / "target" / "phase-f" / "cache"
DEFAULT_OUT_DIR = REPO_ROOT / "target" / "phase-f" / "wasm"
DEFAULT_MANIFEST = REPO_ROOT / "target" / "phase-f" / "artifacts_manifest.json"
DEFAULT_PROVENANCE = REPO_ROOT / "guest" / "cpython" / "provenance" / "phase-f-blas.json"

OPENBLAS_VERSION = "0.3.34"
OPENBLAS_ARCHIVE = "OpenBLAS-0.3.34.tar.gz"
OPENBLAS_URL = "https://github.com/OpenMathLib/OpenBLAS/archive/refs/tags/v0.3.34.tar.gz"
OPENBLAS_PINNED_SHA256 = "cd7e129868320cc2d033afa920e31202dfe0b8066a5b66661900ccc0f197dfed"

BLIS_VERSION = "2.1"
BLIS_ARCHIVE = "blis-2.1.tar.gz"
BLIS_URL = "https://github.com/flame/blis/archive/refs/tags/2.1.tar.gz"
BLIS_PINNED_SHA256 = "901752ec596cd63421ea45a6a06a9f34491cf5ae01cea412ece05f97a2690a96"

ZLIB_ARCHIVE = REPO_ROOT / "target" / "phase-e" / "downloads" / "zlib-1.4.tar.gz"
ZLIB_CORE_SOURCES: tuple[str, ...] = (
    "adler32.c",
    "compress.c",
    "crc32.c",
    "deflate.c",
    "infback.c",
    "inffast.c",
    "inflate.c",
    "inftrees.c",
    "trees.c",
    "uncompr.c",
    "zutil.c",
)

OPENBLAS_SCALAR_SOURCES: tuple[str, ...] = (
    "kernel/generic/gemm_tcopy_4.c",
    "kernel/generic/gemm_ncopy_4.c",
    "kernel/generic/gemmkernel_4x4.c",
    "kernel/generic/trsm_ltcopy_4.c",
    "kernel/generic/trsm_kernel_LT.c",
    "kernel/generic/dot.c",
    "kernel/x86_64/daxpy.c",
)

OPENBLAS_SIMD128_SOURCES: tuple[str, ...] = (
    "kernel/generic/gemm_tcopy_2.c",
    "kernel/generic/gemm_ncopy_2.c",
    "kernel/wasm/gemmkernel_wasm128.c",
    "kernel/generic/trsm_ltcopy_2.c",
    "kernel/wasm/trsm_kernel_LT_wasm128.c",
    "kernel/generic/dot.c",
    "kernel/x86_64/daxpy.c",
)

STRICT_FEATURES = "memory64,-simd,-relaxed-simd,-gc,-exceptions,-function-references"
SIMD128_FEATURES = "memory64,simd,-relaxed-simd,-gc,-exceptions,-function-references"
RELAXED_SIMD_RE = re.compile(r"\b(?:i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.relaxed_")
V128_RE = re.compile(r"\b(?:v128|i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.")

RUST_LLD_FALLBACK = Path(
    "/opt/rustup/toolchains/nightly-2026-12-18-x86_64-unknown-linux-gnu/lib/rustlib/"
    "x86_64-unknown-linux-gnu/bin/rust-lld"
)

BLAS_EXPORTS: tuple[str, ...] = (
    "parru_blas_backend_id",
    "parru_blas_is_simd128",
    "parru_bench_prepare_dgemm",
    "parru_bench_run_dgemm",
    "parru_bench_checksum_dgemm",
    "parru_bench_dgemm_elem",
    "parru_bench_prepare_dpotrf",
    "parru_bench_run_dpotrf",
    "parru_bench_checksum_dpotrf",
    "parru_bench_dpotrf_residual",
    "parru_bench_prepare_dtrsm",
    "parru_bench_reset_dtrsm_rhs",
    "parru_bench_run_dtrsm",
    "parru_bench_checksum_dtrsm",
    "parru_bench_dtrsm_residual",
    "parru_bench_dgemm",
    "parru_bench_dpotrf",
    "parru_bench_dtrsm",
)

USER_EXPORTS: tuple[str, ...] = (
    "parru_user_reset",
    "parru_user_alloc",
    "parru_user_fill_f64",
    "parru_user_fill_bytes",
    "parru_user_checksum_f64",
)

BUNDLE_EXPORTS: tuple[str, ...] = (
    "parru_blas_backend_id",
    "parru_blas_is_simd128",
    "parru_bundle_arrow_dot_ptr",
    "parru_bundle_arrow_axpy_ptr",
    "parru_bundle_zlib_roundtrip_ptr",
    "parru_bench_prepare_dgemm",
    "parru_bench_run_dgemm",
    "parru_bench_checksum_dgemm",
)

M2_XFER_EXPORTS: tuple[str, ...] = (
    "parru_bundle_xfer_in_ptr",
    "parru_bundle_xfer_out_ptr",
    "parru_bundle_xfer_cap",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(cmd: list[str], *, cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{res.stderr[-4000:]}\nstdout:\n{res.stdout[-2000:]}"
        )
    return res.stdout


def _find_tool(candidates: tuple[str, ...], fallbacks: tuple[Path, ...] = ()) -> str:
    for c in candidates:
        found = shutil.which(c)
        if found is not None:
            return found
    for fb in fallbacks:
        if fb.is_file():
            return str(fb)
    raise RuntimeError(f"required tool not found: {candidates}")


def _extract_tar(tar_path: Path, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(dest, filter="data")
    subdirs = [p for p in dest.iterdir() if p.is_dir()]
    if not subdirs:
        raise RuntimeError(f"empty tarball: {tar_path}")
    return subdirs[0]


def _compile_obj(
    clang: str,
    src: Path,
    obj: Path,
    *,
    cflags: list[str],
    include_dirs: list[Path],
    sys_include_dirs: tuple[Path, ...] = (),
) -> None:
    obj.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        clang,
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-ffreestanding",
        "-fno-builtin",
        "-O3",
        "-isystem",
        str(SYSROOT_INCLUDE),
    ]
    for inc in sys_include_dirs:
        cmd.extend(["-isystem", str(inc)])
    for inc in include_dirs:
        cmd.extend(["-I", str(inc)])
    cmd.extend(cflags)
    cmd.extend(["-c", str(src), "-o", str(obj)])
    _run(cmd)


def _blis_cache_key(*, bl_sha: str, sys_sha: str, allow_simd128: bool, clang_ver: str) -> str:
    h = hashlib.sha256()
    h.update(f"{bl_sha}:{sys_sha}:{allow_simd128}:{clang_ver}:blis-2.1-v1".encode())
    if not allow_simd128:
        h.update(b":scalar-bli-check-O0")
    for p in sorted(BLIS_COMPAT.iterdir()):
        if p.is_file() and p.suffix == ".h":
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:16]


def _build_upstream_blis(
    *,
    clang: str,
    ar: str,
    ranlib: str,
    clang_ver: str,
    bl_tar: Path,
    bl_sha: str,
    cache_dir: Path,
    allow_simd128: bool,
) -> tuple[Path, Path]:
    """Configure and build real unmodified upstream BLIS 2.1 `libblis.a` + `include/generic`."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    tag = "simd128" if allow_simd128 else "scalar"
    key = _blis_cache_key(
        bl_sha=bl_sha,
        sys_sha=_sha256_file(SYSROOT_LIB),
        allow_simd128=allow_simd128,
        clang_ver=clang_ver,
    )
    lib_out = cache_dir / f"libblis_{tag}_{key}.a"
    inc_out = cache_dir / f"blis_inc_{tag}_{key}"
    if lib_out.is_file() and (inc_out / "blis.h").is_file():
        return lib_out, inc_out

    simd_flag = "-msimd128 -mno-relaxed-simd" if allow_simd128 else "-mno-simd128 -mno-relaxed-simd"
    compat_hdr = BLIS_COMPAT / "blis_freestanding_compat.h"
    cflags = (
        f"--target=wasm64-unknown-unknown -O3 -nostdinc -ffreestanding -fno-builtin "
        f"{simd_flag} -isystem {SYSROOT_INCLUDE} -isystem {BLIS_COMPAT} "
        f"-include {compat_hdr} "
        "-Wno-unused-function -Wno-unused-variable -Wno-unused-parameter"
    )
    jobs = str(max(1, min(8, os.cpu_count() or 4)))
    with tempfile.TemporaryDirectory(prefix=f"parru-blis-{tag}-") as tmpdir:
        src = _extract_tar(bl_tar, Path(tmpdir))
        _run(
            [
                "./configure",
                "--disable-system",
                "--disable-threading",
                "--disable-tls",
                "--disable-shared",
                "--enable-static",
                "--enable-cblas",
                "--disable-blas",
                "--disable-sup-handling",
                f"CC={clang}",
                f"AR={ar}",
                f"RANLIB={ranlib}",
                f"CFLAGS={cflags}",
                "generic",
            ],
            cwd=src,
        )
        _run(["make", f"-j{jobs}", "libs"], cwd=src)
        built_lib = src / "lib" / "generic" / "libblis.a"
        built_inc = src / "include" / "generic"
        if not built_lib.is_file():
            raise RuntimeError(f"BLIS build did not produce {built_lib}")
        if not allow_simd128:
            # LLVM 24 folds the alignment check into i64.popcnt. Cranelift lowers
            # that to packed CNT/ADDV on ARM64. Keep the original scalar check
            # while retaining full optimization for the numerical kernels.
            check_obj = Path(tmpdir) / "bli_check.o"
            _run(
                [
                    clang,
                    *shlex.split(cflags),
                    "-O0",
                    f"-I{built_inc}",
                    "-c",
                    str(src / "frame" / "base" / "bli_check.c"),
                    "-o",
                    str(check_obj),
                ]
            )
            _run([ar, "rcs", str(built_lib), str(check_obj)])
        shutil.copy2(built_lib, lib_out)
        if inc_out.exists():
            shutil.rmtree(inc_out)
        shutil.copytree(built_inc, inc_out)
    return lib_out, inc_out


def _link_and_validate(
    rust_lld: str,
    wasm_tools: str,
    *,
    objs: list[Path],
    out_wasm: Path,
    exports: tuple[str, ...],
    allow_simd128: bool,
    extra_link_flags: list[str],
    extra_libs: tuple[Path, ...] = (),
) -> dict[str, object]:
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        rust_lld,
        "-flavor",
        "wasm",
        "-mwasm64",
        "--no-entry",
        "--gc-sections",
        *extra_link_flags,
    ]
    cmd.extend(f"--export={e}" for e in exports)
    cmd.extend(str(o) for o in objs)
    cmd.extend(str(lib) for lib in extra_libs)
    cmd.append(str(SYSROOT_LIB))
    cmd.extend(["-o", str(out_wasm)])
    _run(cmd)

    features = SIMD128_FEATURES if allow_simd128 else STRICT_FEATURES
    _run([wasm_tools, "validate", f"--features={features}", str(out_wasm)])

    wat = _run([wasm_tools, "print", str(out_wasm)])
    relaxed_hits = len(RELAXED_SIMD_RE.findall(wat))
    if relaxed_hits != 0:
        raise RuntimeError(f"forbidden relaxed-simd opcodes in {out_wasm.name}: {relaxed_hits}")
    v128_hits = len(V128_RE.findall(wat))
    if not allow_simd128 and v128_hits != 0:
        raise RuntimeError(f"unexpected v128 opcodes in scalar {out_wasm.name}: {v128_hits}")
    if allow_simd128 and v128_hits == 0:
        raise RuntimeError(f"expected portable v128 opcodes in {out_wasm.name}, found 0")

    return {
        "path": str(out_wasm.relative_to(REPO_ROOT)),
        "size_bytes": out_wasm.stat().st_size,
        "sha256": _sha256_file(out_wasm),
        "allow_simd128": allow_simd128,
        "v128_opcode_refs": v128_hits,
        "relaxed_simd_opcode_refs": relaxed_hits,
        "validation_features": features,
    }


def _compile_openblas_objs(
    clang: str,
    clang_inc: Path,
    ob_src: Path,
    obj_root: Path,
    *,
    allow_simd128: bool,
    pic: bool = False,
) -> list[Path]:
    tag = "v128" if allow_simd128 else "sc"
    common_flags = [
        "-DDOUBLE",
        "-Wno-unused-parameter",
        "-Wno-unused-variable",
        "-Wno-sign-compare",
        "-Wno-deprecated-non-prototype",
        "-Wno-implicit-function-declaration",
    ]
    if pic:
        common_flags.append("-fPIC")
    if allow_simd128:
        isa_flags = ["-msimd128", "-mno-relaxed-simd", "-DARCH_WASM", "-DPARRU_USE_SIMD128=1"]
        sys_incs: tuple[Path, ...] = (clang_inc,)
        unroll = 2
        gemm_sym = "parru_ob_gemmkernel_n"
        srcs = (
            ("gemm_tcopy_2.c", "kernel/generic/gemm_tcopy_2.c", ["-DCNAME=parru_ob_gemm_tcopy"]),
            ("gemm_ncopy_2.c", "kernel/generic/gemm_ncopy_2.c", ["-DCNAME=parru_ob_gemm_ncopy"]),
            ("gemmkernel_w128.c", "kernel/wasm/gemmkernel_wasm128.c", [f"-DCNAME={gemm_sym}"]),
            (
                "trsm_ltcopy_2.c",
                "kernel/generic/trsm_ltcopy_2.c",
                ["-DCNAME=parru_ob_trsm_ltcopy"],
            ),
            (
                "trsm_kernel_LT_w128.c",
                "kernel/wasm/trsm_kernel_LT_wasm128.c",
                [
                    "-DCNAME=parru_ob_trsm_kernel_lt",
                    f"-DGEMM_DEFAULT_UNROLL_M={unroll}",
                    f"-DGEMM_DEFAULT_UNROLL_N={unroll}",
                    f"-DGEMM_UNROLL_M={unroll}",
                    f"-DGEMM_UNROLL_N={unroll}",
                    f"-DGEMM_KERNEL_N={gemm_sym}",
                    "-DPARRU_OB_NEED_GEMM_KERNEL_DECL=1",
                ],
            ),
            ("dot.c", "kernel/generic/dot.c", ["-DCNAME=parru_ob_ddot"]),
            ("daxpy.c", "kernel/x86_64/daxpy.c", ["-DCNAME=parru_ob_daxpy"]),
        )
    else:
        isa_flags = ["-mno-simd128", "-mno-relaxed-simd"]
        sys_incs = ()
        unroll = 4
        gemm_sym = "parru_ob_gemmkernel_n"
        srcs = (
            ("gemm_tcopy_4.c", "kernel/generic/gemm_tcopy_4.c", ["-DCNAME=parru_ob_gemm_tcopy"]),
            ("gemm_ncopy_4.c", "kernel/generic/gemm_ncopy_4.c", ["-DCNAME=parru_ob_gemm_ncopy"]),
            ("gemmkernel_4x4.c", "kernel/generic/gemmkernel_4x4.c", [f"-DCNAME={gemm_sym}"]),
            (
                "trsm_ltcopy_4.c",
                "kernel/generic/trsm_ltcopy_4.c",
                ["-DCNAME=parru_ob_trsm_ltcopy"],
            ),
            (
                "trsm_kernel_LT.c",
                "kernel/generic/trsm_kernel_LT.c",
                [
                    "-DCNAME=parru_ob_trsm_kernel_lt",
                    f"-DGEMM_DEFAULT_UNROLL_M={unroll}",
                    f"-DGEMM_DEFAULT_UNROLL_N={unroll}",
                    f"-DGEMM_UNROLL_M={unroll}",
                    f"-DGEMM_UNROLL_N={unroll}",
                    f"-DGEMM_KERNEL_N={gemm_sym}",
                    "-DPARRU_OB_NEED_GEMM_KERNEL_DECL=1",
                ],
            ),
            ("dot.c", "kernel/generic/dot.c", ["-DCNAME=parru_ob_ddot"]),
            ("daxpy.c", "kernel/x86_64/daxpy.c", ["-DCNAME=parru_ob_daxpy"]),
        )

    inc_dirs = [OB_COMPAT, ob_src / "kernel" / "generic", ob_src / "kernel" / "simd"]
    objs: list[Path] = []
    for short, rel, extra in srcs:
        obj = obj_root / f"ob_{tag}_{short}.o"
        _compile_obj(
            clang,
            ob_src / rel,
            obj,
            cflags=[*isa_flags, *common_flags, *extra],
            include_dirs=inc_dirs,
            sys_include_dirs=sys_incs,
        )
        objs.append(obj)

    drv = obj_root / f"ob_{tag}_driver.o"
    _compile_obj(
        clang,
        BLAS_DIR / "openblas_w64_driver.c",
        drv,
        cflags=[*isa_flags, *common_flags],
        include_dirs=[BLAS_DIR],
        sys_include_dirs=sys_incs,
    )
    objs.append(drv)
    return objs


def _build_all(
    *,
    dl_dir: Path,
    cache_dir: Path,
    out_dir: Path,
    manifest_path: Path,
    provenance_path: Path,
) -> dict[str, object]:
    if not SYSROOT_LIB.is_file():
        raise RuntimeError(f"missing {SYSROOT_LIB}; run build_freestanding_sysroot.py first")
    if not ZLIB_ARCHIVE.is_file():
        raise RuntimeError(f"missing {ZLIB_ARCHIVE}; run build_wasm64_bundles.py first")

    ob_tar = dl_dir / OPENBLAS_ARCHIVE
    bl_tar = dl_dir / BLIS_ARCHIVE
    ob_sha = _sha256_file(ob_tar)
    bl_sha = _sha256_file(bl_tar)
    if ob_sha != OPENBLAS_PINNED_SHA256:
        raise RuntimeError(f"OpenBLAS SHA-256 mismatch: {ob_sha}")
    if bl_sha != BLIS_PINNED_SHA256:
        raise RuntimeError(f"BLIS SHA-256 mismatch: {bl_sha}")

    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    ar = find_llvm_tool("llvm-ar")
    ranlib = find_llvm_tool("llvm-ranlib")
    rust_lld = _find_tool(("rust-lld",), (RUST_LLD_FALLBACK,))
    wasm_tools = _find_tool(("wasm-tools",))

    clang_ver = _run([clang, "--version"]).splitlines()[0].strip()
    lld_ver = _run([rust_lld, "-flavor", "wasm", "--version"]).splitlines()[0].strip()
    wt_ver = _run([wasm_tools, "--version"]).strip()
    clang_inc = Path(_run([clang, "-print-resource-dir"]).strip()) / "include"
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Build real unmodified upstream BLIS 2.1 static archives (cached).
    blis_lib_sc, blis_inc_sc = _build_upstream_blis(
        clang=clang,
        ar=ar,
        ranlib=ranlib,
        clang_ver=clang_ver,
        bl_tar=bl_tar,
        bl_sha=bl_sha,
        cache_dir=cache_dir,
        allow_simd128=False,
    )
    blis_lib_v128, blis_inc_v128 = _build_upstream_blis(
        clang=clang,
        ar=ar,
        ranlib=ranlib,
        clang_ver=clang_ver,
        bl_tar=bl_tar,
        bl_sha=bl_sha,
        cache_dir=cache_dir,
        allow_simd128=True,
    )

    provenance: dict[str, object] = {
        "schema": "parru.phase-f.blas-sources.v2",
        "built_at_utc": built_at,
        "toolchain": {"clang": clang_ver, "rust_lld": lld_ver, "wasm_tools": wt_ver},
        "sysroot_sha256": _sha256_file(SYSROOT_LIB),
        "sources": {
            "openblas": {
                "version": OPENBLAS_VERSION,
                "url": OPENBLAS_URL,
                "archive": OPENBLAS_ARCHIVE,
                "sha256": ob_sha,
                "scalar_kernels": list(OPENBLAS_SCALAR_SOURCES),
                "simd128_kernels": list(OPENBLAS_SIMD128_SOURCES),
            },
            "blis": {
                "version": BLIS_VERSION,
                "url": BLIS_URL,
                "archive": BLIS_ARCHIVE,
                "sha256": bl_sha,
                "build_mode": (
                    "upstream-libblis.a (--disable-system --disable-threading --disable-tls "
                    "--enable-cblas --disable-sup-handling generic)"
                ),
                "libblis_scalar_sha256": _sha256_file(blis_lib_sc),
                "libblis_simd128_sha256": _sha256_file(blis_lib_v128),
            },
            "zlib": {
                "version": "1.4",
                "archive": str(ZLIB_ARCHIVE.relative_to(REPO_ROOT)),
                "sha256": _sha256_file(ZLIB_ARCHIVE),
            },
        },
    }
    provenance_path.parent.mkdir(parents=True, exist_ok=True)
    provenance_path.write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    artifacts: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="parru-phase-f-") as tmpdir:
        tmp = Path(tmpdir)
        ob_src = _extract_tar(ob_tar, tmp / "openblas")
        zl_src = _extract_tar(ZLIB_ARCHIVE, tmp / "zlib")
        obj_root = tmp / "obj"

        scalar_flags = ["-mno-simd128", "-mno-relaxed-simd"]
        simd_flags = ["-msimd128", "-mno-relaxed-simd", "-DPARRU_USE_SIMD128=1"]
        warn_flags = [
            "-Wno-unused-parameter",
            "-Wno-unused-variable",
            "-Wno-sign-compare",
            "-Wno-deprecated-non-prototype",
        ]

        # Shared benchmark harness (`parru_bench_common.c`, scalar).
        bench_common_o = obj_root / "parru_bench_common.o"
        _compile_obj(
            clang,
            BLAS_DIR / "parru_bench_common.c",
            bench_common_o,
            cflags=[*scalar_flags, *warn_flags],
            include_dirs=[BLAS_DIR],
        )

        # OpenBLAS scalar & official WASM128 objects.
        ob_sc_objs = _compile_openblas_objs(clang, clang_inc, ob_src, obj_root, allow_simd128=False)
        ob_v128_objs = _compile_openblas_objs(
            clang, clang_inc, ob_src, obj_root, allow_simd128=True
        )

        # BLIS compat & driver objects (scalar & opt-in v128).
        blis_compat_sc_o = obj_root / "blis_compat_sc.o"
        blis_compat_v128_o = obj_root / "blis_compat_v128.o"
        blis_drv_sc_o = obj_root / "blis_drv_sc.o"
        blis_drv_v128_o = obj_root / "blis_drv_v128.o"
        for fl, dst in ((scalar_flags, blis_compat_sc_o), (simd_flags, blis_compat_v128_o)):
            _compile_obj(
                clang,
                BLIS_COMPAT / "blis_compat.c",
                dst,
                cflags=[*fl, *warn_flags],
                include_dirs=[BLIS_COMPAT],
            )
        _compile_obj(
            clang,
            BLAS_DIR / "blis_w64_driver.c",
            blis_drv_sc_o,
            cflags=[*scalar_flags, *warn_flags],
            include_dirs=[BLAS_DIR, blis_inc_sc, BLIS_COMPAT],
        )
        _compile_obj(
            clang,
            BLAS_DIR / "blis_w64_driver.c",
            blis_drv_v128_o,
            cflags=[*simd_flags, *warn_flags],
            include_dirs=[BLAS_DIR, blis_inc_v128, BLIS_COMPAT],
        )

        # Standalone canonical C BLAS modules (32 MiB initial, 256 MiB max for n=512 + BLIS pools).
        base_mem = [
            "--initial-memory=33554432",
            "--max-memory=268435456",
            "-z",
            "stack-size=262144",
        ]
        artifacts["openblas-c-scalar"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[*ob_sc_objs, bench_common_o],
            out_wasm=out_dir / "openblas-c-scalar.wasm",
            exports=BLAS_EXPORTS,
            allow_simd128=False,
            extra_link_flags=base_mem,
        )
        artifacts["openblas-c-simd128"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[*ob_v128_objs, bench_common_o],
            out_wasm=out_dir / "openblas-c-simd128.wasm",
            exports=BLAS_EXPORTS,
            allow_simd128=True,
            extra_link_flags=base_mem,
        )
        artifacts["blis-c-scalar"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[blis_drv_sc_o, blis_compat_sc_o, bench_common_o],
            extra_libs=(blis_lib_sc,),
            out_wasm=out_dir / "blis-c-scalar.wasm",
            exports=BLAS_EXPORTS,
            allow_simd128=False,
            extra_link_flags=base_mem,
        )
        artifacts["blis-c-simd128"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[blis_drv_v128_o, blis_compat_v128_o, bench_common_o],
            extra_libs=(blis_lib_v128,),
            out_wasm=out_dir / "blis-c-simd128.wasm",
            exports=BLAS_EXPORTS,
            allow_simd128=True,
            extra_link_flags=base_mem,
        )

        # Compile Z_SOLO zlib 1.4 objects (scalar).
        zl_objs: list[Path] = []
        zl_flags = [
            *scalar_flags,
            "-DZ_SOLO=1",
            "-DHAVE_MEMCPY=1",
            "-include",
            "string.h",
            *warn_flags,
        ]
        for fname in ZLIB_CORE_SOURCES:
            obj = obj_root / f"zl_{fname}.o"
            _compile_obj(clang, zl_src / fname, obj, cflags=zl_flags, include_dirs=[zl_src])
            zl_objs.append(obj)

        # User-world scalar object (strictly -mno-simd128).
        user_o = obj_root / "bundle_abi_user.o"
        _compile_obj(
            clang,
            BLAS_DIR / "bundle_abi_user.c",
            user_o,
            cflags=[*scalar_flags, "-Wall", "-Wextra", "-Werror"],
            include_dirs=[BLAS_DIR],
        )

        # Bundle kernel objects for M1/M3 and M2.
        bnd_sc = obj_root / "bnd_sc.o"
        bnd_v128 = obj_root / "bnd_v128.o"
        bnd_m2_sc = obj_root / "bnd_m2_sc.o"
        bnd_m2_v128 = obj_root / "bnd_m2_v128.o"
        for src_flags, dst in (
            ([*scalar_flags, *warn_flags], bnd_sc),
            ([*simd_flags, *warn_flags], bnd_v128),
            ([*scalar_flags, *warn_flags, "-DPARRU_NEED_XFER_BUF=1"], bnd_m2_sc),
            ([*simd_flags, *warn_flags, "-DPARRU_NEED_XFER_BUF=1"], bnd_m2_v128),
        ):
            _compile_obj(
                clang,
                BLAS_DIR / "bundle_abi_kernel.c",
                dst,
                cflags=src_flags,
                include_dirs=[BLAS_DIR, zl_src],
            )

        # Model 1 (`shared_pic_w64`): user exports memory64 (80 MiB..256 MiB);
        # bundle imports env.memory with --global-base=48 MiB (disjoint from g_user_arena).
        artifacts["abi_m1_user_scalar"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[user_o],
            out_wasm=out_dir / "abi_m1_user_scalar.wasm",
            exports=USER_EXPORTS,
            allow_simd128=False,
            extra_link_flags=[
                "--export-memory",
                "--initial-memory=83886080",
                "--max-memory=268435456",
                "--global-base=1048576",
                "-z",
                "stack-size=131072",
            ],
        )
        m1_bundle_flags = [
            "--import-memory",
            "--initial-memory=83886080",
            "--max-memory=268435456",
            "--global-base=50331648",
            "-z",
            "stack-size=262144",
        ]

        # Model 2 (`isolated_exchange_w64`): disjoint private memory64 per module.
        artifacts["abi_m2_user_scalar"] = _link_and_validate(
            rust_lld,
            wasm_tools,
            objs=[user_o],
            out_wasm=out_dir / "abi_m2_user_scalar.wasm",
            exports=USER_EXPORTS,
            allow_simd128=False,
            extra_link_flags=[
                "--export-memory",
                "--initial-memory=50331648",
                "--max-memory=134217728",
                "-z",
                "stack-size=131072",
            ],
        )
        m2_bundle_flags = [
            "--export-memory",
            "--initial-memory=67108864",
            "--max-memory=268435456",
            "-z",
            "stack-size=262144",
        ]

        # Model 3 (`static_profile_w64`): monolithic static link.
        m3_flags = [
            "--export-memory",
            "--initial-memory=83886080",
            "--max-memory=268435456",
            "-z",
            "stack-size=262144",
        ]

        backend_matrix = (
            ("ob", False, ob_sc_objs, (), bnd_sc, bnd_m2_sc),
            ("ob", True, ob_v128_objs, (), bnd_v128, bnd_m2_v128),
            ("blis", False, [blis_drv_sc_o, blis_compat_sc_o], (blis_lib_sc,), bnd_sc, bnd_m2_sc),
            (
                "blis",
                True,
                [blis_drv_v128_o, blis_compat_v128_o],
                (blis_lib_v128,),
                bnd_v128,
                bnd_m2_v128,
            ),
        )
        for btag, is_simd, b_objs, b_libs, bnd_o, bnd_m2_o in backend_matrix:
            isa = "simd128" if is_simd else "scalar"
            artifacts[f"abi_m1_{btag}_bundle_{isa}"] = _link_and_validate(
                rust_lld,
                wasm_tools,
                objs=[bnd_o, *b_objs, bench_common_o, *zl_objs],
                extra_libs=b_libs,
                out_wasm=out_dir / f"abi_m1_{btag}_bundle_{isa}.wasm",
                exports=BUNDLE_EXPORTS,
                allow_simd128=is_simd,
                extra_link_flags=m1_bundle_flags,
            )
            artifacts[f"abi_m2_{btag}_bundle_{isa}"] = _link_and_validate(
                rust_lld,
                wasm_tools,
                objs=[bnd_m2_o, *b_objs, bench_common_o, *zl_objs],
                extra_libs=b_libs,
                out_wasm=out_dir / f"abi_m2_{btag}_bundle_{isa}.wasm",
                exports=(*BUNDLE_EXPORTS, *M2_XFER_EXPORTS),
                allow_simd128=is_simd,
                extra_link_flags=m2_bundle_flags,
            )
            artifacts[f"abi_m3_{btag}_static_{isa}"] = _link_and_validate(
                rust_lld,
                wasm_tools,
                objs=[user_o, bnd_o, *b_objs, bench_common_o, *zl_objs],
                extra_libs=b_libs,
                out_wasm=out_dir / f"abi_m3_{btag}_static_{isa}.wasm",
                exports=(*USER_EXPORTS, *BUNDLE_EXPORTS),
                allow_simd128=is_simd,
                extra_link_flags=m3_flags,
            )

    manifest: dict[str, object] = {
        "schema": "parru.phase-f.artifacts-manifest.v2",
        "built_at_utc": built_at,
        "toolchain": {"clang": clang_ver, "rust_lld": lld_ver, "wasm_tools": wt_ver},
        "artifacts": artifacts,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dl-dir", type=Path, default=DEFAULT_DL_DIR)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--provenance", type=Path, default=DEFAULT_PROVENANCE)
    args = parser.parse_args()
    manifest = _build_all(
        dl_dir=args.dl_dir,
        cache_dir=args.cache_dir,
        out_dir=args.out_dir,
        manifest_path=args.manifest,
        provenance_path=args.provenance,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
