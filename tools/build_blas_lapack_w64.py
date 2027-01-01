#!/usr/bin/env python3
"""Build full s/d/c/z canonical C11 BLAS (OpenBLAS 0.3.34) + LAPACK (semicolon-lapack)
static archives for freestanding wasm64 (BOTH scalar and dual-gate simd128).

Outputs:
  target/phase-j/lib/libparru_blas_scalar.a
  target/phase-j/lib/libparru_blas_simd128.a
  target/phase-j/lib/libparru_lapack_scalar.a
  target/phase-j/lib/libparru_lapack_simd128.a
Zero Fortran, zero faer, zero wasi-libc.
"""

import concurrent.futures
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from build_phase_f_bench_artifacts import _compile_openblas_objs
from clang_toolchain import clang_resource_include, find_clang, find_llvm_tool

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
BLAS_DIR = REPO_ROOT / "guest" / "bundles" / "blas_c"
OPENBLAS_TAR = REPO_ROOT / "target" / "phase-f" / "downloads" / "OpenBLAS-0.3.34.tar.gz"
SEMICOLON_ROOT = REPO_ROOT / "target" / "phase-i" / "src" / "semicolon-lapack"
OUT_LIB = REPO_ROOT / "target" / "phase-j" / "lib"
BUILD_ROOT = REPO_ROOT / "target" / "phase-j" / "blas-lapack-build"


def _clang_inc(clang: str) -> Path:
    return (
        Path(subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()) / "include"
    )


def _archive(ar: str, out_a: Path, objs: list[Path]) -> None:
    if out_a.exists():
        out_a.unlink()
    # Chunk to stay well below ARG_MAX for ~2000 semicolon-lapack objects.
    chunk = 200
    for i in range(0, len(objs), chunk):
        cmd = [ar, "rcs", str(out_a), *[str(o) for o in objs[i : i + chunk]]]
        subprocess.run(cmd, check=True)


def _extract_openblas() -> Path:
    dst = BUILD_ROOT / "openblas-src"
    ob = dst / "OpenBLAS-0.3.34"
    if not ob.is_dir():
        dst.mkdir(parents=True, exist_ok=True)
        with tarfile.open(OPENBLAS_TAR, "r:gz") as tf:
            tf.extractall(dst, filter="data")
    return ob


def _build_variant(
    clang: str, ar: str, clang_inc: Path, ob_src: Path, *, simd128: bool, pic: bool = False
) -> None:
    tag = "simd128" if simd128 else "scalar"
    pic_tag = "pic-" if pic else ""
    pic_sfx = "_pic" if pic else ""
    pic_flags = ["-fPIC"] if pic else []
    isa = ["-msimd128", "-mno-relaxed-simd"] if simd128 else ["-mno-simd128", "-mno-relaxed-simd"]
    obj_dir = BUILD_ROOT / f"obj-{pic_tag}{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)

    # 1. OpenBLAS 0.3.34 kernels + driver + full s/d/c/z CBLAS + Fortran-ABI BLAS
    ob_objs = _compile_openblas_objs(
        clang,
        clang_inc,
        ob_src,
        obj_dir / "openblas",
        allow_simd128=simd128,
        pic=pic,
    )
    blas_cflags = [
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        "-isystem",
        str(clang_inc),
        f"-I{SEMICOLON_ROOT / 'include'}",
        f"-I{SEMICOLON_ROOT / 'src' / 'include'}",
        f"-I{BLAS_DIR}",
        *isa,
        *pic_flags,
        "-ffreestanding",
        "-ffunction-sections",
        "-fdata-sections",
        "-O3",
        "-fvisibility=hidden",
        "-Wno-everything",
    ]
    extra_blas_objs: list[Path] = []
    for src in (BLAS_DIR / "parru_cblas_full.c", BLAS_DIR / "parru_blas_fabi.c"):
        obj = obj_dir / f"{src.stem}.o"
        if not obj.is_file() or obj.stat().st_mtime < src.stat().st_mtime:
            subprocess.run([clang, *blas_cflags, "-c", str(src), "-o", str(obj)], check=True)
        extra_blas_objs.append(obj)

    blas_a = OUT_LIB / f"libparru_blas{pic_sfx}_{tag}.a"
    _archive(ar, blas_a, [*ob_objs, *extra_blas_objs])
    total_objs = len(ob_objs) + len(extra_blas_objs)
    print(f"BUILT {blas_a.relative_to(REPO_ROOT)} ({blas_a.stat().st_size} B, {total_objs} objs)")

    # 2. Full ilayn/semicolon-lapack (s/d/c/z + auxiliary + fortran_shim) — ZERO Fortran!
    lap_src_root = SEMICOLON_ROOT / "src"
    lap_sources: list[Path] = [
        lap_src_root / "lapack_tuning.c",
        lap_src_root / "lapack_tuning_override.c",
    ]
    for sub in ("auxiliary", "s", "d", "c", "z", "fortran_shim"):
        d = lap_src_root / sub
        if d.is_dir():
            lap_sources.extend(sorted(d.glob("*.c")))

    lap_cflags = [
        "--target=wasm64-unknown-unknown",
        "-std=c11",
        "-nostdinc",
        "-isystem",
        str(SYSROOT_INCLUDE),
        "-isystem",
        str(clang_inc),
        f"-I{SEMICOLON_ROOT / 'include'}",
        f"-I{lap_src_root / 'include'}",
        f"-I{lap_src_root}",
        *isa,
        *pic_flags,
        "-ffreestanding",
        "-ffunction-sections",
        "-fdata-sections",
        "-O2",
        "-fvisibility=hidden",
        "-Wno-everything",
    ]
    lap_obj_dir = obj_dir / "lapack"
    lap_obj_dir.mkdir(parents=True, exist_ok=True)

    def compile_one(src: Path) -> tuple[Path, str | None]:
        sub = src.parent.name
        obj = lap_obj_dir / f"{sub}_{src.stem}.o"
        if obj.is_file() and obj.stat().st_mtime >= src.stat().st_mtime:
            return obj, None
        res = subprocess.run(
            [clang, *lap_cflags, "-c", str(src), "-o", str(obj)],
            check=False,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return obj, f"FAIL {src}: {res.stderr[:800]}"
        return obj, None

    workers = max(2, min(8, os.cpu_count() or 4))
    lap_objs: list[Path] = []
    fails: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for obj, err in pool.map(compile_one, lap_sources):
            if err is not None:
                fails.append(err)
            else:
                lap_objs.append(obj)
    if fails:
        sys.stderr.write(f"{len(fails)}/{len(lap_sources)} semicolon-lapack files failed:\n")
        for f in fails[:15]:
            sys.stderr.write(f + "\n---\n")
        raise RuntimeError(f"semicolon-lapack build failed for {tag}")

    lap_a = OUT_LIB / f"libparru_lapack{pic_sfx}_{tag}.a"
    _archive(ar, lap_a, lap_objs)
    print(f"BUILT {lap_a.relative_to(REPO_ROOT)} ({lap_a.stat().st_size} B, {len(lap_objs)} objs)")


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pic", action="store_true", help="Compile with -fPIC for dylink.0 shared modules"
    )
    args = parser.parse_args()

    OUT_LIB.mkdir(parents=True, exist_ok=True)
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    clang = find_clang()
    ar = find_llvm_tool("llvm-ar")
    clang_inc = clang_resource_include(clang)
    ob_src = _extract_openblas()
    _build_variant(clang, ar, clang_inc, ob_src, simd128=False, pic=args.pic)
    _build_variant(clang, ar, clang_inc, ob_src, simd128=True, pic=args.pic)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
