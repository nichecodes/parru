#!/usr/bin/env python3
"""Build Parru's freestanding wasm64 ISO-C11 / compiler-rt / OpenLibm v0.8.8 sysroot.

Compiles:
  1. Core C, assembly, C++ allocation, RTTI and cooperative exception runtime sources
  2. Real upstream **OpenLibm v0.8.8** (portable IEEE-754 double/float/complex C sources,
     zero hand-rolled transcendentals, zero Fortran, zero wasi-libc)

Using:
  - `--target=wasm64-unknown-unknown`
  - `-nostdinc -isystem guest/sysroot-w64/include`
  - `-mno-simd128 -mno-relaxed-simd -ffreestanding -fno-builtin -O2`
  - `-mbulk-memory` for the freestanding runtime

Produces libparru_c.a, libparru_cxx.a and libparru_l4_eh.a in target/wasm64-sysroot/lib, verifies
zero `v128` / `relaxed-simd` / WasmGC opcodes across all compiled objects (including every
OpenLibm object), and writes `target/wasm64-sysroot/sysroot-manifest.json`.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path

from guest_version import PARRU_RELEASE_FLAG

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_SRC_ROOT = REPO_ROOT / "guest" / "sysroot-w64"
SYSROOT_INCLUDE = SYSROOT_SRC_ROOT / "include"
SYSROOT_SRC = SYSROOT_SRC_ROOT / "src"
DEFAULT_OUT_DIR = REPO_ROOT / "target" / "wasm64-sysroot"

OPENLIBM_VERSION = "0.8.8"
OPENLIBM_URL = "https://github.com/JuliaMath/openlibm/archive/refs/tags/v0.8.8.tar.gz"
OPENLIBM_ARCHIVE = REPO_ROOT / "target" / "phase-h" / "downloads" / "openlibm-0.8.8.tar.gz"
OPENLIBM_EXTRACT = REPO_ROOT / "target" / "phase-h" / "openlibm-src"
OPENLIBM_PINNED_SHA256 = "721bab18ff37160fd9e903eb211ff26fdee38c3d0041d556b07d76089c435d17"

# Exact portable IEEE-754 double/float/complex C sources from OpenLibm v0.8.8 Make.files
# plus s_fma/s_lrint/s_lround/s_llrint/s_llround/s_nearbyint and bsdsrc/{b_exp,b_log,b_tgamma}.
OPENLIBM_SRC_FILES: tuple[str, ...] = (
    "common.c",
    "e_acos.c",
    "e_acosf.c",
    "e_acosh.c",
    "e_acoshf.c",
    "e_asin.c",
    "e_asinf.c",
    "e_atan2.c",
    "e_atan2f.c",
    "e_atanh.c",
    "e_atanhf.c",
    "e_cosh.c",
    "e_coshf.c",
    "e_exp.c",
    "e_expf.c",
    "e_fmod.c",
    "e_fmodf.c",
    "e_hypot.c",
    "e_hypotf.c",
    "e_j0.c",
    "e_j0f.c",
    "e_j1.c",
    "e_j1f.c",
    "e_jn.c",
    "e_jnf.c",
    "e_lgamma.c",
    "e_lgamma_r.c",
    "e_lgammaf.c",
    "e_lgammaf_r.c",
    "e_log.c",
    "e_log10.c",
    "e_log10f.c",
    "e_log2.c",
    "e_log2f.c",
    "e_logf.c",
    "e_pow.c",
    "e_powf.c",
    "e_remainder.c",
    "e_remainderf.c",
    "e_rem_pio2.c",
    "e_rem_pio2f.c",
    "e_sinh.c",
    "e_sinhf.c",
    "e_sqrt.c",
    "e_sqrtf.c",
    "k_cos.c",
    "k_cosf.c",
    "k_exp.c",
    "k_expf.c",
    "k_rem_pio2.c",
    "k_sin.c",
    "k_sinf.c",
    "k_tan.c",
    "k_tanf.c",
    "s_asinh.c",
    "s_asinhf.c",
    "s_atan.c",
    "s_atanf.c",
    "s_carg.c",
    "s_cargf.c",
    "s_cbrt.c",
    "s_cbrtf.c",
    "s_ceil.c",
    "s_ceilf.c",
    "s_copysign.c",
    "s_copysignf.c",
    "s_cos.c",
    "s_cosf.c",
    "s_csqrt.c",
    "s_csqrtf.c",
    "s_erf.c",
    "s_erff.c",
    "s_exp2.c",
    "s_exp2f.c",
    "s_expm1.c",
    "s_expm1f.c",
    "s_fabs.c",
    "s_fabsf.c",
    "s_fdim.c",
    "s_floor.c",
    "s_floorf.c",
    "s_fma.c",
    "s_fmaf.c",
    "s_fmax.c",
    "s_fmaxf.c",
    "s_fmin.c",
    "s_fminf.c",
    "s_fpclassify.c",
    "s_frexp.c",
    "s_frexpf.c",
    "s_ilogb.c",
    "s_ilogbf.c",
    "s_isinf.c",
    "s_isfinite.c",
    "s_isnormal.c",
    "s_isnan.c",
    "s_llrint.c",
    "s_llrintf.c",
    "s_llround.c",
    "s_llroundf.c",
    "s_log1p.c",
    "s_log1pf.c",
    "s_logb.c",
    "s_logbf.c",
    "s_lrint.c",
    "s_lrintf.c",
    "s_lround.c",
    "s_lroundf.c",
    "s_modf.c",
    "s_modff.c",
    "s_nan.c",
    "s_nearbyint.c",
    "s_nextafter.c",
    "s_nextafterf.c",
    "s_nexttowardf.c",
    "s_remquo.c",
    "s_remquof.c",
    "s_rint.c",
    "s_rintf.c",
    "s_round.c",
    "s_roundf.c",
    "s_scalbln.c",
    "s_scalbn.c",
    "s_scalbnf.c",
    "s_signbit.c",
    "s_signgam.c",
    "s_sin.c",
    "s_sincos.c",
    "s_sinf.c",
    "s_sincosf.c",
    "s_tan.c",
    "s_tanf.c",
    "s_tanh.c",
    "s_tanhf.c",
    "s_tgammaf.c",
    "s_trunc.c",
    "s_truncf.c",
    "s_cpow.c",
    "s_cpowf.c",
    "w_cabs.c",
    "w_cabsf.c",
    "s_ccosh.c",
    "s_ccoshf.c",
    "s_cexp.c",
    "s_cexpf.c",
    "s_cimag.c",
    "s_cimagf.c",
    "s_conj.c",
    "s_conjf.c",
    "s_cproj.c",
    "s_cprojf.c",
    "s_creal.c",
    "s_crealf.c",
    "s_csinh.c",
    "s_csinhf.c",
    "s_ctanh.c",
    "s_ctanhf.c",
    "s_cacos.c",
    "s_cacosf.c",
    "s_cacosh.c",
    "s_cacoshf.c",
    "s_casin.c",
    "s_casinf.c",
    "s_casinh.c",
    "s_casinhf.c",
    "s_catan.c",
    "s_catanf.c",
    "s_catanh.c",
    "s_catanhf.c",
    "s_clog.c",
    "s_clogf.c",
)

OPENLIBM_BSDSRC_FILES: tuple[str, ...] = (
    "b_exp.c",
    "b_log.c",
    "b_tgamma.c",
)

CLANG_FLAGS: tuple[str, ...] = (
    PARRU_RELEASE_FLAG,
    "--target=wasm64-unknown-unknown",
    "-std=c11",
    "-nostdinc",
    "-mno-simd128",
    "-mno-relaxed-simd",
    "-mbulk-memory",
    "-ffreestanding",
    "-fno-builtin",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
)

OPENLIBM_CLANG_FLAGS: tuple[str, ...] = (
    "--target=wasm64-unknown-unknown",
    "-std=c99",
    "-nostdinc",
    "-mno-simd128",
    "-mno-relaxed-simd",
    "-ffreestanding",
    "-fno-builtin",
    "-O2",
    "-DOPENLIBM_USE_HOST_FENV_H=1",
    "-D__BSD_VISIBLE=1",
    "-D__XSI_VISIBLE=1",
    "-D__wasm__=1",
    "-D__wasm64__=1",
    "-Wno-sign-compare",
    "-Wno-unused-parameter",
    "-Wno-dangling-else",
    "-Wno-parentheses",
    "-Wno-missing-braces",
    "-Wno-shift-op-parentheses",
    "-Wno-bitwise-op-parentheses",
    "-Wno-unused-variable",
    "-Wno-unused-but-set-variable",
    "-Wno-incompatible-pointer-types-discards-qualifiers",
    "-Wno-implicit-fallthrough",
    "-Wno-unsequenced",
    "-Wno-strict-prototypes",
    "-Wno-deprecated-non-prototype",
)

FORBIDDEN_WAT_OPCODES_RE = re.compile(
    r"\b(?:v128\.|i8x16\.|i16x8\.|i32x4\.|i64x2\.|f32x4\.|f64x2\.|struct\.|array\.|extern\.convert_any)\b"
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(cmd: list[str]) -> str:
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
        )
    return res.stdout


def _find_tool(name: str, fallback: Path | None = None) -> str:
    found = shutil.which(name)
    if found is not None:
        return found
    if fallback is not None and fallback.is_file():
        return str(fallback)
    raise RuntimeError(f"required tool not found: {name}")


def _ensure_openlibm() -> tuple[Path, str]:
    OPENLIBM_ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
    if not OPENLIBM_ARCHIVE.is_file():
        req = urllib.request.Request(OPENLIBM_URL, headers={"User-Agent": "parru-builder"})
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
            OPENLIBM_ARCHIVE.write_bytes(resp.read())
    digest = _sha256_file(OPENLIBM_ARCHIVE)
    if digest != OPENLIBM_PINNED_SHA256:
        raise RuntimeError(
            f"OpenLibm SHA-256 mismatch: expected {OPENLIBM_PINNED_SHA256}, got {digest}"
        )
    src_root = OPENLIBM_EXTRACT / f"openlibm-{OPENLIBM_VERSION}"
    if not (src_root / "src" / "e_pow.c").is_file():
        OPENLIBM_EXTRACT.mkdir(parents=True, exist_ok=True)
        with tarfile.open(OPENLIBM_ARCHIVE, "r:gz") as tf:
            tf.extractall(OPENLIBM_EXTRACT, filter="data")
    return src_root, digest


def build_sysroot(out_dir: Path, *, clang: str, ar: str, wasm_tools: str) -> dict[str, object]:
    sources = sorted(SYSROOT_SRC.glob("*.c"))
    asm_sources = sorted(SYSROOT_SRC.glob("*.s"))
    headers = sorted(p for p in SYSROOT_INCLUDE.rglob("*.h") if p.is_file())
    if not sources or not headers:
        raise RuntimeError("missing sysroot sources or headers under guest/sysroot-w64/")

    openlibm_root, openlibm_sha256 = _ensure_openlibm()

    obj_dir = out_dir / "obj"
    openlibm_obj_dir = out_dir / "obj_openlibm"
    lib_dir = out_dir / "lib"
    obj_dir.mkdir(parents=True, exist_ok=True)
    openlibm_obj_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)

    clang_version = _run([clang, "--version"]).splitlines()[0].strip()
    compiled_objects: list[Path] = []
    asm_objects: list[Path] = []
    object_entries: list[dict[str, object]] = []
    for src in sources:
        obj = obj_dir / f"{src.stem}.o"
        cmd = [
            clang,
            *CLANG_FLAGS,
            "-isystem",
            str(SYSROOT_INCLUDE),
            "-c",
            str(src),
            "-o",
            str(obj),
        ]
        _run(cmd)
        wat = _run([wasm_tools, "print", str(obj)])
        bad = FORBIDDEN_WAT_OPCODES_RE.findall(wat)
        if bad:
            sample = ", ".join(sorted(set(bad))[:8])
            raise RuntimeError(f"forbidden SIMD/GC opcodes in {obj.name}: {sample}")
        if src.name == "mem_str.c" and ("memory.copy" not in wat or "memory.fill" not in wat):
            raise RuntimeError(
                f"{obj.name} did not lower bulk memory operations "
                "(expected memory.copy and memory.fill)"
            )
        compiled_objects.append(obj)
        object_entries.append(
            {
                "name": obj.name,
                "source": str(src.relative_to(REPO_ROOT)),
                "size_bytes": obj.stat().st_size,
                "sha256": _sha256_file(obj),
                "forbidden_opcodes": 0,
            }
        )

    for src in asm_sources:
        obj = obj_dir / f"{src.stem}.o"
        cmd = [
            clang,
            "--target=wasm64-unknown-unknown",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-c",
            str(src),
            "-o",
            str(obj),
        ]
        _run(cmd)
        wat = _run([wasm_tools, "print", str(obj)])
        bad = FORBIDDEN_WAT_OPCODES_RE.findall(wat)
        if bad:
            sample = ", ".join(sorted(set(bad))[:8])
            raise RuntimeError(f"forbidden SIMD/GC opcodes in {obj.name}: {sample}")
        asm_objects.append(obj)
        object_entries.append(
            {
                "name": obj.name,
                "source": str(src.relative_to(REPO_ROOT)),
                "size_bytes": obj.stat().st_size,
                "sha256": _sha256_file(obj),
                "forbidden_opcodes": 0,
            }
        )

    openlibm_objects: list[Path] = []
    openlibm_src_dir = openlibm_root / "src"
    openlibm_bsd_dir = openlibm_root / "bsdsrc"
    openlibm_inc_dir = openlibm_root / "include"

    for subdir, file_list in (
        (openlibm_src_dir, OPENLIBM_SRC_FILES),
        (openlibm_bsd_dir, OPENLIBM_BSDSRC_FILES),
    ):
        for rel in file_list:
            src = subdir / rel
            if not src.is_file():
                raise RuntimeError(f"missing OpenLibm source: {src}")
            obj = openlibm_obj_dir / f"{src.stem}.o"
            cmd = [
                clang,
                *OPENLIBM_CLANG_FLAGS,
                "-isystem",
                str(SYSROOT_INCLUDE),
                "-I",
                str(openlibm_inc_dir),
                "-I",
                str(openlibm_src_dir),
                "-I",
                str(openlibm_bsd_dir),
                "-c",
                str(src),
                "-o",
                str(obj),
            ]
            _run(cmd)
            wat = _run([wasm_tools, "print", str(obj)])
            bad = FORBIDDEN_WAT_OPCODES_RE.findall(wat)
            if bad:
                sample = ", ".join(sorted(set(bad))[:8])
                raise RuntimeError(f"forbidden SIMD/GC opcodes in OpenLibm {obj.name}: {sample}")
            openlibm_objects.append(obj)

    # The continuation tests need the PIC runtime with RTTI. Keep the C-only
    # runtime in libparru_c.a for guests that never link C++ or the pass.
    cpp_flags = [flag for flag in CLANG_FLAGS if flag != "-std=c11"]
    cpp_flags += ["-std=c++17", "-fno-exceptions"]
    extras = (
        ("cxx_freestanding_rt.cpp", "cxx_freestanding_rt.o", [*cpp_flags, "-fno-rtti"]),
        ("parru_l4_rtti.cpp", "parru_l4_rtti_pic.o", [*cpp_flags, "-fPIC", "-frtti"]),
        ("parru_l4_cont_eh.c", "parru_l4_cont_eh_pic.o", [*CLANG_FLAGS, "-fPIC"]),
    )
    for source, name, flags in extras:
        src = SYSROOT_SRC / source
        obj = obj_dir / name
        _run([clang, *flags, "-isystem", str(SYSROOT_INCLUDE), "-c", str(src), "-o", str(obj)])
        bad = FORBIDDEN_WAT_OPCODES_RE.findall(_run([wasm_tools, "print", str(obj)]))
        if bad:
            raise RuntimeError(f"forbidden opcodes in {name}: {sorted(set(bad))[:8]}")
        object_entries.append(
            {
                "name": name,
                "source": str(src.relative_to(REPO_ROOT)),
                "flags": flags,
                "size_bytes": obj.stat().st_size,
                "sha256": _sha256_file(obj),
                "forbidden_opcodes": 0,
            }
        )

    def archive(name: str, objects: list[Path]) -> dict[str, object]:
        path = lib_dir / name
        # Do not retain obsolete members from a previous build.
        temp = path.with_suffix(".a.tmp")
        temp.unlink(missing_ok=True)
        _run([ar, "rcs", str(temp), *map(str, objects)])
        temp.replace(path)
        return {
            "path": str(path.relative_to(REPO_ROOT) if path.is_relative_to(REPO_ROOT) else path),
            "size_bytes": path.stat().st_size,
            "sha256": _sha256_file(path),
        }

    all_objects = asm_objects + compiled_objects + openlibm_objects
    manifest: dict[str, object] = {
        "schema": "parru.wasm64-sysroot.v1",
        "target": "wasm64-unknown-unknown",
        "abi": "LP64-freestanding-zero-wasi-libc",
        "clang_version": clang_version,
        "flags": [*CLANG_FLAGS, "-isystem", "guest/sysroot-w64/include"],
        "libm_provider": {
            "name": "openlibm",
            "version": OPENLIBM_VERSION,
            "url": OPENLIBM_URL,
            "sha256": openlibm_sha256,
            "object_count": len(openlibm_objects),
            "forbidden_opcodes_total": 0,
        },
        "archive": archive("libparru_c.a", all_objects),
        "cxx_archive": archive("libparru_cxx.a", [obj_dir / "cxx_freestanding_rt.o"]),
        "eh_archive": archive(
            "libparru_l4_eh.a",
            [
                obj_dir / "parru_l4_sp_w64.o",
                obj_dir / "parru_l4_rtti_pic.o",
                obj_dir / "parru_l4_cont_eh_pic.o",
            ],
        ),
        "headers": [str(p.relative_to(REPO_ROOT)) for p in headers],
        "objects": object_entries,
        "total_objects": len(all_objects) + len(extras),
        "forbidden_opcodes_total": 0,
    }
    manifest_path = out_dir / "sysroot-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def _find_clang() -> str:
    from clang_toolchain import find_clang

    return find_clang()


def main() -> int:
    from clang_toolchain import find_llvm_tool

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--clang", default=None)
    parser.add_argument("--ar", default=None)
    parser.add_argument("--wasm-tools", default=None)
    args = parser.parse_args()

    clang = str(args.clang) if args.clang else _find_clang()
    ar = str(args.ar) if args.ar else find_llvm_tool("llvm-ar")
    wasm_tools = str(args.wasm_tools) if args.wasm_tools else _find_tool("wasm-tools")
    manifest = build_sysroot(args.out_dir, clang=clang, ar=ar, wasm_tools=wasm_tools)
    headers_list = manifest["headers"]
    headers_count = len(headers_list) if isinstance(headers_list, list) else 0
    print(
        json.dumps(
            {
                "archive": manifest["archive"],
                "cxx_archive": manifest["cxx_archive"],
                "eh_archive": manifest["eh_archive"],
                "libm_provider": manifest["libm_provider"],
                "headers_count": headers_count,
                "total_objects": manifest["total_objects"],
                "forbidden_opcodes_total": manifest["forbidden_opcodes_total"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
