#!/usr/bin/env python3
"""Build Phase I Step I1 freestanding OpenSSL 4.1.0 wasm64 static libs & bundle.

Uses real upstream OpenSSL 4.1.0 C sources (`target/phase-i/src/openssl-4.1.0`),
configured with `linux-generic64 no-asm no-threads no-sock no-dso no-shared
no-engine no-ui-console no-apps no-tests no-docs no-legacy no-posix-io no-async
no-quic no-ktls`, patched with Parru's 4 WASI-compatible freestanding hooks,
and compiled strictly with `clang-24` (>= 24.0.0git) `--target=wasm64-unknown-unknown -nostdinc
-isystem guest/sysroot-w64/include -mno-simd128 -mno-relaxed-simd -D__wasi__=1`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from build_wasm64_bundles import (
    ExportSpec,
    _find_tool,
    _run,
    _sha256_file,
    _source_commit_hex,
    _wasm_tools_semver,
    _wrap_bundle_component,
    _write_manifest,
)

OPENSSL_EXPORTS = (
    ExportSpec("parru_openssl_version_num", "version-num", (), "s64"),
    ExportSpec("parru_openssl_selftest", "selftest", (("repeats", "s32"),), "s64"),
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSROOT_INCLUDE = REPO_ROOT / "guest" / "sysroot-w64" / "include"
SYSROOT_LIB = REPO_ROOT / "target" / "wasm64-sysroot" / "lib" / "libparru_c.a"
OPENSSL_SRC = REPO_ROOT / "target" / "phase-i" / "src" / "openssl-4.1.0"
CODECS_LIB = REPO_ROOT / "target" / "wasm64-codecs" / "lib"
CODECS_INC = REPO_ROOT / "target" / "wasm64-codecs" / "include"
BUNDLE_DIR = REPO_ROOT / "target" / "wasm64-bundles" / "openssl410"
ENTRY_SRC = REPO_ROOT / "guest" / "bundles" / "openssl410" / "parru_openssl_entry.c"
REPORT_OUT = REPO_ROOT / "target" / "phase-i" / "openssl_build_report.json"

CONFIGURE_ARGS: tuple[str, ...] = (
    "linux-generic64",
    "no-asm",
    "no-threads",
    "no-sock",
    "no-dso",
    "no-shared",
    "no-ui-console",
    "no-tests",
    "no-docs",
    "no-legacy",
    "no-posix-io",
    "no-async",
    "no-quic",
    "no-ktls",
    "no-module",
    "no-uplink",
    "no-secure-memory",
    "no-stdio",
    "no-filenames",
    "no-autoload-config",
)


def _apply_freestanding_patches(src: Path) -> list[str]:
    applied: list[str] = []

    # 1. crypto/thread/arch/thread_posix.c — no pthread_exit on freestanding WASI
    p1 = src / "crypto" / "thread" / "arch" / "thread_posix.c"
    t1 = p1.read_text()
    if "PARRU_PATCH_0001_EXIT" not in t1:
        target = (
            "int ossl_crypto_thread_native_exit(void)\n{\n    pthread_exit(NULL);\n    return 1;\n}"
        )
        if target in t1:
            t1 = t1.replace(
                target,
                "/* PARRU_PATCH_0001_EXIT */\n#if !defined(__wasi__)\n" + target + "\n#endif",
                1,
            )
            p1.write_text(t1)
            applied.append("0001-thread_posix-no-pthread-exit")

    # 2. crypto/threads_pthread.c — processless fork id
    p2 = src / "crypto" / "threads_pthread.c"
    t2 = p2.read_text()
    if "PARRU_PATCH_0002_FORK" not in t2:
        target = "int openssl_get_fork_id(void)\n{\n    return getpid();\n}"
        if target in t2:
            t2 = t2.replace(
                target,
                "/* PARRU_PATCH_0002_FORK */\nint openssl_get_fork_id(void)\n{\n"
                "#if defined(__wasi__)\n    return 0;\n#else\n    return getpid();\n#endif\n}",
                1,
            )
            p2.write_text(t2)
            applied.append("0002-threads_pthread-processless-fork-id")

    # 3. providers/implementations/rands/seeding/rand_unix.c — no getpid() nonce
    p3 = src / "providers" / "implementations" / "rands" / "seeding" / "rand_unix.c"
    t3 = p3.read_text()
    if "PARRU_PATCH_0002_RAND" not in t3:
        target = "    data.pid = getpid();"
        if target in t3:
            t3 = t3.replace(
                target,
                "    /* PARRU_PATCH_0002_RAND */\n#if !defined(__wasi__)\n"
                "    data.pid = getpid();\n#endif",
                1,
            )
            p3.write_text(t3)
            applied.append("0002-rand_unix-no-getpid")

    # 4. ssl/rio/rio_notifier.c — socketpair unavailable on WASI
    p4 = src / "ssl" / "rio" / "rio_notifier.c"
    t4 = p4.read_text()
    if "PARRU_PATCH_0003_RIO" not in t4:
        t4 = t4.replace(
            "#if !defined(OPENSSL_SYS_WINDOWS)"
            " || RIO_NOTIFIER_METHOD == RIO_NOTIFIER_METHOD_SOCKETPAIR",
            "/* PARRU_PATCH_0003_RIO */\n"
            "#if !defined(__wasi__) && (!defined(OPENSSL_SYS_WINDOWS)"
            " || RIO_NOTIFIER_METHOD == RIO_NOTIFIER_METHOD_SOCKETPAIR)",
            1,
        )
        t4 = t4.replace(
            "#if RIO_NOTIFIER_METHOD == RIO_NOTIFIER_METHOD_SOCKET",
            "#if defined(__wasi__)\n\nint ossl_rio_notifier_init(RIO_NOTIFIER *nfy)\n{\n"
            "    nfy->rfd = nfy->wfd = -1;\n"
            "    ERR_raise_data(ERR_LIB_SSL, ERR_R_UNSUPPORTED,\n"
            '        "RIO notifiers require socketpair on WASI");\n'
            "    return 0;\n}\n\n#elif RIO_NOTIFIER_METHOD == RIO_NOTIFIER_METHOD_SOCKET",
            1,
        )
        p4.write_text(t4)
        applied.append("0003-rio_notifier-no-socketpair")

    return applied


def _parse_makefile_sources(
    makefile_text: str,
) -> tuple[list[str], list[str], dict[str, list[str]]]:
    """Extract libcrypto/libssl object -> source mappings and per-source defines."""
    crypto_objs: list[str] = []
    ssl_objs: list[str] = []
    per_src_flags: dict[str, list[str]] = {}
    lines = makefile_text.splitlines()

    def collect_target(lib_name: str, target_list: list[str]) -> None:
        prefix = f"{lib_name}:"
        for idx, line in enumerate(lines):
            if line.startswith(prefix):
                chunk = [line[len(prefix) :]]
                cur = idx
                while cur < len(lines) and lines[cur].rstrip().endswith("\\"):
                    cur += 1
                    if cur < len(lines):
                        chunk.append(lines[cur])
                for tok in " ".join(chunk).replace("\\", " ").split():
                    if tok.endswith(".o") and tok not in target_list:
                        target_list.append(tok)
                break

    collect_target("libcrypto.a", crypto_objs)
    collect_target("libssl.a", ssl_objs)

    # Also capture exact compilation rules: obj.o: src.c\n\t$(CC) ... -c -o obj.o src.c
    obj_to_src: dict[str, str] = {}
    rule_re = re.compile(
        r"^([^\s:#]+\.o):\s+([^\s]+\.c)\b(?:[^\n]*)\n\t\$\(CC\)\s+([^\n]+)",
        re.MULTILINE,
    )
    for m in rule_re.finditer(makefile_text):
        obj, src_rel, cmd = m.group(1), m.group(2), m.group(3)
        obj_to_src[obj] = src_rel
        defs = [
            tok
            for tok in cmd.split()
            if (tok.startswith("-D") and tok != "-DOPENSSL_PIC") or tok.startswith("-I")
        ]
        per_src_flags[obj] = defs

    return (
        [f"{o}|{obj_to_src.get(o, '')}" for o in crypto_objs],
        [f"{o}|{obj_to_src.get(o, '')}" for o in ssl_objs],
        per_src_flags,
    )


def _archive(ar: str, out_lib: Path, objs: list[Path]) -> None:
    out_lib.parent.mkdir(parents=True, exist_ok=True)
    if out_lib.exists():
        out_lib.unlink()
    # Chunk archive appends to stay well below ARG_MAX
    chunk = 120
    for i in range(0, len(objs), chunk):
        _run([ar, "rcs", str(out_lib), *[str(o) for o in objs[i : i + chunk]]])


def _verify_bundle(bundle_dir: Path) -> dict[str, object]:
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "bundle",
            str(bundle_dir / "manifest.json"),
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"strict bundle verification failed for {bundle_dir.name}:\n"
            f"{proc.stderr}\n{proc.stdout}"
        )
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError(
            f"expected JSON object from bundle verifier for {bundle_dir.name}, "
            f"got {type(parsed).__name__}"
        )
    return {str(k): v for k, v in parsed.items()}


def main() -> int:
    if not OPENSSL_SRC.is_dir():
        raise FileNotFoundError(f"missing OpenSSL source: {OPENSSL_SRC}")
    if not SYSROOT_LIB.is_file():
        raise FileNotFoundError(f"missing sysroot archive: {SYSROOT_LIB}")

    from clang_toolchain import find_clang, find_llvm_tool

    clang = find_clang()
    ar = find_llvm_tool("llvm-ar")
    lld = find_llvm_tool("wasm-ld")
    wasm_tools = _find_tool("wasm-tools")

    applied = _apply_freestanding_patches(OPENSSL_SRC)
    print(f"openssl patches applied: {applied}")

    build_root = REPO_ROOT / "target" / "phase-i" / "build-openssl"
    (build_root / "apps" / "include").mkdir(parents=True, exist_ok=True)
    (build_root / "include" / "openssl").mkdir(parents=True, exist_ok=True)

    # 1. Configure out-of-tree if Makefile absent
    makefile = build_root / "Makefile"
    if not makefile.is_file():
        _run(["perl", str(OPENSSL_SRC / "Configure"), *CONFIGURE_ARGS], cwd=build_root)

    # 2. Generate headers/configs (no C compilation via host gcc)
    _run(["make", "-j4", "build_generated"], cwd=build_root)

    makefile_text = makefile.read_text()
    gen_targets: list[str] = []
    lines = makefile_text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith("GENERATED="):
            chunk = [line[len("GENERATED=") :]]
            cur = idx
            while cur < len(lines) and lines[cur].rstrip().endswith("\\"):
                cur += 1
                if cur < len(lines):
                    chunk.append(lines[cur])
            gen_targets.extend(
                tok
                for tok in " ".join(chunk).replace("\\", " ").split()
                if tok.endswith((".h", ".c")) and not tok.startswith("doc/")
            )
            break
    if gen_targets:
        _run(["make", "-j8", *gen_targets], cwd=build_root)

    # Write a tiny freestanding stub header for any missing POSIX defines
    compat_inc = build_root / "parru_openssl_compat"
    compat_inc.mkdir(parents=True, exist_ok=True)
    (compat_inc / "parru_openssl_force.h").write_text(
        "#pragma once\n"
        "#include <sys/select.h>\n"
        "#define __wasi__ 1\n"
        "#define OPENSSL_NO_POSIX_IO 1\n"
        "#define OPENSSL_NO_SOCK 1\n"
        "#define OPENSSL_NO_DSO 1\n"
        "#define OPENSSL_NO_THREADS 1\n"
        "#define OPENSSL_NO_SECURE_MEMORY 1\n"
        "#define OPENSSL_NO_ATEXIT 1\n"
        "#define OPENSSL_NO_ASYNC 1\n"
        "#define OPENSSL_RAND_SEED_GETRANDOM 1\n"
        "#define _SC_PAGESIZE 30\n"
        "#define _SC_NPROCESSORS_ONLN 84\n"
        '#define PRId8 "d"\n#define PRId16 "d"\n#define PRId32 "d"\n#define PRId64 "ld"\n'
        '#define PRIi8 "i"\n#define PRIi16 "i"\n#define PRIi32 "i"\n#define PRIi64 "li"\n'
        '#define PRIo8 "o"\n#define PRIo16 "o"\n#define PRIo32 "o"\n#define PRIo64 "lo"\n'
        '#define PRIu8 "u"\n#define PRIu16 "u"\n#define PRIu32 "u"\n#define PRIu64 "lu"\n'
        '#define PRIx8 "x"\n#define PRIx16 "x"\n#define PRIx32 "x"\n#define PRIx64 "lx"\n'
        '#define PRIX8 "X"\n#define PRIX16 "X"\n#define PRIX32 "X"\n#define PRIX64 "lX"\n'
        '#define PRIdMAX "ld"\n#define PRIuMAX "lu"\n#define PRIxMAX "lx"\n#define PRIXMAX "lX"\n'
        '#define PRIdPTR "ld"\n#define PRIuPTR "lu"\n#define PRIxPTR "lx"\n#define PRIXPTR "lX"\n'
        '#define SCNd32 "d"\n#define SCNd64 "ld"\n#define SCNu32 "u"\n#define SCNu64 "lu"\n'
        '#define SCNx32 "x"\n#define SCNx64 "lx"\n'
    )

    makefile_text = makefile.read_text()
    # Extract object lists from OpenSSL's unified Makefile
    crypto_entries, ssl_entries, per_obj_flags = _parse_makefile_sources(makefile_text)
    if not crypto_entries or not ssl_entries:
        raise RuntimeError(
            "failed to parse OpenSSL Makefile object lists "
            f"(crypto={len(crypto_entries)}, ssl={len(ssl_entries)})"
        )
    print(f"parsed OpenSSL targets: crypto={len(crypto_entries)} objs, ssl={len(ssl_entries)} objs")

    base_cflags = (
        f"-ffile-prefix-map={REPO_ROOT}=.",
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

    def compile_group(entries: list[str], out_dir: Path) -> list[Path]:
        from concurrent.futures import ThreadPoolExecutor

        out_dir.mkdir(parents=True, exist_ok=True)
        tasks: list[tuple[Path, Path, list[str]]] = []
        for idx, item in enumerate(entries):
            obj_rel, src_rel = item.split("|", 1)
            if not src_rel:
                continue
            src_path = Path(src_rel)
            if not src_path.is_absolute():
                if (build_root / src_rel).is_file():
                    src_path = (build_root / src_rel).resolve()
                elif (OPENSSL_SRC / src_rel).is_file():
                    src_path = (OPENSSL_SRC / src_rel).resolve()
                else:
                    continue
            safe_name = obj_rel.replace("/", "__").replace(".o", "")
            out_obj = out_dir / f"{idx:04d}_{safe_name}.o"
            extra = [
                f for f in per_obj_flags.get(obj_rel, []) if not f.startswith("-I.") or f == "-I."
            ]
            resolved_extra: list[str] = []
            for f in extra:
                if f.startswith("-I"):
                    inc_rel = f[2:]
                    if not os.path.isabs(inc_rel):
                        if (build_root / inc_rel).is_dir():
                            resolved_extra.append(f"-I{build_root / inc_rel}")
                        if (OPENSSL_SRC / inc_rel).is_dir():
                            resolved_extra.append(f"-I{OPENSSL_SRC / inc_rel}")
                    else:
                        resolved_extra.append(f)
                else:
                    resolved_extra.append(f)
            # Ensure per-source and generated-object directories are on include path
            resolved_extra.append(f"-I{build_root / Path(obj_rel).parent}")
            resolved_extra.append(f"-I{src_path.parent}")
            tasks.append((src_path, out_obj, resolved_extra))

        def build_one(task: tuple[Path, Path, list[str]]) -> Path:
            sp, op, ex = task
            if op.is_file() and op.stat().st_mtime >= sp.stat().st_mtime:
                return op
            cmd = [clang, *base_cflags, *ex, "-c", str(sp), "-o", str(op)]
            proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(f"compile failed for {sp}:\n{proc.stderr[:2000]}")
            return op

        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(build_one, tasks))

    crypto_objs = compile_group(crypto_entries, build_root / "obj_crypto")
    ssl_objs = compile_group(ssl_entries, build_root / "obj_ssl")
    print(f"compiled OpenSSL wasm64: crypto={len(crypto_objs)}, ssl={len(ssl_objs)}")

    libcrypto_a = CODECS_LIB / "libcrypto.a"
    libssl_a = CODECS_LIB / "libssl.a"
    _archive(ar, libcrypto_a, crypto_objs)
    _archive(ar, libssl_a, ssl_objs)

    # Copy headers (generated overlay over upstream include/openssl)
    ossl_inc_dst = CODECS_INC / "openssl"
    if ossl_inc_dst.exists():
        shutil.rmtree(ossl_inc_dst)
    shutil.copytree(OPENSSL_SRC / "include" / "openssl", ossl_inc_dst)
    gen_inc = build_root / "include" / "openssl"
    if gen_inc.is_dir():
        for h in gen_inc.glob("*.h"):
            shutil.copy2(h, ossl_inc_dst / h.name)

    # Compile bundle entry & link standalone component
    entry_obj = build_root / "parru_openssl_entry.o"
    _run([clang, *base_cflags, "-c", str(ENTRY_SRC), "-o", str(entry_obj)])

    exports = OPENSSL_EXPORTS
    core_wasm = build_root / "openssl410_core.wasm"
    _run(
        [
            lld,
            "-flavor",
            "wasm",
            "-mwasm64",
            "--no-entry",
            "--gc-sections",
            "--export-memory",
            "--stack-first",
            "-z",
            "stack-size=1048576",
            "--initial-memory=33554432",
            "--max-memory=268435456",
            *[f"--export={e.core_name}" for e in exports],
            "-o",
            str(core_wasm),
            str(entry_obj),
            str(libssl_a),
            str(libcrypto_a),
            str(SYSROOT_LIB),
        ]
    )

    source_commit = _source_commit_hex()
    clang_version = subprocess.check_output([clang, "--version"], text=True).splitlines()[0]
    lld_version = subprocess.check_output(
        [lld, "-flavor", "wasm", "--version"], text=True
    ).splitlines()[0]
    wt_version = _wasm_tools_semver(wasm_tools)
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    out_wasm = BUNDLE_DIR / "openssl410.wasm"
    _wrap_bundle_component(
        core_wasm,
        exports,
        wasm_tools=wasm_tools,
        allow_simd128=False,
        source_commit=source_commit,
        out_wasm=out_wasm,
    )
    _write_manifest(
        BUNDLE_DIR,
        name="openssl410",
        version="4.1.0",
        artifact_name="openssl410.wasm",
        exports=exports,
        min_linear_memory_bytes=32 * 1024 * 1024,
        isa_extensions=(),
        source_commit=source_commit,
        clang_version=clang_version,
        lld_version=lld_version,
        wt_version=wt_version,
        built_at_utc=built_at,
    )
    verify = _verify_bundle(BUNDLE_DIR)
    report = {
        "schema_version": 1,
        "openssl_version": "4.1.0",
        "patches_applied": applied,
        "libcrypto": {
            "path": str(libcrypto_a.relative_to(REPO_ROOT)),
            "objs": len(crypto_objs),
            "size_bytes": libcrypto_a.stat().st_size,
            "sha256": _sha256_file(libcrypto_a),
        },
        "libssl": {
            "path": str(libssl_a.relative_to(REPO_ROOT)),
            "objs": len(ssl_objs),
            "size_bytes": libssl_a.stat().st_size,
            "sha256": _sha256_file(libssl_a),
        },
        "bundle": {
            "path": str(out_wasm.relative_to(REPO_ROOT)),
            "size_bytes": out_wasm.stat().st_size,
            "sha256": _sha256_file(out_wasm),
            "verify": verify,
        },
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"OK openssl410.wasm {out_wasm.stat().st_size}B sha256={report['bundle']['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
