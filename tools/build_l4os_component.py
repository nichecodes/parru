#!/usr/bin/env python3
"""Build and verify Parru's diagnostic wasm64 `l4-os-component.wasm`.

Compiles `crates/parru-l4os-component` (pure Rust 1.102+, `#![no_std]` + `alloc`,
reusing `parru-l4os`'s Clements slab, zero-`unsafe` `ExchangeSlab`, and Pareto MCS
policies) with `targets/wasm64-wasip3.json`, wraps it into a Component Model binary
exporting `parru:l4/diagnostic-os@0.3.0` and importing only non-POSIX WASI 0.3.3 clocks/random,
appends the exact `parru.provenance.v1` custom section, and verifies it fail-closed
with `tools/verify_component.py`.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cpython_cm64_shell import SIMD128_COMP_FEATURES as SIMD128_COMP_FEATURES
from cpython_cm64_shell import STRICT_COMP_FEATURES as STRICT_COMP_FEATURES

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_SPEC = REPO_ROOT / "targets" / "wasm64-wasip3.json"
MANIFEST_PATH = REPO_ROOT / "crates" / "parru-l4os-component" / "Cargo.toml"
DEFAULT_TARGET_DIR = REPO_ROOT / "target" / "wasm64-l4os"
DEFAULT_OUTPUT = DEFAULT_TARGET_DIR / "l4-os-component.wasm"
RUST_TOOLCHAIN = "nightly-2026-12-18"
RUST_TARGET_FEATURES = (
    "-simd128,-relaxed-simd,+tail-call,+multivalue,+bulk-memory,+mutable-globals,"
    "+reference-types,+sign-ext,+nontrapping-fptoint,+extended-const,+wide-arithmetic"
)
STRICT_CORE_FEATURES = (
    "-gc,-gc-types,-function-references,-exceptions,-simd,-relaxed-simd,"
    "memory64,tail-call,multi-value,bulk-memory,reference-types,"
    "sign-extension,saturating-float-to-int,extended-const,mutable-global,wide-arithmetic"
)
PROVENANCE_SECTION_NAME = "parru.provenance.v1"
L4_OS_WORLD = "parru:l4/diagnostic-kernel@0.3.0"


def _run(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, env=env, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
        )
    return res.stdout


def _encode_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError("ULEB128 value must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            return bytes(out)


def _encode_custom_section(name: str, payload: bytes) -> bytes:
    name_bytes = name.encode("utf-8")
    body = _encode_uleb128(len(name_bytes)) + name_bytes + payload
    return b"\x00" + _encode_uleb128(len(body)) + body


def _fix_lld_coop_imports(wat: str) -> str:
    fixed = re.sub(
        r'\(import "env" "(__wasm_set_(?:stack_pointer|tls_base))" '
        r"\(func (\$[^\s\)]+) \(;\d+;\) \(type \d+\) \(param i32\)\)\)",
        r'(import "env" "\1" (func \2 (param i64)))',
        wat,
    )
    fixed = re.sub(
        r'\(import "env" "(__wasm_get_(?:stack_pointer|tls_base))" '
        r"\(func (\$[^\s\)]+) \(;\d+;\) \(type \d+\) \(result i32\)\)\)",
        r'(import "env" "\1" (func \2 (result i64)))',
        fixed,
    )
    fixed = re.sub(
        r'\(import "env" "(__wasm_set_(?:stack_pointer|tls_base))" '
        r"\(func \(;\d+;\) \(type \d+\) \(param i32\)\)\)",
        r'(import "env" "\1" (func (param i64)))',
        fixed,
    )
    return re.sub(
        r'\(import "env" "(__wasm_get_(?:stack_pointer|tls_base))" '
        r"\(func \(;\d+;\) \(type \d+\) \(result i32\)\)\)",
        r'(import "env" "\1" (func (result i64)))',
        fixed,
    )


def _source_commit_hex() -> str:
    env_commit = os.environ.get("PARRU_SOURCE_COMMIT", "").strip()
    if re.fullmatch(r"[0-9a-f]{40}", env_commit):
        return env_commit
    for repo in (REPO_ROOT,):
        if not repo.is_dir():
            continue
        try:
            out = _run(["git", "-C", str(repo), "rev-parse", "HEAD"]).strip()
            if re.fullmatch(r"[0-9a-f]{40}", out):
                return out
        except RuntimeError:
            pass
    return "0" * 40


def _wasm_tools_semver(wasm_tools: str) -> str:
    out = _run([wasm_tools, "--version"]).strip()
    match = re.search(r"wasm-tools\s+(\d+\.\d+\.\d+)", out)
    if match is None:
        raise RuntimeError(f"unrecognized wasm-tools version output: {out!r}")
    semver = match.group(1)
    if not isinstance(semver, str):
        raise RuntimeError(f"unexpected wasm-tools semver type: {semver!r}")
    return semver


def _wrap_component_wat(core_module_wat: str) -> str:
    indented = "\n".join(f"    {line}" for line in core_module_wat.splitlines())
    return (
        "(component\n"
        '  (import "wasi:clocks/monotonic-clock@0.3.3" (instance $w_clock\n'
        '    (export "now" (func (result u64)))\n'
        "  ))\n"
        '  (alias export $w_clock "now" (func $clock_now_fn))\n'
        "  (core func $clock_now (canon lower (func $clock_now_fn)))\n"
        "\n"
        '  (import "wasi:random/random@0.3.3" (instance $w_rand\n'
        '    (export "get-random-u64" (func (result u64)))\n'
        "  ))\n"
        '  (alias export $w_rand "get-random-u64" (func $rand_u64_fn))\n'
        "  (core func $rand_u64 (canon lower (func $rand_u64_fn)))\n"
        "\n"
        "  (core module $SyncSp64\n"
        "    (global $sp (mut i64) (i64.const 65536))\n"
        "    (global $tls (mut i64) (i64.const 0))\n"
        '    (func (export "__wasm_get_stack_pointer") (result i64) (global.get $sp))\n'
        '    (func (export "__wasm_set_stack_pointer") (param $v i64)'
        " (global.set $sp (local.get $v)))\n"
        '    (func (export "__wasm_get_tls_base") (result i64) (global.get $tls))\n'
        '    (func (export "__wasm_set_tls_base") (param $v i64)'
        " (global.set $tls (local.get $v)))\n"
        "  )\n"
        "  (core instance $sp (instantiate $SyncSp64))\n"
        "\n"
        "  (core module $L4OsCore\n"
        f"{indented}\n"
        "  )\n"
        "  (core instance $core (instantiate $L4OsCore\n"
        '    (with "env" (instance\n'
        '      (export "__wasm_get_stack_pointer" (func $sp "__wasm_get_stack_pointer"))\n'
        '      (export "__wasm_set_stack_pointer" (func $sp "__wasm_set_stack_pointer"))\n'
        '      (export "__wasm_get_tls_base" (func $sp "__wasm_get_tls_base"))\n'
        '      (export "__wasm_set_tls_base" (func $sp "__wasm_set_tls_base"))\n'
        '      (export "parru_host_monotonic_now_ns" (func $clock_now))\n'
        '      (export "parru_host_random_u64" (func $rand_u64))\n'
        "    ))\n"
        "  ))\n"
        "\n"
        '  (alias core export $core "memory" (core memory $mem))\n'
        '  (alias core export $core "cabi_realloc" (core func $realloc))\n'
        '  (alias core export $core "l4_current_task" (core func $c_current_task))\n'
        '  (alias core export $core "l4_begin_task" (core func $c_begin_task))\n'
        '  (alias core export $core "l4_end_task" (core func $c_end_task))\n'
        '  (alias core export $core "l4_active_task_count" (core func $c_active_task_count))\n'
        '  (alias core export $core "l4_check_interrupt" (core func $c_check_interrupt))\n'
        '  (alias core export $core "l4_set_interrupt" (core func $c_set_interrupt))\n'
        '  (alias core export $core "l4_monotonic_now_ns" (core func $c_monotonic_now_ns))\n'
        '  (alias core export $core "l4_hash_seed_xor" (core func $c_hash_seed_xor))\n'
        '  (alias core export $core "l4_self_test" (core func $c_self_test))\n'
        '  (alias core export $core "l4_seal_payload" (core func $c_seal_payload))\n'
        '  (alias core export $core "l4_inspect_arenas" (core func $c_inspect_arenas))\n'
        "\n"
        '  (type $arena_info_def (record (field "name" string)'
        ' (field "allocated-bytes" u64) (field "capacity-bytes" u64)))\n'
        '  (instance $os_types (export "arena-info" (type $arena_info_def)))\n'
        '  (alias export $os_types "arena-info" (type $arena_info))\n'
        "  (type $seal_res (result (list u8) (error string)))\n"
        "  (type $arena_list (list $arena_info))\n"
        "\n"
        "  (func $f_current_task (result u64) (canon lift (core func $c_current_task)))\n"
        "  (func $f_begin_task (result u64) (canon lift (core func $c_begin_task)))\n"
        '  (func $f_end_task (param "task" u64) (canon lift (core func $c_end_task)))\n'
        "  (func $f_active_task_count (result u32) (canon lift (core func $c_active_task_count)))\n"
        "  (func $f_check_interrupt (result bool) (canon lift (core func $c_check_interrupt)))\n"
        '  (func $f_set_interrupt (param "interrupted" bool)'
        " (canon lift (core func $c_set_interrupt)))\n"
        "  (func $f_monotonic_now_ns (result u64) (canon lift (core func $c_monotonic_now_ns)))\n"
        "  (func $f_hash_seed_xor (result u64) (canon lift (core func $c_hash_seed_xor)))\n"
        '  (func $f_self_test (param "payload-len" u32) (result u64)'
        " (canon lift (core func $c_self_test)))\n"
        '  (func $f_seal_payload (param "label" string) (param "payload" (list u8))'
        " (result $seal_res)"
        " (canon lift (core func $c_seal_payload) (memory $mem) (realloc $realloc)))\n"
        "  (func $f_inspect_arenas (result $arena_list)"
        " (canon lift (core func $c_inspect_arenas) (memory $mem) (realloc $realloc)))\n"
        "\n"
        "  (instance $os_iface\n"
        '    (export "arena-info" (type $arena_info))\n'
        '    (export "current-task" (func $f_current_task))\n'
        '    (export "begin-task" (func $f_begin_task))\n'
        '    (export "end-task" (func $f_end_task))\n'
        '    (export "active-task-count" (func $f_active_task_count))\n'
        '    (export "check-interrupt" (func $f_check_interrupt))\n'
        '    (export "set-interrupt" (func $f_set_interrupt))\n'
        '    (export "monotonic-now-ns" (func $f_monotonic_now_ns))\n'
        '    (export "hash-seed-xor" (func $f_hash_seed_xor))\n'
        '    (export "self-test" (func $f_self_test))\n'
        '    (export "seal-payload" (func $f_seal_payload))\n'
        '    (export "inspect-arenas" (func $f_inspect_arenas))\n'
        "  )\n"
        '  (export "parru:l4/diagnostic-os@0.3.0" (instance $os_iface))\n'
        ")\n"
    )


def build_l4os_component(
    output_path: Path,
    *,
    wasm_tools: str,
    target_dir: Path,
    skip_cargo: bool = False,
) -> dict[str, object]:
    wt_version = _wasm_tools_semver(wasm_tools)
    if not skip_cargo:
        env = dict(os.environ)
        env["RUSTFLAGS"] = f"-C target-feature={RUST_TARGET_FEATURES}"
        _run(
            [
                "cargo",
                f"+{RUST_TOOLCHAIN}",
                "rustc",
                "--manifest-path",
                str(MANIFEST_PATH),
                "--locked",
                "--release",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--target",
                str(TARGET_SPEC),
                "--target-dir",
                str(target_dir),
                "--",
                "-C",
                "link-arg=--import-undefined",
                "-C",
                "link-arg=-z",
                "-C",
                "link-arg=stack-size=65536",
                "-C",
                "link-arg=--initial-memory=2097152",
            ],
            cwd=REPO_ROOT,
            env=env,
        )

    raw_core = target_dir / "wasm64-wasip3" / "release" / "parru_l4os_component.wasm"
    if not raw_core.is_file():
        raise RuntimeError(f"missing compiled core wasm64 module: {raw_core}")

    raw_wat = _run([wasm_tools, "print", str(raw_core)])
    fixed_wat = _fix_lld_coop_imports(raw_wat)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="parru-l4os-comp-") as tmpdir:
        tmp = Path(tmpdir)
        core_wat_path = tmp / "core.wat"
        core_wasm_path = tmp / "core.wasm"
        comp_wat_path = tmp / "component.wat"
        comp_wasm_path = tmp / "component.wasm"

        core_wat_path.write_text(fixed_wat, encoding="utf-8")
        _run([wasm_tools, "parse", str(core_wat_path), "-o", str(core_wasm_path)])
        _run(
            [
                wasm_tools,
                "validate",
                f"--features={STRICT_CORE_FEATURES}",
                str(core_wasm_path),
            ]
        )

        # Strip outer `(module ...)` wrapper to inline inside `(core module $L4OsCore ...)`.
        printed_core = _run([wasm_tools, "print", str(core_wasm_path)]).strip()
        if not (printed_core.startswith("(module") and printed_core.endswith(")")):
            raise RuntimeError("unexpected wasm-tools print output for core module")
        inner_core = printed_core[len("(module") : -1].strip()
        inner_core = re.sub(r"^\$[A-Za-z0-9_.\-]+\s*", "", inner_core, count=1)
        inner_core = re.sub(r"^\(;.*?;\)\s*", "", inner_core, count=1)

        comp_wat_path.write_text(_wrap_component_wat(inner_core), encoding="utf-8")
        _run([wasm_tools, "parse", str(comp_wat_path), "-o", str(comp_wasm_path)])
        _run(
            [
                wasm_tools,
                "validate",
                f"--features={STRICT_COMP_FEATURES}",
                str(comp_wasm_path),
            ]
        )

        provenance = {
            "schema": "parru.component-provenance.v1",
            "world": L4_OS_WORLD,
            "target": "wasm64-parru",
            "memory_abi": "memory64",
            "wasi_policy": "wasi-0.3.3-non-posix",
            "source_commit": _source_commit_hex(),
            "verification": {"wasm_tools_version": wt_version},
        }
        provenance_bytes = json.dumps(provenance, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        final_bytes = comp_wasm_path.read_bytes() + _encode_custom_section(
            PROVENANCE_SECTION_NAME, provenance_bytes
        )
        output_path.unlink(missing_ok=True)
        output_path.write_bytes(final_bytes)

    verify_out = _run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "component",
            str(output_path),
            "--world",
            "diagnostic-kernel",
            "--wasm-tools",
            wasm_tools,
            "--json",
        ]
    )
    parsed = json.loads(verify_out)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"expected JSON object from verifier, got {type(parsed).__name__}")
    return {str(k): v for k, v in parsed.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target-dir", type=Path, default=DEFAULT_TARGET_DIR)
    parser.add_argument(
        "--wasm-tools",
        default=os.environ.get("WASM_TOOLS") or "wasm-tools",
    )
    parser.add_argument("--skip-cargo", action="store_true")
    args = parser.parse_args()
    report = build_l4os_component(
        args.output,
        wasm_tools=args.wasm_tools,
        target_dir=args.target_dir,
        skip_cargo=args.skip_cargo,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
