#!/usr/bin/env python3
"""Build and compose Parru's diagnostic two-compartment Wasm64 guest via `wac plug`.

1. Ensures `target/wasm64-l4os/l4-os-component.wasm` (`parru:l4/diagnostic-kernel@0.3.0`)
   is built and verified.
2. Compiles `crates/parru-user-guest` (`#![no_std]` + `alloc`, `memory64`, zero WASI)
   and wraps it into `target/wasm64-guest/user-guest.wasm` (`parru:l4/diagnostic-user@0.3.0`),
   sole import `parru:l4/diagnostic-os@0.3.0`, sole export `parru:l4/commands@0.3.0`.
3. Verifies `user-guest.wasm` with `tools/verify_component.py component --world diagnostic-user`.
4. Composes via `wac plug --plug l4-os-component.wasm user-guest.wasm -o <tmp.wasm>`,
   appends top-level `parru.provenance.v1` (`world = parru:l4/diagnostic-guest@0.3.0`),
   writes `target/wasm64-guest/parru-guest.wasm` + `.sha256`, verifies via
   `tools/verify_component.py component --world diagnostic-guest`, and writes
   `target/phase-e/composition-report.json`.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from build_l4os_component import (
    PROVENANCE_SECTION_NAME,
    RUST_TARGET_FEATURES,
    RUST_TOOLCHAIN,
    STRICT_COMP_FEATURES,
    STRICT_CORE_FEATURES,
    TARGET_SPEC,
    _encode_custom_section,
    _fix_lld_coop_imports,
    _run,
    _source_commit_hex,
    _wasm_tools_semver,
    build_l4os_component,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
USER_MANIFEST = REPO_ROOT / "crates" / "parru-user-guest" / "Cargo.toml"
DEFAULT_L4OS_WASM = REPO_ROOT / "target" / "wasm64-l4os" / "l4-os-component.wasm"
DEFAULT_GUEST_DIR = REPO_ROOT / "target" / "wasm64-guest"
DEFAULT_REPORT = REPO_ROOT / "target" / "phase-e" / "composition-report.json"

USER_WORLD = "parru:l4/diagnostic-user@0.3.0"
KERNEL_WORLD = "parru:l4/diagnostic-guest@0.3.0"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _find_tool(name: str, fallback: Path | None = None) -> str:
    found = shutil.which(name)
    if found is not None:
        return found
    if fallback is not None and fallback.is_file():
        return str(fallback)
    raise RuntimeError(f"required tool not found: {name}")


def _wrap_user_world_wat(core_inner_wat: str) -> str:
    indented = "\n".join(f"    {line}" for line in core_inner_wat.splitlines())
    return (
        "(component\n"
        '  (type $arena_info_def (record (field "name" string)'
        ' (field "allocated-bytes" u64) (field "capacity-bytes" u64)))\n'
        "  (type $seal_res_t (result (list u8) (error string)))\n"
        '  (import "parru:l4/diagnostic-os@0.3.0" (instance $l4\n'
        '    (export "arena-info" (type $arena_info_imp (eq $arena_info_def)))\n'
        "    (type $arena_list_imp (list $arena_info_imp))\n"
        '    (export "current-task" (func (result u64)))\n'
        '    (export "begin-task" (func (result u64)))\n'
        '    (export "end-task" (func (param "task" u64)))\n'
        '    (export "active-task-count" (func (result u32)))\n'
        '    (export "check-interrupt" (func (result bool)))\n'
        '    (export "set-interrupt" (func (param "interrupted" bool)))\n'
        '    (export "monotonic-now-ns" (func (result u64)))\n'
        '    (export "hash-seed-xor" (func (result u64)))\n'
        '    (export "self-test" (func (param "payload-len" u32) (result u64)))\n'
        '    (export "seal-payload" (func (param "label" string)'
        ' (param "payload" (list u8)) (result $seal_res_t)))\n'
        '    (export "inspect-arenas" (func (result $arena_list_imp)))\n'
        "  ))\n"
        '  (alias export $l4 "arena-info" (type $arena_info_t))\n'
        "  (type $arena_list_t (list $arena_info_t))\n"
        '  (alias export $l4 "current-task" (func $f_cur))\n'
        '  (alias export $l4 "begin-task" (func $f_begin))\n'
        '  (alias export $l4 "end-task" (func $f_end))\n'
        '  (alias export $l4 "active-task-count" (func $f_cnt))\n'
        '  (alias export $l4 "check-interrupt" (func $f_chk))\n'
        '  (alias export $l4 "set-interrupt" (func $f_set))\n'
        '  (alias export $l4 "monotonic-now-ns" (func $f_now))\n'
        '  (alias export $l4 "hash-seed-xor" (func $f_rng))\n'
        '  (alias export $l4 "self-test" (func $f_st))\n'
        '  (alias export $l4 "seal-payload" (func $f_seal))\n'
        '  (alias export $l4 "inspect-arenas" (func $f_arenas))\n'
        "\n"
        "  (core func $c_cur (canon lower (func $f_cur)))\n"
        "  (core func $c_begin (canon lower (func $f_begin)))\n"
        "  (core func $c_end (canon lower (func $f_end)))\n"
        "  (core func $c_cnt (canon lower (func $f_cnt)))\n"
        "  (core func $c_chk (canon lower (func $f_chk)))\n"
        "  (core func $c_set (canon lower (func $f_set)))\n"
        "  (core func $c_now (canon lower (func $f_now)))\n"
        "  (core func $c_rng (canon lower (func $f_rng)))\n"
        "  (core func $c_st (canon lower (func $f_st)))\n"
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
        "  (core module $IndirectShim\n"
        '    (table (export "tbl") 2 funcref)\n'
        '    (func (export "l4_seal_payload")'
        " (param i64 i64 i64 i64 i64)\n"
        "      (call_indirect (param i64 i64 i64 i64 i64)\n"
        "        (local.get 0) (local.get 1) (local.get 2) (local.get 3) (local.get 4)\n"
        "        (i32.const 0)))\n"
        '    (func (export "l4_inspect_arenas") (param i64)\n'
        "      (call_indirect (param i64) (local.get 0) (i32.const 1)))\n"
        "  )\n"
        "  (core instance $shim (instantiate $IndirectShim))\n"
        "\n"
        "  (core module $UserCore\n"
        f"{indented}\n"
        "  )\n"
        "  (core instance $core (instantiate $UserCore\n"
        '    (with "env" (instance\n'
        '      (export "__wasm_get_stack_pointer" (func $sp "__wasm_get_stack_pointer"))\n'
        '      (export "__wasm_set_stack_pointer" (func $sp "__wasm_set_stack_pointer"))\n'
        '      (export "__wasm_get_tls_base" (func $sp "__wasm_get_tls_base"))\n'
        '      (export "__wasm_set_tls_base" (func $sp "__wasm_set_tls_base"))\n'
        '      (export "l4_current_task" (func $c_cur))\n'
        '      (export "l4_begin_task" (func $c_begin))\n'
        '      (export "l4_end_task" (func $c_end))\n'
        '      (export "l4_active_task_count" (func $c_cnt))\n'
        '      (export "l4_check_interrupt" (func $c_chk))\n'
        '      (export "l4_set_interrupt" (func $c_set))\n'
        '      (export "l4_monotonic_now_ns" (func $c_now))\n'
        '      (export "l4_hash_seed_xor" (func $c_rng))\n'
        '      (export "l4_self_test" (func $c_st))\n'
        '      (export "l4_seal_payload" (func $shim "l4_seal_payload"))\n'
        '      (export "l4_inspect_arenas" (func $shim "l4_inspect_arenas"))\n'
        "    ))\n"
        "  ))\n"
        "\n"
        '  (alias core export $core "memory" (core memory $mem))\n'
        '  (alias core export $core "cabi_realloc" (core func $realloc))\n'
        '  (alias core export $shim "tbl" (core table $tbl))\n'
        "  (core func $c_seal (canon lower (func $f_seal) (memory $mem) (realloc $realloc)))\n"
        "  (core func $c_arenas (canon lower (func $f_arenas) (memory $mem) (realloc $realloc)))\n"
        "\n"
        "  (core module $Fixup\n"
        '    (import "" "tbl" (table 2 funcref))\n'
        '    (import "" "f0" (func $f0 (param i64 i64 i64 i64 i64)))\n'
        '    (import "" "f1" (func $f1 (param i64)))\n'
        "    (elem (i32.const 0) func $f0 $f1)\n"
        "  )\n"
        "  (core instance (instantiate $Fixup\n"
        '    (with "" (instance\n'
        '      (export "tbl" (table $tbl))\n'
        '      (export "f0" (func $c_seal))\n'
        '      (export "f1" (func $c_arenas))\n'
        "    ))\n"
        "  ))\n"
        "\n"
        '  (alias core export $core "user_cmd_reset" (core func $c_cmd_reset))\n'
        '  (alias core export $core "user_cmd_push_u64" (core func $c_cmd_push))\n'
        '  (alias core export $core "user_eval_cell_cmd" (core func $c_eval_cmd))\n'
        '  (alias core export $core "user_eval_native" (core func $c_eval_native))\n'
        '  (alias core export $core "user_telemetry_native" (core func $c_telem_native))\n'
        '  (alias core export $core "user_last_eval_count" (core func $c_last_cnt))\n'
        '  (alias core export $core "user_last_eval_value" (core func $c_last_val))\n'
        '  (alias core export $core "user_last_l4_checksum" (core func $c_last_chk))\n'
        '  (alias core export $core "user_last_policy_code" (core func $c_last_pol))\n'
        '  (alias core export $core "user_last_eval_flags" (core func $c_last_flg))\n'
        '  (alias core export $core "user_cancel" (core func $c_cancel))\n'
        '  (alias core export $core "user_reset_state" (core func $c_reset))\n'
        '  (alias core export $core "user_telemetry_uptime_ns" (core func $c_t_up))\n'
        '  (alias core export $core "user_telemetry_cells" (core func $c_t_cells))\n'
        '  (alias core export $core "user_telemetry_last_value" (core func $c_t_val))\n'
        '  (alias core export $core "user_telemetry_memory_bytes" (core func $c_t_mem))\n'
        '  (alias core export $core "user_telemetry_active_tasks" (core func $c_t_tasks))\n'
        '  (alias core export $core "user_telemetry_interrupt_pending" (core func $c_t_intr))\n'
        "\n"
        '  (type $sess_arena_info_def (record (field "name" string)'
        ' (field "allocated-bytes" u64) (field "capacity-bytes" u64)))\n'
        "  (type $native_eval_rec_def (record\n"
        '    (field "cell-id" u64)\n'
        '    (field "execution-count" u64)\n'
        '    (field "value" s64)\n'
        '    (field "l4-checksum" u64)\n'
        '    (field "policy-code" s32)\n'
        '    (field "summary" string)\n'
        '    (field "sealed" (list u8))\n'
        "  ))\n"
        "  (instance $repl_types\n"
        '    (export "session-arena-info" (type $sess_arena_info_def))\n'
        '    (export "native-eval-response" (type $native_eval_rec_def))\n'
        "  )\n"
        '  (alias export $repl_types "session-arena-info" (type $sess_arena_info))\n'
        "  (type $sess_arena_list (list $sess_arena_info))\n"
        "  (type $native_telem_rec_def (record\n"
        '    (field "uptime-ns" u64)\n'
        '    (field "cells-executed" u64)\n'
        '    (field "last-value" s64)\n'
        '    (field "linear-memory-bytes" u64)\n'
        '    (field "arenas" $sess_arena_list)\n'
        "  ))\n"
        "  (instance $repl_telem_types\n"
        '    (export "native-telemetry" (type $native_telem_rec_def))\n'
        "  )\n"
        '  (alias export $repl_types "native-eval-response" (type $native_eval_rec))\n'
        '  (alias export $repl_telem_types "native-telemetry" (type $native_telem_rec))\n'
        "  (type $native_eval_res (result $native_eval_rec (error string)))\n"
        "\n"
        "  (func $f_cmd_reset (canon lift (core func $c_cmd_reset)))\n"
        '  (func $f_cmd_push (param "word" u64) (param "byte-len" u32)\n'
        "    (canon lift (core func $c_cmd_push)))\n"
        '  (func $f_eval_cmd (param "cell-id" u64) (result u64)\n'
        "    (canon lift (core func $c_eval_cmd)))\n"
        '  (func $f_eval_native (param "cell-id" u64) (param "code" string)'
        " (result $native_eval_res)\n"
        "    (canon lift (core func $c_eval_native) (memory $mem) (realloc $realloc)))\n"
        "  (func $f_telem_native (result $native_telem_rec)\n"
        "    (canon lift (core func $c_telem_native) (memory $mem) (realloc $realloc)))\n"
        "  (func $f_last_cnt (result u64) (canon lift (core func $c_last_cnt)))\n"
        "  (func $f_last_val (result s64) (canon lift (core func $c_last_val)))\n"
        "  (func $f_last_chk (result u64) (canon lift (core func $c_last_chk)))\n"
        "  (func $f_last_pol (result s32) (canon lift (core func $c_last_pol)))\n"
        "  (func $f_last_flg (result u32) (canon lift (core func $c_last_flg)))\n"
        '  (func $f_cancel (param "cell-id" u64) (result u32)\n'
        "    (canon lift (core func $c_cancel)))\n"
        '  (func $f_reset (param "clear-namespace" bool) (result u32)\n'
        "    (canon lift (core func $c_reset)))\n"
        "  (func $f_t_up (result u64) (canon lift (core func $c_t_up)))\n"
        "  (func $f_t_cells (result u64) (canon lift (core func $c_t_cells)))\n"
        "  (func $f_t_val (result s64) (canon lift (core func $c_t_val)))\n"
        "  (func $f_t_mem (result u64) (canon lift (core func $c_t_mem)))\n"
        "  (func $f_t_tasks (result u32) (canon lift (core func $c_t_tasks)))\n"
        "  (func $f_t_intr (result u32) (canon lift (core func $c_t_intr)))\n"
        "\n"
        "  (instance $repl\n"
        '    (export "session-arena-info" (type $sess_arena_info))\n'
        '    (export "native-eval-response" (type $native_eval_rec))\n'
        '    (export "native-telemetry" (type $native_telem_rec))\n'
        '    (export "cmd-reset" (func $f_cmd_reset))\n'
        '    (export "cmd-push-u64" (func $f_cmd_push))\n'
        '    (export "eval-cell-cmd" (func $f_eval_cmd))\n'
        '    (export "eval-native" (func $f_eval_native))\n'
        '    (export "telemetry-native" (func $f_telem_native))\n'
        '    (export "last-eval-count" (func $f_last_cnt))\n'
        '    (export "last-eval-value" (func $f_last_val))\n'
        '    (export "last-l4-checksum" (func $f_last_chk))\n'
        '    (export "last-policy-code" (func $f_last_pol))\n'
        '    (export "last-eval-flags" (func $f_last_flg))\n'
        '    (export "cancel" (func $f_cancel))\n'
        '    (export "reset-state" (func $f_reset))\n'
        '    (export "telemetry-uptime-ns" (func $f_t_up))\n'
        '    (export "telemetry-cells" (func $f_t_cells))\n'
        '    (export "telemetry-last-value" (func $f_t_val))\n'
        '    (export "telemetry-memory-bytes" (func $f_t_mem))\n'
        '    (export "telemetry-active-tasks" (func $f_t_tasks))\n'
        '    (export "telemetry-interrupt-pending" (func $f_t_intr))\n'
        "  )\n"
        '  (export "parru:l4/commands@0.3.0" (instance $repl))\n'
        ")\n"
    )


def _verify_component(path: Path, *, world: str, wasm_tools: str) -> dict[str, object]:
    out = _run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "tools" / "verify_component.py"),
            "component",
            str(path),
            "--world",
            world,
            "--wasm-tools",
            wasm_tools,
            "--json",
        ]
    )
    parsed = json.loads(out)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"expected JSON object from verifier for {path}")
    return {str(k): v for k, v in parsed.items()}


def compose_guest(
    *,
    l4os_wasm: Path,
    guest_dir: Path,
    report_path: Path,
    wasm_tools: str,
    wac: str,
    skip_cargo: bool = False,
) -> dict[str, object]:
    wt_version = _wasm_tools_semver(wasm_tools)
    source_commit = _source_commit_hex()
    guest_dir.mkdir(parents=True, exist_ok=True)

    if not skip_cargo or not l4os_wasm.is_file():
        build_l4os_component(
            l4os_wasm,
            wasm_tools=wasm_tools,
            target_dir=l4os_wasm.parent,
            skip_cargo=skip_cargo,
        )

    if not skip_cargo:
        env = dict(os.environ)
        env["RUSTFLAGS"] = f"-C target-feature={RUST_TARGET_FEATURES}"
        _run(
            [
                "cargo",
                f"+{RUST_TOOLCHAIN}",
                "rustc",
                "--manifest-path",
                str(USER_MANIFEST),
                "--release",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--target",
                str(TARGET_SPEC),
                "--target-dir",
                str(guest_dir),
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

    raw_core = guest_dir / "wasm64-wasip3" / "release" / "parru_user_guest.wasm"
    if not raw_core.is_file():
        raise RuntimeError(f"missing compiled user-guest core module: {raw_core}")

    user_wasm = guest_dir / "user-guest.wasm"
    composed_wasm = guest_dir / "parru-guest.wasm"
    sha_file = guest_dir / "parru-guest.sha256"

    with tempfile.TemporaryDirectory(prefix="parru-wac-compose-") as tmpdir:
        tmp = Path(tmpdir)
        core_wat = tmp / "user_core.wat"
        core_wasm = tmp / "user_core.wasm"
        comp_wat = tmp / "user_comp.wat"
        comp_wasm = tmp / "user_comp.wasm"
        plugged_wasm = tmp / "plugged.wasm"

        raw_wat = _run([wasm_tools, "print", str(raw_core)])
        core_wat.write_text(_fix_lld_coop_imports(raw_wat), encoding="utf-8")
        _run([wasm_tools, "parse", str(core_wat), "-o", str(core_wasm)])
        _run(
            [
                wasm_tools,
                "validate",
                f"--features={STRICT_CORE_FEATURES}",
                str(core_wasm),
            ]
        )

        printed = _run([wasm_tools, "print", str(core_wasm)]).strip()
        if not (printed.startswith("(module") and printed.endswith(")")):
            raise RuntimeError("unexpected wasm-tools print output for user-guest core module")
        inner = printed[len("(module") : -1].strip()
        inner = re.sub(r"^\$[A-Za-z0-9_.\-]+\s*", "", inner, count=1)
        inner = re.sub(r"^\(;.*?;\)\s*", "", inner, count=1)

        comp_wat.write_text(_wrap_user_world_wat(inner), encoding="utf-8")
        _run([wasm_tools, "parse", str(comp_wat), "-o", str(comp_wasm)])
        _run(
            [
                wasm_tools,
                "validate",
                f"--features={STRICT_COMP_FEATURES}",
                str(comp_wasm),
            ]
        )

        user_prov = json.dumps(
            {
                "schema": "parru.component-provenance.v1",
                "world": USER_WORLD,
                "target": "wasm64-parru",
                "memory_abi": "memory64",
                "wasi_policy": "zero-wasi",
                "source_commit": source_commit,
                "verification": {"wasm_tools_version": wt_version},
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        user_wasm.unlink(missing_ok=True)
        user_wasm.write_bytes(
            comp_wasm.read_bytes() + _encode_custom_section(PROVENANCE_SECTION_NAME, user_prov)
        )

        # Verify standalone `user-world` isolation before plugging.
        user_report = _verify_component(user_wasm, world="diagnostic-user", wasm_tools=wasm_tools)

        # Two-compartment `wac plug`: plug privileged L4-OS into unprivileged user-world.
        _run(
            [
                wac,
                "plug",
                "--plug",
                str(l4os_wasm),
                str(user_wasm),
                "-o",
                str(plugged_wasm),
            ]
        )
        _run(
            [
                wasm_tools,
                "validate",
                f"--features={STRICT_COMP_FEATURES}",
                str(plugged_wasm),
            ]
        )

        kernel_prov = json.dumps(
            {
                "schema": "parru.component-provenance.v1",
                "world": KERNEL_WORLD,
                "target": "wasm64-parru",
                "memory_abi": "memory64",
                "wasi_policy": "wasi-0.3.3-non-posix",
                "source_commit": source_commit,
                "verification": {"wasm_tools_version": wt_version},
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        composed_wasm.unlink(missing_ok=True)
        composed_wasm.write_bytes(
            plugged_wasm.read_bytes() + _encode_custom_section(PROVENANCE_SECTION_NAME, kernel_prov)
        )

    kernel_report = _verify_component(
        composed_wasm, world="diagnostic-guest", wasm_tools=wasm_tools
    )
    composed_sha = _sha256_file(composed_wasm)
    sha_file.write_text(f"{composed_sha}  {composed_wasm.name}\n", encoding="utf-8")

    wac_version = _run([wac, "--version"]).strip()
    report: dict[str, object] = {
        "schema": "parru.phase-e.composition-report.v1",
        "wac_version": wac_version,
        "wasm_tools_version": wt_version,
        "source_commit": source_commit,
        "l4os_component": {
            "path": str(l4os_wasm.relative_to(REPO_ROOT)),
            "size_bytes": l4os_wasm.stat().st_size,
            "sha256": _sha256_file(l4os_wasm),
        },
        "user_guest": {
            "path": str(user_wasm.relative_to(REPO_ROOT)),
            "size_bytes": user_wasm.stat().st_size,
            "sha256": _sha256_file(user_wasm),
            "verification": user_report,
        },
        "composed_guest": {
            "path": str(composed_wasm.relative_to(REPO_ROOT)),
            "size_bytes": composed_wasm.stat().st_size,
            "sha256": composed_sha,
            "sha256_file": str(sha_file.relative_to(REPO_ROOT)),
            "verification": kernel_report,
        },
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--l4os-wasm", type=Path, default=DEFAULT_L4OS_WASM)
    parser.add_argument("--guest-dir", type=Path, default=DEFAULT_GUEST_DIR)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--wasm-tools", default=None)
    parser.add_argument("--wac", default=None)
    parser.add_argument("--skip-cargo", action="store_true")
    args = parser.parse_args()

    wasm_tools = str(args.wasm_tools) if args.wasm_tools else _find_tool("wasm-tools")
    wac = str(args.wac) if args.wac else _find_tool("wac")
    report = compose_guest(
        l4os_wasm=args.l4os_wasm,
        guest_dir=args.guest_dir,
        report_path=args.report,
        wasm_tools=wasm_tools,
        wac=wac,
        skip_cargo=args.skip_cargo,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
