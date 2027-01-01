#!/usr/bin/env python3
"""Build current loader components from the eight pinned external Phase I cores.

The input directory has the original <name>/<artifact>.wasm layout. The two
in-tree bundles use build_libffi_w64.py and build_devtools_w64.py directly.
"""

import argparse
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from build_openssl_w64 import OPENSSL_EXPORTS
from build_scientific_w64 import OPENBLAS_EXPORTS, XSF_EXPORTS
from build_tcltk9_w64 import TCLTK_EXPORTS
from build_terminal_w64 import LIBEDIT_EXPORTS, NCURSES_EXPORTS
from build_wasm64_bundles import (
    DEFAULT_OUT_DIR,
    REPO_ROOT,
    _find_tool,
    _source_commit_hex,
    _wasm_tools_semver,
    _wrap_bundle_component,
    _write_manifest,
)
from verify_component import scan_component_binary, verify_bundle_manifest

PINS = REPO_ROOT / "guest/cpython/provenance/phase-i-alpha-bundles.json"
EXPORTS = {
    "openssl410": OPENSSL_EXPORTS,
    "tcltk9": TCLTK_EXPORTS,
    "libedit": LIBEDIT_EXPORTS,
    "ncursesw": NCURSES_EXPORTS,
    "openblas_scalar": OPENBLAS_EXPORTS,
    "openblas_simd128": OPENBLAS_EXPORTS,
    "scipy_xsf_scalar": XSF_EXPORTS,
    "scipy_xsf_simd128": XSF_EXPORTS,
}


def _core(blob: bytes, *, simd: bool) -> bytes:
    scan = scan_component_binary(blob, allow_v128=simd)
    if len(scan.core_module_ranges) != 1 or scan.component_imports or scan.core_imports:
        raise ValueError("Expected one self-contained Phase I core")
    [(start, end)] = scan.core_module_ranges
    return blob[start:end]


def _read_pin(directory: Path, pin: dict[str, Any]) -> bytes:
    filename = pin["artifact"]
    if (
        not isinstance(filename, str)
        or Path(filename).name != filename
        or not filename.endswith(".wasm")
    ):
        raise ValueError("Expected a Phase I artifact basename")
    path = directory / filename
    if path.is_symlink() or not path.is_file() or path.stat().st_size != pin["size_bytes"]:
        raise ValueError(f"Missing or invalid Phase I input: {path}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError(f"Phase I SHA-256 mismatch: {path}")
    return data


def rewrap(source: Path, output: Path) -> None:
    """Regenerate the shell from each current recipe and verify the entire batch before use."""
    source = source.resolve(strict=True)
    output = output.resolve()
    if source.is_relative_to(output) or output.is_relative_to(source):
        raise ValueError("Keep the Phase I inputs separate from new components")
    pins = json.loads(PINS.read_bytes())["bundles"]
    wasm_tools = _find_tool("wasm-tools")
    version = _wasm_tools_semver(wasm_tools)
    commit = _source_commit_hex()
    if commit == "0" * 40:
        raise ValueError("A source revision is required")
    built_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    output.mkdir(parents=True, exist_ok=True)
    # Authenticate all inputs first. Avoid consulting mutable source manifests.
    inputs = {name: _read_pin(source / name, pins[name]) for name in EXPORTS}
    with tempfile.TemporaryDirectory(dir=output) as work:
        stage = Path(work)
        for name, exports in EXPORTS.items():
            if (output / name).is_symlink():
                raise ValueError(f"Unexpected bundle directory symlink: {name}")
            pin = pins[name]
            simd = pin["dual_gate_required"]
            core = _core(inputs[name], simd=simd)
            path = stage / "core.wasm"
            path.write_bytes(core)
            component = stage / name / pin["artifact"]
            _wrap_bundle_component(
                path,
                exports,
                wasm_tools=wasm_tools,
                allow_simd128=simd,
                source_commit=commit,
                out_wasm=component,
            )
            if _core(component.read_bytes(), simd=simd) != core:
                raise ValueError(f"Rewrapping changed the pinned {name} core")
            core_digest = hashlib.sha256(core).hexdigest()
            manifest = _write_manifest(
                component.parent,
                name=name,
                version=pin["version"],
                artifact_name=pin["artifact"],
                exports=exports,
                min_linear_memory_bytes=(32 if name in {"tcltk9", "openssl410"} else 16) << 20,
                isa_extensions=tuple(pin["isa_extensions"]),
                source_commit=commit,
                clang_version=f"precompiled Phase I input sha256={pin['sha256']}",
                lld_version=f"wasm-tools {version} wrapper, core sha256={core_digest}",
                wt_version=version,
                built_at_utc=built_at,
            )
            verify_bundle_manifest(manifest, wasm_tools=wasm_tools, allow_scientific_v128=simd)
            print(f"{name}: verified original core and new component")
        for name in EXPORTS:
            (output / name).mkdir(exist_ok=True)
            for filename in (pins[name]["artifact"], "manifest.json"):
                os.replace(stage / name / filename, output / name / filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()
    rewrap(args.source, args.out_dir)
