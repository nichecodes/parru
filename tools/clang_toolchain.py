#!/usr/bin/env python3
"""Centralized LLVM/Clang >= 24.0.0 toolchain discovery for Parru wasm64 builds.

Requires Clang/LLVM 24.0.0git (or newer) and fails closed if only older versions
are present on the host.
"""

import re
import shutil
import subprocess
from pathlib import Path

MIN_LLVM_MAJOR = 24
_VERSION_RE = re.compile(r"\b(?:clang|LLVM|LLD)\s+version\s+(\d+)\.(\d+)\.(\d+)", re.IGNORECASE)
_MAJOR_CANDIDATES = (26, 25, 24)


def _parse_major(exe: str) -> int | None:
    try:
        out = subprocess.check_output(
            [exe, "--version"],
            text=True,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
    except OSError, subprocess.SubprocessError:
        return None
    m = _VERSION_RE.search(out)
    if m:
        return int(m.group(1))
    m2 = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return int(m2.group(1)) if m2 else None


def find_llvm_tool(base: str, min_major: int = MIN_LLVM_MAJOR) -> str:
    """Find `<base>` with LLVM major version >= `min_major`, failing closed otherwise."""
    candidates: list[str] = []
    for maj in _MAJOR_CANDIDATES:
        if maj < min_major:
            continue
        name = f"{base}-{maj}"
        found = shutil.which(name)
        if found is not None and found:
            candidates.append(found)
        for prefix in (Path(f"/usr/lib/llvm-{maj}/bin"), Path("/usr/bin")):
            p = prefix / name
            if p.is_file() and str(p) not in candidates:
                candidates.append(str(p))
            p_base = prefix / base
            if p_base.is_file() and str(p_base) not in candidates:
                candidates.append(str(p_base))
    unver = shutil.which(base)
    if unver is not None and unver and unver not in candidates:
        candidates.append(unver)

    seen_versions: list[str] = []
    for exe in candidates:
        maj = _parse_major(exe)
        if maj is None:
            continue
        if maj >= min_major:
            return exe
        seen_versions.append(f"{exe} (major {maj})")
    detail = f" (saw: {', '.join(seen_versions)})" if seen_versions else " (none found)"
    raise RuntimeError(
        f"Parru requires LLVM/Clang >= {min_major}.0.0 for `{base}`, "
        f"but no compatible binary was found{detail}."
    )


def find_clang(min_major: int = MIN_LLVM_MAJOR) -> str:
    return find_llvm_tool("clang", min_major=min_major)


def find_clangxx(min_major: int = MIN_LLVM_MAJOR) -> str:
    return find_llvm_tool("clang++", min_major=min_major)


def clang_resource_include(clang: str) -> Path:
    res = subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()
    inc = Path(res) / "include"
    if not inc.is_dir():
        raise RuntimeError(f"Clang resource include dir missing: {inc}")
    return inc
