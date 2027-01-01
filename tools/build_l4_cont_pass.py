#!/usr/bin/env python3
"""Build Parru's LLVM 24 cooperative continuation/EH IR pass plugin.

Outputs: target/tools/libparru_l4_cont_pass.so (Linux) or .dylib (macOS)
"""

import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PASS_SRC = REPO_ROOT / "tools" / "llvm_l4_cont_pass" / "parru_l4_cont_pass.cpp"
OUT_DIR = REPO_ROOT / "target" / "tools"
OUT_SO = OUT_DIR / (
    "libparru_l4_cont_pass.dylib" if sys.platform == "darwin" else "libparru_l4_cont_pass.so"
)


def _run(cmd: list[str]) -> str:
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
        )
    return res.stdout


def build_pass() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    llvm_bin = Path(os.environ.get("PARRU_LLVM_BIN", "/usr/bin"))
    config = str(llvm_bin / "llvm-config-24")
    cxxflags = shlex.split(_run([config, "--cxxflags"]))
    if sys.platform == "darwin":
        # Resolve LLVM symbols against the loading Clang process.
        link = ["-bundle", "-undefined", "dynamic_lookup"]
        cxxflags += ["-isysroot", _run(["xcrun", "--show-sdk-path"]).strip()]
    else:
        link = ["-shared", *shlex.split(_run([config, "--ldflags"])), "-lLLVM-24"]
    cmd = [
        str(llvm_bin / "clang++-24"),
        *cxxflags,
        "-O2",
        "-fPIC",
        "-Wall",
        str(PASS_SRC),
        *link,
        "-o",
        str(OUT_SO),
    ]
    _run(cmd)
    return OUT_SO


def main() -> int:
    so = build_pass()
    sha = hashlib.sha256(so.read_bytes()).hexdigest()
    print(
        json.dumps(
            {
                "plugin": str(so.relative_to(REPO_ROOT)),
                "size_bytes": so.stat().st_size,
                "sha256": sha,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
