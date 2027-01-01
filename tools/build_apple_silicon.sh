#!/bin/bash
# Build an isolated macOS arm64 development tree from trusted local inputs.
# Usage from the checkout root: bash tools/build_apple_silicon.sh CORE_DIR NEW_DIR
set -euo pipefail
if [[ $# != 2 || $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo 'Run on native Apple Silicon: bash tools/build_apple_silicon.sh CORE_DIR NEW_DIR' >&2
    exit 2
fi
guest=$1
dest=$2
: "${DUCKDB_LIB_DIR:?Set DUCKDB_LIB_DIR to the directory containing libduckdb.dylib}"
export DUCKDB_INCLUDE_DIR="${DUCKDB_INCLUDE_DIR:-$DUCKDB_LIB_DIR}"
export PYO3_PYTHON="${PYO3_PYTHON:-$PWD/.venv/bin/python}"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=apple-m1}"
target=aarch64-apple-darwin
release="${CARGO_TARGET_DIR:-target}/$target/release"
sdk=python/parru/src/parru
db=python/parru-duckdb-runtime/src/parru_duckdb_runtime
core=(parru-cpython-guest.wasm parru-cpython-dyn.wasm parru-stdlib-3.15.3.zip)
if [[ -s "$guest/parru-cpython-dyn-cont.wasm" ]]; then
    core+=(parru-cpython-dyn-cont.wasm)
fi
for file in "${core[@]}"; do
    [[ -s "$guest/$file" ]] || { echo "Missing $guest/$file" >&2; exit 1; }
done
[[ ! -e "$dest" ]] || { echo "Choose an unused output path: $dest" >&2; exit 1; }
"$PYO3_PYTHON" - "$db/DUCKDB_ABI.json" "$DUCKDB_LIB_DIR/libduckdb.dylib" <<'PY'
import hashlib
import json
import platform
import sys
from pathlib import Path

if sys.version_info[:3] != (3, 15, 3) or platform.machine() != "arm64":
    raise SystemExit("Use arm64 CPython 3.15.3")
abi = json.loads(Path(sys.argv[1]).read_text())["platforms"]["darwin_arm64"]
with Path(sys.argv[2]).open("rb") as library:
    if hashlib.file_digest(library, "sha256").hexdigest() != abi["library_sha256"]:
        raise SystemExit("DuckDB library differs from DUCKDB_ABI.json")
PY
cargo build --release --locked --target "$target" --workspace --features parru-py/extension-module
mkdir "$dest"
mkdir -p "$dest/core" "$dest/sdk/parru/_guest" "$dest/sdk/parru_duckdb_runtime"
cp "$DUCKDB_LIB_DIR/libduckdb.dylib" "$dest/"
cp "$dest/libduckdb.dylib" "$db/__init__.py" "$db/DUCKDB_ABI.json" "$db/py.typed" "$dest/sdk/parru_duckdb_runtime/"
for file in "${core[@]}"; do
    cp "$guest/$file" "$dest/core/"
    cp "$guest/$file" "$dest/sdk/parru/_guest/"
done
cp "$sdk"/*.py "$dest/sdk/parru/"
cp "$release/libparru_py.dylib" "$dest/sdk/parru/_native.abi3.so"
for name in parru parrud; do
    cp "$release/$name" "$dest/"
    if ! otool -l "$dest/$name" | grep 'path @executable_path ' >/dev/null; then
        install_name_tool -add_rpath @executable_path "$dest/$name"
    fi
    codesign --force --sign - "$dest/$name"
done
for file in "$dest/parru" "$dest/parrud" "$dest/sdk/parru/_native.abi3.so"; do
    lipo -verify_arch arm64 "$file"
    codesign --verify --strict "$file"
done
unset DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
"$dest/parru" info
PYTHONPATH="$dest/sdk" PARRU_NO_DAEMON=1 "$PYO3_PYTHON" -B - <<'PY'
import parru
import parru._native
import parru_duckdb_runtime

if not parru.__version__ == parru._native.__version__ == parru_duckdb_runtime.__version__:
    raise SystemExit("Inconsistent Parru versions")
print("Parru SDK", parru.__version__)
PY
