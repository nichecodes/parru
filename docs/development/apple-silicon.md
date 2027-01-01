# Build Parru on Apple Silicon

The native host runs on arm64 macOS. Guest Python runs in Wasm64. Use macOS
27.3.1 or later. Use a native shell, Xcode command
line tools, rustup with the [pinned nightly](../../rust-toolchain.toml), uv 0.14.0
or newer and arm64 Python 3.15.3.

1. From the checkout root, install the development dependencies and prepare the
   patched Wasmtime source tree required by Cargo.

   ```sh
   uv python install 3.15.3
   uv sync --locked --no-install-workspace
   .venv/bin/python tools/prepare_patched_wasmtime.py
   ```

2. Obtain the arm64 shared library and headers for DuckDB 2.0.1. Set
   `DUCKDB_LIB_DIR` to the directory containing `libduckdb.dylib` and
   `duckdb.h`. The build checks the library against the
   [pinned digest](../../python/parru-duckdb-runtime/src/parru_duckdb_runtime/DUCKDB_ABI.json).

3. Prepare the [three core files](../../guest/cpython/README.md) in
   `target/wasm64-guest/`. If you only want to check or compile the host,
   `cargo check --workspace --locked` works without running a guest.

4. Build into a new directory. The script stages the CLI, daemon, SDK and
   DuckDB runtime together.

   ```sh
   export DUCKDB_LIB_DIR=/path/to/duckdb-2.0.1
   export DUCKDB_INCLUDE_DIR="$DUCKDB_LIB_DIR"
   bash tools/build_apple_silicon.sh target/wasm64-guest target/parru-arm64
   target/parru-arm64/parru info
   target/parru-arm64/parru run --no-daemon -c 'print(6 * 7)'
   ```

5. Use the staged SDK in this shell.

   ```sh
   source .venv/bin/activate
   export PYTHONPATH="$PWD/target/parru-arm64/sdk"
   export PARRU_NO_DAEMON=1
   python python/parru/examples/field_guide.py first report sql
   ```

## Development

- [Rust host](../../crates/parru-runtime/src) and [PatchFS](../../crates/parru-os/src)
- [Python SDK](../../python/parru/README.md), [DuckDB runtime](../../python/parru-duckdb-runtime/README.md) and [Datasette plugin](../../python/datasette-agent-parru/README.md)
- [Component interfaces](../../wit/runtime/README.md) and [guest sources](../../guest/cpython/README.md)

## Test the release source

Use Python 3.15.3 and the development dependencies from step 1. Stage the
native module and DuckDB runtime using step 4. Include
`parru-cpython-dyn-cont.wasm` alongside the other three guest files for the
continuation tests. For a release build use all four files from the same
verified wheel, and keep its `guest-digests.json` with the downloads.

```sh
source .venv/bin/activate
export UV_CACHE_DIR="$PWD/target/alpha-test/uv-cache"
export PARRU_WASMTIME_CACHE_DIR="$PWD/target/alpha-test/wasmtime-cache"
export PARRU_NO_DAEMON=1
mkdir -p "$UV_CACHE_DIR" "$PARRU_WASMTIME_CACHE_DIR"
export PYTHONPATH="$PWD/target/parru-arm64/sdk:$PWD/python/datasette-agent-parru/src"
python tools/build_l4os_component.py
python tools/preflight_dev_env.py --strict-version --require-l4 --require-dyn-cont
python -m pytest -q --tb=short
```

Add `--digests wheels/guest-digests.json` for a release inventory. When
testing a wheel installed in a separate environment, unset `PYTHONPATH` and
use `--mode wheel --no-require-l4`. Use `--mode source` only when importing
the SDK straight from `python/parru/src`.

Set `PARRU_CANDIDATE_ROOT` to a [matched scientific build](../guide/07-packages-and-sql.md)
to enable the optional live tests. Guest compiler tests require Clang 24,
LLVM wasm-ld, wasm-tools and the Wasmtime CLI. Run them separately with
`python -m pytest -q tests/conformance/test_guest_memory.py`.

Some Rust tests start local servers. Run `cargo test --release --locked --workspace`
with the DuckDB shared library and the Python shared library on the dynamic loader search path.
