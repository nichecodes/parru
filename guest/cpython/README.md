# CPython guest build

The Rust host needs a matching set of files in `target/wasm64-guest/`.

| File | Purpose |
| --- | --- |
| `parru-cpython-guest.wasm` | Sealed interpreter |
| `parru-cpython-dyn.wasm` | Interpreter with dynamic linking |
| `parru-stdlib-3.15.3.zip` | Guest standard library |

The [SDK wheel](../../README.md#quickstart) contains these files and the
continuation guest. Upstream source archives are separate. The guest build is a separate toolchain project. The Mac staging
script expects existing files. It does not verify the guest provenance.

## Building with prepared inputs

Use the pinned Rust nightly, Python 3.15.3, LLVM 24 with Wasm64 support,
`wasm-tools`, `rust-lld` and `ar`. The build scripts use a prepared Linux
development environment. Read the paths at the start of each script before
running it. Prepare SQLite 3.55.0 and zlib 1.4 archives in
`target/phase-e/downloads/`, OpenLibm and codec sources in
`target/phase-h/openlibm-src/` and `target/phase-h/codecs-src/`, and
CPython in `target/phase-h/cpython-src/Python-3.15.3/`.

From the repository root in the activated development environment, build
the freestanding sysroot, codecs and sealed interpreter.

```sh
python tools/build_freestanding_sysroot.py
python tools/build_wasm64_codecs.py
python tools/build_cpython_w64.py
```

For the dynamic guest, [the dynamic linker build](../../tools/build_dylink_scientific_w64.py)
also needs the scientific build inventory and objects under `target/phase-j/`.
Use [the scientific build tools](../../tools/build_scientific_w64.py) and the
NumPy and SciPy builders for those inputs. With matching side modules already
built, `python tools/build_dylink_scientific_w64.py --main-only` relinks the
dynamic interpreter. The tracked manifest files here describe earlier builds. Use the catalog from the matching [optional archive](../../docs/guide/07-packages-and-sql.md) for release wheels.
Do not treat their digests as verification of other binaries.

Both interpreters implement the [WIT contracts](../../wit/runtime/README.md).
Use matching `parru:` interfaces for the guest and host. Follow the
[Apple Silicon build guide](../../docs/development/apple-silicon.md) to run the guest.

### Measure interpreter performance

The ordinary guest uses Clang `-O3 -DNDEBUG` and switch dispatch. The
continuation build uses `-O2` with the LLVM continuation pass. Python's
`optimize=0` on frozen modules and bytecode keeps assertions and normal
`__debug__` behavior. It has no effect on Clang's optimization level.

The freestanding build gives Clang explicit builtins for CPython's memory
operations. Small fixed-size copies such as unaligned reads can become
single loads. Larger transfers use `memory.copy` and `memory.fill`, which
check ranges instead of checking each byte in a loop. Rebuild the sysroot
and the guests to pick up both changes.

To compare builds, keep each component under its original filename in a
separate directory. Pass the same standard library to every session. For
example, from the repository root with the development SDK installed, run

```sh
python -m IPython --quick -- tools/benchmark_cpython_w64.py --runs 9 \
  --stdlib target/wasm64-guest/parru-stdlib-3.15.3.zip \
  target/before/parru-cpython-dyn.wasm target/after/parru-cpython-dyn.wasm
```

The benchmark checks each result and reports median milliseconds after one
warm-up per workload. Timing runs inside each interpreter, excluding session
startup, component compilation and cell submission. Plain Python also works.
To try ThinLTO, add `--lto` to the ordinary CPython build and relink the
dynamic guest. The build uses LLVM's `wasm-ld` for bitcode. Compare component
size as well as runtime before choosing it. The `--tail-call` experiment
changes interpreter dispatch independently.

For a narrower comparison, run
`cargo run --release --locked -p parru-runtime --example bench_memory_index`.
This times dependent 64-bit loads in the pinned Wasmtime. Switching the
memory32 reservation from 16 GiB to 1 GiB forces explicit checks on the
same module. The memory64 case uses 16 GiB. All three use Wasmtime's
allocator because Parru's allocator only accepts memory64. These timings
measure load latency. They cannot attribute a share of Python runtime to
bounds checks.
