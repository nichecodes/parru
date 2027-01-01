# How Parru runs Python

**[Root README](../../README.md)** · **[Python SDK](../../python/parru/README.md)** · **[Apple Silicon build & test](../development/apple-silicon.md)**

**The Python app is the caller.** In this example, it’s a short script that imports `parru` and asks for a sales report. It sends three pieces of Python source, called *cells*, to a second interpreter. Both interpreters run in one process. The app and the Rust runtime are on the trusted side. Only the second interpreter runs inside the sandbox.

[Open the full-size diagram](06-parru-workflow.svg) · [Run the example](#run-the-example) · [Trace the implementation](#trace-the-implementation)

![Parru sequence diagram. The app stages three sales figures. Guest Python reads and totals them. Rust denies an overwrite, accepts a separate report, and returns the requested bytes to the app.](06-parru-workflow.svg)

## Run the example

Use an environment with the [Python SDK, its native extension, and matching guest files](../../python/parru/README.md) (see the [Apple Silicon build and test guide](../development/apple-silicon.md) to set up a local checkout). The code outside the three strings is the app. The guest evaluates only the source passed to `s.eval_cell()`. Parru compiles **CPython itself** to WebAssembly ahead of time. Each cell still arrives as ordinary Python source.

```python
import parru

sales = b"10\n15\n17\n"
source = """
with open("/inputs/sales.txt", "r") as rows:
    total = sum(int(row) for row in rows)
total
"""
overwrite = 'open("/inputs/sales.txt", "w")'
save = """
with open("/work/report.txt", "w") as report:
    report.write(str(total))
"""

with parru.SandboxWarmSession(durability="ephemeral") as s:
    s.upsert_bytes("inputs/sales.txt", sales)  # 01
    result = s.eval_cell(source)  # 02–04
    if not result.succeeded or result.result_repr != "42":
        raise RuntimeError(result.exception or "Unexpected total")

    denied = s.eval_cell(overwrite)  # 05
    if denied.succeeded or s.read_bytes("inputs/sales.txt") != sales:
        raise RuntimeError("Input protection failed")
    if not denied.exception or denied.exception.exception_type != "OSError":
        raise RuntimeError("Expected a read-only file error")

    saved = s.eval_cell(save)  # 06
    if not saved.succeeded:
        raise RuntimeError(saved.exception)

    report = s.read_bytes("work/report.txt")  # 07
    expected = str(sum(map(int, sales.splitlines()))).encode()
    if report != expected:
        raise ValueError("Report does not match the original sales")
    print(result.result_repr, denied.exception.exception_type, report)
```

Expected output is `42 OSError b'42'`. The first `42` is text representing the final expression in cell 1. The last `b'42'` is the file content the app retrieved separately. The failed write in cell 2 leaves the session alive, so cell 3 can reuse `total`. Leaving the `with` block closes the session.

## Trace the implementation

The numbered links target the corresponding rows in the SVG. This trace covers the embedded SDK with the default dynamic guest, no extra packages, and no network grants.

| Step | What crosses the boundary | Where to look |
| --- | --- | --- |
| [01 · Start](06-parru-workflow.svg#setup) | The SDK loads the native Rust extension. Rust uses a shared engine pool to create the guest. The app copies input bytes into the session’s virtual filesystem, PatchFS. | [SandboxWarmSession](../../python/parru/src/parru/session.py) · [WarmEnginePool](../../crates/parru-runtime/src/warm_pool.rs) |
| [02 · Submit](06-parru-workflow.svg#submit-code) | PyO3 connects Python to Rust. The native kernel opens a turn and hands the source to the guest executor. Wasmtime runs the WebAssembly build of CPython. | [PyHostKernel and SandboxReplExecutor](../../crates/parru-py/src/kernel.rs) · [L4Kernel](../../crates/parru-l4os/src/ipc.rs) · [Dynamic guest](../../crates/parru-runtime/src/dylink_guest.rs) |
| [03 · Read](06-parru-workflow.svg#read) | Guest `open()` requests a file handle from Rust. Rust normalizes the virtual path and checks the requested access. Subsequent reads supply the three lines. | [Guest file routines](../../guest/sysroot-w64/src/parru_l4_fs.c) · [CpythonHostState](../../crates/parru-runtime/src/cpython_guest.rs) |
| [04 · Return](06-parru-workflow.svg#total) | Guest CPython keeps the integer `total` in its own namespace. The SDK returns an `EvalResponse` containing status, captured output, the result representation, and any guest exception. | [Guest evaluation](../../guest/cpython/freestanding/parru_cpython_entry.c) · [SDK response](../../python/parru/src/parru/session.py) |
| [05 · Deny](06-parru-workflow.svg#deny) | Rust checks write access before truncating a file. The default read-only rule for `/inputs` causes the guest to receive error 30. The app receives `succeeded=False` with an `OSError`. | [Default permissions](../../crates/parru-os/src/patchfs/acl.rs) · [Host file operations](../../crates/parru-runtime/src/cpython_guest.rs) |
| [06 · Save](06-parru-workflow.svg#write) | The app sends another cell. Rust permits writing under `/work`. The guest writes two bytes to `/work/report.txt` and closes the file. | [PatchFS](../../crates/parru-os/src/patchfs/) |
| [07 · Retrieve](06-parru-workflow.svg#export) | The app asks PatchFS for `work/report.txt`, compares it with a total computed from the original sales, then closes the session. No host folder is mounted. | [Session file methods](../../python/parru/src/parru/session.py) |

### What changes with a different entry point?

| Entry point | Who starts execution? | What comes back? |
| --- | --- | --- |
| [`parru.run(code)`](../../python/parru/src/parru/embedded.py) | A host Python caller opens a fresh session for one cell. | One `EvalResponse`. The helper closes the session. |
| [`s.eval_cell(code)`](../../python/parru/src/parru/session.py) | The app reuses the open session shown above. | One `EvalResponse` per cell. The guest normally keeps variables between cells. |
| [Native Rust CLI](../../crates/parru-runtime/src/cli.rs) with `PARRU_NO_DAEMON=1` | Rust runs the guest directly, skipping host Python and PyO3. | Standard output, standard error, and an exit status. Use `print()` to display a value. |

After following the [Apple Silicon build and test guide](../development/apple-silicon.md) (or the [root README](../../README.md)), run the native command from the repository root. On macOS, if the loader cannot locate `libduckdb.dylib`, set `DYLD_FALLBACK_LIBRARY_PATH="$DUCKDB_LIB_DIR"` in the command environment.

```sh
PARRU_NO_DAEMON=1 ./target/release/parru run -c 'print(6 * 7)'
```

### What does the sandbox limit?

In this configuration, the [runtime defaults](../../crates/parru-runtime/src/lib.rs) allow **512 MiB of guest linear memory**, **120 seconds per cell**, and **4 MiB of combined standard output and error per cell**. Wasm64 describes the 64-bit addresses the guest uses. The memory limit applies to the guest’s memory, while the host app and runtime also use memory.

The [host’s job](../../python/parru/README.md#what-the-embedding-application-must-enforce) includes choosing which data to provide, authorizing any callbacks, and validating returned data. A successful cell can still produce a wrong answer. The example checks the actual report against the original input before using it.
