# Parru Python field guide

Run Python code inside your Python app in an isolated WebAssembly (Wasm64) sandbox. Control what the guest can read, what it can call, and what comes back.

[How Parru runs Python](06-parru-workflow.md) · [SDK reference](../../python/parru/README.md) · [Runnable examples](../../python/parru/examples/field_guide.py)

To explore the searchable API index and interactive trace, open
`docs/guide/05-parru-python.html` in a browser from your checkout.

## Contents

1. [01 · Quickstart](#01--quickstart)
2. [02 · Trace a run](#02--trace-a-run)
3. [03 · Recipes](#03--recipes)
4. [04 · Files & history](#04--files--history)
5. [05 · Permissions](#05--permissions)
6. [06 · Packages](#06--packages)
7. [07 · Integrations](#07--integrations)
8. [08 · API index](#08--api-index)
9. [09 · Troubleshooting](#09--troubleshooting)

---

## 01 · Quickstart

### From import to 42

Take three sales amounts, pass them to a separate CPython interpreter, and get the sum back. Your app runs on the **host**. The code in the string runs in the **guest**, a WebAssembly sandbox in the same process.

### Choose your setup

Parru requires **host Python `>= 3.15.3`** and **`uv >= 0.14.0`** (Homebrew is unsupported).

Choose the instructions below for your setup. If you already have the SDK
and matching guest files installed, check the version in your environment.

```bash
python -c 'import parru; print(parru.__version__)'
```

<details>
<summary>Build from source on Apple Silicon</summary>

Follow the [Apple Silicon build instructions](../development/apple-silicon.md) to prepare Wasmtime, set `DUCKDB_LIB_DIR` for the pinned DuckDB library, and stage the core guest files.

```bash
bash tools/build_apple_silicon.sh target/wasm64-guest target/parru-arm64
source .venv/bin/activate
export PYTHONPATH="$PWD/target/parru-arm64/sdk"
export PARRU_NO_DAEMON=1
python python/parru/examples/field_guide.py first report sql
```

</details>

<details>
<summary>Install the alpha on Apple Silicon</summary>

Follow the [quickstart](../../README.md#quickstart) to download and verify the wheels. In the same directory, create an environment and install the SDK offline.

```bash
uv venv --python 3.15.3 .venv
source .venv/bin/activate
uv pip install --no-index --find-links ./wheels parru==0.1.0a1
```

The SDK wheel carries the core guests, and `parru_duckdb_runtime` supplies the host DuckDB library for PatchFS storage. For source builds, see [SDK development & test setup](../../python/parru/README.md#development--test-setup) and the [guest build guide](../../guest/cpython/README.md). A Python-only install can exercise the [host-only utilities](#host-only-utilities) but cannot execute a sandbox by itself.

</details>

### Try the guided tour

With this repository on disk, run the first command to list all 19 recipes. The second runs three recipes in one host process. You can combine any recipe names from the list; the [runner source](../../python/parru/examples/field_guide.py) is ordinary Python you can edit.

```bash
python python/parru/examples/field_guide.py
python python/parru/examples/field_guide.py first report review
```

### Run a cell in your own script

Save the following block as `first.py` and run `python first.py` in an activated shell. Allow extra time on the first call if a development build compiles the guest. Each Python example in this guide runs as a standalone script; matching runner names appear in the headings.

#### Recipe: `first`

```python
import parru

result = parru.run(
    "print('Rows:', len(sales))\nsum(sales)",
    variables={"sales": [10, 15, 17]},
    timeout=30,
    memory_mb=512,
    durability="ephemeral",
)
if not result.succeeded:
    raise RuntimeError(result.exception or result.stderr)
print(result.stdout, end="")
print(result.result_repr)
```

Expected output:

```text
Rows: 3
42
```

The guest prints the row count to `stdout`. Its final expression becomes `result_repr`, the string `"42"`. Change the amounts and rerun the script — or test what happens when `sales` is `[]`.

> [!IMPORTANT]
> **Read the result before using it.** Always check `succeeded`, `exception`, `stderr`, `cancelled`, and `truncated`. Never `eval()` `result_repr`. For structured data, write a JSON file under `/work/`, read it back with `read_bytes()`, and validate it in your host app. Verify critical calculations independently.

---

## 02 · Trace a run

### Follow the sales report

Suppose a caller supplies a script to total a sales file. You want to give the guest a copy of the data, protect the input from modification, and retrieve one report. Both Python interpreters live in the same OS process; the Rust runtime mediates every boundary crossing.

```mermaid
sequenceDiagram
    participant App as Python app (Host SDK)
    participant Rust as Rust runtime (Policy + PatchFS)
    participant Guest as Wasm64 guest (CPython 3.15.3)

    Note over App,Rust: 1 · Stage input into PatchFS
    App->>Rust: upsert_bytes("inputs/sales.txt", b"10\n15\n17\n")

    Note over App,Guest: 2 · Read input and compute total
    App->>Rust: eval_cell(read /inputs/sales.txt)
    Rust->>Guest: Execute cell
    Guest->>Rust: open("/inputs/sales.txt", "r")
    Rust-->>Guest: Read-only bytes
    Guest-->>App: result_repr = "42" (keeps total in namespace)

    Note over Rust,Guest: 3 · Deny overwrite under /inputs
    App->>Rust: eval_cell("open('/inputs/sales.txt', 'w')")
    Rust->>Guest: Execute cell
    Guest->>Rust: open("/inputs/sales.txt", "w")
    Rust-->>Guest: Denied (read-only policy)
    Guest-->>App: succeeded = False (input bytes unchanged)

    Note over App,Guest: 4 · Write report and export bytes
    App->>Rust: eval_cell(write /work/report.txt)
    Rust->>Guest: Execute cell
    Guest->>Rust: write("/work/report.txt", "42")
    App->>Rust: read_bytes("work/report.txt")
    Rust-->>App: b"42"
```

| Step | What happens | Key call or boundary check |
| --- | --- | --- |
| **1 · Stage** | The host copies `10`, `15`, and `17` into PatchFS, the session's virtual filesystem. Host paths are relative; guest paths are absolute. | `s.upsert_bytes("inputs/sales.txt", ...)` |
| **2 · Sum** | The host submits a cell through the native extension. The guest reads `/inputs/sales.txt` and retains `total` in its interpreter namespace for subsequent cells. | `/inputs/sales.txt` → `total = 42` |
| **3 · Deny** | The guest tries to open `/inputs/sales.txt` for writing. Rust rejects the write under the default input policy and leaves the original bytes intact. | `denied.succeeded` → `False` |
| **4 · Export** | The guest writes to its writable `/work` directory. The app explicitly pulls one file back as bytes; nothing touches the host working directory automatically. | `s.read_bytes("work/report.txt")` → `b'42'` |

For a line-by-line source code walkthrough and full SVG diagram of this exact run across Python, PyO3, Rust, and Wasm64, see [How Parru runs Python](06-parru-workflow.md) and [06-parru-workflow.svg](06-parru-workflow.svg).

### Run the whole report

#### Recipe: `report`

```python
import parru

with parru.SandboxWarmSession(durability="ephemeral") as s:
    s.upsert_bytes("inputs/sales.txt", b"10\n15\n17\n")
    result = s.eval_cell("""
with open('/inputs/sales.txt') as rows:
    total = sum(int(row) for row in rows)
total
""")
    print(result.result_repr)

    denied = s.eval_cell("open('/inputs/sales.txt', 'w')")
    print("Write allowed?", denied.succeeded)

    export = s.eval_cell("""
with open('/work/report.txt', 'w') as report:
    report.write(str(total))
""")
    if not export.succeeded:
        raise RuntimeError(export.exception)
    print(s.read_bytes("work/report.txt"))
```

Expected output:

```text
42
Write allowed? False
b'42'
```

**Where is `/work`?** Each session uses its own virtual PatchFS filesystem. To save a file on your host machine, import `Path` from `pathlib` in the host app and call `Path("report.txt").write_bytes(s.read_bytes("work/report.txt"))` inside the `with` block. That creates or overwrites `report.txt` in the host's current working directory (`Path.cwd()`). Closing this ephemeral session discards the guest copy.

**Try it:** Change the export path to `/inputs/report.txt`. The final cell fails too because `/inputs/**` is read-only to the guest by default.

---

## 03 · Recipes

### Pick the right entry point

| Job | Entry point | Lifecycle |
| --- | --- | --- |
| One-shot calculation | `parru.run(...)` | Opens a fresh session, evaluates one cell, closes it |
| Repeated calls to guest functions | `parru.prepare(...)` + `s.call(...)` | Evaluates definitions once, keeps state until context exit |
| Multi-turn conversation or files | `parru.SandboxWarmSession(...)` | Persistent warm interpreter + PatchFS workspace |
| Multi-user / multi-conversation service | `parru.WarmSessionHub(...)` | Tracks multiple isolated sessions with LRU eviction |
| Async / event-driven apps | `run_async`, `prepare_async`, `eval_cell_async`, `call_async` | Runs without blocking the event loop; supports cancellation |

Always use a context manager (`with` / `async with`) or call `.close()` so native session resources are released promptly.

### Catch a bug in an AI-generated formula (`review`)

Test a proposed average against an empty dataset and treat the structured `EvalException` as feedback for the next revision. This example grants no callbacks or network access.

```python
import parru

proposal = "sum(values) / len(values)"
with parru.SandboxWarmSession(
    turn_timeout_ms=5_000,
    max_output_bytes=4096,
    durability="ephemeral",
) as s:
    r = s.eval_cell("values = []\n" + proposal, filename="mean.py")
    if r.exception:
        print(r.exception.exception_type, r.exception.message)
    print("Truncated?", r.truncated)
    print("Cells:", s.telemetry().cells_executed)
```

Expected output:

```text
ZeroDivisionError division by zero
Truncated? False
Cells: 1
```

Try replacing `proposal` with `"sum(values) / len(values) if values else 0"`, decide whether `0` is valid for your domain, and test a nonempty list as well.

### Group sales by region with SQLite (`sql`)

Let an analyst query an in-memory SQLite database inside the guest. Send only the rows the caller is authorized to see, and use bound parameters to keep data separate from SQL.

```python
import parru

query = """
import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE sales (region TEXT, amount INTEGER)')
db.executemany('INSERT INTO sales VALUES (?, ?)', rows)
db.execute('SELECT region, SUM(amount) FROM sales GROUP BY region ORDER BY region').fetchall()
"""
r = parru.run(
    query,
    variables={"rows": [["East", 10], ["West", 15], ["East", 17]]},
)
print(r.result_repr if r.succeeded else r.exception)
```

Expected output:

```text
[('East', 27), ('West', 15)]
```

Try adding `HAVING SUM(amount) > 20` before `ORDER BY` so only `East` remains.

### Keep a running checkout total (`prepare`)

Evaluate function definitions once, then invoke them repeatedly against the same guest state until the session closes.

```python
import parru

code = """
sales = []
def add(amount):
    sales.append(amount)
    return sum(sales)
"""
with parru.prepare(code, durability="ephemeral") as s:
    for amount in (10, 15, 17):
        print(s.call("add", amount).result_repr)
```

Expected output:

```text
10
25
42
```

### Separate two customers' workspaces (`hub`)

Assign each authenticated conversation its own session ID. One session never sees another customer's guest globals or workspace files.

```python
import parru

with parru.WarmSessionHub(max_sessions=4) as hub:
    a = hub.create_session(session_id="order-a")
    b = hub.create_session(session_id="order-b")
    a.eval_cell("discount = 0.2")
    print(b.eval_cell("'discount' in globals()").result_repr)
```

Expected output:

```text
False
```

At capacity, the hub evicts idle sessions in least-recently-used order (skipping active turns). Close finished sessions with `hub.close_session(session_id)`, and enforce user-to-session ownership in your host application before looking up a session.

### Run inside an event-driven app (`async`)

```python
import asyncio
import parru


async def main():
    r = await parru.run_async("sum(range(10))")
    print(r.result_repr)


asyncio.run(main())
```

Expected output:

```text
45
```

In a notebook with an existing event loop, replace the last line with `await main()`. For stateful async workflows, use `await parru.prepare_async(code)` followed by `await s.call_async(...)` or `await s.eval_cell_async(code)`, and close the session when finished. To interrupt a particular turn, read `cell = s.active_cell_id` and call `s.cancel(cell)` only if `cell is not None`. A stale ID cannot cancel a later turn. Cancelling a queued async task leaves the running cell alone. Cancelling the active task may restart Python even though the caller receives `CancelledError`. Check `s.telemetry().store_generation` before reusing state.

For an opt-in cooperative interrupt, call `s.interrupt(cell, grace_ms=100)` with the active ID from another thread or task. This call returns a disposition immediately. The bundled guests check for `KeyboardInterrupt` after sleep and successful host callbacks. Python can catch it and finish within the grace period (0–1000 ms). A tight loop, a guest without checkpoints or an expired grace period triggers hard cancellation. A zero grace period requests it immediately. Resource deadlines remain in force. Read the cell result to learn whether Python restarted. A host function already in progress may still perform side effects. Individual guest sleep requests are capped at 30 seconds.

### Complete names, inspect values, and reset (`tools`)

Build a minimal notebook backend with tab completion, object inspection, bundle discovery, and namespace reset. An empty tuple from `available_bundles()` is normal in a core-only environment without extra Wasm64 bundles staged.

```python
import parru

with parru.SandboxWarmSession() as s:
    s.eval_cell("total = 42")
    print([m.text for m in s.complete("tot").matches])
    print(s.inspect("total").found)
    print(s.available_bundles())
    s.reset_state()
    print(s.eval_cell("'total' in globals()").result_repr)
```

Expected output:

```text
['total']
True
()
False
```

`reset_state()` clears guest interpreter variables while keeping the warm Store alive. For a new user or trust boundary, always create a fresh session and workspace.

---

## 04 · Files & history

### Give experiments an undo button

PatchFS tracks workspace file history separately from guest Python variables:

- A **channel** is a copy-on-write workspace branch.
- A **snapshot** marks a named restore point.

Use either before letting untrusted code rewrite a report.

#### Recipe: `branch`

```python
import parru

with parru.SandboxWarmSession() as s:
    s.upsert_bytes("work/total", b"42")
    baseline = s.create_snapshot("baseline")
    s.branch_channel("draft")
    s.upsert_bytes("work/total", b"45")
    print([item.path for item in s.diff_channel("main")])
    s.switch_channel("main")
    s.upsert_bytes("work/total", b"99")
    receipt = s.restore_snapshot(baseline["snapshot_uuid"])
    print(s.read_bytes("work/total"))
    s.unapply_change(receipt["new_change_id"])
    print(s.read_bytes("work/total"))
```

Expected output:

```text
['work/total']
b'42'
b'99'
```

The `draft` channel starts as a copy-on-write view of `main`. After switching back, you overwrite `42` with `99`, restore the `baseline` snapshot (`42`), and undo that restore with `unapply_change` (`99`). By default, `restore_snapshot()` preserves newer files under `/inputs/`; pass `include_inputs=True` only if inputs should roll back too.

### Make a single file read-only (`acl`)

`set_fs_acl()` replaces the guest's access rules in order. Put narrow exceptions last because the **last matching rule wins**, and `/lib/**` stays unconditionally read-only.

```python
import parru

with parru.SandboxWarmSession() as s:
    s.upsert_bytes("work/locked", b"42")
    s.set_fs_acl({"/work/**": "rw", "/work/locked": "ro"})
    r = s.eval_cell("open('/work/locked', 'w')")
    print(r.succeeded, s.read_bytes("work/locked"))
```

Expected output:

```text
False b'42'
```

### Host-only utilities

These two recipes run purely on the host (no Wasm execution required), making them handy for unit testing your app logic even in a Python-only checkout.

#### Byte-level workspace edits without Wasm (`patch` · host only)

`HostPatchWorkspace` provides an in-memory PatchFS model for testing forks and byte splices. It does not execute guest code or enforce a sandbox.

```python
import parru

ws = parru.HostPatchWorkspace()
a = ws.resolve_channel("main").channel_id
ws.upsert_bytes(a, "work/total", b"42")
b = ws.fork_channel(a, "draft").channel_id
ws.splice_bytes(b, "work/total", 0, 2, b"45")
print(ws.read_bytes(a, "work/total"), ws.read_bytes(b, "work/total"))
```

Expected output:

```text
b'42' b'45'
```

#### Round-trip structured values and save a shelf (`codec` · host only)

The bounded TWIT codec carries callback values safely without `pickle`. `open_safe_shelf()` persists supported data types (never live resource handles) to a DBM shelf.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
import parru

data = {"sales": [10, 15, 17]}
print(parru.decode(parru.encode(data)))
with TemporaryDirectory() as folder:
    with parru.open_safe_shelf(Path(folder) / "demo") as shelf:
        shelf["day"] = data
        print(sum(shelf["day"]["sales"]))
```

Expected output:

```text
{'sales': [10, 15, 17]}
42
```

---

## 05 · Permissions

> [!WARNING]
> **Assume complete guest compromise.** Treat the guest CPython interpreter, its Wasm64 bundles, and all guest memory as attacker-controlled. Keep secrets, authorization checks, and real-world side effects on the host. Read the project's [threat model](../../SECURITY.md#complete-guest-compromise) before running untrusted workloads.

### Set limits for each turn

| Session option | Default | What it bounds |
| --- | --- | --- |
| `turn_timeout_ms` | `120,000 ms` | Wall-clock time per turn (`parru.run(timeout=...)` takes seconds). |
| `memory_limit_bytes` | `512 MiB` | Guest linear memory. Scientific sessions may default to `2 GiB`; pin an explicit limit to control it. |
| `max_output_bytes` | `4 MiB` | Captured `stdout` + `stderr`. Check `result.truncated`. |
| `max_workspace_bytes` | `1 GiB` | PatchFS workspace storage quota. |

Inspect `s.describe_permissions()` before running a cell, and read `s.telemetry()` afterward for memory usage, cancellations, and truncated cells. For deterministic instruction metering, configure `consume_fuel=True` and `turn_fuel`. A hard cancellation normally reports `KeyboardInterrupt` with `cancelled=True`. A wall-clock timeout reports `TimeoutError` with `cancelled=False`. Check `result.interpreter_reset` in either case. When true, the Store generation has advanced and earlier Python variables, imports and function definitions have been cleared. Previously saved workspace files remain available. An interrupted cell may already have changed files or called host functions. Restore only the definitions you need and check side effects before retrying. Parru does not replay cells.

Each guest sleep request is capped at 30 seconds. Use shorter waits and a separate wall-clock budget for long workflows.

### Offer a limited host function (`callbacks`)

Expose one tax helper and one explicitly allowlisted method (`"get"`) on a dictionary. Host callbacks run with your host app's privileges, so validate argument types, bounds, and user authorization inside every real handler.

```python
import parru

with parru.SandboxWarmSession() as s:
    s.add_func("tax", lambda cents: cents * 8 // 100)
    s.add_resource("rates", {"shipping": 500}, methods=["get"])
    r = s.eval_cell("tax(1000) + rates.get('shipping')")
    print(r.result_repr if r.succeeded else r.exception)
```

Expected output:

```text
580
```

### Stream a dataset in small batches (`stream`)

```python
import parru


def batches():
    yield [10, 15]
    yield [17]


with parru.SandboxWarmSession() as s:
    s.bind_host_fn("batches", batches, streaming=True)
    r = s.eval_cell("sum(sum(batch) for batch in batches())")
    print(r.result_repr if r.succeeded else r.exception)
```

Expected output:

```text
42
```

Consume a stream within the same turn that opened it. Because a producer may fail mid-stream, check `r.succeeded` before acting on partial results. For host objects with streaming methods, use `bind_host_object(name, resource, methods=..., streaming_methods=...)`.

### Inspect an HTTP policy without making a request (`http`)

Network access is disabled by default. Declare allowed hosts, path prefixes, response byte caps, and host-injected credentials with `HttpRule` and `HostSecretVault`. This example uses a reserved test domain and a synthetic secret, and only prints the active policy and empty audit log.

```python
import parru

vault = parru.HostSecretVault.from_entries(
    "default", {"API_TOKEN": "synthetic-test-value-for-redaction"}
)
rule = parru.HttpRule(
    hosts=["example.test"],
    path_prefixes=["/api/"],
    approval="prompt",
    max_response_bytes=4096,
    inject_headers=[
        parru.HttpHeaderSecretRule("Authorization", "API_TOKEN", "opaque", "Bearer {secret}")
    ],
)
with parru.SandboxWarmSession(http_rules=[rule], secret_vault=vault) as s:
    print(s.describe_permissions()["http"])
    print(s.http_audit_log())
```

Rules with `approval="prompt"` require a host callback registered via `set_http_approval_callback()` returning `True`. Before enabling outbound HTTP on a warm session, review what data the session has already seen — even read-only sales inputs could be exfiltrated over an allowed route. Inspect `s.http_audit_log()` for recorded requests.

### Redact a token split across chunks (`redact` · host only)

```python
import parru

stream = parru.HostRedactionStream(["demo-token"])
out = stream.write_chunk(b"demo-") + stream.write_chunk(b"token!")
print(out + stream.end_region())
```

Expected output:

```text
b'[REDACTED]!'
```

Call `end_region()` to flush buffered boundary bytes. Redaction filters output containing known secret strings, but never rely on redaction alone — keep raw secrets out of guest variables and PatchFS files.

---

## 06 · Packages

### Build the guest environment

Installing a package in your host virtual environment makes it importable by your host app, not by the sandbox. Inside the guest, imports come from the guest standard library, pure-Python packages staged into PatchFS, and compatible Wasm64 `dylink.0` bundles.

| Package type | How it enters the guest | Notes |
| --- | --- | --- |
| **Pure Python** | Pass `packages=[...]` at startup or call `s.install_packages(...)` on a live session. | Requires host `uv >= 0.14.0` for resolution. Check for native dependencies before installing. |
| **Native extensions** | Boot a dynamic guest with staged Wasm64 `dylink.0` artifacts, inspect `s.available_bundles()`, call `s.link_bundle("numpy")`, and verify with `s.linked_bundles()`. | Host native binaries (macOS or Linux) cannot run inside Wasm64. |

### Read inline script dependencies (`pep` · host only)

```python
import parru

script = '# /// script\n# dependencies = ["rich"]\n# ///\n'
metadata = parru.parse_pep723_script(script)
if metadata is not None:
    print(metadata["dependencies"])
```

Expected output:

```text
['rich']
```

Parsing a PEP 723 header does not install anything. For project-level planning, see `parse_pyproject_toml()`, `parse_uv_lock()`, and `plan_env_subset()`. Review resolved packages and sources before approving an environment plan.

<details>
<summary>Optional: Install a local wheel offline</summary>

Place a compatible `sqlite-utils==4.4` wheel and all of its dependencies in a trusted `./wheelhouse/` directory first. This requires host `uv >= 0.14.0`; an incomplete wheelhouse fails resolution.

```python
import parru

with parru.SandboxWarmSession() as s:
    s.install_packages("sqlite-utils==4.4", offline=True, find_links=["./wheelhouse"])
    r = s.eval_cell("import sqlite_utils")
    print(r.succeeded, r.exception)
```

For repeatable project environments, use `SandboxWarmSession.from_toml()`, `create_env()`, and `activate_env()`. `ArtifactRegistry`, `RuntimePackageSupply`, and the wheel verification helpers (`verify_wheel_file`, `verify_wheel_bytes`) cover artifact selection and SHA-256 validation.

</details>

<details>
<summary>Optional: Compute a NumPy total with a Wasm64 bundle</summary>

Requires a staged NumPy `dylink.0` bundle and its matching manifest (the core-only prepared environment does not include scientific bundles). With the bundle installed, the expected output is `45.0`.

```python
import parru

with parru.SandboxWarmSession(bundles=["numpy"]) as s:
    r = s.eval_cell("import numpy as np; float(np.arange(10).sum())")
    print(r.result_repr if r.succeeded else r.exception)
```

For workloads that need no dynamic libraries, pass `dynamic=False` to select the sealed guest.

</details>

---

## 07 · Integrations

### Inspect the Wasm component without running code (`component`)

With the dynamic guest in the SDK's `_guest` directory, reflect on its asynchronous evaluation export on the `parru:repl/session@0.3.0` WIT interface:

```python
from pathlib import Path
import parru

guest = Path(parru.__file__).parent / "_guest" / "parru-cpython-dyn.wasm"
component = parru.Component.from_file(guest)
cell = component.get_export("parru:repl/session@0.3.0", "eval-cell")
print(cell["kind"], cell["is_async"])
```

Expected output:

```text
func True
```

See the [component API](../../python/parru/src/parru/component.py). Close instances and readers when finished.

### Discover MCP tools from an in-process client (`mcp`)

Requires the `parru[mcp]` extra (`fastmcp`). This example lists tools and reads the capability document locally without starting a network listener.

```python
import asyncio
from fastmcp import Client
import parru


async def explore():
    async with Client(parru.create_mcp_server(no_daemon=True)) as client:
        tools = await client.list_tools()
        print(len(tools), "tools")
        print([t.name for t in tools[:3]])
        caps = await client.read_resource("parru://capabilities")
        print(len(caps), "capability document(s)")


asyncio.run(explore())
```

Default builds expose 29 tools and one capability document (`parru://capabilities`); tool counts vary with opt-in flags. For stdio transport, run `parru-mcp --no-daemon` with the MCP extra installed. The server requires the stateless MCP protocol `2026-07-28` or later. See [the MCP smoke example](../../python/parru/examples/mcp_smoke.py).

### Explore from a terminal

Run one command at a time (`python -m parru ipython` launches an interactive frontend and requires IPython dependencies):

```bash
python -m parru --help
python -m parru -c "print(6 * 7)"
python -m parru ipython
```

Inside the interactive frontend, try `%parru_stats`, `%parru_channel`, and `%parru_diff`. See `SUPPORTED_MAGICS` in [`ipython_frontend.py`](../../python/parru/src/parru/ipython_frontend.py) for all 14 supported magics.

### Explore by project

Check each file's prerequisites before running; some tests require external services, credentials, or additional staged build artifacts.

| Area | What it demonstrates | Links |
| --- | --- | --- |
| **Data assistants** | Scope a Datasette session to one conversation and control allowed queries and exports. | [Datasette plugin](../../python/datasette-agent-parru/README.md) |
| **LLM workflows** | Run `open_codex_llm_session` (`parru[codex]` extra) and SecretSpec credential brokering. | [Codex integration](../../python/parru/src/parru/codex.py) |
| **Developer tools** | Sandboxed Git operations, isolated child processes, and guest file handling. | [Session API](../../python/parru/src/parru/session.py) |
| **Remote sessions** | Talk to a local `parrud` daemon over PQC QUIC (`ParrudClient`), FastMCP, and gRPC streams. | [Daemon client](../../python/parru/src/parru/daemon.py) |
| **Compiled code** | Compile `ctypes` shared libraries and Cython extensions for Wasm64 (`allow_host_compiler=True` only for trusted inputs). | [Guest build](../../guest/cpython/README.md) |
| **Interactive notebooks** | Completions, inspection, and rich `display_bundle` output (sanitize before rendering). | [`test_ipython_frontend.py`](../../python/parru/tests/test_ipython_frontend.py) |

---

## 08 · API index

### Core SDK quick reference

| Symbol | Kind | Role | Source |
| --- | --- | --- | --- |
| `parru.run(code, *, variables=None, timeout=None, memory_mb=None, ...)` | function | Run one cell in a fresh in-process session (`timeout` in seconds). | [`embedded.py`](../../python/parru/src/parru/embedded.py) |
| `parru.run_async(code, *, filename=None, **options)` | function | Async `run()` in a worker thread with active-turn cancellation. | [`embedded.py`](../../python/parru/src/parru/embedded.py) |
| `parru.prepare(code, *, timeout=None, memory_mb=None, **options)` | function | Evaluate definitions once and return a session for `.call(...)`. | [`embedded.py`](../../python/parru/src/parru/embedded.py) |
| `parru.prepare_async(code, **options)` | function | Async context manager form of `prepare()`. | [`embedded.py`](../../python/parru/src/parru/embedded.py) |
| `parru.SandboxWarmSession(...)` | class | Stateful Wasm64 REPL session (`eval_cell`, PatchFS, ACLs, snapshots, callbacks, HTTP, bundles, telemetry). | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.EvalResponse` | class | Structured cell outcome (`succeeded`, `result_repr`, `stdout`, `stderr`, `exception`, `cancelled`, `truncated`, `interpreter_reset`). | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.WarmSessionHub(...)` | class | Multi-session registry with LRU eviction and session lifecycle methods. | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.HostPatchWorkspace(...)` | class | Host-owned PatchFS channel manager (native DuckDB or in-memory test double). | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.HttpRule(...)` / `parru.HttpHeaderSecretRule(...)` | class | Declarative outbound HTTP route and host-injected header credential rule. | [`embedded.py`](../../python/parru/src/parru/embedded.py) |
| `parru.HostSecretVault` | class | Host-side secret vault backed by `secretspec >= 0.22.0` or explicit entries. | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.HostRedactionStream(...)` | class | Chunk-boundary-safe byte/text redaction stream. | [`session.py`](../../python/parru/src/parru/session.py) |
| `parru.RuntimePackageSupply` / `parru.ArtifactRegistry` | class | Tier-1 verified package/bundle supply and SHA-256 Wasm64 artifact registry. | [`uv_env.py`](../../python/parru/src/parru/uv_env.py) |
| `parru.Component` / `parru.ComponentLinker` | class | Compile, reflect on, and instantiate Wasmtime components directly. | [`component.py`](../../python/parru/src/parru/component.py) |
| `parru.encode` / `parru.decode` / `parru.open_safe_shelf` | function | Bounded TWIT v1 serialization and safe DBM shelves (no `pickle`). | [`wit_codec.py`](../../python/parru/src/parru/wit_codec.py) |
| `parru.create_mcp_server(...)` / `parru.register_mcp_tools(...)` | function | Build or extend Parru's strict `2026-07-28+` FastMCP server (`parru[mcp]`). | [`mcp_server.py`](../../python/parru/src/parru/mcp_server.py) |
| `parru.ParruTerminalFrontend` | class | Host-side terminal IPython/REPL controller over a warm session. | [`ipython_frontend.py`](../../python/parru/src/parru/ipython_frontend.py) |
| `parru.ParrudClient` / `parru.ParrudConfig` | class | Thread-safe PQC QUIC (`h3` + `moqt`) client for local `parrud`. | [`daemon.py`](../../python/parru/src/parru/daemon.py) |
| `parru.open_codex_llm_session` / `parru.run_codex_llm_cli` | function | Sandboxed `llm` + `llm-openai-via-codex` session (`parru[codex]`). | [`codex.py`](../../python/parru/src/parru/codex.py) |

### Complete `parru.__all__` export index (168 exports)

For live full-text search across every export **plus** all methods and properties on each class, open [05-parru-python.html#api](05-parru-python.html#api) locally, or inspect [`python/parru/src/parru/__init__.py`](../../python/parru/src/parru/__init__.py) directly.

<details>
<summary>Core, embedded execution &amp; sessions (49 exports — <code>__init__.py</code>, <code>_version.py</code>, <code>embedded.py</code>, <code>session.py</code>)</summary>

- **Package & version** ([`__init__.py`](../../python/parru/src/parru/__init__.py), [`_version.py`](../../python/parru/src/parru/_version.py)): `__version__`, `MIN_PYTHON_VERSION`, `check_min_python_version`
- **Embedded helpers & HTTP policy** ([`embedded.py`](../../python/parru/src/parru/embedded.py)): `run`, `run_async`, `prepare`, `prepare_async`, `HttpRule`, `HttpHeaderSecretRule`
- **Session defaults** ([`session.py`](../../python/parru/src/parru/session.py)): `DEFAULT_LINEAR_MEMORY_LIMIT_BYTES`, `DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES`, `DEFAULT_MAX_OUTPUT_BYTES`, `DEFAULT_MAX_WORKSPACE_BYTES`, `DEFAULT_TURN_TIMEOUT_MS`
- **Warm sessions & multi-session hub** ([`session.py`](../../python/parru/src/parru/session.py)): `SandboxWarmSession`, `WarmReplSession`, `WarmSessionHub`, `WarmSessionProtocolError`, `SessionErrorCode`, `ResetOptions`, `CancelDisposition`, `SessionTelemetry`, `ArenaStats`, `load_native_module`, `load_native_extension_from_path`
- **Evaluation, completions & inspection** ([`session.py`](../../python/parru/src/parru/session.py)): `EvalRequest`, `EvalResponse`, `EvalException`, `TracebackFrame`, `MimeBundleEntry`, `CompletionItem`, `CompletionKind`, `CompletionResult`, `InspectDetail`, `InspectResult`
- **PatchFS & host security boundaries** ([`session.py`](../../python/parru/src/parru/session.py)): `HostPatchWorkspace`, `PatchFsBackend`, `PatchFsDurability`, `ChannelSummary`, `ChannelDiffItem`, `ConflictSummary`, `ConflictSideSummary`, `NodeStatSummary`, `TreeEntrySummary`, `ListDirPageSummary`, `HostSecretVault`, `HostRedactionStream`, `SecretDescriptorSummary`, `SecretPolicySpec`

</details>

<details>
<summary>Secrets &amp; SecretSpec integration (9 exports — <code>secrets.py</code>)</summary>

- **Classes** ([`secrets.py`](../../python/parru/src/parru/secrets.py)): `AsPathDeliveryMode`, `SecretReportEntrySummary`, `SecretReportSummary`, `SecretSpecBackend`, `SecretSpecCallerContext`, `SecretSpecIpcInfoSummary`, `SecretSpecRuntimeConfig`
- **Functions** ([`secrets.py`](../../python/parru/src/parru/secrets.py)): `pypi_secretspec_available`, `pypi_secretspec_abi_version`

</details>

<details>
<summary>Packages, uv environments, CDN &amp; Cython/C builds (33 exports — <code>uv_bootstrap.py</code>, <code>uv_env.py</code>, <code>cython_build.py</code>)</summary>

- **Wheel resolution & verification** ([`uv_bootstrap.py`](../../python/parru/src/parru/uv_bootstrap.py)): `InstalledDistribution`, `PackageInstallResult`, `VerifiedWheelMember`, `WheelBootstrapError`, `build_verified_site_zip`, `install_packages_into_guest`, `is_inert_distlib_launcher`, `resolve_and_verify_packages`, `verify_wheel_bytes`, `verify_wheel_file`
- **Tier-1/Tier-2 environments & artifact registry** ([`uv_env.py`](../../python/parru/src/parru/uv_env.py)): `ActivatedEnvInfo`, `ArtifactRegistry`, `CdnMirror`, `PythonEnvSpec`, `RuntimePackageSupply`, `SuppliedPackage`, `UvVenvConfig`, `UvVenvInfo`, `activate_env_in_guest`, `configure_uv_venv`, `inspect_uv_venv`, `parse_parru_toml`, `parse_pep723_script`, `parse_pyproject_toml`, `parse_uv_lock`, `plan_env_subset`, `plan_runtime_supply`
- **Wasm64 Cython & C shared libraries** ([`cython_build.py`](../../python/parru/src/parru/cython_build.py)): `CompiledCythonArtifact`, `CompiledSharedLibArtifact`, `CythonToolchain`, `compile_c_shared_lib`, `compile_cython`, `discover_cython_toolchain`

</details>

<details>
<summary>Component Model &amp; WIT codec (63 exports — <code>component.py</code>, <code>wit_codec.py</code>)</summary>

- **Component Model reflection & linking** ([`component.py`](../../python/parru/src/parru/component.py)): `Component`, `ComponentError`, `ComponentFunc`, `ComponentInstance`, `ComponentLinker`, `ComponentUnavailableError`, `FuncType`, `FunctionType`, `FutureProducer`, `FutureReader`, `RecordTypes`, `ResourceHandle`, `ResourceType`, `StreamProducer`, `StreamReader`, `ValType`, `from_wit_kebab`, `names_to_intflag`, `record_to_dataclass`, `to_wit_kebab`
- **TWIT v1 constants** ([`wit_codec.py`](../../python/parru/src/parru/wit_codec.py)): `CALLBACK_MAX_BYTES`, `DEFAULT_MAX_BYTES`, `DEFAULT_MAX_DEPTH`, `DEFAULT_MAX_ITEMS`, `DEFAULT_MAX_KEY_BYTES`, `DEFAULT_MAX_SHELF_ENTRIES`
- **TWIT v1 scalar & algebraic types** ([`wit_codec.py`](../../python/parru/src/parru/wit_codec.py)): `S8`, `S16`, `S32`, `S64`, `U8`, `U16`, `U32`, `U64`, `F32`, `F64`, `Char`, `EnumValue`, `Err`, `Flags`, `Ok`, `OptionNone`, `Record`, `ResourceHandleRef`, `Result`, `Some`, `Variant`, `WitCodecError`, `WitDbmShelf`
- **TWIT v1 codecs & safe shelves** ([`wit_codec.py`](../../python/parru/src/parru/wit_codec.py)): `dataclass_to_record`, `decode`, `decode_dataclass`, `encode`, `golden_test_vectors`, `intflag_to_names`, `make_shelve_codec`, `open_safe_shelf`, `open_wit_store`, `shelve_deserializer`, `shelve_serializer`, `unwrap_primitives`, `wit_shelve_deserializer`, `wit_shelve_serializer`

</details>

<details>
<summary>MCP, IPython frontend, daemon &amp; Codex adapters (14 exports — <code>mcp_server.py</code>, <code>ipython_frontend.py</code>, <code>daemon.py</code>, <code>codex.py</code>)</summary>

- **MCP server** ([`mcp_server.py`](../../python/parru/src/parru/mcp_server.py)): `MCP_PROTOCOL_VERSION`, `create_mcp_server`, `register_mcp_tools`
- **Interactive terminal frontend** ([`ipython_frontend.py`](../../python/parru/src/parru/ipython_frontend.py)): `SUPPORTED_MAGICS`, `FrontendResult`, `ParruTerminalFrontend`
- **Local PQC QUIC daemon client** ([`daemon.py`](../../python/parru/src/parru/daemon.py)): `ParrudClient`, `ParrudConfig`, `ParrudError`
- **Codex LLM session adapter** ([`codex.py`](../../python/parru/src/parru/codex.py)): `DEFAULT_CODEX_PLUGIN_SPEC`, `CodexCliResult`, `CodexLlmConfig`, `open_codex_llm_session`, `run_codex_llm_cli`

</details>

---

## 09 · Troubleshooting

### Inspect your host installation first

Run this read-only host probe to see which Python interpreter, SDK package, native extension, and guest files are active:

```python
import sys
from pathlib import Path
import parru

print(sys.executable, sys.version)
print(parru.__version__, parru.__file__)
sdk = Path(parru.__file__).parent
print([p.name for p in sdk.glob("_native*")])
print([p.name for p in (sdk / "_guest").glob("*")])
```

### Common issues

- **Import works, but the first cell won't start.**
  Verify that the matching native extension (`_native*`), `parru_duckdb_runtime`, core guest `.wasm`, and stdlib `.zip` are all present and built from the same revision. Avoid mixing an older development build with current source: open a fresh shell and repeat [01 · Quickstart](#01--quickstart). Cold debug builds can take over a minute to compile the guest; reuse a warm session for subsequent turns.
- **A module imports on the host but fails in the guest.**
  Read the guest exception and check whether it needs native extensions. For pure-Python packages, install them into the guest with `s.install_packages(...)`. For native extensions, confirm the matching Wasm64 `dylink.0` bundle is staged and linked.
- **A write or HTTP request is denied.**
  Check the active PatchFS channel, guest path (`/inputs/**` is read-only; `/work/**` is writable by default), ACL rule order (last match wins), HTTP approval rules, and `s.http_audit_log()`. Run the [`report`](#recipe-report) recipe in a fresh session to confirm default write behavior, then grant only the exact operation your app requires.
- **A result is empty or incomplete.**
  A cell ending in an assignment succeeds with `result_repr=None`. Add a final expression if you need a return value, inspect `stdout` and `stderr` separately, and check `exception`, `cancelled`, `truncated`, `interpreter_reset`, and `s.telemetry()`. If the interpreter reset, re-initialize guest state before continuing.
