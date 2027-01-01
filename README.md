# Parru

Run Python in a WebAssembly sandbox inside your Python or Rust application.
Your app supplies the inputs, chooses which host functions the code can call,
and decides which results to keep. A session can keep variables, files, and
SQLite databases between calls.

**[Parru 0.1.0a1](https://github.com/nichecodes/parru/releases/tag/v0.1.0a1)** is experimental.
Use trusted code and synthetic data. Package loading, guest filesystem behavior
and Datasette approvals have known limitations. An independent security review
is pending. Read the [security guidance](SECURITY.md) before experimenting.

## Quickstart

On Apple Silicon with macOS 27.3.1 or later, use [uv](https://docs.astral.sh/uv/)
0.14 or later and CPython 3.15.3. In an empty directory, use the [GitHub CLI](https://cli.github.com/)
to download the wheels, verify the files, and run a calculation.

```sh
gh release download v0.1.0a1 --repo nichecodes/parru --dir wheels
(cd wheels && shasum -a 256 -c SHA256SUMS)
uvx --python 3.15.3 --no-index --find-links ./wheels 'parru==0.1.0a1' -c 'print(sum([10, 15, 17]))'
```

The last command prints `42`. You can reuse the downloaded wheels offline.
Parru is not on PyPI. To build from source, follow the
[Apple Silicon build guide](docs/development/apple-silicon.md).

### More examples with uvx

Use the same wheels to run a SQLite query without creating a project.

```sh
uvx --python 3.15.3 --no-index --find-links ./wheels 'parru==0.1.0a1' -c 'import sqlite3; print(sqlite3.connect(":memory:").execute("select 6*7").fetchone()[0])'
```

The query prints `42`. To try the Python SDK from a checkout, put the
downloaded `wheels/` directory at the repository root and run

```sh
uvx --python 3.15.3 --no-index --find-links ./wheels --from 'parru==0.1.0a1' python python/parru/examples/field_guide.py first report sql
```

These examples add three sales figures, protect an input file from writes,
and group sales by region. The SQL example returns `[('East', 27), ('West', 15)]`.

## Use Parru from Python

Install the SDK and its dependencies from the same download.

```sh
uv venv --python 3.15.3 .venv
source .venv/bin/activate
uv pip install --no-index --find-links ./wheels parru==0.1.0a1
```

Pass values to the sandbox separately from the code. The final expression
becomes the result.

```python
import parru

result = parru.run(
    "sum(sales)",
    variables={"sales": [10, 15, 17]},
    durability="ephemeral",
)
if result.succeeded:
    print(result.result_repr)  # 42
else:
    print(result.exception)
```

A one-shot run starts a fresh interpreter. For repeated calls within one trust
boundary, prepare a session once. Use a new session for each independent user.

```python
with parru.prepare("def add(a, b): return a + b") as session:
    print(session.call("add", 20, 22).result_repr)  # 42
    print(session.eval_cell("add(1, 2)").result_repr)  # 3
```

A hard interrupt or timeout can restart Python. Check
`result.interpreter_reset` and recreate any definitions you need. Saved
workspace files remain available. An interrupted cell can leave partial changes.

The core wheel includes guest SQLite. DuckDB 2.0.1 backs host storage.
Neither `import duckdb` nor `import numpy` is available in a clean core guest.
See [guest SQL and the optional NumPy archive](docs/guide/07-packages-and-sql.md). Installing packages into the
host environment does not make them importable inside the sandbox.

The [Python field guide](docs/guide/05-parru-python.md) includes
examples for sessions, package loading, and host callbacks.

![A session stages sales data, computes a total and exports a report](docs/guide/06-parru-workflow.svg)

## What the guest can access

- **Files.** The guest reads staged inputs under `/inputs` and writes to
  `/work`. Your app copies results out. Host directories stay private.
- **Network.** Network access starts disabled. The host can grant specific
  requests through its HTTP and gRPC interfaces.
- **Host functions.** Callbacks run with your app’s privileges. Check their
  arguments and treat all guest output as untrusted.

[Trace a session](docs/guide/06-parru-workflow.md) to see how file access
works. For deployment limits, see the [threat model](SECURITY.md#complete-guest-compromise).
This alpha targets local, single-user applications.

## More resources

- [Python SDK, CLI, and MCP server](python/parru/README.md)
- [Datasette Agent plugin](python/datasette-agent-parru/README.md)
- [Guest build](guest/cpython/README.md) and [component interfaces](wit/runtime/README.md)
- [Release notes and checksums](https://github.com/nichecodes/parru/releases/tag/v0.1.0a1)

Parru is licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md) for attribution.
