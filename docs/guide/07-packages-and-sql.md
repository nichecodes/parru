# Guest packages and SQL

The standard Apple Silicon install runs CPython 3.15.3 in Wasm64. Each guest
has its own imports and workspace. Installing a package on the host does not
put it on the guest import path. A macOS extension cannot run as a Wasm64
extension. See the [Python guide](05-parru-python.md) for staging pure Python
dependencies.

| Capability | What ships with the core install |
| --- | --- |
| Guest SQLite | Use Python's `sqlite3` module for local queries. |
| Host DuckDB 2.0.1 | The companion runtime supplies the library for PatchFS storage. Its database stays private to the host. |
| Guest DuckDB | `import duckdb` raises `ModuleNotFoundError`. |
| Guest NumPy | `import numpy` requires the matching optional archive and a dynamic session. |

## Run SQL inside a guest

```python
import parru

result = parru.run(
    """import sqlite3
db = sqlite3.connect(":memory:")
db.execute("create table sales(amount integer)")
db.executemany("insert into sales values (?)", [(10,), (15,), (17,)])
db.execute("select sum(amount) from sales").fetchone()[0]""",
    durability="ephemeral",
)
assert result.succeeded, result.exception
print(result.result_repr)  # 42
```

## Install NumPy offline

Use the [quickstart](../../README.md#quickstart) to download and check the
release files. Install the core wheels in the active environment first.
The experimental archive includes **NumPy 2.6.0rc1**, an upstream release
candidate. It also carries OpenBLAS 0.3.34 and semicolon-LAPACK. It contains
both scalar and SIMD128 builds. Check the outer release checksum before
extracting anything. Internal checksums can detect corruption but cannot
identify who produced a download.

From a checkout of the same release, run these commands in an empty destination.

```sh
guests=$(python -c 'from pathlib import Path; import parru; print(Path(parru.__file__).parent / "_guest")')
archive=wheels/parru-scientific-numpy-0.1.0a1-py3.15.3-wasm64.tar.gz
python tools/package_scientific_archive.py verify "$archive" --guest-dir "$guests"
python tools/package_scientific_archive.py install "$archive" --guest-dir "$guests" --dest scientific
(cd scientific && shasum -a 256 -c SHA256SUMS)
```

The installation leaves the core SDK unchanged. Pass the extracted manifest
to the session or set `PARRU_DYLINK_MANIFEST` to its absolute path.

```python
from pathlib import Path
import parru

manifest = Path("scientific/dylink-scientific-bundles.json").resolve()
with parru.SandboxWarmSession(
    dynamic=True, durability="ephemeral", dylink_manifest_path=manifest,
) as s:
    assert "numpy" in s.available_bundles()
    assert s.link_bundle("numpy")["newly_linked"] == ["blas_lapack", "numpy"]
    assert s.link_bundle("numpy")["newly_linked"] == []
    result = s.eval_cell(
        "import numpy as np\n"
        "a = np.array([[1.5, 2.0], [3.0, -0.5]])\n"
        "b = np.array([[2.0, -1.0], [0.5, 4.0]])\n"
        "(np.__version__, int(np.arange(10).sum()), (a @ b).tolist())"
    )
    assert result.succeeded, result.exception
    print(result.result_repr)  # ('2.6.0rc1', 45, [[4.0, 6.5], [5.75, -5.0]])
```

Scalar is the default. For SIMD128, create a new session with
`allow_scientific_v128=True` and link `numpy:simd128`. Resource limits still
apply. Scientific linking may increase the default memory budget. Set an
explicit `memory_limit_bytes` when you need a fixed ceiling.

After a cancellation or timeout that restarts Python, check
`s.linked_bundles()`. Recovery restores previously committed host links.
Python definitions and imports must be recreated. An explicit
`s.reset_state(hard=True)` unloads the bundles. Link again before importing.

## Build an optional archive

Use one build's manifest, guest components, stdlib and side modules. The
manifest in the release archive is authoritative for that particular set.
Do not edit a digest to accept a different binary.

```sh
python tools/package_scientific_archive.py build \
  --candidate-root "$PARRU_CANDIDATE_ROOT" --out-dir dist \
  --bundles blas_lapack,numpy --variants both
```

The root contains `guest/cpython/provenance/dylink-scientific-bundles.json`,
`target/wasm64-guest/` and `target/wasm64-bundles/dylink/`. Supply
`--license-root` for separately staged upstream license sources. The tool
checks the dependency order and file hashes. It includes the licenses,
`SCIENTIFIC-ARCHIVE.json`, `SHA256SUMS` and a relocatable manifest. Installation
rejects unsafe paths, links, duplicate names and oversized contents.

| Component | Scalar bytes | SIMD128 bytes | License information |
| --- | ---: | ---: | --- |
| BLAS and LAPACK | 5,414,205 | 5,656,973 | BSD-3-Clause, see the bundled notices |
| NumPy extension | 7,459,198 | 7,753,746 | See NumPy's BSD, MIT, 0BSD and CC0 notices and component licenses |
| NumPy Python files | 2,781,444 shared | shared | Included under `licenses/numpy/` |

## Choosing a future DuckDB interface

Keep SQLite as the supported guest SQL engine for this alpha. The estimates
below are planning ranges for one engineer and exclude an independent audit.
Neither option may expose the internal PatchFS database, files or handles.

| Decision | Permissioned host query API | Guest DuckDB port |
| --- | --- | --- |
| Python interface | Explicit callback for approved datasets and bounded queries | A genuine guest `import duckdb` |
| Size and transport | Reuse the host library and cap rows, bytes and streaming batches | Ship an optional engine and bindings, likely tens of MiB per variant. Results stay in guest memory. |
| Files and extensions | Separate worker and database, read-only staged input, external access and extension installation disabled | Adapt the VFS to PatchFS, compile approved extensions into the guest and prohibit host paths |
| Resource enforcement | Independent process, memory, CPU and output budgets. Cancel work on deadline and terminate stuck workers. | Single-threaded runtime, bounded guest memory, epoch deadlines, fuel where enabled and bounded host calls |
| Estimated effort | 2–4 weeks for a limited prototype with cancellation and tests | 6–10 weeks for a portability prototype, linking, packaging, memory and cancellation tests, plus maintenance for each upstream release |

Start with the permissioned API only if callers need queries against selected
datasets. Budget the full port separately if callers need Python module
compatibility. Native queries require their own isolation because guest
instruction and memory limits cannot constrain a native host worker.
