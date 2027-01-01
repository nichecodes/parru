"""Run selected examples from docs/guide/05-parru-python.html in one host process.

From the repository root, use python python/parru/examples/field_guide.py
to list the recipes. Pass one or more recipe names to try them in order.
"""

import argparse
import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

import parru


def demo_first() -> None:
    """Run a calculation."""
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


def demo_report() -> None:
    """Stage a file, deny an overwrite and export a report."""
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


def demo_review() -> None:
    """Catch a formula error."""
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


def demo_sql() -> None:
    """Query sales with SQLite."""
    query = """
import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE sales (region TEXT, amount INTEGER)')
db.executemany('INSERT INTO sales VALUES (?, ?)', rows)
db.execute('SELECT region, SUM(amount) FROM sales GROUP BY region ORDER BY region').fetchall()
"""
    r = parru.run(query, variables={"rows": [["East", 10], ["West", 15], ["East", 17]]})
    print(r.result_repr if r.succeeded else r.exception)


def demo_prepare() -> None:
    """Keep a running total."""
    code = """
sales = []
def add(amount):
    sales.append(amount)
    return sum(sales)
"""
    with parru.prepare(code, durability="ephemeral") as s:
        for amount in (10, 15, 17):
            print(s.call("add", amount).result_repr)


def demo_hub() -> None:
    """Separate two users."""
    with parru.WarmSessionHub(max_sessions=4) as hub:
        a = hub.create_session(session_id="order-a")
        b = hub.create_session(session_id="order-b")
        a.eval_cell("discount = 0.2")
        print(b.eval_cell("'discount' in globals()").result_repr)


def demo_tools() -> None:
    """Inspect and reset a guest."""
    with parru.SandboxWarmSession() as s:
        s.eval_cell("total = 42")
        print([m.text for m in s.complete("tot").matches])
        print(s.inspect("total").found)
        print(s.available_bundles())
        s.reset_state()
        print(s.eval_cell("'total' in globals()").result_repr)


def demo_branch() -> None:
    """Branch, restore and undo a restore."""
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


def demo_acl() -> None:
    """Protect a workspace file."""
    with parru.SandboxWarmSession() as s:
        s.upsert_bytes("work/locked", b"42")
        s.set_fs_acl({"/work/**": "rw", "/work/locked": "ro"})
        r = s.eval_cell("open('/work/locked', 'w')")
        print(r.succeeded, s.read_bytes("work/locked"))


def demo_patch() -> None:
    """Edit a branch in memory (host only)."""
    ws = parru.HostPatchWorkspace()
    a = ws.resolve_channel("main").channel_id
    ws.upsert_bytes(a, "work/total", b"42")
    b = ws.fork_channel(a, "draft").channel_id
    ws.splice_bytes(b, "work/total", 0, 2, b"45")
    print(ws.read_bytes(a, "work/total"), ws.read_bytes(b, "work/total"))


def demo_codec() -> None:
    """Encode and store values (host only)."""
    data = {"sales": [10, 15, 17]}
    print(parru.decode(parru.encode(data)))
    with TemporaryDirectory() as folder, parru.open_safe_shelf(Path(folder) / "demo") as shelf:
        shelf["day"] = data
        print(sum(shelf["day"]["sales"]))


def demo_callbacks() -> None:
    """Expose a function and a resource."""
    with parru.SandboxWarmSession() as s:
        s.add_func("tax", lambda cents: cents * 8 // 100)
        s.add_resource("rates", {"shipping": 500}, methods=["get"])
        r = s.eval_cell("tax(1000) + rates.get('shipping')")
        print(r.result_repr if r.succeeded else r.exception)


def demo_stream() -> None:
    """Stream batches."""

    def batches():
        yield [10, 15]
        yield [17]

    with parru.SandboxWarmSession() as s:
        s.bind_host_fn("batches", batches, streaming=True)
        r = s.eval_cell("sum(sum(batch) for batch in batches())")
        print(r.result_repr if r.succeeded else r.exception)


def demo_http() -> None:
    """Inspect HTTP policy without sending a request."""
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


def demo_redact() -> None:
    """Filter output (host only)."""
    stream = parru.HostRedactionStream(["demo-token"])
    out = stream.write_chunk(b"demo-") + stream.write_chunk(b"token!")
    print(out + stream.end_region())


def demo_pep() -> None:
    """Parse script requirements (host only)."""
    script = '# /// script\n# dependencies = ["rich"]\n# ///\n'
    metadata = parru.parse_pep723_script(script)
    if metadata is not None:
        print(metadata["dependencies"])


def demo_component() -> None:
    """Inspect the bundled dynamic component."""
    guest = Path(parru.__file__).parent / "_guest" / "parru-cpython-dyn.wasm"
    component = parru.Component.from_file(guest)
    cell = component.get_export("parru:repl/session@0.3.0", "eval-cell")
    print(cell["kind"], cell["is_async"])


def demo_mcp() -> None:
    """Discover local tools (needs the mcp extra)."""
    from fastmcp import Client

    async def explore():
        async with Client(parru.create_mcp_server(no_daemon=True)) as client:
            tools = await client.list_tools()
            print(len(tools), "tools")
            print([t.name for t in tools[:3]])
            caps = await client.read_resource("parru://capabilities")
            print(len(caps), "capability document(s)")

    asyncio.run(explore())


def demo_async() -> None:
    """Run a cell through asyncio."""

    async def main():
        r = await parru.run_async("sum(range(10))")
        print(r.result_repr)

    asyncio.run(main())


RECIPES = {
    "first": demo_first,
    "report": demo_report,
    "review": demo_review,
    "sql": demo_sql,
    "prepare": demo_prepare,
    "hub": demo_hub,
    "tools": demo_tools,
    "branch": demo_branch,
    "acl": demo_acl,
    "patch": demo_patch,
    "codec": demo_codec,
    "callbacks": demo_callbacks,
    "stream": demo_stream,
    "http": demo_http,
    "redact": demo_redact,
    "pep": demo_pep,
    "component": demo_component,
    "mcp": demo_mcp,
    "async": demo_async,
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="*", metavar="recipe")
    names = parser.parse_args().names
    if not names:
        for name, recipe in RECIPES.items():
            print(f"{name:12} {recipe.__doc__}")
        return
    for name in names:
        if name not in RECIPES:
            parser.error(f"Unknown recipe {name!r}. Choose from {', '.join(RECIPES)}.")
    for name in names:
        print(f"\n[{name}] {RECIPES[name].__doc__}", flush=True)
        RECIPES[name]()


if __name__ == "__main__":
    main()
