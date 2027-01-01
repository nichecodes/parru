# Parru Python SDK

Use `parru.run()` for a single calculation and `SandboxWarmSession` when cells
share memory or files. Open the [Python field guide](../../docs/guide/05-parru-python.md) or follow a [worked example](../../docs/guide/06-parru-workflow.md).

## Development & test setup

[Install the SDK](../../README.md#use-parru-from-python) or follow the
[native build instructions](../../docs/development/apple-silicon.md).
From the repository root, run `python python/parru/examples/field_guide.py`
to list the examples. Try `first report sql` or `mcp` as arguments.

## What the embedding application must enforce

Scope data and callbacks to each session. Keep secrets and authorization in the
host. Review [the security model](../../SECURITY.md) before connecting external
services. In an ephemeral session, `/work` is a virtual guest directory. To keep
a file, read it with `session.read_bytes("work/report.txt")` and save it to a
host path before the session closes.
