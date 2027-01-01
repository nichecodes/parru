# Parru DuckDB runtime

This companion package locates and checks the DuckDB 2.0.1 shared library used
by the native host. The library must match the [ABI manifest](src/parru_duckdb_runtime/DUCKDB_ABI.json).
The [quickstart](../../README.md#quickstart) downloads this wheel alongside the SDK.
For local builds, follow the [Apple Silicon guide](../../docs/development/apple-silicon.md).
