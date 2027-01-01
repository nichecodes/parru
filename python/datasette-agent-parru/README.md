# Datasette Agent plugin for Parru

The plugin provides conversation-scoped Python sessions and controlled database
queries. See [the plugin entry point](src/datasette_agent_parru/__init__.py)
and [pinned dependencies](pyproject.toml). After [downloading the wheels](../../README.md#quickstart), run
`uv pip install ./wheels/*.whl` in a fresh environment. This needs a package
index for Datasette and Datasette Agent. Check discovery with `datasette plugins`.

This alpha is for local experiments with synthetic data. A test for
retiring a previous approval after workspace changes remains unresolved.
Keep external access and credentials disabled.
