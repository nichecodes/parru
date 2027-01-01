"""Package CLI dispatcher for `python -m parru`."""

import sys
lazy from collections.abc import Sequence

from parru.ipython_frontend import main as ipython_main


def mcp_main(argv: list[str] | None = None) -> None:
    """Lazy entrypoint for the optional `parru[mcp]` FastMCP server."""
    from parru.mcp_server import main as _mcp_main

    _mcp_main(argv=argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "mcp":
        mcp_main(args[1:])
        return 0
    if args and args[0] == "ipython":
        return ipython_main(args[1:])
    if args and args[0] == "llm":
        from parru.codex import main_cli as codex_llm_main

        return codex_llm_main(args[1:])
    if args and args[0] == "run":
        args.pop(0)
        if not args:
            sys.stderr.write("parru run requires SCRIPT or -c CODE\n")
            return 2
        return ipython_main(args, package_cli=True, require_target=True)
    return ipython_main(args, package_cli=True)


if __name__ == "__main__":
    raise SystemExit(main())
