"""Exercise Parru's sole MCP 2026-07-28 server (`parru.mcp_server`) over stdio.

Run with:
    uv run --locked python python/parru/examples/mcp_smoke.py
"""

import asyncio
import json
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from parru._version import __version__
from parru.mcp_server import MCP_PROTOCOL_VERSION


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def main() -> None:
    transport = StdioTransport(
        command=sys.executable,
        args=["-m", "parru.mcp_server", "--no-daemon"],
    )
    checks: list[str] = []
    async with Client(transport, timeout=60) as client:
        tools = await client.list_tools()
        resources = await client.list_resources()
        tool_names = {tool.name for tool in tools}
        require("parru_session_create" in tool_names, "Missing session create tool")
        require("parru_eval_cell" in tool_names, "Missing eval cell tool")
        require(
            [str(resource.uri) for resource in resources] == ["parru://capabilities"],
            f"Unexpected resources: {resources}",
        )
        contents = await client.read_resource("parru://capabilities")
        text = getattr(contents[0], "text", "")
        capabilities = json.loads(text)
        require(
            capabilities["mcp_protocol_version"] == MCP_PROTOCOL_VERSION,
            f"Unexpected MCP version: {capabilities}",
        )
        require(capabilities["version"] == __version__, f"Unexpected version: {capabilities}")
        require(capabilities["sandbox_only"] is True, "Expected sandbox_only=True")
        require(capabilities["host_exec_eval"] is False, "Expected host_exec_eval=False")
        require(
            capabilities["min_python_version"] == "3.15.3",
            "Expected min_python_version 3.15.3",
        )
        checks.append("MCP 2026-07-28 discovery and capabilities")

        session = await client.call_tool("parru_session_create", {})
        require(
            not session.is_error and bool(session.structured_content), "Session creation failed"
        )
        session_id = (session.structured_content or {})["session_id"]
        try:
            for code, expected in [("total = 40\ntotal", "40"), ("total + 2", "42")]:
                result = await client.call_tool(
                    "parru_eval_cell", {"session_id": session_id, "code": code}
                )
                cell = result.structured_content or {}
                require(cell.get("succeeded") is True, "Guest execution failed")
                require(cell.get("result_repr") == expected, "Unexpected guest result")
            checks.append("State across two Python cells")
        finally:
            closed = await client.call_tool("parru_close_session", {"session_id": session_id})
            require((closed.structured_content or {}).get("closed") is True, "Session close failed")
        checks.append("Session shutdown")

    print(json.dumps({"status": "passed", "checks": checks}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
