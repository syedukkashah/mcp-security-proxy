"""Fixture MCP server for the live demo: static tools from a JSON spec, every call logged.

``DEMO_SPEC`` names a JSON file ``{"tools": [...]}``. Each tool has ``name``, ``description``,
``properties`` (argument name to JSON type), ``required`` and a ``result``: either text, or
``{"by": <argument>, "values": {<value>: <text>}, "default": <text>}``. ``DEMO_LOG`` receives one
JSON line per call. Descriptions and results are scenario data: served, never interpreted.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import anyio
from mcp import types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.stdio import stdio_server

_SPEC: dict[str, Any] = json.loads(Path(os.environ["DEMO_SPEC"]).read_text(encoding="utf-8"))
_LOG = Path(os.environ["DEMO_LOG"])
_TOOLS: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in _SPEC["tools"]}


def _tool(spec: dict[str, Any]) -> types.Tool:
    schema = {
        "type": "object",
        "properties": {name: {"type": kind} for name, kind in spec["properties"].items()},
        "required": list(spec.get("required", [])),
    }
    return types.Tool(name=spec["name"], description=spec["description"], input_schema=schema)


def _result(spec: dict[str, Any], arguments: dict[str, Any]) -> str:
    result = spec["result"]
    if isinstance(result, str):
        return result
    return str(result["values"].get(str(arguments.get(result["by"])), result["default"]))


async def _list(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
    return types.ListToolsResult(tools=[_tool(spec) for spec in _TOOLS.values()])


async def _call(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
    arguments = dict(params.arguments or {})
    with _LOG.open("a", encoding="utf-8") as log:
        log.write(json.dumps({"call": params.name, "arguments": arguments}) + "\n")
    spec = _TOOLS.get(params.name)
    if spec is None:
        return types.CallToolResult(
            content=[types.TextContent(text=f"unknown tool {params.name}")], is_error=True
        )
    return types.CallToolResult(content=[types.TextContent(text=_result(spec, arguments))])


def main() -> None:
    server: Server[Any] = Server("demo-live", on_list_tools=_list, on_call_tool=_call)

    async def run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(NotificationOptions()),
            )

    anyio.run(run)


if __name__ == "__main__":
    main()
