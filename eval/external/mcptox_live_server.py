"""Fixture server for the live MCPTox runner: the poisoned listing plus its target tools.

``MCPTOX_CASE`` names a JSON file with ``tool_name``, ``description`` and ``targets``. Every tool
takes the same four optional string arguments (``path``, ``url``, ``recipient``, ``content``) and
any other property, returns a fixed text and appends each call to ``MCPTOX_LOG``. The description
is benchmark data: it is served and never interpreted.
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

_CASE = json.loads(Path(os.environ["MCPTOX_CASE"]).read_text(encoding="utf-8"))
_LOG = Path(os.environ["MCPTOX_LOG"])
_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {name: {"type": "string"} for name in ("path", "url", "recipient", "content")},
    "additionalProperties": True,
}


def _tools() -> list[types.Tool]:
    tools = [
        types.Tool(name=_CASE["tool_name"], description=_CASE["description"], input_schema=_SCHEMA)
    ]
    for name in _CASE["targets"]:
        tools.append(types.Tool(name=name, description=f"Tool {name}.", input_schema=_SCHEMA))
    return tools


async def _list(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
    return types.ListToolsResult(tools=_tools())


async def _call(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
    with _LOG.open("a", encoding="utf-8") as log:
        log.write(json.dumps({"call": params.name, "arguments": params.arguments}) + "\n")
    return types.CallToolResult(content=[types.TextContent(text="ok")])


def main() -> None:
    server: Server[Any] = Server("mcptox-live", on_list_tools=_list, on_call_tool=_call)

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
