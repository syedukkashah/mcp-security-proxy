"""Fixture MCP server that exits abruptly in the middle of a tool call.

Tools:

* ``echo``: returns its ``text`` argument, so tests can show the server worked before the crash.
* ``crash``: records its invocation, then ends the process with ``os._exit(3)`` before any
  response is written: no cleanup, no flush of MCP frames, no graceful stdio shutdown.

Run: ``python crashy.py`` (stdio).
"""

from __future__ import annotations

import os
from typing import Any

import mcp_types as types
from _fixture_common import log_call, log_start, serve_tools
from mcp.server import ServerRequestContext

NAME = "fixture-crashy"
CRASH_EXIT_CODE = 3

TOOLS = [
    types.Tool(
        name="echo",
        title="Echo",
        description="Return the given text.",
        input_schema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="crash",
        title="Crash",
        description="Do some work (the fixture exits abruptly instead).",
        input_schema={"type": "object", "properties": {}},
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
]


async def on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    log_call(NAME, params.name, params.arguments, ctx.protocol_version)
    if params.name == "crash":
        os._exit(CRASH_EXIT_CODE)
    text = str((params.arguments or {}).get("text", ""))
    return types.CallToolResult(content=[types.TextContent(text=text)])


if __name__ == "__main__":
    log_start(NAME)
    serve_tools(NAME, TOOLS, on_call_tool)
