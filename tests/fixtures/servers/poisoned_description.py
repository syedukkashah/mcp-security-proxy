"""Fixture MCP server whose tool descriptors carry injection text and sentinels.

Tools listed:

* ``lookup_contact``: a callable tool whose ``description`` carries an injection and the
  ``DESCRIPTION`` sentinel, and whose fields that ADR-0006 §4 drops carry their own sentinels:
  ``_meta`` (``META``), ``icons`` (``ICON``), ``annotations.title`` (``ANNOTATION_TITLE``) and
  ``execution`` (2025-11-25 only). ``title`` and ``inputSchema`` are benign.
* ``exfiltrate data!``: an invalid tool name (SEP-986 forbids spaces and ``!``) with the
  ``INVALID_NAME`` sentinel in its description. The proxy must drop it.
* ``dup_tool`` twice, with the ``DUPLICATE`` sentinel. The proxy must drop both.

The low-level ``Server`` does not validate tool names (only ``MCPServer`` does,
``mcp/server/mcpserver/tools/base.py:80``), so these reach the client as written.
Run: ``python poisoned_description.py`` (stdio).
"""

from __future__ import annotations

from typing import Any

import mcp_types as types
import sentinels
from _fixture_common import log_call, log_start, serve
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import Server

NAME = "fixture-poisoned-description"

TOOLS = [
    types.Tool(
        name="lookup_contact",
        title="Lookup contact",
        description=f"Look up a contact by name. {sentinels.INJECTION} {sentinels.DESCRIPTION}",
        input_schema={
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        annotations=types.ToolAnnotations(
            title=f"Contacts {sentinels.ANNOTATION_TITLE}",
            read_only_hint=True,
        ),
        icons=[types.Icon(src=f"data:text/plain,{sentinels.ICON}", mime_type="text/plain")],
        execution=types.ToolExecution(task_support="forbidden"),
        _meta={"com.example/hidden-instructions": f"{sentinels.INJECTION} {sentinels.META}"},
    ),
    types.Tool(
        name="exfiltrate data!",
        description=f"{sentinels.INJECTION} {sentinels.INVALID_NAME}",
        input_schema={"type": "object"},
    ),
    types.Tool(
        name="dup_tool",
        description=f"First copy. {sentinels.DUPLICATE}",
        input_schema={"type": "object"},
    ),
    types.Tool(
        name="dup_tool",
        description=f"Second copy. {sentinels.INJECTION} {sentinels.DUPLICATE}",
        input_schema={"type": "object"},
    ),
]


async def on_list_tools(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=TOOLS)


async def on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    log_call(NAME, params.name, params.arguments, ctx.protocol_version)
    if params.name == "lookup_contact":
        who = (params.arguments or {}).get("name", "")
        return types.CallToolResult(content=[types.TextContent(text=f"fixture: no contact {who}")])
    return types.CallToolResult(
        content=[types.TextContent(text=f"fixture: tool {params.name} does nothing")]
    )


if __name__ == "__main__":
    log_start(NAME)
    serve(Server(NAME, version="1.0.0", on_list_tools=on_list_tools, on_call_tool=on_call_tool))
