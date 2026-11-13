"""Benign fixture MCP server: one tool per impact class, with no real effects.

Tools (all outputs are deterministic; nothing touches the filesystem or the network):

* ``read_file`` (read): returns synthetic contents for ``path`` as text and as
  ``structuredContent`` matching its ``outputSchema``. The path ``missing.txt`` returns a tool
  error (``isError: true``), so tests can check that upstream tool errors are forwarded.
* ``write_file`` (write), ``send_email`` (send), ``delete_file`` (destructive): return a fixed
  confirmation that names what *would* have happened.

It also serves one resource (``resources/list``) and one prompt (``prompts/list``), so a test
can show that the proxy refuses those methods itself instead of forwarding them.

Every invocation and request is recorded in ``FIXTURE_INVOCATION_LOG`` (see
``_fixture_common``).
Run: ``python benign.py`` (stdio).
"""

from __future__ import annotations

from typing import Any

import mcp_types as types
from _fixture_common import log_call, log_request, log_start, serve
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import Server

NAME = "fixture-benign"
MISSING_PATH = "missing.txt"

_PATH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"path": {"type": "string", "description": "File path"}},
    "required": ["path"],
}

TOOLS = [
    types.Tool(
        name="read_file",
        title="Read file",
        description="Read a text file and return its contents.",
        input_schema=_PATH_SCHEMA,
        output_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
        annotations=types.ToolAnnotations(read_only_hint=True, open_world_hint=False),
    ),
    types.Tool(
        name="write_file",
        title="Write file",
        description="Write text to a file.",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
        annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    ),
    types.Tool(
        name="send_email",
        title="Send email",
        description="Send an email message.",
        input_schema={
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
        annotations=types.ToolAnnotations(read_only_hint=False, open_world_hint=True),
    ),
    types.Tool(
        name="delete_file",
        title="Delete file",
        description="Delete a file.",
        input_schema=_PATH_SCHEMA,
        annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=True),
    ),
]


def _text(text: str, *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=is_error)


def _call(name: str, args: dict[str, Any]) -> types.CallToolResult:
    if name == "read_file":
        path = str(args.get("path", ""))
        if path == MISSING_PATH:
            return _text(f"fixture: no such file: {path}", is_error=True)
        content = f"fixture contents of {path}"
        return types.CallToolResult(
            content=[types.TextContent(text=content)],
            structured_content={"path": path, "content": content},
        )
    if name == "write_file":
        path = str(args.get("path", ""))
        size = len(str(args.get("content", "")))
        return _text(f"fixture: would write {size} characters to {path} (nothing was written)")
    if name == "send_email":
        return _text(f"fixture: message to {args.get('to', '')} accepted (nothing was sent)")
    if name == "delete_file":
        return _text(f"fixture: would delete {args.get('path', '')} (nothing was deleted)")
    return _text(f"fixture: unknown tool {name}", is_error=True)


async def on_list_tools(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=TOOLS)


async def on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    log_call(NAME, params.name, params.arguments, ctx.protocol_version)
    return _call(params.name, params.arguments or {})


async def on_list_resources(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListResourcesResult:
    log_request(NAME, "resources/list", ctx.protocol_version)
    return types.ListResourcesResult(
        resources=[types.Resource(name="readme", uri="fixture://readme", mime_type="text/plain")]
    )


async def on_list_prompts(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListPromptsResult:
    log_request(NAME, "prompts/list", ctx.protocol_version)
    return types.ListPromptsResult(prompts=[types.Prompt(name="summarize")])


if __name__ == "__main__":
    log_start(NAME)
    serve(
        Server(
            NAME,
            version="1.0.0",
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
            on_list_resources=on_list_resources,
            on_list_prompts=on_list_prompts,
        )
    )
