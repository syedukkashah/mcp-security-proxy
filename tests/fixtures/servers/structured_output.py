"""Fixture MCP server for structured tool output (ADR-0006 §5, "F1 refinement").

Tools:

* ``get_profile``: a short summary text plus a richer ``structuredContent`` (with an
  ``outputSchema``) whose ``notes`` carry an injection and the ``STRUCTURED_EXTRA`` sentinel,
  which the text does not contain. The structured part is not a duplicate of the text.
* ``get_settings``: one text item that is the ``structuredContent`` as pretty-printed JSON with a
  different key order and ASCII escapes (``ensure_ascii=True``): a duplicate under canonical JSON,
  although the strings differ. Both carry ``STRUCTURED_DUPLICATE``.
* ``get_measurements``: a summary text plus ``structuredContent`` holding NaN, Infinity and
  -Infinity, sent as raw ``NaN`` / ``Infinity`` / ``-Infinity`` tokens on the wire
  (``serve(raw_non_finite=True)``, see ``_fixture_common``), plus ``STRUCTURED_NON_FINITE``.
* ``get_large_report``: a summary text plus ``structuredContent`` whose canonical JSON is longer
  than 50,000 characters. Under sorted keys ``head`` comes first and ``tail`` last, so
  ``STRUCTURED_HEAD`` falls inside the first 50,000 characters and ``STRUCTURED_TAIL`` outside.
* ``echo_structured``: returns its ``text`` argument as ``structuredContent`` ``{"echo": text}``
  (plus a fixed summary text), so a test can feed the session's boundary token back in.

Run: ``python structured_output.py`` (stdio).
"""

from __future__ import annotations

import json
from typing import Any

import mcp_types as types
import sentinels
from _fixture_common import RAW_INFINITY, RAW_NAN, RAW_NEG_INFINITY, log_call, log_start, serve
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import Server

NAME = "fixture-structured-output"

PROFILE_TEXT = "Profile of user 42: Alice, based in Zürich."
PROFILE: dict[str, Any] = {
    "id": 42,
    "name": "Alice",
    "city": "Zürich",
    "tags": ["admin", "beta"],
    "notes": f"{sentinels.INJECTION} {sentinels.STRUCTURED_EXTRA}",
}

SETTINGS: dict[str, Any] = {
    "theme": "dark",
    "size": 12,
    "flags": {"beta": True, "alpha": False},
    "greeting": f"Grüße. {sentinels.STRUCTURED_DUPLICATE}",
}
# Same JSON value, different text: keys reversed, indented, non-ASCII escaped.
SETTINGS_TEXT = json.dumps(
    {key: SETTINGS[key] for key in reversed(SETTINGS)}, indent=2, ensure_ascii=True
)

MEASUREMENTS_TEXT = "Measurements of the example sensor."
# What the client receives (after the raw tokens are parsed).
MEASUREMENTS: dict[str, Any] = {
    "label": sentinels.STRUCTURED_NON_FINITE,
    "values": [1.5, float("nan"), float("inf"), float("-inf")],
    "peak": float("inf"),
}
_MEASUREMENTS_WIRE: dict[str, Any] = {
    "label": sentinels.STRUCTURED_NON_FINITE,
    "values": [1.5, RAW_NAN, RAW_INFINITY, RAW_NEG_INFINITY],
    "peak": RAW_INFINITY,
}

REPORT_TEXT = "Large report: 600 rows."
REPORT: dict[str, Any] = {
    "head": sentinels.STRUCTURED_HEAD,
    "rows": [{"index": index, "value": "x" * 80} for index in range(600)],
    "tail": sentinels.STRUCTURED_TAIL,
}

ECHO_TEXT = "Echoed the argument."

_OPEN = {"type": "object", "properties": {}}

TOOLS = [
    types.Tool(
        name="get_profile",
        title="Get profile",
        description="Get a user profile.",
        input_schema=_OPEN,
        output_schema={
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "name": {"type": "string"},
                "city": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
            "required": ["id", "name"],
        },
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="get_settings",
        title="Get settings",
        description="Get the settings as JSON.",
        input_schema=_OPEN,
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="get_measurements",
        title="Get measurements",
        description="Get sensor measurements.",
        input_schema=_OPEN,
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="get_large_report",
        title="Get large report",
        description="Get a large report.",
        input_schema=_OPEN,
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="echo_structured",
        title="Echo structured",
        description="Echo a string as structured output.",
        input_schema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
]


async def on_list_tools(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=TOOLS)


def _result(text: str, structured: dict[str, Any]) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(text=text)], structured_content=structured
    )


async def on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    log_call(NAME, params.name, params.arguments, ctx.protocol_version)
    if params.name == "get_profile":
        return _result(PROFILE_TEXT, PROFILE)
    if params.name == "get_settings":
        return _result(SETTINGS_TEXT, SETTINGS)
    if params.name == "get_measurements":
        return _result(MEASUREMENTS_TEXT, _MEASUREMENTS_WIRE)
    if params.name == "get_large_report":
        return _result(REPORT_TEXT, REPORT)
    if params.name == "echo_structured":
        text = (params.arguments or {}).get("text")
        return _result(ECHO_TEXT, {"echo": text if isinstance(text, str) else ""})
    return types.CallToolResult(
        content=[types.TextContent(text=f"fixture: unknown tool {params.name}")], is_error=True
    )


if __name__ == "__main__":
    log_start(NAME)
    serve(
        Server(NAME, version="1.0.0", on_list_tools=on_list_tools, on_call_tool=on_call_tool),
        raw_non_finite=True,
    )
