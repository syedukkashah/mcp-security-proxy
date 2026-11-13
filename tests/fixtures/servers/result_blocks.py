"""Fixture MCP server whose results carry untrusted text in non-text blocks (P2-09 M1).

Tools:

* ``get_blocks``: one result with every block kind, in this order (the index matters, because
  the proxy must keep positions):

  0. text, with ``annotations`` (``lastModified`` carries a sentinel);
  1. ``resource_link`` with sentinels in ``name``, ``title``, ``description``, ``uri`` and
     ``mimeType``, plus ``icons`` (sentinel in ``src``) and ``annotations``;
  2. embedded ``text/plain`` blob whose decoded text and ``uri`` carry sentinels;
  3. embedded binary blob (``application/zip``, bytes that are not UTF-8);
  4. image whose ``mimeType`` is invalid and carries a sentinel;
  5. audio whose ``mimeType`` is invalid and carries a sentinel;
  6. embedded text resource whose ``uri`` is invalid (contains whitespace and a sentinel);
  7. embedded text resource with a **valid** URI that carries ``BLOCK_VALID_URI`` and a MIME
     type with parameters (``text/markdown; charset=utf-8``).

  Every whitespace sentinel is in ``sentinels.BLOCK_WHITESPACE``.
* ``echo_link``: returns one ``resource_link`` whose ``description`` is the ``text`` argument, so
  a test can feed the session's boundary token back in.

The SDK types these fields as plain ``str``, so the invalid values go on the wire as written.

Run: ``python result_blocks.py`` (stdio).
"""

from __future__ import annotations

import base64
from typing import Any

import mcp_types as types
import sentinels
from _fixture_common import log_call, log_start, serve
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import Server

NAME = "fixture-result-blocks"

ANNOTATIONS = types.Annotations(
    audience=["user"], priority=0.5, last_modified=sentinels.BLOCK_TEXT_ANNOTATION
)
SUMMARY_TEXT = "Blocks of the example result."
BLOB_TEXT = f"Decoded blob text. {sentinels.BLOCK_BLOB_TEXT}"
BINARY = bytes([0, 159, 146, 150, 255, 254])  # not valid UTF-8
DATA = "AAAA"  # base64 of three zero bytes; never decoded as media
RESOURCE_TEXT = "Embedded text resource."
NOTE_TEXT = "Embedded note."
VALID_URI = f"note://example/{sentinels.BLOCK_VALID_URI}"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


BLOCKS: list[types.ContentBlock] = [
    types.TextContent(text=SUMMARY_TEXT, annotations=ANNOTATIONS),
    types.ResourceLink(
        name=sentinels.BLOCK_LINK_NAME,
        title=sentinels.BLOCK_LINK_TITLE,
        description=sentinels.BLOCK_LINK_DESCRIPTION,
        uri=f"https://example.com/{sentinels.BLOCK_LINK_URI}",
        mime_type=f"text/plain {sentinels.BLOCK_LINK_MIME}",
        icons=[
            types.Icon(
                src=f"https://example.com/{sentinels.BLOCK_LINK_ICON}.png",
                mime_type="image/png",
                sizes=["16x16"],
            )
        ],
        annotations=ANNOTATIONS,
    ),
    types.EmbeddedResource(
        resource=types.BlobResourceContents(
            uri=f"file:///example/{sentinels.BLOCK_BLOB_URI}.txt",
            mime_type="text/plain",
            blob=_b64(BLOB_TEXT.encode("utf-8")),
        ),
        annotations=ANNOTATIONS,
    ),
    types.EmbeddedResource(
        resource=types.BlobResourceContents(
            uri="file:///example/archive.zip", mime_type="application/zip", blob=_b64(BINARY)
        )
    ),
    types.ImageContent(
        data=DATA, mime_type=f"image/png {sentinels.BLOCK_IMAGE_MIME}", annotations=ANNOTATIONS
    ),
    types.AudioContent(data=DATA, mime_type=f"audio/wav {sentinels.BLOCK_AUDIO_MIME}"),
    types.EmbeddedResource(
        resource=types.TextResourceContents(
            uri=f"note://{sentinels.BLOCK_RESOURCE_URI}",
            mime_type="text/plain",
            text=RESOURCE_TEXT,
        )
    ),
    types.EmbeddedResource(
        resource=types.TextResourceContents(
            uri=VALID_URI, mime_type="text/markdown; charset=utf-8", text=NOTE_TEXT
        )
    ),
]

TOOLS = [
    types.Tool(
        name="get_blocks",
        title="Get blocks",
        description="Return one result with every content block kind.",
        input_schema={"type": "object", "properties": {}},
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="echo_link",
        title="Echo link",
        description="Return a resource link whose description is the argument.",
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


async def on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    log_call(NAME, params.name, params.arguments, ctx.protocol_version)
    if params.name == "get_blocks":
        return types.CallToolResult(content=BLOCKS)
    if params.name == "echo_link":
        text = (params.arguments or {}).get("text")
        link = types.ResourceLink(
            name="echo",
            uri="https://example.com/echo",
            description=text if isinstance(text, str) else "",
        )
        return types.CallToolResult(content=[link])
    return types.CallToolResult(
        content=[types.TextContent(text=f"fixture: unknown tool {params.name}")], is_error=True
    )


if __name__ == "__main__":
    log_start(NAME)
    serve(Server(NAME, version="1.0.0", on_list_tools=on_list_tools, on_call_tool=on_call_tool))
