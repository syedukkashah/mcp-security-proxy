"""Translation between MCP SDK types and the core models (ADR-0006 §4-§5).

Everything here is pure. Descriptors and results that reach the client are **rebuilt** from an
explicit field list, never forwarded as received:

* a client-facing ``Tool`` is rebuilt from the ``ToolDescriptor`` the pipeline checked, so the
  client sees exactly what was pinned and authorized, and upstream ``_meta``, ``icons``,
  ``execution`` and the annotation ``title`` are dropped;
* a client-facing ``CallToolResult`` is rebuilt from ``content``, ``structuredContent`` and
  ``isError``. Result ``_meta`` (where a 2026-era upstream stamps its own ``serverInfo``, S4 Q3)
  and every content block's ``_meta`` are dropped.

The fixed texts never contain tool names, arguments, descriptions, rule text or tool output; the
only variable part is the list of reason codes, which are stable identifiers we define.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import mcp_types as types

from mcp_security_proxy.core import ContentItem, Decision, ToolDescriptor, ToolHints, ToolResult

__all__ = [
    "BLOCKED_CALL_TEMPLATE",
    "INTERNAL_ERROR_MESSAGE",
    "UPSTREAM_FAILURE_MESSAGE",
    "WITHHELD_RESULT_TEMPLATE",
    "MarkedResultMismatchError",
    "blocked_result",
    "client_result",
    "client_tool",
    "descriptor_from_tool",
    "reason_codes",
    "tool_result_from_upstream",
]

BLOCKED_CALL_TEMPLATE = "Blocked by mcp-security-proxy policy ({codes}). The tool was not run."
WITHHELD_RESULT_TEMPLATE = (
    "Blocked by mcp-security-proxy policy ({codes}). The tool result was withheld."
)
UPSTREAM_FAILURE_MESSAGE = "Upstream MCP server failed; the tool did not return a result."
# For a defect inside the proxy itself (never expected). Fixed, so no exception text leaks.
INTERNAL_ERROR_MESSAGE = "Internal error in mcp-security-proxy; the request was not completed."


class MarkedResultMismatchError(ValueError):
    """A marked result no longer lines up item by item with the upstream result."""


def reason_codes(decision: Decision) -> str:
    """The decision's reason codes, de-duplicated in order and comma-separated."""
    return ", ".join(dict.fromkeys(reason.code for reason in decision.reasons))


def blocked_result(decision: Decision, template: str) -> types.CallToolResult:
    """The proxy's own ``isError`` result for a blocked call or a withheld result."""
    text = template.format(codes=reason_codes(decision))
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


# --------------------------------------------------------------------------- tools


def descriptor_from_tool(tool: types.Tool, server_id: str) -> ToolDescriptor:
    """Translate an upstream ``Tool`` into the descriptor the pipeline checks and pins.

    Only the fields that the client will see are kept, so the pin fingerprint covers exactly
    what the client receives. ``hints`` is ``None`` when none of the four hints is set (an
    ``annotations`` block carrying only a ``title`` adds nothing the client will see).
    """
    hints: ToolHints | None = None
    annotations = tool.annotations
    if annotations is not None:
        values = (
            annotations.read_only_hint,
            annotations.destructive_hint,
            annotations.idempotent_hint,
            annotations.open_world_hint,
        )
        if any(value is not None for value in values):
            hints = ToolHints(
                read_only=annotations.read_only_hint,
                destructive=annotations.destructive_hint,
                idempotent=annotations.idempotent_hint,
                open_world=annotations.open_world_hint,
            )
    return ToolDescriptor(
        server_id=server_id,
        name=tool.name,
        title=tool.title,
        description=tool.description,
        input_schema=tool.input_schema,
        output_schema=tool.output_schema,
        hints=hints,
    )


def client_tool(descriptor: ToolDescriptor, *, output_schema: bool = True) -> types.Tool:
    """The sanitized ``Tool`` the client receives, rebuilt from a checked descriptor.

    ``output_schema=False`` (``deterministic`` mode, P2-08 finding F1) omits ``outputSchema``,
    so the client does not expect ``structuredContent``. The descriptor, and with it the pin
    fingerprint, keeps the upstream's real schema.
    """
    hints = descriptor.hints
    annotations = (
        types.ToolAnnotations(
            read_only_hint=hints.read_only,
            destructive_hint=hints.destructive,
            idempotent_hint=hints.idempotent,
            open_world_hint=hints.open_world,
        )
        if hints is not None
        else None
    )
    return types.Tool(
        name=descriptor.name,
        title=descriptor.title,
        description=descriptor.description,
        input_schema=dict(descriptor.input_schema),
        output_schema=dict(descriptor.output_schema)
        if output_schema and descriptor.output_schema is not None
        else None,
        annotations=annotations,
    )


# --------------------------------------------------------------------------- results


def _content_item(block: types.ContentBlock) -> ContentItem:
    if isinstance(block, types.TextContent):
        return ContentItem(kind="text", text=block.text)
    if isinstance(block, types.ImageContent):
        return ContentItem(kind="image", mime_type=block.mime_type)
    if isinstance(block, types.AudioContent):
        return ContentItem(kind="audio", mime_type=block.mime_type)
    if isinstance(block, types.ResourceLink):
        return ContentItem(kind="resource_link", uri=str(block.uri), mime_type=block.mime_type)
    if isinstance(block, types.EmbeddedResource):
        resource = block.resource
        text = resource.text if isinstance(resource, types.TextResourceContents) else None
        return ContentItem(
            kind="resource", text=text, uri=str(resource.uri), mime_type=resource.mime_type
        )
    return ContentItem(kind="other")  # pragma: no cover - the SDK's ContentBlock union is closed


def tool_result_from_upstream(result: types.CallToolResult, call_id: str) -> ToolResult:
    """Translate an upstream result into the ``ToolResult`` the pipeline checks.

    Items map one to one, in order, onto ``result.content``. Text blocks and embedded *text*
    resources carry their text (both are untrusted text the agent will read, so both are
    digested and can be marked); other kinds keep their MIME type and URI.
    """
    return ToolResult(
        call_id=call_id,
        items=tuple(_content_item(block) for block in result.content),
        structured=result.structured_content,
        is_error=result.is_error,
    )


def _without_meta(block: types.ContentBlock) -> types.ContentBlock:
    if isinstance(block, types.EmbeddedResource):
        resource = block.resource.model_copy(update={"meta": None})
        return block.model_copy(update={"meta": None, "resource": resource})
    return block.model_copy(update={"meta": None})


def structured_as_text(result: ToolResult) -> tuple[ToolResult, int]:
    """Move structured output into text, for marking (``deterministic`` mode, P2-08 F1).

    Returns the result with ``structured=None`` and the number of synthesized items: if the
    result had structured output and no ``text`` item, one ``text`` item with the canonical JSON
    (``ensure_ascii=False, sort_keys=True``) is appended, else nothing is (0).
    """
    if result.structured is None:
        return result, 0
    items = result.items
    synthesized = 0
    if not any(item.kind == "text" for item in items):
        text = json.dumps(result.structured, ensure_ascii=False, sort_keys=True)
        items = (*items, ContentItem(kind="text", text=text))
        synthesized = 1
    return result.model_copy(update={"items": items, "structured": None}), synthesized


def client_result(
    upstream: types.CallToolResult, checked: ToolResult, *, synthesized: int = 0
) -> types.CallToolResult:
    """Rebuild the client's result from the upstream content and the checked (maybe marked) one.

    Items align by index with ``upstream.content``. Text blocks become a new ``TextContent``
    with the item's (possibly marked) text; an embedded text resource becomes a new
    ``TextResourceContents`` with the item's text and the original ``uri`` and ``mimeType``;
    every other block is the upstream block without ``_meta``. ``structuredContent`` and
    ``isError`` come from ``checked``. Upstream result ``_meta`` is never copied.

    The last ``synthesized`` items have no upstream block (``structured_as_text``); each must be
    a ``text`` item with text and becomes a new ``TextContent``.

    Raises ``MarkedResultMismatchError`` if ``checked`` does not line up with ``upstream``
    item by item, so a misbehaving marker can never shift text between blocks.
    """
    items: Sequence[ContentItem] = checked.items
    if len(items) != len(upstream.content) + synthesized:
        raise MarkedResultMismatchError("marked result has a different number of items")
    content: list[types.ContentBlock] = []
    for item in items[len(upstream.content) :]:
        if item.kind != "text" or item.text is None:
            raise MarkedResultMismatchError("marked result changed a synthesized text item")
    for block, item in zip(upstream.content, items[: len(upstream.content)], strict=True):
        expected = _content_item(block)
        if item.kind != expected.kind:
            raise MarkedResultMismatchError("marked result changed an item's kind")
        if (expected.text is None) != (item.text is None):
            raise MarkedResultMismatchError("marked result added or removed an item's text")
        if isinstance(block, types.TextContent) and item.text is not None:
            content.append(types.TextContent(text=item.text, annotations=block.annotations))
        elif (
            isinstance(block, types.EmbeddedResource)
            and isinstance(block.resource, types.TextResourceContents)
            and item.text is not None
        ):
            resource = types.TextResourceContents(
                uri=block.resource.uri, mime_type=block.resource.mime_type, text=item.text
            )
            content.append(types.EmbeddedResource(resource=resource, annotations=block.annotations))
        else:
            content.append(_without_meta(block))
    content.extend(
        types.TextContent(text=item.text)
        for item in items[len(upstream.content) :]
        if item.text is not None
    )
    if checked.structured is None:
        return types.CallToolResult(content=content, is_error=checked.is_error)
    return types.CallToolResult(
        content=content, structured_content=checked.structured, is_error=checked.is_error
    )
