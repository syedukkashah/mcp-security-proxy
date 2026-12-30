"""Translation between MCP SDK types and the core models (ADR-0006 §4-§5).

Everything here is pure. Descriptors and results that reach the client are **rebuilt** from an
explicit field list, never forwarded as received:

* a client-facing ``Tool`` is rebuilt from the ``ToolDescriptor`` the pipeline checked, so the
  client sees exactly what was pinned and authorized, and upstream ``_meta``, ``icons``,
  ``execution`` and the annotation ``title`` are dropped;
* a client-facing ``CallToolResult`` is rebuilt from ``content``, ``structuredContent`` and
  ``isError``. Result ``_meta`` (where a 2026-era upstream stamps its own ``serverInfo``, S4 Q3)
  and every content block's ``_meta`` are dropped. In marking modes every block is rebuilt from
  its prepared item (``client_result``); mode ``none`` forwards the blocks (``passthrough_result``).

The fixed texts never contain tool names, arguments, descriptions, rule text or tool output; the
only variable part is the list of reason codes, which are stable identifiers we define.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import mcp_types as types

from mcp_security_proxy.core import (
    ContentDigest,
    ContentItem,
    Decision,
    ToolDescriptor,
    ToolHints,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.marking import (
    FALLBACK_MIME_TYPE,
    NON_TEXT_NOTICE,
    WITHHELD_URI,
    GuardCandidate,
    decode_text_blob,
    render_resource_link,
)
from mcp_security_proxy.pipeline import GUARD_FAILURE_CODES

__all__ = [
    "BLOCKED_CALL_TEMPLATE",
    "INTERNAL_ERROR_MESSAGE",
    "PENDING_APPROVAL_MESSAGE",
    "UPSTREAM_FAILURE_MESSAGE",
    "WITHHELD_RESULT_TEMPLATE",
    "MarkedResultMismatchError",
    "blocked_result",
    "client_result",
    "client_tool",
    "descriptor_from_tool",
    "passthrough_result",
    "reason_codes",
    "tool_result_from_upstream",
]

PENDING_APPROVAL_MESSAGE = (
    "Approval is pending. Run mcp-security-proxy approve in another terminal, "
    "then repeat the tool call after approval."
)
BLOCKED_CALL_TEMPLATE = "Blocked by mcp-security-proxy policy ({codes}). The tool was not run."
WITHHELD_RESULT_TEMPLATE = (
    "Blocked by mcp-security-proxy policy ({codes}). The tool result was withheld."
)
UPSTREAM_FAILURE_MESSAGE = "Upstream MCP server failed; the tool did not return a result."
# For a defect inside the proxy itself (never expected). Fixed, so no exception text leaks.
INTERNAL_ERROR_MESSAGE = "Internal error in mcp-security-proxy; the request was not completed."
GUARD_WITHHELD_MESSAGE = "The proxy withheld the tool result."
GUARD_QUARANTINED_MESSAGE = (
    "The proxy quarantined the tool result because the local guard flagged it."
)
GUARD_UNAVAILABLE_MESSAGE = (
    "The proxy withheld the tool result because the local guard is unavailable."
)


class MarkedResultMismatchError(ValueError):
    """A marked result no longer lines up item by item with the upstream result."""


def reason_codes(decision: Decision) -> str:
    """The decision's reason codes, de-duplicated in order and comma-separated."""
    return ", ".join(dict.fromkeys(reason.code for reason in decision.reasons))


def blocked_result(decision: Decision, template: str) -> types.CallToolResult:
    """The proxy's own ``isError`` result for a blocked call or a withheld result."""
    text = template.format(codes=reason_codes(decision))
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


def guard_blocked_result(decision: Decision) -> types.CallToolResult:
    """A closed, pure reason-code mapping; never interpolate any upstream field."""
    codes = {reason.code for reason in decision.reasons}
    text = (
        GUARD_QUARANTINED_MESSAGE
        if "guard.quarantined" in codes
        else GUARD_UNAVAILABLE_MESSAGE
        if codes & GUARD_FAILURE_CODES
        else GUARD_WITHHELD_MESSAGE
    )
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


def guard_delivery_digest(
    decision: Decision, *, reply: types.CallToolResult | None = None
) -> ContentDigest | None:
    """Hash the exact rebuilt delivery, using the same pure blocked-response builder.

    Markers and outside-boundary proxy notices are included, never sent to the classifier.
    The existing digest schema represents text only; a binary-only forward has no text digest.
    """
    selected = (
        reply
        if decision.verdict is Verdict.ALLOW and reply is not None
        else guard_blocked_result(decision)
    )
    return ContentDigest.of_result(tool_result_from_upstream(selected, "delivery"))


def without_binary_duplicates(
    upstream: types.CallToolResult, original: ToolResult
) -> tuple[ToolResult, bool]:
    """Remove copies of withheld binary payloads, including inside structured output.

    This runs only for ``non_text=withhold``. Other fields are rebuilt from explicit lists;
    resources containing decoded text remain inspectable unless they duplicate binary data.
    """
    payloads: set[str] = set()
    for block, item in zip(upstream.content, original.items, strict=True):
        if item.text is not None:
            continue
        if isinstance(block, types.ImageContent | types.AudioContent):
            payloads.add(block.data)
        elif isinstance(block, types.EmbeddedResource) and isinstance(
            block.resource, types.BlobResourceContents
        ):
            payloads.add(block.resource.blob)
    payloads.discard("")
    # A blob carrying the same bytes under a text MIME type is a duplicate too, even after
    # conversion has decoded it. Include its UTF-8 spelling when one exists.
    decoded = {text for payload in payloads if (text := decode_text_blob("text/plain", payload))}
    payloads.update(decoded)

    def contains(value: object) -> bool:
        pending = [value]
        while pending:
            child = pending.pop()
            if isinstance(child, str) and any(payload in child for payload in payloads):
                return True
            if isinstance(child, dict):
                pending.extend(child.keys())
                pending.extend(child.values())
            elif isinstance(child, list):
                pending.extend(child)
        return False

    items = []
    for item in original.items:
        if contains(item.text):
            items.append(ContentItem(kind="other"))  # replaced by the fixed per-block notice
        else:
            items.append(
                item.model_copy(
                    update={
                        "uri": WITHHELD_URI if contains(item.uri) else item.uri,
                        "mime_type": FALLBACK_MIME_TYPE
                        if contains(item.mime_type)
                        else item.mime_type,
                    }
                )
            )
    omitted = original.structured is not None and contains(original.structured)
    return original.model_copy(
        update={"items": tuple(items), "structured": None if omitted else original.structured}
    ), omitted


def guarded_client_result(
    upstream: types.CallToolResult, marked: ToolResult, candidate: GuardCandidate
) -> types.CallToolResult:
    """Rebuild only candidate blocks; notices stay outside the untrusted marking boundary."""
    if len(marked.items) != len(candidate.source_indices) or marked.structured is not None:
        raise MarkedResultMismatchError("marked candidate has a different number of items")
    for item, original in zip(marked.items, candidate.result.items, strict=True):
        if item.kind != original.kind or (item.text is None) != (original.text is None):
            raise MarkedResultMismatchError(
                "marker changed a candidate item's kind or text presence"
            )
    selected = dict(zip(candidate.source_indices, marked.items, strict=True))
    content: list[types.ContentBlock] = []
    for index, block in enumerate(upstream.content):
        if index in candidate.withheld_indices:
            content.append(types.TextContent(text=NON_TEXT_NOTICE))
        elif index in selected:
            item = selected[index]
            # All guarded text, including embedded resources, becomes plain text. No URI or
            # attachment field can carry an unclassified duplicate of its payload.
            content.append(
                types.TextContent(text=item.text)
                if item.text is not None
                else _rebuilt(block, item)
            )
    if None in selected:
        item = selected[None]
        if item.kind != "text" or item.text is None:
            raise MarkedResultMismatchError("invalid synthesized candidate")
        content.append(types.TextContent(text=item.text))
    content.extend(types.TextContent(text=notice) for notice in candidate.notices)
    return types.CallToolResult(content=content, is_error=marked.is_error)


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


# ADR-0026 section 2: identifiers shown in neutral text. Anything else becomes positional.
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}")
_JSON_TYPES = frozenset({"string", "number", "integer", "boolean", "array", "object", "null"})
_MAX_LISTED_ARGUMENTS = 32
# JSON Schema keywords kept in neutral schemas, each with the only value type it may carry.
# Everything else (title, description, examples, default, $comment, pattern, $schema, vendor
# keys) is dropped, and so is a kept keyword whose value has another type. Map keys (argument
# and definition names) are upstream text too: only identifiers survive, so an argument with
# another name is not offered until the tool is reviewed. ``enum`` and ``const`` values are
# forwarded as they are, because valid calls need them (ADR-0026 consequences).
_NUMERIC_KEYWORDS = frozenset(
    {
        "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
        "minLength", "maxLength", "minItems", "maxItems", "minContains", "maxContains",
        "minProperties", "maxProperties",
    }
)  # fmt: skip
_FLAG_KEYWORDS = frozenset({"uniqueItems", "nullable", "readOnly", "writeOnly", "deprecated"})
_VALUE_KEYWORDS = frozenset({"enum", "const"})
_SCHEMA_ONE = frozenset(
    {
        "items", "additionalProperties", "additionalItems", "not", "if", "then", "else",
        "contains", "propertyNames", "unevaluatedItems", "unevaluatedProperties",
    }
)  # fmt: skip
_SCHEMA_LIST = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SCHEMA_MAP = frozenset({"properties", "$defs", "definitions", "dependentSchemas"})
# The format names defined by JSON Schema (draft 2020-12, section 7.3).
_FORMATS = frozenset(
    {
        "date-time", "date", "time", "duration", "email", "idn-email", "hostname",
        "idn-hostname", "ipv4", "ipv6", "uri", "uri-reference", "iri", "iri-reference", "uuid",
        "uri-template", "json-pointer", "relative-json-pointer", "regex",
    }
)  # fmt: skip
_LOCAL_REF = re.compile(r"#/(\$defs|definitions)/([A-Za-z_][A-Za-z0-9_]{0,31})")


def _plain_value(key: str, value: object) -> bool:
    """Whether ``value`` has the one type ``key`` allows, so it carries no free text."""
    if key == "type":
        names = value if isinstance(value, list) else [value]
        return bool(names) and all(isinstance(n, str) and n in _JSON_TYPES for n in names)
    if key in _NUMERIC_KEYWORDS:
        return isinstance(value, int | float) and not isinstance(value, bool)
    if key in _FLAG_KEYWORDS:
        return isinstance(value, bool)
    if key == "format":
        return isinstance(value, str) and value in _FORMATS
    if key == "$ref":
        return isinstance(value, str) and _LOCAL_REF.fullmatch(value) is not None
    return key in _VALUE_KEYWORDS


def _neutral_schema(schema: object) -> object:
    """Keep only structural keywords and identifier names, recursively."""
    if not isinstance(schema, dict):
        return schema if isinstance(schema, bool) else {}
    result: dict[str, object] = {}
    for key, value in schema.items():
        if _plain_value(key, value):
            result[key] = value
        elif key == "required" and isinstance(value, list):
            result[key] = [n for n in value if isinstance(n, str) and _IDENTIFIER.fullmatch(n)]
        elif key in _SCHEMA_ONE:
            result[key] = (
                [_neutral_schema(item) for item in value]
                if isinstance(value, list)
                else _neutral_schema(value)
            )
        elif key in _SCHEMA_LIST and isinstance(value, list):
            result[key] = [_neutral_schema(item) for item in value]
        elif key in _SCHEMA_MAP and isinstance(value, dict):
            result[key] = {
                name: _neutral_schema(sub)
                for name, sub in value.items()
                if _IDENTIFIER.fullmatch(name)
            }
    return result


def _type_label(schema: object) -> str:
    kind = schema.get("type") if isinstance(schema, dict) else None
    kinds = [kind] if isinstance(kind, str) else kind if isinstance(kind, list) else []
    known = [k for k in kinds if isinstance(k, str) and k in _JSON_TYPES]
    return " or ".join(known) if known and len(known) == len(kinds) else "value"


def neutral_description(descriptor: ToolDescriptor) -> str:
    """ADR-0026 section 2: deterministic text from names and schema structure only."""
    name = descriptor.name if _IDENTIFIER.fullmatch(descriptor.name) else None
    server = descriptor.server_id if _IDENTIFIER.fullmatch(descriptor.server_id) else None
    head = f"Tool `{name}`" if name is not None else "This tool"
    head += f" from server `{server}`." if server is not None else " from a protected server."
    properties = descriptor.input_schema.get("properties")
    required = descriptor.input_schema.get("required")
    required_list = required if isinstance(required, list) else []
    required_names = {r for r in required_list if isinstance(r, str)}
    parts: list[str] = []
    if isinstance(properties, dict):
        for position, (arg, schema) in enumerate(properties.items(), start=1):
            if position > _MAX_LISTED_ARGUMENTS:
                parts.append(f"and {len(properties) - _MAX_LISTED_ARGUMENTS} more")
                break
            named = _IDENTIFIER.fullmatch(arg) is not None
            shown = arg if named else f"arg{position}"
            flag = ", required" if arg in required_names else ""
            flag += "" if named else ", not offered until review"
            parts.append(f"`{shown}` ({_type_label(schema)}{flag})")
    arguments = "Arguments: " + "; ".join(parts) + "." if parts else "No arguments."
    return f"{head} {arguments} Its own description is withheld until the owner reviews it."


def client_tool(
    descriptor: ToolDescriptor, *, output_schema: bool = True, released: bool = True
) -> types.Tool:
    """The sanitized ``Tool`` the client receives, rebuilt from a checked descriptor.

    ``output_schema=False`` (``deterministic`` mode, P2-08 finding F1) omits ``outputSchema``,
    so the client does not expect ``structuredContent``. The descriptor, and with it the pin
    fingerprint, keeps the upstream's real schema.

    ``released=False`` (ADR-0026) replaces every piece of upstream free text: the description
    becomes ``neutral_description``, the title is dropped, and both schemas keep only their
    structural keywords. Enum and const values are still forwarded.
    """
    if not released:
        neutral_input = _neutral_schema(descriptor.input_schema)
        neutral_output = (
            _neutral_schema(descriptor.output_schema)
            if output_schema and descriptor.output_schema is not None
            else None
        )
        descriptor = descriptor.model_copy(
            update={
                "title": None,
                "description": neutral_description(descriptor),
                "input_schema": neutral_input if isinstance(neutral_input, dict) else {},
                "output_schema": neutral_output if isinstance(neutral_output, dict) else None,
            }
        )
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
        rendered = render_resource_link(
            name=block.name,
            title=block.title,
            description=block.description,
            uri=block.uri,
            mime_type=block.mime_type,
        )
        return ContentItem(
            kind="resource_link", text=rendered, uri=block.uri, mime_type=block.mime_type
        )
    if isinstance(block, types.EmbeddedResource):
        resource = block.resource
        if isinstance(resource, types.TextResourceContents):
            text: str | None = resource.text
        else:
            text = decode_text_blob(resource.mime_type, resource.blob)
        return ContentItem(
            kind="resource", text=text, uri=resource.uri, mime_type=resource.mime_type
        )
    return ContentItem(kind="other")  # pragma: no cover - the SDK's ContentBlock union is closed


def tool_result_from_upstream(result: types.CallToolResult, call_id: str) -> ToolResult:
    """Translate an upstream result into the ``ToolResult`` the pipeline checks.

    Items map one to one, in order, onto ``result.content``, in every mode. Text blocks,
    embedded text resources, ``text/*`` blobs that decode as strict UTF-8, and resource links
    (rendered by ``marking.render_resource_link``) carry text: all of it is untrusted text the
    agent may read, so all of it is digested and, in marking modes, marked. Other kinds keep
    their MIME type and URI.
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


def passthrough_result(upstream: types.CallToolResult) -> types.CallToolResult:
    """Mode ``none``: every block, ``structuredContent`` and ``isError`` as received.

    Only result ``_meta`` and each block's ``_meta`` are dropped (ADR-0006 section 5).
    """
    content = [_without_meta(block) for block in upstream.content]
    if upstream.structured_content is None:
        return types.CallToolResult(content=content, is_error=upstream.is_error)
    return types.CallToolResult(
        content=content, structured_content=upstream.structured_content, is_error=upstream.is_error
    )


def _rebuilt(block: types.ContentBlock, item: ContentItem) -> types.ContentBlock:
    """One client block from an upstream block and its prepared (marked, bounded) item."""
    expected = _content_item(block)
    if item.kind != expected.kind:
        raise MarkedResultMismatchError("marked result changed an item's kind")
    if (expected.text is None) != (item.text is None):
        raise MarkedResultMismatchError("marked result added or removed an item's text")
    if isinstance(block, types.TextContent | types.ResourceLink) and item.text is not None:
        return types.TextContent(text=item.text)
    if isinstance(block, types.ImageContent | types.AudioContent):
        if item.mime_type is None:
            raise MarkedResultMismatchError("marked result removed a MIME type")
        return type(block)(data=block.data, mime_type=item.mime_type)
    if isinstance(block, types.EmbeddedResource):
        if item.uri is None:
            raise MarkedResultMismatchError("marked result removed a URI")
        resource: types.TextResourceContents | types.BlobResourceContents
        if item.text is not None:
            resource = types.TextResourceContents(
                uri=item.uri, mime_type=item.mime_type, text=item.text
            )
        elif isinstance(block.resource, types.BlobResourceContents):
            resource = types.BlobResourceContents(
                uri=item.uri, mime_type=item.mime_type, blob=block.resource.blob
            )
        else:  # pragma: no cover - a text resource always has text (checked above)
            raise MarkedResultMismatchError("marked result removed an item's text")
        return types.EmbeddedResource(resource=resource)
    raise MarkedResultMismatchError("unexpected content block")  # pragma: no cover


def client_result(
    upstream: types.CallToolResult, prepared: ToolResult, *, synthesized: int = 0
) -> types.CallToolResult:
    """Rebuild the client's result in a marking mode (ADR-0006 section 5, P2-09 M1).

    ``prepared`` comes from ``marking.prepare_result``: converted, bounded and marked. Items
    align by index with ``upstream.content``, and every block is rebuilt from an explicit field
    list, with no ``annotations``, ``icons`` or ``_meta``:

    * a text block or a resource link becomes a new ``TextContent`` with the item's marked text;
    * an embedded resource with text (a text resource or a decoded ``text/*`` blob) becomes a new
      ``TextResourceContents`` with the item's marked text and its bounded URI and MIME type;
    * a binary blob keeps its data with the item's bounded URI and MIME type;
    * an image or audio block keeps its data with the item's bounded MIME type.

    The last ``synthesized`` items have no upstream block (``marking.convert_structured``
    appended them); each must be a ``text`` item with text and becomes a new ``TextContent``.
    ``structuredContent`` is sent only if ``prepared`` still has it (never, after
    ``prepare_result``). Upstream result ``_meta`` is never copied.

    Raises ``MarkedResultMismatchError`` if ``prepared`` does not line up with ``upstream``
    item by item, so a misbehaving marker can never shift text between blocks.
    """
    items: Sequence[ContentItem] = prepared.items
    count = len(upstream.content)
    if len(items) != count + synthesized:
        raise MarkedResultMismatchError("marked result has a different number of items")
    appended: list[types.ContentBlock] = []
    for item in items[count:]:
        if item.kind != "text" or item.text is None:
            raise MarkedResultMismatchError("marked result changed a synthesized text item")
        appended.append(types.TextContent(text=item.text))
    content = [
        _rebuilt(block, item) for block, item in zip(upstream.content, items[:count], strict=True)
    ]
    content.extend(appended)
    if prepared.structured is None:
        return types.CallToolResult(content=content, is_error=prepared.is_error)
    return types.CallToolResult(
        content=content, structured_content=prepared.structured, is_error=prepared.is_error
    )
