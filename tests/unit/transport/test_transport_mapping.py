"""Pure translations between SDK types and core models, and the stdio connector's parameters."""

from __future__ import annotations

import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import mcp_types as types
import pytest

from mcp_security_proxy.core import (
    ContentItem,
    Decision,
    DecisionLayer,
    Reason,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.transport import mapping, stdio_connector, upstream
from mcp_security_proxy.transport.mapping import (
    MarkedResultMismatchError,
    client_result,
    client_tool,
    descriptor_from_tool,
    reason_codes,
    structured_as_text,
    tool_result_from_upstream,
)


def _tool(**fields: Any) -> types.Tool:
    return types.Tool.model_validate({"name": "t", "inputSchema": {"type": "object"}, **fields})


def test_hints_are_none_when_annotations_carry_only_a_title() -> None:
    descriptor = descriptor_from_tool(_tool(annotations={"title": "x"}), "fx")
    assert descriptor.hints is None
    assert client_tool(descriptor).annotations is None


def test_all_four_hints_round_trip() -> None:
    annotations = {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    tool = client_tool(descriptor_from_tool(_tool(annotations=annotations), "fx"))
    assert tool.annotations is not None
    assert tool.annotations.model_dump(by_alias=True, exclude_none=True) == annotations


def test_reason_codes_are_deduplicated_in_order() -> None:
    reasons = tuple(
        Reason(code=code, message="Fixed.") for code in ("policy.a", "policy.b", "policy.a")
    )
    decision = Decision(verdict=Verdict.BLOCK, layer=DecisionLayer.POLICY, reasons=reasons)
    assert reason_codes(decision) == "policy.a, policy.b"


def _upstream_result() -> types.CallToolResult:
    return types.CallToolResult.model_validate(
        {
            "content": [
                {"type": "text", "text": "one"},
                {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                {
                    "type": "resource",
                    "resource": {"uri": "file:///a", "text": "embedded", "_meta": {"k": 1}},
                },
                {"type": "resource_link", "uri": "file:///b", "name": "b", "_meta": {"k": 2}},
            ],
            "_meta": {"k": 3},
        }
    )


def test_result_items_map_one_to_one() -> None:
    result = tool_result_from_upstream(_upstream_result(), "call-1")
    assert [(i.kind, i.text, i.uri) for i in result.items] == [
        ("text", "one", None),
        ("image", None, None),
        ("resource", "embedded", "file:///a"),  # an embedded text resource carries its text
        ("resource_link", None, "file:///b"),
    ]


def test_an_embedded_blob_resource_carries_no_text() -> None:
    blob = types.CallToolResult.model_validate(
        {"content": [{"type": "resource", "resource": {"uri": "file:///x", "blob": "aGk="}}]}
    )
    (item,) = tool_result_from_upstream(blob, "c").items
    assert (item.kind, item.text, item.uri) == ("resource", None, "file:///x")


def test_rebuilt_result_drops_every_meta() -> None:
    upstream_result = _upstream_result()
    rebuilt = client_result(upstream_result, tool_result_from_upstream(upstream_result, "c"))
    wire = rebuilt.model_dump(by_alias=True, exclude_none=True)
    assert "_meta" not in str(wire)
    assert [block["type"] for block in wire["content"]] == [
        "text",
        "image",
        "resource",
        "resource_link",
    ]


@pytest.mark.parametrize(
    "items",
    [
        (ContentItem(kind="text", text="one"),),  # an item removed
        (
            ContentItem(kind="image"),  # kinds swapped
            ContentItem(kind="text", text="one"),
            ContentItem(kind="resource"),
            ContentItem(kind="resource_link"),
        ),
        (
            ContentItem(kind="text"),  # text removed from a text item
            ContentItem(kind="image"),
            ContentItem(kind="resource", text="embedded"),
            ContentItem(kind="resource_link"),
        ),
        (
            ContentItem(kind="text", text="one"),
            ContentItem(kind="image"),
            ContentItem(kind="resource"),  # text removed from an embedded text resource
            ContentItem(kind="resource_link"),
        ),
        (
            ContentItem(kind="text", text="one"),
            ContentItem(kind="image", text="injected"),  # text added to an image
            ContentItem(kind="resource", text="embedded"),
            ContentItem(kind="resource_link"),
        ),
    ],
    ids=["count", "kind", "missing-text", "missing-resource-text", "added-text"],
)
def test_a_reshaped_result_is_rejected(items: tuple[ContentItem, ...]) -> None:
    upstream_result = _upstream_result()
    checked = tool_result_from_upstream(upstream_result, "c").model_copy(update={"items": items})
    with pytest.raises(MarkedResultMismatchError):
        client_result(upstream_result, checked)


def test_fixed_templates_match_the_adr() -> None:
    assert mapping.BLOCKED_CALL_TEMPLATE.format(codes="x.y") == (
        "Blocked by mcp-security-proxy policy (x.y). The tool was not run."
    )
    assert mapping.WITHHELD_RESULT_TEMPLATE.format(codes="x.y") == (
        "Blocked by mcp-security-proxy policy (x.y). The tool result was withheld."
    )
    assert mapping.UPSTREAM_FAILURE_MESSAGE == (
        "Upstream MCP server failed; the tool did not return a result."
    )


@pytest.mark.anyio
async def test_stdio_connector_inherits_environment_and_working_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    @asynccontextmanager
    async def fake_stdio_client(params: Any, errlog: Any) -> AsyncIterator[Any]:
        seen["params"] = params
        seen["errlog"] = errlog
        yield ("read", "write")

    monkeypatch.setenv("P2_03_SENTINEL_ENV", "inherited")
    monkeypatch.setattr(upstream, "stdio_client", fake_stdio_client)
    connect = stdio_connector([sys.executable, "server.py", "--flag"])
    async with connect() as streams:
        assert streams == ("read", "write")
    params = seen["params"]
    assert (params.command, params.args, params.cwd) == (
        sys.executable,
        ["server.py", "--flag"],
        None,
    )
    assert params.env == dict(os.environ)
    assert params.env["P2_03_SENTINEL_ENV"] == "inherited"
    assert seen["errlog"] is sys.stderr


def test_stdio_connector_rejects_an_empty_command() -> None:
    with pytest.raises(ValueError, match="empty"):
        stdio_connector([])


# --------------------------------------------------------------------------- structured (F1)

STRUCTURED = {"b": "é", "a": [1, None]}


def _result(*items: ContentItem, structured: Any = None) -> ToolResult:
    return ToolResult(call_id="c1", items=items, structured=structured)


def test_structured_as_text_appends_canonical_json_only_without_a_text_item() -> None:
    image = ContentItem(kind="image", mime_type="image/png")
    converted, synthesized = structured_as_text(_result(image, structured=STRUCTURED))
    assert synthesized == 1
    assert converted.structured is None
    assert converted.items == (image, ContentItem(kind="text", text='{"a": [1, null], "b": "é"}'))

    text = ContentItem(kind="text", text="summary")
    converted, synthesized = structured_as_text(_result(text, structured=STRUCTURED))
    assert (converted.items, converted.structured, synthesized) == ((text,), None, 0)

    plain = _result(text)
    assert structured_as_text(plain) == (plain, 0)


def test_synthesized_items_become_text_content_after_the_upstream_blocks() -> None:
    upstream_result = types.CallToolResult(
        content=[types.ImageContent(data="aGk=", mime_type="image/png")],
        structured_content=STRUCTURED,
    )
    converted, synthesized = structured_as_text(tool_result_from_upstream(upstream_result, "c1"))
    rebuilt = client_result(upstream_result, converted, synthesized=synthesized)
    assert rebuilt.structured_content is None
    assert [type(block).__name__ for block in rebuilt.content] == ["ImageContent", "TextContent"]
    assert isinstance(rebuilt.content[1], types.TextContent)
    assert rebuilt.content[1].text == '{"a": [1, null], "b": "é"}'


@pytest.mark.parametrize(
    ("extra", "synthesized"),
    [
        ((ContentItem(kind="image", mime_type="image/png"),), 1),  # synthesized kind changed
        ((ContentItem(kind="text"),), 1),  # synthesized text removed
        ((), 1),  # synthesized item dropped
        ((ContentItem(kind="text", text="x"), ContentItem(kind="text", text="y")), 1),  # added
        ((ContentItem(kind="text", text="x"),), 0),  # an item nobody synthesized
    ],
)
def test_a_reshaped_synthesized_item_is_rejected(
    extra: tuple[ContentItem, ...], synthesized: int
) -> None:
    upstream_result = types.CallToolResult(content=[types.TextContent(text="t")])
    checked = _result(ContentItem(kind="text", text="t"), *extra)
    with pytest.raises(MarkedResultMismatchError):
        client_result(upstream_result, checked, synthesized=synthesized)
