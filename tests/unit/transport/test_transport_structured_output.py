"""``convert_structured`` on its own (ADR-0006 section 5, F1 refinement steps 1-3)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from mcp_security_proxy.core import ContentItem, ResultNote, ToolResult
from mcp_security_proxy.core.structured import canonical_json
from mcp_security_proxy.transport.structured_output import (
    MAX_APPENDED_CHARACTERS,
    MAX_PARSED_TEXT_CHARACTERS,
    convert_structured,
)

STRUCTURED = {"b": [1, None], "a": "é"}
COMPACT = '{"a":"é","b":[1,null]}'


def _result(*items: ContentItem, structured: Any = None) -> ToolResult:
    return ToolResult(call_id="c1", items=items, structured=structured)


def _text(text: str) -> ContentItem:
    return ContentItem(kind="text", text=text)


def test_without_structured_output_nothing_changes() -> None:
    result = _result(_text("hello"))
    conversion = convert_structured(result)
    assert (conversion.result, conversion.synthesized, conversion.notes) == (result, 0, ())


def test_appended_item_follows_every_upstream_item() -> None:
    image = ContentItem(kind="image", mime_type="image/png")
    conversion = convert_structured(_result(_text("summary"), image, structured=STRUCTURED))
    assert conversion.result.items == (_text("summary"), image, _text(COMPACT))
    assert conversion.result.structured is None
    assert (conversion.synthesized, conversion.notes) == (1, (ResultNote.STRUCTURED_APPENDED,))


def test_any_repeating_text_item_makes_it_a_duplicate() -> None:
    repeat = json.dumps(STRUCTURED, indent=2)
    conversion = convert_structured(_result(_text("summary"), _text(repeat), structured=STRUCTURED))
    assert conversion.result.items == (_text("summary"), _text(repeat))
    assert conversion.result.structured is None
    assert (conversion.synthesized, conversion.notes) == (
        0,
        (ResultNote.STRUCTURED_DUPLICATE_DROPPED,),
    )


def test_only_text_items_are_searched_for_a_duplicate() -> None:
    resource = ContentItem(kind="resource", uri="file:///a.json", text=COMPACT)
    conversion = convert_structured(_result(resource, structured=STRUCTURED))
    assert conversion.notes == (ResultNote.STRUCTURED_APPENDED,)


@pytest.mark.parametrize("extra", [0, 1])
def test_the_one_mib_limit_is_inclusive(extra: int) -> None:
    text = COMPACT + " " * (MAX_PARSED_TEXT_CHARACTERS - len(COMPACT) + extra)
    conversion = convert_structured(_result(_text(text), structured=STRUCTURED))
    expected = ResultNote.STRUCTURED_APPENDED if extra else ResultNote.STRUCTURED_DUPLICATE_DROPPED
    assert conversion.notes == (expected,)


@pytest.mark.parametrize("extra", [0, 1])
def test_the_cap_applies_only_above_fifty_thousand_characters(extra: int) -> None:
    padding = MAX_APPENDED_CHARACTERS - len(canonical_json({"x": ""})) + extra
    structured = {"x": "y" * padding}
    full = canonical_json(structured)
    assert len(full) == MAX_APPENDED_CHARACTERS + extra
    conversion = convert_structured(_result(structured=structured))
    (appended,) = conversion.result.items
    if extra:
        notice = f"\n[structured output truncated: 50000 of {len(full)} characters]"
        assert appended.text == full[:MAX_APPENDED_CHARACTERS] + notice
        assert conversion.notes == (
            ResultNote.STRUCTURED_APPENDED,
            ResultNote.STRUCTURED_TRUNCATED,
        )
    else:
        assert appended.text == full
        assert conversion.notes == (ResultNote.STRUCTURED_APPENDED,)


def test_unserializable_structured_output_appends_nothing_and_notes_nothing() -> None:
    # Not reachable over stdio (the SDK's parser refuses deep nesting); the conversion must
    # still not raise. Text items are kept; check_result records the missing digest.
    deep: Any = []
    for _ in range(100_000):
        deep = [deep]
    result = ToolResult.model_construct(call_id="c1", items=(_text("summary"),), structured=deep)
    conversion = convert_structured(result)
    assert conversion.result.items == (_text("summary"),)
    assert conversion.result.structured is None
    assert (conversion.synthesized, conversion.notes) == (0, ())
