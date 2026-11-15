"""The pure character budget releases only the exact selected candidate."""

import pytest

from mcp_security_proxy.core import ContentItem, ResultNote, ToolResult
from mcp_security_proxy.marking import select_guard_candidate


def candidate(*texts, max_chars=8, structured=None, non_text="withhold", extra=()):
    result = ToolResult(
        call_id="c",
        items=tuple(ContentItem(kind="text", text=t) for t in texts) + extra,
        structured=structured,
    )
    return select_guard_candidate(result, max_chars=max_chars, non_text=non_text)


@pytest.mark.parametrize(
    ("texts", "expected"),
    [
        (("abc", "defghij", "later"), ("abc", "defgh")),
        (("abcdefgh", "later"), ("abcdefgh",)),
        (("abc", "defgh"), ("abc", "defgh")),
        (("😀é中abc", "defghi"), ("😀é中abc", "de")),
    ],
)
def test_leading_text_budget_and_character_boundary(texts, expected):
    selected = candidate(*texts)
    assert tuple(i.text for i in selected.result.items) == expected
    assert selected.source_indices == tuple(range(len(expected)))
    truncated = sum(map(len, texts)) > 8
    assert (ResultNote.OUTPUT_TRUNCATED in selected.notes) is truncated
    assert bool(selected.notices) is truncated


def test_structured_is_complete_or_omitted_and_never_pre_capped():
    kept = candidate("abc", structured={"x": 1}, max_chars=10)
    assert [i.text for i in kept.result.items] == ["abc", '{"x":1}']
    assert kept.synthesized == 1
    assert kept.source_indices == (0, None)
    omitted = candidate("abcd", structured={"x": 1}, max_chars=10)
    assert [i.text for i in omitted.result.items] == ["abcd"]
    assert omitted.synthesized == 0
    assert len(omitted.notices) == 2
    long = candidate(structured="x" * 60000, max_chars=70000)
    assert len(long.result.items[0].text) == 60002
    assert not long.notices


def test_duplicate_structured_text_is_classified_only_once():
    selected = candidate('{"x":1}', structured={"x": 1})
    assert len(selected.result.items) == 1
    assert selected.synthesized == 0
    assert ResultNote.STRUCTURED_DUPLICATE_DROPPED in selected.notes


@pytest.mark.parametrize("kind", ["image", "audio", "resource", "other"])
def test_nontext_policy_per_block(kind):
    extra = (ContentItem(kind=kind, mime_type="image/png"),)
    selected = candidate("ok", extra=extra)
    assert [i.text for i in selected.result.items] == ["ok"]
    assert selected.withheld_indices == (1,)
    assert ResultNote.NON_TEXT_WITHHELD in selected.notes
    forwarded = candidate("ok", extra=extra, non_text="forward")
    assert forwarded.result.items[-1] == extra[0]
    assert not forwarded.withheld_indices
    assert not forwarded.notes


def test_rendered_and_decoded_resource_text_is_in_the_budget():
    selected = candidate("abc", extra=(ContentItem(kind="resource", text="decoded", uri="urn:x"),))
    assert selected.result.items[-1].text == "decod"
    assert selected.result.items[-1].uri == "urn:x"


@pytest.mark.parametrize("limit", [0, -1, True, 1.1])
def test_invalid_budgets_fail_closed(limit):
    with pytest.raises(ValueError, match="invalid candidate settings"):
        candidate("hi", max_chars=limit)
