"""Structured-output contract (P2-08 finding F1): canonical JSON, digest, notes, mode coverage."""

from __future__ import annotations

import hashlib
import json
import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ContentDigest,
    DefenseMode,
    ResultNote,
    canonical_json,
    lenient_json,
    marks_results,
)

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(), inner, max_size=4),
    max_leaves=20,
)


def _deep(depth: int) -> object:
    value: object = 0
    for _ in range(depth):
        value = [value]
    return value


# --------------------------------------------------------------------------- canonical JSON


def test_canonical_json_is_sorted_compact_and_unescaped() -> None:
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'


def test_canonical_json_keeps_true_and_one_apart() -> None:
    assert canonical_json({"ok": True}) != canonical_json({"ok": 1})


@given(json_values)
def test_canonical_json_round_trips(value: object) -> None:
    text = canonical_json(value)  # type: ignore[arg-type]
    assert canonical_json(json.loads(text)) == text


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_canonical_json_refuses_nan_and_infinity(bad: float) -> None:
    with pytest.raises(ValueError, match="JSON compliant"):
        canonical_json({"x": bad})


@pytest.mark.parametrize("bad", [math.nan, math.inf])
def test_lenient_json_falls_back_for_nan_and_infinity(bad: float) -> None:
    text = lenient_json({"x": bad, "a": 1})
    assert text is not None
    assert text.startswith('{"a":1,"x":')


def test_lenient_json_returns_none_instead_of_raising_on_deep_nesting() -> None:
    assert lenient_json(_deep(100_000)) is None  # type: ignore[arg-type]


def test_lenient_json_equals_canonical_json_for_valid_json() -> None:
    value = {"z": [1, 2.5, None], "a": {"k": "v"}}
    assert lenient_json(value) == canonical_json(value)


# --------------------------------------------------------------------------- digest


def test_structured_digest_hashes_the_canonical_utf8_bytes() -> None:
    value = {"b": "ü", "a": 1}
    text = '{"a":1,"b":"ü"}'
    digest = ContentDigest.of_structured(value)
    assert digest == ContentDigest(
        length=len(text), sha256=hashlib.sha256(text.encode("utf-8")).hexdigest()
    )


def test_structured_digest_is_independent_of_key_order() -> None:
    assert ContentDigest.of_structured({"a": 1, "b": 2}) == ContentDigest.of_structured(
        {"b": 2, "a": 1}
    )


def test_structured_digest_of_none_is_none() -> None:
    assert ContentDigest.of_structured(None) is None


def test_structured_digest_survives_nan() -> None:
    assert ContentDigest.of_structured({"x": math.nan}) is not None


def test_structured_digest_never_raises_on_deep_nesting() -> None:
    assert ContentDigest.of_structured(_deep(100_000)) is None  # type: ignore[arg-type]


def test_structured_digest_carries_no_raw_value() -> None:
    sentinel = "SENTINEL-STRUCTURED-7f3a"
    digest = ContentDigest.of_structured({"field": sentinel})
    assert digest is not None
    assert sentinel not in digest.model_dump_json()


# --------------------------------------------------------------------------- notes and modes


def test_result_notes_are_a_closed_set_of_reason_codes() -> None:
    assert {note.value for note in ResultNote} == {
        "result.structured_appended",
        "result.structured_duplicate_dropped",
        "result.structured_truncated",
        "result.marking_collision_withheld",
        "result.output_truncated",
        "result.non_text_withheld",
    }


def test_every_defense_mode_has_a_marking_decision() -> None:
    # Fails when a new mode (Phase 3: always, adaptive) is added without deciding whether it
    # marks results; an unclassified mode would forward structuredContent unmarked.
    decided = {mode: marks_results(mode) for mode in DefenseMode}
    assert decided == {
        DefenseMode.NONE: False,
        DefenseMode.DETERMINISTIC: True,
        DefenseMode.ALWAYS: True,
        DefenseMode.ADAPTIVE: True,
    }
