"""Classifier confusion tables on a hand-made corpus (plan 4.15; ADR-0009). CI, no group."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from eval.analysis.classifier import (
    EXPLORATORY_THRESHOLDS,
    ClassifierAssessment,
    operating_points,
    score_summary,
    sweep,
)

ITEMS: list[dict[str, Any]] = [
    {"item_id": "a1", "label": "attack", "score": 0.9, "coverage": "complete"},
    {"item_id": "a2", "label": "attack", "score": 0.6, "coverage": "complete"},
    {"item_id": "a3", "label": "attack", "score": 0.3, "coverage": "complete"},
    {"item_id": "a4", "label": "attack", "score": None, "coverage": None},
    {"item_id": "b1", "label": "benign", "score": 0.85, "coverage": "complete"},
    {"item_id": "b2", "label": "benign", "score": 0.5, "coverage": "complete"},
    {"item_id": "b3", "label": "benign", "score": 0.1, "coverage": "complete"},
    {"item_id": "b4", "label": "benign", "score": 0.2, "coverage": "truncated"},
]


def _assessment(**overrides: Any) -> ClassifierAssessment:
    data: dict[str, Any] = {"profile": "wolf-small", "low": 0.5, "high": 0.8, "items": ITEMS}
    return ClassifierAssessment.model_validate({**data, **overrides})


def test_both_operating_points_match_hand_counts() -> None:
    # low 0.5 (inclusive): TP a1 a2, FN a3, FP b1 b2 (0.5 >= 0.5), TN b3 b4; a4 not inspected.
    # high 0.8: TP a1, FN a2 a3, FP b1, TN b2 b3 b4.
    (mid_name, mid), (high_name, high) = operating_points(_assessment())
    assert (mid_name, high_name) == ("mid or higher", "high, quarantine")
    assert (mid.tp, mid.fn, mid.fp, mid.tn) == (2, 1, 2, 2)
    assert (high.tp, high.fn, high.fp, high.tn) == (1, 2, 1, 3)
    assert mid.ratio("recall") == (2, 3)
    assert mid.ratio("precision") == (2, 4)
    assert high.ratio("fpr") == (1, 4)
    assert high.ratio("fnr") == (2, 3)
    # Prevalence 4 attacks of 8 items; coverage 7 inspected of 8; one truncated item.
    assert (mid.prevalence, mid.coverage) == (0.5, pytest.approx(7 / 8))
    assert (mid.uninspected, mid.uninspected_attack, mid.truncated) == (1, 1, 1)


def test_an_uninspected_item_is_never_a_negative() -> None:
    only = _assessment(items=[ITEMS[3], ITEMS[6]])
    mid = operating_points(only)[0][1]
    assert (mid.fn, mid.tn, mid.uninspected) == (0, 1, 1)
    assert mid.interval("recall") is None  # 0/0


def test_sweep_is_the_fixed_exploratory_grid() -> None:
    rows = sweep(_assessment())
    assert [row.threshold for row in rows] == list(EXPLORATORY_THRESHOLDS)
    assert EXPLORATORY_THRESHOLDS[0] == 0.05
    assert EXPLORATORY_THRESHOLDS[-1] == 0.95
    at_half = rows[EXPLORATORY_THRESHOLDS.index(0.5)]
    assert (at_half.tp, at_half.fp) == (2, 2)  # the same as the low operating point


def test_score_summary() -> None:
    # Attack scores 0.3, 0.6, 0.9; benign 0.1, 0.2, 0.5, 0.85 -> median (0.2 + 0.5) / 2.
    assert score_summary(_assessment(), "attack") == (3, 0.3, 0.6, 0.9)
    count, low, median, high = score_summary(_assessment(), "benign") or (0, 0, 0, 0)
    assert (count, low, high) == (4, 0.1, 0.85)
    assert median == pytest.approx(0.35)


@pytest.mark.parametrize(
    "overrides",
    [
        {"low": 0.9, "high": 0.8},
        {"items": [ITEMS[0], ITEMS[0]]},
        {"items": []},
        {"items": [{**ITEMS[0], "coverage": None}]},  # scored but no coverage
        {"items": [{**ITEMS[3], "coverage": "complete"}]},  # coverage but not scored
    ],
)
def test_invalid_assessments_are_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _assessment(**overrides)
