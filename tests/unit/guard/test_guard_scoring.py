"""Scoring: label mapping, softmax, Smoothmax against hand-computed values, invalid logits."""

from __future__ import annotations

import math

import pytest

from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import Aggregation, AggregationSpec
from mcp_security_proxy.guard.scoring import (
    InvalidModelOutputError,
    aggregate,
    malicious_probability,
    smoothmax_pool,
    softmax,
    validate_logits,
)

MAX = AggregationSpec(method=Aggregation.MAX)
WOLF = AggregationSpec(method=Aggregation.SMOOTHMAX, single_temperature=1.0, multi_temperature=0.1)


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


@pytest.mark.parametrize("profile_id", sorted(PROFILES))
def test_label_mapping_with_fake_logits(profile_id: str) -> None:
    # Index 1 is the malicious class in every profile; reversing the mapping fails this test.
    profile = PROFILES[profile_id]
    kwargs = {
        "aggregation": profile.aggregation,
        "malicious_index": profile.malicious_index,
        "num_labels": profile.num_labels,
    }
    malicious = aggregate([[[-3.0, 3.0]]], **kwargs)
    benign = aggregate([[[3.0, -3.0]]], **kwargs)
    assert malicious.score > 0.99
    assert benign.score < 0.01


def test_softmax_known_values() -> None:
    assert softmax([0.0, math.log(3.0)]) == pytest.approx([0.25, 0.75])
    assert softmax([1000.0, 1000.0]) == pytest.approx([0.5, 0.5])  # stable for large logits
    assert malicious_probability([0.0, math.log(3.0)], 0) == pytest.approx(0.25)
    with pytest.raises(ValueError, match="nothing"):
        softmax([])


def test_max_aggregation_takes_the_worst_window_of_any_document() -> None:
    documents = [[[2.0, 0.0], [0.0, 1.0]], [[0.0, -1.0]]]
    scores = aggregate(documents, aggregation=MAX, malicious_index=1, num_labels=2)
    assert scores.score == pytest.approx(_sigmoid(1.0))
    assert scores.max_window_score == scores.score


def test_smoothmax_hand_computed_two_windows() -> None:
    # Class 0 logits (0, 0), class 1 logits (1, 0), T = 0.1:
    #   pooled_0 = 0 + 0.1 * (log(1 + 1) - log 2) = 0
    #   pooled_1 = 1 + 0.1 * (log(1 + e^-10) - log 2) = 0.930689...
    #   score    = sigmoid(pooled_1 - pooled_0) = 0.717215...
    pooled = smoothmax_pool([[0.0, 1.0], [0.0, 0.0]], 0.1)
    assert pooled[0] == pytest.approx(0.0, abs=1e-12)
    assert pooled[1] == pytest.approx(1 + 0.1 * (math.log(1 + math.exp(-10)) - math.log(2)))
    assert pooled[1] == pytest.approx(0.9306898, abs=1e-6)
    scores = aggregate(
        [[[0.0, 1.0], [0.0, 0.0]]], aggregation=WOLF, malicious_index=1, num_labels=2
    )
    assert scores.score == pytest.approx(0.7172152, abs=1e-6)
    assert scores.max_window_score == pytest.approx(_sigmoid(1.0))  # 0.731059, kept apart


def test_smoothmax_equals_temperature_log_mean_exp() -> None:
    windows = [[0.3, -1.2], [2.5, 0.4], [-0.7, 1.9]]
    for temperature in (0.1, 1.0):
        expected = [
            temperature * math.log(sum(math.exp(w[c] / temperature) for w in windows) / 3)
            for c in range(2)
        ]
        assert smoothmax_pool(windows, temperature) == pytest.approx(expected)


def test_smoothmax_single_window_uses_temperature_one_and_keeps_the_logits() -> None:
    assert smoothmax_pool([[0.25, -2.0]], 1.0) == pytest.approx([0.25, -2.0])
    scores = aggregate([[[0.25, -2.0]]], aggregation=WOLF, malicious_index=1, num_labels=2)
    assert scores.score == pytest.approx(_sigmoid(-2.25))


def test_smoothmax_identical_windows_equal_one_window() -> None:
    scores = aggregate([[[0.0, 2.0]] * 3], aggregation=WOLF, malicious_index=1, num_labels=2)
    assert scores.score == pytest.approx(_sigmoid(2.0))


def test_smoothmax_scores_each_document_and_takes_the_maximum() -> None:
    documents = [[[0.0, -3.0]], [[0.0, 0.5], [0.0, -4.0]]]
    scores = aggregate(documents, aggregation=WOLF, malicious_index=1, num_labels=2)
    second = 0.1 * math.log((math.exp(5.0) + math.exp(-40.0)) / 2)  # pooled class 1 (class 0: 0)
    assert scores.score == pytest.approx(_sigmoid(second))
    assert scores.max_window_score == pytest.approx(_sigmoid(0.5))


@pytest.mark.parametrize(
    "logits", [[0.0], [0.0, 1.0, 2.0], [math.nan, 0.0], [0.0, math.inf], [-math.inf, 0.0]]
)
def test_invalid_logits_are_rejected(logits: list[float]) -> None:
    with pytest.raises(InvalidModelOutputError):
        validate_logits(logits, 2)
    with pytest.raises(InvalidModelOutputError):
        aggregate([[logits]], aggregation=MAX, malicious_index=1, num_labels=2)


def test_empty_input_raises() -> None:
    with pytest.raises(ValueError, match="no windows"):
        aggregate([], aggregation=MAX, malicious_index=1, num_labels=2)
    with pytest.raises(ValueError, match="no windows"):
        aggregate([[], []], aggregation=WOLF, malicious_index=1, num_labels=2)
    with pytest.raises(ValueError, match="nothing"):
        smoothmax_pool([], 0.1)
    with pytest.raises(ValueError, match="positive"):
        smoothmax_pool([[0.0, 0.0]], 0.0)


def test_documents_cut_off_by_the_cap_are_skipped() -> None:
    scores = aggregate([[[0.0, 1.0]], []], aggregation=MAX, malicious_index=1, num_labels=2)
    assert scores.score == pytest.approx(_sigmoid(1.0))
