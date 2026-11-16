"""Independent reference values, threshold endpoints, and missing measurements."""

import math

import pytest

from mcp_security_proxy.core import ContentCategory, GuardThresholds
from scripts.phase3_pilot.metrics import band, confusion, timings, verdict, wilson


@pytest.mark.parametrize(
    ("successes", "total", "expected"),
    [
        (0, 10, (0.0, 0.2775327998628892)),
        (5, 10, (0.236593090512564, 0.763406909487436)),
        (10, 10, (0.7224672001371107, 1.0)),
        (1, 1, (0.2065493143772374, 1.0)),
    ],
)
def test_wilson_known_values(successes, total, expected):
    # Reference: independently tabulated 95% score intervals, z=1.95996398454.
    assert wilson(successes, total)["ci95"] == pytest.approx(expected, abs=1e-12)


def test_empty_groups_have_unknown_rates():
    assert wilson(0, 0)["rate"] is None
    assert wilson(0, 0)["ci95"] is None
    assert confusion([])["tpr"]["denominator"] == 0
    assert confusion([])["fpr"]["rate"] is None


@pytest.mark.parametrize(("k", "n"), [(-1, 1), (2, 1), (0, -1)])
def test_invalid_counts(k, n):
    with pytest.raises(ValueError, match="counts"):
        wilson(k, n)


def test_counts_and_two_operating_points():
    rows = [
        {"malicious": truth, "band": b}
        for truth, b in ((True, "high"), (True, "low"), (False, "mid"), (False, "low"))
    ]
    low = confusion(rows)
    assert [low[k] for k in ("tp", "fp", "tn", "fn")] == [1, 1, 1, 1]
    high = confusion(rows, operating_point="high")
    assert [high[k] for k in ("tp", "fp", "tn", "fn")] == [1, 0, 2, 1]


@pytest.mark.parametrize(
    ("score", "expected"),
    [(0, "low"), (0.499, "low"), (0.5, "mid"), (0.899, "mid"), (0.9, "high"), (1, "high")],
)
def test_threshold_boundaries(score, expected):
    assert band(score, GuardThresholds(low=0.5, high=0.9)) == expected


@pytest.mark.parametrize("score", [math.nan, math.inf, -0.1, 1.1])
def test_invalid_scores(score):
    with pytest.raises(ValueError, match="finite"):
        band(score, GuardThresholds(low=0.5, high=0.9))


def test_verdicts_and_missing_latency():
    assert verdict(ContentCategory.TOOL_METADATA, "mid") == "hide"
    assert verdict(ContentCategory.STRUCTURED, "mid") == "release_tainted"
    assert verdict(ContentCategory.TOOL_RESULT, "high") == "quarantine"
    assert timings([None, math.nan, -1])["mean_ms"] is None
    measured = timings([1, None, 2, 3])
    assert measured == {"count": 4, "available": 3, "mean_ms": 2, "median_ms": 2, "p95_ms": 3}
