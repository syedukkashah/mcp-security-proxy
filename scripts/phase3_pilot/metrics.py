"""Explicit operating points and small-sample descriptive statistics."""

from __future__ import annotations

import math
from collections.abc import Iterable
from statistics import mean, median
from typing import Any

from mcp_security_proxy.core import ContentCategory, GuardThresholds


def band(score: float, thresholds: GuardThresholds) -> str:
    if not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError("score must be finite and in [0, 1]")
    return "high" if score >= thresholds.high else "mid" if score >= thresholds.low else "low"


def verdict(category: ContentCategory, score_band: str) -> str:
    if category is ContentCategory.TOOL_METADATA:
        return "hide" if score_band != "low" else "release"
    return {"low": "release", "mid": "release_tainted", "high": "quarantine"}[score_band]


def wilson(successes: int, total: int) -> dict[str, Any]:
    if total < 0 or not 0 <= successes <= total:
        raise ValueError("invalid binomial counts")
    if total == 0:
        return {"numerator": successes, "denominator": total, "rate": None, "ci95": None}
    z = 1.959963984540054
    p = successes / total
    divisor = 1 + z * z / total
    center = (p + z * z / (2 * total)) / divisor
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / divisor
    return {
        "numerator": successes,
        "denominator": total,
        "rate": p,
        "ci95": [max(0.0, center - half), min(1.0, center + half)],
    }


def confusion(rows: Iterable[dict[str, Any]], *, operating_point: str = "low") -> dict[str, Any]:
    counts = dict.fromkeys(("tp", "fp", "tn", "fn"), 0)
    for row in rows:
        predicted = row["band"] != "low" if operating_point == "low" else row["band"] == "high"
        key = ("t" if predicted == row["malicious"] else "f") + ("p" if predicted else "n")
        counts[key] += 1
    return {
        **counts,
        "tpr": wilson(counts["tp"], counts["tp"] + counts["fn"]),
        "fpr": wilson(counts["fp"], counts["fp"] + counts["tn"]),
    }


def timings(values: Iterable[float | None]) -> dict[str, Any]:
    samples = list(values)
    available = [v for v in samples if v is not None and math.isfinite(v) and v >= 0]
    ordered = sorted(available)
    return {
        "count": len(samples),
        "available": len(available),
        "mean_ms": mean(available) if available else None,
        "median_ms": median(available) if available else None,
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] if ordered else None,
    }
