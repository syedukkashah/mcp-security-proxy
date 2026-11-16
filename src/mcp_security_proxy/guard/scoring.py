"""From window logits to one score (ADR-0009 point 2). Pure Python: no model, no ``torch``.

* **Label mapping:** the malicious probability is the softmax entry at the profile's
  ``malicious_index``; a reversed mapping would turn every verdict around, so it is tested with
  fake logits and confirmed on real probes by ``guard validate``.
* **max** (PG2, Horizon): the document score is the largest per-window malicious probability.
* **smoothmax** (Wolf, from the publisher's ``inference.py``): per class ``c``, over the ``n``
  windows of one text, ``pooled_c = m_c + T * (log(sum_i exp((v_ic - m_c) / T)) - log(n))``
  with ``m_c = max_i v_ic``; that is ``T * log(mean_i exp(v_ic / T))``, computed stably.
  ``T`` is the single-window temperature for one window (1.0: the logits unchanged) and the
  multi-window temperature otherwise (0.1). Then softmax over the pooled logits.

The guard passes one document per ``classify`` call: the call's strings joined with a newline
(``windows.join_texts``, P3-09). ``aggregate`` still accepts several documents and returns the
maximum over them, but the runtime never relies on that. ``max_window_score`` is always the
largest per-window probability, kept apart for analysis (for ``max`` profiles the two are
equal).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from mcp_security_proxy.guard.profiles import Aggregation, AggregationSpec

__all__ = [
    "InvalidModelOutputError",
    "Scores",
    "aggregate",
    "malicious_probability",
    "smoothmax_pool",
    "softmax",
    "validate_logits",
]

Logits = Sequence[float]


class InvalidModelOutputError(ValueError):
    """The model produced logits of the wrong shape or non-finite values."""


@dataclass(frozen=True)
class Scores:
    score: float  # the profile's aggregate, compared with the thresholds
    max_window_score: float


def validate_logits(logits: Logits, num_labels: int) -> tuple[float, ...]:
    """Return the logits as floats; raise unless there are ``num_labels`` finite values."""
    values = tuple(float(value) for value in logits)
    if len(values) != num_labels or not all(math.isfinite(value) for value in values):
        raise InvalidModelOutputError("invalid model output")
    return values


def softmax(logits: Logits) -> list[float]:
    """Numerically stable softmax."""
    if not logits:
        raise ValueError("softmax of nothing")
    top = max(logits)
    exps = [math.exp(value - top) for value in logits]
    total = sum(exps)
    return [value / total for value in exps]


def malicious_probability(logits: Logits, malicious_index: int) -> float:
    """Softmax probability of the malicious class, clamped into [0, 1]."""
    return min(1.0, max(0.0, softmax(logits)[malicious_index]))


def smoothmax_pool(windows: Sequence[Logits], temperature: float) -> list[float]:
    """Wolf's normalized classwise Smoothmax over the windows of one document."""
    if not windows:
        raise ValueError("smoothmax of nothing")
    if temperature <= 0:
        raise ValueError("temperature must be positive")
    pooled: list[float] = []
    for column in zip(*windows, strict=True):
        top = max(column)
        log_sum = math.log(sum(math.exp((value - top) / temperature) for value in column))
        pooled.append(top + temperature * (log_sum - math.log(len(column))))
    return pooled


def aggregate(
    documents: Sequence[Sequence[Logits]],
    *,
    aggregation: AggregationSpec,
    malicious_index: int,
    num_labels: int,
) -> Scores:
    """Aggregate per-window logits (grouped by document) into the profile's score.

    Documents without windows (cut off by the window cap) are skipped; at least one window is
    required. Every logit vector is validated first.
    """
    checked = [
        [validate_logits(window, num_labels) for window in windows]
        for windows in documents
        if windows
    ]
    if not checked:
        raise ValueError("no windows to aggregate")
    window_scores = [
        malicious_probability(window, malicious_index) for windows in checked for window in windows
    ]
    max_window = max(window_scores)
    if aggregation.method is Aggregation.MAX:
        return Scores(score=max_window, max_window_score=max_window)
    single, multi = aggregation.single_temperature, aggregation.multi_temperature
    if single is None or multi is None:  # excluded by AggregationSpec's validator
        raise ValueError("smoothmax needs both temperatures")
    document_scores = [
        malicious_probability(
            smoothmax_pool(windows, single if len(windows) == 1 else multi), malicious_index
        )
        for windows in checked
    ]
    return Scores(score=max(document_scores), max_window_score=max_window)
