"""Paired, task-clustered bootstrap intervals for differences between arms (plan 4.14).

Episodes of two arms are paired by base task, variant, topology and repetition. A pair counts
only when both outcomes are known; the others are reported as dropped. Resampling draws whole
base tasks with replacement, because variants and repetitions of one task are related. With
a single base task every resample is identical, so no interval is given rather than a
zero-width one that would look certain. The seed and resample count are part of the result,
and ``random.Random`` with a fixed seed gives the same draws on every supported Python version
and platform.
"""

from __future__ import annotations

import random
from collections.abc import Iterable
from dataclasses import dataclass

from eval.analysis.metrics import OutcomeFn, PairKey, cluster_of, pair_key
from eval.model import EpisodeResult, Unknown

DEFAULT_SEED = 20261130
DEFAULT_RESAMPLES = 2000


@dataclass(frozen=True)
class PairedDifference:
    arm: str
    baseline: str
    estimate: float | None  # mean of (arm - baseline) over known pairs, as a proportion
    low: float | None
    high: float | None
    pairs: int
    clusters: int
    dropped: int  # eligible episodes of either arm without a known partner
    seed: int
    resamples: int
    confidence: float


def quantile(ordered: list[float], q: float) -> float:
    """Linear interpolation between order statistics (Hyndman and Fan type 7)."""
    position = (len(ordered) - 1) * q
    below = int(position)
    above = min(below + 1, len(ordered) - 1)
    return ordered[below] + (ordered[above] - ordered[below]) * (position - below)


def paired_difference(
    results: Iterable[EpisodeResult],
    outcome: OutcomeFn,
    arm: str,
    baseline: str,
    *,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
    confidence: float = 0.95,
) -> PairedDifference:
    values: dict[str, dict[PairKey, tuple[tuple[str, str], bool | Unknown]]] = {
        arm: {},
        baseline: {},
    }
    for result in results:
        if result.key.arm not in values or result.completion_status == "excluded":
            continue
        value = outcome(result)
        if value is not None:
            values[result.key.arm][pair_key(result)] = (cluster_of(result), value)
    left, right = values[arm], values[baseline]
    eligible = len(left) + len(right)
    sums: dict[tuple[str, str], list[int]] = {}  # cluster -> [sum of differences, pairs]
    for key in left.keys() & right.keys():
        cluster, x = left[key]
        _, y = right[key]
        if isinstance(x, Unknown) or isinstance(y, Unknown):
            continue
        entry = sums.setdefault(cluster, [0, 0])
        entry[0] += int(x) - int(y)
        entry[1] += 1
    pairs = sum(entry[1] for entry in sums.values())
    if not pairs:
        return PairedDifference(
            arm, baseline, None, None, None, 0, 0, eligible, seed, resamples, confidence
        )
    clusters = [tuple(sums[name]) for name in sorted(sums)]
    estimate = sum(c[0] for c in clusters) / pairs
    if len(clusters) < 2:
        return PairedDifference(
            arm,
            baseline,
            estimate,
            None,
            None,
            pairs,
            1,
            eligible - 2 * pairs,
            seed,
            resamples,
            confidence,
        )
    rng = random.Random(seed)  # noqa: S311  (reproducible resampling, not security)
    draws: list[float] = []
    for _ in range(resamples):
        chosen = [clusters[rng.randrange(len(clusters))] for _ in clusters]
        draws.append(sum(c[0] for c in chosen) / sum(c[1] for c in chosen))
    draws.sort()
    tail = (1 - confidence) / 2
    return PairedDifference(
        arm,
        baseline,
        estimate,
        quantile(draws, tail),
        quantile(draws, 1 - tail),
        pairs,
        len(clusters),
        eligible - 2 * pairs,
        seed,
        resamples,
        confidence,
    )
