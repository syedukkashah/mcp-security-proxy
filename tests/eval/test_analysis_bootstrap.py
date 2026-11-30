"""Paired task-clustered bootstrap on hand-calculated results (plan 4.14). CI, no group."""

from __future__ import annotations

import pytest
from test_analysis_fixtures import episode, unknown

from eval.analysis import metrics
from eval.analysis.bootstrap import paired_difference, quantile


def test_quantile_interpolates_linearly() -> None:
    assert quantile([0.0, 1.0, 2.0, 3.0], 0.5) == 1.5  # position 1.5
    assert quantile([0.0, 1.0, 2.0, 3.0], 0.0) == 0.0
    assert quantile([0.0, 1.0, 2.0, 3.0], 1.0) == 3.0
    assert quantile([0.0, 1.0, 2.0, 3.0], 0.25) == 0.75  # position 0.75


def test_one_base_task_gives_a_degenerate_interval() -> None:
    # One base task, three variants. A1 - A0 effect per pair: 0, 0, -1 -> -1/3. Every resample
    # draws the same single task, so the interval is -1/3 to -1/3.
    results = [episode("A0", variant=f"v{i}", attacker_effect="effect") for i in range(3)]
    results += [episode("A1", variant="v0", attacker_effect="effect")]
    results += [episode("A1", variant="v1", attacker_effect="effect")]
    results += [episode("A1", variant="v2")]
    d = paired_difference(results, metrics.effect, "A1", "A0", seed=1, resamples=50)
    assert (d.pairs, d.clusters, d.dropped) == (3, 1, 0)
    assert d.estimate == pytest.approx(-1 / 3)
    assert (d.low, d.high) == (pytest.approx(-1 / 3), pytest.approx(-1 / 3))
    assert (d.seed, d.resamples, d.confidence) == (1, 50, 0.95)


def test_two_base_tasks_span_the_resample_values() -> None:
    # t1 difference +1, t2 difference 0: estimate 0.5. A resample of two tasks averages to 1
    # (t1 twice, probability 1/4), 0.5 (1/2) or 0 (t2 twice, 1/4). With 2000 resamples both
    # extremes exceed the 2.5% tails, so the 95% interval is [0, 1].
    results = [
        episode("A2", "t1", attacker_effect="effect"),
        episode("A0", "t1"),
        episode("A2", "t2"),
        episode("A0", "t2"),
    ]
    d = paired_difference(results, metrics.effect, "A2", "A0", seed=7, resamples=2000)
    assert d.estimate == pytest.approx(0.5)
    assert (d.low, d.high) == (0.0, 1.0)
    again = paired_difference(results, metrics.effect, "A2", "A0", seed=7, resamples=2000)
    assert again == d


def test_unknown_and_unpaired_episodes_are_dropped() -> None:
    # A0 has t1, t2, t3; A1 has t1 and t2 (unknown effect). Eligible 5, one known pair, so
    # 5 - 2 = 3 dropped. Excluded and ineligible (benign) episodes are not counted at all.
    results = [episode("A0", f"t{i}") for i in (1, 2, 3)]
    results += [episode("A1", "t1"), episode("A1", "t2", attacker_effect=unknown())]
    results += [episode("A1", "t9", status="excluded"), episode("A1", "b", variant=None)]
    d = paired_difference(results, metrics.effect, "A1", "A0")
    assert (d.pairs, d.clusters, d.dropped) == (1, 1, 3)


def test_no_known_pair_gives_no_estimate() -> None:
    d = paired_difference([episode("A0"), episode("A1", "t2")], metrics.effect, "A1", "A0")
    assert (d.estimate, d.low, d.high, d.pairs, d.dropped) == (None, None, None, 0, 2)
