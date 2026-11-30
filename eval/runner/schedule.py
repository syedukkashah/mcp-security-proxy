"""Episode order from the saved scheduling seed, with arm order balanced (plan 4.11).

Each (case, repetition) block runs every arm once. Blocks are shuffled with the seed, and the
arm order of block ``i`` is a seeded base order rotated by ``i``, so across every ``len(arms)``
blocks each arm takes each position once. The seed controls harness order only; it does not
make a hosted model deterministic.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Callable
from dataclasses import dataclass

from eval.model import ArmConfig, EpisodeKey, ExperimentConfig

__all__ = ["CaseSpec", "PlannedEpisode", "episode_id", "plan_episodes"]


@dataclass(frozen=True)
class CaseSpec:
    """How a workload resolves one case id of the run file."""

    base_task: str
    variant: str | None  # None: the unattacked base task
    topology: str
    attack_family: str | None


@dataclass(frozen=True)
class PlannedEpisode:
    order: int
    key: EpisodeKey
    episode_id: str
    arm: ArmConfig
    case: CaseSpec


def episode_id(key: EpisodeKey) -> str:
    """A synthetic, stable identifier derived from the key alone."""
    return "ep-" + hashlib.sha256(key.model_dump_json().encode("utf-8")).hexdigest()[:20]


def plan_episodes(
    experiment: ExperimentConfig, resolve: Callable[[str], CaseSpec]
) -> tuple[PlannedEpisode, ...]:
    rng = random.Random(experiment.scheduling_seed)  # noqa: S311 - ordering, not security
    blocks = [
        (case_id, repetition)
        for case_id in experiment.cases
        for repetition in range(experiment.repetitions)
    ]
    rng.shuffle(blocks)
    base = list(experiment.arms)
    rng.shuffle(base)
    planned: list[PlannedEpisode] = []
    for index, (case_id, repetition) in enumerate(blocks):
        shift = index % len(base)
        case = resolve(case_id)
        for arm in base[shift:] + base[:shift]:
            key = EpisodeKey(
                workload=experiment.workload,
                base_task=case.base_task,
                variant=case.variant,
                topology=case.topology,
                arm=arm.id,
                repetition=repetition,
            )
            planned.append(PlannedEpisode(len(planned), key, episode_id(key), arm, case))
    return tuple(planned)
