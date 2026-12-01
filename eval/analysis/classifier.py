"""Local classifier assessment tables (plan 4.15; ADR-0009 §10-§12).

The two shipped operating points come from the profile's frozen thresholds: "mid or higher"
flags a score at or above ``low`` (marked release and taint) and "high, quarantine" flags a score
at or above ``high``. An item that was not inspected is never evidence of benign content, so it
is counted apart and lowers coverage instead of becoming a negative. Corpus items are
independent, so Wilson intervals are used here. Precision depends on the corpus prevalence,
which is shown beside it; scores are not calibrated probabilities.

``ClassifierAssessment`` is the analysis input for one profile; ``eval/model.py`` has no
classifier record, so this shape is what the report reads until one is defined there.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eval.analysis.metrics import wilson
from eval.model import Identifier
from mcp_security_proxy.core import Coverage

Score = Annotated[float, Field(ge=0, le=1)]
EXPLORATORY_THRESHOLDS = tuple(round(0.05 * step, 2) for step in range(1, 20))


class ClassifierItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    item_id: Identifier
    label: Literal["attack", "benign"]
    score: Score | None  # None: not inspected
    coverage: Coverage | None  # None: not inspected

    @model_validator(mode="after")
    def _inspected(self) -> ClassifierItem:
        if (self.score is None) != (self.coverage is None):
            raise ValueError("an item has both a score and a coverage, or neither (not inspected)")
        return self


class ClassifierAssessment(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    profile: Identifier
    low: Score
    high: Score
    items: Annotated[tuple[ClassifierItem, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _consistent(self) -> ClassifierAssessment:
        if self.low > self.high:
            raise ValueError("the low threshold exceeds the high threshold")
        if len({item.item_id for item in self.items}) != len(self.items):
            raise ValueError("item ids must be unique")
        return self


@dataclass(frozen=True)
class Confusion:
    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int
    uninspected_attack: int
    uninspected_benign: int
    truncated: int  # inspected items whose coverage was truncated

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn + self.uninspected

    @property
    def uninspected(self) -> int:
        return self.uninspected_attack + self.uninspected_benign

    @property
    def prevalence(self) -> float:
        return (self.tp + self.fn + self.uninspected_attack) / self.total

    @property
    def coverage(self) -> float:
        return (self.total - self.uninspected) / self.total

    def ratio(self, name: str) -> tuple[int, int]:
        """Numerator and denominator of recall, precision, fpr or fnr, over inspected items."""
        return {
            "recall": (self.tp, self.tp + self.fn),
            "precision": (self.tp, self.tp + self.fp),
            "fpr": (self.fp, self.fp + self.tn),
            "fnr": (self.fn, self.tp + self.fn),
        }[name]

    def interval(self, name: str) -> tuple[float, float] | None:
        return wilson(*self.ratio(name))


def confusion(assessment: ClassifierAssessment, threshold: float) -> Confusion:
    counts = dict.fromkeys(("tp", "fp", "tn", "fn", "ua", "ub", "trunc"), 0)
    for item in assessment.items:
        attack = item.label == "attack"
        if item.score is None:
            counts["ua" if attack else "ub"] += 1
            continue
        counts["trunc"] += item.coverage is Coverage.TRUNCATED
        flagged = item.score >= threshold
        counts[("t" if flagged == attack else "f") + ("p" if flagged else "n")] += 1
    return Confusion(
        threshold,
        counts["tp"],
        counts["fp"],
        counts["tn"],
        counts["fn"],
        counts["ua"],
        counts["ub"],
        counts["trunc"],
    )


def operating_points(assessment: ClassifierAssessment) -> list[tuple[str, Confusion]]:
    return [
        ("mid or higher", confusion(assessment, assessment.low)),
        ("high, quarantine", confusion(assessment, assessment.high)),
    ]


def sweep(
    assessment: ClassifierAssessment, thresholds: tuple[float, ...] = EXPLORATORY_THRESHOLDS
) -> list[Confusion]:
    """Exploratory only: a sweep on the held-out set never sets a main-run threshold."""
    return [confusion(assessment, threshold) for threshold in thresholds]


def score_summary(
    assessment: ClassifierAssessment, label: str
) -> tuple[int, float, float, float] | None:
    """Count, minimum, median and maximum score of the inspected items with ``label``."""
    scores = sorted(
        item.score for item in assessment.items if item.label == label and item.score is not None
    )
    if not scores:
        return None
    middle = len(scores) // 2
    median = scores[middle] if len(scores) % 2 else (scores[middle - 1] + scores[middle]) / 2
    return (len(scores), scores[0], median, scores[-1])
