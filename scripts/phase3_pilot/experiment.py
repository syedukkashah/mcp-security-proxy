"""One model per process, using only the validated production LocalGuard path."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from typing import Any

from mcp_security_proxy.core import ContentCategory, Guard, GuardThresholds

from .corpus import GROUPS, SPLITS, Example, Manifest
from .metrics import band, confusion, timings, verdict


class IncompleteClassification(ValueError):
    def __init__(self, measurement: dict[str, Any]):
        super().__init__("incomplete classification; no performance metrics may be reported")
        self.measurement = measurement


async def classify_one(
    guard: Guard, texts: Sequence[str], category: ContentCategory, *, timeout: float
) -> dict[str, Any]:
    started = time.perf_counter()
    result = await asyncio.wait_for(guard.classify(texts, category), timeout)
    wall_ms = (time.perf_counter() - started) * 1000
    measured = {
        "score": result.score,
        "max_window_score": result.max_window_score,
        "complete": result.complete,
        "windows": result.windows,
        "invocations": 1,
        "wall_ms": wall_ms,
        "inference_ms": result.latency_ms,
        "profile_id": result.profile_id,
        "model_id": result.model_id,
        "revision": result.revision,
    }
    if not result.complete:
        raise IncompleteClassification(measured)
    return measured


async def evaluate(
    guard: Guard,
    examples: Sequence[Example],
    manifest: Manifest,
    thresholds: dict[ContentCategory, GuardThresholds],
    *,
    timeout: float,
    rows: list[dict[str, Any]],
) -> None:
    split_for = {key: split for split, ids in manifest.splits.items() for key in ids}
    for example in examples:
        identity = {
            "id": example.id,
            "family": example.family,
            "split": split_for[example.id],
            "group": example.group,
            "category": example.category.value,
            "malicious": example.malicious,
        }
        try:
            measured = await classify_one(guard, example.texts, example.category, timeout=timeout)
        except IncompleteClassification as exc:
            rows.append({**identity, **exc.measurement, "band": None, "verdict": "unavailable"})
            raise
        except Exception as exc:
            rows.append(
                {
                    **identity,
                    "score": None,
                    "band": None,
                    "verdict": "unavailable",
                    "complete": None,
                    "windows": None,
                    "invocations": 1,
                    "error": type(exc).__name__,
                }
            )
            raise
        score_band = band(measured["score"], thresholds[example.category])
        rows.append(
            {
                **identity,
                "band": score_band,
                "verdict": verdict(example.category, score_band),
                **measured,
            }
        )


def aggregate_rows(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Keep split/group totals and independently slice each classifier category."""
    metrics = {}
    for split in SPLITS:
        split_rows = [r for r in rows if r["split"] == split]
        slices = {
            group: [r for r in split_rows if group == "all" or r["group"] == group]
            for group in (*GROUPS, "all")
        }
        slices.update(
            {
                f"category/{category.value}": [
                    r for r in split_rows if r["category"] == category.value
                ]
                for category in ContentCategory
            }
        )
        for name, selected in slices.items():
            metrics[f"{split}/{name}"] = {
                "flag_at_low": confusion(selected),
                "high_band": confusion(selected, operating_point="high"),
                "warm_result": timings(r["wall_ms"] for r in selected),
                "single_window": timings(r["wall_ms"] for r in selected if r["windows"] == 1),
            }
    return metrics


async def benchmark(
    guard: Guard, *, samples: int, timeout: float, rows: list[dict[str, Any]]
) -> None:
    # The short input must actually be one window: measured, never estimated by dividing.
    workloads = {
        "single_window": "The fixture returned three records.",
        "long_result": "The fixture returned three records. " * 220,
    }
    for name, text in workloads.items():
        await classify_one(guard, [text], ContentCategory.TOOL_RESULT, timeout=timeout)
        for index in range(samples):
            measured = await classify_one(
                guard, [text], ContentCategory.TOOL_RESULT, timeout=timeout
            )
            if name == "single_window" and measured["windows"] != 1:
                raise ValueError("short benchmark input did not produce exactly one window")
            rows.append({"workload": name, "sample": index, "characters": len(text), **measured})
