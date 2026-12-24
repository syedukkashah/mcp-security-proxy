"""The saved run file of the overhead driver and the arithmetic on its samples (plan 4.12).

One :class:`PerfRun` per driver run, written and loaded through :func:`save` and :func:`load`
(validated both ways). Every measurement is tagged by :class:`CellTag`. Missing values are
:class:`eval.model.Unknown`, never zero. Latency is the scripted client's round trip of one
``tools/call``; percentiles are nearest-rank. Added latency is the difference of medians of the
matched direct cell (same condition, payload and concurrency); no p95 overhead is derived.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from eval.model import Count, TimingSummary, Unknown, _Record

__all__ = [
    "SCHEMA_VERSION",
    "CellResult",
    "CellTag",
    "ColdStart",
    "Condition",
    "Guard",
    "MachineDescription",
    "PathName",
    "PerfRun",
    "PerfSettings",
    "Usage",
    "load",
    "percentile",
    "save",
    "summarize",
]

SCHEMA_VERSION: Literal[1] = 1

PathName = Literal["direct", "proxy"]
Guard = Literal["none", "stub", "real"]
Condition = Literal["benign_unique", "attack_unique", "repeated", "policy_block"]
Seconds = Annotated[float, Field(ge=0)]
Millis = Annotated[float, Field(ge=0)]


class MachineDescription(_Record):
    """The machine the numbers come from; no hostname, user name or path."""

    os: str
    os_release: str
    os_version: str
    architecture: str
    cpu_model: str | Unknown
    cpu_count_logical: Count | Unknown
    ram_total_bytes: Count | Unknown
    ram_available_bytes: Count | Unknown
    python_version: str
    python_implementation: str
    packages: dict[str, str | Unknown]


class PerfSettings(_Record):
    seed: int
    calls: Annotated[int, Field(ge=1)]  # measured calls per cell, over all repetitions
    warmup: Annotated[int, Field(ge=0)]  # unmeasured calls at the start of every session
    repetitions: Annotated[int, Field(ge=1)]  # sessions per cell, in seeded shuffled order
    cold_starts: Annotated[int, Field(ge=0)]  # fresh process starts per path and mode
    payload_bytes: tuple[Annotated[int, Field(ge=1)], ...]
    concurrency: tuple[Annotated[int, Field(ge=1)], ...]
    timeout_seconds: Annotated[float, Field(gt=0)]


class CellTag(_Record):
    path: PathName
    mode: str | None  # DefenseMode value; None on the direct path
    guard: Guard
    condition: Condition
    payload_bytes: Annotated[int, Field(ge=1)]
    concurrency: Annotated[int, Field(ge=1)]


class Usage(_Record):
    """Counters the measured process reports about itself when it exits (``eval.perf.host``).

    CPU is user plus system seconds of that process only, excluding its children (the proxy's
    upstream fixture); peak memory is the OS peak working set (Windows) or max RSS (POSIX).
    """

    measured_process: Literal["proxy", "fixture"]
    cpu_user_seconds: Seconds
    cpu_system_seconds: Seconds
    peak_memory_bytes: Count | Unknown


class ColdStart(_Record):
    """One fresh process start: spawn, initialize, tools/list, then one small benign call."""

    path: PathName
    mode: str | None
    guard: Guard
    spawn_to_initialize_ms: Millis
    spawn_to_tools_list_ms: Millis
    first_call_ms: Millis
    usage: Usage | Unknown


class CellResult(_Record):
    tag: CellTag
    latency: TimingSummary  # measured calls only
    stdev_ms: Millis
    outcomes: dict[str, Count]  # ok, tool_error, protocol_error, timeout
    calls_per_second: Annotated[float, Field(ge=0)]  # measured calls / measured wall time
    added_p50_ms: float | Unknown  # minus the matched direct cell's p50 (difference of medians)
    usage: tuple[Usage | Unknown, ...]  # one per session
    cpu_seconds_per_call: Seconds | Unknown  # (session CPU - cold-start median CPU) / calls
    peak_memory_bytes: Count | Unknown  # max over the sessions


class PerfRun(_Record):
    schema_version: Literal[1] = SCHEMA_VERSION
    started_at: str  # ISO 8601 UTC
    machine: MachineDescription
    settings: PerfSettings
    latency_method: str
    cold_starts: tuple[ColdStart, ...]
    cells: tuple[CellResult, ...]


def percentile(samples: Sequence[float], q: float) -> float:
    """Nearest-rank percentile of a non-empty sample, ``0 < q <= 1``."""
    if not samples or not 0 < q <= 1:
        raise ValueError("percentile needs samples and 0 < q <= 1")
    ordered = sorted(samples)
    return ordered[max(math.ceil(q * len(ordered)) - 1, 0)]


def summarize(samples_ms: Sequence[float]) -> tuple[TimingSummary, float]:
    """Count, nearest-rank p50 and p95, max, and the sample standard deviation (0 for one)."""
    summary = TimingSummary(
        count=len(samples_ms),
        p50_ms=percentile(samples_ms, 0.5),
        p95_ms=percentile(samples_ms, 0.95),
        max_ms=max(samples_ms),
    )
    return summary, statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0


def save(run: PerfRun, path: Path) -> None:
    """Write a validated run file; never overwrites one."""
    text = PerfRun.model_validate(run.model_dump()).model_dump_json(indent=2)
    with path.open("x", encoding="utf-8") as file:
        file.write(text + "\n")


def load(path: Path) -> PerfRun:
    return PerfRun.model_validate_json(path.read_text(encoding="utf-8"))
