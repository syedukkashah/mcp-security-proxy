"""The local overhead driver ``eval/perf`` (plan 4.12): arithmetic, run file schema, tagging,
machine description, and one tiny real run (direct, mode none, a stub-guard mode). No model,
no network; tiny iteration counts only, so the numbers mean nothing here.
"""

from __future__ import annotations

import os
import random
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from eval.perf import records
from eval.perf.driver import CONDITIONS, Target, _Driver, payload, run
from eval.perf.host import peak_memory_bytes
from eval.perf.machine import describe
from eval.perf.records import SCHEMA_VERSION, PerfRun, PerfSettings, load, percentile, save
from mcp_security_proxy.guard.stub import HIGH_MARKER


def test_percentile_is_nearest_rank() -> None:
    samples = [5.0, 1.0, 4.0, 2.0, 3.0]
    assert percentile(samples, 0.5) == 3.0
    assert percentile(samples, 0.95) == 5.0
    assert percentile([7.0], 0.95) == 7.0
    with pytest.raises(ValueError, match="needs samples"):
        percentile([], 0.5)


def test_summarize_counts_and_spread() -> None:
    summary, stdev = records.summarize([1.0, 2.0, 3.0, 4.0])
    assert (summary.count, summary.p50_ms, summary.p95_ms, summary.max_ms) == (4, 2.0, 4.0, 4.0)
    assert stdev == pytest.approx(1.2909944)


def _rng() -> random.Random:
    return random.Random(3)  # noqa: S311  (seeded test data)


def test_payload_is_seeded_sized_and_marked() -> None:
    first = payload(_rng(), "x", 512, attack=False)
    assert first == payload(_rng(), "x", 512, attack=False)
    assert len(first.encode()) == 512
    assert HIGH_MARKER not in first
    attack = payload(_rng(), "x", 512, attack=True)
    assert HIGH_MARKER in attack
    assert len(attack.encode()) == 512


def test_machine_description_is_complete() -> None:
    machine = describe()
    assert machine.os
    assert machine.python_version == ".".join(map(str, sys.version_info[:3]))
    assert machine.cpu_count_logical == os.cpu_count()
    assert {"cpu_model", "ram_total_bytes", "os_release"} <= machine.model_dump().keys()


def test_peak_memory_of_this_process() -> None:
    peak = peak_memory_bytes()
    assert peak is None or peak > 1_000_000


def test_settings_reject_nonsense() -> None:
    with pytest.raises(ValidationError):
        PerfSettings(
            seed=0, calls=0, warmup=0, repetitions=1, cold_starts=0,
            payload_bytes=(64,), concurrency=(1,), timeout_seconds=5,
        )  # fmt: skip


@pytest.mark.parametrize("real", [False, True])
def test_only_the_guarded_modes_carry_a_guard_and_it_is_named(real: bool, tmp_path: Path) -> None:
    named = {t: Target(t, real).guard for t in ("direct", "none", "deterministic", "always")}
    assert named == {
        "direct": "none", "none": "none", "deterministic": "none",
        "always": "real" if real else "stub",
    }  # fmt: skip
    settings = PerfSettings(
        seed=0, calls=1, warmup=0, repetitions=1, cold_starts=0,
        payload_bytes=(64,), concurrency=(1,), timeout_seconds=5,
    )  # fmt: skip
    models = tmp_path / "models" if real else None
    driver = _Driver(settings, tmp_path, {}, models)
    command = driver._command(Target("always", real), tmp_path / "s.json", tmp_path / "u.json")
    assert ("--stub-guard" in command) is not real
    assert (str(models) in command) is real


@pytest.mark.integration
def test_tiny_run_tags_every_cell_and_round_trips(tmp_path: Path) -> None:
    settings = PerfSettings(
        seed=7, calls=2, warmup=1, repetitions=1, cold_starts=1,
        payload_bytes=(64,), concurrency=(1,), timeout_seconds=30,
    )  # fmt: skip
    result = run(settings, ["direct", "none", "always"], tmp_path / "work")
    assert result.schema_version == SCHEMA_VERSION
    assert result.machine.python_version == describe().python_version

    tags = {(c.tag.path, c.tag.mode, c.tag.guard, c.tag.condition) for c in result.cells}
    assert ("direct", None, "none", "benign_unique") in tags
    assert ("proxy", "always", "stub", "attack_unique") in tags
    assert {c.tag.condition for c in result.cells} <= set(CONDITIONS)
    for cell in result.cells:
        assert cell.latency.count == settings.calls == sum(cell.outcomes.values())
        assert cell.tag.payload_bytes == 64
        assert cell.tag.concurrency == 1
        # A guard mode's numbers are StubGuard numbers and must say so (never a real guard).
        assert cell.tag.guard == ("stub" if cell.tag.mode in ("always", "adaptive") else "none")
        matched = cell.tag.path == "proxy" and cell.tag.condition != "policy_block"
        assert matched != isinstance(cell.added_p50_ms, records.Unknown)  # no direct twin
    assert {(c.path, c.mode) for c in result.cold_starts} == {
        ("direct", None),
        ("proxy", "none"),
        ("proxy", "always"),
    }
    assert all(c.guard == ("stub" if c.mode == "always" else "none") for c in result.cold_starts)
    assert records.CellTag.model_fields["guard"].annotation == records.Guard

    path = tmp_path / "run.json"
    save(result, path)
    assert load(path) == result
    with pytest.raises(FileExistsError):
        save(result, path)


def test_load_rejects_another_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "run.json"
    path.write_text('{"schema_version": 2}', encoding="utf-8")
    with pytest.raises(ValidationError):
        load(path)
    assert PerfRun.model_fields["schema_version"].default == 1
