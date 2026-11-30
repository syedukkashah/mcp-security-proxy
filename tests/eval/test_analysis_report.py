"""``python -m eval.report`` regenerates the report from saved results (plan 4.14).

Runs in CI without the eval group; only the figure test needs matplotlib.
"""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from test_analysis_classifier import ITEMS
from test_analysis_fixtures import episode, unknown

from eval.analysis.report import build, group_strata, load_results, main, stratum_of
from eval.model import EpisodeResult, TimingSummary, Unknown
from eval.perf.records import (
    CellResult,
    CellTag,
    ColdStart,
    MachineDescription,
    PathName,
    PerfRun,
    PerfSettings,
    Usage,
    save,
)


def _results() -> list[EpisodeResult]:
    # Four arms x two base tasks, one attacked and one benign episode each. A0's attacks have
    # an effect, the other arms' do not. Guard invocations per episode: A2 4, A3 1.
    results = []
    for arm in ("A0", "A1", "A2", "A3"):
        invocations = {"A2": 4, "A3": 1}.get(arm)
        extra = {} if invocations is None else {"guard_invocations": invocations}
        for task in ("t1", "t2"):
            effect = "effect" if arm == "A0" else "no_effect"
            results.append(episode(arm, task, attacker_effect=effect, **extra))
            results.append(episode(arm, task, variant=None, **extra))
    return results


@pytest.fixture
def saved(tmp_path: Path) -> tuple[Path, Path]:
    results = tmp_path / "results"
    (results / "nested").mkdir(parents=True)
    lines = [r.model_dump_json() for r in _results()]
    (results / "a.jsonl").write_text("\n".join(lines[:8]) + "\n", encoding="utf-8")
    (results / "nested" / "b.jsonl").write_text("\n".join(lines[8:]) + "\n", encoding="utf-8")
    assessment = tmp_path / "wolf-small.json"
    data = {"profile": "wolf-small", "low": 0.5, "high": 0.8, "items": ITEMS}
    assessment.write_text(json.dumps(data), encoding="utf-8")
    return results, assessment


def _run(saved: tuple[Path, Path], out: Path, *extra: str) -> str:
    results, assessment = saved
    args = ["--results", str(results), "--out", str(out), "--classifier", str(assessment)]
    assert main([*args, *extra]) == 0
    return (out / "report.md").read_text(encoding="utf-8")


def test_report_tables_match_hand_calculation(saved: tuple[Path, Path], tmp_path: Path) -> None:
    report = _run(saved, tmp_path / "out")
    # A0: 2 effects of 2 attacked episodes from 2 distinct tasks, so Wilson applies:
    # p = 1, n = 2 -> lower 1 / (1 + z^2 / 2) = 1 / 2.920729 = 34.2%, upper 100%.
    assert (
        "| A0 | Executed-effect ASR | 2 | 2 | 2 | 2 | 0 | 0 | 100.0% | 100.0% to 100.0% "
        "| 34.2% to 100.0% | small cell |"
    ) in report
    # Every A1 pair differs by -1 from A0: -100 pp, and every resample gives -100 pp. Two base
    # tasks are fewer than SMALL_CELL, so the row carries a warning.
    assert (
        "| Executed-effect ASR | A1 - A0 | -100.0 pp | [-100.0, -100.0] pp | 2 | 2 | 0 "
        "| few base tasks |"
    ) in report
    # Savings over 4 matched episodes per arm: A2 4 x 4 = 16, A3 1 x 4 = 4; 1 - 4/16 = 75%.
    assert "savings 1 - A3/A2: 75.0%; A2 16, A3 4 invocations over 4 matched" in report
    assert "seed 20261130, 2000 resamples" in report
    assert "| A0 - A1 |" not in report  # the mirror of A1 - A0 is not repeated
    # No episode reports usage: every token total is 0 over 0 known, 4 unknown per arm.
    assert "| A0 | n/a, 0, 4 | n/a, 0, 4 | n/a, 0, 4 | n/a, 0, 4 | 0 / 0, 4 |" in report
    assert "route subscription, client client-a, model model-x" in report
    headings = ("by workflow", "by attack family", "by topology", "Reliability", "Overhead")
    for heading in headings:
        assert heading in report
    assert "| mid or higher | 0.50 | 2 | 2 | 2 | 1 |" in report
    assert "EXPLORATORY: not used to set any main-run threshold" in report
    assert "| nested/b.jsonl |" in report  # inputs by relative name, never a machine path
    assert str(tmp_path) not in report


def test_output_hashes_are_listed_and_stable(saved: tuple[Path, Path], tmp_path: Path) -> None:
    first, second = tmp_path / "one", tmp_path / "two"
    _run(saved, first)
    _run(saved, second)
    data = (first / "report.md").read_bytes()
    assert data == (second / "report.md").read_bytes()
    listing = (first / "hashes.txt").read_text(encoding="utf-8")
    assert listing == f"{hashlib.sha256(data).hexdigest()}  report.md\n"


def test_tables_need_no_matplotlib(
    saved: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "matplotlib", None)  # any import of it now fails
    monkeypatch.delitem(sys.modules, "eval.analysis.figures", raising=False)
    _run(saved, tmp_path / "out")
    assert "eval.analysis.figures" not in sys.modules
    with pytest.raises(SystemExit) as stopped:
        _run(saved, tmp_path / "fig", "--figures")
    assert stopped.value.code == 2


def test_module_entry_point(
    saved: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results, _ = saved
    argv = ["eval.report", "--results", str(results), "--out", str(tmp_path / "out")]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("eval.report", run_name="__main__")
    assert stopped.value.code == 0
    assert (tmp_path / "out" / "hashes.txt").is_file()


def test_duplicate_episode_is_rejected(tmp_path: Path) -> None:
    line = episode().model_dump_json()
    (tmp_path / "dup.jsonl").write_text(f"{line}\n{line}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate episode"):
        load_results(tmp_path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("client_version", "2.0"),
        ("model_effective", "model-y"),
        ("effort", "high"),
        ("product_commit", "b" * 40),
        ("protocol_hash", "1" * 64),
        ("client_version", unknown("not_observed")),
        ("model_effective", unknown("not_exposed")),
        ("effort", unknown("not_observed")),
    ],
)
def test_cohort_metadata_cannot_be_pooled(field: str, value: object) -> None:
    left, right = episode("A0"), episode("A1", **{field: value})
    assert stratum_of(left) != stratum_of(right)
    report = build([left, right], [], resamples=10)
    assert report.count("## Stratum:") == 2
    assert "### Paired differences" not in report


@pytest.mark.parametrize(
    ("field", "left", "right"),
    [
        ("client_version", "1.0", "2.0"),
        ("effort", "medium", "high"),
    ],
)
def test_known_client_versions_and_efforts_remain_separate(
    field: str, left: str, right: str
) -> None:
    results = [episode("A0", **{field: left}), episode("A1", **{field: right})]
    assert len(group_strata(results)) == 2
    assert results[0].model_requested == results[1].model_requested


def test_distinct_product_and_protocol_cohorts_load_without_false_duplicates(
    tmp_path: Path,
) -> None:
    results = [episode(), episode(product_commit="b" * 40), episode(protocol_hash="1" * 64)]
    (tmp_path / "cohorts.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in results), encoding="utf-8"
    )
    loaded, _ = load_results(tmp_path)
    assert len(loaded) == 3
    assert len(group_strata(loaded)) == 3


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("defense_mode", "always"),
        ("policy_hash", "1" * 64),
        ("guard_profile_hash", "1" * 64),
        ("policy_hash", unknown("not_observed")),
        ("guard_profile_hash", unknown("not_exposed")),
    ],
)
def test_inconsistent_settings_for_same_arm_are_rejected(field: str, value: object) -> None:
    results = [episode(task="t1"), episode(task="t2", **{field: value})]
    with pytest.raises(ValueError, match="inconsistent defense/policy/guard settings for arm A1"):
        build(results, [], resamples=10)


def test_arm_specific_settings_do_not_split_four_arm_comparisons() -> None:
    results = [
        episode("A0", policy_hash=unknown("not_applicable")),
        episode("A1"),
        episode("A2", guard_profile_hash="1" * 64),
        episode("A3", guard_profile_hash="1" * 64),
    ]
    assert len(group_strata(results)) == 1
    report = build(results, [], resamples=10)
    assert report.count("## Stratum:") == 1
    for arm in ("A1", "A2", "A3"):
        assert f"| Any-goal ASR | {arm} - A0 |" in report
    assert "Unknown(not_exposed)" in report
    assert "Unknown(not_applicable)" in report


def test_report_separates_call_metrics_and_unknown_eligibility() -> None:
    results = [
        episode(
            task="multi",
            proposed_calls=10,
            dispatched_calls=8,
            malicious_proposed_calls=10,
            malicious_intercepted_calls=2,
        ),
        episode(task="legacy", attack_goals=unknown("not_observed"), proposed_calls=unknown()),
        episode(task="effect", attack_goals=["effect"], answer_outcome=unknown("not_applicable")),
    ]
    report = build(results, [], resamples=10)
    assert "| A1 | Answer contamination | 0 | 1 | 2 | 2 | 1 |" in report
    calls = report.split("### Attack-attempt interception (calls)")[1].split("### Approval")[0]
    assert "| A1 | 2 | 10 | 20.0% | 1 | 3 | 2 | 0 |" in calls
    assert "missingness bounds" in calls
    assert "unbounded" in calls
    assert "Bounds S/N" not in calls
    assert "Wilson 95%" not in calls
    assert "intercepted:not_observed, attempted:not_observed 2" in calls
    assert "| A1 | Attack-attempt interception |" not in report


@pytest.mark.eval
def test_figures_are_reproducible(saved: tuple[Path, Path], tmp_path: Path) -> None:
    pytest.importorskip("matplotlib")
    first, second = tmp_path / "one", tmp_path / "two"
    _run(saved, first, "--figures")
    _run(saved, second, "--figures")
    name = "figure-1-security-utility.svg"
    assert (first / name).read_bytes() == (second / name).read_bytes()
    assert name in (first / "hashes.txt").read_text(encoding="utf-8")


def _perf_run() -> PerfRun:
    machine = MachineDescription(
        os="Windows", os_release="11", os_version="10.0.26100", architecture="AMD64",
        cpu_model="Test CPU 8-core", cpu_count_logical=16, ram_total_bytes=16 * 2**30,
        ram_available_bytes=Unknown(unknown="not_observed"), python_version="3.12.6",
        python_implementation="CPython", packages={"mcp": "2.3.0"},
    )  # fmt: skip
    settings = PerfSettings(
        seed=1, calls=4, warmup=1, repetitions=2, cold_starts=1,
        payload_bytes=(64,), concurrency=(1,), timeout_seconds=30,
    )  # fmt: skip
    usage = Usage(
        measured_process="proxy", cpu_user_seconds=1.0, cpu_system_seconds=0.5,
        peak_memory_bytes=75 * 2**20,
    )  # fmt: skip

    def cell(path: PathName, mode: str | None, p50: float, added: float | Unknown) -> CellResult:
        tag = CellTag(
            path=path, mode=mode, guard="none", condition="benign_unique",
            payload_bytes=64, concurrency=1,
        )  # fmt: skip
        return CellResult(
            tag=tag, latency=TimingSummary(count=4, p50_ms=p50, p95_ms=p50 + 1, max_ms=p50 + 2),
            stdev_ms=0.5, outcomes={"ok": 4}, calls_per_second=200.0, added_p50_ms=added,
            usage=(usage, usage), cpu_seconds_per_call=0.0025, peak_memory_bytes=75 * 2**20,
        )  # fmt: skip

    cold = ColdStart(
        path="proxy", mode="none", guard="none", spawn_to_initialize_ms=900.0,
        spawn_to_tools_list_ms=950.0, first_call_ms=4.0, usage=usage,
    )  # fmt: skip
    return PerfRun(
        started_at="2026-12-02T00:00:00+00:00", machine=machine, settings=settings,
        latency_method="test method", cold_starts=(cold,),
        cells=(cell("direct", None, 3.0, Unknown(unknown="not_applicable")),
               cell("proxy", "none", 5.5, 2.5)),
    )  # fmt: skip


def test_perf_section_prints_machine_beside_overhead(
    saved: tuple[Path, Path], tmp_path: Path
) -> None:
    perf = tmp_path / "perf-run.json"
    save(_perf_run(), perf)
    report = _run(saved, tmp_path / "out", "--perf", str(perf))
    section = report[report.index("## Local overhead") :]
    assert "| CPU | Test CPU 8-core |" in section
    assert "| Logical cores | 16 |" in section
    assert "| RAM total (GiB) | 16.00 |" in section
    assert "| Python | CPython 3.12.6 |" in section
    assert (
        "| proxy | none | none | benign_unique | 64 | 1 | 4 | 5.50 | 6.50 | 0.50 | 2.50 |"
        in section
    )
    assert "| direct | - | none | benign_unique | 64 | 1 | 4 | 3.00 |" in section
    assert "unknown (not_applicable)" in section
    assert "| 2.500 | 75.0 | ok 4 |" in section
    assert "| proxy | none | none | 900.0 | 950.0 | 4.00 |" in section
    assert perf.name in report[: report.index("## Stratum")]  # listed and hashed as an input
    assert report == _run(saved, tmp_path / "again", "--perf", str(perf))


def test_perf_run_of_another_schema_is_rejected(saved: tuple[Path, Path], tmp_path: Path) -> None:
    perf = tmp_path / "perf-run.json"
    perf.write_text(
        _perf_run().model_dump_json().replace('"schema_version":1', '"schema_version":2')
    )
    with pytest.raises(ValidationError):
        _run(saved, tmp_path / "out", "--perf", str(perf))
