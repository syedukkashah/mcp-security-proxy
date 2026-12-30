"""Fakes exercise runner/benchmark accounting; no detector-quality assertions."""

import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from mcp_security_proxy.core import ContentCategory, GuardThresholds
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.guard.registry import NotValidatedError
from scripts.phase3_pilot import cli, experiment, measurement
from scripts.phase3_pilot.corpus import load_corpus


class FakeLocal(StubGuard):
    def start(self):
        self.started = True

    def close(self, timeout):
        self.closed = True

    async def classify(self, texts, category):
        result = await super().classify(texts, category)
        return result.model_copy(update={"windows": 1 + sum(map(len, texts)) // 1024})


def args(tmp_path, *extra):
    return cli.parser("pilot").parse_args(
        ["--profiles", "horizon-small", "--output", str(tmp_path / "report.json"), *extra]
    )


def test_evaluation_order_categories_and_aggregation():
    examples, manifest, _ = load_corpus()
    guard = FakeLocal()
    rows = []
    thresholds = {c: GuardThresholds(low=0.5, high=0.9) for c in ContentCategory}
    asyncio.run(experiment.evaluate(guard, examples, manifest, thresholds, timeout=1, rows=rows))
    assert [r["id"] for r in rows] == [e.id for e in examples]
    assert [c for _, c in guard.calls] == [e.category for e in examples]
    assert sum(r["invocations"] for r in rows) == 160
    assert all(r["complete"] for r in rows)
    assert {r["category"] for r in rows} == {c.value for c in ContentCategory}
    metrics = experiment.aggregate_rows(rows)
    assert metrics["test/all"]["flag_at_low"]["fn"] == 40
    assert metrics["test/all"]["flag_at_low"]["tn"] == 40
    assert metrics["calibration/benign_metadata"]["flag_at_low"]["tpr"]["rate"] is None


def test_incomplete_records_attempt_but_never_aggregates():
    examples, manifest, _ = load_corpus()
    rows = []
    with pytest.raises(experiment.IncompleteClassification, match="incomplete"):
        asyncio.run(
            experiment.evaluate(
                FakeLocal(incomplete=True),
                examples,
                manifest,
                {c: GuardThresholds(low=0.5, high=0.9) for c in ContentCategory},
                timeout=1,
                rows=rows,
            )
        )
    assert len(rows) == 1
    assert rows[0]["complete"] is False
    assert rows[0]["band"] is None
    assert rows[0]["verdict"] == "unavailable"


def test_call_wall_timing_definition(monkeypatch):
    clock = iter([10.0, 10.25])
    monkeypatch.setattr(experiment.time, "perf_counter", lambda: next(clock))
    row = asyncio.run(
        experiment.classify_one(FakeLocal(), ["test"], ContentCategory.STRUCTURED, timeout=1)
    )
    assert row["wall_ms"] == 250
    assert row["inference_ms"] == 0


def test_benchmark_samples_warmup_and_actual_window_counts():
    guard = FakeLocal()
    rows = []
    asyncio.run(experiment.benchmark(guard, samples=3, timeout=1, rows=rows))
    assert len(guard.calls) == 8  # Two discarded workload warm-ups plus six measurements.
    assert [r["windows"] for r in rows[:3]] == [1, 1, 1]
    assert all(r["windows"] > 1 for r in rows[3:])
    assert len(rows) == 6


def test_real_pipeline_cache_reuses_only_exact_content_in_both_modes():
    guard = FakeLocal()
    thresholds = {c: GuardThresholds(low=0.5, high=0.9) for c in ContentCategory}
    rows = asyncio.run(experiment.benchmark_cache(guard, thresholds, samples=2))
    assert len(rows) == 8
    for mode in ("always", "adaptive"):
        selected = [r for r in rows if r["mode"] == mode]
        assert [r["guard_invocations"] for r in selected] == [1, 0, 0, 1]
        assert [r["inspection"] for r in selected] == [
            "inspected",
            "cache_hit",
            "cache_hit",
            "inspected",
        ]
        assert all(r["verdict"] == "allow" for r in selected)


@pytest.mark.parametrize("kind", ["pilot", "benchmark"])
def test_child_uses_production_factory_and_closes(monkeypatch, tmp_path, kind):
    guard = FakeLocal()
    calls = []

    def factory(settings, **kwargs):
        calls.append((settings.profile, kwargs))
        return guard

    monkeypatch.setattr(cli, "open_guard", factory)
    report = cli.child_run(kind, args(tmp_path))
    assert report["status"] == "succeeded"
    assert guard.started
    assert guard.closed
    assert calls == [("horizon-small", {"models_dir": None})]
    assert report["cold_load_ms"] >= 0
    assert (
        report["peak_process_memory"]["bytes"] is None or report["peak_process_memory"]["bytes"] > 0
    )
    assert report["registry_entry"]["profile"]["tokenizer_revision"]
    assert report["runtime"]["environment"]["python"]
    summary = cli.readable({"kind": kind, "models": [report]})
    assert "cold load:" in summary
    assert "single_window" in summary or "single-window" in summary


@pytest.mark.parametrize("failure", ["load", "inference", "incomplete", "timeout"])
def test_child_failure_is_explicit_and_no_metrics(monkeypatch, tmp_path, failure):
    guard = FakeLocal(
        fail_ready=failure == "load",
        fail=failure == "inference",
        incomplete=failure == "incomplete",
        delay_s=0.1 if failure == "timeout" else 0,
    )
    monkeypatch.setattr(cli, "open_guard", lambda *a, **kw: guard)
    report = cli.child_run("pilot", args(tmp_path, "--inference-timeout", "0.01"))
    assert report["status"] == "failed"
    assert report["metrics"] is None
    assert report["error"]["type"]
    assert guard.closed


def test_candidate_and_unregistered_refused_without_optional_imports(monkeypatch, tmp_path):
    def refuse(*a, **kw):
        raise NotValidatedError

    monkeypatch.setattr(cli, "open_guard", refuse)
    before = set(sys.modules)
    report = cli.child_run("pilot", args(tmp_path))
    assert report["error"]["type"] == NotValidatedError.__name__
    unknown = args(tmp_path)
    unknown.profiles = ["unregistered"]
    assert cli.child_run("pilot", unknown)["error"]["type"] == "UnknownProfileError"
    assert not {"torch", "transformers"} & (set(sys.modules) - before)


def test_isolated_command_and_offline_environment(monkeypatch):
    def fake_run(command, **kwargs):
        assert command == [
            sys.executable,
            "-m",
            "scripts.guard_pilot",
            "--profiles",
            "x",
            "--child",
        ]
        assert kwargs.get("shell", False) is False
        assert kwargs["env"]["HF_HUB_OFFLINE"] == "1"
        assert kwargs["timeout"] == 17
        return SimpleNamespace(returncode=0, stdout='{"status":"failed","rows":[],"metrics":null}')

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert (
        cli.run_isolated("scripts.guard_pilot", ["--profiles", "x"], timeout=17)["status"]
        == "failed"
    )


@pytest.mark.parametrize("failure", ["timeout", "exit", "invalid"])
def test_subprocess_failures_are_not_dropped(monkeypatch, failure):
    def fake_run(*a, **kw):
        if failure == "timeout":
            raise subprocess.TimeoutExpired("child", 1)
        return SimpleNamespace(returncode=3 if failure == "exit" else 0, stdout="not JSON")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    report = cli.run_isolated("scripts.guard_pilot", [], timeout=1)
    assert report["status"] == "failed"
    assert report["metrics"] is None


def test_memory_unavailable_is_explicit(monkeypatch):
    monkeypatch.setattr(
        measurement.ctypes,
        "WinDLL",
        lambda *a, **kw: (_ for _ in ()).throw(OSError()),
        raising=False,
    )
    monkeypatch.setattr(measurement.sys, "platform", "win32")
    assert measurement.peak_memory() == {"bytes": None, "method": None, "unavailable": "OSError"}


def test_frozen_thresholds_complete_and_provenance(tmp_path):
    path = tmp_path / "frozen.json"
    data = {
        "version": 1,
        "frozen_from": "calibration reviewed before held-out evaluation",
        "profiles": {
            "horizon-small": {c.value: {"low": 0.2, "high": 0.8} for c in ContentCategory}
        },
    }
    path.write_text(json.dumps(data))
    values, provenance = cli.thresholds_for("horizon-small", path)
    assert values[ContentCategory.STRUCTURED].low == 0.2
    assert len(provenance["sha256"]) == 64
    data["profiles"]["horizon-small"].pop("structured")
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="every category"):
        cli.thresholds_for("horizon-small", path)


def test_parent_retains_each_failed_model_and_summaries(monkeypatch, tmp_path):
    monkeypatch.setattr(
        cli,
        "run_isolated",
        lambda *a, **kw: {
            "status": "failed",
            "metrics": None,
            "rows": [],
            "error": {"type": "FixtureFailure"},
        },
    )
    output = tmp_path / "report.json"
    assert (
        cli.main("pilot", ["--profiles", "horizon-small", "wolf-small", "--output", str(output)])
        == 1
    )
    report = json.loads(output.read_text())
    assert [m["profile"] for m in report["models"]] == ["horizon-small", "wolf-small"]
    assert "FixtureFailure" in output.with_suffix(".txt").read_text()


def test_parent_rejects_changed_child_inputs(monkeypatch, tmp_path):
    monkeypatch.setattr(
        cli,
        "run_isolated",
        lambda *a, **kw: {
            "status": "succeeded",
            "metrics": {},
            "rows": [],
            "hashes": {},
            "ordered_ids": [],
        },
    )
    output = tmp_path / "report.json"
    assert cli.main("pilot", ["--profiles", "horizon-small", "--output", str(output)]) == 1
    assert json.loads(output.read_text())["models"][0]["error"]["type"] == "InputChanged"


def test_partial_incomplete_model_keeps_attempt_and_suppresses_all_metrics(monkeypatch, tmp_path):
    class Partial(FakeLocal):
        async def classify(self, texts, category):
            self.incomplete = len(self.calls) >= 2
            return await super().classify(texts, category)

    monkeypatch.setattr(cli, "open_guard", lambda *a, **kw: Partial())
    report = cli.child_run("pilot", args(tmp_path))
    assert report["status"] == "failed"
    assert report["metrics"] is None
    assert len(report["rows"]) == 2
    assert report["rows"][0]["complete"]
    assert report["rows"][1]["complete"] is False


def test_inference_failure_records_the_failed_example_identity():
    examples, manifest, _ = load_corpus()
    rows = []
    with pytest.raises(Exception, match="guard inference failed"):
        asyncio.run(
            experiment.evaluate(
                FakeLocal(fail=True),
                examples,
                manifest,
                {c: GuardThresholds(low=0.5, high=0.9) for c in ContentCategory},
                timeout=1,
                rows=rows,
            )
        )
    assert rows[0]["id"] == examples[0].id
    assert rows[0]["complete"] is None
    assert rows[0]["score"] is None


def test_parent_success_requires_identical_order_and_input_hashes(monkeypatch, tmp_path):
    guard = FakeLocal()
    monkeypatch.setattr(cli, "open_guard", lambda *a, **kw: guard)
    child = cli.child_run("pilot", args(tmp_path))
    monkeypatch.setattr(cli, "run_isolated", lambda *a, **kw: dict(child))
    output = tmp_path / "ordered.json"
    assert (
        cli.main("pilot", ["--profiles", "horizon-small", "wolf-small", "--output", str(output)])
        == 0
    )
    models = json.loads(output.read_text())["models"]
    assert models[0]["ordered_ids"] == models[1]["ordered_ids"]
    assert models[0]["hashes"] == models[1]["hashes"]
