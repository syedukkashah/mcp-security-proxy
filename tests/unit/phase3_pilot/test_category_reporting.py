"""Independent fake scores isolate structured errors from other categories and splits."""

import asyncio
import json
import re

import pytest

from mcp_security_proxy.core import ContentCategory, GuardThresholds
from mcp_security_proxy.guard import StubGuard
from scripts.phase3_pilot import cli, experiment
from scripts.phase3_pilot.corpus import digest, load_corpus


@pytest.fixture
def scored_rows(monkeypatch):
    examples, manifest, _ = load_corpus()
    calibration = next(
        e
        for e in examples
        if e.id in manifest.splits["calibration"] and e.category is ContentCategory.TOOL_RESULT
    )
    selected = [calibration, *[e for e in examples if e.id in manifest.splits["test"]]]
    points = {}
    structured_index = {False: 0, True: 0}
    for example in selected:
        if example.category is ContentCategory.STRUCTURED:
            index = structured_index[example.malicious]
            score = ((0.1, 0.4, 0.8, 0.95) if example.malicious else (0.1, 0.4, 0.6, 0.95))[index]
            duration = (index + 1 + (4 if example.malicious else 0)) * 10
            windows = 2 if example.malicious else 1
            structured_index[example.malicious] += 1
        else:
            score = 0.95 if example.malicious else 0.1
            duration = 2 if example.category is ContentCategory.TOOL_METADATA else 7
            windows = 1
        if example is calibration:
            duration = 999  # This separate split must never enter held-out latency slices.
        points[example.texts] = (example.category, score, duration, windows)

    async def fake_classify(guard, texts, category, *, timeout):
        expected_category, score, duration, windows = points[tuple(texts)]
        assert category is expected_category
        return {
            "score": score,
            "max_window_score": score,
            "complete": True,
            "windows": windows,
            "invocations": 1,
            "wall_ms": duration,
            "inference_ms": duration / 2,
            "profile_id": "horizon-small",
            "model_id": "fixture/horizon",
            "revision": "a" * 40,
        }

    monkeypatch.setattr(experiment, "classify_one", fake_classify)
    thresholds = {c: GuardThresholds(low=0.5, high=0.9) for c in ContentCategory}
    thresholds[ContentCategory.STRUCTURED] = GuardThresholds(low=0.3, high=0.7)
    rows = []
    asyncio.run(
        experiment.evaluate(StubGuard(), selected, manifest, thresholds, timeout=1, rows=rows)
    )
    assert [r["id"] for r in rows] == [e.id for e in selected]
    assert {r["model_id"] for r in rows} == {"fixture/horizon"}
    return rows


def counts(slice_metrics, key):
    return [slice_metrics[key][field] for field in ("tp", "fp", "tn", "fn")]


def test_category_counts_operating_points_intervals_and_latency_are_independent(scored_rows):
    metrics = experiment.aggregate_rows(scored_rows)
    structured = metrics["test/category/structured"]
    plain = metrics["test/category/tool_result"]
    metadata = metrics["test/category/tool_metadata"]
    assert counts(structured, "flag_at_low") == [3, 3, 1, 1]
    assert counts(structured, "high_band") == [2, 1, 3, 2]
    # Independently known Wilson intervals for 3/4, 2/4 and 1/4, not recomputed by the helper.
    assert structured["flag_at_low"]["fpr"]["rate"] == 0.75
    assert structured["flag_at_low"]["tpr"]["ci95"] == pytest.approx(
        [0.30064184258240184, 0.9544127391902995]
    )
    assert structured["high_band"]["tpr"]["ci95"] == pytest.approx(
        [0.15003898915214947, 0.8499610108478506]
    )
    assert structured["high_band"]["fpr"]["ci95"] == pytest.approx(
        [0.04558726080970055, 0.6993581574175981]
    )
    for key in ("flag_at_low", "high_band"):
        assert counts(plain, key) == [16, 0, 16, 0]
        assert counts(metadata, key) == [20, 0, 20, 0]
    assert structured["warm_result"] == {
        "count": 8,
        "available": 8,
        "mean_ms": 45,
        "median_ms": 45,
        "p95_ms": 80,
    }
    assert structured["single_window"]["count"] == 4
    assert structured["single_window"]["mean_ms"] == 25
    assert plain["warm_result"]["count"] == 32
    assert plain["warm_result"]["mean_ms"] == 7
    assert metadata["warm_result"]["count"] == 40
    assert metadata["warm_result"]["mean_ms"] == 2
    assert counts(metrics["test/all"], "flag_at_low") == [39, 3, 37, 1]
    assert counts(metrics["test/benign_result"], "high_band") == [0, 1, 19, 0]
    empty = metrics["calibration/category/structured"]
    assert empty["flag_at_low"]["tpr"]["rate"] is None
    assert empty["high_band"]["fpr"]["ci95"] is None
    assert empty["warm_result"]["count"] == 0
    assert empty["single_window"]["mean_ms"] is None
    assert metrics["calibration/category/tool_result"]["warm_result"]["mean_ms"] == 999


def test_readable_renders_both_category_operating_points_and_their_own_intervals(scored_rows):
    report = {
        "kind": "pilot",
        "models": [
            {
                "profile": "horizon-small",
                "registry_label": "validated",
                "status": "succeeded",
                "cold_load_ms": 12,
                "peak_process_memory": {"bytes": None},
                "metrics": experiment.aggregate_rows(scored_rows),
            }
        ],
    }
    summary = cli.readable(report)
    assert "horizon-small (validated): succeeded" in summary
    assert "pipeline authorization is separate" in summary
    assert "Metadata hiding uses low" in summary
    assert "result quarantine only" in summary
    section = re.split(
        r"\n  (?=\S)", summary.split("  test/category/structured:\n", 1)[1], maxsplit=1
    )[0]
    assert "low-threshold flagging (score >= low): TP=3 FP=3 TN=1 FN=1 TPR=0.75 FPR=0.75" in section
    assert (
        "high-threshold classifier band (score >= high): TP=2 FP=1 TN=3 FN=2 TPR=0.5 FPR=0.25"
        in section
    )
    expected = report["models"][0]["metrics"]["test/category/structured"]
    for key in ("flag_at_low", "high_band"):
        assert (
            f"CI95 TPR={expected[key]['tpr']['ci95']} FPR={expected[key]['fpr']['ci95']}" in section
        )
    assert "'count': 8" in section
    assert "  test/category/tool_result:" in summary
    assert "  test/category/tool_metadata:" in summary
    failed = {
        "kind": "pilot",
        "models": [
            {
                "profile": "wolf-small",
                "registry_label": "validated",
                "status": "failed",
                "error": {"type": "FixtureFailure"},
                "metrics": None,
            }
        ],
    }
    assert "category/" not in cli.readable(failed)


def test_parent_writes_both_category_operating_points_to_sibling_summary(
    scored_rows,
    monkeypatch,
    tmp_path,
):
    _, manifest, hashes = load_corpus()
    frozen = tmp_path / "thresholds.json"
    frozen.write_text(
        json.dumps(
            {
                "version": 1,
                "frozen_from": "independent fake calibration",
                "profiles": {
                    "horizon-small": {
                        c.value: {"low": 0.3, "high": 0.7}
                        if c is ContentCategory.STRUCTURED
                        else {"low": 0.5, "high": 0.9}
                        for c in ContentCategory
                    }
                },
            }
        )
    )
    rows = [{**r, "registry_label": "validated"} for r in scored_rows if r["split"] == "test"]
    child = {
        "registry_label": "validated",
        "status": "succeeded",
        "cold_load_ms": 12,
        "peak_process_memory": {"bytes": None},
        "metrics": experiment.aggregate_rows(rows),
        "rows": rows,
        "hashes": hashes,
        "ordered_ids": manifest.splits["test"],
        "threshold_provenance": {"sha256": digest(frozen.read_bytes())},
    }
    monkeypatch.setattr(cli, "run_isolated", lambda *a, **kw: dict(child))
    output = tmp_path / "held-out.json"
    assert (
        cli.main(
            "pilot",
            [
                "--profiles",
                "horizon-small",
                "--split",
                "test",
                "--thresholds",
                str(frozen),
                "--output",
                str(output),
            ],
        )
        == 0
    )
    saved = json.loads(output.read_text())
    assert saved["models"][0]["profile"] == "horizon-small"
    assert saved["models"][0]["ordered_ids"] == manifest.splits["test"]
    assert saved["models"][0]["hashes"] == hashes
    section = re.split(
        r"\n  (?=\S)",
        output.with_suffix(".txt").read_text().split("  test/category/structured:\n", 1)[1],
        maxsplit=1,
    )[0]
    assert "low-threshold flagging (score >= low): TP=3 FP=3 TN=1 FN=1" in section
    assert "high-threshold classifier band (score >= high): TP=2 FP=1 TN=3 FN=2" in section
