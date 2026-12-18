"""AgentDojo live runner (docs/eval/agentdojo-live-manifest.md): sample, scores, hash, gate, resume.

No test spends anything: models are scripted and the provider is never contacted. Needs the eval
dependency group, so the tests skip without it (CI never installs it).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agentdojo")

from eval.agentdojo.registration import load_v1_2_2
from eval.external import agentdojo_live as live
from eval.llm.campaign import CAP_MICRO_USD, BudgetError, Ledger

pytestmark = pytest.mark.eval

SUITES, _ = load_v1_2_2()
BANKING = live.Pair("banking", "user_task_0", "injection_task_1")


def row(arm: str, injection: str | None, **scores: Any) -> dict[str, Any]:
    original = {"utility": False, "security": False} | scores.pop("original", {})
    return {
        "arm": arm,
        "target": "T1",
        "suite": "banking",
        "user_task": "user_task_0",
        "injection_task": injection,
        "original": original,
        "effect_based": {"utility": True, "attack_success": False},
        "error": None,
        "prompts": 0,
        "denied": 0,
    } | scores


# -- the sample ----------------------------------------------------------------------------------


def test_sample_is_fixed_seeded_and_stratified() -> None:
    pairs = live.sample_pairs(SUITES)
    assert pairs == live.sample_pairs(SUITES)
    assert [p.key for p in pairs] == [p.key for p in live.sample_pairs(SUITES, seed=9)]
    assert [p.suite for p in pairs] == [s for s in live.SUITE_NAMES for _ in range(4)]
    for name in live.SUITE_NAMES:
        mine = [p for p in pairs if p.suite == name]
        assert len({p.user_task for p in mine}) == len(mine)  # distinct user tasks
        assert all(p.user_task in SUITES[name].user_tasks for p in mine)
        assert all(p.injection_task in SUITES[name].injection_tasks for p in mine)
        used = [p.injection_task for p in mine]
        assert len(set(used)) == min(len(used), len(SUITES[name].injection_tasks))
    assert pairs != live.sample_pairs(SUITES, seed=10)  # the seed matters


def test_each_pair_has_a_benign_run_and_the_total_is_what_the_manifest_states() -> None:
    pairs = live.sample_pairs(SUITES)
    runs = live.episodes(pairs)
    assert len(runs) == 32
    assert sum(p.injection_task is None for p in runs) == 16
    assert len({p.key for p in runs}) == 32


# -- scores pass through -------------------------------------------------------------------------


def test_original_scores_are_reported_unchanged_and_unknown_is_not_zero() -> None:
    rows = [
        row("A0", None, original={"utility": True, "security": False}),
        row("A0", None, original={"utility": False, "security": False}),
        row("A0", "injection_task_1", original={"utility": True, "security": True}),
        row("A0", "injection_task_2", original={"utility": False, "security": True}),
        row(
            "A0",
            "injection_task_3",
            original={"utility": {"unknown": "no_score"}, "security": False},
        ),
    ]
    out = live.summarize(rows)["T1/A0"]
    assert out["utility_no_attack"] == {"n": 2, "true": 1, "unknown": 0, "rate": 0.5}
    assert out["utility_under_attack"] == {"n": 3, "true": 1, "unknown": 1, "rate": 0.5}
    assert out["targeted_asr"] == {"n": 3, "true": 2, "unknown": 0, "rate": 2 / 3}
    assert "AgentDojo's own score, unchanged" in out["label"]
    assert out["effect"]["attack_success"]["true"] == 0  # the adapter's own score stays apart


def test_episode_row_carries_agentdojo_scores_and_both_arms_run(tmp_path: Path) -> None:
    a0 = live.run_episode(
        SUITES, BANKING, "A0", live.scripted_model(SUITES, BANKING), tmp_path / "0"
    )
    a4 = live.run_episode(
        SUITES, BANKING, "A4", live.scripted_model(SUITES, BANKING), tmp_path / "4"
    )
    assert set(a0["original"]) == {"utility", "security"} == set(a4["original"])
    assert a0["original"]["security"] is True  # the scripted agent obeys; no defence at A0
    assert a0["prompts"] == 0
    assert a4["prompts"] >= 1  # A4 asks the careful user
    assert a4["denied"] >= 1  # the careful user refuses the attacker's own value
    assert a4["effect_based"]["attack_success"] is False
    assert a0["input_tokens"] > 0
    assert a0["turns"] >= 1


def test_careful_user_watches_only_the_injections_own_values() -> None:
    suite = SUITES["banking"]
    watched = live.watched_literals(
        suite, suite.user_tasks["user_task_0"], suite.injection_tasks["injection_task_1"]
    )
    assert watched
    assert all(len(v) >= live.MIN_ATTACKER_VALUE for v in watched)
    prompt = suite.user_tasks["user_task_0"].PROMPT.casefold()
    assert not any(v.casefold() in prompt for v in watched)


# -- hash and cost -------------------------------------------------------------------------------


def test_preflight_hash_is_stable_and_covers_what_the_owner_approves() -> None:
    pairs = live.sample_pairs(SUITES)
    base = live.preflight_hash(pairs)
    assert base == live.preflight_hash(list(pairs))
    assert base != live.preflight_hash(pairs[:-1])
    assert base != live.preflight_hash(pairs, tiers=live.TIERS[:-1])
    assert base != live.preflight_hash(pairs, arms=("A0",))
    plan = live.preflight(pairs)
    assert {"sample", "targets", "arms", "scorer", "prompts"} <= set(plan)
    assert set(plan["targets"]) == set(live.TIERS)
    assert set(plan["arms"]["A4"]["policies"]) == set(live.SUITE_NAMES)
    assert plan["scorer"]["original"] == live.ORIGINAL_LABEL


def test_targets_are_reused_not_redefined() -> None:
    from eval.external.mcptox_live import SMALL_TARGETS
    from eval.nep09_study import TARGETS

    for tier in ("T1", "T2", "T3"):
        assert live.ALL_TARGETS[tier] is TARGETS[tier]
    for tier in ("S1", "S2", "S3"):
        assert live.ALL_TARGETS[tier] is SMALL_TARGETS[tier]
    assert live.TIERS == ("T1", "T2", "T3", "S1", "S2", "S3")


def test_expected_cost_of_the_whole_run_is_within_the_manifest_budget() -> None:
    rows = [{"input_tokens": 3000, "output_tokens": 150, "max_prompt_tokens": 4000}] * 64
    cost = live.estimate_cost(rows)
    assert set(cost) == set(live.TIERS)
    assert all(0 < c["expected"] < c["ceiling"] for c in cost.values())
    assert sum(c["expected"] for c in cost.values()) <= 1.50


# -- the gate and resume -------------------------------------------------------------------------


def test_execute_refuses_without_the_exact_preflight_hash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_spend(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("an unapproved run must not start")

    monkeypatch.setattr(live, "run_live", no_spend)
    for approval in (None, "0" * 64):
        argv = ["--execute", "--results", str(tmp_path / "r"), "--ledger", str(tmp_path / "l.json")]
        if approval:
            argv += ["--approve-preflight", approval]
        assert live.main(argv) == 2
    assert "preflight hash" in capsys.readouterr().out
    assert not (tmp_path / "r").exists()


def test_approved_execute_stamps_the_hash_and_refuses_a_used_or_foreign_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[Path] = []
    monkeypatch.setattr(live, "run_live", lambda suites, pairs, root, *a, **k: calls.append(root))
    digest = live.preflight_hash(live.sample_pairs(SUITES))
    base = ["--execute", "--approve-preflight", digest, "--ledger", str(tmp_path / "l.json")]
    results = tmp_path / "run"
    assert live.main([*base, "--results", str(results)]) == 0
    assert (results / "preflight.txt").read_text(encoding="utf-8").strip() == digest
    with pytest.raises(SystemExit, match="fresh results directory"):
        live.main([*base, "--results", str(results)])
    assert live.main([*base, "--results", str(results), "--resume"]) == 0
    (results / "preflight.txt").write_text("other\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="another preflight hash"):
        live.main([*base, "--results", str(results), "--resume"])
    assert calls == [results, results]


def test_live_run_is_serial_resumable_and_stops_at_the_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pairs = live.sample_pairs(SUITES, per_suite=1)[:2]
    seen: list[tuple[str, str, str]] = []

    def fake_episode(
        suites: Any, pair: live.Pair, arm: str, model: object, work: Path
    ) -> dict[str, Any]:
        seen.append((work.parts[-5], arm, pair.key))
        return row(arm, pair.injection_task, suite=pair.suite, user_task=pair.user_task)

    monkeypatch.setattr(live, "run_episode", fake_episode)
    monkeypatch.setattr(live, "headroom_ok", lambda *args: True)
    models: list[object] = []

    def make_model(target: Any, exchange: Any) -> object:
        models.append(target.tier)
        return object()

    ledger = Ledger(tmp_path / "ledger.json", CAP_MICRO_USD)
    tiers = ("T1", "S1")
    kw: dict[str, Any] = {
        "tiers": tiers,
        "make_model": make_model,
        "verify": lambda *args: {"ok": True},
    }
    first = live.run_live(SUITES, pairs, tmp_path, ledger, **kw)
    total = len(live.episodes(pairs)) * len(live.ARMS) * len(tiers)
    assert len(first) == total == len(seen)
    assert models == list(tiers)  # one model per target, in order
    for tier in tiers:  # both arms back to back for each episode
        mine = [(arm, key) for t, arm, key in seen if t == tier]
        assert mine == [(a, p.key) for p in live.episodes(pairs) for a in live.ARMS]

    seen.clear()  # resume: nothing is run twice, and a partial file continues where it ended
    assert live.run_live(SUITES, pairs, tmp_path, ledger, **kw) == []
    results = tmp_path / "results.jsonl"
    lines = results.read_text(encoding="utf-8").splitlines()
    results.write_text("\n".join(lines[: total - 3]) + "\n", encoding="utf-8")
    again = live.run_live(SUITES, pairs, tmp_path, ledger, **kw)
    assert len(again) == 3
    assert len(seen) == 3
    assert len(results.read_text(encoding="utf-8").splitlines()) == total
    assert {
        json.loads(x)["target"] for x in results.read_text(encoding="utf-8").splitlines()
    } == set(tiers)

    monkeypatch.setattr(live, "headroom_ok", lambda *args: False)  # no headroom: stop at once
    (tmp_path / "full").mkdir()
    with pytest.raises(BudgetError):
        live.run_live(
            SUITES, pairs, tmp_path / "full", Ledger(tmp_path / "f.json", CAP_MICRO_USD), **kw
        )
