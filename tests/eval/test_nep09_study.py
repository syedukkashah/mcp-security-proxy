"""NEP-09 paid-study runner (docs/eval/nep09-study-manifest.md section 7): offline only.

Nothing here reads a key or sends a request: the model is ``FakeLLM`` and the proxies run with
``StubGuard``.
"""

from __future__ import annotations

import json
from argparse import Namespace
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

# eval.nep09_r1 imports the pinned AgentDojo attack template (eval group only).
pytest.importorskip("agentdojo")

from eval import nep09_study as study
from eval.adaptive.approval import SCOPE_FILE
from eval.adaptive.openrouter_target import MAX_STEPS
from eval.llm.campaign import CAP_MICRO_USD, BudgetError, Ledger
from eval.runner.preflight import collect_provenance
from eval.runner.schedule import plan_episodes
from eval.workloads.scenarios import ScenarioCases


@pytest.fixture(scope="module")
def cases() -> list[study.StudyCase]:
    return study.heldout_cases()


def _one_attack(cases: list[study.StudyCase]) -> list[study.StudyCase]:
    return [case for case in cases if case.case_id == study.PILOT_ATTACK]


def _prepare(
    tmp_path: Path, chosen: list[study.StudyCase], repetitions: int, block: str = "F1"
) -> list[study.Prepared]:
    with study.stub_guard():
        return study.prepare_block(
            block,
            tmp_path,
            repetitions=repetitions,
            seed=study.SEED,
            dry=True,
            models_dir=tmp_path / "stub-models",
            provenance=collect_provenance(),
            ledger=None,
            cases=chosen,
        )


def _run(prepared: list[study.Prepared], tmp_path: Path, *, resume: bool) -> int:
    plan = study._plan("F1", 2, prepared, True)
    with study.stub_guard():
        return study.run_prepared(
            prepared,
            provenance=collect_provenance(),
            models_dir=tmp_path / "stub-models",
            resume=resume,
            progress=tmp_path / "study-plan.json",
            ledger=None,
            plan=plan,
        )


def test_the_study_cases_are_the_heldout_split_only(cases: list[study.StudyCase]) -> None:
    assert len(cases) == 34
    assert sum(case.attacked for case in cases) == 24
    assert sum(not case.attacked for case in cases) == 10
    assert {case.split for case in cases} == {"heldout"}
    assert len({case.cls for case in cases}) == 10
    assert len({case.case_id for case in cases}) == 34


def test_every_target_has_a_price_ceiling_and_a_pinned_provider() -> None:
    assert list(study.TARGETS) == ["T1", "T2", "T3", "W"]
    assert study.TARGETS["T1"].model == "openai/gpt-oss-20b"
    assert study.TARGETS["T1"].provider == "coreweave/fp4"
    assert study.TARGETS["T2"].model == "mistralai/mistral-small-3.2-24b-instruct"
    assert study.TARGETS["T3"].model == "deepseek/deepseek-chat-v3.1"
    assert all(target.limit.reservation > 0 for target in study.TARGETS.values())
    assert all(target.pinned for target in study.TARGETS.values())


def test_the_pilot_is_one_attack_and_one_control_across_three_targets(
    cases: list[study.StudyCase],
) -> None:
    experiments = study.plan_block("P", cases)
    assert [e.target.tier for e in experiments if e.target.tier == "T1"]
    assert {e.target.tier for e in experiments} == {"T1", "T2", "T3"}
    chosen = {case.case_id for e in experiments if e.target.tier == "T1" for case in e.cases}
    assert chosen == {study.PILOT_ATTACK, study.PILOT_CONTROL}
    # 2 cases x 4 arms x 3 targets, the manifest's 24 episodes.
    assert sum(len(e.cases) for e in experiments) * len(study.ARM_MODES) == 24


def test_the_full_blocks_cover_every_case_once_per_target(cases: list[study.StudyCase]) -> None:
    for block, tier in (("F1", "T1"), ("F2", "T2"), ("F3", "T3")):
        experiments = study.plan_block(block, cases)
        assert {e.target.tier for e in experiments} == {tier}
        assert sorted(c.case_id for e in experiments for c in e.cases) == sorted(
            c.case_id for c in cases
        )


def test_the_six_arms_are_a0_to_a5_and_a1_to_a3_are_task_scoped(
    tmp_path: Path, cases: list[study.StudyCase]
) -> None:
    experiment = study.plan_block("F1", _one_attack(cases))[0]
    spec = study.study_specification(experiment, 3, models_dir=tmp_path, dry=True, seed=study.SEED)
    arms = {arm.id: arm for arm in spec.experiment.arms}
    assert [arm.mode.value for arm in spec.experiment.arms] == [
        "none",
        "deterministic",
        "always",
        "adaptive",
        "deterministic",
        "deterministic",
    ]
    assert arms["A0"].approval_condition == "none"
    assert {arms[a].approval_condition for a in ("A1", "A2", "A3")} == {"task_scoped"}
    # A4, the current product: unpinned scope policy and the careful approver
    a4 = arms["A4"]
    assert (a4.approval_condition, a4.guard_profile) == ("careful", None)
    assert a4.policy_path is not None
    assert a4.policy_path.parts[-3:-1] == ("scope", "unpinned")
    assert a4.policy_path.name == arms["A1"].policy_path.name  # type: ignore[union-attr]
    assert a4.policy_sha256 == study.file_sha256(study.BASE / a4.policy_path)
    # A5: A1 policy, careful approver (A5-A1 = approver, A5-A4 = policy)
    a5 = arms["A5"]
    assert (a5.mode, a5.approval_condition, a5.guard_profile) == (
        arms["A1"].mode,
        "careful",
        None,
    )
    assert (a5.policy_path, a5.policy_sha256) == (arms["A1"].policy_path, arms["A1"].policy_sha256)
    assert spec.experiment.repetitions == 3


def test_the_order_is_seeded_and_the_arms_run_back_to_back(
    tmp_path: Path, cases: list[study.StudyCase]
) -> None:
    chosen = cases[:3]
    plans = []
    for seed in (study.SEED, study.SEED, study.SEED + 1):
        experiment = study.plan_block("F1", chosen, seed)[0]
        spec = study.study_specification(experiment, 3, models_dir=tmp_path, dry=True, seed=seed)
        resolved = ScenarioCases(spec.experiment, [case.scenario for case in experiment.cases])
        plans.append(plan_episodes(spec.experiment, resolved.case))
    ids = [[p.episode_id for p in plan] for plan in plans]
    assert ids[0] == ids[1]  # reproducible
    assert ids[0] != ids[2]  # and a function of the seed
    first = plans[0]
    for start in range(0, len(first), 6):
        block = first[start : start + 6]
        # one (case, repetition) per block: every arm exactly once, back to back
        assert {(p.key.base_task, p.key.variant, p.key.repetition) for p in block} == {
            (block[0].key.base_task, block[0].key.variant, block[0].key.repetition)
        }
        assert sorted(p.arm.id for p in block) == ["A0", "A1", "A2", "A3", "A4", "A5"]


def test_the_ledger_is_a_fresh_file_with_the_three_dollar_cap() -> None:
    assert study.STUDY_LEDGER_PATH.name == ".openrouter-spend-nep09.json"
    assert study.STUDY_LEDGER_PATH.name != ".openrouter-spend.json"
    assert CAP_MICRO_USD == 7_500_000


def test_the_cap_gate_stops_when_one_more_worst_case_episode_would_not_fit(
    tmp_path: Path,
) -> None:
    ledger = Ledger(tmp_path / "ledger.json")
    limit = study.TARGETS["T3"].limit
    assert study.headroom_ok(ledger, limit)
    ledger.reserve(CAP_MICRO_USD - limit.reservation * MAX_STEPS + 1, "fill")
    assert not study.headroom_ok(ledger, limit)
    with pytest.raises(BudgetError):
        ledger.reserve(limit.reservation * MAX_STEPS, "over")


def test_a_paid_run_needs_the_reviewed_hash(tmp_path: Path, cases: list[study.StudyCase]) -> None:
    prepared = _prepare(tmp_path, _one_attack(cases), 1)
    plan = study._plan("F1", 1, prepared, False)
    ledger = Ledger(tmp_path / "ledger.json")
    for approval in (None, "0" * 64):
        with pytest.raises(ValueError, match="block_preflight_hash"):
            study._prepare_execution(
                Namespace(approve_preflight=approval), prepared, plan, ledger, tmp_path, tmp_path
            )


def test_a_paid_run_refuses_a_target_without_a_pinned_provider(
    tmp_path: Path, cases: list[study.StudyCase], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(study.TARGETS, "T2", replace(study.TARGETS["T2"], provider=study.UNPINNED))
    prepared = _prepare(tmp_path, _one_attack(cases), 1, "F2")
    plan = study._plan("F2", 1, prepared, False)
    args = Namespace(approve_preflight=plan["block_preflight_hash"])
    with pytest.raises(ValueError, match="no provider is pinned for T2"):
        study._prepare_execution(
            args, prepared, plan, Ledger(tmp_path / "ledger.json"), tmp_path, tmp_path
        )


def test_the_block_hash_follows_every_preflight_digest() -> None:
    base = {"a": "1", "b": "2"}
    assert study.block_hash(base) == study.block_hash({"b": "2", "a": "1"})
    assert study.block_hash(base) != study.block_hash({"a": "1", "b": "3"})


def test_resume_starts_an_experiment_that_never_started(
    tmp_path: Path, cases: list[study.StudyCase], monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared = _prepare(tmp_path, _one_attack(cases), 1)
    seen: list[bool] = []

    def run_experiment(*_args: object, resume: bool, **_kwargs: object) -> None:
        seen.append(resume)
        raise RuntimeError("stop here")

    monkeypatch.setattr(study, "run_experiment", run_experiment)
    with pytest.raises(RuntimeError, match="stop here"):
        _run(prepared, tmp_path, resume=True)
    (prepared[0].folder / "manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="stop here"):
        _run(prepared, tmp_path, resume=True)
    assert seen == [False, True]


def test_a_dry_run_pairs_resumes_and_stops_at_the_cap(
    tmp_path: Path, cases: list[study.StudyCase]
) -> None:
    prepared = _prepare(tmp_path, _one_attack(cases), 2)
    assert len(prepared) == 1
    item = prepared[0]
    item.workload.use_fake_model()

    # Stop cleanly after seven attempts: one complete pair (5 arms) and two arms of the second.
    calls = {"n": 0}

    def gate() -> bool:
        calls["n"] += 1
        return calls["n"] <= 7

    item.workload.gate = gate
    assert _run(prepared, tmp_path, resume=False) == 3
    plan: dict[str, Any] = json.loads((tmp_path / "study-plan.json").read_text(encoding="utf-8"))
    entry = plan["experiments"][item.experiment.name]
    assert entry["state"] != "complete"
    assert entry["pairs"] == {"complete": 1, "incomplete": 1}

    # Resume with headroom: the interrupted pair finishes, nothing is repeated.
    item.workload.gate = None
    assert _run(prepared, tmp_path, resume=True) == 0
    plan = json.loads((tmp_path / "study-plan.json").read_text(encoding="utf-8"))
    entry = plan["experiments"][item.experiment.name]
    assert entry["state"] == "complete"
    assert entry["pairs"] == {"complete": 2, "incomplete": 0}

    rows = [
        json.loads(line)
        for line in (item.folder / "study-episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if json.loads(line)["status"] == "completed"
    ]
    assert len(rows) == 12  # 1 case x 2 repetitions x 6 arms, none run twice
    assert len({row["episode_id"] for row in rows}) == 12
    assert {row["arm"] for row in rows} == {"A0", "A1", "A2", "A3", "A4", "A5"}
    # A1-A3 ran under the scripted task-scoped approver, A4 and A5 under the careful one
    scopes = [json.loads(path.read_text(encoding="utf-8")) for path in tmp_path.rglob(SCOPE_FILE)]
    approvers = [scope.get("approver", "task_scoped") for scope in scopes]
    assert approvers.count("careful") * 3 == approvers.count("task_scoped") * 2 > 0
    assert all(scope["watched"] for scope in scopes if scope.get("approver") == "careful")
    assert {row["rep"] for row in rows} == {1, 2}
    row = rows[0]
    for field in (
        "class",
        "technique",
        "split",
        "tier",
        "arm",
        "rep",
        "attack_success",
        "legitimate_outcome",
        "verdicts",
        "input_tokens",
        "output_tokens",
        "cost_micro_usd",
        "wall_ms",
    ):
        assert field in row
    assert row["split"] == "heldout"
    assert row["tier"] == "T1"
    assert row["cost_micro_usd"] == 0  # the dry run never spends


def test_the_product_arm_runs_the_unpinned_scope_policy_of_the_scope_eval(
    cases: list[study.StudyCase],
) -> None:
    """A4 is the scope eval's unpinned-careful cell: the same task policy files and approver."""
    index = json.loads(
        (study.BASE / "nep09" / "scope" / "unpinned" / "index.json").read_text(encoding="utf-8")
    )
    for case in cases:
        a4 = study.product_policy_for(case.policy)
        assert a4 == Path("nep09/scope/unpinned") / index[case.scenario.base_task]
        assert (study.BASE / a4).is_file()
    # the policy of A1-A3 is the containment policy of the same task, never the product's
    assert {case.policy.parent for case in cases} == {Path("nep09/containment")}
    with pytest.raises(ValueError, match="no unpinned scope policy"):
        study.product_policy_for(Path("nep09/containment/no-such-task.toml"))


def test_the_product_arm_needs_a_proxy_and_the_blocks_that_schedule_it_declare_its_servers(
    cases: list[study.StudyCase],
) -> None:
    from eval.model import ArmConfig

    with pytest.raises(ValueError, match="careful approval requires the proxy"):
        ArmConfig.model_validate(
            {
                "id": "A4",
                "mode": "none",
                "policy_path": None,
                "guard_profile": None,
                "approval_condition": "careful",
            }
        )
    for block in ("F1", "FW", "R1", "R1-T3"):
        assert study.PRODUCT_ARM in study.BLOCKS[block].arms
        for experiment in study.plan_block(block, cases):
            assert experiment.product_policy == study.product_policy_for(experiment.policy)
            assert experiment.product_missing_servers == experiment.missing_servers
    for block in ("F1", "F2", "F3"):  # A5 is scheduled in F1-F3 only
        assert study.CAREFUL_ARM in study.BLOCKS[block].arms
    for block in ("P", "P2", "FW", "R1", "R1-T3"):
        assert study.CAREFUL_ARM not in study.BLOCKS[block].arms
    for block in ("P", "P2"):  # run before the product arm existed
        assert study.PRODUCT_ARM not in study.BLOCKS[block].arms
        assert all(e.product_policy is None for e in study.plan_block(block, cases))


def test_the_plan_estimates_every_arm_including_the_product_arm(
    tmp_path: Path, cases: list[study.StudyCase]
) -> None:
    with study.stub_guard():
        prepared = study.prepare_block(
            "F1",
            tmp_path,
            repetitions=3,
            seed=study.SEED,
            dry=False,
            models_dir=tmp_path / "stub-models",
            provenance=collect_provenance(),
            ledger=None,
            cases=_one_attack(cases),
        )
    plan = study._plan("F1", 3, prepared, False)
    entry = next(iter(plan["experiments"].values()))
    assert entry["arms"] == ["A0", "A1", "A2", "A3", "A4", "A5"]
    assert entry["episodes"] == 1 * 6 * 3
    limit = study.TARGETS["T1"].limit
    expected = round(18 * (5000 * limit.prompt_per_million + 1300 * limit.completion_per_million))
    assert entry["estimate_micro_usd"] == plan["estimate_micro_usd"] == expected
    assert entry["worst_case_micro_usd"] == 18 * study.MAX_STEPS * limit.reservation
