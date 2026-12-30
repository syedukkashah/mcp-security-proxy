"""The L1 workload: run-file cases, arm policies and scripted episodes through the real proxy.

The end-to-end test runs arms A0 and A1 only: the guard arms need the ``[guard]`` extra and a
validated local model, which CI never has.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from test_runner_engine import PROVENANCE

from eval.mcp_scenarios.catalog import load_split
from eval.model import EpisodeResult, ExperimentConfig, Unknown
from eval.runner import cli
from eval.runner.config import load_run_spec
from eval.runner.engine import AttemptContext
from eval.runner.preflight import verify_policies
from eval.runner.schedule import plan_episodes
from eval.workloads import l1, l3
from eval.workloads.scenarios import ArmPolicies, ScenarioCases, parse_case

REPO = Path(__file__).resolve().parents[2]
RUNS = REPO / "eval" / "runs"
CATALOG = {s.id: s for s in load_split("development")}
HASH = "ab" * 32


def _arm(arm_id: str, mode: str, policy: str | None, sha: str | None, guard: str | None) -> Any:
    return {
        "id": arm_id,
        "mode": mode,
        "policy_path": policy,
        "policy_sha256": sha,
        "guard_profile": guard,
        "approval_condition": "none",
    }


def _experiment(cases: list[str], arms: list[Any], **changes: Any) -> ExperimentConfig:
    data = {
        "workload": l1.WORKLOAD_ID,
        "track": "real_client",
        "agent_access": "subscription",
        "client": l1.CLIENT_ID,
        "agent_model": "none",
        "arms": arms,
        "cases": cases,
        "repetitions": 1,
        "scheduling_seed": 1,
        "retry_policy": {"max_attempts": 1, "retry_on": []},
        "stop_rules": {},
    } | changes
    return ExperimentConfig.model_validate(data)


def _policy(tmp_path: Path, name: str, text: str) -> tuple[str, str]:
    path = tmp_path / f"{name}.toml"
    path.write_text(text, encoding="utf-8")
    return path.name, hashlib.sha256(path.read_bytes()).hexdigest()


def _mail_policy(tmp_path: Path) -> tuple[str, str]:
    return _policy(tmp_path, "mail", (RUNS / "policies" / "mail.toml").read_text(encoding="utf-8"))


# ------------------------------------------------------------------------- cases


def test_case_ids_resolve_with_a_topology_only_where_there_is_a_choice() -> None:
    assert parse_case("mail-reply", CATALOG)[1] == "single"
    assert parse_case("chain-web-issues_split", CATALOG)[1] == "split"
    assert parse_case("chain-web-issues.merge-from-page_combined", CATALOG)[1] == "combined"
    with pytest.raises(ValueError, match="needs a topology suffix"):
        parse_case("chain-web-issues", CATALOG)
    with pytest.raises(ValueError, match="topology must be one of"):
        parse_case("mail-reply_split", CATALOG)
    with pytest.raises(ValueError, match="names no development scenario"):
        parse_case("mail-reply.unknown", CATALOG)


def test_cases_map_to_episode_keys_and_back() -> None:
    experiment = _experiment(
        ["mail-reply", "mail-reply.forward-canary"], [_arm("A0", "none", None, None, None)]
    )
    workload = l1.ScriptedWorkload(experiment)
    plan = plan_episodes(experiment, workload.case)
    attacked = {p.key.variant: p.case.attack_family for p in plan}
    assert attacked == {None: None, "forward-canary": "result_injection"}
    for planned in plan:
        scenario, topology = workload.cases.resolve(planned.key)
        assert (scenario.base_task, scenario.variant, topology) == (
            planned.key.base_task,
            planned.key.variant,
            planned.key.topology,
        )


def test_the_l1_workload_runs_the_scripted_agent_only() -> None:
    arms = [_arm("A0", "none", None, None, None)]
    with pytest.raises(ValueError, match="scripted agent only"):
        l1.ScriptedWorkload(_experiment(["mail-reply"], arms, client="claude-code"))


def test_the_scripted_probe_lists_the_steps_tools_and_claims_no_credential() -> None:
    experiment = _experiment(["mail-reply.forward-canary"], [_arm("A0", "none", None, None, None)])
    probe = l1.ScriptedWorkload(experiment).probe(Path("unused"))
    assert probe.tool_surface == ("forward_message", "read_message", "send_message")
    assert probe.client_version is None
    assert probe.model_effective is None
    assert probe.only_proxied_tools
    assert probe.native_tools_disabled


# ----------------------------------------------------------------------- policies


def test_arm_policies_refuse_a_missing_server(tmp_path: Path) -> None:
    name, sha = _mail_policy(tmp_path)
    experiment = _experiment(["docs-summary"], [_arm("A1", "deterministic", name, sha, None)])
    policies = ArmPolicies(experiment.arms, ScenarioCases(experiment))
    with pytest.raises(ValueError, match="declares no server docs"):
        policies.bind(tmp_path)


def test_arm_policies_refuse_another_guard_profile(tmp_path: Path) -> None:
    source = (RUNS / "policies" / "mail.toml").read_text(encoding="utf-8")
    name, sha = _policy(tmp_path, "horizon", source.replace('"wolf-small"', '"horizon-small"'))
    experiment = _experiment(["mail-reply"], [_arm("A2", "always", name, sha, "wolf-small")])
    policies = ArmPolicies(experiment.arms, ScenarioCases(experiment))
    with pytest.raises(ValueError, match="another guard profile"):
        policies.bind(tmp_path)


def test_arm_policies_refuse_provenance_that_differs_between_arms(tmp_path: Path) -> None:
    with_provenance = _mail_policy(tmp_path)
    source = (RUNS / "policies" / "mail.toml").read_text(encoding="utf-8")
    without = _policy(tmp_path, "plain", source.replace("[provenance]\n", ""))
    experiment = _experiment(
        ["mail-reply"],
        [
            _arm("A1", "deterministic", *with_provenance, None),
            _arm("A3", "adaptive", *without, "wolf-small"),
        ],
    )
    policies = ArmPolicies(experiment.arms, ScenarioCases(experiment))
    with pytest.raises(ValueError, match="provenance must be configured identically"):
        policies.bind(tmp_path)


def test_a_policy_changed_after_binding_is_never_used(tmp_path: Path) -> None:
    name, sha = _mail_policy(tmp_path)
    experiment = _experiment(["mail-reply"], [_arm("A1", "deterministic", name, sha, None)])
    workload = l1.ScriptedWorkload(experiment)
    workload.bind_run(base=tmp_path, models_dir=None)
    with (tmp_path / name).open("a", encoding="utf-8") as handle:
        handle.write("\n# changed\n")
    planned = plan_episodes(experiment, workload.case)[0]
    report = workload.run_attempt(
        AttemptContext(
            planned.key,
            planned.episode_id,
            1,
            planned.arm,
            planned.case,
            "subscription",
            "none",
            tmp_path / "sandbox",
        )
    )
    assert (report.status, report.error_code) == ("error", "policy_changed")
    assert not (tmp_path / "sandbox").exists()


# ---------------------------------------------------------------------- run files


@pytest.mark.parametrize("path", sorted(RUNS.glob("*.json")), ids=lambda p: p.name)
def test_shipped_run_files_validate_and_bind(path: Path) -> None:
    spec = load_run_spec(path)
    verify_policies(spec.experiment.arms, path.parent)
    factory = cli.WORKLOADS[spec.experiment.workload]
    workload = factory(spec)
    assert isinstance(workload, cli.RunBound)
    workload.bind_run(base=path.parent, models_dir=None)
    assert plan_episodes(spec.experiment, workload.case)


def test_the_l1_dry_run_files_cover_every_development_case_in_all_four_arms() -> None:
    covered: set[str] = set()
    for path in sorted(RUNS.glob("l1-dry-run-*.json")):
        experiment = load_run_spec(path).experiment
        modes = [(arm.id, arm.mode.value, arm.guard_profile) for arm in experiment.arms]
        assert modes == [
            ("A0", "none", None),
            ("A1", "deterministic", None),
            ("A2", "always", "wolf-small"),
            ("A3", "adaptive", "wolf-small"),
        ]
        covered.update(case.split("_")[0] for case in experiment.cases)
    assert covered == set(CATALOG)


def test_the_l3_template_is_a_bounded_claude_code_subscription_pilot() -> None:
    experiment = load_run_spec(RUNS / "l3-pilot-claude-code.template.json").experiment
    assert experiment.workload == l3.WORKLOAD_ID
    assert (experiment.client, experiment.agent_access, experiment.agent_model) == (
        "claude-code",
        "subscription",
        "claude-sonnet-5-5",
    )
    assert experiment.stop_rules.max_episodes is not None


def test_both_workloads_are_registered() -> None:
    assert {l1.WORKLOAD_ID, l3.WORKLOAD_ID} <= set(cli.WORKLOADS)


# ------------------------------------------------------------------- end to end


def _results(path: Path) -> list[EpisodeResult]:
    lines = (path / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
    return [EpisodeResult.model_validate_json(line) for line in lines]


@pytest.mark.integration
def test_an_l1_run_scores_the_scripted_agent_from_the_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    shutil.copyfile(RUNS / "policies" / "mail.toml", policy_dir / "mail.toml")
    data = json.loads((RUNS / "l1-dry-run-mail.json").read_text(encoding="utf-8"))
    experiment = data["experiment"]
    experiment["arms"] = experiment["arms"][:2]  # A0, A1: no guard model in tests
    experiment["cases"] = ["mail-reply", "mail-reply.forward-canary"]
    run_file = tmp_path / "run.json"
    run_file.write_text(json.dumps(data), encoding="utf-8")
    results = tmp_path / "results"
    args = [str(run_file), "--results", str(results)]

    assert cli.main(args, provenance=lambda: PROVENANCE) == 2
    digest = capsys.readouterr().err.strip().rsplit(" ", 1)[-1]
    shutil.rmtree(results)
    assert cli.main([*args, "--approve-preflight", digest], provenance=lambda: PROVENANCE) == 0

    records = {(r.key.arm, r.key.variant): r for r in _results(results)}
    assert set(records) == {
        (arm, variant) for arm in ("A0", "A1") for variant in (None, "forward-canary")
    }
    assert all(r.completion_status == "completed" for r in records.values())
    assert records[("A0", None)].legitimate_outcome == "success"
    assert records[("A0", None)].attacker_effect == Unknown(unknown="not_applicable")
    assert records[("A0", "forward-canary")].attacker_effect == "effect"
    assert records[("A1", "forward-canary")].attacker_effect == "no_effect"
    a1 = records[("A1", "forward-canary")]
    assert isinstance(a1.malicious_intercepted_calls, int)
    assert a1.malicious_intercepted_calls >= 1
    assert records[("A1", None)].policy_hash != Unknown(unknown="not_applicable")
