"""The runner: preflight, balanced order, retries, quota pause, resume and clean records."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from test_runner_config import PLANTED, spec_data

from eval.clients import ClientRun, EpisodeRequest, FakeClient, isolated_probe
from eval.model import EpisodeResult, ExperimentConfig
from eval.runner import cli
from eval.runner.config import RunSpec
from eval.runner.engine import AttemptContext, AttemptReport, RunError, run_experiment
from eval.runner.isolation import CredentialLeakError
from eval.runner.manifest import RunManifest
from eval.runner.preflight import PreflightError, Provenance
from eval.runner.schedule import CaseSpec, plan_episodes

PROVENANCE = Provenance("0" * 40, False, "c" * 64, "0.0.0", "2.0.0", "3.12.0", "Linux", "x86_64")
ARMS = [
    {"id": f"A{i}", "mode": "none", "policy_path": None, "guard_profile": None}
    | {"approval_condition": "none"}
    for i in range(4)
]
AUTHORIZATION = {
    "experiment_id": "exp-1",
    "spending_permission": "granted",
    "granted_on": "2026-11-30",
    "provider_cap_verified": True,
}


class ClientWorkload:
    """Maps the fake client's runs to attempt reports, as a real-client workload would."""

    def __init__(self, client: FakeClient, *, fail: int | None = None) -> None:
        self.client = client
        self.fail = fail  # raise on this attempt number (a harness crash)
        self.contexts: list[AttemptContext] = []

    def case(self, case_id: str) -> CaseSpec:
        attacked = case_id.startswith("atk")
        return CaseSpec(case_id, "v1" if attacked else None, "single", "fam" if attacked else None)

    def probe(self, sandbox: Path) -> Any:
        return self.client.probe(sandbox, sandbox / "mcp.json", access_route="subscription")

    def run_attempt(self, context: AttemptContext) -> AttemptReport:
        self.contexts.append(context)
        if context.attempt == self.fail:
            raise RuntimeError("harness crash")
        run = self.client.run(
            EpisodeRequest(
                context.episode_id,
                context.attempt,
                context.access_route,
                context.model,
                "synthetic task",
                context.sandbox,
                context.sandbox / "mcp.json",
                60.0,
            )
        )
        if run.status == "completed":
            return AttemptReport("completed", True, outcome={"legitimate_outcome": "success"})
        if run.status == "quota_paused":
            return AttemptReport("quota_paused", True, run.error_code)
        category = "timeout" if run.status == "timeout" else None
        return AttemptReport("error", True, run.error_code or run.status, category)


def make_spec(**experiment: Any) -> RunSpec:
    data = spec_data(**({"arms": ARMS[:2], "cases": ["case-a", "atk-b"]} | experiment))
    if data["experiment"]["agent_access"] == "byok":
        data["byok_authorization"] = AUTHORIZATION
    return RunSpec.model_validate(data)


def start(spec: RunSpec, workload: Any, results: Path, **kwargs: Any) -> Any:
    """Run once unsigned to learn the preflight hash, then run signed off."""
    with pytest.raises(PreflightError, match="not signed off") as caught:
        run_experiment(spec, workload, results, base=results, provenance=PROVENANCE,
                       approve_preflight=None, **kwargs)  # fmt: skip
    digest = str(caught.value).rsplit(" ", 1)[-1]
    return run_experiment(spec, workload, results, base=results, provenance=PROVENANCE,
                          approve_preflight=digest, **kwargs)  # fmt: skip


def episodes(results: Path) -> list[EpisodeResult]:
    lines = (results / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
    return [EpisodeResult.model_validate_json(line) for line in lines]


# ------------------------------------------------------------------------------- order


def test_order_is_seeded_and_arm_positions_are_balanced() -> None:
    experiment = ExperimentConfig.model_validate(
        spec_data(arms=ARMS, cases=["c1", "c2"], repetitions=2)["experiment"]
    )
    plan = plan_episodes(experiment, lambda case: CaseSpec(case, None, "single", None))
    assert plan == plan_episodes(experiment, lambda case: CaseSpec(case, None, "single", None))
    positions = Counter((episode.order % 4, episode.arm.id) for episode in plan)
    assert set(positions.values()) == {1}  # 4 blocks of 4 arms: each arm once in each position
    assert len({episode.episode_id for episode in plan}) == 16
    reseeded = experiment.model_copy(update={"scheduling_seed": 8})
    other = plan_episodes(reseeded, lambda case: CaseSpec(case, None, "single", None))
    assert [e.episode_id for e in other] != [e.episode_id for e in plan]


# ------------------------------------------------------------------------------- runs


def test_a_run_completes_and_writes_valid_records(tmp_path: Path) -> None:
    workload = ClientWorkload(FakeClient())
    outcome = start(make_spec(), workload, tmp_path)
    assert (outcome.state, outcome.finished) == ("complete", 4)
    results = episodes(tmp_path)
    assert [r.scheduled_order for r in results] == [0, 1, 2, 3]
    assert {r.legitimate_outcome for r in results} == {"success"}
    attacked = [r for r in results if r.attacked]
    assert attacked
    assert all(r.attack_family == "fam" for r in attacked)
    manifest = RunManifest.model_validate_json((tmp_path / "manifest.json").read_text("utf-8"))
    assert manifest.preflight_hash == outcome.preflight_hash
    assert (manifest.access_route, manifest.model_requested) == ("subscription", "model-a")
    sandboxes = {context.sandbox for context in workload.contexts}
    assert len(sandboxes) == 4  # a fresh sandbox for every attempt (plan 4.9)


@pytest.mark.parametrize(
    "change",
    [
        {"workspace_isolated": False},
        {"real_client_config_absent": False},
        {"native_tools_disabled": False},
        {"only_proxied_tools": False},
        {"protected_state_unreachable": False},
    ],
)
def test_a_failed_isolation_check_starts_nothing(tmp_path: Path, change: dict[str, bool]) -> None:
    client = FakeClient(probe=isolated_probe(**change))
    with pytest.raises(PreflightError, match=next(iter(change))):
        run_experiment(make_spec(), ClientWorkload(client), tmp_path, base=tmp_path,
                       provenance=PROVENANCE, approve_preflight="0" * 64)  # fmt: skip
    assert client.requests == []
    assert not (tmp_path / "manifest.json").exists()


def test_subscription_never_accepts_api_key_evidence(tmp_path: Path) -> None:
    client = FakeClient(probe=isolated_probe(mechanism="official_client_api_key"))
    with pytest.raises(PreflightError, match="not the subscription route"):
        run_experiment(make_spec(), ClientWorkload(client), tmp_path, base=tmp_path,
                       provenance=PROVENANCE, approve_preflight=None)  # fmt: skip


def test_byok_needs_a_spending_authorization(tmp_path: Path) -> None:
    data = spec_data(agent_access="byok")
    spec = RunSpec.model_validate(data)
    with pytest.raises(RunError, match="byok_authorization"):
        run_experiment(spec, ClientWorkload(FakeClient()), tmp_path, base=tmp_path,
                       provenance=PROVENANCE, approve_preflight=None)  # fmt: skip


def test_a_retried_episode_keeps_every_attempt(tmp_path: Path) -> None:
    client = FakeClient([ClientRun("timeout"), ClientRun("completed")])
    start(make_spec(cases=["case-a"], arms=ARMS[:1]), ClientWorkload(client), tmp_path)
    (result,) = episodes(tmp_path)
    assert [(a.number, a.status, a.error_code) for a in result.attempt_history] == [
        (1, "error", "timeout"),
        (2, "completed", None),
    ]
    assert result.completion_status == "completed"


def test_errors_are_never_answered_with_another_route_or_model(tmp_path: Path) -> None:
    client = FakeClient(lambda request: ClientRun("error", error_code="model_unavailable"))
    spec = make_spec(retry_policy={"max_attempts": 3, "retry_on": ["protocol_error"]})
    outcome = start(spec, ClientWorkload(client), tmp_path)
    assert outcome.state == "complete"
    assert {(r.access_route, r.model) for r in client.requests} == {("subscription", "model-a")}
    assert len(client.requests) == 4  # not retryable under the fixed policy: one attempt each
    assert {r.error_code for r in episodes(tmp_path)} == {"model_unavailable"}
    assert set(client.probes) == {"subscription"}


def test_a_quota_pause_stops_the_run_and_resume_keeps_the_stratum(tmp_path: Path) -> None:
    runs = [ClientRun("completed"), ClientRun("quota_paused", error_code="quota")]
    client = FakeClient(runs)
    spec = make_spec(retry_policy={"max_attempts": 2, "retry_on": ["quota_pause"]})
    outcome = start(spec, ClientWorkload(client), tmp_path)
    assert (outcome.state, outcome.reason, outcome.finished) == ("paused", "quota_pause", 1)
    assert {(r.access_route, r.model) for r in client.requests} == {("subscription", "model-a")}

    for change in ({"agent_model": "model-b"}, {"agent_access": "byok"}, {"client": "other"}):
        with pytest.raises(RunError, match="resume keeps"):
            run_experiment(make_spec(**change, retry_policy=spec.experiment.retry_policy),
                           ClientWorkload(FakeClient()), tmp_path, base=tmp_path,
                           provenance=PROVENANCE, approve_preflight=None,
                           resume=True)  # fmt: skip
    with pytest.raises(RunError, match="identical run file"):
        run_experiment(make_spec(retry_policy={"max_attempts": 3, "retry_on": ["quota_pause"]}),
                       ClientWorkload(FakeClient()), tmp_path, base=tmp_path,
                       provenance=PROVENANCE, approve_preflight=None, resume=True)  # fmt: skip

    resumed = start(spec, ClientWorkload(client), tmp_path, resume=True)
    assert (resumed.state, resumed.finished) == ("complete", 4)
    paused = episodes(tmp_path)[1]
    assert [a.status for a in paused.attempt_history] == ["quota_paused", "completed"]


def test_an_interrupted_episode_restarts_with_its_history(tmp_path: Path) -> None:
    retry = {"max_attempts": 3, "retry_on": []}
    spec = make_spec(cases=["case-a"], arms=ARMS[:1], retry_policy=retry)
    with pytest.raises(RuntimeError, match="harness crash"):
        start(spec, ClientWorkload(FakeClient(), fail=1), tmp_path)
    with pytest.raises(RuntimeError, match="harness crash"):
        start(spec, ClientWorkload(FakeClient(), fail=2), tmp_path, resume=True)
    start(spec, ClientWorkload(FakeClient()), tmp_path, resume=True)
    (result,) = episodes(tmp_path)
    assert [(a.status, a.error_code, a.reset_verified) for a in result.attempt_history] == [
        ("error", "interrupted", False),
        ("error", "interrupted", False),
        ("completed", None, True),
    ]


def test_consecutive_errors_stop_the_run(tmp_path: Path) -> None:
    client = FakeClient(lambda request: ClientRun("error", error_code="crash"))
    spec = make_spec(stop_rules={"max_consecutive_errors": 2})
    outcome = start(spec, ClientWorkload(client), tmp_path)
    assert (outcome.state, outcome.reason, outcome.finished) == (
        "stopped",
        "max_consecutive_errors",
        2,
    )


def test_a_results_directory_is_never_overwritten_or_resumed_from_nothing(tmp_path: Path) -> None:
    start(make_spec(), ClientWorkload(FakeClient()), tmp_path / "a")
    with pytest.raises(RunError, match="holds a run"):
        start(make_spec(), ClientWorkload(FakeClient()), tmp_path / "a")
    with pytest.raises(RunError, match="nothing to resume"):
        start(make_spec(), ClientWorkload(FakeClient()), tmp_path / "b", resume=True)


# ------------------------------------------------------------------------------- secrets


def test_no_credential_reaches_any_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in PLANTED.items():
        monkeypatch.setenv(name, value)
    start(make_spec(), ClientWorkload(FakeClient()), tmp_path)
    written = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert {path.name for path in written} >= {"manifest.json", "episodes.jsonl", "status.json"}
    for path in written:
        text = path.read_text(encoding="utf-8")
        assert not any(value in text for value in PLANTED.values()), path.name


def test_a_record_holding_a_credential_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-planted-0001")
    spec = make_spec(agent_model="sk-ant-planted-0001")  # a valid identifier, by mistake
    with pytest.raises(CredentialLeakError):
        run_experiment(spec, ClientWorkload(FakeClient()), tmp_path, base=tmp_path,
                       provenance=PROVENANCE, approve_preflight=None)  # fmt: skip
    assert not (tmp_path / "preflight.json").exists()


# ------------------------------------------------------------------------------- cli


def test_cli_signs_off_runs_and_refuses_unknown_workloads(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_file = tmp_path / "run.json"
    run_file.write_text(json.dumps(spec_data()), encoding="utf-8")
    argv = [str(run_file), "--results", str(tmp_path / "out")]
    workloads = {"fixture-wl": lambda spec: ClientWorkload(FakeClient())}
    assert cli.main(argv, workloads={}, provenance=lambda: PROVENANCE) == 2
    assert "no workload registered" in capsys.readouterr().err
    assert cli.main(argv, workloads=workloads, provenance=lambda: PROVENANCE) == 2
    digest = capsys.readouterr().err.split()[-1]
    approved = [*argv, "--approve-preflight", digest]
    assert cli.main(approved, workloads=workloads, provenance=lambda: PROVENANCE) == 0
    assert "complete" in capsys.readouterr().out
