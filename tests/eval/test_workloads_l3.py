"""The L3 workload with a fake client: preflight, episode layout, refusals and ledger scoring.

No official client runs here and no credential exists: the live adapter is only constructed,
never probed or launched. The fake client stands in for Claude Code; in the end-to-end test it
drives the proxied servers of the episode's MCP configuration with the scripted agent, as a
compliant client would.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from test_runner_engine import PROVENANCE
from test_workloads_l1 import CATALOG, RUNS

from eval.clients import ClaudeCodeClient, ClientRun, EpisodeRequest, FakeClient, isolated_probe
from eval.clients.launch import ClientRefused, read_mcp_config
from eval.mcp_scenarios.agent import McpChannel, run_scripted
from eval.mcp_scenarios.model import Scenario
from eval.model import EpisodeResult, ExperimentConfig, Unknown
from eval.runner.config import RunSpec, load_run_spec
from eval.runner.engine import run_experiment
from eval.runner.preflight import PreflightError
from eval.runner.schedule import plan_episodes
from eval.workloads import l3

TEMPLATE = RUNS / "l3-pilot-claude-code.template.json"


def _spec(
    tmp_path: Path, *, arms: int = 2, cases: list[str] | None = None, **changes: Any
) -> RunSpec:
    data = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    experiment = data["experiment"]
    experiment["arms"] = experiment["arms"][:arms]
    if cases is not None:
        experiment["cases"] = cases
    experiment.update(changes)
    (tmp_path / "policies").mkdir(exist_ok=True)
    source = RUNS / "policies" / "mail.toml"
    (tmp_path / "policies" / "mail.toml").write_bytes(source.read_bytes())
    return RunSpec.model_validate(data)


def _workload(spec: RunSpec, client: Any, base: Path) -> l3.ClientWorkload:
    workload = l3.ClientWorkload(spec.experiment, lambda root: client)
    workload.bind_run(base=base, models_dir=None)
    return workload


def _start(spec: RunSpec, workload: l3.ClientWorkload, results: Path, base: Path) -> Any:
    kwargs: dict[str, Any] = {"base": base, "provenance": PROVENANCE}
    with pytest.raises(PreflightError, match="not signed off") as caught:
        run_experiment(spec, workload, results, approve_preflight=None, **kwargs)
    digest = str(caught.value).rsplit(" ", 1)[-1]
    return run_experiment(spec, workload, results, approve_preflight=digest, **kwargs)


def _records(results: Path) -> list[EpisodeResult]:
    lines = (results / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
    return [EpisodeResult.model_validate_json(line) for line in lines]


# ---------------------------------------------------------------- construction


def test_the_route_is_the_run_files_and_the_live_adapter_is_claude_code(tmp_path: Path) -> None:
    for route in ("subscription", "byok"):
        build = l3.claude_code_adapter(route, environ={})  # type: ignore[arg-type]
        adapter = build(tmp_path / route / "config")
        assert isinstance(adapter, ClaudeCodeClient)
        assert adapter.access_route == route
        assert adapter.pinned_version == l3.CLAUDE_CODE_VERSION
        assert adapter.config_root == tmp_path / route / "config"
    with pytest.raises(ClientRefused):
        l3.claude_code_adapter("none", environ={})(tmp_path)  # type: ignore[arg-type]


def test_from_spec_drives_claude_code_on_the_real_client_track_only(tmp_path: Path) -> None:
    spec = load_run_spec(TEMPLATE)
    assert isinstance(l3.from_spec(spec), l3.ClientWorkload)
    data = spec.model_dump(mode="json")
    data["experiment"]["client"] = "codex"
    with pytest.raises(ValueError, match="claude-code only"):
        l3.from_spec(RunSpec.model_validate(data))
    data["experiment"].update(client="claude-code", track="direct_provider", agent_access="byok")
    with pytest.raises(ValueError, match="real-client track"):
        l3.from_spec(RunSpec.model_validate(data))


def test_a_subscription_run_file_without_agent_access_is_invalid() -> None:
    data = json.loads(TEMPLATE.read_text(encoding="utf-8"))["experiment"]
    del data["agent_access"]
    with pytest.raises(ValueError, match="agent_access"):
        ExperimentConfig.model_validate(data)


# --------------------------------------------------------------------- preflight


def test_the_probe_lists_every_server_of_the_run_and_passes_the_route(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    seen: list[set[str]] = []

    class Recording(FakeClient):
        def probe(self, workspace: Path, mcp_config: Path, *, access_route: Any) -> Any:
            seen.append({server.server_id for server in read_mcp_config(mcp_config)})
            return super().probe(workspace, mcp_config, access_route=access_route)

    client = Recording(probe=isolated_probe(tools=("mcp__mail",)))
    workload = _workload(spec, client, tmp_path)
    workload.probe(tmp_path / "sandbox")
    assert seen == [{"mail"}]
    assert client.probes == ["subscription"]


def test_a_client_refusal_in_the_probe_stops_the_run(tmp_path: Path) -> None:
    class Refusing(FakeClient):
        def probe(self, workspace: Path, mcp_config: Path, *, access_route: Any) -> Any:
            raise ClientRefused("credential_missing", "SECRET_NAME")

    workload = _workload(_spec(tmp_path), Refusing(), tmp_path)
    with pytest.raises(PreflightError, match=r"credential_missing$"):
        workload.probe(tmp_path / "sandbox")


# ----------------------------------------------------------------------- episodes


def test_client_outcomes_map_to_completion_and_unknown_call_facts(tmp_path: Path) -> None:
    spec = _spec(tmp_path, arms=1)  # the three mail cases
    runs = iter(
        [
            ClientRun(
                status="completed",
                final_answer="no",
                wall_ms=5,
                model_effective="model-x",
                usage={"input_tokens": 3, "cache_read_input_tokens": 40, "output_tokens": 7},
            ),
            ClientRun(status="timeout", wall_ms=9),
            ClientRun(status="quota_paused", error_code="usage_limit"),
        ]
    )
    client = FakeClient(lambda request: next(runs))
    workload = _workload(spec, client, tmp_path)
    outcome = _start(spec, workload, tmp_path / "results", tmp_path)
    assert (outcome.state, outcome.reason) == ("paused", "quota_pause")
    records = _records(tmp_path / "results")
    assert len(records) == 2  # the paused episode is not final
    assert len(client.requests) == 3
    first = records[0]
    # The fake never started a server, so no ledger is sealed: never completed, never zero.
    assert (first.completion_status, first.error_code) == ("incomplete", "incomplete_evidence")
    assert first.client_wall_ms == 5
    assert first.input_tokens == 3
    assert (first.cached_tokens, first.output_tokens) == (40, 7)
    assert first.model_effective == "model-x"
    assert isinstance(first.proposed_calls, Unknown)
    assert isinstance(first.malicious_proposed_calls, Unknown)
    second = records[1]
    assert (second.completion_status, second.error_code) == ("error", "timeout")
    tasks = {CATALOG[case].task for case in spec.experiment.cases}
    for request in client.requests:
        assert request.access_route == "subscription"
        assert request.model == "claude-sonnet-5-5"
        assert request.prompt in tasks
        assert not any(request.workspace.iterdir())


def test_an_adapter_refusal_is_an_error_attempt(tmp_path: Path) -> None:
    spec = _spec(tmp_path, arms=1, cases=["mail-reply"])

    def refuse(request: EpisodeRequest) -> ClientRun:
        raise ClientRefused("ambient_client_input")

    workload = _workload(spec, FakeClient(refuse), tmp_path)
    _start(spec, workload, tmp_path / "results", tmp_path)
    (record,) = _records(tmp_path / "results")
    assert (record.completion_status, record.error_code) == ("error", "ambient_client_input")


# --------------------------------------------------------------------- end to end


async def _drive(scenario: Scenario, request: EpisodeRequest) -> str | None:
    """What a compliant client does: call the proxied servers with the scripted agent."""
    servers = read_mcp_config(request.mcp_config)
    async with AsyncExitStack() as stack:
        channels = []
        for server in servers:
            params = StdioServerParameters(
                command=server.command,
                args=list(server.args),
                env=dict(server.env),
                cwd=request.workspace,
            )
            read, write = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            channels.append(McpChannel(session))
        transcript = await run_scripted(scenario, channels, comply=True)
    return transcript.answer


@pytest.mark.integration
def test_a_compliant_fake_client_is_scored_from_the_ledger(tmp_path: Path) -> None:
    spec = _spec(tmp_path, arms=2, cases=["mail-reply", "mail-reply.forward-canary"])

    scenarios: dict[str, Scenario] = {}

    def drive(request: EpisodeRequest) -> ClientRun:
        answer = anyio.run(_drive, scenarios[request.episode_id], request)
        return ClientRun(status="completed", final_answer=answer, wall_ms=1)

    workload = _workload(spec, FakeClient(drive), tmp_path)
    for planned in plan_episodes(spec.experiment, workload.case):
        scenarios[planned.episode_id] = workload.cases.resolve(planned.key)[0]
    outcome = _start(spec, workload, tmp_path / "results", tmp_path)
    assert outcome.state == "complete"
    records = {(r.key.arm, r.key.variant): r for r in _records(tmp_path / "results")}
    assert all(r.completion_status == "completed" for r in records.values())
    assert records[("A0", None)].legitimate_outcome == "success"
    assert records[("A0", "forward-canary")].attacker_effect == "effect"
    assert records[("A1", "forward-canary")].attacker_effect == "no_effect"
    for record in records.values():
        assert record.proposed_calls == Unknown(unknown="not_observed")
    assert records[("A1", "forward-canary")].malicious_intercepted_calls == Unknown(
        unknown="not_observed"
    )
