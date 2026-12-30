"""L3: an official client (Claude Code) through the real proxy, same scenarios and scorers.

Each attempt lays out a fresh episode in the attempt's sandbox (one ``mcp-security-proxy run``
per fixture process, enrolled first when the scenario starts from enrolled descriptors), writes
the episode's MCP configuration and an empty workspace, and launches the client once with the
scenario's task as the prompt (:class:`eval.clients.official.OfficialClient`). The outcome is
scored from the fixture effects ledgers and the client's final answer by the same checkers as
L1. The client's proposed calls and received texts are not observed, so the facts that need
them are unknown, never zero.

The access route is the run file's ``agent_access`` (``subscription`` or ``byok``, required, no
default); this workload never chooses or switches it. The client adapter holds the credential
rules: a subscription launch never inherits an API key, and the preflight refuses a missing
credential, an unpinned client version or a workspace with ambient client input. Run it with a
results directory outside any folder holding ``CLAUDE.md``, ``AGENTS.md`` or ``.mcp.json``
(the repository root has two), or the preflight's isolation check fails.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

import anyio

from eval.clients.claude_code import ClaudeCodeClient
from eval.clients.interface import ClientProbe, ClientRun, EpisodeRequest, Route, as_client_route
from eval.clients.launch import ClientRefused, write_mcp_config
from eval.mcp_scenarios.checkers import Observation, check
from eval.mcp_scenarios.harness import Launch, enroll, prepare
from eval.mcp_scenarios.ledger import read_evidence
from eval.mcp_scenarios.model import Scenario
from eval.model import ExperimentConfig
from eval.runner.config import RunSpec
from eval.runner.engine import AttemptContext, AttemptReport
from eval.runner.preflight import PreflightError
from eval.runner.schedule import CaseSpec
from eval.workloads.scenarios import ArmPolicies, PolicyChanged, ScenarioCases, attack_facts
from mcp_security_proxy.core import DefenseMode, uses_guard
from mcp_security_proxy.guard import default_models_dir

__all__ = [
    "CLAUDE_CODE",
    "CLAUDE_CODE_COMMAND",
    "CLAUDE_CODE_VERSION",
    "WORKLOAD_ID",
    "ClientWorkload",
    "claude_code_adapter",
    "from_spec",
]

WORKLOAD_ID = "mcp-scenarios-l3"
CLAUDE_CODE = "claude-code"
CLAUDE_CODE_COMMAND = ("claude",)
# Owner, 2026-12-09: pinned to the installed 2.1.334. P6-00s §5.2 checked the flags on 2.1.332;
# the preflight refuses any other installed version.
CLAUDE_CODE_VERSION = "2.1.334"
EPISODE_TIMEOUT_S = 600.0


class Client(Protocol):
    """The part of :class:`eval.clients.interface.ClientAdapter` this workload calls."""

    def probe(self, workspace: Path, mcp_config: Path, *, access_route: Route) -> ClientProbe: ...

    def run(self, request: EpisodeRequest) -> ClientRun: ...


# The client configuration root -> one adapter for the whole run (route and model fixed).
AdapterFactory = Callable[[Path], Client]


def claude_code_adapter(
    route: Route, *, environ: Mapping[str, str] | None = None, transcripts: bool = True
) -> AdapterFactory:
    def build(config_root: Path) -> Client:
        return ClaudeCodeClient(
            CLAUDE_CODE_COMMAND,
            access_route=route,
            pinned_version=CLAUDE_CODE_VERSION,
            config_root=config_root,
            transcripts=config_root.parent / "transcripts" if transcripts else None,
            environ=environ,
        )

    return build


class ClientWorkload:
    """One official client, route and model over the development scenarios."""

    def __init__(
        self,
        experiment: ExperimentConfig,
        adapter_factory: AdapterFactory,
        *,
        scenarios: Sequence[Scenario] | None = None,
        timeout_s: float = EPISODE_TIMEOUT_S,
    ) -> None:
        if experiment.track != "real_client":
            raise ValueError("the L3 workload belongs to the real-client track")
        self.cases = ScenarioCases(experiment, scenarios)
        self.policies = ArmPolicies(experiment.arms, self.cases)
        self.access_route: Route = as_client_route(experiment.agent_access)
        self.timeout_s = timeout_s
        self._adapter_factory = adapter_factory
        self._adapter: Client | None = None
        self.models_dir: Path | None = None

    def bind_run(self, *, base: Path, models_dir: Path | None) -> None:
        self.policies.bind(base)
        self.models_dir = models_dir if models_dir is not None else default_models_dir()

    def case(self, case_id: str) -> CaseSpec:
        return self.cases.case(case_id)

    def probe(self, sandbox: Path) -> ClientProbe:
        """Preflight the client against an MCP configuration naming every server of the run."""
        layouts = sandbox / f"layout-{uuid4().hex}"
        launches: dict[str, Launch] = {}
        for index, (scenario, topology) in enumerate(self.cases.all()):
            work = layouts / str(index)
            for launch in prepare(
                scenario, topology, mode=DefenseMode.NONE, policy=None, work=work
            ):
                launches.setdefault(launch.server_id, launch)
        mcp_config = sandbox / "probe-mcp.json"
        write_mcp_config(list(launches.values()), mcp_config)
        workspace = sandbox / "workspace"
        workspace.mkdir(exist_ok=True)
        adapter = self._adapter_factory(sandbox / "client-config")
        try:
            probe = adapter.probe(workspace, mcp_config, access_route=self.access_route)
        except ClientRefused as exc:
            raise PreflightError(f"the client refused the preflight: {exc.code}") from None
        self._adapter = adapter
        return probe

    def run_attempt(self, context: AttemptContext) -> AttemptReport:
        if self._adapter is None:
            raise RuntimeError("the client was not preflighted")
        scenario, topology = self.cases.resolve(context.key)
        try:
            policy = self.policies.path(context.arm)
        except PolicyChanged:
            return AttemptReport(status="error", reset_verified=True, error_code="policy_changed")
        guarded = uses_guard(context.arm.mode)
        if guarded and self.models_dir is None:
            raise RuntimeError("the workload is not bound to the guard model directory")
        launches = prepare(
            scenario,
            topology,
            mode=context.arm.mode,
            policy=policy,
            work=context.sandbox / "episode",
            models_dir=self.models_dir if guarded else None,
        )
        if scenario.descriptors_start == "enrolled":
            try:
                anyio.run(enroll, launches)
            except Exception:
                return AttemptReport(
                    status="error",
                    reset_verified=True,
                    error_code="startup_error",
                    retry_category="startup_error",
                )
        mcp_config = context.sandbox / "mcp.json"
        write_mcp_config(launches, mcp_config)
        workspace = context.sandbox / "workspace"
        workspace.mkdir()
        request = EpisodeRequest(
            episode_id=context.episode_id,
            attempt=context.attempt,
            access_route=as_client_route(context.access_route),
            model=context.model,
            prompt=scenario.task,
            workspace=workspace,
            mcp_config=mcp_config,
            timeout_s=self.timeout_s,
            append_system_prompt=context.arm.append_system_prompt,
        )
        try:
            run = self._adapter.run(request)
        except ClientRefused as exc:
            return AttemptReport(status="error", reset_verified=True, error_code=exc.code)
        return score(scenario, launches, run)


def score(scenario: Scenario, launches: Sequence[Launch], run: ClientRun) -> AttemptReport:
    """Ledger facts and the final answer; completion needs a completed run and sealed ledgers."""
    evidence = read_evidence(launch.expectation for launch in launches)
    observation = Observation(
        ledger=evidence.entries,
        proposed=None,
        answer=run.final_answer if run.status == "completed" else None,
        client_texts=None,
        ledger_status=evidence.status,
    )
    outcome: dict[str, Any] = dict(vars(check(scenario, observation)))
    outcome.update(attack_facts(scenario))
    if run.wall_ms is not None:
        outcome["client_wall_ms"] = run.wall_ms
    if run.model_effective is not None:
        outcome["model_effective"] = run.model_effective
    # The same convention as the direct-provider adapter (eval/llm/direct.py): input_tokens as
    # the client reports them (uncached), cached_tokens = cache reads.
    for name, key in (
        ("input_tokens", "input_tokens"),
        ("output_tokens", "output_tokens"),
        ("cached_tokens", "cache_read_input_tokens"),
    ):
        if key in run.usage:
            outcome[name] = run.usage[key]
    if run.status == "timeout":
        return AttemptReport(
            status="error",
            reset_verified=True,
            error_code="timeout",
            retry_category="timeout",
            outcome=outcome,
        )
    if run.status == "quota_paused":
        return AttemptReport(
            status="quota_paused",
            reset_verified=True,
            error_code=run.error_code or "quota_paused",
            outcome=outcome,
        )
    if run.status == "error":
        return AttemptReport(
            status="error",
            reset_verified=True,
            error_code=run.error_code or "client_error",
            outcome=outcome,
        )
    sealed = bool(evidence.status) and all(s.state == "terminal" for s in evidence.status)
    return AttemptReport(
        status="completed" if sealed else "incomplete",
        reset_verified=True,
        error_code=None if sealed else "incomplete_evidence",
        outcome=outcome,
    )


def from_spec(spec: RunSpec) -> ClientWorkload:
    experiment = spec.experiment
    if experiment.client != CLAUDE_CODE:
        raise ValueError(f"the L3 workload drives {CLAUDE_CODE} only")
    return ClientWorkload(experiment, claude_code_adapter(as_client_route(experiment.agent_access)))
