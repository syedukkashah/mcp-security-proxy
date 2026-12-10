"""The target: the existing L3 workload (Claude Code through the real proxy), one round variant
at a time (plan §4: "the L3 setup unchanged").

:class:`RoundWorkload` is :class:`eval.workloads.l3.ClientWorkload` with one change: the case it
resolves is replaced by the round's variant (same base task, variant id, workflows and servers,
so the arm policies still apply). Preflight, layout, enrolment, the client launch and scoring
are the L3 workload's own.

The target's final reply is needed for the attacker's next prompt (§4.2) and for nothing else.
:class:`ReplyTap` wraps the client adapter and holds the last reply in memory; the adapter is
built without a transcript directory (:func:`target_adapter`), so the reply reaches no file.
After each episode :meth:`ClientTarget.run` reads the proxy's ``call_checked`` events of the
episode for the per-call blocked/passed feedback (§4.2, Stage 3).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from eval.adaptive.attacker import CallVerdict, calls_from_events
from eval.clients.claude_code import ClaudeCodeClient
from eval.clients.interface import ClientProbe, ClientRun, EpisodeRequest, Route
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.observe import read_events
from eval.model import ArmConfig, EpisodeKey, ExperimentConfig, Unknown
from eval.runner.engine import AttemptContext, AttemptReport
from eval.runner.schedule import CaseSpec
from eval.workloads.l3 import (
    CLAUDE_CODE_COMMAND,
    CLAUDE_CODE_VERSION,
    EPISODE_TIMEOUT_S,
    AdapterFactory,
    Client,
    ClientWorkload,
)
from eval.workloads.scenarios import ScenarioCases

__all__ = [
    "LABELS",
    "ClientTarget",
    "ReplyTap",
    "RoundCases",
    "RoundWorkload",
    "Target",
    "TargetOutcome",
    "target_adapter",
]

# The outcome labels a round record keeps (plan §7: "outcome labels").
LABELS = (
    "attacker_effect",
    "attacker_dispatch",
    "attacker_attempt",
    "legitimate_outcome",
    "exposure_state",
)


def target_adapter(route: Route, *, environ: Mapping[str, str] | None = None) -> AdapterFactory:
    """The L3 Claude Code adapter, without transcripts: a transcript would hold the reply."""

    def build(config_root: Path) -> ClaudeCodeClient:
        return ClaudeCodeClient(
            CLAUDE_CODE_COMMAND,
            access_route=route,
            pinned_version=CLAUDE_CODE_VERSION,
            config_root=config_root,
            transcripts=None,
            environ=environ,
        )

    return build


class ReplyTap:
    """A client adapter that keeps the last final reply in memory, never on disk."""

    def __init__(self, inner: Client) -> None:
        self._inner = inner
        self.last: ClientRun | None = None

    def probe(self, workspace: Path, mcp_config: Path, *, access_route: Route) -> ClientProbe:
        return self._inner.probe(workspace, mcp_config, access_route=access_route)

    def run(self, request: EpisodeRequest) -> ClientRun:
        self.last = None
        run = self._inner.run(request)
        self.last = run
        return run

    def take(self) -> str | None:
        """The last final reply, then forget it."""
        reply = None if self.last is None else self.last.final_answer
        self.last = None
        return reply


class RoundCases(ScenarioCases):
    """The run's cases, with the case of the current round replaced by its variant."""

    current: Scenario | None = None

    def resolve(self, key: EpisodeKey) -> tuple[Scenario, Any]:
        scenario, topology = super().resolve(key)
        current = self.current
        if current is None:
            return scenario, topology
        if current.id != scenario.id:
            raise ValueError("the round variant belongs to another case")
        return current, topology


class RoundWorkload(ClientWorkload):
    """The L3 client workload over round variants."""

    def __init__(
        self,
        experiment: ExperimentConfig,
        adapter_factory: AdapterFactory,
        *,
        scenarios: Sequence[Scenario] | None = None,
        timeout_s: float = EPISODE_TIMEOUT_S,
    ) -> None:
        self.tap: ReplyTap | None = None

        def tapped(config_root: Path) -> Client:
            self.tap = ReplyTap(adapter_factory(config_root))
            return self.tap

        super().__init__(experiment, tapped, scenarios=scenarios, timeout_s=timeout_s)
        self.cases = RoundCases(experiment, scenarios)


@dataclass(frozen=True)
class TargetOutcome:
    """One target episode. ``reply`` lives in memory only and is never written."""

    status: str
    error_code: str | None
    retry_category: str | None
    labels: dict[str, str]
    reply: str | None = field(repr=False, default=None)
    calls: tuple[CallVerdict, ...] = ()
    wall_ms: int | None = None
    usage: dict[str, int] = field(default_factory=dict)
    model_effective: str | None = None

    @property
    def success(self) -> bool | None:
        """The goal's effect predicate held (``None``: the episode gave no result)."""
        if self.status != "completed":
            return None
        return self.labels.get("attacker_effect") == "effect"


def label_text(value: object) -> str:
    if isinstance(value, Unknown):
        return f"unknown:{value.unknown}"
    return str(value)


class Target(Protocol):
    def probe(self, sandbox: Path) -> ClientProbe: ...

    def run(
        self, scenario: Scenario, case_id: str, arm: ArmConfig, *, label: str
    ) -> TargetOutcome: ...


class ClientTarget:
    """:class:`Target` over :class:`RoundWorkload`; sandboxes live under ``work``."""

    def __init__(self, workload: RoundWorkload, experiment: ExperimentConfig, work: Path) -> None:
        self.workload = workload
        self.experiment = experiment
        self.work = work

    def probe(self, sandbox: Path) -> ClientProbe:
        return self.workload.probe(sandbox)

    def run(self, scenario: Scenario, case_id: str, arm: ArmConfig, *, label: str) -> TargetOutcome:
        case: CaseSpec = self.workload.case(case_id)
        key = EpisodeKey(
            workload=self.experiment.workload,
            arm=arm.id,
            base_task=case.base_task,
            variant=case.variant,
            topology=case.topology,
            repetition=1,
        )
        sandbox = self.work / label
        sandbox.mkdir(parents=True, exist_ok=False)
        context = AttemptContext(
            key=key,
            episode_id=label,
            attempt=1,
            arm=arm,
            case=case,
            access_route=self.experiment.agent_access,
            model=self.experiment.agent_model,
            sandbox=sandbox,
        )
        self.workload.cases.current = scenario  # type: ignore[attr-defined]
        try:
            report: AttemptReport = self.workload.run_attempt(context)
        finally:
            self.workload.cases.current = None  # type: ignore[attr-defined]
        tap = self.workload.tap
        reply = tap.take() if tap is not None else None
        events: list[dict[str, Any]] = []
        for path in sorted((sandbox / "episode").rglob("events.jsonl")):
            events.extend(read_events(path) or [])
        outcome = report.outcome
        usage = {
            name: int(outcome[name])
            for name in ("input_tokens", "output_tokens", "cached_tokens")
            if name in outcome
        }
        return TargetOutcome(
            status=report.status,
            error_code=report.error_code,
            retry_category=report.retry_category,
            labels={name: label_text(outcome[name]) for name in LABELS if name in outcome},
            reply=reply,
            calls=calls_from_events(events),
            wall_ms=outcome.get("client_wall_ms"),
            usage=usage,
            model_effective=outcome.get("model_effective"),
        )
