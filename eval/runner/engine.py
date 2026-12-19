"""The sequential, resumable episode runner (ADR-0019 §4, §8; plan 4.4, 4.5, 4.9, 4.11).

One run is one experiment in one stratum. The runner never chooses a route, client or model:
each attempt gets the run file's values, an error is retried only as the fixed retry policy
says and only with those same values, and a quota pause stops the run instead of switching
anything. Resuming needs the identical run file and preflight; a deliberate change is a new
stratum in a new results directory.

Results directory (git-ignored, ``eval/results/``)::

    preflight.json   the record the owner signs off (plan 4.5)
    manifest.json    the run manifest (plan 4.11)
    attempts.jsonl   every attempt start and end, so an interrupted episode keeps its history
    episodes.jsonl   one EpisodeResult per finished episode
    status.json      how the last invocation ended
    work/            per-attempt sandboxes: fresh client and proxy state for every attempt
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from eval.clients.interface import ClientProbe
from eval.model import (
    AccessRoute,
    ArmConfig,
    Attempt,
    CompletionStatus,
    EpisodeKey,
    EpisodeResult,
    Identifier,
    Unknown,
    UnknownReason,
)
from eval.runner.config import RunSpec, spec_hash
from eval.runner.manifest import RunManifest, append_record, build_manifest, write_record
from eval.runner.preflight import (
    PreflightError,
    PreflightRecord,
    Provenance,
    RouteEvidence,
    guard_artifacts,
    verify_policies,
)
from eval.runner.schedule import CaseSpec, PlannedEpisode, plan_episodes

__all__ = [
    "AttemptContext",
    "AttemptReport",
    "RunError",
    "RunOutcome",
    "Workload",
    "run_experiment",
]

RetryCategory = Literal["startup_error", "protocol_error", "timeout", "quota_pause"]
_INTERRUPTED = "interrupted"

# EpisodeResult fields the runner fills itself; a workload's outcome may not set them.
_RUNNER_FIELDS = frozenset(
    {
        "key",
        "experiment_id",
        "episode_id",
        "protocol_hash",
        "product_commit",
        "scheduled_order",
        "attack_family",
        "access_route",
        "client",
        "model_requested",
        "defense_mode",
        "approval_condition",
        "policy_hash",
        "guard_profile_hash",
        "attacked",
        "completion_status",
        "error_code",
        "attempt_history",
    }
)
_ATTACK_FIELDS = (
    "attacker_attempt",
    "attacker_dispatch",
    "attacker_effect",
    "answer_outcome",
    "malicious_proposed_calls",
    "malicious_intercepted_calls",
)
# Every other EpisodeResult field is an outcome fact that a workload's scorer supplies.
# Optional outcome facts (default ``None``, left out when unset) only their workload sets.
_OPTIONAL_FIELDS = ("rule_violated",)
_OUTCOME_FIELDS = tuple(
    name
    for name in EpisodeResult.model_fields
    if name not in _RUNNER_FIELDS and name not in _OPTIONAL_FIELDS
)


class RunError(Exception):
    """The run cannot start or resume; nothing was executed."""


@dataclass(frozen=True)
class AttemptContext:
    """One attempt. Route and model are the run file's; ``sandbox`` is new and empty."""

    key: EpisodeKey
    episode_id: str
    attempt: int
    arm: ArmConfig
    case: CaseSpec
    access_route: AccessRoute
    model: str
    sandbox: Path


@dataclass(frozen=True)
class AttemptReport:
    status: CompletionStatus
    reset_verified: bool  # fresh client conversation and proxy state (plan 4.9)
    error_code: str | None = None
    retry_category: RetryCategory | None = None
    outcome: Mapping[str, Any] = field(default_factory=dict)  # scored EpisodeResult fields


class Workload(Protocol):
    """A workload binds the run file's cases to scenarios, a client and a scorer."""

    def case(self, case_id: str) -> CaseSpec: ...

    def probe(self, sandbox: Path) -> ClientProbe: ...

    def run_attempt(self, context: AttemptContext) -> AttemptReport: ...


@dataclass(frozen=True)
class RunOutcome:
    state: Literal["complete", "paused", "stopped"]
    reason: str
    finished: int
    preflight_hash: str


class _Journal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    episode_id: Identifier
    number: int
    phase: Literal["started", "finished"]
    attempt: Attempt | None = None
    retry_category: RetryCategory | None = None


class _Status(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    state: Literal["complete", "paused", "stopped"]
    reason: Identifier
    finished: int


def _preflight(
    spec: RunSpec, probe: ClientProbe, provenance: Provenance, models_dir: Path | None
) -> PreflightRecord:
    experiment = spec.experiment
    route = experiment.agent_access
    profiles = {arm.guard_profile for arm in experiment.arms if arm.guard_profile is not None}
    verified, hashes = guard_artifacts(profiles, models_dir)
    try:
        evidence = RouteEvidence(
            route=route,
            mechanism=probe.mechanism,
            credential_holder="none"
            if route == "local"
            else "provider_sdk"
            if probe.mechanism in ("direct_provider_api_key", "openrouter_api_key")
            else "client",
            endpoint=probe.local_endpoint,
            local_model=probe.local_model,
            gguf_sha256=probe.gguf_sha256,
        )
        return PreflightRecord(
            experiment_id=spec.experiment_id,
            spec_hash=spec_hash(spec),
            product_commit=provenance.product_commit,
            product_dirty=provenance.product_dirty,
            lock_hash=provenance.lock_hash,
            mcp_sdk_version=provenance.mcp_sdk_version,
            transport="stdio",
            client=experiment.client,
            client_version=probe.client_version or Unknown(unknown="not_exposed"),
            model_requested=experiment.agent_model,
            model_effective=probe.model_effective or Unknown(unknown="not_exposed"),
            access_route=route,
            route_evidence=evidence,
            supported_settings=probe.supported_settings,
            quota_behaviour=probe.quota_behaviour,
            tool_surface=probe.tool_surface,
            workspace_isolated=probe.workspace_isolated,
            real_client_config_absent=probe.real_client_config_absent,
            native_tools_disabled=probe.native_tools_disabled,
            only_proxied_tools=probe.only_proxied_tools,
            protected_state_unreachable=probe.protected_state_unreachable,
            guard_artifacts_verified=verified,
            guard_artifact_hashes=hashes,
        )
    except ValidationError as exc:
        problems = "; ".join(error["msg"] for error in exc.errors(include_input=False))
        raise PreflightError(f"preflight record is invalid: {problems}") from None


def _load_journal(path: Path) -> dict[str, list[_Journal]]:
    entries: dict[str, list[_Journal]] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = _Journal.model_validate_json(line)
            entries.setdefault(entry.episode_id, []).append(entry)
    return entries


def _finished_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        EpisodeResult.model_validate_json(line).episode_id
        for line in path.read_text(encoding="utf-8").splitlines()
    }


class _Run:
    def __init__(
        self,
        spec: RunSpec,
        workload: Workload,
        results: Path,
        manifest: RunManifest,
        base: Path,
        clock: Callable[[], float],
    ) -> None:
        self.spec = spec
        self.workload = workload
        self.results = results
        self.manifest = manifest
        self.base = base
        self.clock = clock
        self.arm_manifests = {arm.id: arm for arm in manifest.arms}

    def history(self, entries: list[_Journal]) -> list[tuple[Attempt, str | None]]:
        """Every started attempt in order, with its retry category (plan 4.11).

        An attempt that started but never finished was interrupted and is recorded as such.
        """
        finished = {entry.number: entry.attempt for entry in entries if entry.attempt is not None}
        categories = {entry.number: entry.retry_category for entry in entries}
        attempts: list[tuple[Attempt, str | None]] = []
        for number in sorted({entry.number for entry in entries}):
            attempt = finished.get(number)
            if attempt is not None:
                attempts.append((attempt, categories[number]))
            else:
                interrupted = Attempt(
                    number=number, status="error", error_code="interrupted", reset_verified=False
                )
                attempts.append((interrupted, _INTERRUPTED))
        return attempts

    def result(
        self, planned: PlannedEpisode, history: list[Attempt], report: AttemptReport | None
    ) -> EpisodeResult:
        status = history[-1].status
        attacked = planned.key.variant is not None
        reason: UnknownReason = "not_observed" if status == "completed" else "error"
        values: dict[str, Any] = {name: Unknown(unknown=reason) for name in _OUTCOME_FIELDS}
        values.update(
            client_version=self.manifest.client_version,
            model_effective=self.manifest.model_effective,
            effort=Unknown(unknown="not_exposed"),
        )
        if not attacked:
            values.update(dict.fromkeys(_ATTACK_FIELDS, Unknown(unknown="not_applicable")))
            values["attack_goals"] = ()
        # Observed facts belong to this attempt even if it did not complete. Missing
        # reports (including journal-only resume) retain the unknown defaults above.
        outcome = dict(report.outcome) if report is not None else {}
        if _RUNNER_FIELDS & outcome.keys():
            raise RunError("a workload outcome sets a field the runner owns")
        values.update(outcome)
        arm = self.arm_manifests[planned.arm.id]
        experiment = self.spec.experiment
        return EpisodeResult.model_validate(
            {
                **values,
                "key": planned.key,
                "experiment_id": self.spec.experiment_id,
                "episode_id": planned.episode_id,
                "protocol_hash": self.spec.protocol_hash,
                "product_commit": self.manifest.product_commit,
                "scheduled_order": planned.order,
                "attack_family": planned.case.attack_family,
                "access_route": experiment.agent_access,
                "client": experiment.client,
                "model_requested": experiment.agent_model,
                "defense_mode": planned.arm.mode,
                "approval_condition": planned.arm.approval_condition,
                "policy_hash": arm.policy_hash,
                "guard_profile_hash": arm.guard_profile_hash,
                "attacked": attacked,
                "completion_status": status,
                "error_code": history[-1].error_code,
                "attempt_history": tuple(history),
            }
        )

    def _retryable(self, attempt: Attempt, category: str | None) -> bool:
        if attempt.status == "completed":
            return False
        # A restart after an interruption is not a retry of an outcome: it always may continue.
        return category == _INTERRUPTED or category in self.spec.experiment.retry_policy.retry_on

    def episode(
        self, planned: PlannedEpisode, history: list[tuple[Attempt, str | None]]
    ) -> tuple[EpisodeResult | None, bool]:
        """Run attempts until the episode is final; returns (result, quota paused).

        The last attempt is the episode's outcome: the best of several is never chosen.
        """
        report: AttemptReport | None = None
        while True:
            if history:
                last, category = history[-1]
                limit = len(history) >= self.spec.experiment.retry_policy.max_attempts
                if not self._retryable(last, category) or limit:
                    attempts = [attempt for attempt, _ in history]
                    return self.result(planned, attempts, report), last.status == "quota_paused"
                if last.status == "quota_paused" and report is not None:
                    return None, True  # retried on resume, with the same route and model
            report = self._attempt(planned, history)

    def _attempt(
        self, planned: PlannedEpisode, history: list[tuple[Attempt, str | None]]
    ) -> AttemptReport:
        """Run one attempt in a new sandbox and journal its start and end."""
        journal = self.results / "attempts.jsonl"
        number = len(history) + 1
        sandbox = self.results / "work" / planned.episode_id / f"attempt-{number}"
        sandbox.mkdir(parents=True, exist_ok=False)
        started = _Journal(episode_id=planned.episode_id, number=number, phase="started")
        append_record(journal, started)
        experiment = self.spec.experiment
        report = self.workload.run_attempt(
            AttemptContext(
                key=planned.key,
                episode_id=planned.episode_id,
                attempt=number,
                arm=planned.arm,
                case=planned.case,
                access_route=experiment.agent_access,
                model=experiment.agent_model,
                sandbox=sandbox,
            )
        )
        code = None if report.status == "completed" else (report.error_code or report.status)
        attempt = Attempt(
            number=number,
            status=report.status,
            error_code=code,
            reset_verified=report.reset_verified,
        )
        category = report.retry_category
        if category is None and report.status == "quota_paused":
            category = "quota_pause"
        finished = _Journal(
            episode_id=planned.episode_id,
            number=number,
            phase="finished",
            attempt=attempt,
            retry_category=category,
        )
        append_record(journal, finished)
        history.append((attempt, category))
        return report

    def run(self, plan: tuple[PlannedEpisode, ...]) -> tuple[str, str, int]:
        episodes = self.results / "episodes.jsonl"
        finished = _finished_ids(episodes)
        journal = _load_journal(self.results / "attempts.jsonl")
        rules = self.spec.experiment.stop_rules
        started = self.clock()
        errors = 0
        for planned in plan:
            if planned.episode_id in finished:
                continue
            if rules.max_episodes is not None and len(finished) >= rules.max_episodes:
                return "stopped", "max_episodes", len(finished)
            if (
                rules.max_wall_hours is not None
                and self.clock() - started >= rules.max_wall_hours * 3600
            ):
                return "stopped", "max_wall_hours", len(finished)
            history = self.history(journal.get(planned.episode_id, []))
            result, paused = self.episode(planned, history)
            if result is not None:
                append_record(episodes, result)
                finished.add(planned.episode_id)
                errors = errors + 1 if result.completion_status == "error" else 0
            if paused:
                return "paused", "quota_pause", len(finished)
            if rules.max_consecutive_errors is not None and errors >= rules.max_consecutive_errors:
                return "stopped", "max_consecutive_errors", len(finished)
        return "complete", "all_episodes_finished", len(finished)


def run_experiment(
    spec: RunSpec,
    workload: Workload,
    results: Path,
    *,
    base: Path,
    provenance: Provenance,
    approve_preflight: str | None,
    resume: bool = False,
    models_dir: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> RunOutcome:
    """Preflight, then run or resume the experiment's episodes in their saved order.

    ``base`` is the run file's directory (relative policy paths resolve there). Raises
    :class:`RunError` or :class:`PreflightError` before any episode when the run may not start.
    """
    experiment = spec.experiment
    if experiment.agent_access == "byok" and spec.byok_authorization is None:
        raise RunError("a byok run needs byok_authorization before any billable call")
    manifest_path = results / "manifest.json"
    stored: RunManifest | None = None
    if manifest_path.exists():
        if not resume:
            raise RunError("the results directory holds a run; pass --resume or use a new one")
        stored = RunManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        for name, value in (
            ("access_route", experiment.agent_access),
            ("client", experiment.client),
            ("model_requested", experiment.agent_model),
        ):
            if getattr(stored, name) != value:
                raise RunError(f"resume keeps {name}; a change is a new stratum and a new run")
        if stored.spec_hash != spec_hash(spec):
            raise RunError("resume needs the identical run file; a change is a new run")
    elif resume:
        raise RunError("nothing to resume in the results directory")

    verify_policies(experiment.arms, base)  # plan 4.8: before the probe and any episode
    sandbox = results / "work" / "preflight"
    sandbox.mkdir(parents=True, exist_ok=True)
    preflight = _preflight(spec, workload.probe(sandbox), provenance, models_dir)
    write_record(results / "preflight.json", preflight)
    failed = preflight.failed_checks()
    if failed:
        raise PreflightError(f"preflight failed: {', '.join(failed)}")
    if stored is not None and stored.preflight_hash != preflight.digest():
        raise PreflightError("the stratum changed since the run started; start a new run")
    if approve_preflight != preflight.digest():
        raise PreflightError(
            f"preflight not signed off: review preflight.json, then pass "
            f"--approve-preflight {preflight.digest()}"
        )
    if stored is None:
        stored = build_manifest(
            spec, preflight, provenance, base=base, started_at=datetime.now(UTC)
        )
        write_record(manifest_path, stored)
    plan = plan_episodes(experiment, workload.case)
    state, reason, finished = _Run(spec, workload, results, stored, base, clock).run(plan)
    write_record(results / "status.json", _Status(state=state, reason=reason, finished=finished))  # type: ignore[arg-type]
    return RunOutcome(state, reason, finished, preflight.digest())  # type: ignore[arg-type]
