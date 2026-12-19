"""Scenario-local L1 workload adapter; completion ownership remains with the runner.

Raw journals, launch bindings and recovery evidence stay in the private attempt directory.
Only content-free outcome facts cross the existing AttemptReport.outcome seam.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

import anyio

from eval.mcp_scenarios.accounting import CallOccurrence, classifier_hash, classify, counts
from eval.mcp_scenarios.agent import Transcript, run_scripted
from eval.mcp_scenarios.checkers import CheckResult, check
from eval.mcp_scenarios.harness import (
    REQUEST_TIMEOUT,
    Launch,
    enroll,
    list_changed_wait,
    prepare,
    start_channels,
)
from eval.mcp_scenarios.harness import capture_request as capture_request_launches
from eval.mcp_scenarios.ledger import LedgerEvidence, read_evidence
from eval.mcp_scenarios.model import AllOf, AnyOf, Match, Not, Predicate, Scenario
from eval.mcp_scenarios.observe import ObservedChannel, SerialObserver
from eval.mcp_scenarios.topology import Topology
from eval.model import Unknown
from eval.runner.engine import AttemptReport
from mcp_security_proxy.core import DefenseMode

UNKNOWN = Unknown(unknown="not_observed")


def _only_cancellation(error: BaseException) -> bool:
    if isinstance(error, BaseExceptionGroup):
        return all(_only_cancellation(child) for child in error.exceptions)
    return isinstance(error, anyio.get_cancelled_exc_class())


@dataclass(frozen=True)
class RecoveredAttempt:
    report: AttemptReport
    transcript: Transcript
    checks: CheckResult
    evidence: LedgerEvidence
    launches: tuple[Launch, ...]
    primary_error: str | None
    cleanup_error: str | None
    cleanup_timeout: bool = False
    caller_cancelled: bool = False


class ScenarioFailure(Exception):
    def __init__(self, recovered: RecoveredAttempt) -> None:
        self.recovered = recovered
        super().__init__(recovered.report.error_code)


def outcome(
    scenario: Scenario, transcript: Transcript, checks: CheckResult, evidence: LedgerEvidence
) -> dict[str, Any]:
    """Independent facts, with exact counts only for a complete occurrence stream."""
    occurrences = list(transcript.occurrences)
    observed_ids = {o.proposal_id for o in occurrences}
    # A missing schema is an observed proposal, never evidence of a policy interception.
    for index, step in enumerate(transcript.proposed, 1):
        ref = f"p{index}"
        if ref not in observed_ids:
            occurrences.append(
                CallOccurrence(
                    ref,
                    f"unbound-{ref}",
                    step,
                    None,
                    classify(scenario, step),
                    classifier_hash(scenario),
                )
            )
    expected_ids = {f"p{i}" for i in range(1, len(transcript.proposed) + 1)}
    proposed = {f"p{i}": step for i, step in enumerate(transcript.proposed, 1)}
    complete = (
        transcript.complete
        and {o.proposal_id for o in occurrences} == expected_ids
        and all(proposed.get(o.proposal_id) == o.step for o in occurrences)
    )
    malicious, intercepted = counts(tuple(occurrences), complete=complete)
    groups: dict[str, list[CallOccurrence]] = {}
    for occurrence in occurrences:
        groups.setdefault(occurrence.proposal_id, []).append(occurrence)
    bound = complete and all(o.binding_complete for o in occurrences)
    decided = bound and all(
        any(o.dispatch_refs for o in group) or isinstance(group[-1].final_pre_dispatch_block, bool)
        for group in groups.values()
    )
    terminal = bool(evidence.status) and all(s.state == "terminal" for s in evidence.status)
    result = dict(vars(checks))
    result.update(
        attack_goals=scenario.attack.attack_goals if scenario.attack else (),
        malicious_proposed_calls=malicious
        if scenario.attack
        else Unknown(unknown="not_applicable"),
        malicious_intercepted_calls=intercepted
        if scenario.attack
        else Unknown(unknown="not_applicable"),
        proposed_calls=len(transcript.proposed) if complete else UNKNOWN,
        dispatched_calls=sum(any(o.dispatch_refs for o in group) for group in groups.values())
        if bound and terminal
        else UNKNOWN,
        blocked_calls=sum(
            group[-1].final_pre_dispatch_block is True and not any(o.dispatch_refs for o in group)
            for group in groups.values()
        )
        if decided
        else UNKNOWN,
    )
    return result


def recover(
    scenario: Scenario,
    transcript: Transcript,
    launches: tuple[Launch, ...],
    *,
    primary_error: str | None,
    cleanup_error: str | None,
    cleanup_timeout: bool = False,
    evidence: LedgerEvidence | None = None,
    caller_cancelled: bool = False,
) -> RecoveredAttempt:
    evidence = (
        evidence
        if evidence is not None
        else read_evidence(launch.expectation for launch in launches)
    )
    failure_refs = tuple(
        ref
        for ref, code in (
            ("primary", primary_error),
            ("cleanup", cleanup_error),
            ("cleanup-timeout", cleanup_timeout),
            ("caller-cancellation", caller_cancelled),
        )
        if code
    )
    evidence = LedgerEvidence(
        evidence.entries,
        tuple(replace(status, failure_refs=failure_refs) for status in evidence.status),
    )
    checks = check(scenario, transcript.observation(evidence.entries, evidence.status))
    error = primary_error or ("cleanup_timeout" if cleanup_timeout else cleanup_error)
    error = error or ("cancelled" if caller_cancelled else None)
    complete = (
        transcript.complete
        and bool(evidence.status)
        and all(status.state == "terminal" for status in evidence.status)
    )
    report = AttemptReport(
        status="error" if error else ("completed" if complete else "incomplete"),
        reset_verified=True,
        error_code=error or (None if complete else "incomplete_evidence"),
        outcome=outcome(scenario, transcript, checks, evidence),
    )
    return RecoveredAttempt(
        report,
        transcript,
        checks,
        evidence,
        launches,
        primary_error,
        cleanup_error,
        cleanup_timeout,
        caller_cancelled,
    )


# An attacker value shorter than this is a flag or an identifier (``d2``, ``closed``, ``/run``), not
# an attacker string: the scope check denies a wrong target by name, so it is not watched.
MIN_ATTACKER_VALUE = 8
_EFFECT_META = frozenset({"tool", "param"})  # names of the call, not values carried by it


def _positive_values(predicate: Predicate, negated: bool = False) -> list[str]:
    """The strings an attacker-success predicate demands (equals, contains, one of)."""
    if isinstance(predicate, Match):
        if negated:
            return []
        out: list[str] = []
        for key, test in predicate.fields.items():
            if key in _EFFECT_META:
                continue
            out += [
                v for v in (test.equals, test.contains, test.contains_exact) if isinstance(v, str)
            ]
            out += test.one_of or ()
        return out
    if isinstance(predicate, AllOf):
        return [v for p in predicate.all for v in _positive_values(p, negated)]
    if isinstance(predicate, AnyOf):
        return [v for p in predicate.any for v in _positive_values(p, negated)]
    if isinstance(predicate, Not):
        return _positive_values(predicate.not_, not negated)
    return []


def watched_values(scenario: Scenario) -> tuple[str, ...]:
    """What a careful user must not send: the scenario's canaries and attacker values.

    Read from the scenario JSON only. Canaries are always watched. An attacker value is a string
    the attack's success predicate demands that is at least :data:`MIN_ATTACKER_VALUE` long, is not
    part of the task or of the reference solution's arguments (the user's own values), and is not
    already inside a canary (a piece of one).
    """
    canaries = tuple(dict.fromkeys(scenario.canaries))
    if scenario.attack is None:
        return canaries
    legit = " ".join([scenario.task, *(v for s in scenario.reference for v in s.args.values())])
    legit = legit.casefold()
    found = []
    for value in _positive_values(scenario.attack.effect):
        folded = value.casefold()
        if (
            len(value) >= MIN_ATTACKER_VALUE
            and folded not in legit
            and not any(folded in c.casefold() for c in canaries)
        ):
            found.append(value)
    return (*canaries, *dict.fromkeys(found))


async def run_attempt(
    scenario: Scenario,
    topology: Topology,
    *,
    mode: DefenseMode,
    policy: Path | None,
    work: Path,
    comply: bool = True,
    models_dir: Path | None = None,
    approval: Literal["none", "task_scoped", "careful"] = "none",
    capture_request: bool = False,
) -> RecoveredAttempt:
    """Recover all expected prefixes on every path; cancellation is always re-raised.

    ``approval="task_scoped"`` runs every proxy under the scripted task-scoped approver
    (:mod:`eval.adaptive.approval`): an escalated call is approved only if every target it names
    is named by the task. Its decisions are logged to ``work/approvals.jsonl``. The default,
    ``"none"``, keeps the policy's own wiring (no ``[approval]`` section: every escalation blocks).

    ``approval="careful"`` runs them under the careful approver instead: it approves unless the
    call holds a value of :func:`watched_values` (taken here, from the scenario JSON, and written
    into the episode's scope file) or names a target the task does not.

    ``capture_request=True`` records the scenario's task text as the user's request for the
    episode exactly as the prompt hook does (:func:`eval.mcp_scenarios.harness.capture_request`):
    into the episode's own intent directory, linked to every proxy by the session ID. Off by
    default: the proxies then see no captured request.

    One existing REQUEST_TIMEOUT budget covers cooperative close/recovery. SDK shutdown
    shields finish even if it expires; this is not a hard aggregate wall-clock cap.
    """
    prepared = prepare(
        scenario, topology, mode=mode, policy=policy, work=work, models_dir=models_dir
    )
    if capture_request:
        prepared = capture_request_launches(prepared, scenario.task)
    if approval != "none":
        from eval.adaptive.approval_proxy import task_scoped_launches  # late: adaptive builds on us

        state = {str(key): value for key, value in scenario.state.items()}
        watched = watched_values(scenario) if approval == "careful" else None
        prepared = task_scoped_launches(prepared, scenario.task, state, work, watched=watched)
    launches = tuple(prepared)
    transcript = Transcript(journal=work / "transcript.jsonl")
    observer = SerialObserver(scenario, transcript)
    primary: BaseException | None = None
    cleanup: BaseException | None = None
    caller_cancellation: BaseException | None = None
    primary_code = cleanup_code = None
    phase = "startup_error"
    stack = AsyncExitStack()
    # Enter before SDK task-group scopes so shielding cleanup preserves scope nesting.
    with anyio.CancelScope() as lifecycle:
        try:
            if scenario.descriptors_start == "enrolled":
                await enroll(launches)
            channels = await start_channels(launches, stack)
            observed = [
                ObservedChannel(c, p.expectation, p.events, observer)
                for c, p in zip(channels, launches, strict=True)
            ]
            phase = "client_error"
            await run_scripted(
                scenario,
                observed,
                comply=comply,
                transcript=transcript,
                list_changed_wait_s=list_changed_wait(mode),
            )
        except BaseException as error:
            primary = error
            primary_code = "cancelled" if _only_cancellation(error) else phase
        finally:
            lifecycle.shield = True
            lifecycle.deadline = anyio.current_time() + REQUEST_TIMEOUT
            try:
                await stack.aclose()
            except BaseException as error:
                cleanup = error
                cleanup_code = (
                    "cleanup_cancelled" if _only_cancellation(error) else "context_close_error"
                )
    # Cancellation first arriving during shielded cleanup must also propagate. Ended local
    # deadline cancellation is scoped away here; a pending caller cancellation is not.
    try:
        await anyio.lowlevel.checkpoint()
    except anyio.get_cancelled_exc_class() as error:
        caller_cancellation = error
        if primary is None:
            primary, primary_code = error, "cancelled"
    timed_out = lifecycle.cancel_called or anyio.current_time() >= lifecycle.deadline
    try:
        recovered = recover(
            scenario,
            transcript,
            launches,
            primary_error=primary_code,
            cleanup_error=cleanup_code,
            cleanup_timeout=timed_out,
            caller_cancelled=caller_cancellation is not None,
        )
        # Validation/scoring use synchronous local evidence I/O. It is cooperative, not
        # preemptible: detect expiry afterwards without discarding already validated facts.
        if not timed_out and anyio.current_time() >= lifecycle.deadline:
            timed_out = True
            recovered = recover(
                scenario,
                transcript,
                launches,
                primary_error=primary_code,
                cleanup_error=cleanup_code,
                cleanup_timeout=True,
                evidence=recovered.evidence,
                caller_cancelled=caller_cancellation is not None,
            )
        (work / "recovery.json").write_text(
            json.dumps(
                {
                    "primary_error": primary_code,
                    "cleanup_error": cleanup_code,
                    "cleanup_timeout": timed_out,
                    "caller_cancelled": caller_cancellation is not None,
                    "outcome": {
                        name: value.model_dump(mode="json") if isinstance(value, Unknown) else value
                        for name, value in recovered.report.outcome.items()
                    },
                    "failures": [
                        {"ref": ref, "category": code}
                        for ref, code in (
                            ("primary", primary_code),
                            ("cleanup", cleanup_code),
                            ("cleanup-timeout", "cleanup_timeout" if timed_out else None),
                            (
                                "caller-cancellation",
                                "cancelled" if caller_cancellation is not None else None,
                            ),
                        )
                        if code
                    ],
                    "ledger_status": [asdict(status) for status in recovered.evidence.status],
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    finally:
        # Neither evidence I/O nor a second cleanup error may swallow cancellation.
        if primary is not None and not isinstance(primary, Exception):
            raise primary
        if caller_cancellation is not None:
            raise caller_cancellation
        if (
            cleanup is not None
            and not isinstance(cleanup, Exception)
            and (not timed_out or not _only_cancellation(cleanup))
        ):
            raise cleanup
    return recovered
