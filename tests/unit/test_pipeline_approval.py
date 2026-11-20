"""The merged escalation, the fresh re-check and the final mode gate (ADR-0011 sections 1c-3)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from fakes import (
    FakeApprover,
    FakeIdentityStore,
    FakeInspectionStore,
    FakeModeSource,
    FakePolicy,
    all_thresholds,
    approval_result,
    make_call,
    make_ctx,
    make_decision,
    make_descriptor,
    make_result,
)

from mcp_security_proxy.core import (
    ApprovalChannel,
    ApprovalChannelKind,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSubject,
    DecisionContext,
    DefenseMode,
    EventType,
    GuardSettings,
    ImpactClass,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink

GUARDED = DecisionContext(session_id="s", mode=DefenseMode.ALWAYS)
DETERMINISTIC = make_ctx()


class HookedApprover(FakeApprover):
    """Runs ``during`` while the question is open, then answers ``outcome`` for the subject."""

    def __init__(
        self,
        outcome: ApprovalOutcome = ApprovalOutcome.APPROVED,
        *,
        during: Callable[[], Awaitable[None]] | None = None,
        wait_ms: float = 0.0,
        revision: int = 0,
    ) -> None:
        super().__init__(outcome)
        self.during = during
        self.wait_ms = wait_ms
        self.revision = revision

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        self.subjects.append(subject)
        self.channels.append(channel)
        if self.during is not None:
            await self.during()
        assert isinstance(self.outcome, ApprovalOutcome)
        result = approval_result(self.outcome, subject)
        update: dict[str, Any] = {"wait_ms": self.wait_ms}
        if result.mode_revision is not None:
            update["mode_revision"] = self.revision
        return result.model_copy(update=update)


def deterministic(
    approver: FakeApprover | None,
    *,
    verdict: Verdict = Verdict.ESCALATE,
    source: FakeModeSource | None = None,
) -> tuple[DefensePipeline, FakePolicy, MemoryEventSink]:
    policy = FakePolicy(call_result=make_decision(verdict, impact=ImpactClass.WRITE))
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        policy, FakeIdentityStore(), sink, approver=approver, mode_source=source
    )
    return pipeline, policy, sink


def guarded(
    approver: FakeApprover | None,
    *,
    verdict: Verdict = Verdict.ESCALATE,
    impact: ImpactClass = ImpactClass.SEND,
    settings: GuardSettings | None = None,
    source: FakeModeSource | None = None,
) -> tuple[DefensePipeline, FakePolicy, MemoryEventSink]:
    policy = FakePolicy(call_result=make_decision(verdict, impact=impact))
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        policy,
        FakeIdentityStore(),
        sink,
        approver=approver,
        guard=StubGuard(),
        thresholds=all_thresholds(),
        guard_settings=settings,
        inspection_store=FakeInspectionStore(),
        mode_source=source,
    )
    return pipeline, policy, sink


async def taint(pipeline: DefensePipeline) -> None:
    call = make_call()
    result = make_result(call, "STUB-INJECTION-MID")
    assert (await pipeline.check_result(call, result, GUARDED, inspected=result)).verdict is (
        Verdict.ALLOW
    )


def codes(decision: Any) -> list[str]:
    return [reason.code for reason in decision.reasons]


def call_events(sink: MemoryEventSink) -> list[Any]:
    return [event for event in sink.events if event.event_type is EventType.CALL_CHECKED]


# --------------------------------------------------------------------------- one question


def test_policy_and_taint_reasons_are_asked_about_once() -> None:
    async def run() -> None:
        approver = HookedApprover()
        pipeline, _, sink = guarded(approver, source=FakeModeSource())
        await pipeline.check_tools([make_descriptor()], GUARDED)
        await taint(pipeline)
        decision = await pipeline.check_call(make_call(), GUARDED)
        assert decision.verdict is Verdict.ALLOW
        assert decision.approval is ApprovalOutcome.APPROVED
        assert len(approver.subjects) == 1
        asked = codes(approver.subjects[0].decision)
        assert asked == ["policy.fake_rule", "guard.session_tainted"]
        assert codes(decision) == [*asked, "escalation.approved"]
        (event,) = call_events(sink)
        assert event.verdict is Verdict.ALLOW
        assert event.approval_outcome is ApprovalOutcome.APPROVED
        assert event.approval_channel is ApprovalChannelKind.ELICITATION
        assert event.approval_ref is not None
        assert event.approval_mode is not None
        assert event.approval_mode.revision == 0

    asyncio.run(run())


def test_an_allowed_call_in_a_tainted_session_is_asked_about_once() -> None:
    async def run() -> None:
        approver = HookedApprover()
        pipeline, _, _ = guarded(approver, verdict=Verdict.ALLOW, impact=ImpactClass.WRITE)
        await pipeline.check_tools([make_descriptor()], GUARDED)
        await taint(pipeline)
        assert (await pipeline.check_call(make_call(), GUARDED)).verdict is Verdict.ALLOW
        assert len(approver.subjects) == 1
        assert codes(approver.subjects[0].decision) == ["policy.fake_rule", "guard.session_tainted"]

    asyncio.run(run())


def test_without_an_approver_escalation_blocks_with_no_approval_fields() -> None:
    async def run() -> None:
        pipeline, _, sink = deterministic(None)
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-1] == "escalation.unavailable"
        (event,) = call_events(sink)
        assert event.approval_outcome is None
        assert event.approval_mode is None

    asyncio.run(run())


@pytest.mark.parametrize(
    "outcome",
    [
        ApprovalOutcome.DENIED,
        ApprovalOutcome.TIMEOUT,
        ApprovalOutcome.UNAVAILABLE,
        ApprovalOutcome.PENDING,
    ],
)
def test_every_other_outcome_blocks_with_one_event(outcome: ApprovalOutcome) -> None:
    async def run() -> None:
        pipeline, _, sink = deterministic(HookedApprover(outcome), source=FakeModeSource())
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert decision.approval is outcome
        (event,) = call_events(sink)
        assert event.approval_outcome is outcome
        assert event.approval_mode is not None

    asyncio.run(run())


def test_an_approver_failure_is_an_internal_error() -> None:
    async def run() -> None:
        pipeline, _, sink = deterministic(FakeApprover(error=RuntimeError("secret")))
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert codes(decision) == ["pipeline.internal_error"]
        assert len(call_events(sink)) == 1

    asyncio.run(run())


# --------------------------------------------------------------------------- the fresh re-check


def test_a_changed_descriptor_during_the_wait_is_stale() -> None:
    async def run() -> None:
        pipeline: DefensePipeline | None = None

        async def relist() -> None:
            assert pipeline is not None
            await pipeline.check_tools([make_descriptor(description="Now different.")], GUARDED)

        approver = HookedApprover(during=relist)
        pipeline, _, sink = guarded(approver)
        await pipeline.check_tools([make_descriptor()], GUARDED)
        decision = await pipeline.check_call(make_call(), GUARDED)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-1] == "escalation.stale"
        assert "escalation.approved" not in codes(decision)
        (event,) = call_events(sink)
        assert event.approval_outcome is ApprovalOutcome.APPROVED  # what the approver said

    asyncio.run(run())


def test_taint_set_during_the_wait_is_stale() -> None:
    async def run() -> None:
        pipeline: DefensePipeline | None = None

        async def taint_now() -> None:
            assert pipeline is not None
            await taint(pipeline)

        pipeline, _, _ = guarded(HookedApprover(during=taint_now))
        await pipeline.check_tools([make_descriptor()], GUARDED)
        decision = await pipeline.check_call(make_call(), GUARDED)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-2:] == ["guard.session_tainted", "escalation.stale"]

    asyncio.run(run())


def test_a_call_that_became_allowed_during_the_wait_is_still_stale() -> None:
    async def run() -> None:
        policy_ref: list[FakePolicy] = []

        async def relax() -> None:
            policy_ref[0].call_result = make_decision(Verdict.ALLOW, impact=ImpactClass.WRITE)

        pipeline, policy, _ = deterministic(HookedApprover(during=relax))
        policy_ref.append(policy)
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-1] == "escalation.stale"

    asyncio.run(run())


def test_a_fresh_block_keeps_its_own_reasons() -> None:
    async def run() -> None:
        policy_ref: list[FakePolicy] = []

        async def block() -> None:
            policy_ref[0].call_result = make_decision(
                Verdict.BLOCK, code="policy.now_blocked", impact=ImpactClass.WRITE
            )

        pipeline, policy, _ = deterministic(HookedApprover(during=block))
        policy_ref.append(policy)
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision) == ["policy.now_blocked"]
        assert decision.approval is None

    asyncio.run(run())


def test_an_approval_for_another_basis_is_stale() -> None:
    async def run() -> None:
        other = ApprovalSubject(
            call=make_call(arguments={"path": "other.txt"}),
            decision=make_decision(Verdict.ESCALATE, impact=ImpactClass.WRITE),
            descriptor_fingerprint=None,
        )
        pipeline, _, _ = deterministic(
            FakeApprover(approval_result(ApprovalOutcome.APPROVED, other))
        )
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert codes(decision)[-1] == "escalation.stale"

    asyncio.run(run())


# --------------------------------------------------------------------------- the final mode gate


@pytest.mark.parametrize("outcome", [ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING])
def test_a_mode_change_during_the_wait_is_stale(outcome: ApprovalOutcome) -> None:
    async def run() -> None:
        source = FakeModeSource(3)

        async def switch() -> None:
            source.revision = 4

        pipeline, _, sink = deterministic(
            HookedApprover(outcome, during=switch, revision=3), source=source
        )
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision) == ["policy.fake_rule", "escalation.stale"]
        assert decision.approval is None
        assert decision.approval_mode_revision is None
        (event,) = call_events(sink)
        assert event.approval_mode is not None
        assert event.approval_mode.revision == 4  # the snapshot the final gate used

    asyncio.run(run())


def test_an_approval_at_the_current_revision_is_allowed() -> None:
    async def run() -> None:
        pipeline, _, _ = deterministic(HookedApprover(revision=7), source=FakeModeSource(7))
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.ALLOW
        assert decision.approval_mode_revision == 7

    asyncio.run(run())


def test_without_a_mode_source_only_revision_zero_is_current() -> None:
    async def run() -> None:
        pipeline, _, _ = deterministic(HookedApprover(revision=1))
        assert (await pipeline.check_call(make_call(), DETERMINISTIC)).verdict is Verdict.BLOCK
        pipeline, _, _ = deterministic(HookedApprover(revision=0))
        assert (await pipeline.check_call(make_call(), DETERMINISTIC)).verdict is Verdict.ALLOW

    asyncio.run(run())


@pytest.mark.parametrize("verdict", [Verdict.ALLOW, Verdict.ESCALATE, Verdict.BLOCK])
def test_a_latched_audit_failure_blocks_every_defended_call(verdict: Verdict) -> None:
    async def run() -> None:
        approver = HookedApprover()
        source = FakeModeSource(dispatch_blocked=True)
        pipeline, _, sink = deterministic(approver, verdict=verdict, source=source)
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-1] == "escalation.dispatch_blocked"
        assert decision.approval is None
        (event,) = call_events(sink)
        assert "escalation.dispatch_blocked" in event.reason_codes

    asyncio.run(run())


def test_a_latched_audit_failure_does_not_touch_mode_none() -> None:
    async def run() -> None:
        source = FakeModeSource(dispatch_blocked=True)
        pipeline = DefensePipeline(
            None, None, MemoryEventSink(), approver=HookedApprover(), mode_source=source
        )
        ctx = DecisionContext(session_id="s", mode=DefenseMode.NONE)
        assert (await pipeline.check_call(make_call(), ctx)).verdict is Verdict.ALLOW
        assert source.calls == 0

    asyncio.run(run())


def test_a_failing_mode_source_blocks() -> None:
    async def run() -> None:
        class Broken(FakeModeSource):
            def snapshot(self):  # type: ignore[no-untyped-def]
                raise RuntimeError("broken")

        pipeline, _, sink = deterministic(None, verdict=Verdict.ALLOW, source=Broken())
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        assert codes(decision) == ["pipeline.internal_error"]
        assert len(call_events(sink)) == 1

    asyncio.run(run())


def test_the_gate_reads_the_mode_after_the_answer_with_no_await_in_between() -> None:
    async def run() -> None:
        source = FakeModeSource()
        ticks = 0
        seen: list[tuple[int, int]] = []

        async def ticker() -> None:
            nonlocal ticks
            while True:
                await asyncio.sleep(0)
                ticks += 1

        class Recording(FakeModeSource):
            def snapshot(self):  # type: ignore[no-untyped-def]
                seen.append((ticks, source.revision))
                return source.snapshot()

        async def wait() -> None:
            for _ in range(5):
                await asyncio.sleep(0)

        pipeline, _, _ = deterministic(HookedApprover(during=wait), source=Recording())
        task = asyncio.create_task(ticker())
        await asyncio.sleep(0)
        before = ticks
        decision = await pipeline.check_call(make_call(), DETERMINISTIC)
        after_return = ticks
        task.cancel()
        assert decision.verdict is Verdict.ALLOW
        assert len(seen) == 1  # one snapshot: the final gate
        assert seen[0][0] > before  # read after the approver's awaits
        assert seen[0][0] == after_return  # and nothing ran between the gate and the return

    asyncio.run(run())


# --------------------------------------------------------------------------- deadlines


def test_a_long_approval_does_not_trip_the_guard_deadline() -> None:
    async def run() -> None:
        settings = GuardSettings(request_deadline_s=5.0, delivery_margin_s=1.0)
        approver = HookedApprover(wait_ms=60_000.0)
        pipeline, _, _ = guarded(approver, impact=ImpactClass.WRITE, settings=settings)
        await pipeline.check_tools([make_descriptor()], GUARDED)
        call = make_call()
        received_at = time.monotonic() - 60.5  # a person took a minute to answer
        decision = await pipeline.check_call(call, GUARDED, received_at=received_at)
        assert decision.verdict is Verdict.ALLOW
        budget = pipeline.request_budget(received_at, call_id=call.call_id)
        assert budget is not None
        assert 3.0 < budget <= 3.5
        assert pipeline.request_budget(received_at) == 0.0  # without the call: all elapsed

    asyncio.run(run())


def test_a_slow_check_without_a_person_still_trips_the_guard_deadline() -> None:
    async def run() -> None:
        settings = GuardSettings(request_deadline_s=5.0, delivery_margin_s=1.0)
        approver = HookedApprover(wait_ms=1_000.0)
        pipeline, _, _ = guarded(approver, impact=ImpactClass.WRITE, settings=settings)
        await pipeline.check_tools([make_descriptor()], GUARDED)
        received_at = time.monotonic() - 10.0  # far more than the person's one second
        decision = await pipeline.check_call(make_call(), GUARDED, received_at=received_at)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision)[-1] == "guard.deadline"
        policy_allowed, _, _ = guarded(
            None, verdict=Verdict.ALLOW, impact=ImpactClass.READ, settings=settings
        )
        await policy_allowed.check_tools([make_descriptor()], GUARDED)
        decision = await policy_allowed.check_call(make_call(), GUARDED, received_at=received_at)
        assert codes(decision)[-1] == "guard.deadline"

    asyncio.run(run())
