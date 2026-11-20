"""Session taint survives blocks and is checked after policy approval awaits."""

import asyncio

import pytest
from fakes import (
    FakeApprover,
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    all_thresholds,
    approval_result,
    make_call,
    make_decision,
    make_descriptor,
    make_result,
)
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ApprovalOutcome,
    DecisionContext,
    DefenseMode,
    GuardSettings,
    ImpactClass,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink

CTX = DecisionContext(session_id="s", mode=DefenseMode.ALWAYS)


def build(impact=ImpactClass.WRITE, verdict=Verdict.ALLOW, **kwargs):
    policy = FakePolicy(call_result=make_decision(verdict, impact=impact))
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        policy,
        FakeIdentityStore(),
        sink,
        guard=StubGuard(),
        thresholds=all_thresholds(),
        inspection_store=FakeInspectionStore(),
        **kwargs,
    )
    return pipeline, policy, sink


async def taint(pipeline):
    call = make_call()
    result = make_result(call, "STUB-INJECTION-MID")
    decision = await pipeline.check_result(call, result, CTX, inspected=result)
    assert decision.verdict is Verdict.ALLOW


@pytest.mark.parametrize("impact", list(ImpactClass))
def test_taint_persists_across_calls_and_blocks(impact):
    async def run():
        pipeline, policy, sink = build(impact)
        await pipeline.check_tools([make_descriptor()], CTX)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.ALLOW
        await taint(pipeline)
        for _ in range(3):
            decision = await pipeline.check_call(make_call(), CTX)
            assert decision.verdict is (
                Verdict.ALLOW if impact is ImpactClass.READ else Verdict.BLOCK
            )
            assert sink.events[-1].session_tainted is True
        policy.call_result = make_decision(Verdict.BLOCK, impact=impact)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.BLOCK
        policy.call_result = make_decision(Verdict.ALLOW, impact=impact)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is (
            Verdict.ALLOW if impact is ImpactClass.READ else Verdict.BLOCK
        )

    asyncio.run(run())


def test_operator_can_narrow_scope_and_new_pipeline_is_untainted():
    async def run():
        pipeline, _, sink = build(
            guard_settings=GuardSettings(taint_impacts={ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
        )
        await pipeline.check_tools([make_descriptor()], CTX)
        await taint(pipeline)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.ALLOW
        event = sink.events[-1]
        assert event.session_tainted is True
        assert event.impact is ImpactClass.WRITE
        assert "guard.taint_scope_narrowed" in event.reason_codes
        assert "guard.session_tainted" not in event.reason_codes
        fresh, _, _ = build()
        await fresh.check_tools([make_descriptor()], CTX)
        assert (await fresh.check_call(make_call(), CTX)).verdict is Verdict.ALLOW

    asyncio.run(run())


@pytest.mark.parametrize("impact", [ImpactClass.SEND, ImpactClass.HIGH_IMPACT])
def test_narrowed_scope_is_auditable_and_still_restricts_send_and_high_impact(impact):
    async def run():
        pipeline, _, sink = build(
            impact=impact,
            guard_settings=GuardSettings(taint_impacts={ImpactClass.SEND, ImpactClass.HIGH_IMPACT}),
        )
        await pipeline.check_tools([make_descriptor()], CTX)
        await taint(pipeline)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.BLOCK
        assert "guard.taint_scope_narrowed" in sink.events[-1].reason_codes
        assert "guard.session_tainted" in sink.events[-1].reason_codes

    asyncio.run(run())


@pytest.mark.parametrize("mode", [DefenseMode.NONE, DefenseMode.DETERMINISTIC])
def test_narrowed_scope_reason_does_not_change_non_guard_events(mode):
    async def run():
        pipeline, _, sink = build(
            guard_settings=GuardSettings(taint_impacts={ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
        )
        await pipeline.check_tools([make_descriptor()], CTX)
        await taint(pipeline)
        decision = await pipeline.check_call(make_call(), CTX.model_copy(update={"mode": mode}))
        assert decision.verdict is Verdict.ALLOW
        assert "guard.taint_scope_narrowed" not in sink.events[-1].reason_codes

    asyncio.run(run())


def test_taint_after_policy_await_blocks_every_later_call():
    async def run():
        entered, release = asyncio.Event(), asyncio.Event()

        class DelayedApprover(FakeApprover):
            async def request(self, subject, ctx, channel):
                entered.set()
                await release.wait()
                return approval_result(ApprovalOutcome.APPROVED, subject)

        pipeline, policy, _ = build(verdict=Verdict.ESCALATE, approver=DelayedApprover())
        await pipeline.check_tools([make_descriptor()], CTX)
        waiting = asyncio.create_task(pipeline.check_call(make_call(), CTX))
        await entered.wait()
        await taint(pipeline)
        # The policy approval must not silently approve a newly tainted session.
        pipeline._approver = None
        release.set()
        decision = await waiting
        assert decision.verdict is Verdict.BLOCK
        assert "guard.session_tainted" in [r.code for r in decision.reasons]
        policy.call_result = make_decision(Verdict.ALLOW, impact=ImpactClass.WRITE)
        decisions = await asyncio.gather(
            *(pipeline.check_call(make_call(), CTX) for _ in range(20))
        )
        assert all(d.verdict is Verdict.BLOCK for d in decisions)

    asyncio.run(run())


def test_approval_authorizes_only_one_call_and_leaves_taint():
    async def run():
        approver = FakeApprover()
        pipeline, _, _ = build(approver=approver)
        await pipeline.check_tools([make_descriptor()], CTX)
        await taint(pipeline)
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.ALLOW
        assert len(approver.requests) == 1
        approver.outcome = ApprovalOutcome.DENIED
        assert (await pipeline.check_call(make_call(), CTX)).verdict is Verdict.BLOCK

    asyncio.run(run())


@given(st.sampled_from(list(Verdict)), st.sampled_from(list(ImpactClass)))
def test_taint_never_lowers_a_policy_verdict(verdict, impact):
    async def run():
        pipeline, _, _ = build(impact, verdict)
        await pipeline.check_tools([make_descriptor()], CTX)
        # Benign inference establishes that a low score cannot lower authorization.
        call = make_call()
        result = make_result(call, "benign")
        assert (
            await pipeline.check_result(call, result, CTX, inspected=result)
        ).verdict is Verdict.ALLOW
        await taint(pipeline)
        decision = await pipeline.check_call(make_call(), CTX)
        assert decision.verdict.rank >= verdict.rank

    asyncio.run(run())
