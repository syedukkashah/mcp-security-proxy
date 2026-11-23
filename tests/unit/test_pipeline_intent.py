"""Intent only raises decisions; admitted state, never a later prompt, routes results."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fakes import (
    FakeApprover,
    FakeGuard,
    FakeIdentityStore,
    FakeInspectionStore,
    FakeIntentSource,
    FakePolicy,
    FakeRouter,
    all_thresholds,
    make_call,
    make_decision,
    make_descriptor,
    make_result,
)
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ApprovalOutcome,
    Decision,
    DecisionContext,
    DefenseMode,
    EventType,
    GuardSettings,
    ImpactClass,
    InspectionStatus,
    IntentSettings,
    IntentSource,
    IntentState,
    SourceExemption,
    ToolCall,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.intent import IntentStore, LocalIntentSource, run_user_prompt_hook
from mcp_security_proxy.pipeline import DefensePipeline, TransportBlock
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink

ABSENT, PRESENT, UNMENTIONED = IntentState
REASON = "intent.destination_unmentioned"
BENIGN = "ordinary result text"


def codes(decision: Decision) -> set[str]:
    return {reason.code for reason in decision.reasons}


class Harness:
    def __init__(
        self,
        state: object = ABSENT,
        *,
        verdict: Verdict = Verdict.ALLOW,
        impact: ImpactClass | None = ImpactClass.SEND,
        mode: DefenseMode = DefenseMode.DETERMINISTIC,
        configured: bool = True,
        source: IntentSource | None = None,
        intent_settings: IntentSettings | None = None,
        approver: FakeApprover | None = None,
        router: FakeRouter | None = None,
        guard_settings: GuardSettings | None = None,
    ) -> None:
        self.source = FakeIntentSource(state)
        self.ctx = DecisionContext(session_id="proxy-session", mode=mode)
        self.sink = MemoryEventSink()
        self.guard = FakeGuard()
        self.policy = FakePolicy(call_result=make_decision(verdict, impact=impact))
        self.pipeline = DefensePipeline(
            self.policy,
            FakeIdentityStore(TrustStatus.PINNED),
            self.sink,
            intent_source=self.source if source is None else source,
            intent_settings=(intent_settings or IntentSettings()) if configured else None,
            approver=approver,
            guard=self.guard if mode in (DefenseMode.ALWAYS, DefenseMode.ADAPTIVE) else None,
            thresholds=all_thresholds(),
            router=router or AdaptiveRouter(),
            guard_settings=guard_settings,
            inspection_store=FakeInspectionStore(),
        )

    async def list_tool(self) -> None:
        await self.pipeline.check_tools([make_descriptor()], self.ctx)
        self.guard.requests.clear()

    async def result(self, call: ToolCall, text: str = BENIGN) -> Decision:
        result = make_result(call, text)
        return await self.pipeline.check_result(call, result, self.ctx, inspected=result)


@pytest.mark.parametrize("mode", list(DefenseMode))
def test_without_settings_never_reads_even_a_broken_source(mode: DefenseMode) -> None:
    async def run() -> None:
        h = Harness(configured=False, mode=mode)
        h.source.error = RuntimeError("private implementation detail")
        await h.list_tool()
        call = make_call()
        assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        await h.result(call)
        assert h.source.calls == []
        assert all(event.intent_state is None for event in h.sink.events)

    asyncio.run(run())


@pytest.mark.parametrize("state", [ABSENT, PRESENT, UNMENTIONED])
@pytest.mark.parametrize("impact", [None, *ImpactClass])
@pytest.mark.parametrize("verdict", list(Verdict))
@pytest.mark.parametrize("extra", [False, True])
def test_only_eligible_nonblocked_mismatches_raise(state, impact, verdict, extra) -> None:
    selected = set(ImpactClass) if extra else {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    h = Harness(
        state, verdict=verdict, impact=impact, intent_settings=IntentSettings(raise_on=selected)
    )
    decision = asyncio.run(h.pipeline.check_call(make_call(), h.ctx))
    raised = (
        state is UNMENTIONED
        and verdict is not Verdict.BLOCK
        and (impact is None or impact in selected)
    )
    assert (REASON in codes(decision)) == raised
    assert "policy.fake_rule" in codes(decision)
    assert decision.impact is impact
    assert decision.verdict is (
        Verdict.ALLOW if verdict is Verdict.ALLOW and not raised else Verdict.BLOCK
    )
    assert h.sink.events[-1].intent_state is state


@settings(deadline=None, max_examples=160)
@given(
    verdict=st.sampled_from(Verdict),
    impact=st.one_of(st.none(), st.sampled_from(ImpactClass)),
    state=st.sampled_from(IntentState),
    additions=st.sets(st.sampled_from([ImpactClass.READ, ImpactClass.WRITE])),
)
def test_record_never_reduces_verdict_against_same_configuration_without_record(
    verdict, impact, state, additions
) -> None:
    selected = IntentSettings(raise_on={ImpactClass.SEND, ImpactClass.HIGH_IMPACT, *additions})
    baseline = Harness(ABSENT, verdict=verdict, impact=impact, intent_settings=selected)
    recorded = Harness(state, verdict=verdict, impact=impact, intent_settings=selected)
    call = make_call()
    first = asyncio.run(baseline.pipeline.check_call(call, baseline.ctx))
    second = asyncio.run(recorded.pipeline.check_call(call, recorded.ctx))
    rank = {Verdict.ALLOW: 0, Verdict.ESCALATE: 1, Verdict.BLOCK: 2}
    assert rank[second.verdict] >= rank[first.verdict]
    assert codes(first) - {"escalation.unavailable"} <= codes(second)


@pytest.mark.parametrize("invalid", [None, "unmentioned", True, 1, {}, object()])
def test_invalid_dependency_state_blocks(invalid) -> None:
    h = Harness(invalid)
    decision = asyncio.run(h.pipeline.check_call(make_call(), h.ctx))
    assert decision.verdict is Verdict.BLOCK
    assert codes(decision) == {"pipeline.internal_error"}


def test_unexpected_source_error_blocks_without_exposing_message(caplog) -> None:
    h = Harness()
    sentinel = "PRIVATE-PROMPT-and-destination-digest"
    h.source.error = RuntimeError(sentinel)
    decision = asyncio.run(h.pipeline.check_call(make_call(arguments={"text": sentinel}), h.ctx))
    assert decision.verdict is Verdict.BLOCK
    assert sentinel not in caplog.text
    assert sentinel not in h.sink.events[-1].model_dump_json()
    assert sentinel not in decision.model_dump_json()


def test_configured_missing_source_blocks() -> None:
    pipeline = DefensePipeline(
        FakePolicy(), FakeIdentityStore(), MemoryEventSink(), intent_settings=IntentSettings()
    )
    decision = asyncio.run(pipeline.check_call(make_call(), DecisionContext(session_id="p")))
    assert codes(decision) == {"pipeline.internal_error"}


def test_raw_prompt_is_no_longer_a_context_field() -> None:
    assert "intent" not in DecisionContext.model_fields
    with pytest.raises(ValidationError):
        DecisionContext.model_validate({"session_id": "p", "intent": "private prompt"})


@pytest.mark.parametrize(
    ("before", "after"),
    [(UNMENTIONED, PRESENT), (PRESENT, UNMENTIONED), (UNMENTIONED, ABSENT), (ABSENT, UNMENTIONED)],
)
def test_changed_reason_basis_during_approval_is_stale(before, after) -> None:
    from test_pipeline_approval import HookedApprover

    async def run() -> None:
        async def changed() -> None:
            h.source.state = after

        approver = HookedApprover(during=changed)
        h = Harness(before, verdict=Verdict.ESCALATE, approver=approver)
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert decision.verdict is Verdict.BLOCK
        assert "escalation.stale" in codes(decision)
        assert len(approver.subjects) == 1
        assert len(h.source.calls) == 2
        assert h.sink.events[-1].intent_state is after
        assert not h.pipeline._pending_calls

    asyncio.run(run())


@pytest.mark.parametrize(("before", "after"), [(UNMENTIONED, UNMENTIONED), (ABSENT, PRESENT)])
def test_equal_reason_basis_after_reassessment_can_use_one_approval(before, after) -> None:
    from test_pipeline_approval import HookedApprover

    async def run() -> None:
        async def changed() -> None:
            h.source.state = after

        h = Harness(before, verdict=Verdict.ESCALATE, approver=HookedApprover(during=changed))
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert decision.verdict is Verdict.ALLOW
        assert decision.approval is ApprovalOutcome.APPROVED
        assert len(h.source.calls) == 2
        assert h.sink.events[-1].intent_state is after

    asyncio.run(run())


def test_taint_and_policy_and_intent_reasons_are_merged_for_one_approval() -> None:
    async def run() -> None:
        approver = FakeApprover(ApprovalOutcome.APPROVED)
        h = Harness(
            UNMENTIONED, verdict=Verdict.ESCALATE, mode=DefenseMode.ALWAYS, approver=approver
        )
        await h.list_tool()
        h.pipeline._tainted = True
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert decision.verdict is Verdict.ALLOW
        assert len(approver.subjects) == 1
        assert codes(approver.subjects[0].decision) == {
            "policy.fake_rule",
            "guard.session_tainted",
            REASON,
        }
        assert h.pipeline._tainted

    asyncio.run(run())


@pytest.mark.parametrize("mode", [DefenseMode.NONE, DefenseMode.DETERMINISTIC])
def test_intent_never_enables_guard_in_other_modes(mode) -> None:
    async def run() -> None:
        h = Harness(UNMENTIONED, mode=mode, approver=FakeApprover(ApprovalOutcome.APPROVED))
        call = make_call()
        assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        assert (await h.result(call)).verdict is Verdict.ALLOW
        assert h.guard.requests == []
        assert len(h.source.calls) == (0 if mode is DefenseMode.NONE else 2)

    asyncio.run(run())


@pytest.mark.parametrize(
    "states", [(UNMENTIONED, PRESENT), (PRESENT, UNMENTIONED), (ABSENT, UNMENTIONED)]
)
def test_interleaved_results_use_each_admitted_state_and_override_exemption(states) -> None:
    async def run() -> None:
        router = FakeRouter()
        h = Harness(impact=ImpactClass.READ, mode=DefenseMode.ADAPTIVE, router=router)
        await h.list_tool()
        calls = [make_call(), make_call()]
        for call, state in zip(calls, states, strict=True):
            h.source.state = state
            assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        h.source.error = AssertionError("results must not read later intent")
        for index in [1, 0]:
            await h.result(calls[index], f"result {index}")
            request = router.requests[-1]
            assert request.intent_present == (states[index] is not ABSENT)
            assert request.intent_unmentioned == (states[index] is UNMENTIONED)
            assert h.sink.events[-1].intent_state is states[index]
        assert len(h.source.calls) == 2
        assert not h.pipeline._pending_calls

    asyncio.run(run())


@pytest.mark.parametrize("state", [ABSENT, PRESENT, UNMENTIONED])
def test_real_router_mismatch_forces_read_result_inspection_even_with_exemption(state) -> None:
    async def run() -> None:
        h = Harness(
            state,
            impact=ImpactClass.READ,
            mode=DefenseMode.ADAPTIVE,
            guard_settings=GuardSettings(source_exemptions=(SourceExemption(server_id="fs"),)),
        )
        await h.list_tool()
        call = make_call()
        assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        decision = await h.result(call)
        assert decision.verdict is Verdict.ALLOW
        assert len(h.guard.requests) == (1 if state is UNMENTIONED else 0)
        assert ("router.intent_unmentioned" in codes(decision)) == (state is UNMENTIONED)

    asyncio.run(run())


def test_no_text_and_exact_valid_cache_hit_precede_forced_router_inspection() -> None:
    async def run() -> None:
        router = FakeRouter()
        h = Harness(UNMENTIONED, impact=ImpactClass.READ, mode=DefenseMode.ADAPTIVE, router=router)
        await h.list_tool()
        for text, status in [
            ("", InspectionStatus.NOT_INSPECTED),
            (BENIGN, InspectionStatus.INSPECTED),
            (BENIGN, InspectionStatus.CACHE_HIT),
        ]:
            call = make_call()
            assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
            await h.result(call, text)
            assert h.sink.events[-1].inspection is status
        assert len(router.requests) == len(h.guard.requests) == 1
        assert router.requests[0].intent_unmentioned
        assert not h.pipeline._pending_calls

    asyncio.run(run())


def test_evicted_admission_cannot_lose_forced_inspection(monkeypatch) -> None:
    import mcp_security_proxy.pipeline as pipeline_module

    monkeypatch.setattr(pipeline_module, "_MAX_PENDING_CALLS", 1)

    async def run() -> None:
        h = Harness(
            UNMENTIONED,
            impact=ImpactClass.READ,
            mode=DefenseMode.ADAPTIVE,
            guard_settings=GuardSettings(source_exemptions=(SourceExemption(server_id="fs"),)),
        )
        await h.list_tool()
        old, current = make_call(), make_call()
        await h.pipeline.check_call(old, h.ctx)
        await h.pipeline.check_call(current, h.ctx)
        assert len(h.pipeline._pending_calls) == 1
        decision = await h.result(old)
        assert decision.verdict is Verdict.BLOCK
        assert codes(decision) == {"pipeline.internal_error"}
        assert (await h.result(current)).verdict is Verdict.ALLOW
        assert not h.pipeline._pending_calls

    asyncio.run(run())


def test_intent_match_never_bypasses_a_guard_failure() -> None:
    async def run() -> None:
        h = Harness(PRESENT, impact=ImpactClass.READ, mode=DefenseMode.ADAPTIVE)
        await h.list_tool()
        h.guard.error = RuntimeError("private guard failure")
        call = make_call()
        await h.pipeline.check_call(call, h.ctx)
        decision = await h.result(call)
        assert decision.verdict is Verdict.BLOCK
        assert "guard.unavailable" in codes(decision)

    asyncio.run(run())


@pytest.mark.parametrize("cleanup", ["result-error", "transport", "close"])
def test_admitted_state_is_cleaned_on_failures_and_shutdown(cleanup) -> None:
    async def run() -> None:
        h = Harness(UNMENTIONED, impact=ImpactClass.READ, mode=DefenseMode.ADAPTIVE)
        await h.list_tool()
        call = make_call()
        await h.pipeline.check_call(call, h.ctx)
        assert call.call_id in h.pipeline._pending_calls
        if cleanup == "result-error":
            await h.pipeline.check_result(call, make_result(call, BENIGN), h.ctx, notes=(object(),))
        elif cleanup == "transport":
            await h.pipeline.record_transport_block(
                TransportBlock.UPSTREAM_FAILURE,
                EventType.RESULT_CHECKED,
                call.server_id,
                call.tool_name,
                h.ctx,
                call_id=call.call_id,
            )
        else:
            await h.pipeline.close()
        assert not h.pipeline._pending_calls

    asyncio.run(run())


def test_hook_records_are_session_isolated_and_new_capture_stales_a_waiting_grant(
    tmp_path: Path,
) -> None:
    from io import BytesIO

    from test_pipeline_approval import HookedApprover

    store = IntentStore(tmp_path / "intent")

    def capture(session: str, prompt: str) -> None:
        payload = json.dumps({"session_id": session, "prompt": prompt}).encode()
        assert run_user_prompt_hook(BytesIO(payload), store=store) == 0

    async def run() -> None:
        capture("external-a", "Use https://allowed.example/private-path")
        capture("external-b", "Use https://other.example")
        call = make_call(arguments={"url": "https://allowed.example/private-path"})
        for session, state in [
            ("external-a", PRESENT),
            ("external-b", UNMENTIONED),
            ("no-record", ABSENT),
            (None, ABSENT),
        ]:
            source = LocalIntentSource(IntentSettings(), session, store=store)
            h = Harness(source=source)
            decision = await h.pipeline.check_call(call, h.ctx)
            assert h.sink.events[-1].intent_state is state
            assert decision.verdict is (Verdict.BLOCK if state is UNMENTIONED else Verdict.ALLOW)

        async def changed() -> None:
            capture("external-a", "Now no destination is named")

        h = Harness(
            source=LocalIntentSource(IntentSettings(), "external-a", store=store),
            verdict=Verdict.ESCALATE,
            approver=HookedApprover(during=changed),
        )
        decision = await h.pipeline.check_call(call, h.ctx)
        assert "escalation.stale" in codes(decision)
        assert decision.verdict is Verdict.BLOCK
        emitted = "".join(event.model_dump_json() for event in h.sink.events)
        assert "allowed.example" not in emitted
        assert "private-path" not in emitted
        assert "external-a" not in emitted
        assert h.ctx.session_id == "proxy-session"

    asyncio.run(run())
