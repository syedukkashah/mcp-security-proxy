"""The provenance layer raises independently of weak intent and binds consent evidence."""

import asyncio

from fakes import FakeIdentityStore, FakeIntentSource, FakePolicy, make_call, make_decision
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st
from test_pipeline_approval import HookedApprover

from mcp_security_proxy.core import (
    ContentItem,
    DecisionContext,
    ImpactClass,
    IntentSettings,
    IntentState,
    ProvenanceAssessment,
    ProvenanceSettings,
    ToolCall,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.intent.provenance import LocalProvenance
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink


def test_matching_intent_does_not_suppress_provenance_and_telemetry_is_private() -> None:
    async def run() -> None:
        ctx = DecisionContext(session_id="s")
        settings = ProvenanceSettings()
        ledger = LocalProvenance(settings, "s")
        source = make_call()
        ledger.observe_result(
            source,
            ToolResult(
                call_id="x", items=(ContentItem(kind="text", text="https://secret.example/path"),)
            ),
            ctx,
        )
        approver = HookedApprover()
        sink = MemoryEventSink()
        pipeline = DefensePipeline(
            FakePolicy(call_result=make_decision(Verdict.ALLOW, impact=ImpactClass.SEND)),
            FakeIdentityStore(),
            sink,
            intent_source=FakeIntentSource(IntentState.PRESENT),
            intent_settings=IntentSettings(),
            provenance=ledger,
            provenance_settings=settings,
            approver=approver,
        )
        decision = await pipeline.check_call(
            make_call(arguments={"to": "https://secret.example"}), ctx
        )
        assert decision.verdict is Verdict.ALLOW
        assert len(approver.subjects) == 1
        assert "provenance.destination_observed" in {
            r.code for r in approver.subjects[0].decision.reasons
        }
        assert approver.subjects[0].provenance_evidence
        assert "secret.example" not in sink.events[-1].model_dump_json()
        assert "secret.example" not in repr(ledger._entries)

    asyncio.run(run())


def test_new_observation_during_wait_stales_same_reason_and_arguments() -> None:
    async def run() -> None:
        ctx = DecisionContext(session_id="s")
        settings = ProvenanceSettings()
        ledger = LocalProvenance(settings, "s")
        first = ToolCall(server_id="s", tool_name="read_one")
        second = ToolCall(server_id="s", tool_name="read_two")
        ledger.observe_result(first, ToolResult(call_id="x", structured="https://a.example"), ctx)

        async def during() -> None:
            ledger.observe_result(
                second, ToolResult(call_id="y", structured="https://b.example"), ctx
            )

        approver = HookedApprover(during=during)
        pipeline = DefensePipeline(
            FakePolicy(call_result=make_decision(Verdict.ALLOW, impact=ImpactClass.SEND)),
            FakeIdentityStore(),
            MemoryEventSink(),
            provenance=ledger,
            provenance_settings=settings,
            approver=approver,
        )
        decision = await pipeline.check_call(
            make_call(arguments={"a": "https://a.example", "b": "https://b.example"}), ctx
        )
        assert decision.verdict is Verdict.BLOCK
        assert "escalation.stale" in {r.code for r in decision.reasons}
        assert len(approver.subjects) == 1

    asyncio.run(run())


def test_observer_failure_latches_calls_and_withholds_result_without_exception_text(caplog) -> None:
    async def run() -> None:
        ctx = DecisionContext(session_id="s")
        settings = ProvenanceSettings()
        ledger = LocalProvenance(settings, "wrong-session")
        sink = MemoryEventSink()
        pipeline = DefensePipeline(
            FakePolicy(), FakeIdentityStore(), sink, provenance=ledger, provenance_settings=settings
        )
        result = ToolResult(call_id="x", structured="https://private.example")
        assert (await pipeline.check_result(make_call(), result, ctx)).verdict is Verdict.BLOCK
        assert (await pipeline.check_call(make_call(), ctx)).verdict is Verdict.BLOCK
        assert all("private.example" not in event.model_dump_json() for event in sink.events)
        assert "private.example" not in caplog.text

    asyncio.run(run())


def test_invalid_observer_enum_latches_closed() -> None:
    class Broken(LocalProvenance):
        def assess(self, call, ctx):
            return ProvenanceAssessment.model_construct(state="clear", evidence=())

    ctx = DecisionContext(session_id="s")
    settings = ProvenanceSettings()
    pipeline = DefensePipeline(
        FakePolicy(),
        FakeIdentityStore(),
        MemoryEventSink(),
        provenance=Broken(settings, "s"),
        provenance_settings=settings,
    )
    assert asyncio.run(pipeline.check_call(make_call(), ctx)).verdict is Verdict.BLOCK
    assert asyncio.run(pipeline.check_call(make_call(), ctx)).verdict is Verdict.BLOCK


@hypothesis_settings(deadline=None, max_examples=60)
@given(verdict=st.sampled_from(Verdict), impact=st.one_of(st.none(), st.sampled_from(ImpactClass)))
def test_provenance_never_lowers_the_policy_verdict(verdict, impact) -> None:
    ctx = DecisionContext(session_id="s")
    settings = ProvenanceSettings()
    ledger = LocalProvenance(settings, "s")
    ledger.observe_result(make_call(), ToolResult(call_id="x", structured="https://a.example"), ctx)
    policy = FakePolicy(call_result=make_decision(verdict, impact=impact))
    baseline = DefensePipeline(policy, FakeIdentityStore(), MemoryEventSink())
    protected = DefensePipeline(
        policy,
        FakeIdentityStore(),
        MemoryEventSink(),
        provenance=ledger,
        provenance_settings=settings,
    )
    request = make_call(arguments={"to": "https://a.example"})
    before = asyncio.run(baseline.check_call(request, ctx))
    after = asyncio.run(protected.check_call(request, ctx))
    assert after.verdict.rank >= before.verdict.rank
