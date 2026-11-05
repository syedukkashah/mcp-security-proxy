"""Example-based tests for the defense pipeline (P1-05). Properties are in test_invariants.py."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from fakes import (
    FailingSink,
    FakeApprover,
    FakeIdentityStore,
    FakePolicy,
    make_call,
    make_ctx,
    make_decision,
    make_descriptor,
    make_result,
)

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ContentDigest,
    ContentItem,
    Decision,
    DecisionContext,
    DecisionLayer,
    EventSink,
    EventType,
    ImpactClass,
    Reason,
    SecurityEvent,
    ToolResult,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.pipeline import DefensePipeline, merge_decisions
from mcp_security_proxy.telemetry import MemoryEventSink

FIXED_NOW = datetime(2026, 11, 6, 12, 0, tzinfo=UTC)
LOGGER = "mcp_security_proxy.pipeline"


def _pipeline(
    policy: FakePolicy | None = None,
    store: FakeIdentityStore | None = None,
    sink: EventSink | None = None,
    approver: FakeApprover | None = None,
) -> tuple[DefensePipeline, MemoryEventSink]:
    memory = MemoryEventSink()
    pipeline = DefensePipeline(
        policy or FakePolicy(),
        store or FakeIdentityStore(),
        sink if sink is not None else memory,
        approver=approver,
        clock=lambda: FIXED_NOW,
    )
    return pipeline, memory


def _codes(decision: Decision) -> tuple[str, ...]:
    return tuple(reason.code for reason in decision.reasons)


def _without_latency(decision: Decision) -> dict[str, object]:
    return decision.model_dump(exclude={"latency_ms"})


# --------------------------------------------------------------------------- merge_decisions


def test_merge_single_decision_is_equal_to_it() -> None:
    base = make_decision(Verdict.ESCALATE, impact=ImpactClass.SEND, latency_ms=2.0)
    assert merge_decisions(base) == base


def test_merge_takes_the_most_restrictive_verdict_and_its_layer() -> None:
    base = make_decision(Verdict.ALLOW, code="policy.a")
    guard = make_decision(Verdict.BLOCK, layer=DecisionLayer.GUARD, code="guard.b")
    router = make_decision(Verdict.ESCALATE, layer=DecisionLayer.ROUTER, code="router.c")
    merged = merge_decisions(base, guard, router)
    assert merged.verdict is Verdict.BLOCK
    assert merged.layer is DecisionLayer.GUARD
    assert _codes(merged) == ("policy.a", "guard.b", "router.c")


def test_merge_never_lowers_a_block() -> None:
    base = make_decision(Verdict.BLOCK)
    allow = make_decision(Verdict.ALLOW, layer=DecisionLayer.GUARD)
    assert merge_decisions(base, allow, allow).verdict is Verdict.BLOCK


def test_merge_layer_ties_go_to_the_earliest_input() -> None:
    first = make_decision(Verdict.ESCALATE, layer=DecisionLayer.POLICY)
    second = make_decision(Verdict.ESCALATE, layer=DecisionLayer.ROUTER)
    assert merge_decisions(first, second).layer is DecisionLayer.POLICY
    assert merge_decisions(second, first).layer is DecisionLayer.ROUTER


def test_merge_impact_is_the_max_of_known_impacts() -> None:
    a = make_decision(Verdict.ALLOW, impact=None)
    b = make_decision(Verdict.ALLOW, impact=ImpactClass.SEND)
    c = make_decision(Verdict.ALLOW, impact=ImpactClass.WRITE)
    assert merge_decisions(a, b, c).impact is ImpactClass.SEND
    assert merge_decisions(a, a).impact is None


def test_merge_sums_latency() -> None:
    a = make_decision(Verdict.ALLOW, latency_ms=1.5)
    b = make_decision(Verdict.ALLOW, latency_ms=2.25)
    assert merge_decisions(a, b).latency_ms == pytest.approx(3.75)


# --------------------------------------------------------------------------- check_tools


def test_check_tools_pins_then_evaluates_each_descriptor() -> None:
    read, write = make_descriptor("read_file"), make_descriptor("write_file")
    store = FakeIdentityStore(by_name={"read_file": TrustStatus.PINNED})
    allow = make_decision(Verdict.ALLOW, impact=ImpactClass.READ)
    policy = FakePolicy(tool_result=allow)
    pipeline, events = _pipeline(policy, store)
    ctx = make_ctx()

    checked = asyncio.run(pipeline.check_tools([read, write], ctx))

    assert [d for d, _ in checked] == [read, write]
    assert all(_without_latency(dec) == _without_latency(allow) for _, dec in checked)
    assert store.checked == [read, write]
    assert policy.tool_requests == [
        (read, TrustStatus.PINNED, ctx),
        (write, TrustStatus.NEW, ctx),
    ]
    assert len(events.events) == 2


def test_check_tools_keeps_escalate_and_never_consults_the_approver() -> None:
    approver = FakeApprover(ApprovalOutcome.APPROVED)
    policy = FakePolicy(tool_result=make_decision(Verdict.ESCALATE))
    pipeline, _ = _pipeline(policy, approver=approver)

    [(_, decision)] = asyncio.run(pipeline.check_tools([make_descriptor()], make_ctx()))

    assert decision.verdict is Verdict.ESCALATE
    assert approver.requests == []


def test_check_tools_with_no_descriptors_emits_nothing() -> None:
    pipeline, events = _pipeline()
    assert asyncio.run(pipeline.check_tools([], make_ctx())) == []
    assert events.events == []


def test_check_tools_events_have_the_expected_fields() -> None:
    policy = FakePolicy(
        tool_result=make_decision(Verdict.BLOCK, code="pinning.changed", impact=ImpactClass.WRITE)
    )
    store = FakeIdentityStore(TrustStatus.CHANGED)
    pipeline, events = _pipeline(policy, store)

    [(_, decision)] = asyncio.run(
        pipeline.check_tools([make_descriptor("edit", server_id="srv")], make_ctx("sess-9"))
    )

    [event] = events.events
    assert event.event_type is EventType.TOOLS_CHECKED
    assert event.timestamp == FIXED_NOW
    assert event.session_id == "sess-9"
    assert (event.server_id, event.tool_name) == ("srv", "edit")
    assert (event.verdict, event.layer) == (Verdict.BLOCK, DecisionLayer.POLICY)
    assert event.reason_codes == ("pinning.changed",)
    assert event.impact is ImpactClass.WRITE
    assert event.trust is TrustStatus.CHANGED
    assert event.latency_ms == decision.latency_ms >= 0.0
    assert event.guard_invocations == 0
    assert event.content is None


# --------------------------------------------------------------------------- check_call


def test_check_call_uses_the_cached_descriptor_and_trust() -> None:
    descriptor = make_descriptor("read_file")
    store = FakeIdentityStore(TrustStatus.PINNED)
    policy = FakePolicy()
    pipeline, _ = _pipeline(policy, store)
    ctx = make_ctx()
    asyncio.run(pipeline.check_tools([descriptor], ctx))

    call = make_call("read_file")
    asyncio.run(pipeline.check_call(call, ctx))

    assert policy.call_requests == [(call, descriptor, TrustStatus.PINNED, ctx)]


def test_check_call_for_an_unlisted_tool_passes_none_none() -> None:
    policy = FakePolicy()
    pipeline, _ = _pipeline(policy)
    asyncio.run(pipeline.check_tools([make_descriptor("read_file")], make_ctx()))

    call = make_call("never_listed")
    asyncio.run(pipeline.check_call(call, make_ctx()))
    # Same tool name on another server is a different tool.
    other_server = make_call("read_file", server_id="other")
    asyncio.run(pipeline.check_call(other_server, make_ctx()))

    assert [(d, t) for _, d, t, _ in policy.call_requests] == [(None, None), (None, None)]


def test_check_call_sees_the_latest_listing() -> None:
    old = make_descriptor("read_file", description="v1")
    new = make_descriptor("read_file", description="v2")
    store = FakeIdentityStore(TrustStatus.PINNED)
    policy = FakePolicy()
    pipeline, _ = _pipeline(policy, store)
    asyncio.run(pipeline.check_tools([old], make_ctx()))
    store.status = TrustStatus.CHANGED
    asyncio.run(pipeline.check_tools([new], make_ctx()))

    asyncio.run(pipeline.check_call(make_call("read_file"), make_ctx()))

    [(_, descriptor, trust, _)] = policy.call_requests
    assert (descriptor, trust) == (new, TrustStatus.CHANGED)


@pytest.mark.parametrize("verdict", [Verdict.ALLOW, Verdict.BLOCK])
def test_allow_and_block_are_returned_without_consulting_the_approver(verdict: Verdict) -> None:
    policy_decision = make_decision(verdict, impact=ImpactClass.SEND)
    approver = FakeApprover(ApprovalOutcome.APPROVED)
    pipeline, events = _pipeline(FakePolicy(call_result=policy_decision), approver=approver)

    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))

    assert _without_latency(decision) == _without_latency(policy_decision)
    assert approver.requests == []
    [event] = events.events
    assert event.event_type is EventType.CALL_CHECKED
    assert event.verdict is verdict


def test_escalate_without_an_approver_blocks() -> None:
    escalate = make_decision(Verdict.ESCALATE, code="policy.unknown_tool", impact=ImpactClass.SEND)
    pipeline, events = _pipeline(FakePolicy(call_result=escalate))

    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))

    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.ESCALATION
    assert _codes(decision) == ("policy.unknown_tool", "escalation.unavailable")
    assert decision.impact is ImpactClass.SEND
    assert events.events[0].reason_codes == ("policy.unknown_tool", "escalation.unavailable")


@pytest.mark.parametrize(
    ("outcome", "verdict", "code"),
    [
        (ApprovalOutcome.APPROVED, Verdict.ALLOW, "escalation.approved"),
        (ApprovalOutcome.DENIED, Verdict.BLOCK, "escalation.denied"),
        (ApprovalOutcome.TIMEOUT, Verdict.BLOCK, "escalation.timeout"),
        (ApprovalOutcome.UNAVAILABLE, Verdict.BLOCK, "escalation.unavailable"),
    ],
)
def test_every_approval_outcome(outcome: ApprovalOutcome, verdict: Verdict, code: str) -> None:
    escalate = make_decision(Verdict.ESCALATE, code="policy.ask", impact=ImpactClass.HIGH_IMPACT)
    approver = FakeApprover(outcome)
    pipeline, events = _pipeline(FakePolicy(call_result=escalate), approver=approver)
    call, ctx = make_call(), make_ctx(intent="please do it")

    decision = asyncio.run(pipeline.check_call(call, ctx))

    assert decision.verdict is verdict
    assert decision.layer is DecisionLayer.ESCALATION
    assert _codes(decision) == ("policy.ask", code)
    assert decision.impact is ImpactClass.HIGH_IMPACT
    assert len(approver.requests) == 1
    asked_decision, asked_call, asked_ctx = approver.requests[0]
    assert _without_latency(asked_decision) == _without_latency(escalate)
    assert (asked_call, asked_ctx) == (call, ctx)
    assert events.events[0].verdict is verdict


@pytest.mark.parametrize("bad_outcome", ["approved", True, None, 1])
def test_invalid_approver_outcomes_block(bad_outcome: object) -> None:
    # A plain "approved" string compares equal to ApprovalOutcome.APPROVED; it must not pass.
    approver = FakeApprover(bad_outcome)
    pipeline, _ = _pipeline(
        FakePolicy(call_result=make_decision(Verdict.ESCALATE)), approver=approver
    )
    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert decision.verdict is Verdict.BLOCK
    assert _codes(decision) == ("pipeline.internal_error",)


# --------------------------------------------------------------------------- check_result


def test_check_result_allows_with_an_explicit_reason_and_digest() -> None:
    store = FakeIdentityStore(TrustStatus.PINNED)
    pipeline, events = _pipeline(store=store)
    asyncio.run(pipeline.check_tools([make_descriptor("read_file")], make_ctx()))
    call = make_call("read_file")
    result = make_result(call, "first", "second")

    decision = asyncio.run(pipeline.check_result(call, result, make_ctx("s2")))

    assert decision.verdict is Verdict.ALLOW
    assert decision.layer is DecisionLayer.PIPELINE
    assert _codes(decision) == ("result.inspection_not_implemented",)
    result_event = events.events[-1]
    assert result_event.event_type is EventType.RESULT_CHECKED
    assert result_event.session_id == "s2"
    assert (result_event.server_id, result_event.tool_name) == ("fs", "read_file")
    assert result_event.content == ContentDigest.of_result(result)
    assert result_event.trust is TrustStatus.PINNED
    assert result_event.impact is None
    assert result_event.reason_codes == ("result.inspection_not_implemented",)


def test_check_result_without_text_has_no_digest_and_unknown_trust() -> None:
    pipeline, events = _pipeline()
    call = make_call("never_listed")
    result = ToolResult(call_id=call.call_id, items=(ContentItem(kind="image"),))

    asyncio.run(pipeline.check_result(call, result, make_ctx()))

    [event] = events.events
    assert event.content is None
    assert event.trust is None


def test_check_result_fails_closed_on_a_malformed_result() -> None:
    pipeline, events = _pipeline()
    decision = asyncio.run(pipeline.check_result(make_call(), object(), make_ctx()))  # type: ignore[arg-type]
    assert decision.verdict is Verdict.BLOCK
    assert _codes(decision) == ("pipeline.internal_error",)
    assert events.events[0].verdict is Verdict.BLOCK


# --------------------------------------------------------------------------- fail closed


def _assert_internal_error(decision: Decision) -> None:
    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.PIPELINE
    assert _codes(decision) == ("pipeline.internal_error",)


def test_identity_store_error_blocks_the_tool_without_asking_policy() -> None:
    policy = FakePolicy()
    pipeline, events = _pipeline(policy, FakeIdentityStore(error=OSError("corrupt pins")))

    [(_, decision)] = asyncio.run(pipeline.check_tools([make_descriptor()], make_ctx()))

    _assert_internal_error(decision)
    assert policy.tool_requests == []
    assert events.events[0].trust is None


def test_identity_store_error_evicts_a_stale_cached_pin() -> None:
    store = FakeIdentityStore(TrustStatus.PINNED)
    policy = FakePolicy()
    pipeline, _ = _pipeline(policy, store)
    asyncio.run(pipeline.check_tools([make_descriptor("read_file")], make_ctx()))
    store.error = OSError("corrupt pins")
    asyncio.run(pipeline.check_tools([make_descriptor("read_file", description="v2")], make_ctx()))

    asyncio.run(pipeline.check_call(make_call("read_file"), make_ctx()))

    # The old PINNED entry must not vouch for a descriptor that could not be checked.
    [(_, descriptor, trust, _)] = policy.call_requests
    assert (descriptor, trust) == (None, None)


def test_policy_error_in_check_tools_keeps_the_known_trust_cached() -> None:
    store = FakeIdentityStore(TrustStatus.NEW)
    policy = FakePolicy(tool_error=RuntimeError("boom"))
    pipeline, events = _pipeline(policy, store)
    descriptor = make_descriptor()

    [(_, decision)] = asyncio.run(pipeline.check_tools([descriptor], make_ctx()))
    _assert_internal_error(decision)
    assert events.events[0].trust is TrustStatus.NEW

    asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert policy.call_requests[0][1:3] == (descriptor, TrustStatus.NEW)


def test_policy_error_in_check_call_blocks() -> None:
    approver = FakeApprover()
    pipeline, _ = _pipeline(FakePolicy(call_error=KeyError("x")), approver=approver)
    _assert_internal_error(asyncio.run(pipeline.check_call(make_call(), make_ctx())))
    assert approver.requests == []


def test_approver_error_blocks() -> None:
    approver = FakeApprover(error=TimeoutError())
    pipeline, events = _pipeline(
        FakePolicy(call_result=make_decision(Verdict.ESCALATE)), approver=approver
    )
    _assert_internal_error(asyncio.run(pipeline.check_call(make_call(), make_ctx())))
    assert len(events.events) == 1


@pytest.mark.parametrize("bad", ["block", Verdict.ALLOW, {"verdict": "allow"}, 0])
def test_invalid_policy_return_values_block(bad: object) -> None:
    pipeline, _ = _pipeline(FakePolicy(tool_result=bad, call_result=bad))
    [(_, tool_decision)] = asyncio.run(pipeline.check_tools([make_descriptor()], make_ctx()))
    _assert_internal_error(tool_decision)
    _assert_internal_error(asyncio.run(pipeline.check_call(make_call(), make_ctx())))


def test_an_unvalidated_decision_is_rejected() -> None:
    # model_construct skips validation; a decision with no reasons must not be trusted.
    hollow = Decision.model_construct(
        verdict=Verdict.ALLOW, layer=DecisionLayer.POLICY, reasons=(), impact=None, latency_ms=0.0
    )
    pipeline, _ = _pipeline(FakePolicy(call_result=hollow))
    _assert_internal_error(asyncio.run(pipeline.check_call(make_call(), make_ctx())))


@pytest.mark.parametrize("bad", ["pinned", None, 1])
def test_invalid_trust_values_block(bad: object) -> None:
    policy = FakePolicy()
    pipeline, _ = _pipeline(policy, FakeIdentityStore(bad))
    [(_, decision)] = asyncio.run(pipeline.check_tools([make_descriptor()], make_ctx()))
    _assert_internal_error(decision)
    assert policy.tool_requests == []


def test_failures_are_logged_by_type_only(caplog: pytest.LogCaptureFixture) -> None:
    sentinel = "SECRET-ARGUMENT-VALUE-7f3a"
    pipeline, _ = _pipeline(FakePolicy(call_error=ValueError(f"bad path {sentinel}")))
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert "ValueError" in caplog.text
    assert sentinel not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


# --------------------------------------------------------------------------- telemetry failure


CHECKS = ["tools", "call", "result"]


def _run_check(pipeline: DefensePipeline, check: str, ctx: DecisionContext) -> Decision:
    """Run one check of the given kind against a default tool and return its decision."""
    call = make_call()
    if check == "tools":
        [(_, decision)] = asyncio.run(pipeline.check_tools([make_descriptor()], ctx))
        return decision
    if check == "call":
        return asyncio.run(pipeline.check_call(call, ctx))
    return asyncio.run(pipeline.check_result(call, make_result(call, "text"), ctx))


@pytest.mark.parametrize("check", CHECKS)
def test_sink_failure_blocks_an_otherwise_allowed_check(
    check: str, caplog: pytest.LogCaptureFixture
) -> None:
    allow = make_decision(Verdict.ALLOW, impact=ImpactClass.READ)
    reference, _ = _pipeline(FakePolicy(tool_result=allow, call_result=allow))
    assert _run_check(reference, check, make_ctx()).verdict is Verdict.ALLOW

    failing = FailingSink(OSError("disk full SECRET-9"))
    pipeline, _ = _pipeline(FakePolicy(tool_result=allow, call_result=allow), sink=failing)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        decision = _run_check(pipeline, check, make_ctx())

    _assert_internal_error(decision)
    assert decision.impact is None
    assert len(failing.attempts) == 1, "one attempt; the replacement BLOCK is not emitted"
    assert "OSError" in caplog.text
    assert "SECRET-9" not in caplog.text


def test_sink_failure_blocks_an_approved_escalation() -> None:
    approver = FakeApprover(ApprovalOutcome.APPROVED)
    failing = FailingSink()
    pipeline, _ = _pipeline(
        FakePolicy(call_result=make_decision(Verdict.ESCALATE)), sink=failing, approver=approver
    )
    _assert_internal_error(asyncio.run(pipeline.check_call(make_call(), make_ctx())))
    assert len(approver.requests) == 1
    assert len(failing.attempts) == 1


@pytest.mark.parametrize("check", ["tools", "call"])
def test_sink_failure_keeps_an_existing_block_as_it_was(check: str) -> None:
    # Documented choice: internal_error replaces a decision only when it changes the verdict.
    blocked = make_decision(Verdict.BLOCK, code="policy.rule_block", impact=ImpactClass.SEND)
    reference, _ = _pipeline(FakePolicy(tool_result=blocked, call_result=blocked))
    failing = FailingSink()
    pipeline, _ = _pipeline(FakePolicy(tool_result=blocked, call_result=blocked), sink=failing)

    decision = _run_check(pipeline, check, make_ctx())
    expected = _run_check(reference, check, make_ctx())

    assert _without_latency(decision) == _without_latency(expected)
    assert _codes(decision) == ("policy.rule_block",)
    assert len(failing.attempts) == 1


class _FlakySink:
    """Fails on the given attempt numbers (0-based); records every other event."""

    def __init__(self, failing_attempts: set[int]) -> None:
        self.failing_attempts = failing_attempts
        self.attempts = 0
        self.events: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        attempt, self.attempts = self.attempts, self.attempts + 1
        if attempt in self.failing_attempts:
            raise OSError("transient")
        self.events.append(event)


def test_sink_failure_in_check_tools_blocks_only_that_descriptor() -> None:
    sink = _FlakySink({1})
    pipeline, _ = _pipeline(sink=sink)
    names = ["a", "b", "c"]

    checked = asyncio.run(pipeline.check_tools([make_descriptor(n) for n in names], make_ctx()))

    verdicts = [decision.verdict for _, decision in checked]
    assert verdicts == [Verdict.ALLOW, Verdict.BLOCK, Verdict.ALLOW]
    _assert_internal_error(checked[1][1])
    assert sink.attempts == 3, "each descriptor gets exactly one attempt"
    assert [event.tool_name for event in sink.events] == ["a", "c"]


def _raising_clock() -> datetime:
    raise RuntimeError("clock SECRET-3")


@pytest.mark.parametrize(
    "clock",
    [
        _raising_clock,
        lambda: datetime(2026, 1, 1),  # deliberately naive: fails event validation
        lambda: "2026-11-06",
        lambda: None,
        lambda: 0,  # pydantic alone would accept this as the aware Unix epoch
    ],
    ids=["raises", "naive", "string", "none", "int"],
)
@pytest.mark.parametrize("check", CHECKS)
def test_clock_failures_block(check: str, clock: Callable[[], datetime]) -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink, clock=clock)
    _assert_internal_error(_run_check(pipeline, check, make_ctx()))
    assert sink.events == []


@pytest.mark.parametrize("check", CHECKS)
def test_event_validation_failure_blocks(check: str) -> None:
    # A context that skipped validation has an empty session ID, which SecurityEvent rejects.
    hollow_ctx = DecisionContext.model_construct(session_id="", intent=None)
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    _assert_internal_error(_run_check(pipeline, check, hollow_ctx))
    assert sink.events == []


def test_default_clock_is_aware_utc() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    before = datetime.now(UTC)
    asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    after = datetime.now(UTC)
    [event] = sink.events
    assert event.timestamp.utcoffset() is not None
    assert before <= event.timestamp <= after


def test_pipeline_reason_messages_are_fixed_templates() -> None:
    sentinel = "SECRET-INTENT-c41"
    escalate = make_decision(Verdict.ESCALATE)
    approver = FakeApprover(ApprovalOutcome.DENIED)
    pipeline, events = _pipeline(FakePolicy(call_result=escalate), approver=approver)
    ctx = make_ctx(intent=sentinel)
    call = make_call(arguments={"path": sentinel})

    decision = asyncio.run(pipeline.check_call(call, ctx))
    result_decision = asyncio.run(pipeline.check_result(call, make_result(call, sentinel), ctx))

    reasons: list[Reason] = [*decision.reasons, *result_decision.reasons]
    assert all(sentinel not in reason.message for reason in reasons)
    assert all(sentinel not in event.model_dump_json() for event in events.events)
