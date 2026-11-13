"""Phase 2 pipeline contract (P2-02): mode none, descriptor pruning, transport blocks."""

from __future__ import annotations

import asyncio

import pytest
from fakes import (
    FailingSink,
    FakeApprover,
    FakeIdentityStore,
    FakePolicy,
    make_call,
    make_decision,
    make_descriptor,
    make_result,
)

from mcp_security_proxy.core import (
    ApprovalOutcome,
    DecisionContext,
    DecisionLayer,
    DefenseMode,
    EventType,
    Verdict,
)
from mcp_security_proxy.pipeline import DefensePipeline, TransportBlock
from mcp_security_proxy.telemetry import MemoryEventSink

NONE = DecisionContext(session_id="s", mode=DefenseMode.NONE)
DET = DecisionContext(session_id="s")


def test_context_defaults_to_deterministic() -> None:
    assert DecisionContext(session_id="s").mode is DefenseMode.DETERMINISTIC


# --------------------------------------------------------------------------- mode none


def test_mode_none_allows_everything_without_consulting_dependencies() -> None:
    policy = FakePolicy(
        tool_result=make_decision(Verdict.BLOCK), call_result=make_decision(Verdict.BLOCK)
    )
    store = FakeIdentityStore()
    approver = FakeApprover(ApprovalOutcome.DENIED)
    sink = MemoryEventSink()
    pipeline = DefensePipeline(policy, store, sink, approver=approver)
    call = make_call()

    listed = asyncio.run(pipeline.check_tools([make_descriptor()], NONE, complete_for="fs"))
    call_decision = asyncio.run(pipeline.check_call(call, NONE))
    result_decision = asyncio.run(pipeline.check_result(call, make_result(call, "hi"), NONE))

    for decision in (listed[0][1], call_decision, result_decision):
        assert decision.verdict is Verdict.ALLOW
        assert decision.layer is DecisionLayer.PIPELINE
        assert [r.code for r in decision.reasons] == ["pipeline.defense_disabled"]
    assert policy.tool_requests == []
    assert policy.call_requests == []
    assert store.checked == []
    assert approver.requests == []
    assert [e.event_type for e in sink.events] == [
        EventType.TOOLS_CHECKED,
        EventType.CALL_CHECKED,
        EventType.RESULT_CHECKED,
    ]
    assert all(e.reason_codes == ("pipeline.defense_disabled",) for e in sink.events)
    assert sink.events[2].content is not None  # the digest is still recorded


def test_mode_none_works_without_policy_or_store() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(None, None, sink)
    call = make_call()
    assert asyncio.run(pipeline.check_call(call, NONE)).verdict is Verdict.ALLOW
    assert len(sink.events) == 1


def test_mode_none_still_fails_closed_when_the_event_cannot_be_recorded() -> None:
    pipeline = DefensePipeline(None, None, FailingSink())
    decision = asyncio.run(pipeline.check_call(make_call(), NONE))
    assert decision.verdict is Verdict.BLOCK
    assert [r.code for r in decision.reasons] == ["pipeline.internal_error"]


@pytest.mark.parametrize("missing", ["policy", "store"])
def test_missing_dependency_blocks_outside_mode_none(missing: str) -> None:
    sink = MemoryEventSink()
    policy = None if missing == "policy" else FakePolicy()
    store = None if missing == "store" else FakeIdentityStore()
    pipeline = DefensePipeline(policy, store, sink)
    ((_, tool_decision),) = asyncio.run(pipeline.check_tools([make_descriptor()], DET))
    call_decision = asyncio.run(pipeline.check_call(make_call(), DET))
    assert tool_decision.verdict is Verdict.BLOCK
    assert [r.code for r in tool_decision.reasons] == ["pipeline.internal_error"]
    if missing == "policy":
        assert call_decision.verdict is Verdict.BLOCK
        assert [r.code for r in call_decision.reasons] == ["pipeline.internal_error"]


# --------------------------------------------------------------------------- pruning


def test_complete_listing_prunes_tools_the_server_stopped_listing() -> None:
    policy = FakePolicy()
    pipeline = DefensePipeline(policy, FakeIdentityStore(), MemoryEventSink())
    asyncio.run(
        pipeline.check_tools(
            [make_descriptor("a"), make_descriptor("b"), make_descriptor("c", server_id="other")],
            DET,
        )
    )
    asyncio.run(pipeline.check_tools([make_descriptor("a")], DET, complete_for="fs"))

    asyncio.run(pipeline.check_call(make_call("b"), DET))
    asyncio.run(pipeline.check_call(make_call("a"), DET))
    asyncio.run(pipeline.check_call(make_call("c", server_id="other"), DET))
    descriptors = {call.tool_name: descriptor for call, descriptor, _, _ in policy.call_requests}
    assert descriptors["b"] is None  # pruned: evaluated as unknown
    assert descriptors["a"] is not None
    assert descriptors["c"] is not None  # other servers are untouched


def test_listing_without_complete_for_keeps_cache() -> None:
    policy = FakePolicy()
    pipeline = DefensePipeline(policy, FakeIdentityStore(), MemoryEventSink())
    asyncio.run(pipeline.check_tools([make_descriptor("a"), make_descriptor("b")], DET))
    asyncio.run(pipeline.check_tools([make_descriptor("a")], DET))
    asyncio.run(pipeline.check_call(make_call("b"), DET))
    assert policy.call_requests[0][1] is not None


def test_empty_complete_listing_prunes_everything_for_the_server() -> None:
    policy = FakePolicy()
    pipeline = DefensePipeline(policy, FakeIdentityStore(), MemoryEventSink())
    asyncio.run(pipeline.check_tools([make_descriptor("a")], DET))
    asyncio.run(pipeline.check_tools([], DET, complete_for="fs"))
    asyncio.run(pipeline.check_call(make_call("a"), DET))
    assert policy.call_requests[0][1] is None


# --------------------------------------------------------------------------- transport blocks


@pytest.mark.parametrize("mode", [DefenseMode.NONE, DefenseMode.DETERMINISTIC])
@pytest.mark.parametrize("block", list(TransportBlock))
def test_transport_block_records_one_block_event(block: TransportBlock, mode: DefenseMode) -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(None, None, sink)
    ctx = DecisionContext(session_id="s", mode=mode)
    decision = asyncio.run(
        pipeline.record_transport_block(block, EventType.CALL_CHECKED, "fs", None, ctx)
    )
    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.PIPELINE
    assert [r.code for r in decision.reasons] == [block.value]
    (event,) = sink.events
    assert event.verdict is Verdict.BLOCK
    assert event.reason_codes == (block.value,)
    assert event.tool_name is None
    assert event.event_type is EventType.CALL_CHECKED


def test_transport_block_is_a_block_even_if_the_event_fails() -> None:
    pipeline = DefensePipeline(None, None, FailingSink())
    decision = asyncio.run(
        pipeline.record_transport_block(
            TransportBlock.UPSTREAM_FAILURE, EventType.RESULT_CHECKED, "fs", "read_file", DET
        )
    )
    assert decision.verdict is Verdict.BLOCK
