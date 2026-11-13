"""Phase 2 pipeline contract (P2-02): mode none, descriptor pruning, transport blocks."""

from __future__ import annotations

import asyncio
import math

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
from pydantic import JsonValue

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ContentDigest,
    DecisionContext,
    DecisionLayer,
    DefenseMode,
    EventType,
    ResultNote,
    ToolCall,
    ToolResult,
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


# --------------------------------------------------------------------------- result notes (F1)


def _structured_result(call: ToolCall, structured: JsonValue, *texts: str) -> ToolResult:
    return make_result(call, *texts).model_copy(update={"structured": structured})


@pytest.mark.parametrize("mode_ctx", [NONE, DET], ids=["none", "deterministic"])
def test_check_result_records_the_structured_digest(mode_ctx: DecisionContext) -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    structured = {"b": 2, "a": "SENTINEL-F1-STRUCT"}
    decision = asyncio.run(
        pipeline.check_result(call, _structured_result(call, structured, "summary"), mode_ctx)
    )
    assert decision.verdict is Verdict.ALLOW
    event = sink.events[0]
    assert event.structured_content == ContentDigest.of_structured(structured)
    assert event.content == ContentDigest.of_text("summary")
    assert "SENTINEL-F1-STRUCT" not in event.model_dump_json()


def test_check_result_without_structured_output_has_no_structured_digest() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    asyncio.run(pipeline.check_result(call, make_result(call, "hi"), DET))
    assert sink.events[0].structured_content is None


def test_check_result_records_notes_as_reason_codes_in_enum_order() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    notes = [
        ResultNote.MARKING_COLLISION_WITHHELD,
        ResultNote.STRUCTURED_APPENDED,
        ResultNote.STRUCTURED_TRUNCATED,
        ResultNote.STRUCTURED_APPENDED,
    ]
    decision = asyncio.run(
        pipeline.check_result(call, _structured_result(call, {"a": 1}, "s"), DET, notes=notes)
    )
    expected = (
        "result.inspection_not_implemented",
        "result.structured_appended",
        "result.structured_truncated",
        "result.marking_collision_withheld",
    )
    assert decision.verdict is Verdict.ALLOW
    assert tuple(r.code for r in decision.reasons) == expected
    assert sink.events[0].reason_codes == expected


def test_check_result_rejects_free_text_notes() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    decision = asyncio.run(
        pipeline.check_result(
            call,
            make_result(call, "hi"),
            DET,
            notes=["result.structured_appended"],  # type: ignore[list-item]
        )
    )
    assert decision.verdict is Verdict.BLOCK
    assert sink.events[0].reason_codes == ("pipeline.internal_error",)


@pytest.mark.parametrize("bad", [math.nan, math.inf])
def test_nan_in_structured_output_never_blocks(bad: float) -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    result = _structured_result(call, {"x": bad}, "s")
    decision = asyncio.run(pipeline.check_result(call, result, DET))
    assert decision.verdict is Verdict.ALLOW
    assert sink.events[0].structured_content is not None


def test_unserializable_structured_output_is_noted_not_blocked() -> None:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(FakePolicy(), FakeIdentityStore(), sink)
    call = make_call()
    deep: JsonValue = 0
    for _ in range(100_000):
        deep = [deep]
    result = make_result(call, "s").model_construct(
        call_id=call.call_id, items=(), structured=deep, is_error=False
    )
    decision = asyncio.run(pipeline.check_result(call, result, DET))
    assert decision.verdict is Verdict.ALLOW
    assert sink.events[0].structured_content is None
    assert "result.structured_digest_unavailable" in sink.events[0].reason_codes
