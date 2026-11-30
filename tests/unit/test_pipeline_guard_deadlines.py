"""R2: the receive-time budget applies even when inference is skipped."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fakes import (
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    all_thresholds,
    make_call,
    make_descriptor,
    make_result,
)

from mcp_security_proxy import pipeline as pipeline_module
from mcp_security_proxy.core import (
    ContentCategory,
    ContentDigest,
    ContentItem,
    DecisionContext,
    DefenseMode,
    EventType,
    GuardSettings,
    SourceExemption,
    ToolResult,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink


async def setup(mode=DefenseMode.ALWAYS, exempt=False, *, delivery_margin_s=0):
    guard, sink = StubGuard(), MemoryEventSink()
    settings = GuardSettings(
        request_deadline_s=0.05,
        delivery_margin_s=delivery_margin_s,
        source_exemptions=(SourceExemption(server_id="fs"),) if exempt else (),
    )
    pipeline = DefensePipeline(
        FakePolicy(),
        FakeIdentityStore(TrustStatus.PINNED),
        sink,
        guard=guard,
        router=AdaptiveRouter(),
        thresholds=all_thresholds(),
        guard_settings=settings,
        inspection_store=FakeInspectionStore(),
    )
    ctx = DecisionContext(session_id="s", mode=mode)
    await pipeline.check_tools([make_descriptor()], ctx)
    return pipeline, ctx, guard, sink


@pytest.mark.parametrize(
    ("kind", "mode"),
    [
        (kind, mode)
        for kind in ("cache", "no_text", "uncached")
        for mode in (DefenseMode.ALWAYS, DefenseMode.ADAPTIVE)
    ]
    + [("exempt", DefenseMode.ADAPTIVE)],
)
def test_expired_results_never_release_even_when_inference_is_skipped(kind, mode):
    async def run():
        pipeline, ctx, guard, sink = await setup(mode, exempt=kind == "exempt")

        def result_for(call):
            return (
                ToolResult(call_id=call.call_id, items=(ContentItem(kind="image"),))
                if kind == "no_text"
                else make_result(call, "benign")
            )

        first = make_call()
        assert (await pipeline.check_call(first, ctx)).verdict is Verdict.ALLOW
        result = result_for(first)
        assert (
            await pipeline.check_result(first, result, ctx, inspected=result)
        ).verdict is Verdict.ALLOW
        invocations = len(guard.calls)
        call = make_call()
        assert (await pipeline.check_call(call, ctx)).verdict is Verdict.ALLOW
        await asyncio.sleep(0.08)
        result = result_for(call) if kind != "uncached" else make_result(call, "different")
        decision = await pipeline.check_result(call, result, ctx, inspected=result)
        assert decision.verdict is Verdict.BLOCK
        assert "guard.deadline" in [r.code for r in decision.reasons]
        assert len(guard.calls) == invocations
        result_events = [e for e in sink.events if e.event_type is EventType.RESULT_CHECKED]
        assert len(result_events) == 2
        assert result_events[-1].guard_invocations == 0

    asyncio.run(run())


def test_check_call_uses_receive_time_before_readiness():
    async def run():
        pipeline, ctx, _, sink = await setup()
        decision = await pipeline.check_call(make_call(), ctx, received_at=time.monotonic() - 0.08)
        assert decision.verdict is Verdict.BLOCK
        assert "guard.deadline" in [r.code for r in decision.reasons]
        assert len([e for e in sink.events if e.event_type is EventType.CALL_CHECKED]) == 1

    asyncio.run(run())


def test_result_without_call_timing_cannot_restart_a_configured_budget():
    async def run():
        pipeline, ctx, guard, _ = await setup()
        call = make_call()
        result = make_result(call, "benign")
        assert (
            await pipeline.check_result(call, result, ctx, inspected=result)
        ).verdict is Verdict.BLOCK
        assert not [
            category for _, category in guard.calls if category is ContentCategory.TOOL_RESULT
        ]

    asyncio.run(run())


def test_hashing_the_actual_reply_is_inside_the_final_release_budget():
    async def run():
        pipeline, ctx, _, sink = await setup()
        call = make_call()
        await pipeline.check_call(call, ctx)
        result = make_result(call, "benign")
        selected = []

        def digest(decision):
            selected.append(decision.verdict)
            if decision.verdict is Verdict.ALLOW:
                time.sleep(0.08)
            return ContentDigest.of_text(
                "marked actual reply"
                if decision.verdict is Verdict.ALLOW
                else "fixed blocked reply"
            )

        decision = await pipeline.check_result(
            call, result, ctx, inspected=result, delivery_digest=digest
        )
        assert decision.verdict is Verdict.BLOCK
        assert selected == [Verdict.ALLOW, Verdict.BLOCK]
        assert sink.events[-1].delivered_content == ContentDigest.of_text("fixed blocked reply")
        assert len([e for e in sink.events if e.event_type is EventType.RESULT_CHECKED]) == 1

    asyncio.run(run())


@pytest.mark.parametrize(("delivery_margin_s", "expected_budget_s"), [(0, 0.02), (0.005, 0.015)])
@pytest.mark.parametrize("timeout_elapsed_s", [0.02, 0.18])
def test_guard_readiness_uses_only_time_remaining_after_receive(
    monkeypatch, delivery_margin_s, expected_budget_s, timeout_elapsed_s
):
    async def run():
        pipeline, ctx, guard, sink = await setup(delivery_margin_s=delivery_margin_s)
        guard.ready_delay_s = 0.2
        now = 100.0
        # Replace only the pipeline's clock reference, never asyncio's shared time module.
        monkeypatch.setattr(
            pipeline_module,
            "time",
            SimpleNamespace(monotonic=lambda: now, perf_counter=lambda: now),
        )
        timeouts = []

        async def timeout_readiness(awaitable, timeout):
            nonlocal now
            timeouts.append(timeout)
            try:
                # Exercise real wait_for cancellation without a wall-clock scheduling race.
                await asyncio.wait_for(awaitable, timeout=0)
            finally:
                # Timeout delivery can lag behind its budget under scheduler pressure.
                now += timeout_elapsed_s

        monkeypatch.setattr(pipeline_module, "asyncio", SimpleNamespace(wait_for=timeout_readiness))
        calls_before_result = list(guard.calls)
        call = make_call()
        assert (await pipeline.check_call(call, ctx, received_at=99.97)).verdict is Verdict.ALLOW
        result = make_result(call, "benign")
        selected = []
        blocked_digest = ContentDigest.of_text("fixed blocked reply")

        def digest(decision):
            selected.append(decision.verdict)
            return (
                blocked_digest
                if decision.verdict is Verdict.BLOCK
                else ContentDigest.of_result(result)
            )

        decision = await pipeline.check_result(
            call, result, ctx, inspected=result, delivery_digest=digest
        )
        assert timeouts == pytest.approx([expected_budget_s])
        assert decision.verdict is Verdict.BLOCK
        assert "guard.deadline" in [r.code for r in decision.reasons]
        assert guard.calls == calls_before_result
        assert selected == [Verdict.BLOCK]
        (event,) = [e for e in sink.events if e.event_type is EventType.RESULT_CHECKED]
        assert event.verdict is Verdict.BLOCK
        assert event.guard_invocations == 0
        assert event.delivered_content == blocked_digest
        assert event.readiness_wait_ms is not None
        assert event.readiness_wait_ms >= 0
        assert event.readiness_wait_ms == pytest.approx(timeout_elapsed_s * 1000)

    asyncio.run(run())
