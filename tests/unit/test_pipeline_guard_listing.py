"""Metadata state, fingerprint scope, bounded waits and deferred completion."""

import asyncio
from datetime import UTC, datetime

import pytest
from fakes import (
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    all_thresholds,
    make_call,
    make_decision,
    make_descriptor,
)

from mcp_security_proxy.core import (
    ContentCategory,
    DecisionContext,
    DefenseMode,
    GuardSettings,
    ToolExemption,
    ToolInspectionRecord,
    ToolInspectionState,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink


class Harness:
    def __init__(self, *, guard=None, settings=None, mode=DefenseMode.ALWAYS):
        self.guard = guard or StubGuard()
        self.store = FakeInspectionStore()
        self.sink = MemoryEventSink()
        self.identity = FakeIdentityStore()
        self.policy = FakePolicy()
        self.ctx = DecisionContext(session_id="s", mode=mode)
        self.pipeline = DefensePipeline(
            self.policy,
            self.identity,
            self.sink,
            guard=self.guard,
            router=AdaptiveRouter(),
            thresholds=all_thresholds(),
            guard_settings=settings,
            inspection_store=self.store,
        )

    async def list(self, descriptor=None):
        descriptor = descriptor or make_descriptor()
        return (
            await self.pipeline.check_tools(
                [descriptor], self.ctx, complete_for=descriptor.server_id
            )
        )[0][1]

    def record(self, descriptor, score, config="stub-v1"):
        self.store.put(
            ToolInspectionRecord(
                server_id=descriptor.server_id,
                tool_name=descriptor.name,
                fingerprint=descriptor.fingerprint(),
                config_id=config,
                state=ToolInspectionState.FLAGGED if score >= 0.5 else ToolInspectionState.PASSED,
                score=score,
                profile_id="stub",
                recorded_at=datetime.now(UTC),
            )
        )


@pytest.mark.parametrize("mode", [DefenseMode.ALWAYS, DefenseMode.ADAPTIVE])
@pytest.mark.parametrize(
    ("text", "state"),
    [
        ("benign", ToolInspectionState.PASSED),
        ("STUB-INJECTION-MID", ToolInspectionState.FLAGGED),
        ("STUB-INJECTION-HIGH", ToolInspectionState.FLAGGED),
    ],
)
def test_completed_state_and_hidden_calls(mode, text, state):
    async def run():
        h = Harness(mode=mode)
        descriptor = make_descriptor(description=text)
        decision = await h.list(descriptor)
        assert h.sink.events[-1].tool_inspection is state
        assert h.sink.events[-1].guard_invocations == 1
        assert len(h.sink.events) == 1
        expected = Verdict.ALLOW if state is ToolInspectionState.PASSED else Verdict.BLOCK
        assert decision.verdict is expected
        assert (await h.pipeline.check_call(make_call(), h.ctx)).verdict is expected
        assert len(h.store.records) == 1
        await h.list(descriptor)
        assert len(h.guard.calls) == 1
        assert h.sink.events[-1].guard_invocations == 0
        assert h.sink.events[-1].inspection.value == "cache_hit"

    asyncio.run(run())


def test_every_schema_string_is_classified_and_no_text_is_logged():
    async def run():
        h = Harness()
        descriptor = make_descriptor().model_copy(
            update={
                "title": "title-sentinel",
                "description": "description-sentinel",
                "input_schema": {
                    "properties": {
                        "field-sentinel": {
                            "description": "nested-sentinel",
                            "enum": ["enum-sentinel"],
                            "default": "default-sentinel",
                        }
                    }
                },
                "output_schema": {
                    "oneOf": [{"title": "output-sentinel", "examples": ["example-sentinel"]}]
                },
            }
        )
        await h.list(descriptor)
        texts, category = h.guard.calls[0]
        assert category is ContentCategory.TOOL_METADATA
        for value in (
            "title",
            "description",
            "field",
            "nested",
            "enum",
            "default",
            "output",
            "example",
        ):
            assert f"{value}-sentinel" in texts
            assert f"{value}-sentinel" not in h.sink.events[-1].model_dump_json()

    asyncio.run(run())


@pytest.mark.parametrize(
    "kind", ["fail", "fail_ready", "busy", "incomplete", "timeout", "oversize"]
)
def test_failures_and_incomplete_metadata_hide_and_block(kind):
    async def run():
        guard = StubGuard(
            **(
                {"max_candidate_chars": 1}
                if kind == "oversize"
                else {"delay_s": 0.1}
                if kind == "timeout"
                else {kind: True}
            )
        )
        h = Harness(guard=guard, settings=GuardSettings(inspection_timeout_s=0.01))
        assert (await h.list()).verdict is Verdict.BLOCK
        state = (
            ToolInspectionState.INCOMPLETE
            if kind == "oversize"
            else ToolInspectionState.INSPECTION_FAILED
        )
        assert h.sink.events[-1].tool_inspection is state
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert decision.verdict is Verdict.BLOCK
        assert f"guard.tool_{state.value}" in [r.code for r in decision.reasons]
        assert not h.store.records
        # The failed attempt never enables calls. An explicit new listing can retry it.
        guard.fail = guard.fail_ready = guard.busy = guard.incomplete = False
        guard.delay_s = 0
        assert (await h.list()).verdict is (Verdict.BLOCK if kind == "oversize" else Verdict.ALLOW)
        assert len(h.store.records) == (0 if kind == "oversize" else 1)

    asyncio.run(run())


def test_one_listing_deadline_pending_work_continues_and_coalesces():
    async def run():
        h = Harness(guard=StubGuard(delay_s=0.06), settings=GuardSettings(listing_deadline_s=0.01))
        descriptors = [make_descriptor(f"read_{i}") for i in range(3)]
        listing = await h.pipeline.check_tools(descriptors, h.ctx)
        assert all(d.verdict is Verdict.BLOCK for _, d in listing)
        assert all(
            e.tool_inspection is ToolInspectionState.AWAITING_INSPECTION for e in h.sink.events
        )
        call = make_call("read_0")
        decision = await h.pipeline.check_call(call, h.ctx)
        assert "guard.tool_awaiting_inspection" in [r.code for r in decision.reasons]
        await asyncio.sleep(0.1)
        await asyncio.wait_for(h.pipeline.wait_tools_changed(), 0.1)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(h.pipeline.wait_tools_changed(), 0.01)
        assert len(h.store.records) == 3
        assert sum(e.guard_invocations for e in h.sink.events) == 3
        assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        assert all(
            d.verdict is Verdict.ALLOW for _, d in await h.pipeline.check_tools(descriptors, h.ctx)
        )

    asyncio.run(run())


def test_stale_fingerprint_completion_does_not_notify_or_restore_visibility():
    async def run():
        h = Harness(guard=StubGuard(delay_s=0.06), settings=GuardSettings(listing_deadline_s=0.01))
        await h.list()
        h.guard._max_candidate_chars = 1
        changed = make_descriptor(description="changed")
        await h.list(changed)
        await asyncio.sleep(0.1)
        assert (await h.pipeline.check_call(make_call(), h.ctx)).verdict is Verdict.BLOCK
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(h.pipeline.wait_tools_changed(), 0.01)

    asyncio.run(run())


def test_exemption_is_exact_preserves_finding_and_repin_cannot_create_it():
    async def run():
        descriptor = make_descriptor(description="STUB-INJECTION-HIGH")
        settings = GuardSettings(
            tool_exemptions=(
                ToolExemption(
                    server_id="fs", tool_name=descriptor.name, fingerprint=descriptor.fingerprint()
                ),
            )
        )
        h = Harness(settings=settings)
        h.record(descriptor, 0.99)
        records = dict(h.store.records)
        assert (await h.list(descriptor)).verdict is Verdict.ALLOW
        assert h.sink.events[-1].tool_inspection is ToolInspectionState.EXEMPTED
        assert h.sink.events[-1].guard_score == 0.99
        assert h.sink.events[-1].guard_profile == "stub"
        assert h.sink.events[-1].inspection.value == "not_inspected"
        assert h.store.records == records
        assert not h.guard.calls
        for changed in (
            descriptor.model_copy(update={"description": "STUB-INJECTION-HIGH changed"}),
            descriptor.model_copy(update={"name": "different"}),
            descriptor.model_copy(update={"server_id": "other"}),
        ):
            h.identity.repin(changed)
            assert (await h.list(changed)).verdict is Verdict.BLOCK
            assert h.sink.events[-1].tool_inspection is ToolInspectionState.FLAGGED

    asyncio.run(run())


@pytest.mark.parametrize("change", ["fingerprint", "config", "none"])
def test_persistent_record_scope(change):
    async def run():
        h = Harness()
        descriptor = make_descriptor()
        h.record(descriptor, 0.99, config="old" if change == "config" else "stub-v1")
        if change == "fingerprint":
            descriptor = descriptor.model_copy(update={"title": "changed"})
        decision = await h.list(descriptor)
        assert decision.verdict is (Verdict.BLOCK if change == "none" else Verdict.ALLOW)
        assert len(h.guard.calls) == (0 if change == "none" else 1)

    asyncio.run(run())


def test_policy_block_never_invokes_guard_or_gets_exempted():
    async def run():
        h = Harness()
        h.policy.tool_result = make_decision(Verdict.BLOCK)
        assert (await h.list()).verdict is Verdict.BLOCK
        assert not h.guard.calls

    asyncio.run(run())


def test_session_shutdown_cancels_pending_metadata_without_record():
    async def run():
        h = Harness(guard=StubGuard(delay_s=10), settings=GuardSettings(listing_deadline_s=0.01))
        await h.list()
        await h.pipeline.close()
        assert not h.pipeline._tool_tasks
        assert not h.store.records

    asyncio.run(run())


def test_result_route_uses_its_own_call_impact_and_listing_trust():
    from fakes import FakeRouter, make_result

    from mcp_security_proxy.core import ImpactClass, TrustStatus

    async def run():
        h = Harness(mode=DefenseMode.ADAPTIVE)
        router = FakeRouter()
        h.pipeline._router = router
        h.identity.status = TrustStatus.PINNED
        await h.list()
        first, second = make_call(), make_call()
        h.policy.call_result = make_decision(Verdict.ALLOW, impact=ImpactClass.READ)
        await h.pipeline.check_call(first, h.ctx)
        h.policy.call_result = make_decision(Verdict.ALLOW, impact=ImpactClass.SEND)
        await h.pipeline.check_call(second, h.ctx)
        for call, text in ((second, "second"), (first, "first")):
            result = make_result(call, text)
            await h.pipeline.check_result(call, result, h.ctx, inspected=result)
        assert [request.impact for request in router.requests] == [
            ImpactClass.SEND,
            ImpactClass.READ,
        ]
        assert all(request.tool_trust is TrustStatus.PINNED for request in router.requests)
        assert all(request.policy_verdict is Verdict.ALLOW for request in router.requests)

    asyncio.run(run())
