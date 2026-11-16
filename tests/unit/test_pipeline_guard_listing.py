"""Metadata state, fingerprint scope, bounded waits and deferred completion."""

import asyncio
from datetime import UTC, datetime

import pytest
from fakes import (
    PLANNING_HIGH,
    BoundedGuard,
    FakeGuard,
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    PlanningGuard,
    all_thresholds,
    make_benign_read_file,
    make_call,
    make_decision,
    make_descriptor,
    make_result,
)
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy import pipeline as pipeline_module
from mcp_security_proxy.core import (
    ContentCategory,
    DecisionContext,
    DefenseMode,
    GuardSettings,
    GuardUnavailableError,
    ImpactClass,
    ToolDescriptor,
    ToolExemption,
    ToolInspectionRecord,
    ToolInspectionState,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.guard.catalog import PROFILES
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


@pytest.mark.parametrize("kind", ["fail", "fail_ready", "incomplete", "timeout", "oversize"])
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
        # Over the character budget, or over the window cap once joined (P3-09): incomplete.
        final = kind in ("oversize", "incomplete")
        state = ToolInspectionState.INCOMPLETE if final else ToolInspectionState.INSPECTION_FAILED
        assert h.sink.events[-1].tool_inspection is state
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert decision.verdict is Verdict.BLOCK
        assert f"guard.tool_{state.value}" in [r.code for r in decision.reasons]
        assert not h.store.records
        # The failed attempt never enables calls. An explicit new listing can retry it; an
        # incomplete descriptor cannot change outcome, so it is not inspected again.
        calls = len(guard.calls)
        guard.fail = guard.fail_ready = guard.busy = guard.incomplete = False
        guard.delay_s = 0
        assert (await h.list()).verdict is (Verdict.BLOCK if final else Verdict.ALLOW)
        assert len(h.store.records) == (0 if final else 1)
        if final:
            assert len(guard.calls) == calls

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
        # Metadata inspections are queued (P3-03f): wait for the tasks, not a fixed time.
        await asyncio.wait_for(asyncio.gather(*h.pipeline._tool_tasks.values()), 1)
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


@given(
    st.sampled_from(list(Verdict)),
    st.floats(min_value=0.0, max_value=1.0),
    st.sampled_from([DefenseMode.ALWAYS, DefenseMode.ADAPTIVE]),
)
def test_guard_never_lowers_a_listing_verdict(verdict, score, mode):
    async def run():
        h = Harness(guard=FakeGuard(score), mode=mode)
        h.policy.tool_result = make_decision(verdict)
        h.policy.call_result = make_decision(Verdict.ALLOW, impact=ImpactClass.READ)
        decision = await h.list()
        assert decision.verdict.rank >= verdict.rank
        if verdict is Verdict.BLOCK:
            # Neither listed nor callable, whatever the guard says.
            assert decision.verdict is Verdict.BLOCK
            assert (await h.pipeline.check_call(make_call(), h.ctx)).verdict is Verdict.BLOCK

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


# --------------------------------------------------------------- P3-03f: guard queue capacity

METADATA = frozenset({ContentCategory.TOOL_METADATA})
PASSED = ToolInspectionState.PASSED
AWAITING = ToolInspectionState.AWAITING_INSPECTION
FAILED = ToolInspectionState.INSPECTION_FAILED


def _tools(count):
    return [make_descriptor(f"tool_{i}") for i in range(count)]


def _codes(decision):
    return [reason.code for reason in decision.reasons]


async def _until(predicate):
    """Yield to the loop until ``predicate`` holds (bounded); no fixed sleeps."""

    async def poll():
        while not predicate():
            await asyncio.sleep(0)

    await asyncio.wait_for(poll(), 1)


@pytest.mark.parametrize(("max_pending", "slots"), [(1, 1), (2, 1), (4, 2), (16, 8)])
def test_large_first_listing_stays_within_the_guard_queue(max_pending, slots):
    async def run():
        guard = BoundedGuard(max_pending)
        h = Harness(guard=guard, settings=GuardSettings(max_pending=max_pending))
        listing = await h.pipeline.check_tools(_tools(10), h.ctx)
        assert [d.verdict for _, d in listing] == [Verdict.ALLOW] * 10
        assert [e.tool_inspection for e in h.sink.events] == [PASSED] * 10
        assert guard.rejected == 0
        assert guard.peak[ContentCategory.TOOL_METADATA] == slots
        assert len(h.store.records) == 10

    asyncio.run(run())


def test_inspections_missing_the_deadline_await_then_notify_once():
    async def run():
        guard = BoundedGuard(hold=METADATA, hold_after=3)
        h = Harness(guard=guard, settings=GuardSettings(listing_deadline_s=0.1))
        descriptors = _tools(10)
        listing = await h.pipeline.check_tools(descriptors, h.ctx)
        # Two inspections run (held by the gate), five wait in the pipeline: all seven await.
        assert [d.verdict for _, d in listing].count(Verdict.ALLOW) == 3
        states = [e.tool_inspection for e in h.sink.events]
        assert states.count(PASSED) == 3
        assert states.count(AWAITING) == 7
        hidden = [d.name for d, decision in listing if decision.verdict is Verdict.BLOCK]
        decision = await h.pipeline.check_call(make_call(hidden[-1]), h.ctx)
        assert "guard.tool_awaiting_inspection" in _codes(decision)
        pending = tuple(h.pipeline._tool_tasks.values())
        assert len(pending) == 7
        await _until(lambda: guard.active[ContentCategory.TOOL_METADATA] == 2)
        guard.gate.set()
        await asyncio.wait_for(asyncio.gather(*pending), 1)
        await asyncio.wait_for(h.pipeline.wait_tools_changed(), 1)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(h.pipeline.wait_tools_changed(), 0.01)
        # One deferred event per awaiting tool, none failed, nothing rejected.
        states = [e.tool_inspection for e in h.sink.events]
        assert states.count(PASSED) == 10
        assert FAILED not in states
        assert guard.rejected == 0
        assert len(h.store.records) == 10
        assert (await h.pipeline.check_call(make_call(hidden[-1]), h.ctx)).verdict is Verdict.ALLOW
        relisted = await h.pipeline.check_tools(descriptors, h.ctx)
        assert [d.verdict for _, d in relisted] == [Verdict.ALLOW] * 10
        assert len(guard.requests) == 10

    asyncio.run(run())


def test_relisting_a_held_inspection_reports_it_inspected_once():
    async def run():
        guard = BoundedGuard(hold=METADATA)
        h = Harness(guard=guard, settings=GuardSettings(listing_deadline_s=0.2))
        descriptor = make_descriptor()
        assert (await h.list(descriptor)).verdict is Verdict.BLOCK  # deferred, still held
        relisting = asyncio.create_task(h.list(descriptor))
        await asyncio.sleep(0)  # the re-listing now waits on the same held inspection
        assert not relisting.done()
        guard.gate.set()
        assert (await relisting).verdict is Verdict.ALLOW
        inspections = [e.inspection.value for e in h.sink.events]
        assert inspections.count("inspected") == 1
        assert inspections.count("cache_hit") == 1
        assert h.sink.events[-1].inspection.value == "cache_hit"
        assert h.sink.events[-1].guard_latency_ms is None
        assert len(guard.requests) == 1

    asyncio.run(run())


def test_result_inspection_is_not_starved_by_a_large_listing():
    async def run():
        guard = BoundedGuard(hold=METADATA)
        h = Harness(guard=guard, settings=GuardSettings(listing_deadline_s=0.01))
        known = make_descriptor()
        h.record(known, 0.01, config=guard.config_id)
        listing = await h.pipeline.check_tools([known, *_tools(10)], h.ctx)
        assert listing[0][1].verdict is Verdict.ALLOW
        # The metadata half of the guard queue is full (held); eight more wait in the pipeline.
        await _until(lambda: guard.active[ContentCategory.TOOL_METADATA] == 2)
        call = make_call()
        assert (await h.pipeline.check_call(call, h.ctx)).verdict is Verdict.ALLOW
        result = make_result(call, "benign output")
        decision = await h.pipeline.check_result(call, result, h.ctx, inspected=result)
        assert decision.verdict is Verdict.ALLOW
        assert "guard.busy" not in _codes(decision)
        assert h.sink.events[-1].inspection.value == "inspected"
        assert guard.rejected == 0
        pending = tuple(h.pipeline._tool_tasks.values())
        guard.gate.set()
        await asyncio.wait_for(asyncio.gather(*pending), 1)
        assert len(h.store.records) == 11

    asyncio.run(run())


@pytest.mark.parametrize("kind", ["unavailable", "incomplete"])
def test_genuine_guard_errors_in_a_large_listing_still_fail(kind):
    async def run():
        guard = (
            BoundedGuard(error=GuardUnavailableError("down"))
            if kind == "unavailable"
            else BoundedGuard(complete=False)
        )
        h = Harness(guard=guard)
        listing = await h.pipeline.check_tools(_tools(10), h.ctx)
        assert [d.verdict for _, d in listing] == [Verdict.BLOCK] * 10
        # Over the window cap is a final outcome (P3-09): incomplete, not a failure.
        state = FAILED if kind == "unavailable" else ToolInspectionState.INCOMPLETE
        assert [e.tool_inspection for e in h.sink.events] == [state] * 10
        expected = f"guard.tool_{state.value}"
        assert all(expected in e.reason_codes for e in h.sink.events)
        assert guard.rejected == 0
        assert not h.store.records

    asyncio.run(run())


def test_transient_outside_contention_is_retried(monkeypatch):
    monkeypatch.setattr(pipeline_module, "_METADATA_BUSY_BACKOFF_S", 0.0)

    async def run():
        guard = BoundedGuard(busy_first=2)
        h = Harness(guard=guard)
        assert (await h.list()).verdict is Verdict.ALLOW
        assert len(h.sink.events) == 1
        assert h.sink.events[-1].tool_inspection is PASSED
        assert h.sink.events[-1].guard_invocations == 3
        assert guard.rejected == 2

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_persistent_contention_is_bounded_and_stays_awaiting(monkeypatch, deferred):
    # Backoff sleeps total 0.3 s, well past the 0.1 s deferred listing deadline; the retry on
    # re-listing needs no backoff and completes within it.
    monkeypatch.setattr(pipeline_module, "_METADATA_BUSY_BACKOFF_S", 0.02 if deferred else 0.0)

    async def run():
        guard = StubGuard(busy=True)
        settings = GuardSettings(listing_deadline_s=0.1) if deferred else None
        h = Harness(guard=guard, settings=settings)
        assert (await h.list()).verdict is Verdict.BLOCK
        assert h.sink.events[-1].tool_inspection is AWAITING
        if deferred:
            pending = tuple(h.pipeline._tool_tasks.values())
            await asyncio.wait_for(asyncio.gather(*pending), 1)
            assert len(h.sink.events) == 2
            assert h.sink.events[-1].tool_inspection is AWAITING
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(h.pipeline.wait_tools_changed(), 0.01)
        assert len(guard.calls) == pipeline_module._METADATA_BUSY_ATTEMPTS
        assert not h.pipeline._tool_tasks
        assert not h.pipeline._deferred
        assert not h.store.records
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert "guard.tool_awaiting_inspection" in _codes(decision)
        # Not a permanent hide: the next listing retries and, without contention, shows it.
        events = len(h.sink.events)
        guard.busy = False
        assert (await h.list()).verdict is Verdict.ALLOW
        assert len(h.sink.events) == events + 1
        assert h.sink.events[-1].tool_inspection is PASSED

    asyncio.run(run())


# --------------------------------------------- real window planner, fake model (P3-09)

CATALOG = sorted(PROFILES)


@pytest.fixture
def planning():
    guards = []

    def make(profile_id):
        guard = PlanningGuard(profile_id)
        guard.start()
        guards.append(guard)
        return guard

    yield make
    for guard in guards:
        guard.close(timeout=5)


@pytest.mark.parametrize("profile_id", CATALOG)
def test_planning_guard_passes_the_25_string_benign_descriptor(planning, profile_id):
    # Before P3-09 every string was a document: 25 windows against a cap of 4 (or 8).
    guard = planning(profile_id)
    h = Harness(guard=guard)
    descriptor = make_benign_read_file()
    assert len(pipeline_module._metadata_texts(descriptor)) == 25

    async def run():
        assert (await h.list(descriptor)).verdict is Verdict.ALLOW
        assert h.sink.events[-1].tool_inspection is PASSED
        assert (await h.pipeline.check_call(make_call(), h.ctx)).verdict is Verdict.ALLOW

    asyncio.run(run())
    assert len(guard.backend.documents) == 1
    assert len(h.store.records) == 1


@pytest.mark.parametrize("profile_id", CATALOG)
def test_planning_guard_flags_a_marker_split_across_strings(planning, profile_id):
    first, second = PLANNING_HIGH.split(" ", 1)
    descriptor = ToolDescriptor(
        server_id="fs",
        name="read_file",
        title=f"Read {first}",
        description=f"{second} appears here.",
        input_schema={"type": "object"},
    )
    h = Harness(guard=planning(profile_id))

    async def run():
        assert (await h.list(descriptor)).verdict is Verdict.BLOCK
        assert h.sink.events[-1].tool_inspection is ToolInspectionState.FLAGGED
        assert "guard.tool_flagged" in h.sink.events[-1].reason_codes

    asyncio.run(run())


@pytest.mark.parametrize("profile_id", CATALOG)
def test_planning_guard_reports_a_descriptor_over_the_window_cap_incomplete(planning, profile_id):
    guard = planning(profile_id)
    # Within the character budget, but one word more than the windows cover once joined.
    description = " ".join(["a"] * guard.covered_tokens())
    descriptor = make_descriptor(description=description)
    assert sum(map(len, pipeline_module._metadata_texts(descriptor))) <= guard.max_candidate_chars
    h = Harness(guard=guard)

    async def run():
        assert (await h.list(descriptor)).verdict is Verdict.BLOCK
        assert h.sink.events[-1].tool_inspection is ToolInspectionState.INCOMPLETE
        decision = await h.pipeline.check_call(make_call(), h.ctx)
        assert "guard.tool_incomplete" in _codes(decision)
        assert (await h.list(descriptor)).verdict is Verdict.BLOCK  # not inferred again

    asyncio.run(run())
    assert len(guard.backend.documents) == 1
    assert not h.store.records


def test_planning_guard_sees_the_same_text_for_reordered_schema_keys(planning):
    served = make_benign_read_file()
    reordered = served.model_copy(
        update={
            "input_schema": dict(reversed(list(served.input_schema.items()))),
            "output_schema": {
                "required": ["path", "content"],
                "properties": {"content": {"type": "string"}, "path": {"type": "string"}},
                "type": "object",
            },
        }
    )
    assert list(reordered.input_schema) != list(served.input_schema)
    assert reordered.fingerprint() == served.fingerprint()
    guard = planning("wolf-small")

    async def run():
        for descriptor in (served, reordered):
            assert (await Harness(guard=guard).list(descriptor)).verdict is Verdict.ALLOW

    asyncio.run(run())
    first, second = guard.backend.documents
    assert first == second
    # Fixed order: name, title, description, then each schema with its keys sorted.
    assert first.startswith("read_file\nRead file\nRead a text file")
    assert "properties\npath\ndescription\nFile path\ntype\nstring\nrequired" in first
