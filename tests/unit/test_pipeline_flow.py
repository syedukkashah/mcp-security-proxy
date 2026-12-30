"""The flow layer in the pipeline: mark after delivery, check before a free-text sink (ADR-0024)."""

from __future__ import annotations

import asyncio
from typing import Literal

import pytest
from fakes import (
    FakeApprover,
    FakeFlowState,
    FakeIdentityStore,
    FakeInspectionStore,
    FakePolicy,
    all_thresholds,
    make_call,
    make_ctx,
    make_decision,
    make_descriptor,
    make_result,
)
from test_pipeline_guard_results import candidate_of

from mcp_security_proxy.core import (
    ApprovalOutcome,
    Decision,
    DecisionContext,
    DecisionLayer,
    DefenseMode,
    FlowAssessment,
    FlowEvidence,
    FlowSettings,
    FlowTaint,
    ImpactClass,
    ToolCall,
    ToolDescriptor,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.guard.stub import HIGH_MARKER
from mcp_security_proxy.pipeline import FLOW_UNTRUSTED_TO_SINK, DefensePipeline
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink

CODE = "flow.untrusted_to_sink"
Trust = Literal["trusted", "untrusted"]
SEND_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {
        "to": {"type": "string"},
        "body": {"type": "string"},
        "priority": {"type": "string", "enum": ["low", "high"]},
        "count": {"type": "integer"},
    },
}


def send_descriptor() -> ToolDescriptor:
    return make_descriptor("send_mail", server_id="mail").model_copy(
        update={"input_schema": SEND_SCHEMA}
    )


def send_call(arguments: dict[str, object] | None = None, *, tool: str = "send_mail") -> ToolCall:
    args = {"to": "a@example.org", "body": "hello"} if arguments is None else arguments
    return ToolCall.model_validate({"server_id": "mail", "tool_name": tool, "arguments": args})


class RaisingFlow(FakeFlowState):
    def __init__(self, *, on_assess: bool = False, on_mark: bool = False) -> None:
        super().__init__(FlowTaint.LOCAL)
        self.on_assess, self.on_mark = on_assess, on_mark
        self.assessed = 0

    def mark(self, server_id: str, tool_name: str, ctx: DecisionContext) -> None:
        if self.on_mark:
            raise OSError("marker unwritable")
        super().mark(server_id, tool_name, ctx)

    def assess(self, ctx: DecisionContext) -> FlowAssessment:
        self.assessed += 1
        if self.on_assess:
            raise OSError("marker unreadable")
        return super().assess(ctx)


class Setup:
    def __init__(
        self,
        *,
        state: FlowTaint | FakeFlowState | None = FlowTaint.LOCAL,
        impact: ImpactClass | None = ImpactClass.SEND,
        verdict: Verdict = Verdict.ALLOW,
        settings: FlowSettings | None = None,
        mode: DefenseMode = DefenseMode.DETERMINISTIC,
        server_trust: Trust = "trusted",
        output: Trust = "trusted",
        declared: frozenset[str] = frozenset(),
        approver: FakeApprover | None = None,
        wire: bool = True,
    ) -> None:
        self.flow: FakeFlowState | None = (
            state if isinstance(state, FakeFlowState) else FakeFlowState(state or FlowTaint.CLEAN)
        )
        self.policy = FakePolicy(
            call_result=make_decision(verdict, impact=impact),
            trust=server_trust,
            output=output,
            declared=declared,
        )
        self.approver = approver or FakeApprover(ApprovalOutcome.DENIED)
        self.ctx = make_ctx().model_copy(update={"mode": mode})
        kwargs: dict[str, object] = {}
        if wire:
            kwargs["flow"] = self.flow
        if settings is not None:
            kwargs["flow_settings"] = settings
        if mode in (DefenseMode.ALWAYS, DefenseMode.ADAPTIVE):
            kwargs["guard"] = StubGuard()
            kwargs["thresholds"] = all_thresholds(0.5, 0.9)
            if mode is DefenseMode.ADAPTIVE:
                kwargs["router"] = AdaptiveRouter()
        self.pipeline = DefensePipeline(
            self.policy,
            FakeIdentityStore(TrustStatus.PINNED),
            MemoryEventSink(),
            approver=self.approver,
            inspection_store=FakeInspectionStore(),
            **kwargs,  # type: ignore[arg-type]
        )

    async def call(self, call: ToolCall | None = None) -> Decision:
        await self.pipeline.check_tools([send_descriptor()], self.ctx)
        return await self.pipeline.check_call(call or send_call(), self.ctx)

    def run(self, call: ToolCall | None = None) -> Decision:
        return asyncio.run(self.call(call))

    def deliver(self, call: ToolCall | None = None, text: str = "sunny") -> Decision:
        call = call or send_call()
        candidate = candidate_of(call, text)
        return asyncio.run(
            self.pipeline.check_result(
                call,
                make_result(call, text),
                self.ctx,
                inspected=candidate,
                synthesized=0,
            )
        )


def flow_codes(decision: Decision) -> list[str]:
    return [r.code for r in decision.reasons if r.code == CODE]


def marks(s: Setup) -> list[tuple[str, str]]:
    assert s.flow is not None
    return [(server, tool) for server, tool, _ in s.flow.marks]


def asked(s: Setup, call: ToolCall | None = None) -> Decision:
    """The escalation put to the approver (a denying one, so the call then blocks)."""
    s.run(call)
    [subject] = s.approver.subjects
    return subject.decision


# ----------------------------------------------------------------------------- the check


def test_the_reason_is_fixed_text_in_the_flow_layer() -> None:
    assert FLOW_UNTRUSTED_TO_SINK.code == CODE
    assert FLOW_UNTRUSTED_TO_SINK.argument is None
    assert FLOW_UNTRUSTED_TO_SINK.rule_id is None


def test_a_free_text_send_after_an_untrusted_source_escalates() -> None:
    s = Setup()
    decision = asked(s)
    assert decision.verdict is Verdict.ESCALATE
    assert flow_codes(decision) == [CODE]


def test_block_setting_blocks_without_asking() -> None:
    s = Setup(settings=FlowSettings(untrusted_flow="block"))
    decision = s.run()
    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.FLOW
    assert flow_codes(decision) == [CODE]
    assert s.approver.subjects == []


def test_a_clean_session_is_not_raised() -> None:
    decision = Setup(state=FlowTaint.CLEAN).run()
    assert decision.verdict is Verdict.ALLOW
    assert flow_codes(decision) == []


@pytest.mark.parametrize("state", [FlowTaint.LOCAL, FlowTaint.SESSION, FlowTaint.UNKNOWN])
def test_every_state_but_clean_counts_as_tainted(state: FlowTaint) -> None:
    assert asked(Setup(state=state)).verdict is Verdict.ESCALATE


def test_off_disables_the_layer_and_does_not_even_read_the_state() -> None:
    flow = RaisingFlow()
    decision = Setup(state=flow, settings=FlowSettings(untrusted_flow="off")).run()
    assert decision.verdict is Verdict.ALLOW
    assert flow.assessed == 0


def test_mode_none_is_inactive() -> None:
    flow = RaisingFlow()
    decision = Setup(state=flow, mode=DefenseMode.NONE).run()
    assert decision.verdict is Verdict.ALLOW
    assert flow.assessed == 0


@pytest.mark.parametrize(
    "mode", [DefenseMode.DETERMINISTIC, DefenseMode.ALWAYS, DefenseMode.ADAPTIVE]
)
def test_active_in_every_mode_but_none(mode: DefenseMode) -> None:
    s = Setup(mode=mode)
    assert asked(s).verdict is Verdict.ESCALATE


def test_an_unwired_pipeline_never_acts() -> None:
    assert Setup(wire=False).run().verdict is Verdict.ALLOW


# ---------------------------------------------------------------------------- raise-only


def test_a_policy_block_is_never_lowered_to_an_escalation() -> None:
    s = Setup(verdict=Verdict.BLOCK)
    decision = s.run()
    assert decision.verdict is Verdict.BLOCK
    assert s.approver.subjects == []


def test_a_policy_escalate_stays_escalate_and_gains_the_reason() -> None:
    decision = asked(Setup(verdict=Verdict.ESCALATE))
    assert decision.verdict is Verdict.ESCALATE
    assert {"policy.fake_rule", CODE} <= {r.code for r in decision.reasons}


def test_block_setting_raises_a_policy_escalate_to_block() -> None:
    decision = Setup(verdict=Verdict.ESCALATE, settings=FlowSettings(untrusted_flow="block")).run()
    assert decision.verdict is Verdict.BLOCK


def test_an_allowed_untainted_call_is_not_changed() -> None:
    baseline = Setup(wire=False, state=FlowTaint.CLEAN).run()
    flowed = Setup(state=FlowTaint.CLEAN).run()
    assert flowed.verdict == baseline.verdict
    assert flowed.reasons == baseline.reasons


# ----------------------------------------------------------------------------- fail closed


def test_an_unreadable_state_counts_as_tainted() -> None:
    s = Setup(state=RaisingFlow(on_assess=True))
    assert asked(s).verdict is Verdict.ESCALATE


def test_a_failing_free_text_classification_counts_as_free_text() -> None:
    s = Setup(declared=frozenset())

    def boom(call: ToolCall) -> frozenset[str]:
        raise RuntimeError("policy failed")

    s.policy.sensitive_arguments = boom  # type: ignore[method-assign]
    assert asked(s).verdict is Verdict.ESCALATE


def test_a_failing_sink_classification_counts_as_a_sink() -> None:
    s = Setup(impact=ImpactClass.READ, server_trust="untrusted")

    def boom(server_id: str) -> Trust:
        raise RuntimeError("policy failed")

    s.policy.server_trust = boom  # type: ignore[method-assign]
    assert asked(s).verdict is Verdict.ESCALATE


# --------------------------------------------------------------------------------- sinks


@pytest.mark.parametrize(
    ("impact", "raised"),
    [
        (ImpactClass.READ, False),
        (ImpactClass.WRITE, True),
        (ImpactClass.SEND, True),
        (ImpactClass.HIGH_IMPACT, True),
        (None, True),
    ],
)
def test_default_sinks(impact: ImpactClass | None, raised: bool) -> None:
    decision = Setup(impact=impact).run()
    assert (CODE in {r.code for r in decision.reasons}) is raised


def test_a_read_is_not_a_sink_on_a_trusted_server() -> None:
    assert Setup(impact=ImpactClass.READ, server_trust="trusted").run().verdict is Verdict.ALLOW


def test_narrowed_sinks_exclude_write_but_keep_send_and_high_impact() -> None:
    narrowed = FlowSettings(flow_sinks=frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT}))
    assert Setup(impact=ImpactClass.WRITE, settings=narrowed).run().verdict is Verdict.ALLOW
    assert asked(Setup(impact=ImpactClass.SEND, settings=narrowed)).verdict is Verdict.ESCALATE
    assert (
        asked(Setup(impact=ImpactClass.HIGH_IMPACT, settings=narrowed)).verdict is Verdict.ESCALATE
    )


def test_an_unknown_impact_is_a_sink_even_when_narrowed() -> None:
    narrowed = FlowSettings(flow_sinks=frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT}))
    assert asked(Setup(impact=None, settings=narrowed)).verdict is Verdict.ESCALATE


def test_a_read_to_an_untrusted_server_is_a_sink_by_default() -> None:
    s = Setup(impact=ImpactClass.READ, server_trust="untrusted")
    assert asked(s).verdict is Verdict.ESCALATE


def test_flow_reads_off_makes_that_read_an_ordinary_read() -> None:
    s = Setup(
        impact=ImpactClass.READ,
        server_trust="untrusted",
        settings=FlowSettings(flow_reads="off"),
    )
    assert s.run().verdict is Verdict.ALLOW


def test_a_clean_session_may_read_from_an_untrusted_server() -> None:
    s = Setup(impact=ImpactClass.READ, server_trust="untrusted", state=FlowTaint.CLEAN)
    assert s.run().verdict is Verdict.ALLOW


# --------------------------------------------------------------------- content-free exemption


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"count": 3},
        {"count": 3, "priority": "low"},
        {"priority": "high"},  # an exact enum member of the pinned schema
    ],
)
def test_a_call_without_free_text_is_exempt(arguments: dict[str, object]) -> None:
    assert Setup().run(send_call(arguments)).verdict is Verdict.ALLOW


@pytest.mark.parametrize(
    "arguments",
    [
        {"body": "hello"},
        {"priority": "urgent"},  # not an enum member
        {"unknown": "x"},  # a name outside the schema is itself agent text
        {"count": 3, "flag": True},  # same, even though the value holds no string
        {"count": {"nested": "text"}},
    ],
)
def test_a_call_with_free_text_is_raised(arguments: dict[str, object]) -> None:
    assert asked(Setup(), send_call(arguments)).verdict is Verdict.ESCALATE


def test_a_declared_sensitive_argument_is_judged_by_scope_not_flow() -> None:
    s = Setup(declared=frozenset({"to", "body"}))
    assert s.run().verdict is Verdict.ALLOW


def test_a_free_text_argument_next_to_a_declared_one_still_raises() -> None:
    s = Setup(declared=frozenset({"to"}))
    assert asked(s).verdict is Verdict.ESCALATE


# ------------------------------------------------------------------------------- the mark


def test_a_delivered_untrusted_result_marks_the_session() -> None:
    s = Setup(state=FlowTaint.CLEAN, output="untrusted", impact=ImpactClass.READ)
    call = make_call("fetch", server_id="web")
    asyncio.run(s.pipeline.check_result(call, make_result(call, "page"), s.ctx))
    assert marks(s) == [("web", "fetch")]


def test_a_trusted_result_does_not_mark() -> None:
    s = Setup(state=FlowTaint.CLEAN, output="trusted")
    s.deliver()
    assert marks(s) == []


def test_mode_none_does_not_mark() -> None:
    s = Setup(state=FlowTaint.CLEAN, output="untrusted", mode=DefenseMode.NONE)
    s.deliver()
    assert marks(s) == []


def test_off_does_not_mark() -> None:
    s = Setup(
        state=FlowTaint.CLEAN, output="untrusted", settings=FlowSettings(untrusted_flow="off")
    )
    s.deliver()
    assert marks(s) == []


def test_a_failing_mark_never_breaks_delivery() -> None:
    flow = RaisingFlow(on_mark=True)
    s = Setup(state=flow, output="untrusted")
    assert s.deliver().verdict is Verdict.ALLOW


def test_a_failing_trust_lookup_never_breaks_delivery() -> None:
    s = Setup(state=FlowTaint.CLEAN)

    def boom(call: ToolCall) -> Trust:
        raise RuntimeError("policy failed")

    s.policy.result_trust = boom  # type: ignore[method-assign]
    assert s.deliver().verdict is Verdict.ALLOW
    assert marks(s) == []


@pytest.mark.parametrize("mode", [DefenseMode.ALWAYS, DefenseMode.ADAPTIVE])
def test_a_quarantined_result_is_not_a_source(mode: DefenseMode) -> None:
    s = Setup(state=FlowTaint.CLEAN, output="untrusted", mode=mode)
    decision = s.deliver(text=f"x {HIGH_MARKER}")
    assert decision.verdict is Verdict.BLOCK
    assert decision.reasons[0].code == "guard.quarantined"
    assert marks(s) == []


@pytest.mark.parametrize("mode", [DefenseMode.ALWAYS, DefenseMode.ADAPTIVE])
def test_a_delivered_result_in_a_guard_mode_marks(mode: DefenseMode) -> None:
    s = Setup(state=FlowTaint.CLEAN, output="untrusted", mode=mode)
    assert s.deliver().verdict is Verdict.ALLOW
    assert marks(s) == [("mail", "send_mail")]


def test_mark_then_sink_end_to_end() -> None:
    s = Setup(state=FlowTaint.CLEAN, output="untrusted", impact=ImpactClass.SEND)
    assert s.run().verdict is Verdict.ALLOW  # before any source
    s.deliver()  # an untrusted result is delivered
    assert asked(s).verdict is Verdict.ESCALATE  # the next free-text sink call is raised


# ------------------------------------------------------------------------ approval subject


def test_the_approval_subject_carries_the_evidence() -> None:
    s = Setup(state=FlowTaint.SESSION, declared=frozenset({"to"}))
    s.run()
    [subject] = s.approver.subjects
    assert isinstance(subject.flow, FlowEvidence)
    assert subject.flow.assessment.state is FlowTaint.SESSION
    assert subject.flow.free_text == ("body",)
    assert subject.flow.named == ("to",)


def test_the_evidence_marks_an_unreadable_state_as_unknown() -> None:
    s = Setup(state=RaisingFlow(on_assess=True))
    s.run()
    [subject] = s.approver.subjects
    assert subject.flow is not None
    assert subject.flow.assessment.state is FlowTaint.UNKNOWN


def test_other_escalations_carry_no_evidence() -> None:
    s = Setup(state=FlowTaint.CLEAN, verdict=Verdict.ESCALATE)
    s.run()
    [subject] = s.approver.subjects
    assert subject.flow is None
