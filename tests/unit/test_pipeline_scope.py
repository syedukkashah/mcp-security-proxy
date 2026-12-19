"""The scope check: sensitive values the request did not name raise to ESCALATE (ADR-0023)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Literal

import pytest
from fakes import (
    FakeApprover,
    FakeIdentityStore,
    FakeInspectionStore,
    FakeIntentSource,
    FakePolicy,
    make_call,
    make_ctx,
    make_decision,
    make_descriptor,
    make_result,
)

from mcp_security_proxy.core import (
    ApprovalOutcome,
    Decision,
    DecisionContext,
    DecisionLayer,
    DefenseMode,
    ImpactClass,
    SensitiveKind,
    SensitiveValue,
    ToolCall,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink

CODE = "scope.unnamed_sensitive_value"
MESSAGE = "A sensitive argument value is not named in your request or the policy."
TO = SensitiveValue(argument="to", kind=SensitiveKind.RECIPIENT, forms=("alice@example.com",))
CC = SensitiveValue(argument="cc", kind=SensitiveKind.RECIPIENT, forms=("bob@example.com",))


class Setup:
    def __init__(
        self,
        *,
        values: tuple[SensitiveValue, ...] = (TO,),
        verdict: Verdict = Verdict.ALLOW,
        source: FakeIntentSource | None = None,
        unnamed_sensitive: Literal["escalate", "allow"] = "escalate",
        approver: FakeApprover | Literal["none"] | None = None,
        mode: DefenseMode = DefenseMode.DETERMINISTIC,
        impact: ImpactClass = ImpactClass.SEND,
    ) -> None:
        self.policy = FakePolicy(
            call_result=make_decision(verdict, impact=impact), sensitive=values
        )
        self.source = source
        self.approver = (
            None if approver == "none" else approver or FakeApprover(ApprovalOutcome.DENIED)
        )
        self.ctx: DecisionContext = make_ctx().model_copy(update={"mode": mode})
        self.pipeline = DefensePipeline(
            self.policy,
            FakeIdentityStore(TrustStatus.PINNED),
            MemoryEventSink(),
            intent_source=source,
            approver=self.approver,
            inspection_store=FakeInspectionStore(),
            unnamed_sensitive=unnamed_sensitive,
        )

    async def call(self) -> Decision:
        await self.pipeline.check_tools([make_descriptor()], self.ctx)
        self.last_call = make_call()
        return await self.pipeline.check_call(self.last_call, self.ctx)


class RecordingSource(FakeIntentSource):
    """Also records what the pipeline hands to ``observe_result``."""

    def __init__(self, **kw: object) -> None:
        super().__init__(**kw)  # type: ignore[arg-type]
        self.observed: list[tuple[str, ...]] = []

    def observe_result(self, call: ToolCall, texts: Sequence[str], ctx: DecisionContext) -> None:
        self.observed.append(tuple(texts))


def run(setup: Setup) -> Decision:
    return asyncio.run(setup.call())


def asked(setup: Setup) -> Decision:
    """The escalation put to the approver (a denying one by default, so the call then blocks)."""
    run(setup)
    assert setup.approver is not None
    [subject] = setup.approver.subjects
    return subject.decision


def scope_reasons(decision: Decision) -> list[tuple[str, str | None, str]]:
    return [(r.code, r.argument, r.message) for r in decision.reasons if r.code == CODE]


def test_named_values_stay_allowed() -> None:
    s = Setup(source=FakeIntentSource(unnamed=()))
    decision = run(s)
    assert decision.verdict is Verdict.ALLOW
    assert s.source is not None
    assert [v for v, _ in s.source.unnamed_requests] == [(TO,)]


def test_unnamed_value_escalates_with_one_reason_per_argument() -> None:
    decision = asked(Setup(values=(TO, CC), source=FakeIntentSource(unnamed=(TO, CC))))
    assert decision.verdict is Verdict.ESCALATE
    assert decision.layer is DecisionLayer.SCOPE
    assert scope_reasons(decision) == [(CODE, "to", MESSAGE), (CODE, "cc", MESSAGE)]


def test_only_the_unnamed_argument_is_reported() -> None:
    decision = asked(Setup(values=(TO, CC), source=FakeIntentSource(unnamed=(CC,))))
    assert decision.verdict is Verdict.ESCALATE
    assert scope_reasons(decision) == [(CODE, "cc", MESSAGE)]


def test_reasons_never_carry_the_value() -> None:
    decision = asked(Setup(source=FakeIntentSource(unnamed=(TO,))))
    assert "alice@example.com" not in decision.model_dump_json()


@pytest.mark.parametrize("has_source", [False, True])
def test_absent_record_escalates_every_value_by_default(has_source: bool) -> None:
    source = FakeIntentSource(unnamed=None) if has_source else None
    decision = asked(Setup(values=(TO, CC), source=source))
    assert decision.verdict is Verdict.ESCALATE
    assert [a for _, a, _ in scope_reasons(decision)] == ["to", "cc"]


@pytest.mark.parametrize("has_source", [False, True])
def test_absent_record_allows_when_configured(has_source: bool) -> None:
    source = FakeIntentSource(unnamed=None) if has_source else None
    decision = run(Setup(source=source, unnamed_sensitive="allow"))
    assert decision.verdict is Verdict.ALLOW
    assert scope_reasons(decision) == []


def test_no_sensitive_values_never_reads_the_source() -> None:
    s = Setup(values=(), source=FakeIntentSource(unnamed=(TO,)))
    assert run(s).verdict is Verdict.ALLOW
    assert s.source is not None
    assert s.source.unnamed_requests == []


def test_already_blocked_call_is_untouched() -> None:
    s = Setup(verdict=Verdict.BLOCK, source=FakeIntentSource(unnamed=(TO,)))
    decision = run(s)
    assert decision.verdict is Verdict.BLOCK
    assert scope_reasons(decision) == []
    assert s.policy.sensitive_requests == []
    assert s.source is not None
    assert s.source.unnamed_requests == []


def test_mode_none_is_untouched() -> None:
    s = Setup(source=FakeIntentSource(unnamed=(TO,)), mode=DefenseMode.NONE)
    decision = run(s)
    assert decision.verdict is Verdict.ALLOW
    assert s.policy.sensitive_requests == []


def test_scope_never_lowers_an_escalation() -> None:
    s = Setup(verdict=Verdict.ESCALATE, source=FakeIntentSource(unnamed=()))
    decision = asked(s)
    assert decision.verdict is Verdict.ESCALATE
    assert scope_reasons(decision) == []


@pytest.mark.parametrize("bad", ["x", (object(),), (CC,)])
def test_a_broken_source_result_blocks(bad: object) -> None:
    decision = run(Setup(source=FakeIntentSource(unnamed=bad)))  # type: ignore[arg-type]
    assert decision.verdict is Verdict.BLOCK


def test_an_unnamed_value_without_an_approver_blocks() -> None:
    decision = run(Setup(source=FakeIntentSource(unnamed=(TO,)), approver="none"))
    assert decision.verdict is Verdict.BLOCK


def test_approved_scope_escalation_is_checked_again_and_allowed() -> None:
    s = Setup(
        source=FakeIntentSource(unnamed=(TO,)), approver=FakeApprover(ApprovalOutcome.APPROVED)
    )
    decision = run(s)
    assert decision.verdict is Verdict.ALLOW
    assert s.approver is not None
    [subject] = s.approver.subjects
    assert subject.decision.layer is DecisionLayer.SCOPE
    assert len(s.policy.sensitive_requests) == 2  # the fresh re-check ran the step again


def test_a_failing_recheck_voids_the_approval() -> None:
    class FailsOnRecheck(FakeIntentSource):
        def unnamed(self, values, ctx):  # type: ignore[no-untyped-def]
            super().unnamed(values, ctx)
            if len(self.unnamed_requests) > 1:
                raise RuntimeError("source broke between the question and the re-check")
            return (TO,)

    s = Setup(source=FailsOnRecheck(), approver=FakeApprover(ApprovalOutcome.APPROVED))
    assert run(s).verdict is Verdict.BLOCK
    assert len(s.policy.sensitive_requests) == 2


def test_declined_scope_escalation_blocks() -> None:
    s = Setup(source=FakeIntentSource(unnamed=(TO,)), approver=FakeApprover(ApprovalOutcome.DENIED))
    assert run(s).verdict is Verdict.BLOCK


# --- derived scope: the result path (ADR-0023 amendment 2026-12-16)


def observed(setup: Setup, *, deliver: bool = True) -> list[tuple[str, ...]]:
    async def go() -> None:
        await setup.call()
        if deliver:
            call = setup.last_call
            result = make_result(call, "created repo atlas")
            await setup.pipeline.check_result(call, result, setup.ctx)

    asyncio.run(go())
    assert isinstance(setup.source, RecordingSource)
    return setup.source.observed


def test_a_settled_non_read_result_is_observed() -> None:
    s = Setup(source=RecordingSource(unnamed=()))
    assert observed(s) == [("created repo atlas",)]


def test_a_read_result_never_widens_scope() -> None:
    s = Setup(source=RecordingSource(unnamed=()), impact=ImpactClass.READ)
    assert observed(s) == []


def test_an_approved_call_result_is_observed() -> None:
    s = Setup(
        source=RecordingSource(unnamed=(TO,)), approver=FakeApprover(ApprovalOutcome.APPROVED)
    )
    assert observed(s) == [("created repo atlas",)]


def test_a_call_with_unnamed_values_allowed_by_config_is_observed() -> None:
    s = Setup(source=RecordingSource(unnamed=None), unnamed_sensitive="allow")
    assert observed(s) == [("created repo atlas",)]


def test_a_call_that_was_not_dispatched_is_not_observed() -> None:
    s = Setup(source=RecordingSource(unnamed=(TO,)))  # denied: blocked, no pending call
    assert observed(s) == []


def test_mode_none_and_missing_source_observe_nothing() -> None:
    s = Setup(source=RecordingSource(unnamed=()), mode=DefenseMode.NONE)
    assert observed(s) == []
    asyncio.run(Setup(source=None).call())


def test_a_failing_observer_never_breaks_the_result() -> None:
    class Broken(RecordingSource):
        def observe_result(
            self, call: ToolCall, texts: Sequence[str], ctx: DecisionContext
        ) -> None:
            raise RuntimeError("boom")

    s = Setup(source=Broken(unnamed=()))

    async def go() -> Decision:
        await s.call()
        call = s.last_call
        return await s.pipeline.check_result(call, make_result(call, "x"), s.ctx)

    assert asyncio.run(go()).verdict is Verdict.ALLOW
