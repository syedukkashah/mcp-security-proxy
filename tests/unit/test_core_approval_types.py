"""Contract tests for the Phase 4 core types (ADR-0011, ADR-0012, ADR-0013)."""

from __future__ import annotations

import asyncio
import itertools
from datetime import UTC, datetime

import pytest
from fakes import (
    FakeApprovalChannel,
    FakeApprover,
    FakeIdentityStore,
    FakePolicy,
    approval_result,
    make_call,
    make_ctx,
    make_decision,
    make_descriptor,
)
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ALLOWED_CODES,
    ApprovalChannelKind,
    ApprovalForm,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    ApprovalSubject,
    Decision,
    DecisionLayer,
    EscalationCode,
    EventType,
    ImpactClass,
    IntentSettings,
    Reason,
    RouteRequest,
    SecurityEvent,
    Verdict,
)
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink

FINGERPRINT = "a" * 64


def _subject(
    *,
    arguments: dict[str, object] | None = None,
    fingerprint: str | None = FINGERPRINT,
    impact: ImpactClass | None = ImpactClass.SEND,
    codes: tuple[str, ...] = ("policy.ask",),
    tool: str = "send_mail",
) -> ApprovalSubject:
    reasons = tuple(Reason(code=code, message="Fixed.") for code in codes)
    decision = Decision(
        verdict=Verdict.ESCALATE, layer=DecisionLayer.POLICY, reasons=reasons, impact=impact
    )
    return ApprovalSubject(
        call=make_call(tool, arguments=arguments or {"to": "a@example.com"}),
        decision=decision,
        descriptor_fingerprint=fingerprint,
    )


# --------------------------------------------------------------------------- Decision.approval


@pytest.mark.parametrize("outcome", list(ApprovalOutcome))
@pytest.mark.parametrize("verdict", list(Verdict))
def test_decision_approval_must_match_the_verdict(
    outcome: ApprovalOutcome, verdict: Verdict
) -> None:
    valid = verdict is (Verdict.ALLOW if outcome is ApprovalOutcome.APPROVED else Verdict.BLOCK)
    build = lambda: make_decision(verdict).model_copy(update={"approval": outcome})  # noqa: E731
    if valid:
        Decision.model_validate(build().model_dump())
    else:
        with pytest.raises(ValidationError):
            Decision.model_validate(build().model_dump())


def test_decision_approval_defaults_to_none() -> None:
    assert make_decision(Verdict.ALLOW).approval is None


# --------------------------------------------------------------------------- settings


def test_approval_settings_defaults() -> None:
    settings = ApprovalSettings()
    assert settings.in_chat
    assert settings.terminal
    assert settings.terminal_only == {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    assert settings.oversize == "terminal"
    assert settings.timeout_s == 120.0
    assert settings.max_prompts == 20


def test_approval_settings_need_a_channel() -> None:
    with pytest.raises(ValidationError, match="in_chat or terminal"):
        ApprovalSettings(in_chat=False, terminal=False)


def test_in_chat_convenience_clears_terminal_only() -> None:
    assert ApprovalSettings(terminal_only=frozenset()).terminal_only == frozenset()
    assert ApprovalSettings(oversize="deny").oversize == "deny"


def test_truncate_is_refused_with_a_migration_message() -> None:
    with pytest.raises(ValidationError, match="shown in full"):
        ApprovalSettings.model_validate({"oversize": "truncate"})


@pytest.mark.parametrize(
    "field",
    [{"timeout_s": 0}, {"timeout_s": 3601}, {"max_prompts": 0}, {"oversize": "drop"}, {"x": 1}],
)
def test_approval_settings_reject_bad_values(field: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ApprovalSettings.model_validate(field)


def test_intent_settings_defaults_and_bounds() -> None:
    settings = IntentSettings()
    assert settings.ttl_s == 43200.0
    assert settings.scope == "latest_prompt"
    assert settings.host_match == "exact"
    assert settings.raise_on == {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    with pytest.raises(ValidationError):
        IntentSettings(ttl_s=0)


def test_intent_switches_accept_their_wider_values() -> None:
    wide = IntentSettings.model_validate(
        {
            "scope": "session",
            "host_match": "subdomains",
            "raise_on": ["read", "write", "send", "high_impact"],
        }
    )
    assert wide.scope == "session"
    assert wide.host_match == "subdomains"
    assert ImpactClass.READ in wide.raise_on


@pytest.mark.parametrize(
    "field",
    [
        {"raise_on": ["send"]},
        {"raise_on": ["high_impact", "write"]},
        {"raise_on": []},
        {"scope": "forever"},
        {"host_match": "suffix"},
    ],
)
def test_intent_switches_cannot_narrow(field: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IntentSettings.model_validate(field)


# --------------------------------------------------------------------------- ApprovalResult


@pytest.mark.parametrize(
    ("outcome", "code"), list(itertools.product(ApprovalOutcome, EscalationCode))
)
def test_result_code_must_belong_to_the_outcome(
    outcome: ApprovalOutcome, code: EscalationCode
) -> None:
    fields: dict[str, object] = {
        "outcome": outcome,
        "code": code,
        "channel": ApprovalChannelKind.ELICITATION,
        "basis": FINGERPRINT,
        "approval_ref": "0" * 32,
        "mode_revision": 0,
    }
    if code in ALLOWED_CODES[outcome]:
        ApprovalResult.model_validate(fields)
    else:
        with pytest.raises(ValidationError):
            ApprovalResult.model_validate(fields)


def test_every_code_belongs_to_exactly_one_outcome() -> None:
    owners = [outcome for outcome, codes in ALLOWED_CODES.items() for _ in codes]
    assert sorted(code for codes in ALLOWED_CODES.values() for code in codes) == sorted(
        EscalationCode
    )
    assert len(owners) == len(EscalationCode)


def test_approved_result_names_channel_and_basis() -> None:
    with pytest.raises(ValidationError):
        ApprovalResult(outcome=ApprovalOutcome.APPROVED, code=EscalationCode.APPROVED)
    with pytest.raises(ValidationError):
        ApprovalResult(
            outcome=ApprovalOutcome.APPROVED, code=EscalationCode.APPROVED, basis=FINGERPRINT
        )
    with pytest.raises(ValidationError, match="reference"):
        ApprovalResult(
            outcome=ApprovalOutcome.APPROVED,
            code=EscalationCode.APPROVED,
            basis=FINGERPRINT,
            channel=ApprovalChannelKind.ELICITATION,
        )


def test_pending_result_names_channel_and_reference() -> None:
    with pytest.raises(ValidationError):
        ApprovalResult(
            outcome=ApprovalOutcome.PENDING,
            code=EscalationCode.PENDING,
            channel=ApprovalChannelKind.TERMINAL,
        )


# --------------------------------------------------------------------------- ApprovalSubject


def test_subject_requires_an_escalate_decision() -> None:
    with pytest.raises(ValidationError):
        ApprovalSubject(
            call=make_call(), decision=make_decision(Verdict.ALLOW), descriptor_fingerprint=None
        )


def test_basis_ignores_the_call_id_and_reason_order() -> None:
    first = _subject(codes=("policy.ask", "guard.session_tainted"))
    retry = _subject(codes=("guard.session_tainted", "policy.ask", "policy.ask"))
    assert first.call.call_id != retry.call.call_id
    assert first.basis() == retry.basis()


@pytest.mark.parametrize(
    "change",
    [
        {"arguments": {"to": "b@example.com"}},
        {"arguments": {"to": "a@example.com", "cc": "c@example.com"}},
        {"fingerprint": "b" * 64},
        {"fingerprint": None},
        {"impact": ImpactClass.HIGH_IMPACT},
        {"impact": None},
        {"codes": ("policy.ask", "intent.destination_unmentioned")},
        {"tool": "send_sms"},
    ],
)
def test_basis_changes_with_anything_shown(change: dict[str, object]) -> None:
    assert _subject().basis() != _subject(**change).basis()  # type: ignore[arg-type]


def test_basis_refuses_non_json_arguments() -> None:
    with pytest.raises(ValueError, match=r"[Oo]ut of range float"):
        _subject(arguments={"amount": float("nan")}).basis()


# --------------------------------------------------------------------------- forms and events


@pytest.mark.parametrize(
    "fields",
    [
        {"approval_id": "short"},
        {"approval_id": "x" * 22 + "/"},
        {"field": "Code"},
        {"length": 3},
        {"message": ""},
    ],
)
def test_form_rejects_bad_fields(fields: dict[str, object]) -> None:
    base: dict[str, object] = {
        "approval_id": "A" * 22,
        "message": "Type the code.",
        "field": "code",
        "length": 6,
    }
    with pytest.raises(ValidationError):
        ApprovalForm.model_validate({**base, **fields})


def test_event_approval_fields_are_optional_and_bounded() -> None:
    base = {
        "timestamp": datetime.now(UTC),
        "session_id": "s",
        "event_type": EventType.CALL_CHECKED,
        "server_id": "fs",
        "verdict": Verdict.BLOCK,
        "layer": DecisionLayer.ESCALATION,
    }
    event = SecurityEvent.model_validate(base)
    assert event.approval_outcome is None
    assert event.intent_state is None
    SecurityEvent.model_validate({**base, "approval_ref": "0" * 32, "approval_wait_ms": 1.5})
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate({**base, "approval_ref": "not-a-ref"})


def test_route_request_intent_flag_defaults_to_false() -> None:
    assert RouteRequest.model_fields["intent_unmentioned"].default is False


# --------------------------------------------------------------------------- interim pipeline


def _pipeline(approver: FakeApprover) -> tuple[DefensePipeline, MemoryEventSink]:
    sink = MemoryEventSink()
    escalate = make_decision(Verdict.ESCALATE, code="policy.ask", impact=ImpactClass.SEND)
    pipeline = DefensePipeline(
        FakePolicy(call_result=escalate), FakeIdentityStore(), sink, approver=approver
    )
    return pipeline, sink


def test_subject_carries_the_listed_fingerprint_and_the_channel() -> None:
    approver = FakeApprover(ApprovalOutcome.APPROVED)
    pipeline, _ = _pipeline(approver)
    descriptor = make_descriptor("read_file")
    channel = FakeApprovalChannel()

    async def run() -> Decision:
        await pipeline.check_tools([descriptor], make_ctx())
        return await pipeline.check_call(make_call("read_file"), make_ctx(), channel=channel)

    decision = asyncio.run(run())
    assert decision.verdict is Verdict.ALLOW
    assert decision.approval is ApprovalOutcome.APPROVED
    assert approver.subjects[0].descriptor_fingerprint == descriptor.fingerprint()
    assert approver.channels == [channel]


def test_approval_for_another_basis_is_blocked_as_stale() -> None:
    other = _subject(tool="something_else")
    approver = FakeApprover(approval_result(ApprovalOutcome.APPROVED, other))
    pipeline, sink = _pipeline(approver)
    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert decision.verdict is Verdict.BLOCK
    assert decision.reasons[-1].code == "escalation.stale"
    assert sink.events[-1].verdict is Verdict.BLOCK


@pytest.mark.parametrize(
    ("result_outcome", "code"),
    [
        (ApprovalOutcome.PENDING, EscalationCode.PENDING),
        (ApprovalOutcome.DENIED, EscalationCode.PROMPT_LIMIT),
        (ApprovalOutcome.DENIED, EscalationCode.STALE),
        (ApprovalOutcome.UNAVAILABLE, EscalationCode.OVERSIZE),
    ],
)
def test_new_codes_block_and_mark_the_outcome(
    result_outcome: ApprovalOutcome, code: EscalationCode
) -> None:
    def build(subject: ApprovalSubject) -> ApprovalResult:
        return approval_result(
            result_outcome, subject, code=code, channel=ApprovalChannelKind.TERMINAL
        )

    class Approver(FakeApprover):
        async def request(self, subject, ctx, channel):  # type: ignore[no-untyped-def]
            return build(subject)

    pipeline, _ = _pipeline(Approver())
    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert decision.verdict is Verdict.BLOCK
    assert decision.layer is DecisionLayer.ESCALATION
    assert decision.approval is result_outcome
    assert decision.reasons[-1].code == code.value


def test_result_built_without_validation_fails_closed() -> None:
    forged = ApprovalResult.model_construct(
        outcome=ApprovalOutcome.APPROVED, code=EscalationCode.DENIED
    )
    pipeline, _ = _pipeline(FakeApprover(forged))
    decision = asyncio.run(pipeline.check_call(make_call(), make_ctx()))
    assert decision.verdict is Verdict.BLOCK
    assert [reason.code for reason in decision.reasons] == ["pipeline.internal_error"]
