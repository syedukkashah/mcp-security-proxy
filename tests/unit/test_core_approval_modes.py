"""Contract tests for the runtime approval-mode core types (ADR-0011 sections 1a-1d)."""

from __future__ import annotations

import asyncio
import itertools
from datetime import UTC, datetime
from typing import get_args

import pytest
from fakes import (
    FakeApprover,
    FakeIdentityStore,
    FakeModeSource,
    FakePolicy,
    make_call,
    make_ctx,
    make_decision,
)
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ApprovalChannelKind,
    ApprovalMode,
    ApprovalModeCode,
    ApprovalModePolicy,
    ApprovalModeSnapshot,
    ApprovalModeSource,
    ApprovalModeTelemetry,
    ApprovalOutcome,
    ApprovalOverrideField,
    ApprovalResult,
    ApprovalSettings,
    Decision,
    DecisionLayer,
    EscalationCode,
    EventType,
    ImpactClass,
    Reason,
    SecurityEvent,
    Verdict,
    resolve_approval_mode,
)
from mcp_security_proxy.pipeline import DefensePipeline, merge_decisions
from mcp_security_proxy.telemetry import MemoryEventSink

EGRESS = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
COMMON: dict[str, object] = {
    "terminal": True,
    "oversize": "terminal",
    "timeout_s": 120.0,
    "max_prompts": 20,
}
# The ADR-0011 section 1a table, written out independently of the implementation.
PRESETS: dict[ApprovalMode, dict[str, object]] = {
    ApprovalMode.SECURE: {"in_chat": True, "terminal_only": EGRESS, **COMMON},
    ApprovalMode.TERMINAL_ONLY: {"in_chat": False, "terminal_only": EGRESS, **COMMON},
    ApprovalMode.IN_CHAT: {"in_chat": True, "terminal_only": frozenset(), **COMMON},
}
FIELDS: tuple[str, ...] = get_args(ApprovalOverrideField)


def _override_value(field: str, startup: ApprovalMode) -> object:
    """A value for ``field`` that differs from the startup preset."""
    return {
        "in_chat": not PRESETS[startup]["in_chat"],
        "terminal": False,
        "terminal_only": frozenset({ImpactClass.WRITE, ImpactClass.SEND, ImpactClass.HIGH_IMPACT}),
        "oversize": "deny",
        "timeout_s": 30.0,
        "max_prompts": 5,
    }[field]


def _is_valid(values: dict[str, object]) -> bool:
    try:
        ApprovalSettings.model_validate(values)
    except ValidationError:
        return False
    return True


# --------------------------------------------------------------------------- settings and enums


def test_mode_values_match_the_adr() -> None:
    assert [mode.value for mode in ApprovalMode] == ["secure", "terminal-only", "in-chat"]


def test_control_codes_are_the_fixed_adr_list() -> None:
    assert {code.value for code in ApprovalModeCode} == {
        "approval.mode_started",
        "approval.mode_changed",
        "approval.mode_expired",
        "approval.mode_denied",
        "approval.mode_stale",
        "approval.mode_unchanged",
    }


def test_override_fields_are_the_six_existing_settings() -> None:
    assert set(FIELDS) == {
        "in_chat",
        "terminal",
        "terminal_only",
        "oversize",
        "timeout_s",
        "max_prompts",
    }


def test_settings_default_to_secure_deny_and_a_five_minute_lease() -> None:
    settings = ApprovalSettings()
    assert settings.mode is ApprovalMode.SECURE
    assert settings.runtime_downgrade == "deny"
    assert settings.mode_lease_s == 300
    # The defaults are exactly the secure preset.
    assert {field: getattr(settings, field) for field in FIELDS} == PRESETS[ApprovalMode.SECURE]


def test_settings_accept_the_new_values() -> None:
    settings = ApprovalSettings.model_validate(
        {"mode": "in-chat", "runtime_downgrade": "confirm", "mode_lease_s": 900}
    )
    assert settings.mode is ApprovalMode.IN_CHAT
    assert ApprovalSettings(mode_lease_s=30).mode_lease_s == 30


@pytest.mark.parametrize(
    "field",
    [
        {"mode": "off"},
        {"mode": "none"},
        {"mode": "allow"},
        {"runtime_downgrade": "allow"},
        {"runtime_downgrade": True},
        {"mode_lease_s": 29},
        {"mode_lease_s": 901},
        {"mode_lease_s": 0},
        {"mode_lease_s": 300.5},
        {"mode_lease_s": float("inf")},
    ],
)
def test_settings_reject_bad_mode_values(field: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ApprovalSettings.model_validate(field)


# --------------------------------------------------------------------------- policy and resolver


def test_policy_defaults_to_no_explicit_fields() -> None:
    policy = ApprovalModePolicy(startup=ApprovalSettings())
    assert policy.explicit_fields == frozenset()


@pytest.mark.parametrize("field", FIELDS)
def test_policy_rejects_a_preset_change_not_marked_explicit(field: str) -> None:
    startup = ApprovalSettings.model_validate(
        {**PRESETS[ApprovalMode.SECURE], field: _override_value(field, ApprovalMode.SECURE)}
    )
    with pytest.raises(ValidationError, match="not an explicit field"):
        ApprovalModePolicy(startup=startup)
    assert ApprovalModePolicy(startup=startup, explicit_fields=frozenset({field})).startup == (
        startup
    )


def test_policy_rejects_an_unknown_explicit_field() -> None:
    with pytest.raises(ValidationError):
        ApprovalModePolicy.model_validate(
            {"startup": ApprovalSettings(), "explicit_fields": ["mode_lease_s"]}
        )


@pytest.mark.parametrize("target", list(ApprovalMode))
def test_presets_match_the_adr_table(target: ApprovalMode) -> None:
    resolved = resolve_approval_mode(ApprovalModePolicy(startup=ApprovalSettings()), target)
    assert {field: getattr(resolved, field) for field in FIELDS} == PRESETS[target]
    assert resolved.mode is target


@pytest.mark.parametrize("startup_mode", list(ApprovalMode))
@pytest.mark.parametrize("target", list(ApprovalMode))
@pytest.mark.parametrize("controls", [("deny", 300), ("confirm", 30), ("confirm", 900)])
def test_every_mode_and_override_combination(
    startup_mode: ApprovalMode, target: ApprovalMode, controls: tuple[str, int]
) -> None:
    downgrade, lease = controls
    checked = 0
    for size in range(len(FIELDS) + 1):
        for explicit in itertools.combinations(FIELDS, size):
            values = dict(PRESETS[startup_mode])
            values.update({field: _override_value(field, startup_mode) for field in explicit})
            values.update(mode=startup_mode, runtime_downgrade=downgrade, mode_lease_s=lease)
            if not _is_valid(values):
                continue  # not a startup policy the proxy could have loaded
            policy = ApprovalModePolicy(
                startup=ApprovalSettings.model_validate(values),
                explicit_fields=frozenset(explicit),
            )
            expected = dict(PRESETS[target])
            expected.update({field: values[field] for field in explicit})
            expected.update(mode=target, runtime_downgrade=downgrade, mode_lease_s=lease)
            if not _is_valid(expected):
                # An invalid alternative is unavailable: the resolver refuses it.
                with pytest.raises(ValidationError, match="in_chat or terminal"):
                    resolve_approval_mode(policy, target)
                continue
            resolved = resolve_approval_mode(policy, target)
            assert resolved == ApprovalSettings.model_validate(expected)
            checked += 1
    assert checked > 0


@pytest.mark.parametrize("startup_mode", list(ApprovalMode))
def test_resolving_the_startup_mode_is_a_no_op(startup_mode: ApprovalMode) -> None:
    for size in range(len(FIELDS) + 1):
        for explicit in itertools.combinations(FIELDS, size):
            values = dict(PRESETS[startup_mode])
            values.update({field: _override_value(field, startup_mode) for field in explicit})
            values.update(mode=startup_mode, runtime_downgrade="confirm", mode_lease_s=120)
            if not _is_valid(values):
                continue
            policy = ApprovalModePolicy(
                startup=ApprovalSettings.model_validate(values),
                explicit_fields=frozenset(explicit),
            )
            assert resolve_approval_mode(policy, startup_mode) == policy.startup


def test_explicit_oversize_deny_persists_in_every_mode() -> None:
    # The ADR-0011 / P4-00e E2 example: no mode can restore terminal fallback for oversize.
    policy = ApprovalModePolicy(
        startup=ApprovalSettings(oversize="deny"), explicit_fields=frozenset({"oversize"})
    )
    for target in ApprovalMode:
        assert resolve_approval_mode(policy, target).oversize == "deny"


def test_explicit_terminal_only_persists_in_in_chat_mode() -> None:
    policy = ApprovalModePolicy(
        startup=ApprovalSettings(), explicit_fields=frozenset({"terminal_only"})
    )
    resolved = resolve_approval_mode(policy, ApprovalMode.IN_CHAT)
    assert resolved.terminal_only == EGRESS
    assert resolved.mode is ApprovalMode.IN_CHAT


def test_an_omitted_field_follows_the_target_preset() -> None:
    # A default filled in by validation is not an override: in-chat clears terminal_only.
    policy = ApprovalModePolicy(startup=ApprovalSettings())
    assert resolve_approval_mode(policy, ApprovalMode.IN_CHAT).terminal_only == frozenset()


def test_an_invalid_alternative_is_unavailable_not_a_startup_failure() -> None:
    # terminal = false at startup is valid in secure mode; terminal-only would leave no channel.
    policy = ApprovalModePolicy(
        startup=ApprovalSettings(terminal=False), explicit_fields=frozenset({"terminal"})
    )
    assert resolve_approval_mode(policy, ApprovalMode.IN_CHAT).terminal is False
    with pytest.raises(ValueError, match="in_chat or terminal"):
        resolve_approval_mode(policy, ApprovalMode.TERMINAL_ONLY)


@pytest.mark.parametrize("target", ["off", "allow", "SECURE", "", "terminal_only"])
def test_unknown_target_text_is_rejected(target: str) -> None:
    policy = ApprovalModePolicy(startup=ApprovalSettings())
    with pytest.raises(ValueError, match="is not a valid ApprovalMode"):
        resolve_approval_mode(policy, target)  # type: ignore[arg-type]


def test_resolver_keeps_the_startup_runtime_controls() -> None:
    policy = ApprovalModePolicy(
        startup=ApprovalSettings(
            mode=ApprovalMode.TERMINAL_ONLY,
            in_chat=False,
            runtime_downgrade="confirm",
            mode_lease_s=45,
        )
    )
    for target in ApprovalMode:
        resolved = resolve_approval_mode(policy, target)
        assert (resolved.runtime_downgrade, resolved.mode_lease_s) == ("confirm", 45)
    # The startup policy itself is untouched.
    assert policy.startup.mode is ApprovalMode.TERMINAL_ONLY


# --------------------------------------------------------------------------- snapshot and source


def test_snapshot_defaults_have_no_lease_and_open_dispatch() -> None:
    snapshot = ApprovalModeSnapshot(settings=ApprovalSettings(), revision=0, custom=False)
    assert snapshot.fallback is None
    assert snapshot.lease_remaining_s is None
    assert snapshot.dispatch_blocked is False


def test_snapshot_lease_has_both_fallback_and_remaining_time() -> None:
    weaker = ApprovalSettings(mode=ApprovalMode.IN_CHAT, terminal_only=frozenset())
    leased = ApprovalModeSnapshot(
        settings=weaker,
        revision=3,
        custom=False,
        fallback=ApprovalSettings(),
        lease_remaining_s=0,
    )
    assert leased.lease_remaining_s == 0
    with pytest.raises(ValidationError, match="both a fallback"):
        ApprovalModeSnapshot(settings=weaker, revision=3, custom=False, fallback=ApprovalSettings())
    with pytest.raises(ValidationError, match="both a fallback"):
        ApprovalModeSnapshot(settings=weaker, revision=3, custom=False, lease_remaining_s=10)


@pytest.mark.parametrize(
    "field",
    [{"revision": -1}, {"lease_remaining_s": -1}, {"lease_remaining_s": 901}, {"extra": 1}],
)
def test_snapshot_rejects_bad_values(field: dict[str, object]) -> None:
    base: dict[str, object] = {
        "settings": ApprovalSettings(),
        "revision": 0,
        "custom": False,
        "fallback": ApprovalSettings(),
        "lease_remaining_s": 5,
    }
    with pytest.raises(ValidationError):
        ApprovalModeSnapshot.model_validate({**base, **field})


def test_snapshot_is_immutable() -> None:
    snapshot = ApprovalModeSnapshot(settings=ApprovalSettings(), revision=0, custom=False)
    with pytest.raises(ValidationError):
        snapshot.revision = 1  # type: ignore[misc]


def test_a_static_source_satisfies_the_protocol() -> None:
    class StaticSource:
        def snapshot(self) -> ApprovalModeSnapshot:
            return ApprovalModeSnapshot(settings=ApprovalSettings(), revision=0, custom=False)

    source: ApprovalModeSource = StaticSource()
    assert source.snapshot().revision == 0


# --------------------------------------------------------------------------- revision binding

BASIS = "b" * 64
REF = "c" * 32
_CODES = {
    ApprovalOutcome.APPROVED: EscalationCode.APPROVED,
    ApprovalOutcome.PENDING: EscalationCode.PENDING,
    ApprovalOutcome.DENIED: EscalationCode.DENIED,
    ApprovalOutcome.TIMEOUT: EscalationCode.TIMEOUT,
    ApprovalOutcome.UNAVAILABLE: EscalationCode.UNAVAILABLE,
}


def _result(outcome: ApprovalOutcome, **fields: object) -> ApprovalResult:
    values: dict[str, object] = {
        "outcome": outcome,
        "code": _CODES[outcome],
        "channel": ApprovalChannelKind.TERMINAL,
        "basis": BASIS,
        "approval_ref": REF,
        **fields,
    }
    return ApprovalResult.model_validate(values)


@pytest.mark.parametrize("outcome", [ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING])
def test_approved_and_pending_results_name_their_mode_revision(outcome: ApprovalOutcome) -> None:
    with pytest.raises(ValidationError, match="mode revision"):
        _result(outcome)
    assert _result(outcome, mode_revision=0).mode_revision == 0
    assert _result(outcome, mode_revision=7).mode_revision == 7
    with pytest.raises(ValidationError):
        _result(outcome, mode_revision=-1)


@pytest.mark.parametrize(
    "outcome", [ApprovalOutcome.DENIED, ApprovalOutcome.TIMEOUT, ApprovalOutcome.UNAVAILABLE]
)
def test_other_results_need_no_mode_revision(outcome: ApprovalOutcome) -> None:
    assert ApprovalResult(outcome=outcome, code=_CODES[outcome]).mode_revision is None


def _decision(
    approval: ApprovalOutcome | None, revision: int | None, verdict: Verdict | None = None
) -> Decision:
    if verdict is None:
        verdict = Verdict.ALLOW if approval is ApprovalOutcome.APPROVED else Verdict.BLOCK
    return Decision(
        verdict=verdict,
        layer=DecisionLayer.ESCALATION,
        reasons=(Reason(code="escalation.fixed", message="Fixed."),),
        approval=approval,
        approval_mode_revision=revision,
    )


@pytest.mark.parametrize("approval", [None, *ApprovalOutcome])
def test_decision_revision_only_alongside_approved_or_pending(
    approval: ApprovalOutcome | None,
) -> None:
    assert _decision(approval, None).approval_mode_revision is None
    if approval in (ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING):
        assert _decision(approval, 4).approval_mode_revision == 4
    else:
        with pytest.raises(ValidationError, match="mode revision"):
            _decision(approval, 4)


def test_decision_rejects_a_negative_revision() -> None:
    with pytest.raises(ValidationError):
        _decision(ApprovalOutcome.APPROVED, -1)


@pytest.mark.parametrize("verdict", [Verdict.ALLOW, Verdict.ESCALATE])
def test_a_revision_cannot_turn_a_pending_block_into_allow(verdict: Verdict) -> None:
    assert _decision(ApprovalOutcome.PENDING, 0).verdict is Verdict.BLOCK
    with pytest.raises(ValidationError, match="every other outcome blocks"):
        _decision(ApprovalOutcome.PENDING, 0, verdict)


def test_merge_drops_the_revision_with_the_approval() -> None:
    approved = _decision(ApprovalOutcome.APPROVED, 2)
    block = make_decision(Verdict.BLOCK, layer=DecisionLayer.GUARD)
    merged = merge_decisions(approved, block)
    assert merged.verdict is Verdict.BLOCK
    assert merged.approval is None
    assert merged.approval_mode_revision is None
    pending = merge_decisions(_decision(ApprovalOutcome.PENDING, 3))
    assert (pending.approval, pending.approval_mode_revision) == (None, None)


class _RevisionApprover(FakeApprover):
    """Returns a fixed outcome for the subject asked about, at mode revision ``revision``."""

    def __init__(
        self, result_outcome: ApprovalOutcome, revision: int, basis: str | None = None
    ) -> None:
        super().__init__(result_outcome)
        self.result_outcome = result_outcome
        self.revision = revision
        self.basis = basis

    async def request(self, subject, ctx, channel):  # type: ignore[no-untyped-def]
        approved = self.result_outcome is ApprovalOutcome.APPROVED
        return ApprovalResult(
            outcome=self.result_outcome,
            code=_CODES[self.result_outcome],
            channel=ApprovalChannelKind.TERMINAL,
            basis=(self.basis or subject.basis()) if approved else None,
            approval_ref=None if self.result_outcome is ApprovalOutcome.DENIED else REF,
            mode_revision=self.revision,
        )


def _check(approver: FakeApprover) -> Decision:
    escalate = make_decision(Verdict.ESCALATE, code="policy.ask", impact=ImpactClass.SEND)
    pipeline = DefensePipeline(
        FakePolicy(call_result=escalate),
        FakeIdentityStore(),
        MemoryEventSink(),
        approver=approver,
        mode_source=FakeModeSource(5),  # the approvers here answer at revision 5
    )
    return asyncio.run(pipeline.check_call(make_call(), make_ctx()))


@pytest.mark.parametrize("outcome", [ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING])
def test_pipeline_copies_the_revision_for_approved_and_pending(outcome: ApprovalOutcome) -> None:
    decision = _check(_RevisionApprover(outcome, 5))
    assert decision.approval is outcome
    assert decision.approval_mode_revision == 5


def test_pipeline_records_no_revision_for_a_denial() -> None:
    decision = _check(_RevisionApprover(ApprovalOutcome.DENIED, 5))
    assert decision.verdict is Verdict.BLOCK
    assert decision.approval is ApprovalOutcome.DENIED
    assert decision.approval_mode_revision is None


def test_pipeline_records_no_revision_for_a_stale_approval() -> None:
    decision = _check(_RevisionApprover(ApprovalOutcome.APPROVED, 5, basis=BASIS))
    assert decision.verdict is Verdict.BLOCK
    assert decision.reasons[-1].code == "escalation.stale"
    assert decision.approval_mode_revision is None


def test_pipeline_blocks_an_approval_without_a_revision() -> None:
    forged = ApprovalResult.model_construct(
        outcome=ApprovalOutcome.APPROVED,
        code=EscalationCode.APPROVED,
        channel=ApprovalChannelKind.TERMINAL,
        basis=BASIS,
        approval_ref=REF,
        wait_ms=0.0,
        mode_revision=None,
    )
    decision = _check(FakeApprover(forged))
    assert decision.verdict is Verdict.BLOCK
    assert [reason.code for reason in decision.reasons] == ["pipeline.internal_error"]


# --------------------------------------------------------------------------- control events


def _telemetry(revision: int = 0, **fields: object) -> ApprovalModeTelemetry:
    return ApprovalModeTelemetry.model_validate(
        {"settings": ApprovalSettings(), "revision": revision, "custom": False, **fields}
    )


def _control(**fields: object) -> SecurityEvent:
    values: dict[str, object] = {
        "timestamp": datetime.now(UTC),
        "session_id": "proxy-session",
        "event_type": EventType.APPROVAL_MODE_CONTROL,
        "server_id": "fs",
        "verdict": Verdict.ALLOW,
        "layer": DecisionLayer.ESCALATION,
        "reason_codes": (ApprovalModeCode.CHANGED.value,),
        "approval_mode": _telemetry(1),
        "approval_mode_previous": _telemetry(0),
        "approval_mode_action": "tighten",
        "approval_mode_result": "applied",
        **fields,
    }
    return SecurityEvent.model_validate(values)


def test_control_event_type_value() -> None:
    assert EventType.APPROVAL_MODE_CONTROL.value == "approval_mode_control"


def test_telemetry_lease_has_both_fallback_and_remaining_time() -> None:
    leased = _telemetry(2, fallback_mode=ApprovalMode.SECURE, lease_remaining_s=300)
    assert leased.fallback_mode is ApprovalMode.SECURE
    with pytest.raises(ValidationError, match="both a fallback mode"):
        _telemetry(2, fallback_mode=ApprovalMode.SECURE)
    with pytest.raises(ValidationError, match="both a fallback mode"):
        _telemetry(2, lease_remaining_s=300)
    for bad in ({"revision": -1}, {"lease_remaining_s": 901, "fallback_mode": "secure"}):
        with pytest.raises(ValidationError):
            _telemetry(**bad)  # type: ignore[arg-type]


def test_startup_event_is_applied_without_a_previous_mode() -> None:
    event = _control(
        reason_codes=(ApprovalModeCode.STARTED.value,),
        approval_mode=_telemetry(0),
        approval_mode_previous=None,
        approval_mode_action="startup",
    )
    assert event.approval_mode is not None
    with pytest.raises(ValidationError, match="startup mode is applied"):
        _control(approval_mode_action="startup")  # carries a previous mode
    for result in ("denied", "noop"):
        verdict = Verdict.BLOCK if result == "denied" else Verdict.ALLOW
        with pytest.raises(ValidationError, match="startup mode is applied"):
            _control(
                approval_mode_action="startup",
                approval_mode_previous=None,
                approval_mode_result=result,
                verdict=verdict,
            )


@pytest.mark.parametrize("action", ["tighten", "relax", "expire", "request"])
def test_applied_transition_records_the_previous_mode(action: str) -> None:
    assert _control(approval_mode_action=action).approval_mode_previous is not None
    with pytest.raises(ValidationError, match="records the previous mode"):
        _control(approval_mode_action=action, approval_mode_previous=None)


@pytest.mark.parametrize("result", ["denied", "noop"])
def test_denied_and_noop_requests_may_omit_the_previous_mode(result: str) -> None:
    verdict = Verdict.BLOCK if result == "denied" else Verdict.ALLOW
    event = _control(
        approval_mode_action="request",
        approval_mode_result=result,
        approval_mode_previous=None,
        verdict=verdict,
    )
    assert event.approval_mode_previous is None


@pytest.mark.parametrize(
    ("result", "verdict"),
    [
        ("applied", Verdict.BLOCK),
        ("noop", Verdict.BLOCK),
        ("denied", Verdict.ALLOW),
        ("applied", Verdict.ESCALATE),
        ("denied", Verdict.ESCALATE),
    ],
)
def test_control_verdict_follows_the_request_result(result: str, verdict: Verdict) -> None:
    with pytest.raises(ValidationError, match="denied mode request blocks"):
        _control(approval_mode_result=result, verdict=verdict)


@pytest.mark.parametrize(
    "missing", ["approval_mode", "approval_mode_action", "approval_mode_result"]
)
def test_control_event_requires_mode_action_and_result(missing: str) -> None:
    with pytest.raises(ValidationError, match="mode, action and result"):
        _control(**{missing: None})


@pytest.mark.parametrize("field", [{"tool_name": "send_mail"}, {"layer": DecisionLayer.POLICY}])
def test_control_event_has_escalation_layer_and_no_tool(field: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="layer escalation and no tool name"):
        _control(**field)


@pytest.mark.parametrize(
    "field",
    [
        {"approval_mode_previous": _telemetry(0)},
        {"approval_mode_action": "tighten"},
        {"approval_mode_result": "applied"},
    ],
)
@pytest.mark.parametrize(
    "event_type", [EventType.TOOLS_CHECKED, EventType.CALL_CHECKED, EventType.RESULT_CHECKED]
)
def test_only_control_events_record_a_mode_change(
    event_type: EventType, field: dict[str, object]
) -> None:
    cleared: dict[str, object] = {
        "event_type": event_type,
        "approval_mode": None,
        "approval_mode_previous": None,
        "approval_mode_action": None,
        "approval_mode_result": None,
    }
    with pytest.raises(ValidationError, match="only an approval_mode_control event"):
        _control(**{**cleared, **field})


def test_call_event_carries_the_final_check_snapshot() -> None:
    event = _control(
        event_type=EventType.CALL_CHECKED,
        tool_name="send_mail",
        reason_codes=("escalation.approved",),
        approval_mode=_telemetry(4),
        approval_mode_previous=None,
        approval_mode_action=None,
        approval_mode_result=None,
    )
    assert event.approval_mode is not None
    assert event.approval_mode.revision == 4


@pytest.mark.parametrize("event_type", [EventType.TOOLS_CHECKED, EventType.RESULT_CHECKED])
def test_tool_and_result_events_carry_no_mode(event_type: EventType) -> None:
    with pytest.raises(ValidationError, match="only call and mode control events"):
        _control(
            event_type=event_type,
            approval_mode_previous=None,
            approval_mode_action=None,
            approval_mode_result=None,
        )


def test_existing_events_need_no_mode_fields() -> None:
    event = SecurityEvent(
        timestamp=datetime.now(UTC),
        session_id="s",
        event_type=EventType.CALL_CHECKED,
        server_id="fs",
        verdict=Verdict.BLOCK,
        layer=DecisionLayer.POLICY,
    )
    assert event.approval_mode is None
    assert event.schema_version == 1


@pytest.mark.parametrize("action", ["off", "allow", ""])
def test_control_event_rejects_unknown_actions(action: str) -> None:
    with pytest.raises(ValidationError):
        _control(approval_mode_action=action)


def test_control_event_round_trips_through_json() -> None:
    event = _control(
        approval_mode=_telemetry(3, fallback_mode=ApprovalMode.SECURE, lease_remaining_s=120),
        approval_mode_action="relax",
    )
    assert SecurityEvent.model_validate_json(event.model_dump_json()) == event
