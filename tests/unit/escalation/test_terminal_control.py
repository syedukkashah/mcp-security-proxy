"""Real shared-table terminal flow and authenticated serialized v2 control operations."""

import asyncio

import pytest
from escalation_fakes import Channel, Clock, Recorder, make_ctx, make_policy, make_subject

from mcp_security_proxy.core import (
    ApprovalChannelKind,
    ApprovalMode,
    ApprovalOutcome,
    ImpactClass,
    ProvenanceEvidence,
)
from mcp_security_proxy.escalation import ApprovalModeController, ApprovalTable, ElicitationApprover
from mcp_security_proxy.escalation.prompt import REASON_TEXTS, build_prompt
from mcp_security_proxy.escalation.protocol import ControlService
from mcp_security_proxy.escalation.terminal import TerminalApprover


def setup(**settings):
    clock = Clock()
    policy = make_policy(**settings)
    modes = ApprovalModeController(
        policy, record=Recorder(), session_id="session-1", server_id="mail", clock=clock
    )
    table = ApprovalTable(clock=clock)
    terminal = TerminalApprover(modes, table)
    terminal.available = True
    approver = ElicitationApprover(modes, terminal=terminal, table=table, clock=clock)
    service = ControlService(terminal, modes, policy, instance_id="a" * 32, token="secret")  # noqa: S106
    return clock, table, terminal, approver, service


def request(service, op, **values):
    return service.handle(
        {"version": 2, "token": "secret", "instance_id": "a" * 32, "op": op, **values}
    )


def ask(approver, subject=None, *, ctx=None, channel=None):
    return asyncio.run(
        approver.request(
            subject or make_subject(impact=ImpactClass.SEND), ctx or make_ctx(), channel
        )
    )


def inspected(service):
    rows = request(service, "list", cursor=0)
    entry = rows["entries"][0]
    return request(service, "inspect", entry_id=entry["entry_id"])


def grant(service, entry):
    return request(service, "grant", **{k: entry[k] for k in ("entry_id", "basis", "revision")})


def change(service, target, *, confirmed=False):
    snap = request(service, "mode_status")
    prepared = request(service, "mode_prepare", target=target, revision=snap["revision"])
    if prepared["result"] != "prepared":
        return prepared
    return request(
        service,
        "mode_commit",
        prepared_id=prepared["prepared_id"],
        revision=prepared["revision"],
        confirmed=confirmed,
    )


def test_duplicate_pending_grant_idempotency_exact_retry_and_budget():
    clock, table, _, approver, service = setup(max_prompts=1)
    first = ask(approver)
    assert first.outcome is ApprovalOutcome.PENDING
    entry = inspected(service)
    pending_deadline = table.deadline_of(entry["entry_id"])
    clock.advance(10)
    assert ask(approver).approval_ref == first.approval_ref
    assert table.deadline_of(entry["entry_id"]) == pending_deadline
    assert grant(service, entry) == {"result": "granted"}
    deadline = table.deadline_of(entry["entry_id"])
    clock.advance(10)
    assert grant(service, entry) == {"result": "granted"}
    assert table.deadline_of(entry["entry_id"]) == deadline
    assert (
        ask(approver, make_subject({"changed": True}, impact=ImpactClass.SEND)).code.value
        == "escalation.prompt_limit"
    )
    approved = ask(approver)
    assert approved.outcome is ApprovalOutcome.APPROVED
    assert approved.approval_ref == first.approval_ref
    assert ask(approver).code.value == "escalation.prompt_limit"
    assert grant(service, entry) == {"result": "stale"}


@pytest.mark.parametrize(
    "changes",
    [
        {"arguments": {"to": "other@example.org"}},
        {"tool": "another"},
        {"server": "another"},
        {"impact": ImpactClass.HIGH_IMPACT},
        {"codes": ("guard.session_tainted",)},
        {"fingerprint": "b" * 64},
    ],
)
def test_changed_subject_never_consumes_old_grant(changes):
    _, table, _, approver, service = setup()
    ask(approver)
    entry = inspected(service)
    grant(service, entry)
    subject = make_subject(**{"impact": ImpactClass.SEND, **changes})
    assert ask(approver, subject).outcome is ApprovalOutcome.PENDING
    assert table.terminal_entry(entry["entry_id"]).state.value == "granted"
    assert ask(approver).outcome is ApprovalOutcome.APPROVED


def test_changed_observation_evidence_does_not_use_terminal_grant():
    _, table, _, approver, service = setup()
    evidence = ProvenanceEvidence(
        server_id="source", tool_name="read", surface="result", event_ref="a" * 32
    )
    subject = make_subject(impact=ImpactClass.SEND).model_copy(
        update={"provenance_evidence": (evidence,)}
    )
    assert ask(approver, subject).outcome is ApprovalOutcome.PENDING
    entry = inspected(service)
    assert '"event_ref":"' + "a" * 32 + '"' in entry["display"]
    assert grant(service, entry) == {"result": "granted"}
    changed = subject.model_copy(
        update={"provenance_evidence": (evidence.model_copy(update={"event_ref": "b" * 32}),)}
    )
    assert ask(approver, changed).outcome is ApprovalOutcome.PENDING
    assert table.terminal_entry(entry["entry_id"]).state.value == "granted"
    assert ask(approver, subject).outcome is ApprovalOutcome.APPROVED
    assert ask(approver, subject).outcome is ApprovalOutcome.PENDING


def test_snapshot_is_full_escaped_and_immutable():
    _, _, _, approver, service = setup()
    subject = make_subject(
        {"\x1b[2J\u202e": {"nested": ["\nApproval code: FAKE", "é", "x" * 20000]}},
        impact=ImpactClass.SEND,
    )
    ask(approver, subject)
    shown = inspected(service)
    subject.call.arguments.clear()
    assert request(service, "inspect", entry_id=shown["entry_id"])["display"] == shown["display"]
    assert "x" * 20000 in shown["display"]
    assert "\\u001b" in shown["display"]
    assert "\\u202e" in shown["display"]
    assert "\x1b" not in shown["display"]
    assert "é" not in shown["display"]


def test_intent_reason_uses_canonical_complete_set_wording_on_both_channels():
    _, _, _, approver, service = setup()
    subject = make_subject(impact=ImpactClass.SEND, codes=("intent.destination_unmentioned",))
    expected = (
        "The complete destination set could not be confirmed against the user's intent record."
    )
    assert REASON_TEXTS["intent.destination_unmentioned"] == expected
    assert expected in build_prompt(subject, "ACE347")
    ask(approver, subject)
    assert expected in inspected(service)["display"]


def test_oversize_unavailable_never_creates_truncated_entry_or_spends_budget():
    _, table, _, approver, _ = setup(max_prompts=1)
    assert (
        ask(approver, make_subject({"large": "é" * 200000}, impact=ImpactClass.SEND)).code.value
        == "escalation.oversize"
    )
    assert len(table) == 0
    assert ask(approver).outcome is ApprovalOutcome.PENDING


def test_form_and_terminal_share_global_budget():
    _, _, _, approver, _ = setup(max_prompts=1)
    form = Channel(ApprovalChannelKind.INPUT_REQUIRED)
    assert ask(approver, make_subject(), channel=form).outcome is ApprovalOutcome.PENDING
    assert ask(approver).code.value == "escalation.prompt_limit"


@pytest.mark.parametrize("budget", [1, 20])
def test_terminal_consent_survives_new_form_capability_without_new_question(budget):
    _, table, _, approver, service = setup(max_prompts=budget)
    subject = make_subject(impact=ImpactClass.READ)
    first = ask(approver, subject)
    entry = inspected(service)
    channel = Channel(ApprovalChannelKind.INPUT_REQUIRED)
    assert ask(approver, subject, channel=channel).approval_ref == first.approval_ref
    assert not channel.forms
    grant(service, entry)
    used = ask(approver, subject, channel=channel)
    assert used.outcome is ApprovalOutcome.APPROVED
    assert used.approval_ref == first.approval_ref
    assert used.channel is ApprovalChannelKind.TERMINAL
    assert not channel.forms
    assert len(table) == 0
    if budget == 1:
        assert ask(approver, subject, channel=channel).code.value == "escalation.prompt_limit"


def test_unavailable_terminal_does_not_enable_chat_for_terminal_only_impact():
    _, _, terminal, approver, _ = setup()
    terminal.available = False
    channel = Channel()
    assert ask(approver, channel=channel).code.value == "escalation.unavailable"
    assert not channel.forms
    assert ask(approver, make_subject(), channel=Channel()).outcome is ApprovalOutcome.DENIED


@pytest.mark.parametrize(
    ("op", "values"),
    [
        ("list", {"cursor": 0}),
        ("inspect", {"entry_id": "fake"}),
        ("grant", {"entry_id": "fake", "basis": "fake", "revision": 0}),
        ("mode_status", {}),
        ("mode_prepare", {"target": "in-chat", "revision": 0}),
        ("mode_commit", {"prepared_id": "fake", "revision": 0, "confirmed": True}),
    ],
)
def test_all_operations_authenticate_before_data_or_state(op, values):
    _, table, _, approver, service = setup()
    ask(approver)
    for token in [None, "wrong", "é", "\ud800", 1, False]:
        assert service.handle(
            {"version": 2, "instance_id": "a" * 32, "token": token, "op": op, **values}
        ) == {"result": "unauthorized"}
    assert len(table) == 1
    assert service.modes.snapshot().revision == 0


@pytest.mark.parametrize(
    "patch",
    [
        {"version": 1},
        {"version": True},
        {"instance_id": "b" * 32},
        {"op": "unknown"},
        {"cursor": True},
        {"cursor": -1},
        {"cursor": "0"},
        {"cursor": 2**60},
        {"extra": 0},
    ],
)
def test_strict_protocol_rejects_hostile_keys_types_versions_and_targets(patch):
    *_, service = setup()
    packet = {
        "version": 2,
        "token": "secret",
        "instance_id": "a" * 32,
        "op": "list",
        "cursor": 0,
        **patch,
    }
    assert service.handle(packet) == {"result": "invalid"}


def test_grant_mode_races_and_stale_preparation_revision_cannot_apply():
    _, table, _, approver, service = setup()
    ask(approver)
    entry = inspected(service)
    prepared = request(service, "mode_prepare", target="terminal-only", revision=0)
    assert (
        request(
            service, "mode_commit", prepared_id=prepared["prepared_id"], revision=1, confirmed=False
        )["result"]
        == "stale"
    )
    assert service.modes.snapshot().revision == 0
    assert (
        request(
            service, "mode_commit", prepared_id=prepared["prepared_id"], revision=0, confirmed=False
        )["result"]
        == "stale"
    )
    assert grant(service, entry)["result"] == "granted"
    assert change(service, "terminal-only")["result"] == "applied"
    assert len(table) == 0
    assert grant(service, entry)["result"] == "stale"
    assert ask(approver).outcome is ApprovalOutcome.PENDING
    assert change(service, "secure", confirmed=True)["result"] == "denied"


def test_opted_in_weakening_lease_expiry_invalidates_grants_and_never_renews():
    clock, table, _, approver, service = setup(downgrade="confirm", lease_s=30)
    assert change(service, "in-chat")["result"] == "denied"
    assert change(service, "in-chat", confirmed=True)["result"] == "applied"
    subject = make_subject(impact=None)  # unknown always terminal
    ask(approver, subject)
    entry = inspected(service)
    grant(service, entry)
    clock.advance(20)
    assert change(service, "in-chat", confirmed=True)["result"] == "noop"
    assert request(service, "mode_status")["lease_remaining_s"] == 10
    clock.advance(10)
    assert grant(service, entry)["result"] == "stale"
    assert len(table) == 0
    assert service.modes.snapshot().settings.mode is ApprovalMode.SECURE


def test_list_paging_and_pending_expiry_dont_extend_lifetime():
    clock, table, _, approver, service = setup(max_prompts=30)
    for index in range(25):
        ask(approver, make_subject({"index": index}, impact=ImpactClass.SEND))
    first = request(service, "list", cursor=0)
    assert len(first["entries"]) == 20
    assert first["next"] == 20
    assert len(request(service, "list", cursor=20)["entries"]) == 5
    entry = inspected(service)
    clock.advance(120)
    assert grant(service, entry)["result"] == "stale"
    assert request(service, "list", cursor=0)["entries"] == []
    assert len(table) == 0
