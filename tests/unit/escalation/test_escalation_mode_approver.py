"""The approver under runtime approval modes (ADR-0011 section 1c, P4-00e E9).

Every entry, grant, queued question and result carries the mode revision; an applied change
or an expiry makes older consent stale and releases the form slot; budgets never reset.
"""

from __future__ import annotations

import asyncio

from escalation_fakes import (
    Channel,
    Clock,
    Recorder,
    accept,
    carried,
    make_ctx,
    make_policy,
    make_subject,
    right_answer,
)

from mcp_security_proxy.core import (
    ApprovalChannelKind,
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    EscalationCode,
    ImpactClass,
)
from mcp_security_proxy.escalation import ApprovalModeController, ElicitationApprover

INPUT = ApprovalChannelKind.INPUT_REQUIRED
TERMINAL = ApprovalChannelKind.TERMINAL
A, C = ApprovalOutcome, EscalationCode
SECURE, TERMINAL_ONLY, IN_CHAT = (
    ApprovalMode.SECURE,
    ApprovalMode.TERMINAL_ONLY,
    ApprovalMode.IN_CHAT,
)


def setup(
    policy: ApprovalModePolicy | None = None,
) -> tuple[ElicitationApprover, ApprovalModeController, Clock, Recorder]:
    clock, recorder = Clock(), Recorder()
    modes = ApprovalModeController(
        policy or make_policy(),
        record=recorder,
        session_id="proxy-session",
        server_id="proxy",
        clock=clock,
    )
    return ElicitationApprover(modes, clock=clock), modes, clock, recorder


def change(modes: ApprovalModeController, target: ApprovalMode, *, confirmed: bool = False) -> str:
    prepared = modes.prepare(target, expected_revision=modes.snapshot().revision)
    if prepared.prepared is None:
        return prepared.result
    return modes.commit(prepared.prepared.prepared_id, confirmed=confirmed).result


def run(coro: object) -> ApprovalResult:
    async def main() -> ApprovalResult:
        return await coro  # type: ignore[misc, no-any-return]

    return asyncio.run(main())


def expect(result: ApprovalResult, outcome: ApprovalOutcome, code: EscalationCode) -> None:
    assert (result.outcome, result.code) == (outcome, code)


def pending(approve: ElicitationApprover, **subject: object) -> tuple[ApprovalResult, Channel]:
    channel = Channel(INPUT)
    result = run(approve.request(make_subject(**subject), make_ctx(), channel))  # type: ignore[arg-type]
    return result, channel


def retry(approve: ElicitationApprover, channel: Channel, **subject: object) -> ApprovalResult:
    (form,) = channel.forms
    answer = Channel(INPUT, carried=carried(form.approval_id, right_answer(form)))
    return run(approve.request(make_subject(**subject), make_ctx(), answer))  # type: ignore[arg-type]


# --------------------------------------------------------------------------- revisions


def test_static_results_carry_revision_zero() -> None:
    approve = ElicitationApprover(ApprovalSettings())
    approved = run(approve.request(make_subject(), make_ctx(), Channel(answer=right_answer)))
    expect(approved, A.APPROVED, C.APPROVED)
    assert approved.mode_revision == 0
    first, _ = pending(approve)
    assert first.mode_revision == 0


def test_results_carry_the_current_revision() -> None:
    approve, modes, _, _ = setup(make_policy(TERMINAL_ONLY, downgrade="confirm"))
    assert change(modes, SECURE, confirmed=True) == "applied"
    result, channel = pending(approve)
    expect(result, A.PENDING, C.PENDING)
    assert result.mode_revision == 1
    approved = retry(approve, channel)
    expect(approved, A.APPROVED, C.APPROVED)
    assert approved.mode_revision == 1


def test_settings_follow_the_mode() -> None:
    approve, modes, _, _ = setup()
    assert change(modes, TERMINAL_ONLY) == "applied"
    channel = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []  # write calls no longer get a form
    assert approve._current_settings().mode is TERMINAL_ONLY


# --------------------------------------------------------------------------- stale consent


def test_a_pending_form_is_stale_after_a_transition_and_frees_the_slot() -> None:
    approve, modes, _, _ = setup()
    _, channel = pending(approve)
    assert approve._slot is not None
    assert change(modes, TERMINAL_ONLY) == "applied"
    assert approve._slot is None
    assert len(approve._table) == 0
    expect(retry(approve, channel), A.DENIED, C.STALE)


def test_an_open_handshake_form_is_withdrawn_by_a_transition() -> None:
    approve, modes, _, _ = setup()
    gate = asyncio.Event()  # the user never answers
    channel = Channel(answer=right_answer, gate=gate)

    async def main() -> ApprovalResult:
        task = asyncio.create_task(approve.request(make_subject(), make_ctx(), channel))
        while not channel.forms:
            await asyncio.sleep(0)
        assert change(modes, TERMINAL_ONLY) == "applied"
        return await asyncio.wait_for(task, 5)

    result = asyncio.run(main())
    expect(result, A.DENIED, C.STALE)
    assert result.mode_revision == 0
    assert approve._slot is None


def test_an_answer_arriving_after_a_transition_is_stale() -> None:
    approve, modes, _, _ = setup()

    def answer_then_switch(form: object) -> object:
        assert change(modes, TERMINAL_ONLY) == "applied"  # while the answer is in flight
        return right_answer(form)  # type: ignore[arg-type]

    channel = Channel(answer=answer_then_switch)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.DENIED, C.STALE)


def test_a_queued_question_is_stale_after_a_transition() -> None:
    approve, modes, _, _ = setup()
    pending(approve)  # holds the slot
    queued = Channel(answer=right_answer)

    async def main() -> ApprovalResult:
        task = asyncio.create_task(approve.request(make_subject(), make_ctx("s2"), queued))
        for _ in range(20):
            await asyncio.sleep(0)
        assert change(modes, TERMINAL_ONLY) == "applied"
        return await asyncio.wait_for(task, 5)

    expect(asyncio.run(main()), A.DENIED, C.STALE)
    assert queued.forms == []
    assert approve._questions.get("s2", 0) == 0


def test_lease_expiry_makes_consent_stale_before_the_answer() -> None:
    approve, modes, clock, _ = setup(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    first, channel = pending(approve, impact=ImpactClass.SEND)  # a form only in-chat allows
    expect(first, A.PENDING, C.PENDING)
    clock.advance(300)  # the lease ends; no timer has run
    expect(retry(approve, channel, impact=ImpactClass.SEND), A.DENIED, C.STALE)
    assert modes.snapshot().settings.mode is SECURE


def test_a_grant_is_stale_across_a_transition() -> None:
    approve, modes, clock, _ = setup()
    table = approve._table
    entry = table.create(
        session_id="session-1",
        revision=0,
        basis="a" * 64,
        code="ACE347",
        channel=TERMINAL,
        deadline=clock.now + 60,
    )
    assert table.grant(entry.approval_id, ttl_s=60, revision=0)
    assert change(modes, TERMINAL_ONLY) == "applied"
    assert (
        table.use_grant(session_id="session-1", revision=1, channel=TERMINAL, basis="a" * 64)
        is None
    )
    assert (
        table.use_grant(session_id="session-1", revision=0, channel=TERMINAL, basis="a" * 64)
        is None
    )


def test_a_result_is_bound_to_its_revision_for_the_dispatch_gate() -> None:
    approve, modes, _, _ = setup()
    approved = run(approve.request(make_subject(), make_ctx(), Channel(answer=right_answer)))
    expect(approved, A.APPROVED, C.APPROVED)
    assert approved.mode_revision is not None
    assert modes.dispatch_allowed(approved.mode_revision)
    assert change(modes, TERMINAL_ONLY) == "applied"
    assert not modes.dispatch_allowed(approved.mode_revision)


def test_a_noop_request_invalidates_nothing() -> None:
    approve, modes, _, _ = setup()
    _, channel = pending(approve)
    assert change(modes, SECURE) == "noop"
    expect(retry(approve, channel), A.APPROVED, C.APPROVED)


# --------------------------------------------------------------------------- budget and latch


def test_mode_churn_never_resets_the_budget() -> None:
    approve, modes, _, _ = setup(make_policy(TERMINAL_ONLY, downgrade="confirm", max_prompts=1))
    assert change(modes, SECURE, confirmed=True) == "applied"
    expect(
        run(approve.request(make_subject(), make_ctx(), Channel(answer=accept("XXXXXX")))),
        A.DENIED,
        C.DENIED,
    )
    for target in (TERMINAL_ONLY, IN_CHAT, SECURE):
        change(modes, target, confirmed=True)
    channel = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.DENIED, C.PROMPT_LIMIT)
    assert channel.forms == []


def test_a_stale_question_is_not_refunded() -> None:
    approve, modes, _, _ = setup(make_policy(SECURE, downgrade="confirm", max_prompts=1))
    _, channel = pending(approve)
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    expect(retry(approve, channel), A.DENIED, C.STALE)
    expect(pending(approve)[0], A.DENIED, C.PROMPT_LIMIT)


def test_an_audit_latch_stops_questions_and_answers() -> None:
    approve, modes, _, recorder = setup(make_policy(SECURE, downgrade="confirm"))
    _, channel = pending(approve)
    recorder.fail = True
    assert change(modes, IN_CHAT, confirmed=True) == "denied"  # unrecorded: not applied
    assert modes.snapshot().dispatch_blocked
    expect(retry(approve, channel), A.UNAVAILABLE, C.UNAVAILABLE)
    fresh = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), fresh)), A.UNAVAILABLE, C.UNAVAILABLE)
    assert fresh.forms == []


def test_an_expiry_with_a_failing_sink_still_revokes_and_latches() -> None:
    approve, modes, clock, recorder = setup(make_policy(SECURE, downgrade="confirm"))
    assert change(modes, IN_CHAT, confirmed=True) == "applied"
    _, channel = pending(approve, impact=ImpactClass.SEND)
    recorder.fail = True
    clock.advance(301)
    snap = modes.snapshot()
    assert snap.settings.mode is SECURE
    assert snap.dispatch_blocked
    assert len(approve._table) == 0
    expect(retry(approve, channel, impact=ImpactClass.SEND), A.UNAVAILABLE, C.UNAVAILABLE)
