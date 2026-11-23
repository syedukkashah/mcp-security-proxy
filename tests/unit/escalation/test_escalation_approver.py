"""The approvers (ADR-0011 sections 4-7, P4-00d D3-D9): the state machine as a table, routing,
the form slot and the question budget."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from escalation_fakes import (
    Channel,
    Clock,
    accept,
    carried,
    code_of,
    make_ctx,
    make_subject,
    right_answer,
)
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannelKind,
    ApprovalModeSnapshot,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    ApprovalSubject,
    DecisionContext,
    EscalationCode,
    ImpactClass,
)
from mcp_security_proxy.escalation import DenyApprover, ElicitationApprover
from mcp_security_proxy.escalation.prompt import MAX_VALUE_CHARS

ELICIT = ApprovalChannelKind.ELICITATION
INPUT = ApprovalChannelKind.INPUT_REQUIRED
A = ApprovalOutcome
C = EscalationCode


def run(coro: Awaitable[ApprovalResult]) -> ApprovalResult:
    async def main() -> ApprovalResult:
        return await coro

    return asyncio.run(main())


def approver(
    clock: Callable[[], float] | None = None,
    fallback: Any = None,
    **settings: Any,
) -> ElicitationApprover:
    """An approver with ``settings``; ``fallback`` stands in for the terminal channel."""
    return ElicitationApprover(
        ApprovalSettings(**settings), clock=clock or Clock(), terminal=fallback
    )


def fixed(settings: ApprovalSettings) -> ApprovalModeSnapshot:
    return ApprovalModeSnapshot(settings=settings, revision=0, custom=False)


def expect(result: ApprovalResult, outcome: ApprovalOutcome, code: EscalationCode) -> None:
    assert (result.outcome, result.code) == (outcome, code)


def decline(_: object) -> ApprovalAnswer:
    return ApprovalAnswer(action="decline")


def cancel(_: object) -> ApprovalAnswer:
    return ApprovalAnswer(action="cancel")


def wrong_code(form: Any) -> ApprovalAnswer:
    code = code_of(form)
    return accept("AAAAAA" if code != "AAAAAA" else "CCCCCC")


class RecordingTerminal:
    """A stand-in for the P4-01c terminal channel; reserves a question as a new entry would."""

    def __init__(self, outcome: ApprovalOutcome = A.PENDING, *, error: Exception | None = None):
        self.outcome = outcome
        self.error = error
        self.calls: list[bool] = []

    async def request(
        self,
        subject: ApprovalSubject,
        ctx: DecisionContext,
        *,
        basis: str,
        oversize: bool,
        mode_revision: int,
        reserve_question: Callable[[], bool],
    ) -> ApprovalResult:
        assert basis == subject.basis()
        self.calls.append(oversize)
        if self.error is not None:
            raise self.error
        if not reserve_question():
            return ApprovalResult(outcome=A.DENIED, code=C.PROMPT_LIMIT)
        return ApprovalResult(
            outcome=self.outcome,
            code=C.PENDING,
            channel=ApprovalChannelKind.TERMINAL,
            approval_ref="f" * 32,
            mode_revision=mode_revision,
        )


# --------------------------------------------------------------------------- handshake era

APPROVING: dict[str, Callable[[Any], object]] = {
    "approve": right_answer,
    "approve, lower case and ASCII spaces": lambda f: accept(f" \t{code_of(f).lower()}\r\n"),
}
DENYING: dict[str, Callable[[Any], object]] = {
    "wrong code": wrong_code,
    "empty code": lambda f: accept(""),
    "over-long code": lambda f: accept(code_of(f) + "A"),
    "very long code": lambda f: accept(code_of(f) * 50),
    "code with a no-break space": lambda f: accept(chr(0xA0) + code_of(f)),
    "code as a number": lambda f: accept(347347),
    "accept without content": lambda f: ApprovalAnswer(action="accept"),
    "accept with empty content": lambda f: ApprovalAnswer(action="accept", content={}),
    "extra fields": lambda f: accept(code_of(f), confirm=True),
    "wrong field": lambda f: ApprovalAnswer(action="accept", content={"code": code_of(f)}),
    "decline": decline,
    "cancel": cancel,
    "decline carrying the code": lambda f: ApprovalAnswer(
        action="decline", content={"approval_code": code_of(f)}
    ),
    "no answer": lambda f: None,
    "not an answer": lambda f: {"action": "accept", "content": {"approval_code": code_of(f)}},
}
ELICITATION_TABLE = [(name, fn, A.APPROVED, C.APPROVED) for name, fn in APPROVING.items()] + [
    (name, fn, A.DENIED, C.DENIED) for name, fn in DENYING.items()
]


@pytest.mark.parametrize(
    ("answer", "outcome", "code"),
    [row[1:] for row in ELICITATION_TABLE],
    ids=[row[0] for row in ELICITATION_TABLE],
)
def test_elicitation_state_machine(
    answer: Callable[[Any], object], outcome: ApprovalOutcome, code: EscalationCode
) -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    channel = Channel(ELICIT, answer=answer)
    subject = make_subject()
    result = run(approve.request(subject, make_ctx(), channel))
    expect(result, outcome, code)
    assert result.channel is ELICIT
    assert result.approval_ref is not None
    (form,) = channel.forms
    assert (form.field, form.length) == ("approval_code", 6)
    assert result.basis == (subject.basis() if outcome is A.APPROVED else None)
    assert len(approve._table) == 0  # the entry was used once, whatever the answer
    assert approve._slot is None
    assert terminal.calls == []  # never a second question on another channel


def test_elicitation_delivery_failure_is_unavailable_and_counts() -> None:
    approve = approver(max_prompts=1)
    channel = Channel(error=RuntimeError("transport"))
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.UNAVAILABLE)
    assert len(approve._table) == 0
    assert approve._slot is None
    retry = run(approve.request(make_subject(), make_ctx(), Channel(answer=right_answer)))
    expect(retry, A.DENIED, C.PROMPT_LIMIT)


def test_elicitation_timeout_never_falls_back() -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal, timeout_s=0.05)
    channel = Channel(hang=True)
    result = run(approve.request(make_subject(), make_ctx(), channel))
    expect(result, A.TIMEOUT, C.TIMEOUT)
    assert result.approval_ref is not None
    assert len(channel.forms) == 1
    assert len(approve._table) == 0
    assert approve._slot is None
    assert terminal.calls == []


def test_cancelling_the_call_withdraws_the_form_and_frees_the_slot() -> None:
    approve = approver()
    channel = Channel(hang=True)

    async def main() -> None:
        task = asyncio.create_task(approve.request(make_subject(), make_ctx(), channel))
        while not channel.forms:
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert len(approve._table) == 0
    assert approve._slot is None


def test_wait_ms_measures_the_wait() -> None:
    clock = Clock()
    approve = approver(clock)

    def slow(form: Any) -> ApprovalAnswer:
        clock.advance(2.5)
        return right_answer(form)

    result = run(approve.request(make_subject(), make_ctx(), Channel(answer=slow)))
    expect(result, A.APPROVED, C.APPROVED)
    assert result.wait_ms == pytest.approx(2500.0)


def test_arguments_are_snapshotted_before_the_wait() -> None:
    approve = approver()
    subject = make_subject({"to": "a@example.org"})
    original = subject.basis()

    def mutate_then_answer(form: Any) -> ApprovalAnswer:
        subject.call.arguments["to"] = "attacker@example.net"
        return right_answer(form)

    channel = Channel(answer=mutate_then_answer)
    result = run(approve.request(subject, make_ctx(), channel))
    expect(result, A.APPROVED, C.APPROVED)
    assert result.basis == original  # what was shown, not the mutated call
    assert "attacker" not in channel.forms[0].message
    assert subject.basis() != original  # the pipeline's re-check will see it as stale


# --------------------------------------------------------------------------- modern era


def _pending(
    approve: ElicitationApprover, subject: ApprovalSubject, ctx: DecisionContext | None = None
) -> tuple[ApprovalResult, Channel]:
    channel = Channel(INPUT)
    result = run(approve.request(subject, ctx or make_ctx(), channel))
    return result, channel


def _retry(
    approve: ElicitationApprover,
    subject: ApprovalSubject,
    approval_id: str,
    answer: ApprovalAnswer,
    *,
    kind: ApprovalChannelKind = INPUT,
    session: str = "session-1",
) -> ApprovalResult:
    channel = Channel(kind, carried=carried(approval_id, answer))
    result = run(approve.request(subject, make_ctx(session), channel))
    assert channel.forms == []  # a carried answer never opens another form
    return result


def test_input_required_pending_then_approved_once() -> None:
    approve = approver()
    subject = make_subject()
    first, channel = _pending(approve, subject)
    expect(first, A.PENDING, C.PENDING)
    assert first.channel is INPUT
    (form,) = channel.forms
    assert first.approval_ref is not None
    assert first.approval_ref != form.approval_id
    assert approve._slot == form.approval_id  # the slot is held while the form is pending
    approved = _retry(approve, subject, form.approval_id, right_answer(form))
    expect(approved, A.APPROVED, C.APPROVED)
    assert approved.basis == subject.basis()
    assert approved.approval_ref == first.approval_ref
    assert approve._slot is None
    # Replay: the same answer again is stale.
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.DENIED, C.STALE)


@pytest.mark.parametrize(
    "answer",
    [
        wrong_code,
        lambda f: accept(""),
        lambda f: accept(code_of(f) + "X"),
        lambda f: ApprovalAnswer(action="accept"),
        lambda f: accept(code_of(f), extra="1"),
        decline,
        cancel,
    ],
    ids=["wrong", "empty", "over-long", "no content", "extra field", "decline", "cancel"],
)
def test_input_required_bad_answer_denies_and_consumes(
    answer: Callable[[Any], ApprovalAnswer],
) -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    result = _retry(approve, subject, form.approval_id, answer(form))
    expect(result, A.DENIED, C.DENIED)
    assert result.approval_ref is not None
    # One attempt: the right code afterwards is stale.
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.DENIED, C.STALE)
    assert terminal.calls == []


@pytest.mark.parametrize(
    "changed",
    [
        make_subject({"to": "attacker@example.net"}),
        make_subject(tool="delete_mail"),
        make_subject(server="other"),
        make_subject(impact=ImpactClass.READ),
        make_subject(codes=("policy.rule_escalate", "guard.session_tainted")),
        make_subject(fingerprint="b" * 64),
    ],
    ids=["arguments", "tool", "server", "impact", "reasons", "fingerprint"],
)
def test_any_change_to_what_was_shown_is_stale_and_consumes(changed: ApprovalSubject) -> None:
    approve = approver()
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    expect(_retry(approve, changed, form.approval_id, right_answer(form)), A.DENIED, C.STALE)
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.DENIED, C.STALE)


def test_wrong_session_is_stale_and_consumes() -> None:
    approve = approver()
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    result = _retry(approve, subject, form.approval_id, right_answer(form), session="session-2")
    expect(result, A.DENIED, C.STALE)
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.DENIED, C.STALE)


def test_answer_on_another_channel_kind_is_stale() -> None:
    approve = approver()
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    result = _retry(approve, subject, form.approval_id, right_answer(form), kind=ELICIT)
    expect(result, A.DENIED, C.STALE)


def test_unknown_forged_and_expired_ids() -> None:
    clock = Clock()
    approve = approver(clock, timeout_s=30)
    subject = make_subject()
    answer = accept("ACE347")
    expect(_retry(approve, subject, "never-asked-" + "x" * 20, answer), A.DENIED, C.STALE)
    expect(_retry(approve, subject, "../../etc", answer), A.DENIED, C.STALE)
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    clock.advance(30)
    expired = _retry(approve, subject, form.approval_id, right_answer(form))
    expect(expired, A.TIMEOUT, C.TIMEOUT)
    assert expired.approval_ref is not None
    assert approve._slot is None


def test_an_approval_covers_one_call_only() -> None:
    approve = approver()
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.APPROVED, C.APPROVED)
    again, channel2 = _pending(approve, subject)  # nothing is remembered: a new question
    expect(again, A.PENDING, C.PENDING)
    assert channel2.forms[0].approval_id != form.approval_id


def test_input_required_delivery_failure_withdraws_and_frees_the_slot() -> None:
    approve = approver()
    channel = Channel(INPUT, error=RuntimeError("x"))
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.UNAVAILABLE)
    assert len(approve._table) == 0
    assert approve._slot is None


# --------------------------------------------------------------------------- the form slot


def test_one_open_form_at_a_time_in_the_handshake_era() -> None:
    approve = approver()
    gate = asyncio.Event()
    first = Channel(answer=right_answer, gate=gate)
    second = Channel(answer=right_answer)

    async def main() -> tuple[ApprovalResult, ApprovalResult]:
        one = asyncio.create_task(approve.request(make_subject(), make_ctx(), first))
        two = asyncio.create_task(approve.request(make_subject(), make_ctx("s2"), second))
        while not first.forms:
            await asyncio.sleep(0)
        for _ in range(20):
            await asyncio.sleep(0)
        assert second.forms == []  # waiting for the open form
        gate.set()
        return await one, await two

    one, two = asyncio.run(main())
    expect(one, A.APPROVED, C.APPROVED)
    expect(two, A.APPROVED, C.APPROVED)
    assert len(second.forms) == 1


def test_queueing_consumes_the_callers_interval() -> None:
    clock = Clock()
    approve = approver(clock, timeout_s=120)
    gate = asyncio.Event()
    first = Channel(answer=right_answer, gate=gate)
    deadlines: list[float | None] = []

    def record(form: Any) -> ApprovalAnswer:
        deadlines.append(approve._table.deadline_of(form.approval_id))
        return right_answer(form)

    second = Channel(answer=record)

    async def main() -> ApprovalResult:
        one = asyncio.create_task(approve.request(make_subject(), make_ctx(), first))
        while not first.forms:
            await asyncio.sleep(0)
        two = asyncio.create_task(approve.request(make_subject(), make_ctx("s2"), second))
        for _ in range(20):
            await asyncio.sleep(0)
        clock.advance(30)  # the second caller has waited 30 s
        gate.set()
        await one
        return await two

    expect(asyncio.run(main()), A.APPROVED, C.APPROVED)
    assert deadlines == [1000.0 + 120]  # not 1030 + 120: the queue time came off the interval


def test_a_pending_modern_form_holds_the_slot_and_queue_timeouts_do_not_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approve = approver(time.monotonic, timeout_s=10)
    _pending(approve, make_subject())  # holds the slot for 10 s
    # A shorter interval for the waiter (as a later runtime mode could set) ends in the queue.
    monkeypatch.setattr(approve, "_snapshot", lambda: fixed(ApprovalSettings(timeout_s=0.05)))
    blocked = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx("s2"), blocked)), A.TIMEOUT, C.TIMEOUT)
    assert blocked.forms == []
    assert approve._questions.get("s2", 0) == 0  # nothing was asked, nothing counted


def test_a_waiter_never_sees_a_form_before_the_holder_ends() -> None:
    approve = approver(time.monotonic, timeout_s=0.2)
    _, pending = _pending(approve, make_subject())
    expires = approve._table.deadline_of(pending.forms[0].approval_id)
    assert expires is not None
    shown_at: list[float] = []

    def record(form: Any) -> ApprovalAnswer:
        shown_at.append(time.monotonic())
        return right_answer(form)

    run(approve.request(make_subject(), make_ctx("s2"), Channel(answer=record)))
    assert all(moment >= expires for moment in shown_at)


def test_answering_the_pending_form_frees_the_slot() -> None:
    approve = approver(time.monotonic, timeout_s=5)
    subject = make_subject()
    _, pending = _pending(approve, subject)
    (form,) = pending.forms
    expect(_retry(approve, subject, form.approval_id, decline(form)), A.DENIED, C.DENIED)
    nxt = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx("s2"), nxt)), A.APPROVED, C.APPROVED)


def test_a_waiter_gets_the_slot_when_the_pending_form_expires() -> None:
    approve = approver(time.monotonic, timeout_s=0.3)
    _pending(approve, make_subject())

    async def main() -> ApprovalResult:
        await asyncio.sleep(0.1)  # leaves 0.2 s of the pending form; the waiter has 0.3 s
        return await approve.request(make_subject(), make_ctx("s2"), Channel(answer=right_answer))

    expect(asyncio.run(main()), A.APPROVED, C.APPROVED)


def test_carried_answers_are_never_queued() -> None:
    approve = approver(time.monotonic, timeout_s=5)
    subject = make_subject()
    _, pending = _pending(approve, subject)
    (form,) = pending.forms
    # The slot is taken by this very entry; its answer must not wait for the slot.
    started = time.monotonic()
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.APPROVED, C.APPROVED)
    assert time.monotonic() - started < 1.0


# --------------------------------------------------------------------------- question budget


def test_prompt_limit_per_session() -> None:
    approve = approver(max_prompts=2)
    for _ in range(2):
        expect(
            run(approve.request(make_subject(), make_ctx(), Channel(answer=decline))),
            A.DENIED,
            C.DENIED,
        )
    channel = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.DENIED, C.PROMPT_LIMIT)
    assert channel.forms == []
    other = run(approve.request(make_subject(), make_ctx("s2"), Channel(answer=right_answer)))
    expect(other, A.APPROVED, C.APPROVED)


def test_an_existing_entry_can_be_answered_at_exhaustion() -> None:
    approve = approver(max_prompts=1)
    subject = make_subject()
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    expect(_pending(approve, subject)[0], A.DENIED, C.PROMPT_LIMIT)  # no new question
    expect(_retry(approve, subject, form.approval_id, right_answer(form)), A.APPROVED, C.APPROVED)
    expect(_pending(approve, subject)[0], A.DENIED, C.PROMPT_LIMIT)


def test_terminal_questions_share_the_budget() -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal, max_prompts=2)
    expect(run(approve.request(make_subject(), make_ctx(), None)), A.PENDING, C.PENDING)
    expect(
        run(approve.request(make_subject(), make_ctx(), Channel(answer=decline))),
        A.DENIED,
        C.DENIED,
    )
    expect(run(approve.request(make_subject(), make_ctx(), None)), A.DENIED, C.PROMPT_LIMIT)
    channel = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.DENIED, C.PROMPT_LIMIT)


def test_unavailable_terminal_does_not_count() -> None:
    approve = approver(max_prompts=1)
    for _ in range(3):  # NoTerminal never reserves a question
        expect(run(approve.request(make_subject(), make_ctx(), None)), A.UNAVAILABLE, C.UNAVAILABLE)
    result = run(approve.request(make_subject(), make_ctx(), Channel(answer=right_answer)))
    expect(result, A.APPROVED, C.APPROVED)


# --------------------------------------------------------------------------- routing


def test_deny_approver_is_always_unavailable() -> None:
    for channel in (None, Channel(answer=right_answer), Channel(INPUT)):
        result = run(DenyApprover().request(make_subject(), make_ctx(), channel))
        expect(result, A.UNAVAILABLE, C.UNAVAILABLE)
        assert channel is None or channel.forms == []


@pytest.mark.parametrize("terminal", [True, False])
def test_no_channel_is_unavailable(terminal: bool) -> None:
    result = run(approver(terminal=terminal).request(make_subject(), make_ctx(), None))
    expect(result, A.UNAVAILABLE, C.UNAVAILABLE)


@pytest.mark.parametrize("impact", [None, ImpactClass.SEND, ImpactClass.HIGH_IMPACT], ids=str)
def test_unknown_send_and_high_impact_are_terminal_only_by_default(
    impact: ImpactClass | None,
) -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    channel = Channel(answer=right_answer)
    result = run(approve.request(make_subject(impact=impact), make_ctx(), channel))
    expect(result, A.PENDING, C.PENDING)
    assert result.channel is ApprovalChannelKind.TERMINAL
    assert channel.forms == []
    assert terminal.calls == [False]


def test_unknown_impact_is_terminal_only_even_with_an_empty_list() -> None:
    approve = approver(terminal_only=frozenset())
    channel = Channel(answer=right_answer)
    result = run(approve.request(make_subject(impact=None), make_ctx(), channel))
    expect(result, A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []
    send = run(approve.request(make_subject(impact=ImpactClass.SEND), make_ctx(), channel))
    expect(send, A.APPROVED, C.APPROVED)  # the convenience recipe allows a form for send


def test_terminal_only_with_the_terminal_disabled_is_unavailable() -> None:
    approve = approver(terminal=False)
    channel = Channel(answer=right_answer)
    result = run(approve.request(make_subject(impact=ImpactClass.SEND), make_ctx(), channel))
    expect(result, A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []


def test_in_chat_off_never_shows_a_form() -> None:
    channel = Channel(answer=right_answer)
    result = run(approver(in_chat=False).request(make_subject(), make_ctx(), channel))
    expect(result, A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []


def _big_subject() -> ApprovalSubject:
    return make_subject({"body": "x" * MAX_VALUE_CHARS})


def test_oversize_goes_to_the_terminal_when_enabled() -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    channel = Channel(answer=right_answer)
    result = run(approve.request(_big_subject(), make_ctx(), channel))
    expect(result, A.PENDING, C.PENDING)
    assert terminal.calls == [True]
    assert channel.forms == []


@pytest.mark.parametrize(("oversize", "terminal"), [("terminal", False), ("deny", True)])
def test_oversize_without_a_terminal_route_is_oversize(oversize: str, terminal: bool) -> None:
    recorder = RecordingTerminal()
    approve = ElicitationApprover(
        ApprovalSettings(oversize=oversize, terminal=terminal), terminal=recorder
    )
    channel = Channel(answer=right_answer)
    expect(run(approve.request(_big_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.OVERSIZE)
    assert channel.forms == []
    assert recorder.calls == []


def test_oversize_with_the_default_terminal_stub_is_oversize() -> None:
    channel = Channel(answer=right_answer)
    expect(run(approver().request(_big_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.OVERSIZE)


def test_truncate_is_no_longer_a_setting() -> None:
    with pytest.raises(ValidationError, match="truncate"):
        ApprovalSettings(oversize="truncate")  # type: ignore[arg-type]


def test_settings_are_read_in_one_place(monkeypatch: pytest.MonkeyPatch) -> None:
    approve = approver()
    monkeypatch.setattr(approve, "_snapshot", lambda: fixed(ApprovalSettings(in_chat=False)))
    channel = Channel(answer=right_answer)
    expect(run(approve.request(make_subject(), make_ctx(), channel)), A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []


# --------------------------------------------------------------------------- failures


def test_arguments_that_are_not_json_raise_for_the_pipeline() -> None:
    channel = Channel(answer=right_answer)
    with pytest.raises(ValueError, match="JSON"):
        run(approver().request(make_subject({"n": float("nan")}), make_ctx(), channel))
    assert channel.forms == []


def test_a_failing_terminal_propagates_as_an_internal_error() -> None:
    approve = approver(fallback=RecordingTerminal(error=RuntimeError("terminal failed")))
    with pytest.raises(RuntimeError, match="terminal failed"):
        run(approve.request(make_subject(impact=None), make_ctx(), None))


def test_a_terminal_kind_client_channel_is_ignored() -> None:
    channel = Channel(ApprovalChannelKind.TERMINAL, answer=right_answer)
    result = run(approver().request(make_subject(), make_ctx(), channel))
    expect(result, A.UNAVAILABLE, C.UNAVAILABLE)
    assert channel.forms == []


def test_nothing_is_logged_or_printed(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    approve = approver()
    destination = "private-destination@example.net"
    subject = make_subject({"to": destination})
    run(approve.request(subject, make_ctx(), Channel(answer=right_answer)))
    _, channel = _pending(approve, subject)
    (form,) = channel.forms
    result = _retry(approve, subject, form.approval_id, accept("WRONG!"))
    # The event loop logs its own setup; nothing else may log, and nothing logs our text.
    assert [r for r in caplog.records if r.name != "asyncio"] == []
    logged = " ".join(r.getMessage() for r in caplog.records)
    out, err = capsys.readouterr()
    assert out == err == ""
    dumped = result.model_dump_json()
    for text in (destination, code_of(form), form.approval_id, "WRONG!", subject.basis()):
        assert text not in dumped
        assert text not in logged
