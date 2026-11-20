"""Property (ADR-0011 section 5): answers never yield more approvals than entries answered right.

Any interleaving of questions, clock ticks and carried answers (right, wrong, declined,
replayed, late, from another session, for another call or for a forged ID) is tried. The
number of ``APPROVED`` results never exceeds the number of distinct entries that received
their correct code, each approval names a distinct entry, and only an answer for the asking
session, for the same call and before expiry approves.
"""

from __future__ import annotations

import asyncio

from escalation_fakes import Channel, Clock, accept, carried, code_of, make_ctx, make_subject
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannelKind,
    ApprovalForm,
    ApprovalOutcome,
    ApprovalSettings,
)
from mcp_security_proxy.escalation import ElicitationApprover

INPUT = ApprovalChannelKind.INPUT_REQUIRED
TIMEOUT_S = 60.0
SUBJECTS = [make_subject({"to": f"user{i}@example.org"}) for i in range(3)]
SESSIONS = ["session-1", "session-2"]

_ask = st.tuples(st.just("ask"), st.integers(0, len(SUBJECTS) - 1))
_tick = st.tuples(st.just("tick"), st.sampled_from([1.0, 30.0, 61.0]))
_answer = st.tuples(
    st.just("answer"),
    st.integers(0, 50),  # which form (modulo the forms seen so far), or a forged ID if none
    st.integers(0, len(SUBJECTS) - 1),  # the call the answer arrives with
    st.sampled_from(["right", "wrong", "decline", "lower"]),
    st.sampled_from(SESSIONS),
)
_operations = st.lists(st.one_of(_ask, _tick, _answer), max_size=40)


def _answer_for(form: ApprovalForm, how: str) -> ApprovalAnswer:
    code = code_of(form)
    if how == "right":
        return accept(code)
    if how == "lower":
        return accept(f" {code.lower()} ")
    if how == "decline":
        return ApprovalAnswer(action="decline", content={"approval_code": code})
    return accept("AAAAAA" if code != "AAAAAA" else "CCCCCC")


async def _play(operations: list[tuple[object, ...]]) -> None:
    clock = Clock()
    approver = ElicitationApprover(
        ApprovalSettings(max_prompts=1000, timeout_s=TIMEOUT_S), clock=clock
    )
    forms: list[tuple[ApprovalForm, int, float]] = []  # form, subject index, asked at
    answered_right: set[str] = set()
    approved_refs: list[str] = []
    for op in operations:
        if op[0] == "tick":
            clock.advance(float(op[1]))  # type: ignore[arg-type]
            continue
        if op[0] == "ask":
            if approver._slot is not None:
                clock.advance(TIMEOUT_S)  # one open form at a time: let the holder expire
            index = int(op[1])  # type: ignore[call-overload]
            channel = Channel(INPUT)
            result = await approver.request(SUBJECTS[index], make_ctx(), channel)
            assert result.outcome is ApprovalOutcome.PENDING
            forms.append((channel.forms[0], index, clock.now))
            continue
        _, pick, subject_index, how, session = op
        index = int(subject_index)  # type: ignore[call-overload]
        asked_for, asked_at = None, 0.0
        if forms:
            form, asked_for, asked_at = forms[int(pick) % len(forms)]  # type: ignore[call-overload]
            approval_id = form.approval_id
            answer = _answer_for(form, str(how))
            if how in ("right", "lower"):
                answered_right.add(approval_id)
        else:
            approval_id, answer = "forged-id-" + "x" * 20, accept("ACE347")
        channel = Channel(INPUT, carried=carried(approval_id, answer))
        result = await approver.request(SUBJECTS[index], make_ctx(str(session)), channel)
        assert channel.forms == []
        if result.outcome is ApprovalOutcome.APPROVED:
            assert result.approval_ref is not None
            approved_refs.append(result.approval_ref)
            assert result.basis == SUBJECTS[index].basis()
            assert asked_for == index
            assert session == "session-1"
            assert how in ("right", "lower")
            assert clock.now < asked_at + TIMEOUT_S
    assert len(approved_refs) <= len(answered_right)
    assert len(set(approved_refs)) == len(approved_refs)


@settings(max_examples=300, deadline=None)
@given(_operations)
def test_no_sequence_of_answers_approves_more_than_entries_answered_right(
    operations: list[tuple[object, ...]],
) -> None:
    asyncio.run(_play(operations))
