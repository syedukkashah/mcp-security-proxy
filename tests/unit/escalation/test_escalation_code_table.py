"""The typed code and the approval table (ADR-0011 sections 5-7).

Non-ASCII test characters are built with ``chr`` so the source stays ASCII.
"""

from __future__ import annotations

import re

import pytest

from mcp_security_proxy.core import ApprovalChannelKind
from mcp_security_proxy.escalation.code import ALPHABET, CODE_LENGTH, code_matches, new_code
from mcp_security_proxy.escalation.table import (
    AnswerCheck,
    ApprovalTable,
    EntryState,
    TableFullError,
)

ELICIT = ApprovalChannelKind.ELICITATION
INPUT = ApprovalChannelKind.INPUT_REQUIRED
TERMINAL = ApprovalChannelKind.TERMINAL
BASIS = "a" * 64
OTHER_BASIS = "b" * 64
S1, S2 = "session-1", "session-2"


class Clock:
    """A monotonic clock that moves only when told to."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --------------------------------------------------------------------------- code


def test_alphabet_is_the_owner_approved_look_alike_free_set() -> None:
    assert ALPHABET == "ACEFHJKMNPRTUVWXY34679"
    assert len(set(ALPHABET)) == len(ALPHABET) == 22
    assert not set(ALPHABET) & set("0OQD1IL2Z5S8BG")


def test_new_code_shape_and_variety() -> None:
    codes = {new_code() for _ in range(200)}
    assert all(len(code) == CODE_LENGTH and set(code) <= set(ALPHABET) for code in codes)
    assert len(codes) > 190  # 22**6 possibilities; collisions here would mean no randomness


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ("ACE347", True),
        ("  ace347\t", True),
        ("\r\nAcE347\x0b\x0c", True),
        ("ACE349", False),
        ("", False),
        ("ACE3477", False),
        ("ACE34", False),
        ("ACE 347", False),
        ("ACE347" * 20, False),
        (None, False),
        (347, False),
        (["ACE347"], False),
        ("ACE3" + chr(0xFF14) + "7", False),  # full-width digit four
        (chr(0xA0) + "ACE347", False),  # no-break space is not ASCII whitespace
        ("ACE347" + chr(0x3000), False),  # ideographic space
    ],
)
def test_code_matches(answer: object, expected: bool) -> None:
    assert code_matches("ACE347", answer) is expected


def test_answers_outside_the_alphabet_never_match() -> None:
    # Even if the expected value somehow held such characters, the answer is refused first.
    assert not code_matches("ACE34O", "ACE34O")
    assert not code_matches("ACE341", "ace341")


def test_unicode_case_mapping_cannot_produce_the_code() -> None:
    # U+FB01 (fi ligature) upper-cases to "FI" and U+017F (long s) to "S".
    assert (chr(0xFB01) + "aaaa").upper() == "FIAAAA"
    assert not code_matches("FAAAAA", chr(0xFB01) + "aaaa")
    assert not code_matches("AAAAAA", chr(0x017F) + "aaaaa")


# --------------------------------------------------------------------------- table


def _table(clock: Clock | None = None, **kwargs: int) -> ApprovalTable:
    return ApprovalTable(clock=clock or Clock(), **kwargs)


def _create(
    table: ApprovalTable,
    *,
    session: str = S1,
    channel: ApprovalChannelKind = INPUT,
    ttl: float = 60.0,
) -> str:
    entry = table.create(
        session_id=session,
        revision=0,
        basis=BASIS,
        code="ACE347",
        channel=channel,
        deadline=table.now() + ttl,
    )
    return entry.approval_id


def _answer(
    table: ApprovalTable,
    approval_id: str,
    *,
    session: str = S1,
    channel: ApprovalChannelKind = INPUT,
    basis: str = BASIS,
    code: object = "ACE347",
) -> AnswerCheck:
    check, _ = table.answer(
        approval_id, session_id=session, revision=0, channel=channel, basis=basis, code=code
    )
    return check


def test_entry_ids_are_random_url_safe_and_128_bits() -> None:
    table = _table()
    entries = [
        table.create(
            session_id=S1, revision=0, basis=BASIS, code="ACE347", channel=INPUT, deadline=2000.0
        )
        for _ in range(50)
    ]
    assert len({entry.approval_id for entry in entries}) == 50
    for entry in entries:
        assert re.fullmatch(r"[A-Za-z0-9_-]{22,64}", entry.approval_id)
        assert re.fullmatch(r"[0-9a-f]{32}", entry.approval_ref)
        assert entry.approval_ref != entry.approval_id
        assert entry.state is EntryState.PENDING
        for secret in ("ACE347", entry.approval_id, BASIS, S1):
            assert secret not in repr(entry)


def test_right_answer_approves_once_and_returns_the_reference() -> None:
    table = _table()
    entry = table.create(
        session_id=S1, revision=0, basis=BASIS, code="ACE347", channel=INPUT, deadline=2000.0
    )
    check, ref = table.answer(
        entry.approval_id, session_id=S1, revision=0, channel=INPUT, basis=BASIS, code="ace347"
    )
    assert check is AnswerCheck.APPROVED
    assert ref == entry.approval_ref
    assert entry.state is EntryState.CONSUMED
    assert len(table) == 0
    again = table.answer(
        entry.approval_id, session_id=S1, revision=0, channel=INPUT, basis=BASIS, code="x"
    )
    assert again == (AnswerCheck.UNKNOWN, None)


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"code": "WRONG1"}, AnswerCheck.WRONG_CODE),
        ({"code": None}, AnswerCheck.WRONG_CODE),
        ({"basis": OTHER_BASIS}, AnswerCheck.STALE),
        ({"channel": ELICIT}, AnswerCheck.WRONG_CHANNEL),
        ({"session": S2}, AnswerCheck.WRONG_SESSION),
    ],
)
def test_first_answer_consumes_right_or_wrong(
    kwargs: dict[str, object], expected: AnswerCheck
) -> None:
    table = _table()
    approval_id = _create(table)
    assert _answer(table, approval_id, **kwargs) is expected  # type: ignore[arg-type]
    assert not table.is_pending(approval_id)
    assert _answer(table, approval_id) is AnswerCheck.UNKNOWN


def test_unknown_and_expired_ids() -> None:
    clock = Clock()
    table = _table(clock)
    assert _answer(table, "nope") is AnswerCheck.UNKNOWN
    unswept = _create(table, ttl=60)
    clock.advance(60)
    assert _answer(table, unswept) is AnswerCheck.EXPIRED
    assert _answer(table, unswept) is AnswerCheck.UNKNOWN


def test_swept_expired_entry_still_reports_timeout_once() -> None:
    clock = Clock()
    table = _table(clock)
    old = _create(table, ttl=10)
    clock.advance(11)
    _create(table, ttl=10)  # sweeps the old entry and releases it
    assert len(table) == 1
    check, approval_ref = table.answer(
        old, session_id=S1, revision=0, channel=INPUT, basis=BASIS, code="ACE347"
    )
    assert check is AnswerCheck.EXPIRED
    assert approval_ref is not None
    assert _answer(table, old) is AnswerCheck.UNKNOWN


def test_expired_memory_is_bounded() -> None:
    clock = Clock()
    table = _table(clock, max_entries=2)
    first = [_create(table, ttl=1) for _ in range(2)]
    clock.advance(1)
    table.sweep()
    second = [_create(table, ttl=1) for _ in range(2)]
    clock.advance(1)
    table.sweep()
    assert _answer(table, first[0]) is AnswerCheck.UNKNOWN  # forgotten
    assert _answer(table, second[1]) is AnswerCheck.EXPIRED


def test_withdraw_ends_an_entry() -> None:
    table = _table()
    approval_id = _create(table)
    table.withdraw(approval_id)
    table.withdraw("unknown")
    assert len(table) == 0
    assert _answer(table, approval_id) is AnswerCheck.UNKNOWN
    assert table.deadline_of(approval_id) is None


def test_table_is_bounded() -> None:
    table = _table(max_entries=2)
    for _ in range(2):
        _create(table)
    with pytest.raises(TableFullError):
        _create(table)


def test_grant_then_use_grant_once_with_a_fresh_interval() -> None:
    clock = Clock()
    table = _table(clock)
    approval_id = _create(table, channel=TERMINAL, ttl=60)
    assert table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=BASIS) is None
    clock.advance(50)
    assert table.grant(approval_id, ttl_s=60, revision=0)
    assert not table.grant(approval_id, ttl_s=60, revision=0)  # once
    assert table.deadline_of(approval_id) == clock.now + 60
    clock.advance(30)  # past the pending deadline, inside the grant's own interval
    assert table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=BASIS) is not None


def test_a_granted_entry_takes_no_typed_answer() -> None:
    table = _table()
    approval_id = _create(table, channel=TERMINAL)
    assert table.grant(approval_id, ttl_s=60, revision=0)
    assert _answer(table, approval_id, channel=TERMINAL) is AnswerCheck.UNKNOWN


def test_use_grant_binds_session_basis_channel_and_deadline() -> None:
    clock = Clock()
    table = _table(clock)
    approval_id = _create(table, channel=TERMINAL)
    assert table.grant(approval_id, ttl_s=60, revision=0)
    assert table.use_grant(session_id=S2, revision=0, channel=TERMINAL, basis=BASIS) is None
    assert table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=OTHER_BASIS) is None
    assert table.use_grant(session_id=S1, revision=0, channel=INPUT, basis=BASIS) is None
    used = table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=BASIS)
    assert used is not None
    assert used.state is EntryState.CONSUMED
    assert table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=BASIS) is None

    late = _create(table, channel=TERMINAL)
    assert table.grant(late, ttl_s=60, revision=0)
    clock.advance(60)
    assert table.use_grant(session_id=S1, revision=0, channel=TERMINAL, basis=BASIS) is None
    expired = _create(table, channel=TERMINAL, ttl=1)
    clock.advance(1)
    assert not table.grant(expired, ttl_s=60, revision=0)
    assert not table.grant("unknown", ttl_s=60, revision=0)
