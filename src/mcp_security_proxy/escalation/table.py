"""The in-memory approval table (ADR-0011 sections 5 and 7).

One table per proxy process. An entry holds a random approval ID (128 bits, URL-safe), the
proxy session it belongs to, the approval-mode revision it was asked under (ADR-0011 section
1c), the subject basis, the expected code, the channel it was asked on, a monotonic deadline
and a state. An answer approves only if the entry exists, is neither expired nor consumed,
belongs to the same session and the current mode revision, arrived on the entry's channel,
the entry's basis equals the basis being decided now, and the code matches. A mode change
invalidates every entry and grant of an older revision. The first answer
consumes the entry atomically, right or wrong. Expired entries are released; only their ID
and ``approval_ref`` are remembered (bounded) so a late answer reports a timeout.
Nothing is persisted.
"""

from __future__ import annotations

import secrets
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from mcp_security_proxy.core import ApprovalChannelKind
from mcp_security_proxy.escalation.code import code_matches

__all__ = ["AnswerCheck", "ApprovalEntry", "ApprovalTable", "EntryState", "TableFullError"]

_DEFAULT_MAX_ENTRIES = 4096


class EntryState(StrEnum):
    """Life cycle of an entry. ``GRANTED`` is reached only through the terminal channel."""

    PENDING = "pending"
    GRANTED = "granted"
    CONSUMED = "consumed"


class AnswerCheck(StrEnum):
    """Why an answer was or was not accepted. Internal; mapped to an ``EscalationCode``."""

    APPROVED = "approved"
    UNKNOWN = "unknown"  # no such entry, or it was already consumed
    EXPIRED = "expired"  # a known entry whose deadline passed
    WRONG_SESSION = "wrong_session"
    WRONG_CHANNEL = "wrong_channel"
    WRONG_REVISION = "wrong_revision"  # asked under another approval-mode revision
    STALE = "stale"  # the call being decided is not the call that was shown
    WRONG_CODE = "wrong_code"  # also a missing code, a decline, a cancel or a malformed answer


class TableFullError(Exception):
    """No room for another open question; the caller denies."""


@dataclass(slots=True)
class ApprovalEntry:
    """One open question. ``code`` is a secret: never log an entry."""

    approval_id: str
    approval_ref: str  # shared by the events of one approval; never the approval ID
    session_id: str
    revision: int  # the approval-mode revision it belongs to
    basis: str
    code: str
    channel: ApprovalChannelKind
    deadline: float  # on the table's monotonic clock
    display: str | None = None  # immutable complete terminal snapshot; never logged
    state: EntryState = EntryState.PENDING

    def __repr__(self) -> str:  # keep the code, the ID and the basis out of any output
        return f"ApprovalEntry(channel={self.channel.value}, state={self.state.value})"


class ApprovalTable:
    """Single-use, session-bound approval entries with an injectable monotonic clock."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = _DEFAULT_MAX_ENTRIES,
    ) -> None:
        self._clock = clock
        self._max_entries = max_entries
        self._entries: dict[str, ApprovalEntry] = {}
        # approval ID -> (approval_ref, mode revision) of released expired entries
        self._expired: OrderedDict[str, tuple[str, int]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def now(self) -> float:
        """The table's clock."""
        return self._clock()

    def create(
        self,
        *,
        session_id: str,
        revision: int,
        basis: str,
        code: str,
        channel: ApprovalChannelKind,
        deadline: float,
        display: str | None = None,
    ) -> ApprovalEntry:
        """Record a pending question usable until ``deadline`` (on the table's clock).

        Raises ``TableFullError`` when ``max_entries`` live entries are open.
        """
        self.sweep()
        if len(self._entries) >= self._max_entries:
            raise TableFullError
        entry = ApprovalEntry(
            approval_id=secrets.token_urlsafe(16),
            approval_ref=secrets.token_hex(16),
            session_id=session_id,
            revision=revision,
            basis=basis,
            code=code,
            channel=channel,
            deadline=deadline,
            display=display,
        )
        self._entries[entry.approval_id] = entry
        return entry

    def is_pending(self, approval_id: str) -> bool:
        """Whether ``approval_id`` is a live, unexpired, unanswered entry."""
        self.sweep()
        entry = self._entries.get(approval_id)
        return entry is not None and entry.state is EntryState.PENDING

    def answer(
        self,
        approval_id: str,
        *,
        session_id: str,
        revision: int,
        channel: ApprovalChannelKind,
        basis: str,
        code: object,
    ) -> tuple[AnswerCheck, str | None]:
        """Use the entry ``approval_id`` once with ``code`` (``None`` for no usable code).

        Any known entry is consumed whatever the outcome. Returns the check and the entry's
        ``approval_ref`` (``None`` for an unknown ID).
        """
        expired = self._expired.pop(approval_id, None)
        if expired is not None:
            expired_ref, expired_revision = expired
            if expired_revision != revision:
                return AnswerCheck.WRONG_REVISION, expired_ref
            return AnswerCheck.EXPIRED, expired_ref
        entry = self._entries.get(approval_id)
        if entry is None or entry.state is not EntryState.PENDING:
            return AnswerCheck.UNKNOWN, None
        self._release(entry)
        if entry.revision != revision:
            return AnswerCheck.WRONG_REVISION, entry.approval_ref
        if self._clock() >= entry.deadline:
            return AnswerCheck.EXPIRED, entry.approval_ref
        if entry.session_id != session_id:
            return AnswerCheck.WRONG_SESSION, entry.approval_ref
        if entry.channel is not channel:
            return AnswerCheck.WRONG_CHANNEL, entry.approval_ref
        if entry.basis != basis:
            return AnswerCheck.STALE, entry.approval_ref
        if not code_matches(entry.code, code):
            return AnswerCheck.WRONG_CODE, entry.approval_ref
        return AnswerCheck.APPROVED, entry.approval_ref

    def withdraw(self, approval_id: str) -> None:
        """End an entry without an answer (local timeout, cancellation, failed delivery)."""
        entry = self._entries.get(approval_id)
        if entry is not None:
            self._release(entry)

    def deadline_of(self, approval_id: str) -> float | None:
        """The deadline of a live entry, else ``None``."""
        entry = self._entries.get(approval_id)
        return None if entry is None else entry.deadline

    def grant(self, approval_id: str, *, ttl_s: float, revision: int) -> bool:
        """Grant a pending, unexpired entry (terminal channel) for ``ttl_s`` from now.

        Returns ``False`` for an unknown, expired, consumed or already granted entry, or one
        of another mode revision.
        """
        self.sweep()
        entry = self._entries.get(approval_id)
        if entry is None or entry.state is not EntryState.PENDING or entry.revision != revision:
            return False
        entry.state = EntryState.GRANTED
        entry.deadline = self._clock() + ttl_s
        return True

    def terminal_entries(self) -> tuple[ApprovalEntry, ...]:
        """Live terminal entries, in creation order; event-loop owner only."""
        self.sweep()
        return tuple(e for e in self._entries.values() if e.channel is ApprovalChannelKind.TERMINAL)

    def terminal_entry(self, approval_id: str) -> ApprovalEntry | None:
        """Look up a live terminal entry without exposing a form or its code."""
        return next((e for e in self.terminal_entries() if e.approval_id == approval_id), None)

    def clear(self) -> None:
        """Invalidate all process-local consent on endpoint shutdown."""
        for entry in tuple(self._entries.values()):
            self._release(entry)
        self._expired.clear()

    def use_grant(
        self, *, session_id: str, revision: int, channel: ApprovalChannelKind, basis: str
    ) -> ApprovalEntry | None:
        """Consume and return one unexpired grant for this session, revision, channel, basis."""
        self.sweep()
        for entry in self._entries.values():
            if (
                entry.state is EntryState.GRANTED
                and entry.session_id == session_id
                and entry.revision == revision
                and entry.channel is channel
                and entry.basis == basis
            ):
                self._release(entry)
                return entry
        return None

    def sweep(self) -> None:
        """Release every expired entry, remembering only its ID and reference."""
        now = self._clock()
        for entry in [e for e in self._entries.values() if now >= e.deadline]:
            self._release(entry)
            self._expired[entry.approval_id] = (entry.approval_ref, entry.revision)
            while len(self._expired) > self._max_entries:
                self._expired.popitem(last=False)

    def invalidate_before(self, revision: int) -> int:
        """Release every pending entry and unused grant of a revision older than ``revision``.

        Their IDs become unknown, so a late answer or grant use is stale. Returns how many.
        """
        old = [entry for entry in self._entries.values() if entry.revision < revision]
        for entry in old:
            self._release(entry)
        return len(old)

    def _release(self, entry: ApprovalEntry) -> None:
        entry.state = EntryState.CONSUMED
        entry.display = None
        self._entries.pop(entry.approval_id, None)
