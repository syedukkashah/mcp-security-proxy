"""Approvers (ADR-0011 sections 1c and 4-7): ``DenyApprover`` and ``ElicitationApprover``.

``ElicitationApprover`` serves both protocol eras through ``core.ApprovalChannel``:

* ``ELICITATION`` (handshake era): take the form slot, record an entry, send the form and await
  the answer; the answer is checked against the entry at once.
* ``INPUT_REQUIRED`` (2026-07-28 era): take the form slot, record an entry, let the channel
  record the form, and return ``PENDING`` with the entry's ``approval_ref``. The slot stays
  taken until the entry is answered, expires or is withdrawn. The client's retry carries the
  answer and the echoed approval ID; it is checked per ADR-0011 section 5, never queued and
  never counted as a new question.

Routing (ADR-0011 sections 1 and 6): an unknown impact, an impact in ``terminal_only``,
``in_chat = false``, a request without a form channel, and a complete form that does not fit
under ``oversize = "terminal"`` all go to the terminal channel; a form that does not fit under
``oversize = "deny"`` is ``OVERSIZE``. A denial, cancellation, wrong code or timeout never
starts a question on another channel. The terminal channel itself is task P4-01c and plugs in
through ``TerminalFallback``; until then ``NoTerminal`` answers ``UNAVAILABLE`` (``OVERSIZE``
for a call too large for the form).

Approval modes (ADR-0011 section 1c): settings come from an ``ApprovalModeController`` (or a
fixed configuration at revision 0). Every entry, queued question and result carries the mode
revision it was asked under. An applied mode change or expiry invalidates older entries and
grants, cancels older form waits, releases the form slot and makes older queued questions
stale; question counters are never reset or refunded. While a control-audit failure has
latched dispatch closed, nothing is asked or approved.

Outcomes (ADR-0011 section 2, P4-00d D3): an expired entry or a reached wait deadline is
``timeout``; a decline, cancel, wrong code or malformed answer is ``denied``; an unknown, used,
wrong-session, wrong-channel, wrong-revision or changed-subject answer is ``denied/stale``. A
failed delivery is ``unavailable``. Unexpected internal errors, and arguments that are not
strict JSON, propagate so the pipeline blocks with ``pipeline.internal_error``. The approver
never raises for a client's answer, however malformed, and never logs: arguments, codes, IDs,
bases and answers stay out of every record.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from typing import Protocol, runtime_checkable

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannel,
    ApprovalChannelKind,
    ApprovalForm,
    ApprovalModeSnapshot,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    ApprovalSubject,
    CarriedAnswer,
    DecisionContext,
    EscalationCode,
)
from mcp_security_proxy.escalation.code import CODE_LENGTH, new_code
from mcp_security_proxy.escalation.modes import ApprovalModeController, form_allowed
from mcp_security_proxy.escalation.prompt import FIELD_NAME, TERMINAL_ONLY_CODES, build_prompt
from mcp_security_proxy.escalation.table import AnswerCheck, ApprovalTable, TableFullError

__all__ = [
    "DenyApprover",
    "ElicitationApprover",
    "NoTerminal",
    "TerminalFallback",
]

_FORM_KINDS = frozenset({ApprovalChannelKind.ELICITATION, ApprovalChannelKind.INPUT_REQUIRED})

_CHECK_CODES: dict[AnswerCheck, tuple[ApprovalOutcome, EscalationCode]] = {
    AnswerCheck.APPROVED: (ApprovalOutcome.APPROVED, EscalationCode.APPROVED),
    AnswerCheck.EXPIRED: (ApprovalOutcome.TIMEOUT, EscalationCode.TIMEOUT),
    AnswerCheck.WRONG_CODE: (ApprovalOutcome.DENIED, EscalationCode.DENIED),
    AnswerCheck.UNKNOWN: (ApprovalOutcome.DENIED, EscalationCode.STALE),
    AnswerCheck.WRONG_SESSION: (ApprovalOutcome.DENIED, EscalationCode.STALE),
    AnswerCheck.WRONG_CHANNEL: (ApprovalOutcome.DENIED, EscalationCode.STALE),
    AnswerCheck.WRONG_REVISION: (ApprovalOutcome.DENIED, EscalationCode.STALE),
    AnswerCheck.STALE: (ApprovalOutcome.DENIED, EscalationCode.STALE),
}

_DENY_RESULT = ApprovalResult(outcome=ApprovalOutcome.UNAVAILABLE, code=EscalationCode.UNAVAILABLE)


def _result(
    outcome: ApprovalOutcome,
    code: EscalationCode,
    revision: int,
    *,
    channel: ApprovalChannelKind | None = None,
    basis: str | None = None,
    approval_ref: str | None = None,
    wait_ms: float = 0.0,
) -> ApprovalResult:
    return ApprovalResult(
        outcome=outcome,
        code=code,
        channel=channel,
        basis=basis if outcome is ApprovalOutcome.APPROVED else None,
        approval_ref=approval_ref,
        wait_ms=max(0.0, wait_ms),
        mode_revision=revision,
    )


def _unavailable(revision: int) -> ApprovalResult:
    return _result(ApprovalOutcome.UNAVAILABLE, EscalationCode.UNAVAILABLE, revision)


def _oversize(revision: int) -> ApprovalResult:
    return _result(ApprovalOutcome.UNAVAILABLE, EscalationCode.OVERSIZE, revision)


def _answered_code(answer: object) -> str | None:
    """The code in an ``accept`` answer of exactly one string field, else ``None``."""
    if not isinstance(answer, ApprovalAnswer) or answer.action != "accept":
        return None
    content = answer.content
    if not isinstance(content, dict) or len(content) != 1:
        return None
    value = content.get(FIELD_NAME)
    return value if isinstance(value, str) else None


class DenyApprover:
    """The approver without an ``[approval]`` section: every escalation is unavailable."""

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        return _DENY_RESULT


class TerminalFallback(Protocol):
    """Extension point for the terminal channel (ADR-0012, task P4-01c).

    Called only when ``settings.terminal`` is on and ADR-0011 sends the call to the terminal;
    ``subject`` is the approver's deep snapshot and ``basis`` its basis. ``oversize`` says the
    complete form did not fit. ``mode_revision`` is the approval-mode revision of this request:
    terminal entries and grants must carry it, and results must report it. Before recording a
    **new** entry the terminal must call ``reserve_question()``, in the same step as creating
    the entry, and report ``escalation.prompt_limit`` if it returns ``False``; using an existing
    entry or grant must not call it (ADR-0011 section 7). Terminal entries never take the form
    slot.
    """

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
        """Ask on the terminal channel, use an existing grant, or report why it cannot."""
        ...


class NoTerminal:
    """The terminal channel until P4-01c: unavailable (oversize for a call too large)."""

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
        return _oversize(mode_revision) if oversize else _unavailable(mode_revision)


@runtime_checkable
class _TerminalConsent(Protocol):
    """Optional existing-consent lookup before selecting a channel for a new question."""

    def reuse(
        self, ctx: DecisionContext, *, basis: str, mode_revision: int
    ) -> ApprovalResult | None: ...


class _FixedMode:
    """A configuration without runtime modes: revision 0 forever."""

    def __init__(self, settings: ApprovalSettings) -> None:
        self._snapshot = ApprovalModeSnapshot(settings=settings, revision=0, custom=False)

    def snapshot(self) -> ApprovalModeSnapshot:
        return self._snapshot

    def next_deadline(self) -> float | None:
        return None


class ElicitationApprover:
    """Approval through a client form, in either protocol era (ADR-0011).

    One instance per proxy process: it owns the approval table, the single form slot and the
    per-session question budget. ``source`` is fixed settings (mode revision 0) or the
    process's ``ApprovalModeController``, which must share ``clock``. Settings and revision are
    read only through ``_snapshot``, once per request and again at each gate.
    """

    def __init__(
        self,
        source: ApprovalSettings | ApprovalModeController,
        *,
        terminal: TerminalFallback | None = None,
        clock: Callable[[], float] = time.monotonic,
        table: ApprovalTable | None = None,
    ) -> None:
        self._modes: ApprovalModeController | _FixedMode = (
            _FixedMode(source) if isinstance(source, ApprovalSettings) else source
        )
        self._terminal: TerminalFallback = terminal if terminal is not None else NoTerminal()
        self._clock = clock
        self._table = table if table is not None else ApprovalTable(clock=clock)
        self._questions: dict[str, int] = {}  # proxy session -> new questions; never reset
        self._slot: str | None = None  # approval ID of the entry holding the form slot
        self._slot_freed: asyncio.Event | None = None  # set when the slot holder ends
        self._asks: dict[str, tuple[int, asyncio.Future[ApprovalAnswer | None]]] = {}
        if isinstance(self._modes, ApprovalModeController):
            self._modes.subscribe(self._on_mode_change)

    def _snapshot(self) -> ApprovalModeSnapshot:
        """The one place the mode is read; applies a due lease expiry first."""
        return self._modes.snapshot()

    def _current_settings(self) -> ApprovalSettings:
        """The settings of the current mode snapshot."""
        return self._snapshot().settings

    def _on_mode_change(self, revision: int) -> None:
        """Invalidate consent from older revisions (ADR-0011 section 1c)."""
        self._table.invalidate_before(revision)
        for asked_under, waiting in list(self._asks.values()):
            if asked_under < revision:
                waiting.cancel()
        self._refresh_slot()
        if self._slot_freed is not None:  # wake queued questions: they are now stale
            self._slot_freed.set()
            self._slot_freed = None

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        snap = self._snapshot()
        settings, revision = snap.settings, snap.revision
        # A deep snapshot: what is hashed and what is shown cannot change during a wait.
        subject = subject.model_copy(deep=True)
        basis = subject.basis()  # raises for arguments that are not strict JSON: a block
        if snap.dispatch_blocked:
            return _unavailable(revision)
        if channel is not None and channel.kind not in _FORM_KINDS:
            channel = None  # a client channel is never TERMINAL; ignore a broken one
        if channel is not None and channel.carried is not None:
            return self._use_carried(ctx, revision, channel.kind, channel.carried, basis)

        # Existing terminal consent belongs to the subject, not the retry's newly advertised
        # form capability. Carried form answers retain precedence and their single-use rules.
        if settings.terminal and isinstance(self._terminal, _TerminalConsent):
            reusable = self._terminal.reuse(ctx, basis=basis, mode_revision=revision)
            if reusable is not None:
                return reusable

        impact = subject.decision.impact
        scope = any(r.code in TERMINAL_ONLY_CODES for r in subject.decision.reasons)
        if channel is None or not form_allowed(
            settings, impact, capable=channel is not None, scope=scope
        ):
            return await self._use_terminal(settings, revision, subject, ctx, basis, False)

        code = new_code()
        message = build_prompt(subject, code)
        if message is None:
            if settings.oversize == "terminal":
                return await self._use_terminal(settings, revision, subject, ctx, basis, True)
            return _oversize(revision)
        return await self._ask(settings, revision, channel, ctx, basis, code, message)

    # ------------------------------------------------------------------ answers and routing

    def _use_carried(
        self,
        ctx: DecisionContext,
        revision: int,
        kind: ApprovalChannelKind,
        carried: CarriedAnswer,
        basis: str,
    ) -> ApprovalResult:
        """Look up the echoed approval ID and use its entry once (ADR-0011 section 5)."""
        check, approval_ref = self._table.answer(
            carried.approval_id,
            session_id=ctx.session_id,
            revision=revision,
            channel=kind,
            basis=basis,
            code=_answered_code(carried.answer),
        )
        self._refresh_slot()
        return self._from_check(check, approval_ref, revision, kind, basis)

    async def _use_terminal(
        self,
        settings: ApprovalSettings,
        revision: int,
        subject: ApprovalSubject,
        ctx: DecisionContext,
        basis: str,
        oversize: bool,
    ) -> ApprovalResult:
        if not settings.terminal:
            return _oversize(revision) if oversize else _unavailable(revision)
        return await self._terminal.request(
            subject,
            ctx,
            basis=basis,
            oversize=oversize,
            mode_revision=revision,
            reserve_question=lambda: self._reserve_question(settings, ctx),
        )

    # ------------------------------------------------------------------ asking with a form

    async def _ask(
        self,
        settings: ApprovalSettings,
        revision: int,
        channel: ApprovalChannel,
        ctx: DecisionContext,
        basis: str,
        code: str,
        message: str,
    ) -> ApprovalResult:
        kind = channel.kind
        started = self._clock()
        deadline = started + settings.timeout_s  # queueing and the form share one interval
        if not self._has_budget(settings, ctx):
            return _result(ApprovalOutcome.DENIED, EscalationCode.PROMPT_LIMIT, revision)
        try:
            await self._wait_for_slot(deadline, revision)
        except TimeoutError:
            return _result(
                ApprovalOutcome.TIMEOUT,
                EscalationCode.TIMEOUT,
                revision,
                channel=kind,
                wait_ms=self._ms_since(started),
            )
        # No await from here to the slot claim: the mode gate, budget, entry and slot are
        # checked and taken atomically.
        snap = self._snapshot()
        if snap.revision != revision:  # the mode changed while this question was queued
            return _result(ApprovalOutcome.DENIED, EscalationCode.STALE, revision, channel=kind)
        if snap.dispatch_blocked:
            return _unavailable(revision)
        if not self._reserve_question(settings, ctx):
            return _result(ApprovalOutcome.DENIED, EscalationCode.PROMPT_LIMIT, revision)
        try:
            entry = self._table.create(
                session_id=ctx.session_id,
                revision=revision,
                basis=basis,
                code=code,
                channel=kind,
                deadline=deadline,
            )
        except TableFullError:
            return _unavailable(revision)
        self._slot = entry.approval_id
        form = ApprovalForm(
            approval_id=entry.approval_id, message=message, field=FIELD_NAME, length=CODE_LENGTH
        )
        asking = asyncio.ensure_future(channel.ask(form))
        self._asks[entry.approval_id] = (revision, asking)
        keep = False
        try:
            async with asyncio.timeout(max(0.0, deadline - self._clock())):
                answer = await asking
            if kind is ApprovalChannelKind.INPUT_REQUIRED:
                # Any value returned here is ignored: the answer counts only on the retry.
                keep = True
                return _result(
                    ApprovalOutcome.PENDING,
                    EscalationCode.PENDING,
                    revision,
                    channel=kind,
                    approval_ref=entry.approval_ref,
                )
            gate = self._snapshot()  # expiry is applied before the answer is used
            if gate.dispatch_blocked:
                return _unavailable(revision)
            check, approval_ref = self._table.answer(
                entry.approval_id,
                session_id=ctx.session_id,
                revision=gate.revision,
                channel=kind,
                basis=basis,
                code=_answered_code(answer),
            )
            return self._from_check(
                check, approval_ref, revision, kind, basis, wait_ms=self._ms_since(started)
            )
        except TimeoutError:
            return _result(
                ApprovalOutcome.TIMEOUT,
                EscalationCode.TIMEOUT,
                revision,
                channel=kind,
                approval_ref=entry.approval_ref,
                wait_ms=self._ms_since(started),
            )
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if (current is not None and current.cancelling()) or not asking.cancelled():
                raise  # the call itself was cancelled
            # A mode change withdrew this form: its consent is stale.
            return _result(
                ApprovalOutcome.DENIED,
                EscalationCode.STALE,
                revision,
                channel=kind,
                approval_ref=entry.approval_ref,
            )
        except Exception:  # a failed delivery; the question still counts (ADR-0011 section 7)
            return _result(
                ApprovalOutcome.UNAVAILABLE,
                EscalationCode.UNAVAILABLE,
                revision,
                channel=kind,
                approval_ref=entry.approval_ref,
            )
        finally:
            self._asks.pop(entry.approval_id, None)
            if not asking.done():
                asking.cancel()
            # A timeout, a cancellation or a failure withdraws the question; a pending
            # INPUT_REQUIRED entry keeps the slot until it is answered, expires or a mode
            # change invalidates it.
            if not keep:
                self._table.withdraw(entry.approval_id)
            self._refresh_slot()

    async def _wait_for_slot(self, deadline: float, revision: int) -> None:
        """Wait until no form is open or the mode changed; ``TimeoutError`` at ``deadline``."""
        while True:
            if self._snapshot().revision != revision:
                return  # the caller reports the queued question as stale
            if self._slot_is_free():
                return
            now = self._clock()
            if now >= deadline:
                raise TimeoutError
            until = deadline
            for other in (self._table.deadline_of(self._slot or ""), self._modes.next_deadline()):
                if other is not None:
                    until = min(until, other)
            if self._slot_freed is None:
                self._slot_freed = asyncio.Event()
            freed = self._slot_freed
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(max(0.0, until - now)):
                    await freed.wait()

    def _slot_is_free(self) -> bool:
        self._refresh_slot()
        return self._slot is None

    def _refresh_slot(self) -> None:
        """Release the slot if its entry ended (answered, withdrawn, expired or invalidated)."""
        if self._slot is not None and not self._table.is_pending(self._slot):
            self._slot = None
            if self._slot_freed is not None:
                self._slot_freed.set()
                self._slot_freed = None

    # ------------------------------------------------------------------ budget and results

    def _has_budget(self, settings: ApprovalSettings, ctx: DecisionContext) -> bool:
        return self._questions.get(ctx.session_id, 0) < settings.max_prompts

    def _reserve_question(self, settings: ApprovalSettings, ctx: DecisionContext) -> bool:
        """Count one new question for the session, or ``False`` if the budget is spent."""
        if not self._has_budget(settings, ctx):
            return False
        self._questions[ctx.session_id] = self._questions.get(ctx.session_id, 0) + 1
        return True

    def _from_check(
        self,
        check: AnswerCheck,
        approval_ref: str | None,
        revision: int,
        kind: ApprovalChannelKind,
        basis: str,
        *,
        wait_ms: float = 0.0,
    ) -> ApprovalResult:
        outcome, code = _CHECK_CODES[check]
        return _result(
            outcome,
            code,
            revision,
            channel=kind,
            basis=basis,
            approval_ref=approval_ref,
            wait_ms=wait_ms,
        )

    def _ms_since(self, started: float) -> float:
        return max(0.0, (self._clock() - started) * 1000.0)
