"""Terminal fallback: immutable full displays and single-use grants on the shared table."""

from __future__ import annotations

import math
from collections.abc import Callable

from mcp_security_proxy.core import (
    ApprovalChannelKind,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSubject,
    DecisionContext,
    EscalationCode,
)
from mcp_security_proxy.escalation.ipc_frames import FrameError, encode
from mcp_security_proxy.escalation.modes import ApprovalModeController
from mcp_security_proxy.escalation.prompt import REASON_TEXTS, escape
from mcp_security_proxy.escalation.table import ApprovalTable, EntryState, TableFullError


def full_display(subject: ApprovalSubject) -> str:
    """Only basis-bound facts and fixed prose; no descriptions or arbitrary reason messages."""
    lines = [
        f"Server: {escape(subject.call.server_id)}",
        f"Tool: {escape(subject.call.tool_name)}",
        f"Impact: {subject.decision.impact.value if subject.decision.impact else 'unknown'}",
        "Reasons:",
    ]
    for code in sorted({r.code for r in subject.decision.reasons}):
        lines.append(
            f"- {escape(code)}: {REASON_TEXTS.get(code, 'Another check requires approval.')}"
        )
    lines.extend(
        [
            f"Descriptor fingerprint: {escape(subject.descriptor_fingerprint)}",
            "Arguments (complete escaped JSON):",
        ]
    )
    lines.extend(f"  {escape(k)}: {escape(v)}" for k, v in sorted(subject.call.arguments.items()))
    lines.append("End of arguments.")
    return "\n".join(lines)


class TerminalApprover:
    """Mutated only on the proxy event loop, together with modes and the form approver."""

    def __init__(self, modes: ApprovalModeController, table: ApprovalTable) -> None:
        self.modes, self.table = modes, table
        self.available = False  # published endpoint lifecycle enables it, never configuration alone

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
        snap = self.modes.snapshot()

        def result(
            outcome: ApprovalOutcome, code: EscalationCode, ref: str | None = None
        ) -> ApprovalResult:
            return ApprovalResult(
                outcome=outcome,
                code=code,
                channel=ApprovalChannelKind.TERMINAL,
                mode_revision=mode_revision,
                approval_ref=ref,
                basis=basis if outcome is ApprovalOutcome.APPROVED else None,
            )

        if not self.available or snap.dispatch_blocked or not snap.settings.terminal:
            return result(ApprovalOutcome.UNAVAILABLE, EscalationCode.UNAVAILABLE)
        if snap.revision != mode_revision:
            return result(ApprovalOutcome.DENIED, EscalationCode.STALE)
        grant = self.table.use_grant(
            session_id=ctx.session_id,
            revision=mode_revision,
            channel=ApprovalChannelKind.TERMINAL,
            basis=basis,
        )
        if grant is not None:
            return result(ApprovalOutcome.APPROVED, EscalationCode.APPROVED, grant.approval_ref)
        for entry in self.table.terminal_entries():
            if (entry.session_id, entry.revision, entry.basis) == (
                ctx.session_id,
                mode_revision,
                basis,
            ):
                return result(ApprovalOutcome.PENDING, EscalationCode.PENDING, entry.approval_ref)
        display = full_display(subject)
        # Reserve the entire inspect envelope including worst-case identifiers/deadline.
        try:
            encode(
                {
                    "result": "ok",
                    "entry_id": "x" * 32,
                    "basis": basis,
                    "revision": mode_revision,
                    "remaining_s": 3600,
                    "state": "pending",
                    "display": display,
                }
            )
        except FrameError:
            return result(ApprovalOutcome.UNAVAILABLE, EscalationCode.OVERSIZE)
        if not reserve_question():
            return result(ApprovalOutcome.DENIED, EscalationCode.PROMPT_LIMIT)
        try:
            entry = self.table.create(
                session_id=ctx.session_id,
                revision=mode_revision,
                basis=basis,
                code="",
                channel=ApprovalChannelKind.TERMINAL,
                deadline=self.table.now() + snap.settings.timeout_s,
                display=display,
            )
        except TableFullError:
            return result(ApprovalOutcome.UNAVAILABLE, EscalationCode.UNAVAILABLE)
        return result(ApprovalOutcome.PENDING, EscalationCode.PENDING, entry.approval_ref)

    def inspect(self, entry_id: str) -> dict[str, object]:
        snap = self.modes.snapshot()
        entry = self.table.terminal_entry(entry_id)
        if entry is None or entry.revision != snap.revision or snap.dispatch_blocked:
            return {"result": "stale"}
        return {
            "result": "ok",
            "entry_id": entry.approval_id,
            "basis": entry.basis,
            "revision": entry.revision,
            "state": entry.state.value,
            "remaining_s": max(0, math.ceil(entry.deadline - self.table.now())),
            "display": entry.display,
        }

    def grant(self, entry_id: str, basis: str, revision: int) -> dict[str, object]:
        snap = self.modes.snapshot()  # apply expiry before looking up consent
        entry = self.table.terminal_entry(entry_id)
        if (
            not self.available
            or snap.dispatch_blocked
            or entry is None
            or entry.revision != revision
            or revision != snap.revision
            or entry.basis != basis
        ):
            return {"result": "stale"}
        if entry.state is EntryState.GRANTED:
            return {"result": "granted"}  # lost-reply retry never renews deadline
        granted = self.table.grant(entry_id, ttl_s=snap.settings.timeout_s, revision=revision)
        return {"result": "granted" if granted else "stale"}
