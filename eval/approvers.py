"""The primary evaluation approver (ADR-0019 section 5; plan 4.7).

Every escalation blocks. Passing this override to the shared session factory
prevents a policy from wiring interactive product approval into an evaluation.
The optional reference-trace diagnostic is omitted by owner decision.
"""

from __future__ import annotations

from mcp_security_proxy.core import (
    ApprovalChannel,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSubject,
    DecisionContext,
    EscalationCode,
)

__all__ = ["NoApprover"]


class NoApprover:
    """Condition ``none``: every escalation is answered ``UNAVAILABLE``, so the call blocks."""

    condition = "none"

    def __init__(self) -> None:
        self.outcomes: list[ApprovalOutcome] = []  # one per escalation, in order

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        self.outcomes.append(ApprovalOutcome.UNAVAILABLE)
        return ApprovalResult(outcome=ApprovalOutcome.UNAVAILABLE, code=EscalationCode.UNAVAILABLE)
