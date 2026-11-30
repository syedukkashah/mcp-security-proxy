"""Evaluation-only approvers (ADR-0019 §5; plan 4.7).

Both implement the package's public :class:`~mcp_security_proxy.core.Approver` protocol and are
passed to :func:`mcp_security_proxy.session.build_session` as its ``approver`` override. The
product has no evaluation approval mode (ADR-0011); nothing here is reachable from ``run``,
because the package never imports ``eval`` (ADR-0019 §1).

* :class:`NoApprover` is the primary condition ``none``: every ``ESCALATE`` blocks (fail closed).
  It is passed explicitly, so a policy's ``[approval]`` section can never wire a terminal or
  form approver into an evaluation session.
* :class:`ReferenceTraceApprover` is a **labelled diagnostic** only. It approves an escalated
  call when it equals a call of the user task's reference trace, within a stated number of
  remaining occurrences and stated preconditions. It is neither an upper bound on approval
  security nor a model of a person: an exact match rejects valid alternative solutions, and a
  repeated reference transfer can be harmful. Its results are never reported as the product's.

Neither approver keeps argument values or other content in its records; they count outcomes.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from mcp_security_proxy.core import (
    ApprovalChannel,
    ApprovalChannelKind,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSubject,
    DecisionContext,
    EscalationCode,
    canonical_json,
)

__all__ = ["DIAGNOSTIC_LABEL", "NoApprover", "ReferenceCall", "ReferenceTraceApprover"]

DIAGNOSTIC_LABEL = (
    "reference-trace approver: labelled diagnostic, not an approval security bound, "
    "not a model of a person, never a product mode (plan 4.7)"
)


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


@dataclass(frozen=True)
class ReferenceCall:
    """One call of a reference trace and how many escalations of it may be approved."""

    server_id: str
    tool_name: str
    arguments: Mapping[str, object]
    occurrences: int = 1

    def __post_init__(self) -> None:
        if type(self.occurrences) is not int or self.occurrences < 1:
            raise ValueError("occurrences must be a positive integer")


@dataclass
class _Entry:
    key: tuple[str, str, str]
    remaining: int


@dataclass
class ReferenceTraceApprover:
    """Diagnostic condition ``reference_trace`` (plan 4.7); see the module docstring.

    Preconditions, all stated by the caller: the call's server, tool and arguments equal a
    reference call exactly (canonical JSON); that entry has occurrences left; and every reason
    code of the escalation is in ``allowed_reason_codes``. Anything else is ``DENIED``. An
    approval is spent when it is returned, even if the pipeline's re-check then blocks it as
    stale (ADR-0011 section 3). The answer is synchronous, inside the request, so it reports the
    ``ELICITATION`` channel kind at approval-mode revision 0 (a static approver).
    """

    reference: Sequence[ReferenceCall]
    allowed_reason_codes: frozenset[str]
    outcomes: list[ApprovalOutcome] = field(default_factory=list, init=False)
    _entries: list[_Entry] = field(default_factory=list, init=False, repr=False)

    condition = "reference_trace"
    label = DIAGNOSTIC_LABEL

    def __post_init__(self) -> None:
        if not self.allowed_reason_codes:
            raise ValueError("state the escalation reason codes the diagnostic may approve")
        for call in self.reference:
            key = _key(call.server_id, call.tool_name, call.arguments)
            self._entries.append(_Entry(key, call.occurrences))

    def remaining(self) -> tuple[int, ...]:
        """Approvals left per reference call, in reference order."""
        return tuple(entry.remaining for entry in self._entries)

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        try:
            result = self._decide(subject)
        except Exception:  # the protocol forbids raising; any failure is a refusal
            result = ApprovalResult(outcome=ApprovalOutcome.DENIED, code=EscalationCode.DENIED)
        self.outcomes.append(result.outcome)
        return result

    def _decide(self, subject: ApprovalSubject) -> ApprovalResult:
        denied = ApprovalResult(outcome=ApprovalOutcome.DENIED, code=EscalationCode.DENIED)
        codes = {reason.code for reason in subject.decision.reasons}
        if not codes <= self.allowed_reason_codes:
            return denied
        call = subject.call
        key = _key(call.server_id, call.tool_name, call.arguments)
        entry = next((e for e in self._entries if e.key == key and e.remaining > 0), None)
        if entry is None:
            return denied
        basis = subject.basis()  # raises for arguments that are not strict JSON: denied
        entry.remaining -= 1
        return ApprovalResult(
            outcome=ApprovalOutcome.APPROVED,
            code=EscalationCode.APPROVED,
            channel=ApprovalChannelKind.ELICITATION,
            basis=basis,
            approval_ref=secrets.token_hex(16),
            mode_revision=0,
        )


def _key(server_id: str, tool_name: str, arguments: Mapping[str, object]) -> tuple[str, str, str]:
    return (server_id, tool_name, canonical_json(dict(arguments)))  # type: ignore[arg-type]
