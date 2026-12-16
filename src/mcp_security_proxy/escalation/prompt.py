"""The approval form's message: one fixed template, complete or not at all (ADR-0011 section 6).

Layout, top to bottom: the code, then server, tool, impact, the reasons, the descriptor
fingerprint, then every argument, one per line in canonical key order. Every untrusted label,
key and value is rendered as JSON with every non-ASCII and control character escaped, so none
can start a line, imitate a template heading, reorder text with direction controls or hide
behind a look-alike. Reasons are shown by code, in the basis order (sorted, unique), each with
one fixed text from ``REASON_TEXTS``; nothing outside the approval basis is displayed.

Nothing is ever cut. If one rendered value exceeds ``MAX_VALUE_CHARS`` or the whole message
exceeds ``MAX_MESSAGE_CHARS`` (both counted after escaping, template included),
``build_prompt`` returns ``None`` and the call cannot be approved with a form. The one
exception is ``flow_lines``, the terminal-only flow section (ADR-0024), which cuts with a
visible note.

The message contains the code: it is shown to the client, never logged.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from mcp_security_proxy.core import ApprovalSubject, Decision, FlowTaint

__all__ = [
    "FIELD_NAME",
    "FLOW_CODE",
    "MAX_FLOW_TEXT_CHARS",
    "MAX_MESSAGE_CHARS",
    "MAX_VALUE_CHARS",
    "REASON_TEXTS",
    "SCOPE_CODE",
    "TERMINAL_ONLY_CODES",
    "build_prompt",
    "escape",
    "flow_lines",
    "out_of_scope_lines",
]

FIELD_NAME = "approval_code"  # the form's one required string field
MAX_VALUE_CHARS = 4096  # one rendered argument value, escaping included
MAX_MESSAGE_CHARS = 16384  # the whole message; equals ApprovalForm's ceiling

# One fixed text per reason code that can lead to an approval question. A code without an
# entry is still shown (it is part of the basis) with the generic text.
REASON_TEXTS: dict[str, str] = {
    "policy.rule_escalate": "A policy rule requires approval for this call.",
    "policy.hint_raised_impact": "The server's hints raised this tool's impact.",
    "policy.unknown_tool": "No policy rule covers this tool.",
    "guard.session_tainted": "Untrusted content was seen earlier in this session.",
    "guard.mid_confidence": "The local guard was unsure about content in this call.",
    "router.strong_indicator": "A strong injection indicator was found.",
    "intent.destination_unmentioned": (
        "The complete destination set could not be confirmed against the user's intent record."
    ),
    "provenance.destination_observed": "A destination was first observed locally in tool content.",
    "provenance.coverage_incomplete": "Destination provenance coverage is incomplete.",
    "scope.unnamed_sensitive_value": (
        "A sensitive argument value is not named in your request or the policy."
    ),
    "policy.sensitive_unjudgeable": "A sensitive argument value could not be checked.",
    "flow.untrusted_to_sink": (
        "This call sends free text after the session read untrusted content."
    ),
}
SCOPE_CODE = "scope.unnamed_sensitive_value"  # never answerable by an in-chat form (ADR-0023)
FLOW_CODE = "flow.untrusted_to_sink"  # never answerable by an in-chat form (ADR-0024)
# Escalations an agent client could answer itself: terminal only, whatever the settings say.
TERMINAL_ONLY_CODES = frozenset({SCOPE_CODE, FLOW_CODE})
MAX_FLOW_TEXT_CHARS = 1024  # one free-text value or name shown in the flow section
_GENERIC_REASON = "Another check requires approval for this call."
_NO_FINGERPRINT = "unavailable (the tool was never listed)"
_INDENT = "  "


def escape(value: object) -> str:
    """Compact JSON for ``value`` with every non-ASCII and control character escaped.

    ``ensure_ascii`` escapes everything outside ASCII and every C0 control; DEL, the one ASCII
    control it leaves, can occur only inside a string and is escaped here. Raises like
    ``core.canonical_json`` for values that are not strict JSON.
    """
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.replace("\x7f", "\\u007f")


def out_of_scope_lines(decision: Decision) -> list[str]:
    """One fixed ``Out of scope: <argument>`` line per scope reason, argument names only.

    The name is the operator's policy label, escaped like every other label; no value is shown
    here (values appear only in the arguments section).
    """
    names = sorted(
        {r.argument for r in decision.reasons if r.code == SCOPE_CODE and r.argument is not None}
    )
    return [f"Out of scope: {escape(name)}" for name in names]


def _cut(text: str) -> str:
    """``text`` limited to ``MAX_FLOW_TEXT_CHARS``, with a visible note when it was cut."""
    if len(text) <= MAX_FLOW_TEXT_CHARS:
        return text
    return (
        f"{text[:MAX_FLOW_TEXT_CHARS]} ... [cut: {len(text) - MAX_FLOW_TEXT_CHARS} more characters]"
    )


def _age(seconds: float) -> str:
    whole = max(0, int(seconds))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if whole >= size:
            return f"{whole // size}{unit}"
    return f"{whole}s"


def flow_lines(subject: ApprovalSubject, now: datetime | None = None) -> list[str]:
    """The ``flow.untrusted_to_sink`` section of the terminal display (ADR-0024 section 4).

    Sources (server, tool, age; a shared-marker or unreadable state says so), the named values
    of the sink and the free-text arguments as sent, marked untrusted and cut at
    ``MAX_FLOW_TEXT_CHARS`` with a visible note. Empty when the subject carries no flow evidence.
    Displayed only: never stored or logged. Every agent-controlled string is escaped.
    """
    evidence = subject.flow
    if evidence is None:
        return []
    moment = now if now is not None else datetime.now(UTC)
    assessment = evidence.assessment
    lines = ["Untrusted sources seen in this session:"]
    if assessment.state is FlowTaint.SESSION:
        lines.append("- another server or a built-in tool in this session")
    elif assessment.state is FlowTaint.UNKNOWN:
        lines.append("- the flow state could not be read; treated as untrusted")
    elif not assessment.sources:
        lines.append("- an untrusted result delivered by this proxy")
    lines.extend(
        f"- {escape(f'{source.server_id}/{source.tool_name}')}, "
        f"{_age((moment - source.seen_at).total_seconds())} ago"
        for source in assessment.sources
    )
    arguments = subject.call.arguments
    if evidence.named:
        lines.append("Named values of this call (policy-declared):")
        lines.extend(
            f"{_INDENT}{escape(name)}: {_cut(escape(arguments.get(name)))}"
            for name in evidence.named
        )
    if evidence.free_text:
        lines.append(
            "Free-text arguments, UNTRUSTED data from the agent's call, shown as sent "
            f"(each cut at {MAX_FLOW_TEXT_CHARS} characters):"
        )
        lines.extend(
            f"{_INDENT}[untrusted] {_cut(escape(name))}: {_cut(escape(arguments.get(name)))}"
            for name in evidence.free_text
        )
    return lines


def build_prompt(subject: ApprovalSubject, code: str) -> str | None:
    """Render the complete form message for ``subject``, or ``None`` if it does not fit."""
    call, decision = subject.call, subject.decision
    impact = "unknown" if decision.impact is None else decision.impact.value
    fingerprint = subject.descriptor_fingerprint or _NO_FINGERPRINT
    lines = [
        f"Approval code: {code}",
        "To approve this one tool call, enter the approval code. Decline or cancel to block it.",
        f"Server: {escape(call.server_id)}",
        f"Tool: {escape(call.tool_name)}",
        f"Impact: {impact}",
        "Reasons:",
    ]
    for reason_code in sorted({reason.code for reason in decision.reasons}):
        text = REASON_TEXTS.get(reason_code, _GENERIC_REASON)
        lines.append(f"- {escape(reason_code)}: {text}")
    lines.extend(out_of_scope_lines(decision))
    if subject.provenance_evidence:
        lines.append("First local observations (not proof of origin or influence):")
        for evidence in subject.provenance_evidence:
            lines.append(f"- {escape(evidence.model_dump(mode='json'))}")
    lines.append(f"Descriptor fingerprint: {fingerprint}")
    lines.append("Arguments (JSON, one per line, every non-ASCII character escaped):")
    if not call.arguments:
        lines.append(f"{_INDENT}(none)")
    for key in sorted(call.arguments):
        value = escape(call.arguments[key])
        if len(value) > MAX_VALUE_CHARS:
            return None
        lines.append(f"{_INDENT}{escape(key)}: {value}")
    lines.append("End of arguments.")
    message = "\n".join(lines)
    return message if len(message) <= MAX_MESSAGE_CHARS else None
