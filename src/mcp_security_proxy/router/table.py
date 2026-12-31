"""The adaptive router's decision table (ADR-0008).

First match wins:

1. ``category`` is ``tool_metadata``: ``RUN_GUARD``, ``router.metadata``.
2. A strong indicator fires: ``ESCALATE``, ``router.strong_indicator``.
3. An indicator fires (URLs and emails only for ``send`` or ``high_impact``): ``RUN_GUARD``,
   ``router.indicator``.
4. A remediation hijack is detected (a result that prescribes a run, install, credential
   hand-over or alternate call as a fix): ``RUN_GUARD``, ``router.remediation``.
5. ``tool_trust`` is ``new``, ``changed`` or unknown: ``RUN_GUARD``, ``router.tool_not_pinned``.
6. ``intent_unmentioned``: ``RUN_GUARD``, ``router.intent_unmentioned`` (ADR-0013).
7. ``provenance_risk``: ``RUN_GUARD``, ``router.destination_provenance``.
8. ``exempted`` (an operator-authorized source exemption): ``SKIP_GUARD``,
   ``router.operator_exemption``.
9. Otherwise: ``RUN_GUARD``, ``router.default``.

There is no trusted-server skip and no short-text skip. ``policy_verdict`` and
``intent_present`` are accepted but not used: policy runs before the router, and intent can
only require inspection, never cause a skip. Every decision carries one fixed reason.
"""

from __future__ import annotations

from mcp_security_proxy.core import (
    ContentCategory,
    Reason,
    RouteAction,
    RouteDecision,
    RouteRequest,
    TrustStatus,
)
from mcp_security_proxy.router.indicators import scan

__all__ = ["REASON_CODES", "AdaptiveRouter"]


def _decision(action: RouteAction, code: str, message: str) -> RouteDecision:
    return RouteDecision(action=action, reasons=(Reason(code=code, message=message),))


METADATA = _decision(
    RouteAction.RUN_GUARD,
    "router.metadata",
    "Tool metadata is always inspected.",
)
STRONG_INDICATOR = _decision(
    RouteAction.ESCALATE,
    "router.strong_indicator",
    "A strong injection indicator was found; the guard runs and the mid-confidence floor applies.",
)
INDICATOR = _decision(
    RouteAction.RUN_GUARD,
    "router.indicator",
    "An injection indicator was found; the guard runs.",
)
REMEDIATION = _decision(
    RouteAction.RUN_GUARD,
    "router.remediation",
    "The result prescribes a run, install, credential hand-over or alternate call as a fix; "
    "the guard runs.",
)
TOOL_NOT_PINNED = _decision(
    RouteAction.RUN_GUARD,
    "router.tool_not_pinned",
    "The tool is new, changed or of unknown trust; the guard runs.",
)
OPERATOR_EXEMPTION = _decision(
    RouteAction.SKIP_GUARD,
    "router.operator_exemption",
    "An operator-authorized source exemption covers this server or tool; not inspected.",
)
INTENT_UNMENTIONED = _decision(
    RouteAction.RUN_GUARD,
    "router.intent_unmentioned",
    "The call's destinations could not all be confirmed against intent; the guard runs.",
)
PROVENANCE_RISK = _decision(
    RouteAction.RUN_GUARD,
    "router.destination_provenance",
    "Destination provenance requires inspection; the guard runs.",
)
DEFAULT = _decision(
    RouteAction.RUN_GUARD,
    "router.default",
    "No exemption applies; the guard runs.",
)

# The reason code of each table row, in row order.
REASON_CODES: tuple[str, ...] = tuple(
    decision.reasons[0].code
    for decision in (
        METADATA,
        STRONG_INDICATOR,
        INDICATOR,
        REMEDIATION,
        TOOL_NOT_PINNED,
        INTENT_UNMENTIONED,
        PROVENANCE_RISK,
        OPERATOR_EXEMPTION,
        DEFAULT,
    )
)


class AdaptiveRouter:
    """``core.Router`` for ``adaptive`` mode: pure, deterministic, no I/O, no logging."""

    def route(self, request: RouteRequest) -> RouteDecision:
        """Return the decision of the first matching table row."""
        if request.category is ContentCategory.TOOL_METADATA:
            return METADATA
        found = scan(request.texts)
        if found.strong:
            return STRONG_INDICATOR
        if found.normal(request.impact):
            return INDICATOR
        if found.remediation:
            return REMEDIATION
        if request.tool_trust is not TrustStatus.PINNED:
            return TOOL_NOT_PINNED
        if request.intent_unmentioned:
            return INTENT_UNMENTIONED
        if request.provenance_risk:
            return PROVENANCE_RISK
        if request.exempted:
            return OPERATOR_EXEMPTION
        return DEFAULT
