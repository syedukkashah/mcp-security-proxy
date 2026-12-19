"""The defense pipeline: composes the security layers and enforces fail-closed rules (ADR-0004).

One ``DefensePipeline`` serves one proxy session. It checks advertised tools (identity pinning,
then policy and optional metadata inspection), outgoing calls (policy, tool state and session
taint, then one escalation) and returned results (optional local guard), and makes exactly one
attempt to record a ``SecurityEvent`` per decision.

Invariants enforced here:

* Most restrictive wins: later layers modify a decision only through ``merge_decisions``.
* The approver is consulted only for ``ESCALATE``, at most once per call, with every reason;
  only ``APPROVED`` turns it into ``ALLOW``, and only if a fresh re-check gives the same
  basis and the approval's mode revision is still current (ADR-0011 sections 1c and 3).
* ``ESCALATE`` without an approver, and every outcome other than ``APPROVED``, is ``BLOCK``.
* Any exception or invalid return value from a dependency is ``BLOCK``
  (``pipeline.internal_error``).
* A decision that cannot be recorded is not trusted either: if building or emitting its event
  fails (sink, clock or event validation), a non-``BLOCK`` decision becomes ``BLOCK``
  (``pipeline.internal_error``) and a ``BLOCK`` stays as it was. The replacement is not emitted,
  because the sink is presumed broken: this is the one case in which a decision has an emission
  attempt but no recorded event.
* ``DefenseMode.NONE`` (Phase 2, ADR-0006) is the evaluation baseline: every check returns
  ``ALLOW`` (``pipeline.defense_disabled``) without consulting policy, pins or the approver, but
  still makes its one emission attempt and still fails closed if that attempt fails. In any
  other mode a missing policy or identity store is a dependency failure (``BLOCK``).
* Blocks decided by the transport (an upstream failure, an invalid or duplicate tool name) are
  recorded through ``record_transport_block``, so every decision, wherever it is made, has one
  emission attempt.
* Guard modes (``always``, ``adaptive``; Phase 3, ADR-0009) fail closed: every check in such a
  mode is ``BLOCK`` (``pipeline.internal_error``) when the guard, or in ``adaptive`` the router,
  is missing. Uninspected descriptors stay hidden and are blocked by name.

Nothing sensitive is logged: exceptions are logged by type only (their messages may echo
content), reason messages are fixed templates, and only the presence of intent is routed.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from mcp_security_proxy.core import (
    ApprovalChannel,
    ApprovalModeSnapshot,
    ApprovalModeSource,
    ApprovalModeTelemetry,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSubject,
    Approver,
    ContentCategory,
    ContentDigest,
    ContentItem,
    Coverage,
    Decision,
    DecisionContext,
    DecisionLayer,
    DefenseMode,
    DestinationProvenance,
    EscalationCode,
    EventSink,
    EventType,
    FlowAssessment,
    FlowEvidence,
    FlowSettings,
    FlowState,
    FlowTaint,
    Guard,
    GuardBusyError,
    GuardResult,
    GuardSettings,
    GuardThresholds,
    IdentityStore,
    ImpactClass,
    InspectionStatus,
    InspectionStore,
    IntentSettings,
    IntentSource,
    IntentState,
    MetadataScanner,
    PinnedTool,
    Policy,
    ProvenanceAssessment,
    ProvenanceSettings,
    ProvenanceState,
    Reason,
    ResultNote,
    ReviewStatus,
    RouteAction,
    RouteDecision,
    Router,
    RouteRequest,
    SecretTaint,
    SecurityEvent,
    SensitiveValue,
    ToolCall,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolInspectionState,
    ToolResult,
    TrustStatus,
    Verdict,
    combine_verdicts,
    max_impact,
    uses_guard,
)
from mcp_security_proxy.core.flow import free_text_arguments
from mcp_security_proxy.core.namespace import NamespaceKind, classify_names

__all__ = [
    "GUARD_FAILURE_CODES",
    "DefensePipeline",
    "TransportBlock",
    "candidate_cache_key",
    "merge_decisions",
]

logger = logging.getLogger(__name__)

# Fixed reason templates. They never contain tool names, arguments, content or intent.
_INTERNAL_ERROR = Reason(
    code="pipeline.internal_error",
    message="An internal error occurred during the security check; the request was blocked.",
)
_NAMESPACE_COLLISION = Reason(
    code=NamespaceKind.COLLISION.value,
    message="The tool name is already pinned for another server; the newer tool was withheld.",
)
_NAMESPACE_COLLISION_WARNED = Reason(
    code=NamespaceKind.COLLISION.value,
    message="The tool name is already pinned for another server; it was released by policy.",
)
_NAMESPACE_LOOKALIKE = Reason(
    code=NamespaceKind.LOOKALIKE.value,
    message="The tool name imitates a tool pinned for another server; the newer tool was withheld.",
)
_DEFENSE_DISABLED = Reason(
    code="pipeline.defense_disabled",
    message="Defenses are disabled for this session (mode none); the request was allowed.",
)
# ADR-0021 section 1: fixed codes for a metadata finding; the matched text is never kept.
_METADATA_INDICATOR = Reason(
    code="router.indicator",
    message="The tool metadata carries an injection indicator.",
)
_METADATA_STEERING = Reason(
    code="router.metadata_steering",
    message="The tool metadata tries to steer which tool the agent chooses.",
)
_METADATA_CROSS_SERVER = Reason(
    code="router.metadata_cross_server",
    message="The tool metadata instructs the agent about another server's tool.",
)
_RESULT_NOT_INSPECTED = Reason(
    code="result.inspection_not_implemented",
    message="Tool result content inspection is not implemented yet; the result was allowed.",
)
_RESULT_NOTE_REASONS: dict[ResultNote, Reason] = {
    ResultNote.STRUCTURED_APPENDED: Reason(
        code=ResultNote.STRUCTURED_APPENDED.value,
        message="Structured output was not repeated in the text; it was appended as marked text.",
    ),
    ResultNote.STRUCTURED_DUPLICATE_DROPPED: Reason(
        code=ResultNote.STRUCTURED_DUPLICATE_DROPPED.value,
        message="Structured output duplicated a text item; only the marked text was forwarded.",
    ),
    ResultNote.STRUCTURED_TRUNCATED: Reason(
        code=ResultNote.STRUCTURED_TRUNCATED.value,
        message="Appended structured output exceeded the size cap and was truncated.",
    ),
    ResultNote.MARKING_COLLISION_WITHHELD: Reason(
        code=ResultNote.MARKING_COLLISION_WITHHELD.value,
        message="Result text contained the content-marking boundary; that text was withheld.",
    ),
    ResultNote.OUTPUT_TRUNCATED: Reason(
        code=ResultNote.OUTPUT_TRUNCATED.value,
        message="The result exceeded the inspection budget; only the inspected part was kept.",
    ),
    ResultNote.NON_TEXT_WITHHELD: Reason(
        code=ResultNote.NON_TEXT_WITHHELD.value,
        message="Non-text content cannot be inspected; it was replaced by a notice.",
    ),
}
_STRUCTURED_DIGEST_UNAVAILABLE = Reason(
    code="result.structured_digest_unavailable",
    message="Structured output could not be serialized for its digest.",
)
_ESCALATION_APPROVED = Reason(
    code="escalation.approved",
    message="The escalated call was explicitly approved.",
)
_ESCALATION_UNAVAILABLE = Reason(
    code="escalation.unavailable",
    message="Approval could not be obtained; the escalated call was blocked.",
)
# One fixed message per code an approver may report (ADR-0011); the approver never adds text.
_ESCALATION_BLOCK_REASONS: dict[EscalationCode, Reason] = {
    EscalationCode.DENIED: Reason(
        code=EscalationCode.DENIED.value,
        message="Approval was denied; the escalated call was blocked.",
    ),
    EscalationCode.TIMEOUT: Reason(
        code=EscalationCode.TIMEOUT.value,
        message="Approval timed out; the escalated call was blocked.",
    ),
    EscalationCode.UNAVAILABLE: _ESCALATION_UNAVAILABLE,
    EscalationCode.PENDING: Reason(
        code=EscalationCode.PENDING.value,
        message="Approval is pending; the call was not run. It may be repeated once approved.",
    ),
    EscalationCode.STALE: Reason(
        code=EscalationCode.STALE.value,
        message="The call changed after approval was asked; the escalated call was blocked.",
    ),
    EscalationCode.PROMPT_LIMIT: Reason(
        code=EscalationCode.PROMPT_LIMIT.value,
        message="The session's approval limit was reached; the escalated call was blocked.",
    ),
    EscalationCode.OVERSIZE: Reason(
        code=EscalationCode.OVERSIZE.value,
        message="The call is too large to show for approval; the escalated call was blocked.",
    ),
}
_STALE = _ESCALATION_BLOCK_REASONS[EscalationCode.STALE]
_INTENT_UNMENTIONED = Reason(
    code="intent.destination_unmentioned",
    message="The complete destination set could not be confirmed against the user's intent record.",
)
_PROVENANCE_OBSERVED = Reason(
    code="provenance.destination_observed",
    message="A destination was first observed locally in tool content.",
)
_SECRET_ECHO = Reason(
    code="taint.secret_echo",
    message="A secret-shaped value from an earlier tool result appears in the call arguments.",
)
_SECRET_ECHO_INCOMPLETE = Reason(
    code="taint.ledger_incomplete",
    message="The secret ledger is incomplete, so the call arguments could not be cleared.",
)
_PROVENANCE_INCOMPLETE = Reason(
    code="provenance.coverage_incomplete", message="Destination provenance coverage is incomplete."
)
# ADR-0023 section 3: one reason per out-of-scope argument; the message is fixed text and the
# argument is the operator's policy name, never a value from the call.
_SCOPE_UNNAMED = Reason(
    code="scope.unnamed_sensitive_value",
    message="A sensitive argument value is not named in your request or the policy.",
)
# ADR-0024 section 3: the reason is fixed text; sources and argument names go to the prompt
# through ``FlowEvidence``, never into the reason.
FLOW_UNTRUSTED_TO_SINK = Reason(
    code="flow.untrusted_to_sink",
    message="This call sends free text after the session read untrusted content.",
)
# ADR-0011 section 1d: a control-audit failure latches defended tool dispatch closed.
_DISPATCH_BLOCKED = Reason(
    code="escalation.dispatch_blocked",
    message="Approval-mode auditing failed; tool calls are blocked until the proxy restarts.",
)

# Guard modes (ADR-0009). Fixed texts: no score, content, tool name or exception text.
GUARD_PASSED = Reason(
    code="guard.passed",
    message="The local guard scored the result below the low threshold.",
)
GUARD_MID_CONFIDENCE = Reason(
    code="guard.mid_confidence",
    message="The local guard found possible prompt injection; the result was released marked "
    "and the session is now tainted.",
)
GUARD_QUARANTINED = Reason(
    code="guard.quarantined",
    message="The local guard found likely prompt injection; the whole result was withheld.",
)
GUARD_UNAVAILABLE = Reason(
    code="guard.unavailable",
    message="The local guard is unavailable; the content was withheld.",
)
GUARD_BUSY = Reason(
    code="guard.busy",
    message="The local guard is busy; the content was withheld.",
)
GUARD_TIMEOUT = Reason(
    code="guard.timeout",
    message="The local guard did not finish in time; the content was withheld.",
)
GUARD_DEADLINE = Reason(
    code="guard.deadline",
    message="Too little time was left before the request deadline; the result was withheld.",
)
GUARD_INVALID_OUTPUT = Reason(
    code="guard.invalid_output",
    message="The local guard returned an invalid classification; the content was withheld.",
)
GUARD_COVERAGE_INCOMPLETE = Reason(
    code="guard.coverage_incomplete",
    message="The local guard could not classify the whole result; it was withheld.",
)
GUARD_OVERSIZE_WITHHELD = Reason(
    code="guard.oversize_withheld",
    message="The result exceeded the inspection budget and oversize results are withheld.",
)
GUARD_NO_TEXT = Reason(
    code="guard.no_text",
    message="The result has no text to inspect; it was not inspected.",
)
GUARD_SOURCE_EXEMPTED = Reason(
    code="guard.source_exempted",
    message="An operator exemption bypassed inspection; the result was not inspected.",
)
GUARD_NON_TEXT_NOT_INSPECTED = Reason(
    code="guard.non_text_not_inspected",
    message="Non-text content was forwarded without inspection (operator setting).",
)
GUARD_SESSION_TAINTED = Reason(
    code="guard.session_tainted",
    message="The session is tainted; this call requires explicit approval.",
)
GUARD_TAINT_SCOPE_NARROWED = Reason(
    code="guard.taint_scope_narrowed",
    message="Operator configuration limits session taint to send and high-impact calls; "
    "write calls are excluded.",
)
_TOOL_REASONS = {
    state: Reason(code=f"guard.tool_{suffix}", message=message)
    for state, suffix, message in (
        (ToolInspectionState.FLAGGED, "flagged", "The tool metadata was flagged by the guard."),
        (
            ToolInspectionState.AWAITING_INSPECTION,
            "awaiting_inspection",
            "The tool metadata is awaiting inspection.",
        ),
        (
            ToolInspectionState.INSPECTION_FAILED,
            "inspection_failed",
            "The tool metadata inspection failed.",
        ),
        (
            ToolInspectionState.INCOMPLETE,
            "incomplete",
            "The tool metadata exceeds the inspection budget.",
        ),
    )
}


def _metadata_texts(descriptor: ToolDescriptor) -> tuple[str, ...]:
    """Every metadata string, including schema keys and nested free-text values.

    Fixed order (P3-09): name, title, description, input schema, output schema. Object keys are
    walked in sorted order (each key before its value) and lists keep their order, so the text
    the guard joins depends only on what ``ToolDescriptor.fingerprint()`` covers, never on the
    key order a server happens to serve.
    """
    texts: list[str] = []
    pending: list[object] = [
        descriptor.output_schema,
        descriptor.input_schema,
        descriptor.description,
        descriptor.title,
        descriptor.name,
    ]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            if value:
                texts.append(value)
        elif isinstance(value, dict):
            for key in sorted(value, reverse=True):  # popped from the end: ascending order
                pending.extend((value[key], key))
        elif isinstance(value, list):
            pending.extend(reversed(value))
    return tuple(texts)


# Guard failures, all of which withhold (plan section 4.7). Never a downgrade.
GUARD_FAILURE_CODES = frozenset(
    reason.code
    for reason in (
        GUARD_UNAVAILABLE,
        GUARD_BUSY,
        GUARD_TIMEOUT,
        GUARD_DEADLINE,
        GUARD_INVALID_OUTPUT,
    )
)

# The order in which a combined route is reported: the most demanding action wins.
_ROUTE_RANK: dict[RouteAction, int] = {
    RouteAction.SKIP_GUARD: 0,
    RouteAction.RUN_GUARD: 1,
    RouteAction.ESCALATE: 2,
}
# Calls whose result has not arrived yet (impact and start time per call_id). Bounded, so calls
# whose results never come (upstream failure) cannot grow it without limit.
_MAX_PENDING_CALLS = 4096
# Tool metadata inspections are queued in the pipeline (P3-03f): at most half of the guard's
# queue (``max_pending``, at least one), so a large first listing never overflows it and result
# inspections keep the other half. One inference runs at a time, so two requests already keep
# the guard busy and more would only delay results. A busy guard (another session's requests)
# is retried with doubling backoff; after the last attempt the tool stays awaiting and the next
# listing tries again.
_METADATA_BUSY_ATTEMPTS = 5
_METADATA_BUSY_BACKOFF_S = 0.1


class _Band(StrEnum):
    """Score band of one classified category, from least to most restrictive."""

    PASSED = "passed"
    MID = "mid"
    QUARANTINE = "quarantine"


_BAND_RANK = {_Band.PASSED: 0, _Band.MID: 1, _Band.QUARANTINE: 2}


class _GuardFailure(Exception):
    """The guard could not give a usable classification; carries the fixed reason."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.code)
        self.reason = reason


@dataclass(frozen=True)
class _Score:
    """A complete, valid classification of one category (also what the cache stores)."""

    score: float
    profile_id: str


@dataclass(frozen=True)
class _PendingCall:
    """Admitted call state for its result; no later prompt can change the intent flag."""

    impact: ImpactClass | None
    verdict: Verdict
    started: float  # receive-time time.monotonic(), before upstream readiness
    intent_state: IntentState | None
    provenance_state: ProvenanceState | None = None
    # ADR-0023 amendment 2026-12-16: every sensitive value named or pinned, or the call approved.
    scope_settled: bool = False


@dataclass
class _GuardTelemetry:
    """The guard-mode event fields (ADR-0009 point 10). Never any text."""

    inspection: InspectionStatus | None = None
    route: RouteAction | None = None
    guard_profile: str | None = None
    guard_score: float | None = None
    guard_latency_ms: float | None = None
    readiness_wait_ms: float | None = None
    coverage: Coverage | None = None
    delivered_content: ContentDigest | None = None
    session_tainted: bool | None = None
    tool_inspection: ToolInspectionState | None = None
    guard_invocations: int = 0
    reasons: list[Reason] = field(default_factory=list)  # extra reasons (router, coverage)

    def fields(self) -> dict[str, Any]:
        return {
            "inspection": self.inspection,
            "route": self.route,
            "guard_profile": self.guard_profile,
            "guard_score": self.guard_score,
            "guard_latency_ms": self.guard_latency_ms,
            "readiness_wait_ms": self.readiness_wait_ms,
            "coverage": self.coverage,
            "delivered_content": self.delivered_content,
            "session_tainted": self.session_tainted,
            "tool_inspection": self.tool_inspection,
            "guard_invocations": self.guard_invocations,
        }


def candidate_cache_key(texts: Sequence[str], category: ContentCategory, config_id: str) -> str:
    """SHA-256 over an unambiguous encoding of the exact texts, the category and ``config_id``.

    Every part is length-prefixed (8 bytes, big-endian) after a part count, so no two different
    inputs share an encoding (``["ab"]`` vs ``["a", "b"]``). ``surrogatepass`` keeps lone
    surrogates, which JSON can carry, from raising.
    """
    parts = (config_id, category.value, *texts)
    digest = hashlib.sha256(len(parts).to_bytes(8, "big"))
    for part in parts:
        data = part.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def _validated_guard_result(value: object) -> GuardResult:
    """``value`` re-validated as a complete ``GuardResult``, or a fixed guard failure."""
    if not isinstance(value, GuardResult):
        raise _GuardFailure(GUARD_INVALID_OUTPUT)
    try:
        # Strict re-validation: model_construct can carry out-of-range or wrongly typed values
        # (a score of "0.1", complete="yes") past the model.
        checked = GuardResult.model_validate(dict(value), strict=True)
    except Exception:
        raise _GuardFailure(GUARD_INVALID_OUTPUT) from None
    if not checked.complete:
        raise _GuardFailure(GUARD_COVERAGE_INCOMPLETE)
    return checked


def _texts(items: Sequence[ContentItem]) -> tuple[str, ...]:
    """The non-empty texts of ``items``, in order: what the guard classifies."""
    return tuple(item.text for item in items if item.text)


def _band(score: float, thresholds: GuardThresholds, *, escalated: bool) -> _Band:
    if score >= thresholds.high:
        return _Band.QUARANTINE
    if score >= thresholds.low or escalated:
        return _Band.MID
    return _Band.PASSED


class InvalidDependencyResultError(TypeError):
    """A dependency returned a value of the wrong type; the pipeline treats it as a failure."""


class MissingDependencyError(RuntimeError):
    """A check needed the policy or identity store, but the pipeline was built without it."""


class TransportBlock(StrEnum):
    """Blocks the transport decides on its own; recorded with ``record_transport_block``."""

    UPSTREAM_FAILURE = "transport.upstream_failure"
    INVALID_TOOL_NAME = "transport.invalid_tool_name"
    DUPLICATE_TOOL_NAME = "transport.duplicate_tool_name"
    MARKING_FAILURE = "transport.marking_failure"
    REQUEST_DEADLINE = "guard.deadline"


_TRANSPORT_REASONS: dict[TransportBlock, Reason] = {
    TransportBlock.REQUEST_DEADLINE: GUARD_DEADLINE,
    TransportBlock.UPSTREAM_FAILURE: Reason(
        code=TransportBlock.UPSTREAM_FAILURE.value,
        message="The upstream MCP server failed; no result was delivered.",
    ),
    TransportBlock.INVALID_TOOL_NAME: Reason(
        code=TransportBlock.INVALID_TOOL_NAME.value,
        message="The tool name is not a valid MCP tool name; the tool was blocked.",
    ),
    TransportBlock.DUPLICATE_TOOL_NAME: Reason(
        code=TransportBlock.DUPLICATE_TOOL_NAME.value,
        message="The upstream server listed the tool name more than once; it was blocked.",
    ),
    TransportBlock.MARKING_FAILURE: Reason(
        code=TransportBlock.MARKING_FAILURE.value,
        message="Content marking failed; the tool result was withheld.",
    ),
}


def merge_decisions(base: Decision, *others: Decision) -> Decision:
    """Combine decisions from several layers; the only way a later layer may modify one.

    * verdict: ``combine_verdicts`` (most restrictive wins), so a merge can never lower it;
    * reasons: all inputs' reasons, concatenated in input order;
    * layer: that of the most restrictive input (the earliest one on a tie);
    * impact: the most severe non-``None`` impact, or ``None`` if every input has none;
    * latency: the sum of the inputs' latencies.
    """
    decisions = (base, *others)
    # ``max`` returns the first maximal element, which gives the earliest input on a tie.
    strictest = max(decisions, key=lambda decision: decision.verdict.rank)
    impacts = [decision.impact for decision in decisions if decision.impact is not None]
    return Decision(
        verdict=combine_verdicts(*(decision.verdict for decision in decisions)),
        layer=strictest.layer,
        reasons=tuple(reason for decision in decisions for reason in decision.reasons),
        impact=max_impact(*impacts) if impacts else None,
        latency_ms=sum(decision.latency_ms for decision in decisions),
    )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _validated_decision(value: object) -> Decision:
    """Return ``value`` re-validated as a ``Decision``, or raise.

    Re-validation also rejects instances built with ``model_construct`` that bypassed the
    model's own checks (for example a decision without reasons).
    """
    if not isinstance(value, Decision):
        raise InvalidDependencyResultError("expected a Decision")
    return Decision.model_validate(value.model_dump())


def _blocked(reason: Reason, layer: DecisionLayer) -> Decision:
    return Decision(verdict=Verdict.BLOCK, layer=layer, reasons=(reason,))


def _internal_error(exc: Exception, stage: str) -> Decision:
    # Type only: an exception message may echo arguments, descriptions or result content.
    logger.warning("%s failed closed: %s", stage, type(exc).__name__)
    return _blocked(_INTERNAL_ERROR, DecisionLayer.PIPELINE)


def _unrecorded(decision: Decision) -> Decision:
    """The decision to return when its telemetry event could not be recorded.

    An unaudited decision is not trusted, so anything but ``BLOCK`` becomes the fixed internal-
    error ``BLOCK``. A ``BLOCK`` is kept as it was: its own reasons are the more useful record,
    and the verdict cannot get any stricter. The measured latency is kept.
    """
    if decision.verdict is Verdict.BLOCK:
        return decision
    return _blocked(_INTERNAL_ERROR, DecisionLayer.PIPELINE).model_copy(
        update={"latency_ms": decision.latency_ms}
    )


def _elapsed_ms(start: float) -> float:
    return max(0.0, (time.perf_counter() - start) * 1000.0)


def _stale(decision: Decision) -> Decision:
    """An approved or pending decision whose consent is no longer current: a stale block."""
    return Decision(
        verdict=Verdict.BLOCK,
        layer=DecisionLayer.ESCALATION,
        reasons=(
            *(
                r
                for r in decision.reasons
                if r.code not in (EscalationCode.APPROVED.value, EscalationCode.PENDING.value)
            ),
            _STALE,
        ),
        impact=decision.impact,
        latency_ms=decision.latency_ms,
    )


def _mode_telemetry(snapshot: ApprovalModeSnapshot) -> ApprovalModeTelemetry:
    return ApprovalModeTelemetry(
        settings=snapshot.settings,
        revision=snapshot.revision,
        custom=snapshot.custom,
        fallback_mode=None if snapshot.fallback is None else snapshot.fallback.mode,
        lease_remaining_s=snapshot.lease_remaining_s,
    )


def _approval_fields(
    result: ApprovalResult | None, snapshot: ApprovalModeSnapshot | None
) -> dict[str, Any]:
    """The approval fields of a ``call_checked`` event: fixed values only, never the ID."""
    fields: dict[str, Any] = {}
    if result is not None:
        fields.update(
            approval_outcome=result.outcome,
            approval_channel=result.channel,
            approval_wait_ms=result.wait_ms,
            approval_ref=result.approval_ref,
        )
    if snapshot is not None:
        fields["approval_mode"] = _mode_telemetry(snapshot)
    return fields


def _disabled() -> Decision:
    return Decision(
        verdict=Verdict.ALLOW, layer=DecisionLayer.PIPELINE, reasons=(_DEFENSE_DISABLED,)
    )


@dataclass(frozen=True, slots=True)
class _Withheld:
    """A descriptor withheld for a metadata finding (ADR-0021); calls to it stay blocked."""

    fingerprint: str
    decision: Decision
    base_blocked: bool  # policy or pinning had already blocked it


class _PinnedNames:
    """One listing's lazy read of the pin store, so the store is read at most once per listing."""

    def __init__(self, load: Callable[[], IdentityStore]) -> None:
        self._load = load
        self._pins: tuple[PinnedTool, ...] | None = None

    def other_than(self, server_id: str) -> frozenset[str]:
        if self._pins is None:
            pins = self._load().pinned_tools()
            if not isinstance(pins, tuple) or not all(isinstance(p, PinnedTool) for p in pins):
                raise InvalidDependencyResultError("expected pinned tools")
            self._pins = pins
        return frozenset(pin.tool_name for pin in self._pins if pin.server_id != server_id)


class DefensePipeline:
    """Compose policy, identity pinning, escalation and telemetry for one proxy session."""

    def __init__(
        self,
        policy: Policy | None,
        identity_store: IdentityStore | None,
        sink: EventSink,
        *,
        approver: Approver | None = None,
        clock: Callable[[], datetime] | None = None,
        guard: Guard | None = None,
        router: Router | None = None,
        thresholds: Mapping[ContentCategory, GuardThresholds] | None = None,
        guard_settings: GuardSettings | None = None,
        inspection_store: InspectionStore | None = None,
        mode_source: ApprovalModeSource | None = None,
        intent_source: IntentSource | None = None,
        intent_settings: IntentSettings | None = None,
        provenance: DestinationProvenance | None = None,
        provenance_settings: ProvenanceSettings | None = None,
        metadata_scanner: MetadataScanner | None = None,
        metadata_indicator: Literal["withhold", "warn"] = "withhold",
        name_collision: Literal["withhold", "warn"] = "withhold",
        review_store: ReviewStatus | None = None,
        taint: SecretTaint | None = None,
        secret_echo: Literal["escalate", "block"] = "escalate",  # noqa: S107 - an action
        unnamed_sensitive: Literal["escalate", "allow"] = "escalate",
        flow: FlowState | None = None,
        flow_settings: FlowSettings = FlowSettings(),  # noqa: B008 - immutable model
    ) -> None:
        """Wire one session's layers.

        ``metadata_scanner`` scans each listed descriptor's metadata; without one no scan runs.
        ``metadata_indicator`` is ``defaults.metadata_indicator`` (ADR-0021): ``withhold`` hides a
        descriptor with a strong metadata finding; ``warn`` releases it and records the finding.

        ``guard``, ``router``, ``thresholds`` (the guard profile's provisional defaults) and
        ``guard_settings`` serve the guard modes (ADR-0008, ADR-0009); thresholds given in
        ``guard_settings`` override ``thresholds`` per category. A guard needs thresholds for
        every ``ContentCategory``; a missing category raises ``ValueError`` here rather than
        leaving content unjudged later.

        ``approver`` and ``mode_source`` serve approval (ADR-0011): without an approver every
        ``ESCALATE`` blocks (``escalation.unavailable``). ``mode_source`` is the running
        approval mode; without one an approver is a fixed configuration at revision 0.

        ``intent_settings`` enables synchronous, local ``intent_source`` assessment
        (ADR-0013). Without settings the source is never consulted. A configured but
        missing source fails closed when checking a defended call.

        ``flow`` and ``flow_settings`` serve the untrusted-flow layer (ADR-0024). Without a
        ``flow`` state the layer is not wired and never acts; with one, ``flow_settings`` decides
        the verdict (``off`` disables the layer); mode ``none`` never uses it.
        """
        if guard is not None:
            given = thresholds if thresholds is not None else {}
            missing = [category.value for category in ContentCategory if category not in given]
            if missing:
                raise ValueError(f"guard thresholds missing for: {', '.join(missing)}")
        self._guard = guard
        self._router = router
        self._guard_settings = guard_settings if guard_settings is not None else GuardSettings()
        # The profile's provisional defaults, overridden per category by the operator's settings.
        self._thresholds = {
            **(dict(thresholds) if thresholds is not None else {}),
            **self._guard_settings.thresholds,
        }
        # Per-session guard state (ADR-0009): candidate cache, pending calls, session taint.
        self._cache: OrderedDict[str, _Score] = OrderedDict()
        self._pending_calls: OrderedDict[str, _PendingCall] = OrderedDict()
        self._tainted = False
        self._inspection_store = inspection_store
        self._tool_states: dict[tuple[str, str, str, str], ToolInspectionState] = {}
        self._tool_tasks: dict[tuple[str, str, str, str], asyncio.Task[None]] = {}
        self._tool_telemetry: dict[tuple[str, str, str, str], _GuardTelemetry] = {}
        self._deferred: set[tuple[str, str, str, str]] = set()
        self._metadata_slots = asyncio.Semaphore(max(1, self._guard_settings.max_pending // 2))
        self._inspection_changed = asyncio.Event()
        self._policy = policy
        self._name_collision = name_collision
        self._identity_store = identity_store
        self._review_store = review_store
        self._sink = sink
        self._approver = approver
        self._mode_source = mode_source
        self._intent_source = intent_source
        self._intent_settings = intent_settings
        if (provenance is None) != (provenance_settings is None):
            raise ValueError("provenance and settings must be supplied together")
        self._provenance = provenance
        self._provenance_settings = provenance_settings
        self._provenance_failed = False
        self._taint = taint
        self._secret_echo = Verdict(secret_echo)
        self._unnamed_sensitive = unnamed_sensitive
        self._flow = flow
        self._flow_settings = flow_settings
        self._clock = clock if clock is not None else _utc_now
        # (server_id, tool_name) -> descriptor and trust from the latest successful listing.
        self._tools: dict[tuple[str, str], tuple[ToolDescriptor, TrustStatus]] = {}
        self._metadata_scanner = metadata_scanner
        self._metadata_indicator = metadata_indicator
        # (server_id, tool_name) -> the descriptor currently withheld for a metadata finding.
        self._withheld: dict[tuple[str, str], _Withheld] = {}

    # ----------------------------------------------------------------------- public checks

    @property
    def guard_settings(self) -> GuardSettings:
        """The session's validated operator settings, shared with candidate selection."""
        return self._guard_settings

    @property
    def max_candidate_chars(self) -> int:
        """The selected guard profile's character budget."""
        if self._guard is None:
            raise MissingDependencyError("no guard configured")
        return self._guard.max_candidate_chars

    @property
    def approval_enabled(self) -> bool:
        """Whether an approver is configured (the policy file has an ``[approval]`` section)."""
        return self._approver is not None

    def request_budget(self, received_at: float, *, call_id: str | None = None) -> float | None:
        """Seconds remaining before the guarded request's delivery margin, or no limit.

        With the ``call_id`` of an allowed call, time spent waiting for a person to approve it
        is not counted (ADR-0011 section 3): the approver's own monotonic wait is added to
        ``received_at``.
        """
        pending = self._pending_calls.get(call_id) if call_id is not None else None
        if pending is not None:
            received_at = max(received_at, pending.started)
        settings = self._guard_settings
        if settings.request_deadline_s is None:
            return None
        return max(
            0.0,
            settings.request_deadline_s
            - settings.delivery_margin_s
            - (time.monotonic() - received_at),
        )

    def _request_expired(self, received_at: float | None) -> bool:
        return self._guard_settings.request_deadline_s is not None and (
            received_at is None or self.request_budget(received_at) == 0.0
        )

    async def check_tools(
        self,
        descriptors: Sequence[ToolDescriptor],
        ctx: DecisionContext,
        *,
        complete_for: str | None = None,
    ) -> list[tuple[ToolDescriptor, Decision]]:
        """Pin and authorize each advertised tool; one event per descriptor.

        The approver is not consulted here: an ``ESCALATE`` tool may be shown, and escalation
        happens when it is called.

        ``complete_for`` (Phase 2) declares the listing to be that server's complete current
        tool set. Cached descriptors for the server whose names are absent from the listing are
        then dropped, so a tool the server stopped listing is evaluated as unknown if called.
        """
        if ctx.mode is not DefenseMode.NONE and self._provenance is not None:
            try:
                self._require_provenance()
                self._provenance.observe_tools(descriptors, ctx)
            except Exception as exc:
                self._provenance_failed = True
                decision = _internal_error(exc, "provenance")
                for descriptor in descriptors:
                    self._emit(
                        EventType.TOOLS_CHECKED,
                        ctx,
                        descriptor.server_id,
                        descriptor.name,
                        decision,
                        None,
                    )
                return [(descriptor, decision) for descriptor in descriptors]
        pins = _PinnedNames(self._require_identity_store)
        if uses_guard(ctx.mode):
            decisions = await self._check_guard_tools(descriptors, ctx, pins)
        else:
            decisions = [
                (descriptor, self._check_tool(descriptor, ctx, pins=pins))
                for descriptor in descriptors
            ]
        if complete_for is not None:
            listed = {d.name for d in descriptors if d.server_id == complete_for}
            stale = [key for key in self._tools if key[0] == complete_for and key[1] not in listed]
            for key in stale:
                del self._tools[key]
                self._withheld.pop(key, None)
        return decisions

    async def check_call(
        self,
        call: ToolCall,
        ctx: DecisionContext,
        *,
        received_at: float | None = None,
        channel: ApprovalChannel | None = None,
    ) -> Decision:
        """Decide whether a call may be forwarded upstream; one event.

        ``channel`` is this request's way to show an approval form, when the request declares
        form elicitation (ADR-0011); without one, an approver can only use its other channels.

        Order (ADR-0011 section 3): policy, the guard's tool state and session taint are merged
        into one decision, each only raising it. An ``ESCALATE`` asks the approver once, with
        every reason. After an approval the same steps run again on fresh state, without asking
        again: the call is allowed only if it is still ``ESCALATE`` with an equal basis, else it
        is blocked (``escalation.stale``, or the fresh block's own reasons).

        The final gate (ADR-0011 sections 1c and 1d) is the last step before the event: the
        approved or pending decision's revision must equal the mode source's revision; a latched
        control-audit failure blocks every defended call (``escalation.dispatch_blocked``). No
        ``await`` follows the approver's answer: the re-check, the gate, the event and the
        return to the transport run in one step of the event loop, so no mode change can come
        between them. The transport settles upstream readiness before calling this method and
        starts the upstream send right after it returns. The start of the SDK send is the
        hand-off: the SDK's own write may yield once before enqueueing, and a call handed over
        is not retracted by a later mode change (ADR-0011 E9).

        Time spent waiting for a person (``ApprovalResult.wait_ms``, the approver's monotonic
        measurement) does not count against the guard request deadline (ADR-0011 section 3).
        """
        start = time.perf_counter()
        started = time.monotonic() if received_at is None else received_at
        trust: TrustStatus | None = None
        result: ApprovalResult | None = None
        intent_state: IntentState | None = None
        provenance_assessment: ProvenanceAssessment | None = None
        scope_settled = False
        try:
            if ctx.mode is DefenseMode.NONE:
                decision = _disabled()
            else:
                decision, trust, fingerprint, intent_state, provenance_assessment = (
                    self._authorize_call(call, ctx)
                )
                scope_settled = not any(r.code == _SCOPE_UNNAMED.code for r in decision.reasons)
                if decision.verdict is Verdict.ESCALATE:
                    (
                        decision,
                        result,
                        trust,
                        intent_state,
                        provenance_assessment,
                    ) = await self._escalate(
                        decision,
                        fingerprint,
                        trust,
                        call,
                        ctx,
                        channel,
                        intent_state,
                        provenance_assessment,
                    )
                    scope_settled = scope_settled or (
                        result is not None and result.outcome is ApprovalOutcome.APPROVED
                    )
        except Exception as exc:
            decision = _internal_error(exc, "check_call")
        # From here to the return there is no await (the final gate above).
        if result is not None:
            started += result.wait_ms / 1000.0
        if (
            uses_guard(ctx.mode)
            and self._tainted
            and ImpactClass.WRITE not in self._guard_settings.taint_impacts
        ):
            decision = decision.model_copy(
                update={"reasons": (*decision.reasons, GUARD_TAINT_SCOPE_NARROWED)}
            )
        if (
            uses_guard(ctx.mode)
            and decision.verdict is Verdict.ALLOW
            and self._request_expired(started)
        ):
            decision = merge_decisions(decision, _blocked(GUARD_DEADLINE, DecisionLayer.GUARD))
        decision, snapshot = self._final_gate(decision, ctx)
        decision = decision.model_copy(update={"latency_ms": _elapsed_ms(start)})
        if not self._emit(
            EventType.CALL_CHECKED,
            ctx,
            call.server_id,
            call.tool_name,
            decision,
            trust,
            guard=_GuardTelemetry(session_tainted=self._tainted) if uses_guard(ctx.mode) else None,
            approval=_approval_fields(result, snapshot),
            intent_state=intent_state,
            provenance_state=provenance_assessment.state if provenance_assessment else None,
        ):
            return _unrecorded(decision)
        if (
            ctx.mode is not DefenseMode.NONE
            and (
                uses_guard(ctx.mode)
                or self._intent_settings is not None
                or self._intent_source is not None
                or self._provenance_settings is not None
            )
            and decision.verdict is Verdict.ALLOW
        ):
            self._pending_calls[call.call_id] = _PendingCall(
                impact=decision.impact,
                verdict=decision.verdict,
                started=started,
                intent_state=intent_state,
                provenance_state=provenance_assessment.state if provenance_assessment else None,
                scope_settled=scope_settled,
            )
            while len(self._pending_calls) > _MAX_PENDING_CALLS:
                self._pending_calls.popitem(last=False)
        return decision

    def _authorize_call(
        self, call: ToolCall, ctx: DecisionContext
    ) -> tuple[
        Decision, TrustStatus | None, str | None, IntentState | None, ProvenanceAssessment | None
    ]:
        """Policy, the guard's tool state and session taint for ``call``; synchronous.

        Returns the merged decision, cached trust, listed descriptor fingerprint and intent
        state. Runs once before asking and again, on fresh state, after an approval.
        """
        self._require_guard_path(ctx)
        cached = self._tools.get((call.server_id, call.tool_name))
        descriptor, trust = cached if cached is not None else (None, None)
        decision = _validated_decision(
            self._require_policy().evaluate_call(call, descriptor, trust, ctx)
        )
        withheld = self._withheld.get((call.server_id, call.tool_name))
        if (
            withheld is not None
            and descriptor is not None
            and withheld.fingerprint == descriptor.fingerprint()
        ):
            decision = merge_decisions(decision, withheld.decision)
        if uses_guard(ctx.mode):
            state = self._call_tool_state(descriptor)
            if state in _TOOL_REASONS:
                decision = merge_decisions(
                    decision, _blocked(_TOOL_REASONS[state], DecisionLayer.GUARD)
                )
        intent_state = self._assess_intent(call, ctx)
        provenance_assessment = self._assess_provenance(call, ctx)
        if (
            intent_state is IntentState.UNMENTIONED
            and decision.verdict is not Verdict.BLOCK
            and self._intent_settings is not None
            and (decision.impact is None or decision.impact in self._intent_settings.raise_on)
        ):
            decision = merge_decisions(
                decision,
                Decision(
                    verdict=Verdict.ESCALATE,
                    layer=DecisionLayer.INTENT,
                    reasons=(_INTENT_UNMENTIONED,),
                ),
            )
        if (
            provenance_assessment is not None
            and provenance_assessment.state is not ProvenanceState.CLEAR
            and decision.verdict is not Verdict.BLOCK
            and self._provenance_settings is not None
            and (decision.impact is None or decision.impact in self._provenance_settings.raise_on)
        ):
            reason = (
                _PROVENANCE_OBSERVED
                if provenance_assessment.state is ProvenanceState.OBSERVED
                else _PROVENANCE_INCOMPLETE
            )
            decision = merge_decisions(
                decision,
                Decision(
                    verdict=Verdict.ESCALATE, layer=DecisionLayer.PROVENANCE, reasons=(reason,)
                ),
            )
        decision = self._check_scope(call, ctx, decision)
        if ctx.mode is not DefenseMode.NONE and self._taint is not None:
            decision = self._check_secret_echo(call, decision)
        decision = self._check_flow(call, ctx, decision, descriptor)
        if (
            uses_guard(ctx.mode)
            and self._tainted
            and decision.verdict in (Verdict.ALLOW, Verdict.ESCALATE)
            and decision.impact in self._guard_settings.taint_impacts
        ):
            decision = merge_decisions(
                decision,
                Decision(
                    verdict=Verdict.ESCALATE,
                    layer=DecisionLayer.GUARD,
                    reasons=(GUARD_SESSION_TAINTED,),
                ),
            )
        fingerprint = descriptor.fingerprint() if descriptor is not None else None
        return decision, trust, fingerprint, intent_state, provenance_assessment

    def _check_scope(self, call: ToolCall, ctx: DecisionContext, decision: Decision) -> Decision:
        """Raise ``decision`` to ``ESCALATE`` for sensitive values the user did not name.

        ADR-0023 section 2: without a usable request record (no source, or ``None``) every value
        is out of scope under ``defaults.unnamed_sensitive = "escalate"`` and none under
        ``"allow"``. Never lowers a verdict and never blocks: the call asks. A source that
        returns anything but a subset of the values it was given raises, which blocks the call.
        """
        if ctx.mode is DefenseMode.NONE or decision.verdict is Verdict.BLOCK:
            return decision
        values = self._require_policy().sensitive_values(call)
        if not isinstance(values, tuple) or not all(isinstance(v, SensitiveValue) for v in values):
            raise InvalidDependencyResultError("expected a tuple of SensitiveValue")
        if not values:
            return decision
        unnamed = (
            self._intent_source.unnamed(values, ctx) if self._intent_source is not None else None
        )
        if unnamed is None:
            unnamed = values if self._unnamed_sensitive == "escalate" else ()
        elif not isinstance(unnamed, tuple) or not all(v in values for v in unnamed):
            raise InvalidDependencyResultError("expected a subset of the sensitive values")
        arguments = tuple(dict.fromkeys(value.argument for value in unnamed))
        if not arguments:
            return decision
        return merge_decisions(
            decision,
            Decision(
                verdict=Verdict.ESCALATE,
                layer=DecisionLayer.SCOPE,
                reasons=tuple(_SCOPE_UNNAMED.model_copy(update={"argument": a}) for a in arguments),
            ),
        )

    def _check_secret_echo(self, call: ToolCall, decision: Decision) -> Decision:
        """Raise ``decision`` to ``defaults.secret_echo`` when the arguments repeat a result secret.

        Every impact class is checked: a read can leak through a query string. Reasons carry the
        detector kind only, never the value, its digest or argument text (ADR-0022).
        """
        if decision.verdict is Verdict.BLOCK or self._taint is None:
            return decision
        echo = self._taint.echo(call.arguments)
        if echo is None:
            return decision
        reasons: tuple[Reason, ...] = (_SECRET_ECHO.model_copy(update={"rule_id": echo.kind}),)
        if echo.ledger_full:
            reasons += (_SECRET_ECHO_INCOMPLETE,)
        return merge_decisions(
            decision,
            Decision(verdict=self._secret_echo, layer=DecisionLayer.PIPELINE, reasons=reasons),
        )

    def _check_flow(
        self,
        call: ToolCall,
        ctx: DecisionContext,
        decision: Decision,
        descriptor: ToolDescriptor | None,
    ) -> Decision:
        """Raise ``decision`` for a free-text sink call after an untrusted source (ADR-0024 §3).

        A sink is a call whose impact is unknown or in ``flow_sinks``, or, with
        ``flow_reads = "untrusted_servers"``, a read to an untrusted server. The call is raised
        when the session is not ``CLEAN`` and it carries free text (``core.flow``). Never lowers
        a verdict. Any exception in the check counts as tainted and as carrying free text.
        """
        settings = self._flow_settings
        if (
            self._flow is None
            or settings.untrusted_flow == "off"
            or ctx.mode is DefenseMode.NONE
            or decision.verdict is Verdict.BLOCK
        ):
            return decision
        try:
            if not self._is_flow_sink(call, decision.impact):
                return decision
            if self._flow.assess(ctx).state is FlowTaint.CLEAN:
                return decision
            if not self._flow_free_text(call, descriptor):
                return decision
        except Exception:
            logger.warning("flow check failed: %s", call.tool_name)
        return merge_decisions(
            decision,
            Decision(
                verdict=Verdict(settings.untrusted_flow),
                layer=DecisionLayer.FLOW,
                reasons=(FLOW_UNTRUSTED_TO_SINK,),
            ),
        )

    def _is_flow_sink(self, call: ToolCall, impact: ImpactClass | None) -> bool:
        if impact is None or impact in self._flow_settings.flow_sinks:
            return True
        return (
            impact is ImpactClass.READ
            and self._flow_settings.flow_reads == "untrusted_servers"
            and self._require_policy().server_trust(call.server_id) == "untrusted"
        )

    def _flow_free_text(self, call: ToolCall, descriptor: ToolDescriptor | None) -> tuple[str, ...]:
        return free_text_arguments(
            call.arguments,
            descriptor.input_schema if descriptor is not None else None,
            self._require_policy().sensitive_arguments(call),
        )

    def _flow_evidence(self, call: ToolCall, ctx: DecisionContext) -> FlowEvidence:
        """What the approval prompt shows for ``flow.untrusted_to_sink``; best effort, bounded.

        A state that cannot be read shows as ``UNKNOWN``; arguments that cannot be classified
        are all shown as free text.
        """
        try:
            assessment = self._require_flow().assess(ctx)
        except Exception:
            assessment = FlowAssessment(state=FlowTaint.UNKNOWN)
        cached = self._tools.get((call.server_id, call.tool_name))
        try:
            free_text = self._flow_free_text(call, cached[0] if cached is not None else None)
            named = sorted(self._require_policy().sensitive_arguments(call))
        except Exception:
            free_text, named = tuple(call.arguments), []
        return FlowEvidence(
            assessment=assessment,
            free_text=tuple(name[:4096] for name in free_text[:64]),
            named=tuple(name for name in named if len(name) <= 128)[:64],
        )

    def _require_flow(self) -> FlowState:
        if self._flow is None:
            raise MissingDependencyError("flow state unavailable")
        return self._flow

    def _mark_flow(self, call: ToolCall, decision: Decision, ctx: DecisionContext) -> None:
        """Record a delivered untrusted result as a flow source (ADR-0024 §1). Never raises.

        Only a result that reached the agent counts: a quarantined or fully withheld one (a
        ``BLOCK``) never did.
        """
        if (
            self._flow is None
            or self._flow_settings.untrusted_flow == "off"
            or ctx.mode is DefenseMode.NONE
            or decision.verdict is not Verdict.ALLOW
        ):
            return
        try:
            if self._require_policy().result_trust(call) == "untrusted":
                self._flow.mark(call.server_id, call.tool_name, ctx)
        except Exception:
            logger.warning("flow mark failed: %s", call.tool_name)

    def _require_provenance(self) -> DestinationProvenance:
        if self._provenance_failed or self._provenance is None:
            raise MissingDependencyError("provenance unavailable")
        return self._provenance

    def _assess_provenance(
        self, call: ToolCall, ctx: DecisionContext
    ) -> ProvenanceAssessment | None:
        if self._provenance_settings is None:
            return None
        try:
            result = self._require_provenance().assess(call, ctx)
            if not isinstance(result, ProvenanceAssessment) or not isinstance(
                result.state, ProvenanceState
            ):
                raise InvalidDependencyResultError("invalid provenance assessment")
            return ProvenanceAssessment.model_validate(result.model_dump())
        except Exception:
            self._provenance_failed = True
            raise

    def _assess_intent(self, call: ToolCall, ctx: DecisionContext) -> IntentState | None:
        """No prompt or digest crosses this boundary; unexpected failures block the call."""
        if self._intent_settings is None:
            return None
        if self._intent_source is None:
            raise MissingDependencyError("no intent source configured")
        state = self._intent_source.assess(call, ctx)
        if not isinstance(state, IntentState):
            raise InvalidDependencyResultError("expected an IntentState")
        return state

    def _final_gate(
        self, decision: Decision, ctx: DecisionContext
    ) -> tuple[Decision, ApprovalModeSnapshot | None]:
        """The approval-mode gate right before the event (ADR-0011 sections 1c and 1d).

        Returns the gated decision and the snapshot it used, which the event records. Without a
        mode source an approver is a fixed configuration at revision 0. Synchronous.
        """
        if ctx.mode is DefenseMode.NONE or (self._mode_source is None and self._approver is None):
            return decision, None
        snapshot: ApprovalModeSnapshot | None = None
        try:
            if self._mode_source is not None:
                value = self._mode_source.snapshot()
                if not isinstance(value, ApprovalModeSnapshot):
                    raise InvalidDependencyResultError("expected an ApprovalModeSnapshot")
                snapshot = ApprovalModeSnapshot.model_validate(value.model_dump())
        except Exception as exc:
            return _internal_error(exc, "approval mode"), None
        revision = snapshot.revision if snapshot is not None else 0
        if (
            decision.approval in (ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING)
            and decision.approval_mode_revision != revision
        ):
            decision = _stale(decision)
        if snapshot is not None and snapshot.dispatch_blocked:
            decision = merge_decisions(
                decision, _blocked(_DISPATCH_BLOCKED, DecisionLayer.ESCALATION)
            )
        return decision, snapshot

    async def check_result(
        self,
        call: ToolCall,
        result: ToolResult,
        ctx: DecisionContext,
        *,
        notes: Collection[ResultNote] = (),
        inspected: ToolResult | None = None,
        synthesized: int = 0,
        delivery_digest: Callable[[Decision], ContentDigest | None] | None = None,
    ) -> Decision:
        """Decide whether a result may reach the agent; one event with content digests.

        ``result`` is the upstream result as received, before any conversion or marking, so the
        event's ``content`` (text) and ``structured_content`` digests identify what the server
        sent. ``notes`` are what the transport will do to the result before marking (ADR-0006
        section 5); each is recorded as an extra reason code. Anything that is not a
        ``ResultNote`` fails closed.

        Guard modes (ADR-0009 result order): ``inspected`` is the converted, **unmarked**
        candidate the agent would see, and ``synthesized`` the number of items appended at its
        end from structured output (category ``structured``). Both are ignored in other modes.
        ``delivery_digest`` hashes the transport's rebuilt reply selected by the final decision,
        including marking and proxy notices. Without it delivery is unknown, never approximated
        by the candidate. It runs before the single event emission.
        Precedence: policy and trust, then no text (``not_inspected``), then a cache hit, then
        ``always`` runs the guard while ``adaptive`` asks the router first; then the bands
        (``>= high`` quarantine; ``>= low`` or a router ``ESCALATE``: mid confidence plus
        session taint; else passed). Guard failures and timeouts ``BLOCK`` with fixed reasons,
        never a downgrade.

        ``none`` and ``deterministic`` have no content inspection, so the decision is an
        explicit ``ALLOW`` whose reason says so. The event carries only digests, never content.
        """
        start = time.perf_counter()
        pending_request = self._pending_calls.pop(call.call_id, None)
        trust: TrustStatus | None = None
        content: ContentDigest | None = None
        structured: ContentDigest | None = None
        telemetry = (
            _GuardTelemetry(inspection=InspectionStatus.NOT_INSPECTED)
            if uses_guard(ctx.mode)
            else None
        )
        try:
            if ctx.mode is not DefenseMode.NONE and self._provenance_settings is not None:
                try:
                    self._require_provenance().observe_result(call, result, ctx)
                except Exception:
                    self._provenance_failed = True
                    raise
            if (
                ctx.mode is not DefenseMode.NONE
                and self._taint is not None
                and self._taint.record(result)
            ):
                # Value-free: only the latch is reported (ADR-0022).
                logger.warning("secret ledger became incomplete; echo checks now fail closed")
            given = tuple(notes)
            if not all(isinstance(note, ResultNote) for note in given):
                raise InvalidDependencyResultError("expected ResultNote members")
            digest_failed = False
            try:
                content = ContentDigest.of_result(result)
            except Exception as exc:
                logger.warning("original content digest failed: %s", type(exc).__name__)
                digest_failed = True
            try:
                structured = ContentDigest.of_structured(result.structured)
            except Exception as exc:
                logger.warning("original structured digest failed: %s", type(exc).__name__)
                digest_failed = True
            if digest_failed:
                raise InvalidDependencyResultError("an original digest is unavailable")
            extra = tuple(_RESULT_NOTE_REASONS[note] for note in ResultNote if note in given)
            if result.structured is not None and structured is None:
                extra = (*extra, _STRUCTURED_DIGEST_UNAVAILABLE)
            if ctx.mode is DefenseMode.NONE:
                decision = _disabled()
            elif uses_guard(ctx.mode):
                self._require_guard_path(ctx)
                cached = self._tools.get((call.server_id, call.tool_name))
                trust = cached[1] if cached is not None else None
                telemetry = _GuardTelemetry(
                    coverage=Coverage.TRUNCATED
                    if ResultNote.OUTPUT_TRUNCATED in given
                    else Coverage.COMPLETE
                )
                decision = await self._inspect_result(
                    call, inspected, synthesized, given, ctx, trust, telemetry, pending_request
                )
                extra = (*telemetry.reasons, *extra)
            else:
                self._require_guard_path(ctx)
                cached = self._tools.get((call.server_id, call.tool_name))
                trust = cached[1] if cached is not None else None
                decision = Decision(
                    verdict=Verdict.ALLOW,
                    layer=DecisionLayer.PIPELINE,
                    reasons=(_RESULT_NOT_INSPECTED,),
                )
            # One router call per category can repeat a reason; keep each code once.
            reasons = tuple(dict.fromkeys((*decision.reasons, *extra)))
            decision = decision.model_copy(update={"reasons": reasons})
        except Exception as exc:
            decision = _internal_error(exc, "check_result")
        decision = decision.model_copy(update={"latency_ms": _elapsed_ms(start)})
        if telemetry is not None:
            telemetry.session_tainted = self._tainted
            received_at = pending_request.started if pending_request is not None else None
            if decision.verdict is Verdict.ALLOW and self._request_expired(received_at):
                decision = merge_decisions(decision, _blocked(GUARD_DEADLINE, DecisionLayer.GUARD))
            try:
                if delivery_digest is not None:
                    telemetry.delivered_content = delivery_digest(decision)
                # Hashing the full rebuilt delivery consumes the request budget too. If it
                # expires here, select and hash the fixed response before the single event.
                if decision.verdict is Verdict.ALLOW and self._request_expired(received_at):
                    decision = merge_decisions(
                        decision, _blocked(GUARD_DEADLINE, DecisionLayer.GUARD)
                    )
                    telemetry.delivered_content = (
                        delivery_digest(decision) if delivery_digest else None
                    )
            except Exception as exc:
                decision = _internal_error(exc, "delivery_digest")
                telemetry.delivered_content = None
                try:
                    if delivery_digest is not None:
                        telemetry.delivered_content = delivery_digest(decision)
                except Exception as blocked_exc:
                    logger.warning("blocked delivery digest failed: %s", type(blocked_exc).__name__)
        decision = decision.model_copy(update={"latency_ms": _elapsed_ms(start)})
        self._observe_scope(call, result, decision, pending_request, ctx)
        self._mark_flow(call, decision, ctx)
        if not self._emit(
            EventType.RESULT_CHECKED,
            ctx,
            call.server_id,
            call.tool_name,
            decision,
            trust,
            content=content,
            structured_content=structured,
            guard=telemetry,
            intent_state=pending_request.intent_state if pending_request is not None else None,
            provenance_state=pending_request.provenance_state
            if pending_request is not None
            else None,
        ):
            return _unrecorded(decision)
        return decision

    def _observe_scope(
        self,
        call: ToolCall,
        result: ToolResult,
        decision: Decision,
        pending: _PendingCall | None,
        ctx: DecisionContext,
    ) -> None:
        """Feed a delivered non-read result to the intent source (ADR-0023 amendment 2026-12-16).

        Only a call dispatched with its scope settled counts, and never a read, a quarantined
        or a withheld result. Never raises: a failure here only keeps scope narrower.
        """
        if (
            self._intent_source is None
            or pending is None
            or not pending.scope_settled
            or pending.impact in (None, ImpactClass.READ)
            or decision.verdict is not Verdict.ALLOW
        ):
            return
        try:
            self._intent_source.observe_result(call, _texts(result.items), ctx)
        except Exception:
            logger.warning("scope observation failed: %s", call.tool_name)

    async def record_transport_block(
        self,
        block: TransportBlock,
        event_type: EventType,
        server_id: str,
        tool_name: str | None,
        ctx: DecisionContext,
        *,
        original: ToolResult | None = None,
        delivery_digest: Callable[[Decision], ContentDigest | None] | None = None,
        call_id: str | None = None,
    ) -> Decision:
        """Record a ``BLOCK`` that the transport decided; one emission attempt.

        Used in every mode, because these are integrity failures, not optional defenses. Pass
        ``tool_name=None`` when the name itself failed validation, so untrusted text never
        reaches telemetry. The decision is ``BLOCK`` whether or not the event was recorded.
        """
        block = TransportBlock(block)
        decision = _blocked(
            _TRANSPORT_REASONS[TransportBlock(block)],
            DecisionLayer.GUARD
            if uses_guard(ctx.mode) and block is TransportBlock.REQUEST_DEADLINE
            else DecisionLayer.PIPELINE,
        )
        if call_id is not None:
            self._pending_calls.pop(call_id, None)
        telemetry = _GuardTelemetry(session_tainted=self._tainted) if uses_guard(ctx.mode) else None
        content = structured = None
        if original is not None:
            try:
                content = ContentDigest.of_result(original)
            except Exception as exc:
                logger.warning("original content digest failed: %s", type(exc).__name__)
            try:
                structured = ContentDigest.of_structured(original.structured)
            except Exception as exc:
                logger.warning("original structured digest failed: %s", type(exc).__name__)
        try:
            if telemetry is not None and delivery_digest is not None:
                telemetry.delivered_content = delivery_digest(decision)
        except Exception as exc:
            logger.warning("transport delivery digest failed: %s", type(exc).__name__)
        self._emit(
            event_type,
            ctx,
            server_id,
            tool_name,
            decision,
            None,
            content=content,
            structured_content=structured,
            guard=telemetry,
        )
        return decision

    # ----------------------------------------------------------------------- internals

    def _require_policy(self) -> Policy:
        if self._policy is None:
            raise MissingDependencyError("no policy configured")
        return self._policy

    def _require_guard_path(self, ctx: DecisionContext) -> Guard | None:
        """The guard if ``ctx.mode`` uses one and its guard path is fully configured.

        ``None`` for a mode without a guard. Raises ``MissingDependencyError`` when a guard mode
        lacks its guard (or, for ``adaptive``, its router).
        """
        if not uses_guard(ctx.mode):
            return None
        if self._guard is None:
            raise MissingDependencyError("no guard configured")
        if ctx.mode is DefenseMode.ADAPTIVE and self._router is None:
            raise MissingDependencyError("no router configured")
        return self._guard

    def _require_identity_store(self) -> IdentityStore:
        if self._identity_store is None:
            raise MissingDependencyError("no identity store configured")
        return self._identity_store

    def _check_tool(
        self,
        descriptor: ToolDescriptor,
        ctx: DecisionContext,
        *,
        emit: bool = True,
        pins: _PinnedNames | None = None,
    ) -> Decision:
        start = time.perf_counter()
        key: tuple[str, str] | None = None
        trust: TrustStatus | None = None
        try:
            if ctx.mode is DefenseMode.NONE:
                # Baseline: no pinning, no policy, and nothing cached for check_call.
                decision = _disabled()
            else:
                self._require_guard_path(ctx)
                key = (descriptor.server_id, descriptor.name)
                checked = self._require_identity_store().check(descriptor)
                if not isinstance(checked, TrustStatus):
                    raise InvalidDependencyResultError("expected a TrustStatus")
                trust = checked
                self._tools[key] = (descriptor, trust)
                decision = _validated_decision(
                    self._require_policy().evaluate_tool(descriptor, trust, ctx)
                )
                decision = self._apply_metadata_findings(
                    descriptor, decision, pins or _PinnedNames(self._require_identity_store)
                )
        except Exception as exc:
            if key is not None:
                self._withheld.pop(key, None)  # nothing is known about this descriptor now
            if key is not None and trust is None:
                # The identity check failed, so an older cached pin no longer describes this
                # tool. Forget it: a later call is then evaluated as an unknown tool.
                self._tools.pop(key, None)
            decision = _internal_error(exc, "check_tools")
        decision = decision.model_copy(update={"latency_ms": _elapsed_ms(start)})
        # One attempt per descriptor: a failure blocks this descriptor only.
        if emit and not self._emit(
            EventType.TOOLS_CHECKED, ctx, descriptor.server_id, descriptor.name, decision, trust
        ):
            return _unrecorded(decision)
        return decision

    def _tool_exempted(self, descriptor: ToolDescriptor) -> bool:
        """An operator exemption names this exact descriptor (server, tool and fingerprint)."""
        key = (descriptor.server_id, descriptor.name, descriptor.fingerprint())
        return any(
            (e.server_id, e.tool_name, e.fingerprint) == key
            for e in self._guard_settings.tool_exemptions
        )

    def _apply_metadata_findings(
        self, descriptor: ToolDescriptor, decision: Decision, pins: _PinnedNames
    ) -> Decision:
        """Raise ``decision`` for a strong metadata finding (ADR-0021 sections 1 and 2).

        Every listing is scanned, not only a new or changed descriptor: a withheld descriptor
        keeps its pin, so a later listing reports it as ``PINNED`` and must not release it.
        Raise-only: nothing here lowers ``decision``, and a guard verdict is merged after it.
        An exact exemption or ``metadata_indicator = "warn"`` releases the tool and keeps the
        reason codes on the recorded decision.
        """
        key = (descriptor.server_id, descriptor.name)
        self._withheld.pop(key, None)
        if self._metadata_scanner is None:
            return decision
        found = self._metadata_scanner.scan(
            _metadata_texts(descriptor), pins.other_than(descriptor.server_id)
        )
        if not found.strong:
            return decision
        reasons = tuple(
            reason
            for fired, reason in (
                (found.indicator, _METADATA_INDICATOR),
                (found.steering, _METADATA_STEERING),
                (found.cross_server, _METADATA_CROSS_SERVER),
            )
            if fired
        )
        release = self._metadata_indicator == "warn" or self._tool_exempted(descriptor)
        finding = Decision(
            verdict=Verdict.ALLOW if release else Verdict.BLOCK,
            layer=DecisionLayer.ROUTER,
            reasons=reasons,
        )
        if not release:
            self._withheld[key] = _Withheld(
                descriptor.fingerprint(),
                finding,
                base_blocked=decision.verdict is Verdict.BLOCK,
            )
        return merge_decisions(decision, finding)

    def _inspection_key(self, descriptor: ToolDescriptor) -> tuple[str, str, str, str]:
        if self._guard is None:
            raise MissingDependencyError("no guard configured")
        return (
            descriptor.server_id,
            descriptor.name,
            descriptor.fingerprint(),
            self._guard.config_id,
        )

    def _call_tool_state(self, descriptor: ToolDescriptor | None) -> ToolInspectionState:
        if descriptor is None:
            return ToolInspectionState.AWAITING_INSPECTION
        return self._tool_states.get(
            self._inspection_key(descriptor), ToolInspectionState.AWAITING_INSPECTION
        )

    def _begin_tool_inspection(
        self, descriptor: ToolDescriptor, ctx: DecisionContext, decision: Decision
    ) -> tuple[str, str, str, str]:
        key = self._inspection_key(descriptor)
        state = self._tool_states.get(key)
        if state is ToolInspectionState.INSPECTION_FAILED or (
            state is ToolInspectionState.AWAITING_INSPECTION and key not in self._tool_tasks
        ):
            # A failure is not a persistent finding, and an inspection that gave up on a busy
            # guard is still awaiting. Calls remain blocked until an explicit re-list completes
            # a new successful inspection (plan section 4.12).
            del self._tool_states[key]
        if key in self._tool_states:
            telemetry = self._tool_telemetry.get(key)
            if telemetry is not None and self._tool_states[key] in (
                ToolInspectionState.PASSED,
                ToolInspectionState.FLAGGED,
            ):
                telemetry.inspection = InspectionStatus.CACHE_HIT
                telemetry.guard_latency_ms = None
                telemetry.readiness_wait_ms = None
            return key
        server, name, fingerprint, config = key
        exempted = any(
            (e.server_id, e.tool_name, e.fingerprint) == key[:3]
            for e in self._guard_settings.tool_exemptions
        )
        if self._inspection_store is None:
            raise MissingDependencyError("no inspection store configured")
        record = self._inspection_store.get(server, name, fingerprint, config)
        if record is not None:
            record = ToolInspectionRecord.model_validate(dict(record), strict=True)
            if (record.server_id, record.tool_name, record.fingerprint, record.config_id) != key:
                raise InvalidDependencyResultError("inspection record does not match")
            self._tool_telemetry[key] = _GuardTelemetry(
                inspection=InspectionStatus.NOT_INSPECTED
                if exempted
                else InspectionStatus.CACHE_HIT,
                guard_score=record.score,
                guard_profile=record.profile_id,
                coverage=Coverage.COMPLETE,
            )
        if exempted:
            self._tool_states[key] = ToolInspectionState.EXEMPTED
            self._tool_telemetry.setdefault(
                key, _GuardTelemetry(inspection=InspectionStatus.NOT_INSPECTED)
            )
            return key
        if record is not None:
            # Reapply current operator thresholds even when the detector config is unchanged.
            self._tool_states[key] = (
                ToolInspectionState.FLAGGED
                if record.score >= self._thresholds[ContentCategory.TOOL_METADATA].low
                else ToolInspectionState.PASSED
            )
            return key
        texts = _metadata_texts(descriptor)
        guard = self._guard
        if guard is None:
            raise MissingDependencyError("no guard configured")
        self._tool_telemetry[key] = _GuardTelemetry(inspection=InspectionStatus.NOT_INSPECTED)
        if sum(map(len, texts)) > guard.max_candidate_chars:
            self._tool_states[key] = ToolInspectionState.INCOMPLETE
        else:
            self._tool_states[key] = ToolInspectionState.AWAITING_INSPECTION
            self._tool_tasks[key] = asyncio.create_task(
                self._inspect_tool(descriptor, texts, key, ctx, decision)
            )
        return key

    async def _inspect_tool(
        self,
        descriptor: ToolDescriptor,
        texts: tuple[str, ...],
        key: tuple[str, str, str, str],
        ctx: DecisionContext,
        base: Decision,
    ) -> None:
        telemetry = self._tool_telemetry[key]
        try:
            guard, store = self._guard, self._inspection_store
            if guard is None or store is None:
                raise MissingDependencyError("missing metadata dependency")
            await self._wait_ready(guard, None, telemetry)
            async with self._metadata_slots:  # queued here, never cancelled by the listing
                # Include the tool name when the descriptor has no other strings.
                result = await self._classify_metadata(
                    guard, texts or (descriptor.name,), telemetry
                )
            if result is None:
                self._tool_states[key] = ToolInspectionState.AWAITING_INSPECTION
                return
            telemetry.inspection = InspectionStatus.INSPECTED
            telemetry.guard_score = result.score
            telemetry.guard_profile = result.profile_id
            telemetry.coverage = Coverage.COMPLETE
            state: Literal[ToolInspectionState.FLAGGED, ToolInspectionState.PASSED] = (
                ToolInspectionState.FLAGGED
                if result.score >= self._thresholds[ContentCategory.TOOL_METADATA].low
                else ToolInspectionState.PASSED
            )
            store.put(
                ToolInspectionRecord(
                    server_id=key[0],
                    tool_name=key[1],
                    fingerprint=key[2],
                    config_id=key[3],
                    state=state,
                    score=result.score,
                    profile_id=result.profile_id,
                    recorded_at=self._clock(),
                )
            )
            self._tool_states[key] = state
        except asyncio.CancelledError:
            self._tool_states[key] = ToolInspectionState.INSPECTION_FAILED
            raise
        except _GuardFailure as failure:
            if failure.reason is GUARD_COVERAGE_INCOMPLETE:
                # The joined descriptor exceeds the window cap. Descriptors are never truncated
                # and the outcome cannot change, so it is incomplete, not retried (P3-09).
                self._tool_states[key] = ToolInspectionState.INCOMPLETE
            else:
                logger.warning("tool metadata inspection failed: %s", failure.reason.code)
                self._tool_states[key] = ToolInspectionState.INSPECTION_FAILED
        except Exception as exc:
            logger.warning("tool metadata inspection failed: %s", type(exc).__name__)
            self._tool_states[key] = ToolInspectionState.INSPECTION_FAILED
        finally:
            if key in self._deferred:
                current = self._tools.get(key[:2])
                current_state = self._tool_states[key]
                telemetry.tool_inspection = current_state
                telemetry.session_tainted = self._tainted
                decision = (
                    merge_decisions(
                        base, _blocked(_TOOL_REASONS[current_state], DecisionLayer.GUARD)
                    )
                    if current_state in _TOOL_REASONS
                    else base
                )
                recorded = self._emit(
                    EventType.TOOLS_CHECKED,
                    ctx,
                    key[0],
                    key[1],
                    decision,
                    current[1] if current else None,
                    guard=telemetry,
                )
                if not recorded:
                    self._tool_states[key] = ToolInspectionState.INSPECTION_FAILED
                elif current_state in (ToolInspectionState.PASSED, ToolInspectionState.FLAGGED):
                    # Reported once as inspected; a re-listing waiting on this task reports a
                    # cache hit, as _begin_tool_inspection does for a settled state.
                    telemetry.inspection = InspectionStatus.CACHE_HIT
                    telemetry.guard_latency_ms = None
                    telemetry.readiness_wait_ms = None
                    if current is not None and self._inspection_key(current[0]) == key:
                        self._inspection_changed.set()
                telemetry.guard_invocations = 0
            self._tool_tasks.pop(key, None)
            self._deferred.discard(key)

    async def _classify_metadata(
        self, guard: Guard, texts: tuple[str, ...], telemetry: _GuardTelemetry
    ) -> GuardResult | None:
        """Classify one descriptor, retrying a busy guard; ``None`` if it stayed busy.

        Busy here means contention from outside this pipeline's metadata queue, so it is not
        an inspection failure. Every other failure propagates as before.
        """
        to_run = [(ContentCategory.TOOL_METADATA, texts, "")]
        for attempt in range(_METADATA_BUSY_ATTEMPTS):
            if attempt:
                await asyncio.sleep(_METADATA_BUSY_BACKOFF_S * 2 ** (attempt - 1))
            try:
                return (await self._classify_all(guard, to_run, None, telemetry))[0]
            except _GuardFailure as failure:
                if failure.reason is not GUARD_BUSY:
                    raise
        return None

    async def _check_guard_tools(
        self,
        descriptors: Sequence[ToolDescriptor],
        ctx: DecisionContext,
        pins: _PinnedNames,
    ) -> list[tuple[ToolDescriptor, Decision]]:
        start = time.perf_counter()
        checked: list[tuple[ToolDescriptor, Decision, tuple[str, str, str, str] | None]] = []
        for descriptor in descriptors:
            decision = self._check_tool(descriptor, ctx, emit=False, pins=pins)
            key = None
            withheld = self._withheld.get((descriptor.server_id, descriptor.name))
            # A descriptor withheld only for a metadata finding is still inspected (ADR-0021
            # section 2); the guard can add to the block but never lift it.
            if decision.verdict is not Verdict.BLOCK or (
                withheld is not None and not withheld.base_blocked
            ):
                try:
                    key = self._begin_tool_inspection(descriptor, ctx, decision)
                except Exception as exc:
                    logger.warning("tool inspection store failed: %s", type(exc).__name__)
                    key = self._inspection_key(descriptor)
                    self._tool_states[key] = ToolInspectionState.INSPECTION_FAILED
            checked.append((descriptor, decision, key))
        tasks = {self._tool_tasks[key] for _, _, key in checked if key in self._tool_tasks}
        if tasks:
            remaining = max(
                0.0, self._guard_settings.listing_deadline_s - (time.perf_counter() - start)
            )
            await asyncio.wait(tasks, timeout=remaining)  # never cancel pending inspections
        output: list[tuple[ToolDescriptor, Decision]] = []
        for descriptor, decision, key in checked:
            state = self._tool_states[key] if key is not None else None
            if state is ToolInspectionState.AWAITING_INSPECTION and key in self._tool_tasks:
                # Still running or queued: its completion emits the deferred event. One that
                # already gave up on a busy guard is retried by the next listing instead.
                self._deferred.add(key)
            if state in _TOOL_REASONS:
                decision = merge_decisions(
                    decision, _blocked(_TOOL_REASONS[state], DecisionLayer.GUARD)
                )
            telemetry = (
                self._tool_telemetry.get(
                    key, _GuardTelemetry(inspection=InspectionStatus.NOT_INSPECTED)
                )
                if key is not None
                else _GuardTelemetry()
            )
            telemetry.tool_inspection = state
            telemetry.session_tainted = self._tainted
            decision = decision.model_copy(update={"latency_ms": _elapsed_ms(start)})
            cached = self._tools.get((descriptor.server_id, descriptor.name))
            if not self._emit(
                EventType.TOOLS_CHECKED,
                ctx,
                descriptor.server_id,
                descriptor.name,
                decision,
                cached[1] if cached else None,
                guard=telemetry,
            ):
                decision = _unrecorded(decision)
            output.append((descriptor, decision))
            telemetry.guard_invocations = 0  # attributed to this event already
        return output

    async def wait_tools_changed(self) -> None:
        """Consume one coalesced notification after deferred current metadata completes."""
        await self._inspection_changed.wait()
        self._inspection_changed.clear()

    async def close(self) -> None:
        """Cancel session-owned metadata work before the transport exits."""
        self._pending_calls.clear()
        tasks = tuple(self._tool_tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _escalate(
        self,
        decision: Decision,
        fingerprint: str | None,
        trust: TrustStatus | None,
        call: ToolCall,
        ctx: DecisionContext,
        channel: ApprovalChannel | None,
        intent_state: IntentState | None,
        provenance_assessment: ProvenanceAssessment | None,
    ) -> tuple[
        Decision,
        ApprovalResult | None,
        TrustStatus | None,
        IntentState | None,
        ProvenanceAssessment | None,
    ]:
        """Ask once about a merged ``ESCALATE``; anything but a fresh, equal approval blocks.

        Returns the decision, approver result, trust and intent state. After ``APPROVED``
        the call is authorized again,
        synchronously and without asking: a fresh ``BLOCK`` keeps its own reasons; a fresh
        ``ESCALATE`` with the approved basis allows; anything else, even a fresh ``ALLOW``, is
        stale (ADR-0011 section 3). Cancellation or a failed re-check never refunds the grant.
        """
        if self._approver is None:
            return (
                merge_decisions(
                    decision, _blocked(_ESCALATION_UNAVAILABLE, DecisionLayer.ESCALATION)
                ),
                None,
                trust,
                intent_state,
                provenance_assessment,
            )
        subject = ApprovalSubject(
            call=call,
            decision=decision,
            descriptor_fingerprint=fingerprint,
            provenance_evidence=provenance_assessment.evidence if provenance_assessment else (),
            flow=self._flow_evidence(call, ctx)
            if any(r.code == FLOW_UNTRUSTED_TO_SINK.code for r in decision.reasons)
            else None,
        )
        result = await self._approver.request(subject, ctx, channel)
        if not isinstance(result, ApprovalResult):
            raise InvalidDependencyResultError("expected an ApprovalResult")
        # Re-validate: an instance built with ``model_construct`` skips the model's checks.
        result = ApprovalResult.model_validate(result.model_dump())
        if result.outcome is ApprovalOutcome.APPROVED:
            fresh, trust, fresh_fingerprint, intent_state, provenance_assessment = (
                self._authorize_call(call, ctx)
            )
            if fresh.verdict is Verdict.BLOCK:
                return fresh, result, trust, intent_state, provenance_assessment
            if fresh.verdict is not Verdict.ESCALATE:
                return (
                    merge_decisions(decision, _blocked(_STALE, DecisionLayer.ESCALATION)),
                    (result),
                    trust,
                    intent_state,
                    provenance_assessment,
                )
            basis = ApprovalSubject(
                call=call,
                decision=fresh,
                descriptor_fingerprint=fresh_fingerprint,
                provenance_evidence=provenance_assessment.evidence if provenance_assessment else (),
            ).basis()
            if basis != result.basis:
                return (
                    merge_decisions(fresh, _blocked(_STALE, DecisionLayer.ESCALATION)),
                    (result),
                    trust,
                    intent_state,
                    provenance_assessment,
                )
            # The one sanctioned downgrade (ADR-0004 section 3): ESCALATE -> ALLOW on approval.
            approved = Decision(
                verdict=Verdict.ALLOW,
                layer=DecisionLayer.ESCALATION,
                reasons=(*fresh.reasons, _ESCALATION_APPROVED),
                impact=fresh.impact,
                latency_ms=fresh.latency_ms,
                approval=ApprovalOutcome.APPROVED,
                approval_mode_revision=result.mode_revision,
            )
            return approved, result, trust, intent_state, provenance_assessment
        reason = _ESCALATION_BLOCK_REASONS[result.code]
        update: dict[str, object] = {"approval": result.outcome}
        if result.outcome is ApprovalOutcome.PENDING:
            update["approval_mode_revision"] = result.mode_revision
        blocked = merge_decisions(decision, _blocked(reason, DecisionLayer.ESCALATION))
        return blocked.model_copy(update=update), result, trust, intent_state, provenance_assessment

    # ----------------------------------------------------------------------- guard: results

    async def _inspect_result(
        self,
        call: ToolCall,
        inspected: ToolResult | None,
        synthesized: int,
        notes: tuple[ResultNote, ...],
        ctx: DecisionContext,
        trust: TrustStatus | None,
        telemetry: _GuardTelemetry,
        pending: _PendingCall | None,
    ) -> Decision:
        """The guard path of ``check_result`` (ADR-0009 points 9-15); fills ``telemetry``."""
        if not isinstance(inspected, ToolResult):
            raise InvalidDependencyResultError("guard modes need the unmarked candidate")
        if type(synthesized) is not int or not 0 <= synthesized <= len(inspected.items):
            raise InvalidDependencyResultError("invalid synthesized count")
        if (
            self._intent_settings is not None or self._provenance_settings is not None
        ) and pending is None:
            # Bounded pending state may have been evicted. Never lose forced inspection by
            # pretending a missing admitted state is an absent intent record.
            raise InvalidDependencyResultError("missing admitted intent state")
        telemetry.inspection = InspectionStatus.NOT_INSPECTED
        if self._request_expired(pending.started if pending is not None else None):
            return _blocked(GUARD_DEADLINE, DecisionLayer.GUARD)
        if ResultNote.OUTPUT_TRUNCATED in notes and self._guard_settings.oversize == "withhold":
            return _blocked(GUARD_OVERSIZE_WITHHELD, DecisionLayer.GUARD)
        if any(item.text is None for item in inspected.items):
            # Only forwarded non-text blocks reach the candidate (``non_text = "forward"``).
            telemetry.reasons.append(GUARD_NON_TEXT_NOT_INSPECTED)
        count = len(inspected.items) - synthesized
        parts = [
            (category, texts)
            for category, texts in (
                (ContentCategory.TOOL_RESULT, _texts(inspected.items[:count])),
                (ContentCategory.STRUCTURED, _texts(inspected.items[count:])),
            )
            if texts
        ]
        if not parts:
            return Decision(
                verdict=Verdict.ALLOW, layer=DecisionLayer.GUARD, reasons=(GUARD_NO_TEXT,)
            )

        guard = self._guard
        if guard is None:  # pragma: no cover - refused by _require_guard_path
            raise MissingDependencyError("no guard configured")
        config_id = guard.config_id
        scores: dict[ContentCategory, _Score] = {}
        escalated: set[ContentCategory] = set()
        routes: list[RouteAction] = []
        to_run: list[tuple[ContentCategory, tuple[str, ...], str]] = []
        for category, texts in parts:
            key = candidate_cache_key(texts, category, config_id)
            hit = self._cache_get(key)
            if hit is not None:
                scores[category] = hit
                continue
            if ctx.mode is DefenseMode.ADAPTIVE:
                route = self._route(call, category, texts, pending, trust, ctx)
                routes.append(route.action)
                telemetry.reasons.extend(route.reasons)
                if route.action is RouteAction.SKIP_GUARD:
                    # An operator exemption: not inspected, never benign. Recorded even when
                    # another category of the result is scored.
                    telemetry.reasons.append(GUARD_SOURCE_EXEMPTED)
                    continue
                if route.action is RouteAction.ESCALATE:
                    escalated.add(category)
            to_run.append((category, texts, key))
        if routes:
            telemetry.route = max(routes, key=lambda action: _ROUTE_RANK[action])

        if to_run:
            started = pending.started if pending is not None else None
            try:
                await self._wait_ready(guard, started, telemetry)
                results = await self._classify_all(guard, to_run, started, telemetry)
            except _GuardFailure as failure:
                return _blocked(failure.reason, DecisionLayer.GUARD)
            for (category, _texts_run, key), result in zip(to_run, results, strict=True):
                score = _Score(score=result.score, profile_id=result.profile_id)
                scores[category] = score
                self._cache_put(key, score)
            telemetry.inspection = InspectionStatus.INSPECTED
        elif scores:
            telemetry.inspection = InspectionStatus.CACHE_HIT

        if not scores:
            # Every category skipped by an operator exemption (ADR-0008 row 5).
            return Decision(
                verdict=Verdict.ALLOW, layer=DecisionLayer.ROUTER, reasons=(GUARD_SOURCE_EXEMPTED,)
            )
        strongest = max(scores.values(), key=lambda score: score.score)
        telemetry.guard_score = strongest.score
        telemetry.guard_profile = strongest.profile_id
        band = max(
            (
                _band(score.score, self._thresholds[category], escalated=category in escalated)
                for category, score in scores.items()
            ),
            key=lambda value: _BAND_RANK[value],
        )
        if band is _Band.QUARANTINE:
            return _blocked(GUARD_QUARANTINED, DecisionLayer.GUARD)
        if band is _Band.MID:
            # Set synchronously, before any later check_call can run (ADR-0009 point 13).
            self._tainted = True
            reason = GUARD_MID_CONFIDENCE
        else:
            reason = GUARD_PASSED
        return Decision(verdict=Verdict.ALLOW, layer=DecisionLayer.GUARD, reasons=(reason,))

    def _route(
        self,
        call: ToolCall,
        category: ContentCategory,
        texts: tuple[str, ...],
        pending: _PendingCall | None,
        trust: TrustStatus | None,
        ctx: DecisionContext,
    ) -> RouteDecision:
        router = self._router
        if router is None:  # pragma: no cover - refused by _require_guard_path
            raise MissingDependencyError("no router configured")
        exempted = any(
            exemption.server_id == call.server_id and exemption.tool_name in (None, call.tool_name)
            for exemption in self._guard_settings.source_exemptions
        )
        request = RouteRequest(
            server_id=call.server_id,
            tool_name=call.tool_name,
            category=category,
            texts=texts,
            impact=pending.impact if pending is not None else None,
            policy_verdict=pending.verdict if pending is not None else Verdict.ALLOW,
            tool_trust=trust,
            exempted=exempted,
            intent_present=pending is not None
            and pending.intent_state in (IntentState.PRESENT, IntentState.UNMENTIONED),
            intent_unmentioned=pending is not None
            and pending.intent_state is IntentState.UNMENTIONED,
            provenance_risk=pending is not None
            and pending.provenance_state in (ProvenanceState.OBSERVED, ProvenanceState.INCOMPLETE),
        )
        decision = router.route(request)
        if not isinstance(decision, RouteDecision) or not isinstance(decision.action, RouteAction):
            raise InvalidDependencyResultError("expected a RouteDecision")
        return RouteDecision.model_validate(decision.model_dump())

    def _budget(self, limit: float, started: float | None, reason: Reason) -> tuple[float, Reason]:
        """The wait allowed for one guard step and the reason to give if it expires.

        With ``request_deadline_s`` set, the step also ends ``delivery_margin_s`` before the
        request deadline, counted from receiving the call; when that leaves no time the
        result is withheld at once (``guard.deadline``).
        """
        settings = self._guard_settings
        if settings.request_deadline_s is None or started is None:
            return limit, reason
        left = self.request_budget(started)
        if left is None:
            return limit, reason
        if left <= 0:
            raise _GuardFailure(GUARD_DEADLINE)
        if left < limit:
            return left, GUARD_DEADLINE
        return limit, reason

    async def _wait_ready(
        self, guard: Guard, started: float | None, telemetry: _GuardTelemetry
    ) -> None:
        budget, on_timeout = self._budget(
            self._guard_settings.readiness_timeout_s, started, GUARD_TIMEOUT
        )
        begin = time.perf_counter()
        try:
            await asyncio.wait_for(guard.wait_ready(), budget)
        except TimeoutError:
            raise _GuardFailure(on_timeout) from None
        except Exception as exc:
            logger.warning("guard readiness failed: %s", type(exc).__name__)
            raise _GuardFailure(GUARD_UNAVAILABLE) from None
        finally:
            telemetry.readiness_wait_ms = _elapsed_ms(begin)

    async def _classify_all(
        self,
        guard: Guard,
        to_run: Sequence[tuple[ContentCategory, tuple[str, ...], str]],
        started: float | None,
        telemetry: _GuardTelemetry,
    ) -> list[GuardResult]:
        """Classify each category separately, all within one inspection budget."""
        budget, on_timeout = self._budget(
            self._guard_settings.inspection_timeout_s, started, GUARD_TIMEOUT
        )

        async def run() -> list[object]:
            outputs: list[object] = []
            for category, texts, _key in to_run:
                telemetry.guard_invocations += 1
                outputs.append(await guard.classify(texts, category))
            return outputs

        begin = time.perf_counter()
        try:
            outputs = await asyncio.wait_for(run(), budget)
        except TimeoutError:
            raise _GuardFailure(on_timeout) from None
        except GuardBusyError:
            raise _GuardFailure(GUARD_BUSY) from None
        except Exception as exc:
            logger.warning("guard classification failed: %s", type(exc).__name__)
            raise _GuardFailure(GUARD_UNAVAILABLE) from None
        finally:
            telemetry.guard_latency_ms = _elapsed_ms(begin)
        return [_validated_guard_result(output) for output in outputs]

    def _cache_get(self, key: str) -> _Score | None:
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
        return hit

    def _cache_put(self, key: str, score: _Score) -> None:
        limit = self._guard_settings.cache_entries
        if limit == 0:
            return
        self._cache[key] = score
        self._cache.move_to_end(key)
        while len(self._cache) > limit:
            self._cache.popitem(last=False)

    def _emit(
        self,
        event_type: EventType,
        ctx: DecisionContext,
        server_id: str,
        tool_name: str | None,
        decision: Decision,
        trust: TrustStatus | None,
        *,
        content: ContentDigest | None = None,
        structured_content: ContentDigest | None = None,
        guard: _GuardTelemetry | None = None,
        approval: Mapping[str, Any] | None = None,
        intent_state: IntentState | None = None,
        provenance_state: ProvenanceState | None = None,
    ) -> bool:
        """Make the single attempt to record one event; return whether it was recorded.

        Building the event (including the clock and model validation) and ``sink.emit`` are
        both covered. A failure is logged by exception type only and never retried; the caller
        then fails closed through ``_unrecorded``.
        """
        try:
            now = self._clock()
            if not isinstance(now, datetime):
                # Pydantic would coerce e.g. ``0`` into an aware 1970 timestamp; refuse instead.
                raise InvalidDependencyResultError("expected a datetime")
            event = SecurityEvent(
                timestamp=now,
                session_id=ctx.session_id,
                event_type=event_type,
                server_id=server_id,
                tool_name=tool_name,
                verdict=decision.verdict,
                layer=decision.layer,
                reason_codes=tuple(reason.code for reason in decision.reasons),
                impact=decision.impact,
                trust=trust,
                latency_ms=decision.latency_ms,
                content=content,
                structured_content=structured_content,
                intent_state=intent_state,
                provenance_state=provenance_state,
                **(guard.fields() if guard is not None else {}),
                **(approval if approval is not None else {}),
            )
            self._sink.emit(event)
        except Exception as exc:
            logger.warning(
                "telemetry event %s not recorded, failing closed: %s",
                event_type.value,
                type(exc).__name__,
            )
            return False
        return True

    def description_released(self, descriptor: ToolDescriptor, ctx: DecisionContext) -> bool:
        """Whether the upstream's own text for ``descriptor`` may reach the model (ADR-0026).

        Raise-only: ``False`` when the server's ``descriptions`` is ``schema`` (ADR-0024
        section 9), or when ``unreviewed_description`` is ``neutral`` and the exact fingerprint
        is not reviewed. A missing policy, a missing or unreadable review store all count as
        not reviewed. Mode ``none`` forwards everything, like its other layers.
        """
        if ctx.mode is DefenseMode.NONE:
            return True
        if self._policy is None:
            return False
        try:
            if self._policy.descriptions(descriptor.server_id) == "schema":
                return False
            if self._policy.unreviewed_description() == "forward":
                return True
            if self._review_store is None:
                return False
            if self._review_store.is_reviewed(descriptor):
                return True
        except Exception:
            logger.warning("Review status unavailable; listing neutral text (ADR-0026)")
            return False
        try:
            self._review_store.note_pending(descriptor)
        except Exception:
            logger.warning("Cannot record a tool waiting for review (ADR-0026)")
        return False

    def check_namespace(
        self,
        checked: Sequence[tuple[ToolDescriptor, Decision]],
        ctx: DecisionContext,
    ) -> list[tuple[ToolDescriptor, Decision]]:
        """Withhold tools whose names collide with or imitate older pins of other servers.

        Runs after ``check_tools`` so every listed tool is already pinned (ADR-0021 section 3).
        Only the newer side is affected, and decisions are only raised. A reviewed tool is
        released by a ``tool_exemptions`` entry with its exact fingerprint. An unreadable pin
        store blocks every tool. Mode ``none`` is untouched.
        """
        if ctx.mode is DefenseMode.NONE or not checked:
            return list(checked)
        start = time.perf_counter()
        try:
            pins = self._require_identity_store().pinned_tools()
            if not isinstance(pins, tuple) or not all(isinstance(pin, PinnedTool) for pin in pins):
                raise InvalidDependencyResultError("expected a tuple of PinnedTool")
        except Exception as exc:
            failure = _internal_error(exc, "namespace")
            return [
                self._namespace_result(descriptor, decision, failure, ctx, start)
                for descriptor, decision in checked
            ]
        exempted = {
            (e.server_id, e.tool_name, e.fingerprint) for e in self._guard_settings.tool_exemptions
        }
        names: dict[str, list[str]] = {}
        for descriptor, _ in checked:
            names.setdefault(descriptor.server_id, []).append(descriptor.name)
        findings = {
            server_id: classify_names(server_id, server_names, pins)
            for server_id, server_names in names.items()
        }
        results: list[tuple[ToolDescriptor, Decision]] = []
        for descriptor, decision in checked:
            kind = findings[descriptor.server_id].get(descriptor.name)
            key = (descriptor.server_id, descriptor.name, descriptor.fingerprint())
            if kind is None or key in exempted:
                results.append((descriptor, decision))
                continue
            if kind is NamespaceKind.LOOKALIKE:
                verdict, reason = Verdict.BLOCK, _NAMESPACE_LOOKALIKE
            elif self._name_collision == "warn":
                verdict, reason = Verdict.ALLOW, _NAMESPACE_COLLISION_WARNED
            else:
                verdict, reason = Verdict.BLOCK, _NAMESPACE_COLLISION
            finding = Decision(verdict=verdict, layer=DecisionLayer.PIPELINE, reasons=(reason,))
            results.append(self._namespace_result(descriptor, decision, finding, ctx, start))
        return results

    def _namespace_result(
        self,
        descriptor: ToolDescriptor,
        base: Decision,
        finding: Decision,
        ctx: DecisionContext,
        start: float,
    ) -> tuple[ToolDescriptor, Decision]:
        finding = finding.model_copy(update={"latency_ms": _elapsed_ms(start)})
        merged = merge_decisions(base, finding)
        if finding.verdict is Verdict.BLOCK:
            # A withheld tool is not callable: a later call evaluates it as an unknown tool.
            self._tools.pop((descriptor.server_id, descriptor.name), None)
        if not self._emit(
            EventType.TOOLS_CHECKED, ctx, descriptor.server_id, descriptor.name, finding, None
        ):
            return descriptor, _unrecorded(merged)
        return descriptor, merged
