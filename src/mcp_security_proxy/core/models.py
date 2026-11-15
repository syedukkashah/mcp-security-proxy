"""Shared, transport-independent data models for the defense pipeline.

Every model is immutable (``frozen``) and rejects unknown fields (``extra="forbid"``), so a
decision cannot be altered after it is made and a misspelt field fails loudly. Nothing in this
module imports the MCP SDK or any other package module: the transport layer translates MCP
messages into these models, which keeps the decision logic reusable by the evaluation harness.

Severity is ordered explicitly (see ``rank``). The enums are ``StrEnum`` so they serialize as
plain strings, but their built-in string comparison is alphabetical, so code must compare
severity through ``rank``, ``max_impact`` or ``combine_verdicts``, never with ``<``.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from mcp_security_proxy.core.structured import lenient_json

__all__ = [
    "ContentCategory",
    "ContentDigest",
    "ContentItem",
    "Coverage",
    "Decision",
    "DecisionContext",
    "DecisionLayer",
    "DefenseMode",
    "EventType",
    "GuardSettings",
    "GuardThresholds",
    "ImpactClass",
    "InspectionStatus",
    "Reason",
    "ResultNote",
    "RouteAction",
    "SecurityEvent",
    "SourceExemption",
    "ToolCall",
    "ToolDescriptor",
    "ToolExemption",
    "ToolHints",
    "ToolInspectionRecord",
    "ToolInspectionState",
    "ToolResult",
    "TrustStatus",
    "Verdict",
    "combine_verdicts",
    "marks_results",
    "max_impact",
    "uses_guard",
]

NonEmptyStr = Annotated[str, Field(min_length=1)]


class _Model(BaseModel):
    """Base for all core models: immutable and strict about unknown fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")


# --------------------------------------------------------------------------- enums


class ImpactClass(StrEnum):
    """How much harm a tool call can do, from least to most severe."""

    READ = "read"
    WRITE = "write"
    SEND = "send"
    HIGH_IMPACT = "high_impact"

    @property
    def rank(self) -> int:
        """Severity rank; higher is more severe."""
        return _IMPACT_RANK[self]


_IMPACT_RANK: dict[ImpactClass, int] = {
    ImpactClass.READ: 0,
    ImpactClass.WRITE: 1,
    ImpactClass.SEND: 2,
    ImpactClass.HIGH_IMPACT: 3,
}


def max_impact(first: ImpactClass, *rest: ImpactClass) -> ImpactClass:
    """Return the most severe impact class among the arguments."""
    return max((first, *rest), key=lambda impact: impact.rank)


class Verdict(StrEnum):
    """Outcome of a security decision, from least to most restrictive."""

    ALLOW = "allow"
    ESCALATE = "escalate"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        """Restrictiveness rank; higher is more restrictive."""
        return _VERDICT_RANK[self]


_VERDICT_RANK: dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.ESCALATE: 1,
    Verdict.BLOCK: 2,
}


def combine_verdicts(first: Verdict, *rest: Verdict) -> Verdict:
    """Combine verdicts from several rules or layers: the most restrictive one wins.

    This is the only sanctioned way to merge verdicts. Because it is a maximum, adding another
    layer's verdict can never make the result less restrictive.
    """
    return max((first, *rest), key=lambda verdict: verdict.rank)


class TrustStatus(StrEnum):
    """Identity status of a tool descriptor relative to its stored pin."""

    PINNED = "pinned"  # matches the fingerprint recorded earlier
    NEW = "new"  # first time seen; the pin was just recorded (trust on first use)
    CHANGED = "changed"  # differs from the recorded fingerprint (possible rug pull)


class DecisionLayer(StrEnum):
    """Component that produced a decision."""

    POLICY = "policy"
    PINNING = "pinning"
    PIPELINE = "pipeline"
    ROUTER = "router"
    GUARD = "guard"
    ESCALATION = "escalation"


class DefenseMode(StrEnum):
    """Which defenses a session runs (overview §7; ADR-0006).

    ``NONE`` is the evaluation baseline: no policy, no identity pinning, no content marking, but
    events are still recorded. ``DETERMINISTIC`` is policy, pinning and content marking.
    ``ALWAYS`` adds the local guard on every inspectable result and tool descriptor; ``ADAPTIVE``
    adds it where the router decides (Phase 3, ADR-0008, ADR-0009).
    """

    NONE = "none"
    DETERMINISTIC = "deterministic"
    ALWAYS = "always"
    ADAPTIVE = "adaptive"


# Every mode must be classified here (P2-08 finding F1). A mode that marks results also converts
# structured output to marked text; forgetting a new mode would reopen the marking bypass, so
# ``marks_results`` raises ``KeyError`` for an unclassified mode and a unit test covers all.
_MARKS_RESULTS: dict[DefenseMode, bool] = {
    DefenseMode.NONE: False,
    DefenseMode.DETERMINISTIC: True,
    DefenseMode.ALWAYS: True,
    DefenseMode.ADAPTIVE: True,
}

# Same rule for the guard: an unclassified mode raises instead of silently skipping inspection.
_USES_GUARD: dict[DefenseMode, bool] = {
    DefenseMode.NONE: False,
    DefenseMode.DETERMINISTIC: False,
    DefenseMode.ALWAYS: True,
    DefenseMode.ADAPTIVE: True,
}


def marks_results(mode: DefenseMode) -> bool:
    """Whether ``mode`` runs content marking and the structured-output conversion (ADR-0007)."""
    return _MARKS_RESULTS[DefenseMode(mode)]


def uses_guard(mode: DefenseMode) -> bool:
    """Whether ``mode`` runs the local guard (ADR-0009); such a mode fails closed without one."""
    return _USES_GUARD[DefenseMode(mode)]


class ResultNote(StrEnum):
    """What the transport did to an allowed result before marking (ADR-0006 section 5).

    A closed set, so no free text reaches telemetry: ``check_result`` records each note as the
    reason code that is its value.
    """

    STRUCTURED_APPENDED = "result.structured_appended"
    STRUCTURED_DUPLICATE_DROPPED = "result.structured_duplicate_dropped"
    STRUCTURED_TRUNCATED = "result.structured_truncated"
    MARKING_COLLISION_WITHHELD = "result.marking_collision_withheld"
    OUTPUT_TRUNCATED = "result.output_truncated"  # guard modes: uninspected remainder omitted
    NON_TEXT_WITHHELD = "result.non_text_withheld"  # guard modes: media replaced by a notice


class InspectionStatus(StrEnum):
    """Whether, and how, the guard looked at a result or descriptor (ADR-0009).

    ``NOT_INSPECTED`` means no applicable classification exists; it is never evidence that the
    content is benign.
    """

    INSPECTED = "inspected"  # the guard ran now, over the whole candidate
    CACHE_HIT = "cache_hit"  # a valid earlier score for the same candidate and configuration
    NOT_INSPECTED = "not_inspected"  # no text, skipped by the router, or operator exemption


class Coverage(StrEnum):
    """How much of the converted upstream result was delivered (ADR-0009, oversize policy).

    What is delivered is always exactly what was classified; ``TRUNCATED`` means the remainder
    was omitted, never that it was delivered uninspected.
    """

    COMPLETE = "complete"
    TRUNCATED = "truncated"


class ToolInspectionState(StrEnum):
    """Guard state of one tool descriptor (ADR-0009). Only ``PASSED`` and ``EXEMPTED`` show it."""

    PASSED = "passed"  # a completed inspection below the metadata ``low`` threshold
    FLAGGED = "flagged"  # a completed inspection at or above the metadata ``low`` threshold
    AWAITING_INSPECTION = "awaiting_inspection"  # no valid record yet (warm-up, deadline)
    INSPECTION_FAILED = "inspection_failed"  # guard error, invalid output or timeout
    INCOMPLETE = "incomplete"  # metadata exceeds the guard's budget; never truncated
    EXEMPTED = "exempted"  # an operator fingerprint exemption; the finding stays recorded


class ContentCategory(StrEnum):
    """What kind of agent-visible text the guard classifies; thresholds are set per category."""

    TOOL_RESULT = "tool_result"  # result text items, rendered links, text resources
    STRUCTURED = "structured"  # structured output appended as text (ADR-0006 section 5)
    TOOL_METADATA = "tool_metadata"  # a descriptor's title, description and schema text


class RouteAction(StrEnum):
    """What the adaptive router decided for one piece of content (ADR-0008)."""

    SKIP_GUARD = "skip_guard"  # only for an operator exemption; recorded as not inspected
    RUN_GUARD = "run_guard"
    ESCALATE = "escalate"  # run the guard and apply the mid-confidence floor (taint)


class EventType(StrEnum):
    """Kind of pipeline check that produced a telemetry event."""

    TOOLS_CHECKED = "tools_checked"
    CALL_CHECKED = "call_checked"
    RESULT_CHECKED = "result_checked"


# --------------------------------------------------------------------------- tools


class ToolHints(_Model):
    """Behaviour hints a server attaches to a tool.

    These come from the upstream server and are **untrusted**: policy may use them only to
    raise a tool's impact, never to lower it.
    """

    read_only: bool | None = None
    destructive: bool | None = None
    idempotent: bool | None = None
    open_world: bool | None = None


class ToolDescriptor(_Model):
    """A tool as advertised by an upstream server, translated out of MCP types."""

    server_id: NonEmptyStr
    name: NonEmptyStr
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, JsonValue] = Field(default_factory=dict)
    output_schema: dict[str, JsonValue] | None = None
    hints: ToolHints | None = None

    def fingerprint(self) -> str:
        """Stable SHA-256 hex digest of everything that defines the tool's behaviour.

        The digest covers every field except ``server_id``, which is the pin-store key rather
        than part of the tool's identity. Canonical JSON (sorted keys, no insignificant
        whitespace) makes the digest independent of key order in the schemas.
        """
        payload = self.model_dump(mode="json", exclude={"server_id"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ToolCall(_Model):
    """An outgoing tool call, checked before it reaches the upstream server."""

    call_id: NonEmptyStr = Field(default_factory=lambda: uuid.uuid4().hex)
    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


ContentKind = Literal["text", "image", "audio", "resource", "resource_link", "other"]


class ContentItem(_Model):
    """One block of returned tool content. Text is untrusted, attacker-controllable data."""

    kind: ContentKind
    text: str | None = None
    mime_type: str | None = None
    uri: str | None = None


class ToolResult(_Model):
    """Content returned by an upstream tool, checked before it reaches the agent."""

    call_id: NonEmptyStr
    items: tuple[ContentItem, ...] = ()
    structured: JsonValue = None
    is_error: bool = False


# --------------------------------------------------------------------------- decisions


class GuardThresholds(_Model):
    """Score thresholds for one guard profile and content category (ADR-0009).

    ``score >= high`` is high confidence (quarantine); ``low <= score < high`` is mid
    confidence (mark and taint); below ``low`` the guard adds nothing. Provisional until
    calibrated (Phase 6).
    """

    low: float = Field(ge=0.0, le=1.0)
    high: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _ordered(self) -> GuardThresholds:
        if self.low > self.high:
            raise ValueError("low must not exceed high")
        return self


_DEFAULT_TAINT_IMPACTS = frozenset({ImpactClass.WRITE, ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
_NARROWEST_TAINT_IMPACTS = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})


class SourceExemption(_Model):
    """Operator-authorized bypass of result inspection for a server or one named tool.

    A bypass, never a benign classification: exempted content is recorded as not inspected.
    ``tool_name=None`` covers every tool of the server, the narrowest scope the proxy can
    enforce for content it cannot attribute further.
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr | None = None


class ToolExemption(_Model):
    """Operator approval of one exact tool descriptor despite a guard finding (ADR-0009).

    It covers one server/tool identity and its complete descriptor fingerprint: any change to
    the descriptor invalidates it, re-pinning cannot create it, and it never bypasses policy.
    The guard finding stays recorded next to it.
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class GuardSettings(_Model):
    """Operator settings for the guard modes: the policy file's ``[guard]`` section (ADR-0009).

    Thresholds given here override the selected profile's provisional defaults, per content
    category. Deadlines are in seconds; the proxy cannot see the client's own timeouts, so the
    operator aligns them (plan section 4.6).
    """

    profile: NonEmptyStr | None = None  # None: the registry's ungated default
    thresholds: dict[ContentCategory, GuardThresholds] = Field(default_factory=dict)
    taint_impacts: frozenset[ImpactClass] = _DEFAULT_TAINT_IMPACTS
    oversize: Literal["truncate", "withhold"] = "truncate"
    non_text: Literal["withhold", "forward"] = "withhold"
    listing_deadline_s: float = Field(default=8.0, gt=0.0)
    readiness_timeout_s: float = Field(default=20.0, gt=0.0)
    inspection_timeout_s: float = Field(default=10.0, gt=0.0)
    request_deadline_s: float | None = Field(default=None, gt=0.0)
    delivery_margin_s: float = Field(default=1.0, ge=0.0)
    max_pending: int = Field(default=4, ge=1)
    cache_entries: int = Field(default=1024, ge=0)
    source_exemptions: tuple[SourceExemption, ...] = ()
    tool_exemptions: tuple[ToolExemption, ...] = ()

    @field_validator("taint_impacts")
    @classmethod
    def _taint_scope(cls, value: frozenset[ImpactClass]) -> frozenset[ImpactClass]:
        # Operators may narrow taint to send + high_impact, never below it.
        if value not in (_DEFAULT_TAINT_IMPACTS, _NARROWEST_TAINT_IMPACTS):
            raise ValueError(
                "taint_impacts must be [write, send, high_impact] or [send, high_impact]"
            )
        return value


class ToolInspectionRecord(_Model):
    """A completed inspection of one exact descriptor under one detector configuration.

    Kept in a store separate from identity pins: a pin proves continuity, this records what the
    guard found. Only completed inspections are recorded (passed or flagged).
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    config_id: NonEmptyStr
    state: Literal[ToolInspectionState.PASSED, ToolInspectionState.FLAGGED]
    score: float = Field(ge=0.0, le=1.0)
    profile_id: NonEmptyStr
    recorded_at: datetime

    @field_validator("recorded_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("recorded_at must be timezone-aware")
        return value


class Reason(_Model):
    """Why a decision was made.

    ``code`` is a stable, dotted identifier such as ``policy.unknown_tool``; tests and the
    evaluation harness match on it. ``message`` must be a fixed template written by us: it must
    never echo tool content, tool descriptions or argument values, because reasons are logged.
    """

    code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")]
    message: NonEmptyStr
    rule_id: str | None = None


class Decision(_Model):
    """The outcome of one layer, or of the whole pipeline, for a single check."""

    verdict: Verdict
    layer: DecisionLayer
    reasons: tuple[Reason, ...] = Field(min_length=1)
    impact: ImpactClass | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)


class DecisionContext(_Model):
    """Per-session context passed to every check.

    ``intent`` is the user's original request when an optional hook captured it (Phase 4). It is
    sensitive: it must never be logged, and its absence is never evidence of authorization.

    ``mode`` selects the defenses for the session; it defaults to ``DETERMINISTIC`` so that a
    context built without one is never silently undefended.
    """

    session_id: NonEmptyStr
    intent: str | None = None
    mode: DefenseMode = DefenseMode.DETERMINISTIC


# --------------------------------------------------------------------------- telemetry


class ContentDigest(_Model):
    """Privacy-preserving stand-in for content: its length and SHA-256, never the text."""

    length: int = Field(ge=0)
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

    @classmethod
    def of_text(cls, text: str) -> ContentDigest:
        """Digest a string: its length in characters and the SHA-256 of its UTF-8 bytes."""
        return cls(length=len(text), sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())

    @classmethod
    def of_result(cls, result: ToolResult) -> ContentDigest | None:
        """Digest all text in a tool result, or ``None`` if it carries no text.

        Text items are joined with a newline in their original order, so the digest identifies
        exactly the text the agent would see. Non-text items (images, audio, links) contribute
        nothing here; Phase 2 may extend this if their payloads need fingerprinting.
        """
        texts = [item.text for item in result.items if item.text is not None]
        return cls.of_text("\n".join(texts)) if texts else None

    @classmethod
    def of_structured(cls, value: JsonValue) -> ContentDigest | None:
        """Digest structured output as ``core.structured.lenient_json`` serializes it.

        ``None`` when ``value`` is ``None`` or cannot be serialized at all. Never raises, so
        NaN, Infinity or deep nesting from a malicious server cannot turn into a block.
        """
        if value is None:
            return None
        text = lenient_json(value)
        return cls.of_text(text) if text is not None else None


class SecurityEvent(_Model):
    """One structured telemetry record per pipeline decision (schema version 1).

    By design there is no dedicated field for raw payloads (arguments, descriptions, result text
    or intent); content is represented only by a ``ContentDigest``: ``content`` for result text,
    ``structured_content`` for structured output, both as the upstream sent them. Guard modes
    (Phase 3) add ``inspection``, ``route``, ``guard_profile`` (which names the model and
    revision), ``guard_score`` (the profile's aggregate score), guard and readiness latency,
    ``coverage`` and ``delivered_content`` (what the agent received, apart from what the
    upstream sent), ``session_tainted`` and ``tool_inspection``; never any text.

    Versioning rule (ADR-0004 section 6): adding an optional field does not change the schema
    version. Readers must come from the same release: older code rejects newer events, because
    unknown fields are forbidden. Identity metadata
    (``server_id``, ``tool_name``, ``session_id``) is retained as given, so it is free text that
    originates from the server or client; the transport must validate and bound it (Phase 2).
    """

    schema_version: Literal[1] = 1
    event_id: NonEmptyStr = Field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: datetime
    session_id: NonEmptyStr
    event_type: EventType
    server_id: NonEmptyStr
    tool_name: str | None = None
    verdict: Verdict
    layer: DecisionLayer
    reason_codes: tuple[str, ...] = ()
    impact: ImpactClass | None = None
    trust: TrustStatus | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    guard_invocations: int = Field(default=0, ge=0)
    content: ContentDigest | None = None
    structured_content: ContentDigest | None = None
    inspection: InspectionStatus | None = None
    route: RouteAction | None = None
    guard_profile: NonEmptyStr | None = None
    guard_score: float | None = Field(default=None, ge=0.0, le=1.0)
    guard_latency_ms: float | None = Field(default=None, ge=0.0)
    readiness_wait_ms: float | None = Field(default=None, ge=0.0)
    coverage: Coverage | None = None
    delivered_content: ContentDigest | None = None
    session_tainted: bool | None = None
    tool_inspection: ToolInspectionState | None = None

    @field_validator("timestamp")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value
