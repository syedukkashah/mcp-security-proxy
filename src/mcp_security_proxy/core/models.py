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

from mcp_security_proxy.core.scope import SensitiveKind
from mcp_security_proxy.core.structured import lenient_json

__all__ = [
    "ALLOWED_CODES",
    "DEFAULT_MAX_RESULT_BYTES",
    "MAX_RESULT_BYTES_LIMIT",
    "ApprovalChannelKind",
    "ApprovalMode",
    "ApprovalModeCode",
    "ApprovalModePolicy",
    "ApprovalModeSnapshot",
    "ApprovalModeTelemetry",
    "ApprovalOutcome",
    "ApprovalOverrideField",
    "ApprovalSettings",
    "ContentCategory",
    "ContentDigest",
    "ContentItem",
    "Coverage",
    "Decision",
    "DecisionContext",
    "DecisionLayer",
    "DefenseMode",
    "EscalationCode",
    "EventType",
    "FlowAssessment",
    "FlowEvidence",
    "FlowSettings",
    "FlowSource",
    "FlowTaint",
    "GuardSettings",
    "GuardThresholds",
    "ImpactClass",
    "InspectionStatus",
    "IntentSettings",
    "IntentState",
    "MetadataFindings",
    "PinnedTool",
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
    "resolve_approval_mode",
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
    INTENT = "intent"  # ADR-0013: may only raise a verdict
    PROVENANCE = "provenance"
    SCOPE = "scope"  # ADR-0023: may only raise a verdict
    FLOW = "flow"  # ADR-0024: may only raise a verdict


class ApprovalOutcome(StrEnum):
    """Result of asking for approval of an escalated call (ADR-0011).

    Only ``APPROVED`` permits the call. ``PENDING`` means a question is open and the call is
    blocked for now: the client will retry with the answer (modern-era form) or the user will
    answer with the ``approve`` command and the agent repeats the call (terminal channel).
    Every outcome other than ``APPROVED`` is a block for the request being decided.
    """

    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    PENDING = "pending"


class ApprovalChannelKind(StrEnum):
    """How an approval question reaches the user (ADR-0011, ADR-0012)."""

    ELICITATION = "elicitation"  # handshake era: the form is sent and awaited in one request
    INPUT_REQUIRED = "input_required"  # 2026-07-28 era: the answer arrives on the client's retry
    TERMINAL = "terminal"  # the second-terminal ``approve`` command; never a client channel


class EscalationCode(StrEnum):
    """The closed set of reason codes an approver may report (ADR-0011).

    The approver returns a code, never text; the pipeline owns the fixed message for each.
    ``ALLOWED_CODES`` says which codes each outcome may carry.
    """

    APPROVED = "escalation.approved"
    DENIED = "escalation.denied"
    TIMEOUT = "escalation.timeout"
    UNAVAILABLE = "escalation.unavailable"
    PENDING = "escalation.pending"
    STALE = "escalation.stale"  # what was shown changed before the answer was used
    PROMPT_LIMIT = "escalation.prompt_limit"  # the session's question budget is spent
    OVERSIZE = "escalation.oversize"  # the call cannot be shown in full on any allowed channel


ALLOWED_CODES: dict[ApprovalOutcome, frozenset[EscalationCode]] = {
    ApprovalOutcome.APPROVED: frozenset({EscalationCode.APPROVED}),
    ApprovalOutcome.PENDING: frozenset({EscalationCode.PENDING}),
    ApprovalOutcome.TIMEOUT: frozenset({EscalationCode.TIMEOUT}),
    ApprovalOutcome.DENIED: frozenset(
        {EscalationCode.DENIED, EscalationCode.STALE, EscalationCode.PROMPT_LIMIT}
    ),
    ApprovalOutcome.UNAVAILABLE: frozenset({EscalationCode.UNAVAILABLE, EscalationCode.OVERSIZE}),
}


class ApprovalMode(StrEnum):
    """A named approval preset (ADR-0011 section 1a): it selects approval channels only.

    A mode never approves a call and never changes policy, defense mode, guard, intent or any
    approval invariant. Names are not a security ordering: explicit overrides can make two
    modes equivalent, so whether a change weakens approval is decided on the effective
    settings (ADR-0011 section 1b).
    """

    SECURE = "secure"
    TERMINAL_ONLY = "terminal-only"
    IN_CHAT = "in-chat"


class ApprovalModeCode(StrEnum):
    """The fixed reason codes of an ``APPROVAL_MODE_CONTROL`` event (ADR-0011 section 1d).

    A closed set, so no operator input reaches telemetry; unknown target text is rejected,
    never echoed or logged.
    """

    STARTED = "approval.mode_started"
    CHANGED = "approval.mode_changed"
    EXPIRED = "approval.mode_expired"
    DENIED = "approval.mode_denied"
    STALE = "approval.mode_stale"
    UNCHANGED = "approval.mode_unchanged"


class IntentState(StrEnum):
    """What the optional intent record said about one call (ADR-0013). Never carries text.

    ``ABSENT`` covers every case without a usable record: no hook, no session link, an expired,
    unreadable or foreign record. It behaves exactly like a proxy without intent.
    """

    ABSENT = "absent"
    PRESENT = "present"  # a record applied and every destination in the call was named
    UNMENTIONED = "unmentioned"  # the call names a destination the user's prompts did not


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
    """Kind of pipeline check that produced a telemetry event.

    ``APPROVAL_MODE_CONTROL`` (ADR-0011 section 1d) records a startup mode, a runtime mode
    request or a lease expiry; its verdict says whether the control request was accepted, never
    that a tool call was permitted, so evaluation must filter by event type.
    """

    TOOLS_CHECKED = "tools_checked"
    CALL_CHECKED = "call_checked"
    RESULT_CHECKED = "result_checked"
    APPROVAL_MODE_CONTROL = "approval_mode_control"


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


class MetadataFindings(_Model):
    """Which tool-metadata detectors fired for one descriptor (ADR-0021). Flags only, no text."""

    indicator: bool = False  # a row-2 or row-3 indicator of ADR-0008
    steering: bool = False  # tool-choice steering
    cross_server: bool = False  # instructs the agent about another server's tool

    @property
    def strong(self) -> bool:
        """Any finding withholds a new or changed descriptor."""
        return self.indicator or self.steering or self.cross_server


class PinnedTool(_Model):
    """One recorded pin, as listed by ``IdentityStore.pinned_tools`` (ADR-0021).

    ``first_seen`` is the first sighting of this server/tool name; re-pinning keeps it.
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    first_seen: datetime


class ToolExemption(_Model):
    """Operator approval of one exact tool descriptor despite a guard finding (ADR-0009).

    It covers one server/tool identity and its complete descriptor fingerprint: any change to
    the descriptor invalidates it, re-pinning cannot create it, and it never bypasses policy.
    The guard finding stays recorded next to it.
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


# E2-F3: the largest tool result the proxy accepts from an upstream, in bytes (policy
# ``defaults.max_result_bytes``); a bigger one is replaced by the fixed upstream-failure error.
DEFAULT_MAX_RESULT_BYTES = 4 * 1024 * 1024
MAX_RESULT_BYTES_LIMIT = 64 * 1024 * 1024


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


class ApprovalSettings(_Model):
    """Operator settings for approval: the policy file's ``[approval]`` section (ADR-0011).

    Without the section no approver is built and every ``ESCALATE`` blocks
    (``escalation.unavailable``), as in Phases 2 and 3. The numbers are provisional.
    """

    in_chat: bool = True  # a form with a typed code, where the request declares elicitation
    terminal: bool = True  # the second-terminal ``approve`` command (ADR-0012)
    # Impacts a form may not approve; an unknown impact is always terminal-only (ADR-0011 §1).
    terminal_only: frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
    oversize: Literal["terminal", "deny"] = "terminal"  # never a partial display
    timeout_s: float = Field(default=120.0, gt=0.0, le=3600.0)
    max_prompts: int = Field(default=20, ge=1, le=1000)
    # ADR-0011 section 1a: the active mode, and two startup-only runtime controls that no mode
    # change can edit: whether a weaker mode may be selected at runtime, and for how long.
    mode: ApprovalMode = ApprovalMode.SECURE
    runtime_downgrade: Literal["deny", "confirm"] = "deny"
    mode_lease_s: int = Field(default=300, ge=30, le=900)

    @field_validator("oversize", mode="before")
    @classmethod
    def _no_truncate(cls, value: object) -> object:
        if value == "truncate":
            raise ValueError(
                'oversize = "truncate" was removed: a call must be shown in full to be '
                'approved; use "terminal" or "deny"'
            )
        return value

    @model_validator(mode="after")
    def _some_channel(self) -> ApprovalSettings:
        if not (self.in_chat or self.terminal):
            raise ValueError("[approval] needs in_chat or terminal; remove the section to deny")
        return self


# The approval fields an operator may set explicitly; each mode presets all of them.
ApprovalOverrideField = Literal[
    "in_chat", "terminal", "terminal_only", "oversize", "timeout_s", "max_prompts"
]


def _preset(*, in_chat: bool, terminal_only: frozenset[ImpactClass]) -> dict[str, object]:
    # Every preset keeps the terminal, terminal fallback for oversize, and the default numbers.
    return {
        "in_chat": in_chat,
        "terminal": True,
        "terminal_only": terminal_only,
        "oversize": "terminal",
        "timeout_s": 120.0,
        "max_prompts": 20,
    }


_EGRESS = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})

# ADR-0011 section 1a. Unknown impact stays terminal-only in every mode (section 1).
_MODE_PRESETS: dict[ApprovalMode, dict[str, object]] = {
    ApprovalMode.SECURE: _preset(in_chat=True, terminal_only=_EGRESS),
    ApprovalMode.TERMINAL_ONLY: _preset(in_chat=False, terminal_only=_EGRESS),
    ApprovalMode.IN_CHAT: _preset(in_chat=True, terminal_only=frozenset()),
}


class ApprovalModePolicy(_Model):
    """The startup approval policy every runtime mode is resolved from (ADR-0011 section 1a).

    ``startup`` holds the settings resolved once at startup: the selected mode's preset, then
    the fields the operator wrote. ``explicit_fields`` names exactly those written fields; a
    default filled in by validation is not one. Both are fixed for the process lifetime: the
    explicit values are reapplied to every runtime target and nothing at runtime edits them.
    """

    startup: ApprovalSettings
    explicit_fields: frozenset[ApprovalOverrideField] = frozenset()

    @model_validator(mode="after")
    def _startup_is_resolved(self) -> ApprovalModePolicy:
        # Selecting the startup mode again must be a no-op, so every field the operator did
        # not write holds the startup preset's value.
        preset = _MODE_PRESETS[self.startup.mode]
        for field, value in preset.items():
            if field not in self.explicit_fields and getattr(self.startup, field) != value:
                raise ValueError(
                    f"{field} differs from the {self.startup.mode.value} preset "
                    "but is not an explicit field"
                )
        return self


def resolve_approval_mode(policy: ApprovalModePolicy, target: ApprovalMode) -> ApprovalSettings:
    """The effective approval settings of ``target`` (ADR-0011 section 1a). Pure, no I/O.

    The target's preset, then the original explicit fields of the startup policy, keeping the
    startup-only ``runtime_downgrade`` and ``mode_lease_s``. Resolving the startup mode returns
    the startup settings. Raises ``ValueError`` (a pydantic ``ValidationError``) for an unknown
    target or an invalid combination, such as terminal-only with an explicit
    ``terminal = false``: that target is unavailable, never a reason for a startup failure.
    """
    mode = ApprovalMode(target)
    values = dict(_MODE_PRESETS[mode])
    for field in policy.explicit_fields:
        values[field] = getattr(policy.startup, field)
    values["mode"] = mode
    values["runtime_downgrade"] = policy.startup.runtime_downgrade
    values["mode_lease_s"] = policy.startup.mode_lease_s
    return ApprovalSettings.model_validate(values)


class ApprovalModeSnapshot(_Model):
    """The approval mode in force at one instant (ADR-0011 sections 1b and 1c).

    ``settings`` are the effective settings. ``revision`` is the process-local mode revision:
    zero at startup, incremented by every applied change or expiry, never by a no-op; consent
    from another revision is stale. ``custom`` is true when explicit fields changed the
    preset, so the mode name alone must not be shown as its restrictions. During a lease after
    a weaker change, ``fallback`` is the stronger configuration it returns to and
    ``lease_remaining_s`` the remaining seconds, for display only (the controller's monotonic
    deadline is authoritative). ``dispatch_blocked`` means a control-audit failure has latched
    defended tool dispatch closed until restart.
    """

    settings: ApprovalSettings
    revision: int = Field(ge=0)
    custom: bool
    fallback: ApprovalSettings | None = None
    lease_remaining_s: int | None = Field(default=None, ge=0, le=900)
    dispatch_blocked: bool = False

    @model_validator(mode="after")
    def _lease_is_whole(self) -> ApprovalModeSnapshot:
        if (self.fallback is None) != (self.lease_remaining_s is None):
            raise ValueError("a lease has both a fallback and a remaining time")
        return self


class ApprovalModeTelemetry(_Model):
    """The approval mode as recorded in an event (ADR-0011 section 1d).

    Only enum settings, booleans and bounded numbers: the full effective settings, so explicit
    overrides cannot hide behind a preset name. ``fallback_mode`` and ``lease_remaining_s``
    describe an active lease and are set together.
    """

    settings: ApprovalSettings
    revision: int = Field(ge=0)
    custom: bool
    fallback_mode: ApprovalMode | None = None
    lease_remaining_s: int | None = Field(default=None, ge=0, le=900)

    @model_validator(mode="after")
    def _lease_is_whole(self) -> ApprovalModeTelemetry:
        if (self.fallback_mode is None) != (self.lease_remaining_s is None):
            raise ValueError("a lease has both a fallback mode and a remaining time")
        return self


_ApprovalModeAction = Literal["startup", "tighten", "relax", "expire", "request"]
_ApprovalModeResult = Literal["applied", "denied", "noop"]


class IntentSettings(_Model):
    """Operator settings for intent capture: the policy file's ``[intent]`` section (ADR-0013).

    Without the section no intent record is read. Every switch may only widen what is
    checked or what counts as mentioned within the user's own prompts; none lowers a verdict.
    """

    ttl_s: float = Field(default=43200.0, gt=0.0, le=604800.0)
    scope: Literal["latest_prompt", "session"] = "latest_prompt"
    host_match: Literal["exact", "subdomains"] = "exact"
    raise_on: frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})

    @field_validator("raise_on")
    @classmethod
    def _covers_egress(cls, value: frozenset[ImpactClass]) -> frozenset[ImpactClass]:
        # Operators may add read or write, never drop send or high_impact (ADR-0013 §5).
        if not {ImpactClass.SEND, ImpactClass.HIGH_IMPACT} <= value:
            raise ValueError("raise_on must include send and high_impact")
        return value


class ProvenanceState(StrEnum):
    CLEAR = "clear"
    OBSERVED = "observed"
    INCOMPLETE = "incomplete"


class ProvenanceExemption(_Model):
    server_id: str
    tool_name: str
    kind: Literal["host", "email"]
    value: Annotated[str, Field(min_length=1, max_length=320)]


class ProvenanceSettings(_Model):
    capacity: Annotated[int, Field(strict=True, ge=1, le=16384)] = 4096
    raise_on: frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
    exemptions: tuple[ProvenanceExemption, ...] = Field(default=(), max_length=256)

    @field_validator("raise_on")
    @classmethod
    def _covers_egress(cls, value: frozenset[ImpactClass]) -> frozenset[ImpactClass]:
        if not {ImpactClass.SEND, ImpactClass.HIGH_IMPACT} <= value:
            raise ValueError("raise_on must include send and high_impact")
        return value


class ProvenanceEvidence(_Model):
    server_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    tool_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")]
    surface: Literal["metadata", "result"]
    event_ref: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]


class ProvenanceAssessment(_Model):
    state: ProvenanceState
    evidence: tuple[ProvenanceEvidence, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> ProvenanceAssessment:
        if (self.state is ProvenanceState.OBSERVED) != bool(self.evidence):
            raise ValueError("inconsistent provenance evidence")
        return self


class SecretEcho(_Model):
    """An outgoing secret-shaped value that repeats one from a tool result (ADR-0022).

    ``kind`` names the detector. It carries no value, digest or argument text. ``ledger_full``
    marks a match made only because the ledger overflowed.
    """

    kind: NonEmptyStr
    ledger_full: bool = False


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
    # ADR-0023: the policy argument a scope reason is about. An argument *name* written by the
    # operator in the policy, never a value from a call or a tool.
    argument: Annotated[str, Field(min_length=1, max_length=128)] | None = None


class FlowSettings(_Model):
    """The ``[defaults]`` flow settings the pipeline needs (ADR-0024 sections 2, 3 and 7).

    ``untrusted_flow`` is the verdict for a free-text sink call after an untrusted source
    (``off`` disables the layer). ``flow_sinks`` may be narrowed only to exactly
    ``send`` + ``high_impact``. ``flow_reads = "untrusted_servers"`` also makes a free-text
    ``read`` call to a server with ``trust = "untrusted"`` a sink.
    """

    untrusted_flow: Literal["escalate", "block", "off"] = "escalate"
    flow_sinks: frozenset[ImpactClass] = _DEFAULT_TAINT_IMPACTS
    flow_reads: Literal["untrusted_servers", "off"] = "untrusted_servers"

    @field_validator("flow_sinks")
    @classmethod
    def _sinks(cls, value: frozenset[ImpactClass]) -> frozenset[ImpactClass]:
        if value not in (_DEFAULT_TAINT_IMPACTS, _NARROWEST_TAINT_IMPACTS):
            raise ValueError("flow_sinks must be [write, send, high_impact] or [send, high_impact]")
        return value


class FlowTaint(StrEnum):
    """Whether a session has seen an untrusted source (ADR-0024 sections 1 and 5).

    Every value except ``CLEAN`` taints. ``LOCAL``: this proxy delivered an untrusted result.
    ``SESSION``: the shared marker says another proxy or a client hook did. ``UNKNOWN``: the
    state could not be read; it taints (fail closed).
    """

    CLEAN = "clean"
    LOCAL = "local"
    SESSION = "session"
    UNKNOWN = "unknown"


class FlowSource(_Model):
    """One untrusted source this proxy delivered, for the approval prompt. No content."""

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    seen_at: datetime


class FlowAssessment(_Model):
    """``state`` and, for ``LOCAL``, the most recent sources (newest first, at most 8)."""

    state: FlowTaint
    sources: tuple[FlowSource, ...] = Field(default=(), max_length=8)


class FlowEvidence(_Model):
    """What a ``flow.untrusted_to_sink`` approval prompt shows besides the call (ADR-0024 §4).

    ``free_text`` names the sink's top-level free-text arguments; they come from the agent's
    call, so they are untrusted and the prompt marks and bounds them. ``named`` names its
    ``[[rules.sensitive]]`` arguments (operator-written). Not part of the approval basis: the
    arguments and reason codes already are, and source ages change on a retry.
    """

    assessment: FlowAssessment
    free_text: tuple[Annotated[str, Field(max_length=4096)], ...] = Field(default=(), max_length=64)
    named: tuple[Annotated[str, Field(max_length=128)], ...] = Field(default=(), max_length=64)


class SensitiveValue(_Model):
    """One sensitive argument value of a call that the static policy does not pin (ADR-0023).

    ``forms`` are its normalised forms (:func:`mcp_security_proxy.core.scope.forms`), never
    empty. It is covered by a named or pinned value whose ``canonical`` form is in ``forms``. Held
    in memory for the scope check only: never logged, stored or put in a reason.
    """

    argument: Annotated[str, Field(min_length=1, max_length=128)]
    kind: SensitiveKind
    forms: tuple[NonEmptyStr, ...] = Field(min_length=1)


class Decision(_Model):
    """The outcome of one layer, or of the whole pipeline, for a single check.

    ``approval`` is set only by the pipeline's escalation step (ADR-0011): it tells the transport
    that an approval question was asked for this call and how it ended, so a ``PENDING`` block
    can be returned as a request for input. ``merge_decisions`` drops it, so any later layer that
    blocks turns the result back into an ordinary block.

    ``approval_mode_revision`` is the approval-mode revision of an ``APPROVED`` or ``PENDING``
    approval (ADR-0011 section 1c), set only alongside one and dropped with it by the merge.
    It never changes the verdict: an approval still allows and every other outcome blocks.
    """

    verdict: Verdict
    layer: DecisionLayer
    reasons: tuple[Reason, ...] = Field(min_length=1)
    impact: ImpactClass | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    approval: ApprovalOutcome | None = None
    approval_mode_revision: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _approval_matches_verdict(self) -> Decision:
        if self.approval_mode_revision is not None and self.approval not in (
            ApprovalOutcome.APPROVED,
            ApprovalOutcome.PENDING,
        ):
            raise ValueError("a mode revision belongs only to an approved or pending approval")
        if self.approval is None:
            return self
        expected = Verdict.ALLOW if self.approval is ApprovalOutcome.APPROVED else Verdict.BLOCK
        if self.verdict is not expected:
            raise ValueError("an approved escalation allows; every other outcome blocks")
        return self


class DecisionContext(_Model):
    """Per-session context passed to every check.

    Intent is assessed through ``IntentSource`` (ADR-0013); no prompt text is carried here.

    ``mode`` selects the defenses for the session; it defaults to ``DETERMINISTIC`` so that a
    context built without one is never silently undefended.
    """

    session_id: NonEmptyStr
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
    upstream sent), ``session_tainted`` and ``tool_inspection``; never any text. Approval and
    intent (Phase 4) add ``approval_outcome``, ``approval_channel``, ``approval_wait_ms`` (time
    spent waiting for a person), ``approval_ref`` (a random value shared by the two requests of
    one modern-era or terminal approval, never the approval ID itself) and ``intent_state``.
    Approval modes (ADR-0011 section 1d) add ``approval_mode`` (the mode a call's final check
    used, or a control event's mode afterwards), and for ``APPROVAL_MODE_CONTROL`` events only
    ``approval_mode_previous``, ``approval_mode_action`` and ``approval_mode_result``.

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
    # Phase 4 (ADR-0011, ADR-0013): never an argument, code, prompt text or destination.
    approval_outcome: ApprovalOutcome | None = None
    approval_channel: ApprovalChannelKind | None = None
    approval_wait_ms: float | None = Field(default=None, ge=0.0)
    approval_ref: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] | None = None
    intent_state: IntentState | None = None
    provenance_state: ProvenanceState | None = None
    approval_mode: ApprovalModeTelemetry | None = None
    approval_mode_previous: ApprovalModeTelemetry | None = None
    approval_mode_action: _ApprovalModeAction | None = None
    approval_mode_result: _ApprovalModeResult | None = None

    @field_validator("timestamp")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _approval_mode_fields(self) -> SecurityEvent:
        if self.event_type is not EventType.APPROVAL_MODE_CONTROL:
            if (
                self.approval_mode_previous is not None
                or self.approval_mode_action is not None
                or self.approval_mode_result is not None
            ):
                raise ValueError("only an approval_mode_control event records a mode change")
            if self.approval_mode is not None and self.event_type is not EventType.CALL_CHECKED:
                raise ValueError("only call and mode control events carry an approval mode")
            return self
        if (
            self.approval_mode is None
            or self.approval_mode_action is None
            or self.approval_mode_result is None
        ):
            raise ValueError("a mode control event records the mode, action and result")
        if self.tool_name is not None or self.layer is not DecisionLayer.ESCALATION:
            raise ValueError("a mode control event has layer escalation and no tool name")
        accepted = Verdict.BLOCK if self.approval_mode_result == "denied" else Verdict.ALLOW
        if self.verdict is not accepted:
            raise ValueError("a denied mode request blocks; an applied or unchanged one allows")
        if self.approval_mode_action == "startup":
            if self.approval_mode_result != "applied" or self.approval_mode_previous is not None:
                raise ValueError("a startup mode is applied and has no previous mode")
        elif self.approval_mode_result == "applied" and self.approval_mode_previous is None:
            raise ValueError("an applied mode change records the previous mode")
        return self
