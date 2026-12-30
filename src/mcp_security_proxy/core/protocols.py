"""Interfaces between the defense components (ADR-0004).

These are structural ``typing.Protocol`` classes: an implementation needs matching methods, not
a shared base class. That lets the pipeline, the policy engine and telemetry be developed and
tested independently, each against fakes of the others.

Synchronous vs asynchronous: policy evaluation, pin lookups, telemetry and routing are fast,
local and deterministic, so they are synchronous. Guard inference (Phase 3) and human approval
(Phase 4) can take a long time, so they are ``async``; the pipeline's public methods are
therefore ``async`` as well.

``Guard`` and ``Router`` were finalized for Phase 3 (ADR-0008, ADR-0009). ``Approver``,
``ApprovalChannel``, ``ApprovalModeSource`` and ``IntentSource`` were finalized for Phase 4
(ADR-0011, ADR-0013).
"""

from __future__ import annotations

import hashlib
from collections.abc import Collection, Sequence
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from mcp_security_proxy.core.models import (
    ALLOWED_CODES,
    ApprovalChannelKind,
    ApprovalModeSnapshot,
    ApprovalOutcome,
    ContentCategory,
    Decision,
    DecisionContext,
    EscalationCode,
    FlowAssessment,
    FlowEvidence,
    ImpactClass,
    IntentState,
    MetadataFindings,
    NonEmptyStr,
    PinnedTool,
    ProvenanceAssessment,
    ProvenanceEvidence,
    Reason,
    RouteAction,
    SecretEcho,
    SecurityEvent,
    SensitiveValue,
    ToolCall,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolResult,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.core.structured import canonical_json

__all__ = [
    "ApprovalAnswer",
    "ApprovalChannel",
    "ApprovalForm",
    "ApprovalModeSource",
    "ApprovalOutcome",
    "ApprovalResult",
    "ApprovalSubject",
    "Approver",
    "CarriedAnswer",
    "EventSink",
    "FlowState",
    "Guard",
    "GuardBusyError",
    "GuardError",
    "GuardResult",
    "GuardUnavailableError",
    "IdentityStore",
    "InspectionStore",
    "IntentSource",
    "MetadataScanner",
    "Policy",
    "ResultMarker",
    "RouteAction",
    "RouteDecision",
    "RouteRequest",
    "Router",
]


class Policy(Protocol):
    """Deterministic authorization. Authoritative: no other layer may relax its verdicts."""

    def evaluate_tool(
        self, descriptor: ToolDescriptor, trust: TrustStatus, ctx: DecisionContext
    ) -> Decision:
        """Decide whether an advertised tool may be exposed to the client."""
        ...

    def evaluate_call(
        self,
        call: ToolCall,
        descriptor: ToolDescriptor | None,
        trust: TrustStatus | None,
        ctx: DecisionContext,
    ) -> Decision:
        """Decide whether a tool call may be forwarded upstream.

        ``descriptor`` and ``trust`` are ``None`` when the tool was never listed in this
        session; implementations must treat that as an unknown tool, not as permission.
        """
        ...

    def sensitive_values(self, call: ToolCall) -> tuple[SensitiveValue, ...]:
        """Sensitive argument values of ``call`` that no matching rule pins (ADR-0023 §3).

        One entry per string value of a ``[[rules.sensitive]]`` argument of every rule that
        matches ``call``, unless the ``canonical`` form of one of that declaration's static
        ``values`` is among its forms. A missing, non-string or unjudgeable value is not returned:
        ``evaluate_call``
        blocks it (``policy.sensitive_unjudgeable``). Empty for a policy without declarations.
        """
        ...

    def sensitive_arguments(self, call: ToolCall) -> frozenset[str]:
        """Argument names declared in ``[[rules.sensitive]]`` of every rule matching ``call``.

        ADR-0024 section 2: these arguments are judged by the scope layer, so they are not free
        text for the flow layer. Empty for a policy without declarations.
        """
        ...

    def server_trust(self, server_id: str) -> Literal["trusted", "untrusted"]:
        """The server's ``trust`` (ADR-0005); ``untrusted`` for a server the policy omits."""
        ...

    def result_trust(self, call: ToolCall) -> Literal["trusted", "untrusted"]:
        """Whether ``call``'s result is an untrusted source (ADR-0024 section 1).

        ``untrusted`` when the server is untrusted, when any matching rule sets
        ``output = "untrusted"``, or when a matching rule leaves ``output`` unset (or none
        matches) and ``defaults.unmarked_output = "untrusted"``. ``trusted`` only when every
        matching rule sets ``output = "trusted"`` (or leaves it unset under
        ``unmarked_output = "trusted"``) and the server is trusted.
        """
        ...

    def descriptions(self, server_id: str) -> Literal["server", "schema"]:
        """How the server's tool descriptions reach the agent (ADR-0024 section 9).

        The server's ``descriptions`` setting, or by default ``schema`` for an untrusted server
        and ``server`` for a trusted one.
        """
        ...

    def unreviewed_description(self) -> Literal["neutral", "forward"]:
        """``defaults.unreviewed_description`` (ADR-0026): how unreviewed tools are listed."""
        ...


class ReviewStatus(Protocol):
    """Owner-reviewed tool descriptions (ADR-0026)."""

    def is_reviewed(self, descriptor: ToolDescriptor) -> bool:
        """True only if the owner released this exact fingerprint; raises if unreadable."""
        ...

    def note_pending(self, descriptor: ToolDescriptor) -> None:
        """Record an unreviewed descriptor so the owner can review it later."""
        ...


class IdentityStore(Protocol):
    """Tool-identity pinning (trust on first use)."""

    def check(self, descriptor: ToolDescriptor) -> TrustStatus:
        """Compare a descriptor with its pin.

        The first sighting records the pin and returns ``NEW``; a matching fingerprint returns
        ``PINNED``; a different one returns ``CHANGED`` and leaves the stored pin untouched.
        Implementations raise on an unreadable or corrupt store rather than guessing.
        """
        ...

    def repin(self, descriptor: ToolDescriptor) -> None:
        """Explicitly accept a descriptor's current fingerprint as its new pin.

        An existing pin keeps its ``first_seen`` time (ADR-0021).
        """
        ...

    def pinned_tools(self) -> tuple[PinnedTool, ...]:
        """Every recorded pin, for cross-server name checks (ADR-0021).

        Reads a fresh snapshot. Implementations raise on an unreadable or corrupt store.
        """
        ...


class EventSink(Protocol):
    """Destination for telemetry events."""

    def emit(self, event: SecurityEvent) -> None:
        """Record one event. May raise; callers must not let a failure relax a decision."""
        ...


class ResultMarker(Protocol):
    """Content marking (ADR-0007): wraps untrusted result text before it reaches the agent.

    In modes where ``marks_results`` is true, the transport calls ``would_withhold`` on the exact
    result it will send (after conversion), then the marker, then records the answer through
    ``check_result`` (ADR-0006 section 5: one event per result). Implementations are pure: no
    I/O, no logging of content.
    """

    def would_withhold(self, result: ToolResult) -> bool:
        """Whether marking ``result`` would withhold its text for a boundary collision.

        ``__call__`` must use this same check, so the event never disagrees with what happened.
        """
        ...

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        """Return the marked copy of ``result``; must not raise for any valid ``ToolResult``."""
        ...


# --------------------------------------------------------------------------- guard and router


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class GuardResult(_Model):
    """One classification by the local guard (Phase 3, ADR-0009). Never carries text.

    The input texts of one call are one document, joined in order with one newline (P3-09).
    ``score`` is the profile's aggregate over that document's windows, the value the thresholds
    apply to. ``max_window_score`` is kept separately for analysis; for a profile that
    aggregates by maximum the two are equal. ``windows`` counts the windows scored. ``complete``
    is false when the window cap stopped scoring before the end of the joined document; the
    pipeline treats that as a failure (a result is withheld, a descriptor is ``incomplete``),
    never as a score, so released content is always fully classified.
    """

    score: float = Field(ge=0.0, le=1.0)
    max_window_score: float = Field(ge=0.0, le=1.0)
    windows: int = Field(ge=0)
    complete: bool
    profile_id: NonEmptyStr
    model_id: NonEmptyStr
    revision: NonEmptyStr
    latency_ms: float = Field(default=0.0, ge=0.0)


class GuardError(Exception):
    """A guard could not classify. The message is fixed text and never contains input."""


class GuardUnavailableError(GuardError):
    """The model is missing, failed to load, or failed during inference."""


class GuardBusyError(GuardError):
    """The bounded inference queue is full; the request was refused without waiting."""


class Guard(Protocol):
    """A local prompt-injection classifier behind a validated detector profile (ADR-0009).

    It may only ever raise risk, never lower a policy verdict. Implementations load only a
    validated registry artifact, never download anything, and never log input text.
    """

    @property
    def config_id(self) -> str:
        """Stable identifier of the full detector configuration: profile, model ID, revision,
        artifact hashes and runtime. Part of every cache key, so a changed configuration never
        reuses an old score."""
        ...

    @property
    def max_candidate_chars(self) -> int:
        """Character budget for one result's candidate (oversize policy, ADR-0009 section 14).

        Chosen so a candidate of this size normally fits the profile's window cap; a denser
        candidate makes ``classify`` return ``complete=False`` and the result is withheld.
        """
        ...

    async def wait_ready(self) -> None:
        """Return once the model is loaded; raise ``GuardUnavailableError`` if loading failed.

        The caller bounds the wait with its own deadline.
        """
        ...

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        """Classify the agent-visible strings of one result category or descriptor.

        The strings are one document: joined in order with one newline and windowed as a whole,
        so the window cap limits the document's length, not the number of strings. A one-string
        call scores exactly that string.
        Raises ``GuardBusyError`` when the queue is full and ``GuardUnavailableError`` (or any
        other exception) on failure; the pipeline then fails closed. The caller bounds the call
        with its own deadline; a cancelled call's inference may finish later and is discarded.
        An empty ``texts`` is a caller error: such content is not inspected.
        """
        ...


class RouteRequest(_Model):
    """Everything the router may look at for one piece of content (ADR-0008).

    ``texts`` are the unmarked, agent-visible strings the guard would classify. ``intent`` is
    never passed, only whether it is present; its absence is never evidence of authorization.
    ``intent_unmentioned`` (ADR-0013) is true when the call that produced this result named a
    destination the user's prompts did not; it may only make inspection more likely.
    """

    server_id: NonEmptyStr
    tool_name: NonEmptyStr
    category: ContentCategory
    texts: tuple[str, ...]
    impact: ImpactClass | None
    policy_verdict: Verdict
    tool_trust: TrustStatus | None
    exempted: bool  # an operator-authorized source exemption covers this server or tool
    intent_present: bool
    intent_unmentioned: bool = False
    provenance_risk: bool = False


class RouteDecision(_Model):
    """The router's decision and its reasons."""

    action: RouteAction
    reasons: tuple[Reason, ...] = Field(min_length=1)


class Router(Protocol):
    """Decides, in ``adaptive`` mode, whether guard inference is needed (ADR-0008).

    Pure, deterministic and fast: no I/O, no model, no logging of text. The pipeline consults
    it only in ``adaptive`` mode, when no valid cached classification exists and the content has
    text to classify. There is no trusted-server skip: only an operator exemption skips.
    """

    def route(self, request: RouteRequest) -> RouteDecision:
        """Return the routing decision for one result's or descriptor's text."""
        ...


class InspectionStore(Protocol):
    """Completed tool-descriptor inspections, kept apart from identity pins (ADR-0009)."""

    def get(
        self, server_id: str, tool_name: str, fingerprint: str, config_id: str
    ) -> ToolInspectionRecord | None:
        """The record for this exact descriptor and detector configuration, if one exists.

        Raises on an unreadable or corrupt store rather than guessing.
        """
        ...

    def put(self, record: ToolInspectionRecord) -> None:
        """Store a completed inspection, replacing any record for the same key."""
        ...


# --------------------------------------------------------------------------- approval and intent

_SHA256_HEX = r"^[0-9a-f]{64}$"
_BASIS_VERSION = "approval-basis/1"


class ApprovalSubject(_Model):
    """What one approval is about (ADR-0011): the call, and why it needs approval.

    ``decision`` is the pipeline's merged ``ESCALATE`` decision, carrying every reason, so one
    question covers all of them. ``descriptor_fingerprint`` is the fingerprint of the listed
    descriptor the call was checked against, or ``None`` for a tool never listed.
    """

    call: ToolCall
    decision: Decision
    descriptor_fingerprint: Annotated[str, Field(pattern=_SHA256_HEX)] | None
    provenance_evidence: tuple[ProvenanceEvidence, ...] = ()
    # ADR-0024 section 4: set only for a flow escalation; excluded from ``basis``.
    flow: FlowEvidence | None = None

    @model_validator(mode="after")
    def _escalated(self) -> ApprovalSubject:
        if self.decision.verdict is not Verdict.ESCALATE:
            raise ValueError("only an ESCALATE decision can be the subject of an approval")
        return self

    def basis(self) -> str:
        """SHA-256 hex digest of everything an approval is bound to.

        Covers the server, tool, arguments, descriptor fingerprint, impact and the set of reason
        codes; not the ``call_id``, which differs on a retry. Two subjects with equal bases show
        the user the same thing, so an answer given for one may be used for the other, once.
        Raises ``ValueError`` for arguments that are not strict JSON (the pipeline then blocks).
        """
        codes: list[JsonValue] = [*sorted({reason.code for reason in self.decision.reasons})]
        payload: dict[str, JsonValue] = {
            "version": _BASIS_VERSION,
            "server_id": self.call.server_id,
            "tool_name": self.call.tool_name,
            "arguments": self.call.arguments,
            "fingerprint": self.descriptor_fingerprint,
            "impact": None if self.decision.impact is None else self.decision.impact.value,
            "reason_codes": codes,
            "provenance_evidence": [e.model_dump(mode="json") for e in self.provenance_evidence],
        }
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class DestinationProvenance(Protocol):
    def observe_tools(self, tools: Sequence[ToolDescriptor], ctx: DecisionContext) -> None: ...
    def observe_result(self, call: ToolCall, result: ToolResult, ctx: DecisionContext) -> None: ...
    def assess(self, call: ToolCall, ctx: DecisionContext) -> ProvenanceAssessment: ...
    def close(self) -> None: ...


class FlowState(Protocol):
    """Per-session untrusted-flow state (ADR-0024 sections 1, 3 and 5). Never raises.

    ``mark`` records that this proxy delivered an untrusted source: in memory, and in the shared
    session marker when the session is linked (ADR-0013 section 4). ``assess`` reports the
    state before a sink call. Only ``CLEAN`` means untainted; an unreadable shared marker is
    ``UNKNOWN`` unless this proxy is itself tainted. A missing marker is not an error. No
    content, argument or result text is held or written.
    """

    def mark(self, server_id: str, tool_name: str, ctx: DecisionContext) -> None: ...
    def assess(self, ctx: DecisionContext) -> FlowAssessment: ...


class SecretTaint(Protocol):
    """Per-session ledger of secret-shaped values seen in tool results (ADR-0022)."""

    def record(self, result: ToolResult) -> bool: ...
    def echo(self, arguments: object) -> SecretEcho | None: ...


class ApprovalForm(_Model):
    """A form the approver asks a client channel to show (ADR-0011).

    ``approval_id`` is opaque and random; the modern-era channel sends it as ``requestState``
    and it is the only thing read back from that state. ``message`` is the fixed template built
    by the approver; ``field`` is the one required string field, ``length`` its exact length.
    """

    approval_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{22,64}$")]
    message: Annotated[str, Field(min_length=1, max_length=16384)]
    field: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
    length: int = Field(ge=4, le=32)


class ApprovalAnswer(_Model):
    """A client's answer to a form, as received. Untrusted; never logged or recorded."""

    action: Literal["accept", "decline", "cancel"]
    content: dict[str, JsonValue] | None = None


class CarriedAnswer(_Model):
    """An answer that arrived with a modern-era retry, and the ``requestState`` it echoed.

    ``approval_id`` is whatever the client sent; it is only ever looked up, never trusted.
    """

    approval_id: Annotated[str, Field(min_length=1, max_length=256)]
    answer: ApprovalAnswer


class ApprovalResult(_Model):
    """What an approver reports (ADR-0011). A closed code, never text.

    ``basis`` is the subject basis that was approved; the pipeline re-checks the call and
    blocks as stale unless the re-checked basis is equal. ``approval_ref`` is a random value
    shared by the events of one approval's requests; it is never the approval ID.
    ``mode_revision`` is the approval-mode revision the question or grant belongs to (ADR-0011
    section 1c); required on ``APPROVED`` and ``PENDING``, including static approvers at
    revision 0. The pipeline re-checks it against the current mode.
    """

    outcome: ApprovalOutcome
    code: EscalationCode
    channel: ApprovalChannelKind | None = None
    basis: Annotated[str, Field(pattern=_SHA256_HEX)] | None = None
    approval_ref: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] | None = None
    wait_ms: float = Field(default=0.0, ge=0.0)
    mode_revision: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _consistent(self) -> ApprovalResult:
        if self.code not in ALLOWED_CODES[self.outcome]:
            raise ValueError("reason code does not match the approval outcome")
        if self.outcome is ApprovalOutcome.APPROVED and (
            self.basis is None or self.channel is None or self.approval_ref is None
        ):
            raise ValueError("an approval names its channel, reference and the basis it approved")
        if self.outcome is ApprovalOutcome.PENDING and (
            self.channel is None or self.approval_ref is None
        ):
            raise ValueError("a pending approval names its channel and reference")
        if (
            self.outcome in (ApprovalOutcome.APPROVED, ApprovalOutcome.PENDING)
            and self.mode_revision is None
        ):
            raise ValueError("an approved or pending result names its mode revision")
        return self


class ApprovalChannel(Protocol):
    """One request's way to put a form in front of the client (ADR-0011).

    Implemented by ``transport``, once per ``tools/call`` request, and only when that request
    declares form elicitation; otherwise the approver receives no channel. ``kind`` is
    ``ELICITATION`` or ``INPUT_REQUIRED``, never ``TERMINAL``.
    """

    @property
    def kind(self) -> ApprovalChannelKind:
        """Which protocol era's mechanism this request uses."""
        ...

    @property
    def carried(self) -> CarriedAnswer | None:
        """The answer this request carried (``INPUT_REQUIRED`` retries only), else ``None``."""
        ...

    async def ask(self, form: ApprovalForm) -> ApprovalAnswer | None:
        """Show ``form``; at most once per request.

        ``ELICITATION``: send it and return the client's answer. Raises on any transport
        failure; the caller bounds the wait, and cancelling the call withdraws the form.
        ``INPUT_REQUIRED``: record it for the transport to return as the request's result and
        return ``None`` at once; the answer arrives on the client's retry as ``carried``.
        """
        ...


class Approver(Protocol):
    """Asks for approval of an escalated call (ADR-0011, ADR-0012).

    Consulted only for an ``ESCALATE`` decision, at most once per ``tools/call`` request.
    Must not raise for a client's answer, however malformed; any exception is a block.
    """

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        """Decide, ask, or report a pending question for ``subject``."""
        ...


class ApprovalModeSource(Protocol):
    """Observes the running proxy's approval mode (ADR-0011 sections 1b and 1c).

    Read-only: changing the mode stays internal to ``escalation``; core exposes only this
    observation and the pure resolver.
    """

    def snapshot(self) -> ApprovalModeSnapshot:
        """The mode in force now. Synchronous and local; applies any due expiry first."""
        ...


class IntentSource(Protocol):
    """Reads the optional local intent record for this session (ADR-0013).

    Synchronous, local and bounded. Never raises for a missing, expired, unreadable or foreign
    record: that is ``ABSENT``. The result may only ever raise a verdict.
    """

    def assess(self, call: ToolCall, ctx: DecisionContext) -> IntentState:
        """Whether ``call`` names a destination the user's recorded prompts did not."""
        ...

    def unnamed(
        self, values: Sequence[SensitiveValue], ctx: DecisionContext
    ) -> tuple[SensitiveValue, ...] | None:
        """The ``values`` the user's recorded request did not name (ADR-0023 section 2).

        ``None`` when there is no usable record (the same cases as ``ABSENT``). A value is named
        when one of its forms equals the ``canonical`` form of a value recorded from the request
        (record only canonical forms, never suffixes). Never raises.
        """
        ...

    def observe_result(self, call: ToolCall, texts: Sequence[str], ctx: DecisionContext) -> None:
        """Add the values named in a settled non-read call's result to the session scope.

        ADR-0023 amendment 2026-12-16: the pipeline calls this only for a call whose impact is
        not ``read``, that was dispatched with its scope settled (named, pinned or approved),
        and whose result was not quarantined or withheld. A value that ``call``'s own arguments
        also name is not added: a result echoing its arguments (a posted comment body) would
        otherwise turn the agent's possibly injected free text into scope. If the arguments
        cannot be read whole, nothing is added. Kept in memory only, bounded, and consulted by
        :meth:`unnamed`. Never raises.
        """
        ...


class MetadataScanner(Protocol):
    """Deterministic scan of a tool descriptor's metadata strings (ADR-0021 section 1)."""

    def scan(self, texts: Sequence[str], other_server_tools: Collection[str]) -> MetadataFindings:
        """Report which detectors fired; ``other_server_tools`` are other servers' pinned names."""
        ...
