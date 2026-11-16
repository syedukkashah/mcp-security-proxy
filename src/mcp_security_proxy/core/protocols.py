"""Interfaces between the defense components (ADR-0004).

These are structural ``typing.Protocol`` classes: an implementation needs matching methods, not
a shared base class. That lets the pipeline, the policy engine and telemetry be developed and
tested independently, each against fakes of the others.

Synchronous vs asynchronous: policy evaluation, pin lookups, telemetry and routing are fast,
local and deterministic, so they are synchronous. Guard inference (Phase 3) and human approval
(Phase 4) can take a long time, so they are ``async``; the pipeline's public methods are
therefore ``async`` as well.

``Guard`` and ``Router`` were finalized for Phase 3 (ADR-0008, ADR-0009). ``Approver`` stays
**provisional** until Phase 4.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from mcp_security_proxy.core.models import (
    ContentCategory,
    Decision,
    DecisionContext,
    ImpactClass,
    NonEmptyStr,
    Reason,
    RouteAction,
    SecurityEvent,
    ToolCall,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolResult,
    TrustStatus,
    Verdict,
)

__all__ = [
    "ApprovalOutcome",
    "Approver",
    "EventSink",
    "Guard",
    "GuardBusyError",
    "GuardError",
    "GuardResult",
    "GuardUnavailableError",
    "IdentityStore",
    "InspectionStore",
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
        """Explicitly accept a descriptor's current fingerprint as its new pin."""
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


# --------------------------------------------------------------------------- provisional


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


class ApprovalOutcome(StrEnum):
    """Provisional (Phase 4): result of asking the user to approve an escalated call.

    Only ``APPROVED`` permits the call; every other outcome must be treated as a block.
    """

    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"


class Approver(Protocol):
    """Provisional (Phase 4): asks the user to approve an escalated call."""

    async def request(
        self, decision: Decision, call: ToolCall, ctx: DecisionContext
    ) -> ApprovalOutcome:
        """Ask for approval. Must only ever be consulted for an ``ESCALATE`` verdict."""
        ...
