"""Interfaces between the defense components (ADR-0004).

These are structural ``typing.Protocol`` classes: an implementation needs matching methods, not
a shared base class. That lets the pipeline, the policy engine and telemetry be developed and
tested independently, each against fakes of the others.

Synchronous vs asynchronous: policy evaluation, pin lookups, telemetry and routing are fast,
local and deterministic, so they are synchronous. Guard inference (Phase 3) and human approval
(Phase 4) can take a long time, so they are ``async``; the pipeline's public methods are
therefore ``async`` as well.

``Guard``, ``Router`` and ``Approver`` (and their result types) are **provisional**: Phase 1
only exercises them through test fakes, and Phases 3 and 4 may refine them through an ADR.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from mcp_security_proxy.core.models import (
    Decision,
    DecisionContext,
    Reason,
    SecurityEvent,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    TrustStatus,
)

__all__ = [
    "ApprovalOutcome",
    "Approver",
    "EventSink",
    "Guard",
    "GuardResult",
    "IdentityStore",
    "Policy",
    "ResultMarker",
    "RouteAction",
    "RouteDecision",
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
    """Provisional (Phase 3): output of a prompt-injection classifier."""

    score: float = Field(ge=0.0, le=1.0)
    malicious: bool
    model_id: str
    latency_ms: float = Field(default=0.0, ge=0.0)


class Guard(Protocol):
    """Provisional (Phase 3): a local prompt-injection classifier."""

    async def classify(self, texts: Sequence[str]) -> GuardResult:
        """Classify untrusted text. May only ever raise risk, never lower a policy verdict."""
        ...


class RouteAction(StrEnum):
    """Provisional (Phase 3): what the adaptive router decided."""

    SKIP_GUARD = "skip_guard"
    RUN_GUARD = "run_guard"
    ESCALATE = "escalate"


class RouteDecision(_Model):
    """Provisional (Phase 3): the router's decision and its reasons."""

    action: RouteAction
    reasons: tuple[Reason, ...] = Field(min_length=1)


class Router(Protocol):
    """Provisional (Phase 3): decides whether guard inference is needed for a result."""

    def route(
        self,
        call: ToolCall,
        result: ToolResult,
        ctx: DecisionContext,
        policy_decision: Decision,
    ) -> RouteDecision:
        """Return the routing decision for a returned tool result."""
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
