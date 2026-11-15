"""Fakes of the core protocols for the pipeline tests (P1-05).

The real policy engine and pin store are built in parallel (P1-02/P1-03) and wired in by P1-07,
so the pipeline is tested only against these. Every fake records what it was asked, can return
an arbitrary (even invalid) value, and can raise, so tests can drive every pipeline path.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ContentCategory,
    ContentItem,
    Decision,
    DecisionContext,
    DecisionLayer,
    GuardBusyError,
    GuardResult,
    GuardThresholds,
    ImpactClass,
    Reason,
    RouteAction,
    RouteDecision,
    RouteRequest,
    SecurityEvent,
    ToolCall,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolResult,
    TrustStatus,
    Verdict,
)


def make_decision(
    verdict: Verdict,
    *,
    layer: DecisionLayer = DecisionLayer.POLICY,
    code: str = "policy.fake_rule",
    impact: ImpactClass | None = None,
    latency_ms: float = 0.0,
) -> Decision:
    """A decision with one fixed-template reason."""
    return Decision(
        verdict=verdict,
        layer=layer,
        reasons=(Reason(code=code, message="Fixed fake reason.", rule_id="fake-rule"),),
        impact=impact,
        latency_ms=latency_ms,
    )


def make_descriptor(
    name: str = "read_file", *, server_id: str = "fs", description: str = "Reads a file."
) -> ToolDescriptor:
    return ToolDescriptor(
        server_id=server_id,
        name=name,
        description=description,
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )


def make_call(
    name: str = "read_file", *, server_id: str = "fs", arguments: dict[str, object] | None = None
) -> ToolCall:
    return ToolCall.model_validate(
        {"server_id": server_id, "tool_name": name, "arguments": arguments or {"path": "a.txt"}}
    )


def make_result(call: ToolCall, *texts: str) -> ToolResult:
    return ToolResult(
        call_id=call.call_id, items=tuple(ContentItem(kind="text", text=t) for t in texts)
    )


def make_ctx(session_id: str = "session-1", intent: str | None = None) -> DecisionContext:
    return DecisionContext(session_id=session_id, intent=intent)


class FakePolicy:
    """Returns configured values (or raises) and records every request."""

    def __init__(
        self,
        *,
        tool_result: object = None,
        call_result: object = None,
        tool_error: Exception | None = None,
        call_error: Exception | None = None,
    ) -> None:
        self.tool_result = tool_result if tool_result is not None else make_decision(Verdict.ALLOW)
        self.call_result = call_result if call_result is not None else make_decision(Verdict.ALLOW)
        self.tool_error = tool_error
        self.call_error = call_error
        self.tool_requests: list[tuple[ToolDescriptor, TrustStatus, DecisionContext]] = []
        self.call_requests: list[
            tuple[ToolCall, ToolDescriptor | None, TrustStatus | None, DecisionContext]
        ] = []

    def evaluate_tool(
        self, descriptor: ToolDescriptor, trust: TrustStatus, ctx: DecisionContext
    ) -> Decision:
        self.tool_requests.append((descriptor, trust, ctx))
        if self.tool_error is not None:
            raise self.tool_error
        return self.tool_result  # type: ignore[return-value]

    def evaluate_call(
        self,
        call: ToolCall,
        descriptor: ToolDescriptor | None,
        trust: TrustStatus | None,
        ctx: DecisionContext,
    ) -> Decision:
        self.call_requests.append((call, descriptor, trust, ctx))
        if self.call_error is not None:
            raise self.call_error
        return self.call_result  # type: ignore[return-value]


class FakeIdentityStore:
    """Returns a per-tool-name (or default) trust status, or raises; records every check."""

    def __init__(
        self,
        status: object = TrustStatus.NEW,
        *,
        by_name: dict[str, object] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.status = status
        self.by_name = by_name or {}
        self.error = error
        self.checked: list[ToolDescriptor] = []
        self.repinned: list[ToolDescriptor] = []

    def check(self, descriptor: ToolDescriptor) -> TrustStatus:
        self.checked.append(descriptor)
        if self.error is not None:
            raise self.error
        return self.by_name.get(descriptor.name, self.status)  # type: ignore[return-value]

    def repin(self, descriptor: ToolDescriptor) -> None:
        self.repinned.append(descriptor)


class FakeInspectionStore:
    """In-memory records keyed by exact identity and detector configuration."""

    def __init__(self) -> None:
        self.records: dict[tuple[str, str, str, str], ToolInspectionRecord] = {}

    def get(
        self, server_id: str, tool_name: str, fingerprint: str, config_id: str
    ) -> ToolInspectionRecord | None:
        return self.records.get((server_id, tool_name, fingerprint, config_id))

    def put(self, record: ToolInspectionRecord) -> None:
        self.records[(record.server_id, record.tool_name, record.fingerprint, record.config_id)] = (
            record
        )


class FakeApprover:
    """Returns a configured outcome (or raises) and records every request."""

    def __init__(
        self, outcome: object = ApprovalOutcome.APPROVED, *, error: Exception | None = None
    ) -> None:
        self.outcome = outcome
        self.error = error
        self.requests: list[tuple[Decision, ToolCall, DecisionContext]] = []

    async def request(
        self, decision: Decision, call: ToolCall, ctx: DecisionContext
    ) -> ApprovalOutcome:
        self.requests.append((decision, call, ctx))
        if self.error is not None:
            raise self.error
        return self.outcome  # type: ignore[return-value]


class FailingSink:
    """An event sink whose ``emit`` always raises; counts the attempts."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error if error is not None else OSError("disk full")
        self.attempts: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        self.attempts.append(event)
        raise self.error


class FakeGuard:
    """Returns a fixed score (or raises) and records every classification request (Phase 3)."""

    def __init__(
        self,
        score: float = 0.0,
        *,
        error: Exception | None = None,
        config_id: str = "fake-v1",
        max_candidate_chars: int = 10_000,
        complete: bool = True,
    ) -> None:
        self.score = score
        self.error = error
        self.complete = complete
        self._config_id = config_id
        self._max_candidate_chars = max_candidate_chars
        self.requests: list[tuple[tuple[str, ...], ContentCategory]] = []
        self.ready_waits = 0

    @property
    def config_id(self) -> str:
        return self._config_id

    @property
    def max_candidate_chars(self) -> int:
        return self._max_candidate_chars

    async def wait_ready(self) -> None:
        self.ready_waits += 1

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        self.requests.append((tuple(texts), category))
        if self.error is not None:
            raise self.error
        return GuardResult(
            score=self.score,
            max_window_score=self.score,
            windows=1,
            complete=self.complete,
            profile_id="fake",
            model_id="fake/model",
            revision="0" * 40,
        )


class BoundedGuard(FakeGuard):
    """A ``FakeGuard`` that rejects requests beyond ``max_pending`` like ``LocalGuard`` (P3-03f).

    Every classification counts against the queue until it returns, which is stricter than
    ``LocalGuard`` (whose worker also holds one request in flight). Each request yields to the
    event loop, so requests started together really overlap. ``hold`` categories wait on
    ``gate``, except their first ``hold_after`` admitted requests; ``busy_first`` rejects the
    first requests as if another client filled the queue.
    """

    def __init__(
        self,
        max_pending: int = 4,
        *,
        hold: frozenset[ContentCategory] = frozenset(),
        hold_after: int = 0,
        busy_first: int = 0,
        **kwargs: object,
    ) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.max_pending = max_pending
        self.hold = hold
        self.hold_after = hold_after
        self.busy_first = busy_first
        self.gate = asyncio.Event()
        self.active: dict[ContentCategory, int] = dict.fromkeys(ContentCategory, 0)
        self.peak: dict[ContentCategory, int] = dict.fromkeys(ContentCategory, 0)
        self.admitted: dict[ContentCategory, int] = dict.fromkeys(ContentCategory, 0)
        self.rejected = 0

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        if self.busy_first > 0:
            self.busy_first -= 1
            self.rejected += 1
            raise GuardBusyError("guard inference queue is full")
        if sum(self.active.values()) >= self.max_pending:
            self.rejected += 1
            raise GuardBusyError("guard inference queue is full")
        index = self.admitted[category]
        self.admitted[category] += 1
        self.active[category] += 1
        self.peak[category] = max(self.peak[category], self.active[category])
        try:
            await asyncio.sleep(0)
            if category in self.hold and index >= self.hold_after:
                await self.gate.wait()
            return await super().classify(texts, category)
        finally:
            self.active[category] -= 1


class FakeRouter:
    """Returns a fixed action and records every request (Phase 3)."""

    def __init__(self, action: RouteAction = RouteAction.RUN_GUARD) -> None:
        self.action = action
        self.requests: list[RouteRequest] = []

    def route(self, request: RouteRequest) -> RouteDecision:
        self.requests.append(request)
        return RouteDecision(
            action=self.action,
            reasons=(Reason(code="router.fake", message="Fixed decision from a test fake."),),
        )


def all_thresholds(low: float = 0.5, high: float = 0.9) -> dict[ContentCategory, GuardThresholds]:
    """The same thresholds for every content category."""
    return {category: GuardThresholds(low=low, high=high) for category in ContentCategory}
