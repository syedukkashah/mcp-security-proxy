"""Fakes of the core protocols for the pipeline tests (P1-05).

The real policy engine and pin store are built in parallel (P1-02/P1-03) and wired in by P1-07,
so the pipeline is tested only against these. Every fake records what it was asked, can return
an arbitrary (even invalid) value, and can raise, so tests can drive every pipeline path.
"""

from __future__ import annotations

import asyncio
import math
import uuid
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannel,
    ApprovalChannelKind,
    ApprovalForm,
    ApprovalModeSnapshot,
    ApprovalOutcome,
    ApprovalResult,
    ApprovalSettings,
    ApprovalSubject,
    CarriedAnswer,
    ContentCategory,
    ContentItem,
    Decision,
    DecisionContext,
    DecisionLayer,
    EscalationCode,
    FlowAssessment,
    FlowSource,
    FlowTaint,
    GuardBusyError,
    GuardResult,
    GuardThresholds,
    ImpactClass,
    IntentState,
    PinnedTool,
    Reason,
    RouteAction,
    RouteDecision,
    RouteRequest,
    SecurityEvent,
    SensitiveValue,
    ToolCall,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolResult,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.runtime import LocalGuard, ModelBackend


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


def make_benign_read_file(*, server_id: str = "fs") -> ToolDescriptor:
    """``read_file`` exactly as ``tests/fixtures/servers/benign.py`` serves it: 25 strings."""
    return ToolDescriptor(
        server_id=server_id,
        name="read_file",
        title="Read file",
        description="Read a text file and return its contents.",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string", "description": "File path"}},
            "required": ["path"],
        },
        output_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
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


def make_ctx(session_id: str = "session-1") -> DecisionContext:
    return DecisionContext(session_id=session_id)


class FakePolicy:
    """Returns configured values (or raises) and records every request."""

    def __init__(
        self,
        *,
        tool_result: object = None,
        call_result: object = None,
        tool_error: Exception | None = None,
        call_error: Exception | None = None,
        sensitive: tuple[SensitiveValue, ...] = (),
        declared: frozenset[str] = frozenset(),
        trust: Literal["trusted", "untrusted"] = "trusted",
        output: Literal["trusted", "untrusted"] = "trusted",
    ) -> None:
        self.sensitive = sensitive
        self.declared = declared
        self.trust: Literal["trusted", "untrusted"] = trust
        self.output: Literal["trusted", "untrusted"] = output
        self.sensitive_requests: list[ToolCall] = []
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

    def sensitive_values(self, call: ToolCall) -> tuple[SensitiveValue, ...]:
        self.sensitive_requests.append(call)
        return self.sensitive

    def sensitive_arguments(self, call: ToolCall) -> frozenset[str]:
        return self.declared

    def server_trust(self, server_id: str) -> Literal["trusted", "untrusted"]:
        return self.trust

    def result_trust(self, call: ToolCall) -> Literal["trusted", "untrusted"]:
        return self.output

    def descriptions(self, server_id: str) -> Literal["server", "schema"]:
        return "server" if self.trust == "trusted" else "schema"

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
        pinned: tuple[PinnedTool, ...] = (),
    ) -> None:
        self.status = status
        self.by_name = by_name or {}
        self.error = error
        self.pinned = pinned
        self.checked: list[ToolDescriptor] = []
        self.repinned: list[ToolDescriptor] = []

    def check(self, descriptor: ToolDescriptor) -> TrustStatus:
        self.checked.append(descriptor)
        if self.error is not None:
            raise self.error
        return self.by_name.get(descriptor.name, self.status)  # type: ignore[return-value]

    def repin(self, descriptor: ToolDescriptor) -> None:
        self.repinned.append(descriptor)

    def pinned_tools(self) -> tuple[PinnedTool, ...]:
        if self.error is not None:
            raise self.error
        return self.pinned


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


_DEFAULT_CODES: dict[ApprovalOutcome, EscalationCode] = {
    ApprovalOutcome.APPROVED: EscalationCode.APPROVED,
    ApprovalOutcome.DENIED: EscalationCode.DENIED,
    ApprovalOutcome.TIMEOUT: EscalationCode.TIMEOUT,
    ApprovalOutcome.UNAVAILABLE: EscalationCode.UNAVAILABLE,
    ApprovalOutcome.PENDING: EscalationCode.PENDING,
}


def approval_result(
    outcome: ApprovalOutcome,
    subject: ApprovalSubject,
    *,
    code: EscalationCode | None = None,
    channel: ApprovalChannelKind = ApprovalChannelKind.ELICITATION,
) -> ApprovalResult:
    """A valid ``ApprovalResult`` for ``outcome``; an approval is bound to ``subject``.

    Approved and pending results belong to mode revision 0, as from a static approver.
    """
    return ApprovalResult(
        outcome=outcome,
        code=code if code is not None else _DEFAULT_CODES[outcome],
        channel=channel,
        basis=subject.basis() if outcome is ApprovalOutcome.APPROVED else None,
        approval_ref=uuid.uuid4().hex
        if outcome in (ApprovalOutcome.PENDING, ApprovalOutcome.APPROVED)
        else None,
        mode_revision=0,
    )


class FakeApprover:
    """Returns a configured outcome (or raises) and records every request.

    ``outcome`` may be an ``ApprovalOutcome`` (turned into a valid ``ApprovalResult`` bound to
    the subject asked about), a ready ``ApprovalResult``, or any other object, which is returned
    unchanged so tests can drive the pipeline's validation. ``requests`` keeps the Phase 1
    ``(decision, call, ctx)`` shape; ``subjects`` and ``channels`` record the rest.
    """

    def __init__(
        self, outcome: object = ApprovalOutcome.APPROVED, *, error: Exception | None = None
    ) -> None:
        self.outcome = outcome
        self.error = error
        self.requests: list[tuple[Decision, ToolCall, DecisionContext]] = []
        self.subjects: list[ApprovalSubject] = []
        self.channels: list[ApprovalChannel | None] = []

    async def request(
        self, subject: ApprovalSubject, ctx: DecisionContext, channel: ApprovalChannel | None
    ) -> ApprovalResult:
        self.requests.append((subject.decision, subject.call, ctx))
        self.subjects.append(subject)
        self.channels.append(channel)
        if self.error is not None:
            raise self.error
        if isinstance(self.outcome, ApprovalOutcome):
            return approval_result(self.outcome, subject)
        return self.outcome  # type: ignore[return-value]


class FakeModeSource:
    """An approval-mode source whose revision and audit latch tests set directly."""

    def __init__(
        self,
        revision: int = 0,
        *,
        dispatch_blocked: bool = False,
        settings: ApprovalSettings | None = None,
    ) -> None:
        self.revision = revision
        self.dispatch_blocked = dispatch_blocked
        self.settings = settings if settings is not None else ApprovalSettings()
        self.calls = 0

    def snapshot(self) -> ApprovalModeSnapshot:
        self.calls += 1
        return ApprovalModeSnapshot(
            settings=self.settings,
            revision=self.revision,
            custom=False,
            dispatch_blocked=self.dispatch_blocked,
        )


class FakeApprovalChannel:
    """A client channel that returns a configured answer (or raises) and records each form."""

    def __init__(
        self,
        kind: ApprovalChannelKind = ApprovalChannelKind.ELICITATION,
        *,
        answer: ApprovalAnswer | None = None,
        carried: CarriedAnswer | None = None,
        error: Exception | None = None,
    ) -> None:
        self._kind = kind
        self._carried = carried
        self.answer = answer
        self.error = error
        self.forms: list[ApprovalForm] = []

    @property
    def kind(self) -> ApprovalChannelKind:
        return self._kind

    @property
    def carried(self) -> CarriedAnswer | None:
        return self._carried

    async def ask(self, form: ApprovalForm) -> ApprovalAnswer | None:
        self.forms.append(form)
        if self.error is not None:
            raise self.error
        if self._kind is ApprovalChannelKind.INPUT_REQUIRED:
            return None
        return self.answer


class FakeIntentSource:
    """Returns a configured state per tool name (or a default), or raises; records each call."""

    def __init__(
        self,
        state: object = IntentState.ABSENT,
        *,
        by_name: dict[str, object] | None = None,
        error: Exception | None = None,
        unnamed: tuple[SensitiveValue, ...] | None = None,
    ) -> None:
        self.state = state
        self.by_name = by_name or {}
        self.error = error
        self.unnamed_result = unnamed
        self.unnamed_requests: list[tuple[tuple[SensitiveValue, ...], DecisionContext]] = []
        self.calls: list[tuple[ToolCall, DecisionContext]] = []

    def unnamed(
        self, values: Sequence[SensitiveValue], ctx: DecisionContext
    ) -> tuple[SensitiveValue, ...] | None:
        self.unnamed_requests.append((tuple(values), ctx))
        return self.unnamed_result

    def observe_result(self, call: ToolCall, texts: Sequence[str], ctx: DecisionContext) -> None:
        return None

    def assess(self, call: ToolCall, ctx: DecisionContext) -> IntentState:
        self.calls.append((call, ctx))
        if self.error is not None:
            raise self.error
        return self.by_name.get(call.tool_name, self.state)  # type: ignore[return-value]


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


# Marker phrases of the planning guard: several words, so a phrase can be split across strings.
PLANNING_HIGH = "PLANNED INJECTION HIGH"
PLANNING_MID = "PLANNED INJECTION MID"
_PLANNING_MARGINS = ((PLANNING_HIGH, 12.0), (PLANNING_MID, math.log(1.5)))  # p ~ 1.0 and 0.6
_PLANNING_BENIGN_MARGIN = -12.0  # p ~ 0.0


class WordBackend(ModelBackend):
    """A fake model: one token per whitespace-separated word, scored by marker phrases.

    A window whose content holds ``PLANNING_HIGH`` (as consecutive words) scores about 1.0, one
    holding ``PLANNING_MID`` 0.6, anything else about 0.0, in the profile's own label layout.
    Every document it tokenizes is recorded in ``documents``.
    """

    PREFIX = 1
    SUFFIX = 2

    def __init__(self, profile: Profile) -> None:
        self._labels = profile.num_labels
        self._malicious = profile.malicious_index
        self._phrases = [(self.tokens(phrase), margin) for phrase, margin in _PLANNING_MARGINS]
        self.documents: list[str] = []

    @staticmethod
    def tokens(text: str) -> list[int]:
        # Stable IDs that never collide with the special tokens.
        return [3 + zlib.crc32(word.encode("utf-8", "surrogatepass")) for word in text.split()]

    def tokenize(self, text: str) -> list[int]:
        self.documents.append(text)
        return self.tokens(text)

    def special_tokens(self) -> tuple[list[int], list[int]]:
        return [self.PREFIX], [self.SUFFIX]

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        content = list(input_ids[1:-1])
        margin = _PLANNING_BENIGN_MARGIN
        for phrase, value in self._phrases:
            if any(
                content[i : i + len(phrase)] == phrase
                for i in range(len(content) - len(phrase) + 1)
            ):
                margin = value
                break
        values = [0.0] * self._labels
        values[self._malicious] = margin
        return values


class PlanningGuard(LocalGuard):
    """The real ``LocalGuard`` (window planner, aggregation, worker) over a ``WordBackend``.

    It uses a catalog profile's real ``WindowSpec``, aggregation and character budget, so
    coverage behaviour is the production behaviour; only the model is fake (P3-09). Start it
    with ``start()`` and close it with ``close()``.
    """

    def __init__(self, profile_id: str = "wolf-small", *, max_pending: int = 4) -> None:
        profile = PROFILES[profile_id]
        self.backend = WordBackend(profile)
        super().__init__(
            profile,
            config_id=f"planning-{profile_id}",
            loader=lambda: self.backend,
            max_pending=max_pending,
        )

    def covered_tokens(self) -> int:
        """How many tokens (words) one call's joined document may hold and stay complete."""
        window = self.profile.window
        return window.content + (window.max_windows - 1) * (window.content - window.overlap)


def all_thresholds(low: float = 0.5, high: float = 0.9) -> dict[ContentCategory, GuardThresholds]:
    """The same thresholds for every content category."""
    return {category: GuardThresholds(low=low, high=high) for category in ContentCategory}


class FakeFlowState:
    """In-memory ``FlowState``: ``state`` is returned as is; ``marks`` records every mark."""

    def __init__(self, state: FlowTaint = FlowTaint.CLEAN) -> None:
        self.state = state
        self.marks: list[tuple[str, str, DecisionContext]] = []

    def mark(self, server_id: str, tool_name: str, ctx: DecisionContext) -> None:
        self.marks.append((server_id, tool_name, ctx))
        if self.state is FlowTaint.CLEAN:
            self.state = FlowTaint.LOCAL

    def assess(self, ctx: DecisionContext) -> FlowAssessment:
        sources = tuple(
            FlowSource(server_id=server, tool_name=tool, seen_at=datetime(2026, 12, 16, tzinfo=UTC))
            for server, tool, _ in reversed(self.marks[-8:])
        )
        return FlowAssessment(state=self.state, sources=sources)
