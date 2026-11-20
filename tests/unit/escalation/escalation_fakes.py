"""Shared helpers for the escalation tests: subjects, answers, a clock, a client channel,
approval-mode policies and a control-event recorder."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from mcp_security_proxy.core import (
    ApprovalAnswer,
    ApprovalChannelKind,
    ApprovalForm,
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalSettings,
    ApprovalSubject,
    CarriedAnswer,
    Decision,
    DecisionContext,
    DecisionLayer,
    ImpactClass,
    Reason,
    SecurityEvent,
    ToolCall,
    Verdict,
    resolve_approval_mode,
)
from mcp_security_proxy.escalation.prompt import FIELD_NAME

FINGERPRINT = "a" * 64


class Clock:
    """A monotonic clock that moves only when told to."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_subject(
    arguments: dict[str, object] | None = None,
    *,
    impact: ImpactClass | None = ImpactClass.WRITE,
    codes: tuple[str, ...] = ("policy.rule_escalate",),
    tool: str = "send_mail",
    server: str = "mail",
    fingerprint: str | None = FINGERPRINT,
) -> ApprovalSubject:
    """An escalated subject; ``write`` impact by default, so the default settings allow a form."""
    reasons = tuple(Reason(code=code, message="Fixed reason text.") for code in codes)
    decision = Decision(
        verdict=Verdict.ESCALATE, layer=DecisionLayer.POLICY, reasons=reasons, impact=impact
    )
    call = ToolCall.model_validate(
        {
            "server_id": server,
            "tool_name": tool,
            "arguments": {"to": "a@example.org"} if arguments is None else arguments,
        }
    )
    return ApprovalSubject(call=call, decision=decision, descriptor_fingerprint=fingerprint)


def make_ctx(session_id: str = "session-1") -> DecisionContext:
    return DecisionContext(session_id=session_id)


def code_of(form: ApprovalForm) -> str:
    """The code a person would read on the form's first line."""
    first = form.message.split("\n", 1)[0]
    assert first.startswith("Approval code: ")
    return first.removeprefix("Approval code: ")


def accept(code: object, **extra: object) -> ApprovalAnswer:
    return ApprovalAnswer.model_validate(
        {"action": "accept", "content": {FIELD_NAME: code, **extra}}
    )


def carried(approval_id: str, answer: ApprovalAnswer) -> CarriedAnswer:
    return CarriedAnswer(approval_id=approval_id, answer=answer)


Answerer = Callable[[ApprovalForm], object]


class Channel:
    """A client channel. ``answer`` is a value, or a function of the form shown.

    ``gate`` holds ``ask`` open until set; ``hang`` never returns; ``error`` is raised.
    """

    def __init__(
        self,
        kind: ApprovalChannelKind = ApprovalChannelKind.ELICITATION,
        *,
        answer: object = None,
        carried: CarriedAnswer | None = None,
        error: Exception | None = None,
        gate: asyncio.Event | None = None,
        hang: bool = False,
    ) -> None:
        self._kind = kind
        self._carried = carried
        self.answer = answer
        self.error = error
        self.gate = gate
        self.hang = hang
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
        if self.hang:
            await asyncio.Event().wait()
        if self.gate is not None:
            await self.gate.wait()
        if self._kind is ApprovalChannelKind.INPUT_REQUIRED:
            return None
        value = self.answer(form) if callable(self.answer) else self.answer
        return value  # type: ignore[return-value]


def right_answer(form: ApprovalForm) -> ApprovalAnswer:
    return accept(code_of(form))


def make_policy(
    mode: ApprovalMode = ApprovalMode.SECURE,
    *,
    downgrade: str = "deny",
    lease_s: int = 300,
    **explicit: object,
) -> ApprovalModePolicy:
    """A startup policy: ``mode``'s preset, then ``explicit`` fields written by the operator."""
    preset = resolve_approval_mode(ApprovalModePolicy(startup=ApprovalSettings()), mode)
    startup = ApprovalSettings.model_validate(
        {
            **preset.model_dump(),
            **explicit,
            "runtime_downgrade": downgrade,
            "mode_lease_s": lease_s,
        }
    )
    return ApprovalModePolicy(
        startup=startup,
        explicit_fields=frozenset(explicit),  # type: ignore[arg-type]
    )


class Recorder:
    """Records control events; raises while ``fail`` is set."""

    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []
        self.fail = False

    def __call__(self, event: SecurityEvent) -> None:
        if self.fail:
            raise OSError("audit sink unavailable")
        self.events.append(event)

    def last(self) -> SecurityEvent:
        return self.events[-1]
