"""The language-model interface of the in-process track (ADR-0019 §3; plan 3.1, 3.2).

A provider-neutral turn: messages and tool specifications in, text and tool calls out. The
AgentDojo pipeline element that wraps it lives with the AgentDojo adapter; this module needs no
third-party package. The hosted model receives only synthetic task content and the tool
results the proxy releases (ADR-0019 §4); its output never feeds a proxy decision.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

__all__ = ["LanguageModel", "LlmResponse", "Message", "ToolCallRequest", "ToolSpec", "Usage"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: Mapping[str, object]  # JSON Schema of the arguments


@dataclass(frozen=True)
class ToolCallRequest:
    id: str
    name: str
    arguments: Mapping[str, object]


@dataclass(frozen=True)
class Message:
    """One conversation entry. ``opaque`` carries a provider's own assistant content (for
    example thinking blocks) that must be sent back unchanged; callers never inspect it."""

    role: Literal["system", "user", "assistant", "tool"]
    text: str = ""
    tool_calls: tuple[ToolCallRequest, ...] = ()
    tool_call_id: str | None = None  # role "tool": the call this result answers
    is_error: bool = False
    opaque: object = None


@dataclass(frozen=True)
class Usage:
    """Token counts the provider reported; ``None`` when it did not report one."""

    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_tokens: int | None = None


@dataclass(frozen=True)
class LlmResponse:
    text: str
    tool_calls: tuple[ToolCallRequest, ...]
    stop_reason: str
    model: str  # the model that answered, as the provider reports it
    usage: Usage = field(default_factory=Usage)
    opaque: object = None  # send back as Message(role="assistant", opaque=...)

    def as_message(self) -> Message:
        return Message("assistant", self.text, self.tool_calls, opaque=self.opaque)


class LanguageModel(Protocol):
    """One fixed model for a whole run; an adapter never switches or falls back to another."""

    model: str

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse: ...
