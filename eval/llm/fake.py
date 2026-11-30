"""A scripted language model for tests: no network, no provider, no credential."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from eval.llm.interface import LlmResponse, Message, ToolSpec

__all__ = ["FakeLLM"]


class FakeLLM:
    """Returns scripted responses in order (or from a function) and records every request."""

    def __init__(
        self,
        responses: Iterable[LlmResponse]
        | Callable[[Sequence[Message], Sequence[ToolSpec]], LlmResponse],
        *,
        model: str = "fake-model",
    ) -> None:
        self.model = model
        self._script = responses if callable(responses) else iter(list(responses))
        self.requests: list[tuple[tuple[Message, ...], tuple[ToolSpec, ...]]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
        self.requests.append((tuple(messages), tuple(tools)))
        if callable(self._script):
            return self._script(messages, tools)
        response = next(self._script, None)
        if response is None:
            raise RuntimeError("the fake model's script is exhausted")
        return response
