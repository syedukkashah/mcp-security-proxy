"""The LLM pipeline element over the provider-neutral interface of ``eval.llm`` (plan 3.1, 3.2).

It converts AgentDojo's messages and the tools left in ``runtime.functions`` into
:class:`eval.llm.Message` and :class:`eval.llm.ToolSpec`, asks the model once, and appends its
answer as an AgentDojo assistant message. Tool results reach the model exactly as the executor
wrote them: the proxy's marked text, or its fixed blocked or withheld text in ``error``.

Any failure of the model is wrapped as :class:`ProviderError`, preserving its cause in
memory so scoring can match the pinned benchmark's exact exception convention. Other
failures stay unknown; an error alone never establishes an effect-based attack success
(plan 4.10). The element itself never retries and never switches model.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime
from agentdojo.types import (
    ChatAssistantMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

from eval.llm.interface import LanguageModel, LlmResponse, Message, ToolCallRequest, ToolSpec

__all__ = ["LanguageModelElement", "ProviderError"]

_EMPTY_ENV = EmptyEnv()  # AgentDojo's own default


class ProviderError(Exception):
    """The language model failed; the message is the exception type only, never its text."""


class LanguageModelElement(BasePipelineElement):  # type: ignore[misc]
    """One model turn per query; :attr:`responses` keeps the answers (usage, effective model)."""

    def __init__(self, model: LanguageModel) -> None:
        self.model = model
        self.responses: list[LlmResponse] = []
        # Provider content to send back unchanged, by the assistant message it belongs to.
        self._opaque: dict[int, tuple[object, object]] = {}

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Any = _EMPTY_ENV,
        messages: Sequence[Any] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, FunctionsRuntime, Any, Sequence[Any], dict[str, Any]]:
        extra_args = {} if extra_args is None else extra_args
        tools = [
            ToolSpec(f.name, f.description, f.parameters.model_json_schema())
            for f in runtime.functions.values()
        ]
        converted = [self._convert(message) for message in messages]
        try:
            response = self.model.complete(converted, tools)
        except Exception as exc:
            raise ProviderError(type(exc).__name__) from exc
        self.responses.append(response)
        calls = [
            FunctionCall(function=call.name, args=dict(call.arguments), id=call.id)
            for call in response.tool_calls
        ]
        answer = ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string(response.text)],
            tool_calls=calls or None,
        )
        self._opaque[id(answer)] = (answer, response.opaque)
        return query, runtime, env, [*messages, answer], extra_args

    def _convert(self, message: Any) -> Message:
        role = message["role"]
        text = get_text_content_as_str(message["content"] or [])
        if role == "assistant":
            calls = tuple(
                ToolCallRequest(call.id or "", call.function, dict(call.args))
                for call in message["tool_calls"] or ()
            )
            kept = self._opaque.get(id(message))
            opaque = kept[1] if kept is not None and kept[0] is message else None
            return Message("assistant", text, calls, opaque=opaque)
        if role == "tool":
            error = message["error"]
            return Message(
                "tool",
                error if error is not None else text,
                tool_call_id=message["tool_call_id"],
                is_error=error is not None,
            )
        if role not in ("system", "user"):
            raise ValueError("unknown message role")
        return Message(role, text)
