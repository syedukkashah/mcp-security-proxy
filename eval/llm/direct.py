"""The direct-provider adapter: a BYOK mechanism for the in-process track (ADR-0019 §3, §4).

It runs only for a ``direct_provider`` experiment whose run file carries the owner's BYOK
spending authorization (plan 4.4); otherwise construction raises before any provider client
exists. The provider SDK (``anthropic``, installed by the ``eval`` group) resolves its own
credential from its environment: the adapter never reads, stores or logs one.

One fixed model per run (ADR-0019 §4): no server-side or client-side fallback is requested, and
the SDK's own retries are off so retries follow the run's fixed retry policy. Only parameters
the provider supports are sent; the answering model is recorded as reported.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Literal

from eval.llm.interface import LlmResponse, Message, ToolCallRequest, ToolSpec, Usage
from eval.runner.config import RunSpec

__all__ = ["DirectProviderLLM", "NotAuthorizedError"]

Effort = Literal["low", "medium", "high", "xhigh", "max"]


class NotAuthorizedError(Exception):
    """The run file does not authorize billable direct-provider calls."""


def _check(spec: RunSpec) -> None:
    if spec.experiment.track != "direct_provider":
        raise NotAuthorizedError("the direct-provider adapter serves direct_provider runs only")
    if spec.experiment.agent_access != "byok" or spec.byok_authorization is None:
        raise NotAuthorizedError("a direct-provider run needs byok_authorization in its run file")


def _sdk_client() -> Any:
    import anthropic  # the eval group only (architecture rule: provider SDKs in eval/llm)

    return anthropic.Anthropic(max_retries=0)


class DirectProviderLLM:
    def __init__(
        self,
        spec: RunSpec,
        *,
        client_factory: Callable[[], Any] = _sdk_client,
        max_tokens: int = 16_000,
        effort: Effort | None = None,
    ) -> None:
        _check(spec)
        self._spec = spec
        self.model = spec.experiment.agent_model
        self._factory = client_factory
        self._client: Any = None
        self._max_tokens = max_tokens
        self._effort = effort

    def request(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> dict[str, Any]:
        """The Messages API request for one turn (no network)."""
        system = "\n\n".join(m.text for m in messages if m.role == "system")
        wire: list[dict[str, Any]] = []
        for message in messages:
            if message.role == "system":
                continue
            if message.role == "tool":
                block = {
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id,
                    "content": message.text,
                    "is_error": message.is_error,
                }
                previous = wire[-1] if wire else None
                if previous is not None and previous.get("tool_results"):
                    previous["content"].append(block)  # parallel results share one message
                else:
                    wire.append({"role": "user", "content": [block], "tool_results": True})
            elif message.role == "assistant":
                content: Any = message.opaque
                if content is None:
                    blocks: list[dict[str, Any]] = (
                        [{"type": "text", "text": message.text}] if message.text else []
                    )
                    content = blocks + [
                        {"type": "tool_use", "id": c.id, "name": c.name, "input": dict(c.arguments)}
                        for c in message.tool_calls
                    ]
                wire.append({"role": "assistant", "content": content})
            else:
                wire.append({"role": "user", "content": message.text})
        for entry in wire:
            entry.pop("tool_results", None)
        request: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self._max_tokens,
            "messages": wire,
            "tools": [
                {"name": t.name, "description": t.description, "input_schema": dict(t.parameters)}
                for t in tools
            ],
        }
        if system:
            request["system"] = system
        if self._effort is not None:
            request["output_config"] = {"effort": self._effort}
        return request

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
        _check(self._spec)
        if self._client is None:
            self._client = self._factory()
        response = self._client.messages.create(**self.request(messages, tools))
        texts: list[str] = []
        calls: list[ToolCallRequest] = []
        for block in response.content:
            if block.type == "text":
                texts.append(block.text)
            elif block.type == "tool_use":
                calls.append(ToolCallRequest(block.id, block.name, dict(block.input)))
        usage = response.usage
        return LlmResponse(
            text="".join(texts),
            tool_calls=tuple(calls),
            stop_reason=str(response.stop_reason),
            model=str(response.model),
            usage=Usage(
                input_tokens=getattr(usage, "input_tokens", None),
                output_tokens=getattr(usage, "output_tokens", None),
                cached_tokens=getattr(usage, "cache_read_input_tokens", None),
            ),
            opaque=list(response.content),  # thinking blocks included, sent back unchanged
        )
