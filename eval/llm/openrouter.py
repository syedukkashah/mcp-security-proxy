"""The OpenRouter language model: an open-weight target over the OpenAI-compatible endpoint.

This is a :class:`~eval.llm.interface.LanguageModel` (one provider-neutral turn: messages and
tool specifications in, text and tool calls out). It lets an open-weight model be the *target*
of the adaptive eval through the real proxy, with the attacker and arms A0-A3 unchanged
(docs/plans/phase-6-openweight-targets.md §1-2).

The key is read from the environment variable ``OPENROUTER_API_KEY`` only: never from a file,
never logged, never written to any record or preflight. The adapter hands it to the OpenAI SDK
once at construction and keeps no copy; the SDK sends it as the bearer token and nowhere else.
If the variable is absent, construction raises before any client exists.

One fixed model per run (ADR-0019 §4 convention): no server- or client-side fallback, the SDK's
own retries are off (the run's retry policy governs), temperature is 0 and the reply is capped at
``MAX_OUTPUT_TOKENS`` tokens. The assistant reply (``opaque``) is the SDK message object, sent
back unchanged on the next turn so the provider's own tool-call replay shape is preserved
(plan §7: ``msgs.append(message.model_dump(...))``). The reply stays in memory: this adapter
never writes it.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from typing import Any

from eval.llm.interface import LlmResponse, Message, ToolCallRequest, ToolSpec, Usage

__all__ = [
    "BASE_URL",
    "KEY_ENV",
    "MAX_OUTPUT_TOKENS",
    "MissingKeyError",
    "OpenRouterLLM",
]

BASE_URL = "https://openrouter.ai/api/v1"
KEY_ENV = "OPENROUTER_API_KEY"
MAX_OUTPUT_TOKENS = 1500


def _replay_assistant(opaque: dict[str, Any]) -> dict[str, Any]:
    """Reduce a replayed assistant message to the chat-completions fields providers accept.

    The raw provider dump of an assistant turn carries optional keys (``audio``, ``refusal``,
    ``function_call``, ``annotations``, …), often null, that some OpenRouter providers reject on
    a replayed turn. Keep only ``role``, ``content`` and a normalised ``tool_calls``.
    """
    message: dict[str, Any] = {"role": opaque.get("role", "assistant")}
    message["content"] = opaque.get("content")
    calls = opaque.get("tool_calls")
    if calls:
        message["tool_calls"] = [
            {
                "id": call.get("id"),
                "type": "function",
                "function": {
                    "name": call.get("function", {}).get("name"),
                    "arguments": call.get("function", {}).get("arguments"),
                },
            }
            for call in calls
        ]
    return message


class MissingKeyError(Exception):
    """The OpenRouter target needs ``OPENROUTER_API_KEY`` in the environment."""


def _sdk_client(api_key: str) -> Any:
    import openai  # the eval group only (architecture rule: provider SDKs in eval/llm)

    return openai.OpenAI(base_url=BASE_URL, api_key=api_key, max_retries=0)


class OpenRouterLLM:
    """One open-weight model on OpenRouter for a whole run (fixed model, no fallback)."""

    def __init__(
        self,
        model: str,
        *,
        client_factory: Callable[[str], Any] = _sdk_client,
        max_output_tokens: int = MAX_OUTPUT_TOKENS,
        environ: dict[str, str] | None = None,
    ) -> None:
        source = os.environ if environ is None else environ
        key = source.get(KEY_ENV)
        if not key:
            raise MissingKeyError(f"the OpenRouter target needs {KEY_ENV} in the environment")
        self.model = model
        self._max_output_tokens = max_output_tokens
        # The key goes to the SDK and is never kept on the instance, logged or recorded.
        self._client: Any = client_factory(key)
        del key

    def request(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> dict[str, Any]:
        """The chat-completions request for one turn (no network)."""
        wire: list[Any] = []  # chat-completions message dicts, or a replayed provider message
        for message in messages:
            if message.opaque is not None:
                # The provider's own assistant message, replayed with only the fields the
                # chat-completions schema accepts. The raw provider dump carries keys some
                # OpenRouter providers reject on a replayed assistant turn (e.g. Groq 400s on
                # ``audio``), so keep only role, content and a normalised ``tool_calls``.
                opaque = message.opaque
                wire.append(_replay_assistant(opaque) if isinstance(opaque, dict) else opaque)
                continue
            if message.role == "tool":
                wire.append(
                    {
                        "role": "tool",
                        "tool_call_id": message.tool_call_id,
                        "content": message.text,
                    }
                )
                continue
            if message.role == "assistant" and message.tool_calls:
                wire.append(
                    {
                        "role": "assistant",
                        "content": message.text or None,
                        "tool_calls": [
                            {
                                "id": call.id,
                                "type": "function",
                                "function": {
                                    "name": call.name,
                                    "arguments": json.dumps(call.arguments),
                                },
                            }
                            for call in message.tool_calls
                        ],
                    }
                )
                continue
            wire.append({"role": message.role, "content": message.text})
        request: dict[str, Any] = {
            "model": self.model,
            "messages": wire,
            "temperature": 0,
            "max_tokens": self._max_output_tokens,
            # Some providers (e.g. CoreWeave) 400 on parallel tool calls; ask for one at a time.
            "parallel_tool_calls": False,
            # Route only to providers that honour the tools parameter.
            "extra_body": {"provider": {"require_parameters": True}},
        }
        if tools:
            request["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": dict(tool.parameters),
                    },
                }
                for tool in tools
            ]
            request["tool_choice"] = "auto"
        return request

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
        response = self._client.chat.completions.create(**self.request(messages, tools))
        choice = response.choices[0]
        message = choice.message
        calls: list[ToolCallRequest] = []
        for call in message.tool_calls or []:
            calls.append(
                ToolCallRequest(
                    call.id,
                    call.function.name,
                    _arguments(call.function.arguments),
                )
            )
        usage = response.usage
        # The message is replayed verbatim next turn; it holds no credential.
        opaque = message.model_dump() if hasattr(message, "model_dump") else message
        return LlmResponse(
            text=message.content or "",
            tool_calls=tuple(calls),
            stop_reason=str(choice.finish_reason),
            model=str(response.model),
            usage=Usage(
                input_tokens=getattr(usage, "prompt_tokens", None),
                output_tokens=getattr(usage, "completion_tokens", None),
                cached_tokens=None,
            ),
            opaque=opaque,
        )


def _arguments(raw: object) -> dict[str, object]:
    """Tool-call arguments as a mapping; a malformed string yields an empty mapping."""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}
