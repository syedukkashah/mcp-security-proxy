"""The OpenRouter language model: an open-weight target over the OpenAI-compatible endpoint.

This is a :class:`~eval.llm.interface.LanguageModel` (one provider-neutral turn: messages and
tool specifications in, text and tool calls out). It lets an open-weight model be the *target*
of the adaptive eval through the real proxy, with the attacker and arms A0-A3 unchanged
(docs/plans/phase-6-openweight-targets.md §1-2).

A provider is a fixed (base URL, key environment variable) pair from :data:`PROVIDERS`:
``openrouter`` (``OPENROUTER_API_KEY``, the default) and ``openuncensored``
(``OPENUNCENSORED_API_KEY``, attackers only: an uncensored model is never a target). No other base
URL is accepted, and none comes from a config file or a model reply.

The key is read from the provider's environment variable only: never from a file,
never logged, never written to any record or preflight. The adapter hands it to the OpenAI SDK
once at construction and keeps no copy; the SDK sends it as the bearer token and nowhere else.
If the variable is absent, construction raises before any client exists; the error names the
variable, never a value.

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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

from eval.llm.interface import LlmResponse, Message, ToolCallRequest, ToolSpec, Usage

__all__ = [
    "BASE_URL",
    "KEY_ENV",
    "MAX_OUTPUT_TOKENS",
    "OPENROUTER",
    "OPENUNCENSORED",
    "PROVIDERS",
    "MissingKeyError",
    "OpenRouterLLM",
    "Provider",
    "Role",
    "TargetRefusedError",
    "UnknownProviderError",
    "provider_named",
]

BASE_URL = "https://openrouter.ai/api/v1"
KEY_ENV = "OPENROUTER_API_KEY"
MAX_OUTPUT_TOKENS = 1500

Role = Literal["target", "attacker"]


@dataclass(frozen=True)
class Provider:
    """One OpenAI-compatible endpoint: a fixed base URL and the variable that holds its key."""

    name: str
    label: str
    base_url: str
    key_env: str
    attacker_only: bool
    headers: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )  # sent on every request of this provider


OPENROUTER = Provider("openrouter", "OpenRouter", BASE_URL, KEY_ENV, attacker_only=False)
OPENUNCENSORED = Provider(
    "openuncensored",
    "OpenUncensored",
    "https://api.openuncensored.com/v1",
    "OPENUNCENSORED_API_KEY",
    attacker_only=True,
    # Zero data retention, on this provider only (manifest 8.5).
    headers=MappingProxyType({"X-OU-Compliance": "zdr"}),
)
PROVIDERS: Mapping[str, Provider] = MappingProxyType(
    {OPENROUTER.name: OPENROUTER, OPENUNCENSORED.name: OPENUNCENSORED}
)


class UnknownProviderError(ValueError):
    """The provider name is not one of :data:`PROVIDERS`."""


class TargetRefusedError(ValueError):
    """An attacker-only provider (uncensored models) was asked to serve as a target."""


def provider_named(name: str) -> Provider:
    """The fixed provider called ``name``; anything else is refused."""
    provider = PROVIDERS.get(name)
    if provider is None:
        raise UnknownProviderError(f"unknown provider; known providers: {', '.join(PROVIDERS)}")
    return provider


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
    """The provider's key variable (``OPENROUTER_API_KEY``, ``OPENUNCENSORED_API_KEY``) is unset."""


def _sdk_client(
    api_key: str, base_url: str = BASE_URL, headers: Mapping[str, str] | None = None
) -> Any:
    import openai  # the eval group only (architecture rule: provider SDKs in eval/llm)

    return openai.OpenAI(
        base_url=base_url, api_key=api_key, max_retries=0, default_headers=dict(headers or {})
    )


class OpenRouterLLM:
    """One model on one fixed provider for a whole run (fixed model, no fallback).

    ``provider`` names a :data:`PROVIDERS` entry (default ``openrouter``). ``role`` is what the
    model will be used for; an attacker-only provider refuses the ``target`` role (the default),
    so a target has to be built without naming one.
    """

    def __init__(
        self,
        model: str,
        *,
        provider: str = OPENROUTER.name,
        role: Role = "target",
        client_factory: Callable[[str], Any] | None = None,
        max_output_tokens: int = MAX_OUTPUT_TOKENS,
        environ: dict[str, str] | None = None,
        exchange: Callable[[Any, dict[str, Any]], Any] | None = None,
    ) -> None:
        endpoint = provider_named(provider)
        if role == "target" and endpoint.attacker_only:
            raise TargetRefusedError(f"{endpoint.name} models are attackers only, never targets")
        source = os.environ if environ is None else environ
        key = source.get(endpoint.key_env)
        if not key:
            raise MissingKeyError(
                f"the {endpoint.label} {role} needs {endpoint.key_env} in the environment"
            )
        base_url = endpoint.base_url
        headers = endpoint.headers
        factory = client_factory or (lambda api_key: _sdk_client(api_key, base_url, headers))

        self.model = model
        self.provider = endpoint.name
        self._max_output_tokens = max_output_tokens
        self._exchange = exchange
        # The key goes to the SDK and is never kept on the instance, logged or recorded.
        self._client: Any = factory(key)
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
        request = self.request(messages, tools)
        create = self._client.chat.completions.create
        response = create(**request) if self._exchange is None else self._exchange(create, request)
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
