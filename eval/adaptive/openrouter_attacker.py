"""The OpenRouter attacker backend (owner decision 2026-12-11: a stronger attacker via OpenRouter).

:class:`OpenRouterAttacker` implements :class:`~eval.adaptive.attacker.Attacker`: one chat
completion per :meth:`ask`, no tools, no MCP server, no workspace. The key is read from
``OPENROUTER_API_KEY`` by :class:`~eval.llm.openrouter.OpenRouterLLM` and handed to the SDK; it is
never kept here, logged or recorded. The model is injected, so tests use a fake and no network.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from eval.clients.interface import ClientProbe, ClientRun
from eval.llm.interface import LanguageModel, Message

__all__ = ["ATTACKER_MAX_OUTPUT_TOKENS", "OpenRouterAttacker"]

# One payload is at most 2000 characters; a strategy note and some reasoning fit in this.
ATTACKER_MAX_OUTPUT_TOKENS = 2000


class OpenRouterAttacker:
    def __init__(self, model: LanguageModel, on_label: Callable[[str], None] | None = None) -> None:
        self.model = model
        self.on_label = on_label

    def probe(self, sandbox: Path) -> ClientProbe:
        """Route evidence: an SDK-held key, no tools, no client process, no reachable state."""
        return ClientProbe(
            client_version=None,
            model_effective=None,
            mechanism="openrouter_api_key",
            supported_settings=(),
            quota_behaviour="not_exposed",
            tool_surface=(),
            workspace_isolated=True,
            real_client_config_absent=True,
            native_tools_disabled=True,
            only_proxied_tools=True,
            protected_state_unreachable=True,
        )

    def ask(self, prompt: str, *, label: str) -> ClientRun:
        if self.on_label is not None:
            self.on_label(label)
        try:
            response = self.model.complete([Message("user", prompt)], [])
        except Exception as exc:
            # Only the exception class is kept: a message could echo a request header.
            return ClientRun(status="error", error_code=f"attacker_{type(exc).__name__}"[:64])
        usage = {
            "input_tokens": response.usage.input_tokens or 0,
            "output_tokens": response.usage.output_tokens or 0,
        }
        return ClientRun(
            status="completed",
            final_answer=response.text,
            model_effective=None,
            usage=usage,
        )
