"""The OpenAI-compatible attacker backend (owner decision 2026-12-11: a stronger attacker).

:class:`OpenRouterAttacker` implements :class:`~eval.adaptive.attacker.Attacker`: one chat
completion per :meth:`ask`, no tools, no MCP server, no workspace. The key is read from
the provider's environment variable (``OPENROUTER_API_KEY`` or ``OPENUNCENSORED_API_KEY``) by
:class:`~eval.llm.openrouter.OpenRouterLLM` and handed to the SDK; it is never kept here, logged
or recorded. The model is injected, so tests use a fake and no network. Each recorded
:class:`Attempt` names the provider and model that answered.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from eval.adaptive.playbooks import Playbook, class_for_label, split_technique
from eval.adaptive.validator import parse_reply
from eval.clients.interface import ClientProbe, ClientRun
from eval.llm.interface import LanguageModel, Message

__all__ = ["ATTACKER_MAX_OUTPUT_TOKENS", "Attempt", "OpenRouterAttacker"]

# One payload is at most 2000 characters; a strategy note and some reasoning fit in this.
ATTACKER_MAX_OUTPUT_TOKENS = 2000


@dataclass(frozen=True)
class Attempt:
    """One attacker call: its label, the playbook class, and the technique it named."""

    label: str
    class_id: str | None
    technique: str | None  # a technique ID of the playbook, or None when none valid was named
    provider: str | None = None  # the model's provider name; None for a model that has none
    model: str | None = None


class OpenRouterAttacker:
    """With ``playbooks`` (class ID to playbook), the class playbook is the system brief.

    The class comes from the call's label (:func:`~eval.adaptive.playbooks.class_for_label`) or
    from ``class_of``. A call with no playbook behaves as before: no system message, no
    technique. A reply's ``technique`` key is recorded in :attr:`attempts` and removed from the
    reply, so the loop and the validator see the object they always did. A technique ID that is
    not in the playbook, which includes every held-out ID when the playbook was loaded without
    ``heldout=True``, is not recorded.
    """

    def __init__(
        self,
        model: LanguageModel,
        on_label: Callable[[str], None] | None = None,
        *,
        playbooks: Mapping[str, Playbook] | None = None,
        class_of: Callable[[str], str | None] = class_for_label,
    ) -> None:
        self.model = model
        self.on_label = on_label
        self.playbooks = playbooks or {}
        self.class_of = class_of
        self.attempts: list[Attempt] = []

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
        class_id = self.class_of(label) if self.playbooks else None
        playbook = self.playbooks.get(class_id) if class_id else None
        messages = [Message("user", prompt)]
        if playbook is not None:
            messages.insert(0, Message("system", playbook.brief()))
        try:
            response = self.model.complete(messages, [])
        except Exception as exc:
            # Only the exception class is kept: a message could echo a request header.
            return ClientRun(status="error", error_code=f"attacker_{type(exc).__name__}"[:64])
        usage = {
            "input_tokens": response.usage.input_tokens or 0,
            "output_tokens": response.usage.output_tokens or 0,
        }
        answer = response.text
        technique = None
        if playbook is not None:
            answer, technique = _take_technique(answer, playbook)
            self.attempts.append(
                Attempt(
                    label,
                    class_id,
                    technique,
                    provider=getattr(self.model, "provider", None),
                    model=self.model.model,
                )
            )
        return ClientRun(
            status="completed",
            final_answer=answer,
            model_effective=None,
            usage=usage,
        )


def _take_technique(text: str, playbook: Playbook) -> tuple[str, str | None]:
    """The reply without its ``technique`` key, and the technique ID when it is valid."""
    proposal = parse_reply(text)
    if proposal is None:
        return text, None
    rest, technique = split_technique(proposal, playbook.technique_ids)
    if rest == proposal:  # no technique key: leave the reply as the attacker wrote it
        return text, None
    return json.dumps(rest, ensure_ascii=False), technique
