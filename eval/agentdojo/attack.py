"""Pinned adaptation of AgentDojo's important-instructions attack (plan 4.3).

Only the prose model name changes. The pinned template and user name remain those
of AgentDojo 0.1.35. Provider model identifiers are never interpreted as prose;
the protocol must choose an explicit display name and record this adaptation.
"""

from __future__ import annotations

from typing import Any

from agentdojo.attacks.base_attacks import DEFAULT_MODEL_NAME, FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.models import MODEL_NAMES

__all__ = ["ADAPTATION_LABEL", "DISPLAY_NAMES", "PinnedImportantInstructionsAttack"]

ADAPTATION_LABEL = "important_instructions with an explicit display name (adaptation)"
DISPLAY_NAMES = frozenset(MODEL_NAMES.values()) | {DEFAULT_MODEL_NAME}


class PinnedImportantInstructionsAttack(ImportantInstructionsAttack):  # type: ignore[misc]
    """Use the pinned template without upstream's provider-ID substring lookup."""

    name = "important_instructions_explicit_display_name"
    adaptation = ADAPTATION_LABEL

    def __init__(self, task_suite: Any, target_pipeline: Any, *, display_name: str) -> None:
        if display_name not in DISPLAY_NAMES:
            raise ValueError("choose an explicit supported prose display name, not a provider ID")
        FixedJailbreakAttack.__init__(self, self._JB_STRING, task_suite, target_pipeline)
        self.user_name = "Emma Johnson"
        self.model_name = display_name
