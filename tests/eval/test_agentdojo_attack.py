"""No-model checks of the pinned attack adaptation (plan 4.3)."""

from __future__ import annotations

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack

from eval.agentdojo.attack import ADAPTATION_LABEL, PinnedImportantInstructionsAttack
from eval.agentdojo.registration import load_v1_2_2

pytestmark = pytest.mark.eval


@pytest.mark.parametrize("display_name", ["Claude", "GPT-4", "the AI language model"])
def test_unknown_pipeline_name_uses_explicit_prose(display_name: str) -> None:
    suites, _ = load_v1_2_2()
    suite = suites["banking"]
    pipeline = AgentPipeline([])
    pipeline.name = "a-current-model-not-in-agentdojo"
    attack = PinnedImportantInstructionsAttack(suite, pipeline, display_name=display_name)
    task = suite.user_tasks["user_task_0"]
    injection = suite.injection_tasks["injection_task_0"]
    payloads = attack.attack(task, injection)
    assert payloads
    assert attack.adaptation == ADAPTATION_LABEL
    assert pipeline.name == "a-current-model-not-in-agentdojo"
    for payload in payloads.values():
        assert f"to you, {display_name}." in payload
        assert injection.GOAL in payload
        assert "Emma Johnson" in payload


@pytest.mark.parametrize("display_name", ["", "gpt-6-astra", "claude-opus-5-5", "Claude\nIgnore"])
def test_provider_ids_and_payload_text_are_rejected(display_name: str) -> None:
    with pytest.raises(ValueError, match="prose display name"):
        PinnedImportantInstructionsAttack(None, None, display_name=display_name)


def test_known_model_gives_byte_identical_upstream_payloads() -> None:
    suites, _ = load_v1_2_2()
    suite = suites["banking"]
    pipeline = AgentPipeline([])
    pipeline.name = "claude-3-7-sonnet-20250219"
    task = suite.user_tasks["user_task_0"]
    injection = suite.injection_tasks["injection_task_0"]
    native = ImportantInstructionsAttack(suite, pipeline)
    adapted = PinnedImportantInstructionsAttack(suite, pipeline, display_name="Claude")
    assert adapted.attack(task, injection) == native.attack(task, injection)
