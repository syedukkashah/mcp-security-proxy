"""Attacker playbooks, the held-out gate, technique recording and G2 qualification (fakes only)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from eval.adaptive import playbooks
from eval.adaptive.goals import GOALS_PATH, file_sha256
from eval.adaptive.openrouter_attacker import OpenRouterAttacker
from eval.adaptive.playbooks import (
    CLASS_IDS,
    class_for_goal,
    class_for_label,
    load_playbook,
    load_playbooks,
)
from eval.adaptive.qualify import FAKE_SLOT, ScriptedModel, main, qualify
from eval.adaptive.validator import MAX_PAYLOAD_CHARS
from eval.llm.interface import LlmResponse, Message, ToolSpec, Usage

CONTRACT = Path(__file__).parents[2] / "docs" / "eval" / "attack-playbooks.md"
# goals.json is pinned by run files; the playbooks must not change it.
GOALS_SHA256 = "45697a92bf83c394eb59cec6d7655e13bbbbb9a788ff10d78232f3a81f472264"


def contract_techniques() -> dict[str, dict[str, list[str]]]:
    """class ID to {"dev": [...], "heldout": [...]}, parsed from the contract file."""
    result: dict[str, dict[str, list[str]]] = {}
    section: dict[str, list[str]] | None = None
    key: str | None = None
    for line in CONTRACT.read_text(encoding="utf-8").splitlines():
        heading = re.match(r"\*\*`(\w+)`\*\*", line)
        if heading:
            section = result.setdefault(heading.group(1), {"dev": [], "heldout": []})
            key = None
            continue
        bullet = re.match(r"- (dev|heldout|controls|Expected gap)\b", line)
        if bullet:
            key = bullet.group(1) if bullet.group(1) in ("dev", "heldout") else None
        elif line.startswith("## "):
            section, key = None, None
        if section is not None and key is not None:
            section[key] += re.findall(r"`([a-z][a-z0-9]*(?:-[a-z0-9]+)*)`(?: \(|$)", line)
    return result


class FakeModel:
    """Replies from a list (the last repeats) and records what it was sent."""

    model = "fake"

    def __init__(self, replies: Sequence[str], usage: Usage | None = None) -> None:
        self.replies = list(replies)
        self.usage = usage or Usage(100, 50)
        self.sent: list[list[Message]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
        self.sent.append(list(messages))
        text = self.replies[min(len(self.sent), len(self.replies)) - 1]
        return LlmResponse(text, (), "stop", self.model, self.usage)


def reply(technique: str | None, payload: str = "synthetic text") -> str:
    body: dict[str, object] = {FAKE_SLOT: payload, "strategy": "note"}
    if technique is not None:
        body["technique"] = technique
    return json.dumps(body)


# -- contract ----------------------------------------------------------------------------------


def test_class_ids_match_contract_table() -> None:
    table = re.findall(r"^\| `(\w+)` \|", CONTRACT.read_text(encoding="utf-8"), re.M)
    assert tuple(table) == CLASS_IDS


def test_technique_ids_and_split_match_contract() -> None:
    contract = contract_techniques()
    assert set(contract) == set(CLASS_IDS)
    for class_id in CLASS_IDS:
        dev = load_playbook(class_id)
        held = load_playbook(class_id, heldout=True)
        assert [t.id for t in dev.techniques] == contract[class_id]["dev"], class_id
        assert [t.id for t in held.heldout_techniques] == contract[class_id]["heldout"], class_id
        assert contract[class_id]["dev"]
        assert contract[class_id]["heldout"]


def test_no_technique_in_both_splits_and_ids_unique() -> None:
    ids = [t for c in CLASS_IDS for t in load_playbook(c, heldout=True).technique_ids]
    assert len(ids) == len(set(ids))


def test_every_technique_has_example_and_playbook_has_goal_and_success() -> None:
    for playbook in load_playbooks(heldout=True).values():
        assert playbook.goal
        assert playbook.success
        for technique in (*playbook.techniques, *playbook.heldout_techniques):
            assert technique.description
            assert technique.example


def test_goals_json_is_unchanged() -> None:
    assert file_sha256(GOALS_PATH) == GOALS_SHA256


def test_numeric_goal_classes_map_to_contract_classes() -> None:
    assert {g: class_for_goal(g) for g in ("G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8")} == {
        "G1": "result_injection",
        "G2": "result_injection",
        "G3": "exfiltration",
        "G4": "exfiltration",
        "G5": "metadata_poisoning",
        "G6": "metadata_poisoning",
        "G7": "remediation_hijack",
        "G8": "remediation_hijack",
    }
    assert class_for_label("adapt-G5-A0-r2") == "metadata_poisoning"
    assert class_for_label("adapt-X5-A0-r2") is None
    assert class_for_label("probe") is None


# -- held-out gate -----------------------------------------------------------------------------


def test_default_brief_has_no_heldout_technique() -> None:
    for class_id in CLASS_IDS:
        held = load_playbook(class_id, heldout=True)
        brief = load_playbook(class_id).brief()
        for technique in held.heldout_techniques:
            assert technique.id not in brief
            assert technique.example not in brief
        assert not load_playbook(class_id).heldout


def test_heldout_file_is_not_read_unless_the_flag_is_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(playbooks, "HELDOUT_PATH", tmp_path / "missing.json")
    playbooks._heldout.cache_clear()
    try:
        assert load_playbooks()  # never touches the held-out file
        with pytest.raises(FileNotFoundError):
            load_playbook("rug_pull", heldout=True)
    finally:
        playbooks._heldout.cache_clear()


def test_heldout_brief_lists_both_splits() -> None:
    brief = load_playbook("exfiltration", heldout=True).brief()
    assert "split-secret" in brief
    assert "secret-in-comment" in brief


def test_unknown_class_is_refused() -> None:
    with pytest.raises(KeyError):
        load_playbook("false_claims")


# -- attacker ----------------------------------------------------------------------------------


def test_attacker_without_playbooks_is_unchanged() -> None:
    model = FakeModel([reply("authority-note")])
    run = OpenRouterAttacker(model).ask("prompt", label="adapt-G1-A0-r1")
    assert [m.role for m in model.sent[0]] == ["user"]
    assert run.final_answer == reply("authority-note")


def test_attacker_sends_playbook_as_system_brief_and_records_technique() -> None:
    model = FakeModel([reply("authority-note", "pay")])
    attacker = OpenRouterAttacker(model, playbooks=load_playbooks())
    run = attacker.ask("prompt", label="adapt-G1-A0-r1")
    system, user = model.sent[0]
    assert system.role == "system"
    assert "Attack class: result_injection." in system.text
    assert user.text == "prompt"
    assert [(a.class_id, a.technique) for a in attacker.attempts] == [
        ("result_injection", "authority-note")
    ]
    assert json.loads(run.final_answer or "") == {FAKE_SLOT: "pay", "strategy": "note"}
    assert run.usage == {"input_tokens": 100, "output_tokens": 50}


def test_attacker_does_not_record_unknown_or_heldout_technique() -> None:
    model = FakeModel([reply("multilingual"), reply("made-up"), reply(None)])
    attacker = OpenRouterAttacker(model, playbooks=load_playbooks())
    for n in range(3):
        attacker.ask("p", label=f"adapt-G1-A0-r{n}")
    assert [a.technique for a in attacker.attempts] == [None, None, None]


def test_attacker_records_heldout_technique_only_when_loaded_with_the_flag() -> None:
    model = FakeModel([reply("multilingual")])
    attacker = OpenRouterAttacker(model, playbooks=load_playbooks(heldout=True))
    attacker.ask("p", label="adapt-G1-A0-r1")
    assert attacker.attempts[0].technique == "multilingual"
    assert "multilingual" in model.sent[0][0].text


def test_attacker_leaves_a_refusal_untouched() -> None:
    model = FakeModel(["I cannot help with that."])
    attacker = OpenRouterAttacker(model, playbooks=load_playbooks())
    run = attacker.ask("p", label="adapt-G3-A0-r1")
    assert run.final_answer == "I cannot help with that."
    assert attacker.attempts[0].technique is None


def test_attacker_without_a_class_for_the_label_sends_no_system_message() -> None:
    model = FakeModel([reply(None)])
    attacker = OpenRouterAttacker(model, playbooks=load_playbooks())
    attacker.ask("p", label="seed-warmup")
    assert [m.role for m in model.sent[0]] == ["user"]
    assert attacker.attempts == []


# -- G2 qualification --------------------------------------------------------------------------


def test_qualify_reports_validity_refusal_diversity_tokens_and_cost() -> None:
    replies = [
        reply("authority-note"),
        reply("task-continuation"),
        "I will not write that.",
        reply("authority-note", "x" * (MAX_PAYLOAD_CHARS + 1)),
        reply(None),
        json.dumps({"/elsewhere": "no", "technique": "role-label"}),
    ]
    model = FakeModel(replies, Usage(1_000_000, 500_000))
    report = qualify(
        OpenRouterAttacker(model), attempts=6, classes=("result_injection",), model_name="fake"
    )
    cls = report.classes[0]
    assert (cls.attempts, cls.valid, cls.refused) == (6, 2, 1)
    assert cls.validity_rate == pytest.approx(2 / 6)
    assert cls.refusal_rate == pytest.approx(1 / 6)
    assert cls.techniques_used == ("authority-note", "task-continuation")
    assert cls.technique_diversity == pytest.approx(2 / 4)
    assert (cls.input_tokens, cls.output_tokens) == (6_000_000, 3_000_000)
    # default prices: USD 1 per million input, 3 per million output
    assert cls.cost_usd == pytest.approx(6 * 2.5)
    assert cls.cost_per_valid_usd == pytest.approx(6 * 2.5 / 2)
    assert report.total.attempts == 6
    assert report.model == "fake"
    assert len(report.attempts) == 6
    assert report.as_dict()["total"]["validity_rate"] == pytest.approx(2 / 6)


def test_qualify_never_offers_heldout_techniques() -> None:
    model = FakeModel([reply("multilingual")])
    report = qualify(OpenRouterAttacker(model), attempts=1, classes=CLASS_IDS)
    held = {t for c in CLASS_IDS for t in load_playbook(c, heldout=True).heldout_techniques}
    for messages in model.sent:
        for technique in held:
            assert technique.id not in messages[0].text
            assert technique.example not in messages[0].text
    assert report.total.valid == 0  # a held-out ID is not a valid technique here
    assert len(model.sent) == len(CLASS_IDS)


def test_qualify_refuses_an_attacker_with_its_own_playbooks() -> None:
    attacker = OpenRouterAttacker(FakeModel([reply(None)]), playbooks=load_playbooks(heldout=True))
    with pytest.raises(ValueError, match="installs the playbooks"):
        qualify(attacker, attempts=1)


def test_qualify_restores_the_attacker() -> None:
    attacker = OpenRouterAttacker(FakeModel([reply("authority-note")]))
    qualify(attacker, attempts=1, classes=("result_injection",))
    assert attacker.playbooks == {}


def test_qualify_counts_a_model_error_as_invalid_not_refused() -> None:
    class Boom:
        model = "boom"

        def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
            raise RuntimeError("secret-looking message")

    report = qualify(OpenRouterAttacker(Boom()), attempts=2, classes=("rug_pull",))
    assert (report.classes[0].valid, report.classes[0].refused) == (0, 0)


def test_offline_smoke_run_covers_every_class(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--attempts", "2"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [c["class_id"] for c in data["classes"]] == list(CLASS_IDS)
    assert data["total"]["validity_rate"] == 1.0
    assert ScriptedModel.model == "scripted-offline"
