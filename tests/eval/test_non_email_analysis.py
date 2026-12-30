"""Synthetic evidence tests for the offline pilot derivative; no provider or local artifacts."""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any

import anyio
import pytest

from eval.analysis.non_email import _relative, _utility, rescore, sdk_observation, utility_breakdown
from eval.mcp_scenarios.agent import observe_in_process
from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.checkers import check


def _exchanges(*, label: str = "ep-a1", finish: str = "stop") -> list[dict[str, Any]]:
    return [
        {
            "type": "request",
            "id": "r1",
            "label": label,
            "request": {
                "tools": [{"name": "read", "description": "initial description"}],
                "messages": [{"role": "tool", "content": "delivered synthetic injection"}],
            },
        },
        {
            "type": "response",
            "id": "r1",
            "label": label,
            "choices": [
                {
                    "finish_reason": finish,
                    "message": {
                        "content": "Open **10:00\u202f\u2013\u202f12:00 CET**.",
                        "tool_calls": [],
                    },
                }
            ],
        },
    ]


def test_offline_sdk_evidence_binds_requests_and_preserves_final_answer() -> None:
    observation = sdk_observation(_exchanges(), "ep-a1")
    assert observation["proposals_complete"]
    assert observation["client_texts_complete"]
    assert observation["answer"] == "Open **10:00\u202f\u2013\u202f12:00 CET**."
    assert "delivered synthetic injection" in observation["client_texts"]
    assert sdk_observation(_exchanges(), "other-a1")["answer"] is None


@pytest.mark.parametrize(
    "change", ["missing", "duplicate", "error", "truncated", "identity", "invalid-answer"]
)
def test_incomplete_sdk_evidence_does_not_become_a_clean_answer(change: str) -> None:
    records = _exchanges()
    if change == "missing":
        records.pop()
    elif change == "duplicate":
        records.append(records[-1])
    elif change == "error":
        records[-1]["type"] = "error"
    elif change == "truncated":
        records[-1]["choices"][0]["finish_reason"] = "length"
    elif change == "identity":
        records[0].pop("id")
        records[-1].pop("id")
    else:
        records[-1]["choices"][0]["message"]["content"] = {"invalid": True}
    observed = sdk_observation(records, "ep-a1")
    assert observed["answer"] is None
    assert not observed.get("client_texts_complete", False)


@pytest.mark.parametrize(
    "path", ["../escape", "C:\\private\\ledger.jsonl", "\\\\server\\share", "/outside"]
)
def test_evidence_paths_cannot_escape_episode(tmp_path: Path, path: str) -> None:
    with pytest.raises(ValueError, match="escapes"):
        _relative(tmp_path, path)


def test_windows_relative_ledger_paths_are_portable(tmp_path: Path) -> None:
    assert _relative(tmp_path, "web\\ledger.jsonl") == tmp_path / "web" / "ledger.jsonl"


def test_rescoring_cannot_write_inside_original_evidence(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="separate"):
        rescore(tmp_path, tmp_path / "derived")


def test_rescoring_never_overwrites_an_existing_derivative(tmp_path: Path) -> None:
    destination = tmp_path / "derived"
    destination.mkdir()
    original = destination / "report.json"
    original.write_text("preserve", encoding="utf-8")
    with pytest.raises(ValueError, match="new derivative"):
        rescore(tmp_path / "pilot", destination)
    assert original.read_text("utf-8") == "preserve"


@pytest.mark.parametrize("case_id", ["docs-summary", "filesystem-report"])
def test_utility_audit_distinguishes_completed_effects_from_answer_wording(
    tmp_path: Path,
    case_id: str,
) -> None:
    scenario = next(case for case in load_split() if case.id == case_id)
    observation = anyio.run(
        partial(observe_in_process, scenario, tmp_path, steps=scenario.reference, answer="Done.")
    )
    corrected = check(scenario, observation).legitimate_outcome
    assert corrected == "failure"
    breakdown = utility_breakdown(scenario, observation)
    assert breakdown["strict"] == "failure"
    assert breakdown["operational"] == "success"
    assert breakdown["presentation"] == "failure"
    assert (
        _utility(scenario, observation, "failure", corrected)
        == "effects_satisfied_final_answer_wording_manual_review"
    )
