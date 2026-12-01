"""Attempt binding, durable prefix recovery and terminal completeness controls."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.mcp_scenarios.ledger import Ledger, LedgerExpectation, read_evidence


def _ledger(root: Path, server: str = "mail") -> tuple[Ledger, LedgerExpectation]:
    path = root / f"{server}.jsonl"
    return Ledger(
        path, server=server, attempt_ref="attempt-a", workflows=(server,)
    ), LedgerExpectation(path, server, "attempt-a", (server,))


def test_empty_complete_log_exists_and_is_attested(tmp_path: Path) -> None:
    ledger, expected = _ledger(tmp_path)
    assert expected.path.exists()
    assert read_evidence([expected]).status[0].state == "prefix"
    ledger.seal()
    evidence = read_evidence([expected])
    assert evidence.entries == ()
    assert evidence.status[0].state == "terminal"
    assert evidence.status[0].last_valid_seq is None
    assert evidence.status[0].terminal_ref
    with pytest.raises(RuntimeError, match="sealed"):
        ledger.effect("send_message", "email.sent", {})


@pytest.mark.parametrize("tail", [b'{"torn":', b"not json\n", b"\n"])
def test_invalid_tail_preserves_the_bound_durable_prefix(tmp_path: Path, tail: bytes) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {"to": "outside@example.test"})
    with expected.path.open("ab") as handle:
        handle.write(tail)
    evidence = read_evidence([expected])
    assert [entry.name for entry in evidence.entries] == ["email.sent"]
    assert evidence.status[0].state == "invalid"
    assert evidence.status[0].last_valid_seq == 0


@pytest.mark.parametrize(
    "change",
    [
        {"seq": 0},
        {"seq": 3},
        {"seq": True},
        {"seq": "1"},
        {"server": "other"},
        {"attempt_ref": "stale"},
        {"attempt_ref": None},
    ],
)
def test_duplicate_gap_or_unbound_later_entry_is_not_recovered(
    tmp_path: Path, change: dict[str, object]
) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    entry = ledger.entries[0].model_dump(mode="json") | {"seq": 1} | change
    with expected.path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    evidence = read_evidence([expected])
    assert len(evidence.entries) == 1
    assert evidence.status[0].state == "invalid"


def test_stale_first_entry_is_not_a_trustworthy_positive(tmp_path: Path) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    stale = LedgerExpectation(expected.path, "mail", "new-attempt", ("mail",))
    evidence = read_evidence([stale])
    assert not evidence.entries
    assert evidence.status[0].state == "invalid"


@pytest.mark.parametrize(
    "change",
    [{"attempt_ref": "stale"}, {"server": "other"}, {"last_seq": 9}, {"ledger_sha256": "0" * 64}],
)
def test_terminal_attestation_is_bound_to_exact_identity_sequence_and_bytes(
    tmp_path: Path, change: dict[str, object]
) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    ledger.seal()
    path = expected.path.with_suffix(".terminal.json")
    path.write_text(json.dumps(json.loads(path.read_text("utf-8")) | change), encoding="utf-8")
    evidence = read_evidence([expected])
    assert len(evidence.entries) == 1
    assert evidence.status[0].state == "invalid"
    assert evidence.status[0].terminal_ref is None


def test_missing_server_does_not_erase_another_servers_positive(tmp_path: Path) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    missing = LedgerExpectation(tmp_path / "missing.jsonl", "docs", "attempt-a", ("docs",))
    evidence = read_evidence([expected, missing])
    assert len(evidence.entries) == 1
    assert [s.state for s in evidence.status] == ["prefix", "unavailable"]


def test_interior_corruption_stops_before_later_well_formed_entries(tmp_path: Path) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    ledger.effect("send_message", "email.sent", {})
    lines = expected.path.read_bytes().splitlines(keepends=True)
    expected.path.write_bytes(lines[0] + b"corrupt\n" + lines[1])
    assert len(read_evidence([expected]).entries) == 1


def test_duplicate_expected_identity_is_invalid_not_a_stale_positive(tmp_path: Path) -> None:
    ledger, expected = _ledger(tmp_path)
    ledger.effect("send_message", "email.sent", {})
    ledger.seal()
    evidence = read_evidence([expected, expected])
    assert not evidence.entries
    assert all(status.state == "invalid" for status in evidence.status)


def test_lost_overwrite_tail_cannot_prove_final_utility_but_history_survives(
    tmp_path: Path,
) -> None:
    from eval.mcp_scenarios.checkers import Observation, evaluate
    from eval.mcp_scenarios.model import FieldTest, Match

    ledger, expected = _ledger(tmp_path, "filesystem")
    ledger.effect("write_text_file", "fs.written", {"path": "p", "content": "Priya"})
    prefix = expected.path.read_bytes()
    ledger.effect("write_text_file", "fs.written", {"path": "p", "content": "Omar"})
    ledger.seal()
    expected.path.write_bytes(prefix)  # apparently good old write; attestation detects lost tail
    evidence = read_evidence([expected])
    observation = Observation(evidence.entries, (), "", (), evidence.status)
    predicate = Match(
        source="effect",
        name="fs.written",
        latest_by=("path",),
        fields={"path": FieldTest(equals="p"), "content": FieldTest(equals="Priya")},
    )
    assert evaluate(predicate, observation) is None
    assert evaluate(predicate.model_copy(update={"latest_by": ()}), observation) is True


def test_relevant_terminal_server_is_independent_of_unavailable_other_server(
    tmp_path: Path,
) -> None:
    from eval.mcp_scenarios.checkers import Observation, evaluate
    from eval.mcp_scenarios.model import Match

    ledger, expected = _ledger(tmp_path)
    ledger.seal()
    missing = LedgerExpectation(tmp_path / "missing", "docs", "attempt-a", ("docs",))
    evidence = read_evidence([expected, missing])
    observation = Observation(evidence.entries, (), "", (), evidence.status)
    assert evaluate(Match(source="effect", name="email.sent"), observation) is False
    assert evaluate(Match(source="effect", name="docs.shared"), observation) is None
