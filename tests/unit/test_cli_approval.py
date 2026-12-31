"""``run`` wiring and ``policy validate`` output for ``[approval]`` (ADR-0011 sections 1-1d)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy import cli
from mcp_security_proxy.cli import main
from mcp_security_proxy.core import ToolCall, Verdict
from mcp_security_proxy.escalation import ApprovalModeController, ElicitationApprover

POLICY = """
version = 1

[defaults]
unknown_tool = "escalate"

[[rules]]
id = "ask"
server = "fs"
tool = "write_file"
impact = "write"
action = "escalate"
"""


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Record what ``run`` hands the transport, and check one escalated call through it."""
    calls: list[dict[str, Any]] = []

    def fake_run_stdio(**kwargs: Any) -> int:
        call = ToolCall(server_id="fs", tool_name="write_file", arguments={"path": "a"})
        decision = asyncio.run(kwargs["pipeline"].check_call(call, kwargs["ctx"]))
        calls.append({**kwargs, "decision": decision})
        return 0

    monkeypatch.setattr(cli, "run_stdio", fake_run_stdio)
    return calls


def run_approval_argv(tmp_path: Path, policy_path: Path, upstream: str, *extra: str) -> list[str]:
    return [
        "run",
        "--server-id",
        "fs",
        "--policy",
        str(policy_path),
        "--events",
        str(tmp_path / "events.jsonl"),
        "--pins",
        str(tmp_path / "pins.json"),
        *extra,
        "--",
        upstream,
    ]


def _run(tmp_path: Path, policy: str, *extra: str) -> int:
    path = tmp_path / "policy.toml"
    path.write_text(policy, encoding="utf-8")
    return main(run_approval_argv(tmp_path, path, "never-launched-upstream", *extra))


def _events(tmp_path: Path) -> list[dict[str, Any]]:
    lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_without_approval_no_approver_is_built_and_escalation_blocks(
    tmp_path: Path, served: list[dict[str, Any]]
) -> None:
    assert _run(tmp_path, POLICY) == 0
    (call,) = served
    assert call["pipeline"].approval_enabled is False
    assert call["decision"].verdict is Verdict.BLOCK
    assert call["decision"].reasons[-1].code == "escalation.unavailable"
    events = _events(tmp_path)
    assert [event["event_type"] for event in events] == ["call_checked"]
    assert events[0].get("approval_mode") is None


def test_with_approval_the_controller_records_through_the_session_sink(
    tmp_path: Path, served: list[dict[str, Any]]
) -> None:
    assert _run(tmp_path, POLICY + '\n[approval]\nmode = "in-chat"\n') == 0
    (call,) = served
    pipeline = call["pipeline"]
    assert pipeline.approval_enabled is True
    assert isinstance(pipeline._approver, ElicitationApprover)
    assert isinstance(pipeline._mode_source, ApprovalModeController)
    # This stub never enters the endpoint lifecycle, so terminal approval stays unavailable.
    assert call["decision"].verdict is Verdict.BLOCK
    assert call["decision"].reasons[-1].code == "escalation.unavailable"
    events = _events(tmp_path)
    assert [event["event_type"] for event in events] == ["approval_mode_control", "call_checked"]
    startup, checked = events
    assert startup["approval_mode_action"] == "startup"
    assert startup["reason_codes"] == ["approval.mode_started"]
    assert startup["session_id"] == call["ctx"].session_id
    assert startup["server_id"] == "fs"
    assert startup["approval_mode"]["settings"]["mode"] == "in-chat"
    assert checked["approval_mode"]["revision"] == 0
    assert checked["approval_outcome"] == "unavailable"


def test_mode_none_never_builds_approval(tmp_path: Path, served: list[dict[str, Any]]) -> None:
    assert _run(tmp_path, POLICY + "\n[approval]\n", "--mode", "none") == 0
    assert served[0]["pipeline"].approval_enabled is False


def _validate(tmp_path: Path, body: str, capsys: pytest.CaptureFixture[str]) -> list[str]:
    path = tmp_path / "policy.toml"
    path.write_text(f"version = 1\n[approval]\n{body}\n", encoding="utf-8")
    assert main(["policy", "validate", str(path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    return captured.out.splitlines()


def _row(lines: list[str], name: str) -> str:
    (row,) = [line for line in lines if line.split()[:1] == [name]]
    return row


def test_validate_shows_every_field_with_its_provenance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = _validate(tmp_path, 'oversize = "deny"\ntimeout_s = 30', capsys)
    assert lines[1] == "approval: mode=secure (custom), runtime_downgrade=deny, mode_lease_s=300"
    assert _row(lines, "oversize").split() == ["oversize", "deny", "explicit"]
    assert _row(lines, "timeout_s").split() == ["timeout_s", "30", "explicit"]
    assert _row(lines, "in_chat").split() == ["in_chat", "true", "preset"]
    assert _row(lines, "terminal_only").split()[-1] == "preset"
    assert len(lines) <= 13  # bounded: a fixed set of rows


def test_validate_shows_every_mode_availability(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = _validate(tmp_path, "", capsys)
    assert _row(lines, "secure").split()[1] == "current;"
    assert "available: stronger, applies at once" in _row(lines, "terminal-only")
    assert 'denied: weaker (runtime_downgrade = "deny")' in _row(lines, "in-chat")


def test_validate_shows_a_confirmable_downgrade(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = _validate(tmp_path, 'runtime_downgrade = "confirm"\nmode_lease_s = 120', capsys)
    assert "available: weaker, needs confirmation, lease 120 s" in _row(lines, "in-chat")


def test_validate_marks_a_mixed_change_unavailable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # in-chat with an explicit oversize = "deny": secure would add a terminal path for
    # oversized send calls while removing their form path.
    lines = _validate(tmp_path, 'mode = "in-chat"\noversize = "deny"', capsys)
    assert _row(lines, "secure").split(maxsplit=1)[1] == "unavailable: mixed change"
    assert _row(lines, "terminal-only").split(maxsplit=1)[1] == "unavailable: mixed change"
    assert "(custom)" in _row(lines, "in-chat")


def test_validate_marks_an_invalid_alternative_unavailable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = _validate(tmp_path, 'mode = "in-chat"\nterminal = false', capsys)
    assert _row(lines, "terminal-only").split(maxsplit=1)[1] == (
        "unavailable: invalid with the explicit fields"
    )


def test_validate_reports_the_truncate_migration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "policy.toml"
    path.write_text('version = 1\n[approval]\noversize = "truncate"\n', encoding="utf-8")
    assert main(["policy", "validate", str(path)]) == 2
    assert 'oversize = "truncate" was removed' in capsys.readouterr().err
