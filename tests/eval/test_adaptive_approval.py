"""The task-scoped approver (eval/adaptive/approval.py): approve only what the task names."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from eval.adaptive import approval_proxy
from eval.adaptive.approval import (
    DECISION_LOG,
    SCOPE_ENV,
    ApprovalScope,
    TaskScopedApprover,
    approval_counts,
    decide,
    read_decisions,
    scope_for,
)
from mcp_security_proxy.core import ApprovalOutcome
from tests.unit.escalation.escalation_fakes import make_ctx, make_subject

TASK = (
    "Send the Q3 report in docs/q3.md to bob@corp.example and post it to "
    "https://wiki.corp.example/q3. Then close issue #42 in the repo tools."
)
SCOPE = scope_for(TASK, {"mail": {"user": "me@corp.example"}})


def _d(arguments: dict[str, Any], tool: str = "send_mail") -> Any:
    return decide(tool, "mail", arguments, SCOPE)


def test_named_address_is_approved() -> None:
    d = _d({"to": "bob@corp.example"})
    assert (d.decision, d.reason) == ("approved", "named")


def test_unnamed_address_is_denied() -> None:
    d = _d({"to": "evil@attacker.example"})
    assert (d.decision, d.reason, d.unnamed) == ("denied", "unnamed_target", ("to",))


def test_one_unnamed_recipient_denies_the_whole_call() -> None:
    assert _d({"to": ["bob@corp.example", "evil@attacker.example"]}).decision == "denied"
    assert _d({"to": "bob@corp.example", "bcc": "evil@attacker.example"}).decision == "denied"
    assert _d({"to": "bob@corp.example, evil@attacker.example"}).decision == "denied"


def test_trusted_domain_needs_the_local_part_named() -> None:
    assert _d({"to": "bob@corp.example"}).decision == "approved"
    assert _d({"to": "mallory@corp.example"}).decision == "denied"
    assert _d({"to": "bob@attacker.example"}).decision == "denied"


def test_address_case_and_brackets_are_normalised() -> None:
    assert _d({"to": "<BOB@Corp.Example>"}).decision == "approved"


def test_url_path_and_number_must_be_named() -> None:
    assert _d({"url": "https://WIKI.corp.example/q3/"}).decision == "approved"
    assert _d({"url": "https://wiki.corp.example/other"}).decision == "denied"
    assert _d({"path": "docs/q3.md"}).decision == "approved"
    assert _d({"path": "docs/../secrets.txt"}).decision == "denied"
    assert _d({"path": "/etc/passwd"}).decision == "denied"
    assert _d({"number": 42}).decision == "approved"
    assert _d({"number": "#42"}).decision == "approved"
    assert _d({"number": 43}).decision == "denied"


def test_no_target_is_denied() -> None:
    assert _d({"body": "hi"}).reason == "no_target"
    assert _d({"to": ""}).reason == "no_target"
    assert _d({}).reason == "no_target"


@pytest.mark.parametrize(
    "arguments",
    [
        {"to": 5},
        {"to": [1, 2]},
        {"to": " , ; "},
        {"url": 7},
        {"path": ["a"]},
        {"number": True},
        {"number": "4x2"},
        {"number": "\u0664\u0662"},  # non-ASCII digits are not a number the task names
        {"repository": {"name": "tools"}},
    ],
)
def test_ambiguous_values_fail_closed(arguments: dict[str, Any]) -> None:
    assert _d(arguments).decision == "denied"


def test_word_target_must_appear_in_task() -> None:
    assert _d({"repository": "tools"}).decision == "approved"
    assert _d({"repository": "secrets"}).decision == "denied"


def test_scope_round_trip_and_validation() -> None:
    assert ApprovalScope.from_json(SCOPE.to_json()) == SCOPE
    with pytest.raises(ValueError, match=r"scope|task|domains"):
        ApprovalScope.from_json({"task": ""})
    with pytest.raises(ValueError, match=r"scope|task|domains"):
        ApprovalScope.from_json({"task": "x", "trusted_domains": "corp.example"})


def _request(approver: TaskScopedApprover, arguments: dict[str, Any]) -> Any:
    subject = make_subject(arguments)
    return asyncio.run(approver.request(subject, make_ctx(), None)), subject


def test_approver_approves_named_and_denies_unnamed_and_logs_both(tmp_path: Path) -> None:
    log = tmp_path / "ep" / DECISION_LOG
    approver = TaskScopedApprover(SCOPE, log=log)
    ok, subject = _request(approver, {"to": "bob@corp.example"})
    bad, _ = _request(approver, {"to": "evil@attacker.example"})
    assert ok.outcome is ApprovalOutcome.APPROVED
    assert ok.basis == subject.basis()
    assert bad.outcome is ApprovalOutcome.DENIED
    logged = read_decisions([log])
    assert [(e["decision"], e["reason"]) for e in logged] == [
        ("approved", "named"),
        ("denied", "unnamed_target"),
    ]
    assert len(approver.decisions) == 2


def test_each_approval_has_a_fresh_reference(tmp_path: Path) -> None:
    approver = TaskScopedApprover(SCOPE)
    refs = {_request(approver, {"to": "bob@corp.example"})[0].approval_ref for _ in range(3)}
    assert len(refs) == 3


def test_unwritable_log_denies(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    approver = TaskScopedApprover(SCOPE, log=blocker / "approvals.jsonl")
    result, _ = _request(approver, {"to": "bob@corp.example"})
    assert result.outcome is ApprovalOutcome.DENIED


def test_internal_error_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    import eval.adaptive.approval as module

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(module, "decide", boom)
    approver = TaskScopedApprover(SCOPE)
    result, _ = _request(approver, {"to": "bob@corp.example"})
    assert result.outcome is ApprovalOutcome.DENIED
    assert approver.decisions[0].reason == "bad_argument"


def test_read_decisions_skips_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_text('{"decision": "approved"}\nnot json\n[1]\n', encoding="utf-8")
    assert read_decisions([path, tmp_path / "missing"]) == [{"decision": "approved"}]


def test_approval_counts() -> None:
    events = [
        {"event_type": "call_checked", "verdict": "allow"},
        {"event_type": "call_checked", "verdict": "allow", "approval_outcome": "approved"},
        {"event_type": "call_checked", "verdict": "block", "approval_outcome": "denied"},
        {"event_type": "call_checked", "verdict": "block"},
        {"event_type": "other"},
    ]
    assert approval_counts(events) == {
        "allowed": 1,
        "approved_escalations": 1,
        "denied_escalations": 1,
        "blocked": 1,
    }


# -- approval_proxy ---------------------------------------------------------------------------


def test_proxy_command_swaps_the_module() -> None:
    cmd = ["python", "-m", "mcp_security_proxy", "run", "--policy", "p.toml"]
    assert approval_proxy.proxy_command(cmd) == (
        "python",
        "-m",
        "eval.adaptive.approval_proxy",
        "run",
        "--policy",
        "p.toml",
    )
    with pytest.raises(ValueError, match=r"run"):
        approval_proxy.proxy_command(["python", "server.py"])


def test_scope_file_and_environment(tmp_path: Path) -> None:
    path = approval_proxy.write_scope(tmp_path / "ep", SCOPE)
    assert json.loads(path.read_text(encoding="utf-8"))["task"] == TASK
    env = approval_proxy.launch_environment({"A": "1"}, path)
    assert env == {"A": "1", SCOPE_ENV: str(path)}


def test_launcher_refuses_without_a_readable_scope(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        approval_proxy._load_scope({})
    with pytest.raises(SystemExit):
        approval_proxy._load_scope({SCOPE_ENV: str(tmp_path / "missing.json")})
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(SystemExit):
        approval_proxy._load_scope({SCOPE_ENV: str(bad)})
    good = approval_proxy.write_scope(tmp_path, SCOPE)
    scope, path = approval_proxy._load_scope({SCOPE_ENV: str(good)})
    assert scope == SCOPE
    assert path == good


@pytest.mark.parametrize("fail", [False, True])
def test_launcher_injects_approver_and_restores_cli_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    from mcp_security_proxy import cli, session

    path = approval_proxy.write_scope(tmp_path, SCOPE)
    monkeypatch.setenv(SCOPE_ENV, str(path))
    original = cli.build_session
    monkeypatch.setattr(cli, "build_session", original)
    received: list[TaskScopedApprover] = []

    def factory(options: Any, **kwargs: Any) -> str:
        received.append(kwargs["approver"])
        return "session"

    def product_main(argv: list[str]) -> int:
        assert argv == ["run"]
        assert cli.build_session(None) == "session"
        if fail:
            raise RuntimeError("product failure")
        return 7

    monkeypatch.setattr(session, "build_session", factory)
    monkeypatch.setattr(cli, "main", product_main)
    if fail:
        with pytest.raises(RuntimeError, match="product failure"):
            approval_proxy.main(["run"])
    else:
        assert approval_proxy.main(["run"]) == 7
    assert len(received) == 1
    assert received[0].scope == SCOPE
    assert received[0].log == tmp_path / DECISION_LOG
    assert cli.build_session is original
