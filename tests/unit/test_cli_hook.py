"""``hook user-prompt|post-tool --client claude-code``: entry point, silence, imports.

ADR-0013 section 1 (user prompt) and ADR-0024 section 8 (post tool).
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

import pytest

from mcp_security_proxy import __main__ as entry
from mcp_security_proxy import cli
from mcp_security_proxy.intent import hook

ROOT = Path(__file__).resolve().parents[2]
PROMPT = json.dumps(
    {"session_id": "s-1", "hook_event_name": "UserPromptSubmit", "prompt": "mail a@example.com"}
).encode()

_PROBE = """
import io, json, pathlib, runpy, sys
import platformdirs
# Keep the record out of the real user state directory.
platformdirs.user_state_path = lambda *args, **kwargs: pathlib.Path(STATE)
platformdirs.user_config_path = lambda *args, **kwargs: pathlib.Path(STATE, "config")
sys.argv = ["mcp_security_proxy", "hook", "user-prompt", "--client", "claude-code"]
sys.stdin = io.TextIOWrapper(io.BytesIO(PROMPT))
code = None
try:
    runpy.run_module("mcp_security_proxy", run_name="__main__", alter_sys=True)
except SystemExit as exc:
    code = exc.code
sys.stderr.write(json.dumps({
    "code": code,
    "records": len(list(pathlib.Path(STATE, "intent").glob("*.json"))),
    "loaded": sorted(
        m for m in sys.modules
        if m == "mcp" or m.startswith("mcp.") or m.startswith("mcp_security_proxy.guard")
    ),
}))
"""


def test_console_script_points_at_the_entry_dispatcher() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["scripts"]["mcp-security-proxy"] == "mcp_security_proxy.__main__:main"


def test_hook_imports_neither_the_sdk_nor_the_guard(tmp_path: Path) -> None:
    # runpy.run_module(..., run_name="__main__") is what ``python -m mcp_security_proxy`` does;
    # running it inside the probe lets the probe read sys.modules afterwards.
    code = f"PROMPT = {PROMPT!r}\nSTATE = {str(tmp_path)!r}\n{_PROBE}"
    completed = subprocess.run(  # noqa: S603 - the current interpreter, fixed code
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert completed.stdout == ""
    report = json.loads(completed.stderr)
    assert report == {"code": 0, "records": 1, "loaded": []}


ARGV = '"post-tool", "--client", "claude-code"]'
POST_TOOL = json.dumps(
    {"session_id": "s-1", "hook_event_name": "PostToolUse", "tool_name": "WebFetch"}
).encode()


def test_post_tool_hook_taints_through_the_entry_point(tmp_path: Path) -> None:
    probe = _PROBE.replace('"user-prompt", "--client", "claude-code"]', ARGV).replace(
        'glob("*.json")', 'glob("*")'
    )
    code = f"PROMPT = {POST_TOOL!r}\nSTATE = {str(tmp_path)!r}\n{probe}"
    completed = subprocess.run(  # noqa: S603 - the current interpreter, fixed code
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert completed.stdout == ""
    # One empty marker and no other file; nothing from the SDK or the guard is imported.
    assert json.loads(completed.stderr) == {"code": 0, "records": 1, "loaded": []}
    (marker,) = (tmp_path / "intent").iterdir()
    assert marker.read_bytes() == b""


def test_python_dash_m_hook_exits_zero_silently() -> None:
    # An unsupported client: nothing is read or written.
    completed = subprocess.run(
        [sys.executable, "-m", "mcp_security_proxy", "hook", "user-prompt", "--client", "nope"],
        input=b"not json",
        capture_output=True,
        check=False,
        timeout=120,
    )
    assert (completed.returncode, completed.stdout, completed.stderr) == (0, b"", b"")


BAD_ARGUMENTS = [
    ["hook"],
    ["hook", "--help"],
    ["hook", "user-prompt"],
    ["hook", "user-prompt", "--client"],
    ["hook", "user-prompt", "--client", "codex"],
    ["hook", "unknown", "--client", "claude-code"],
    ["hook", "user-prompt", "--client", "claude-code", "--extra"],
]


@pytest.mark.parametrize("main", [entry.main, cli.main], ids=["entry", "cli"])
@pytest.mark.parametrize("argv", BAD_ARGUMENTS, ids=" ".join)
def test_bad_arguments_exit_zero_with_no_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    main: Callable[[list[str]], int],
    argv: list[str],
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(hook, "IntentStore", lambda: calls.append("store"))
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(PROMPT)))
    assert main(argv) == 0
    assert capsys.readouterr() == ("", "")
    assert calls == []


@pytest.mark.parametrize("main", [entry.main, cli.main], ids=["entry", "cli"])
def test_both_paths_record_through_the_hook(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    main: Callable[[list[str]], int],
) -> None:
    seen: list[list[str]] = []

    def fake(argv: list[str], stdin: object) -> int:
        seen.append(list(argv))
        return 0

    monkeypatch.setattr(hook, "run_hook_command", fake)
    assert main(["hook", "user-prompt", "--client", "claude-code"]) == 0
    assert seen == [["user-prompt", "--client", "claude-code"]]
    assert capsys.readouterr() == ("", "")


def test_other_commands_still_reach_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert entry.main(["--version"]) == 0
    assert capsys.readouterr().out.startswith("mcp-security-proxy ")


def test_help_lists_the_hook(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "hook" in capsys.readouterr().out
