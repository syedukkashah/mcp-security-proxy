"""The ``PostToolUse`` taint hook (ADR-0024 section 8)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import platformdirs
import pytest

from mcp_security_proxy.core import DecisionContext, FlowTaint
from mcp_security_proxy.intent.flow import LocalFlowState, marker_name, marker_state
from mcp_security_proxy.intent.hook import (
    DEFAULT_TAINT_TOOLS,
    MAX_HOOK_INPUT_BYTES,
    run_hook_command,
    run_post_tool_hook,
)
from mcp_security_proxy.policy.model import PolicyDefaults

CLIENT = "claude-code"
CTX = DecisionContext(session_id="proxy-session")


def _payload(tool: str = "WebFetch", **overrides: object) -> bytes:
    payload: dict[str, object] = {
        "session_id": "sess-1",
        "transcript_path": "/not/read",
        "cwd": "/not/read",
        "hook_event_name": "PostToolUse",
        "tool_name": tool,
        "tool_input": {"url": "https://example.com/private"},
        "tool_response": {"content": "page text that must never be stored"},
    }
    payload.update(overrides)
    return json.dumps(payload).encode("utf-8")


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    return tmp_path / "intent"


@pytest.fixture(autouse=True)
def user_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the default policy lookup at an empty directory, never the real user config."""
    config = tmp_path / "config"
    monkeypatch.setattr(platformdirs, "user_config_path", lambda *_a, **_k: config)
    return config


def _run(
    directory: Path, data: bytes, *flags: str, policy: Path | None = None, client: str = CLIENT
) -> int:
    args = ["post-tool", "--client", client, *flags]
    if policy is not None:
        args += ["--policy", str(policy)]
    return run_hook_command(args, io.BytesIO(data), directory=directory)


def _taint(directory: Path, session: str = "sess-1") -> FlowTaint:
    return marker_state(directory, CLIENT, session)


def _files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir()) if directory.exists() else []


def _policy(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_default_tool_list_matches_the_policy_default() -> None:
    assert PolicyDefaults().hook_taint_tools == DEFAULT_TAINT_TOOLS == ("WebFetch", "WebSearch")


@pytest.mark.parametrize("tool", ["WebFetch", "WebSearch"])
def test_a_listed_tool_creates_the_session_marker(
    directory: Path, tool: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(directory, _payload(tool)) == 0
    assert _files(directory) == [marker_name(CLIENT, "sess-1")]
    assert (directory / marker_name(CLIENT, "sess-1")).read_bytes() == b""
    assert _taint(directory) is FlowTaint.SESSION
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_a_proxy_of_the_session_sees_the_hook_taint(directory: Path) -> None:
    _run(directory, _payload())
    state = LocalFlowState("sess-1", directory=directory)
    assert state.assess(CTX).state is FlowTaint.SESSION
    assert LocalFlowState("sess-2", directory=directory).assess(CTX).state is FlowTaint.CLEAN


def test_a_repeated_hook_keeps_the_one_marker(directory: Path) -> None:
    for _ in range(3):
        assert _run(directory, _payload()) == 0
    assert _files(directory) == [marker_name(CLIENT, "sess-1")]


@pytest.mark.parametrize("tool", ["Bash", "Read", "webfetch", "mcp__web__fetch", ""])
def test_an_unlisted_tool_is_ignored(directory: Path, tool: str) -> None:
    assert _run(directory, _payload(tool)) == 0
    assert _files(directory) == []


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"null",
        b'"WebFetch"',
        b"{}",
        json.dumps({"session_id": "s"}).encode(),
        json.dumps({"tool_name": "WebFetch"}).encode(),
        _payload(session_id=""),
        _payload(session_id=7),
        _payload(session_id=None),
        _payload(session_id="x" * 257),
        _payload(session_id="bad\x00id"),
        _payload(tool_name=["WebFetch"]),
        _payload(tool_name=None),
        _payload(hook_event_name="UserPromptSubmit"),
        _payload(hook_event_name="PreToolUse"),
        b" " * (MAX_HOOK_INPUT_BYTES + 1),
        _payload(tool_response="x" * MAX_HOOK_INPUT_BYTES),
    ],
)
def test_bad_input_creates_nothing_and_still_exits_zero(
    directory: Path, data: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(directory, data) == 0
    assert _files(directory) == []
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_a_missing_event_name_is_accepted_like_the_prompt_hook(directory: Path) -> None:
    payload = json.dumps({"session_id": "sess-1", "tool_name": "WebSearch"}).encode()
    assert _run(directory, payload) == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_an_unsupported_client_does_nothing(directory: Path) -> None:
    assert _run(directory, _payload(), client="codex") == 0
    assert _files(directory) == []


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["post-tool"],
        ["post-tool", "--client"],
        ["post-tool", "claude-code"],
        ["post-tool", "--client", "claude-code", "--extra"],
        ["post-tool", "--client", "claude-code", "--policy"],
        ["post-tool", "--client", "claude-code", "--other", "x"],
        ["post-tool", "--policy", "p", "--client", "claude-code"],
        ["unknown", "--client", "claude-code"],
    ],
)
def test_malformed_arguments_do_nothing(directory: Path, argv: list[str]) -> None:
    assert run_hook_command(argv, io.BytesIO(_payload()), directory=directory) == 0
    assert _files(directory) == []
    assert run_hook_command(["post-tool", "--client", CLIENT], None, directory=directory) == 0


def test_the_equals_forms_are_accepted(directory: Path, tmp_path: Path) -> None:
    policy = _policy(tmp_path, '[defaults]\nhook_taint_tools = ["Bash"]\n')
    argv = ["post-tool", f"--client={CLIENT}", f"--policy={policy}"]
    assert run_hook_command(argv, io.BytesIO(_payload("Bash")), directory=directory) == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_the_policy_list_replaces_the_default(directory: Path, tmp_path: Path) -> None:
    policy = _policy(tmp_path, '[defaults]\nhook_taint_tools = ["Bash"]\n')
    assert _run(directory, _payload("WebFetch"), policy=policy) == 0
    assert _files(directory) == []
    assert _run(directory, _payload("Bash"), policy=policy) == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_an_empty_policy_list_turns_the_hook_off(directory: Path, tmp_path: Path) -> None:
    policy = _policy(tmp_path, "[defaults]\nhook_taint_tools = []\n")
    assert _run(directory, _payload("WebFetch"), policy=policy) == 0
    assert _files(directory) == []


@pytest.mark.parametrize(
    "body",
    [
        "",
        "[defaults]\n",
        "this is = = not toml",
        '[defaults]\nhook_taint_tools = "WebFetch"\n',
        "[defaults]\nhook_taint_tools = [1, 2]\n",
        '[defaults]\nhook_taint_tools = ["bad name!"]\n',
        "defaults = 3\n",
    ],
)
def test_an_unusable_policy_falls_back_to_the_default_list(
    directory: Path, tmp_path: Path, body: str
) -> None:
    policy = _policy(tmp_path, body)
    assert _run(directory, _payload("Bash"), policy=policy) == 0
    assert _files(directory) == []
    assert _run(directory, _payload("WebSearch"), policy=policy) == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_a_missing_policy_file_falls_back_to_the_default_list(
    directory: Path, tmp_path: Path
) -> None:
    assert _run(directory, _payload("WebFetch"), policy=tmp_path / "nope.toml") == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_without_policy_argument_the_user_policy_file_is_read(
    directory: Path, user_config: Path
) -> None:
    user_config.mkdir()
    (user_config / "policy.toml").write_text(
        '[defaults]\nhook_taint_tools = ["Read"]\n', encoding="utf-8"
    )
    assert _run(directory, _payload("WebFetch")) == 0
    assert _files(directory) == []
    assert _run(directory, _payload("Read")) == 0
    assert _taint(directory) is FlowTaint.SESSION


def test_a_state_directory_that_cannot_be_used_still_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = tmp_path / "intent"
    blocker.write_bytes(b"")
    assert _run(blocker, _payload()) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_only_the_tool_name_and_session_are_used(directory: Path) -> None:
    data = _payload(tool_response={"content": "SECRET-PAGE-TEXT"}, tool_input={"q": "SECRET-Q"})
    assert run_post_tool_hook(io.BytesIO(data), directory=directory) == 0
    for path in directory.iterdir():
        assert path.read_bytes() == b""
        assert "SECRET" not in path.name
        assert "WebFetch" not in path.name
        assert "sess-1" not in path.name


def test_the_user_prompt_hook_is_unchanged(directory: Path) -> None:
    argv = ["user-prompt", "--client", CLIENT, "--policy", "p"]
    assert run_hook_command(argv, io.BytesIO(b"{}"), directory=directory) == 0
    assert _files(directory) == []
