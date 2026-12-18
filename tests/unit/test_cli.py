"""Behavior of the command line interface surface (Phase 2 contract, ADR-0006)."""

import asyncio
import io
import json
import logging
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

import platformdirs
import pytest

import mcp_security_proxy
from mcp_security_proxy import cli, session
from mcp_security_proxy.cli import EXIT_USAGE, RunOptions, main
from mcp_security_proxy.core import (
    DefenseMode,
    IntentSettings,
    IntentState,
    ToolCall,
    ToolDescriptor,
    Verdict,
)
from mcp_security_proxy.marking import SpotlightMarker


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"mcp-security-proxy {mcp_security_proxy.__version__}\n"
    assert captured.out.removeprefix("mcp-security-proxy ").strip() == version("mcp-security-proxy")
    assert mcp_security_proxy.__version__ == version("mcp-security-proxy")
    assert captured.err == ""


def test_help_lists_commands_and_marks_no_stubs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()

    def line_for(command: str) -> str:
        return next(line for line in lines if line.strip().startswith(command + " "))

    for command in ("run", "policy", "discover", "protect", "restore", "status"):
        assert "(not implemented yet)" not in line_for(command)
    assert captured.err == ""


def test_no_args_prints_help_and_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("usage: mcp-security-proxy")
    commands = "{run,policy,guard,approve,mode,hook,tools,discover,protect,restore,status}"
    assert commands in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["discover"], {"project": None}),
        (["discover", "--project", "p"], {"project": Path("p")}),
        (["protect", "--dry-run"], {"project": None, "dry_run": True}),
        (
            ["restore", "a", "b", "--force", "--dry-run"],
            {"server_ids": ["a", "b"], "force": True, "dry_run": True, "whole_file": False},
        ),
        (
            ["restore", "--backup", "20261129T101500Z-3f9c2a1b", "--whole-file"],
            {"server_ids": [], "backup": "20261129T101500Z-3f9c2a1b", "whole_file": True},
        ),
        (["status"], {"project": None}),
        (["status", "--project", "p"], {"project": Path("p")}),
    ],
)
def test_onboarding_commands_dispatch_to_clients_ui(
    argv: list[str], expected: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_security_proxy.clients import ui

    seen: list[tuple[Any, Any]] = []

    def fake_run(parsed: Any, hooks: Any) -> int:
        seen.append((parsed, hooks))
        return 7

    monkeypatch.setattr(ui, "run_command", fake_run)
    assert main(argv) == 7
    parsed, hooks = seen[0]
    assert parsed.command == argv[0]
    for name, value in expected.items():
        assert getattr(parsed, name) == value
    assert hooks.policy_path == cli._default_policy_path()
    assert hooks.tool_version == mcp_security_proxy.__version__
    assert hooks.status is not None


def test_status_hooks_report_the_approval_mode_and_reject_an_invalid_policy(
    tmp_path: Path,
) -> None:
    hooks = cli._client_hooks().status
    assert hooks is not None
    with_mode = tmp_path / "mode.toml"
    with_mode.write_text('version = 1\n[approval]\nmode = "terminal-only"\n', encoding="utf-8")
    without = tmp_path / "plain.toml"
    without.write_text("version = 1\n", encoding="utf-8")
    broken = tmp_path / "broken.toml"
    broken.write_text("version = [\n", encoding="utf-8")

    assert hooks.check_policy(with_mode).approval_mode == "terminal-only"
    assert hooks.check_policy(without).approval_mode is None
    with pytest.raises(ValueError, match="Invalid policy"):
        hooks.check_policy(broken)


def test_status_hooks_summarise_seven_days_of_events(tmp_path: Path) -> None:
    hooks = cli._client_hooks().status
    assert hooks is not None
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    day = tmp_path / "2026-11-29"
    day.mkdir()
    event = {
        "timestamp": "2026-11-29T11:00:00+00:00",
        "event_type": "call_checked",
        "server_id": "gh",
        "verdict": "block",
        "reason_codes": ["policy.no_rule"],
    }
    old = {**event, "timestamp": "2026-11-22T11:00:00+00:00"}
    (day / "s.jsonl").write_text(f"{json.dumps(event)}\n{json.dumps(old)}\n", "utf-8")

    summary = hooks.summarise_events(tmp_path, now)

    assert [(s.server_id, s.blocks) for s in summary.servers] == [("gh", 1)]


@pytest.mark.parametrize("command", ["protect", "restore"])
def test_onboarding_has_no_yes_flag(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    # Consent cannot be skipped by a flag (ADR-0016 decision 5, Phase 5 plan 4.7).
    for flag in ("--yes", "-y"):
        with pytest.raises(SystemExit) as exc_info:
            main([command, flag])
        assert exc_info.value.code == EXIT_USAGE
    assert "unrecognized arguments" in capsys.readouterr().err


def test_client_policy_hooks_check_the_starter_and_files(tmp_path: Path) -> None:
    hooks = cli._client_hooks().policy
    check = hooks.check_text(hooks.render_starter(["gh", "docs"]))
    assert check.approval is True
    assert check.ruled_ids == frozenset()
    ruled = tmp_path / "ruled.toml"
    ruled.write_text(
        'version = 1\n[[rules]]\nid = "r"\nserver = "gh"\ntool = "t"\n'
        'impact = "read"\naction = "allow"\n',
        "utf-8",
    )
    file_check = hooks.check_file(ruled)
    assert file_check.ruled_ids == frozenset({"gh"})
    assert file_check.approval is False
    bad = tmp_path / "bad.toml"
    bad.write_text("version = 2\n", "utf-8")
    with pytest.raises(ValueError, match="version"):
        hooks.check_file(bad)


def test_unknown_command_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["unknown"])
    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "invalid choice" in captured.err
    assert captured.out == ""


# --------------------------------------------------------------------------- run


@pytest.fixture
def captured_run(monkeypatch: pytest.MonkeyPatch) -> list[RunOptions]:
    """Replace the run handler and record what it receives."""
    calls: list[RunOptions] = []

    def fake(options: RunOptions) -> int:
        calls.append(options)
        return 0

    monkeypatch.setattr(cli, "_run_command", fake)
    return calls


def test_run_parses_options_and_upstream(
    captured_run: list[RunOptions], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = [
        "run",
        "--server-id",
        "fs.local-1",
        "--policy",
        "p.toml",
        "--mode",
        "none",
        "--events",
        "e.jsonl",
        "--pins",
        "pins.json",
        "--inspections",
        "inspections.json",
        "--",
        "python",
        "server.py",
        "--flag",
        "--",
        "x",
    ]
    assert main(argv) == 0
    assert captured_run == [
        RunOptions(
            server_id="fs.local-1",
            policy=Path("p.toml"),
            mode=DefenseMode.NONE,
            events=Path("e.jsonl"),
            pins=Path("pins.json"),
            upstream=("python", "server.py", "--flag", "--", "x"),
            inspections=Path("inspections.json"),
        )
    ]
    assert capsys.readouterr().out == ""


def test_run_defaults(captured_run: list[RunOptions]) -> None:
    assert main(["run", "--server-id", "fs", "--", "srv"]) == 0
    (options,) = captured_run
    assert options.mode is DefenseMode.DETERMINISTIC
    assert options.policy is None
    assert options.events is None
    assert options.pins is None
    assert options.inspections is None
    assert options.models_dir is None
    assert options.upstream == ("srv",)


def test_run_parses_models_dir(captured_run: list[RunOptions]) -> None:
    assert main(["run", "--server-id", "fs", "--models-dir", "models", "--", "srv"]) == 0
    (options,) = captured_run
    assert options.models_dir == Path("models")
    assert options.upstream == ("srv",)


def test_run_help_documents_models_dir(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["run", "--help"])
    assert raised.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "[--models-dir PATH]" in out
    assert "registered file hashes are still verified on start" in out


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "--server-id", "fs"],
        ["run", "--server-id", "fs", "--"],
        ["run", "--server-id", "fs", "srv"],
    ],
)
def test_run_requires_upstream_after_double_dash(
    argv: list[str], captured_run: list[RunOptions], capsys: pytest.CaptureFixture[str]
) -> None:
    if "srv" in argv:
        # A bare positional before '--' is not a known argument.
        with pytest.raises(SystemExit) as exc_info:
            main(argv)
        assert exc_info.value.code == EXIT_USAGE
    else:
        assert main(argv) == EXIT_USAGE
        assert "upstream command must follow '--'" in capsys.readouterr().err
    assert captured_run == []


def test_run_requires_server_id(
    captured_run: list[RunOptions], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["run", "--", "srv"])
    assert exc_info.value.code == EXIT_USAGE
    assert "--server-id" in capsys.readouterr().err
    assert captured_run == []


@pytest.mark.parametrize("server_id", ["", "-x", ".x", "a b", "a/b", "x" * 65, "fs\n", "é"])
def test_run_rejects_invalid_server_id(
    server_id: str, captured_run: list[RunOptions], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["run", f"--server-id={server_id}", "--", "srv"])
    assert exc_info.value.code == EXIT_USAGE
    err = capsys.readouterr().err
    assert "invalid server ID" in err
    assert captured_run == []


def test_run_rejects_unknown_mode(captured_run: list[RunOptions]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["run", "--server-id", "fs", "--mode", "paranoid", "--", "srv"])
    assert exc_info.value.code == EXIT_USAGE
    assert captured_run == []


# --------------------------------------------------------------------------- run startup (P2-03)

VALID_POLICY = """
version = 1

[[servers]]
id = "fs"
trust = "trusted"

[[rules]]
id = "read"
server = "fs"
tool = "read_file"
impact = "read"
action = "allow"

[[rules]]
id = "no-delete"
server = "fs"
tool = "delete_*"
impact = "high_impact"
action = "block"
"""


PROBE = (
    ToolDescriptor(server_id="fs", name="read_file"),
    ToolDescriptor(server_id="fs", name="delete_all"),
)


@pytest.fixture
def transport_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the transport entry point; record its arguments instead of serving stdio.

    While "serving", the fake checks ``PROBE`` through the pipeline it was given, so tests can
    see which policy, pin store and event sink the command wired in.
    """
    calls: list[dict[str, Any]] = []

    def fake_run_stdio(**kwargs: Any) -> int:
        checked = asyncio.run(kwargs["pipeline"].check_tools(PROBE, kwargs["ctx"]))
        calls.append({**kwargs, "probe": [decision.verdict for _, decision in checked]})
        return 0

    monkeypatch.setattr(cli, "run_stdio", fake_run_stdio)
    return calls


def _run_argv(tmp_path: Path, *extra: str) -> list[str]:
    return [
        "run",
        "--server-id",
        "fs",
        "--events",
        str(tmp_path / "events.jsonl"),
        "--pins",
        str(tmp_path / "pins.json"),
        "--inspections",
        str(tmp_path / "inspections.json"),
        *extra,
        "--",
        "never-launched-upstream",
    ]


def test_run_with_missing_policy_fails_closed_before_starting(
    tmp_path: Path, transport_calls: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.toml"
    assert main(_run_argv(tmp_path, "--policy", str(missing))) == EXIT_USAGE == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"mcp-security-proxy run: Cannot read policy: {missing}\n"
    assert transport_calls == []  # the upstream is never launched
    assert not (tmp_path / "pins.json").exists()
    assert not (tmp_path / "events.jsonl").exists()


def test_run_with_invalid_policy_fails_closed_before_starting(
    tmp_path: Path, transport_calls: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text('version = 1\n[[rules]]\nid = "SENTINEL_RULE"\n', encoding="utf-8")
    assert main(_run_argv(tmp_path, "--policy", str(policy))) == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert len(captured.err.splitlines()) == 1
    assert captured.err.startswith("mcp-security-proxy run: Invalid policy schema at: ")
    assert "SENTINEL_RULE" not in captured.err
    assert transport_calls == []


def test_run_uses_the_default_policy_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transport_calls: list[dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected = platformdirs.user_config_path("mcp-security-proxy", appauthor=False) / "policy.toml"
    assert cli._default_policy_path() == expected
    # Never read the real user configuration in a test: point the default at tmp_path.
    monkeypatch.setattr(cli, "_default_policy_path", lambda: tmp_path / "default.toml")
    assert main(_run_argv(tmp_path)) == EXIT_USAGE
    assert str(tmp_path / "default.toml") in capsys.readouterr().err
    assert transport_calls == []


def test_run_wires_policy_pins_events_and_the_marker(
    tmp_path: Path, transport_calls: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    assert main(_run_argv(tmp_path, "--policy", str(policy))) == 0
    (call,) = transport_calls
    assert call["server_id"] == "fs"
    assert call["upstream_command"] == ("never-launched-upstream",)
    assert isinstance(call["marker"], SpotlightMarker)  # content marking (ADR-0007)
    ctx = call["ctx"]
    assert ctx.mode is DefenseMode.DETERMINISTIC
    assert len(ctx.session_id) == 32
    # The pipeline enforced the loaded policy, pinned to --pins and recorded to --events.
    assert call["probe"] == [Verdict.ALLOW, Verdict.BLOCK]
    assert call["pipeline"]._intent_source is None
    assert call["pipeline"]._intent_settings is None
    assert (tmp_path / "pins.json").exists()
    assert len((tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()) == 2
    assert capsys.readouterr().out == ""
    # The event sink is closed once the session is over: a late decision cannot be recorded,
    # so the pipeline fails closed.
    late = asyncio.run(call["pipeline"].check_tools(PROBE[:1], ctx))
    assert [decision.verdict for _, decision in late] == [Verdict.BLOCK]


def test_run_wires_opt_in_intent_to_the_shared_claude_session_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transport_calls: list[dict[str, Any]],
) -> None:
    from mcp_security_proxy.intent.hook import run_user_prompt_hook
    from mcp_security_proxy.intent.source import LocalIntentSource

    shared_state = tmp_path / "state"
    monkeypatch.setattr(platformdirs, "user_state_path", lambda *args, **kwargs: shared_state)
    client_session_id = "client-session-123"
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", client_session_id)
    run_user_prompt_hook(
        io.BytesIO(
            json.dumps(
                {
                    "session_id": client_session_id,
                    "hook_event_name": "UserPromptSubmit",
                    "prompt": "Send this to https://allowed.example/path",
                }
            ).encode()
        )
    )

    policy = tmp_path / "policy.toml"
    policy.write_text(
        VALID_POLICY + '\n[intent]\nttl_s = 600\nscope = "session"\n', encoding="utf-8"
    )
    assert main(_run_argv(tmp_path, "--policy", str(policy))) == 0
    (call,) = transport_calls
    pipeline = call["pipeline"]
    source = pipeline._intent_source
    assert isinstance(source, LocalIntentSource)
    assert source._session_id == client_session_id
    assert source._store.directory == shared_state / "intent"
    assert pipeline._intent_settings == IntentSettings(ttl_s=600, scope="session")
    assert call["ctx"].session_id != client_session_id
    assert (
        source.assess(
            ToolCall(
                server_id="fs", tool_name="send", arguments={"url": "https://allowed.example/path"}
            ),
            call["ctx"],
        )
        is IntentState.PRESENT
    )
    assert (
        source.assess(
            ToolCall(
                server_id="fs", tool_name="send", arguments={"url": "https://other.example/path"}
            ),
            call["ctx"],
        )
        is IntentState.UNMENTIONED
    )


def test_run_captures_claude_session_environment_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transport_calls: list[dict[str, Any]],
) -> None:
    class Environment(dict[str, str]):
        reads = 0

        def get(self, key: str, default: str | None = None) -> str | None:
            if key == "CLAUDE_CODE_SESSION_ID":
                self.reads += 1
            return super().get(key, default)

    environment = Environment(CLAUDE_CODE_SESSION_ID="captured-once")
    monkeypatch.setattr(session.os, "environ", environment)
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY + "\n[intent]\n", encoding="utf-8")
    assert main(_run_argv(tmp_path, "--policy", str(policy))) == 0
    assert environment.reads == 1
    (call,) = transport_calls
    assert call["pipeline"]._intent_source._session_id == "captured-once"


def test_run_returns_the_transport_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    monkeypatch.setattr(cli, "run_stdio", lambda **kwargs: 1)
    assert main(_run_argv(tmp_path, "--policy", str(policy))) == 1


def test_run_mode_none_needs_no_policy_and_never_touches_the_pin_store(
    tmp_path: Path, transport_calls: list[dict[str, Any]]
) -> None:
    argv = _run_argv(tmp_path, "--mode", "none", "--policy", str(tmp_path / "missing.toml"))
    assert main(argv) == 0
    (call,) = transport_calls
    assert call["ctx"].mode is DefenseMode.NONE
    assert call["marker"] is None  # no marking in mode none (ADR-0006 §7)
    assert call["probe"] == [Verdict.ALLOW, Verdict.ALLOW]
    assert not (tmp_path / "pins.json").exists()
    assert (tmp_path / "events.jsonl").exists()  # events are still recorded in mode none


# --------------------------------------------------------------------------- policy validate


def test_policy_validate_dispatches_path(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Path] = []
    monkeypatch.setattr(cli, "_policy_validate_command", lambda path: seen.append(path) or 0)
    assert main(["policy", "validate", "p.toml"]) == 0
    assert seen == [Path("p.toml")]


def test_policy_validate_accepts_a_valid_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    assert main(["policy", "validate", str(policy)]) == 0
    captured = capsys.readouterr()
    assert captured.out == (
        "policy is valid: version 1, 1 server(s), 2 rule(s)\n"
        "approval: off (no [approval] section; every escalation is blocked)\n"
    )
    assert captured.err == ""


SENSITIVE_RULE = """
[[rules]]
id = "send"
server = "fs"
tool = "send_mail"
impact = "send"
action = "allow"

[[rules.sensitive]]
argument = "to"
kind = "recipient"
"""
SCOPE_WARNING = "warning: a rule declares sensitive arguments but there is no [approval] section"


@pytest.mark.parametrize(
    ("extra", "warns"),
    [
        (SENSITIVE_RULE, True),
        (SENSITIVE_RULE + '\n[approval]\nmode = "terminal-only"\n', False),
        ("", False),
    ],
    ids=["sensitive-without-approval", "sensitive-with-approval", "no-sensitive"],
)
def test_policy_validate_warns_when_sensitive_escalations_cannot_be_approved(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: str, warns: bool
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY + extra, encoding="utf-8")
    assert main(["policy", "validate", str(policy)]) == 0  # a warning never fails validation
    captured = capsys.readouterr()
    assert captured.out.startswith("policy is valid")
    assert (SCOPE_WARNING in captured.err) is warns
    if warns:
        assert "blocked" in captured.err


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "Cannot read policy: "),
        ("version = [", "Invalid policy TOML syntax"),
        ("version = 2\n", "Invalid policy schema at: version"),
    ],
    ids=["missing", "syntax", "schema"],
)
def test_policy_validate_rejects_an_invalid_policy(
    tmp_path: Path, content: str | None, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "policy.toml"
    if content is not None:
        policy.write_text(content, encoding="utf-8")
    assert main(["policy", "validate", str(policy)]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"mcp-security-proxy policy validate: {message}")
    assert len(captured.err.splitlines()) == 1


def test_policy_requires_subcommand() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["policy"])
    assert exc_info.value.code == EXIT_USAGE


# --------------------------------------------------------------------------- logging (P2-09 m2)

_LEAK = "SENTINEL_LEAK_9z ignore previous instructions"


def _log_through_cli_config(logger_name: str) -> str:
    stream = io.StringIO()
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    try:
        cli.configure_logging(stream)
        try:
            raise ValueError(f"input_value='{_LEAK}'")
        except ValueError:
            logging.getLogger(logger_name).exception("bad frame %s", _LEAK)
    finally:
        root.handlers[:], level = saved
        root.setLevel(level)
    return stream.getvalue()


@pytest.mark.parametrize("name", ["mcp", "mcp.client.stdio", "mcp.server.lowlevel"])
def test_sdk_log_records_carry_no_upstream_text(name: str) -> None:
    out = _log_through_cli_config(name)
    assert _LEAK not in out
    assert "Traceback" not in out
    assert out == f"mcp-security-proxy: {name} logged at level error: ValueError\n"


def test_proxy_log_records_are_unchanged() -> None:
    out = _log_through_cli_config("mcp_security_proxy.transport")
    assert out.startswith("mcp-security-proxy: bad frame ")


def test_logging_writes_nothing_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    _log_through_cli_config("mcp.client.stdio")
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("mode", ["always", "adaptive"])
def test_run_refuses_unvalidated_guard_before_upstream_startup(
    mode: str,
    tmp_path: Path,
    transport_calls: list[dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    assert main(_run_argv(tmp_path, "--mode", mode, "--policy", str(policy))) == EXIT_USAGE
    assert capsys.readouterr().err == (
        "mcp-security-proxy run: local guard is unavailable; run guard doctor\n"
    )
    assert transport_calls == []
    assert not (tmp_path / "pins.json").exists()
    assert not (tmp_path / "events.jsonl").exists()


@pytest.mark.parametrize("mode", ["always", "adaptive"])
def test_run_wires_guard_and_starts_background_warmup(mode, tmp_path, monkeypatch, capsys):
    from mcp_security_proxy.guard import REGISTRY, StubGuard
    from mcp_security_proxy.router import AdaptiveRouter

    class StartedStub(StubGuard):
        profile = REGISTRY.get(None).profile
        started = False
        closed = False

        def start(self):
            self.started = True

        def close(self, timeout=None):
            self.closed = True

    stub = StartedStub()
    seen = []
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY + '\n[guard]\nnon_text = "forward"\n', encoding="utf-8")

    def opened(settings):
        seen.append(settings)
        return stub

    monkeypatch.setattr(session, "open_guard", opened)

    def run(**kwargs):
        pipeline = kwargs["pipeline"]
        assert stub.started
        assert not stub.closed
        assert not stub.calls  # no readiness wait or inference in startup
        assert pipeline._guard is stub
        assert pipeline.guard_settings.non_text == "forward"
        assert pipeline._inspection_store.path == tmp_path / "inspections.json"
        assert (
            isinstance(pipeline._router, AdaptiveRouter)
            if mode == "adaptive"
            else pipeline._router is None
        )
        assert pipeline._thresholds == stub.profile.default_thresholds
        return 1

    monkeypatch.setattr(cli, "run_stdio", run)
    assert main(_run_argv(tmp_path, "--mode", mode, "--policy", str(policy))) == 1
    assert len(seen) == 1
    assert stub.closed
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("error_type", ["RegistryError", "ArtifactError"])
def test_run_guard_static_failure_is_one_fixed_line(
    tmp_path, monkeypatch, transport_calls, capsys, error_type
):
    import mcp_security_proxy.guard as guard_module

    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")

    def failed(settings):
        raise getattr(guard_module, error_type)("PRIVATE-GUARD-ERROR")

    monkeypatch.setattr(session, "open_guard", failed)
    assert main(_run_argv(tmp_path, "--mode", "always", "--policy", str(policy))) == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "mcp-security-proxy run: local guard is unavailable; run guard doctor\n"
    assert not transport_calls
    assert not (tmp_path / "events.jsonl").exists()


@pytest.mark.parametrize("kind", ["corrupt", "directory"])
def test_run_refuses_bad_inspections_before_opening_guard(
    tmp_path, monkeypatch, transport_calls, capsys, kind
):
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    path = tmp_path / "inspections.json"
    if kind == "corrupt":
        path.write_text("PRIVATE-CORRUPT-RECORD", encoding="utf-8")
    else:
        path.mkdir()

    def forbidden(settings):
        pytest.fail("must validate records before opening guard")

    monkeypatch.setattr(session, "open_guard", forbidden)
    assert main(_run_argv(tmp_path, "--mode", "always", "--policy", str(policy))) == EXIT_USAGE
    assert (
        capsys.readouterr().err == "mcp-security-proxy run: cannot read tool inspection records\n"
    )
    assert not transport_calls


@pytest.mark.parametrize("given", [None, "models"], ids=["absent", "given"])
def test_run_passes_models_dir_to_build_session(tmp_path, monkeypatch, transport_calls, given):
    seen: list[dict[str, Any]] = []

    def fake_build_session(options, **kwargs):
        seen.append(kwargs)
        raise session.SessionError("stop before anything starts")

    monkeypatch.setattr(cli, "build_session", fake_build_session)
    extra = ("--models-dir", str(tmp_path / given)) if given else ()
    assert main(_run_argv(tmp_path, "--mode", "always", *extra)) == EXIT_USAGE
    (kwargs,) = seen
    assert kwargs["models_dir"] == (tmp_path / given if given else None)
    assert not transport_calls


def test_run_models_dir_reaches_the_guard_and_keeps_its_static_checks(
    tmp_path, monkeypatch, transport_calls, capsys
):
    import mcp_security_proxy.guard as guard_module

    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY, encoding="utf-8")
    seen: list[Path] = []

    def opened(settings, *, models_dir):
        seen.append(models_dir)  # the real open_guard verifies the files and hashes here
        raise guard_module.ArtifactError("PRIVATE-HASH-MISMATCH")

    monkeypatch.setattr(session, "open_guard", opened)
    models = tmp_path / "models"
    argv = _run_argv(tmp_path, "--mode", "adaptive", "--policy", str(policy), "--models-dir")
    argv.insert(argv.index("--models-dir") + 1, str(models))
    assert main(argv) == EXIT_USAGE
    assert seen == [models]
    assert capsys.readouterr().err == (
        "mcp-security-proxy run: local guard is unavailable; run guard doctor\n"
    )
    assert not transport_calls


def test_policy_validate_prints_guard_summary(tmp_path, capsys):
    policy = tmp_path / "policy.toml"
    policy.write_text(VALID_POLICY + '\n[guard]\noversize = "withhold"\n', encoding="utf-8")
    assert main(["policy", "validate", str(policy)]) == 0
    assert capsys.readouterr().out.splitlines()[1] == (
        "guard: profile=registry default, oversize=withhold, non_text=withhold; "
        "thresholds provisional"
    )
