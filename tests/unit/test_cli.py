"""Behavior of the command line interface surface (Phase 2 contract, ADR-0006)."""

from importlib.metadata import version
from pathlib import Path

import pytest

import mcp_security_proxy
from mcp_security_proxy import cli
from mcp_security_proxy.cli import EXIT_NOT_IMPLEMENTED, EXIT_USAGE, RunOptions, main
from mcp_security_proxy.core import DefenseMode


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"mcp-security-proxy {mcp_security_proxy.__version__}\n"
    assert captured.out.removeprefix("mcp-security-proxy ").strip() == version("mcp-security-proxy")
    assert mcp_security_proxy.__version__ == version("mcp-security-proxy")
    assert captured.err == ""


def test_help_lists_commands_and_marks_stubs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()

    def line_for(command: str) -> str:
        return next(line for line in lines if line.strip().startswith(command + " "))

    for command in ("discover", "protect", "restore"):
        assert "(not implemented yet)" in line_for(command)
    for command in ("run", "policy"):
        assert "(not implemented yet)" not in line_for(command)
    assert captured.err == ""


def test_no_args_prints_help_and_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("usage: mcp-security-proxy")
    assert "{run,policy,discover,protect,restore}" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize("command", ["discover", "protect", "restore"])
def test_stub_commands_fail_honestly(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([command]) == EXIT_NOT_IMPLEMENTED == 3
    captured = capsys.readouterr()
    assert captured.err == (
        f"mcp-security-proxy {command}: not implemented yet (planned for a later phase)\n"
    )
    assert captured.out == ""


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
    assert options.upstream == ("srv",)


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
        main(["run", "--server-id", "fs", "--mode", "adaptive", "--", "srv"])
    assert exc_info.value.code == EXIT_USAGE
    assert captured_run == []


def test_run_stub_is_honest_until_transport_lands(capsys: pytest.CaptureFixture[str]) -> None:
    # Replaced by P2-03; this test is updated with it.
    assert main(["run", "--server-id", "fs", "--", "srv"]) == EXIT_NOT_IMPLEMENTED
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not implemented yet" in captured.err


# --------------------------------------------------------------------------- policy validate


def test_policy_validate_dispatches_path(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Path] = []
    monkeypatch.setattr(cli, "_policy_validate_command", lambda path: seen.append(path) or 0)
    assert main(["policy", "validate", "p.toml"]) == 0
    assert seen == [Path("p.toml")]


def test_policy_requires_subcommand() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["policy"])
    assert exc_info.value.code == EXIT_USAGE
