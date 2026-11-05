"""Behavior of the Phase 0 command line interface."""

from importlib.metadata import version

import pytest

import mcp_security_proxy
from mcp_security_proxy.cli import EXIT_NOT_IMPLEMENTED, main


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"mcp-security-proxy {mcp_security_proxy.__version__}\n"
    assert captured.out.removeprefix("mcp-security-proxy ").strip() == version("mcp-security-proxy")
    assert mcp_security_proxy.__version__ == version("mcp-security-proxy")
    assert captured.err == ""


def test_help_lists_planned_commands(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    for command in ("run", "discover", "protect", "restore"):
        command_line = next(
            line for line in captured.out.splitlines() if line.strip().startswith(command + " ")
        )
        assert "(not implemented yet)" in command_line
    assert captured.err == ""


def test_no_args_prints_help_and_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("usage: mcp-security-proxy")
    assert "{run,discover,protect,restore}" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize("command", ["run", "discover", "protect", "restore"])
def test_stub_commands_fail_honestly(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([command]) == EXIT_NOT_IMPLEMENTED == 3
    captured = capsys.readouterr()
    assert captured.err == (
        f"mcp-security-proxy {command}: not implemented yet (planned for a later phase)\n"
    )
    assert captured.out == ""


@pytest.mark.parametrize(
    "trailing", [["--", "some-server", "--flag"], ["--flag"], ["some-server", "--flag"]]
)
def test_run_accepts_trailing_args(trailing: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["run", *trailing]) == 3
    captured = capsys.readouterr()
    assert captured.err == (
        "mcp-security-proxy run: not implemented yet (planned for a later phase)\n"
    )
    assert captured.out == ""


def test_unknown_command_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["unknown"])
    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "invalid choice" in captured.err
    assert captured.out == ""
