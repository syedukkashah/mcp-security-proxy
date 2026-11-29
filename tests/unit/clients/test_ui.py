"""``clients.ui``: the terminal prompter, the terminal check and the CLI wiring (ADR-0016)."""

from __future__ import annotations

import io
import os
import subprocess
import sys
from pathlib import Path

import pytest
from clients_support import claude_code_fixture, stdio_server
from test_flow_support import ARG_SECRET, ENV_SECRET, snapshot

from mcp_security_proxy import cli
from mcp_security_proxy.clients import locations, ui
from mcp_security_proxy.clients.state import load_state


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Closed(io.StringIO):
    def isatty(self) -> bool:
        raise ValueError("I/O operation on closed file")


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ("y\n", True),
        ("yes\n", True),
        ("  YES \n", True),
        ("Y\n", True),
        ("\n", False),
        ("n\n", False),
        ("yep\n", False),
        ("", False),  # end of input
    ],
)
def test_terminal_prompter_only_y_or_yes_is_yes(answer: str, expected: bool) -> None:
    out = io.StringIO()
    prompter = ui.TerminalPrompter(io.StringIO(answer), out)
    assert prompter.confirm("Go?") is expected
    assert out.getvalue().startswith("Go? [y/N] ")


def test_is_interactive_needs_both_streams() -> None:
    assert ui.is_interactive(_Terminal(), _Terminal())
    assert not ui.is_interactive(io.StringIO(), _Terminal())
    assert not ui.is_interactive(_Terminal(), io.StringIO())
    assert not ui.is_interactive(_Closed(), _Terminal())


def _parse(*argv: str) -> object:
    return cli._build_parser().parse_args(list(argv))


@pytest.mark.parametrize(
    "argv",
    [
        ("protect",),
        ("restore",),
        ("restore", "gh", "--force"),
        ("restore", "--backup", "20261129T101500Z-3f9c2a1b", "--whole-file"),
    ],
)
def test_writing_without_a_terminal_exits_2_before_anything_runs(
    argv: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_context(*args: object, **kwargs: object) -> None:
        raise AssertionError("nothing may be prepared without a terminal")

    monkeypatch.setattr(ui, "build_context", no_context)
    err = io.StringIO()
    status = ui.run_command(
        _parse(*argv),  # type: ignore[arg-type]
        cli._client_hooks(),
        stdin=io.StringIO("y\n"),
        stdout=_Terminal(),
        stderr=err,
    )
    assert status == 2
    assert "interactive terminal" in err.getvalue()


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (("restore", "--backup", "20261129T101500Z-3f9c2a1b"), "used together"),
        (("restore", "--whole-file"), "used together"),
        (
            ("restore", "gh", "--backup", "20261129T101500Z-3f9c2a1b", "--whole-file"),
            "takes no SERVER_ID",
        ),
    ],
)
def test_restore_option_combinations_are_checked(argv: tuple[str, ...], message: str) -> None:
    err = io.StringIO()
    status = ui.run_command(
        _parse(*argv),  # type: ignore[arg-type]
        cli._client_hooks(),
        stdin=_Terminal(),
        stdout=_Terminal(),
        stderr=err,
    )
    assert status == 2
    assert message in err.getvalue()


def test_project_must_be_a_directory(tmp_path: Path) -> None:
    err = io.StringIO()
    status = ui.run_command(
        _parse("discover", "--project", str(tmp_path / "missing")),  # type: ignore[arg-type]
        cli._client_hooks(),
        stdin=io.StringIO(),
        stdout=io.StringIO(),
        stderr=err,
    )
    assert status == 2
    assert "not a directory" in err.getvalue()


def _isolate(root: Path, monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> None:
    """Point this process's environment and fixed locations at ``root`` only."""
    for name, value in {
        **env,
        "CLAUDE_CONFIG_DIR": env["HOME"],
        "CODEX_HOME": str(root / "codex-home"),
        "GEMINI_CLI_HOME": env["HOME"],
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(root / "gemini-system" / "settings.json"),
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(root / "gemini-system" / "defaults.json"),
        "PROGRAMDATA": str(root / "programdata"),
        "ProgramFiles": str(root / "programfiles"),
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(locations, "claude_code_managed_files", lambda env, os_family: [])
    monkeypatch.setattr(ui, "data_root", lambda: root / "data" / "clients")
    monkeypatch.setattr(cli, "_default_policy_path", lambda: root / "config" / "policy.toml")


def test_protect_and_restore_through_run_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    _isolate(tmp_path, monkeypatch, fx.env)
    original = fx.project_file.read_bytes()
    hooks = cli._client_hooks()
    out = _Terminal()

    status = ui.run_command(
        _parse("protect", "--project", str(fx.project)),  # type: ignore[arg-type]
        hooks,
        stdin=_Terminal("y\ny\n"),
        stdout=out,
        stderr=io.StringIO(),
    )

    assert status == 0, out.getvalue()
    assert b"mcp-security-proxy" in fx.project_file.read_bytes()
    assert len(load_state(tmp_path / "data" / "clients").records) == 1
    assert (tmp_path / "config" / "policy.toml").is_file()

    status = ui.run_command(
        _parse("restore", "--project", str(fx.project)),  # type: ignore[arg-type]
        hooks,
        stdin=_Terminal("y\ny\n"),
        stdout=_Terminal(),
        stderr=io.StringIO(),
    )
    assert status == 0
    assert fx.project_file.read_bytes() == original


# --- subprocesses: no terminal at all ------------------------------------------------------------

# Runs the real CLI in a child process with this test's root as every location: the fixed
# managed path, the data root and the default policy path are pointed into it before ``main``.
_BOOTSTRAP = """
import sys
from pathlib import Path
from mcp_security_proxy import cli
from mcp_security_proxy.clients import locations, ui
root = Path(sys.argv[1])
locations.claude_code_managed_files = lambda env, os_family: []
ui.data_root = lambda: root / "data" / "clients"
cli._default_policy_path = lambda: root / "config" / "policy.toml"
raise SystemExit(cli.main(sys.argv[2:]))
"""


def _child(root: Path, env: dict[str, str], *argv: str) -> subprocess.CompletedProcess[str]:
    child_env = {
        **os.environ,
        **env,
        "CLAUDE_CONFIG_DIR": env["HOME"],
        "CODEX_HOME": str(root / "codex-home"),
        "GEMINI_CLI_HOME": env["HOME"],
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(root / "gemini-system" / "settings.json"),
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(root / "gemini-system" / "defaults.json"),
        "PROGRAMDATA": str(root / "programdata"),
        "ProgramFiles": str(root / "programfiles"),
        "PYTHONIOENCODING": "utf-8",
    }
    return subprocess.run(  # noqa: S603 (this interpreter, a fixed script)
        [sys.executable, "-c", _BOOTSTRAP, str(root), *argv],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=child_env,
        timeout=120,
        check=False,
    )


def _secret_fixture(root: Path) -> tuple[Path, dict[str, str]]:
    fx = claude_code_fixture(
        root,
        project_servers={
            "gh": stdio_server("npx", ["--token", ARG_SECRET], {"TOKEN": ENV_SECRET}),
        },
    )
    return fx.project, fx.env


@pytest.mark.parametrize("command", ["protect", "restore"])
def test_no_terminal_exits_2_and_creates_nothing_subprocess(tmp_path: Path, command: str) -> None:
    project, env = _secret_fixture(tmp_path)
    before = snapshot(tmp_path)

    result = _child(tmp_path, env, command, "--project", str(project))

    assert result.returncode == 2, result.stderr
    assert "interactive terminal" in result.stderr
    assert result.stdout == ""
    assert snapshot(tmp_path) == before
    assert not (tmp_path / "data").exists()
    assert not (tmp_path / "config").exists()


def test_dry_run_works_without_a_terminal_subprocess(tmp_path: Path) -> None:
    project, env = _secret_fixture(tmp_path)
    before = snapshot(tmp_path)

    result = _child(tmp_path, env, "protect", "--dry-run", "--project", str(project))

    assert result.returncode == 0, result.stderr
    assert "Dry run: nothing was written." in result.stdout
    assert '"--server-id",' in result.stdout
    for secret in (ENV_SECRET, ARG_SECRET):
        assert secret not in result.stdout + result.stderr
    assert snapshot(tmp_path) == before
    assert not (tmp_path / "data").exists()


def test_discover_works_without_a_terminal_subprocess(tmp_path: Path) -> None:
    project, env = _secret_fixture(tmp_path)
    before = snapshot(tmp_path)

    result = _child(tmp_path, env, "discover", "--project", str(project))

    assert result.returncode == 0, result.stderr
    assert '"gh"  stdio  unprotected' in result.stdout
    assert ENV_SECRET not in result.stdout
    assert ARG_SECRET not in result.stdout
    assert snapshot(tmp_path) == before
