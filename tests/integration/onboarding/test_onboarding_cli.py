"""The installed console script's ``discover``, ``protect`` and ``restore`` (ADR-0016).

Subprocess tests for what the in-process tests cannot show (Phase 5 plan 4.6, 4.7; section 7,
exit criteria 1 and 2): without a terminal ``protect`` and ``restore`` exit 2 and create or
change nothing (no backup, state, lock or policy); ``--dry-run`` writes nothing and prints no
secret; the parser has no ``--yes``; ``discover`` leaves every fixture byte-identical.

Every client and scope has a fixture in one throwaway root, and the subprocess environment
points every override there (``onboarding_support.Sandbox``), so the proxy's default policy and
data root resolve inside it too. stdin is never a terminal here: it is the null device and
stdout is a pipe.
"""

from __future__ import annotations

import dataclasses
import subprocess
from pathlib import Path

import pytest
from clients_cases import desktop_file
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    http_server,
    json_text,
    stdio_server,
)
from onboarding_support import ConsentPrompter, Sandbox, installed_proxy, leaked
from test_flow_support import (
    ARG_SECRET,
    ENV_SECRET,
    URL_SECRET,
    make_context,
    merged,
    snapshot,
)

from mcp_security_proxy.clients.display import escape
from mcp_security_proxy.clients.flow import EXIT_OK, protect
from mcp_security_proxy.clients.locations import claude_desktop_files, current_os_family
from mcp_security_proxy.clients.state import load_state

pytestmark = pytest.mark.integration

SECRETS = [ENV_SECRET, ARG_SECRET, URL_SECRET]
# One stdio server per client and scope; every name is unique so the output can be checked.
STDIO_NAMES = [
    "cc-user",
    "cc-local",
    "cc-project",
    "desktop",
    "codex-user",
    "codex-project",
    "gemini-user",
    "gemini-project",
    "gemini-system",
]


def _args() -> list[str]:
    return ["-y", "srv", f"--token={ARG_SECRET}", f"https://user:{URL_SECRET}@example.test/mcp"]


def _server() -> dict[str, object]:
    return stdio_server("npx", _args(), {"API_TOKEN": ENV_SECRET})


@dataclasses.dataclass(frozen=True)
class Fixtures:
    sandbox: Sandbox
    project: Path


def _fixtures(tmp_path: Path) -> Fixtures:
    root = tmp_path / "root"
    claude = claude_code_fixture(
        root,
        user_servers={"cc-user": _server()},
        local_servers={"cc-local": _server()},
        project_servers={"cc-project": _server(), "cc-remote": http_server("https://x.test")},
    )
    desktop = desktop_file(root, claude.env)
    desktop.parent.mkdir(parents=True)
    desktop.write_bytes(json_text({"mcpServers": {"desktop": _server()}}).encode("utf-8"))
    codex_server = {"command": "npx", "args": _args(), "env": {"API_TOKEN": ENV_SECRET}}
    codex = codex_fixture(
        root,
        user_servers={"codex-user": codex_server},
        project_servers={"codex-project": codex_server},
    )
    gemini = gemini_fixture(
        root,
        user_servers={"gemini-user": _server()},
        project_servers={"gemini-project": _server()},
        system_servers={"gemini-system": _server()},
    )
    env = merged(claude.env, codex.env, gemini.env)
    return Fixtures(Sandbox.create(root, env), claude.project)


def _listed_names(fx: Fixtures) -> list[str]:
    """The stdio entries the installed CLI reads on this OS.

    Claude Desktop has no Linux location (``locations.claude_desktop_files``), so its fixture
    is listed only where the CLI's own OS family gives it one.
    """
    desktop = bool(claude_desktop_files(fx.sandbox.client_env, current_os_family()))
    return [name for name in STDIO_NAMES if name != "desktop" or desktop]


def _cli(fx: Fixtures, *args: str) -> subprocess.CompletedProcess[str]:
    # The installed console script with fixed arguments, no shell, stdin not a terminal.
    return subprocess.run(  # noqa: S603
        [installed_proxy(), *args, "--project", str(fx.project)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=fx.sandbox.env,
        cwd=fx.project,
        timeout=120,
        check=False,
    )


def _protect_in_process(fx: Fixtures) -> None:
    """Protect every server, as a terminal user answering yes would (same data root)."""
    sandbox = fx.sandbox
    ctx = dataclasses.replace(
        make_context(sandbox.root, sandbox.client_env, fx.project, proxy=installed_proxy()),
        policy_path=sandbox.policy_path,
        data_root=sandbox.data_root,
    )
    prompter = ConsentPrompter(frozenset(STDIO_NAMES))
    assert protect(ctx, prompter, dry_run=False) == EXIT_OK, prompter.text
    assert load_state(sandbox.data_root).records


def _assert_nothing_created(fx: Fixtures) -> None:
    assert not fx.sandbox.data_root.exists()  # no backup, state or lock
    assert not fx.sandbox.policy_path.exists()


@pytest.mark.parametrize("command", [["protect"], ["restore"], ["restore", "--force"]])
def test_without_a_terminal_nothing_is_created(tmp_path: Path, command: list[str]) -> None:
    fx = _fixtures(tmp_path)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, *command)

    assert result.returncode == 2, result.stderr
    assert "interactive terminal" in result.stderr
    assert result.stdout == ""
    assert snapshot(fx.sandbox.root) == before
    _assert_nothing_created(fx)


def test_restore_without_a_terminal_changes_nothing_after_protect(tmp_path: Path) -> None:
    fx = _fixtures(tmp_path)
    _protect_in_process(fx)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, "restore")

    assert result.returncode == 2, result.stderr
    assert snapshot(fx.sandbox.root) == before


def test_protect_dry_run_writes_nothing_and_prints_no_secret(tmp_path: Path) -> None:
    fx = _fixtures(tmp_path)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, "protect", "--dry-run")

    assert result.returncode == 0, result.stderr
    assert snapshot(fx.sandbox.root) == before
    _assert_nothing_created(fx)
    assert "Dry run: nothing was written." in result.stdout
    # Every writable stdio entry the CLI reads is planned; the system one is read-only (4.1).
    listed = _listed_names(fx)
    for name in STDIO_NAMES:
        planned = f'Protect "{name}" as server ID' in result.stdout
        assert planned == (name in listed and name != "gemini-system"), name
    assert leaked(result.stdout + result.stderr, SECRETS) == []


def test_restore_dry_run_writes_nothing_and_prints_no_secret(tmp_path: Path) -> None:
    fx = _fixtures(tmp_path)
    _protect_in_process(fx)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, "restore", "--dry-run")

    assert result.returncode == 0, result.stderr
    assert snapshot(fx.sandbox.root) == before
    assert "cc-user" in result.stdout
    assert leaked(result.stdout + result.stderr, SECRETS) == []


@pytest.mark.parametrize("command", ["protect", "restore", "discover"])
def test_the_parser_rejects_yes(tmp_path: Path, command: str) -> None:
    fx = _fixtures(tmp_path)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, command, "--yes")

    assert result.returncode == 2
    assert "unrecognized arguments: --yes" in result.stderr
    assert snapshot(fx.sandbox.root) == before


def test_discover_leaves_every_fixture_byte_identical(tmp_path: Path) -> None:
    fx = _fixtures(tmp_path)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, "discover")

    assert result.returncode == 0, result.stderr
    assert snapshot(fx.sandbox.root) == before
    _assert_nothing_created(fx)
    for name in [*_listed_names(fx), "cc-remote"]:
        assert f'"{name}"' in result.stdout, name
    assert leaked(result.stdout + result.stderr, SECRETS) == []


def test_protect_says_why_a_file_with_comments_is_not_offered(tmp_path: Path) -> None:
    root = tmp_path / "root"
    gemini = gemini_fixture(root, user_servers={"gemini-user": _server()}, comments=True)
    fx = Fixtures(Sandbox.create(root, gemini.env), gemini.project)
    before = snapshot(fx.sandbox.root)

    result = _cli(fx, "protect", "--dry-run")

    assert result.returncode == 0, result.stderr
    assert snapshot(fx.sandbox.root) == before
    # The skipped file is named (escaped, as every path is), with the reason (plan 4.8).
    lines = [line for line in result.stdout.splitlines() if line.startswith("Not offered:")]
    assert len(lines) == 1, result.stdout
    assert escape(str(gemini.user_file)) in lines[0]
    assert "(not_round_trippable)" in lines[0]
    assert "comments or formatting; it is never written" in lines[0]
    assert leaked(result.stdout + result.stderr, SECRETS) == []
