"""Terminal side of ``discover``, ``protect``, ``restore`` and ``status`` (ADR-0016).

The parsers, the real terminal ``Prompter``, the terminal check and the wiring. This is the one
module of ``clients`` that reads ``os.environ``, calls ``shutil.which`` and asks
``platformdirs``; ``clients.flow`` receives what they return, so tests inject their own.

There is no ``--yes``: writing needs answers typed at an interactive terminal on stdin and
stdout (ADR-0016 decision 5, Phase 5 plan 4.7). ``--dry-run``, ``discover`` and ``status`` work
anywhere.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

import platformdirs

from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.display import escape
from mcp_security_proxy.clients.flow import (
    EXIT_FAILED,
    EXIT_USAGE,
    FlowContext,
    PolicyHooks,
    discover,
    protect,
    restore,
    restore_whole_file,
)
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.locations import OsFamily, current_os_family
from mcp_security_proxy.clients.status import EventDirectory, StatusHooks, status

__all__ = [
    "COMMANDS",
    "CliHooks",
    "TerminalPrompter",
    "add_parsers",
    "build_context",
    "data_root",
    "event_directories",
    "is_interactive",
    "run_command",
]

APP_NAME = "mcp-security-proxy"
COMMANDS = frozenset({"discover", "protect", "restore", "status"})
_EXIT_INTERRUPTED = 130


@dataclass(frozen=True)
class CliHooks:
    """What ``cli`` passes in: policy callbacks, the default policy path, the version, and the
    policy and event callbacks of ``status`` (``None`` where a caller does not run it)."""

    policy: PolicyHooks
    policy_path: Path
    tool_version: str
    status: StatusHooks | None = None


def _project_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--project",
        type=Path,
        metavar="PATH",
        help="project directory whose files are included (default: the current directory)",
    )


def add_parsers(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Add ``discover``, ``protect``, ``restore`` and ``status`` to the CLI's subcommands."""
    discover_parser = commands.add_parser(
        "discover",
        help="List MCP client configurations and their servers (read-only)",
        description=(
            "List the MCP servers of Claude Code, Claude Desktop, Codex and Gemini CLI, with "
            "environment values and credentials masked. Writes nothing."
        ),
    )
    _project_option(discover_parser)

    protect_parser = commands.add_parser(
        "protect",
        help="Put MCP servers behind the proxy, asking for each one",
        description=(
            "Wrap local (stdio) MCP servers so that they start through the proxy. Asks for each "
            "server, shows a masked diff, backs every file up, then asks once more. Needs an "
            "interactive terminal unless --dry-run is given."
        ),
    )
    _project_option(protect_parser)
    protect_parser.add_argument(
        "--dry-run", action="store_true", help="show the plan and write nothing"
    )

    restore_parser = commands.add_parser(
        "restore",
        help="Undo protect from its backups and records",
        description=(
            "Restore protected servers (all of them by default). An unchanged file gets its "
            "backed-up bytes back; otherwise only the protected entries are restored. Needs an "
            "interactive terminal unless --dry-run is given."
        ),
    )
    restore_parser.add_argument(
        "server_ids", nargs="*", metavar="SERVER_ID", help="restore only these server IDs"
    )
    _project_option(restore_parser)
    restore_parser.add_argument(
        "--dry-run", action="store_true", help="show the plan and write nothing"
    )
    restore_parser.add_argument(
        "--force",
        action="store_true",
        help="also restore entries edited after protect (still asks)",
    )
    restore_parser.add_argument(
        "--backup", metavar="ID", help="with --whole-file: the backup to put back"
    )
    restore_parser.add_argument(
        "--whole-file",
        action="store_true",
        help="put the files of --backup ID back whole, discarding later changes (asks)",
    )

    status_parser = commands.add_parser(
        "status",
        help="Show what is protected, drift, the policy and recent blocks (read-only)",
        description=(
            "Show each protected server and whether its entry is still as protect wrote it, "
            "unprotected and not covered servers, the policy and its approval mode, and blocks "
            "per server over the last 7 days. Writes nothing."
        ),
    )
    _project_option(status_parser)
    status_parser.add_argument(
        "--pins",
        type=Path,
        help=(
            "the pin store the proxy runs with (run --pins); the tool review count is read "
            "beside it (default: user state dir, as protect writes it)"
        ),
    )


class TerminalPrompter:
    """The real terminal: prints already-escaped text; only ``y`` or ``yes`` is a yes."""

    def __init__(self, stdin: TextIO, stdout: TextIO) -> None:
        self._stdin = stdin
        self._stdout = stdout

    def write(self, text: str) -> None:
        self._stdout.write(text)
        self._stdout.flush()

    def confirm(self, question: str) -> bool:
        self._stdout.write(f"{question} [y/N] ")
        self._stdout.flush()
        answer = self._stdin.readline()
        if not answer:  # end of input: the default, no
            self._stdout.write("\n")
            return False
        return answer.strip().casefold() in {"y", "yes"}


def is_interactive(stdin: TextIO, stdout: TextIO) -> bool:
    """Whether both stdin and stdout are terminals (ADR-0016 decision 5)."""
    try:
        return bool(stdin.isatty() and stdout.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def data_root() -> Path:
    """``<user data>/clients``: backups, the protected-state file and the run lock."""
    return platformdirs.user_data_path(APP_NAME, appauthor=False) / "clients"


def event_directories(env: Mapping[str, str], os_family: OsFamily) -> tuple[EventDirectory, ...]:
    """The events directories ``status`` reads, from ``env`` (``telemetry.paths`` layout).

    On Windows, the one ``platformdirs`` names. On POSIX, ``platformdirs`` takes
    ``$XDG_STATE_HOME`` when it is an absolute path, else the default under ``HOME``. Codex does
    not forward ``XDG_*`` variables, so a proxy it starts writes under ``HOME`` while the user's
    shell names ``XDG_STATE_HOME``: when the two differ, both are read and named (owner decision
    D2 in ADR-0016).
    """
    if os_family is OsFamily.WINDOWS:
        return (EventDirectory(platformdirs.user_state_path(APP_NAME, appauthor=False) / "events"),)
    # ``posixpath`` so the POSIX rule also holds when tests inject a POSIX family on Windows.
    xdg_value, home_value = env.get("XDG_STATE_HOME", ""), env.get("HOME", "")
    xdg = Path(xdg_value) / APP_NAME / "events" if posixpath.isabs(xdg_value) else None
    home = Path(home_value) if posixpath.isabs(home_value) else None
    base = (
        ("Library", "Application Support") if os_family is OsFamily.MACOS else (".local", "state")
    )
    default = home.joinpath(*base, APP_NAME, "events") if home is not None else None
    if xdg is not None and default is not None and xdg != default:
        return (
            EventDirectory(xdg, "XDG_STATE_HOME"),
            EventDirectory(
                default, "default under HOME, used where XDG_STATE_HOME is not forwarded"
            ),
        )
    found = xdg or default
    return (EventDirectory(found),) if found is not None else ()


def build_context(
    project: Path, hooks: CliHooks, env: Mapping[str, str] | None = None
) -> FlowContext:
    """The flows' context from this process: environment, PATH lookup, platform directories."""
    os_family = current_os_family()
    return FlowContext(
        adapters=(
            ClaudeCodeAdapter(os_family),
            ClaudeDesktopAdapter(os_family),
            CodexAdapter(os_family),
            GeminiAdapter(os_family),
        ),
        env=dict(os.environ if env is None else env),
        project=project,
        data_root=data_root(),
        policy_path=hooks.policy_path,
        find_proxy=lambda: shutil.which(APP_NAME),
        policy=hooks.policy,
        tool_version=hooks.tool_version,
        os_family=os_family,
    )


def _usage(stderr: TextIO, command: str, message: str) -> int:
    stderr.write(f"{APP_NAME} {command}: {message}\n")
    return EXIT_USAGE


def _check_restore_options(parsed: argparse.Namespace) -> str | None:
    if parsed.whole_file != (parsed.backup is not None):
        return "--backup ID and --whole-file are used together"
    if parsed.whole_file and (parsed.server_ids or parsed.force):
        return "--whole-file takes no SERVER_ID and no --force"
    return None


def run_command(
    parsed: argparse.Namespace,
    hooks: CliHooks,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run ``discover``, ``protect``, ``restore`` or ``status`` from parsed arguments."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    command: str = parsed.command
    if command == "restore":
        problem = _check_restore_options(parsed)
        if problem is not None:
            return _usage(stderr, command, problem)
    writes = command in {"protect", "restore"} and not parsed.dry_run
    if writes and not is_interactive(stdin, stdout):
        # Nothing is created before this check: no lock, backup, state or policy.
        return _usage(
            stderr,
            command,
            "writing needs an interactive terminal on stdin and stdout; nothing was changed "
            "(--dry-run shows the plan without one)",
        )
    project = Path(os.path.abspath(parsed.project if parsed.project is not None else Path.cwd()))
    if not project.is_dir():
        return _usage(stderr, command, f"--project {escape(str(project))} is not a directory")
    context = build_context(project, hooks)
    prompter = TerminalPrompter(stdin, stdout)
    try:
        if command == "discover":
            return discover(context, prompter)
        if command == "status":
            if hooks.status is None:
                raise ValueError("status needs the policy and event callbacks")
            directories = event_directories(context.env, context.os_family)
            return status(context, hooks.status, directories, prompter)
        if command == "protect":
            return protect(context, prompter, dry_run=parsed.dry_run)
        if parsed.whole_file:
            return restore_whole_file(
                context, prompter, backup_id=parsed.backup, dry_run=parsed.dry_run
            )
        return restore(
            context,
            prompter,
            server_ids=parsed.server_ids,
            dry_run=parsed.dry_run,
            force=parsed.force,
        )
    except KeyboardInterrupt:
        stdout.write("\nInterrupted.\n")
        return _EXIT_INTERRUPTED
    except EOFError:
        return EXIT_FAILED
