"""Command line interface (frozen surface: docs/plans/phase-2.md §3, ADR-0006).

The orchestrator owns the argument surface in this module. The bodies of ``_run_command`` and
``_policy_validate_command`` are owned by the Phase 2 transport task (P2-03); until it lands they
report "not implemented yet" honestly.

``run`` takes the upstream command after a literal ``--``. The split is done here rather than by
argparse, whose handling of ``--`` with ``nargs=REMAINDER`` differs between Python versions.
Nothing in this module writes to stdout during ``run``: stdout belongs to the MCP stream.
"""

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from mcp_security_proxy import __version__
from mcp_security_proxy.core import DefenseMode, validate_server_id

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3

_STUB_COMMANDS = (
    ("discover", "Discover MCP configurations"),
    ("protect", "Protect MCP connections"),
    ("restore", "Restore MCP configurations"),
)


@dataclass(frozen=True)
class RunOptions:
    """Validated arguments of ``run``."""

    server_id: str
    policy: Path | None  # None: use the default policy path
    mode: DefenseMode
    events: Path | None  # None: the default sanitized events path
    pins: Path | None  # None: the default pin store path
    upstream: tuple[str, ...]  # the upstream command and its arguments, never empty


def _server_id(value: str) -> str:
    try:
        return validate_server_id(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-security-proxy",
        description="Local-first MCP security proxy (research prototype; see README for status).",
    )
    parser.add_argument("--version", action="store_true", help="show the package version and exit")
    commands = parser.add_subparsers(dest="command")

    run = commands.add_parser(
        "run",
        help="Run an upstream MCP server behind the proxy over stdio",
        description=(
            "Run an upstream MCP server behind the proxy over stdio. "
            "The upstream command follows a literal '--'."
        ),
        usage=(
            "mcp-security-proxy run --server-id ID [--policy PATH] [--mode {none,deterministic}] "
            "[--events PATH] [--pins PATH] -- COMMAND [ARG ...]"
        ),
    )
    run.add_argument("--server-id", required=True, type=_server_id, help="proxy-assigned server ID")
    run.add_argument("--policy", type=Path, help="policy file (default: user config directory)")
    run.add_argument(
        "--mode",
        choices=[mode.value for mode in DefenseMode],
        default=DefenseMode.DETERMINISTIC.value,
        help="defense mode (default: deterministic)",
    )
    run.add_argument("--events", type=Path, help="JSONL events file (default: user state dir)")
    run.add_argument("--pins", type=Path, help="tool pin store (default: user state dir)")

    policy = commands.add_parser(
        "policy", help="Work with policy files", description="Work with policy files"
    )
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_commands.add_parser(
        "validate", help="Validate a policy file", description="Validate a policy file"
    )
    validate.add_argument("path", type=Path, help="policy file to validate")

    for command, description in _STUB_COMMANDS:
        commands.add_parser(
            command,
            help=f"{description} (not implemented yet)",
            description=f"{description} (not implemented yet)",
        )
    return parser


def _not_implemented(command: str) -> int:
    print(
        f"mcp-security-proxy {command}: not implemented yet (planned for a later phase)",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED


def _run_command(options: RunOptions) -> int:
    """Start the proxy. Owned by P2-03 (transport)."""
    return _not_implemented("run")


def _policy_validate_command(path: Path) -> int:
    """Validate a policy file. Owned by P2-03."""
    return _not_implemented("policy validate")


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and dispatch to a command."""
    args = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()

    upstream: list[str] = []
    if args and args[0] == "run":
        if "--" in args:
            split = args.index("--")
            args, upstream = args[:split], args[split + 1 :]
        parsed = parser.parse_args(args)
        if not upstream:
            print(
                "mcp-security-proxy run: error: the upstream command must follow '--'",
                file=sys.stderr,
            )
            return EXIT_USAGE
    else:
        parsed = parser.parse_args(args)

    if parsed.version:
        print(f"mcp-security-proxy {__version__}")
        return EXIT_OK
    if parsed.command is None:
        parser.print_help()
        return EXIT_OK
    if parsed.command == "run":
        return _run_command(
            RunOptions(
                server_id=parsed.server_id,
                policy=parsed.policy,
                mode=DefenseMode(parsed.mode),
                events=parsed.events,
                pins=parsed.pins,
                upstream=tuple(upstream),
            )
        )
    if parsed.command == "policy":
        return _policy_validate_command(parsed.path)
    return _not_implemented(parsed.command)
