"""Command line interface (frozen surface: docs/plans/phase-2.md §3, ADR-0006).

The orchestrator owns the argument surface in this module. The bodies of ``_run_command`` and
``_policy_validate_command`` are owned by the Phase 2 transport task (P2-03): ``run`` starts the
stdio proxy (ADR-0006) with content marking in ``deterministic`` mode (ADR-0007), and
``policy validate`` checks a policy file. ``discover``, ``protect`` and ``restore`` are planned
and still report "not implemented yet".

``run`` takes the upstream command after a literal ``--``. The split is done here rather than by
argparse, whose handling of ``--`` with ``nargs=REMAINDER`` differs between Python versions.
Nothing in this module writes to stdout during ``run``: stdout belongs to the MCP stream.
"""

import argparse
import logging
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

import platformdirs

from mcp_security_proxy import __version__
from mcp_security_proxy.core import (
    DecisionContext,
    DefenseMode,
    ResultMarker,
    marks_results,
    uses_guard,
    validate_server_id,
)
from mcp_security_proxy.marking import new_marker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.loader import PolicyError, load_policy
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.telemetry import JsonlEventSink, default_events_path
from mcp_security_proxy.transport import run_stdio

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


def _default_policy_path() -> Path:
    return platformdirs.user_config_path("mcp-security-proxy", appauthor=False) / "policy.toml"


class _SdkLogRedactor(logging.Filter):
    """Reduce MCP SDK log records to the logger name and exception type (P2-09 m2).

    SDK messages, arguments and tracebacks can carry upstream-controlled text (for example a
    Pydantic ``input_value``), and clients store server stderr in their logs. The proxy's own
    loggers already log exception types only, so their records pass unchanged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "mcp" or record.name.startswith("mcp."):
            exc = record.exc_info[1] if record.exc_info else None
            suffix = f": {type(exc).__name__}" if exc is not None else ""
            record.msg = f"{record.name} logged at level {record.levelname.lower()}{suffix}"
            record.args = None
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


def configure_logging(stream: TextIO) -> None:
    """Log warnings to ``stream`` (stderr: stdout carries only MCP frames), SDK records redacted."""
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("mcp-security-proxy: %(message)s"))
    handler.addFilter(_SdkLogRedactor())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.WARNING)


def _run_command(options: RunOptions) -> int:
    """Start the proxy (ADR-0006 §3). Owned by P2-03 (transport).

    The policy is loaded and the pin store opened before anything else starts; a missing or
    invalid policy is one line on stderr and exit 2, and the upstream is never launched. Mode
    ``none`` needs no policy and never constructs the pin store. Exit 1 after degraded serving.
    """
    if uses_guard(options.mode):
        # Planned (Phase 3, P3-03): the guard is not wired into the proxy yet.
        print(
            f"mcp-security-proxy run: mode {options.mode.value} needs the local guard, "
            "which is not available yet (planned)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    policy: PolicyEngine | None = None
    pins: JsonPinStore | None = None
    marker: ResultMarker | None = None  # mode none: no marking (ADR-0006 §7)
    if marks_results(options.mode):
        policy_path = options.policy if options.policy is not None else _default_policy_path()
        try:
            # Relative path constraints resolve against the working directory, which the
            # upstream inherits (cwd=None).
            policy = PolicyEngine(load_policy(policy_path), root=Path.cwd())
        except PolicyError as exc:
            print(f"mcp-security-proxy run: {exc}", file=sys.stderr)
            return EXIT_USAGE
        pins = JsonPinStore(options.pins)  # selects the path only; no disk access yet
        marker = new_marker()  # fresh session boundary per process (ADR-0007)

    configure_logging(sys.stderr)
    session_id = uuid.uuid4().hex  # once per process, never from the client
    events_path = (
        options.events
        if options.events is not None
        else default_events_path(session_id, datetime.now(UTC))
    )
    sink = JsonlEventSink(events_path)
    try:
        return run_stdio(
            server_id=options.server_id,
            upstream_command=options.upstream,
            pipeline=DefensePipeline(policy, pins, sink),
            ctx=DecisionContext(session_id=session_id, mode=options.mode),
            marker=marker,
            server_version=__version__,
        )
    finally:
        sink.close()


def _policy_validate_command(path: Path) -> int:
    """Validate a policy file. Owned by P2-03."""
    try:
        config = load_policy(path)
    except PolicyError as exc:
        print(f"mcp-security-proxy policy validate: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(
        f"policy is valid: version {config.version}, {len(config.servers)} server(s), "
        f"{len(config.rules)} rule(s)"
    )
    return EXIT_OK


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
