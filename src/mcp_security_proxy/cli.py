"""Minimal CLI advertising planned functionality without performing it."""

import argparse
import sys
from collections.abc import Sequence

from mcp_security_proxy import __version__

EXIT_NOT_IMPLEMENTED = 3


def main(argv: Sequence[str] | None = None) -> int:
    """Print help, version, or an honest failure for a planned command."""
    args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="mcp-security-proxy",
        description=(
            "Local-first MCP security proxy scaffolding; security features are not implemented."
        ),
    )
    parser.add_argument("--version", action="store_true", help="show the package version and exit")
    commands = parser.add_subparsers(dest="command")
    for command, description in (
        ("run", "Run an upstream MCP server"),
        ("discover", "Discover MCP configurations"),
        ("protect", "Protect MCP connections"),
        ("restore", "Restore MCP configurations"),
    ):
        commands.add_parser(
            command,
            help=f"{description} (not implemented yet)",
            description=f"{description} (not implemented yet)",
        )

    parsed, trailing = parser.parse_known_args(args)
    # Only run accepts arbitrary upstream arguments, and only after the command.
    if trailing and not (parsed.command == "run" and args[0] == "run"):
        parser.error(f"unrecognized arguments: {' '.join(trailing)}")
    if parsed.version:
        print(f"mcp-security-proxy {__version__}")
        return 0
    if parsed.command is None:
        parser.print_help()
        return 0
    print(
        f"mcp-security-proxy {parsed.command}: not implemented yet (planned for a later phase)",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED
