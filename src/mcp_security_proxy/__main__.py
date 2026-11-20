"""Console entry point: ``mcp-security-proxy`` and ``python -m mcp_security_proxy``.

``hook ...`` is dispatched before the command line interface is imported, so a client hook
loads neither the MCP SDK nor the guard (ADR-0013 §1). It never uses argparse, prints nothing
and always exits 0, whatever its arguments. ``approve`` and ``mode`` also use a lightweight
entry without the SDK or guard. Other commands go to ``cli.main``.
"""

import sys
from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch hooks and terminal controls before importing the full run CLI."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["hook"]:
        try:
            from mcp_security_proxy.intent.hook import run_hook_command

            stdin = sys.stdin.buffer if sys.stdin is not None else None
            return run_hook_command(args[1:], stdin)
        except BaseException:
            return 0
    if args[:1] in (["approve"], ["mode"]):
        from mcp_security_proxy.escalation.ui import command_main

        return command_main(args)
    from mcp_security_proxy import cli

    return cli.main(argv)


if __name__ == "__main__":
    sys.exit(main())
