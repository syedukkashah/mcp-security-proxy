"""MCP transport: the only package that imports the MCP SDK (ADR-0003, ADR-0006).

The client-facing low-level ``Server`` (``server_side``) serves an explicit method allowlist in
both protocol eras; the upstream ``ClientSession`` (``upstream``) speaks to the proxied server;
``mapping`` translates between SDK types and the core models; ``stdio`` is the production entry.
This package may import ``core`` and ``pipeline`` and nothing else from the proxy.
"""

from mcp_security_proxy.transport.mapping import (
    BLOCKED_CALL_TEMPLATE,
    UPSTREAM_FAILURE_MESSAGE,
    WITHHELD_RESULT_TEMPLATE,
)
from mcp_security_proxy.transport.server_side import (
    ALLOWED_CLIENT_NOTIFICATIONS,
    ALLOWED_REQUEST_METHODS,
    EXIT_CLEAN,
    EXIT_UPSTREAM_FAILED,
    ProxyServer,
)
from mcp_security_proxy.transport.stdio import run_stdio, serve_stdio
from mcp_security_proxy.transport.upstream import (
    MAX_TOOL_PAGES,
    MAX_TOOLS,
    STARTUP_TIMEOUT_SECONDS,
    Connector,
    UpstreamError,
    stdio_connector,
)

__all__ = [
    "ALLOWED_CLIENT_NOTIFICATIONS",
    "ALLOWED_REQUEST_METHODS",
    "BLOCKED_CALL_TEMPLATE",
    "EXIT_CLEAN",
    "EXIT_UPSTREAM_FAILED",
    "MAX_TOOLS",
    "MAX_TOOL_PAGES",
    "STARTUP_TIMEOUT_SECONDS",
    "UPSTREAM_FAILURE_MESSAGE",
    "WITHHELD_RESULT_TEMPLATE",
    "Connector",
    "ProxyServer",
    "UpstreamError",
    "run_stdio",
    "serve_stdio",
    "stdio_connector",
]
