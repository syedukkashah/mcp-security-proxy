"""Production entry: serve the client over the proxy's stdio, upstream over ``stdio_client``.

Order (ADR-0006 §3): the caller has already loaded the policy, opened the pin store and
configured logging to stderr. ``stdio_server()`` is entered **before** the upstream starts, so
nothing written afterwards can reach stdout except MCP frames: while it is active, fd 1 points at
stderr and frames go to a private duplicate of the original stdout
(``mcp/server/stdio.py:162-211``).
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack
from functools import partial

import anyio
from mcp.server.stdio import stdio_server

from mcp_security_proxy.core import DEFAULT_MAX_RESULT_BYTES, DecisionContext, ResultMarker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.transport.server_side import ProxyServer
from mcp_security_proxy.transport.upstream import stdio_connector

__all__ = ["run_stdio", "serve_stdio"]


async def serve_stdio(
    *,
    server_id: str,
    upstream_command: Sequence[str],
    pipeline: DefensePipeline,
    ctx: DecisionContext,
    marker: ResultMarker | None,
    server_version: str = "",
    approval_endpoint: AbstractAsyncContextManager[object] | None = None,
    max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
) -> int:
    """Run one proxy session over this process's stdio; return the exit code."""
    proxy = ProxyServer(
        server_id=server_id,
        pipeline=pipeline,
        ctx=ctx,
        connect=stdio_connector(upstream_command),
        marker=marker,
        server_version=server_version,
        max_result_bytes=max_result_bytes,
    )
    async with stdio_server() as (read_stream, write_stream), AsyncExitStack() as lifecycle:
        if approval_endpoint is not None:
            await lifecycle.enter_async_context(approval_endpoint)
        return await proxy.serve(read_stream, write_stream)


def run_stdio(
    *,
    server_id: str,
    upstream_command: Sequence[str],
    pipeline: DefensePipeline,
    ctx: DecisionContext,
    marker: ResultMarker | None,
    server_version: str = "",
    approval_endpoint: AbstractAsyncContextManager[object] | None = None,
    max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
) -> int:
    """Blocking wrapper around ``serve_stdio`` for the command line."""
    return anyio.run(
        partial(
            serve_stdio,
            server_id=server_id,
            upstream_command=upstream_command,
            pipeline=pipeline,
            ctx=ctx,
            marker=marker,
            server_version=server_version,
            approval_endpoint=approval_endpoint,
            max_result_bytes=max_result_bytes,
        )
    )
