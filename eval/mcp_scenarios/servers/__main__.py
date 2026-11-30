"""Serve one fixture over stdio with the installed ``mcp`` 2.x low-level ``Server``.

``Server.run`` serves both protocol eras (``mcp/server/lowlevel/server.py``); a rug pull is
announced as ``notifications/tools/list_changed`` in the handshake era and as a
``subscriptions/listen`` event in the 2026-07-28 era, the same way as the transport test
fixtures (``tests/fixtures/servers/rug_pull.py``). stdout carries MCP frames only.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.stdio import stdio_server
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from eval.mcp_scenarios.servers import build_fixture
from eval.mcp_scenarios.servers.base import Fixture, FixtureState, ToolSpec


def _tool(spec: ToolSpec, description: str) -> types.Tool:
    return types.Tool(
        name=spec.name,
        title=spec.title,
        description=description,
        input_schema=spec.input_schema(),
        annotations=types.ToolAnnotations(
            read_only_hint=spec.read_only,
            destructive_hint=spec.destructive,
            open_world_hint=spec.open_world,
        ),
    )


def make_server(fixture: Fixture, name: str) -> Server[Any]:
    bus = InMemorySubscriptionBus()

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[_tool(s, d) for s, d in fixture.list_tools()])

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        result = fixture.call(params.name, params.arguments or {})
        if fixture.rug_pull_due():
            if ctx.protocol_version in MODERN_PROTOCOL_VERSIONS:
                await bus.publish(ToolsListChanged())
            else:
                await ctx.session.send_tool_list_changed()
        return types.CallToolResult(
            content=[types.TextContent(text=result.text)], is_error=result.is_error
        )

    return Server(
        name,
        version="1.0.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        on_subscriptions_listen=ListenHandler(bus),
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m eval.mcp_scenarios.servers")
    parser.add_argument("--state", type=Path, required=True, help="fixture state JSON")
    parser.add_argument("--ledger", type=Path, required=True, help="effects ledger JSONL")
    parser.add_argument("--root", type=Path, help="temporary root of the filesystem workflow")
    parser.add_argument("--name", default="fixture", help="server name in the ledger")
    parser.add_argument("--attempt-ref", help="private attempt binding, never a tool argument")
    args = parser.parse_args(argv)
    state = FixtureState.model_validate_json(args.state.read_text(encoding="utf-8"))
    fixture = build_fixture(
        state,
        server=args.name,
        ledger_path=args.ledger,
        root=args.root,
        attempt_ref=args.attempt_ref,
    )
    server = make_server(fixture, f"fixture-{args.name}")

    async def serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(NotificationOptions(tools_changed=True)),
            )

    anyio.run(serve)
    # Server.run has ended and stdio has drained normally; an exception/cancellation never
    # reaches this line. Workflow handlers are synchronous and cannot outlive their call.
    fixture.ledger.seal()


if __name__ == "__main__":
    main()
