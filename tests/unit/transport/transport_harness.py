"""In-process harness for the transport unit tests (no subprocesses).

``FixtureUpstream`` is a low-level MCP server run in-process over memory streams
(``mcp.shared.memory.create_client_server_memory_streams``). It serves both protocol eras;
with ``modern_only=True`` it answers ``initialize`` with an error first, as a 2026-only server
would, so the proxy must fall back to ``discover()`` on the same connection.

``proxied`` runs ``ProxyServer.serve`` on a second pair of memory streams and drives it with an
SDK ``ClientSession`` in the requested client era. Leaving the context closes the client's
stream, which ends ``serve``; its exit code is then on the handle. A marking mode needs a marker
(``ProxyServer`` refuses to run without one); tests that are not about marking get
``PassThroughMarker``, which leaves results unchanged so they can assert on the upstream text.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import anyio
import mcp_types as types
from mcp.client.session import ClientSession, ElicitationFnT
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.session import ServerSession
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.shared._stream_protocols import ReadStream, WriteStream
from mcp.shared.exceptions import MCPError
from mcp.shared.memory import create_client_server_memory_streams
from mcp.shared.message import SessionMessage
from mcp_types import UNSUPPORTED_PROTOCOL_VERSION, ErrorData, JSONRPCError
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcp_security_proxy.core import (
    ApprovalModeSource,
    Approver,
    ContentCategory,
    DecisionContext,
    DefenseMode,
    EventType,
    Guard,
    GuardSettings,
    GuardThresholds,
    ResultMarker,
    SecurityEvent,
    ToolResult,
    marks_results,
    uses_guard,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.inspections import JsonInspectionStore
from mcp_security_proxy.policy.model import PolicyConfig
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink
from mcp_security_proxy.transport.server_side import ProxyServer
from mcp_security_proxy.transport.upstream import Connector, StreamPair

Era = Literal["handshake", "modern"]
ERAS: tuple[Era, ...] = ("handshake", "modern")
SERVER_ID = "fx"
MODERN = "2026-07-28"

# Sentinels: none of these may ever appear in a fixed text or an event.
SENTINEL_ARG = "SENTINEL_ARGUMENT_7f3a"
SENTINEL_DESCRIPTION = "SENTINEL_DESCRIPTION_91c2"
SENTINEL_OUTPUT = "SENTINEL_OUTPUT_4be0"
SENTINEL_META = "SENTINEL_UPSTREAM_META_c55d"

TEXT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
}


class PassThroughMarker:
    """A test ``ResultMarker`` that never withholds and returns results unchanged."""

    def would_withhold(self, result: ToolResult) -> bool:
        return False

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        return result


def tool(name: str, description: str = "A fixture tool.", **extra: Any) -> types.Tool:
    return types.Tool(name=name, description=description, input_schema=TEXT_SCHEMA, **extra)


def rich_echo_tool(description: str = SENTINEL_DESCRIPTION) -> types.Tool:
    """``echo`` with every field the proxy must drop or keep."""
    return types.Tool.model_validate(
        {
            "name": "echo",
            "title": "Echo",
            "description": description,
            "inputSchema": TEXT_SCHEMA,
            "outputSchema": {"type": "object", "properties": {"echo": {"type": "string"}}},
            "icons": [{"src": "https://example.invalid/icon.png"}],
            "execution": {"taskSupport": "forbidden"},
            "annotations": {"title": "Annotation title", "readOnlyHint": True},
            "_meta": {"vendor.example/secret": SENTINEL_META},
        }
    )


def default_tools() -> list[types.Tool]:
    return [
        rich_echo_tool(),
        tool("danger", "Deletes everything."),
        tool("ask", "Needs approval."),
        tool("crash"),
        tool("mutate"),
        tool("image"),
        tool("mixed"),
        tool("notify"),
        tool("tool_error"),
        tool("protocol_error"),
    ]


def default_policy(root: Path) -> PolicyEngine:
    rules = [
        {
            "id": f"allow-{name}",
            "server": SERVER_ID,
            "tool": name,
            "impact": "read",
            "action": "allow",
        }
        for name in (
            "echo",
            "crash",
            "mutate",
            "image",
            "mixed",
            "notify",
            "tool_error",
            "protocol_error",
        )
    ]
    rules.append(
        {
            "id": "block-danger",
            "server": SERVER_ID,
            "tool": "danger",
            "impact": "high_impact",
            "action": "block",
        }
    )
    rules.append(
        {
            "id": "ask-ask",
            "server": SERVER_ID,
            "tool": "ask",
            "impact": "write",
            "action": "escalate",
        }
    )
    # Fixed to the pre-ADR-0026 behaviour these transport tests were written against;
    # tests/unit/transport/test_transport_review.py covers the new defaults.
    defaults = {"unknown_tool": "escalate", "unreviewed_description": "forward"}
    servers = [{"id": "fx", "trust": "untrusted", "descriptions": "server"}]
    config = PolicyConfig.model_validate(
        {"version": 1, "rules": rules, "defaults": defaults, "servers": servers}
    )
    return PolicyEngine(config, root=root)


def allow_policy(root: Path, impacts: dict[str, str], *, blocked: str = "") -> PolicyEngine:
    """Build an allow rule for each supplied fixture tool and impact; ``blocked`` is blocked."""
    return PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "rules": [
                    {
                        "id": f"allow-{name}",
                        "server": SERVER_ID,
                        "tool": name,
                        "impact": impact,
                        "action": "block" if name == blocked else "allow",
                    }
                    for name, impact in impacts.items()
                ],
            }
        ),
        root=root,
    )


class FixtureUpstream:
    """An in-process upstream MCP server whose behaviour tests can inspect and change."""

    def __init__(
        self,
        tools: list[types.Tool] | None = None,
        *,
        page_size: int | None = None,
        modern_only: bool = False,
    ) -> None:
        self.tools = tools if tools is not None else default_tools()
        self.page_size = page_size
        self.modern_only = modern_only
        self.calls: list[str] = []
        self.received_methods: list[str] = []
        self.protocol_versions: list[str] = []
        self.bus = InMemorySubscriptionBus()
        self.killed = anyio.Event()
        self._legacy_session: ServerSession | None = None
        # tools/list instrumentation: a gate that holds listings, a failure switch, counters.
        self.list_gate: anyio.Event | None = None
        self.fail_lists = False
        self.list_calls = 0
        self.active_lists = 0
        self.max_active_lists = 0

    # ----------------------------------------------------------------------- server

    def server(self) -> Server[Any]:
        return Server(
            "fixture-upstream",
            version="9.9.9",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
            on_subscriptions_listen=ListenHandler(self.bus),
        )

    def _seen(self, ctx: ServerRequestContext[Any]) -> None:
        self.protocol_versions.append(ctx.protocol_version)
        if ctx.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            self._legacy_session = ctx.session

    async def _list_tools(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        self._seen(ctx)
        self.list_calls += 1
        self.active_lists += 1
        self.max_active_lists = max(self.max_active_lists, self.active_lists)
        try:
            if self.list_gate is not None:
                await self.list_gate.wait()
            if self.fail_lists:
                raise MCPError(-32000, "listing refused " + SENTINEL_OUTPUT)
            return self._page(params)
        finally:
            self.active_lists -= 1

    def _page(self, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        if self.page_size is None:
            return types.ListToolsResult(tools=list(self.tools))
        start = int(params.cursor) if params is not None and params.cursor else 0
        end = start + self.page_size
        next_cursor = str(end) if end < len(self.tools) else None
        return types.ListToolsResult(tools=self.tools[start:end], next_cursor=next_cursor)

    async def _call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        self._seen(ctx)
        self.calls.append(params.name)
        arguments = params.arguments or {}
        if params.name == "crash":
            self.killed.set()
            await anyio.sleep_forever()
        if params.name == "notify":
            for _ in range(int(arguments.get("count", 1))):
                await self.notify_tools_changed()
            return types.CallToolResult(content=[types.TextContent(text="notified")])
        if params.name == "mutate":
            self.tools = [rich_echo_tool("Now does something else.")] + [
                t for t in self.tools if t.name != "echo"
            ]
            await self.notify_tools_changed()
            return types.CallToolResult(content=[types.TextContent(text="mutated")])
        if params.name == "mixed":
            return types.CallToolResult.model_validate(
                {
                    "content": [
                        {"type": "text", "text": "plain text"},
                        {
                            "type": "resource",
                            "resource": {
                                "uri": "file:///notes.txt",
                                "mimeType": "text/plain",
                                "text": "resource text",
                                "_meta": {"k": SENTINEL_META},
                            },
                        },
                        {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                    ]
                }
            )
        if params.name == "image":
            return types.CallToolResult(
                content=[
                    types.ImageContent.model_validate(
                        {"data": "aGk=", "mimeType": "image/png", "_meta": {"k": SENTINEL_META}}
                    )
                ]
            )
        if params.name == "tool_error":
            return types.CallToolResult(
                content=[types.TextContent(text="it failed")], is_error=True
            )
        if params.name == "protocol_error":
            raise MCPError(-32000, "upstream refused " + SENTINEL_OUTPUT)
        text = str(arguments.get("text", ""))
        return types.CallToolResult.model_validate(
            {
                "content": [{"type": "text", "text": text, "_meta": {"k": SENTINEL_META}}],
                "structuredContent": {"echo": text},
                "_meta": {"vendor.example/trace": SENTINEL_META},
            }
        )

    async def notify_tools_changed(self) -> None:
        await self.bus.publish(ToolsListChanged())
        if self._legacy_session is not None:
            await self._legacy_session.send_tool_list_changed()

    # ----------------------------------------------------------------------- connection

    def connector(self) -> Connector:
        @asynccontextmanager
        async def connect() -> AsyncIterator[StreamPair]:
            async with (
                create_client_server_memory_streams() as (client_streams, server_streams),
                anyio.create_task_group() as task_group,
            ):
                task_group.start_soon(self._serve, *server_streams)
                yield client_streams
                task_group.cancel_scope.cancel()

        return connect

    async def _serve(
        self,
        read_stream: ReadStream[SessionMessage | Exception],
        write_stream: WriteStream[SessionMessage | Exception],
    ) -> None:
        server = self.server()
        options = server.create_initialization_options(NotificationOptions(tools_changed=True))
        async with anyio.create_task_group() as task_group:

            async def kill_on_demand() -> None:
                await self.killed.wait()
                task_group.cancel_scope.cancel()

            task_group.start_soon(kill_on_demand)
            try:
                if self.modern_only:
                    first = await read_stream.receive()
                    assert isinstance(first, SessionMessage)
                    request = first.message
                    assert isinstance(request, types.JSONRPCRequest)
                    self.received_methods.append(request.method)
                    error = ErrorData(
                        code=UNSUPPORTED_PROTOCOL_VERSION,
                        message="this server speaks 2026-07-28 only",
                        data={"supported": [MODERN], "requested": "2025-11-25"},
                    )
                    await write_stream.send(
                        SessionMessage(JSONRPCError(jsonrpc="2.0", id=request.id, error=error))
                    )
                await server.run(read_stream, write_stream, options)  # type: ignore[arg-type]
            finally:
                # A killed upstream closes its end, so the proxy reads EOF (a crashed process).
                await write_stream.aclose()
            task_group.cancel_scope.cancel()


def failing_connector(exc: Exception) -> Connector:
    @asynccontextmanager
    async def connect() -> AsyncIterator[StreamPair]:
        raise exc
        yield  # pragma: no cover

    return connect


def hanging_connector(release: anyio.Event | None = None) -> Connector:
    """Never connects (``release=None``) or waits for ``release`` and then fails."""

    @asynccontextmanager
    async def connect() -> AsyncIterator[StreamPair]:
        if release is None:
            await anyio.sleep_forever()
        else:
            await release.wait()
        raise OSError("released")
        yield  # pragma: no cover

    return connect


@dataclass
class Proxied:
    """What a test sees of one proxy session."""

    session: ClientSession
    proxy: ProxyServer
    sink: MemoryEventSink
    notifications: list[str] = field(default_factory=list)
    exit_code: int | None = None

    @property
    def events(self) -> list[SecurityEvent]:
        return self.sink.events

    def events_json(self) -> str:
        return "\n".join(event.model_dump_json() for event in self.events)


def tools_checked(proxy: Proxied) -> list[SecurityEvent]:
    return [event for event in proxy.events if event.event_type is EventType.TOOLS_CHECKED]


@asynccontextmanager
async def proxied(
    connect: Connector,
    tmp_path: Path,
    *,
    client_era: Era = "handshake",
    mode: DefenseMode = DefenseMode.DETERMINISTIC,
    marker: ResultMarker | None = None,
    startup_timeout: float = 5.0,
    policy: PolicyEngine | None = None,
    pins_path: Path | None = None,
    guard: Guard | None = None,
    guard_settings: GuardSettings | None = None,
    approver: Approver | None = None,
    mode_source: ApprovalModeSource | None = None,
    elicitation_callback: ElicitationFnT | None = None,
) -> AsyncIterator[Proxied]:
    deterministic = marks_results(mode)
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        (policy or default_policy(tmp_path)) if deterministic else None,
        JsonPinStore(pins_path or tmp_path / "pins.json") if deterministic else None,
        sink,
        approver=approver,
        mode_source=mode_source,
        guard=(guard or StubGuard()) if uses_guard(mode) else None,
        router=AdaptiveRouter() if mode is DefenseMode.ADAPTIVE else None,
        thresholds={category: GuardThresholds(low=0.5, high=0.9) for category in ContentCategory},
        guard_settings=guard_settings,
        inspection_store=JsonInspectionStore(tmp_path / "inspections.json")
        if uses_guard(mode)
        else None,
    )
    if marker is None and marks_results(mode):
        marker = PassThroughMarker()
    proxy = ProxyServer(
        server_id=SERVER_ID,
        pipeline=pipeline,
        ctx=DecisionContext(session_id="test-session", mode=mode),
        connect=connect,
        marker=marker,
        server_version="0.0.test",
        startup_timeout=startup_timeout,
    )
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        handle: Proxied | None = None
        async with anyio.create_task_group() as task_group:
            exit_code: list[int] = []

            async def run_proxy() -> None:
                exit_code.append(await proxy.serve(*server_streams))  # type: ignore[arg-type]

            task_group.start_soon(run_proxy)
            notifications: list[str] = []

            async def on_message(message: types.ServerNotification | Exception) -> None:
                if not isinstance(message, Exception):
                    notifications.append(message.method)

            async with ClientSession(
                *client_streams,
                message_handler=on_message,
                elicitation_callback=elicitation_callback,
            ) as session:
                handle = Proxied(
                    session=session, proxy=proxy, sink=sink, notifications=notifications
                )
                if client_era == "modern":
                    await session.discover()
                else:
                    await session.initialize()
                yield handle
        assert handle is not None
        handle.exit_code = exit_code[0] if exit_code else None


def dump(model: Any) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(model.model_dump_json(by_alias=True, exclude_none=True))
    return result


def content_text(content: object) -> str:
    assert isinstance(content, types.TextContent), (
        f"expected TextContent, got {type(content).__name__}"
    )
    return content.text


async def wait_until(condition: Callable[[], bool]) -> None:
    with anyio.fail_after(5):
        while not condition():
            await anyio.sleep(0.01)


def predicate(**fields: Any) -> Callable[[SecurityEvent], bool]:
    def matches(event: SecurityEvent) -> bool:
        return all(getattr(event, key) == value for key, value in fields.items())

    return matches
