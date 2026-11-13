"""The client-facing leg: a low-level ``Server`` with the ADR-0006 §1 method allowlist.

Registered request handlers (``Server.__init__``, ``mcp/server/lowlevel/server.py:458-474``):
``tools/list``, ``tools/call`` and ``subscriptions/listen``, plus the SDK's own ``ping`` and
``server/discover``. ``initialize`` is answered by the runner itself
(``mcp/server/runner.py:201-202``). Every other method gets ``-32601`` and no capability is
advertised for it (``runner.py:208-210``, ``server.py:567-637``). ``Server.run`` serves both
protocol eras; the client's first request picks one (``runner.py:602-646``).

When the upstream signals ``tools/list_changed`` (either era), the proxy first re-lists the
upstream itself and runs ``check_tools(..., complete_for=server_id)``, so pins and the
pipeline's descriptor cache are current even for clients that never re-list; only then is the
notification forwarded. Listings are serialized (one at a time, client-driven or internal) and
bursts of notifications coalesce into one re-list. The notification reaches handshake-era
clients on the standalone channel of the session captured from their latest ``tools/*``
request, and modern-era clients on their ``subscriptions/listen`` streams through an in-memory
bus (S4 Q4). Listen requests are narrowed to tool-list changes, the only kind the proxy ever
publishes.

Handlers raise ``MCPError`` with fixed texts only: the handshake-era dispatcher would otherwise
put ``str(exc)`` on the wire (``mcp/shared/jsonrpc_dispatcher.py:777``).
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from typing import Any, Final, NoReturn

import anyio
import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.session import ServerSession
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.shared._stream_protocols import ReadStream, WriteStream
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from mcp_types import INTERNAL_ERROR
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcp_security_proxy.core import (
    DecisionContext,
    EventType,
    ResultMarker,
    ResultNote,
    ToolCall,
    ToolDescriptor,
    Verdict,
    marks_results,
    validate_tool_name,
)
from mcp_security_proxy.pipeline import DefensePipeline, TransportBlock
from mcp_security_proxy.transport.mapping import (
    BLOCKED_CALL_TEMPLATE,
    INTERNAL_ERROR_MESSAGE,
    UPSTREAM_FAILURE_MESSAGE,
    WITHHELD_RESULT_TEMPLATE,
    MarkedResultMismatchError,
    blocked_result,
    client_result,
    client_tool,
    descriptor_from_tool,
    tool_result_from_upstream,
)
from mcp_security_proxy.transport.structured_output import convert_structured
from mcp_security_proxy.transport.upstream import (
    STARTUP_TIMEOUT_SECONDS,
    Connector,
    Upstream,
    UpstreamError,
)

__all__ = [
    "ALLOWED_CLIENT_NOTIFICATIONS",
    "ALLOWED_REQUEST_METHODS",
    "EXIT_CLEAN",
    "EXIT_UPSTREAM_FAILED",
    "SERVER_NAME",
    "ProxyServer",
]

logger = logging.getLogger(__name__)

SERVER_NAME: Final = "mcp-security-proxy"
EXIT_CLEAN: Final = 0
EXIT_UPSTREAM_FAILED: Final = 1

# ADR-0006 §1. ``initialize`` is answered by the SDK runner, not a registered handler.
ALLOWED_REQUEST_METHODS: Final = frozenset(
    {"initialize", "ping", "server/discover", "tools/list", "tools/call", "subscriptions/listen"}
)
ALLOWED_CLIENT_NOTIFICATIONS: Final = frozenset(
    {"notifications/initialized", "notifications/cancelled"}
)
# A single stdio client needs few listen streams; the SDK default is 1024.
_MAX_LISTEN_STREAMS = 16


class ProxyServer:
    """One proxy session: a client-facing ``Server`` in front of one upstream server."""

    def __init__(
        self,
        *,
        server_id: str,
        pipeline: DefensePipeline,
        ctx: DecisionContext,
        connect: Connector,
        marker: ResultMarker | None = None,
        server_version: str = "",
        startup_timeout: float = STARTUP_TIMEOUT_SECONDS,
    ) -> None:
        self._server_id = server_id
        self._pipeline = pipeline
        self._ctx = ctx
        self._marker = marker
        self._server_version = server_version
        self._bus = InMemorySubscriptionBus()
        self._listen = ListenHandler(self._bus, max_subscriptions=_MAX_LISTEN_STREAMS)
        self._legacy_session: ServerSession | None = None
        self._listing_lock = anyio.Lock()  # one listing at a time, client or internal
        self._refresh_wanted = anyio.Event()
        self.upstream = Upstream(
            connect,
            on_tools_changed=self._upstream_tools_changed,
            client_info=types.Implementation(name=SERVER_NAME, version=server_version),
            startup_timeout=startup_timeout,
        )

    # ----------------------------------------------------------------------- serving

    def build_server(self) -> Server[Any]:
        """The client-facing server with exactly the allowlisted handlers."""
        return Server(
            SERVER_NAME,
            version=self._server_version,
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
            on_subscriptions_listen=self._on_listen,
        )

    async def serve(
        self,
        read_stream: ReadStream[SessionMessage | Exception],
        write_stream: WriteStream[SessionMessage],
    ) -> int:
        """Serve the client until its stream closes; return the process exit code.

        The upstream starts in the background as soon as serving starts, so ``initialize`` is
        answered at once. ``EXIT_UPSTREAM_FAILED`` if the upstream was gone by then (degraded
        serving), else ``EXIT_CLEAN``.
        """
        server = self.build_server()
        options = server.create_initialization_options(NotificationOptions(tools_changed=True))
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(self.upstream.run)
            task_group.start_soon(self._refresh_on_change)
            await server.run(read_stream, write_stream, options)
            upstream_failed = self.upstream.gone
            self.upstream.shutdown()
            self._listen.close()
            task_group.cancel_scope.cancel()
        return EXIT_UPSTREAM_FAILED if upstream_failed else EXIT_CLEAN

    # ----------------------------------------------------------------------- list_changed

    def _remember_session(self, ctx: ServerRequestContext[Any]) -> None:
        # Handshake era: the standalone channel outlives the request (``runner.py:303-339``).
        if ctx.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            self._legacy_session = ctx.session

    async def _upstream_tools_changed(self) -> None:
        # Coalesce: every notification that arrives before the worker takes it, or while a
        # refresh is running, results in exactly one (further) refresh.
        self._refresh_wanted.set()

    async def _refresh_on_change(self) -> None:
        """Background worker: re-list, re-check, then notify. Never raises an ``Exception``."""
        while True:
            await self._refresh_wanted.wait()
            self._refresh_wanted = anyio.Event()
            try:
                await self._refresh_tools()
                await self._forward_tools_changed()
            except Exception as exc:
                logger.error("tools/list_changed handling failed: %s", type(exc).__name__)

    async def _refresh_tools(self) -> None:
        try:
            await self._list_tools()
        except Exception as exc:
            # An ``MCPError`` here is an upstream failure that ``_list_tools`` already recorded.
            if not isinstance(exc, MCPError):
                logger.error("internal re-list failed: %s", type(exc).__name__)
            # The cached descriptors may be stale now: forget them all, so a call is evaluated
            # as an unknown tool instead of against an outdated pin. No events: nothing listed.
            await self._pipeline.check_tools([], self._ctx, complete_for=self._server_id)

    async def _forward_tools_changed(self) -> None:
        await self._bus.publish(ToolsListChanged())
        session = self._legacy_session
        if session is not None:
            try:
                await session.send_tool_list_changed()
            except Exception as exc:
                logger.warning("could not forward tools/list_changed: %s", type(exc).__name__)

    async def _on_listen(
        self, ctx: ServerRequestContext[Any], params: types.SubscriptionsListenRequestParams
    ) -> types.SubscriptionsListenResult:
        wants_tools = params.notifications.tools_list_changed is True
        narrowed = params.model_copy(
            update={
                "notifications": types.SubscriptionFilter(
                    tools_list_changed=True if wants_tools else None
                )
            }
        )
        return await self._listen(ctx, narrowed)

    # ----------------------------------------------------------------------- tools/list

    async def _on_list_tools(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        # A client cursor is ignored: the proxy always returns one complete, unpaginated list.
        self._remember_session(ctx)
        try:
            return await self._list_tools()
        except MCPError:
            raise
        except Exception as exc:
            logger.error("tools/list failed inside the proxy: %s", type(exc).__name__)
            raise MCPError(INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE) from None

    async def _list_tools(self) -> types.ListToolsResult:
        async with self._listing_lock:
            return await self._list_tools_locked()

    async def _list_tools_locked(self) -> types.ListToolsResult:
        try:
            tools = await self.upstream.list_tools()
        except UpstreamError:
            await self._upstream_failed(EventType.TOOLS_CHECKED, None)
        counts = Counter(tool.name for tool in tools)
        descriptors: list[ToolDescriptor] = []
        for tool in tools:
            try:
                validate_tool_name(tool.name)
            except ValueError:
                await self._pipeline.record_transport_block(
                    TransportBlock.INVALID_TOOL_NAME,
                    EventType.TOOLS_CHECKED,
                    self._server_id,
                    None,
                    self._ctx,
                )
                continue
            if counts[tool.name] > 1:
                await self._pipeline.record_transport_block(
                    TransportBlock.DUPLICATE_TOOL_NAME,
                    EventType.TOOLS_CHECKED,
                    self._server_id,
                    tool.name,
                    self._ctx,
                )
                continue
            descriptors.append(descriptor_from_tool(tool, self._server_id))
        checked = await self._pipeline.check_tools(
            descriptors, self._ctx, complete_for=self._server_id
        )
        # Marking modes: no outputSchema, so the client never expects unmarked structured output
        # (P2-08 F1); the pins were computed above from the real schema.
        output_schema = not marks_results(self._ctx.mode)
        listed = [
            client_tool(descriptor, output_schema=output_schema)
            for descriptor, decision in checked
            if decision.verdict is not Verdict.BLOCK
        ]
        return types.ListToolsResult(tools=listed)

    # ----------------------------------------------------------------------- tools/call

    async def _on_call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        self._remember_session(ctx)
        try:
            return await self._call_tool(params)
        except MCPError:
            raise
        except Exception as exc:
            logger.error("tools/call failed inside the proxy: %s", type(exc).__name__)
            raise MCPError(INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE) from None

    async def _call_tool(self, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            name = validate_tool_name(params.name)
        except ValueError:
            decision = await self._pipeline.record_transport_block(
                TransportBlock.INVALID_TOOL_NAME,
                EventType.CALL_CHECKED,
                self._server_id,
                None,
                self._ctx,
            )
            return blocked_result(decision, BLOCKED_CALL_TEMPLATE)

        # Fresh per call and never taken from the client (ADR-0006 §5).
        call = ToolCall(
            call_id=uuid.uuid4().hex,
            server_id=self._server_id,
            tool_name=name,
            arguments=params.arguments or {},
        )
        decision = await self._pipeline.check_call(call, self._ctx)
        if decision.verdict is not Verdict.ALLOW:
            return blocked_result(decision, BLOCKED_CALL_TEMPLATE)

        # Forward exactly the arguments that were checked; client ``_meta`` is not forwarded.
        arguments = dict(call.arguments) if params.arguments is not None else None
        try:
            upstream_result = await self.upstream.call_tool(name, arguments)
        except UpstreamError:
            await self._upstream_failed(EventType.RESULT_CHECKED, name)

        result = tool_result_from_upstream(upstream_result, call.call_id)
        marking = marks_results(self._ctx.mode)
        checked = result  # mode none: forwarded as received, structuredContent included
        synthesized = 0
        notes: tuple[ResultNote, ...] = ()
        if marking:
            # ADR-0006 section 5, F1 refinement steps 1-4, in this order. Structured output
            # becomes (capped) text and is never forwarded as structuredContent: some clients
            # show it to the model, which would bypass marking.
            conversion = convert_structured(result)
            checked, synthesized, notes = (
                conversion.result,
                conversion.synthesized,
                conversion.notes,
            )
            if self._marker is not None:
                try:
                    # The single collision check, on the exact result that will be marked.
                    collides = self._marker.would_withhold(checked)
                except Exception as exc:
                    logger.error("content marking failed: %s", type(exc).__name__)
                    return await self._marking_failed(name)
                if collides:
                    notes = (*notes, ResultNote.MARKING_COLLISION_WITHHELD)
        # Step 5: the upstream result as received, so the event digests identify what was sent.
        decision = await self._pipeline.check_result(call, result, self._ctx, notes=notes)
        if decision.verdict is not Verdict.ALLOW:
            return blocked_result(decision, WITHHELD_RESULT_TEMPLATE)

        # Step 6: mark the converted result and rebuild it without structuredContent.
        if marking and self._marker is not None:
            try:
                checked = self._marker(checked, server_id=self._server_id, tool_name=name)
            except Exception as exc:
                logger.error("content marking failed: %s", type(exc).__name__)
                return await self._marking_failed(name)
        try:
            return client_result(upstream_result, checked, synthesized=synthesized)
        except MarkedResultMismatchError:
            logger.error("content marking changed the shape of a result")
            return await self._marking_failed(name)

    async def _marking_failed(self, tool_name: str) -> types.CallToolResult:
        """Withhold the result and record why; unmarked text is never forwarded."""
        decision = await self._pipeline.record_transport_block(
            TransportBlock.MARKING_FAILURE,
            EventType.RESULT_CHECKED,
            self._server_id,
            tool_name,
            self._ctx,
        )
        return blocked_result(decision, WITHHELD_RESULT_TEMPLATE)

    # ----------------------------------------------------------------------- failures

    async def _upstream_failed(self, event_type: EventType, tool_name: str | None) -> NoReturn:
        """Record the upstream failure and answer the request with the fixed error (§6)."""
        await self._pipeline.record_transport_block(
            TransportBlock.UPSTREAM_FAILURE, event_type, self._server_id, tool_name, self._ctx
        )
        raise MCPError(INTERNAL_ERROR, UPSTREAM_FAILURE_MESSAGE)
