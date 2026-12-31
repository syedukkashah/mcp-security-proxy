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
import time
import uuid
from collections import Counter
from dataclasses import replace
from functools import partial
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
    DEFAULT_MAX_RESULT_BYTES,
    ApprovalOutcome,
    DecisionContext,
    EventType,
    ResultMarker,
    ResultNote,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    Verdict,
    marks_results,
    uses_guard,
    validate_tool_name,
)
from mcp_security_proxy.marking import NON_TEXT_NOTICE, prepare_result, select_guard_candidate
from mcp_security_proxy.pipeline import DefensePipeline, TransportBlock
from mcp_security_proxy.transport.approval import HandshakeChannel, ModernChannel, request_channel
from mcp_security_proxy.transport.mapping import (
    BLOCKED_CALL_TEMPLATE,
    INTERNAL_ERROR_MESSAGE,
    PENDING_APPROVAL_MESSAGE,
    UPSTREAM_FAILURE_MESSAGE,
    WITHHELD_RESULT_TEMPLATE,
    blocked_result,
    client_result,
    client_tool,
    descriptor_from_tool,
    guard_blocked_result,
    guard_delivery_digest,
    guarded_client_result,
    passthrough_result,
    tool_result_from_upstream,
    without_binary_duplicates,
)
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
    """One proxy session: a client-facing ``Server`` in front of one upstream server.

    ``marker`` is required in every mode where ``core.marks_results(ctx.mode)`` is true, so a
    marking mode can never run unmarked (ADR-0006 section 5, P2-09 m1); mode ``none`` ignores it.
    """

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
        max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
    ) -> None:
        if marks_results(ctx.mode) and marker is None:
            raise ValueError("a marker is required in a mode that marks results")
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
            max_result_bytes=max_result_bytes,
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
        try:
            async with anyio.create_task_group() as task_group:
                task_group.start_soon(self.upstream.run)
                task_group.start_soon(self._refresh_on_change)
                if uses_guard(self._ctx.mode):
                    task_group.start_soon(self._notify_inspections)
                await server.run(read_stream, write_stream, options)
                upstream_failed = self.upstream.gone
                self.upstream.shutdown()
                self._listen.close()
                task_group.cancel_scope.cancel()
        finally:
            with anyio.CancelScope(shield=True):
                await self._pipeline.close()
        return EXIT_UPSTREAM_FAILED if upstream_failed else EXIT_CLEAN

    # ----------------------------------------------------------------------- list_changed

    async def _notify_inspections(self) -> None:
        while True:
            await self._pipeline.wait_tools_changed()
            try:
                await self._forward_tools_changed()
            except Exception as exc:
                logger.warning("inspection notification failed: %s", type(exc).__name__)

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
        checked = self._pipeline.check_namespace(checked, self._ctx)
        # Marking modes: no outputSchema, so the client never expects unmarked structured output
        # (P2-08 F1); the pins were computed above from the real schema.
        output_schema = not marks_results(self._ctx.mode)
        # ADR-0026: unreviewed tools are listed with neutral text built from their schema.
        listed = [
            client_tool(
                descriptor,
                output_schema=output_schema,
                released=self._pipeline.description_released(descriptor, self._ctx),
            )
            for descriptor, decision in checked
            if decision.verdict is not Verdict.BLOCK
        ]
        return types.ListToolsResult(tools=listed)

    # ----------------------------------------------------------------------- tools/call

    async def _on_call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult | types.InputRequiredResult:
        self._remember_session(ctx)
        try:
            # ADR-0011 section 4: a channel only for a request that declares form elicitation,
            # and only when approval is configured.
            channel = request_channel(ctx, params) if self._pipeline.approval_enabled else None
            return await self._call_tool(params, channel)
        except MCPError:
            raise
        except Exception as exc:
            logger.error("tools/call failed inside the proxy: %s", type(exc).__name__)
            raise MCPError(INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE) from None

    async def _call_tool(
        self,
        params: types.CallToolRequestParams,
        channel: HandshakeChannel | ModernChannel | None = None,
    ) -> types.CallToolResult | types.InputRequiredResult:
        """One ``tools/call``: one ``call_checked`` event, then at most one upstream call.

        With approval configured, upstream readiness is settled before the pipeline's check in
        every mode, so nothing the proxy awaits sits between the pipeline's final gate and the
        start of the upstream send (ADR-0011 section 1c, E9). The start of the SDK send is the
        hand-off; a mode change after it does not retract the call.
        """
        received_at = time.monotonic()  # proxy-owned; before readiness or any other await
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
        if uses_guard(self._ctx.mode):
            # Await readiness BEFORE the final policy/taint check. The upstream call below
            # then starts sending without an intervening readiness wait.
            try:
                budget = self._pipeline.request_budget(received_at)
                if budget is None:
                    await self.upstream.prepare_call()
                elif budget <= 0:
                    return await self._deadline_failed(call, EventType.CALL_CHECKED)
                else:
                    with anyio.fail_after(budget):
                        await self.upstream.prepare_call()
            except TimeoutError:
                return await self._deadline_failed(call, EventType.CALL_CHECKED)
            except UpstreamError:
                await self._upstream_failed(EventType.CALL_CHECKED, name)
            decision = await self._pipeline.check_call(
                call, self._ctx, received_at=received_at, channel=channel
            )
        else:
            if self._pipeline.approval_enabled:
                try:
                    await self.upstream.prepare_call()
                except UpstreamError:
                    await self._upstream_failed(EventType.CALL_CHECKED, name)
            decision = await self._pipeline.check_call(call, self._ctx, channel=channel)
        if decision.verdict is not Verdict.ALLOW:
            # ADR-0011 section 2: only a pending approval asked through this request's modern
            # channel, with its recorded form, becomes a request for input. A terminal pending
            # approval is a fixed blocked result, like every other block.
            if (
                isinstance(channel, ModernChannel)
                and decision.verdict is Verdict.BLOCK
                and decision.approval is ApprovalOutcome.PENDING
                and channel.form is not None
            ):
                return channel.input_required()
            if decision.approval is ApprovalOutcome.PENDING:
                return types.CallToolResult(
                    content=[types.TextContent(text=PENDING_APPROVAL_MESSAGE)], is_error=True
                )
            return blocked_result(decision, BLOCKED_CALL_TEMPLATE)

        # Forward exactly the arguments that were checked; client ``_meta`` is not forwarded.
        arguments = dict(call.arguments) if params.arguments is not None else None
        # No await from the pipeline's final gate to the start of the upstream send.
        try:
            if uses_guard(self._ctx.mode):
                budget = self._pipeline.request_budget(received_at, call_id=call.call_id)
                if budget is None:
                    upstream_result = await self.upstream.call_tool(name, arguments, prepared=True)
                elif budget <= 0:
                    return await self._deadline_failed(call, EventType.RESULT_CHECKED)
                else:
                    # Synchronous context entry: no task scheduling or await between the
                    # final taint check and starting the send (unlike wait_for/create_task).
                    with anyio.fail_after(budget):
                        upstream_result = await self.upstream.call_tool(
                            name, arguments, prepared=True
                        )
            else:
                upstream_result = await self.upstream.call_tool(
                    name, arguments, prepared=self._pipeline.approval_enabled
                )
        except TimeoutError:
            if not uses_guard(self._ctx.mode):
                raise
            return await self._deadline_failed(call, EventType.RESULT_CHECKED)
        except UpstreamError:
            await self._upstream_failed(EventType.RESULT_CHECKED, name, call_id=call.call_id)

        result = tool_result_from_upstream(upstream_result, call.call_id)
        if uses_guard(self._ctx.mode):
            try:
                safe = result
                omitted = False
                if self._pipeline.guard_settings.non_text == "withhold":
                    safe, omitted = without_binary_duplicates(upstream_result, result)
                candidate = select_guard_candidate(
                    safe,
                    max_chars=self._pipeline.max_candidate_chars,
                    non_text=self._pipeline.guard_settings.non_text,
                )
                if omitted:
                    candidate = replace(
                        candidate,
                        notes=tuple(
                            dict.fromkeys((*candidate.notes, ResultNote.NON_TEXT_WITHHELD))
                        ),
                        notices=(*candidate.notices, NON_TEXT_NOTICE),
                    )
                marker = self._marker
                if marker is None or marker.would_withhold(candidate.result):
                    raise ValueError("candidate cannot be marked faithfully")
                marked = marker(candidate.result, server_id=self._server_id, tool_name=name)
                reply = guarded_client_result(upstream_result, marked, candidate)
            except Exception as exc:
                logger.error("guarded result preparation failed: %s", type(exc).__name__)
                return await self._marking_failed(name, result, call_id=call.call_id)
            decision = await self._pipeline.check_result(
                call,
                result,
                self._ctx,
                notes=candidate.notes,
                inspected=candidate.result,
                synthesized=candidate.synthesized,
                delivery_digest=partial(guard_delivery_digest, reply=reply),
            )
            return reply if decision.verdict is Verdict.ALLOW else guard_blocked_result(decision)
        if not marks_results(self._ctx.mode):
            decision = await self._pipeline.check_result(call, result, self._ctx)
            if decision.verdict is not Verdict.ALLOW:
                return blocked_result(decision, WITHHELD_RESULT_TEMPLATE)
            return passthrough_result(upstream_result)

        # ADR-0006 section 5 and ADR-0007 "Order" (P2-09 m4): convert, collision check, mark and
        # rebuild first, then one check_result on the upstream result as received (so the event
        # digests identify what the server sent), and send the prebuilt result only on ALLOW.
        # Structured output is never forwarded: some clients show it to the model.
        marker = self._marker
        try:
            if marker is None:  # pragma: no cover - refused in __init__
                raise ValueError("no marker")
            prepared = prepare_result(result, marker, server_id=self._server_id, tool_name=name)
            reply = client_result(
                upstream_result, prepared.result, synthesized=prepared.synthesized
            )
        except Exception as exc:
            # Marking or rebuilding failed: withhold, with exactly one result_checked event.
            logger.error("content marking failed: %s", type(exc).__name__)
            return await self._marking_failed(name)
        decision = await self._pipeline.check_result(call, result, self._ctx, notes=prepared.notes)
        if decision.verdict is not Verdict.ALLOW:
            return blocked_result(decision, WITHHELD_RESULT_TEMPLATE)
        return reply

    async def _deadline_failed(self, call: ToolCall, event_type: EventType) -> types.CallToolResult:
        """A readiness timeout is one call event; an already sent call has one result event."""
        decision = await self._pipeline.record_transport_block(
            TransportBlock.REQUEST_DEADLINE,
            event_type,
            self._server_id,
            call.tool_name,
            self._ctx,
            call_id=call.call_id,
            delivery_digest=guard_delivery_digest,
        )
        return guard_blocked_result(decision)

    async def _marking_failed(
        self, tool_name: str, original: ToolResult | None = None, *, call_id: str | None = None
    ) -> types.CallToolResult:
        """Withhold the result and record why; unmarked text is never forwarded."""
        decision = await self._pipeline.record_transport_block(
            TransportBlock.MARKING_FAILURE,
            EventType.RESULT_CHECKED,
            self._server_id,
            tool_name,
            self._ctx,
            original=original,
            delivery_digest=guard_delivery_digest,
            call_id=call_id,
        )
        if uses_guard(self._ctx.mode):
            return guard_blocked_result(decision)
        return blocked_result(decision, WITHHELD_RESULT_TEMPLATE)

    # ----------------------------------------------------------------------- failures

    async def _upstream_failed(
        self, event_type: EventType, tool_name: str | None, *, call_id: str | None = None
    ) -> NoReturn:
        """Record the upstream failure and answer the request with the fixed error (§6)."""
        await self._pipeline.record_transport_block(
            TransportBlock.UPSTREAM_FAILURE,
            event_type,
            self._server_id,
            tool_name,
            self._ctx,
            call_id=call_id,
        )
        raise MCPError(INTERNAL_ERROR, UPSTREAM_FAILURE_MESSAGE)
